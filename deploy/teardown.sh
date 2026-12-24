#!/bin/bash
# 撤掉 run.sh 装的 RST 抑制规则.
#
# 三个调用场景, 行为必须一致:
# 1. systemd 的 ExecStopPost=(推荐) — 主进程退出后由 systemd 调用, 顺序确定,
# SIGKILL / 崩溃 / 正常 stop 都会执行.
# 2. 手工运维: `sudo /opt/ga/teardown.sh`.
# 3. run.sh 里改成 wait + trap 时, 作为 trap 的处理函数 (见 docs/DESIGN.md 的
#    "停止时的清理: exec 会吞掉 trap"一节).
#
# 两条纪律:
# * **幂等**: 本来就没有的链/表, 什么都不做, 也不报错.
# * **永不失败**: 这是停机路径, 清理不掉不该把服务状态记成 failed. 所以不用
# set -e, die 在这里被改写成 exit 0, 最后固定 exit 0.
set -uo pipefail

SELF="$(readlink -f -- "${BASH_SOURCE[0]}")"
DIR="${SELF%/*}"

# 与 run.sh 同一套规则: `teardown.sh <profile>` 撤的是那个实例的规则.
# systemd 的 ExecStopPost 会把 %i 传进来, 手工运维时也要带上, 否则撤的是
# 单实例那份 (表名 `ga`), 而留下的 `ga_<profile>` 会让下一次启动静默复用旧规则.
PROFILE="${GA_PROFILE:-${1:-}}"
INST_DIR="$DIR"
[[ -n "$PROFILE" ]] && INST_DIR="$DIR/profiles/$PROFILE"
CONF="${GA_CONF:-$INST_DIR/ga.conf}"

if [[ ! -r "$CONF" ]]; then
  echo "teardown: cannot read $CONF, nothing to remove, skipping" >&2
  exit 0
fi
[[ -r "$DIR/lib.sh" ]] || {
  echo "teardown: missing $DIR/lib.sh" >&2
  exit 0
}
# shellcheck source=lib.sh
source "$DIR/lib.sh" 2>/dev/null || exit 0

# lib.sh 的 die 是给启动路径用的 (exit 2 让 systemd 记为 failed). 停机路径反过来:
# 配置里有个笔误不该让"停止成功"变成"停止失败".
die() {
  echo "teardown: $*" >&2
  exit 0
}

cfg_load "$CONF"

# shellcheck disable=SC2034  # 被 source 进来的 lib.sh 读取
PROFILE_NAME="$PROFILE"
NAME="$(fw_name)"
BACKEND="$(fw_backend)"

case "$BACKEND" in
  nft)
    command -v nft >/dev/null 2>&1 || exit 0
    if nft list table ip "$NAME" >/dev/null 2>&1; then
      nft delete table ip "$NAME" 2>/dev/null || true
      echo "teardown: removed nft table ip $NAME"
    fi
    ;;
  iptables)
    command -v iptables >/dev/null 2>&1 || exit 0
    # 先摘跳转再删链. 循环是为了清掉历史上可能存在的多条同名跳转
    # (旧版 run.sh 没有 -C 检查时, 每重装一次就多一条).
    # 跳转摘除无条件执行: 它幂等, 且不会被"链不存在"影响.
    while iptables -C OUTPUT -j "$NAME" 2>/dev/null; do
      iptables -D OUTPUT -j "$NAME" 2>/dev/null || break
    done
    # 只有链真的存在才清空+删除, 这样第二次运行是**静默**的, 而不是再喊一遍"已删除".
    if iptables -nL "$NAME" >/dev/null 2>&1; then
      iptables -F "$NAME" 2>/dev/null || true
      iptables -X "$NAME" 2>/dev/null || true
      if iptables -nL "$NAME" >/dev/null 2>&1; then
        echo "teardown: chain $NAME still exists (referenced elsewhere or insufficient privileges), jump removed" >&2
      else
        echo "teardown: removed iptables chain $NAME"
      fi
    fi
    ;;
  *)
    # none: 没有可用的防火墙工具, 没什么可撤的.
    ;;
esac

exit 0
