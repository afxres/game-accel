#!/bin/bash
# run.sh 与 teardown.sh 共用的配置解析与防火墙后端选择.
#
# 这里被 source 的是**代码**, 不是配置. 配置文件永远不 source — 一个能被编辑的
# 文件不该同时能被当成程序执行, 否则给 conf 加一行就等于给代码执行权.

die() {
  echo "ga: $*" >&2
  exit 2
}

declare -gA CFG=()
declare -g CONF_PATH=""

cfg_load() {
  local conf="$1" raw line
  [[ -r "$conf" ]] || die "cannot read $conf"
  CONF_PATH="$conf"
  while IFS= read -r raw || [[ -n "$raw" ]]; do
    line="${raw%%#*}"
    line="${line%"${line##*[![:space:]]}"}" # 只去行尾空白
    [[ -z "$line" ]] && continue
    [[ "$line" =~ ^[[:space:]]*([A-Z][A-Z0-9_]*)=([^[:space:]#]*)[[:space:]]*$ ]] ||
      die "bad config line in $conf: $raw"
    CFG["${BASH_REMATCH[1]}"]="${BASH_REMATCH[2]}"
  done <"$conf"
}

get() { printf '%s' "${CFG[$1]:-}"; }

need() {
  local v
  v="$(get "$1")"
  [[ -n "$v" ]] || die "missing $1 in $CONF_PATH"
  printf '%s' "$v"
}

on() { [[ "$(get "$1")" == 1 ]]; }

# Debian 上 iptables / nft 都在 /usr/sbin, 而**普通用户的 PATH 不含 /usr/sbin**.
# systemd 和 sudo 一般会把 sbin 带进去, 但 `sudo bash run.sh` 继承的是调用者的 PATH,
# 于是脚本会得出"这台机器没有防火墙工具"的结论 — 结论是错的, 只是看不见.
# node-a 上实测就是这种情况: `command -v iptables` 为空, `sudo iptables -V` 有输出.
# 这段把 sbin 补上, 让存在性判断与后续调用看到同一个世界.
case ":$PATH:" in
  *:/usr/sbin:*) ;;
  *) PATH="/usr/sbin:/sbin:$PATH" ;;
esac

# 旧键名 (NFT_ENABLE / NFT_TABLE) 在 FW_* 未设置时回退, 让上一版 conf 不用改.
fw_enabled() { [[ "$(get FW_ENABLE)" == 1 || "$(get NFT_ENABLE)" == 1 ]]; }

# 默认名字必须按 profile 分开. 两个实例都用默认 `ga` 时, 后启动的那个会先
# `nft delete table ip ga` / `iptables -F ga`, 把前一个实例的 RST 抑制规则清掉 —
# 症状是"另一个 profile 突然不通", 而两边的日志都干净.
# 表名里不能有 `-` (nft 标识符只认字母数字下划线), 所以 profile 里的连字符换成下划线.
fw_name() {
  local n
  n="$(get FW_NAME)"
  [[ -z "$n" ]] && n="$(get NFT_TABLE)"
  if [[ -z "$n" && -n "${PROFILE_NAME:-}" ]]; then
    n="ga_${PROFILE_NAME//-/_}"
  fi
  [[ -z "$n" ]] && n=ga
  printf '%s' "$n"
}

fw_backend() {
  local b
  b="$(get FW_BACKEND)"
  [[ -z "$b" ]] && b=auto
  case "$b" in
    auto)
      # 优先 iptables: 新发行版上它是 iptables-nft 翻译层, 几乎一定存在;
      # 纯 legacy 机器上可能根本没有 nft 命令. 反过来不成立.
      if command -v iptables >/dev/null 2>&1; then
        echo iptables
      elif command -v nft >/dev/null 2>&1; then
        echo nft
      else
        echo none
      fi
      ;;
    nft | iptables | none) echo "$b" ;;
    *) die "FW_BACKEND must be auto|nft|iptables|none, got '$b'" ;;
  esac
}

# RST 抑制规则要匹配本机内核发出的 RST 的源端口:
# 服务端 = 本端 LISTEN;
# 客户端 = 本地 LOCAL_PORT; 没配时沿用旧的两端同端口行为 (PEER 端口).
tunnel_port() {
  case "$(get ROLE)" in
    server) get LISTEN ;;
    client)
      local lp
      lp="$(get LOCAL_PORT)"
      if [[ -n "$lp" ]]; then
        printf '%s' "$lp"
        return
      fi
      local p
      p="$(get PEER)"
      printf '%s' "${p##*:}"
      ;;
    *) printf '' ;;
  esac
}
