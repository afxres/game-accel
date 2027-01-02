#!/bin/bash
# 把构建产物装成一个自包含目录.
#
# sudo deploy/install.sh                             # 服务端 → /opt/ga
# sudo deploy/install.sh --profile lab /opt/ga client # 客户端 → /opt/ga/profiles/lab
# 客户端首次安装还没有 psk 时只建目录与模板并 exit 1, 拷入 psk 后再跑一次.
#
# 客户端**只有模板单元一种形态**: `ga-client@<profile>`. 单实例就是只装一个 profile,
# 不再维护第二份 "单实例专用" 的单元文件 — 两份单元只差 ExecStart 带不带 %i, 却会让
# "升级时该重启哪个" 变成一个需要查的问题.
#
# 重装是安全的: 已存在的 ga.conf 与 psk 一律不覆盖. 换掉 psk 会一次性踢掉
# 所有在线客户端, 而"我只是想升级二进制"绝不该有那个副作用.
set -euo pipefail

SELF_DIR="$(cd "$(dirname "$(readlink -f -- "$0")")" && pwd)"
ROOT="${SELF_DIR%/*}"

die() {
  echo "install: $*" >&2
  exit 1
}

PROFILE=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile)
      [[ -n "${2:-}" ]] || die "--profile 需要一个名字"
      PROFILE="$2"
      shift 2
      ;;
    --profile=*)
      PROFILE="${1#*=}"
      shift
      ;;
    --)
      shift
      break
      ;;
    *) break ;;
  esac
done

DEST="${1:-/opt/ga}"
ROLE="${2:-server}"

[[ -x "$ROOT/build/ga" ]] || die "build/ga 不存在, 先跑 cmake --build build"
[[ -x "$ROOT/build/ga-observer" ]] ||
  die "build/ga-observer 不存在, 先跑 cmake --build build"
[[ -x "$ROOT/build/ga-tui" ]] ||
  die "build/ga-tui 不存在, 先跑 cmake --build build"
[[ "$ROLE" == server || "$ROLE" == client ]] || die "ROLE 必须是 server 或 client"
if [[ "$ROLE" == client ]]; then
  [[ -n "$PROFILE" ]] ||
    die "客户端请用 --profile <name> 安装; 单实例也起个名字 (例如 --profile lab)"
  # 这个名字同时用于目录, systemd 实例名和防火墙表名后缀, 所以限制得死一点;
  # 20 是让 `ga_<name>` 不超 iptables 链名 28 字节上限.
  [[ "$PROFILE" =~ ^[a-z0-9][a-z0-9_-]{0,19}$ ]] ||
    die "profile 名必须匹配 [a-z0-9][a-z0-9_-]*, 最长 20"
  [[ -r "$SELF_DIR/ga-client@.service" ]] || die "缺少 ga-client@.service"
else
  [[ -z "$PROFILE" ]] || die "profile 只支持客户端; 服务端仍是一台一个"
  [[ -r "$SELF_DIR/ga-server.conf.example" ]] || die "缺少 ga-server.conf.example"
  [[ -r "$SELF_DIR/ga-server.service" ]] || die "缺少 ga-server.service"
fi

install -d -m755 "$DEST" "$DEST/bin"
install -m755 "$ROOT/build/ga" "$DEST/bin/ga"
install -m755 "$ROOT/build/ga-observer" "$DEST/bin/ga-observer"
install -m755 "$ROOT/build/ga-tui" "$DEST/bin/ga-tui"
install -m644 "$SELF_DIR/lib.sh" "$DEST/lib.sh"
install -m644 "$SELF_DIR/nftables.conf" "$DEST/nftables.conf"
install -m755 "$SELF_DIR/run.sh" "$DEST/run.sh"
install -m755 "$SELF_DIR/teardown.sh" "$DEST/teardown.sh"
install -m755 "$SELF_DIR/run-observer.sh" "$DEST/run-observer.sh"
install -m755 "$SELF_DIR/run-tui.sh" "$DEST/run-tui.sh"
install -m644 "$SELF_DIR/ga-observer.service" "$DEST/ga-observer.service"
install -d -m755 "$DEST/web"
if [[ -f "$ROOT/web/index.html" ]]; then
  install -m644 "$ROOT/web/index.html" "$ROOT/web/glossary.html" "$ROOT/web/app.js" \
    "$ROOT/web/core.js" "$ROOT/web/glossary.js" "$ROOT/web/glossary-data.js" \
    "$ROOT/web/style.css" "$ROOT/web/glossary.json" "$ROOT/web/i18n.json" \
    "$DEST/web/"
else
  echo "install: 未找到 web/ 静态前端, 仅安装 observer 后端 (稍后可补拷到 $DEST/web)" >&2
fi

if [[ -n "$PROFILE" ]]; then
  OBS_TEMPLATE="$SELF_DIR/ga-observer.conf.example"
else
  OBS_TEMPLATE="$SELF_DIR/ga-observer-$ROLE.conf.example"
fi
if [[ ! -f "$DEST/observer.conf" ]]; then
  install -m600 "$OBS_TEMPLATE" "$DEST/observer.conf"
  echo "install: 已生成 $DEST/observer.conf"
else
  echo "install: 保留已有 $DEST/observer.conf"
fi

if [[ -n "$PROFILE" ]]; then
  P_DIR="$DEST/profiles/$PROFILE"
  install -d -m755 "$DEST/profiles"
  install -d -m700 "$P_DIR"
  if [[ ! -f "$P_DIR/ga.conf" ]]; then
    install -m600 "$SELF_DIR/ga-client.conf.example" "$P_DIR/ga.conf"
    echo "install: 已生成 $P_DIR/ga.conf(profile=$PROFILE)"
    echo "install: → 改 PEER / LOCAL_PORT / SOCKS5 / UDP_FORWARD_*, 端口不要和别的 profile 撞"
  else
    echo "install: 保留已有 $P_DIR/ga.conf"
  fi
elif [[ ! -f "$DEST/ga.conf" ]]; then
  install -m600 "$SELF_DIR/ga-$ROLE.conf.example" "$DEST/ga.conf"
  echo "install: 已生成 $DEST/ga.conf(ROLE=$ROLE)"
  if [[ "$ROLE" == client ]]; then
    echo "install: → 改 PEER 为服务端地址"
  fi
else
  echo "install: 保留已有 $DEST/ga.conf"
fi

# 密钥与配置一起按实例放: 每个 profile 一把, 不共享 — 共享就退回
# "一把 PSK 服务所有客户端", 任何一个 profile 泄漏都会拖垮全部.
PSK_PATH="$DEST/psk"
[[ -n "$PROFILE" ]] && PSK_PATH="$P_DIR/psk"
INST_CONF="$DEST/ga.conf"
[[ -n "$PROFILE" ]] && INST_CONF="$P_DIR/ga.conf"

# PSK 是**对称**的: 两端必须逐字节相同, 谁生成都一样, 但只能有一把.
# 客户端如果在这里凭空 keygen, 就得到一把和服务端不同的钥匙, 装完看起来一切正常,
# 连上去只会报 "client failed key confirmation"(很像 PSK 配错之外的问题).
# 所以客户端只接受拷进来的文件, 缺了就明确失败, 不替用户造一把错的.
NEED_PSK=0
if [[ -f "$PSK_PATH" ]]; then
  echo "install: 保留已有 $PSK_PATH"
  chmod 600 "$PSK_PATH"
elif [[ "$ROLE" == server ]]; then
  "$DEST/bin/ga" keygen --out "$PSK_PATH"
  chmod 600 "$PSK_PATH"
  echo "install: 已生成 $PSK_PATH — 把**这个文件**原样拷到每台客户端, 权限 0600"
else
  NEED_PSK=1
fi

if [[ "$NEED_PSK" == 0 ]]; then
  # unit 里是 User=ga (raw socket 靠 AmbientCapabilities 而不是 root). 注册 unit 之前
  # 必须先有这个用户, 否则 systemctl start 直接 217/USER; psk 与 conf 也得让它读得到,
  # 否则进程起来了但报 "cannot open psk file". **两端一样**: 客户端同样跑在 systemd 下.
  if ! id -u ga >/dev/null 2>&1; then
    if useradd --system --no-create-home --shell /usr/sbin/nologin ga 2>/dev/null; then
      echo "install: 已创建系统用户 ga"
    else
      echo "install: 未能创建用户 ga (无 useradd 或权限不足), 走 systemd 前请手工创建"
    fi
  fi
  if id -u ga >/dev/null 2>&1; then
    chown ga:ga "$INST_CONF" "$PSK_PATH" "$DEST/observer.conf" 2>/dev/null || true
    if [[ -n "$PROFILE" ]]; then
      chown ga:ga "$P_DIR" 2>/dev/null || true
    fi
  fi

  # systemd 注册失败不是安装失败: 装到 ~/ga 用 setcap 跑是合法用法,
  # 不该因为写不了 /etc 就把整个安装判死.
  if [[ -n "$PROFILE" ]]; then
    UNIT="ga-client@.service"
    WANT="ga-client@$PROFILE"
  else
    UNIT="ga-$ROLE.service"
    WANT="$UNIT"
  fi
  if [[ -d /etc/systemd/system ]]; then
    if install -m644 "$SELF_DIR/$UNIT" /etc/systemd/system/"$UNIT" 2>/dev/null; then
      systemctl daemon-reload 2>/dev/null || true
      echo "install: 已注册 $UNIT"
      echo "install: sudo systemctl enable --now $WANT"
    else
      echo "install: 跳过 systemd 注册 (无权写 /etc/systemd/system), 要装服务时手工执行: "
      echo "install: sudo install -m644 $SELF_DIR/$UNIT /etc/systemd/system/"
    fi
    if install -m644 "$SELF_DIR/ga-observer.service" /etc/systemd/system/ga-observer.service 2>/dev/null; then
      systemctl daemon-reload 2>/dev/null || true
      echo "install: 已注册 ga-observer.service"
      echo "install: sudo systemctl enable --now ga-observer"
    else
      echo "install: 跳过 ga-observer.service 注册, 要装服务时手工执行: "
      echo "install: sudo install -m644 $SELF_DIR/ga-observer.service /etc/systemd/system/"
    fi
  fi
else
  # 没有 psk 时装了也起不来. 注册一个必然 failed 的 unit 只会让 journal 里多一段
  # 无解的报错, 所以等 psk 拷进来重跑一次再注册.
  echo "install: 暂不注册 systemd 单元 (还没有 psk)"
fi

if [[ "$NEED_PSK" == 1 ]]; then
  echo "install: 客户端**不生成**密钥 — 它必须和服务端那把逐字节相同" >&2
  echo "install: scp <server>:/opt/ga/psk $PSK_PATH && chmod 600 $PSK_PATH" >&2
  echo "install: (远端路径按服务端实际 DEST 写; 本机实例目录是 ${P_DIR:-$DEST})" >&2
  echo "install: 装到 $DEST 已完成, 但没有 psk 跑不起来. 拷进来后重跑一次即可. " >&2
  exit 1
fi

echo "install: 完成 → $DEST${PROFILE:+ (profile $PROFILE)}"
echo "install: 核对将要执行的命令行 (不启动): "
if [[ -n "$PROFILE" ]]; then
  GA_DRY_RUN=1 "$DEST/run.sh" "$PROFILE"
else
  GA_DRY_RUN=1 "$DEST/run.sh"
fi
GA_DRY_RUN=1 "$DEST/run-observer.sh"
