#!/bin/bash
# 自包含部署入口: 二进制, PSK, 配置, 防火墙规则全部在本目录里.
#
# 结尾用 exec 把进程换成 bin/ga, 主 PID 不变 — systemd 监控的就是 ga 本身,
# 信号直达, 退出码真实, 中间没有 shell.
# 代价是 exec 之后 shell 的 trap 不会被触发, 所以清理不能写在这里, 见 teardown.sh.
set -euo pipefail

SELF="$(readlink -f -- "${BASH_SOURCE[0]}")"
DIR="${SELF%/*}"

# 多实例: `run.sh <profile>` (或 GA_PROFILE=<name>) 会把配置, 密钥, 防火墙名字
# 全部锚到 `profiles/<name>/`, 而二进制与脚本仍然共享这一份.
# 不带参数时行为完全不变 — 单实例装机不用迁移, 升级二进制也不会动它的配置.
PROFILE="${GA_PROFILE:-${1:-}}"
INST_DIR="$DIR"
[[ -n "$PROFILE" ]] && INST_DIR="$DIR/profiles/$PROFILE"
CONF="${GA_CONF:-$INST_DIR/ga.conf}"

[[ -r "$DIR/lib.sh" ]] || {
  echo "ga: missing $DIR/lib.sh" >&2
  exit 2
}
# shellcheck source=lib.sh
source "$DIR/lib.sh"

if [[ -n "$PROFILE" ]]; then
  # 名字同时是目录名, systemd 实例名和防火墙表名后缀, 所以限制得死一点.
  # 上限 20 是为了 `ga_<name>` 不超 iptables 链名 28 字节上限.
  [[ "$PROFILE" =~ ^[a-z0-9][a-z0-9_-]{0,19}$ ]] ||
    die "bad profile name '$PROFILE' (want [a-z0-9][a-z0-9_-]*, max 20 chars)"
  [[ -d "$INST_DIR" ]] ||
    die "no such profile dir: $INST_DIR (create it with deploy/install.sh --profile $PROFILE)"
fi
# lib.sh 的 fw_name() 读它: 默认表名/链名要按 profile 分开, 否则第二个实例启动
# 时会把第一个实例的 RST 抑制规则删掉, 表现是"另一个 profile 突然不通, 日志正常".
# shellcheck disable=SC2034  # 被 source 进来的 lib.sh 读取
PROFILE_NAME="$PROFILE"

cfg_load "$CONF"

ROLE="$(need ROLE)"
case "$ROLE" in
  server | client) ;;
  *) die "ROLE must be server or client, got '$ROLE'" ;;
esac

# 密钥路径支持相对写法: 写 `PSK_FILE=psk` 就是**配置所在实例目录**里的 psk.
# 单实例时实例目录就是脚本目录; 多实例时是 profiles/<name>/, 这样整目录搬迁
# 和一个实例一份密钥都不用改配置. 锚到脚本目录会让所有 profile 读到同一把密钥 —
# 那正是多实例最不该发生的静默串台.
PSK="$(need PSK_FILE)"
[[ "$PSK" == /* ]] || PSK="$INST_DIR/$PSK"
[[ -r "$PSK" ]] || die "cannot read PSK_FILE $PSK"

# 旧键已经并进主参数: 留着它们不会生效, 而绑错地址的表现是局域网设备连不上,
# 本地探针却一切正常 — 那种错没有日志. 直接拒绝启动, 逼配置一次改到位.
if [[ -n "$(get SOCKS5_BIND)" ]]; then
  die "SOCKS5_BIND 已移除: 写成 SOCKS5=<bind>:<port>, 例如 SOCKS5=0.0.0.0:1080"
fi
if [[ -n "$(get UDP_FORWARD_BIND)" ]]; then
  die "UDP_FORWARD_BIND 已移除: 把 bind 写进每条映射, 例如 UDP_FORWARD_1=0.0.0.0:27015=203.0.113.10:27015"
fi
if [[ -n "$(get RELAY_BIND)" ]]; then
  die "RELAY_BIND 已改名: 出口 IPv4 绑定现在写成 RELAY_BIND4=0.0.0.0 (IPv6 仍是 RELAY_BIND6)"
fi

# FEC 是**客户端**策略. 服务端不再有自己的 FEC 配置: 块层是否建立, k/m 上限,
# 片长全部来自客户端握手里的会话选项, 服务端只校验与夹住.
# 老的服务端配置里如果还留着 FEC* / FB_MS / RELAY_CLASS, 这里直接拒绝启动 —
# 静默忽略会让"我明明配了 FEC"和"配了但没生效"变成同一句话.
if [[ "$ROLE" == server ]] &&
  { on FEC || [[ -n "$(get FEC_K)" ]] || [[ -n "$(get FEC_M)" ]] ||
    [[ -n "$(get FEC_TARGET)" ]] || [[ -n "$(get FB_MS)" ]] ||
    [[ -n "$(get RELAY_CLASS)" ]] || [[ -n "$(get CRIT_GAP_MS)" ]] ||
    [[ -n "$(get INTERLEAVE)" ]]; }; then
  die "FEC* / FB_MS / RELAY_CLASS / CRIT_GAP_MS / INTERLEAVE are client-side only (the server follows the handshake); remove them from $CONF"
fi

ARGS=()
if [[ -n "$(get STATS_MS)" ]]; then ARGS+=(--stats-ms "$(get STATS_MS)"); fi
if [[ -n "$(get LOG_MS)" ]]; then ARGS+=(--log-ms "$(get LOG_MS)"); fi
if [[ -n "$(get IDLE_MS)" ]]; then ARGS+=(--idle-ms "$(get IDLE_MS)"); fi
# 业务闲时断连: 没有业务帧超过这个时长就结束会话 (0 = 关闭). 与 IDLE_MS 不同,
# PING/PONG 不会延长它; 客户端到点断开, 本地入口再有包时按需重连.
if [[ -n "$(get BUSINESS_IDLE_MS)" ]]; then
  ARGS+=(--business-idle-ms "$(get BUSINESS_IDLE_MS)")
fi
# 无缝 rekey 周期 (ms), 0 = 关闭; 非 0 时至少 1000.
if [[ -n "$(get REKEY_MS)" ]]; then ARGS+=(--rekey-ms "$(get REKEY_MS)"); fi
# 路径探测速率上限 (kbps), 0 = 不设上限; UDP stream 与 TCP 共用, 两端需同值.
if [[ -n "$(get PROBE_MAX_KBPS)" ]]; then
  ARGS+=(--probe-max-kbps "$(get PROBE_MAX_KBPS)")
fi
if [[ -n "$(get UDP_MAX_FLOWS)" ]]; then ARGS+=(--udp-max-flows "$(get UDP_MAX_FLOWS)"); fi
if [[ -n "$(get FLOW_TTL_MS)" ]]; then ARGS+=(--flow-ttl-ms "$(get FLOW_TTL_MS)"); fi
# TCP 流代理 (两端都开; 服务端还需 RELAY=1). TCP_FORWARD_N 只在客户端出现,
# 它隐含客户端 --tcp, 但服务端仍必须显式 TCP=1 才会在握手里接受 TCP 能力.
if on TCP; then ARGS+=(--tcp); fi
if [[ -n "$(get TCP_MAX_STREAMS)" ]]; then ARGS+=(--tcp-max-streams "$(get TCP_MAX_STREAMS)"); fi
if [[ -n "$(get TCP_IDLE_MS)" ]]; then ARGS+=(--tcp-idle-ms "$(get TCP_IDLE_MS)"); fi
if [[ -n "$(get TCP_RATE_KBPS)" ]]; then ARGS+=(--tcp-rate-kbps "$(get TCP_RATE_KBPS)"); fi
if [[ -n "$(get DNS_SERVERS)" ]]; then ARGS+=(--dns-servers "$(get DNS_SERVERS)"); fi

if [[ "$ROLE" == server ]]; then
  CMD=tunnel-server
  ARGS+=(--listen "$(need LISTEN)" --psk-file "$PSK")
  if [[ -n "$(get BIND)" ]]; then ARGS+=(--bind "$(get BIND)"); fi
  if on RELAY; then ARGS+=(--relay); fi
  if [[ -n "$(get RELAY_BIND4)" ]]; then ARGS+=(--relay-bind4 "$(get RELAY_BIND4)"); fi
  if [[ -n "$(get RELAY_BIND6)" ]]; then ARGS+=(--relay-bind6 "$(get RELAY_BIND6)"); fi
  if [[ -n "$(get RELAY_DNS_PREFER)" ]]; then ARGS+=(--relay-dns-prefer "$(get RELAY_DNS_PREFER)"); fi
  if [[ -n "$(get WORKERS)" ]]; then ARGS+=(--workers "$(get WORKERS)"); fi
else
  CMD=tunnel-client
  PEER="$(need PEER)"
  peer_port="${PEER##*:}"
  [[ "$PEER" == *:* && -n "${PEER%:*}" && "$peer_port" =~ ^[0-9]+$ ]] ||
    die "PEER must be host:port, got '$PEER'"
  # 域名原样交给二进制: 它启动时解析一次, 之后**每次重连都重新解析** (数字
  # 地址优先, 否则用 c-ares 查 --dns-servers). 服务端换 IP 后不用重启客户端,
  # 开机时 DNS 未就绪的失败也由程序自己的退避重试吸收.
  ARGS+=(--peer "$PEER" --psk-file "$PSK")
  # 本地源端口与对端端口错开, 避免 sport==dport 这条最明显的被动指纹.
  # 不配则保留旧行为; RST 抑制规则会跟着 tunnel_port() 走.
  if [[ -n "$(get LOCAL_PORT)" ]]; then
    ARGS+=(--local-port "$(get LOCAL_PORT)")
  fi
  # SOCKS5=[bind:]port; 省略 bind 即 127.0.0.1, 示例配置是 0.0.0.0:1080.
  if [[ -n "$(get SOCKS5)" ]]; then ARGS+=(--socks5 "$(get SOCKS5)"); fi
  # FEC 参数只在这里出现. FEC_M 是**最大**校验片数, 实际 m 从 0 起随丢包自适应.
  if on FEC; then ARGS+=(--fec); fi
  if [[ -n "$(get FEC_K)" ]]; then ARGS+=(--fec-k "$(get FEC_K)"); fi
  if [[ -n "$(get FEC_M)" ]]; then ARGS+=(--fec-m "$(get FEC_M)"); fi
  if [[ -n "$(get FEC_TARGET)" ]]; then ARGS+=(--fec-target "$(get FEC_TARGET)"); fi
  if [[ -n "$(get INTERLEAVE)" ]]; then ARGS+=(--interleave "$(get INTERLEAVE)"); fi
  if [[ -n "$(get CRIT_GAP_MS)" ]]; then ARGS+=(--crit-gap-ms "$(get CRIT_GAP_MS)"); fi
  if [[ -n "$(get FB_MS)" ]]; then ARGS+=(--fb-ms "$(get FB_MS)"); fi
  if [[ -n "$(get RELAY_CLASS)" ]]; then ARGS+=(--relay-class "$(get RELAY_CLASS)"); fi
  # 静态映射用编号键 (UDP_FORWARD_1=[bind:]本地端口=目标): CFG 是关联数组,
  # 同名多行会互相覆盖. 每条映射自带 bind, 可以一条给本机, 一条给局域网.
  for key in "${!CFG[@]}"; do
    [[ "$key" =~ ^UDP_FORWARD_[0-9]+$ ]] || continue
    ARGS+=(--udp-forward "${CFG[$key]}")
  done
  # 静态 TCP 映射: 写法与 UDP_FORWARD_N 相同, 每条一个本地 listener.
  for key in "${!CFG[@]}"; do
    [[ "$key" =~ ^TCP_FORWARD_[0-9]+$ ]] || continue
    ARGS+=(--tcp-forward "${CFG[$key]}")
  done
fi

# Local read-only monitor socket for ga-observer / `ga watch --once`. One path
# per role/profile; systemd RuntimeDirectory creates the parent; WATCH_SOCKET=off
# disables it.
WATCH_SOCKET_V="$(get WATCH_SOCKET)"
if [[ -z "$WATCH_SOCKET_V" ]]; then
  WATCH_SOCKET_V="/run/ga-${ROLE}${PROFILE:+-$PROFILE}/monitor.sock"
fi
if [[ "$WATCH_SOCKET_V" != off ]]; then
  ARGS+=(--watch-socket "$WATCH_SOCKET_V")
fi

# ── 防火墙: 抑制内核 RST ────────────────────────────────────────────────────
#
# 两端都要装. fakeTCP 在线上是 TCP 段, 但内核不知道这条连接: 响应方收到不请自来的
# SYN, 发起方收到不请自来的 SYN-ACK, 内核都直接回 RST, 把握手打断在半路.
# 失败形态是"两边都在发包, 都没有日志, 就是不通", 比启动失败难查一个数量级.

install_rst_nft() {
  local table="$1" port="$2"
  [[ -r "$DIR/nftables.conf" ]] || die "FW_BACKEND=nft but $DIR/nftables.conf is missing"
  command -v nft >/dev/null 2>&1 || die "FW_BACKEND=nft but nft not found"
  # 幂等: 删表失败 (本来就没有) 不是错误, 装表失败才是.
  nft delete table ip "$table" 2>/dev/null || true
  sed -e "s/__TABLE__/$table/g" -e "s/__PORT__/$port/g" "$DIR/nftables.conf" |
    nft -f - || die "failed to load nft rules (needs CAP_NET_ADMIN, or set FW_ENABLE=0 if installed elsewhere)"
}

install_rst_iptables() {
  local chain="$1" port="$2"
  command -v iptables >/dev/null 2>&1 || die "FW_BACKEND=iptables but iptables not found"

  # 独立链, 宿主已有规则一条不碰. **不用 iptables-restore**: 它做的是整表替换,
  # 会把别人的规则一起清掉 — 在 VPS 上那等于自断 SSH.
  # 链存在与否用 -nL 探测: 直接 -N 成功/失败无法区分"已存在"和"没权限".
  if ! iptables -nL "$chain" >/dev/null 2>&1; then
    iptables -N "$chain" || die "cannot create chain $chain"
  fi
  iptables -F "$chain" || die "cannot flush chain $chain"
  iptables -A "$chain" -p tcp --sport "$port" --tcp-flags RST RST -j DROP ||
    die "cannot append the RST rule to $chain"
  # 跳转只挂一次: -C 检查, 否则每重装一次 OUTPUT 就多一条同样的跳转.
  if ! iptables -C OUTPUT -j "$chain" 2>/dev/null; then
    iptables -A OUTPUT -j "$chain" || die "cannot hook $chain into OUTPUT"
  fi
}

if fw_enabled; then
  BACKEND="$(fw_backend)"
  FW_NAME_V="$(fw_name)"
  [[ "$BACKEND" != none ]] || die "FW_ENABLE=1 but neither iptables nor nft is available"
  RST_PORT="$(tunnel_port)"
  [[ -n "$RST_PORT" ]] || die "cannot determine the tunnel port (server missing LISTEN / client missing PEER)"
else
  BACKEND=none
  FW_NAME_V=""
fi

# dry-run 必须在装防火墙规则**之前**返回: 核对命令行是部署脚本最常用的动作,
# 而它不该因为"当前不是 root"失败, 也不该产生任何副作用.
if [[ "${GA_DRY_RUN:-0}" == 1 ]]; then
  printf '%s\n' "$DIR/bin/ga $CMD ${ARGS[*]}"
  case "$BACKEND" in
    nft)
      printf 'fw: nft table ip %s — drop RST with tcp sport %s\n' "$FW_NAME_V" "$RST_PORT"
      ;;
    iptables)
      printf 'fw: iptables chain %s — drop RST with tcp sport %s (hooked on OUTPUT, -C keeps it idempotent)\n' \
        "$FW_NAME_V" "$RST_PORT"
      ;;
    none)
      printf 'fw: skipped (FW_ENABLE=0); the tunnel will not work unless the rules are installed elsewhere\n'
      ;;
  esac
  exit 0
fi

case "$BACKEND" in
  nft) install_rst_nft "$FW_NAME_V" "$RST_PORT" ;;
  iptables) install_rst_iptables "$FW_NAME_V" "$RST_PORT" ;;
esac

exec "$DIR/bin/ga" "$CMD" "${ARGS[@]}"
