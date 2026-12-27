#!/bin/bash
#
# 心跳丢包回归: 不开 --fec 的直通链路上, 面板必须能用 PING/PONG 对账报出 hbloss.
# 三个块层丢包 (closs/rloss/ploss) 在直通模式没有口径, 只能写 -, 不能拿假数字顶上.
#
# 判定:
#   · 加丢包之前 hbloss 必须是 0.00% (把在途 PING 算成丢包就会在这里露出来);
#   · 双向 20% 丢包后, 丢包阶段至少一个日志窗口的 hbloss 落在 10%~70% (PING 与
#     PONG 各丢 20%, 理论 36%; 该客户端带 --socks5 走 10Hz PING, 10 秒窗口约 100 个
#     样本, 仍会出现窗口波动, 所以看多个窗口, 只要命中一个就证明 hbloss 在报丢包);
#   · rtt 仍然有值, 说明探活链路没断.
#
# 初始握手在装 tc 之前完成: fakeTCP 的 SYN 重传是秒级, 先压丢包就变成赌握手能不成.
#
# sudo bash scripts/regress-hbloss.sh
# 丢包率可覆盖: GA_H_LOSS=20 GA_H_SRV=4042

set -uo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/regress-lib.sh"

cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

[ "$(id -u)" -eq 0 ] || {
  echo "regress-hbloss: needs root (netns + tc)" >&2
  exit 2
}
BIN=${GA_BIN:-./build/ga}
[ -x "$BIN" ] || {
  echo "regress-hbloss: $BIN missing" >&2
  exit 2
}
command -v tc >/dev/null || {
  echo "regress-hbloss: SKIP: no tc (netem)" >&2
  exit 0
}

LOSS=${GA_H_LOSS:-20}
PORT=${GA_H_SRV:-4042}
LAB=./scripts/netns-lab.sh
PSK=$(openssl rand -hex 32)
LO=$(mktemp)
SLOG=$(mktemp)
fail=0

cleanup() {
  # shellcheck disable=SC2086
  kill ${CPID:-} ${SPID:-} 2>/dev/null
  wait 2>/dev/null
  "$LAB" down >/dev/null 2>&1
  rm -f "$LO" "$SLOG"
}
trap cleanup EXIT

"$LAB" up >/dev/null 2>&1 || {
  echo "regress-hbloss: lab up failed" >&2
  exit 1
}
"$LAB" rstdrop both >/dev/null 2>&1

ip netns exec ga-srv "$BIN" tunnel-server --listen "$PORT" --bind 10.99.0.1 \
  --cable faketcp --psk-hex "$PSK" --stats-ms 500 >"$SLOG" 2>&1 &
SPID=$!
sleep 1
ip netns exec ga-cli "$BIN" tunnel-client --peer "10.99.0.1:$PORT" \
  --cable faketcp --psk-hex "$PSK" --socks5 10.99.0.2:15613 \
  --stats-ms 500 >"$LO" 2>&1 &
CPID=$!

for _ in $(seq 1 40); do
  grep -q "handshake complete" "$LO" && break
  sleep 0.25
done
grep -q "handshake complete" "$LO" || {
  echo "regress-hbloss: handshake never completed" >&2
  tail -5 "$LO" >&2
  exit 1
}

# 无丢包阶段: 10 秒窗口要攒满 (LinkWindow 的 has_span), 且窗口里至少 5 发
# PING (client.cpp 的 dpi >= 5), 否则面板写 - 而不是 0.00%. 12 秒两个条件都满足.
sleep 12
PRE=$(grep -E '^\[client CABLE\]' "$LO" | tail -1)
PRE_HB=$(sed -n 's/.*hbloss \([^ ]*\).*/\1/p' <<<"$PRE")
if [ "$PRE_HB" = "0.00%" ]; then
  ok "无丢包时 hbloss = ${PRE_HB}"
else
  bad "无丢包时 hbloss = 0.00%" "$PRE"
fi

PRE_COUNT=$(grep -cE '^\[client CABLE\]' "$LO" || true)

ip netns exec ga-srv tc qdisc add dev gsrv0 root netem loss "${LOSS}%"
ip netns exec ga-cli tc qdisc add dev gcli0 root netem loss "${LOSS}%"

# 默认日志窗口 10s; 再等 32s 让丢包阶段的多个日志周期落盘. 该客户端带 --socks5
# 走 10Hz PING, 10s 窗口约 100 个样本, 仍会有窗口波动; 只看最后一行会把统计波动
# 误判成回归, 因此对丢包阶段的所有窗口判定.
sleep 32

POST_LINES=$(grep -E '^\[client CABLE\]' "$LO" | tail -n +"$((PRE_COUNT + 1))")
POST=$(tail -1 <<<"$POST_LINES")
HB=$(sed -n 's/.*hbloss \([^ ]*\).*/\1/p' <<<"$POST")

case "$POST" in
  *"closs -  rloss -  ploss - "*) ok "直通模式三个块层丢包写 -" ;;
  *) bad "直通模式三个块层丢包写 -" "$POST" ;;
esac

if printf '%s' "$HB" | grep -qE '^[0-9]+\.[0-9]{2}%$'; then
  ok "hbloss 最近 10 秒有样本"
else
  bad "hbloss 最近 10 秒有样本" "$HB"
fi

HB_MATCH=""
while IFS= read -r line; do
  [ -n "$line" ] || continue
  v=$(sed -n 's/.*hbloss \([^ ]*\).*/\1/p' <<<"$line")
  case "$v" in
    *%) num=${v%\%} ;;
    *) continue ;;
  esac
  if awk -v x="$num" -v lo=10 -v hi=70 'BEGIN{exit !(x>=lo && x<=hi)}'; then
    HB_MATCH=$v
    break
  fi
done <<<"$POST_LINES"

if [ -n "$HB_MATCH" ]; then
  ok "hbloss ${HB_MATCH} 落在 10%~70% (丢包阶段任一日志窗口)"
else
  bad "hbloss 落在 10%~70%" "$HB"
fi

if printf '%s' "$POST" | grep -qE 'rtt [0-9.]+ms([^/]|$)'; then
  ok "rtt 只保留日志窗口平均"
else
  bad "rtt 只保留日志窗口平均" "$POST"
fi

SPOST=$(grep -E '^\[srv[0-9]+ CABLE\]' "$SLOG" | tail -1)
SHB=$(sed -n 's/.*hbloss \([^ ]*\).*/\1/p' <<<"$SPOST")
if [ -n "$SHB" ] && [ "$SHB" != "-" ]; then
  ok "服务端也报 hbloss (${SHB})"
else
  bad "服务端也报 hbloss" "$SPOST"
fi

echo "  panel: ${POST:-<none>}"
echo "  server: ${SPOST:-<none>}"
if [ "$fail" -eq 0 ]; then
  echo "regress-hbloss: PASS"
  exit 0
fi
echo "regress-hbloss: FAIL" >&2
tail -10 "$LO" >&2
exit 1
