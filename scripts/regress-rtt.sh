#!/bin/bash
#
# 探活 RTT 的测量回归: 面板上的 rtt 必须落在真实往返附近, 不能把主循环的等待算进去.
#
# 做法是两个 netns 之间加固定单程延迟 (默认 70ms, 即 RTT 140ms), 跑 passthrough 链路,
# 然后读客户端面板的 rtt. 判定是一**个区间**而不是上限:
#
#   · 高于上限 = 把 poll 的等待时间记进了往返 (时间戳在睡前取的那个 bug, 真机上是
#     "rtt 稳定地比 ICMP 多 200ms");
#   · 低于下限 = 更隐蔽的一类: 用别的 ping 的时间戳算, 报出一个物理上不可能的往返.
#
# 所以上下界都要卡. 区间按 netem 的设定留 15ms/70ms 的调度余量.
#
# sudo bash scripts/regress-rtt.sh
# 端口/延迟可覆盖: GA_R_DELAY=70 GA_R_SRV=4042

set -uo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

[ "$(id -u)" -eq 0 ] || {
  echo "regress-rtt: needs root (netns + tc)" >&2
  exit 2
}
BIN=${GA_BIN:-./build/ga}
[ -x "$BIN" ] || {
  echo "regress-rtt: $BIN missing" >&2
  exit 2
}

DELAY=${GA_R_DELAY:-70}
PORT=${GA_R_SRV:-4042}
LAB=./scripts/netns-lab.sh
PSK=$(openssl rand -hex 32)
LO=$(mktemp)

cleanup() {
  kill ${CPID:-} ${SPID:-} 2>/dev/null
  wait 2>/dev/null
  "$LAB" down >/dev/null 2>&1
  rm -f "$LO"
}
trap cleanup EXIT

"$LAB" up >/dev/null 2>&1 || {
  echo "regress-rtt: lab up failed" >&2
  exit 1
}
ip netns exec ga-srv tc qdisc add dev gsrv0 root netem delay "${DELAY}ms"
ip netns exec ga-cli tc qdisc add dev gcli0 root netem delay "${DELAY}ms"
"$LAB" rstdrop both >/dev/null 2>&1

ip netns exec ga-srv "$BIN" tunnel-server --listen "$PORT" --bind 10.99.0.1 \
  --cable faketcp --psk-hex "$PSK" --stats-ms 500 --log-ms 500 >/dev/null 2>&1 &
SPID=$!
sleep 1
ip netns exec ga-cli "$BIN" tunnel-client --peer "10.99.0.1:$PORT" \
  --cable faketcp --psk-hex "$PSK" --socks5 10.99.0.2:15611 --stats-ms 500 --log-ms 500 \
  >"$LO" 2>&1 &
CPID=$!

for _ in $(seq 1 40); do
  grep -q "handshake complete" "$LO" && break
  sleep 0.25
done
grep -q "handshake complete" "$LO" || {
  echo "regress-rtt: handshake never completed" >&2
  tail -5 "$LO" >&2
  exit 1
}
sleep 4 # 至少两个 stats 周期

REAL=$((DELAY * 2))
LOW=$((REAL - 15))
HIGH=$((REAL + 70))
BAD=0
while read -r rtt; do
  echo "  rtt=${rtt}ms (真实 ${REAL}ms, 允许 ${LOW}~${HIGH}ms)"
  awk -v v="$rtt" -v lo="$LOW" -v hi="$HIGH" \
    'BEGIN{exit !(v>=lo && v<=hi)}' || BAD=1
done < <(grep -oE 'rtt [0-9.]+ms' "$LO" | awk '{print $2}' | tr -d 'ms')

[ "$BAD" -eq 0 ] && echo "regress-rtt: PASS" && exit 0
echo "regress-rtt: FAIL" >&2
tail -10 "$LO" >&2
exit 1
