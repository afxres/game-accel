#!/bin/bash
#
# SOCKS5 UDP 数据面的端到端回归: 真的走客户端 relay → 服务端中继 → 目标 echo,
# 断言丢包与往返延迟都落在 netem 设定的真实往返附近.
#
# 和 regress-rtt.sh 的分工:
#   · regress-rtt.sh 测的是**探活帧** (PING/PONG) 的服务端/客户端自测 rtt;
#   · 这个测的是**业务路径** (SOCKS5 UDP 头 + 中继 + 目标回显), 中间多一跳中继,
#     多一层封装. 两者不一致说明面板数字和真实数据面脱节 — 之前那个"面板 378ms,
#     实际 128ms"的 bug 正是这类, 但方向相反 (面板偏大).
#
# 判定同样是个区间: 低于下限说明测量用错了时间戳 (报出物理上不可能的往返), 高于上限
# 说明中间多排队了.
#
# sudo bash scripts/regress-socks-udp.sh
# 端口/延迟可覆盖: GA_S_DELAY=70 GA_S_SRV=4042 GA_S_TGT=4043

set -uo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

[ "$(id -u)" -eq 0 ] || {
  echo "regress-socks-udp: needs root (netns + tc)" >&2
  exit 2
}
BIN=${GA_BIN:-./build/ga}
[ -x "$BIN" ] || {
  echo "regress-socks-udp: $BIN missing" >&2
  exit 2
}

DELAY=${GA_S_DELAY:-70}
PORT=${GA_S_SRV:-4042}
TGT=${GA_S_TGT:-4043}
SOCKS_PORT=${GA_S_SOCKS:-15612}
LAB=./scripts/netns-lab.sh
PSK=$(openssl rand -hex 32)
LO=$(mktemp)
fail=0

ok() { printf '  %-56s ok\n' "$1"; }
bad() {
  printf '  %-56s FAIL (%s)\n' "$1" "${2:-}"
  fail=1
}

cleanup() {
  # shellcheck disable=SC2086
  kill ${CPID:-} ${SPID:-} ${EPID:-} 2>/dev/null
  wait 2>/dev/null
  "$LAB" down >/dev/null 2>&1
  rm -f "$LO"
}
trap cleanup EXIT

"$LAB" up >/dev/null 2>&1 || {
  echo "regress-socks-udp: lab up failed" >&2
  exit 1
}
ip netns exec ga-srv tc qdisc add dev gsrv0 root netem delay "${DELAY}ms"
ip netns exec ga-cli tc qdisc add dev gcli0 root netem delay "${DELAY}ms"
"$LAB" rstdrop both >/dev/null 2>&1

# 目标 echo 放在服务端 ns 里, 且监听它自己的 10.99.0.1: 中继到目标是本机投递,
# 不经过 netem, 所以往返只算链路那两段, 期望值就是 2*DELAY.
ip netns exec ga-srv python3 - "$TGT" <<'PY' &
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('10.99.0.1', int(sys.argv[1])))
while True:
    d, a = s.recvfrom(65535)
    s.sendto(d, a)
PY
EPID=$!

ip netns exec ga-srv "$BIN" tunnel-server --listen "$PORT" --bind 10.99.0.1 \
  --cable faketcp --psk-hex "$PSK" --relay --relay-bind 10.99.0.1 \
  --stats-ms 500 --log-ms 500 >/dev/null 2>&1 &
SPID=$!
sleep 1
ip netns exec ga-cli "$BIN" tunnel-client --peer "10.99.0.1:$PORT" \
  --cable faketcp --psk-hex "$PSK" --socks5 "10.99.0.2:$SOCKS_PORT" \
  --stats-ms 500 --log-ms 500 >"$LO" 2>&1 &
CPID=$!

RELAY=""
for _ in $(seq 1 40); do
  RELAY=$(grep -oE "udp relay [0-9.]+:[0-9]+" "$LO" | head -1 | cut -d: -f2)
  grep -q "handshake complete" "$LO" && [ -n "$RELAY" ] && break
  sleep 0.25
done
[ -n "$RELAY" ] || {
  bad "客户端建链并拿到 relay 端口" "$(tail -3 "$LO" | tr '\n' ' ')"
  exit 1
}
ok "客户端建链并拿到 relay 端口"
[ "$RELAY" = "$SOCKS_PORT" ] &&
  ok "udp relay 固定在 SOCKS5 同端口 ($SOCKS_PORT)" ||
  bad "udp relay 固定在 SOCKS5 同端口" "relay=$RELAY socks=$SOCKS_PORT"
sleep 1.5

OUT=$(
  ip netns exec ga-cli python3 - "$RELAY" "$TGT" <<'PY'
import socket, struct, sys, time, statistics
relay, tgt = int(sys.argv[1]), int(sys.argv[2])
dst = b'\x01' + socket.inet_aton('10.99.0.1') + struct.pack('!H', tgt)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(2.0)
rtts, lost = [], 0
for i in range(20):
    payload = struct.pack('!I', i) + b'z' * 60
    t0 = time.perf_counter()
    s.sendto(b'\x00\x00\x00' + dst + payload, ('10.99.0.2', relay))
    try:
        while True:
            d, _ = s.recvfrom(65535)
            if d[3] == 1 and d[10:] == payload:
                break
        rtts.append((time.perf_counter() - t0) * 1000)
    except socket.timeout:
        lost += 1
    time.sleep(0.1)
print(lost, min(rtts) if rtts else 0, statistics.mean(rtts) if rtts else 0,
      max(rtts) if rtts else 0)
PY
)
read -r LOST MIN AVG MAX <<<"$OUT"
AVG=$(awk -v v="$AVG" 'BEGIN{printf "%.1f", v}')
MIN=$(awk -v v="$MIN" 'BEGIN{printf "%.1f", v}')
MAX=$(awk -v v="$MAX" 'BEGIN{printf "%.1f", v}')

REAL=$((DELAY * 2))
LOW=$((REAL - 15))
HIGH=$((REAL + 80))
in_band() { awk -v v="$1" -v lo="$LOW" -v hi="$HIGH" 'BEGIN{exit !(v>=lo && v<=hi)}'; }

[ "$LOST" = 0 ] &&
  ok "20 个 datagram 全部回显" ||
  bad "20 个 datagram 全部回显" "lost=$LOST"
in_band "$AVG" &&
  ok "业务往返均值 ${AVG}ms 落在 ${LOW}~${HIGH}ms (真实 ${REAL}ms)" ||
  bad "业务往返均值 ${AVG}ms 落在 ${LOW}~${HIGH}ms (真实 ${REAL}ms)"
# 最小一次卡下界: 再快也不可能快过物理往返, 更小就是测量用错了时间戳.
awk -v v="$MIN" -v lo="$((LOW - 10))" 'BEGIN{exit !(v>=lo)}' &&
  ok "最快一次 ${MIN}ms 不低于 $((LOW - 10)) ms" ||
  bad "最快一次 ${MIN}ms 不低于 $((LOW - 10)) ms"
# 最坏一次只卡一个宽松上界: 单次抖动不算回归, 但明显排队 (比如中继里攒了一整块)
# 必须暴露出来.
awk -v v="$MAX" -v hi="$((HIGH + 120))" 'BEGIN{exit !(v<=hi)}' &&
  ok "最坏一次 ${MAX}ms 不超过 $((HIGH + 120)) ms" ||
  bad "最坏一次 ${MAX}ms 不超过 $((HIGH + 120)) ms"

PANEL=$(grep -oE 'rtt [0-9.]+ms' "$LO" | tail -1 | awk '{print $2}' | tr -d 'ms')
[ -n "$PANEL" ] && in_band "$PANEL" &&
  ok "面板 rtt ${PANEL}ms 落在同一区间" ||
  bad "面板 rtt ${PANEL:-<none>}ms 落在同一区间"
# 面板与业务路径走的是两套帧, 但都过一次往返, 差太多就说明其中一边在骗人.
if [ -n "$PANEL" ]; then
  awk -v a="$AVG" -v p="$PANEL" 'BEGIN{exit !((a-p<40 && p-a<40))}' &&
    ok "面板与业务往返相差 <40ms" ||
    bad "面板与业务往返相差 <40ms" "panel=$PANEL app=$AVG"
fi

if [ "$fail" -ne 0 ]; then
  echo "regress-socks-udp: FAIL" >&2
  tail -10 "$LO" >&2
  exit 1
fi
echo "regress-socks-udp: PASS"
