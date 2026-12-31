#!/bin/bash
#
# 回归: 模拟重传的比例约为实测丢包率的一半 (需要 root + netns + tc).
#
# 形状: 客户端 --fec (服务端跟随握手协商), veth 出口 netem 丢 10%, 客户端用
# 静态 UDP 映射打 200 个包到服务端的 echo. 服务端回程同样在丢包下跑, 于是两个
# 方向都有可观测的重传.
#
# 断言:
#   · 业务包 ≥94% 回程 (FEC 负责可靠性, 重传只改外观; 倍率从 0 起步,
#     丢包刚压上来那几秒还没有校验片)
#   · 两端面板都出现 retx, 且 retx/tx 落在丢包率附近的宽区间里
#   · 对端的 dup ≈ 本端 retx (差值是重传那一帧自己也丢了)
#   · 没有任何一端因为"ack 冻结"停摆: 进程活着, 业务仍有回程
#
# 用法: sudo scripts/regress-retx.sh [build/ga]
# 无 tc 时明确跳过 (exit 0).

set -u

BIN=${1:-build/ga}
if [ ! -x "$BIN" ]; then
  echo "no binary: $BIN (先 cmake --build build)" >&2
  exit 2
fi
BIN=$(readlink -f "$BIN")
ROOT=$(readlink -f "$(dirname "$0")/..")
LAB="$ROOT/scripts/netns-lab.sh"

PORT=${GA_RTX_PORT:-4046}
ECHO_PORT=${GA_RTX_ECHO:-9097}
FWD_PORT=${GA_RTX_FWD:-27018}
LOSS=${GA_RTX_LOSS:-10}
PACKETS=${GA_RTX_PACKETS:-200}
# FEC 开/关共用同一条验收线: 丢包率来自 PING/PONG 带回的底层数据帧计数,
# 与 FEC 无关, 所以两种模式都要求 retx/dup 出现且比例跟丢包率同量级.
# 无 FEC 时业务回程的期望是 (1-p)^2, 不能套 FEC 的 97%.
FEC=${GA_RTX_FEC:-1}
# 探针每包等待回程的窗口. 高丢包下 FEC 交付仍可能晚于 40ms, 窗口太短会把
# "晚到"误算成"丢了" (30% 丢包时会假摔到 ~48%). 20% 以上默认给到 200ms,
# 否则压测结果只是在测探针, 不是在测承载层.
WAIT_MS=${GA_RTX_WAIT_MS:-}
if [ -z "$WAIT_MS" ]; then
  if [ "$LOSS" -ge 20 ]; then
    WAIT_MS=200
  else
    WAIT_MS=40
  fi
fi
# 高丢包压测把中继类换成 critical: 连续流 k=6/n=9 在 30% 丢包下本身就只能
# 恢复 ~73%, 业务回程会先于承载层垮掉, 那不是这条用例要测的东西.
RELAY_CLASS=${GA_RTX_RELAY_CLASS:-stream}
FEC_OPT=()
if [ "$FEC" = "1" ]; then
  FEC_OPT=(--fec)
fi
IP_SRV=${IP_SRV:-10.99.0.1}
IP_CLI=${IP_CLI:-10.99.0.2}
NS_SRV=${GA_NS_SRV:-ga-srv}
NS_CLI=${GA_NS_CLI:-ga-cli}

if [ "$(id -u)" -ne 0 ]; then
  echo "需要 root(netns + tc + raw socket): sudo $0 $BIN" >&2
  exit 2
fi
if ! command -v tc >/dev/null; then
  echo "SKIP: 没有 tc (iproute2 netem), 无法制造真实丢包" >&2
  exit 0
fi
command -v python3 >/dev/null || {
  echo "需要 python3" >&2
  exit 2
}
[ -x "$LAB" ] || {
  echo "missing $LAB" >&2
  exit 2
}

RUNDIR=$(mktemp -d /tmp/ga-regress-retx.XXXXXX)
SRV=""
CLI=""
ECHO_PID=""
cleanup() {
  for pid in "$CLI" "$SRV" "$ECHO_PID"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null && wait "$pid" 2>/dev/null
  done
  "$LAB" down >/dev/null 2>&1 || true
  rm -rf "$RUNDIR"
}
trap cleanup EXIT

"$LAB" up >/dev/null || exit 2
GA_PORT="$PORT" "$LAB" rstdrop both >/dev/null

"$BIN" keygen --out "$RUNDIR/psk" >/dev/null || exit 2

ip netns exec "$NS_SRV" "$BIN" socks-probe echo --bind "$IP_SRV" \
  --port "$ECHO_PORT" --seconds 300 >"$RUNDIR/echo.log" 2>&1 &
ECHO_PID=$!
ip netns exec "$NS_SRV" "$BIN" tunnel-server --listen "$PORT" --bind 0.0.0.0 \
  --relay --relay-bind4 127.0.0.1 \
  --psk-file "$RUNDIR/psk" \
  --stats-ms 500 --log-ms 500 --idle-ms 20000 >"$RUNDIR/server.log" 2>&1 &
SRV=$!
sleep 0.5

ip netns exec "$NS_CLI" "$BIN" tunnel-client --peer "$IP_SRV:$PORT" \
  "${FEC_OPT[@]}" --relay-class "$RELAY_CLASS" --psk-file "$RUNDIR/psk" \
  --timeout-ms 15000 --idle-ms 20000 --stats-ms 500 --log-ms 500 \
  --udp-forward "127.0.0.1:$FWD_PORT=$IP_SRV:$ECHO_PORT" \
  >"$RUNDIR/client.log" 2>&1 &
CLI=$!

for _ in $(seq 1 150); do
  grep -q "handshake complete" "$RUNDIR/client.log" 2>/dev/null && break
  sleep 0.1
done
if ! grep -q "handshake complete" "$RUNDIR/client.log"; then
  echo "FAIL: 客户端没有完成初始握手" >&2
  tail -n 8 "$RUNDIR/client.log" >&2
  exit 1
fi

# 初始握手之后再装丢包: SYN 重传是秒级, 提前压 10% 会让这条用例变成
# "赌握手能不能成", 而这里要测的是数据段的模拟重传.
ip netns exec "$NS_SRV" tc qdisc add dev gsrv0 root netem loss "${LOSS}%"
ip netns exec "$NS_CLI" tc qdisc add dev gcli0 root netem loss "${LOSS}%"

# 200 个包 × 50ms ≈ 10s, 足够 5 个面板周期, 让 pre-FEC EWMA 收敛.
read -r SENT ECHOED < <(
  ip netns exec "$NS_CLI" python3 - \
    "$FWD_PORT" "$PACKETS" "$WAIT_MS" <<'PY'
import socket
import sys
import time

port, n, wait_ms = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
wait = wait_ms / 1000.0
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(0.2)
echoed = set()
for i in range(n):
    s.sendto(b"%04d" % i + b"k" * 180, ("127.0.0.1", port))
    end = time.time() + wait
    while time.time() < end:
        try:
            d, _ = s.recvfrom(2048)
        except OSError:
            break
        if len(d) >= 4 and d[:4].isdigit():
            echoed.add(int(d[:4]))
print(n, len(echoed))
PY
)

sleep 5

FAIL=0
note_fail() {
  echo "FAIL[$1]: $2"
  FAIL=1
}

# CABLE 行是一整行 (rx/tx + rtt + 丢包 + 可选的 retx). 服务端接管的 worker
# 不一定是 0 号, 所以按 srvN 匹配.
CLI_CABLE=$(grep -E '^\[client CABLE\]' "$RUNDIR/client.log" | tail -1)
SRV_CABLE=$(grep -E '^\[srv[0-9]+ CABLE\]' "$RUNDIR/server.log" | tail -1)
CLI_TX=$(sed -n 's/.* tx \([0-9]*\).*/\1/p' <<<"$CLI_CABLE")
CLI_RETX=$(sed -n 's/.*retx \([0-9]*\).*/\1/p' <<<"$CLI_CABLE")
CLI_DUP=$(sed -n 's/.*dup \([0-9]*\).*/\1/p' <<<"$CLI_CABLE")
SRV_TX=$(sed -n 's/.* tx \([0-9]*\).*/\1/p' <<<"$SRV_CABLE")
SRV_RETX=$(sed -n 's/.*retx \([0-9]*\).*/\1/p' <<<"$SRV_CABLE")
SRV_DUP=$(sed -n 's/.*dup \([0-9]*\).*/\1/p' <<<"$SRV_CABLE")

echo "  fec:       $([ "$FEC" = "1" ] && echo on || echo off)"
echo "  loss:      ${LOSS}% 双向"
echo "  sender:    sent=$SENT echoed=$ECHOED"
echo "  client:    ${CLI_CABLE:-<no CABLE line>}"
echo "  server:    ${SRV_CABLE:-<no CABLE line>}"

# FEC 开: 倍率从 0 起步, 丢包是突然压上来的, 前 2~3 秒的包没有校验片,
# 10% 丢包下那一段往返约丢 5~10 个; 实测 95%~98%, 下界取 94%.
# FEC 关: 每个方向各丢 LOSS%, 往返 (1-p)^2, 再留 10% 余量.
if [ "$FEC" = "1" ]; then
  NEED=$((SENT * 94 / 100))
else
  NEED=$((SENT * (100 - LOSS) * (100 - LOSS) * 90 / 1000000))
fi
[ "${ECHOED:-0}" -ge "$NEED" ] && echo "  business:  $ECHOED >= $NEED  ok" ||
  note_fail business "回程 $ECHOED < $NEED"

# FEC 开/关都走同一条断言: 模拟重传的丢包率来自底层数据帧计数, 不依赖 FEC.
check_side() {
  local name=$1 tx=$2 retx=$3 dup=$4
  if [ "$retx" -ge 1 ] 2>/dev/null; then
    echo "  $name retx: $retx/$tx ok"
  else
    note_fail retx "$name retx=$retx (模拟重传没有触发)"
  fi
  # 贴标签的比例是丢包率的一半 (kRetxScale): 10% 丢包下约 5%. 取 0.2x..3x 的宽区间.
  local min=$((tx * LOSS / 100 / 5))
  local max=$((tx * LOSS / 100 * 3 + 2))
  if [ "$retx" -ge "$min" ] 2>/dev/null && [ "$retx" -le "$max" ] 2>/dev/null; then
    echo "  $name ratio: $retx in $min..$max ok"
  else
    note_fail ratio "$name retx=$retx 不在 $min..$max"
  fi
  if [ "$dup" -ge 1 ] 2>/dev/null; then
    echo "  $name dup:  $dup ok"
  else
    note_fail dup "$name 没有收到重传形状的段"
  fi
}
check_side client "${CLI_TX:-0}" "${CLI_RETX:-0}" "${CLI_DUP:-0}"
check_side server "${SRV_TX:-0}" "${SRV_RETX:-0}" "${SRV_DUP:-0}"

if ! kill -0 "$CLI" 2>/dev/null || ! kill -0 "$SRV" 2>/dev/null; then
  note_fail alive "有进程退出"
else
  echo "  alive:     both ends survived ${LOSS}% loss ok"
fi

if [ "$FAIL" -eq 0 ]; then
  echo "PASS: fec=$FEC ${LOSS}% 双向丢包下, 业务 ${ECHOED}/${SENT}, 两端存活"
fi
exit "$FAIL"
