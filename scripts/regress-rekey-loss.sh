#!/bin/bash
#
# 回归: 高丢包下的无缝 rekey (需要 root + netns + tc).
#
# 和 regress-rekey.sh 的区别只有一个, 但它是决定性的:
# regress-rekey.sh 的 --sim-loss 是**片级**丢包模拟器, 握手帧与数据帧走的是
# 两条不同的路径, 所以它证明不了"握手本身丢包时还能不能换代". 这里用
# tc netem 在 veth 的出口上无条件丢 20%, 于是 INIT / RESP / FINISH / PING 与
# 业务片一起被丢. 这才是"高丢包率场景"的真实形状.
#
# 断言:
#   · 业务包 ≥90% 回程 (20% 丢包; 副本数从 0 起步, 前 1~2 秒还没有副本;
#     120 包时这段固定损失占比大, 统计上会偶发跌破 90%, 因此用 240 包把
#     启动期摊薄; 不开 FEC 时只剩 (1-20%)² ≈ 64%)
#   · 至少 3 次 rekey 成功提升, 且 fallback = 0 (重传窗口 3s 足够)
#   · 两端都不报密钥确认失败 (换代期间旧代仍在收, 不该出现 auth 失败)
#   · 两端进程都活着
#
# 用法: sudo scripts/regress-rekey-loss.sh [build/ga]
# 无 tc 时明确跳过 (exit 0), 因为 fakeTCP 的 netns 实验台依赖它.

set -u

BIN=${1:-build/ga}
if [ ! -x "$BIN" ]; then
  echo "no binary: $BIN (先 cmake --build build)" >&2
  exit 2
fi
BIN=$(readlink -f "$BIN")
ROOT=$(readlink -f "$(dirname "$0")/..")
LAB="$ROOT/scripts/netns-lab.sh"

PORT=${GA_RKL_PORT:-4044}
ECHO_PORT=${GA_RKL_ECHO:-9098}
FWD_PORT=${GA_RKL_FWD:-27017}
LOSS=${GA_RKL_LOSS:-20}
REKEY_MS=${GA_RKL_MS:-2000}
PACKETS=${GA_RKL_PACKETS:-240}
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

RUNDIR=$(mktemp -d /tmp/ga-regress-rekey-loss.XXXXXX)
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
  --port "$ECHO_PORT" --seconds 120 >"$RUNDIR/echo.log" 2>&1 &
ECHO_PID=$!
ip netns exec "$NS_SRV" "$BIN" tunnel-server --listen "$PORT" --bind 0.0.0.0 \
  --relay --relay-bind4 127.0.0.1 --psk-file "$RUNDIR/psk" \
  --rekey-ms "$REKEY_MS" --stats-ms 500 --log-ms 500 --idle-ms 20000 \
  >"$RUNDIR/server.log" 2>&1 &
SRV=$!
sleep 0.5

ip netns exec "$NS_CLI" "$BIN" tunnel-client --peer "$IP_SRV:$PORT" \
  --fec --psk-file "$RUNDIR/psk" --timeout-ms 15000 --idle-ms 20000 \
  --rekey-ms "$REKEY_MS" --stats-ms 500 --log-ms 500 \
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

# tc 在初始握手**之后**才装. 理由: fakeTCP 的 SYN/SYN-ACK 重传间隔是秒级,
# 把 20% 丢包提前压上去, 这条测试就变成"赌三次握手几次能成", 而不是在测
# rekey. 初始连接建好之后再加丢包, 后面的 rekey 握手 (INIT/RESP/FINISH/PING)
# 与业务片就全部在 20% 丢包下运行 — 那正是这条用例要覆盖的部分.
ip netns exec "$NS_SRV" tc qdisc add dev gsrv0 root netem loss "${LOSS}%"
ip netns exec "$NS_CLI" tc qdisc add dev gcli0 root netem loss "${LOSS}%"

# 240 个包给足时间让 FEC 控制环收敛, 并产生十几次 rekey.
read -r SENT ECHOED < <(
  ip netns exec "$NS_CLI" python3 - \
    "$FWD_PORT" "$PACKETS" <<'PY'
import socket
import sys
import time

port, n = int(sys.argv[1]), int(sys.argv[2])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(0.2)
echoed = set()
for i in range(n):
    s.sendto(b"%04d" % i + b"k" * 180, ("127.0.0.1", port))
    end = time.time() + 0.08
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

# 收尾: 等面板刷新, 让最后几次 rekey 落盘.
sleep 4

FAIL=0
note_fail() {
  echo "FAIL[$1]: $2"
  FAIL=1
}

PANEL=$(grep -E '^\[forward\]' "$RUNDIR/client.log" | tail -1)
RK=$(grep -oE '\[rekey\] started [0-9]+  promoted [0-9]+  fallback [0-9]+' \
  "$RUNDIR/client.log" | tail -1)
STARTED=$(awk '{print $3}' <<<"$RK")
PROMOTED=$(awk '{print $5}' <<<"$RK")
FALLBACK=$(awk '{print $7}' <<<"$RK")
UP=$(sed -n 's/.*up \([0-9]*\).*/\1/p' <<<"$PANEL")
DOWN=$(sed -n 's/.*down \([0-9]*\).*/\1/p' <<<"$PANEL")
SRK=$(grep -oE '\[rekey\] init [0-9]+  promoted [0-9]+  failed [0-9]+' \
  "$RUNDIR/server.log" | tail -1)

echo "  loss:     ${LOSS}% 双向"
echo "  sender:   sent=$SENT echoed=$ECHOED"
echo "  panel:    ${PANEL:-<none>}"
echo "  client:   ${RK:-<none>}"
echo "  server:   ${SRK:-<none>}"

NEED=$((SENT * 90 / 100))
if [ "${ECHOED:-0}" -ge "$NEED" ]; then
  echo "  business: $ECHOED >= $NEED  ok"
else
  note_fail business "回程 $ECHOED < $NEED (丢包超出 FEC 的补偿能力?)"
fi

[ "${UP:-0}" = "$SENT" ] || note_fail business "面板 up=$UP != sent=$SENT"
[ "${DOWN:-0}" -ge "$NEED" ] 2>/dev/null ||
  note_fail business "面板 down=${DOWN:-?} < $NEED"

if [ "${STARTED:-0}" -ge 3 ] 2>/dev/null; then
  echo "  rekey:    started=$STARTED ok"
else
  note_fail rekey "started=${STARTED:-?} < 3"
fi
if [ "${PROMOTED:-0}" -ge 3 ] 2>/dev/null; then
  echo "  rekey:    promoted=$PROMOTED ok"
else
  note_fail rekey "promoted=${PROMOTED:-?} < 3 (提升在丢包下不收敛)"
fi
[ "${FALLBACK:-1}" = 0 ] && echo "  rekey:    fallback=0 ok" ||
  note_fail rekey "fallback=${FALLBACK:-?} (3s 重传窗口内没有完成)"

if grep -qiE "key confirmation|rekey rejected|auth fail" \
  "$RUNDIR/client.log" "$RUNDIR/server.log"; then
  note_fail crypto "日志里有密钥确认/认证失败"
  grep -iE "key confirmation|rekey rejected|auth fail" \
    "$RUNDIR/client.log" "$RUNDIR/server.log" | tail -5 >&2
else
  echo "  crypto:   no auth failures ok"
fi

if ! kill -0 "$CLI" 2>/dev/null || ! kill -0 "$SRV" 2>/dev/null; then
  note_fail alive "有进程退出"
else
  echo "  alive:    both ends survived 20% loss + rekey ok"
fi

if [ "$FAIL" -eq 0 ]; then
  echo "PASS: ${LOSS}% 双向丢包下, ${PROMOTED} 次 rekey 全部无缝, 业务包 ${ECHOED}/${SENT}"
fi
exit "$FAIL"
