#!/bin/bash
# 回归: 瓶颈链路下发送整形与 critical 优先 (需要 root + netns + tc).
#
# 形状: netns 双向 5ms 延迟, 客户端出口限速 1 Mbit/s; 一条 bulk 流持续灌满,
# 同时一条 60Hz 的 game 流往返. 整形器把 bulk 限在 stream 令牌桶里并整批丢弃
# 放不下的块, game 走 critical 直发.
#
# 断言:
#   · bulk 灌流期间 game 回程 >= 95%
#   · game RTT p95 <= 100ms (瓶颈处只允许 critical 串行化 + 很小排队, 不是秒级积压)
#   · stream 确实触发过整形侧丢弃 (准入/限速在起作用), 且估算速率没有失控
#   · 两端进程存活, 无认证失败
#
# 用法: sudo scripts/regress-pacing.sh [build/ga]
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

PORT=${GA_PACE_PORT:-4049}
ECHO_PORT=${GA_PACE_ECHO:-9101}
SINK_PORT=${GA_PACE_SINK:-9102}
SOCKS_PORT=${GA_PACE_SOCKS:-21080}
RATE=${GA_PACE_RATE:-1mbit}
LIMIT=${GA_PACE_LIMIT:-30}
IP_SRV=${IP_SRV:-10.99.0.1}
IP_CLI=${IP_CLI:-10.99.0.2}
NS_SRV=${GA_NS_SRV:-ga-srv}
NS_CLI=${GA_NS_CLI:-ga-cli}

if [ "$(id -u)" -ne 0 ]; then
  echo "需要 root(netns + tc + raw socket): sudo $0 $BIN" >&2
  exit 2
fi
if ! command -v tc >/dev/null; then
  echo "SKIP: 没有 tc (iproute2 netem), 无法制造瓶颈链路" >&2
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

RUNDIR=$(mktemp -d /tmp/ga-regress-pacing.XXXXXX)
SRV=""
CLI=""
ECHO_PID=""
SINK_PID=""
cleanup() {
  for pid in "$CLI" "$SRV" "$ECHO_PID" "$SINK_PID"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null && wait "$pid" 2>/dev/null
  done
  "$LAB" down >/dev/null 2>&1 || true
  rm -rf "$RUNDIR"
}
trap cleanup EXIT

"$LAB" up >/dev/null || exit 2
GA_PORT="$PORT" "$LAB" rstdrop both >/dev/null || exit 2
"$BIN" keygen --out "$RUNDIR/psk" >/dev/null || exit 2

ip netns exec "$NS_SRV" "$BIN" socks-probe echo --bind "$IP_SRV" \
  --port "$ECHO_PORT" --seconds 60 >"$RUNDIR/echo.log" 2>&1 &
ECHO_PID=$!
cat >"$RUNDIR/sink.py" <<'PY'
import socket
import sys

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind((sys.argv[1], int(sys.argv[2])))
while True:
    sock.recvfrom(65535)
PY
ip netns exec "$NS_SRV" python3 "$RUNDIR/sink.py" "$IP_SRV" "$SINK_PORT" \
  >"$RUNDIR/sink.log" 2>&1 &
SINK_PID=$!
ip netns exec "$NS_SRV" "$BIN" tunnel-server --listen "$PORT" --bind 0.0.0.0 \
  --relay --relay-bind4 127.0.0.1 --psk-file "$RUNDIR/psk" \
  --stats-ms 500 --log-ms 500 --idle-ms 20000 >"$RUNDIR/server.log" 2>&1 &
SRV=$!
sleep 0.5

ip netns exec "$NS_CLI" "$BIN" tunnel-client --peer "$IP_SRV:$PORT" \
  --fec --relay-class adaptive --psk-file "$RUNDIR/psk" \
  --socks5 "127.0.0.1:$SOCKS_PORT" --timeout-ms 15000 --idle-ms 20000 \
  --stats-ms 500 --log-ms 500 >"$RUNDIR/client.log" 2>&1 &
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
sleep 0.3

ip netns exec "$NS_SRV" tc qdisc add dev gsrv0 root netem delay 5ms
ip netns exec "$NS_CLI" tc qdisc add dev gcli0 root netem delay 5ms rate "$RATE" limit "$LIMIT"

RESULT=$(
  ip netns exec "$NS_CLI" python3 - "$SOCKS_PORT" "$IP_SRV" "$ECHO_PORT" \
    "$SINK_PORT" <<'PY'
import socket
import struct
import sys
import threading
import time

socks_port = int(sys.argv[1])
target_host = sys.argv[2]
echo_port = int(sys.argv[3])
sink_port = int(sys.argv[4])


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise RuntimeError("socks5 control connection closed")
        buf += chunk
    return buf


ctrl = socket.create_connection(("127.0.0.1", socks_port), timeout=5.0)
ctrl.sendall(b"\x05\x01\x00")
if recv_exact(ctrl, 2) != b"\x05\x00":
    raise RuntimeError("socks5 greeting failed")
ctrl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
head = recv_exact(ctrl, 4)
if head[0] != 5 or head[1] != 0 or head[3] != 1:
    raise RuntimeError(f"socks5 associate failed: {head!r}")
bnd_host = socket.inet_ntoa(recv_exact(ctrl, 4))
bnd_port = struct.unpack("!H", recv_exact(ctrl, 2))[0]
if bnd_host == "0.0.0.0":
    bnd_host = "127.0.0.1"

game_hdr = (
    b"\x00\x00\x00\x01" + socket.inet_aton(target_host) + struct.pack("!H", echo_port)
)
bulk_hdr = (
    b"\x00\x00\x00\x01" + socket.inet_aton(target_host) + struct.pack("!H", sink_port)
)
game_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
game_sock.setblocking(False)
game_sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
bulk_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
bulk_pkt = bulk_hdr + b"\x00" * 1200

stop = threading.Event()
state = {"phase": "warm"}
pending = {}
rtts = {"baseline": [], "load": []}
sent = {"baseline": 0, "load": 0}


def game_loop():
    next_t = time.monotonic_ns()
    seq = 0
    while not stop.is_set():
        now = time.monotonic_ns()
        if now >= next_t:
            phase = state["phase"]
            if phase in sent:
                sent[phase] += 1
                payload = struct.pack("!IQ", seq, now) + b"g" * 52
                game_sock.sendto(game_hdr + payload, (bnd_host, bnd_port))
                pending[seq] = phase
                seq += 1
            next_t += 16_666_667
            if now > next_t + 66_000_000:
                next_t = now + 16_666_667
        while True:
            try:
                data, _ = game_sock.recvfrom(65535)
            except BlockingIOError:
                break
            if len(data) < 22:
                continue
            rseq, _t0 = struct.unpack("!IQ", data[10:22])
            phase = pending.pop(rseq, None)
            if phase is not None:
                rtts[phase].append((time.monotonic_ns() - _t0) / 1e6)
        remain = (next_t - time.monotonic_ns()) / 1e9
        if remain > 0:
            time.sleep(min(remain, 0.002))


def bulk_loop(stop_evt):
    # 约 400 pps x 1.2KB ≈ 3.9 Mbit/s: 足够打满 1 Mbit/s 瓶颈, 又不会把
    # 本机回环/SOCKS5 入口 socket 的接收缓冲直接冲爆 (那不是整形器能控制的).
    interval = 1.0 / 400.0
    next_t = time.monotonic()
    while not stop_evt.is_set():
        try:
            bulk_sock.sendto(bulk_pkt, (bnd_host, bnd_port))
        except OSError:
            pass
        next_t += interval
        delay = next_t - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        else:
            next_t = time.monotonic()


gt = threading.Thread(target=game_loop, daemon=True)
gt.start()
time.sleep(0.3)
state["phase"] = "baseline"
time.sleep(3.0)
# 先让 bulk 与整形器进入稳态, 再切到 load 计数; 启动瞬间队列/令牌桶的
# 过渡会把几个 60Hz 包一起丢掉, 那是启动瞬态, 不是稳态优先级的结果.
state["phase"] = "warm"
bs = threading.Event()
bt = threading.Thread(target=bulk_loop, args=(bs,), daemon=True)
bt.start()
time.sleep(1.0)
state["phase"] = "load"
time.sleep(12.0)
bs.set()
bt.join()
time.sleep(0.5)
stop.set()
gt.join()

for phase in ("baseline", "load"):
    vals = sorted(rtts[phase])
    n = sent[phase]
    got = len(vals)
    loss = 100.0 * (n - got) / n if n else 0.0
    p50 = vals[int(0.50 * (got - 1))] if got else 0.0
    p95 = vals[int(0.95 * (got - 1))] if got else 0.0
    print(f"{phase}_sent={n}")
    print(f"{phase}_recv={got}")
    print(f"{phase}_loss={loss:.1f}")
    print(f"{phase}_p50={p50:.1f}")
    print(f"{phase}_p95={p95:.1f}")
ctrl.close()
PY
)

BASE_LOSS=$(awk -F= '/^baseline_loss=/{print $2}' <<<"$RESULT")
LOAD_LOSS=$(awk -F= '/^load_loss=/{print $2}' <<<"$RESULT")
LOAD_P95=$(awk -F= '/^load_p95=/{print $2}' <<<"$RESULT")
echo "  pacing: baseline loss ${BASE_LOSS}%  load loss ${LOAD_LOSS}%  load p95 ${LOAD_P95}ms"

FAIL=0
awk -v v="$BASE_LOSS" 'BEGIN{exit !(v <= 10.0)}' || {
  echo "FAIL: baseline game 丢包过高 (${BASE_LOSS}%)" >&2
  FAIL=1
}
awk -v v="$LOAD_LOSS" 'BEGIN{exit !(v <= 5.0)}' || {
  echo "FAIL: bulk 灌流期间 game 丢包过高 (${LOAD_LOSS}%)" >&2
  FAIL=1
}
awk -v v="$LOAD_P95" 'BEGIN{exit !(v <= 100.0)}' || {
  echo "FAIL: bulk 灌流期间 game p95 过高 (${LOAD_P95}ms)" >&2
  FAIL=1
}
LAST_PACE=$(grep -oE 'pace [0-9.]+[KkMm]bps q [0-9]+ drop [0-9]+/[0-9]+ bko [0-9]+' "$RUNDIR/client.log" | tail -n 1)
DROP_STREAM=$(awk '{for (i = 1; i <= NF; i++) if ($i == "drop") {split($(i + 1), a, "/"); print a[1] + 0}}' <<<"$LAST_PACE")
PACE_MBPS=$(awk '{v=$2+0; if ($2 ~ /Kbps/) v/=1000; printf "%.3f", v}' <<<"$LAST_PACE")
if [ "${DROP_STREAM:-0}" -lt 1 ]; then
  echo "FAIL: 客户端整形器没有丢弃过 stream 批次 (${LAST_PACE:-no pace line})" >&2
  FAIL=1
fi
# stream_share=0.7, 1Mbit 瓶颈下估算速率应稳定在个位数 Mbps 以内;
# 放手不管会按 feedback 一路抬到几十 Mbps.
awk -v v="${PACE_MBPS:-0}" 'BEGIN{exit !(v > 0.2 && v <= 3.0)}' || {
  echo "FAIL: 客户端估算速率异常 (${LAST_PACE:-no pace line})" >&2
  FAIL=1
}
if grep -q "auth_fail [1-9]" "$RUNDIR/client.log" "$RUNDIR/server.log"; then
  echo "FAIL: 出现认证失败" >&2
  FAIL=1
fi
kill -0 "$SRV" 2>/dev/null && kill -0 "$CLI" 2>/dev/null || {
  echo "FAIL: 进程退出" >&2
  FAIL=1
}

if [ "$FAIL" -ne 0 ]; then
  echo "--- client panel tail" >&2
  grep -E '\[client FEC|\[socks5\]' "$RUNDIR/client.log" | tail -n 8 >&2
  exit 1
fi
echo "PASS: 瓶颈链路下 critical game 仍可用, stream 限速与丢弃生效 (drop=${DROP_STREAM}, rate=${PACE_MBPS}Mbps)"
