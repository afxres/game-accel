#!/bin/bash
#
# 压测: N 个客户端同时"活动几发 → 静默 → 按需重连"的风暴.
#
# soak-reconnect.sh 盯的是单客户端反复 30 轮后的 fd/RSS/CPU; 这里补的是它测不到
# 的那一半: 多个客户端**同时**在服务端 8 个 worker 上抢 SYN, 而每个客户端都会
# 在同一个四元组上反复重建. 这条路径上最近改过两处 (被动端认领 SYN 后立即回
# SYN|ACK; 客户端 FINISH 发出后立刻开始转发), 单客户端回归证明不了并发下不互踩.
#
# 判定:
# - 每个客户端每一发的回包都到 (首包触发重连, 其余排队);
# - 服务端进程不重启, 无致命/环境错误, 无跨客户端的 slot 抢占;
# - 30 秒风暴后服务端 fd 不增长.
#
# 需要 root (netns + raw socket). 用法:
#   sudo scripts/stress-reconnect.sh [build/ga]
# 可覆盖: GA_STRESS_CLIENTS=6 GA_STRESS_CYCLES=10

set -u

BIN=${1:-build/ga}
if [ ! -x "$BIN" ]; then
  echo "no binary: $BIN (先 cmake --build build)" >&2
  exit 2
fi
BIN=$(readlink -f "$BIN")
ROOT=$(readlink -f "$(dirname "$0")/..")
LAB="$ROOT/scripts/netns-lab.sh"

PORT=${GA_STRESS_PORT:-4048}
ECHO_PORT=${GA_STRESS_ECHO:-9097}
N=${GA_STRESS_CLIENTS:-6}
CYCLES=${GA_STRESS_CYCLES:-10}
BIDLE=1200
IP_SRV=${IP_SRV:-10.99.0.1}
IP_CLI=${IP_CLI:-10.99.0.2}
NS_SRV=${GA_NS_SRV:-ga-srv}
NS_CLI=${GA_NS_CLI:-ga-cli}

if [ "$(id -u)" -ne 0 ]; then
  echo "需要 root(netns + raw socket): sudo $0 $BIN" >&2
  exit 2
fi
command -v python3 >/dev/null || {
  echo "需要 python3" >&2
  exit 2
}
[ -x "$LAB" ] || {
  echo "missing $LAB" >&2
  exit 2
}

RUNDIR=$(mktemp -d /tmp/ga-stress-reconnect.XXXXXX)
PIDS=()
cleanup() {
  for pid in "${PIDS[@]}"; do
    kill "$pid" 2>/dev/null && wait "$pid" 2>/dev/null
  done
  "$LAB" down >/dev/null 2>&1 || true
  rm -rf "$RUNDIR"
}
trap cleanup EXIT

LOCAL_PORTS=""
for i in $(seq 0 $((N - 1))); do
  LOCAL_PORTS="$LOCAL_PORTS $((5140 + i))"
done

"$LAB" up >/dev/null || exit 2
GA_PORT="$PORT" GA_EXTRA_PORTS="$LOCAL_PORTS" "$LAB" rstdrop both >/dev/null
"$BIN" keygen --out "$RUNDIR/psk" >/dev/null || exit 2

ip netns exec "$NS_SRV" "$BIN" socks-probe echo --bind "$IP_SRV" \
  --port "$ECHO_PORT" --seconds 90 >"$RUNDIR/echo.log" 2>&1 &
PIDS+=($!)
ip netns exec "$NS_SRV" "$BIN" tunnel-server --listen "$PORT" --bind 0.0.0.0 \
  --relay --relay-bind 127.0.0.1 --psk-file "$RUNDIR/psk" --workers 8 \
  --cable faketcp --business-idle-ms "$BIDLE" --idle-ms 20000 \
  --stats-ms 60000 --log-ms 60000 >"$RUNDIR/server.log" 2>&1 &
SRV_PID=$!
PIDS+=("$SRV_PID")
sleep 0.5
SRV_FD_BEFORE=$(ls "/proc/$SRV_PID/fd" | wc -l)

for i in $(seq 0 $((N - 1))); do
  ip netns exec "$NS_CLI" "$BIN" tunnel-client --peer "$IP_SRV:$PORT" \
    --local-port "$((5140 + i))" --cable faketcp \
    --udp-forward "127.0.0.1:$((27500 + i))=$IP_SRV:$ECHO_PORT" \
    --psk-file "$RUNDIR/psk" --business-idle-ms "$BIDLE" --idle-ms 20000 \
    --timeout-ms 5000 --stats-ms 60000 --log-ms 60000 >"$RUNDIR/client$i.log" 2>&1 &
  PIDS+=($!)
done

for i in $(seq 0 $((N - 1))); do
  for _ in $(seq 1 100); do
    grep -q "handshake complete" "$RUNDIR/client$i.log" 2>/dev/null && break
    sleep 0.1
  done
done
sleep 3

for i in $(seq 0 $((N - 1))); do
  ip netns exec "$NS_CLI" python3 - "$((27500 + i))" "$CYCLES" "$i" \
    >"$RUNDIR/driver$i.out" 2>&1 <<'PY' &
import socket
import sys
import time

port, cycles, idx = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
sent = got = 0
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(6.0)
for c in range(cycles):
    for k in range(3):
        sent += 1
        payload = ("c%d-%d-%d" % (idx, c, k)).encode()
        s.sendto(payload, ("127.0.0.1", port))
        try:
            if s.recvfrom(2048)[0] == payload:
                got += 1
        except socket.timeout:
            pass
        time.sleep(0.15)
    time.sleep(2.5)
print("%d %d" % (sent, got))
PY
  PIDS+=($!)
done

fail=0
ok() { printf '  %-52s ok\n' "$1"; }
bad() {
  printf '  %-52s FAIL (%s)\n' "$1" "${2:-}"
  fail=1
}

TOTAL_SENT=0
TOTAL_GOT=0
for i in $(seq 0 $((N - 1))); do
  for _ in $(seq 1 120); do
    [ -s "$RUNDIR/driver$i.out" ] && break
    sleep 0.5
  done
  read -r s g <"$RUNDIR/driver$i.out" || {
    s=0
    g=0
  }
  TOTAL_SENT=$((TOTAL_SENT + s))
  TOTAL_GOT=$((TOTAL_GOT + g))
done

[ "$TOTAL_GOT" -eq "$TOTAL_SENT" ] &&
  ok "并发风暴回包全到 ($TOTAL_GOT/$TOTAL_SENT)" ||
  bad "并发风暴回包全到" "$TOTAL_GOT/$TOTAL_SENT"

kill -0 "$SRV_PID" 2>/dev/null && ok "服务端进程没退出" ||
  bad "服务端进程没退出"
if grep -qE "fatal|environment" "$RUNDIR/server.log"; then
  bad "服务端无致命/环境错误" "$(grep -m1 -E 'fatal|environment' "$RUNDIR/server.log")"
else
  ok "服务端无致命/环境错误"
fi
grep -q "preempted" "$RUNDIR/server.log" &&
  bad "无跨客户端 slot 抢占" ||
  ok "无跨客户端 slot 抢占"

SESSIONS=$(grep -c "session up" "$RUNDIR/server.log")
[ "$SESSIONS" -ge $((N * CYCLES / 2)) ] &&
  ok "服务端会话数随重连增长 ($SESSIONS)" ||
  bad "服务端会话数随重连增长" "$SESSIONS"

SRV_FD_AFTER=$(ls "/proc/$SRV_PID/fd" 2>/dev/null | wc -l)
[ "$SRV_FD_AFTER" -le $((SRV_FD_BEFORE + 8)) ] &&
  ok "风暴后服务端 fd 不增长 ($SRV_FD_BEFORE -> $SRV_FD_AFTER)" ||
  bad "风暴后服务端 fd 不增长" "$SRV_FD_BEFORE -> $SRV_FD_AFTER"

if [ "$fail" -eq 0 ]; then
  echo "stress-reconnect: PASS"
  exit 0
fi
echo "--- server (tail) ---"
tail -6 "$RUNDIR/server.log"
echo "stress-reconnect: FAIL" >&2
exit 1
