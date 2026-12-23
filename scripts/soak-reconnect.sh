#!/bin/bash
#
# soak: 业务闲时断连 + 按需重连的循环与空载成本.
#
# 单次行为由 regress-reconnect.sh 盯; 这里盯单次看不出来的三件事:
# 1. 每轮断开都销毁 cable / SessionSet / Handshake, 再重建 fakeTCP. 循环
#    几十次后 fd 数与 RSS 不应该增长 — 涨了就是泄漏, 只是单次跑不出来.
# 2. 等待状态用 poll(-1) 阻塞, 空载 10 秒的 CPU 增量应该接近 0. 旧实现每秒
#    醒 4 次, 这里用 jiffies 把它钉住.
# 3. 空闲后一次灌 50 发, 全部排在 socket 接收缓冲里等握手完成. 必须 50 发
#    全回: 这是"按需重连不丢第一个包"的批量版本.
#
# 需要 root (netns + raw socket). 用法:
#   sudo scripts/soak-reconnect.sh [build/ga]
# 可覆盖: GA_SOAK_CYCLES=30 GA_SOAK_BIDLE_MS=1000

set -u

BIN=${1:-build/ga}
if [ ! -x "$BIN" ]; then
  echo "no binary: $BIN (先 cmake --build build)" >&2
  exit 2
fi
BIN=$(readlink -f "$BIN")
ROOT=$(readlink -f "$(dirname "$0")/..")
LAB="$ROOT/scripts/netns-lab.sh"

PORT=${GA_SOAK_PORT:-4047}
FWD_PORT=${GA_SOAK_FWD:-27020}
ECHO_PORT=${GA_SOAK_ECHO:-9099}
CYCLES=${GA_SOAK_CYCLES:-30}
BIDLE_MS=${GA_SOAK_BIDLE_MS:-1000}
BURST=${GA_SOAK_BURST:-50}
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

RUNDIR=$(mktemp -d /tmp/ga-soak-reconnect.XXXXXX)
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
  --port "$ECHO_PORT" --seconds 180 >"$RUNDIR/echo.log" 2>&1 &
ECHO_PID=$!
ip netns exec "$NS_SRV" "$BIN" tunnel-server --listen "$PORT" --bind 0.0.0.0 \
  --relay --relay-bind 127.0.0.1 --psk-file "$RUNDIR/psk" \
  --cable faketcp --business-idle-ms "$BIDLE_MS" --idle-ms 20000 \
  --stats-ms 1000 --log-ms 1000 >"$RUNDIR/server.log" 2>&1 &
SRV=$!
sleep 0.5

ip netns exec "$NS_CLI" "$BIN" tunnel-client --peer "$IP_SRV:$PORT" \
  --cable faketcp --udp-forward "127.0.0.1:$FWD_PORT=$IP_SRV:$ECHO_PORT" \
  --psk-file "$RUNDIR/psk" --business-idle-ms "$BIDLE_MS" --idle-ms 20000 \
  --timeout-ms 5000 --stats-ms 1000 --log-ms 1000 >"$RUNDIR/client.log" 2>&1 &
CLI=$!

for _ in $(seq 1 100); do
  grep -q "handshake complete" "$RUNDIR/client.log" 2>/dev/null && break
  sleep 0.1
done
if ! grep -q "handshake complete" "$RUNDIR/client.log"; then
  echo "FAIL: 客户端没有完成握手" >&2
  tail -8 "$RUNDIR/client.log" >&2
  exit 1
fi

fail=0
ok() { printf '  %-56s ok\n' "$1"; }
bad() {
  printf '  %-56s FAIL (%s)\n' "$1" "${2:-}"
  fail=1
}
cpu_jiffies() { awk '{print $14 + $15}' "/proc/$1/stat" 2>/dev/null; }
fd_count() { ls "/proc/$1/fd" 2>/dev/null | wc -l; }
rss_kb() {
  local pages page_kb
  pages=$(awk '{print $2}' "/proc/$1/statm" 2>/dev/null)
  page_kb=$(($(getconf PAGESIZE) / 1024))
  echo $((pages * page_kb))
}

# 一发一收. 返回 1/0.
ping_once() {
  ip netns exec "$NS_CLI" python3 - "$FWD_PORT" "$1" <<'PY'
import socket
import sys

port, tag = int(sys.argv[1]), sys.argv[2].encode()
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(6.0)
s.sendto(tag, ("127.0.0.1", port))
print(1 if s.recvfrom(2048)[0] == tag else 0)
PY
}

sleep 0.3
FD_BASE=$(fd_count "$CLI")
RSS_BASE=$(rss_kb "$CLI")
# 比 business-idle 多留 0.6s: 断连检查在 250ms 粒度的主循环里发生.
IDLE_SLEEP=$(awk "BEGIN{printf \"%.1f\", $BIDLE_MS / 1000 + 0.6}")

cycle_fail=0
for i in $(seq 1 "$CYCLES"); do
  if [ "$(ping_once "cycle-$i")" != "1" ]; then
    cycle_fail=$((cycle_fail + 1))
  fi
  # 闲过 business-idle: 让客户端断开并进入等待状态, 下一轮才会真的重建.
  sleep "$IDLE_SLEEP"
done
if [ "$cycle_fail" -eq 0 ]; then
  ok "$CYCLES 轮闲时↔建链全部收发成功"
else
  bad "$CYCLES 轮闲时↔建链全部收发成功" "$cycle_fail 轮失败"
fi

WAITS=$(grep -c "waiting for local traffic" "$RUNDIR/client.log")
if [ "${WAITS:-0}" -ge "$CYCLES" ]; then
  ok "每轮都真的断开了并进入等待 ($WAITS 次)"
else
  bad "每轮都真的断开了并进入等待" "waits=$WAITS"
fi

FD_END=$(fd_count "$CLI")
RSS_END=$(rss_kb "$CLI")
if [ $((FD_END - FD_BASE)) -le 2 ] && [ $((FD_BASE - FD_END)) -le 2 ]; then
  ok "fd 数没有增长 ($FD_BASE -> $FD_END)"
else
  bad "fd 数没有增长" "$FD_BASE -> $FD_END"
fi
# glibc 不归还 arena, 阈值放 16MB; 泄漏会是每轮几十 KB 的稳定增长.
if [ $((RSS_END - RSS_BASE)) -le 16384 ]; then
  ok "RSS 没有明显增长 (${RSS_BASE}KB -> ${RSS_END}KB)"
else
  bad "RSS 没有明显增长" "${RSS_BASE}KB -> ${RSS_END}KB"
fi

# 此时应停在等待状态. 10 秒空载的 CPU 增量接近 0 才算真的阻塞住了.
CPU0=$(cpu_jiffies "$CLI")
sleep 10
CPU1=$(cpu_jiffies "$CLI")
CPU_DELTA=$((CPU1 - CPU0))
if [ "$CPU_DELTA" -le 5 ]; then
  ok "空载 10s 的 CPU 增量 $CPU_DELTA jiffies"
else
  bad "空载 10s 的 CPU 增量" "$CPU_DELTA jiffies"
fi

# 等待状态下一次灌 burst: 全排在内核缓冲, 握手完成后应全部送出.
GOT=$(
  ip netns exec "$NS_CLI" python3 - "$FWD_PORT" "$BURST" <<'PY'
import socket
import sys

port, burst = int(sys.argv[1]), int(sys.argv[2])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(8.0)
for i in range(burst):
    s.sendto(b"burst-%d" % i, ("127.0.0.1", port))
seen = set()
try:
    while len(seen) < burst:
        seen.add(s.recvfrom(2048)[0])
except socket.timeout:
    pass
print(len(seen))
PY
)
if [ "${GOT:-0}" -eq "$BURST" ]; then
  ok "空闲后 $BURST 发 burst 全回"
else
  bad "空闲后 $BURST 发 burst 全回" "got=$GOT"
fi

kill -0 "$CLI" 2>/dev/null && ok "客户端进程没退出" ||
  bad "客户端进程没退出"

echo "--- client (tail) ---"
tail -4 "$RUNDIR/client.log"
echo "--- server (tail) ---"
tail -4 "$RUNDIR/server.log"

if [ "$fail" -eq 0 ]; then
  echo "soak-reconnect: PASS"
  exit 0
fi
echo "soak-reconnect: FAIL" >&2
exit 1
