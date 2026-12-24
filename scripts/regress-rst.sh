#!/bin/bash
# 回归: 伪造 RST 不能打掉已建立连接; 握手期的 RST 仍然致命.
#
# 背景见 docs/DESIGN.md 的"fakeTCP 载体加固"一节与 docs/PITFALLS.md 的
# "环境陷阱"一节: RST 在记录层 AEAD 之外, 不校验 seq, 中间盒 (NAT 超时,
# 防火墙 idle 清理, IDS 误判) 都能伪造. 修复后已建立连接收到 RST 直接丢弃,
# 判活交给 last_rx_ns + idle; 握手期保留致命性, 因为那对应"端口被真 socket
# 占着 / RST 抑制规则没装".
#
# 造景用 netns-lab 的两个 namespace (**会先删掉已有的 lab**):
# A. 握手期: 没有服务端, 客户端 open() 等 SYN-ACK 时伪造 RST →
# 客户端必须退出, 日志里是 "RST during handshake".
# B. 已建立: echo + server + client 建链, 静态转发先验证一次; 再伪造
# 同四元组 RST → 客户端日志出现 "ignoring inbound RST", 进程活着,
# 转发仍然有回程.
#
# 两端都不指定 --local-port: rstdrop 只按 4042 装规则, sport 必须一致.
# 需要 root(netns + raw socket) 和 python3, nft. 用法:
# sudo scripts/regress-rst.sh [build/ga]
set -u

BIN=${1:-build/ga}
if [ ! -x "$BIN" ]; then
  echo "no binary: $BIN (先 cmake --build build)" >&2
  exit 2
fi
BIN=$(readlink -f "$BIN")
ROOT=$(readlink -f "$(dirname "$0")/..")
LAB="$ROOT/scripts/netns-lab.sh"

PORT=${PORT:-4042}
IDLE_MS=${IDLE_MS:-4000}
FWD_PORT=${FWD_PORT:-27015}
FWD_PORT2=${FWD_PORT2:-27016}
PORT2=${PORT2:-4043}
WORKERS=${WORKERS:-2}
ECHO_PORT=${ECHO_PORT:-9099}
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

RUNDIR=$(mktemp -d /tmp/ga-regress-rst.XXXXXX)
SRV=""
CLI=""
CLI2=""
ECHO=""
cleanup() {
  for pid in "$CLI2" "$CLI" "$SRV" "$ECHO"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null && wait "$pid" 2>/dev/null
  done
  "$LAB" down >/dev/null 2>&1 || true
  rm -rf "$RUNDIR"
}
trap cleanup EXIT

# GA_EXTRA_PORTS: 第二个客户端的源端口也要装 RST-drop 规则, 见 netns-lab.sh.
lab() { GA_PORT="$PORT" GA_EXTRA_PORTS="$PORT2" "$LAB" "$@"; }
lab up >/dev/null
lab rstdrop both >/dev/null

"$BIN" keygen --out "$RUNDIR/psk" >/dev/null || exit 2

# 从服务端 ns 发一个指定源/目的端口的 RST. 握手期与已建立期用的是同一个
# 四元组: 10.99.0.1:4042 -> 10.99.0.2:4042.
forge_rst() {
  ip netns exec "$NS_SRV" python3 - "$PORT" "$IP_CLI" "$PORT" <<'PY'
import socket
import struct
import sys
import time

sport, dst, dport = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])
src = "10.99.0.1"


def cksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return (~total) & 0xFFFF


tcp = struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 5 << 4, 0x04, 64240, 0, 0)
pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, 6, len(tcp))
tcp = struct.pack(
    "!HHIIBBHHH", sport, dport, 0, 0, 5 << 4, 0x04, 64240, cksum(pseudo + tcp), 0
)
ip = struct.pack(
    "!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0,
    socket.inet_aton(src), socket.inet_aton(dst),
)
raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
raw.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
for _ in range(5):
    raw.sendto(ip + tcp, (dst, 0))
    time.sleep(0.1)
PY
}

# 从客户端 ns 经静态转发发一个 UDP 包, 要求原样回程.
probe_forward() {
  ip netns exec "$NS_CLI" python3 - "$1" <<'PY'
import socket
import sys

port = int(sys.argv[1])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(1.0)
s.sendto(b"rst-alive", ("127.0.0.1", port))
try:
    data, _ = s.recvfrom(2048)
except OSError:
    sys.exit(1)
sys.exit(0 if data == b"rst-alive" else 1)
PY
}

wait_log() {
  local file=$1 pattern=$2
  for _ in $(seq 1 60); do
    grep -q "$pattern" "$file" 2>/dev/null && return 0
    sleep 0.1
  done
  return 1
}

FAIL=0
note_fail() {
  echo "FAIL[$1]: $2"
  FAIL=1
}

# ── 阶段 A: 握手期的 RST 仍然致命 ──────────────────────────────────────────
ip netns exec "$NS_CLI" "$BIN" tunnel-client --peer "$IP_SRV:$PORT" \
  --psk-file "$RUNDIR/psk" --timeout-ms 10000 \
  >"$RUNDIR/client-a.log" 2>&1 &
CLI=$!
# 等客户端真的开始握手再注入: -O0/覆盖率构建下启动更慢, 固定 0.5 秒可能
# 在 SYN 发出前就把伪造 RST 打进空荡的链路上 (没有 conntrack 状态, 白丢).
wait_log "$RUNDIR/client-a.log" "opening faketcp" || true
sleep 0.1
# 发送方自己的 rstdrop 规则会把伪造的 sport=4042 RST 一起丢掉, 先摘规则.
lab rstdrop off >/dev/null
forge_rst
lab rstdrop both >/dev/null
for _ in $(seq 1 30); do
  kill -0 "$CLI" 2>/dev/null || break
  sleep 0.1
done
if kill -0 "$CLI" 2>/dev/null; then
  note_fail A "客户端仍在运行, 握手期 RST 没有生效"
  kill "$CLI" 2>/dev/null
  wait "$CLI" 2>/dev/null
fi
CLI=""
if ! grep -q "RST during handshake" "$RUNDIR/client-a.log"; then
  note_fail A "日志里没有 'RST during handshake'"
fi

# ── 阶段 B: 已建立连接必须忽略 RST ────────────────────────────────────────
ip netns exec "$NS_SRV" "$BIN" socks-probe echo --bind "$IP_SRV" \
  --port "$ECHO_PORT" --seconds 30 >"$RUNDIR/echo.log" 2>&1 &
ECHO=$!
ip netns exec "$NS_SRV" "$BIN" tunnel-server --listen "$PORT" --bind 0.0.0.0 \
  --workers "$WORKERS" --relay --stats-ms 500 --log-ms 500 --idle-ms "$IDLE_MS" \
  --psk-file "$RUNDIR/psk" >"$RUNDIR/server.log" 2>&1 &
SRV=$!
sleep 0.5
ip netns exec "$NS_CLI" "$BIN" tunnel-client --peer "$IP_SRV:$PORT" \
  --psk-file "$RUNDIR/psk" --idle-ms "$IDLE_MS" \
  --udp-forward "127.0.0.1:$FWD_PORT=$IP_SRV:$ECHO_PORT" \
  >"$RUNDIR/client-b.log" 2>&1 &
CLI=$!

if ! wait_log "$RUNDIR/client-b.log" "handshake complete"; then
  note_fail B "客户端没有完成握手"
fi
ok=0
for _ in $(seq 1 20); do
  probe_forward "$FWD_PORT" && ok=1 && break
  sleep 0.2
done
[ "$ok" -eq 1 ] || note_fail B "握手后转发不通, 后续 RST 断言无意义"

lab rstdrop off >/dev/null
forge_rst
lab rstdrop both >/dev/null
sleep 0.5

if ! grep -q "ignoring inbound RST" "$RUNDIR/client-b.log"; then
  note_fail B "客户端没有记录 'ignoring inbound RST'(伪造 RST 没进 recv?)"
fi
if grep -q "link down" "$RUNDIR/client-b.log"; then
  note_fail B "客户端把 RST 当成链路断开"
fi
if ! kill -0 "$CLI" 2>/dev/null; then
  note_fail B "客户端进程已退出"
fi
ok=0
for _ in $(seq 1 20); do
  probe_forward "$FWD_PORT" && ok=1 && break
  sleep 0.2
done
[ "$ok" -eq 1 ] || note_fail B "伪造 RST 之后转发不再通"

# ── 阶段 C: 两个客户端并发 → 各落一个 worker ───────────────────────────────
#
# fakeTCP 多 worker 的命门是"每个 worker 的 raw socket 都能收到全部报文, 再按
# 四元组在 userspace 过滤". 只有一个客户端时, "过滤"和"分发"都退化成恒等,
# 错了也看不出来; 两个源端口不同的客户端才能证明 claim + 四元组过滤真的把两条
# 会话分给了不同 worker (面板前缀 [srv0]/[srv1] 是唯一能直接观察到的证据).
#
# 这正是 --cable udp 做不到的事 (内核只把 datagram 投给一个 socket, 所以那边
# 强制 1 个 worker, 见 docs/PITFALLS.md 的"UDP 服务端多 worker"一节).
ip netns exec "$NS_CLI" "$BIN" tunnel-client --peer "$IP_SRV:$PORT" \
  --local-port "$PORT2" --psk-file "$RUNDIR/psk" --idle-ms "$IDLE_MS" \
  --udp-forward "127.0.0.1:$FWD_PORT2=$IP_SRV:$ECHO_PORT" \
  >"$RUNDIR/client-c.log" 2>&1 &
CLI2=$!

if ! wait_log "$RUNDIR/client-c.log" "handshake complete"; then
  note_fail C "第二个客户端没有完成握手 (--local-port $PORT2)"
fi
for pair in "$FWD_PORT" "$FWD_PORT2"; do
  ok=0
  for _ in $(seq 1 20); do
    probe_forward "$pair" && ok=1 && break
    sleep 0.2
  done
  [ "$ok" -eq 1 ] || note_fail C "转发端口 $pair 不通"
done

# 两条会话必须由不同 worker 服务. 面板每 500ms 打一次, 给足 3 秒.
served=""
for _ in $(seq 1 12); do
  served=$(grep -oE '^\[srv[0-9]+\]\[relay\]' "$RUNDIR/server.log" |
    grep -oE 'srv[0-9]+' | sort -u | tr '\n' ' ')
  [ "$(echo "$served" | wc -w)" -ge 2 ] && break
  sleep 0.25
done
if [ "$(echo "$served" | wc -w)" -lt 2 ]; then
  note_fail C "两个客户端没有分开落到不同 worker (只看到: ${served:-无面板})"
fi
if ! kill -0 "$CLI" 2>/dev/null || ! kill -0 "$CLI2" 2>/dev/null; then
  note_fail C "并发期间有客户端退出"
fi

if [ "$FAIL" -eq 0 ]; then
  echo "PASS: 握手期 RST 致命; 已建立 RST 被忽略, 转发仍通; 两客户端各落一个 worker ($served)"
fi

echo "--- client (phase B, tail) ---"
tail -n 4 "$RUNDIR/client-b.log" 2>/dev/null
echo "--- client (phase C, tail) ---"
tail -n 3 "$RUNDIR/client-c.log" 2>/dev/null
exit "$FAIL"
