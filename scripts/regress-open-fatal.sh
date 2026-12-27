#!/bin/bash
# 回归: 一个 worker 的 open() 失败不能把整个进程带走 (见 docs/PITFALLS.md 的
# "致命性误判"一节).
#
# 造景不需要第二个 namespace: 手工给服务端发 SYN, 本机内核发现没有对应
# socket, 会回 RST. 这个 RST 落进服务端的握手窗口 — 正是客户端退出/重启
# 时发生的事. 修复前 open() 返回 "peer sent RST during handshake",
# serve_one_client 判致命, 8 个 worker 全退, 进程消失; 修复后按 kNoPeer
# 处理: 进程活着, worker 回池子继续等下一个 SYN.
#
# 判据 (两个阶段):
# A. 发完 SYN 约 1s 后 (idle_ms 还没到):
# - 日志里不能出现 "cable open failed"(那是 kEnvBroken 的日志, 说明
# 又一个"对端行为被当成环境坏了"的回归);
# - 启动期 "opening faketcp" 应恰好每个 worker 一行 (握手期 RST 不刷 opening,
# 场景是否触发改由进程在 idle 超时前仍存活判断, 见脚本主体注释).
# B. 再等 idle_ms + 2s: 进程必须还活着. 修复前 fatal 标志会让所有 worker
# 在各自 open() 超时返回后退出; 只查 A 阶段会在"还有 worker 没返回"时
# 漏判.
#
# 需要 root(raw socket) 和 python3. 用法:
# sudo scripts/regress-open-fatal.sh [build/ga]
set -u

BIN=${1:-build/ga}
if [ ! -x "$BIN" ]; then
  echo "no binary: $BIN (先 cmake --build build)" >&2
  exit 2
fi
BIN=$(readlink -f "$BIN")

PORT=${PORT:-9099}
WORKERS=${WORKERS:-8}
IDLE_MS=${IDLE_MS:-4000}
SRC_PORT=${SRC_PORT:-40001}

if [ "$(id -u)" -ne 0 ]; then
  echo "需要 root(raw socket): sudo $0 $BIN" >&2
  exit 2
fi
command -v python3 >/dev/null || {
  echo "需要 python3" >&2
  exit 2
}

RUNDIR=$(mktemp -d /tmp/ga-regress-open-fatal.XXXXXX)
SRV=""
cleanup() {
  if [ -n "$SRV" ]; then
    kill "$SRV" 2>/dev/null
    wait "$SRV" 2>/dev/null
  fi
  rm -rf "$RUNDIR"
}
trap cleanup EXIT

"$BIN" keygen --out "$RUNDIR/psk" >/dev/null || exit 2

"$BIN" tunnel-server --listen "$PORT" --bind 0.0.0.0 --workers "$WORKERS" \
  --idle-ms "$IDLE_MS" --psk-file "$RUNDIR/psk" >"$RUNDIR/log" 2>&1 &
SRV=$!
sleep 1

# 连发几个 SYN: 第一发可能和 worker 的 socket 初始化赛跑, 多发几次保证
# 至少有一个 worker 认领.
python3 - "$SRC_PORT" "$PORT" <<'PY'
import socket
import struct
import sys
import time

sport, dport = int(sys.argv[1]), int(sys.argv[2])
src = dst = "127.0.0.1"


def cksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return (~total) & 0xFFFF


tcp = struct.pack("!HHIIBBHHH", sport, dport, 0x12345678, 0, 5 << 4, 0x02, 64240, 0, 0)
pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, 6, len(tcp))
tcp = struct.pack(
    "!HHIIBBHHH", sport, dport, 0x12345678, 0, 5 << 4, 0x02, 64240, cksum(pseudo + tcp), 0
)
ip = struct.pack(
    "!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0,
    socket.inet_aton(src), socket.inet_aton(dst),
)
raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
raw.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
for _ in range(10):
    raw.sendto(ip + tcp, ("127.0.0.1", 0))
    time.sleep(0.2)
PY

sleep 1

FAIL=0

# ── 阶段 A: RST 路径必须走通, 而且不能报成环境错误 ───────────────────────
# opening 只在启动与"认证过的会话结束"时打印一次; 握手期 RST 属于 kNoPeer,
# 按设计不再重复刷屏, 所以不能靠 opening 行数判断场景是否触发. 改为看 RST
# 之后, 远早于 idle_ms 超时前进程是否仍存活: 若 RST 仍被当致命错误, 发送后
# 立刻就会退出; 走 kNoPeer 则进程活着回池子.
OPENED=$(grep -c "opening faketcp" "$RUNDIR/log")
if grep -q "cable open failed" "$RUNDIR/log"; then
  echo "FAIL[A]: 出现了环境错误日志: "
  grep "cable open failed" "$RUNDIR/log"
  FAIL=1
fi
if [ "$OPENED" -ne "$WORKERS" ]; then
  echo "FAIL[A]: 启动期 'opening faketcp' 有 $OPENED 行 (worker=$WORKERS)"
  FAIL=1
fi
if ! kill -0 "$SRV" 2>/dev/null; then
  echo "FAIL[A]: 握手期 RST 后, 服务端在 idle 超时前已经退出"
  FAIL=1
fi

# ── 阶段 B: 等所有 worker 都从 open() 返回后, 进程必须还活着 ──────────────
sleep $((IDLE_MS / 1000 + 2))
if ! kill -0 "$SRV" 2>/dev/null; then
  echo "FAIL[B]: 服务端进程已退出 (一个 worker 把整池带走了)"
  FAIL=1
fi

if [ "$FAIL" -eq 0 ]; then
  echo "PASS: 进程存活; 启动期 $OPENED 行 opening(worker=$WORKERS); 无环境错误"
fi

echo "--- server log (tail) ---"
tail -n 6 "$RUNDIR/log"
exit "$FAIL"
