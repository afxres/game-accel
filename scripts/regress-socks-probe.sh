#!/bin/bash
#
# 回归: 两条客户端 UDP 入口 + 流表空闲回收与 LRU.
#
# 1. socks-probe probe 真的走一遍 SOCKS5 UDP ASSOCIATE: TCP 控制连接 -> BND 口
#    -> 隧道 -> 出口 relay -> 目标 echo, 再逐包校验回程地址与载荷.
# 2. 静态 --udp-forward 发一发收一发; 空闲超过 --flow-ttl-ms 后再发, 两端的
#    expired 必须涨, 且新包仍然收得到 (流被回收后能重建, 不是永久坏掉).
# 3. 单个 --udp-forward 映射由 20 个不同本地源端口使用: 每个本地源各占一条
#    普通流, 不再有静态流 16 条上限拒绝 (旧设计第 17 个本地源会丢包并计 over).
# 4. 从 97 个不同的本地源发 SOCKS5 UDP: 两端流表上限默认 96, 第 97 条必须淘汰
#    最久没用的流 (静态映射与动态流一视同仁), 而且 97 发仍然全部回得来.
#
# 这些路径的失效大多没有症状: 回程地址错了只是"偶尔抽一下", 流不回收则是
# 随机端口长期对全网可写. 所以必须真有回归盯着.
#
# 需要 root (netns + raw socket). 用法:
#   sudo scripts/regress-socks-probe.sh [build/ga]
# TTL 可覆盖: GA_SP_TTL_MS=1500 GA_SP_PORT=4045

set -u

source "$(dirname "${BASH_SOURCE[0]}")/regress-lib.sh"

BIN=${1:-build/ga}
if [ ! -x "$BIN" ]; then
  echo "no binary: $BIN (先 cmake --build build)" >&2
  exit 2
fi
BIN=$(readlink -f "$BIN")
ROOT=$(readlink -f "$(dirname "$0")/..")
LAB="$ROOT/scripts/netns-lab.sh"

PORT=${GA_SP_PORT:-4045}
SOCKS_PORT=${GA_SP_SOCKS:-15613}
ECHO_PORT=${GA_SP_ECHO:-9097}
FWD_PORT=${GA_SP_FWD:-27018}
# 1500ms: 一方面静态流要能在 4 倍 TTL 的空闲后确实过期; 另一方面淘汰断言读
# 面板时 (最后一条流之后 0.5s), 97 条流必须都还活着, 否则看到的是 TTL 回收
# 后的较少条数而不是表满淘汰后的 96.
TTL_MS=${GA_SP_TTL_MS:-1500}
MAX_FLOWS=${GA_SP_MAX_FLOWS:-96}
FLOWS=${GA_SP_FLOWS:-$((MAX_FLOWS + 1))}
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

RUNDIR=$(mktemp -d /tmp/ga-regress-socks-probe.XXXXXX)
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
  --port "$ECHO_PORT" --seconds 60 >"$RUNDIR/echo.log" 2>&1 &
ECHO_PID=$!
ip netns exec "$NS_SRV" "$BIN" tunnel-server --listen "$PORT" --bind 0.0.0.0 \
  --relay --relay-bind4 127.0.0.1 --psk-file "$RUNDIR/psk" \
  --flow-ttl-ms "$TTL_MS" --stats-ms 200 --log-ms 200 >"$RUNDIR/server.log" 2>&1 &
SRV=$!
sleep 0.5

ip netns exec "$NS_CLI" "$BIN" tunnel-client --peer "$IP_SRV:$PORT" \
  --socks5 "$IP_CLI:$SOCKS_PORT" --udp-forward \
  "127.0.0.1:$FWD_PORT=$IP_SRV:$ECHO_PORT" --psk-file "$RUNDIR/psk" \
  --flow-ttl-ms "$TTL_MS" --stats-ms 200 --log-ms 200 >"$RUNDIR/client.log" 2>&1 &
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

# ── 静态映射: 先正常收发, 再故意闲过 TTL 后重发 ───────────────────────────
read -r R1 R2 < <(
  ip netns exec "$NS_CLI" python3 - "$FWD_PORT" "$TTL_MS" <<'PY'
import socket
import sys
import time

port, ttl_ms = int(sys.argv[1]), int(sys.argv[2])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(2.0)

def ping(tag):
    s.sendto(tag, ("127.0.0.1", port))
    data, _ = s.recvfrom(2048)
    return data

a = ping(b"expire-1")
time.sleep(ttl_ms / 1000.0 * 4)
b = ping(b"expire-2")
print(1 if a == b"expire-1" else 0, 1 if b == b"expire-2" else 0)
PY
)
if [ "${R1:-0}" = "1" ] && [ "${R2:-0}" = "1" ]; then
  ok "静态映射: 回收前后各一发都原样回来"
else
  bad "静态映射: 回收前后各一发都原样回来" "first=$R1 second=$R2"
fi

# 面板周期 200ms, 等两轮再读.
sleep 0.5
CPANEL=$(grep -E '^\[forward\]' "$RUNDIR/client.log" | tail -1)
CEXP=$(sed -n 's/.*expired \([0-9]*\).*/\1/p' <<<"$CPANEL")
SPANEL=$(grep -E '^\[srv[0-9]+\]\[relay\]' "$RUNDIR/server.log" | tail -1)
SEXP=$(sed -n 's/.*expired \([0-9]*\).*/\1/p' <<<"$SPANEL")
if [ -n "$CEXP" ] && [ "$CEXP" -ge 1 ]; then
  ok "客户端回收了空闲流 (expired $CEXP)"
else
  bad "客户端回收了空闲流" "$CPANEL"
fi
if [ -n "$SEXP" ] && [ "$SEXP" -ge 1 ]; then
  ok "服务端回收了空闲流 (expired $SEXP)"
else
  bad "服务端回收了空闲流" "$SPANEL"
fi

# ── 单个静态映射: 20 个本地源, 不再有 16 条静态流上限拒绝 ─────────────────
read -r MULTI_OK < <(
  ip netns exec "$NS_CLI" python3 - "$FWD_PORT" <<'PY'
import socket
import sys

port = int(sys.argv[1])
socks = []
ok = 0
for i in range(20):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(2.0)
    socks.append(s)
    payload = b"multi-%02d" % i
    s.sendto(payload, ("127.0.0.1", port))
    try:
        data, _ = s.recvfrom(2048)
        if data == payload:
            ok += 1
    except (socket.timeout, OSError):
        pass
for s in socks:
    s.close()
print(ok)
PY
)
if [ "${MULTI_OK:-0}" = "20" ]; then
  ok "单个 --udp-forward 的 20 个本地源全部回包 (无 16 条静态流限制)"
else
  bad "单个 --udp-forward 的 20 个本地源全部回包 (无 16 条静态流限制)" \
    "echoed=${MULTI_OK:-0}/20"
fi

sleep 0.5
FPANEL=$(grep -E '^\[forward\]' "$RUNDIR/client.log" | tail -1)
if [ -n "$FPANEL" ] && ! grep -q "over" <<<"$FPANEL"; then
  ok "入口面板不再输出静态流超限 over 字段"
else
  bad "入口面板不再输出静态流超限 over 字段" "$FPANEL"
fi

# ── SOCKS5 UDP 探针 ────────────────────────────────────────────────────────
ip netns exec "$NS_CLI" "$BIN" socks-probe probe --proxy "$IP_CLI:$SOCKS_PORT" \
  --target "$IP_SRV:$ECHO_PORT" --count 5 --interval 0.02 --payload 64 \
  >"$RUNDIR/probe.log" 2>&1
PRC=$?
if [ "$PRC" -eq 0 ]; then
  ok "socks-probe probe 退出 0"
else
  bad "socks-probe probe 退出 0" "rc=$PRC"
fi
grep -q "associate ok" "$RUNDIR/probe.log" &&
  ok "UDP ASSOCIATE 成功" || bad "UDP ASSOCIATE 成功"
grep -q "matched 5  missing 0" "$RUNDIR/probe.log" &&
  ok "5 发全部原样返回" || bad "5 发全部原样返回"
grep -q "wrong return addr 0  bad payload 0" "$RUNDIR/probe.log" &&
  ok "回程地址与载荷都正确" || bad "回程地址与载荷都正确"
grep -q "RESULT OK" "$RUNDIR/probe.log" &&
  ok "探针判据 RESULT OK" || bad "探针判据 RESULT OK"

# 让静态映射阶段的流先按 TTL 过期, 下面 97 条动态流挤流表时面板断言才是
# 确定的 96/96, 而不是叠加前面的静态映射流.
sleep 2

# ── 流表满: 97 个源, 两端都必须淘汰而不是拒绝 ─────────────────────────────
read -r NFLOWS < <(
  ip netns exec "$NS_CLI" python3 - "$IP_CLI" "$SOCKS_PORT" "$IP_SRV" \
    "$ECHO_PORT" "$FLOWS" <<'PY'
import socket
import struct
import sys

proxy_host = sys.argv[1]
proxy_port = int(sys.argv[2])
target_host = sys.argv[3]
target_port = int(sys.argv[4])
n = int(sys.argv[5])

ctl = socket.create_connection((proxy_host, proxy_port), timeout=6)
ctl.sendall(b"\x05\x01\x00")
if ctl.recv(2) != b"\x05\x00":
    raise SystemExit("greeting rejected")
ctl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
rep = ctl.recv(10)
if len(rep) != 10 or rep[0] != 5 or rep[1] != 0:
    raise SystemExit("associate rejected")
bnd = (socket.inet_ntoa(rep[4:8]), struct.unpack("!H", rep[8:10])[0])
if bnd[0] == "0.0.0.0":
    bnd = (proxy_host, bnd[1])

hdr = b"\x00\x00\x00\x01" + socket.inet_aton(target_host) + \
    struct.pack("!H", target_port)
ok = 0
for i in range(n):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(2.0)
    s.bind(("0.0.0.0", 0))
    payload = b"flow-%04d" % i
    s.sendto(hdr + payload, bnd)
    try:
        data, _ = s.recvfrom(2048)
        if data[10:] == payload:
            ok += 1
    finally:
        s.close()
print(ok)
PY
)
if [ "${NFLOWS:-0}" = "$FLOWS" ]; then
  ok "第 $FLOWS 条流触发淘汰后仍有 $NFLOWS 发回程"
else
  bad "第 $FLOWS 条流触发淘汰后仍有 $NFLOWS 发回程" "want=$FLOWS"
fi

sleep 0.5
CPANEL=$(grep -E '^\[socks5\]' "$RUNDIR/client.log" | tail -1)
SPANEL=$(grep -E '^\[srv[0-9]+\]\[relay\]' "$RUNDIR/server.log" | tail -1)
grep -q "flows $MAX_FLOWS " <<<"$CPANEL" &&
  ok "客户端流表稳定在上限 $MAX_FLOWS" ||
  bad "客户端流表稳定在上限 $MAX_FLOWS" "$CPANEL"
grep -q "flows $MAX_FLOWS/$MAX_FLOWS" <<<"$SPANEL" &&
  ok "服务端流表稳定在上限 $MAX_FLOWS" ||
  bad "服务端流表稳定在上限 $MAX_FLOWS" "$SPANEL"
if ! grep -q "pinned" <<<"$SPANEL"; then
  ok "服务端面板不再输出 pinned 字段"
else
  bad "服务端面板不再输出 pinned 字段" "$SPANEL"
fi

echo "--- socks-probe (tail) ---"
tail -3 "$RUNDIR/probe.log"
echo "--- client (tail) ---"
tail -3 "$RUNDIR/client.log"
echo "--- server (tail) ---"
tail -3 "$RUNDIR/server.log"

if [ "$fail" -eq 0 ]; then
  echo "regress-socks-probe: PASS"
  exit 0
fi
echo "regress-socks-probe: FAIL" >&2
exit 1
