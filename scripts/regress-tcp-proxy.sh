#!/bin/bash
#
# fakeTCP 隧道上的最低限度 TCP 流代理回归:
#   · SOCKS5 CONNECT -> 隧道流帧 -> 出口 TCP -> 目标 echo, 含半关闭;
#   · 并发流, 目标拒绝映射;
#   · 每会话流表上限: 满员且无空闲超时候选时显式拒绝新 CONNECT;
#   · 连续无数据超过 --tcp-idle-ms 的连接被回收; 有数据则续命;
#   · 回收后容量释放, 可用于新连接.
#
# sudo bash scripts/regress-tcp-proxy.sh [build/ga]
# 需要 root (netns + raw socket) 与 python3.

set -uo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

[ "$(id -u)" -eq 0 ] || {
  echo "regress-tcp-proxy: needs root (netns + raw socket)" >&2
  exit 2
}
BIN=${1:-${GA_BIN:-./build/ga}}
[ -x "$BIN" ] || {
  echo "regress-tcp-proxy: $BIN missing" >&2
  exit 2
}
command -v python3 >/dev/null || {
  echo "regress-tcp-proxy: python3 required" >&2
  exit 2
}

LAB=./scripts/netns-lab.sh
PORT=${GA_TCP_PORT:-4042}
SOCKS_PORT=${GA_TCP_SOCKS:-15613}
TGT_PORT=${GA_TCP_TGT:-39431}
LOSS=${GA_TCP_LOSS:-5}
IDLE_MS=${GA_TCP_IDLE_MS:-1500}
TMP=$(mktemp -d)
PSK="$TMP/psk"
openssl rand -hex 32 >"$PSK"
chmod 600 "$PSK"
SPID=
CPID=
EPID=

fail() {
  echo "regress-tcp-proxy: FAIL: $*" >&2
  exit 1
}

cleanup() {
  # shellcheck disable=SC2086
  kill ${CPID:-} ${SPID:-} ${EPID:-} 2>/dev/null || true
  wait 2>/dev/null || true
  "$LAB" down >/dev/null 2>&1 || true
  rm -rf "$TMP"
}
trap cleanup EXIT

"$LAB" up >/dev/null 2>&1 || fail "lab up failed"
"$LAB" rstdrop both >/dev/null 2>&1 || fail "rstdrop failed"
if [ "$LOSS" != "0" ]; then
  ip netns exec ga-cli tc qdisc add dev gcli0 root netem loss "${LOSS}%" delay 20ms ||
    fail "netem cli"
  ip netns exec ga-srv tc qdisc add dev gsrv0 root netem loss "${LOSS}%" delay 20ms ||
    fail "netem srv"
fi

# 目标 TCP echo 放在服务端 ns 的 127.0.0.1.
ip netns exec ga-srv python3 - "$TGT_PORT" >"$TMP/target.log" 2>&1 <<'PY' &
import socket, sys, threading
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1])))
s.listen(128)
def one(c):
    try:
        while True:
            d = c.recv(4096)
            if not d:
                break
            c.sendall(d)
    except OSError:
        pass
    finally:
        c.close()
while True:
    c, _ = s.accept()
    threading.Thread(target=one, args=(c,), daemon=True).start()
PY
EPID=$!

ip netns exec ga-srv "$BIN" tunnel-server --listen "$PORT" --bind 10.99.0.1 \
  --cable faketcp --psk-file "$PSK" --relay --tcp \
  --tcp-max-streams 2 --tcp-idle-ms "$IDLE_MS" --tcp-rate-kbps 8192 \
  >"$TMP/server.log" 2>&1 &
SPID=$!
sleep 1

ip netns exec ga-cli "$BIN" tunnel-client --peer "10.99.0.1:$PORT" \
  --cable faketcp --psk-file "$PSK" --socks5 "127.0.0.1:$SOCKS_PORT" \
  --tcp --tcp-max-streams 4 --tcp-idle-ms "$IDLE_MS" --tcp-rate-kbps 8192 \
  >"$TMP/client.log" 2>&1 &
CPID=$!
sleep 1

ip netns exec ga-cli python3 - "$SOCKS_PORT" "$TGT_PORT" "$IDLE_MS" \
  >"$TMP/probe.log" 2>&1 <<'PY'
import socket, struct, sys, threading, time

socks_port = int(sys.argv[1])
target_port = int(sys.argv[2])
idle_s = int(sys.argv[3]) / 1000.0

def rx(s, n):
    out = b""
    while len(out) < n:
        b = s.recv(n - len(out))
        if not b:
            raise RuntimeError("unexpected EOF")
        out += b
    return out

def connect_raw(port):
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=8)
    s.sendall(b"\x05\x01\x00")
    assert rx(s, 2) == b"\x05\x00"
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") +
              struct.pack("!H", port))
    rep = rx(s, 10)
    return s, rep[1]

def ok(name):
    print("  " + name + ": ok", flush=True)

# 1) 单流回显 + 半关闭
s, rep = connect_raw(target_port)
assert rep == 0, f"single rep={rep}"
payload = bytes((i * 29) & 0xFF for i in range(4000))
s.settimeout(8)
s.sendall(payload)
assert rx(s, len(payload)) == payload
s.shutdown(socket.SHUT_WR)
assert s.recv(1) == b""
s.close()
time.sleep(0.4)  # 等流关闭/表位释放 (丢包链路上 FIN/ACK 需要往返)
ok("single stream echo + half close")

# 2) 并发两条流
errors = []
def worker(i):
    try:
        c, r = connect_raw(target_port)
        assert r == 0, f"concurrent rep={r}"
        c.settimeout(8)
        d = (f"worker-{i}-".encode()) * 300
        c.sendall(d)
        assert rx(c, len(d)) == d
        c.close()
    except Exception as exc:
        errors.append(str(exc))
threads = [threading.Thread(target=worker, args=(i,)) for i in range(2)]
for t in threads:
    t.start()
for t in threads:
    t.join()
assert not errors, errors
time.sleep(0.4)
ok("two concurrent streams")

# 3) 目标拒绝 -> SOCKS rep 0x05
probe = socket.socket()
probe.bind(("127.0.0.1", 0))
closed_port = probe.getsockname()[1]
probe.close()
c, r = connect_raw(closed_port)
assert r == 0x05, f"refused rep={r}"
c.close()
ok("refused target maps to rep 0x05")

# 4) 满员拒绝新流 (服务端上限 2), 活跃流持续刷新空闲计时
a, ra = connect_raw(target_port)
b, rb = connect_raw(target_port)
assert ra == 0 and rb == 0
for c0 in (a, b):
    c0.settimeout(2)
c, rc = connect_raw(target_port)
assert rc != 0, f"full should reject, got {rc}"
c.close()
for i in range(9):
    for c0 in (a, b):
        msg = f"keep-{i}".encode()
        c0.sendall(msg)
        assert rx(c0, len(msg)) == msg
    time.sleep(0.2)  # 总时长 > idle_s, 有数据不应被回收
a.close()
b.close()
time.sleep(0.4)  # 等两条流的 FIN/ACK 走完, 释放服务端表位
ok("full reject + active streams kept alive")

# 5) 无数据超过 idle_ms 被回收, 释放容量
x, rx_rep = connect_raw(target_port)
y, ry_rep = connect_raw(target_port)
assert rx_rep == 0 and ry_rep == 0, (rx_rep, ry_rep)
x.settimeout(3)
y.settimeout(3)
time.sleep(idle_s + 0.5)
for c0 in (x, y):
    try:
        assert c0.recv(16) == b""
    except (ConnectionResetError, OSError):
        pass
    c0.close()
z, rz = connect_raw(target_port)
assert rz == 0, f"reclaim failed rep={rz}"
z.settimeout(8)
z.sendall(b"after-reclaim")
assert rx(z, 13) == b"after-reclaim"
z.close()
ok("idle timeout reclaim frees capacity")
print("regress-tcp-proxy: PASS", flush=True)
PY
rc=$?
if [ "$rc" -ne 0 ]; then
  echo "--- probe.log ---"
  cat "$TMP/probe.log"
  echo "--- client.log (tail) ---"
  tail -40 "$TMP/client.log"
  echo "--- server.log (tail) ---"
  tail -40 "$TMP/server.log"
  fail "probe exited $rc"
fi
cat "$TMP/probe.log"
exit 0
