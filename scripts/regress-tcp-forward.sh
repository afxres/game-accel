#!/bin/bash
#
# 静态 TCP 固定端口映射回归 (`--tcp-forward`):
#   · 客户端不给 --tcp (隐含开启), 本地裸 TCP 连接经 fakeTCP 流帧到固定目标;
#     应用侧收到的必须是原样回显, 不能掺入 SOCKS5 应答字节;
#   · 半关闭, 并发两条流, 目标拒绝 (连接被关闭而非 SOCKS 失败码);
#   · 流表满员 (服务端 3 条) 时第 4 条被拒且活跃流靠数据续命;
#   · 无数据超过 --tcp-idle-ms 回收并释放容量后重建;
#   · 监听端口被占用时启动即失败, 错误信息指出是哪条映射;
#   · 业务闲时断开后监听端口仍在, 不发主动重连; 本地第一条连接触发重连
#     并原样回显;
#   · 面板 `[tcp-forward]` 与 `[tcp]` 无 bad/txsfail, 两端存活.
#
# sudo bash scripts/regress-tcp-forward.sh [build/ga]
# 需要 root (netns + raw socket) 与 python3.

set -uo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

[ "$(id -u)" -eq 0 ] || {
  echo "regress-tcp-forward: needs root (netns + raw socket)" >&2
  exit 2
}
BIN=${1:-${GA_BIN:-./build/ga}}
[ -x "$BIN" ] || {
  echo "regress-tcp-forward: $BIN missing" >&2
  exit 2
}
command -v python3 >/dev/null || {
  echo "regress-tcp-forward: python3 required" >&2
  exit 2
}

LAB=./scripts/netns-lab.sh
PORT=${GA_TCP_PORT:-4042}
FWD_PORT=${GA_TCP_FWD:-16431}
FWD_REFUSE_PORT=${GA_TCP_FWD_REFUSE:-16432}
FWD_RC_PORT=${GA_TCP_FWD_RC:-16433}
TGT_PORT=${GA_TCP_TGT:-39431}
REFUSE_PORT=${GA_TCP_REFUSE:-39432}
LOSS=${GA_TCP_LOSS:-5}
IDLE_MS=${GA_TCP_IDLE_MS:-1500}
RC_BIDLE_MS=${GA_TCP_RC_BIDLE_MS:-2000}
TMP=$(mktemp -d)
PSK="$TMP/psk"
openssl rand -hex 32 >"$PSK"
chmod 600 "$PSK"
SPID=
CPID=
EPID=

fail() {
  echo "regress-tcp-forward: FAIL: $*" >&2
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
  --tcp-max-streams 3 --tcp-idle-ms "$IDLE_MS" --tcp-rate-kbps 8192 \
  --log-ms 200 \
  >"$TMP/server.log" 2>&1 &
SPID=$!
sleep 1

# 客户端刻意不写 --tcp: --tcp-forward 必须自己隐含它.
ip netns exec ga-cli "$BIN" tunnel-client --peer "10.99.0.1:$PORT" \
  --cable faketcp --psk-file "$PSK" \
  --tcp-forward "127.0.0.1:$FWD_PORT=127.0.0.1:$TGT_PORT" \
  --tcp-forward "127.0.0.1:$FWD_REFUSE_PORT=127.0.0.1:$REFUSE_PORT" \
  --tcp-max-streams 4 --tcp-idle-ms "$IDLE_MS" --tcp-rate-kbps 8192 \
  --log-ms 200 \
  >"$TMP/client.log" 2>&1 &
CPID=$!
sleep 1

# 端口已被上一条映射占着: 第二条客户端必须在启动阶段失败, 并报出是哪条
# 映射绑不上, 不能等到握手完才发现.
ip netns exec ga-cli timeout 5 "$BIN" tunnel-client \
  --peer "10.99.0.1:$PORT" --cable faketcp --psk-file "$PSK" \
  --tcp-forward "127.0.0.1:$FWD_PORT=127.0.0.1:$TGT_PORT" \
  >"$TMP/conflict.log" 2>&1
CONFLICT_RC=$?
[ "$CONFLICT_RC" -eq 1 ] ||
  fail "occupied tcp-forward port exit rc=$CONFLICT_RC"
grep -q "tcp-forward bind 127.0.0.1:$FWD_PORT failed" "$TMP/conflict.log" ||
  fail "missing bind failure message: $(head -2 "$TMP/conflict.log")"

ip netns exec ga-cli python3 - "$FWD_PORT" "$FWD_REFUSE_PORT" "$IDLE_MS" \
  >"$TMP/probe.log" 2>&1 <<'PY'
import socket, sys, threading, time

fwd_port = int(sys.argv[1])
refuse_port = int(sys.argv[2])
idle_s = int(sys.argv[3]) / 1000.0

def rx(s, n):
    out = b""
    while len(out) < n:
        b = s.recv(n - len(out))
        if not b:
            raise RuntimeError("unexpected EOF")
        out += b
    return out

def connect_fwd(port):
    s = socket.create_connection(("127.0.0.1", port), timeout=8)
    s.settimeout(8)
    return s

def ok(name):
    print("  " + name + ": ok", flush=True)

# 1) 单连接回显 + 半关闭. 开头就是应用数据, 不能有 SOCKS5 应答前缀.
s = connect_fwd(fwd_port)
s.sendall(b"\x05\x00\x05\x01\x00\x01")
assert rx(s, 6) == b"\x05\x00\x05\x01\x00\x01"
payload = bytes((i * 37) & 0xFF for i in range(4000))
s.sendall(payload)
assert rx(s, len(payload)) == payload
s.shutdown(socket.SHUT_WR)
assert s.recv(1) == b""
s.close()
time.sleep(0.4)
ok("single stream echo + half close")

# 2) 并发两条流
errors = []
def worker(i):
    try:
        c = connect_fwd(fwd_port)
        d = (f"forward-worker-{i}-".encode()) * 200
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

# 3) 目标拒绝: 本地连接被关闭, 不出现 SOCKS 失败码 (就是 EOF/RST)
c = connect_fwd(refuse_port)
try:
    c.sendall(b"refused-target-probe")
    got = c.recv(16)
except (ConnectionResetError, BrokenPipeError):
    got = b""
assert got == b"", f"refused got {got!r}"
c.close()
time.sleep(0.3)
ok("refused target closes local connection")

# 4) 服务端流表 3 条满员: 第 4 条被拒, 活跃流持续数据续命超过 idle
a = connect_fwd(fwd_port)
b = connect_fwd(fwd_port)
c = connect_fwd(fwd_port)
for i in range(9):
    for s0 in (a, b, c):
        msg = f"keep-{i}".encode()
        s0.sendall(msg)
        assert rx(s0, len(msg)) == msg
    time.sleep(0.2)
d = connect_fwd(fwd_port)
try:
    d.sendall(b"fifth")
    got = d.recv(16)
except (ConnectionResetError, BrokenPipeError):
    got = b""
assert got == b"", f"full should reject, got {got!r}"
d.close()
for s0 in (a, b, c):
    s0.close()
time.sleep(0.5)
ok("full reject + active streams kept alive")

# 5) 无数据超过 idle_ms 被回收, 释放容量
x = connect_fwd(fwd_port)
y = connect_fwd(fwd_port)
time.sleep(idle_s + 0.5)
for s0 in (x, y):
    try:
        assert s0.recv(16) == b""
    except (ConnectionResetError, OSError):
        pass
    s0.close()
time.sleep(0.4)
z = connect_fwd(fwd_port)
z.sendall(b"after-idle-reclaim")
assert rx(z, 18) == b"after-idle-reclaim"
z.close()
ok("idle timeout reclaim frees capacity")
print("all probes passed", flush=True)
PY
PROBE_RC=$?
[ "$PROBE_RC" -eq 0 ] || {
  cat "$TMP/probe.log" >&2
  echo "--- client ---" >&2
  tail -60 "$TMP/client.log" >&2
  echo "--- server ---" >&2
  tail -60 "$TMP/server.log" >&2
  fail "probe failed"
}
sleep 0.5

kill -0 "$SPID" 2>/dev/null || fail "server exited"
kill -0 "$CPID" 2>/dev/null || fail "client exited"
grep -q '\[tcp-forward\] maps 2  accepted [1-9][0-9]*  acceptfail 0' \
  "$TMP/client.log" || fail "missing [tcp-forward] panel or no accepted counted"
SERVER_LAST=$(grep -E '\[tcp\] streams ' "$TMP/server.log" | tail -1)
CLIENT_LAST=$(grep -E '\[tcp\] streams ' "$TMP/client.log" | tail -1)
[[ "$SERVER_LAST" == *" bad 0 "* && "$SERVER_LAST" == *" txsfail 0 "* ]] ||
  fail "server tcp panel unhealthy: $SERVER_LAST"
[[ "$CLIENT_LAST" == *" bad 0 "* && "$CLIENT_LAST" == *" txsfail 0 "* ]] ||
  fail "client tcp panel unhealthy: $CLIENT_LAST"
LINK_LAST=$(grep -E '\[link\] rate ' "$TMP/client.log" | tail -1)
[ -n "$LINK_LAST" ] || fail "missing [link] panel"
[[ "$LINK_LAST" == "[client][link] rate "* && "$LINK_LAST" == *" udp_cap "* &&
  "$LINK_LAST" == *" tcp "* && "$LINK_LAST" == *" floss "* ]] ||
  fail "bad [link] panel (TCP should include floss): $LINK_LAST"
cat "$TMP/probe.log"

# 第二阶段: 业务闲时断连后按需重连. 换了同一台机器上的同一目标, 但客户端
# 不写 --socks5; 触发重连的是静态映射 listener 上第一个待接 TCP 连接.
kill "$CPID" "$SPID" 2>/dev/null || true
wait "$CPID" "$SPID" 2>/dev/null || true
CPID=
SPID=
RC_TGT_PORT="$TGT_PORT"
ip netns exec ga-srv "$BIN" tunnel-server --listen "$PORT" --bind 10.99.0.1 \
  --cable faketcp --psk-file "$PSK" --relay --tcp \
  --tcp-max-streams 8 --tcp-idle-ms 20000 --business-idle-ms "$RC_BIDLE_MS" \
  --stats-ms 200 --log-ms 200 >"$TMP/server-rc.log" 2>&1 &
SPID=$!
sleep 0.8
ip netns exec ga-cli "$BIN" tunnel-client --peer "10.99.0.1:$PORT" \
  --cable faketcp --psk-file "$PSK" \
  --tcp-forward "127.0.0.1:$FWD_RC_PORT=127.0.0.1:$RC_TGT_PORT" \
  --tcp-max-streams 8 --tcp-idle-ms 20000 \
  --business-idle-ms "$RC_BIDLE_MS" --stats-ms 200 --log-ms 200 \
  >"$TMP/client-rc.log" 2>&1 &
CPID=$!

for _ in $(seq 1 50); do
  grep -q "handshake complete" "$TMP/client-rc.log" 2>/dev/null && break
  sleep 0.1
done
grep -q "handshake complete" "$TMP/client-rc.log" ||
  fail "reconnect phase: client handshake missing"

tcp_echo_once() {
  ip netns exec ga-cli python3 - "$FWD_RC_PORT" "$1" <<'PY'
import socket, sys
port = int(sys.argv[1])
payload = sys.argv[2].encode()
out = b""
try:
    s = socket.create_connection(("127.0.0.1", port), timeout=4)
    s.settimeout(4)
    s.sendall(payload)
    while len(out) < len(payload):
        d = s.recv(len(payload) - len(out))
        if not d:
            break
        out += d
    s.close()
except OSError:
    out = b""
print(1 if out == payload else 0)
PY
}

[ "$(tcp_echo_once before-idle)" = "1" ] ||
  fail "reconnect phase: echo before idle failed"
sleep $((RC_BIDLE_MS / 1000 * 2 + 1))
grep -q "waiting for local traffic" "$TMP/client-rc.log" ||
  fail "reconnect phase: client did not wait for local traffic"
CHS_IDLE=$(grep -c "handshake complete" "$TMP/client-rc.log")
[ "${CHS_IDLE:-0}" -eq 1 ] ||
  fail "reconnect phase: client reconnected while idle ($CHS_IDLE)"

RC=0
for _ in $(seq 1 10); do
  if [ "$(tcp_echo_once after-idle)" = "1" ]; then
    RC=1
    break
  fi
  sleep 0.2
done
[ "$RC" -eq 1 ] || fail "reconnect phase: echo after reconnect failed"
sleep 0.4
CHS=$(grep -c "handshake complete" "$TMP/client-rc.log")
SESS=$(grep -c "session up" "$TMP/server-rc.log")
[ "${CHS:-0}" -ge 2 ] ||
  fail "reconnect phase: client did not rehandshake ($CHS)"
[ "${SESS:-0}" -ge 2 ] ||
  fail "reconnect phase: server did not accept new session ($SESS)"
kill -0 "$SPID" 2>/dev/null || fail "reconnect phase: server exited"
kill -0 "$CPID" 2>/dev/null || fail "reconnect phase: client exited"
RC_CLIENT_LAST=$(grep -E '\[tcp\] streams ' "$TMP/client-rc.log" | tail -1)
RC_SERVER_LAST=$(grep -E '\[tcp\] streams ' "$TMP/server-rc.log" | tail -1)
[[ "$RC_CLIENT_LAST" == *" bad 0 "* && "$RC_CLIENT_LAST" == *" txsfail 0 "* ]] ||
  fail "reconnect phase: client tcp panel unhealthy: $RC_CLIENT_LAST"
[[ "$RC_SERVER_LAST" == *" bad 0 "* && "$RC_SERVER_LAST" == *" txsfail 0 "* ]] ||
  fail "reconnect phase: server tcp panel unhealthy: $RC_SERVER_LAST"
echo "  business-idle reconnect: ok (handshakes $CHS, sessions $SESS)"

echo "regress-tcp-forward: PASS"
