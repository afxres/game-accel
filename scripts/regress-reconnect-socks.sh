#!/bin/bash
#
# 按需重连的 SOCKS5 入口回归 (无 root, UDP 回环):
#   1. 业务闲时断连后停在等待本地流量, 等待期间 SOCKS5 控制连接照常被服务:
#      ASSOCIATE 可以完成, 且不会触发重连;
#   2. 该关联上的第一个 UDP 包触发重连并原样走完来回;
#   3. 再次闲时断连后, 一个 SOCKS5 TCP CONNECT 请求触发 "local TCP CONNECT"
#      路径重连, 目标拒绝时客户端按协议回失败码, 连接关闭;
#   4. 重连后原 SOCKS5 UDP 关联仍可用, 静态入口不丢.
#
# 为什么单独一条: scripts/regress-reconnect.sh 走 --udp-forward, 只覆盖了静态
# 映射的等待路径; --socks5 在 wait_for_local_request 里还要 poll 控制连接,
# 这条分支坏了表现为"空闲后 SOCKS5 端口还在但连接不通".

set -uo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/regress-lib.sh"

cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

BIN=${GA_BIN:-${1:-./build/ga}}
[ -x "$BIN" ] || {
  echo "regress-reconnect-socks: $BIN missing, build first" >&2
  exit 2
}
command -v python3 >/dev/null || {
  echo "regress-reconnect-socks: python3 required" >&2
  exit 2
}

SRV_PORT=${GA_RCS_SRV:-40481}
SOCKS_PORT=${GA_RCS_SOCKS:-15095}
TGT_PORT=${GA_RCS_TGT:-15015}
BIDLE_MS=${GA_RCS_BIDLE_MS:-800}

TMP=$(mktemp -d)
fail=0
PSK=$(openssl rand -hex 32)

cleanup() {
  # shellcheck disable=SC2086
  kill ${TGT_PID:-} ${SRV_PID:-} ${CLI_PID:-} 2>/dev/null
  wait 2>/dev/null
  rm -rf "$TMP"
}
trap cleanup EXIT

python3 - "$TGT_PORT" >"$TMP/target.log" 2>&1 <<'PY' &
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('127.0.0.1', int(sys.argv[1])))
while True:
    d, a = s.recvfrom(70000)
    s.sendto(d, a)
PY
TGT_PID=$!

stdbuf -oL "$BIN" tunnel-server --listen "$SRV_PORT" --bind 127.0.0.1 \
  --cable udp --psk-hex "$PSK" --relay --relay-bind4 127.0.0.1 --tcp \
  --business-idle-ms "$BIDLE_MS" --stats-ms 200 --log-ms 200 \
  --idle-ms 20000 >"$TMP/server.log" 2>&1 &
SRV_PID=$!
sleep 0.5

stdbuf -oL "$BIN" tunnel-client --peer "127.0.0.1:$SRV_PORT" --cable udp \
  --psk-hex "$PSK" --socks5 "127.0.0.1:$SOCKS_PORT" --tcp \
  --business-idle-ms "$BIDLE_MS" --timeout-ms 5000 \
  --stats-ms 200 --log-ms 200 --idle-ms 20000 \
  >"$TMP/client.log" 2>&1 &
CLI_PID=$!

for _ in $(seq 1 60); do
  grep -q "handshake complete" "$TMP/client.log" 2>/dev/null && break
  sleep 0.1
done
if ! grep -q "handshake complete" "$TMP/client.log"; then
  bad "client completed the initial handshake"
  tail -10 "$TMP/client.log" >&2
  exit 1
fi

python3 - "$SOCKS_PORT" "$TGT_PORT" "$TMP/client.log" >"$TMP/test.out" 2>&1 <<'PY'
import socket, struct, sys, time

socks_port, target_port, log_path = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]


def log_text():
    with open(log_path, encoding="utf-8", errors="replace") as f:
        return f.read()


def count_log(needle):
    return log_text().count(needle)


def wait_log(needle, count, timeout):
    end = time.time() + timeout
    while time.time() < end:
        if count_log(needle) >= count:
            return True
        time.sleep(0.05)
    raise SystemExit(f"timeout waiting for {count}x {needle!r}")


def recv_exact(s, n):
    out = b""
    while len(out) < n:
        chunk = s.recv(n - len(out))
        if not chunk:
            raise SystemExit("unexpected EOF")
        out += chunk
    return out


def socks_connect():
    c = socket.create_connection(("127.0.0.1", socks_port), timeout=3.0)
    c.sendall(b"\x05\x01\x00")
    rep = recv_exact(c, 2)
    if rep != b"\x05\x00":
        raise SystemExit(f"bad greeting reply {rep!r}")
    return c


def udp_associate(c):
    c.sendall(b"\x05\x03\x00\x01" + b"\x00" * 6)
    rep = recv_exact(c, 10)
    if rep[0] != 5 or rep[1] != 0:
        raise SystemExit(f"associate failed {rep!r}")
    return struct.unpack("!H", rep[8:10])[0]


def udp_echo(relay_port, tag, timeout=5.0):
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(timeout)
    pkt = (b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1") +
           struct.pack("!H", target_port) + tag)
    u.sendto(pkt, ("127.0.0.1", relay_port))
    d, _ = u.recvfrom(2048)
    u.close()
    if not d.endswith(tag):
        raise SystemExit(f"echo mismatch {d[:32]!r}")


# 阶段 1: UDP ASSOCIATE 建链, 业务闲时断连后等待期间仍可新建关联,
# 关联上的第一个 UDP 包触发按需重连.
ctl1 = socks_connect()
relay1 = udp_associate(ctl1)
udp_echo(relay1, b"phase1-initial")
wait_log("waiting for local traffic", 1, 6.0)
ctl2 = socks_connect()
relay2 = udp_associate(ctl2)
if relay2 != relay1:
    raise SystemExit(f"relay port moved {relay1} -> {relay2}")
time.sleep(0.3)
if count_log("handshake complete") != 1:
    raise SystemExit("reconnected while idle with only SOCKS5 control traffic")
udp_echo(relay1, b"phase1-after-idle")
wait_log("handshake complete", 2, 6.0)
if count_log("local traffic; reconnecting") < 1:
    raise SystemExit("missing 'local traffic; reconnecting' log")
print("phase1 udp associate ok")

# 阶段 2: 再次闲时断连后, SOCKS5 TCP CONNECT 走 local TCP CONNECT 重连,
# 目标端口拒绝, 客户端回失败码并关闭.
wait_log("waiting for local traffic", 2, 6.0)
ctl3 = socks_connect()
req = (b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") +
       struct.pack("!H", target_port))
ctl3.sendall(req)
wait_log("local TCP CONNECT; reconnecting", 1, 6.0)
rep = recv_exact(ctl3, 10)
if rep[0] != 5 or rep[1] == 0:
    raise SystemExit(f"expected CONNECT failure reply, got {rep!r}")
if ctl3.recv(1) != b"":
    raise SystemExit("client did not close failed CONNECT")
ctl3.close()
wait_log("handshake complete", 3, 6.0)
print("phase2 tcp connect reconnect ok")

# 重连后的会话上, 旧 UDP 关联仍能收发.
udp_echo(relay1, b"phase2-udp-after-reconnect")
print("phase2 udp still ok")
ctl1.close()
ctl2.close()
PY
if [ $? -ne 0 ]; then
  bad "socks5 on-demand reconnect driver"
  cat "$TMP/test.out" >&2
  tail -20 "$TMP/client.log" >&2
  exit 1
fi
while IFS= read -r line; do
  ok "$line"
done <"$TMP/test.out"

CHS=$(grep -c "handshake complete" "$TMP/client.log")
[ "${CHS:-0}" -ge 3 ] &&
  ok "client re-handshook on both local triggers (handshake=$CHS)" ||
  bad "client re-handshook on both local triggers" "handshake=$CHS"
grep -q "local TCP CONNECT; reconnecting" "$TMP/client.log" &&
  ok "local TCP CONNECT triggered reconnect" ||
  bad "local TCP CONNECT triggered reconnect"
grep -q "local traffic; reconnecting" "$TMP/client.log" &&
  ok "local UDP traffic triggered reconnect" ||
  bad "local UDP traffic triggered reconnect"
if grep -qiE "key confirmation|auth fail|rx_auth_fail [1-9]" \
  "$TMP/server.log" "$TMP/client.log"; then
  bad "no authentication failures on either end"
else
  ok "no authentication failures on either end"
fi
if kill -0 "$CLI_PID" 2>/dev/null && kill -0 "$SRV_PID" 2>/dev/null; then
  ok "both ends stayed alive"
else
  bad "both ends stayed alive"
fi

if [ "$fail" -ne 0 ]; then
  echo "regress-reconnect-socks: FAIL" >&2
  echo "--- client ---" >&2
  tail -20 "$TMP/client.log" >&2
  echo "--- server ---" >&2
  tail -20 "$TMP/server.log" >&2
  exit 1
fi
echo "regress-reconnect-socks: PASS"
