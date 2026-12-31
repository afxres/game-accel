#!/bin/bash
#
# 回归: 动态 UDP 出口的 full-cone 语义.
#
# 验两件事 (任何一条退化都会让对端看到的 NAT 类型改变, 且通常无报错):
# 1. 端点无关映射: 同一本地 UDP 源先后打两个不同目标 (不同 IP 和端口),
#    两个目标观测到的出口 IP:端口必须相同, 且两端流表只占 1 条流.
# 2. 端点无关过滤: 一个从未被本端联系过的第三方直接向该出口端口发一个
#    datagram, 必须原样到达本地源 (信封源地址是第三方); 本地回给它时
#    仍然从同一个出口端口出去.
# 3. IPv6 出口同样满足以上两条: 同一本地源切到两个 ::1 目标 (触发同一流
#    的出口 socket 按族重建) 看到同一出口 [::1]:端口; 未联系过的 IPv6
#    第三方直接打该出口端口, 本地源收到且回包仍从同一出口端口出去.
#
# 全程在 127.0.0.0/8 与 ::1 回环上用 --cable udp 跑, 不需要 root 或 netns.
# 用法: bash scripts/regress-fullcone.sh [build/ga]
# 端口可覆盖: GA_FC_SRV=40431 GA_FC_SOCKS=15091
#             GA_FC_TGT_A=15101 GA_FC_TGT_B=15102
#             GA_FC_TGT6_A=15103 GA_FC_TGT6_B=15104

set -uo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/regress-lib.sh"

cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

BIN=${GA_BIN:-./build/ga}
[ -x "$BIN" ] || {
  echo "regress-fullcone: $BIN missing, build first" >&2
  exit 2
}
command -v python3 >/dev/null || {
  echo "regress-fullcone: python3 required for the probe" >&2
  exit 2
}

PORT_SRV=${GA_FC_SRV:-40431}
PORT_SOCKS=${GA_FC_SOCKS:-15091}
PORT_TGT_A=${GA_FC_TGT_A:-15101}
PORT_TGT_B=${GA_FC_TGT_B:-15102}
PORT_TGT6_A=${GA_FC_TGT6_A:-15103}
PORT_TGT6_B=${GA_FC_TGT6_B:-15104}

TMP=$(mktemp -d)
SRV_LOG=$TMP/server.log
CLI_LOG=$TMP/client.log
RESULT=$TMP/result
RESULT_ERR=$TMP/result.err
PSK=$(openssl rand -hex 32)
fail=0

cleanup() {
  # shellcheck disable=SC2086
  kill ${SRV_PID:-} ${CLI_PID:-} 2>/dev/null
  wait 2>/dev/null
  rm -rf "$TMP"
}
trap cleanup EXIT

stdbuf -oL "$BIN" tunnel-server --listen "$PORT_SRV" --bind 127.0.0.1 \
  --cable udp --psk-hex "$PSK" --relay --relay-bind4 127.0.0.1 \
  --relay-bind6 ::1 \
  --stats-ms 200 --log-ms 200 --idle-ms 20000 >"$SRV_LOG" 2>&1 &
SRV_PID=$!
sleep 0.5

stdbuf -oL "$BIN" tunnel-client --peer "127.0.0.1:$PORT_SRV" --cable udp \
  --psk-hex "$PSK" --socks5 "127.0.0.1:$PORT_SOCKS" \
  --stats-ms 200 --log-ms 200 --idle-ms 20000 >"$CLI_LOG" 2>&1 &
CLI_PID=$!

if ! wait_log "$CLI_LOG" "handshake complete" 10; then
  echo "regress-fullcone: 客户端没有完成握手" >&2
  tail -8 "$CLI_LOG" >&2
  exit 1
fi

if python3 - "$PORT_SOCKS" "$PORT_TGT_A" "$PORT_TGT_B" "$PORT_TGT6_A" "$PORT_TGT6_B" >"$RESULT" 2>"$RESULT_ERR" <<'PY'
import socket
import struct
import sys

socks_port = int(sys.argv[1])
tgt_a = ("127.0.0.1", int(sys.argv[2]))
tgt_b = ("127.0.0.2", int(sys.argv[3]))
tgt6_a = ("::1", int(sys.argv[4]))
tgt6_b = ("::1", int(sys.argv[5]))


def die(msg):
    print("error=%s" % msg, file=sys.stderr)
    sys.exit(1)


# Two targets on different loopback addresses and ports, plus a third party
# that the client never sends to.
ta = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
ta.bind(tgt_a)
ta.settimeout(4.0)
tb = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
tb.bind(tgt_b)
tb.settimeout(4.0)
third = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
third.bind(("127.0.0.3", 0))
third.settimeout(4.0)

ctl = socket.create_connection(("127.0.0.1", socks_port), timeout=6)
ctl.sendall(b"\x05\x01\x00")
if ctl.recv(2) != b"\x05\x00":
    die("greeting rejected")
ctl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
rep = ctl.recv(10)
if len(rep) != 10 or rep[0] != 5 or rep[1] != 0:
    die("associate rejected")
bnd = (socket.inet_ntoa(rep[4:8]), struct.unpack("!H", rep[8:10])[0])
if bnd[0] == "0.0.0.0":
    bnd = ("127.0.0.1", bnd[1])

local = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
local.bind(("127.0.0.1", 0))
local.settimeout(4.0)


def req_header(addr):
    return b"\x00\x00\x00\x01" + socket.inet_aton(addr[0]) + struct.pack("!H", addr[1])


def req_header6(addr):
    return (
        b"\x00\x00\x00\x04"
        + socket.inet_pton(socket.AF_INET6, addr[0])
        + struct.pack("!H", addr[1])
    )


def parse_resp(resp):
    if resp[3] == 1:
        host = socket.inet_ntoa(resp[4:8])
        port = struct.unpack("!H", resp[8:10])[0]
        return host, port, resp[10:]
    if resp[3] == 4:
        host = socket.inet_ntop(socket.AF_INET6, resp[4:20])
        port = struct.unpack("!H", resp[20:22])[0]
        return host, port, resp[22:]
    die("unexpected reply atyp %d" % resp[3])


def recv_matching(want):
    while True:
        d, _ = local.recvfrom(4096)
        if len(d) < 4:
            continue
        hlen = 10 if d[3] == 1 else 22 if d[3] == 4 else -1
        if hlen > 0 and d[hlen:] == want:
            return d


def roundtrip(tgt_sock, tgt_addr, tag):
    payload = b"fc-" + tag
    local.sendto(req_header(tgt_addr) + payload, bnd)
    d, src = tgt_sock.recvfrom(4096)
    if d != payload:
        die("target %s got wrong payload" % tag.decode())
    tgt_sock.sendto(d, src)
    rhost, rport, body = parse_resp(recv_matching(payload))
    if (rhost, rport) != tgt_addr or body != payload:
        die("reply header mismatch for %s" % tag.decode())
    return src


src_a = roundtrip(ta, tgt_a, b"a")
src_b = roundtrip(tb, tgt_b, b"b")
print("exit_a=%s:%d" % src_a)
print("exit_b=%s:%d" % src_b)
print("eim=%d" % (1 if src_a == src_b else 0))

# Unsolicited inbound from an endpoint the client never contacted.
unsolicited = b"fc-third-inbound"
third.sendto(unsolicited, src_a)
rhost, rport, body = parse_resp(recv_matching(unsolicited))
src_ok = (rhost, rport) == third.getsockname() and body == unsolicited
print("eif_inbound=%d" % (1 if src_ok else 0))
if not src_ok:
    print("third_addr=%s:%d" % third.getsockname(), file=sys.stderr)
    print("got_addr=%s:%d" % (rhost, rport), file=sys.stderr)

# Replying to the third party must use the same egress port.
reply = b"fc-third-reply"
local.sendto(req_header(third.getsockname()) + reply, bnd)
d, src = third.recvfrom(4096)
print("eif_reply=%d" % (1 if (d == reply and src == src_a) else 0))

# ── IPv6 exit: same flow, socket switches family, same full-cone rules ──────
ta6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
ta6.bind(tgt6_a)
ta6.settimeout(4.0)
tb6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
tb6.bind(tgt6_b)
tb6.settimeout(4.0)
third6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
third6.bind(("::1", 0))
third6.settimeout(4.0)


def roundtrip6(tgt_sock, tgt_addr, tag):
    payload = b"fc6-" + tag
    local.sendto(req_header6(tgt_addr) + payload, bnd)
    d, src = tgt_sock.recvfrom(4096)
    if d != payload:
        die("target6 %s got wrong payload" % tag.decode())
    tgt_sock.sendto(d, src)
    rhost, rport, body = parse_resp(recv_matching(payload))
    if (rhost, rport) != tgt_addr or body != payload:
        die("reply6 header mismatch for %s" % tag.decode())
    return src[:2]


src6_a = roundtrip6(ta6, tgt6_a, b"a")
src6_b = roundtrip6(tb6, tgt6_b, b"b")
print("exit6_a=[%s]:%d" % (src6_a[0], src6_a[1]))
print("exit6_b=[%s]:%d" % (src6_b[0], src6_b[1]))
print("eim6=%d" % (1 if src6_a == src6_b else 0))

unsolicited6 = b"fc6-third-inbound"
third6.sendto(unsolicited6, src6_a)
rhost, rport, body = parse_resp(recv_matching(unsolicited6))
src_ok6 = (rhost, rport) == third6.getsockname()[:2] and body == unsolicited6
print("eif6_inbound=%d" % (1 if src_ok6 else 0))
if not src_ok6:
    print("third6_addr=%s" % (third6.getsockname(),), file=sys.stderr)
    print("got6_addr=%s:%s" % (rhost, rport), file=sys.stderr)

reply6 = b"fc6-third-reply"
local.sendto(req_header6(third6.getsockname()) + reply6, bnd)
d, src = third6.recvfrom(4096)
print("eif6_reply=%d" % (1 if (d == reply6 and src[:2] == src6_a) else 0))
PY
then
  RC=0
else
  RC=$?
fi

if [ "$RC" -eq 0 ]; then
  ok "full-cone 探针跑完"
else
  bad "full-cone 探针跑完" "rc=$RC $(tail -1 "$RESULT_ERR")"
fi

grep -q '^eim=1$' "$RESULT" &&
  ok "同一本地源打两个目标共用同一出口端口" ||
  bad "同一本地源打两个目标共用同一出口端口" \
    "$(grep -E '^(exit_a|exit_b|eim)=' "$RESULT" | tr '\n' ' ')"

grep -q '^eif_inbound=1$' "$RESULT" &&
  ok "未联系过的第三方入站到达本地源" ||
  bad "未联系过的第三方入站到达本地源" "$(tr '\n' ' ' <"$RESULT")"

grep -q '^eif_reply=1$' "$RESULT" &&
  ok "回给第三方的包仍走同一出口端口" ||
  bad "回给第三方的包仍走同一出口端口" "$(tr '\n' ' ' <"$RESULT")"

grep -q '^eim6=1$' "$RESULT" &&
  ok "IPv6: 同一本地源打两个目标共用同一出口地址端口" ||
  bad "IPv6: 同一本地源打两个目标共用同一出口地址端口" \
    "$(grep -E '^(exit6|eim6)=' "$RESULT" | tr '\n' ' ')"

grep -q '^eif6_inbound=1$' "$RESULT" &&
  ok "IPv6: 未联系过的第三方入站到达本地源" ||
  bad "IPv6: 未联系过的第三方入站到达本地源" "$(tr '\n' ' ' <"$RESULT")"

grep -q '^eif6_reply=1$' "$RESULT" &&
  ok "IPv6: 回给第三方的包仍走同一出口端口" ||
  bad "IPv6: 回给第三方的包仍走同一出口端口" "$(tr '\n' ' ' <"$RESULT")"

sleep 0.5
CPANEL=$(grep -E '^\[socks5\]' "$CLI_LOG" | tail -1)
SPANEL=$(grep -E '^\[srv[0-9]+\]\[relay\]' "$SRV_LOG" | tail -1)
grep -q "flows 1 " <<<"$CPANEL" &&
  ok "客户端流表: 同一本地源只占 1 条流" ||
  bad "客户端流表: 同一本地源只占 1 条流" "$CPANEL"
grep -q "flows 1/96" <<<"$SPANEL" &&
  ok "服务端流表: 同一本地源只占 1 条出口流" ||
  bad "服务端流表: 同一本地源只占 1 条出口流" "$SPANEL"

# 直通中继两端仍打印 [link], 且无 --tcp 时不出现 floss 字段.
CLINK=$(grep -E '^\[client\]\[link\]' "$CLI_LOG" | tail -1)
SLINK=$(grep -E '^\[srv[0-9]+\]\[link\]' "$SRV_LOG" | tail -1)
if [ -n "$CLINK" ] && [ -n "$SLINK" ] &&
  [[ "$CLINK" == *" udp_cap "* && "$CLINK" == *" drop "* && "$CLINK" != *" floss "* ]] &&
  [[ "$SLINK" == *" udp_cap "* && "$SLINK" == *" drop "* && "$SLINK" != *" floss "* ]]; then
  ok "直通中继两端打印 [link] (含 drop, 无 TCP 时不输出 floss)"
else
  bad "直通中继两端打印 [link] (含 drop, 无 TCP 时不输出 floss)" \
    "client=${CLINK:-<none>} server=${SLINK:-<none>}"
fi

echo "--- probe ---"
cat "$RESULT"
echo "--- client (tail) ---"
tail -3 "$CLI_LOG"
echo "--- server (tail) ---"
tail -3 "$SRV_LOG"

if [ "$fail" -eq 0 ]; then
  echo "regress-fullcone: PASS"
  exit 0
fi
echo "regress-fullcone: FAIL" >&2
exit 1
