#!/bin/bash
#
# Rootless end-to-end regression: SOCKS5 → tunnel → exit relay → target.
#
# Everything runs on 127.0.0.1 with `--cable udp`, so it needs no root, no
# netns and no firewall rules — unlike scripts/netns-lab.sh, which exists
# because fakeTCP cannot be tested on a single host kernel. That makes this the
# cheapest check that the three pieces still fit together:
#
# 1. a 1400-byte payload round-trips (up and down both move);
# 2. a 1600-byte payload is dropped and counted as `trunc`, not forwarded
# with its tail cut off (the silent-truncation bug, see docs/PITFALLS.md 的
# "超长 datagram 被静默截断"一节 — its silent form showed up at the far end
# as an AEAD failure, with `bad 0` and nothing else);
# 3. neither end reports an authentication failure;
# 4. two domain-name envelopes (ATYP=3) are resolved on the exit side and use the
#    DNS cache: the server runs with HOSTALIASES mapping an alias the client
#    cannot resolve; after the first echo the alias file is broken, so the second
#    envelope only succeeds if the exit-side 60s cache is hit.
#
# `--fec` is kept on purpose so the block-mode panel (`[FEC]`) is covered too;
# passthrough mode only prints the `[CABLE]` periodic line.
#
# bash scripts/regress-relay.sh
#
# Exit 1 on any failed expectation. Ports are overridable:
# GA_T_SRV=40421 GA_T_SOCKS=15081 GA_T_TGT=15001

set -uo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/regress-lib.sh"

cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

BIN=${GA_BIN:-./build/ga}
[ -x "$BIN" ] || {
  echo "regress-relay: $BIN missing, build first" >&2
  exit 2
}
command -v python3 >/dev/null || {
  echo "regress-relay: python3 required for the target and the probe" >&2
  exit 2
}

PORT_SRV=${GA_T_SRV:-40421}
PORT_SOCKS=${GA_T_SOCKS:-15081}
PORT_TGT=${GA_T_TGT:-15001}

TMP=$(mktemp -d)
SRV_LOG=$TMP/server.log
CLI_LOG=$TMP/client.log
TGT_LOG=$TMP/target.log
PSK=$(openssl rand -hex 32)
fail=0

cleanup() {
  # shellcheck disable=SC2086
  kill ${TGT_PID:-} ${SRV_PID:-} ${CLI_PID:-} 2>/dev/null
  wait 2>/dev/null
  rm -rf "$TMP"
}
trap cleanup EXIT

# Echo target: replies with the same bytes so the down path is exercised too.
python3 - "$PORT_TGT" >"$TGT_LOG" 2>&1 <<'PY' &
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('127.0.0.1', int(sys.argv[1])))
while True:
    d, a = s.recvfrom(70000)
    print(len(d), flush=True)
    s.sendto(d, a)
PY
TGT_PID=$!

# 只有服务端能解析 gaexitonly (客户端进程没有 HOSTALIASES), 用来证明出口侧解析.
printf 'gaexitonly localhost\n' >"$TMP/hosts"
HOSTALIASES="$TMP/hosts" stdbuf -oL "$BIN" tunnel-server --listen "$PORT_SRV" --bind 127.0.0.1 \
  --cable udp --psk-hex "$PSK" --relay --relay-bind4 127.0.0.1 \
  --stats-ms 500 --log-ms 500 --idle-ms 20000 >"$SRV_LOG" 2>&1 &
SRV_PID=$!
sleep 0.6

stdbuf -oL "$BIN" tunnel-client --peer "127.0.0.1:$PORT_SRV" --cable udp \
  --psk-hex "$PSK" --fec --socks5 "127.0.0.1:$PORT_SOCKS" \
  --stats-ms 500 --log-ms 500 --idle-ms 20000 >"$CLI_LOG" 2>&1 &
CLI_PID=$!

# Handshake + relay port. The banner is printed before the first handshake
# attempt, so both must be present before the probe fires.
RELAY_PORT=""
for _ in $(seq 1 40); do
  RELAY_PORT=$(grep -oE "udp relay 127\.0\.0\.1:[0-9]+" "$CLI_LOG" |
    head -1 | cut -d: -f2)
  grep -q "handshake complete" "$CLI_LOG" && [ -n "$RELAY_PORT" ] && break
  sleep 0.25
done
if [ -z "$RELAY_PORT" ]; then
  echo "regress-relay: client never reached the relay port" >&2
  tail -5 "$CLI_LOG" >&2
  exit 1
fi
sleep 1.5 # let the first stats period pass so the panel has a baseline

python3 - "$RELAY_PORT" "$PORT_TGT" <<'PY'
import socket, struct, sys
relay, tgt = int(sys.argv[1]), int(sys.argv[2])
dst = b'\x01' + socket.inet_aton('127.0.0.1') + struct.pack('!H', tgt)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
# 3+7 bytes of SOCKS5 UDP request header, then the payload.
# 900 与 1400 都在关键类 k=1 的片长以内 (900+16 / 1400+16 ≤ 1427),
# 所以它们走 k=1 关键类 (最多 4 份); 1600 超长, 必须被 trunc 挡掉.
for ch, n in (('A', 1400), ('B', 1600), ('C', 1400), ('D', 900)):
    s.sendto(b'\x00\x00\x00' + dst + ch.encode() * n, ('127.0.0.1', relay))
# 第一条域名信封 (gaexitonly 只有服务端能解析) 触发出口侧解析并写入缓存.
name = b'gaexitonly'
dom = b'\x03' + bytes([len(name)]) + name + struct.pack('!H', tgt)
s.sendto(b'\x00\x00\x00' + dom + b'E' * 100, ('127.0.0.1', relay))
PY
for _ in $(seq 1 50); do
  grep -qx 100 "$TGT_LOG" && break
  sleep 0.1
done
if ! grep -qx 100 "$TGT_LOG"; then
  echo "regress-relay: exit side did not resolve gaexitonly" >&2
  tail -5 "$SRV_LOG" >&2
  exit 1
fi

# 破坏别名映射后再发第二条: 如果重新解析会失败, 只有命中出口侧缓存才能回显.
printf 'gaexitonly no-such-host.invalid\n' >"$TMP/hosts"
python3 - "$RELAY_PORT" "$PORT_TGT" <<'PY'
import socket, struct, sys
relay, tgt = int(sys.argv[1]), int(sys.argv[2])
name = b'gaexitonly'
dom = b'\x03' + bytes([len(name)]) + name + struct.pack('!H', tgt)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.sendto(b'\x00\x00\x00' + dom + b'F' * 101, ('127.0.0.1', relay))
PY
sleep 2.5

# last periodic panel: numbers keep moving, so take the final line.
PANEL=$(grep -E '^\[socks5\]' "$CLI_LOG" | tail -1)

up=$(field "$PANEL" up)
down=$(field "$PANEL" down)
trunc=$(field "$PANEL" trunc)
badpkts=$(field "$PANEL" bad)
outer=$(field "$PANEL" outer)
pad=$(field "$PANEL" pad)

printf '%s\n' "panel: ${PANEL:-<none>}"
[ -n "$PANEL" ] && ok "client panel printed" || bad "client panel printed"

[ "${up:-0}" = 5 ] &&
  ok "five in-MTU payloads went up (3 IPv4 + 2 domain, up=$up)" ||
  bad "five in-MTU payloads went up" "up=${up:-?}"

[ "${down:-0}" -ge 5 ] 2>/dev/null &&
  ok "their echoes came back (down=$down)" ||
  bad "their echoes came back" "down=${down:-?}"

[ "${trunc:-0}" = 1 ] &&
  ok "the 1600-byte payload was dropped as trunc" ||
  bad "the 1600-byte payload was dropped as trunc" "trunc=${trunc:-?}"

[ "${badpkts:-1}" = 0 ] &&
  ok "no malformed envelopes" ||
  bad "no malformed envelopes" "bad=${badpkts:-?}"

[ "${outer:-1}" = 0 ] &&
  ok "no outer-header failures (outer=$outer)" ||
  bad "no outer-header failures" "outer=${outer:-?}"

[ "${pad:-0}" -gt 0 ] 2>/dev/null &&
  ok "control frames carry anonymous pad (pad=$pad)" ||
  bad "control frames carry anonymous pad" "pad=${pad:-?}"

# Target must have seen exactly the three in-MTU payloads, at full length — the
# 1600-byte one is the discriminator: truncating instead of dropping delivered
# it as 1490 bytes with no error anywhere.
grep -qx 1400 "$TGT_LOG" &&
  ok "target saw 1400-byte payloads" ||
  bad "target saw 1400-byte payloads" "$(tr '\n' ' ' <"$TGT_LOG")"
grep -qx 900 "$TGT_LOG" &&
  ok "target saw the 900-byte payload" ||
  bad "target saw the 900-byte payload" "$(tr '\n' ' ' <"$TGT_LOG")"
grep -qx 100 "$TGT_LOG" && grep -qx 101 "$TGT_LOG" &&
  ok "target saw both domain-envelope payloads (exit-side resolve + cache hit)" ||
  bad "target saw both domain-envelope payloads" "$(tr '\n' ' ' <"$TGT_LOG")"
grep -qx 1490 "$TGT_LOG" &&
  bad "target never saw a truncated 1490-byte payload" ||
  ok "target never saw a truncated 1490-byte payload"

SPANEL=$(grep -E '^\[srv[0-9]+\]\[relay\]' "$SRV_LOG" | tail -1)
grep -q "unresolved 0" <<<"$SPANEL" &&
  ok "server reported no unresolved domains" ||
  bad "server reported no unresolved domains" "${SPANEL:-<none>}"

grep -qiE "key confirmation|auth fail|rx_auth_fail [1-9]" "$SRV_LOG" "$CLI_LOG" &&
  bad "no authentication failures on either end" ||
  ok "no authentication failures on either end"

if [ "$fail" -ne 0 ]; then
  echo "regress-relay: FAIL" >&2
  echo "--- client ---" >&2
  tail -20 "$CLI_LOG" >&2
  echo "--- server ---" >&2
  tail -20 "$SRV_LOG" >&2
  exit 1
fi
echo "regress-relay: PASS"
