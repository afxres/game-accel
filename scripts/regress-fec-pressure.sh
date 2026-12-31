#!/bin/bash
#
# Rootless end-to-end regression: stream rate/queue pressure must cap FEC m
# before dropping. Runs on 127.0.0.1 with --cable udp (no root/netns).
#
# Shape:
#   forced stream FEC, k=6, max_m=3, probe max 2Mbps -> UDP stream share 1.4Mbps
#   --sim-loss 0.10 makes LossMonitor raise control m toward 3
#   phase 1 (HIGH_S): 125 pps x 1000B (~1.0Mbps payload):
#     m=0 wire ~1.15Mbps fits under 1.4Mbps; m=3 wire ~1.72Mbps does not.
#     Pressure must cap the effective m at 0, so panel shows red m=0/6,
#     loss >= 5%, mchg >= 1 and capchg >= 1.
#   phase 2 (LOW_S): 60 pps x 1000B (~0.48Mbps):
#     after queue drains and continuous no-pressure hold expires, m must
#     recover while control state was preserved, so red m >= 1 and
#     capchg >= 2.
#
# bash scripts/regress-fec-pressure.sh
# Ports overridable: GA_FECP_PORT / GA_FECP_ECHO / GA_FECP_FWD

set -uo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/regress-lib.sh"

cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

BIN=${GA_BIN:-./build/ga}
[ -x "$BIN" ] || {
  echo "regress-fec-pressure: $BIN missing, build first" >&2
  exit 2
}
command -v python3 >/dev/null || {
  echo "regress-fec-pressure: python3 required" >&2
  exit 2
}

PORT_SRV=${GA_FECP_PORT:-40431}
TGT_PORT=${GA_FECP_ECHO:-9141}
FWD_PORT=${GA_FECP_FWD:-27431}
HIGH_S=${GA_FECP_HIGH_S:-4}
LOW_S=${GA_FECP_LOW_S:-4}
PSK=$(openssl rand -hex 32)

TMP=$(mktemp -d)
SRV_LOG=$TMP/server.log
CLI_LOG=$TMP/client.log
SINK_LOG=$TMP/sink.log
fail=0

cleanup() {
  # shellcheck disable=SC2086
  kill ${SINK_PID:-} ${SRV_PID:-} ${CLI_PID:-} ${SEND_PID:-} 2>/dev/null
  wait 2>/dev/null
  rm -rf "$TMP"
}
trap cleanup EXIT

# UDP sink: receive only, no echo traffic competing with the direction under
# test.
python3 - "$TGT_PORT" >"$SINK_LOG" 2>&1 <<'PY' &
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('127.0.0.1', int(sys.argv[1])))
while True:
    s.recvfrom(65535)
PY
SINK_PID=$!

stdbuf -oL "$BIN" tunnel-server --listen "$PORT_SRV" --bind 127.0.0.1 \
  --cable udp --psk-hex "$PSK" --relay --relay-bind4 127.0.0.1 \
  --stats-ms 500 --log-ms 500 --idle-ms 20000 >"$SRV_LOG" 2>&1 &
SRV_PID=$!
sleep 0.5

stdbuf -oL "$BIN" tunnel-client --peer "127.0.0.1:$PORT_SRV" --cable udp \
  --psk-hex "$PSK" --fec --relay-class stream --fec-m 3 \
  --probe-max-kbps 2000 --sim-loss 0.10 \
  --udp-forward "127.0.0.1:$FWD_PORT=127.0.0.1:$TGT_PORT" \
  --stats-ms 500 --log-ms 500 --idle-ms 20000 >"$CLI_LOG" 2>&1 &
CLI_PID=$!

if ! wait_log "$CLI_LOG" "handshake complete" 8; then
  echo "regress-fec-pressure: client handshake failed" >&2
  tail -8 "$CLI_LOG" >&2
  exit 1
fi

send_load() {
  local pps=$1 seconds=$2
  python3 - "$FWD_PORT" "$pps" "$seconds" <<'PY' &
import socket, sys, time
port, pps, seconds = int(sys.argv[1]), float(sys.argv[2]), float(sys.argv[3])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
body = b'x' * 992
end = time.monotonic() + seconds
next_t = time.monotonic()
seq = 0
while time.monotonic() < end:
    s.sendto(b'%08d' % seq + body, ('127.0.0.1', port))
    seq += 1
    next_t += 1.0 / pps
    delay = next_t - time.monotonic()
    if delay > 0:
        time.sleep(delay)
    else:
        next_t = time.monotonic()
print(seq)
PY
}

fec_first() {
  grep -E '^\[client FEC.*red m=' "$CLI_LOG" 2>/dev/null | tail -1
}
fec_second() {
  grep -E '^\[client FEC.*mchg ' "$CLI_LOG" 2>/dev/null | tail -1
}

# Return "m loss amp mchg_stream capchg" from the latest FEC panel pair.
fec_state() {
  local l1 l2 m loss amp mchg capchg
  l1=$(fec_first)
  l2=$(fec_second)
  [ -n "$l1" ] && [ -n "$l2" ] || return 1
  m=$(sed -n 's/.*red m=\([0-9]*\)\/.*/\1/p' <<<"$l1")
  loss=$(sed -n 's/.* loss[[:space:]]*\([0-9.]*\)%.*/\1/p' <<<"$l1")
  amp=$(sed -n 's/.* amp \([0-9.]*\)x.*/\1/p' <<<"$l1")
  mchg=$(sed -n 's/.*mchg \([0-9]*\)+[0-9]*.*/\1/p' <<<"$l2")
  capchg=$(sed -n 's/.*capchg \([0-9]*\).*/\1/p' <<<"$l2")
  [ -n "$m" ] && [ -n "$loss" ] && [ -n "$amp" ] && [ -n "$mchg" ] || return 1
  printf '%s %s %s %s %s\n' "$m" "$loss" "$amp" "$mchg" "${capchg:-0}"
}

le() { awk -v a="$1" -v b="$2" 'BEGIN { exit !(a <= b) }'; }
ge() { awk -v a="$1" -v b="$2" 'BEGIN { exit !(a >= b) }'; }

# Phase 1: high load. Capture the first panel where control has changed m
# (mchg >= 1) and loss is visible, but effective red m is still 0.
send_load 125 "$HIGH_S" >"$TMP/high.out" 2>&1 &
SEND_PID=$!
HIGH_OK=0
HIGH_LOSS=""
HIGH_AMP=""
HIGH_MCHG=""
HIGH_CAPCHG=""
HIGH_LINE=""
deadline=$((SECONDS + HIGH_S))
while [ "$SECONDS" -lt "$deadline" ]; do
  if state=$(fec_state); then
    read -r m loss amp mchg capchg <<<"$state"
    if [ "$m" = "0" ] && [ "$mchg" -ge 1 ] 2>/dev/null &&
      [ "$capchg" -ge 1 ] 2>/dev/null &&
      ge "$loss" 5 && le "$amp" 1.35; then
      HIGH_OK=1
      HIGH_LOSS=$loss
      HIGH_AMP=$amp
      HIGH_MCHG=$mchg
      HIGH_CAPCHG=$capchg
      HIGH_LINE=$(fec_first)
      break
    fi
  fi
  sleep 0.2
done
wait "$SEND_PID" 2>/dev/null
SEND_PID=""

# Let queued blocks drain before switching to the low-load recovery phase.
sleep 1.5

# Phase 2: low load. Pressure clears; after the continuous-low-pressure hold
# the preserved control m must become effective again.
send_load 60 "$LOW_S" >"$TMP/low.out" 2>&1 &
SEND_PID=$!
LOW_M=""
LOW_CAPCHG=""
LOW_LINE=""
deadline=$((SECONDS + LOW_S + 2))
while [ "$SECONDS" -lt "$deadline" ]; do
  if state=$(fec_state); then
    read -r m loss amp mchg capchg <<<"$state"
    if [ "$m" -ge 1 ] 2>/dev/null && [ "$mchg" -ge 1 ] 2>/dev/null &&
      [ "$capchg" -ge 2 ] 2>/dev/null; then
      LOW_M=$m
      LOW_CAPCHG=$capchg
      LOW_LINE=$(fec_first)
      break
    fi
  fi
  sleep 0.2
done
wait "$SEND_PID" 2>/dev/null
SEND_PID=""

printf '%s\n' "  high panel: ${HIGH_LINE:-<none>}"
printf '%s\n' "  low  panel: ${LOW_LINE:-<none>}"

fail=0
if [ "$HIGH_OK" = "1" ]; then
  ok "pressure caps effective m=0 while loss=$HIGH_LOSS% mchg=$HIGH_MCHG capchg=$HIGH_CAPCHG amp=$HIGH_AMP"
else
  bad "pressure caps effective m=0 (loss>=5%, mchg>=1, capchg>=1, amp<=1.35)" \
    "state=$(fec_state || true)"
fi

if [ -n "$LOW_M" ] && [ "$LOW_M" -ge 1 ] 2>/dev/null; then
  ok "effective m recovers to $LOW_M after pressure clears (capchg=$LOW_CAPCHG)"
else
  bad "effective m recovers after pressure clears (capchg>=2)" \
    "state=$(fec_state || true)"
fi

if grep -q "auth fail" "$CLI_LOG" && ! grep -q "auth 0" "$CLI_LOG"; then
  bad "no auth failure" "client log"
else
  ok "no auth failure"
fi

exit "$fail"
