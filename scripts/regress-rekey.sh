#!/bin/bash
#
# 无缝 rekey 回归 (无 root 版): 周期性换代不能中断一条流.
#
# 两轮, 同一套断言, 只差在链路质量:
#   clean  --sim-loss 0    业务包必须一个不丢, rekey 每次都成功.
#   lossy  --sim-loss 0.2  两端各丢 20% 的片, 业务包仍必须基本全到, 且
#                          rekey 不能把会话打回原形.
#
# 为什么用 SOCKS5 入口而不是静态映射: 客户端的 [socks5] 面板是唯一同时暴露
# outer(外层掩码失败) 与 bad(信封解析失败) 的地方 — 而 rekey 最典型的失败形态
# 就是"旧代的帧被当成掩码损坏". 这两个数必须能看见.
#
# 每次 rekey 周期 2s, 跑 ~12s, 期望至少 3 次成功提升. 握手帧不经过 --sim-loss
# (那是片级丢包模拟器), 所以 fallback 必须为 0 — 如果它非 0, 说明提升路径本身
# 有问题, 而不是链路差.
#
# bash scripts/regress-rekey.sh
# 端口可覆盖: GA_RK_SRV / GA_RK_SOCKS / GA_RK_TGT / GA_RK_SRV2 ...

set -uo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

BIN=${GA_BIN:-./build/ga}
[ -x "$BIN" ] || {
  echo "regress-rekey: $BIN missing, build first" >&2
  exit 2
}
command -v python3 >/dev/null || {
  echo "regress-rekey: python3 required" >&2
  exit 2
}

REKEY_MS=${GA_RK_MS:-2000}
PACKETS=${GA_RK_PACKETS:-80}
fail=0
PSK=$(openssl rand -hex 32)

ok() { printf '  %-56s ok\n' "$1"; }
bad() {
  printf '  %-56s FAIL (%s)\n' "$1" "${2:-}"
  fail=1
}

field() {
  # 从一行面板里取 <name> 后面的数字.
  sed -n "s/.*[^a-z]$1 \([0-9]*\).*/\1/p" <<<"$2"
}

cleanup_group() {
  # shellcheck disable=SC2086
  kill ${TGT_PID:-} ${SRV_PID:-} ${CLI_PID:-} 2>/dev/null
  wait 2>/dev/null
  TGT_PID=""
  SRV_PID=""
  CLI_PID=""
  if [ -n "${GA_RK_KEEP:-}" ]; then
    echo "  (kept logs in $TMP)"
    TMP=""
    return
  fi
  [ -n "${TMP:-}" ] && rm -rf "$TMP"
}

run_group() {
  local name=$1
  local loss=$2
  local srv_port=$3
  local socks_port=$4
  local tgt_port=$5
  TMP=$(mktemp -d)
  local srv_log=$TMP/server.log
  local cli_log=$TMP/client.log
  local tgt_log=$TMP/target.log

  echo "── group: $name (sim-loss $loss, rekey ${REKEY_MS}ms) ──"

  python3 - "$tgt_port" >"$tgt_log" 2>&1 <<'PY' &
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('127.0.0.1', int(sys.argv[1])))
while True:
    d, a = s.recvfrom(70000)
    s.sendto(d, a)
PY
  TGT_PID=$!

  stdbuf -oL "$BIN" tunnel-server --listen "$srv_port" --bind 127.0.0.1 \
    --cable udp --psk-hex "$PSK" --relay --relay-bind 127.0.0.1 \
    --rekey-ms "$REKEY_MS" --sim-loss "$loss" \
    --stats-ms 500 --log-ms 500 --idle-ms 20000 >"$srv_log" 2>&1 &
  SRV_PID=$!
  sleep 0.6

  stdbuf -oL "$BIN" tunnel-client --peer "127.0.0.1:$srv_port" --cable udp \
    --psk-hex "$PSK" --fec --socks5 "127.0.0.1:$socks_port" \
    --rekey-ms "$REKEY_MS" --sim-loss "$loss" \
    --stats-ms 500 --log-ms 500 --idle-ms 20000 >"$cli_log" 2>&1 &
  CLI_PID=$!

  local relay_port=""
  for _ in $(seq 1 40); do
    relay_port=$(grep -oE "udp relay 127\.0\.0\.1:[0-9]+" "$cli_log" |
      head -1 | cut -d: -f2)
    grep -q "handshake complete" "$cli_log" && [ -n "$relay_port" ] && break
    sleep 0.25
  done
  if [ -z "$relay_port" ]; then
    bad "$name: client reached the relay port" "no banner/handshake"
    tail -5 "$cli_log" >&2
    cleanup_group
    return
  fi

  # 80 个包 × 100ms ≈ 8s, 之后留 4s 让至少 5 次 rekey 发生并让面板刷新.
  python3 - "$relay_port" "$tgt_port" "$PACKETS" <<'PY'
import socket, struct, sys, time
relay, tgt, n = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
dst = b'\x01' + socket.inet_aton('127.0.0.1') + struct.pack('!H', tgt)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for i in range(n):
    body = b'%04d' % i + b'x' * 180
    s.sendto(b'\x00\x00\x00' + dst + body, ('127.0.0.1', relay))
    time.sleep(0.1)
PY
  sleep 4

  local panel
  panel=$(grep -E '^\[socks5\]' "$cli_log" | tail -1)
  local up down badpkts outer
  up=$(field up "$panel")
  down=$(field down "$panel")
  badpkts=$(field bad "$panel")
  outer=$(field outer "$panel")

  local rk
  rk=$(grep -oE '\[rekey\] started [0-9]+  promoted [0-9]+  fallback [0-9]+' \
    "$cli_log" | tail -1)
  local started promoted fallback
  started=$(awk '{print $3}' <<<"$rk")
  promoted=$(awk '{print $5}' <<<"$rk")
  fallback=$(awk '{print $7}' <<<"$rk")
  local promoted_logs
  promoted_logs=$(grep -c 'promoted to the new generation' "$cli_log")

  printf '%s\n' "  panel: ${panel:-<none>}"
  [ -n "$panel" ] && ok "$name: client panel printed" ||
    bad "$name: client panel printed"

  [ "${up:-0}" = "$PACKETS" ] &&
    ok "$name: all $PACKETS payloads went up (up=$up)" ||
    bad "$name: all payloads went up" "up=${up:-?}"

  if [ "$loss" = "0" ]; then
    [ "${down:-0}" = "$PACKETS" ] &&
      ok "$name: every echo came back (down=$down)" ||
      bad "$name: every echo came back" "down=${down:-?}"
  else
    # 副本数从 0 起步, 靠观测到的丢包往上加: 丢包是突然压上来的, 前 1~2 秒
    # 还没有副本, 那一段的包救不回来 (20% 双向丢包下约 5 个). 实测 95%,
    # 下界取 90%; 不开 FEC 时只剩 (1-20%)² ≈ 64%, 仍然区分得开.
    local need=$((PACKETS * 90 / 100))
    [ "${down:-0}" -ge "$need" ] &&
      ok "$name: echoes survived 20% loss (down=$down >= $need)" ||
      bad "$name: echoes survived 20% loss" "down=${down:-?} < $need"
  fi

  [ "${badpkts:-1}" = 0 ] &&
    ok "$name: no malformed envelopes" ||
    bad "$name: no malformed envelopes" "bad=${badpkts:-?}"

  [ "${outer:-1}" = 0 ] &&
    ok "$name: no outer-header failures (outer=$outer)" ||
    bad "$name: no outer-header failures" "outer=${outer:-?}"

  [ "${started:-0}" -ge 3 ] 2>/dev/null &&
    ok "$name: at least 3 rekeys started (started=$started)" ||
    bad "$name: at least 3 rekeys started" "started=${started:-?}"

  [ "${promoted_logs:-0}" -ge 3 ] 2>/dev/null &&
    ok "$name: at least 3 generations promoted (promoted=$promoted_logs)" ||
    bad "$name: at least 3 generations promoted" \
      "promoted=${promoted_logs:-?}"

  [ "${fallback:-1}" = 0 ] &&
    ok "$name: no rekey fell back (fallback=$fallback)" ||
    bad "$name: no rekey fell back" "fallback=${fallback:-?}"

  [ "${promoted:-0}" -ge 3 ] 2>/dev/null &&
    ok "$name: panel reports promotions (promoted=$promoted)" ||
    bad "$name: panel reports promotions" "promoted=${promoted:-?}"

  if grep -qiE "key confirmation|auth fail|rx_auth_fail [1-9]" \
    "$srv_log" "$cli_log"; then
    bad "$name: no authentication failures on either end"
  else
    ok "$name: no authentication failures on either end"
  fi

  if ! kill -0 "$CLI_PID" 2>/dev/null || ! kill -0 "$SRV_PID" 2>/dev/null; then
    bad "$name: both ends stayed alive through rekey"
  else
    ok "$name: both ends stayed alive through rekey"
  fi

  local srv_rk
  srv_rk=$(grep -oE '\[rekey\] init [0-9]+  promoted [0-9]+  failed [0-9]+' \
    "$srv_log" | tail -1)
  printf '%s\n' "  server: ${srv_rk:-<none>}"
  [ -n "$srv_rk" ] && ok "$name: server rekey panel printed" ||
    bad "$name: server rekey panel printed"

  cleanup_group
}

trap cleanup_group EXIT

run_group clean 0 "${GA_RK_SRV:-40461}" "${GA_RK_SOCKS:-15091}" \
  "${GA_RK_TGT:-15011}"
run_group lossy 0.2 "${GA_RK_SRV2:-40462}" "${GA_RK_SOCKS2:-15092}" \
  "${GA_RK_TGT2:-15012}"

if [ "$fail" -ne 0 ]; then
  echo "regress-rekey: FAIL" >&2
  exit 1
fi
echo "regress-rekey: PASS"
