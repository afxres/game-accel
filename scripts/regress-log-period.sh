#!/bin/bash
#
# 周期日志收敛回归 (不需要 root):
# 1. --log-ms 控制 journal 面板周期; 显式 1000ms 时 3 秒左右落 2..5 行 CABLE,
#    [CABLE] rtt 只打一个窗口平均值 (不再有 瞬时/平均 斜杠两段);
# 2. 默认 --log-ms 10000 下, 即使 --stats-ms 200, 前 2.5 秒也不应出现周期
#    CABLE 面板; 同时 watch socket 已有可用快照 (实时面板与日志解耦).
#
# bash scripts/regress-log-period.sh [path/to/ga]

set -uo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/regress-lib.sh"

cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

BIN=${GA_BIN:-${1:-./build/ga}}
[ -x "$BIN" ] || {
  echo "regress-log-period: $BIN missing, build first" >&2
  exit 2
}

PSK=$(openssl rand -hex 32)
TMP=$(mktemp -d)
PORT_SRV=${GA_LOG_SRV:-40971}
PORT_SOCKS=${GA_LOG_SOCKS:-15971}
fail=0

cleanup() {
  kill ${SPID:-} ${CPID:-} 2>/dev/null
  wait 2>/dev/null
  rm -rf "$TMP"
}
trap cleanup EXIT

# 阶段 1: log-ms 1000, 3.4 秒内应有多次 CABLE 面板且不带斜杠 rtt.
stdbuf -oL "$BIN" tunnel-server --listen "$PORT_SRV" --bind 127.0.0.1 \
  --cable udp --psk-hex "$PSK" --workers 1 --stats-ms 200 --log-ms 1000 \
  >"$TMP/s1.log" 2>&1 &
SPID=$!
sleep 0.3
stdbuf -oL "$BIN" tunnel-client --peer "127.0.0.1:$PORT_SRV" --cable udp \
  --psk-hex "$PSK" --socks5 "127.0.0.1:$PORT_SOCKS" --stats-ms 200 --log-ms 1000 \
  >"$TMP/c1.log" 2>&1 &
CPID=$!
for _ in $(seq 1 40); do
  grep -q "handshake complete" "$TMP/c1.log" && break
  sleep 0.1
done
grep -q "handshake complete" "$TMP/c1.log" || {
  echo "regress-log-period: handshake never completed" >&2
  tail -5 "$TMP/c1.log" >&2
  exit 1
}
sleep 3.4
kill "$SPID" "$CPID" 2>/dev/null
wait "$SPID" "$CPID" 2>/dev/null
SPID=""
CPID=""

N=$(grep -cE '^\[client CABLE\]' "$TMP/c1.log")
if [ "$N" -ge 2 ] && [ "$N" -le 5 ]; then
  ok "log-ms 1000 周期面板数量 (${N} 行)"
else
  bad "log-ms 1000 周期面板数量 (${N} 行)" "want 2..5"
fi

LAST=$(grep -E '^\[client CABLE\]' "$TMP/c1.log" | tail -1)
if printf '%s' "$LAST" | grep -qE 'rtt [0-9.]+ms([^/]|$)'; then
  ok "rtt 只输出窗口平均"
else
  bad "rtt 只输出窗口平均" "$LAST"
fi
if printf '%s' "$LAST" | grep -qE ' up [0-9.]+(Kbps|Mbps)  down [0-9.]+(Kbps|Mbps)'; then
  ok "up/down 仍按自动单位输出"
else
  bad "up/down 仍按自动单位输出" "$LAST"
fi

NPROC=$(grep -cE '^\[client PROC\]' "$TMP/c1.log")
if [ "$NPROC" -ge 2 ] && [ "$NPROC" -le 5 ]; then
  ok "[PROC] 每日志周期一行 (${NPROC} 行)"
else
  bad "[PROC] 每日志周期一行 (${NPROC} 行)" "want 2..5"
fi
LASTPROC=$(grep -E '^\[client PROC\]' "$TMP/c1.log" | tail -1)
if printf '%s' "$LASTPROC" | grep -qE '^\[client PROC\] cpu ([0-9.]+%|-)  mem ([0-9.]+(B|KB|MB|GB)|-)$'; then
  ok "[PROC] cpu/mem 字段格式"
else
  bad "[PROC] cpu/mem 字段格式" "$LASTPROC"
fi
if grep -qE '^\[server PROC\] cpu ([0-9.]+%|-)  mem ([0-9.]+(B|KB|MB|GB)|-)$' "$TMP/s1.log"; then
  ok "[server PROC] 单独进程级日志行"
else
  bad "[server PROC] 单独进程级日志行" "$(grep -E '^\[server PROC\]' "$TMP/s1.log" | tail -1)"
fi

# 阶段 2: 默认 log-ms (10000) + stats-ms 200. 前 2.5 秒无 CABLE 周期面板,
# 但 watch 仍能读到采样快照.
PORT_SRV=$((PORT_SRV + 1))
PORT_SOCKS=$((PORT_SOCKS + 1))
stdbuf -oL "$BIN" tunnel-server --listen "$PORT_SRV" --bind 127.0.0.1 \
  --cable udp --psk-hex "$PSK" --workers 1 --stats-ms 200 \
  --watch-socket "$TMP/s.sock" >"$TMP/s2.log" 2>&1 &
SPID=$!
sleep 0.3
stdbuf -oL "$BIN" tunnel-client --peer "127.0.0.1:$PORT_SRV" --cable udp \
  --psk-hex "$PSK" --socks5 "127.0.0.1:$PORT_SOCKS" --stats-ms 200 \
  --watch-socket "$TMP/c.sock" >"$TMP/c2.log" 2>&1 &
CPID=$!
for _ in $(seq 1 40); do
  grep -q "handshake complete" "$TMP/c2.log" && break
  sleep 0.1
done
sleep 2.5

N=$(grep -cE '^\[client CABLE\]' "$TMP/c2.log")
if [ "$N" -eq 0 ]; then
  ok "默认 10s 日志周期: 前 2.5 秒不打周期面板"
else
  bad "默认 10s 日志周期: 前 2.5 秒不打周期面板" "got ${N} lines"
fi

if "$BIN" watch --socket "$TMP/c.sock" --once >"$TMP/once.txt" 2>"$TMP/once.err" &&
  grep -q "GA WATCH once" "$TMP/once.txt" &&
  grep -q "client" "$TMP/once.txt" &&
  grep -q "cpu " "$TMP/once.txt" &&
  grep -q "mem " "$TMP/once.txt"; then
  ok "日志静默时 watch 快照仍可用"
else
  bad "日志静默时 watch 快照仍可用" "$(cat "$TMP/once.err")"
fi

kill "$SPID" "$CPID" 2>/dev/null
wait "$SPID" "$CPID" 2>/dev/null
SPID=""
CPID=""

echo "  panel(1000ms): ${LAST:-<none>}"
if [ "$fail" -eq 0 ]; then
  echo "regress-log-period: PASS"
  exit 0
fi
echo "regress-log-period: FAIL" >&2
exit 1
