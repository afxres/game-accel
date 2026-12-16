#!/bin/bash
#
# 回归: fakeTCP 的手工发包/收包工具 raw-probe 与 raw-listen.
#
# 这两个命令是排障时最先被拿出来的东西: "网卡到底能不能收到我们手搓的
# IPv4+TCP". raw-probe 往一个没人监听的端口发 SYN, 期望内核回 RST — 那证明
# IP 头, 长度与 TCP 校验和都被一个真实协议栈接受了. --corrupt-checksum 是
# 反向对照: 内核必须因为校验和错误把包丢掉, 否则前面那个 RST 说明不了任何事.
#
# 断言:
#   · raw-listen 收到那一个 SYN;
#   · raw-probe 看到 RST 并退出 0;
#   · 故意写坏 TCP 校验和后没有任何回包, 且退出 0.
#
# 需要 root (netns + raw socket). 用法:
#   sudo scripts/regress-raw-probe.sh [build/ga]

set -u

BIN=${1:-build/ga}
if [ ! -x "$BIN" ]; then
  echo "no binary: $BIN (先 cmake --build build)" >&2
  exit 2
fi
BIN=$(readlink -f "$BIN")
ROOT=$(readlink -f "$(dirname "$0")/..")
LAB="$ROOT/scripts/netns-lab.sh"

PORT=${GA_RAW_PROBE_PORT:-4047}
IP_SRV=${IP_SRV:-10.99.0.1}
NS_SRV=${GA_NS_SRV:-ga-srv}
NS_CLI=${GA_NS_CLI:-ga-cli}

if [ "$(id -u)" -ne 0 ]; then
  echo "需要 root(netns + raw socket): sudo $0 $BIN" >&2
  exit 2
fi
[ -x "$LAB" ] || {
  echo "missing $LAB" >&2
  exit 2
}

RUNDIR=$(mktemp -d /tmp/ga-regress-raw-probe.XXXXXX)
LPID=""
cleanup() {
  if [ -n "$LPID" ]; then
    kill "$LPID" 2>/dev/null || true
    wait "$LPID" 2>/dev/null || true
  fi
  "$LAB" down >/dev/null 2>&1 || true
  rm -rf "$RUNDIR"
}
trap cleanup EXIT

"$LAB" up >/dev/null || exit 2

fail=0
ok() { printf '  %-56s ok\n' "$1"; }
bad() {
  printf '  %-56s FAIL (%s)\n' "$1" "${2:-}"
  fail=1
}

# A. raw-listen 收 SYN, raw-probe 看到内核 RST.
ip netns exec "$NS_SRV" "$BIN" raw-listen --port "$PORT" --count 1 \
  --timeout-ms 4000 >"$RUNDIR/listen.log" 2>&1 &
LPID=$!
sleep 0.3

ip netns exec "$NS_CLI" "$BIN" raw-probe --peer "$IP_SRV:$PORT" \
  --count 1 --timeout-ms 1000 >"$RUNDIR/probe.log" 2>&1
PRC=$?

wait "$LPID"
LRC=$?
LPID=""

if [ "$PRC" -eq 0 ]; then
  ok "raw-probe 退出 0"
else
  bad "raw-probe 退出 0" "rc=$PRC"
fi
if [ "$LRC" -eq 0 ]; then
  ok "raw-listen 退出 0"
else
  bad "raw-listen 退出 0" "rc=$LRC"
fi
grep -q "summary: rx 1 packets" "$RUNDIR/listen.log" &&
  ok "raw-listen 收到 1 个包" || bad "raw-listen 收到 1 个包"
grep -q "verdict: kernel parsed our hand-built IPv4+TCP segment" \
  "$RUNDIR/probe.log" &&
  ok "raw-probe 看到内核 RST" || bad "raw-probe 看到内核 RST"

# B. 校验和写坏: 内核必须静默丢掉, 一个回包都不能有.
ip netns exec "$NS_CLI" "$BIN" raw-probe --peer "$IP_SRV:$PORT" \
  --count 1 --timeout-ms 1000 --corrupt-checksum \
  >"$RUNDIR/corrupt.log" 2>&1
CRC=$?
if [ "$CRC" -eq 0 ]; then
  ok "坏校验和对照退出 0"
else
  bad "坏校验和对照退出 0" "rc=$CRC"
fi
grep -q "verdict: no reply, as expected" "$RUNDIR/corrupt.log" &&
  ok "坏校验和没有任何回包" || bad "坏校验和没有任何回包"

echo "--- raw-probe (tail) ---"
tail -3 "$RUNDIR/probe.log"
echo "--- raw-listen (tail) ---"
tail -3 "$RUNDIR/listen.log"
echo "--- corrupt checksum (tail) ---"
tail -2 "$RUNDIR/corrupt.log"

if [ "$fail" -eq 0 ]; then
  echo "regress-raw-probe: PASS"
  exit 0
fi
echo "regress-raw-probe: FAIL" >&2
exit 1
