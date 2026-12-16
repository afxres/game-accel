#!/bin/bash
#
# 回归: fakeTCP 的两条手工诊断命令 tcp-accept / tcp-connect 真的能互通.
#
# 它们不是隧道的一部分, 但共用 carrier/raw_tcp_socket 与 TcpMinState: 三次握手,
# 数据段, 回显, RST 判定都在这里先跑通, 隧道才敢用同一套代码. 以前只有人手在
# 真机上敲, 改坏了没有任何回归会红.
#
# 断言:
#   · 两端都打印 handshake complete;
#   · 客户端 1 发 1 回;
#   · 服务端真的回显了 1 次 (数据段双向都走通);
#   · 两条命令都退出 0.
#
# 需要 root (netns + raw socket) 和 nft. 用法:
#   sudo scripts/regress-raw-tcp.sh [build/ga]

set -u

BIN=${1:-build/ga}
if [ ! -x "$BIN" ]; then
  echo "no binary: $BIN (先 cmake --build build)" >&2
  exit 2
fi
BIN=$(readlink -f "$BIN")
ROOT=$(readlink -f "$(dirname "$0")/..")
LAB="$ROOT/scripts/netns-lab.sh"

PORT=${GA_RAW_TCP_PORT:-4046}
IP_SRV=${IP_SRV:-10.99.0.1}
NS_SRV=${GA_NS_SRV:-ga-srv}
NS_CLI=${GA_NS_CLI:-ga-cli}

if [ "$(id -u)" -ne 0 ]; then
  echo "需要 root(netns + raw socket): sudo $0 $BIN" >&2
  exit 2
fi
if ! command -v nft >/dev/null; then
  echo "regress-raw-tcp: SKIP: no nft (kernel RST 无法屏蔽)" >&2
  exit 0
fi
[ -x "$LAB" ] || {
  echo "missing $LAB" >&2
  exit 2
}

RUNDIR=$(mktemp -d /tmp/ga-regress-raw-tcp.XXXXXX)
APID=""
cleanup() {
  if [ -n "$APID" ]; then
    kill "$APID" 2>/dev/null || true
    wait "$APID" 2>/dev/null || true
  fi
  "$LAB" down >/dev/null 2>&1 || true
  rm -rf "$RUNDIR"
}
trap cleanup EXIT

"$LAB" up >/dev/null || exit 2
# 端口 P 上没有任何真 socket, 内核看到 SYN 会回 RST; 两条命令都靠 raw socket
# 自己握手, 所以必须先把内核的 RST 压掉 — 与隧道回归用的是同一套规则.
GA_PORT="$PORT" "$LAB" rstdrop both >/dev/null

fail=0
ok() { printf '  %-56s ok\n' "$1"; }
bad() {
  printf '  %-56s FAIL (%s)\n' "$1" "${2:-}"
  fail=1
}

ip netns exec "$NS_SRV" "$BIN" tcp-accept --port "$PORT" --count 1 \
  --timeout-ms 8000 >"$RUNDIR/accept.log" 2>&1 &
APID=$!
sleep 0.3

ip netns exec "$NS_CLI" "$BIN" tcp-connect --peer "$IP_SRV:$PORT" \
  --count 1 --timeout-ms 4000 --interval-ms 0 --payload ga-raw-tcp \
  >"$RUNDIR/connect.log" 2>&1
CRC=$?

wait "$APID"
ARC=$?
APID=""

if [ "$CRC" -eq 0 ]; then
  ok "tcp-connect 退出 0"
else
  bad "tcp-connect 退出 0" "rc=$CRC"
fi
if [ "$ARC" -eq 0 ]; then
  ok "tcp-accept 退出 0"
else
  bad "tcp-accept 退出 0" "rc=$ARC"
fi

grep -q "handshake complete" "$RUNDIR/connect.log" &&
  ok "客户端完成握手" || bad "客户端完成握手"
grep -q "handshake complete" "$RUNDIR/accept.log" &&
  ok "服务端完成握手" || bad "服务端完成握手"
grep -q "done: 1 sent, 1 echoed" "$RUNDIR/connect.log" &&
  ok "客户端 1 发 1 回" || bad "客户端 1 发 1 回"
grep -q "echoed 1, state ESTABLISHED" "$RUNDIR/accept.log" &&
  ok "服务端回显 1 次, 状态 ESTABLISHED" || bad "服务端回显 1 次"

echo "--- tcp-connect (tail) ---"
tail -4 "$RUNDIR/connect.log"
echo "--- tcp-accept (tail) ---"
tail -4 "$RUNDIR/accept.log"

if [ "$fail" -eq 0 ]; then
  echo "regress-raw-tcp: PASS"
  exit 0
fi
echo "regress-raw-tcp: FAIL" >&2
exit 1
