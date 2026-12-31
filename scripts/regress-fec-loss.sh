#!/bin/bash
#
# 回归: 丢包率变化时, FEC 倍率要自己跟上去, 也要自己退回来 (需要 root + netns + tc).
#
# 形状: 客户端 --fec (relay-class=stream, 服务端跟随握手), 一条持续业务流穿过
# 隧道, 网线分三段:
#   1) 干净链路: m 从初值 0 起就一直不动, 倍率停在 1.0x 附近
#   2) 双向 netem 丢 10%: m 必须升到 >0, 面板 loss 命中 10% 附近
#   3) 撤掉丢包: m 必须重新回到 0, 面板 loss 明显回落
#
# 为什么三段都要断言: 只测"丢包时加冗余"会漏掉减冗余的迟滞写错 (倍率卡在高档),
# 只测干净链路会漏掉加不上去 (反馈没有驱动到 BlockSender). 两端各有一个控制环
# (各自管自己的发送方向), 所以客户端与服务端面板都要看.
#
# 面板字段:
#   loss = 对端观测经慢 EWMA 平滑的 pre-FEC 擦除率
#   amp  = 累计上线字节 / 载荷字节 (含片头, tag, 校验片)
#   red  = m/k, mchg = 倍率变更次数 (累计)
#
# 初始握手在装 tc 之前完成: fakeTCP 的 SYN 重传是秒级, 先压丢包就成了赌握手.
#
# 用法: sudo scripts/regress-fec-loss.sh [build/ga]
# 无 tc 时明确跳过 (exit 0).

set -u

cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

BIN=${1:-build/ga}
if [ ! -x "$BIN" ]; then
  echo "no binary: $BIN (先 cmake --build build)" >&2
  exit 2
fi
BIN=$(readlink -f "$BIN")
LAB=./scripts/netns-lab.sh

PORT=${GA_FECLOSS_PORT:-4058}
ECHO_PORT=${GA_FECLOSS_ECHO:-9099}
FWD_PORT=${GA_FECLOSS_FWD:-27028}
LOSS=${GA_FECLOSS_LOSS:-10}
# 业务流参数: 300 包/秒 x 1000B ≈ 2.4Mbps. 慢 EWMA 的时间常数是 512 片,
# 低于这个速率时排队与收敛都会变慢, 面板上的 loss 会追不上段边界.
PPS=${GA_FECLOSS_PPS:-300}
PKT=${GA_FECLOSS_PKT:-1000}
CLEAN_S=${GA_FECLOSS_CLEAN_S:-10}
LOSS_S=${GA_FECLOSS_LOSS_S:-12}
RECOVER_S=${GA_FECLOSS_RECOVER_S:-16}
IP_SRV=${IP_SRV:-10.99.0.1}
IP_CLI=${IP_CLI:-10.99.0.2}
NS_SRV=${GA_NS_SRV:-ga-srv}
NS_CLI=${GA_NS_CLI:-ga-cli}

if [ "$(id -u)" -ne 0 ]; then
  echo "需要 root(netns + tc + raw socket): sudo $0 $BIN" >&2
  exit 2
fi
if ! command -v tc >/dev/null; then
  echo "SKIP: 没有 tc (iproute2 netem), 无法制造真实丢包" >&2
  exit 0
fi
command -v python3 >/dev/null || {
  echo "需要 python3" >&2
  exit 2
}
[ -x "$LAB" ] || {
  echo "missing $LAB" >&2
  exit 2
}

RUNDIR=$(mktemp -d /tmp/ga-regress-fec-loss.XXXXXX)
SRV=""
CLI=""
ECHO_PID=""
SEND_PID=""
cleanup() {
  for pid in "$CLI" "$SRV" "$ECHO_PID" "$SEND_PID"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null && wait "$pid" 2>/dev/null
  done
  "$LAB" down >/dev/null 2>&1 || true
  rm -rf "$RUNDIR"
}
trap cleanup EXIT

"$LAB" up >/dev/null || exit 2
GA_PORT="$PORT" "$LAB" rstdrop both >/dev/null

"$BIN" keygen --out "$RUNDIR/psk" >/dev/null || exit 2

ip netns exec "$NS_SRV" "$BIN" socks-probe echo --bind "$IP_SRV" \
  --port "$ECHO_PORT" --seconds 300 >"$RUNDIR/echo.log" 2>&1 &
ECHO_PID=$!
ip netns exec "$NS_SRV" "$BIN" tunnel-server --listen "$PORT" --bind 0.0.0.0 \
  --relay --relay-bind4 127.0.0.1 \
  --psk-file "$RUNDIR/psk" \
  --stats-ms 500 --log-ms 500 --idle-ms 20000 >"$RUNDIR/server.log" 2>&1 &
SRV=$!
sleep 0.5

ip netns exec "$NS_CLI" "$BIN" tunnel-client --peer "$IP_SRV:$PORT" \
  --fec --fec-m 3 --relay-class stream --psk-file "$RUNDIR/psk" \
  --timeout-ms 15000 --idle-ms 20000 --stats-ms 500 --log-ms 500 \
  --udp-forward "127.0.0.1:$FWD_PORT=$IP_SRV:$ECHO_PORT" \
  >"$RUNDIR/client.log" 2>&1 &
CLI=$!

for _ in $(seq 1 150); do
  grep -q "handshake complete" "$RUNDIR/client.log" 2>/dev/null && break
  sleep 0.1
done
if ! grep -q "handshake complete" "$RUNDIR/client.log"; then
  echo "FAIL: 客户端没有完成初始握手" >&2
  tail -n 8 "$RUNDIR/client.log" >&2
  exit 1
fi

# 持续业务流. 三段都在发包: 面板的 loss 与 m 只在有块结算与反馈时才动,
# 静默期测不到控制环. 时长比三段总和多 2s, 让撤掉丢包后的最后几个包也走完.
TOTAL_S=$((CLEAN_S + LOSS_S + RECOVER_S + 2))
ip netns exec "$NS_CLI" python3 - "$FWD_PORT" "$PPS" "$PKT" "$TOTAL_S" \
  >"$RUNDIR/sender.out" 2>&1 <<'PY' &
import socket
import sys
import time

port = int(sys.argv[1])
pps = int(sys.argv[2])
size = int(sys.argv[3])
seconds = float(sys.argv[4])

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.setblocking(False)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
body = b"x" * max(1, size - 8)
echoed = set()
sent = 0
deadline = time.time() + seconds
next_send = time.time()
while time.time() < deadline:
    now = time.time()
    if now >= next_send:
        try:
            sock.sendto(b"%08d" % sent + body, ("127.0.0.1", port))
            sent += 1
        except OSError:
            pass
        next_send += 1.0 / pps
        if next_send < now:
            next_send = now
    try:
        while True:
            data, _ = sock.recvfrom(4096)
            if len(data) >= 8 and data[:8].isdigit():
                echoed.add(int(data[:8]))
    except BlockingIOError:
        pass
    time.sleep(0.001)
print("%d %d" % (sent, len(echoed)))
PY
SEND_PID=$!

# 面板 -> "loss amp m k mchg". 找不到行时各字段为 NA, 断言按失败处理,
# 不把"没打到面板"读成"数值是 0".
snap() {
  local log=$1 pat=$2 line loss amp m k mchg
  line=$(grep -E "$pat" "$log" | grep -F ' loss ' | tail -1)
  loss=$(sed -n 's/.* loss[[:space:]]*\([0-9][0-9.]*\)%.*/\1/p' <<<"$line")
  amp=$(sed -n 's/.* amp \([0-9][0-9.]*\)x.*/\1/p' <<<"$line")
  m=$(sed -n 's/.* red m=\([0-9]*\)\/\([0-9]*\).*/\1/p' <<<"$line")
  k=$(sed -n 's/.* red m=\([0-9]*\)\/\([0-9]*\).*/\2/p' <<<"$line")
  mchg=$(grep -oE 'mchg [0-9]+' "$log" | tail -1 | awk '{print $2}')
  printf '%s %s %s %s %s\n' "${loss:-NA}" "${amp:-NA}" \
    "${m:-NA}" "${k:-NA}" "${mchg:-NA}"
}

le() { awk -v a="$1" -v b="$2" 'BEGIN { exit !(a <= b) }'; }
ge() { awk -v a="$1" -v b="$2" 'BEGIN { exit !(a >= b) }'; }

int_ge() {
  case "$1" in
    '' | NA | *[!0-9]*) return 1 ;;
  esac
  [ "$1" -ge "$2" ]
}

fail=0
note_fail() {
  echo "FAIL[$1]: $2"
  fail=1
}

# 干净链路: m 必须已降到 0, 倍率回落, 慢 EWMA 的 loss 接近 0.
assert_clean() {
  local side=$1 loss=$2 amp=$3 m=$4 k=$5 mchg=$6
  printf '  %-6s clean:    loss %s%%  amp %sx  red m=%s/%s  mchg %s\n' \
    "$side" "$loss" "$amp" "$m" "$k" "$mchg"
  if [ "$loss" = "NA" ] || ! le "$loss" 1.5; then
    note_fail "$side-clean" "loss=$loss 不在 0 附近 (没测到, 或干净链路上仍报丢包)"
  fi
  if [ "$m" != "0" ]; then
    note_fail "$side-clean" "m=$m 没有降到 0 (减冗余路径没跑通)"
  fi
  if [ "$amp" = "NA" ] || ! le "$amp" 1.20; then
    note_fail "$side-clean" "amp=$amp 没有回落到 1.0x 附近"
  fi
  # m 初值就是 0: 干净链路上换档次数必须还是 0, 动了就是控制环被噪声推着走.
  if [ "$mchg" != "0" ]; then
    note_fail "$side-clean" "mchg=$mchg, 干净链路上不该换档"
  fi
}

# 10% 丢包: m 必须升上去, 面板 loss 命中, 累计倍率明显高于 clean 段.
assert_loss() {
  local side=$1 loss=$2 amp=$3 m=$4 k=$5 mchg=$6 amp_before=$7
  printf '  %-6s loss %s%%: loss %s%%  amp %sx  red m=%s/%s  mchg %s\n' \
    "$side" "$LOSS" "$loss" "$amp" "$m" "$k" "$mchg"
  int_ge "$m" 1 || note_fail "$side-loss" "m=$m, 丢包升上来后仍然不加冗余"
  local low high
  low=$(awk -v p="$LOSS" 'BEGIN { print p * 0.5 }')
  high=$(awk -v p="$LOSS" 'BEGIN { print p * 1.5 }')
  if [ "$loss" = "NA" ] || ! ge "$loss" "$low" || ! le "$loss" "$high"; then
    note_fail "$side-loss" "loss=$loss 不在 ${LOSS}% 的 0.5x..1.5x 区间"
  fi
  if [ "$amp" = "NA" ] || ! ge "$amp" 1.12; then
    note_fail "$side-loss" "amp=$amp 没有随校验片上升"
  fi
  if [ "$amp_before" = "NA" ] || [ "$amp" = "NA" ]; then
    note_fail "$side-loss" "缺少 clean 段倍率, 无法比较"
  elif ! ge "$amp" "$(awk -v a="$amp_before" 'BEGIN { print a + 0.05 }')"; then
    note_fail "$side-loss" "amp=$amp 没有比 clean 段 $amp_before 高出 0.05x"
  fi
  int_ge "$mchg" 1 || note_fail "$side-loss" "mchg=$mchg, 没有观察到加冗余"
}

# 撤掉丢包: m 必须退回去, loss 明显回落, mchg 至少再 +1.
assert_recover() {
  local side=$1 loss=$2 amp=$3 m=$4 k=$5 mchg=$6 loss_before=$7 mchg_before=$8
  printf '  %-6s recover:  loss %s%%  amp %sx  red m=%s/%s  mchg %s\n' \
    "$side" "$loss" "$amp" "$m" "$k" "$mchg"
  if [ "$m" != "0" ]; then
    note_fail "$side-recover" "m=$m 没有退回 0 (减冗余迟滞或反馈路径卡住)"
  fi
  if [ "$loss" = "NA" ] || [ "$loss_before" = "NA" ]; then
    note_fail "$side-recover" "缺少 loss 样本"
  elif ! awk -v a="$loss" -v b="$loss_before" \
    'BEGIN { exit !(a < b * 0.4) }'; then
    note_fail "$side-recover" "loss=$loss 没有从 $loss_before 明显回落"
  fi
  if int_ge "$mchg_before" 1; then
    int_ge "$mchg" "$((mchg_before + 1))" ||
      note_fail "$side-recover" "mchg=$mchg 没有比 $mchg_before 再多一次"
  else
    note_fail "$side-recover" "前一段没有切换记录, 无法验证退回"
  fi
}

sleep "$CLEAN_S"
read -r CA_L CA_AMP CA_M CA_K CA_MCHG < <(snap "$RUNDIR/client.log" '^\[client FEC ')
read -r SA_L SA_AMP SA_M SA_K SA_MCHG < <(snap "$RUNDIR/server.log" '^\[srv[0-9]+ FEC ')

# 装丢包. 双向都装: 客户端的发送侧由服务端观测, 服务端的发送侧由客户端观测,
# 只压一个方向会让两端的控制环看到不同的链路.
ip netns exec "$NS_SRV" tc qdisc add dev gsrv0 root netem loss "${LOSS}%"
ip netns exec "$NS_CLI" tc qdisc add dev gcli0 root netem loss "${LOSS}%"
sleep "$LOSS_S"
read -r CB_L CB_AMP CB_M CB_K CB_MCHG < <(snap "$RUNDIR/client.log" '^\[client FEC ')
read -r SB_L SB_AMP SB_M SB_K SB_MCHG < <(snap "$RUNDIR/server.log" '^\[srv[0-9]+ FEC ')

ip netns exec "$NS_SRV" tc qdisc del dev gsrv0 root 2>/dev/null || true
ip netns exec "$NS_CLI" tc qdisc del dev gcli0 root 2>/dev/null || true
sleep "$RECOVER_S"
read -r CC_L CC_AMP CC_M CC_K CC_MCHG < <(snap "$RUNDIR/client.log" '^\[client FEC ')
read -r SC_L SC_AMP SC_M SC_K SC_MCHG < <(snap "$RUNDIR/server.log" '^\[srv[0-9]+ FEC ')

echo "  fec:       on  k=${CB_K:-?}  初值 m=0  双向丢包 ${LOSS}%"
assert_clean client "$CA_L" "$CA_AMP" "$CA_M" "$CA_K" "$CA_MCHG"
assert_clean server "$SA_L" "$SA_AMP" "$SA_M" "$SA_K" "$SA_MCHG"
assert_loss client "$CB_L" "$CB_AMP" "$CB_M" "$CB_K" "$CB_MCHG" "$CA_AMP"
assert_loss server "$SB_L" "$SB_AMP" "$SB_M" "$SB_K" "$SB_MCHG" "$SA_AMP"
assert_recover client "$CC_L" "$CC_AMP" "$CC_M" "$CC_K" "$CC_MCHG" \
  "$CB_L" "$CB_MCHG"
assert_recover server "$SC_L" "$SC_AMP" "$SC_M" "$SC_K" "$SC_MCHG" \
  "$SB_L" "$SB_MCHG"

# 业务回程: FEC 负责可靠性, 10% 片擦除下连续流应几乎全回. 阈值留 10% 余量,
# 拦住"控制环动起来了但链路已经不可用"这种假通过.
wait "$SEND_PID" 2>/dev/null
SEND_PID=""
read -r SENT ECHOED <"$RUNDIR/sender.out" 2>/dev/null || true
SENT=${SENT:-0}
ECHOED=${ECHOED:-0}
NEED=$((SENT * 90 / 100))
if [ "$SENT" -gt 0 ] && [ "$ECHOED" -ge "$NEED" ]; then
  echo "  business:  $ECHOED/$SENT >= $NEED  ok"
else
  note_fail business "回程 $ECHOED/$SENT < $NEED"
fi

if ! kill -0 "$CLI" 2>/dev/null || ! kill -0 "$SRV" 2>/dev/null; then
  note_fail alive "有进程退出"
else
  echo "  alive:     both ends survived the loss swing ok"
fi

if [ "$fail" -eq 0 ]; then
  echo "PASS: 干净 → ${LOSS}% 丢包 → 干净, 两端 FEC 倍率各自自动加码与退回"
fi
exit "$fail"
