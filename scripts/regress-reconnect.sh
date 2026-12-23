#!/bin/bash
#
# 回归: 业务闲时断连 + 客户端按需重连.
#
# 这条路径的四件事都没有症状, 所以必须真有回归盯着:
# 1. 两端都健康 (PING/PONG 每秒往返) 但一分钟没有业务帧时, 会话要自己结束 —
#    只按"最后一次认证帧"判活的话, 一条空载隧道会永远开着, 对端的 worker 与
#    端口永远不回收.
# 2. 客户端不能退出: 本地 SOCKS5/静态映射端口必须原地活着. 靠 systemd 重启
#    的做法会让端口消失再出现, 游戏侧看到的是"连接被拒".
# 3. 断开之后不能自己连回去: 空载隧道重新建起来只会白占对端 worker. 客户端
#    要停在"等本地流量"上, 直到真的有人要用.
# 4. 本地第一个包触发建链, 且这个包不能被丢掉: 重连后必须是一条**新**会话
#    (重新解析 --peer, 重新握手, fakeTCP 新 ISN), 而它还得原样走完一个来回.
#    这里用同一个静态映射端口再发一发来验证.
#
# 服务端超时后会回 worker 池; 客户端重连时可能落在旧 worker 尚未释放的槽上,
# 因此第一次连接可能先失败再退避重试, 脚本按"最终通"判定, 不卡次数.
#
# 需要 root (netns + raw socket). 用法:
#   sudo scripts/regress-reconnect.sh [build/ga]
# 可覆盖: GA_RC_BIDLE_MS=2000 GA_RC_PORT=4046

set -u

BIN=${1:-build/ga}
if [ ! -x "$BIN" ]; then
  echo "no binary: $BIN (先 cmake --build build)" >&2
  exit 2
fi
BIN=$(readlink -f "$BIN")
ROOT=$(readlink -f "$(dirname "$0")/..")
LAB="$ROOT/scripts/netns-lab.sh"

PORT=${GA_RC_PORT:-4046}
FWD_PORT=${GA_RC_FWD:-27019}
ECHO_PORT=${GA_RC_ECHO:-9098}
# 2 秒: 足够完成一次收发, 又短到脚本能在几秒内看到两轮会话. 真实默认值是
# 30 分钟, 语义相同.
BIDLE_MS=${GA_RC_BIDLE_MS:-2000}
IP_SRV=${IP_SRV:-10.99.0.1}
IP_CLI=${IP_CLI:-10.99.0.2}
NS_SRV=${GA_NS_SRV:-ga-srv}
NS_CLI=${GA_NS_CLI:-ga-cli}

if [ "$(id -u)" -ne 0 ]; then
  echo "需要 root(netns + raw socket): sudo $0 $BIN" >&2
  exit 2
fi
command -v python3 >/dev/null || {
  echo "需要 python3" >&2
  exit 2
}
[ -x "$LAB" ] || {
  echo "missing $LAB" >&2
  exit 2
}

RUNDIR=$(mktemp -d /tmp/ga-regress-reconnect.XXXXXX)
SRV=""
CLI=""
ECHO_PID=""
cleanup() {
  for pid in "$CLI" "$SRV" "$ECHO_PID"; do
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
  --port "$ECHO_PORT" --seconds 60 >"$RUNDIR/echo.log" 2>&1 &
ECHO_PID=$!
ip netns exec "$NS_SRV" "$BIN" tunnel-server --listen "$PORT" --bind 0.0.0.0 \
  --relay --relay-bind 127.0.0.1 --psk-file "$RUNDIR/psk" \
  --cable faketcp --business-idle-ms "$BIDLE_MS" --idle-ms 20000 \
  --stats-ms 200 --log-ms 200 >"$RUNDIR/server.log" 2>&1 &
SRV=$!
sleep 0.5

ip netns exec "$NS_CLI" "$BIN" tunnel-client --peer "$IP_SRV:$PORT" \
  --cable faketcp --udp-forward "127.0.0.1:$FWD_PORT=$IP_SRV:$ECHO_PORT" \
  --psk-file "$RUNDIR/psk" --business-idle-ms "$BIDLE_MS" --idle-ms 20000 \
  --timeout-ms 5000 --stats-ms 200 --log-ms 200 >"$RUNDIR/client.log" 2>&1 &
CLI=$!

for _ in $(seq 1 100); do
  grep -q "handshake complete" "$RUNDIR/client.log" 2>/dev/null && break
  sleep 0.1
done
if ! grep -q "handshake complete" "$RUNDIR/client.log"; then
  echo "FAIL: 客户端没有完成握手" >&2
  tail -8 "$RUNDIR/client.log" >&2
  exit 1
fi

fail=0
ok() { printf '  %-56s ok\n' "$1"; }
bad() {
  printf '  %-56s FAIL (%s)\n' "$1" "${2:-}"
  fail=1
}

# 一发一收. 第二发在闲过 2 倍 business-idle 之后: 那时客户端应该已经
# 断开并停在"等本地流量"上, 而不是自己连回去.
ping_once() {
  ip netns exec "$NS_CLI" python3 - "$FWD_PORT" "$1" <<'PY'
import socket
import sys

port, tag = int(sys.argv[1]), sys.argv[2].encode()
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(6.0)
s.sendto(tag, ("127.0.0.1", port))
print(1 if s.recvfrom(2048)[0] == tag else 0)
PY
}

# 和 ping_once 一样, 但多打印这一发的往返毫秒数. 冷启动的两条老毛病都在这
# 个数字上: 被动端把认领到的 SYN 读走却没用上 (等客户端 300-700ms 重传),
# 以及延迟 ACK 定时器把"立刻 PING"拖后 100ms. netns 里 RTT 不到 1ms,
# 所以 150ms 是"没有重传"的宽松上限.
ping_timed() {
  ip netns exec "$NS_CLI" python3 - "$FWD_PORT" "$1" <<'PY'
import socket
import sys
import time

port, tag = int(sys.argv[1]), sys.argv[2].encode()
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(6.0)
t0 = time.perf_counter()
s.sendto(tag, ("127.0.0.1", port))
ok = 1 if s.recvfrom(2048)[0] == tag else 0
print("%d %.1f" % (ok, (time.perf_counter() - t0) * 1000))
PY
}

[ "$(ping_once before-idle)" = "1" ] &&
  ok "闲时前一发原样回来" || bad "闲时前一发原样回来"

sleep $((BIDLE_MS / 1000 * 2 + 2))
if grep -q "waiting for local traffic" "$RUNDIR/client.log"; then
  ok "到点后停在等本地流量"
else
  bad "到点后停在等本地流量"
fi
CHS_IDLE=$(grep -c "handshake complete" "$RUNDIR/client.log")
if [ "${CHS_IDLE:-0}" -eq 1 ]; then
  ok "空载期间没有主动重连"
else
  bad "空载期间没有主动重连" "handshake complete=$CHS_IDLE"
fi

read -r RC RC_MS <<EOF
$(ping_timed after-reconnect)
EOF
[ "$RC" = "1" ] &&
  ok "本地流量触发重连后一发原样回来" ||
  bad "本地流量触发重连后一发原样回来"
awk -v ms="${RC_MS:-9999}" 'BEGIN { exit !(ms <= 150) }' &&
  ok "重连首包 ≤ 150ms (${RC_MS:-no-reply}ms)" ||
  bad "重连首包 ≤ 150ms" "${RC_MS:-no-reply}ms"

LAST_HS=$(grep "handshake complete in" "$RUNDIR/client.log" | tail -1 |
  sed -E 's/.*handshake complete in ([0-9.]+) ms.*/\1/')
awk -v ms="${LAST_HS:-9999}" 'BEGIN { exit !(ms < 80) }' &&
  ok "重连握手 < 80ms (${LAST_HS:-missing}ms)" ||
  bad "重连握手 < 80ms" "${LAST_HS:-missing}ms"

kill -0 "$CLI" 2>/dev/null && ok "客户端进程没退出" ||
  bad "客户端进程没退出"

# 两轮会话 = 两次 "handshake complete" (客户端) / "session up" (服务端).
sleep 0.5
CHS=$(grep -c "handshake complete" "$RUNDIR/client.log")
SESS=$(grep -c "session up" "$RUNDIR/server.log")
if [ "${CHS:-0}" -ge 2 ]; then
  ok "客户端重连并重新握手 ($CHS 次)"
else
  bad "客户端重连并重新握手" "handshake complete=$CHS"
fi
if [ "${SESS:-0}" -ge 2 ]; then
  ok "服务端收下了第二条会话 ($SESS 条)"
else
  bad "服务端收下了第二条会话" "session up=$SESS"
fi

grep -q "business idle" "$RUNDIR/client.log" &&
  ok "客户端按业务闲时主动断开" || bad "客户端按业务闲时主动断开"
grep -q "business idle" "$RUNDIR/server.log" &&
  ok "服务端按业务闲时结束会话" || bad "服务端按业务闲时结束会话"
grep -q "reconnecting" "$RUNDIR/client.log" &&
  ok "客户端走进程内重连" || bad "客户端走进程内重连"

echo "--- client (tail) ---"
tail -5 "$RUNDIR/client.log"
echo "--- server (tail) ---"
tail -5 "$RUNDIR/server.log"

if [ "$fail" -eq 0 ]; then
  echo "regress-reconnect: PASS"
  exit 0
fi
echo "regress-reconnect: FAIL" >&2
exit 1
