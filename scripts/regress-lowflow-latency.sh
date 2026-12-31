#!/bin/bash
# 回归: 低流量链路下的延迟不劣化 (需要 root + netns + tc).
#
# 场景: netns 双向 20ms 延迟, 客户端出口 2 Mbit/s; 先空载 8s (只有 10Hz
# PING/PONG), 再起 60Hz game (约几十 Kbit/s) 跑 5s, 量空载到低流量切换后
# 首秒与稳态的逐包 RTT. 干净链路最后 5s 再叠加一条 260pps x 4B 的轻 stream
# (包间隔 3.85ms < block_delay 4ms, 密集但有效载荷只有 ~0.2 Mbit/s), 验证
# 低流量 stream 也不抬高 game 延迟. 另跑一组带 5% 双向丢包的同形场景,
# 覆盖抖动/丢包链路上空载后首包不被低速令牌桶压住.
#
# 阈值来源 (netns 实测):
#   · 干净链路 2x20ms 名义 40ms, 修复版空载后 p50 41.9 / p95 43.9ms (尾部
#     +3.9ms); regress-pacing 里 2x5ms 实测 p95 12.7ms (+2.7ms). 干净链路
#     允许 +8ms 余量.
#   · 5% 双向丢包链路允许 +12ms, 覆盖 FEC 副本与调度毛刺; 该链路首秒
#     只有 60 个样本且 FEC 副本还在爬坡, 丢包上限放宽到 8% 且不卡首秒
#     丢包 (修复前的回归由干净链路与面板的 bko/速率断言抓住).
#   · 同时断言空载和低流量期间 bko 恒为 0, 速率不被压到下限, 无丢弃,
#     队列 q 不积压: 空载 RTT 抖动误退让会把速率打到 256Kbit/s 地板并让后续
#     critical 等低速令牌.
#
# 用法: sudo scripts/regress-lowflow-latency.sh [build/ga]
# 无 tc 时明确跳过 (exit 0).

set -u

BIN=${1:-build/ga}
if [ ! -x "$BIN" ]; then
  echo "no binary: $BIN (先 cmake --build build)" >&2
  exit 2
fi
BIN=$(readlink -f "$BIN")
ROOT=$(readlink -f "$(dirname "$0")/..")
LAB="$ROOT/scripts/netns-lab.sh"

PORT=${GA_LOW_PORT:-4050}
ECHO_PORT=${GA_LOW_ECHO:-9103}
SINK_PORT=${GA_LOW_SINK:-9104}
SOCKS_PORT=${GA_LOW_SOCKS:-21081}
DELAY=${GA_LOW_DELAY:-20}
RATE=${GA_LOW_RATE:-2mbit}
LIMIT=${GA_LOW_LIMIT:-30}
LOSS=${GA_LOW_LOSS:-5}
IDLE_SECS=${GA_LOW_IDLE_SECS:-8}
GAME_SECS=${GA_LOW_GAME_SECS:-5}
LIGHT_SECS=${GA_LOW_LIGHT_SECS:-5}
LIGHT_PPS=${GA_LOW_LIGHT_PPS:-260}
IP_SRV=${IP_SRV:-10.99.0.1}
IP_CLI=${IP_CLI:-10.99.0.2}
NS_SRV=${GA_NS_SRV:-ga-srv}
NS_CLI=${GA_NS_CLI:-ga-cli}

if [ "$(id -u)" -ne 0 ]; then
  echo "需要 root(netns + tc + raw socket): sudo $0 $BIN" >&2
  exit 2
fi
if ! command -v tc >/dev/null; then
  echo "SKIP: 没有 tc (iproute2 netem), 无法制造延迟链路" >&2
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

RUNDIR=$(mktemp -d /tmp/ga-regress-lowflow.XXXXXX)
SRV=""
CLI=""
ECHO_PID=""
SINK_PID=""
cleanup() {
  for pid in "$CLI" "$SRV" "$ECHO_PID" "$SINK_PID"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null && wait "$pid" 2>/dev/null
  done
  "$LAB" down >/dev/null 2>&1 || true
  rm -rf "$RUNDIR"
}
trap cleanup EXIT

"$BIN" keygen --out "$RUNDIR/psk" >/dev/null || exit 2
cat >"$RUNDIR/sink.py" <<'PY'
import socket
import sys

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind((sys.argv[1], int(sys.argv[2])))
while True:
    sock.recvfrom(65535)
PY

# run_case <名称> <丢包百分比, 空=丢包链路>
# 断言失败返回非 0; 失败细节写到 stderr.
run_case() {
  local name=$1
  local loss_pct=$2
  local dir="$RUNDIR/$name"
  local result max_bko min_rate max_q last_pace drop_stream drop_crit
  local low_sent low_recv low_loss low_p50 low_p95
  local first_sent first_recv first_loss first_p95
  local light_sent light_loss light_p50 light_p95 light_secs
  local limit_p95 limit_loss limit_first_loss margin
  mkdir -p "$dir"

  CASE_FAIL=0
  echo "=== case ${name} (delay ${DELAY}ms x2, rate ${RATE}, loss=${loss_pct:-0}%) ==="

  "$LAB" up >/dev/null || {
    echo "FAIL: lab up failed" >&2
    CASE_FAIL=1
    return
  }
  GA_PORT="$PORT" "$LAB" rstdrop both >/dev/null || {
    echo "FAIL: rstdrop failed" >&2
    CASE_FAIL=1
    return
  }

  ip netns exec "$NS_SRV" "$BIN" socks-probe echo --bind "$IP_SRV" \
    --port "$ECHO_PORT" --seconds 90 >"$dir/echo.log" 2>&1 &
  ECHO_PID=$!
  ip netns exec "$NS_SRV" python3 "$RUNDIR/sink.py" "$IP_SRV" "$SINK_PORT" \
    >"$dir/sink.log" 2>&1 &
  SINK_PID=$!
  ip netns exec "$NS_SRV" "$BIN" tunnel-server --listen "$PORT" --bind 0.0.0.0 \
    --relay --relay-bind4 127.0.0.1 --psk-file "$RUNDIR/psk" \
    --stats-ms 500 --log-ms 500 --idle-ms 30000 >"$dir/server.log" 2>&1 &
  SRV=$!
  sleep 0.5

  ip netns exec "$NS_CLI" "$BIN" tunnel-client --peer "$IP_SRV:$PORT" \
    --fec --relay-class adaptive --psk-file "$RUNDIR/psk" \
    --socks5 "127.0.0.1:$SOCKS_PORT" --timeout-ms 15000 --idle-ms 30000 \
    --stats-ms 500 --log-ms 500 >"$dir/client.log" 2>&1 &
  CLI=$!

  for _ in $(seq 1 150); do
    grep -q "handshake complete" "$dir/client.log" 2>/dev/null && break
    sleep 0.1
  done
  if ! grep -q "handshake complete" "$dir/client.log"; then
    echo "FAIL: 客户端没有完成初始握手" >&2
    tail -n 8 "$dir/client.log" >&2
    CASE_FAIL=1
    return
  fi
  sleep 0.3

  if [ -n "$loss_pct" ]; then
    ip netns exec "$NS_SRV" tc qdisc add dev gsrv0 root netem \
      delay "${DELAY}ms" loss "${loss_pct}%"
    ip netns exec "$NS_CLI" tc qdisc add dev gcli0 root netem \
      delay "${DELAY}ms" loss "${loss_pct}%" rate "$RATE" limit "$LIMIT"
  else
    ip netns exec "$NS_SRV" tc qdisc add dev gsrv0 root netem delay "${DELAY}ms"
    ip netns exec "$NS_CLI" tc qdisc add dev gcli0 root netem \
      delay "${DELAY}ms" rate "$RATE" limit "$LIMIT"
  fi

  if [ -n "$loss_pct" ]; then
    light_secs=0
    limit_p95=$((2 * DELAY + 12))
    limit_loss=8.0
    limit_first_loss=20.0
  else
    light_secs=$LIGHT_SECS
    limit_p95=$((2 * DELAY + 8))
    limit_loss=1.0
    limit_first_loss=1.0
  fi

  result=$(
    ip netns exec "$NS_CLI" python3 - "$SOCKS_PORT" "$IP_SRV" "$ECHO_PORT" \
      "$SINK_PORT" "$IDLE_SECS" "$GAME_SECS" "$light_secs" "$LIGHT_PPS" <<'PY'
import socket
import struct
import sys
import threading
import time

socks_port = int(sys.argv[1])
target_host = sys.argv[2]
echo_port = int(sys.argv[3])
sink_port = int(sys.argv[4])
idle_secs = float(sys.argv[5])
game_secs = float(sys.argv[6])
light_secs = float(sys.argv[7])
light_pps = float(sys.argv[8])


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise RuntimeError("socks5 control connection closed")
        buf += chunk
    return buf


ctrl = socket.create_connection(("127.0.0.1", socks_port), timeout=5.0)
ctrl.sendall(b"\x05\x01\x00")
if recv_exact(ctrl, 2) != b"\x05\x00":
    raise RuntimeError("socks5 greeting failed")
ctrl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
head = recv_exact(ctrl, 4)
if head[0] != 5 or head[1] != 0 or head[3] != 1:
    raise RuntimeError(f"socks5 associate failed: {head!r}")
bnd_host = socket.inet_ntoa(recv_exact(ctrl, 4))
bnd_port = struct.unpack("!H", recv_exact(ctrl, 2))[0]
if bnd_host == "0.0.0.0":
    bnd_host = "127.0.0.1"

game_hdr = (
    b"\x00\x00\x00\x01" + socket.inet_aton(target_host) + struct.pack("!H", echo_port)
)
light_hdr = (
    b"\x00\x00\x00\x01"
    + socket.inet_aton(target_host)
    + struct.pack("!H", sink_port)
)
game_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
game_sock.setblocking(False)
game_sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
light_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
light_pkt = light_hdr + b"\x00" * 4

stop = threading.Event()
state = {"phase": "idle"}
phase_start = {}
pending = {}
rtts = {"low": [], "light": []}
first_rtts = []
counts = {
    "low_sent": 0,
    "low_recv": 0,
    "light_sent": 0,
    "light_recv": 0,
    "first_sent": 0,
    "first_recv": 0,
}


def light_loop(stop_evt):
    # 260 pps x 4B: 包间隔 3.85ms < block_delay 4ms, 是密集流但有效
    # 载荷只有 ~0.2 Mbit/s, 用来验证低流量 stream 不抬高 game 延迟.
    interval = 1.0 / light_pps
    next_t = time.monotonic()
    while not stop_evt.is_set():
        try:
            light_sock.sendto(light_pkt, (bnd_host, bnd_port))
        except OSError:
            pass
        next_t += interval
        delay = next_t - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        else:
            next_t = time.monotonic()


def game_loop():
    next_t = time.monotonic_ns()
    seq = 0
    while not stop.is_set():
        now = time.monotonic_ns()
        if now >= next_t:
            phase = state["phase"]
            if phase in ("low", "light"):
                payload = struct.pack("!IQ", seq, now) + b"g" * 52
                game_sock.sendto(game_hdr + payload, (bnd_host, bnd_port))
                pending[seq] = (phase, now)
                counts[phase + "_sent"] += 1
                if phase == "low" and now - phase_start["low"] <= 1_000_000_000:
                    counts["first_sent"] += 1
                seq += 1
            next_t += 16_666_667
            if now > next_t + 66_000_000:
                next_t = now + 16_666_667
        while True:
            try:
                data, _ = game_sock.recvfrom(65535)
            except BlockingIOError:
                break
            if len(data) < 22:
                continue
            rseq, t0n = struct.unpack("!IQ", data[10:22])
            ent = pending.pop(rseq, None)
            if ent is None:
                continue
            phase, tsend = ent
            rtt = (time.monotonic_ns() - t0n) / 1e6
            rtts[phase].append(rtt)
            counts[phase + "_recv"] += 1
            if phase == "low" and tsend - phase_start["low"] <= 1_000_000_000:
                first_rtts.append(rtt)
                counts["first_recv"] += 1
        remain = (next_t - time.monotonic_ns()) / 1e9
        if remain > 0:
            time.sleep(min(remain, 0.002))


gt = threading.Thread(target=game_loop, daemon=True)
gt.start()
state["phase"] = "idle"
time.sleep(idle_secs)
phase_start["low"] = time.monotonic_ns()
state["phase"] = "low"
time.sleep(game_secs)
if light_secs > 0:
    phase_start["light"] = time.monotonic_ns()
    state["phase"] = "light"
    ls = threading.Event()
    lt = threading.Thread(target=light_loop, args=(ls,), daemon=True)
    lt.start()
    time.sleep(light_secs)
    ls.set()
    lt.join()
# 停止发包后再收一会儿在途回包, 否则收尾时在途的几包会被算成丢包.
state["phase"] = "drain"
time.sleep(0.25)
stop.set()
gt.join()


def summarize(prefix, vals, n, got):
    vals.sort()
    loss = 100.0 * (n - got) / n if n else 0.0
    p50 = vals[int(0.50 * (got - 1))] if got else 0.0
    p95 = vals[int(0.95 * (got - 1))] if got else 0.0
    print(f"{prefix}_sent={n}")
    print(f"{prefix}_recv={got}")
    print(f"{prefix}_loss={loss:.1f}")
    print(f"{prefix}_p50={p50:.1f}")
    print(f"{prefix}_p95={p95:.1f}")


summarize("low", rtts["low"], counts["low_sent"], counts["low_recv"])
summarize("first", first_rtts, counts["first_sent"], counts["first_recv"])
if light_secs > 0:
    summarize("light", rtts["light"], counts["light_sent"], counts["light_recv"])
ctrl.close()
PY
  )

  low_sent=$(awk -F= '/^low_sent=/{print $2}' <<<"$result")
  low_recv=$(awk -F= '/^low_recv=/{print $2}' <<<"$result")
  low_loss=$(awk -F= '/^low_loss=/{print $2}' <<<"$result")
  low_p50=$(awk -F= '/^low_p50=/{print $2}' <<<"$result")
  low_p95=$(awk -F= '/^low_p95=/{print $2}' <<<"$result")
  first_sent=$(awk -F= '/^first_sent=/{print $2}' <<<"$result")
  first_recv=$(awk -F= '/^first_recv=/{print $2}' <<<"$result")
  first_loss=$(awk -F= '/^first_loss=/{print $2}' <<<"$result")
  first_p95=$(awk -F= '/^first_p95=/{print $2}' <<<"$result")
  light_sent=$(awk -F= '/^light_sent=/{print $2}' <<<"$result")
  light_loss=$(awk -F= '/^light_loss=/{print $2}' <<<"$result")
  light_p50=$(awk -F= '/^light_p50=/{print $2}' <<<"$result")
  light_p95=$(awk -F= '/^light_p95=/{print $2}' <<<"$result")

  echo "  low-flow: sent=${low_sent:-?} recv=${low_recv:-?} loss=${low_loss:-?}% p50=${low_p50:-?}ms p95=${low_p95:-?}ms"
  echo "  first-1s: sent=${first_sent:-?} loss=${first_loss:-?}% p95=${first_p95:-?}ms"
  if [ "$light_secs" -gt 0 ]; then
    echo "  light-mix: sent=${light_sent:-?} loss=${light_loss:-?}% p50=${light_p50:-?}ms p95=${light_p95:-?}ms"
  fi
  margin=$((limit_p95 - 2 * DELAY))
  echo "  bounds: p95 <= ${limit_p95}ms, loss <= ${limit_loss}%, first loss <= ${limit_first_loss}%, margin=${margin}ms"

  if [ "${low_sent:-0}" -lt 200 ] || [ "${first_sent:-0}" -lt 40 ]; then
    echo "FAIL: game 发包数不足 (low=${low_sent:-0}, first=${first_sent:-0})" >&2
    CASE_FAIL=1
  fi
  if [ "${low_recv:-0}" -lt 200 ] || [ "${first_recv:-0}" -lt 40 ]; then
    echo "FAIL: game 回包数不足 (low=${low_recv:-0}, first=${first_recv:-0})" >&2
    CASE_FAIL=1
  fi
  awk -v v="${low_loss:-100}" -v lim="$limit_loss" 'BEGIN{exit !(v <= lim)}' || {
    echo "FAIL: 低流量 game 丢包过高 (${low_loss}%, 上限 ${limit_loss}%)" >&2
    CASE_FAIL=1
  }
  # 5% 丢包链路首秒只有 60 个样本且 FEC 副本还在爬坡, 首秒丢包随机性大,
  # 只对干净链路卡丢包; 丢包链路靠回包数下限与 p95/面板兜底.
  if [ -z "$loss_pct" ]; then
    awk -v v="${first_loss:-100}" -v lim="$limit_first_loss" 'BEGIN{exit !(v <= lim)}' || {
      echo "FAIL: 空载后首秒 game 丢包过高 (${first_loss}%, 上限 ${limit_first_loss}%)" >&2
      CASE_FAIL=1
    }
  fi
  awk -v v="${low_p95:-9999}" -v lim="$limit_p95" 'BEGIN{exit !(v <= lim)}' || {
    echo "FAIL: 低流量 game p95 过高 (${low_p95}ms, 上限 ${limit_p95}ms)" >&2
    CASE_FAIL=1
  }
  awk -v v="${first_p95:-9999}" -v lim="$limit_p95" 'BEGIN{exit !(v <= lim)}' || {
    echo "FAIL: 空载后首秒 game p95 过高 (${first_p95}ms, 上限 ${limit_p95}ms)" >&2
    CASE_FAIL=1
  }
  if [ "$light_secs" -gt 0 ]; then
    if [ "${light_sent:-0}" -lt 200 ]; then
      echo "FAIL: 轻 stream 阶段 game 发包数不足 (light=${light_sent:-0})" >&2
      CASE_FAIL=1
    fi
    awk -v v="${light_loss:-100}" -v lim="$limit_loss" 'BEGIN{exit !(v <= lim)}' || {
      echo "FAIL: 轻 stream 阶段 game 丢包过高 (${light_loss}%, 上限 ${limit_loss}%)" >&2
      CASE_FAIL=1
    }
    awk -v v="${light_p95:-9999}" -v lim="$limit_p95" 'BEGIN{exit !(v <= lim)}' || {
      echo "FAIL: 轻 stream 阶段 game p95 过高 (${light_p95}ms, 上限 ${limit_p95}ms)" >&2
      CASE_FAIL=1
    }
  fi

  # 面板检查: 空载/低流量期间整形器不该误退让, 也不该丢包或积压.
  PACES=$(grep -oE 'pace [0-9.]+[KkMm]bps q [0-9]+ drop [0-9]+/[0-9]+ bko [0-9]+' "$dir/client.log")
  if [ -z "$PACES" ]; then
    echo "FAIL: 客户端日志里没有 pace 面板行" >&2
    CASE_FAIL=1
  else
    max_bko=$(awk '{for(i=1;i<=NF;i++) if($i=="bko"){v=$(i+1)+0; if(v>mx) mx=v}} END{print mx+0}' <<<"$PACES")
    min_rate=$(awk '{v=$2+0; if ($2 ~ /Kbps/) v/=1000; if(mn==""||v<mn) mn=v} END{printf "%.3f", mn+0}' <<<"$PACES")
    max_q=$(awk '{for(i=1;i<=NF;i++) if($i=="q"){v=$(i+1)+0; if(v>mx) mx=v}} END{print mx+0}' <<<"$PACES")
    last_pace=$(tail -n 1 <<<"$PACES")
    drop_stream=$(awk '{for(i=1;i<=NF;i++) if($i=="drop"){split($(i+1),a,"/"); print a[1]+0}}' <<<"$last_pace")
    drop_crit=$(awk '{for(i=1;i<=NF;i++) if($i=="drop"){split($(i+1),a,"/"); print a[2]+0}}' <<<"$last_pace")
    echo "  pacer: min-rate=${min_rate}Mbps max-bko=${max_bko} max-q=${max_q} drop=${drop_stream:-?}/${drop_crit:-?}"
    if [ "${max_bko:-1}" -ne 0 ]; then
      echo "FAIL: 低流量期间出现整形退让 (bko=${max_bko}, 面板 ${last_pace})" >&2
      CASE_FAIL=1
    fi
    awk -v v="${min_rate:-0}" 'BEGIN{exit !(v >= 0.25)}' || {
      echo "FAIL: 估算速率被压到下限 (min=${min_rate}Mbps, 面板 ${last_pace})" >&2
      CASE_FAIL=1
    }
    if [ "${max_q:-999999}" -gt 1024 ]; then
      echo "FAIL: 低流量期间整形队列出现积压 (max q=${max_q}B)" >&2
      CASE_FAIL=1
    fi
    if [ "${drop_stream:-1}" -ne 0 ] || [ "${drop_crit:-1}" -ne 0 ]; then
      echo "FAIL: 低流量期间整形器丢弃了帧 (drop=${drop_stream}/${drop_crit}, 面板 ${last_pace})" >&2
      CASE_FAIL=1
    fi
  fi

  if grep -q "auth_fail [1-9]" "$dir/client.log" "$dir/server.log"; then
    echo "FAIL: 出现认证失败" >&2
    CASE_FAIL=1
  fi
  kill -0 "$SRV" 2>/dev/null && kill -0 "$CLI" 2>/dev/null || {
    echo "FAIL: 进程退出" >&2
    CASE_FAIL=1
  }

  if [ "$CASE_FAIL" -ne 0 ]; then
    echo "--- client panel tail (${name}) ---" >&2
    grep -E '\[client FEC|\[socks5\]' "$dir/client.log" | tail -n 8 >&2
  else
    echo "PASS: ${name} 低流量延迟未劣化 (p95=${low_p95}ms, 首秒 p95=${first_p95}ms, loss=${low_loss}%)"
  fi

  for pid in "$CLI" "$SRV" "$ECHO_PID" "$SINK_PID"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null && wait "$pid" 2>/dev/null
  done
  CLI=""
  SRV=""
  ECHO_PID=""
  SINK_PID=""
  "$LAB" down >/dev/null 2>&1 || true
  return "$CASE_FAIL"
}

FAIL=0
run_case clean "" || FAIL=1
run_case lossy "$LOSS" || FAIL=1
if [ "$FAIL" -ne 0 ]; then
  echo "regress-lowflow-latency: FAIL" >&2
  exit 1
fi
echo "regress-lowflow-latency: PASS"
