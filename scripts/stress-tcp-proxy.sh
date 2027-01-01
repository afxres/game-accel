#!/bin/bash
#
# 压测: fakeTCP 隧道上的 TCP 流代理.
#   churn: 0 丢包下顺序/并发建连销毁 + 目标拒绝 + 打满 64 条并发流;
#   abuse: 0 丢包下无数据立即关闭, 中止关闭 (RST) 与目标拒绝的混合风暴;
#   loss10/loss20: 双向 10%/20% 丢包 + 20ms 延迟下的建连, 小包与大块回显,
#          目标拒绝和立即关闭; idle 设长, 流表必须靠关闭握手自己归零, 不靠超时.
#
# 每轮都检查两端流表回到 0, fd 不增长, 无 open timeout/bad/txsfail;
# 面板计数与压测端记录的 EXPECT 对账.
#
# sudo bash scripts/stress-tcp-proxy.sh [build/ga]
# 可覆盖: GA_STRESS_QUICK=1 GA_STRESS_MODES="churn loss10"

set -uo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/regress-lib.sh"

cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

[ "$(id -u)" -eq 0 ] || {
  echo "stress-tcp-proxy: needs root (netns + raw socket)" >&2
  exit 2
}
BIN=${1:-${GA_BIN:-./build/ga}}
[ -x "$BIN" ] || {
  echo "stress-tcp-proxy: $BIN missing" >&2
  exit 2
}
command -v python3 >/dev/null || {
  echo "stress-tcp-proxy: python3 required" >&2
  exit 2
}

LAB=./scripts/netns-lab.sh
PORT=${GA_STRESS_PORT:-4042}
SOCKS_BASE=${GA_STRESS_SOCKS:-15620}
TGT_PORT=${GA_STRESS_TGT:-39441}
QUICK=${GA_STRESS_QUICK:-0}
MODES=${GA_STRESS_MODES:-"churn abuse loss10 loss20"}
IP_SRV=10.99.0.1
NS_SRV=ga-srv
NS_CLI=ga-cli
IDLE_MS=300000

TMP=$(mktemp -d)
PSK="$TMP/psk"
SRV_PID=
CLI_PID=
ECHO_PID=
PHASE_IDX=0

fail() {
  echo "stress-tcp-proxy: FAIL: $*" >&2
  exit 1
}

cleanup() {
  kill ${CLI_PID:-} ${SRV_PID:-} ${ECHO_PID:-} 2>/dev/null || true
  wait 2>/dev/null || true
  "$LAB" down >/dev/null 2>&1 || true
  rm -rf "$TMP"
}
trap cleanup EXIT

"$BIN" keygen --out "$PSK" >/dev/null || fail "keygen"
"$LAB" up >/dev/null 2>&1 || fail "lab up"
GA_PORT="$PORT" "$LAB" rstdrop both >/dev/null 2>&1 || fail "rstdrop"

# 目标 TCP echo: 服务端 ns 的 127.0.0.1, 单线程 selectors, 支持并发连接.
ip netns exec "$NS_SRV" python3 - "$TGT_PORT" >"$TMP/echo.log" 2>&1 <<'PY' &
import selectors
import socket
import sys

sel = selectors.DefaultSelector()
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", int(sys.argv[1])))
srv.listen(256)
srv.setblocking(False)
sel.register(srv, selectors.EVENT_READ, None)

bufs = {}
eofs = set()


def close_client(sock):
    try:
        sel.unregister(sock)
    except Exception:
        pass
    bufs.pop(sock, None)
    eofs.discard(sock)
    try:
        sock.close()
    except OSError:
        pass


while True:
    for key, mask in sel.select():
        sock = key.fileobj
        if key.data is None:
            try:
                c, _ = srv.accept()
            except OSError:
                continue
            c.setblocking(False)
            bufs[c] = bytearray()
            sel.register(c, selectors.EVENT_READ, True)
            continue
        out = bufs.get(sock)
        if out is None:
            continue
        if mask & selectors.EVENT_READ:
            try:
                data = sock.recv(65536)
            except BlockingIOError:
                data = None
            except OSError:
                data = b""
            if data == b"":
                eofs.add(sock)
                if not out:
                    close_client(sock)
                    continue
            elif data:
                out += data
                sel.modify(sock, selectors.EVENT_READ | selectors.EVENT_WRITE, True)
        if (mask & selectors.EVENT_WRITE or out) and out:
            try:
                n = sock.send(out)
            except BlockingIOError:
                n = 0
            except OSError:
                close_client(sock)
                continue
            del out[:n]
        if sock in eofs and not out:
            close_client(sock)
        elif not out:
            sel.modify(sock, selectors.EVENT_READ, True)
PY
ECHO_PID=$!

set_loss() {
  local pct=$1
  local ns dev
  for ns_dev in "$NS_CLI:gcli0" "$NS_SRV:gsrv0"; do
    ns=${ns_dev%%:*}
    dev=${ns_dev##*:}
    if [ "$pct" = "0" ]; then
      ip netns exec "$ns" tc qdisc del dev "$dev" root 2>/dev/null || true
    else
      ip netns exec "$ns" tc qdisc replace dev "$dev" root netem \
        loss "${pct}%" delay 20ms || return 1
    fi
  done
}

fd_count() {
  ls "/proc/$1/fd" 2>/dev/null | wc -l | tr -d ' '
}

rss_kb() {
  awk '/^VmRSS:/ {print $2}' "/proc/$1/status" 2>/dev/null || echo 0
}

wait_streams_zero() {
  local log=$1 who=$2 secs=$3
  local deadline=$((SECONDS + secs))
  local line n
  while [ "$SECONDS" -lt "$deadline" ]; do
    line=$(grep -o '\[tcp\] streams [0-9]*/[0-9]*' "$log" 2>/dev/null | tail -1)
    n=$(printf '%s\n' "$line" | awk '{print $3}' | cut -d/ -f1)
    if [ "$n" = "0" ]; then
      return 0
    fi
    sleep 0.25
  done
  echo "  $who still holds streams: ${line:-<no panel>}" >&2
  return 1
}

run_probe() {
  local mode=$1 loss=$2 log=$3
  local timeout_s=120
  if [ "$loss" -ge 15 ]; then
    timeout_s=240
  fi
  ip netns exec "$NS_CLI" timeout "$timeout_s" python3 - \
    "$mode" "$PHASE_IDX" "$INNER_SOCKS" "$TGT_PORT" "$loss" "$QUICK" \
    >"$log" 2>&1 <<'PY'
import os
import random
import socket
import struct
import sys
import threading
import time

mode = sys.argv[1]
socks_port = int(sys.argv[3])
target_port = int(sys.argv[4])
loss = int(sys.argv[5])
quick = sys.argv[6] == "1"
refused_port = target_port + 1


def rx(s, n):
    out = b""
    while len(out) < n:
        b = s.recv(n - len(out))
        if not b:
            raise EOFError("eof after %d/%d" % (len(out), n))
        out += b
    return out


def connect_raw(port, timeout=20.0):
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x00")
    if rx(s, 2) != b"\x05\x00":
        s.close()
        raise RuntimeError("greeting failed")
    s.sendall(
        b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", port)
    )
    rep = rx(s, 10)
    return s, rep[1]


class Op:
    def __init__(self, ok=0, refused=0, full=0, err=None):
        self.ok = ok
        self.refused = refused
        self.full = full
        self.err = err


def echo(payload, timeout=30.0, half_close=True, early_fin=False):
    s, rep = connect_raw(target_port, timeout)
    if rep != 0:
        s.close()
        return Op(err="rep=%d" % rep)
    try:
        s.settimeout(timeout)
        if payload:
            s.sendall(payload)
        if half_close and early_fin:
            s.shutdown(socket.SHUT_WR)
        if payload:
            got = rx(s, len(payload))
            if got != payload:
                return Op(err="payload mismatch")
        if half_close:
            if not early_fin:
                s.shutdown(socket.SHUT_WR)
            if s.recv(1) != b"":
                return Op(err="no eof after half close")
        s.close()
        return Op(ok=1)
    except Exception as exc:
        s.close()
        return Op(err=repr(exc))


def refused(timeout=30.0):
    s, rep = connect_raw(refused_port, timeout)
    s.close()
    if rep == 0x05:
        return Op(refused=1)
    return Op(err="refused rep=%d" % rep)


def empty_close(timeout=20.0):
    s, rep = connect_raw(target_port, timeout)
    if rep != 0:
        s.close()
        return Op(err="rep=%d" % rep)
    s.close()
    return Op(ok=1)


def abortive(payload, timeout=20.0):
    s, rep = connect_raw(target_port, timeout)
    if rep != 0:
        s.close()
        return Op(err="rep=%d" % rep)
    try:
        if payload:
            s.sendall(payload)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    finally:
        s.close()
    return Op(ok=1)


def run_pool(jobs, workers):
    results = [None] * len(jobs)
    lock = threading.Lock()
    nxt = [0]

    def loop():
        while True:
            with lock:
                i = nxt[0]
                if i >= len(jobs):
                    return
                nxt[0] += 1
            try:
                results[i] = jobs[i]()
            except Exception as exc:
                results[i] = Op(err=repr(exc))

    threads = [threading.Thread(target=loop)
               for _ in range(min(workers, len(jobs)))]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return results


def tally(results):
    ok = refused_n = full_n = 0
    errs = []
    for r in results:
        ok += r.ok
        refused_n += r.refused
        full_n += r.full
        if r.err is not None:
            errs.append(r.err)
    return ok, refused_n, full_n, errs


def finish(mode_name, ok, refused_n, full_n, errs):
    if errs:
        print("failures (%d): %s" % (len(errs), errs[:8]), flush=True)
        print("EXPECT open_ok=%d fail=%d full=%d errs=%d" % (ok, refused_n, full_n, len(errs)))
        sys.exit(1)
    print("EXPECT open_ok=%d fail=%d full=%d" % (ok, refused_n, full_n), flush=True)
    print("%s: PASS ok=%d refused=%d full=%d" % (mode_name, ok, refused_n, full_n), flush=True)
    sys.exit(0)


rnd = random.Random(20261221)

if mode == "churn":
    ok = refused_n = full_n = 0
    seq_n = 60 if quick else 500
    for i in range(seq_n):
        payload = ("seq-%04d-" % i).encode() * (1 + i % 5)
        r = echo(payload, timeout=10.0, early_fin=(i % 3) == 0)
        if r.err:
            print("sequential #%d failed: %s" % (i, r.err), flush=True)
            finish(mode, ok, refused_n, full_n, [r.err])
        ok += r.ok
    print("sequential churn: %d ok" % seq_n, flush=True)

    workers = 16
    per = 4 if quick else 10
    jobs = []
    for j in range(workers * per):
        n = rnd.randint(1, 2048)
        payload = bytes(rnd.getrandbits(8) for _ in range(n))
        jobs.append(lambda p=payload, e=(j % 2) == 0: echo(p, timeout=20.0, early_fin=e))
    jobs += [refused for _ in range(4 if quick else 20)]
    ok2, ref2, _, errs = tally(run_pool(jobs, workers))
    if errs:
        print("concurrent churn failures: %s" % errs[:8], flush=True)
        finish(mode, ok + ok2, refused_n + ref2, full_n, errs)
    ok += ok2
    refused_n += ref2
    print("concurrent churn: %d ok %d refused" % (ok2, ref2), flush=True)

    # 打满 64 条并发流, 第 65 条必须由客户端直接拒绝 (rep=0x01);
    # 全部关闭后还能再建连.
    time.sleep(0.5)
    cap = 64
    opened = threading.Barrier(cap + 1)
    release = threading.Barrier(cap + 1)
    res = [None] * cap

    def holder(i):
        try:
            s, rep = connect_raw(target_port, 20.0)
            if rep != 0:
                res[i] = Op(err="cap rep=%d" % rep)
                opened.abort()
                return
            try:
                opened.wait(timeout=20.0)
                release.wait(timeout=20.0)
            except threading.BrokenBarrierError:
                res[i] = Op(err="barrier")
                s.close()
                return
            try:
                s.settimeout(20.0)
                p = b"cap-%02d" % i
                s.sendall(p)
                if rx(s, len(p)) != p:
                    res[i] = Op(err="cap payload")
                else:
                    res[i] = Op(ok=1)
            except Exception as exc:
                res[i] = Op(err=repr(exc))
            finally:
                s.close()
        except Exception as exc:
            res[i] = Op(err=repr(exc))

    threads = [threading.Thread(target=holder, args=(i,)) for i in range(cap)]
    for t in threads:
        t.start()
    opened.wait(timeout=20.0)
    extra, rep = connect_raw(target_port, 10.0)
    extra.close()
    if rep == 0x01:
        full_n += 1
    else:
        finish(mode, ok, refused_n, full_n, ["65th rep=%d" % rep])
    release.wait(timeout=20.0)
    for t in threads:
        t.join()
    cap_ok, _, _, cap_errs = tally(res)
    if cap_errs:
        finish(mode, ok + cap_ok, refused_n, full_n, cap_errs)
    ok += cap_ok

    time.sleep(1.5)
    r = echo(b"post-full", timeout=15.0)
    if r.err:
        finish(mode, ok, refused_n, full_n, ["post-full: " + r.err])
    ok += r.ok
    print("full capacity: %d ok, 65th rejected, post-full ok" % cap_ok, flush=True)
    finish(mode, ok, refused_n, full_n, [])

if mode == "abuse":
    ops = 12 if quick else 60
    jobs = []
    for i in range(ops):
        kind = i % 5
        if kind in (0, 1):
            jobs.append(lambda: abortive(b"x" * 128))
        elif kind == 2:
            jobs.append(empty_close)
        elif kind == 3:
            jobs.append(refused)
        else:
            payload = bytes(rnd.getrandbits(8) for _ in range(256))
            jobs.append(lambda p=payload: echo(p, timeout=20.0))
    results = run_pool(jobs, 12)
    ok, refused_n, full_n, errs = tally(results)
    if errs:
        finish(mode, ok, refused_n, full_n, errs)
    # 风暴过后代理仍可用.
    time.sleep(0.5)
    r = echo(b"after-abuse", timeout=15.0)
    if r.err:
        finish(mode, ok, refused_n, full_n, ["after-abuse: " + r.err])
    ok += r.ok
    finish(mode, ok, refused_n, full_n, [])

if mode in ("loss10", "loss20"):
    heavy = loss >= 15
    timeout = 90.0 if not heavy else 120.0
    ok = refused_n = full_n = 0
    jobs = []
    if not heavy:
        n_bulk = 1 if quick else 2
        for i in range(n_bulk):
            payload = bytes(rnd.getrandbits(8) for _ in range(12288 if not quick else 8192))
            jobs.append(lambda p=payload, e=(i == 1): echo(p, timeout=timeout,
                                                          half_close=True, early_fin=e))
        mix = 12 if quick else 40
        for i in range(mix):
            n = rnd.randint(1, 2048)
            payload = bytes(rnd.getrandbits(8) for _ in range(n))
            jobs.append(lambda p=payload, e=(i % 2) == 0: echo(p, timeout=timeout,
                                                              half_close=True, early_fin=e))
        jobs += [refused for _ in range(4 if quick else 16)]
        jobs += [empty_close for _ in range(2 if quick else 10)]
    else:
        sizes = [256, 512, 768, 1024, 1536, 2048] if not quick else [256, 1024]
        for i, n in enumerate(sizes):
            payload = bytes(rnd.getrandbits(8) for _ in range(n))
            jobs.append(lambda p=payload, e=(i % 2) == 0: echo(p, timeout=timeout,
                                                              half_close=True, early_fin=e))
        for _ in range(4 if quick else 8):
            jobs.append(refused)
        for _ in range(2 if quick else 4):
            jobs.append(empty_close)
    results = run_pool(jobs, 8 if not heavy else 6)
    ok, refused_n, full_n, errs = tally(results)
    if errs:
        print("loss failures: %s" % errs[:8], flush=True)
        finish(mode, ok, refused_n, full_n, errs)
    finish(mode, ok, refused_n, full_n, [])
PY
}

check_panel() {
  local name=$1 srv_log=$2 cli_log=$3 exp_open=$4 exp_fail=$5 exp_full=$6
  local expect_fderr=$7
  python3 - "$name" "$srv_log" "$cli_log" "$exp_open" "$exp_fail" "$exp_full" \
    "$expect_fderr" <<'PY'
import re
import sys

name, srv_log, cli_log = sys.argv[1], sys.argv[2], sys.argv[3]
exp_open, exp_fail, exp_full = int(sys.argv[4]), int(sys.argv[5]), int(sys.argv[6])
expect_fderr = sys.argv[7] == "1"

pat = re.compile(r"\[tcp\] streams (\d+)/(\d+)\s+tx (\d+)\s+rx (\d+)\s+"
                 r"open (\d+)\s+fail (\d+)\s+timeout (\d+)\s+connfail (\d+)\s+"
                 r"resfail (\d+)\s+full (\d+)\s+idle (\d+)\s+retx (\d+)/(\d+)\s+"
                 r"ack (\d+)\s+"
                 r"rst (\d+)/(\d+)\s+unk (\d+)\s+bad (\d+)\s+txsfail (\d+)\s+"
                 r"fderr (\d+)\s+thr (\d+)\s+rate ([0-9.]+[KkMm]bps)\s+bo (\d+)\s+"
                 r"g ([0-9.]+[KkMm]bps)\s+win (\d+)\s+fast (\d+)\s+wlim (\d+)\s+"
                 r"ka (\d+)/(\d+)")

def parse_panel(line):
    m = pat.search(line)
    if not m:
        return None
    def kbps(text):
        v = float(text[:-4])
        return v * 1000.0 if text[-4] in "Mm" else v

    groups = iter(m.groups())
    p = {}
    for k in ("streams", "max", "tx", "rx", "open", "fail", "timeout",
              "connfail", "resfail", "full", "idle", "retx_f", "retx_b", "ack",
              "rst_s", "rst_r", "unk", "bad", "txsfail", "fderr", "thr"):
        p[k] = int(next(groups))
    p["rate"] = kbps(next(groups))
    p["bo"] = int(next(groups))
    p["g"] = kbps(next(groups))
    p["win"] = int(next(groups))
    p["fast"] = int(next(groups))
    p["wlim"] = int(next(groups))
    p["ka_ok"] = int(next(groups))
    p["ka_fail"] = int(next(groups))
    return p


def read_panel(path):
    lines = []
    with open(path, "r", errors="replace") as f:
        for line in f:
            if "[tcp] streams " in line:
                lines.append(line)
    if not lines:
        raise SystemExit("no [tcp] panel in " + path)
    p = parse_panel(lines[-1])
    if p is None:
        raise SystemExit("bad [tcp] panel in %s: %s" % (path, lines[-1].strip()))
    return p, lines[-1].strip()


def discounted_while_active(path):
    # 末帧面板可能已在流量排空后只剩 10Hz PING, 短窗口 floss 样本跌破 3%;
    # 看整段日志里是否出现过丢包折扣 (rate <= 0.82*g).
    with open(path, "r", errors="replace") as f:
        for line in f:
            if "[tcp] streams " not in line:
                continue
            p = parse_panel(line)
            if p is None:
                continue
            if p["g"] > 0.0 and p["rate"] <= p["g"] * 0.82:
                return True
    return False

errs = []
for who, path in (("client", cli_log), ("server", srv_log)):
    p, line = read_panel(path)
    print("  [%s] %s" % (who, line.strip()), flush=True)
    if p["streams"] != 0:
        errs.append("%s streams=%d" % (who, p["streams"]))
    if p["open"] != exp_open:
        errs.append("%s open=%d want %d" % (who, p["open"], exp_open))
    if p["fail"] != exp_fail:
        errs.append("%s fail=%d want %d" % (who, p["fail"], exp_fail))
    if p["timeout"] != 0:
        errs.append("%s timeout=%d" % (who, p["timeout"]))
    if p["bad"] != 0:
        errs.append("%s bad=%d" % (who, p["bad"]))
    if p["txsfail"] != 0:
        errs.append("%s txsfail=%d" % (who, p["txsfail"]))
    if p["ka_ok"] == 0 or p["ka_fail"] != 0:
        errs.append("%s ka_ok=%d ka_fail=%d" % (who, p["ka_ok"], p["ka_fail"]))
    if p["rate"] < 64.0:
        errs.append("%s rate=%.0fkbps below floor" % (who, p["rate"]))
    if name == "churn":
        if p["bo"] != 0:
            errs.append("%s bo=%d on clean link" % (who, p["bo"]))
        if p["rate"] <= p["g"] * 0.9 - 100:
            errs.append("%s rate=%.0fkbps below clean budget of g=%.0fkbps" %
                        (who, p["rate"], p["g"]))
    elif name == "abuse":
        if p["bo"] != 0:
            errs.append("%s bo=%d on clean link" % (who, p["bo"]))
    else:
        # 丢包不再触发乘性退让/压到静态档位, 而是把 TCP 预算按 0.75/0.50
        # 温和折扣; 判 rate 明显低于干净链路的 0.9*g.
        if p["g"] <= 0.0:
            errs.append("%s g=%.0fkbps missing probe rate" % (who, p["g"]))
        if not discounted_while_active(path):
            errs.append("%s never discounted while active (last rate=%.0fkbps g=%.0fkbps)" %
                        (who, p["rate"], p["g"]))
    if who == "client":
        if p["full"] != exp_full:
            errs.append("client full=%d want %d" % (p["full"], exp_full))
        if p["fderr"] > 0 and not expect_fderr:
            errs.append("client fderr=%d" % p["fderr"])
        if p["fderr"] > 0 and expect_fderr:
            print("  [note] client fderr=%d (expected under abortive close)" % p["fderr"])
    else:
        if p["full"] != 0:
            errs.append("server full=%d" % p["full"])
        if p["fderr"] > 0 and not expect_fderr:
            errs.append("server fderr=%d" % p["fderr"])
        if p["fderr"] > 0 and expect_fderr:
            print("  [note] server fderr=%d (expected under abortive close)" % p["fderr"])

if errs:
    print("panel check failed (%s): %s" % (name, "; ".join(errs)), flush=True)
    sys.exit(1)
PY
}

run_phase() {
  local name=$1 loss=$2
  local phase_t0=$SECONDS
  PHASE_IDX=$((PHASE_IDX + 1))
  INNER_SOCKS=$((SOCKS_BASE + PHASE_IDX))
  local srv_log="$TMP/${name}-server.log"
  local cli_log="$TMP/${name}-client.log"
  local probe_log="$TMP/${name}-probe.log"

  echo "== $name (loss ${loss}%, socks :$INNER_SOCKS)"
  set_loss "$loss" || fail "$name: netem setup"

  ip netns exec "$NS_SRV" "$BIN" tunnel-server --listen "$PORT" \
    --bind "$IP_SRV" --cable faketcp --psk-file "$PSK" --relay --tcp \
    --tcp-max-streams 64 --tcp-idle-ms "$IDLE_MS" \
    --stats-ms 500 --log-ms 500 >"$srv_log" 2>&1 &
  SRV_PID=$!
  sleep 0.8

  ip netns exec "$NS_CLI" "$BIN" tunnel-client --peer "$IP_SRV:$PORT" \
    --cable faketcp --psk-file "$PSK" --socks5 "127.0.0.1:$INNER_SOCKS" \
    --tcp --tcp-max-streams 64 --tcp-idle-ms "$IDLE_MS" \
    --stats-ms 500 --log-ms 500 >"$cli_log" 2>&1 &
  CLI_PID=$!

  wait_log "$cli_log" "handshake complete" 15 || {
    tail -30 "$cli_log" >&2
    fail "$name: client handshake"
  }
  sleep 0.8
  wait_log "$srv_log" "\[tcp\] streams" 10 || true

  local cli_fd_before srv_fd_before cli_rss_before srv_rss_before
  cli_fd_before=$(fd_count "$CLI_PID")
  srv_fd_before=$(fd_count "$SRV_PID")
  cli_rss_before=$(rss_kb "$CLI_PID")
  srv_rss_before=$(rss_kb "$SRV_PID")

  local mode=$name
  run_probe "$mode" "$loss" "$probe_log" || {
    echo "--- probe.log ---"
    tail -60 "$probe_log" >&2
    echo "--- client.log (tail) ---"
    tail -30 "$cli_log" >&2
    echo "--- server.log (tail) ---"
    tail -30 "$srv_log" >&2
    fail "$name: probe failed"
  }
  cat "$probe_log"

  local expect_line exp_open exp_fail exp_full
  expect_line=$(grep -o 'EXPECT open_ok=[0-9]* fail=[0-9]* full=[0-9]*' "$probe_log" | tail -1)
  [ -n "$expect_line" ] || fail "$name: probe printed no EXPECT"
  exp_open=$(printf '%s\n' "$expect_line" | sed -E 's/.*open_ok=([0-9]+).*/\1/')
  exp_fail=$(printf '%s\n' "$expect_line" | sed -E 's/.*fail=([0-9]+).*/\1/')
  exp_full=$(printf '%s\n' "$expect_line" | sed -E 's/.*full=([0-9]+).*/\1/')

  local drain_s=15
  [ "$loss" -ge 10 ] && drain_s=45
  wait_streams_zero "$cli_log" "client" "$drain_s" || {
    tail -20 "$cli_log" >&2
    fail "$name: client streams did not drain"
  }
  wait_streams_zero "$srv_log" "server" "$drain_s" || {
    tail -20 "$srv_log" >&2
    fail "$name: server streams did not drain"
  }
  sleep 0.8

  local expect_fderr=0
  [ "$mode" = "abuse" ] && expect_fderr=1
  check_panel "$name" "$srv_log" "$cli_log" "$exp_open" "$exp_fail" \
    "$exp_full" "$expect_fderr" || fail "$name: panel check"

  local cli_fd_after srv_fd_after cli_rss_after srv_rss_after
  cli_fd_after=$(fd_count "$CLI_PID")
  srv_fd_after=$(fd_count "$SRV_PID")
  cli_rss_after=$(rss_kb "$CLI_PID")
  srv_rss_after=$(rss_kb "$SRV_PID")
  echo "  fd: client $cli_fd_before -> $cli_fd_after, server $srv_fd_before -> $srv_fd_after"
  echo "  rss: client ${cli_rss_before}K -> ${cli_rss_after}K, server ${srv_rss_before}K -> ${srv_rss_after}K"
  if [ "$cli_fd_after" -gt $((cli_fd_before + 2)) ]; then
    fail "$name: client fd grew $cli_fd_before -> $cli_fd_after"
  fi
  if [ "$srv_fd_after" -gt $((srv_fd_before + 2)) ]; then
    fail "$name: server fd grew $srv_fd_before -> $srv_fd_after"
  fi
  if [ "$cli_rss_after" -gt $((cli_rss_before + 16384)) ]; then
    fail "$name: client RSS grew ${cli_rss_before}K -> ${cli_rss_after}K"
  fi
  if [ "$srv_rss_after" -gt $((srv_rss_before + 16384)) ]; then
    fail "$name: server RSS grew ${srv_rss_before}K -> ${srv_rss_after}K"
  fi

  kill "$CLI_PID" "$SRV_PID" 2>/dev/null || true
  wait "$CLI_PID" "$SRV_PID" 2>/dev/null || true
  CLI_PID=
  SRV_PID=
  local elapsed=$((SECONDS - phase_t0))
  echo "  $name: PASS in ${elapsed}s"
}

for mode in $MODES; do
  case "$mode" in
    churn) run_phase churn 0 ;;
    abuse) run_phase abuse 0 ;;
    loss10) run_phase loss10 10 ;;
    loss20) run_phase loss20 20 ;;
    *) fail "unknown mode: $mode" ;;
  esac
done

echo "stress-tcp-proxy: PASS ($MODES)"
exit 0
