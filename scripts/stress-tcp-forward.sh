#!/bin/bash
#
# 压测: fakeTCP 隧道上的静态 TCP 固定端口映射 (`--tcp-forward`).
#   churn: 0 丢包下顺序/并发建连销毁, 半关闭, 目标拒绝, 打满 64 流表;
#   abuse: 0 丢包下无数据关闭, 中止关闭与目标拒绝的混合风暴;
#   loss10/loss20: 双向丢包 + 20ms 下大块/小包回显, 半关闭, 目标拒绝;
#   reconnect: 业务闲时断连后多轮按需重连, 每轮本地连接都能原样回显.
#
# 每轮检查两端流表归零, 客户端 `[tcp-forward] accepted/acceptfail` 与
# `[tcp]` open/fail/full 对账, fd/RSS 不增长, timeout/bad/txsfail 为 0.
#
# sudo bash scripts/stress-tcp-forward.sh [build/ga]
# 可覆盖: GA_STRESS_QUICK=1 GA_STRESS_FWD_MODES="churn loss10"

set -uo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/regress-lib.sh"

cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

[ "$(id -u)" -eq 0 ] || {
  echo "stress-tcp-forward: needs root (netns + raw socket)" >&2
  exit 2
}
BIN=${1:-${GA_BIN:-./build/ga}}
[ -x "$BIN" ] || {
  echo "stress-tcp-forward: $BIN missing" >&2
  exit 2
}
command -v python3 >/dev/null || {
  echo "stress-tcp-forward: python3 required" >&2
  exit 2
}

LAB=./scripts/netns-lab.sh
PORT=${GA_STRESS_FWD_PORT:-4048}
FWD_PORT=${GA_STRESS_FWD_MAP:-16441}
REFUSE_FWD_PORT=${GA_STRESS_FWD_MAP_REFUSE:-16442}
TGT_PORT=${GA_STRESS_FWD_TGT:-39451}
REFUSE_TGT_PORT=${GA_STRESS_FWD_TGT_REFUSE:-39452}
QUICK=${GA_STRESS_QUICK:-0}
MODES=${GA_STRESS_FWD_MODES:-"churn abuse loss10 loss20 reconnect"}
BIDLE_MS=1200
LONG_IDLE_MS=300000
IP_SRV=10.99.0.1
NS_SRV=ga-srv
NS_CLI=ga-cli

TMP=$(mktemp -d)
PSK="$TMP/psk"
SRV_PID=
CLI_PID=
ECHO_PID=

fail() {
  echo "stress-tcp-forward: FAIL: $*" >&2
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
  local ns dev ns_dev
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
  local timeout_s=150
  if [ "$loss" -ge 15 ]; then
    timeout_s=240
  fi
  ip netns exec "$NS_CLI" timeout "$timeout_s" python3 - \
    "$mode" "$FWD_PORT" "$REFUSE_FWD_PORT" "$loss" "$QUICK" "$BIDLE_MS" \
    >"$log" 2>&1 <<'PY'
import random
import socket
import struct
import sys
import threading
import time

mode = sys.argv[1]
fwd_port = int(sys.argv[2])
refuse_port = int(sys.argv[3])
loss = int(sys.argv[4])
quick = sys.argv[5] == "1"
bidle_ms = int(sys.argv[6])


def rx(s, n):
    out = b""
    while len(out) < n:
        b = s.recv(n - len(out))
        if not b:
            raise EOFError("eof after %d/%d" % (len(out), n))
        out += b
    return out


def connect_fwd(port, timeout=20.0):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.settimeout(timeout)
    return s


class Op:
    def __init__(self, ok=0, refused=0, err=None):
        self.ok = ok
        self.refused = refused
        self.err = err


def echo(payload, timeout=30.0, half_close=True, early_fin=False):
    try:
        s = connect_fwd(fwd_port, timeout)
    except Exception as exc:
        return Op(err="connect: %r" % (exc,))
    try:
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


def refused(timeout=20.0):
    try:
        s = connect_fwd(refuse_port, timeout)
    except Exception as exc:
        return Op(err="refuse connect: %r" % (exc,))
    try:
        s.sendall(b"refused-target")
        got = s.recv(16)
    except (ConnectionResetError, BrokenPipeError):
        got = b""
    except Exception as exc:
        s.close()
        return Op(err="refuse recv: %r" % (exc,))
    s.close()
    if got == b"":
        return Op(refused=1)
    return Op(err="refused got %r" % (got,))


def empty_close(timeout=20.0):
    try:
        s = connect_fwd(fwd_port, timeout)
        s.close()
        return Op(ok=1)
    except Exception as exc:
        return Op(err="empty close: %r" % (exc,))


def abortive(payload, timeout=20.0):
    try:
        s = connect_fwd(fwd_port, timeout)
        if payload:
            s.sendall(payload)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        s.close()
        return Op(ok=1)
    except Exception as exc:
        return Op(err="abortive: %r" % (exc,))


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
    ok = refused_n = 0
    errs = []
    for r in results:
        ok += r.ok
        refused_n += r.refused
        if r.err is not None:
            errs.append(r.err)
    return ok, refused_n, errs


def finish(name, ok, refused_n, full_n, attempts, errs):
    if errs:
        print("failures (%d): %s" % (len(errs), errs[:8]), flush=True)
        print("EXPECT open_ok=-1 fail=-1 full=0 attempts=-1 refused=-1", flush=True)
        sys.exit(1)
    if name in ("churn", "loss10", "loss20"):
        print("EXPECT open_ok=%d fail=%d full=%d attempts=-1 refused=-1" %
              (ok, refused_n, full_n), flush=True)
    elif name == "abuse":
        print("EXPECT open_ok=-1 fail=-1 full=0 attempts=%d refused=%d" %
              (attempts, refused_n), flush=True)
    else:
        print("EXPECT open_ok=-1 fail=-1 full=0 attempts=-1 refused=-1", flush=True)
    print("%s: PASS ok=%d refused=%d full=%d" %
          (name, ok, refused_n, full_n), flush=True)
    sys.exit(0)


rnd = random.Random(20261222)

if mode == "churn":
    ok = refused_n = 0
    seq_n = 60 if quick else 500
    for i in range(seq_n):
        payload = ("seq-%04d-" % i).encode() * (1 + i % 5)
        r = echo(payload, timeout=10.0, early_fin=(i % 3) == 0)
        if r.err:
            print("sequential #%d failed: %s" % (i, r.err), flush=True)
            finish(mode, ok, refused_n, 0, -1, [r.err])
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
    res = run_pool(jobs, workers)
    ok2, ref2, errs = tally(res)
    if errs:
        finish(mode, ok + ok2, refused_n + ref2, 0, -1, errs)
    ok += ok2
    refused_n += ref2
    print("concurrent churn: %d ok %d refused" % (ok2, ref2), flush=True)

    # 打满 64 条并发流: 每条先完成一次回显证明已建立, 再一起等.
    # 第 65 条必须被直接关闭 (没有 SOCKS 应答, 就是 EOF/RST).
    time.sleep(0.5)
    cap = 64
    opened = threading.Barrier(cap + 1)
    release = threading.Barrier(cap + 1)
    res = [None] * cap

    def holder(i):
        s = None
        try:
            s = connect_fwd(fwd_port, 20.0)
            p = b"cap-%02d" % i
            s.sendall(p)
            if rx(s, len(p)) != p:
                res[i] = Op(err="cap payload")
                opened.abort()
                return
            opened.wait(timeout=20.0)
            release.wait(timeout=20.0)
            res[i] = Op(ok=1)
        except Exception as exc:
            res[i] = Op(err=repr(exc))
        finally:
            if s is not None:
                s.close()

    threads = [threading.Thread(target=holder, args=(i,)) for i in range(cap)]
    for t in threads:
        t.start()
    opened.wait(timeout=30.0)
    full_n = 0
    try:
        extra = connect_fwd(fwd_port, 10.0)
        extra.sendall(b"extra")
        got = extra.recv(16)
        extra.close()
        if got == b"":
            full_n = 1
        else:
            finish(mode, ok, refused_n, full_n, -1, ["65th got %r" % (got,)])
    except (ConnectionResetError, BrokenPipeError):
        full_n = 1
    except Exception as exc:
        finish(mode, ok, refused_n, full_n, -1, ["65th: %r" % (exc,)])
    release.wait(timeout=30.0)
    for t in threads:
        t.join()
    cap_ok, _, cap_errs = tally(res)
    if cap_errs:
        finish(mode, ok + cap_ok, refused_n, full_n, -1, cap_errs)
    ok += cap_ok

    time.sleep(1.5)
    r = echo(b"post-full", timeout=15.0)
    if r.err:
        finish(mode, ok, refused_n, full_n, -1, ["post-full: " + r.err])
    ok += r.ok
    print("full capacity: %d ok, 65th rejected, post-full ok" % cap_ok, flush=True)
    finish(mode, ok, refused_n, full_n, -1, [])

if mode == "abuse":
    ops = 12 if quick else 60
    attempts = ops + 1
    jobs = []
    refused_jobs = 0
    for i in range(ops):
        kind = i % 5
        if kind in (0, 1):
            jobs.append(lambda: abortive(b"x" * 128))
        elif kind == 2:
            jobs.append(empty_close)
        elif kind == 3:
            jobs.append(refused)
            refused_jobs += 1
        else:
            payload = bytes(rnd.getrandbits(8) for _ in range(256))
            jobs.append(lambda p=payload: echo(p, timeout=20.0))
    results = run_pool(jobs, 12)
    ok, refused_n, errs = tally(results)
    if errs:
        finish(mode, ok, refused_n, 0, attempts, errs)
    time.sleep(0.5)
    r = echo(b"after-abuse", timeout=15.0)
    if r.err:
        finish(mode, ok, refused_n, 0, attempts, ["after-abuse: " + r.err])
    if refused_n != refused_jobs:
        finish(mode, ok, refused_n, 0, attempts,
               ["refused_n=%d want %d" % (refused_n, refused_jobs)])
    finish(mode, ok, refused_n, 0, attempts, [])

if mode in ("loss10", "loss20"):
    heavy = loss >= 15
    timeout = 90.0 if not heavy else 120.0
    ok = refused_n = 0
    jobs = []
    if not heavy:
        n_bulk = 1 if quick else 2
        for i in range(n_bulk):
            payload = bytes(rnd.getrandbits(8)
                            for _ in range(12288 if not quick else 8192))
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
    res = run_pool(jobs, 8 if not heavy else 6)
    ok, refused_n, errs = tally(res)
    if errs:
        print("loss failures: %s" % errs[:8], flush=True)
        finish(mode, ok, refused_n, 0, -1, errs)
    finish(mode, ok, refused_n, 0, -1, [])

if mode == "reconnect":
    rounds = 2 if quick else 6
    gap_s = bidle_ms / 1000.0 * 2 + 1.0
    payload = b"reconnect-round-payload-" * 20

    def echo_retry(timeout=8.0):
        deadline = time.time() + timeout
        last = None
        while time.time() < deadline:
            r = echo(payload, timeout=5.0)
            if r.ok:
                return r
            last = r
            time.sleep(0.2)
        return last or Op(err="retry timeout")

    r = echo(payload, timeout=10.0)
    if r.err:
        finish(mode, 0, 0, 0, -1, ["initial: " + r.err])
    ok = 1
    for i in range(rounds):
        time.sleep(gap_s)
        r = echo_retry()
        if not r.ok:
            finish(mode, ok, 0, 0, -1, ["round %d: %s" % (i, r.err or "failed")])
        ok += 1
    print("reconnect: %d rounds ok (idle gap %.1fs)" % (rounds, gap_s), flush=True)
    finish(mode, ok, 0, 0, -1, [])
PY
}

check_panel() {
  local name=$1 srv_log=$2 cli_log=$3
  local exp_open=$4 exp_fail=$5 exp_full=$6 exp_attempts=$7 exp_refused=$8
  python3 - "$name" "$srv_log" "$cli_log" "$exp_open" "$exp_fail" \
    "$exp_full" "$exp_attempts" "$exp_refused" <<'PY'
import re
import sys

name, srv_log, cli_log = sys.argv[1], sys.argv[2], sys.argv[3]
exp_open, exp_fail, exp_full = int(sys.argv[4]), int(sys.argv[5]), int(sys.argv[6])
exp_attempts, exp_refused = int(sys.argv[7]), int(sys.argv[8])

pat = re.compile(r"\[tcp\] streams (\d+)/(\d+)\s+tx (\d+)\s+rx (\d+)\s+"
                 r"open (\d+)\s+fail (\d+)\s+timeout (\d+)\s+connfail (\d+)\s+"
                 r"resfail (\d+)\s+full (\d+)\s+idle (\d+)\s+retx (\d+)/(\d+)\s+"
                 r"ack (\d+)\s+"
                 r"rst (\d+)/(\d+)\s+unk (\d+)\s+bad (\d+)\s+txsfail (\d+)\s+"
                 r"fderr (\d+)\s+thr (\d+)\s+rate ([0-9.]+[KkMm]bps)\s+bo (\d+)\s+"
                 r"g ([0-9.]+[KkMm]bps)\s+win (\d+)\s+fast (\d+)\s+wlim (\d+)\s+"
                 r"ka (\d+)/(\d+)")
fwd_pat = re.compile(
    r"\[tcp-forward\] maps (\d+)\s+accepted (\d+)\s+acceptfail (\d+)")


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


def read_fwd(path):
    lines = []
    with open(path, "r", errors="replace") as f:
        for line in f:
            if "[tcp-forward] maps " in line:
                lines.append(line)
    if not lines:
        raise SystemExit("no [tcp-forward] panel in " + path)
    m = fwd_pat.search(lines[-1])
    if not m:
        raise SystemExit("bad [tcp-forward] panel in %s: %s" %
                         (path, lines[-1].strip()))
    return {"maps": int(m.group(1)), "accepted": int(m.group(2)),
            "acceptfail": int(m.group(3))}, lines[-1].strip()


errs = []
for who, path in (("client", cli_log), ("server", srv_log)):
    p, line = read_panel(path)
    print("  [%s] %s" % (who, line.strip()), flush=True)
    if p["streams"] != 0:
        errs.append("%s streams=%d" % (who, p["streams"]))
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
    if exp_open >= 0 and p["open"] != exp_open:
        errs.append("%s open=%d want %d" % (who, p["open"], exp_open))
    if exp_fail >= 0 and p["fail"] != exp_fail:
        errs.append("%s fail=%d want %d" % (who, p["fail"], exp_fail))
    if who == "client":
        if p["full"] != exp_full:
            errs.append("client full=%d want %d" % (p["full"], exp_full))
    elif p["full"] != 0:
        errs.append("server full=%d" % p["full"])
    if exp_refused >= 0 and p["fail"] < exp_refused:
        errs.append("%s fail=%d below refused=%d" %
                    (who, p["fail"], exp_refused))
    if name == "churn":
        if p["bo"] != 0:
            errs.append("%s bo=%d on clean link" % (who, p["bo"]))
        if p["rate"] <= p["g"] * 0.9 - 100:
            errs.append("%s rate=%.0fkbps below clean budget of g=%.0fkbps" %
                        (who, p["rate"], p["g"]))
    elif name == "abuse":
        if p["bo"] != 0:
            errs.append("%s bo=%d on clean link" % (who, p["bo"]))
    elif name in ("loss10", "loss20"):
        if p["g"] <= 0.0:
            errs.append("%s g=%.0fkbps missing probe rate" % (who, p["g"]))
        if not discounted_while_active(path):
            errs.append("%s never discounted while active (last rate=%.0fkbps g=%.0fkbps)" %
                        (who, p["rate"], p["g"]))
    if who == "client":
        fwd, fline = read_fwd(path)
        print("  [client] %s" % (fline.strip()), flush=True)
        if fwd["maps"] != 2:
            errs.append("tcp-forward maps=%d want 2" % fwd["maps"])
        if fwd["acceptfail"] != 0:
            errs.append("client acceptfail=%d" % fwd["acceptfail"])
        if exp_attempts >= 0:
            if fwd["accepted"] != exp_attempts:
                errs.append("client accepted=%d want %d" %
                            (fwd["accepted"], exp_attempts))
            if p["open"] + p["fail"] + p["full"] != fwd["accepted"]:
                errs.append("client accepted=%d != open+fail+full=%d" %
                            (fwd["accepted"],
                             p["open"] + p["fail"] + p["full"]))
        if exp_attempts < 0 and fwd["accepted"] == 0:
            errs.append("client accepted=0")

if errs:
    print("panel check failed (%s): %s" % (name, "; ".join(errs)), flush=True)
    sys.exit(1)
PY
}

run_phase() {
  local name=$1 loss=$2
  local phase_t0=$SECONDS
  local srv_log="$TMP/${name}-server.log"
  local cli_log="$TMP/${name}-client.log"
  local probe_log="$TMP/${name}-probe.log"
  local extra_srv=() extra_cli=()

  echo "== $name (loss ${loss}%)"
  set_loss "$loss" || fail "$name: netem setup"
  if [ "$name" = "reconnect" ]; then
    extra_srv=(--business-idle-ms "$BIDLE_MS")
    extra_cli=(--business-idle-ms "$BIDLE_MS")
  fi

  ip netns exec "$NS_SRV" "$BIN" tunnel-server --listen "$PORT" \
    --bind "$IP_SRV" --cable faketcp --psk-file "$PSK" --relay --tcp \
    --tcp-max-streams 64 --tcp-idle-ms "$LONG_IDLE_MS" \
    "${extra_srv[@]}" --stats-ms 500 --log-ms 500 >"$srv_log" 2>&1 &
  SRV_PID=$!
  sleep 0.8

  ip netns exec "$NS_CLI" "$BIN" tunnel-client --peer "$IP_SRV:$PORT" \
    --cable faketcp --psk-file "$PSK" \
    --tcp-forward "127.0.0.1:$FWD_PORT=127.0.0.1:$TGT_PORT" \
    --tcp-forward "127.0.0.1:$REFUSE_FWD_PORT=127.0.0.1:$REFUSE_TGT_PORT" \
    --tcp-max-streams 64 --tcp-idle-ms "$LONG_IDLE_MS" \
    "${extra_cli[@]}" --stats-ms 500 --log-ms 500 >"$cli_log" 2>&1 &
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

  run_probe "$name" "$loss" "$probe_log" || {
    echo "--- probe.log ---"
    tail -80 "$probe_log" >&2
    echo "--- client.log (tail) ---"
    tail -30 "$cli_log" >&2
    echo "--- server.log (tail) ---"
    tail -30 "$srv_log" >&2
    fail "$name: probe failed"
  }
  cat "$probe_log"

  local expect_line exp_open exp_fail exp_full exp_attempts exp_refused
  expect_line=$(grep -o 'EXPECT open_ok=[0-9-]* fail=[0-9-]* full=[0-9-]* attempts=[0-9-]* refused=[0-9-]*' \
    "$probe_log" | tail -1)
  [ -n "$expect_line" ] || fail "$name: probe printed no EXPECT"
  exp_open=$(printf '%s\n' "$expect_line" | sed -E 's/.*open_ok=(-?[0-9]+).*/\1/')
  exp_fail=$(printf '%s\n' "$expect_line" | sed -E 's/.*fail=(-?[0-9]+).*/\1/')
  exp_full=$(printf '%s\n' "$expect_line" | sed -E 's/.*full=(-?[0-9]+).*/\1/')
  exp_attempts=$(printf '%s\n' "$expect_line" | sed -E 's/.*attempts=(-?[0-9]+).*/\1/')
  exp_refused=$(printf '%s\n' "$expect_line" | sed -E 's/.*refused=(-?[0-9]+).*/\1/')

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

  check_panel "$name" "$srv_log" "$cli_log" "$exp_open" "$exp_fail" \
    "$exp_full" "$exp_attempts" "$exp_refused" || fail "$name: panel check"

  if [ "$name" = "reconnect" ]; then
    local rounds gap expected_sessions
    gap=$((BIDLE_MS / 1000 * 2 + 1))
    rounds=$(grep -o 'reconnect: [0-9]* rounds ok' "$probe_log" |
      awk '{print $2}')
    [ -n "$rounds" ] || fail "reconnect: probe did not report rounds"
    expected_sessions=$((rounds + 1))
    local chs sess waits
    chs=$(grep -c "handshake complete" "$cli_log")
    sess=$(grep -c "session up" "$srv_log")
    waits=$(grep -c "waiting for local traffic" "$cli_log")
    [ "${chs:-0}" -ge "$expected_sessions" ] ||
      fail "reconnect: client handshakes=$chs want >=$expected_sessions"
    [ "${sess:-0}" -ge "$expected_sessions" ] ||
      fail "reconnect: server sessions=$sess want >=$expected_sessions"
    [ "${waits:-0}" -ge "$rounds" ] ||
      fail "reconnect: client waiting=$waits want >=$rounds"
    echo "  reconnect: handshakes $chs, sessions $sess, idle waits $waits (gap ${gap}s)"
  fi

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

  kill -0 "$SRV_PID" 2>/dev/null || fail "$name: server exited"
  kill -0 "$CLI_PID" 2>/dev/null || fail "$name: client exited"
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
    reconnect) run_phase reconnect 0 ;;
    *) fail "unknown mode: $mode" ;;
  esac
done

echo "stress-tcp-forward: PASS ($MODES)"
exit 0
