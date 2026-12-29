#!/bin/bash
#
# Rootless watch regression: local monitor socket + `ga watch`.
#
# 1. UDP tunnel over loopback with --watch-socket on both ends;
# 2. `ga watch --once` renders both instances, the table header, link line and
#    selected-instance detail;
# 3. a missing socket exits non-zero;
# 4. interactive TUI in a pty: dashboard renders at 113x34, keys c/C/p/Tab/
#    Shift-Tab/h/l/arrows/j/k/1-8/r switch chart/pause/instance/worker and
#    reset history, a resize below 64x18 shows the "terminal too small" hint
#    and restoring it redraws, q exits cleanly;
# 5. --ascii + NO_COLOR renders pure ASCII without ANSI escapes;
# 6. auto-discovery scans GA_WATCH_RUN_DIR/ga-*/monitor.sock when --socket is
#    omitted;
# 7. killing and restarting a daemon makes watch reconnect and show the new pid;
# 8. a build-id mismatch after the binary on disk changed re-execs watch in place.
#
# bash scripts/regress-watch.sh [path/to/ga]

set -uo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

BIN=${GA_BIN:-${1:-./build/ga}}
[ -x "$BIN" ] || {
  echo "regress-watch: $BIN missing, build first" >&2
  exit 2
}
command -v python3 >/dev/null || {
  echo "regress-watch: python3 required for the pty smoke" >&2
  exit 2
}

PSK=$(openssl rand -hex 32)
TMP=$(mktemp -d)
SOCK_S="$TMP/srv.sock"
SOCK_C="$TMP/cli.sock"
PORT_SRV=${GA_W_SRV:-40741}
PORT_SOCKS=${GA_W_SOCKS:-15341}
RUN_DIR="$TMP/run"
mkdir -p "$RUN_DIR/ga-srv" "$RUN_DIR/ga-cli"
ln -s "$SOCK_S" "$RUN_DIR/ga-srv/monitor.sock"
ln -s "$SOCK_C" "$RUN_DIR/ga-cli/monitor.sock"
FAKE_SOCK="$TMP/fake.sock"
WATCH_COPY="$TMP/ga-watch"
cp -f "$BIN" "$WATCH_COPY"
chmod +x "$WATCH_COPY"

fail=0
cleanup() {
  kill ${SRV_PID:-} ${CLI_PID:-} 2>/dev/null
  wait 2>/dev/null
  rm -rf "$TMP"
}
trap cleanup EXIT

stdbuf -oL "$BIN" tunnel-server --listen "$PORT_SRV" --bind 127.0.0.1 \
  --cable udp --psk-hex "$PSK" --workers 1 --stats-ms 300 --log-ms 300 \
  --relay --relay-bind 127.0.0.1 --tcp --tcp-rate-kbps 1024 \
  --watch-socket "$SOCK_S" >"$TMP/srv.log" 2>&1 &
SRV_PID=$!
sleep 0.4

stdbuf -oL "$BIN" tunnel-client --peer "127.0.0.1:$PORT_SRV" --cable udp \
  --psk-hex "$PSK" --tcp --socks5 "127.0.0.1:$PORT_SOCKS" --stats-ms 300 \
  --log-ms 300 --tcp-rate-kbps 1024 \
  --watch-socket "$SOCK_C" >"$TMP/cli.log" 2>&1 &
CLI_PID=$!
sleep 1.6

OUT=$("$BIN" watch --socket "$SOCK_S" --socket "$SOCK_C" --once 2>"$TMP/once.err")
if [ $? -ne 0 ]; then
  cat "$TMP/once.err" >&2
  echo "regress-watch: --once failed" >&2
  fail=1
fi
for pat in "GA WATCH once" "HBLOSS" "server" "client" "cpu " "mem " \
  "link rate" "jit" "mdev" "floss" "relay flows" "tcp open" "ka 0/0" \
  "active 0/96" "tcp_bud 1.02 Mbps" "crit_tx" "tcp_wire" "udp_demand"; do
  case "$OUT" in
    *"$pat"*) ;;
    *)
      echo "regress-watch: --once output missing '$pat'" >&2
      fail=1
      ;;
  esac
done
for log in "$TMP/srv.log" "$TMP/cli.log"; do
  if ! grep -Eq '\[tcp\] streams .* rate 1\.02Mbps.* ka 0/0$' "$log"; then
    echo "regress-watch: $(basename "$log") missing capped [tcp] rate" >&2
    fail=1
  fi
  if ! grep -Eq '\[link\] rate .* crit_tx .* tcp_wire .* udp_demand .* tcp 1\.02Mbps' "$log"; then
    echo "regress-watch: $(basename "$log") missing capped [link] fields" >&2
    fail=1
  fi
done

OUT_AVG=$("$BIN" watch --socket "$SOCK_S" --socket "$SOCK_C" --once \
  --recent-average 2>"$TMP/avg.err")
if [ $? -ne 0 ]; then
  cat "$TMP/avg.err" >&2
  echo "regress-watch: --once --recent-average failed" >&2
  fail=1
fi
for pat in "GA WATCH once (recent-average)" "HBLOSS" "cpu " "mem " \
  "link rate" "jit" "mdev" "floss" "relay flows"; do
  case "$OUT_AVG" in
    *"$pat"*) ;;
    *)
      echo "regress-watch: --recent-average output missing '$pat'" >&2
      fail=1
      ;;
  esac
done

AVG_ERR=$("$BIN" watch --socket "$SOCK_S" --recent-average 2>&1 >/dev/null || true)
case "$AVG_ERR" in
  *"requires --once"*) ;;
  *)
    echo "regress-watch: --recent-average without --once should fail" >&2
    fail=1
    ;;
esac

if "$BIN" watch --socket "$TMP/missing.sock" --once >/dev/null 2>&1; then
  echo "regress-watch: missing socket should fail" >&2
  fail=1
fi

python3 - "$BIN" "$SOCK_S" "$SOCK_C" "$SRV_PID" "$PORT_SRV" "$PSK" "$TMP" \
  "$RUN_DIR" "$FAKE_SOCK" "$WATCH_COPY" >"$TMP/pty.log" 2>&1 <<'PY'
import fcntl
import os
import pty
import re
import select
import signal
import socket
import struct
import subprocess
import sys
import termios
import threading
import time

binp, s1, s2 = sys.argv[1:4]
srv_pid = int(sys.argv[4])
srv_port, psk, tmpdir = sys.argv[5], sys.argv[6], sys.argv[7]
run_dir, fake_sock, watch_copy = sys.argv[8], sys.argv[9], sys.argv[10]
CSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


class Session:
    def __init__(self, args=(), env=None, argv=None, exe=None):
        exe = exe or binp
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            if argv is None:
                argv = [exe, "watch", "--socket", s1, "--socket", s2,
                        "--refresh-ms", "200"] + list(args)
            if env is not None:
                os.execve(exe, argv, env)
            os.execv(exe, argv)
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ,
                    struct.pack("HHHH", 34, 113, 0, 0))
        self.raw = b""

    def pump(self, seconds):
        end = time.time() + seconds
        while time.time() < end:
            ready, _, _ = select.select([self.fd], [], [], 0.05)
            if not ready:
                continue
            try:
                chunk = os.read(self.fd, 65536)
            except OSError:
                return
            if not chunk:
                return
            self.raw += chunk

    def latest(self):
        text = self.raw.decode("utf-8", "replace")
        idx = text.rfind("\x1b[H")
        if idx >= 0:
            text = text[idx + 3:]
        return text, CSI.sub("", text)

    def wait_plain(self, pred, what, seconds=3.0):
        end = time.time() + seconds
        while time.time() < end:
            self.pump(0.05)
            raw_frame, plain = self.latest()
            if pred(plain):
                return raw_frame, plain
        raise SystemExit("wait timeout: " + what)

    def wait(self, needle, seconds=3.0):
        return self.wait_plain(lambda p: needle in p, needle, seconds)

    def send(self, data):
        self.raw = b""
        os.write(self.fd, data)

    def resize(self, rows, cols):
        self.raw = b""
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ,
                    struct.pack("HHHH", rows, cols, 0, 0))
        try:
            os.kill(self.pid, 28)  # SIGWINCH
        except ProcessLookupError:
            pass

    def close(self):
        self.raw = b""
        os.write(self.fd, b"q")
        end = time.time() + 2.0
        while time.time() < end:
            self.pump(0.05)
            got, status = os.waitpid(self.pid, os.WNOHANG)
            if got == self.pid:
                if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
                    raise SystemExit(f"tui bad exit status {status}")
                return
        try:
            os.kill(self.pid, 9)
        except ProcessLookupError:
            pass
        raise SystemExit("tui did not exit after q")


def focus_has(role):
    return lambda p: any(
        "FOCUS" in line and role in line for line in p.splitlines())


s = Session()
try:
    _, plain = s.wait("link + TX/RX (Mbps)")
    for needle in ("GA WATCH", "OVERVIEW", "FOCUS", "TRAFFIC", "LINK BUDGET",
                   "HBLOSS", "CPU", "MEM", "CHART", "DETAIL", "TCP", "UDP",
                   "server", "client"):
        if needle not in plain:
            raise SystemExit("tui missing " + needle)
    if "TX throughput" in plain or "RX throughput" in plain:
        raise SystemExit("standalone TX/RX charts still present")
    s.wait_plain(
        lambda p: any("\u2800" <= ch <= "\u28ff" for ch in p),
        "braille chart glyphs")
    s.wait_plain(focus_has("server"), "focus server worker 1/1")

    s.send(b"c")
    s.wait("budgets (Mbps)")
    s.send(b"C")
    s.wait("link + TX/RX (Mbps)")

    s.send(b"p")
    s.wait("PAUSED")
    s.send(b"p")
    s.wait("LIVE")

    s.send(b"\t")
    s.wait_plain(focus_has("client"), "focus client after Tab")
    s.send(b"\x1b[Z")
    s.wait_plain(focus_has("server"), "focus server after Shift-Tab")
    s.send(b"l")
    s.wait_plain(focus_has("client"), "focus client after l")
    s.send(b"h")
    s.wait_plain(focus_has("server"), "focus server after h")
    s.send(b"\x1b[C")
    s.wait_plain(focus_has("client"), "focus client after Right")
    s.send(b"\x1b[D")
    s.wait_plain(focus_has("server"), "focus server after Left")
    s.send(b"r")
    s.wait_plain(lambda p: "OVERVIEW" in p, "redraw after r")
    for key, what in ((b"j", "worker down"), (b"k", "worker up"),
                      (b"\x1b[A", "ArrowUp"), (b"\x1b[B", "ArrowDown"),
                      (b"1", "worker 1"), (b"2", "worker 2")):
        s.send(key)
        s.wait_plain(lambda p: "OVERVIEW" in p, "redraw after " + what)

    s.resize(17, 63)
    s.wait("terminal too small")
    s.resize(34, 113)
    s.wait("OVERVIEW")
    s.wait("DETAIL")
    s.close()
finally:
    try:
        os.kill(s.pid, 9)
    except OSError:
        pass

# --ascii + NO_COLOR: ASCII glyphs, no ANSI escapes.
env = dict(os.environ, NO_COLOR="1", GA_WATCH_ASCII="1")
a = Session(args=("--ascii",), env=env)
try:
    raw_frame, plain = a.wait("OVERVIEW")
    if "\x1b" in raw_frame:
        raise SystemExit("ascii/NO_COLOR frame still has escapes")
    for ch in raw_frame:
        if not (0x20 <= ord(ch) <= 0x7e or ch in "\r\n"):
            raise SystemExit(f"ascii mode leaked non-ascii {ch!r}")
    if "+" not in plain or "|" not in plain:
        raise SystemExit("ascii borders missing")
    a.close()
finally:
    try:
        os.kill(a.pid, 9)
    except OSError:
        pass

# 自动发现: 不传 --socket, 用 GA_WATCH_RUN_DIR 指向临时 ga-* 目录.
d = Session(argv=[binp, "watch", "--refresh-ms", "200"],
            env=dict(os.environ, GA_WATCH_RUN_DIR=run_dir))
try:
    d.wait_plain(lambda p: "ga-srv" in p and "ga-cli" in p,
                 "auto-discovered ga-* sockets", seconds=5)
    d.wait("OVERVIEW")
    d.close()
finally:
    try:
        os.kill(d.pid, 9)
    except OSError:
        pass

# daemon 断开重连: 杀掉 server 再用同一 socket 路径重启, watch 应自动重连并显示新 pid.
r = Session(argv=[binp, "watch", "--socket", s1, "--refresh-ms", "200"])
new_proc = None
logf = None
try:
    r.wait_plain(focus_has("server"), "reconnect watch shows server")
    r.wait(f"pid {srv_pid}", seconds=4)
    os.kill(srv_pid, signal.SIGTERM)
    time.sleep(0.4)
    logf = open(os.path.join(tmpdir, "srv2.log"), "wb")
    new_proc = subprocess.Popen(
        [binp, "tunnel-server", "--listen", str(srv_port), "--bind",
         "127.0.0.1", "--cable", "udp", "--psk-hex", psk, "--workers", "1",
         "--stats-ms", "300", "--relay", "--relay-bind", "127.0.0.1",
         "--tcp", "--watch-socket", s1],
        stdout=logf, stderr=subprocess.STDOUT)
    r.wait_plain(lambda p: f"pid {new_proc.pid}" in p,
                 "watch reconnected to restarted daemon", seconds=8)
    r.close()
finally:
    if new_proc is not None:
        new_proc.terminate()
        try:
            new_proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            new_proc.kill()
    if logf is not None:
        logf.close()
    try:
        os.kill(r.pid, 9)
    except OSError:
        pass

# build mismatch + 磁盘二进制更新: watch 应恢复终端并原地 execv 新二进制.
# 覆盖同协议不同 build, 以及协议版本变化 (旧 watch 在 decode 的 proto 校验处
# 失败, 必须先看原始帧头设置 build_mismatch 才能触发 re-exec).
MAGIC, PROTO = 0x47415731, 10


def run_mismatch_case(label, proto, build_bytes):
    fake_path = f"{fake_sock}.{label}"
    try:
        os.unlink(fake_path)
    except OSError:
        pass
    hdr = struct.pack("<8Iqq32s", MAGIC, proto, 1, 1, 1, 0, 4242, 0,
                      1_000_000_000, 1_000_000_000, build_bytes)
    assert len(hdr) == 80
    payload = hdr + bytes(992)
    frame = struct.pack("<I", len(payload)) + payload
    accepted = []
    stop_evt = threading.Event()

    def serve_fake():
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(fake_path)
        srv.listen(8)
        srv.settimeout(0.2)
        while not stop_evt.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            accepted.append(1)

            def one(c):
                try:
                    c.sendall(frame)
                    while not stop_evt.is_set():
                        try:
                            if not c.recv(64):
                                break
                        except OSError:
                            break
                        time.sleep(0.05)
                except OSError:
                    pass
                finally:
                    c.close()

            threading.Thread(target=one, args=(conn,), daemon=True).start()
        srv.close()
        try:
            os.unlink(fake_path)
        except OSError:
            pass

    t = threading.Thread(target=serve_fake, daemon=True)
    t.start()
    for _ in range(50):
        if os.path.exists(fake_path):
            break
        time.sleep(0.05)
    m = Session(argv=[watch_copy, "watch", "--socket", fake_path,
                      "--refresh-ms", "200"], exe=watch_copy)
    try:
        end = time.time() + 6
        while time.time() < end and not accepted:
            m.pump(0.05)
            time.sleep(0.02)
        if not accepted:
            raise SystemExit(f"{label}: watch never connected to fake daemon")
        st = os.stat(watch_copy)
        os.utime(watch_copy,
                 ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))
        end = time.time() + 8
        left_alt = False
        while time.time() < end:
            m.pump(0.05)
            if b"\x1b[?1049l" in m.raw:
                left_alt = True
                break
        if not left_alt:
            raise SystemExit(f"{label}: watch did not re-exec on mismatch "
                             f"(connections={len(accepted)})")
        # 新进程重新进入全屏, 发 q 正常退出.
        end = time.time() + 3
        while time.time() < end:
            m.pump(0.05)
            idx = m.raw.find(b"\x1b[?1049l")
            if b"\x1b[?1049h" in m.raw[idx:]:
                break
        m.close()
    finally:
        try:
            os.kill(m.pid, 9)
        except OSError:
            pass
        stop_evt.set()
        t.join(timeout=1)


run_mismatch_case("build", PROTO, b"other-build")
run_mismatch_case("proto", PROTO + 1, b"other-build")

print("tui ok")
PY
if [ $? -ne 0 ]; then
  cat "$TMP/pty.log" >&2
  echo "regress-watch: tui smoke failed" >&2
  fail=1
fi

if [ "$fail" -ne 0 ]; then
  echo "regress-watch: FAIL" >&2
  echo "--- server log ---" >&2
  tail -10 "$TMP/srv.log" >&2
  echo "--- client log ---" >&2
  tail -10 "$TMP/cli.log" >&2
  exit 1
fi
echo "regress-watch: PASS"
