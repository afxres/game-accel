#!/bin/bash
#
# Rootless monitor / ga-observer regression:
# 1. JSON monitor.sock + `ga watch --once` (and --recent-average) on two loopback
#    tunnel instances;
# 2. ga-observer auto-discovers two client instances and one server instance,
#    caches chart history and tails log files, serves web assets + API + SSE;
# 3. server observer only listens on loopback; client observer reaches its
#    ga-server data through the profile's ga TCP stream (SOCKS5 CONNECT).
#
# bash scripts/regress-watch.sh [path/to/ga]

set -uo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

BIN=${GA_BIN:-${1:-./build/ga}}
OBS=${GA_OBS:-$(dirname "$BIN")/ga-observer}
[ -x "$BIN" ] || {
  echo "regress-watch: $BIN missing, build first" >&2
  exit 2
}
[ -x "$OBS" ] || {
  echo "regress-watch: $OBS missing, build ga-observer first" >&2
  exit 2
}
command -v python3 >/dev/null || {
  echo "regress-watch: python3 required" >&2
  exit 2
}

PSK=$(openssl rand -hex 32)
TMP=$(mktemp -d)
PORT_SRV=${GA_W_SRV:-40741}
PORT_SOCKS=${GA_W_SOCKS:-15341}
OBS_SRV_PORT=${GA_W_OBS_SRV:-41441}
OBS_CLI_PORT=${GA_W_OBS_CLI:-41442}
RUN_DIR="$TMP/run"
SRV_RUN="$TMP/srv-run"
mkdir -p "$RUN_DIR/ga-cli" "$RUN_DIR/ga-cli2" "$SRV_RUN/ga-srv"

fail=0
cleanup() {
  kill ${SRV_PID:-} ${CLI_PID:-} ${OBS_SRV_PID:-} \
    ${OBS_CLI_PID:-} 2>/dev/null
  wait 2>/dev/null
  rm -rf "$TMP"
}
trap cleanup EXIT

stdbuf -oL "$BIN" tunnel-server --listen "$PORT_SRV" --bind 127.0.0.1 \
  --cable udp --psk-hex "$PSK" --workers 2 --stats-ms 300 --log-ms 1000 \
  --relay --relay-bind4 127.0.0.1 --tcp --tcp-rate-kbps 1024 \
  --watch-socket "$SRV_RUN/ga-srv/monitor.sock" >"$TMP/srv.log" 2>&1 &
SRV_PID=$!
sleep 0.4

stdbuf -oL "$BIN" tunnel-client --peer "127.0.0.1:$PORT_SRV" --cable udp \
  --psk-hex "$PSK" --tcp --socks5 "127.0.0.1:$PORT_SOCKS" --stats-ms 300 \
  --log-ms 1000 --tcp-rate-kbps 1024 \
  --watch-socket "$RUN_DIR/ga-cli/monitor.sock" >"$TMP/cli.log" 2>&1 &
CLI_PID=$!

for _ in $(seq 1 60); do
  grep -q "handshake complete" "$TMP/cli.log" 2>/dev/null && break
  sleep 0.1
done
if ! grep -q "handshake complete" "$TMP/cli.log"; then
  echo "regress-watch: client handshake never completed" >&2
  tail -5 "$TMP/cli.log" >&2
  exit 1
fi
# 第二个 client 实例目录: 同一进程的另一个发现项 (UDP 服务端单 worker,
# 不能再起第二个连到同端口; 用同一 socket 的第二个 runtime 目录验证多实例发现).
ln -sf "$RUN_DIR/ga-cli/monitor.sock" "$RUN_DIR/ga-cli2/monitor.sock"
sleep 1.6

SOCK_S="$SRV_RUN/ga-srv/monitor.sock"
SOCK_C="$RUN_DIR/ga-cli/monitor.sock"

OUT=$("$BIN" watch --socket "$SOCK_S" --socket "$SOCK_C" --once \
  2>"$TMP/once.err")
if [ $? -ne 0 ]; then
  cat "$TMP/once.err" >&2
  echo "regress-watch: --once failed" >&2
  fail=1
fi
for pat in "GA WATCH once" "HBLOSS" "server" "client" "cpu " "mem " \
  "link rate" "jit" "mdev" "floss" "relay flows" "tcp open" "ka 0/0" \
  "tcp_bud" "crit_tx" "tcp_wire" "udp_demand"; do
  case "$OUT" in
    *"$pat"*) ;;
    *)
      echo "regress-watch: --once output missing '$pat'" >&2
      fail=1
      ;;
  esac
done

OUT_AVG=$("$BIN" watch --socket "$SOCK_S" --socket "$SOCK_C" --once \
  --recent-average 2>"$TMP/avg.err")
if [ $? -ne 0 ]; then
  cat "$TMP/avg.err" >&2
  echo "regress-watch: --once --recent-average failed" >&2
  fail=1
fi
case "$OUT_AVG" in
  *"GA WATCH once (recent-average)"*) ;;
  *)
    echo "regress-watch: recent-average header missing" >&2
    fail=1
    ;;
esac

if "$BIN" watch --socket "$SOCK_S" --recent-average >/dev/null 2>&1; then
  echo "regress-watch: --recent-average without --once should fail" >&2
  fail=1
fi
if "$BIN" watch --socket "$TMP/missing.sock" --once >/dev/null 2>&1; then
  echo "regress-watch: missing socket should fail" >&2
  fail=1
fi
if "$BIN" watch --socket "$SOCK_S" >/dev/null 2>&1; then
  echo "regress-watch: interactive TUI should be removed" >&2
  fail=1
fi

stdbuf -oL "$OBS" --listen "127.0.0.1:$OBS_SRV_PORT" --run-dir "$SRV_RUN" \
  --log-file "ga-srv=$TMP/srv.log" --web-root "$PWD/web" \
  >"$TMP/obs-srv.log" 2>&1 &
OBS_SRV_PID=$!
stdbuf -oL "$OBS" --listen "127.0.0.1:$OBS_CLI_PORT" --run-dir "$RUN_DIR" \
  --log-file "ga-cli=$TMP/cli.log" --log-file "ga-cli2=$TMP/cli.log" \
  --remote-port "$OBS_SRV_PORT" --web-root "$PWD/web" \
  >"$TMP/obs-cli.log" 2>&1 &
OBS_CLI_PID=$!
sleep 1.0

python3 - "$OBS_CLI_PORT" "$OBS_SRV_PORT" "$PWD/web" >"$TMP/check.log" 2>&1 <<'PY'
import json
import os
import socket
import sys
import time
import urllib.request

cli_port = int(sys.argv[1])
srv_port = int(sys.argv[2])
web_root = sys.argv[3]


def get_json(port, path, timeout=4.0):
    url = "http://127.0.0.1:%d%s" % (port, path)
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def wait_for(pred, what, timeout=8.0):
    end = time.time() + timeout
    last = None
    while time.time() < end:
        try:
            v = pred()
            if v:
                return v
            last = v
        except Exception as exc:  # noqa: BLE001 - retry until deadline
            last = exc
        time.sleep(0.15)
    raise SystemExit("timeout waiting for %s (last=%r)" % (what, last))


def read_sse(port, path, needle, timeout=8.0):
    url = "http://127.0.0.1:%d%s" % (port, path)
    end = time.time() + timeout
    buf = ""
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        while time.time() < end:
            line = resp.readline()
            if not line:
                break
            buf += line.decode("utf-8", "replace")
            if needle in buf:
                return buf
    raise SystemExit("SSE %s did not contain %r: %r" % (path, needle, buf[:400]))


# Static web assets are optional so the observer backend can be tested
# independently of the web/ frontend tree.
if os.path.isfile(os.path.join(web_root, "index.html")):
    with urllib.request.urlopen("http://127.0.0.1:%d/" % cli_port, timeout=4) as r:
        html = r.read().decode("utf-8")
    assert "GA Observer" in html and "/app.js" in html and "/style.css" in html
    with urllib.request.urlopen("http://127.0.0.1:%d/app.js" % cli_port, timeout=4) as r:
        js = r.read().decode("utf-8")
    assert "EventSource" in js and "prefers-color-scheme" in js
    with urllib.request.urlopen("http://127.0.0.1:%d/style.css" % cli_port, timeout=4) as r:
        css = r.read().decode("utf-8")
    assert "font-mono" in css and "data-theme" in css

# Auto-discovery: two client profiles plus their remote server entries.
def all_instances():
    data = get_json(cli_port, "/api/instances")
    return {i["id"]: i for i in data["instances"]}


def pick_online(mapping, keys=None, only=None):
    if keys is not None:
        if all(mapping.get(k, {}).get("online") for k in keys):
            return mapping
        return None
    if mapping.get(only, {}).get("online"):
        return mapping
    return None


inst = wait_for(
    lambda: pick_online(all_instances(), keys=("ga-cli", "ga-cli2")),
    "local client instances online",
)
for name in ("ga-cli", "ga-cli2"):
    assert inst[name]["role"] == "client", inst[name]
    assert inst[name]["tcp"] is True and inst[name]["socks5_port"] > 0
assert inst["ga-cli"]["log_source"] == "file"


def server_instances():
    data = get_json(srv_port, "/api/instances")
    return {i["id"]: i for i in data["instances"]}


srv_inst = wait_for(
    lambda: pick_online(server_instances(), only="ga-srv"),
    "local server instance online",
)
assert srv_inst["ga-srv"]["role"] == "server"

# Snapshot + history + log cache for a discovered client instance.
snap = get_json(cli_port, "/api/instances/ga-cli/snapshot")
assert snap["proto"] == 17 and snap["role"] == "client"
assert snap["instance"] == "ga-cli" and len(snap["slots"]) == 1

hist = get_json(cli_port, "/api/instances/ga-cli/history?window=60")
pts = hist["workers"][0]["points"]
assert hist["seeded"] is True and len(pts) >= 2, hist
assert len(pts[0]) == 15

logs = get_json(cli_port, "/api/instances/ga-cli/logs?limit=50")
assert logs["items"], logs
assert any("[client" in it["line"] for it in logs["items"]), logs["items"][:3]

# Local SSE snapshot and logs.
read_sse(cli_port, "/api/instances/ga-cli/stream", "event: snapshot")
read_sse(cli_port, "/api/instances/ga-cli/logs/stream?after=0", "event: log")

# Remote server observer is loopback-only on its own port; client observer must
# reach it through ga-cli's TCP stream (SOCKS5 CONNECT) on demand.
remote_id = "remote-ga-cli"
read_sse(cli_port, "/api/instances/%s/stream" % remote_id, "event: snapshot")
inst2 = wait_for(
    lambda: pick_online(all_instances(), only=remote_id),
    "remote server instance online",
)
assert inst2[remote_id]["remote"] is True
assert inst2[remote_id]["role"] == "server"

rhist = get_json(cli_port, "/api/instances/%s/history?window=60" % remote_id)
rpts = rhist["workers"][0]["points"]
assert rhist["seeded"] is True and len(rpts) >= 2, rhist

rbuf = read_sse(cli_port, "/api/instances/%s/logs/stream?after=0" % remote_id, "tunnel server")
assert "event: log" in rbuf, rbuf[:400]

# Server observer itself only needs loopback; verify it answers directly and
# reports its own build/proto.
meta = get_json(srv_port, "/api/meta")
assert meta["proto"] == 17 and meta["build"], meta
print("observer ok")
PY
if [ $? -ne 0 ]; then
  cat "$TMP/check.log" >&2
  echo "regress-watch: observer check failed" >&2
  fail=1
else
  tail -1 "$TMP/check.log"
fi

if [ "$fail" -ne 0 ]; then
  echo "regress-watch: FAIL" >&2
  echo "--- obs client log ---" >&2
  tail -10 "$TMP/obs-cli.log" >&2
  echo "--- obs server log ---" >&2
  tail -10 "$TMP/obs-srv.log" >&2
  echo "--- server log ---" >&2
  tail -10 "$TMP/srv.log" >&2
  echo "--- client log ---" >&2
  tail -10 "$TMP/cli.log" >&2
  exit 1
fi
echo "regress-watch: PASS"
