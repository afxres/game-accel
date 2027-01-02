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
TUI=${GA_TUI:-$(dirname "$BIN")/ga-tui}
[ -x "$BIN" ] || {
  echo "regress-watch: $BIN missing, build first" >&2
  exit 2
}
[ -x "$OBS" ] || {
  echo "regress-watch: $OBS missing, build ga-observer first" >&2
  exit 2
}
[ -x "$TUI" ] || {
  echo "regress-watch: $TUI missing, build ga-tui first" >&2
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

SRV_TOKEN="srv-remote-token"
stdbuf -oL "$OBS" --listen "127.0.0.1:$OBS_SRV_PORT" --run-dir "$SRV_RUN" \
  --log-file "ga-srv=$TMP/srv.log" --web-root "$PWD/web" \
  --token "$SRV_TOKEN" \
  >"$TMP/obs-srv.log" 2>&1 &
OBS_SRV_PID=$!
stdbuf -oL "$OBS" --listen "127.0.0.1:$OBS_CLI_PORT" --run-dir "$RUN_DIR" \
  --log-file "ga-cli=$TMP/cli.log" --log-file "ga-cli2=$TMP/cli.log" \
  --remote-port "$OBS_SRV_PORT" --remote-token "$SRV_TOKEN" \
  --web-root "$PWD/web" \
  >"$TMP/obs-cli.log" 2>&1 &
OBS_CLI_PID=$!
sleep 1.0

python3 - "$OBS_CLI_PORT" "$OBS_SRV_PORT" "$PWD/web" "$SRV_TOKEN" >"$TMP/check.log" 2>&1 <<'PY'
import json
import os
import re
import socket
import sys
import time
import urllib.error
import urllib.request

cli_port = int(sys.argv[1])
srv_port = int(sys.argv[2])
web_root = sys.argv[3]
srv_token = sys.argv[4]


def get_json(port, path, timeout=4.0, token=""):
    url = "http://127.0.0.1:%d%s" % (port, path)
    req = urllib.request.Request(url)
    if token:
        req.add_header("X-Ga-Token", token)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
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
    assert "/core.js" in html and "/glossary.js" in html and "/glossary-data.js" not in html
    assert html.index("/core.js") < html.index("/glossary.js") < html.index("/app.js")
    assert "setting-language" in html and "glossary-overlay" in html and "glossary-root" in html and "term-tooltip" in html
    assert "chart-overlay" in html and "chart-modal-canvas" in html and "chart-tooltip" in html
    win_a = re.search(r'<select id="setting-window">(.*?)</select>', html, re.S)
    win_b = re.search(r'<select id="chart-window">(.*?)</select>', html, re.S)
    assert win_a and win_b, "window select missing"
    assert re.findall(r'value="(\d+)"', win_a.group(1)) == re.findall(
        r'value="(\d+)"', win_b.group(1)
    ), "window select options differ"
    with urllib.request.urlopen("http://127.0.0.1:%d/glossary.html" % cli_port, timeout=4) as r:
        assert "text/html" in r.headers.get("Content-Type", ""), r.headers
        gloss_html = r.read().decode("utf-8")
    assert "GA Glossary" in gloss_html and "glossary-root" in gloss_html
    assert gloss_html.index("core.js") < gloss_html.index("glossary-data.js") < gloss_html.index("glossary.js")
    with urllib.request.urlopen("http://127.0.0.1:%d/core.js" % cli_port, timeout=4) as r:
        core_js = r.read().decode("utf-8")
    assert "GAObserverCore" in core_js and "fmtRateMbps" in core_js
    assert "formatChartTime" in core_js and "nearestPointIndex" in core_js
    assert "buildGlossaryView" in core_js and "glossaryGroupIds" in core_js
    with urllib.request.urlopen("http://127.0.0.1:%d/glossary.js" % cli_port, timeout=4) as r:
        assert "javascript" in r.headers.get("Content-Type", ""), r.headers
        gloss_js = r.read().decode("utf-8")
    assert "GAGlossary" in gloss_js and "glossary-panel" in gloss_js and "glossary-search" in gloss_js
    assert "glossary-scope" in gloss_js and "glossary-standalone" in gloss_js
    assert "glossary-modal-page" in gloss_js and 'mode === "page" ? "glossary-page"' in gloss_js
    with urllib.request.urlopen("http://127.0.0.1:%d/glossary-data.js" % cli_port, timeout=4) as r:
        assert "javascript" in r.headers.get("Content-Type", ""), r.headers
        gloss_bundle = r.read().decode("utf-8")
    assert "GA_GLOSSARY_DATA" in gloss_bundle
    with urllib.request.urlopen("http://127.0.0.1:%d/app.js" % cli_port, timeout=4) as r:
        js = r.read().decode("utf-8")
    assert "EventSource" in js and "prefers-color-scheme" in js
    assert "GAObserverCore" in js and "i18n.json" in js and "glossary.json" in js
    assert "openChartModal" in js and "updateChartTooltip" in js
    assert "GAGlossary" in js and "glossary-root" in js and "glossary-open" in js
    with urllib.request.urlopen("http://127.0.0.1:%d/style.css" % cli_port, timeout=4) as r:
        css = r.read().decode("utf-8")
    assert "font-mono" in css and "data-theme" in css and ".glossary-page" in css
    assert "overscroll-behavior: contain" in css and "html.glossary-open" in css
    assert ".worker-tabs:empty" in css and ".worker-bar .panel-head.compact" in css
    kv_row = re.search(r"\.kv-row\s*\{([^}]*)\}", css)
    kv_key = re.search(r"\.kv-key\s*\{([^}]*)\}", css)
    kv_name = re.search(r"\.kv-key\s+\.kv-name\s*\{([^}]*)\}", css)
    kv_val = re.search(r"\.kv-val\s*\{([^}]*)\}", css)
    assert kv_row and "align-items: baseline" in kv_row.group(1)
    assert kv_key and "flex-wrap: wrap" in kv_key.group(1)
    assert kv_name and "text-overflow: ellipsis" in kv_name.group(1) and "white-space: nowrap" in kv_name.group(1)
    assert kv_val and "flex: 0 0 auto" in kv_val.group(1) and "white-space: nowrap" in kv_val.group(1)

    # i18n and glossary JSON are served by the observer with JSON MIME.
    def get_web_json(path):
        with urllib.request.urlopen("http://127.0.0.1:%d%s" % (cli_port, path), timeout=4) as r:
            assert "application/json" in r.headers.get("Content-Type", ""), r.headers
            return json.loads(r.read().decode("utf-8"))

    i18n = get_web_json("/i18n.json")
    glossary = get_web_json("/glossary.json")
    match = re.search(r"window\.GA_GLOSSARY_DATA = (\{.*\});\s*\Z", gloss_bundle, re.S)
    assert match, "glossary-data.js payload missing"
    bundle = json.loads(match.group(1))
    assert bundle.get("glossary") == glossary, "glossary-data.js is stale vs glossary.json"
    assert bundle.get("i18n", {}).get("locales") == i18n.get("locales")
    locales = ("zh-CN", "en")
    assert i18n.get("version") == 1 and i18n.get("default") == "en", i18n
    assert set(locales) <= set(i18n.get("locales", [])), i18n.get("locales")
    messages = i18n.get("messages", {})
    for loc in locales:
        assert isinstance(messages.get(loc), dict) and messages[loc], loc
    keys_en = set(messages["en"])
    assert set(messages["zh-CN"]) == keys_en, (
        sorted(keys_en ^ set(messages["zh-CN"]))
    )
    placeholders = re.compile(r"\{(\w+)\}")
    for loc in locales:
        for key, val in messages[loc].items():
            assert isinstance(val, str) and val.strip(), (loc, key)
    for key in keys_en:
        assert set(placeholders.findall(messages["en"][key])) == set(
            placeholders.findall(messages["zh-CN"][key])
        ), key
    for key in re.findall(r'data-i18n(?:-placeholder)?="([^"]+)"', html):
        assert key in keys_en, "HTML i18n key missing: %s" % key
    for source_name, source in (("app.js", js), ("glossary.js", gloss_js), ("glossary.html", gloss_html)):
        for key in re.findall(r'\bt\("([A-Za-z0-9_.]+)"(?:,|\))', source):
            assert key in keys_en, "%s i18n key missing: %s" % (source_name, key)
    for key in ("value.connecting", "value.idle"):
        assert key in keys_en, "dynamic status i18n key missing: %s" % key
    for loc in locales:
        for key in bundle.get("i18n", {}).get("messages", {}).get(loc, {}):
            assert key in messages[loc], "bundle i18n key missing from i18n.json: %s" % key
        for key in ("glossary.title", "glossary.search_placeholder", "glossary.scope.all", "theme.auto"):
            assert key in bundle.get("i18n", {}).get("messages", {}).get(loc, {}), (loc, key)

    assert glossary.get("version") == 2 and glossary.get("groups") and glossary.get("terms")
    assert set(locales) <= set(glossary.get("locales", [])), glossary.get("locales")
    groups = glossary["groups"]
    kinds = {"snapshot", "log", "tools"}
    orders = set()
    for gid, group in groups.items():
        assert group.get("kind") in kinds, gid
        order = group.get("order")
        assert isinstance(order, int) and not isinstance(order, bool) and order not in orders, gid
        orders.add(order)
        for field in ("title", "notes"):
            if field not in group:
                continue
            obj = group.get(field)
            assert isinstance(obj, dict), (gid, field)
            for loc in locales:
                assert isinstance(obj.get(loc), str) and obj[loc].strip(), (gid, field, loc)
    terms = glossary["terms"]
    for key, term in terms.items():
        assert "group" not in term, key
        term_groups = term.get("groups")
        assert isinstance(term_groups, list) and term_groups, key
        assert len(term_groups) == len(set(term_groups)), key
        for gid in term_groups:
            assert gid in groups, (key, gid)
        for field in ("name", "full", "help"):
            obj = term.get(field)
            assert isinstance(obj, dict), (key, field)
            for loc in locales:
                assert isinstance(obj.get(loc), str) and obj[loc].strip(), (key, field, loc)
        for field in ("abbr", "unit"):
            if field in term:
                assert isinstance(term[field], str) and term[field].strip(), (key, field)
    for kind in kinds:
        assert any(g.get("kind") == kind for g in groups.values()), kind
    for gid in (
        "log_loss", "log_cable", "log_proc", "log_fec", "log_link",
        "log_entry", "log_relay", "log_tcp", "log_tools",
    ):
        assert gid in groups, gid
        assert any(gid in t.get("groups", []) for t in terms.values()), gid
    for gid, group in groups.items():
        if group.get("kind") == "log":
            assert any(gid in t.get("groups", []) for t in terms.values()), gid
    assert "standard deviation" in terms["rtt_mdev_ms"]["help"]["en"].lower()
    assert "标准差" in terms["rtt_mdev_ms"]["help"]["zh-CN"]
    detail_keys = []
    for block in re.findall(r"keys:\s*\[(.*?)\]", js, re.S):
        detail_keys += re.findall(r'"([a-z0-9_]+)"', block)
    assert detail_keys, "no DETAIL key lists found in app.js"
    missing_terms = [key for key in detail_keys if key not in terms]
    assert not missing_terms, "DETAIL keys missing from glossary: %r" % missing_terms[:10]
    for key in (
        "hbloss_pct", "rtt_ms", "link_rate_bps", "tcp_budget_bps", "udp_cap_bps",
        "ploss_pct", "closs_pct", "rtt_base_ms", "rtt_thr_ms", "tx_mbps", "rx_mbps",
        "cpu_pct", "rss_bytes", "flows",
    ):
        assert key in terms, "glossary missing key: %s" % key
    for key in (
        "log_cable_dlv", "log_cable_vol", "log_fec_red", "log_fec_q",
        "log_link_paused", "log_link_cong", "log_tools_dec", "log_tools_note",
    ):
        assert key in terms, "glossary missing log key: %s" % key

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
    data = get_json(srv_port, "/api/instances", token=srv_token)
    return {i["id"]: i for i in data["instances"]}


srv_inst = wait_for(
    lambda: pick_online(server_instances(), only="ga-srv"),
    "local server instance online",
)
assert srv_inst["ga-srv"]["role"] == "server"

# Snapshot + history + log cache for a discovered client instance.
snap = get_json(cli_port, "/api/instances/ga-cli/snapshot")
assert snap["proto"] == 18 and snap["role"] == "client"
assert snap["instance"] == "ga-cli" and len(snap["slots"]) == 1

hist = get_json(cli_port, "/api/instances/ga-cli/history?window=60")
pts = hist["workers"][0]["points"]
assert hist["seeded"] is True and len(pts) >= 2, hist
assert len(pts[0]) == 12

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
assert '"boot":' in rbuf, rbuf[:400]

# Server observer itself only needs loopback; verify it answers directly and
# reports its own build/proto.
meta = get_json(srv_port, "/api/meta", token=srv_token)
assert meta["proto"] == 18 and meta["build"], meta
try:
    get_json(srv_port, "/api/meta")
    raise AssertionError("server observer should require token")
except urllib.error.HTTPError as exc:
    assert exc.code == 401, exc.code
print("observer ok")
PY
if [ $? -ne 0 ]; then
  cat "$TMP/check.log" >&2
  echo "regress-watch: observer check failed" >&2
  fail=1
else
  tail -1 "$TMP/check.log"
fi

if [ "$fail" -eq 0 ]; then
  if ! "$TUI" --url "http://127.0.0.1:$OBS_CLI_PORT" --once \
    >"$TMP/tui.log" 2>&1; then
    cat "$TMP/tui.log" >&2
    echo "regress-watch: ga-tui --once failed" >&2
    fail=1
  elif ! grep -q "GA TUI once" "$TMP/tui.log" ||
    ! grep -q "ga-cli" "$TMP/tui.log" ||
    ! grep -q "HBLOSS" "$TMP/tui.log"; then
    cat "$TMP/tui.log" >&2
    echo "regress-watch: ga-tui --once output missing expected fields" >&2
    fail=1
  fi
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
