#!/bin/bash
# `ga` 子命令冒烟.
#
# 这些入口在 tools/tunnel 的命令实现里, 单测覆盖不到分派层; ctest 里跑一遍
# 是它们唯一的"改坏了会红"的机会. 只挑不需要 CAP_NET_RAW 的路径: raw-*,
# tcp-* 的报错分支在开 socket 之前就返回, 也能跑; 真正的收发留在
# scripts/regress-*.sh.
set -u

BIN=${1:?usage: regress-cli-smoke.sh <path-to-ga>}
TMP=$(mktemp -d)
SERVER_PID=

cleanup() {
  if [ -n "$SERVER_PID" ]; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT

fail() {
  echo "regress-cli-smoke: FAIL: $*" >&2
  exit 1
}

expect_status() {
  local want=$1
  shift
  "$@" >"$TMP/out" 2>"$TMP/err"
  local got=$?
  [ "$got" -eq "$want" ] || fail "expected exit $want, got $got: $*"
}

check_version_output() {
  local name=$1 file=$2
  grep -qE "^${name} [^[:space:]]+$" "$file" ||
    fail "version output has no $name version line"
  grep -qE '^commit   [^[:space:]]+$' "$file" ||
    fail "version output has no commit line"
  grep -qE '^built    [0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$' \
    "$file" || fail "version output has no ISO build time"
}

expect_status 0 "$BIN" --help
grep -q '^usage: ga ' "$TMP/out" || fail "ga --help usage line mismatch"
grep -qE '^  ga --help, -h$' "$TMP/out" || fail "ga --help omits --help row"
grep -qE '^  ga --version, -v$' "$TMP/out" || fail "ga --help omits --version row"
expect_status 0 "$BIN" version
cp "$TMP/out" "$TMP/ver"
check_version_output ga "$TMP/ver"
grep -qE '^openssl  ' "$TMP/ver" || fail "version output has no openssl line"
grep -qE '^protocol ga/[0-9]+ .*, monitor/[0-9]+$' "$TMP/ver" ||
  fail "version output has no ga/monitor protocol line"
expect_status 0 "$BIN" --version
cmp -s "$TMP/ver" "$TMP/out" || fail "ga --version output differs from version"
expect_status 0 "$BIN" -v
cmp -s "$TMP/ver" "$TMP/out" || fail "ga -v output differs from version"
expect_status 2 "$BIN"
expect_status 2 "$BIN" no-such-command

# keygen: 输出必须是一行 64 个十六进制字符; 落盘时是 0600.
hex=$("$BIN" keygen) || fail "keygen to stdout"
[ "${#hex}" -eq 64 ] || fail "keygen printed ${#hex} chars, want 64"
"$BIN" keygen --out "$TMP/psk" >/dev/null || fail "keygen --out"
[ "$(wc -c <"$TMP/psk")" -eq 65 ] || fail "psk file is not one 64-char line"
[ "$(stat -c %a "$TMP/psk")" -eq 600 ] || fail "psk file mode is not 0600"
# 组/其他人有任何权限的密钥文件必须拒绝, 而不是照常读进来.
cp "$TMP/psk" "$TMP/psk-644"
chmod 644 "$TMP/psk-644"
expect_status 2 "$BIN" tunnel-client --peer 127.0.0.1:1 \
  --psk-file "$TMP/psk-644"
grep -q "accessible by owner only" "$TMP/err" ||
  fail "insecure psk file error message missing"
expect_status 2 "$BIN" keygen --out
expect_status 2 "$BIN" keygen --bogus
expect_status 1 "$BIN" keygen --out "$TMP/no-such-dir/psk"

# --tcp 的前置条件必须显式报错: 客户端要 --socks5, 服务端要 --relay.
expect_status 2 "$BIN" tunnel-client --peer 127.0.0.1:1 --tcp \
  --psk-file "$TMP/psk"
grep -q -- "--tcp requires --socks5" "$TMP/err" ||
  fail "--tcp client precondition message missing"
expect_status 2 "$BIN" tunnel-server --listen 1 --tcp --psk-file "$TMP/psk"
grep -q -- "--tcp on the server requires --relay" "$TMP/err" ||
  fail "--tcp server precondition message missing"

# 隧道两端参数/入口错误: 缺 --peer/--listen, 未知 cable, 非本机 bind 地址.
expect_status 2 "$BIN" tunnel-client --psk-hex "$hex"
grep -q "need --peer" "$TMP/err" || fail "tunnel-client missing --peer message"
expect_status 2 "$BIN" tunnel-client --peer 127.0.0.1:1 --psk-hex "$hex" \
  --cable bogus
grep -q "unknown cable" "$TMP/err" || fail "tunnel-client bad cable message"
expect_status 2 "$BIN" tunnel-server --psk-hex "$hex"
grep -q "need --listen" "$TMP/err" || fail "tunnel-server missing --listen message"
expect_status 2 "$BIN" tunnel-server --listen 27000 --psk-hex "$hex" \
  --cable bogus
grep -q "unknown cable" "$TMP/err" || fail "tunnel-server bad cable message"
expect_status 1 "$BIN" tunnel-client --peer 127.0.0.1:4042 --psk-hex "$hex" \
  --cable udp --socks5 192.0.2.1:27017
grep -q "socks5 udp relay bind failed" "$TMP/err" ||
  fail "tunnel-client socks5 udp bind failure message missing"
expect_status 1 "$BIN" tunnel-client --peer 127.0.0.1:4042 --psk-hex "$hex" \
  --cable udp --udp-forward 192.0.2.1:27015=203.0.113.10:27015
grep -q "udp-forward bind" "$TMP/err" ||
  fail "tunnel-client udp-forward bind failure message missing"
expect_status 1 "$BIN" tunnel-client --peer 127.0.0.1:4042 --psk-hex "$hex" \
  --cable udp --tcp-forward 192.0.2.1:27016=203.0.113.10:27015
grep -q "tcp-forward bind" "$TMP/err" ||
  fail "tunnel-client tcp-forward bind failure message missing"

# 观测层仿真器: 两种模式各跑一次, 以及三条参数错误.
expect_status 0 "$BIN" stats-sim --table
expect_status 0 "$BIN" stats-sim --trace --seconds 0.05 --rate-kbps 5000 \
  --shard-bytes 200 --loss 0.1 --burst 1.4 --k 6 --seed 7
expect_status 0 "$BIN" stats-sim --trace --seconds 1.2 --rate-kbps 5000 \
  --shard-bytes 200 --loss 0.1 --burst 1.4 --k 6 --seed 7
expect_status 2 "$BIN" stats-sim
expect_status 2 "$BIN" stats-sim --table --loss 1.0
expect_status 2 "$BIN" stats-sim --table --rate-kbps 0
expect_status 2 "$BIN" stats-sim --bogus

# FEC 离线台: 最短的一轮, 以及参数非法.
expect_status 0 "$BIN" fec-sim --seconds 0.02 --m 1 --loss 0.1 \
  --rate-kbps 2000 --pkt-size 120
expect_status 0 "$BIN" fec-sim --seconds 0.02 --k 2 --m 0 --loss 0.02 \
  --burst 1.0 --rate-kbps 1000 --pkt-size 120 --interleave 2 --ilv-table
expect_status 0 "$BIN" fec-sim --seconds 0.02 --k 2 --m 1 --loss 0.05 \
  --rate-kbps 1000 --pkt-size 120 --layered
expect_status 0 "$BIN" fec-sim --seconds 20 --k 2 --m 1 --loss 0.05 \
  --burst 1.0 --rate-kbps 1000 --pkt-size 120 --feedback --fb-ms 25 \
  --one-way-ms 5
expect_status 2 "$BIN" fec-sim --k 0
expect_status 2 "$BIN" fec-sim --seconds 0.02 --feedback --rate-kbps 1000 \
  --line-kbps 500
expect_status 2 "$BIN" fec-sim --seconds 0.02 --k 16 --layered --m 20

# 需要 root 的入口只验"参数不对就退出": 它们在 open() 之前就返回 2.
expect_status 2 "$BIN" raw-listen
expect_status 2 "$BIN" raw-listen --bogus
expect_status 2 "$BIN" raw-listen --port 0
expect_status 2 "$BIN" raw-probe
expect_status 2 "$BIN" raw-probe --bogus
expect_status 2 "$BIN" raw-probe --peer bad
expect_status 2 "$BIN" raw-probe --peer-port 1 --bogus
expect_status 2 "$BIN" raw-probe --max-payload 0 --bogus
expect_status 2 "$BIN" tcp-accept
expect_status 2 "$BIN" tcp-accept --bogus
expect_status 2 "$BIN" tcp-accept --port 0
expect_status 2 "$BIN" tcp-connect
expect_status 2 "$BIN" tcp-connect --bogus
expect_status 2 "$BIN" tcp-connect --peer bad
expect_status 2 "$BIN" socks-probe
expect_status 2 "$BIN" socks-probe probe
expect_status 2 "$BIN" socks-probe echo
expect_status 2 "$BIN" socks-probe --bogus
expect_status 2 "$BIN" socks-probe probe --proxy bad --target 127.0.0.1:1
expect_status 2 "$BIN" socks-probe probe --proxy 127.0.0.1:1 --target bad
expect_status 2 "$BIN" socks-probe probe --proxy 127.0.0.1:1 \
  --target 127.0.0.1:1 --count 10000
expect_status 2 "$BIN" socks-probe probe --proxy 127.0.0.1:1 \
  --target 127.0.0.1:1 --bogus
expect_status 2 "$BIN" socks-probe echo --bogus
expect_status 1 "$BIN" socks-probe probe --proxy 127.0.0.1:1 \
  --target 127.0.0.1:9 --count 1 --interval 0
grep -q "connect .* failed" "$TMP/err" ||
  fail "socks-probe connect failure message missing"

# 参数错误与超时路径.
expect_status 2 "$BIN" udp-echo --bogus
expect_status 2 "$BIN" udp-echo
expect_status 2 "$BIN" udp-echo --peer bad-address
if "$BIN" udp-echo --peer 127.0.0.1:1 --count 1 \
  >"$TMP/udp-timeout.log" 2>&1 &&
  grep -q "done: 1 sent, 1 lost" "$TMP/udp-timeout.log"; then
  :
else
  fail "udp-echo timeout path (1 sent, 1 lost)"
fi

# socks-probe echo 的正常退出与非法绑定地址.
expect_status 0 "$BIN" socks-probe echo --port 30425 --seconds 0
expect_status 1 "$BIN" socks-probe echo --port 30425 --bind bad --seconds 1
grep -q "bind .* failed" "$TMP/err" ||
  fail "socks-probe echo bind failure message missing"

# udp-echo 的本机回环: 服务端和客户端都是这条命令自己, 不需要 root.
ok=0
for attempt in 1 2 3 4 5; do
  port=$((20000 + ($$ + attempt * 7919) % 20000))
  "$BIN" udp-echo --listen "$port" >"$TMP/echo.log" 2>&1 &
  SERVER_PID=$!
  sleep 0.15
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    SERVER_PID=
    continue
  fi
  if "$BIN" udp-echo --peer "127.0.0.1:$port" --count 3 \
    >"$TMP/client.log" 2>&1 && grep -q "done: 3 sent, 0 lost" \
    "$TMP/client.log"; then
    ok=1
    break
  fi
  kill "$SERVER_PID" 2>/dev/null || true
  wait "$SERVER_PID" 2>/dev/null || true
  SERVER_PID=
done
[ "$ok" -eq 1 ] || fail "udp-echo loopback (3 sent, 0 lost)"

# watch / observer 的纯参数路径不需要真实 socket.
expect_status 0 "$BIN" watch --help
if ! "$BIN" watch --help | grep -q "ga-tui"; then
  fail "watch --help should point interactive users to ga-tui"
fi
expect_status 2 "$BIN" watch --bogus
expect_status 2 "$BIN" watch --recent-average --socket "$TMP/missing.sock"
expect_status 1 "$BIN" watch --once --socket "$TMP/missing.sock"
expect_status 2 "$BIN" watch --once --socket
expect_status 2 "$BIN" watch --socket "$TMP/missing.sock"
OBS_BIN="$(dirname "$BIN")/ga-observer"
if [ -x "$OBS_BIN" ]; then
  expect_status 0 "$OBS_BIN" --help
  grep -q '^usage: ga-observer ' "$TMP/out" || fail "ga-observer --help usage line mismatch"
  grep -qE '^  --help, -h +show this help$' "$TMP/out" || fail "ga-observer --help omits --help row"
  grep -qE '^  --version, -v +print version' "$TMP/out" || fail "ga-observer --help omits --version row"
  expect_status 0 "$OBS_BIN" --version
  cp "$TMP/out" "$TMP/obsver"
  check_version_output ga-observer "$TMP/obsver"
  grep -qE '^protocol monitor/[0-9]+$' "$TMP/obsver" ||
    fail "ga-observer version output has no monitor protocol line"
  expect_status 0 "$OBS_BIN" -v
  cmp -s "$TMP/obsver" "$TMP/out" || fail "ga-observer -v output differs from --version"
  expect_status 2 "$OBS_BIN" --bogus
  expect_status 2 "$OBS_BIN" --listen
  expect_status 2 "$OBS_BIN" --remote-token
fi
TUI_BIN="$(dirname "$BIN")/ga-tui"
if [ -x "$TUI_BIN" ]; then
  expect_status 0 "$TUI_BIN" --help
  grep -q '^usage: ga-tui ' "$TMP/out" || fail "ga-tui --help usage line mismatch"
  grep -qE '^  --help, -h +show this help$' "$TMP/out" || fail "ga-tui --help omits --help row"
  grep -qE '^  --version, -v +print version' "$TMP/out" || fail "ga-tui --help omits --version row"
  expect_status 0 "$TUI_BIN" --version
  cp "$TMP/out" "$TMP/tuiver"
  check_version_output ga-tui "$TMP/tuiver"
  grep -qE '^protocol monitor/[0-9]+$' "$TMP/tuiver" ||
    fail "ga-tui version output has no monitor protocol line"
  expect_status 0 "$TUI_BIN" -v
  cmp -s "$TMP/tuiver" "$TMP/out" || fail "ga-tui -v output differs from --version"
fi

if [ -n "$SERVER_PID" ]; then
  kill "$SERVER_PID" 2>/dev/null || true
  wait "$SERVER_PID" 2>/dev/null || true
  SERVER_PID=
fi

# tunnel-client 探测模式回环: 无本地入口, 记录层 echo + 探测统计.
# 额外参数由调用方传入 (例如 --fec ...), 第二个参数检查服务端日志.
tunnel_probe_loop() {
  local want_server=$1
  shift
  local extra=("$@")
  local ok=0 attempt port
  for attempt in 1 2 3 4 5; do
    port=$((22000 + ($$ + attempt * 7919) % 20000))
    "$BIN" tunnel-server --listen "$port" --bind 127.0.0.1 --cable udp \
      --psk-hex "$hex" --workers 1 >"$TMP/probe-srv.log" 2>&1 &
    SERVER_PID=$!
    sleep 0.15
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
      SERVER_PID=
      continue
    fi
    if timeout 10 "$BIN" tunnel-client --peer "127.0.0.1:$port" --cable udp \
      --psk-hex "$hex" --count 5 --interval-ms 5 --timeout-ms 3000 \
      "${extra[@]}" >"$TMP/probe-cli.log" 2>&1 &&
      grep -q "done: 5 sent, 5 echoed, 0 lost" "$TMP/probe-cli.log" &&
      { [ -z "$want_server" ] || grep -q "$want_server" "$TMP/probe-srv.log"; }; then
      ok=1
      kill "$SERVER_PID" 2>/dev/null || true
      wait "$SERVER_PID" 2>/dev/null || true
      SERVER_PID=
      break
    fi
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
    SERVER_PID=
  done
  [ "$ok" -eq 1 ]
}

tunnel_probe_loop "" ||
  fail "tunnel-client probe loopback (5 sent, 5 echoed)"
tunnel_probe_loop "fec negotiated" --fec --fec-m 3 --relay-class stream ||
  fail "tunnel-client FEC probe loopback"

# 带本地入口的 client 握手超时后走进程内失败重连与退避.
retry_port=$((30000 + ($$ * 37) % 15000))
timeout 2.5 "$BIN" tunnel-client --cable udp --peer 127.0.0.1:29999 \
  --psk-hex "$hex" --socks5 "127.0.0.1:$retry_port" --timeout-ms 300 \
  >"$TMP/retry.log" 2>&1 || true
grep -q "reconnecting (attempt 2)" "$TMP/retry.log" ||
  fail "tunnel-client retry backoff path missing"
grep -q "reconnecting (attempt 3)" "$TMP/retry.log" ||
  fail "tunnel-client retry backoff doubling missing"

echo "regress-cli-smoke: PASS"
