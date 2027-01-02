#!/bin/bash
#
# 多实例 (profile) 回归: 部署层路径 + 两个客户端并存 + 非 FEC 路径.
#
# 覆盖四件事, 都是"不测就会静默错"的那种:
#
# 1. `run.sh <profile>` 的路径锚点是实例目录: 配置与 psk 从 `profiles/<name>/` 取.
#    锚错到脚本目录时不会报错, 而是两个 profile 读到同一把密钥, 握手全失败.
# 2. 两个 profile 的默认防火墙名必须不同. 都叫 `ga` 时, 后启动的实例会先删表/清链,
#    把前一个实例的 RST 抑制规则一起删掉 — 另一个 profile 突然不通, 日志干净.
# 3. 一个服务端 + 一个客户端在 FEC 档跑通 (两客户端并存已由 `regress-rst.sh` 覆盖:
#    它用 fakeTCP 在 netns 里让两个客户端各落一个 worker. `--cable udp` 的调试服务端
#    只认一个对端, 放在这里测会得到一条与 profile 无关的假失败).
# 4. FEC 关掉时整条链路仍然可用 (静态 UDP 映射也在这一档验证).
#
# 第 4 条单独起一轮服务端: 用独立进程覆盖"无 FEC 客户端 + 静态映射"的部署
# 形态 (服务端按会话协商 FEC, 本身可以同时服务两种客户端; 这里拆开只是让
# 两档日志互不干扰).
#
# 全程 `--cable udp` + 127.0.0.1, 不需要 root / netns / 防火墙.
#
# bash scripts/regress-multi.sh
#
# 端口可覆盖: GA_T_SRV=40431 GA_T_SA=15082 GA_T_SB=15083 GA_T_FA=15084 GA_T_TGT=15002

set -uo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/regress-lib.sh"

cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

BIN=${GA_BIN:-./build/ga}
[ -x "$BIN" ] || {
  echo "regress-multi: $BIN missing, build first" >&2
  exit 2
}
command -v python3 >/dev/null || {
  echo "regress-multi: python3 required for the target and the probes" >&2
  exit 2
}

PORT_SRV=${GA_T_SRV:-40431}
PORT_SOCKS_A=${GA_T_SA:-15082}
PORT_SOCKS_B=${GA_T_SB:-15083}
PORT_FWD=${GA_T_FA:-15084}
PORT_TGT=${GA_T_TGT:-15002}

TMP=$(mktemp -d)
SRV_LOG=$TMP/server.log
CLI_A_LOG=$TMP/client-a.log
SRV2_LOG=$TMP/server-nofec.log
CLI_C_LOG=$TMP/client-c.log
TGT_LOG=$TMP/target.log
PSK=$(openssl rand -hex 32)
fail=0

cleanup() {
  # shellcheck disable=SC2086
  kill ${TGT_PID:-} ${SRV_PID:-} ${CLI_A_PID:-} ${SRV2_PID:-} ${CLI_C_PID:-} 2>/dev/null
  wait 2>/dev/null
  rm -rf "$TMP"
}
trap cleanup EXIT

# ── A. 部署层: profile 的路径与防火墙名 ─────────────────────────────────────
#
# 用一份临时的 DEST 跑 run.sh 的 dry-run. 关键构造: **脚本目录下没有 psk**,
# 每个 profile 目录里各有一把. 如果路径还锚在脚本目录, 这里会直接报读不到密钥;
# 这是最便宜也最准的那条断言.

DEST=$TMP/ga
mkdir -p "$DEST/bin" "$DEST/profiles/a" "$DEST/profiles/b"
cp "$BIN" "$DEST/bin/ga"
cp deploy/lib.sh deploy/run.sh deploy/teardown.sh "$DEST/"
printf 'psk-for-a\n' >"$DEST/profiles/a/psk"
printf 'psk-for-b\n' >"$DEST/profiles/b/psk"
chmod 600 "$DEST"/profiles/*/psk

write_conf() { # dir, socks5_port, fec, local_port, extra
  local dir="$1" socks="$2" fec="$3" lp="$4" extra="${5:-}"
  {
    echo "ROLE=client"
    echo "PEER=127.0.0.1:$PORT_SRV"
    echo "LOCAL_PORT=$lp"
    echo "PSK_FILE=psk"
    echo "SOCKS5=127.0.0.1:$socks"
    echo "FEC=$fec"
    echo "FW_ENABLE=1"
    echo "FW_BACKEND=iptables"
    [[ -n "$extra" ]] && printf '%b' "$extra"
  } >"$dir/ga.conf"
}
write_conf "$DEST/profiles/a" "$PORT_SOCKS_A" 1 12001 "UDP_FORWARD_1=127.0.0.1:$PORT_FWD=127.0.0.1:$PORT_TGT\nBUSINESS_IDLE_MS=600000\nREKEY_MS=300000\nPROBE_MAX_KBPS=150000\n"
write_conf "$DEST/profiles/b" "$PORT_SOCKS_B" 0 12002

dry() { GA_DRY_RUN=1 "$DEST/run.sh" "$1" 2>&1; }
OUT_A=$(dry a)
OUT_B=$(dry b)

grep -q -- "--psk-file $DEST/profiles/a/psk" <<<"$OUT_A" &&
  ok "profile a 的 psk 锚在实例目录" ||
  bad "profile a 的 psk 锚在实例目录" "$OUT_A"
grep -q -- "--socks5 127.0.0.1:$PORT_SOCKS_A" <<<"$OUT_A" &&
  grep -q -- "--udp-forward 127.0.0.1:$PORT_FWD=127.0.0.1:$PORT_TGT" <<<"$OUT_A" &&
  ok "profile a 带上了自己的 SOCKS5 与静态映射" ||
  bad "profile a 带上了自己的 SOCKS5 与静态映射" "$OUT_A"
grep -q "iptables chain ga_a" <<<"$OUT_A" &&
  ok "profile a 的默认链名是 ga_a" ||
  bad "profile a 的默认链名是 ga_a" "$OUT_A"
grep -q "iptables chain ga_b" <<<"$OUT_B" &&
  ok "profile b 的默认链名是 ga_b" ||
  bad "profile b 的默认链名是 ga_b" "$OUT_B"
grep -qE -- '--fec( |$)' <<<"$OUT_A" &&
  ok "profile a 开了 FEC" ||
  bad "profile a 开了 FEC" "$OUT_A"
if grep -qE -- '--fec( |$)' <<<"$OUT_B"; then
  bad "profile b 没开 FEC" "$OUT_B"
else
  ok "profile b 没开 FEC"
fi
grep -q -- "--business-idle-ms 600000 --rekey-ms 300000 --probe-max-kbps 150000" <<<"$OUT_A" &&
  ok "profile a 透传 BUSINESS_IDLE_MS / REKEY_MS / PROBE_MAX_KBPS" ||
  bad "profile a 透传 BUSINESS_IDLE_MS / REKEY_MS / PROBE_MAX_KBPS" "$OUT_A"

# 负例: 名字非法, 目录不存在, 没有 profile 又没有单实例配置, 都必须明确失败.
if dry "Bad_Name" >/dev/null 2>&1; then
  bad "大写 profile 名被拒绝" "exit 0"
else
  ok "大写 profile 名被拒绝"
fi
if dry "missing" >/dev/null 2>&1; then
  bad "不存在的 profile 被拒绝" "exit 0"
else
  ok "不存在的 profile 被拒绝"
fi
if GA_DRY_RUN=1 "$DEST/run.sh" >/dev/null 2>&1; then
  bad "无 profile 且无单实例 conf 时失败" "exit 0"
else
  ok "无 profile 且无单实例 conf 时失败"
fi

# 服务端出口绑定键: RELAY_BIND4/RELAY_BIND6/RELAY_DNS_PREFER 透传, 旧 RELAY_BIND 拒绝.
mkdir -p "$DEST/profiles/srv"
printf 'psk-for-a\n' >"$DEST/profiles/srv/psk"
chmod 600 "$DEST/profiles/srv/psk"
{
  echo "ROLE=server"
  echo "LISTEN=40499"
  echo "PSK_FILE=psk"
  echo "RELAY=1"
  echo "RELAY_BIND4=127.0.0.1"
  echo "RELAY_BIND6=::1"
  echo "RELAY_DNS_PREFER=v6"
  echo "FW_ENABLE=0"
} >"$DEST/profiles/srv/ga.conf"
OUT_SRV=$(dry srv)
grep -q -- "--relay-bind4 127.0.0.1 --relay-bind6 ::1 --relay-dns-prefer v6" <<<"$OUT_SRV" &&
  ok "服务端配置透传 RELAY_BIND4 / RELAY_BIND6 / RELAY_DNS_PREFER" ||
  bad "服务端配置透传 RELAY_BIND4 / RELAY_BIND6 / RELAY_DNS_PREFER" "$OUT_SRV"
echo "RELAY_BIND=0.0.0.0" >>"$DEST/profiles/srv/ga.conf"
if dry srv >/dev/null 2>&1; then
  bad "旧 RELAY_BIND 被拒绝" "exit 0"
else
  ok "旧 RELAY_BIND 被拒绝"
fi

# 客户端只有模板单元一种形态: 不带 --profile 必须被拒绝, 而不是退回"单实例口径".
SRC=$TMP/src
OBS_BIN=${GA_OBS:-$(dirname "$BIN")/ga-observer}
TUI_BIN=${GA_TUI:-$(dirname "$BIN")/ga-tui}
mkdir -p "$SRC/build"
cp -r deploy "$SRC/deploy"
if [[ -d web ]]; then
  cp -r web "$SRC/web"
fi
cp "$BIN" "$SRC/build/ga"
cp "$OBS_BIN" "$SRC/build/ga-observer"
cp "$TUI_BIN" "$SRC/build/ga-tui"
INST=$TMP/inst
if bash "$SRC/deploy/install.sh" "$INST" client >/dev/null 2>&1; then
  bad "客户端不带 --profile 被拒绝" "exit 0"
else
  ok "客户端不带 --profile 被拒绝"
fi
bash "$SRC/deploy/install.sh" --profile a "$INST" client >/dev/null 2>&1 || true
[ -f "$INST/profiles/a/ga.conf" ] && [ -x "$INST/bin/ga-observer" ] &&
  [ -x "$INST/bin/ga-tui" ] && [ -x "$INST/run-tui.sh" ] &&
  [ -f "$INST/observer.conf" ] &&
  ok "install --profile 建出了 profile 目录与配置" ||
  bad "install --profile 建出了 profile 目录与配置"
TUI_DRY=$(GA_DRY_RUN=1 "$INST/run-tui.sh" --once 2>&1 || true)
if grep -q -- "bin/ga-tui --url http://127.0.0.1:8080 --once" <<<"$TUI_DRY"; then
  ok "run-tui.sh 从 observer.conf 映射 OBSERVER_LISTEN 并透传参数"
else
  bad "run-tui.sh 从 observer.conf 映射 OBSERVER_LISTEN 并透传参数" "$TUI_DRY"
fi
echo "OBSERVER_TOKEN=readonly" >>"$INST/observer.conf"
TUI_TOKEN=$(GA_DRY_RUN=1 "$INST/run-tui.sh" --once 2>&1 || true)
if grep -q -- " --token readonly --once" <<<"$TUI_TOKEN"; then
  ok "run-tui.sh 透传 OBSERVER_TOKEN"
else
  bad "run-tui.sh 透传 OBSERVER_TOKEN" "$TUI_TOKEN"
fi
echo "OBSERVER_REMOTE_TOKEN=remote-readonly" >>"$INST/observer.conf"
OBS_REMOTE=$(GA_DRY_RUN=1 "$INST/run-observer.sh" 2>&1 || true)
if grep -q -- " --remote-token remote-readonly" <<<"$OBS_REMOTE"; then
  ok "run-observer.sh 透传 OBSERVER_REMOTE_TOKEN"
else
  bad "run-observer.sh 透传 OBSERVER_REMOTE_TOKEN" "$OBS_REMOTE"
fi

# ── B. 数据面 ───────────────────────────────────────────────────────────────

python3 - "$PORT_TGT" >"$TGT_LOG" 2>&1 <<'PY' &
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('127.0.0.1', int(sys.argv[1])))
while True:
    d, a = s.recvfrom(70000)
    print(len(d), flush=True)
    s.sendto(d, a)
PY
TGT_PID=$!

relay_port() { grep -oE "udp relay 127\.0\.0\.1:[0-9]+" "$1" | head -1 | cut -d: -f2; }

wait_link() { # log, [log...]
  local l
  for _ in $(seq 1 40); do
    local ready=1
    for l in "$@"; do
      grep -q "handshake complete" "$l" || ready=0
      [ -n "$(relay_port "$l")" ] || ready=0
    done
    [ "$ready" = 1 ] && return 0
    sleep 0.25
  done
  return 1
}

socks5_udp() { # relay_port, bytes
  python3 - "$1" "$PORT_TGT" "$2" <<'PY'
import socket, struct, sys
relay, tgt, n = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
dst = b'\x01' + socket.inet_aton('127.0.0.1') + struct.pack('!H', tgt)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3)
s.sendto(b'\x00\x00\x00' + dst + b'x' * n, ('127.0.0.1', relay))
try:
    d, _ = s.recvfrom(70000)
    # 回程带 SOCKS5 UDP 头 (RSV 2 + FRAG 1 + ATYP 1 + IPv4 4 + PORT 2).
    print(len(d) - 10 if len(d) > 10 and d[3] == 1 else 0)
except Exception:
    print(0)
PY
}

udp_echo() { # port, bytes
  python3 - "$1" "$2" <<'PY'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3)
s.sendto(b'y' * int(sys.argv[2]), ('127.0.0.1', int(sys.argv[1])))
try:
    d, _ = s.recvfrom(70000)
    print(len(d))
except Exception:
    print(0)
PY
}

# B1: FEC 开启的链路.
stdbuf -oL "$BIN" tunnel-server --listen "$PORT_SRV" --bind 127.0.0.1 \
  --cable udp --psk-hex "$PSK" --relay --relay-bind4 127.0.0.1 \
  --stats-ms 500 --log-ms 500 --idle-ms 20000 >"$SRV_LOG" 2>&1 &
SRV_PID=$!
sleep 0.6

stdbuf -oL "$BIN" tunnel-client --peer "127.0.0.1:$PORT_SRV" --cable udp \
  --psk-hex "$PSK" --fec --local-port 12001 --socks5 "127.0.0.1:$PORT_SOCKS_A" \
  --stats-ms 500 --log-ms 500 --idle-ms 20000 >"$CLI_A_LOG" 2>&1 &
CLI_A_PID=$!

if wait_link "$CLI_A_LOG"; then
  ok "FEC 档客户端建链并拿到 relay 端口"
else
  bad "FEC 档客户端建链并拿到 relay 端口" "见下方日志"
  echo "--- client a ---" >&2
  tail -5 "$CLI_A_LOG" >&2
  exit 1
fi
RELAY_A=$(relay_port "$CLI_A_LOG")
sleep 1.5 # 让第一个 stats 周期过去, 面板有基线

[ "$(socks5_udp "$RELAY_A" 1200)" = 1200 ] &&
  ok "FEC 档 SOCKS5 UDP 往返正常" ||
  bad "FEC 档 SOCKS5 UDP 往返正常"

sleep 1.5
PANEL_A=$(grep -E '^\[socks5\]' "$CLI_A_LOG" | tail -1)
[ "$(field "${PANEL_A:-}" up)" -ge 1 ] 2>/dev/null &&
  ok "FEC 档的面板记到了上行" ||
  bad "FEC 档的面板记到了上行" "${PANEL_A:-<none>}"

grep -qiE "key confirmation|auth fail|rx_auth_fail [1-9]" \
  "$SRV_LOG" "$CLI_A_LOG" &&
  bad "FEC 档两端都没有认证失败" ||
  ok "FEC 档两端都没有认证失败"

# B2: FEC 关闭 + 静态 UDP 映射 (无 FEC 客户端的部署形态).
kill "$CLI_A_PID" "$SRV_PID" 2>/dev/null
wait "$CLI_A_PID" "$SRV_PID" 2>/dev/null
sleep 0.5

stdbuf -oL "$BIN" tunnel-server --listen "$PORT_SRV" --bind 127.0.0.1 \
  --cable udp --psk-hex "$PSK" --relay --relay-bind4 127.0.0.1 \
  --stats-ms 500 --log-ms 500 --idle-ms 20000 >"$SRV2_LOG" 2>&1 &
SRV2_PID=$!
sleep 0.6

stdbuf -oL "$BIN" tunnel-client --peer "127.0.0.1:$PORT_SRV" --cable udp \
  --psk-hex "$PSK" --local-port 12003 --socks5 "127.0.0.1:$PORT_SOCKS_B" \
  --udp-forward "127.0.0.1:$PORT_FWD=127.0.0.1:$PORT_TGT" \
  --stats-ms 500 --log-ms 500 --idle-ms 20000 >"$CLI_C_LOG" 2>&1 &
CLI_C_PID=$!

if wait_link "$CLI_C_LOG"; then
  ok "无 FEC 的客户端建链成功"
else
  bad "无 FEC 的客户端建链成功"
  tail -5 "$CLI_C_LOG" >&2
  exit 1
fi
RELAY_C=$(relay_port "$CLI_C_LOG")

[ "$(socks5_udp "$RELAY_C" 900)" = 900 ] &&
  ok "无 FEC 的 SOCKS5 UDP 往返正常" ||
  bad "无 FEC 的 SOCKS5 UDP 往返正常"
[ "$(udp_echo "$PORT_FWD" 700)" = 700 ] &&
  ok "无 FEC 的静态映射往返正常" ||
  bad "无 FEC 的静态映射往返正常" "$(udp_echo "$PORT_FWD" 700)"

sleep 1
grep -qiE "key confirmation|auth fail|rx_auth_fail [1-9]" "$SRV2_LOG" "$CLI_C_LOG" &&
  bad "无 FEC 档两端都没有认证失败" ||
  ok "无 FEC 档两端都没有认证失败"

grep -qx 1200 "$TGT_LOG" && grep -qx 900 "$TGT_LOG" && grep -qx 700 "$TGT_LOG" &&
  ok "出口目标收到了三条不同路径的载荷" ||
  bad "出口目标收到了三条不同路径的载荷" "$(tr '\n' ' ' <"$TGT_LOG")"

if [ "$fail" -ne 0 ]; then
  echo "regress-multi: FAIL" >&2
  echo "--- server (fec) ---" >&2
  tail -20 "$SRV_LOG" >&2
  echo "--- client a ---" >&2
  tail -20 "$CLI_A_LOG" >&2
  echo "--- server (nofec) ---" >&2
  tail -20 "$SRV2_LOG" >&2
  echo "--- client c ---" >&2
  tail -20 "$CLI_C_LOG" >&2
  exit 1
fi
echo "regress-multi: PASS"
