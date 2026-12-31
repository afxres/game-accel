#!/bin/bash
#
# 无缝 rekey 失败路径回归 (无 root 版), 分两轮覆盖服务端两条过期分支:
#   1. 第一轮 (after-init): 客户端 stage 了新代但确认帧 (PING/FINISH) 被丢,
#      3s 确认超时后 fallback 计数加一, 保留旧代; 服务端收到 INIT 并回了 RESP,
#      但 FINISH 和后续新代帧被丢, 10s 后握手过期, 丢弃 staged, 保留旧代;
#   2. 第二轮 (after-finish): 代理放行 FINISH 后再丢 client -> server 的新代帧,
#      服务端已 reset rekey_hs 但 staged 等不到对端第一帧新代数据, 同样应在
#      10s 后过期并 failed 计数加一;
#   3. 两轮恢复转发后客户端下一次 rekey 都成功提升, 业务 UDP 回环仍通.
#
# 实现方式: 客户端 --peer 指向本地 UDP 代理. 代理正常转发, 第一轮在客户端的
# 第 3 个大握手帧 (初始 INIT/FINISH 之后的第一次 rekey INIT) 后丢弃全部
# client -> server 报文; 脚本写完 mode 文件后第二轮在 rekey INIT 之后的
# FINISH 放行后开始丢弃, 让服务端两种 staged 过期分支都被真实触发.
#
# bash scripts/regress-rekey-failure.sh [path/to/ga]
# 端口可覆盖: GA_RKF_SRV / GA_RKF_PROXY / GA_RKF_TGT / GA_RKF_FWD

set -uo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/regress-lib.sh"

cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

BIN=${GA_BIN:-${1:-./build/ga}}
[ -x "$BIN" ] || {
  echo "regress-rekey-failure: $BIN missing, build first" >&2
  exit 2
}
command -v python3 >/dev/null || {
  echo "regress-rekey-failure: python3 required" >&2
  exit 2
}

REKEY_MS=${GA_RKF_REKEY_MS:-2000}
SRV_PORT=${GA_RKF_SRV:-40471}
PROXY_PORT=${GA_RKF_PROXY:-40472}
TGT_PORT=${GA_RKF_TGT:-15013}
FWD_PORT=${GA_RKF_FWD:-15093}
DROP_S=${GA_RKF_DROP_S:-11.0}

TMP=$(mktemp -d)
MODE_FILE=$TMP/proxy-mode
fail=0
PSK=$(openssl rand -hex 32)

cleanup() {
  # shellcheck disable=SC2086
  kill ${PROXY_PID:-} ${TGT_PID:-} ${SRV_PID:-} ${CLI_PID:-} 2>/dev/null
  wait 2>/dev/null
  rm -rf "$TMP"
}
trap cleanup EXIT

python3 - "$TGT_PORT" >"$TMP/target.log" 2>&1 <<'PY' &
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('127.0.0.1', int(sys.argv[1])))
while True:
    d, a = s.recvfrom(70000)
    s.sendto(d, a)
PY
TGT_PID=$!

stdbuf -oL "$BIN" tunnel-server --listen "$SRV_PORT" --bind 127.0.0.1 \
  --cable udp --psk-hex "$PSK" --relay --relay-bind4 127.0.0.1 \
  --rekey-ms "$REKEY_MS" --stats-ms 500 --log-ms 500 --idle-ms 30000 \
  >"$TMP/server.log" 2>&1 &
SRV_PID=$!
sleep 0.5

python3 - "$PROXY_PORT" "$SRV_PORT" "$DROP_S" "$MODE_FILE" >"$TMP/proxy.log" 2>&1 <<'PY' &
import os, select, socket, sys, time

proxy_port, srv_port = int(sys.argv[1]), int(sys.argv[2])
drop_s = float(sys.argv[3])
mode_file = sys.argv[4]
cs = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
cs.bind(('127.0.0.1', proxy_port))
ss = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
srv = ('127.0.0.1', srv_port)
client = None
large = 0
finish_large = 0
phase = 'init'  # init -> init_drop -> init_done -> finish_wait_init -> finish_drop -> finish_done
drop_until = 0.0


def maybe_arm_finish():
    global phase, finish_large
    if phase == 'init_done' and os.path.exists(mode_file):
        try:
            mode = open(mode_file).read().strip()
        except OSError:
            mode = ''
        if mode == 'finish':
            phase = 'finish_wait_init'
            finish_large = 0
            print('armed finish-drop mode', flush=True)


while True:
    now = time.monotonic()
    if phase == 'init_drop' and now >= drop_until:
        phase = 'init_done'
        print('c->s forwarding restored after init drop', flush=True)
    if phase == 'finish_drop' and now >= drop_until:
        phase = 'finish_done'
        print('c->s forwarding restored after finish drop', flush=True)
    maybe_arm_finish()
    r, _, _ = select.select([cs, ss], [], [], 0.1)
    maybe_arm_finish()
    if cs in r:
        d, a = cs.recvfrom(70000)
        client = a
        now = time.monotonic()
        if phase == 'init' and 128 <= len(d) <= 255:
            large += 1
            if large == 3:
                # 第 3 个大握手帧是 rekey INIT: 放过去拿 RESP, 之后一率丢弃,
                # 让客户端 stage 后等不到确认, 服务端等不到 FINISH 与新代帧.
                drop_until = now + drop_s
                phase = 'init_drop'
                print('rekey INIT forwarded; dropping c->s for %.1fs' % drop_s,
                      flush=True)
                ss.sendto(d, srv)
                continue
        if phase == 'finish_wait_init' and 128 <= len(d) <= 255:
            finish_large += 1
            if finish_large == 2:
                # 第 1 个大帧是 rekey INIT (正常放行), 第 2 个是 FINISH:
                # 放行后开始丢后续新代 PING/数据, 让服务端在 FINISH 已处理,
                # staged 等不到首帧新代数据的路径上过期.
                ss.sendto(d, srv)
                drop_until = now + drop_s
                phase = 'finish_drop'
                print('rekey FINISH forwarded; dropping c->s for %.1fs' % drop_s,
                      flush=True)
                continue
        if phase in ('init_drop', 'finish_drop') and now < drop_until:
            continue
        ss.sendto(d, srv)
    if ss in r:
        d, a = ss.recvfrom(70000)
        if client is not None:
            cs.sendto(d, client)
PY
PROXY_PID=$!
sleep 0.2

stdbuf -oL "$BIN" tunnel-client --peer "127.0.0.1:$PROXY_PORT" --cable udp \
  --psk-hex "$PSK" \
  --udp-forward "127.0.0.1:$FWD_PORT=127.0.0.1:$TGT_PORT" \
  --rekey-ms "$REKEY_MS" --stats-ms 500 --log-ms 500 \
  --idle-ms 30000 --timeout-ms 5000 >"$TMP/client.log" 2>&1 &
CLI_PID=$!

for _ in $(seq 1 60); do
  grep -q "handshake complete" "$TMP/client.log" 2>/dev/null && break
  sleep 0.1
done
if ! grep -q "handshake complete" "$TMP/client.log"; then
  bad "client completed the initial handshake"
  tail -10 "$TMP/client.log" >&2
  cat "$TMP/proxy.log" >&2
  exit 1
fi

# 等待第一轮失败 (INIT 后丢弃 FINISH/新代帧) 与恢复提升.
for _ in $(seq 1 220); do
  if grep -q "not confirmed, keeping the old generation" "$TMP/client.log" &&
    grep -q "rekey handshake expired, keeping old generation" \
      "$TMP/server.log" &&
    [ "$(grep -c 'promoted to the new generation' "$TMP/client.log")" -ge 1 ]; then
    break
  fi
  sleep 0.1
done

# 让代理在下一轮 rekey 的 FINISH 放行后再丢弃新代帧: 覆盖服务端已处理
# FINISH 并 reset rekey_hs 后 staged 等不到首帧新代数据的过期分支.
printf 'finish\n' >"$MODE_FILE"
for _ in $(seq 1 350); do
  if [ "$(grep -c 'not confirmed, keeping the old generation' "$TMP/client.log")" -ge 2 ] &&
    [ "$(grep -c 'rekey handshake expired, keeping old generation' "$TMP/server.log")" -ge 2 ] &&
    [ "$(grep -c 'promoted to the new generation' "$TMP/client.log")" -ge 2 ]; then
    break
  fi
  sleep 0.1
done
sleep 0.5

CLI_FB_COUNT=$(grep -c "not confirmed, keeping the old generation" "$TMP/client.log")
SRV_EXP_COUNT=$(grep -c "rekey handshake expired, keeping old generation" "$TMP/server.log")
[ "$CLI_FB_COUNT" -ge 2 ] &&
  ok "client confirm timeout fell back in both rekey rounds (fallback=$CLI_FB_COUNT)" ||
  bad "client confirm timeout fell back in both rekey rounds" "count=${CLI_FB_COUNT:-?}"
[ "$SRV_EXP_COUNT" -ge 2 ] &&
  ok "server rekey handshake expired in both rekey rounds (expired=$SRV_EXP_COUNT)" ||
  bad "server rekey handshake expired in both rekey rounds" "count=${SRV_EXP_COUNT:-?}"
grep -q "rekey INIT forwarded; dropping" "$TMP/proxy.log" &&
  grep -q "rekey FINISH forwarded; dropping" "$TMP/proxy.log" &&
  ok "proxy exercised drop-after-INIT and drop-after-FINISH paths" ||
  bad "proxy exercised drop-after-INIT and drop-after-FINISH paths" \
    "$(cat "$TMP/proxy.log")"

CLI_RK=$(grep -oE '\[rekey\] started [0-9]+  promoted [0-9]+  fallback [0-9]+' \
  "$TMP/client.log" | tail -1)
SRV_RK=$(grep -oE '\[rekey\] init [0-9]+  promoted [0-9]+  failed [0-9]+' \
  "$TMP/server.log" | tail -1)
CLI_PROMOTED=$(awk '{print $5}' <<<"$CLI_RK")
CLI_FALLBACK=$(awk '{print $7}' <<<"$CLI_RK")
SRV_PROMOTED=$(awk '{print $5}' <<<"$SRV_RK")
SRV_FAILED=$(awk '{print $7}' <<<"$SRV_RK")
printf '%s\n' "  client: ${CLI_RK:-<none>}"
printf '%s\n' "  server: ${SRV_RK:-<none>}"

[ "${CLI_PROMOTED:-0}" -ge 2 ] 2>/dev/null &&
  ok "client recovered with a promoted generation in both rounds (promoted=$CLI_PROMOTED)" ||
  bad "client recovered with a promoted generation in both rounds" \
    "promoted=${CLI_PROMOTED:-?}"
[ "${CLI_FALLBACK:-0}" -ge 2 ] 2>/dev/null &&
  ok "client fallback counter moved in both rounds (fallback=$CLI_FALLBACK)" ||
  bad "client fallback counter moved in both rounds" \
    "fallback=${CLI_FALLBACK:-?}"
[ "${SRV_PROMOTED:-0}" -ge 2 ] 2>/dev/null &&
  ok "server recovered with a promoted generation in both rounds (promoted=$SRV_PROMOTED)" ||
  bad "server recovered with a promoted generation in both rounds" \
    "promoted=${SRV_PROMOTED:-?}"
[ "${SRV_FAILED:-0}" -ge 2 ] 2>/dev/null &&
  ok "server rekey failed counter moved in both rounds (failed=$SRV_FAILED)" ||
  bad "server rekey failed counter moved in both rounds" "failed=${SRV_FAILED:-?}"

# 恢复转发后业务仍然通: UDP 静态映射发出并原样收到.
python3 - "$FWD_PORT" <<'PY' >"$TMP/echo.out" 2>&1
import socket, sys
port = int(sys.argv[1])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(4.0)
tag = b'echo-after-rekey-failure'
for _ in range(5):
    s.sendto(tag, ('127.0.0.1', port))
    try:
        d, _ = s.recvfrom(2048)
        if d == tag:
            print('ok')
            sys.exit(0)
    except socket.timeout:
        pass
print('no-reply')
sys.exit(1)
PY
[ "$(cat "$TMP/echo.out")" = "ok" ] &&
  ok "business UDP echo still works after rekey recovery" ||
  bad "business UDP echo still works after rekey recovery" \
    "$(cat "$TMP/echo.out")"

if ! kill -0 "$CLI_PID" 2>/dev/null || ! kill -0 "$SRV_PID" 2>/dev/null; then
  bad "both ends stayed alive through failed rekey"
else
  ok "both ends stayed alive through failed rekey"
fi

if grep -qiE "key confirmation failed|auth fail|rx_auth_fail [1-9]" \
  "$TMP/server.log" "$TMP/client.log"; then
  bad "no authentication failures on either end"
else
  ok "no authentication failures on either end"
fi

if [ "$fail" -ne 0 ]; then
  echo "regress-rekey-failure: FAIL" >&2
  echo "--- proxy ---" >&2
  cat "$TMP/proxy.log" >&2
  echo "--- client ---" >&2
  tail -20 "$TMP/client.log" >&2
  echo "--- server ---" >&2
  tail -20 "$TMP/server.log" >&2
  exit 1
fi
echo "regress-rekey-failure: PASS"
