#!/bin/bash
#
# 压测: c-ares 异步 DNS / 出口域名解析路径.
#
# 全程 127.0.0.1 + --cable udp (无 FEC 直通记录层), 本地 mock DNS 返回合成域名:
# 1. 热点域名缓存命中 (查询数不应增长);
# 2. 唯一域名持续未命中 (缓存不膨胀, c-ares 并发/队列工作);
# 3. NXDOMAIN 重复查询命中负缓存 + 唯一坏域名洪水;
# 4. 不响应上游导致 64 帧等待队列打满 -> dnsdrop, 同时 IP 字面量探测仍低延迟;
# 5. UDP TC 截断后 TCP 回退;
# 6. 期间服务端/客户端存活, fd 不异常增长.
#
# 用法: bash scripts/stress-dns.sh [build/ga]
# 端口可覆盖: GA_STRESS_DNS_SRV=40451 GA_STRESS_DNS_SOCKS=15131
#             GA_STRESS_DNS_TGT=15132
# 规模可覆盖: GA_STRESS_DNS_HOT=1000 GA_STRESS_DNS_COLD=80
#             GA_STRESS_DNS_NX=60 GA_STRESS_DNS_DROP=200 GA_STRESS_DNS_TC=20

set -uo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/regress-lib.sh"

ROOT=$(readlink -f "$(dirname "${BASH_SOURCE[0]}")/..")
cd "$ROOT" || exit 1

BIN=${1:-${GA_BIN:-./build/ga}}
[ -x "$BIN" ] || {
  echo "stress-dns: $BIN missing, build first" >&2
  exit 2
}
BIN=$(readlink -f "$BIN")
command -v python3 >/dev/null || {
  echo "stress-dns: python3 required" >&2
  exit 2
}
command -v openssl >/dev/null || {
  echo "stress-dns: openssl required" >&2
  exit 2
}

PORT_SRV=${GA_STRESS_DNS_SRV:-40451}
PORT_SOCKS=${GA_STRESS_DNS_SOCKS:-15131}
PORT_TGT=${GA_STRESS_DNS_TGT:-15132}
HOT=${GA_STRESS_DNS_HOT:-1000}
COLD=${GA_STRESS_DNS_COLD:-80}
NX_UNIQ=${GA_STRESS_DNS_NX:-60}
DROP_N=${GA_STRESS_DNS_DROP:-200}
TC_N=${GA_STRESS_DNS_TC:-20}

TMP=$(mktemp -d /tmp/ga-stress-dns.XXXXXX)
SRV_LOG=$TMP/server.log
CLI_LOG=$TMP/client.log
DRIVER_LOG=$TMP/driver.log
PSK=$(openssl rand -hex 32)
fail=0

cleanup() {
  # shellcheck disable=SC2086
  kill ${TGT_PID:-} ${DNS_PID:-} ${SRV_PID:-} ${CLI_PID:-} 2>/dev/null
  wait 2>/dev/null
  rm -rf "$TMP"
}
trap cleanup EXIT

# UDP echo target.
python3 - "$PORT_TGT" >"$TMP/target.log" 2>&1 <<'PY' &
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('127.0.0.1', int(sys.argv[1])))
while True:
    d, a = s.recvfrom(4096)
    s.sendto(d, a)
PY
TGT_PID=$!

# Local mock DNS: UDP + TCP on the same port. Synthetic domains:
#   hot*/cold*/tc* -> A 127.0.0.1 (tc* over UDP returns TC, over TCP full answer)
#   nx*            -> NXDOMAIN
#   drop*          -> no response (timeout)
#   __stats__.stress.test -> A record whose 4-byte RData is the query count.
python3 - "$TMP/dns.port" >"$TMP/dns.log" 2>&1 <<'PY' &
import socket, struct, sys, threading

lock = threading.Lock()
count = 0

def parse_q(data):
    off = 12
    labels = []
    while off < len(data) and data[off] != 0:
        n = data[off]
        if off + 1 + n > len(data):
            return None, None, None
        labels.append(data[off + 1:off + 1 + n].decode('ascii', 'ignore').lower())
        off += 1 + n
    if off + 5 > len(data):
        return None, None, None
    qtype = struct.unpack('!H', data[off + 1:off + 3])[0]
    return '.'.join(labels), qtype, off + 1 + 4

def build(data, over_tcp):
    global count
    if len(data) < 12:
        return b''
    name, qtype, qend = parse_q(data)
    if name is None:
        return b''
    with lock:
        c = count
        if name != '__stats__.stress.test':
            count += 1
    if name == '__stats__.stress.test':
        resp = data[:2] + struct.pack('!HHHHH', 0x8180, 1, 1, 0, 0)
        resp += data[12:qend] + struct.pack('!HHHIH', 0xc00c, 1, 1, 60, 4)
        return resp + struct.pack('!I', c)
    if name.startswith('drop'):
        return b''
    if name.startswith('nx'):
        return data[:2] + struct.pack('!HHHHH', 0x8183, 1, 0, 0, 0) + data[12:qend]
    if name.startswith('tc') and not over_tcp:
        return data[:2] + struct.pack('!HHHHH', 0x8380, 1, 0, 0, 0) + data[12:qend]
    if qtype == 1:
        resp = data[:2] + struct.pack('!HHHHH', 0x8180, 1, 1, 0, 0)
        resp += data[12:qend]
        resp += struct.pack('!HHHIH', 0xc00c, 1, 1, 60, 4)
        return resp + socket.inet_aton('127.0.0.1')
    return data[:2] + struct.pack('!HHHHH', 0x8180, 1, 0, 0, 0) + data[12:qend]

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.bind(('127.0.0.1', 0))
port = udp.getsockname()[1]
with open(sys.argv[1], 'w') as f:
    f.write(str(port))
tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
tcp.bind(('127.0.0.1', port))
tcp.listen(16)

def recv_exact(conn, n):
    data = b''
    while len(data) < n:
        d = conn.recv(n - len(data))
        if not d:
            return None
        data += d
    return data

def tcp_conn(conn):
    try:
        while True:
            hdr = recv_exact(conn, 2)
            if hdr is None:
                return
            n = struct.unpack('!H', hdr)[0]
            data = recv_exact(conn, n)
            if data is None:
                return
            resp = build(data, True)
            if resp:
                conn.sendall(struct.pack('!H', len(resp)) + resp)
    except OSError:
        pass
    finally:
        conn.close()

def tcp_loop():
    while True:
        try:
            conn, _ = tcp.accept()
        except OSError:
            return
        threading.Thread(target=tcp_conn, args=(conn,), daemon=True).start()

threading.Thread(target=tcp_loop, daemon=True).start()
while True:
    data, addr = udp.recvfrom(4096)
    resp = build(data, False)
    if resp:
        udp.sendto(resp, addr)
PY
DNS_PID=$!

for _ in $(seq 1 40); do
  [ -s "$TMP/dns.port" ] && break
  sleep 0.05
done
DNS_PORT=$(cat "$TMP/dns.port" 2>/dev/null)
if [ -z "$DNS_PORT" ]; then
  echo "stress-dns: mock DNS failed to start" >&2
  cat "$TMP/dns.log" >&2
  exit 1
fi

stdbuf -oL "$BIN" tunnel-server --listen "$PORT_SRV" --bind 127.0.0.1 \
  --cable udp --psk-hex "$PSK" --relay --relay-bind4 127.0.0.1 \
  --dns-servers "127.0.0.1:$DNS_PORT" \
  --stats-ms 200 --log-ms 200 --idle-ms 30000 >"$SRV_LOG" 2>&1 &
SRV_PID=$!
sleep 0.5

stdbuf -oL "$BIN" tunnel-client --peer "127.0.0.1:$PORT_SRV" --cable udp \
  --psk-hex "$PSK" --socks5 "127.0.0.1:$PORT_SOCKS" \
  --dns-servers "127.0.0.1:$DNS_PORT" \
  --stats-ms 200 --log-ms 200 --idle-ms 30000 >"$CLI_LOG" 2>&1 &
CLI_PID=$!

if ! wait_log "$CLI_LOG" "handshake complete" 10; then
  echo "stress-dns: client did not complete handshake" >&2
  tail -8 "$CLI_LOG" >&2
  exit 1
fi
sleep 0.3

fd_count() { ls "/proc/$1/fd" 2>/dev/null | wc -l; }
SRV_FD_BEFORE=$(fd_count "$SRV_PID")
CLI_FD_BEFORE=$(fd_count "$CLI_PID")

if ! python3 - "$PORT_SOCKS" "$PORT_TGT" "$DNS_PORT" \
  "$HOT" "$COLD" "$NX_UNIQ" "$DROP_N" "$TC_N" >"$DRIVER_LOG" 2>&1 <<'PY'
import socket, struct, sys, time

relay = ('127.0.0.1', int(sys.argv[1]))
tgt_port = int(sys.argv[2])
dns_port = int(sys.argv[3])
HOT = int(sys.argv[4])
COLD = int(sys.argv[5])
NX_UNIQ = int(sys.argv[6])
DROP_N = int(sys.argv[7])
TC_N = int(sys.argv[8])

def req_domain(name, payload):
    nb = name.encode('ascii')
    return (b'\x00\x00\x00\x03' + bytes([len(nb)]) + nb +
            struct.pack('!H', tgt_port) + payload)

def req_ip(payload):
    return (b'\x00\x00\x00\x01' + socket.inet_aton('127.0.0.1') +
            struct.pack('!H', tgt_port) + payload)

def dns_stats():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1.0)
    qname = b'\x09__stats__\x06stress\x04test\x00'
    q = struct.pack('!HHHHHH', 0x1234, 0x0100, 1, 0, 0, 0) + qname + struct.pack('!HH', 1, 1)
    s.sendto(q, ('127.0.0.1', dns_port))
    d, _ = s.recvfrom(2048)
    s.close()
    return struct.unpack('!I', d[-4:])[0]

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(('127.0.0.1', 0))
sock.settimeout(0.02)

def drain_until(deadline, expected, seen):
    while time.monotonic() < deadline and len(seen) < len(expected):
        try:
            d, _ = sock.recvfrom(4096)
        except socket.timeout:
            continue
        if len(d) >= 8:
            p = d[-8:]
            if p in expected:
                seen.add(p)
    return seen

def run_batch(entries, chunk, grace, overall):
    expected = set(p for _, p in entries)
    seen = set()
    deadline = time.monotonic() + overall
    for i in range(0, len(entries), chunk):
        if time.monotonic() >= deadline:
            break
        part = entries[i:i + chunk]
        for name, payload in part:
            pkt = req_ip(payload) if name is None else req_domain(name, payload)
            sock.sendto(pkt, relay)
        drain_until(min(time.monotonic() + grace, deadline), expected, seen)
    drain_until(deadline, expected, seen)
    return len(seen), len(entries)

def send_only(entries, chunk=8, pause=0.02):
    for i in range(0, len(entries), chunk):
        for name, payload in entries[i:i + chunk]:
            sock.sendto(req_domain(name, payload), relay)
        time.sleep(pause)

def payload(phase, seq):
    return struct.pack('!II', phase, seq)

# 1. Hot cache: warm fixed names, then flood and require no new DNS queries.
hot = ['hot%d.stress.test' % i for i in range(16)]
warm = [(hot[i % 16], payload(1, i)) for i in range(64)]
got_warm, _ = run_batch(warm, 16, 0.2, 3.0)
if got_warm < 56:
    raise SystemExit('warmup echo too low: %d/64' % got_warm)
q_hot_0 = dns_stats()
hot_entries = [(hot[i % 16], payload(2, i)) for i in range(HOT)]
got_hot, sent_hot = run_batch(hot_entries, 50, 0.2, 10.0)
q_hot_1 = dns_stats()
if got_hot < sent_hot * 0.85:
    raise SystemExit('hot cache delivery too low: %d/%d' % (got_hot, sent_hot))
if q_hot_1 != q_hot_0:
    raise SystemExit('hot cache missed: dns queries %d -> %d' % (q_hot_0, q_hot_1))

# 2. Unique cache-miss domains.
cold = [('cold%03d.stress.test' % i, payload(3, i)) for i in range(COLD)]
q_cold_0 = dns_stats()
got_cold, sent_cold = run_batch(cold, 8, 0.3, 10.0)
q_cold_1 = dns_stats()
if got_cold < sent_cold * 0.8:
    raise SystemExit('cold delivery too low: %d/%d' % (got_cold, sent_cold))
if q_cold_1 - q_cold_0 < COLD:
    raise SystemExit('cold lookups did not hit DNS: %d -> %d' % (q_cold_0, q_cold_1))

# 3. Negative cache: repeated NXDOMAIN must not re-query per packet.
nx_rep = [('nxrepeat.stress.test', payload(4, i)) for i in range(40)]
q_neg_0 = dns_stats()
send_only(nx_rep, 10, 0.01)
time.sleep(0.3)
q_neg_1 = dns_stats()
if q_neg_1 - q_neg_0 > 8:
    raise SystemExit('negative cache missed: dns queries %d -> %d' % (q_neg_0, q_neg_1))

# 4. Unique NXDOMAIN flood.
nx = [('nx%03d.stress.test' % i, payload(5, i)) for i in range(NX_UNIQ)]
q_nx_0 = dns_stats()
send_only(nx, 8, 0.02)
time.sleep(0.6)
q_nx_1 = dns_stats()
if q_nx_1 - q_nx_0 < NX_UNIQ:
    raise SystemExit('unique NX lookups did not hit DNS: %d -> %d' % (q_nx_0, q_nx_1))

# 5. TC responses force TCP fallback (run before the queue-saturation phase so
#    the pending relay queue is empty).
tc = [('tc%02d.stress.test' % i, payload(6, i)) for i in range(TC_N)]
q_tc_0 = dns_stats()
got_tc, sent_tc = run_batch(tc, 4, 0.3, 8.0)
q_tc_1 = dns_stats()
if got_tc < sent_tc * 0.8:
    raise SystemExit('TCP fallback delivery too low: %d/%d' % (got_tc, sent_tc))
if q_tc_1 - q_tc_0 < TC_N:
    raise SystemExit('TCP fallback made no DNS queries: %d -> %d' % (q_tc_0, q_tc_1))

# 6. Unanswered upstream: fill server 64-frame pending queue; a plain IP-literal
#    probe must still echo promptly (event loop not blocked by DNS).
drop = [('drop.stress.test', payload(7, i)) for i in range(DROP_N)]
send_only(drop, 100, 0.0)
time.sleep(0.1)
probe = payload(8, 0)
t0 = time.monotonic()
sock.sendto(req_ip(probe), relay)
got_probe = False
deadline = time.monotonic() + 1.0
while time.monotonic() < deadline:
    try:
        d, _ = sock.recvfrom(4096)
    except socket.timeout:
        continue
    if len(d) >= 8 and d[-8:] == probe:
        got_probe = True
        break
probe_ms = (time.monotonic() - t0) * 1000.0
if not got_probe:
    raise SystemExit('IP probe timed out during DNS stall')
if probe_ms > 1000.0:
    raise SystemExit('IP probe too slow during DNS stall: %.1fms' % probe_ms)

print('hot=%d/%d cold=%d/%d tc=%d/%d probe_ms=%.1f dns_q=%d' %
      (got_hot, sent_hot, got_cold, sent_cold, got_tc, sent_tc,
       probe_ms, q_tc_1))
sock.close()
PY
then
  bad "DNS stress driver" "see $DRIVER_LOG"
  cat "$DRIVER_LOG" >&2
fi
[ -s "$DRIVER_LOG" ] && cat "$DRIVER_LOG"

sleep 0.6
SDNS=$(grep -E '^\[srv[0-9]+\]\[relay\]' "$SRV_LOG" | tail -1)
unresolved=$(field "$SDNS" unresolved)
dnsdrop=$(field "$SDNS" dnsdrop)
[ "${dnsdrop:-0}" -ge 50 ] &&
  ok "pending DNS queue overflow counted as dnsdrop (dnsdrop=$dnsdrop)" ||
  bad "pending DNS queue overflow counted as dnsdrop" "${SDNS:-<none>}"
[ "${unresolved:-0}" -ge 50 ] &&
  ok "NXDOMAIN flood counted as unresolved (unresolved=$unresolved)" ||
  bad "NXDOMAIN flood counted as unresolved" "${SDNS:-<none>}"

kill -0 "$SRV_PID" 2>/dev/null && kill -0 "$CLI_PID" 2>/dev/null &&
  ok "both ends alive after DNS stress" ||
  bad "both ends alive after DNS stress" "process exited"

SRV_FD_AFTER=$(fd_count "$SRV_PID")
CLI_FD_AFTER=$(fd_count "$CLI_PID")
[ "$SRV_FD_AFTER" -le $((SRV_FD_BEFORE + 6)) ] &&
  ok "server fd stable ($SRV_FD_BEFORE -> $SRV_FD_AFTER)" ||
  bad "server fd stable" "$SRV_FD_BEFORE -> $SRV_FD_AFTER"
[ "$CLI_FD_AFTER" -le $((CLI_FD_BEFORE + 6)) ] &&
  ok "client fd stable ($CLI_FD_BEFORE -> $CLI_FD_AFTER)" ||
  bad "client fd stable" "$CLI_FD_BEFORE -> $CLI_FD_AFTER"

if [ "$fail" -ne 0 ]; then
  echo "stress-dns: FAIL" >&2
  echo "--- client ---" >&2
  tail -20 "$CLI_LOG" >&2
  echo "--- server ---" >&2
  tail -20 "$SRV_LOG" >&2
  exit 1
fi
echo "stress-dns: PASS"
