#!/bin/bash
# 回归/压测脚本共用的小件. 由 regress-*.sh / stress-*.sh / soak-*.sh source,
# 不单独执行. 调用方先设置 fail=0; bad 会把 fail 置 1.

ok() { printf '  %-56s ok\n' "$1"; }

bad() {
  printf '  %-56s FAIL (%s)\n' "$1" "${2:-}"
  # shellcheck disable=SC2034  # 调用方在脚本末尾读取 fail
  fail=1
}

# field <line> <name>: 从一行面板里取 <name> 后面的数字.
field() {
  sed -n "s/.*[^a-z]$2 \([0-9]*\).*/\1/p" <<<"$1"
}

# wait_log <log> <pattern> [seconds]: 等日志出现指定模式.
wait_log() {
  local log=$1 pat=$2 secs=${3:-6}
  local deadline=$((SECONDS + secs))
  while [ "$SECONDS" -lt "$deadline" ]; do
    grep -q "$pat" "$log" 2>/dev/null && return 0
    sleep 0.1
  done
  return 1
}

# ping_once <ns> <port> <tag>: 从 netns 向静态 UDP 映射发一发并等原样回显.
ping_once() {
  ip netns exec "$1" python3 - "$2" "$3" <<'PY'
import socket
import sys

port, tag = int(sys.argv[1]), sys.argv[2].encode()
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(6.0)
s.sendto(tag, ("127.0.0.1", port))
print(1 if s.recvfrom(2048)[0] == tag else 0)
PY
}
