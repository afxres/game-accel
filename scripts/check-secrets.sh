#!/bin/bash
#
# Scan every tracked text file for what must not reach a public repository:
# real IP addresses, real host names, e-mail addresses, home directories and
# keys (PSK, private keys).
#
# bash scripts/check-secrets.sh               # strict (default): exits 1 on any finding
# bash scripts/check-secrets.sh --report-only # report only, always exits 0
#
# Strict is the default on purpose: a check that prints findings but exits 0
# reads as "green" to whoever ran it, and the whole point of this script is to
# stop real hosts, addresses and keys from being committed. --report-only is
# the escape hatch for the rounds of de-identification described in AGENTS.md
# section 4, not for day-to-day commits.
#
# This script is not scanned: it contains the very patterns it looks for.

set -uo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

SELF=scripts/check-secrets.sh
STRICT=1

case "${1:-}" in
  --report-only) STRICT=0 ;;
  --strict) STRICT=1 ;; # 兼容旧用法: 严格本来就是默认
  -h | --help)
    sed -n '2,/^$/p' "${BASH_SOURCE[0]}" | sed -e 's/^# \{0,1\}//'
    exit 0
    ;;
  "") ;;
  *)
    echo "usage: $0 [--report-only]" >&2
    exit 2
    ;;
esac

# Text files people actually read; build output and binaries stay out.
mapfile -t FILES < <(
  git ls-files |
    grep -vxF "$SELF" |
    grep -E '\.(md|sh|cpp|h|conf|example|service|txt|cmake|in|yml|yaml|toml|js|html|css|json)$|^CMakeLists\.txt$'
)

# Addresses that are safe by construction: loopback, wildcard, the RFC 5737
# documentation ranges, the netns lab, the textbook example, and the two
# public DNS resolvers that are the documented default for --dns-servers.
SAFE_IP='^(127\.|0\.0\.0\.0$|255\.255\.255\.255$|10\.99\.0\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|1\.2\.3\.4$|8\.8\.8\.8$|1\.1\.1\.1$)'

scan() {
  local f=$1

  # 1. IPv4 outside the safe ranges. Matched per address rather than per line:
  # one line can hold both a lab address and a real one.
  while IFS=: read -r ln ip; do
    [[ $ip =~ $SAFE_IP ]] && continue
    printf '  %s:%s  ip %s\n' "$f" "$ln" "$ip"
  done < <(grep -nEo '[0-9]{1,3}(\.[0-9]{1,3}){3}' "$f" 2>/dev/null)

  # 2. Real host names, matched by position. Do not list the real names here:
  # a public checker must not contain what it protects. Flag host-like tokens
  # in ssh/scp/rsync targets, in `host:/path`, and after a machine word; allow
  # the node-a/node-b code names and a few technical words explicitly.
  local host='[a-z][a-z0-9-]{0,11}'
  local pat='(ssh|scp|rsync)( +-[^ ]+)*( +[0-9]+)*( +[^ ]*/[^ ]*)*( +<[^>]+>)*'
  pat+=" +${host}([^[:alnum:]_./-]|$)"
  pat+='|(^|[^[:alnum:]_/])'
  pat+="${host}"
  pat+=':/[^/]'
  pat+='|(^|[^[:alnum:]_-])(部署机|机器|主机|服务器|跳板机?)[ ]+'
  pat+="${host}"
  pat+='([^[:alnum:]_.-]|$)'
  local allow='(ssh|scp|rsync)( +-[^ ]+)*( +[0-9]+)*( +[^ ]*/[^ ]*)*( +<[^>]+>)*'
  allow+=' +node-[a-z]'
  allow+='|node-[a-z]:/'
  allow+='|(部署机|机器|主机|服务器|跳板机?)[ ]+node-[a-z]'
  allow+='|ssh +config'
  grep -nE "$pat" "$f" 2>/dev/null |
    grep -vE "$allow" |
    sed -e "s|^| $f:|" -e 's|$|  [host]|'

  # 3. E-mail addresses.
  grep -nEo '[[:alnum:]._%+-]+@[[:alnum:].-]+\.(com|net|org|cn|io|dev|edu|gov)' "$f" 2>/dev/null |
    sed -e "s|^| $f:|" -e 's|$|  [mail]|'

  # 4. Home directories: the user name there is somebody's actual account.
  grep -nE '/home/[[:alpha:]]|/Users/[[:alpha:]]|[A-Za-z]:\\Users' "$f" 2>/dev/null |
    sed -e "s|^| $f:|" -e 's|$|  [home]|'

  # 5. Keys: a raw PSK next to a "psk" key, or a PEM block.
  grep -nE 'BEGIN [A-Z ]*PRIVATE KEY|psk[^ ]*[=:][[:space:]]*[0-9a-f]{32,}' "$f" 2>/dev/null |
    sed -e "s|^| $f:|" -e 's|$|  [key]|'
}

out=$(
  for f in "${FILES[@]}"; do
    scan "$f"
  done
)
count=$(printf '%s\n' "$out" | grep -c .)

if [ "$count" -eq 0 ]; then
  echo "check-secrets: clean (${#FILES[@]} files)"
  exit 0
fi

printf '%s\n' "$out"
echo "check-secrets: $count finding(s) in ${#FILES[@]} files"
if [ "$STRICT" -eq 1 ]; then
  echo "see AGENTS.md section 4 for the code names and allowed address ranges" >&2
  exit 1
fi
echo "report-only: not blocking (--report-only was passed; AGENTS.md section 4)"
exit 0
