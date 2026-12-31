#!/bin/bash
#
# Ban glibc getaddrinfo under src/: all runtime name resolution must go through
# net/dns_resolver (c-ares), which is event-loop friendly, uses --dns-servers
# exclusively and never reads system resolver/hosts configuration.
#
# bash scripts/check-dns.sh
#
# ares_getaddrinfo is c-ares' API and is intentionally not matched (the check
# requires a non-identifier boundary before getaddrinfo).

set -uo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

case "${1:-}" in
  -h | --help)
    sed -n '2,/^$/p' "${BASH_SOURCE[0]}" | sed -e 's/^# \{0,1\}//'
    exit 0
    ;;
  "") ;;
  *)
    echo "usage: $0" >&2
    exit 2
    ;;
esac

if grep -rnE '(^|[^[:alnum:]_])getaddrinfo([^[:alnum:]_]|$)' src; then
  echo "check-dns: getaddrinfo is forbidden under src/ (use net/dns_resolver)" >&2
  exit 1
fi
echo "check-dns: ok"
