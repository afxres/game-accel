#!/bin/bash
# ga-tui 启动入口: 读 observer.conf (字面 KEY=VALUE) -> exec bin/ga-tui.
# ga-tui 本身只认 --url/--token; 这里把 OBSERVER_LISTEN 映射成可连接的 URL
# (通配监听地址映射到回环) 并透传 OBSERVER_TOKEN, 其余参数原样转发.
set -euo pipefail

SELF="$(readlink -f -- "${BASH_SOURCE[0]}")"
DIR="${SELF%/*}"
CONF="${GA_OBSERVER_CONF:-$DIR/observer.conf}"

[[ -r "$DIR/lib.sh" ]] || {
  echo "ga-tui: missing $DIR/lib.sh" >&2
  exit 2
}
# shellcheck source=lib.sh
source "$DIR/lib.sh"

cfg_load "$CONF"

LISTEN="$(need OBSERVER_LISTEN)"
case "$LISTEN" in
  \[*\]:*)
    HOST="${LISTEN%]:*}"
    HOST="${HOST#[}"
    PORT="${LISTEN##*]:}"
    if [[ -z "$HOST" || "$HOST" == "::" || "$HOST" == "0:0:0:0:0:0:0:0" ]]; then
      HOST="::1"
    fi
    URL="http://[${HOST}]:${PORT}"
    ;;
  *:*)
    HOST="${LISTEN%:*}"
    PORT="${LISTEN##*:}"
    if [[ -z "$HOST" || "$HOST" == "0.0.0.0" ]]; then
      HOST="127.0.0.1"
    fi
    URL="http://${HOST}:${PORT}"
    ;;
  *)
    die "bad OBSERVER_LISTEN in $CONF_PATH: $LISTEN"
    ;;
esac
[[ "$PORT" =~ ^[0-9]+$ ]] || die "bad OBSERVER_LISTEN port in $CONF_PATH: $LISTEN"

ARGS=(--url "$URL")
if [[ -n "$(get OBSERVER_TOKEN)" ]]; then
  ARGS+=(--token "$(get OBSERVER_TOKEN)")
fi
ARGS+=("$@")

if [[ "${GA_DRY_RUN:-0}" == 1 ]]; then
  printf '%s\n' "$DIR/bin/ga-tui ${ARGS[*]}"
  exit 0
fi

exec "$DIR/bin/ga-tui" "${ARGS[@]}"
