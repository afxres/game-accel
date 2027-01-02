#!/bin/bash
# ga-observer 启动入口: 读 observer.conf (字面 KEY=VALUE) -> exec bin/ga-observer.
# 与 run.sh 一样, 配置永不 source, 只做字面解析.
set -euo pipefail

SELF="$(readlink -f -- "${BASH_SOURCE[0]}")"
DIR="${SELF%/*}"
CONF="${GA_OBSERVER_CONF:-$DIR/observer.conf}"

[[ -r "$DIR/lib.sh" ]] || {
  echo "ga-observer: missing $DIR/lib.sh" >&2
  exit 2
}
# shellcheck source=lib.sh
source "$DIR/lib.sh"

cfg_load "$CONF"

ARGS=(--listen "$(need OBSERVER_LISTEN)")
if [[ -n "$(get OBSERVER_REMOTE_PORT)" ]]; then
  ARGS+=(--remote-port "$(get OBSERVER_REMOTE_PORT)")
fi
if [[ -n "$(get OBSERVER_REMOTE_TOKEN)" ]]; then
  ARGS+=(--remote-token "$(get OBSERVER_REMOTE_TOKEN)")
fi
if [[ -n "$(get OBSERVER_HISTORY_S)" ]]; then
  ARGS+=(--history-s "$(get OBSERVER_HISTORY_S)")
fi
if [[ -n "$(get OBSERVER_LOG_LINES)" ]]; then
  ARGS+=(--log-lines "$(get OBSERVER_LOG_LINES)")
fi
WEB_ROOT="$(get OBSERVER_WEB_ROOT)"
ARGS+=(--web-root "${WEB_ROOT:-$DIR/web}")
if [[ -n "$(get OBSERVER_TOKEN)" ]]; then
  ARGS+=(--token "$(get OBSERVER_TOKEN)")
fi
if [[ -n "$(get OBSERVER_RUN_DIR)" ]]; then
  ARGS+=(--run-dir "$(get OBSERVER_RUN_DIR)")
fi
if [[ -n "$(get OBSERVER_SOCKET)" ]]; then
  IFS=',' read -r -a _socks <<<"$(get OBSERVER_SOCKET)"
  for s in "${_socks[@]}"; do
    ARGS+=(--socket "$s")
  done
fi
if [[ -n "$(get OBSERVER_LOG_FILE)" ]]; then
  IFS=',' read -r -a _lfs <<<"$(get OBSERVER_LOG_FILE)"
  for lf in "${_lfs[@]}"; do
    ARGS+=(--log-file "$lf")
  done
fi

if [[ "${GA_DRY_RUN:-0}" == 1 ]]; then
  printf '%s\n' "$DIR/bin/ga-observer ${ARGS[*]}"
  exit 0
fi

exec "$DIR/bin/ga-observer" "${ARGS[@]}"
