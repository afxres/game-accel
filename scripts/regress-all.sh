#!/bin/bash
#
# 全量门禁入口: 按档位串起体检, 单测与回归, 跑完汇总失败项.
#
# 档位:
#   quick     体检 + build + ctest + 极快 rootless 回归, 不需要 root
#   standard  quick + rootless rekey + 其余不耗时 root 回归, 需要 root
#   full      standard + 耗时统计/压测/soak 回归, 需要 root
#
# --rounds N 只对 full 的慢档生效, 用于重复统计/压测项; 默认 1 轮.
#
# 用法: scripts/regress-all.sh [quick|standard|full] [--rounds N]

set -uo pipefail

ROOT=$(readlink -f "$(dirname "$0")/..")
BIN="$ROOT/build/ga"
TIMEOUT_S=${GA_REGRESS_TIMEOUT:-600}

QUICK_SCRIPTS=(regress-relay regress-fullcone regress-multi regress-log-period regress-watch regress-fec-pressure)
ROOT_FAST_SCRIPTS=(
  regress-rst
  regress-open-fatal
  regress-rtt
  regress-socks-udp
  regress-raw-tcp
  regress-raw-probe
  regress-socks-probe
  regress-tcp-proxy
  regress-tcp-forward
  regress-reconnect
  regress-pacing
)
ROOT_SLOW_SCRIPTS=(
  regress-retx
  regress-hbloss
  regress-fec-loss
  regress-rekey-loss
  soak-reconnect
  stress-reconnect
  regress-lowflow-latency
  stress-tcp-forward
  stress-tcp-proxy
)
ROOTLESS_SLOW_SCRIPTS=(stress-dns)

TIER=quick
ROUNDS=1

usage() {
  sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
  case "$1" in
    quick | standard | full)
      TIER=$1
      ;;
    --rounds)
      shift
      if [ $# -eq 0 ] || ! [[ "$1" =~ ^[1-9][0-9]*$ ]]; then
        echo "--rounds needs a positive integer" >&2
        exit 2
      fi
      ROUNDS=$1
      ;;
    --rounds=*)
      ROUNDS=${1#--rounds=}
      if ! [[ "$ROUNDS" =~ ^[1-9][0-9]*$ ]]; then
        echo "--rounds needs a positive integer" >&2
        exit 2
      fi
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      echo "unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
  shift
done

if [ "$ROUNDS" -ne 1 ] && [ "$TIER" != full ]; then
  echo "--rounds only applies to full" >&2
  exit 2
fi

if [ ! -f "$ROOT/build/CMakeCache.txt" ]; then
  echo "missing $ROOT/build/CMakeCache.txt (先配置并构建 build)" >&2
  exit 2
fi

if [ "$TIER" != quick ]; then
  if [ "$(id -u)" -ne 0 ] && ! sudo -n true 2>/dev/null; then
    echo "tier $TIER needs root or passwordless sudo: sudo $0 $TIER" >&2
    exit 2
  fi
  for tool in ip nft tc; do
    if ! command -v "$tool" >/dev/null; then
      echo "tier $TIER needs $tool (netns + tc + nft)" >&2
      exit 2
    fi
  done
fi

RUNDIR=$(mktemp -d /tmp/ga-regress-all.XXXXXX)
PASS=0
FAIL=0
FAILED=()

run_cmd() {
  local name=$1 log=$2
  shift 2
  local start=$SECONDS rc dur
  "$@" >"$log" 2>&1
  rc=$?
  dur=$((SECONDS - start))
  if [ "$rc" -eq 0 ]; then
    printf '  %-28s ok   (%ss)\n' "$name" "$dur"
    PASS=$((PASS + 1))
    return 0
  fi
  printf '  %-28s FAIL rc=%d (%ss)\n' "$name" "$rc" "$dur"
  FAIL=$((FAIL + 1))
  FAILED+=("$name")
  tail -n 5 "$log" | sed 's/^/    /'
  return 1
}

run_rootless() {
  local name=$1
  local log=${2:-$RUNDIR/$name.log}
  local label=${3:-$name}
  run_cmd "$label" "$log" timeout "$TIMEOUT_S" \
    env GA_BIN="$BIN" bash "$ROOT/scripts/$name.sh" "$BIN" || true
}

run_root() {
  local name=$1
  local log=${2:-$RUNDIR/$name.log}
  if [ "$(id -u)" -eq 0 ]; then
    run_cmd "$name" "$log" timeout "$TIMEOUT_S" \
      env GA_BIN="$BIN" bash "$ROOT/scripts/$name.sh" "$BIN" || true
  else
    run_cmd "$name" "$log" timeout "$TIMEOUT_S" \
      sudo env GA_BIN="$BIN" bash "$ROOT/scripts/$name.sh" "$BIN" || true
  fi
}

print_summary() {
  echo
  echo "== regress-all ($TIER): $PASS passed, $FAIL failed =="
  if [ "$FAIL" -ne 0 ]; then
    echo "failed: ${FAILED[*]}"
  fi
  echo "logs: $RUNDIR"
}

echo "== tier: $TIER  rounds: $ROUNDS =="

if ! run_cmd build "$RUNDIR/build.log" timeout "$TIMEOUT_S" \
  cmake --build "$ROOT/build" -j; then
  print_summary
  exit 1
fi
if [ ! -x "$BIN" ]; then
  echo "missing binary: $BIN" >&2
  print_summary
  exit 1
fi

for check in check-shell check-format check-cmake-format check-docs \
  check-secrets check-text check-dns check-deploy-templates check-web; do
  run_cmd "$check" "$RUNDIR/$check.log" timeout "$TIMEOUT_S" \
    bash "$ROOT/scripts/$check.sh" || true
done

run_cmd ctest "$RUNDIR/ctest.log" timeout "$TIMEOUT_S" \
  ctest --test-dir "$ROOT/build" --output-on-failure || true

for script in "${QUICK_SCRIPTS[@]}"; do
  run_rootless "$script"
done

if [ "$TIER" = standard ] || [ "$TIER" = full ]; then
  run_rootless regress-rekey
  run_rootless regress-rekey-failure
  run_rootless regress-reconnect-socks
  for script in "${ROOT_FAST_SCRIPTS[@]}"; do
    run_root "$script"
  done
fi

if [ "$TIER" = full ]; then
  for round in $(seq 1 "$ROUNDS"); do
    for script in "${ROOTLESS_SLOW_SCRIPTS[@]}"; do
      label=$script
      log="$RUNDIR/$script.log"
      if [ "$ROUNDS" -gt 1 ]; then
        label="$script#r$round"
        log="$RUNDIR/$script-r$round.log"
      fi
      run_rootless "$script" "$log" "$label"
    done
    for script in "${ROOT_SLOW_SCRIPTS[@]}"; do
      label=$script
      log="$RUNDIR/$script.log"
      if [ "$ROUNDS" -gt 1 ]; then
        label="$script#r$round"
        log="$RUNDIR/$script-r$round.log"
      fi
      run_root "$label" "$log"
    done
  done
fi

print_summary
[ "$FAIL" -eq 0 ]
