#!/bin/bash
# netns-lab.sh -- isolated two-endpoint lab for the fakeTCP carrier.
#
# Why a lab instead of "just test on loopback": on a single host both ends share
# one kernel, so the local TCP stack RSTs the peer *and* the RST is delivered
# before userspace can see the segment. With two namespaces joined by a veth
# pair, each end gets its own kernel and its own netfilter, which is the same
# shape as the real deployment (client box <-> VPS) and lets the RST
# suppression rule be pinned before any test starts.
#
# The lab never touches host networking: everything lives inside two throwaway
# namespaces. `down` removes them, which also removes their veth, routes,
# addresses and nftables tables. There is no state left behind.
#
# usage:
# sudo scripts/netns-lab.sh up
# sudo scripts/netns-lab.sh status
# sudo scripts/netns-lab.sh exec srv | cli -- <command...>
# sudo scripts/netns-lab.sh rstdrop off | srv | cli | both
# sudo scripts/netns-lab.sh down
#
# addresses:
# ga-srv 10.99.0.1/24 (veth gsrv0)
# ga-cli 10.99.0.2/24 (veth gcli0)

set -euo pipefail

NS_SRV="${GA_NS_SRV:-ga-srv}"
NS_CLI="${GA_NS_CLI:-ga-cli}"
VETH_SRV="gsrv0"
VETH_CLI="gcli0"
IP_SRV="10.99.0.1"
IP_CLI="10.99.0.2"
PFX="24"
PORT="${GA_PORT:-4042}"
TABLE="ga_lab"

die() {
  local msg="$*"
  echo "$msg" >&2
  exit 1
}

need_root() {
  [[ ${EUID} -eq 0 ]] || die "run with sudo (netns + raw socket need CAP_NET_RAW)"
}

ns_exists() {
  ip netns list | awk '{print $1}' | grep -qx "$1"
}

del_ns() {
  ns_exists "$1" && ip netns del "$1" || true
}

# Delete the nft table if present. `nft delete table` fails loudly when the
# table is absent, so the failure is expected and swallowed.
flush_nft() {
  local ns="$1"
  ip netns exec "$ns" nft delete table ip "$TABLE" 2>/dev/null || true
}

# Drop outbound RSTs sourced from our port. This is what a real fakeTCP
# endpoint must do: the kernel sees an inbound SYN for a port it is not
# listening on and answers RST, which tears down the fake connection instantly.
# The rule is scoped to sport+port on purpose -- an unscoped RST drop would
# break every real TCP flow that traverses the namespace.
install_rstdrop() {
  local ns="$1"
  flush_nft "$ns"
  ip netns exec "$ns" nft add table ip "$TABLE"
  ip netns exec "$ns" nft "add chain ip $TABLE output { type filter hook output priority 0 ; }"
  # 一个端口一条规则: 多客户端回归里第二个客户端用 --local-port, 它收到的
  # 回程包目的端口是那个端口, 内核回的 RST 的 sport 也是它 — 不装第二条规则,
  # 那条隧道的握手会被自己的内核 RST 掉.
  local p
  for p in $PORT ${GA_EXTRA_PORTS:-}; do
    ip netns exec "$ns" nft add rule ip "$TABLE" output tcp sport "$p" tcp flags "& rst == rst" drop
  done
}

cmd_up() {
  del_ns "$NS_SRV"
  del_ns "$NS_CLI"

  ip netns add "$NS_SRV"
  ip netns add "$NS_CLI"

  ip link add "$VETH_SRV" type veth peer name "$VETH_CLI"
  ip link set "$VETH_SRV" netns "$NS_SRV"
  ip link set "$VETH_CLI" netns "$NS_CLI"

  ip -n "$NS_SRV" addr add "$IP_SRV/$PFX" dev "$VETH_SRV"
  ip -n "$NS_CLI" addr add "$IP_CLI/$PFX" dev "$VETH_CLI"

  ip -n "$NS_SRV" link set lo up
  ip -n "$NS_CLI" link set lo up
  ip -n "$NS_SRV" link set "$VETH_SRV" up
  ip -n "$NS_CLI" link set "$VETH_CLI" up

  # Strict rp_filter would drop our hand-built segments: their source address
  # has no matching route back on the receiving side.
  ip netns exec "$NS_SRV" sysctl -qw net.ipv4.conf.all.rp_filter=0
  ip netns exec "$NS_SRV" sysctl -qw "net.ipv4.conf.$VETH_SRV.rp_filter=0"
  ip netns exec "$NS_CLI" sysctl -qw net.ipv4.conf.all.rp_filter=0
  ip netns exec "$NS_CLI" sysctl -qw "net.ipv4.conf.$VETH_CLI.rp_filter=0"

  # The lab is strictly peer-to-peer. Forwarding must stay off so a stray route
  # cannot turn a namespace into a router between the host and the veth peer.
  ip netns exec "$NS_SRV" sysctl -qw net.ipv4.ip_forward=0
  ip netns exec "$NS_CLI" sysctl -qw net.ipv4.ip_forward=0

  echo "lab up: $NS_SRV=$IP_SRV $NS_CLI=$IP_CLI port=$PORT (rstdrop: off)"
}

cmd_down() {
  del_ns "$NS_SRV"
  del_ns "$NS_CLI"
  echo "lab down: namespaces removed (veth, routes, nft tables gone with them)"
}

cmd_status() {
  for ns in "$NS_SRV" "$NS_CLI"; do
    if ! ns_exists "$ns"; then
      echo "$ns: absent"
      continue
    fi
    echo "=== $ns ==="
    ip -n "$ns" -br addr show
    echo -n " nft: "
    if ip netns exec "$ns" nft list table ip "$TABLE" >/dev/null 2>&1; then
      ip netns exec "$ns" nft list table ip "$TABLE" |
        grep -E 'tcp sport|drop' | sed 's/^/    /' || echo "(table present, no rules)"
      echo -n " rstdrop: on"
      echo
    else
      echo "off (no table)"
    fi
  done
}

cmd_exec() {
  local which="$1"
  shift
  [[ "${1:-}" == "--" ]] && shift
  local ns
  case "$which" in
    srv | server) ns="$NS_SRV" ;;
    cli | client) ns="$NS_CLI" ;;
    *) die "exec: first argument must be srv or cli" ;;
  esac
  ns_exists "$ns" || die "namespace $ns does not exist; run 'up' first"
  [[ $# -gt 0 ]] || die "exec: nothing to run"
  exec ip netns exec "$ns" "$@"
}

cmd_rstdrop() {
  local mode="${1:-off}"
  case "$mode" in
    srv | server) install_rstdrop "$NS_SRV" ;;
    cli | client) install_rstdrop "$NS_CLI" ;;
    both)
      install_rstdrop "$NS_SRV"
      install_rstdrop "$NS_CLI"
      ;;
    off | none)
      flush_nft "$NS_SRV"
      flush_nft "$NS_CLI"
      ;;
    *) die "rstdrop: expected off|srv|cli|both" ;;
  esac
  echo "rstdrop: $mode"
}

need_root
case "${1:-}" in
  up) cmd_up ;;
  down) cmd_down ;;
  status) cmd_status ;;
  exec)
    shift
    cmd_exec "$@"
    ;;
  rstdrop)
    shift
    cmd_rstdrop "$@"
    ;;
  *) die "usage: $0 {up|down|status|exec srv|cli -- cmd|rstdrop off|srv|cli|both}" ;;
esac
