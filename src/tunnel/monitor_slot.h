#pragma once

#include <cstdint>

#include "monitor/monitor.h"
#include "tunnel/link_metrics.h"

namespace ga::net {
class Cable;
}
namespace ga::proxy {
class TcpStreamManager;
}
namespace ga::wire {
class BlockReceiver;
class LayeredSender;
class LinkBudget;
struct PaceStats;
}  // namespace ga::wire

namespace ga::tunnel {

// 本地分协议线速 (Mbps): tx = 本端→隧道, rx = 隧道→本端; 与线缆 tx/rx 同向.
struct ProtoRates {
  double tcp_tx_mbps = 0.0;
  double tcp_rx_mbps = 0.0;
  double udp_tx_mbps = 0.0;
  double udp_rx_mbps = 0.0;
};

ga::monitor::SlotSnapshot make_monitor_slot(
    const ga::net::Cable& cable, const LinkMetrics& m,
    ga::proxy::TcpStreamManager* tcp_mgr, bool tcp_on, int tcp_max_streams,
    const ga::wire::LinkBudget* link_budget, ga::wire::LayeredSender* tx,
    ga::wire::BlockReceiver* rx, const ProtoRates& proto, std::int64_t tns,
    const ga::wire::PaceStats* relay_pace = nullptr);

}  // namespace ga::tunnel
