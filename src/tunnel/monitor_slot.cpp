#include "tunnel/monitor_slot.h"

#include <cstdint>

#include "monitor/monitor.h"
#include "net/cable.h"
#include "proxy/tcp_stream.h"
#include "tunnel/link_metrics.h"
#include "wire/block_link.h"
#include "wire/link_budget.h"

namespace ga::tunnel {

ga::monitor::SlotSnapshot make_monitor_slot(
    const ga::net::Cable& cable, const LinkMetrics& m,
    ga::proxy::TcpStreamManager* tcp_mgr, bool tcp_on, int tcp_max_streams,
    const ga::wire::LinkBudget* link_budget, ga::wire::LayeredSender* tx,
    ga::wire::BlockReceiver* rx, const ProtoRates& proto, std::int64_t tns) {
  ga::monitor::SlotSnapshot s{};
  s.active = 1;
  s.sampled_ns = tns;
  s.cable_kind = cable.kind() == ga::net::CableKind::kFakeTcp ? 1 : 0;
  s.rx_packets = cable.rx_packets();
  s.rx_frames = cable.rx_frames();
  s.tx_frames = cable.tx_frames();
  s.tx_failed = cable.tx_failed();
  s.rx_malformed = cable.rx_malformed();
  s.rx_gro_split = cable.rx_gro_split();
  s.rx_truncated = cable.rx_truncated();
  s.tx_ip_bytes = cable.tx_ip_bytes();
  s.rx_ip_bytes = cable.rx_ip_bytes();
  s.tx_mbps = m.tx_mbps;
  s.rx_mbps = m.rx_mbps;
  s.tx_avg_mbps = m.tx_avg_mbps;
  s.rx_avg_mbps = m.rx_avg_mbps;
  s.rtt_ms = m.rtt_ms;
  s.rtt_10s_ms = m.rtt_10s_ms;
  s.rtt_mdev_avg_ms = m.rtt_mdev_ms;
  s.closs_pct = m.closs_10s_known ? m.closs_10s : -1.0;
  s.rloss_pct = m.rloss_10s_known ? m.rloss_10s : -1.0;
  s.ploss_pct = m.ploss_10s_known ? m.ploss_10s : -1.0;
  s.hbloss_pct = m.hbloss_10s_known ? m.hbloss_10s : -1.0;
  s.peer_ploss_pct = m.peer_ploss_pct;
  s.peer_closs_pct = m.peer_closs_pct;
  s.peer_hbloss_pct = m.peer_hbloss_pct;

  if (tcp_mgr != nullptr && tcp_on) {
    const auto& ts = tcp_mgr->stats();
    s.tcp_active = static_cast<std::uint32_t>(tcp_mgr->active_streams());
    s.tcp_max = static_cast<std::uint32_t>(tcp_max_streams);
    s.tcp_win = static_cast<std::uint32_t>(tcp_mgr->current_window_bytes());
    s.tcp_rate_kbps = tcp_mgr->effective_rate_bps() / 1000.0;
    s.tcp_g_kbps = tcp_mgr->probed_rate_bps() / 1000.0;
    s.tcp_bo = tcp_mgr->rate_backoffs();
    s.tcp_accepted = ts.accepted_connects;
    s.tcp_open = ts.open_ok;
    s.tcp_fail = ts.open_fail;
    s.tcp_timeout = ts.open_timeout;
    s.tcp_connfail = ts.connect_fail;
    s.tcp_full = ts.rejected_full;
    s.tcp_idle = ts.idle_close;
    s.tcp_tx = ts.tx_data_bytes;
    s.tcp_rx = ts.rx_data_bytes;
    s.tcp_retx_frames = ts.retx_frames;
    s.tcp_retx_bytes = ts.retx_bytes;
    s.tcp_ack = ts.acks_sent;
    s.tcp_rst_sent = ts.reset_sent;
    s.tcp_rst_recv = ts.reset_recv;
    s.tcp_unk = ts.unknown_stream;
    s.tcp_bad = ts.bad_frames;
    s.tcp_send_fail = ts.send_fail;
    s.tcp_fd_err = ts.fd_errors;
    s.tcp_thr = ts.throttle_waits;
    s.tcp_fast = ts.fast_retx;
    s.tcp_wlim = ts.window_limited;
  }

  if (link_budget != nullptr && link_budget->configured()) {
    const ga::wire::LinkBudgetStats lb = link_budget->stats(tns);
    s.link_rate_bps = lb.rate_bps;
    s.udp_cap_bps = lb.udp_cap_bps;
    s.tcp_budget_bps = lb.tcp_budget_bps;
    s.rtt_base_ms = lb.have_rtt ? lb.rtt_base_ms : -1.0;
    s.rtt_thr_ms = lb.have_rtt ? lb.rtt_threshold_ms : -1.0;
    s.rtt_jitter_ms = lb.have_rtt ? lb.rtt_jitter_ms : -1.0;
    s.rtt_mdev_ms = lb.have_rtt ? lb.rtt_mdev_ms : -1.0;
    s.rtt_long_sigma_ms = lb.have_rtt ? lb.rtt_long_sigma_ms : -1.0;
    s.floss_pct = lb.floss >= 0.0 ? lb.floss * 100.0 : -1.0;
    s.floss_scale = lb.floss_scale;
    s.link_bo = lb.backed_off;
    s.paused_ms = (lb.paused_remaining_ns + 999'999) / 1'000'000;
    s.cong_ms = (lb.congested_remaining_ns + 999'999) / 1'000'000;
  }
  s.tcp_tx_mbps = proto.tcp_tx_mbps;
  s.tcp_rx_mbps = proto.tcp_rx_mbps;
  s.udp_tx_mbps = proto.udp_tx_mbps;
  s.udp_rx_mbps = proto.udp_rx_mbps;
  if (tx != nullptr) {
    const auto& ps = tx->pace_stats();
    s.fec_enabled = 1;
    s.blk_tx = tx->stream().stats().blocks;
    if (rx != nullptr) {
      s.blk_rx = rx->stats().rx_shards;
    }
    s.pace_mbps = ps.rate_bps / 1e6;
    s.blk_queued = ps.queued_bytes;
    s.blk_dropped = ps.dropped_stream;
  }
  return s;
}

}  // namespace ga::tunnel
