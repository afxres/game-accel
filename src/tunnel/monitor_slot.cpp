#include "tunnel/monitor_slot.h"

#include <cstdint>

#include "monitor/monitor.h"
#include "net/cable.h"
#include "proxy/tcp_stream.h"
#include "tunnel/link_metrics.h"
#include "wire/block_link.h"
#include "wire/link_budget.h"
#include "wire/send_pacer.h"

namespace ga::tunnel {

ga::monitor::SlotSnapshot make_monitor_slot(
    const ga::net::Cable& cable, const LinkMetrics& m,
    ga::proxy::TcpStreamManager* tcp_mgr, bool tcp_on, int tcp_max_streams,
    const ga::wire::LinkBudget* link_budget, ga::wire::LayeredSender* tx,
    ga::wire::BlockReceiver* rx, const ProtoRates& proto, std::int64_t tns,
    const ga::wire::PaceStats* relay_pace) {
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
  s.cable_tx_retx = cable.tx_retx();
  s.cable_tx_retx_bytes = cable.tx_retx_bytes();
  s.cable_rx_dups = cable.rx_dups();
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
    s.tcp_bo = tcp_mgr->rate_backoffs();
    s.tcp_accepted = ts.accepted_connects;
    s.tcp_open = ts.open_ok;
    s.tcp_fail = ts.open_fail;
    s.tcp_timeout = ts.open_timeout;
    s.tcp_connfail = ts.connect_fail;
    s.tcp_resfail = ts.resolve_fail;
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
    s.tcp_ka_ok = ts.keepalive_ok;
    s.tcp_ka_fail = ts.keepalive_fail;
  }

  if (link_budget != nullptr && link_budget->configured()) {
    const ga::wire::LinkBudgetStats lb = link_budget->stats(tns);
    s.link_rate_bps = lb.rate_bps;
    s.udp_cap_bps = lb.udp_cap_bps;
    s.udp_recent_bps = lb.udp_recent_bps;
    s.critical_recent_bps = lb.critical_recent_bps;
    s.tcp_recent_bps = lb.tcp_recent_bps;
    s.stream_demand_bps = lb.stream_demand_bps;
    s.tcp_budget_bps = lb.tcp_budget_bps;
    s.rtt_base_ms = lb.rtt_base_ms;
    s.rtt_thr_ms = lb.rtt_threshold_ms;
    s.rtt_jitter_ms = lb.rtt_jitter_ms;
    s.rtt_mdev_ms = lb.rtt_mdev_ms;
    s.rtt_long_sigma_ms = lb.rtt_long_sigma_ms;
    s.floss_pct = lb.floss >= 0.0 ? lb.floss * 100.0 : -1.0;
    s.floss_scale = lb.floss_scale;
    s.link_bo = lb.backed_off;
    s.paused_ms = (lb.paused_remaining_ns + 999'999) / 1'000'000;
    s.cong_ms = (lb.congested_remaining_ns + 999'999) / 1'000'000;
  }
  if (relay_pace != nullptr) {
    s.relay_pace_drop_stream = relay_pace->dropped_stream;
    s.relay_pace_drop_critical = relay_pace->dropped_critical;
  }
  s.tcp_tx_mbps = proto.tcp_tx_mbps;
  s.tcp_rx_mbps = proto.tcp_rx_mbps;
  s.udp_tx_mbps = proto.udp_tx_mbps;
  s.udp_rx_mbps = proto.udp_rx_mbps;
  if (tx != nullptr) {
    const auto& st = tx->stream().stats();
    const auto& cr = tx->critical().stats();
    const auto& snap = tx->stream().snapshot(tns);
    const auto& obs = tx->observed();
    const auto& ctl = tx->critical_ctl();
    const auto& ps = tx->pace_stats();
    s.fec_enabled = 1;
    s.blk_tx = st.blocks;
    if (rx != nullptr) {
      s.blk_rx = rx->stats().rx_shards;
    }
    s.pace_mbps = ps.rate_bps / 1e6;
    s.blk_queued = ps.queued_bytes;
    s.blk_dropped = ps.dropped_stream;

    s.fec_blocks = st.blocks + cr.blocks;
    s.fec_shards = st.shards + cr.shards;
    s.fec_fb = obs.feedback_received;
    s.fec_mchg_a = st.parity_changes;
    s.fec_mchg_b = cr.parity_changes + ctl.changes();
    s.fec_m = tx->stream().parity();
    s.fec_k = tx->stream().target_k();
    s.fec_crit_m = tx->critical().parity();
    s.fec_crit_m_max = ctl.max_parity();
    s.fec_dlv_ok = obs.stream_delivered;
    s.fec_dlv_blocks = obs.stream_settled;
    s.fec_blkmiss_pct = obs.stream_loss * 100.0;
    s.fec_crit_total = obs.critical_settled;
    s.fec_crit_ok = obs.crit_delivered;
    s.fec_hold_ms = static_cast<double>(tx->stream().hold_limit_ns()) / 1e6;
    s.fec_gap_ms = static_cast<double>(st.gap_ns) / 1e6;
    if (obs.stream_expected > 0 || obs.stream_settled > 0) {
      s.fec_loss_pct = snap.pre_fec_loss_slow * 100.0;
    } else if (tx->adaptive() && ctl.have_sample()) {
      s.fec_loss_pct = ctl.loss_estimate() * 100.0;
    } else {
      s.fec_loss_pct = -1.0;
    }
    const std::uint64_t payload = st.payload + cr.payload;
    const std::uint64_t wire = tx->sent_wire_bytes();
    s.fec_amp = payload > 0
                    ? static_cast<double>(wire) / static_cast<double>(payload)
                    : 0.0;
    s.fec_drop_critical = ps.dropped_critical;
    s.fec_pace_bo = ps.backed_off;
    s.fec_config_clamped = st.config_clamped + cr.config_clamped;
    if (rx != nullptr) {
      const auto& rs = rx->stats();
      s.fec_peer_m_stream = rs.peer_m_stream;
      s.fec_peer_m_crit = rs.peer_m_crit;
      s.fec_rx_blocks_ok = rs.rx_blocks_ok;
      s.fec_rx_blocks_lost = rs.rx_blocks_lost;
      s.fec_rx_auth_fail = rs.rx_auth_fail;
      s.fec_config_clamped += rs.config_clamped;
    }
  }
  return s;
}

}  // namespace ga::tunnel
