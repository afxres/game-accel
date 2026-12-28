#include "wire/link_budget.h"

#include <algorithm>
#include <cmath>
#include <limits>

namespace ga::wire {

LinkBudgetConfig LinkBudget::default_config() {
  LinkBudgetConfig c;
  // 比原 UDP stream 的慢探测快一档: 4 Mbps 起步, 每 100ms ×1.25 + 100kbps.
  // 400 Mbps 路径在约 2 秒连续积压下爬到上限附近; 原 320 kbps 的慢探测
  // 第一拍就超过.
  c.probe.initial_bps = 4'000'000.0;
  c.probe.min_bps = 256'000.0;
  c.probe.max_bps = 200'000'000.0;
  c.probe.growth = 1.25;
  c.probe.growth_add_bps = 100'000.0;
  c.probe.backoff = 0.65;
  // 余量设 20ms: 1Mbit 之类小瓶颈上, 35ms 容忍会让 stream 在退让前把队列
  // 堆到百毫秒级; 20ms 仍能容忍 WiFi 常态抖动, 同时让 critical 延迟留在
  // 可玩范围. 不按 base 比例放大: 基础延迟高的链路 (100ms+) 按比例会把
  // 允许排队量抬到几十毫秒, 把真实排队盖掉. 单次越线只削速/暂停, 连续
  // 两次或严重越线才乘性退让.
  c.probe.threshold.rtt_slack_ns = 20'000'000;
  c.probe.threshold.frame_ser_cap_ns = 6'000'000;
  c.probe.congestion_hold_ns = 1'000'000'000;
  c.probe.backoff_min_gap_ns = 250'000'000;
  c.probe.stream_pause_ns = 80'000'000;
  c.probe.grow_cooldown_ns = 300'000'000;
  c.probe.high_trim = 0.9;
  c.probe.rtt_stale_ns = 400'000'000;
  // 本对象不喂 delivered_bps 样本, 关闭交付比拥塞判据.
  c.probe.loss_congest_feedback = 1'000'000;
  // 活跃 UDP stream 与活跃 TCP 平分 0.90R.
  c.udp_stream_share = 0.70;
  c.active_split_share = 0.50;
  return c;
}

void LinkBudget::configure(const LinkBudgetConfig& cfg, std::int64_t now_ns) {
  cfg_ = cfg;
  if (cfg_.tick_ns <= 0) {
    cfg_.tick_ns = 100'000'000;
  }
  if (cfg_.backlog_hold_ns <= 0) {
    cfg_.backlog_hold_ns = 300'000'000;
  }
  if (cfg_.udp_rate_tau_ns <= 0) {
    cfg_.udp_rate_tau_ns = 200'000'000;
  }
  if (!(cfg_.active_split_share > 0.0) || cfg_.active_split_share > 0.5) {
    cfg_.active_split_share = 0.5;
  }
  if (!(cfg_.tcp_rate_cap_bps > 0.0)) {
    cfg_.tcp_rate_cap_bps = 0.0;
  }
  configured_ = true;
  peer_key_.clear();
  last_seen_ns_ = now_ns;
  reset_state(now_ns);
}

void LinkBudget::reset_transient(std::int64_t now_ns) {
  floss_ = -1.0;
  last_backlog_ns_ = 0;
  for (int i = 0; i < 3; ++i) {
    wire_pending_bytes_[i] = 0.0;
    wire_recent_bps_[i] = 0.0;
  }
  stream_demand_pending_bytes_ = 0.0;
  stream_demand_recent_bps_ = 0.0;
  stream_demand_known_ = false;
  udp_stream_active_ = false;
  tcp_active_ = false;
  last_input_rtt_ns_ = -1;
  last_input_now_ns_ = -1;
  last_tick_ns_ = now_ns;
  next_tick_ns_ = now_ns;
}

void LinkBudget::reset_state(std::int64_t now_ns) {
  probe_.configure(cfg_.probe, now_ns);
  reset_transient(now_ns);
}

void LinkBudget::begin_session(const std::string& peer_key,
                               std::int64_t now_ns) {
  if (!configured_) {
    configure(LinkBudgetConfig{}, now_ns);
  }
  const bool same = !peer_key_.empty() && peer_key == peer_key_ &&
                    last_seen_ns_ > 0 &&
                    now_ns - last_seen_ns_ <= cfg_.session_reset_ns;
  if (same) {
    // 同一路径重连: 保留上次容量估计, 清瞬时状态.
    probe_.reset_transient(now_ns);
    reset_transient(now_ns);
  } else {
    peer_key_ = peer_key;
    reset_state(now_ns);
  }
  last_seen_ns_ = now_ns;
}

void LinkBudget::set_floss(double floss) { floss_ = floss; }

double LinkBudget::floss_scale() const {
  if (!(floss_ >= 0.0)) {
    return 1.0;
  }
  if (floss_ >= 0.15) {
    return 0.50;
  }
  if (floss_ >= 0.08) {
    return 0.75;
  }
  if (floss_ >= 0.03) {
    return 0.90;
  }
  return 1.0;
}

void LinkBudget::on_rtt_sample(std::int64_t rtt_ns, std::int64_t now_ns) {
  if (!configured_ || rtt_ns <= 0) {
    return;
  }
  if (now_ns == last_input_now_ns_ && rtt_ns == last_input_rtt_ns_) {
    return;  // UDP/TCP 两条路径都转发了同一个 PONG
  }
  last_input_now_ns_ = now_ns;
  last_input_rtt_ns_ = rtt_ns;
  const bool active = last_backlog_ns_ != 0 &&
                      now_ns - last_backlog_ns_ <= cfg_.backlog_hold_ns;
  probe_.on_rtt_sample(rtt_ns, now_ns, active);
  last_seen_ns_ = now_ns;
}

void LinkBudget::note_backlog(std::int64_t now_ns) {
  last_backlog_ns_ = now_ns;
  last_seen_ns_ = now_ns;
}

void LinkBudget::note_udp_stream_tx(std::size_t bytes, std::int64_t now_ns) {
  note_wire_bytes(LinkTrafficClass::kStream, bytes);
  last_seen_ns_ = now_ns;
}

void LinkBudget::note_wire_bytes(LinkTrafficClass cls, std::size_t bytes) {
  const auto idx = static_cast<std::size_t>(cls);
  if (idx < 3) {
    wire_pending_bytes_[idx] += static_cast<double>(bytes);
  }
}

void LinkBudget::note_stream_demand(std::size_t bytes) {
  stream_demand_pending_bytes_ += static_cast<double>(bytes);
}

void LinkBudget::note_frame_bytes(std::size_t bytes) {
  probe_.note_frame_bytes(bytes);
}

void LinkBudget::tick(std::int64_t now_ns) {
  if (!configured_ || now_ns < next_tick_ns_) {
    return;
  }
  const std::int64_t dt_ns = last_tick_ns_ > 0 && now_ns > last_tick_ns_
                                 ? now_ns - last_tick_ns_
                                 : cfg_.tick_ns;
  last_tick_ns_ = now_ns;
  next_tick_ns_ = now_ns + cfg_.tick_ns;
  const double dt_s = static_cast<double>(dt_ns) / 1e9;
  if (dt_s > 0.0) {
    const double tau_s = static_cast<double>(cfg_.udp_rate_tau_ns) / 1e9;
    const double alpha = 1.0 - std::exp(-dt_s / std::max(tau_s, 1e-3));
    for (int i = 0; i < 3; ++i) {
      const double pending = wire_pending_bytes_[i];
      wire_pending_bytes_[i] = 0.0;
      const double inst_bps = pending * 8.0 / dt_s;
      wire_recent_bps_[i] += alpha * (inst_bps - wire_recent_bps_[i]);
      if (wire_recent_bps_[i] < 1.0) {
        wire_recent_bps_[i] = 0.0;
      }
    }
    const double demand_pending = stream_demand_pending_bytes_;
    stream_demand_pending_bytes_ = 0.0;
    if (demand_pending > 0.0) {
      stream_demand_known_ = true;
    }
    const double demand_inst = demand_pending * 8.0 / dt_s;
    stream_demand_recent_bps_ +=
        alpha * (demand_inst - stream_demand_recent_bps_);
    if (stream_demand_recent_bps_ < 1.0) {
      stream_demand_recent_bps_ = 0.0;
    }
  }
  const bool active = last_backlog_ns_ != 0 &&
                      now_ns - last_backlog_ns_ <= cfg_.backlog_hold_ns;
  probe_.on_feedback(now_ns, active, active, false, 0.0, 0, 0);
  if (active) {
    last_seen_ns_ = now_ns;
  }
}

bool LinkBudget::paused(std::int64_t now_ns) const {
  return configured_ && probe_.paused(now_ns);
}

std::int64_t LinkBudget::paused_until_ns() const {
  return probe_.paused_until_ns();
}

bool LinkBudget::congested(std::int64_t now_ns) const {
  return configured_ && probe_.congested(now_ns);
}

double LinkBudget::rate_bps() const {
  return configured_ ? probe_.rate_bps() : 0.0;
}

double LinkBudget::discounted_tcp_bps(double raw_bps) const {
  const double floor = std::min(cfg_.tcp_min_bps, raw_bps);
  const double shared = std::max(floor, raw_bps * floss_scale());
  return cfg_.tcp_rate_cap_bps > 0.0 ? std::min(shared, cfg_.tcp_rate_cap_bps)
                                     : shared;
}

LinkBudget::Allocation LinkBudget::allocation() const {
  Allocation out;
  if (!configured_) {
    return out;
  }
  const double rate = rate_bps();
  const double usable = rate * cfg_.usable_share;
  const double alone = rate * cfg_.udp_stream_share;
  const double nominal = usable * cfg_.active_split_share;
  // 用 stream 提供的需求而不是实际出线判断是否低需求: 暂停/拥塞时实际
  // 出线会掉到 0, 但那不是需求消失, 不能把份额借给 TCP 加剧排队.
  const bool udp_low_demand =
      stream_demand_known_ &&
      stream_demand_bps() < nominal * cfg_.low_demand_borrow_ratio;
  if (tcp_active_) {
    if (udp_stream_active_) {
      double udp_share = nominal;
      double tcp_nominal = nominal;
      if (udp_low_demand) {
        // UDP 实际出线持续低于名义份额: 保留一个探针余量, 其余借给 TCP;
        // 同时把 UDP 上限压到余量, 两边上限之和始终不超过 usable.
        udp_share = nominal * cfg_.low_demand_borrow_ratio;
        tcp_nominal = std::max(nominal, usable - udp_share);
      }
      const double tcp_eff = discounted_tcp_bps(tcp_nominal);
      const double leftover = std::max(0.0, tcp_nominal - tcp_eff);
      out.tcp_bps = tcp_eff;
      out.udp_bps = std::min(alone, udp_share + leftover);
      return out;
    }
    // TCP 活跃, UDP stream 闲置: UDP 的上限快照仍按共享份额收窄,
    // TCP 用满 usable.
    out.udp_bps = std::min(alone, nominal);
    out.tcp_bps = discounted_tcp_bps(usable);
    return out;
  }
  if (udp_stream_active_) {
    // UDP stream 活跃但 TCP 当前无流量: UDP 保留单边 0.70R 上限,
    // TCP 的快照预算仍按共享份额给, 只有 TCP 有需求时才借用闲置份额.
    out.udp_bps = alone;
    out.tcp_bps = discounted_tcp_bps(nominal);
    return out;
  }
  out.udp_bps = alone;
  out.tcp_bps = discounted_tcp_bps(usable);
  return out;
}

double LinkBudget::udp_stream_bps() const { return allocation().udp_bps; }

double LinkBudget::udp_recent_bps() const {
  return wire_recent_bps_[static_cast<std::size_t>(LinkTrafficClass::kStream)];
}

double LinkBudget::stream_demand_bps() const {
  return stream_demand_recent_bps_;
}

double LinkBudget::critical_recent_bps() const {
  return wire_recent_bps_[static_cast<std::size_t>(
      LinkTrafficClass::kCritical)];
}

double LinkBudget::tcp_recent_bps() const {
  return wire_recent_bps_[static_cast<std::size_t>(LinkTrafficClass::kTcp)];
}

LinkBudgetStats LinkBudget::stats(std::int64_t now_ns) const {
  LinkBudgetStats s;
  if (!configured_) {
    return s;
  }
  s.rate_bps = rate_bps();
  s.udp_cap_bps = udp_stream_bps();
  s.udp_recent_bps = udp_recent_bps();
  s.stream_demand_bps = stream_demand_bps();
  s.critical_recent_bps = critical_recent_bps();
  s.tcp_recent_bps = tcp_recent_bps();
  s.tcp_budget_bps = tcp_budget_bps();
  s.floss = floss_;
  s.floss_scale = floss_scale();
  const RateProbeStats& ps = probe_.stats();
  s.backed_off = ps.backed_off;
  s.have_rtt = ps.have_rtt;
  // RTT 派生字段统一在这里落 -1 哨兵, 调用方直接拷贝, 不再按 have_rtt
  // 二次推断各字段是否可用. jitter 的可用性由 RttThresholdModel 自己决定.
  if (ps.have_rtt) {
    s.rtt_base_ms = ps.rtt_base_ms;
    s.rtt_jitter_ms = ps.rtt_jitter_ms;
    s.rtt_mdev_ms = ps.rtt_mdev_ms;
    s.rtt_long_sigma_ms = ps.rtt_long_sigma_ms;
    s.rtt_threshold_ms =
        static_cast<double>(probe_.rtt_threshold_ns()) / 1'000'000.0;
  } else {
    s.rtt_base_ms = -1.0;
    s.rtt_jitter_ms = -1.0;
    s.rtt_mdev_ms = -1.0;
    s.rtt_long_sigma_ms = -1.0;
    s.rtt_threshold_ms = -1.0;
  }
  s.paused_remaining_ns =
      paused(now_ns)
          ? std::max<std::int64_t>(0, probe_.paused_until_ns() - now_ns)
          : 0;
  s.congested_remaining_ns =
      congested(now_ns)
          ? std::max<std::int64_t>(0, probe_.congested_until_ns() - now_ns)
          : 0;
  return s;
}

double LinkBudget::tcp_budget_bps() const { return allocation().tcp_bps; }

std::int64_t LinkBudget::next_deadline_ns() const {
  return configured_ ? next_tick_ns_ : std::numeric_limits<std::int64_t>::max();
}

}  // namespace ga::wire
