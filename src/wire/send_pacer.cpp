#include "wire/send_pacer.h"

#include <algorithm>
#include <cmath>
#include <utility>

namespace ga::wire {

namespace {
constexpr double kTokenEps = 1e-6;
}

void SendPacer::configure(const PaceConfig& cfg, std::int64_t now_ns) {
  cfg_ = cfg;
  enabled_ = true;
  stream_frame_bytes_ = 0;
  rate_bps_ = std::clamp(cfg_.initial_bps, cfg_.min_bps, cfg_.max_bps);
  crit_tokens_ = 0.0;
  stream_tokens_ = 0.0;
  last_refill_ns_ = now_ns;
  have_refill_ = true;
  have_rtt_ = false;
  rtt_base_ns_ = 0;
  rtt_last_ns_ = 0;
  rtt_window_count_ = 0;
  rtt_window_next_ = 0;
  last_rtt_sample_ns_ = -1;
  last_fb_ns_ = now_ns;
  last_fb_sent_bytes_ = 0;
  last_fb_dropped_ = 0;
  loss_streak_ = 0;
  high_streak_ = 0;
  delivered_bps_ = 0.0;
  have_delivered_ = false;
  congested_until_ns_ = std::numeric_limits<std::int64_t>::min();
  last_backoff_ns_ = std::numeric_limits<std::int64_t>::min();
  stream_paused_until_ns_ = std::numeric_limits<std::int64_t>::min();
  last_high_rtt_ns_ = std::numeric_limits<std::int64_t>::min();
  stats_ = PaceStats{};
  sync_stats(now_ns);
}

double SendPacer::burst_bytes() const {
  const double by_rate = rate_bps_ / 8.0 * cfg_.burst_ms / 1000.0;
  const double floor = static_cast<double>(cfg_.min_burst_bytes);
  return std::max(floor, by_rate);
}

std::size_t SendPacer::queue_cap_bytes() const {
  const double secs = static_cast<double>(cfg_.max_queue_ns) / 1e9;
  const double raw = rate_bps_ / 8.0 * secs;
  std::size_t cap = raw > 0.0 ? static_cast<std::size_t>(raw) : 0;
  cap = std::max(cap, cfg_.min_queue_bytes);
  cap = std::min(cap, cfg_.max_queue_bytes);
  return cap;
}

void SendPacer::refill(std::int64_t now_ns) {
  if (!have_refill_) {
    last_refill_ns_ = now_ns;
    have_refill_ = true;
    return;
  }
  if (now_ns <= last_refill_ns_) {
    return;
  }
  const double dt = static_cast<double>(now_ns - last_refill_ns_) / 1e9;
  const double cap = burst_bytes();
  crit_tokens_ = std::min(cap, crit_tokens_ + dt * rate_bps_ / 8.0);
  const double stream_rate = rate_bps_ * cfg_.stream_share;
  stream_tokens_ = std::min(cap, stream_tokens_ + dt * stream_rate / 8.0);
  last_refill_ns_ = now_ns;
}

void SendPacer::trim_crit() {
  while (crit_bytes_ > cfg_.max_crit_queue_bytes && !crit_.empty()) {
    const std::size_t n = crit_.front().bytes.size();
    crit_bytes_ -= n;
    queued_bytes_ -= n;
    crit_.pop_front();
    stats_.dropped_critical += 1;
  }
}

void SendPacer::sync_stats(std::int64_t now_ns) {
  stats_.rate_bps = rate_bps_;
  stats_.delivered_bps = delivered_bps_;
  stats_.queued_bytes = queued_bytes_;
  if (queued_bytes_ > stats_.queued_peak_bytes) {
    stats_.queued_peak_bytes = queued_bytes_;
  }
  stats_.have_rtt = have_rtt_;
  if (have_rtt_) {
    stats_.rtt_base_ms = static_cast<double>(rtt_base_ns_) / 1e6;
    stats_.rtt_last_ms = static_cast<double>(rtt_last_ns_) / 1e6;
  }
  (void)now_ns;
}

void SendPacer::enqueue(OutFrame&& frame, std::int64_t now_ns) {
  if (!enabled_ || frame.bytes.empty()) {
    return;
  }
  const std::size_t n = frame.bytes.size();
  if (frame.cls == SendClass::kCritical) {
    queued_bytes_ += n;
    crit_bytes_ += n;
    crit_.push_back(std::move(frame));
    trim_crit();
  } else {
    stream_frame_bytes_ = std::max(stream_frame_bytes_, n);
    // stream 单帧: 放得下才收, 不从队头挤. 整块由 enqueue_stream_batch 负责.
    if (queued_bytes_ + n > queue_cap_bytes()) {
      stats_.dropped_stream += 1;
    } else {
      queued_bytes_ += n;
      stream_.push_back(std::move(frame));
    }
  }
  sync_stats(now_ns);
}

void SendPacer::enqueue_stream_batch(std::vector<OutFrame>&& frames,
                                     std::int64_t now_ns) {
  if (!enabled_ || frames.empty()) {
    return;
  }
  std::size_t total = 0;
  for (const OutFrame& f : frames) {
    total += f.bytes.size();
  }
  if (total == 0) {
    return;
  }
  for (const OutFrame& f : frames) {
    stream_frame_bytes_ = std::max(stream_frame_bytes_, f.bytes.size());
  }
  // 整批准入: 装不下就整批丢掉. FEC 流块缺任何一片都解不出来, 收半批只会让
  // 前面那几片白占队列和带宽.
  if (queued_bytes_ + total > queue_cap_bytes()) {
    stats_.dropped_stream += frames.size();
  } else {
    queued_bytes_ += total;
    for (OutFrame& f : frames) {
      f.cls = SendClass::kStream;
      stream_.push_back(std::move(f));
    }
  }
  sync_stats(now_ns);
}

void SendPacer::poll(std::int64_t now_ns,
                     std::vector<std::vector<std::uint8_t>>* out) {
  if (!enabled_ || out == nullptr) {
    return;
  }
  refill(now_ns);
  for (;;) {
    if (!crit_.empty()) {
      const std::size_t need = crit_.front().bytes.size();
      if (crit_tokens_ + kTokenEps < static_cast<double>(need)) {
        // critical 在等令牌时不发 stream: 严格优先级是按时隙说的, 不只是
        // 在同一轮里排个先后.
        break;
      }
      crit_tokens_ = std::max(0.0, crit_tokens_ - static_cast<double>(need));
      queued_bytes_ -= need;
      crit_bytes_ -= need;
      out->push_back(std::move(crit_.front().bytes));
      crit_.pop_front();
      stats_.sent_bytes += need;
      stats_.sent_frames += 1;
      continue;
    }
    if (!stream_.empty() && now_ns >= stream_paused_until_ns_) {
      const std::size_t need = stream_.front().bytes.size();
      if (stream_tokens_ + kTokenEps < static_cast<double>(need)) {
        break;
      }
      stream_tokens_ =
          std::max(0.0, stream_tokens_ - static_cast<double>(need));
      queued_bytes_ -= need;
      out->push_back(std::move(stream_.front().bytes));
      stream_.pop_front();
      stats_.sent_bytes += need;
      stats_.sent_frames += 1;
      continue;
    }
    break;
  }
  sync_stats(now_ns);
}

void SendPacer::flush(std::vector<std::vector<std::uint8_t>>* out) {
  if (out != nullptr) {
    for (OutFrame& f : crit_) {
      stats_.sent_bytes += f.bytes.size();
      stats_.sent_frames += 1;
      out->push_back(std::move(f.bytes));
    }
    for (OutFrame& f : stream_) {
      stats_.sent_bytes += f.bytes.size();
      stats_.sent_frames += 1;
      out->push_back(std::move(f.bytes));
    }
  }
  crit_.clear();
  stream_.clear();
  queued_bytes_ = 0;
  crit_bytes_ = 0;
  crit_tokens_ = 0.0;
  stream_tokens_ = 0.0;
  stats_.queued_bytes = 0;
}

std::int64_t SendPacer::next_deadline_ns(std::int64_t now_ns) const {
  if (!enabled_ || idle() || rate_bps_ <= 0.0) {
    return std::numeric_limits<std::int64_t>::max();
  }
  double dt_s = 0.0;
  if (have_refill_ && now_ns > last_refill_ns_) {
    dt_s = static_cast<double>(now_ns - last_refill_ns_) / 1e9;
  }
  const double cap = burst_bytes();
  if (!crit_.empty()) {
    const double avail = std::min(cap, crit_tokens_ + dt_s * rate_bps_ / 8.0);
    const double need = static_cast<double>(crit_.front().bytes.size());
    if (avail + kTokenEps >= need) {
      return now_ns;
    }
    const double deficit = need - avail + 1.0;
    double dt_ns = deficit * 8.0 / rate_bps_ * 1e9;
    if (dt_ns < 1.0) {
      dt_ns = 1.0;
    }
    const double wake = static_cast<double>(now_ns) + std::ceil(dt_ns);
    if (wake >= static_cast<double>(std::numeric_limits<std::int64_t>::max())) {
      return std::numeric_limits<std::int64_t>::max();
    }
    return static_cast<std::int64_t>(wake);
  }
  // critical 队列为空, stream 才有资格排.
  if (!stream_.empty() && now_ns < stream_paused_until_ns_) {
    return stream_paused_until_ns_;
  }
  const double stream_rate = rate_bps_ * cfg_.stream_share;
  if (stream_rate <= 0.0) {
    return std::numeric_limits<std::int64_t>::max();
  }
  const double avail = std::min(cap, stream_tokens_ + dt_s * stream_rate / 8.0);
  const double need = static_cast<double>(stream_.front().bytes.size());
  if (avail + kTokenEps >= need) {
    return now_ns;
  }
  // 多算 1 字节, 避免浮点舍入导致提前醒来时令牌仍差一点点而空转.
  const double deficit = need - avail + 1.0;
  double dt_ns = deficit * 8.0 / stream_rate * 1e9;
  if (dt_ns < 1.0) {
    dt_ns = 1.0;
  }
  const double wake = static_cast<double>(now_ns) + std::ceil(dt_ns);
  if (wake >= static_cast<double>(std::numeric_limits<std::int64_t>::max())) {
    return std::numeric_limits<std::int64_t>::max();
  }
  return static_cast<std::int64_t>(wake);
}

void SendPacer::backoff(std::int64_t now_ns) {
  const std::int64_t hold_until = now_ns + cfg_.congestion_hold_ns;
  if (hold_until > congested_until_ns_) {
    congested_until_ns_ = hold_until;
  }
  const bool can_reduce =
      last_backoff_ns_ == std::numeric_limits<std::int64_t>::min() ||
      now_ns - last_backoff_ns_ >= cfg_.backoff_min_gap_ns;
  if (can_reduce) {
    rate_bps_ = std::max(cfg_.min_bps, rate_bps_ * cfg_.backoff);
    last_backoff_ns_ = now_ns;
    stats_.backed_off += 1;
  }
  if (now_ns + cfg_.stream_pause_ns > stream_paused_until_ns_) {
    stream_paused_until_ns_ = now_ns + cfg_.stream_pause_ns;
  }
}

void SendPacer::on_feedback(bool have_delivered, double delivered_bps,
                            std::int64_t now_ns) {
  if (!enabled_) {
    return;
  }
  const bool valid_delivered =
      have_delivered && delivered_bps >= 0.0 && std::isfinite(delivered_bps);
  if (valid_delivered) {
    if (have_delivered_) {
      delivered_bps_ += 0.25 * (delivered_bps - delivered_bps_);
    } else {
      delivered_bps_ = delivered_bps;
      have_delivered_ = true;
    }
  }
  // 严重拥塞时 PING/PONG 自己也会被丢光; 用 feedback 里的交付/发送比兜底.
  // 但整形器自己丢的帧不算网络拥塞: 那些帧根本没上线, 却会把块层 FEC 块打残,
  // 让交付比看起来像链路丢包. 若把它当拥塞继续退让, 速率会锁死在下限,
  // 而自适应层又会在 hold 过期时重新加副本, 反而把关键流挤爆.
  if (valid_delivered && last_fb_ns_ >= 0 && now_ns > last_fb_ns_) {
    const double dt = static_cast<double>(now_ns - last_fb_ns_) / 1e9;
    const std::uint64_t dsent = stats_.sent_bytes - last_fb_sent_bytes_;
    const std::uint64_t ddropped =
        stats_.dropped_stream + stats_.dropped_critical - last_fb_dropped_;
    const double sent_bps = static_cast<double>(dsent) * 8.0 / dt;
    const bool loss_hot = ddropped == 0 && sent_bps > cfg_.min_probe_bps &&
                          delivered_bps < sent_bps * cfg_.loss_congest_ratio;
    loss_streak_ = loss_hot ? loss_streak_ + 1 : 0;
    if (loss_streak_ >= cfg_.loss_congest_feedback) {
      backoff(now_ns);
    }
  }
  last_fb_ns_ = now_ns;
  last_fb_sent_bytes_ = stats_.sent_bytes;
  last_fb_dropped_ = stats_.dropped_stream + stats_.dropped_critical;

  if (have_rtt_ && last_rtt_sample_ns_ >= 0 &&
      now_ns - last_rtt_sample_ns_ > cfg_.rtt_stale_ns && queued_bytes_ > 0) {
    backoff(now_ns);
    // 同一段无样本期只退让一次: 否则在 PONG 恢复前每个 feedback 都乘性退让,
    // 一次偶发心跳丢失就会把速率打到下限.
    last_rtt_sample_ns_ = now_ns;
  }
  const bool rtt_fresh = have_rtt_ && last_rtt_sample_ns_ >= 0 &&
                         now_ns - last_rtt_sample_ns_ <= cfg_.rtt_stale_ns;
  const std::int64_t ratio_slack = static_cast<std::int64_t>(
      static_cast<double>(rtt_base_ns_) * cfg_.rtt_ratio);
  const std::int64_t threshold =
      rtt_base_ns_ + std::max(cfg_.rtt_slack_ns, ratio_slack) +
      std::min(
          cfg_.frame_ser_cap_ns,
          static_cast<std::int64_t>(static_cast<double>(stream_frame_bytes_) *
                                    8.0 / std::max(1.0, rate_bps_) * 1e9));
  const bool rtt_clean =
      have_rtt_ && high_streak_ == 0 && rtt_last_ns_ <= threshold;
  const bool cooled =
      last_high_rtt_ns_ == std::numeric_limits<std::int64_t>::min() ||
      now_ns - last_high_rtt_ns_ >= cfg_.grow_cooldown_ns;
  if (rtt_fresh && rtt_clean && cooled && !congested(now_ns) &&
      queued_bytes_ > 0 && now_ns >= stream_paused_until_ns_) {
    rate_bps_ =
        std::min(cfg_.max_bps, rate_bps_ * cfg_.growth + cfg_.growth_add_bps);
  }
  sync_stats(now_ns);
}

void SendPacer::on_rtt_sample(std::int64_t rtt_ns, std::int64_t now_ns) {
  if (!enabled_ || rtt_ns <= 0) {
    return;
  }
  rtt_last_ns_ = rtt_ns;
  last_rtt_sample_ns_ = now_ns;
  rtt_window_[rtt_window_next_] = rtt_ns;
  rtt_window_next_ = (rtt_window_next_ + 1) % kRttWindow;
  if (rtt_window_count_ < kRttWindow) {
    ++rtt_window_count_;
  }
  std::int64_t base = rtt_window_[0];
  for (std::size_t i = 1; i < rtt_window_count_; ++i) {
    if (rtt_window_[i] < base) {
      base = rtt_window_[i];
    }
  }
  rtt_base_ns_ = base;
  have_rtt_ = true;
  const std::int64_t ratio_slack =
      static_cast<std::int64_t>(static_cast<double>(base) * cfg_.rtt_ratio);
  const std::int64_t ser_slack = std::min(
      cfg_.frame_ser_cap_ns,
      static_cast<std::int64_t>(static_cast<double>(stream_frame_bytes_) * 8.0 /
                                std::max(1.0, rate_bps_) * 1e9));
  const std::int64_t slack =
      std::max(cfg_.rtt_slack_ns, ratio_slack) + ser_slack;
  const std::int64_t threshold = base + slack;
  if (rtt_ns > threshold) {
    ++high_streak_;
    last_high_rtt_ns_ = now_ns;
    // 只要样本越线就先停 stream 让瓶颈队列排空; critical 不受影响.
    if (now_ns + cfg_.stream_pause_ns > stream_paused_until_ns_) {
      stream_paused_until_ns_ = now_ns + cfg_.stream_pause_ns;
    }
    const std::int64_t severe = base + slack * 3;
    // 连续两个样本都高 (200ms 的重叠排队) 或单个样本远超阈值才重退让:
    // WiFi/调度抖动常是孤立尖刺, 每次都乘性退让会把速率一路打到下限.
    if (high_streak_ >= 2 || rtt_ns > severe) {
      backoff(now_ns);
    } else if (rate_bps_ > cfg_.min_bps) {
      // 单次越线: 轻度削速, 让工作点回到瓶颈以下; 配合暂停与冷却,
      // 既不会每拍都触发退让, 也不会继续棘轮抬速把队列越养越大.
      rate_bps_ = std::max(cfg_.min_bps, rate_bps_ * cfg_.high_trim);
    }
  } else {
    high_streak_ = 0;
  }
  sync_stats(now_ns);
}
}  // namespace ga::wire
