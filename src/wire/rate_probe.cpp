#include "wire/rate_probe.h"

#include <algorithm>
#include <cmath>
#include <limits>

namespace ga::wire {

double RateProbe::floor_bps() const {
  if (cfg_.max_bps > 0.0) {
    return std::min(cfg_.min_bps, cfg_.max_bps);
  }
  return cfg_.min_bps;
}

double RateProbe::ceil_bps() const {
  return cfg_.max_bps > 0.0 ? cfg_.max_bps
                            : std::numeric_limits<double>::infinity();
}

void RateProbe::configure(const RateProbeConfig& cfg, std::int64_t now_ns) {
  cfg_ = cfg;
  configured_ = true;
  rate_bps_ = std::clamp(cfg_.initial_bps, floor_bps(), ceil_bps());
  frame_bytes_ = 0;
  rtt_.configure(cfg_.threshold, now_ns);
  rtt_lost_backoff_done_ = false;
  last_fb_ns_ = now_ns;
  last_growth_sample_ns_ = -1;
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
  stats_ = RateProbeStats{};
  sync_stats();
}

void RateProbe::reset_transient(std::int64_t now_ns) {
  rtt_.reset_transient(now_ns);
  rtt_lost_backoff_done_ = false;
  last_fb_ns_ = now_ns;
  last_growth_sample_ns_ = -1;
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
  sync_stats();
}

void RateProbe::note_frame_bytes(std::size_t bytes) {
  if (bytes > frame_bytes_) {
    frame_bytes_ = bytes;
  }
}

void RateProbe::sync_stats() {
  stats_.rate_bps = rate_bps_;
  stats_.delivered_bps = delivered_bps_;
  stats_.have_rtt = rtt_.have_rtt();
  stats_.rtt_jitter_ms = rtt_.jitter_ms();
  if (rtt_.have_rtt()) {
    stats_.rtt_base_ms = static_cast<double>(rtt_.base_ns()) / 1e6;
    stats_.rtt_last_ms = static_cast<double>(rtt_.last_rtt_ns()) / 1e6;
  }
  stats_.rtt_mdev_ms = rtt_.mdev_ms();
  stats_.rtt_long_sigma_ms =
      rtt_.long_ready() ? static_cast<double>(rtt_.long_sigma_ns()) / 1e6
                        : -1.0;
}

void RateProbe::backoff(std::int64_t now_ns) {
  const std::int64_t hold_until = now_ns + cfg_.congestion_hold_ns;
  if (hold_until > congested_until_ns_) {
    congested_until_ns_ = hold_until;
  }
  const bool can_reduce =
      last_backoff_ns_ == std::numeric_limits<std::int64_t>::min() ||
      now_ns - last_backoff_ns_ >= cfg_.backoff_min_gap_ns;
  if (can_reduce) {
    rate_bps_ = std::max(floor_bps(), rate_bps_ * cfg_.backoff);
    last_backoff_ns_ = now_ns;
    stats_.backed_off += 1;
  }
  if (now_ns + cfg_.stream_pause_ns > stream_paused_until_ns_) {
    stream_paused_until_ns_ = now_ns + cfg_.stream_pause_ns;
  }
}

void RateProbe::note_congestion(std::int64_t now_ns) {
  if (!configured_) {
    return;
  }
  backoff(now_ns);
  sync_stats();
}

void RateProbe::on_rtt_sample(std::int64_t rtt_ns, std::int64_t now_ns,
                              bool active) {
  if (!configured_ || rtt_ns <= 0) {
    return;
  }
  rtt_lost_backoff_done_ = false;
  const RttThresholdSampleResult res =
      rtt_.add_sample(rtt_ns, now_ns, active, rate_bps_, frame_bytes_);
  if (res.high) {
    // 本层根本没在发数据时, RTT 抬升是路径自身抖动/基线漂移, 不是本层排
    // 出来的队列. 不暂停, 不削速, 不退让, 也不更新冷却起点.
    if (!active) {
      high_streak_ = 0;
    } else {
      ++high_streak_;
      last_high_rtt_ns_ = now_ns;
      // 只要样本越线就先停新发数据让瓶颈队列排空.
      if (now_ns + cfg_.stream_pause_ns > stream_paused_until_ns_) {
        stream_paused_until_ns_ = now_ns + cfg_.stream_pause_ns;
      }
      // 严重线相对正常高包络定义: threshold - peak 只含固定余量与串行化
      // 时间, 不把路径自身的周期摆动算进 3 倍余量里.
      const std::int64_t queue_slack = res.threshold_ns - res.peak_ns;
      const std::int64_t severe = res.peak_ns + queue_slack * 3;
      // 连续两个样本都高或单个样本远超阈值才乘性退让; WiFi/调度尖刺常是孤立.
      if (high_streak_ >= 2 || rtt_ns > severe) {
        backoff(now_ns);
      } else if (rate_bps_ > floor_bps()) {
        rate_bps_ = std::max(floor_bps(), rate_bps_ * cfg_.high_trim);
      }
    }
  } else {
    high_streak_ = 0;
  }
  sync_stats();
}

void RateProbe::on_feedback(std::int64_t now_ns, bool active, bool allow_growth,
                            bool have_delivered, double delivered_bps,
                            std::uint64_t sent_bytes,
                            std::uint64_t dropped_bytes) {
  if (!configured_) {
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
  // 交付/发送比极低且不是本层自己丢帧时, 按拥塞退让. 调用方有本地队列丢弃
  // 时要把这部分从 dropped 里区分出来, 否则会把本地限速误判成链路拥塞.
  if (valid_delivered && last_fb_ns_ >= 0 && now_ns > last_fb_ns_) {
    const double dt = static_cast<double>(now_ns - last_fb_ns_) / 1e9;
    const std::uint64_t dsent = sent_bytes - last_fb_sent_bytes_;
    const std::uint64_t ddropped = dropped_bytes - last_fb_dropped_;
    const double sent_bps = static_cast<double>(dsent) * 8.0 / dt;
    const bool loss_hot = ddropped == 0 && sent_bps > cfg_.min_probe_bps &&
                          delivered_bps < sent_bps * cfg_.loss_congest_ratio;
    loss_streak_ = loss_hot ? loss_streak_ + 1 : 0;
    if (loss_streak_ >= cfg_.loss_congest_feedback) {
      backoff(now_ns);
    }
  }
  last_fb_ns_ = now_ns;
  last_fb_sent_bytes_ = sent_bytes;
  last_fb_dropped_ = dropped_bytes;

  if (rtt_.have_rtt() && rtt_.last_sample_ns() >= 0 && active &&
      now_ns - rtt_.last_sample_ns() > cfg_.rtt_lost_ns &&
      !rtt_lost_backoff_done_) {
    backoff(now_ns);
    // 同一段无样本期只退让一次: 否则 PONG 恢复前每个 feedback 都乘性退让,
    // 一次连续丢包就会把速率打到下限. 短于 rtt_lost_ns 的空窗只冻结抬速,
    // 高丢包链路里这是常态, 不能当拥塞.
    rtt_lost_backoff_done_ = true;
  }
  const bool rtt_fresh = rtt_.have_rtt() && rtt_.last_sample_ns() >= 0 &&
                         now_ns - rtt_.last_sample_ns() <= cfg_.rtt_stale_ns;
  const std::int64_t threshold = rtt_.threshold_ns(rate_bps_, frame_bytes_);
  const bool rtt_clean =
      rtt_.have_rtt() && high_streak_ == 0 && rtt_.last_rtt_ns() <= threshold;
  const bool cooled =
      last_high_rtt_ns_ == std::numeric_limits<std::int64_t>::min() ||
      now_ns - last_high_rtt_ns_ >= cfg_.grow_cooldown_ns;
  if (rtt_fresh && rtt_.last_sample_ns() > last_growth_sample_ns_ &&
      rtt_clean && cooled && !congested(now_ns) && active && allow_growth &&
      now_ns >= stream_paused_until_ns_ && !rtt_.reacquiring()) {
    last_growth_sample_ns_ = rtt_.last_sample_ns();
    rate_bps_ = std::clamp(rate_bps_ * cfg_.growth + cfg_.growth_add_bps,
                           floor_bps(), ceil_bps());
  }
  sync_stats();
}

}  // namespace ga::wire
