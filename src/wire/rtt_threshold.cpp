#include "wire/rtt_threshold.h"

#include <algorithm>
#include <cmath>

namespace ga::wire {

namespace {
double serial_ns(std::size_t frame_bytes, double rate_bps) {
  return static_cast<double>(frame_bytes) * 8.0 / std::max(1.0, rate_bps) * 1e9;
}
}  // namespace

std::int64_t RttThresholdModel::base_threshold_for_base_ns(
    std::int64_t base, double rate_bps, std::size_t frame_bytes) const {
  const double serial = serial_ns(frame_bytes, rate_bps);
  const double slack =
      static_cast<double>(cfg_.rtt_slack_ns) +
      std::min(static_cast<double>(cfg_.frame_ser_cap_ns), serial);
  return base + static_cast<std::int64_t>(slack);
}

std::int64_t RttThresholdModel::threshold_for_base_ns(
    std::int64_t base, double rate_bps, std::size_t frame_bytes) const {
  double jitter =
      have_jitter_ ? static_cast<double>(rtt_jitter_ns_) * cfg_.jitter_k : 0.0;
  const double jitter_cap = static_cast<double>(base) * cfg_.jitter_cap_ratio;
  if (jitter > jitter_cap) {
    jitter = jitter_cap;
  }
  double long_margin = 0.0;
  if (long_ready_) {
    long_margin = static_cast<double>(long_sigma_ns_) * cfg_.long_sigma_k;
    const double long_cap =
        static_cast<double>(base) * cfg_.long_sigma_cap_ratio;
    if (long_margin > long_cap) {
      long_margin = long_cap;
    }
  }
  const double serial = serial_ns(frame_bytes, rate_bps);
  const double slack =
      std::max({static_cast<double>(cfg_.rtt_slack_ns), jitter, long_margin}) +
      std::min(static_cast<double>(cfg_.frame_ser_cap_ns), serial);
  return base + static_cast<std::int64_t>(slack);
}

std::int64_t RttThresholdModel::threshold_ns(double rate_bps,
                                             std::size_t frame_bytes) const {
  if (!have_rtt_) {
    return 0;
  }
  return threshold_for_base_ns(rtt_base_ns_, rate_bps, frame_bytes);
}

std::int64_t RttThresholdModel::base_threshold_ns(
    double rate_bps, std::size_t frame_bytes) const {
  if (!have_rtt_) {
    return 0;
  }
  return base_threshold_for_base_ns(rtt_base_ns_, rate_bps, frame_bytes);
}

void RttThresholdModel::configure(const RttThresholdConfig& cfg,
                                  std::int64_t now_ns) {
  (void)now_ns;
  cfg_ = cfg;
  configured_ = true;
  have_rtt_ = false;
  rtt_base_ns_ = 0;
  rtt_last_ns_ = 0;
  rtt_jitter_ns_ = 0;
  have_jitter_ = false;
  last_jitter_eligible_ = false;
  last_rtt_sample_ns_ = -1;
  rtt_window_count_ = 0;
  rtt_window_next_ = 0;
  rtt_mdev_ms_ = -1.0;
  long_next_ = 0;
  long_count_ = 0;
  long_ready_ = false;
  long_median_ns_ = 0;
  long_sigma_ns_ = 0;
  shift_since_ns_ = -1;
}

void RttThresholdModel::reset_transient(std::int64_t now_ns) {
  (void)now_ns;
  have_rtt_ = false;
  rtt_base_ns_ = 0;
  rtt_last_ns_ = 0;
  rtt_window_count_ = 0;
  rtt_window_next_ = 0;
  last_jitter_eligible_ = false;
  last_rtt_sample_ns_ = -1;
  rtt_mdev_ms_ = -1.0;
  shift_since_ns_ = -1;
}

void RttThresholdModel::update_mdev() {
  if (rtt_window_count_ < 2) {
    rtt_mdev_ms_ = -1.0;
    return;
  }
  double sum = 0.0;
  double sum2 = 0.0;
  for (std::size_t i = 0; i < rtt_window_count_; ++i) {
    const double ms = static_cast<double>(rtt_window_[i]) / 1e6;
    sum += ms;
    sum2 += ms * ms;
  }
  const double n = static_cast<double>(rtt_window_count_);
  const double mean = sum / n;
  double var = sum2 / n - mean * mean;
  if (var < 0.0) {
    var = 0.0;
  }
  rtt_mdev_ms_ = std::sqrt(var);
}

RttThresholdSampleResult RttThresholdModel::add_sample(
    std::int64_t rtt_ns, std::int64_t now_ns, bool active, double rate_bps,
    std::size_t frame_bytes) {
  RttThresholdSampleResult res;
  if (!configured_ || rtt_ns <= 0) {
    return res;
  }
  const bool had_rtt = have_rtt_;
  const std::int64_t prev_rtt = rtt_last_ns_;
  rtt_last_ns_ = rtt_ns;
  last_rtt_sample_ns_ = now_ns;
  rtt_window_[rtt_window_next_] = rtt_ns;
  rtt_window_next_ = (rtt_window_next_ + 1) % kRttWindow;
  if (rtt_window_count_ < kRttWindow) {
    ++rtt_window_count_;
  }
  // 先用历史长期统计判定当前样本, 避免当前尖刺把自己的阈值撑大;
  // 分类后再把样本写进长期窗口, 供后续样本使用.
  update_long_stats(now_ns);
  std::int64_t base = rtt_window_[0];
  for (std::size_t i = 1; i < rtt_window_count_; ++i) {
    if (rtt_window_[i] < base) {
      base = rtt_window_[i];
    }
  }
  if (long_ready_) {
    const std::int64_t floor =
        long_median_ns_ -
        static_cast<std::int64_t>(cfg_.outlier_k *
                                  static_cast<double>(long_sigma_ns_));
    if (base < floor) {
      base = floor;
    }
  }
  rtt_base_ns_ = base;
  have_rtt_ = true;
  res.base_ns = base;
  res.threshold_ns = threshold_for_base_ns(base, rate_bps, frame_bytes);
  res.high = rtt_ns > res.threshold_ns;
  // 活跃期的高样本是排队证据, 不参与抖动估计; 空载样本 (路径自身抖动) 与
  // 活跃期的干净样本才更新. 且要求前后两个样本都合格, 避免从高样本跌回
  // 干净样本那一下的大差值被当成路径抖动. 干净线用不含抖动项的基础阈值,
  // 否则抖动越大越多样本算"干净", 阈值会自己把自己撑大.
  res.jitter_eligible = !active || rtt_ns <= base_threshold_for_base_ns(
                                                 base, rate_bps, frame_bytes);
  if (had_rtt && res.jitter_eligible && last_jitter_eligible_) {
    const std::int64_t diff =
        rtt_ns > prev_rtt ? rtt_ns - prev_rtt : prev_rtt - rtt_ns;
    if (!have_jitter_) {
      rtt_jitter_ns_ = diff;
      have_jitter_ = true;
    } else {
      rtt_jitter_ns_ = (7 * rtt_jitter_ns_ + diff) / 8;
    }
  }
  last_jitter_eligible_ = res.jitter_eligible;
  // 短期均值相对长期中位数的持续偏移: 超过 shift_hold 视为路径基线漂移,
  // 清掉长期窗口重基线; 短暂抬升不重基线, 仍按拥塞处理.
  bool rebased = false;
  if (long_ready_ && rtt_window_count_ > 0) {
    double sum = 0.0;
    for (std::size_t i = 0; i < rtt_window_count_; ++i) {
      sum += static_cast<double>(rtt_window_[i]);
    }
    const double short_mean = sum / static_cast<double>(rtt_window_count_);
    const double delta = short_mean - static_cast<double>(long_median_ns_);
    const double abs_delta = delta < 0.0 ? -delta : delta;
    const double shift_thr =
        std::max(static_cast<double>(cfg_.shift_min_delta_ns),
                 cfg_.shift_k * static_cast<double>(long_sigma_ns_));
    if (abs_delta > shift_thr) {
      if (shift_since_ns_ < 0) {
        shift_since_ns_ = now_ns;
      } else if (now_ns - shift_since_ns_ >= cfg_.shift_hold_ns) {
        rebase_long(now_ns, rtt_ns);
        rebased = true;
      }
    } else {
      shift_since_ns_ = -1;
    }
  } else {
    shift_since_ns_ = -1;
  }
  if (!rebased) {
    long_t_[long_next_] = now_ns;
    long_v_[long_next_] = rtt_ns;
    long_next_ = (long_next_ + 1) % kLongWindow;
    if (long_count_ < kLongWindow) {
      ++long_count_;
    }
    update_long_stats(now_ns);
  }
  update_mdev();
  return res;
}

void RttThresholdModel::update_long_stats(std::int64_t now_ns) {
  if (long_count_ == 0 || cfg_.long_min_samples == 0) {
    long_ready_ = false;
    long_median_ns_ = 0;
    long_sigma_ns_ = 0;
    return;
  }
  const std::int64_t cutoff =
      now_ns > cfg_.long_window_ns ? now_ns - cfg_.long_window_ns : 0;
  std::array<std::int64_t, kLongWindow> vals{};
  std::size_t n = 0;
  for (std::size_t i = 0; i < long_count_; ++i) {
    if (long_t_[i] >= cutoff) {
      vals[n++] = long_v_[i];
    }
  }
  if (n < cfg_.long_min_samples) {
    long_ready_ = false;
    long_median_ns_ = 0;
    long_sigma_ns_ = 0;
    return;
  }
  std::sort(vals.begin(), vals.begin() + static_cast<std::ptrdiff_t>(n));
  const std::int64_t median =
      (n % 2 == 1) ? vals[n / 2] : (vals[n / 2 - 1] + vals[n / 2]) / 2;
  for (std::size_t i = 0; i < n; ++i) {
    vals[i] = vals[i] > median ? vals[i] - median : median - vals[i];
  }
  std::sort(vals.begin(), vals.begin() + static_cast<std::ptrdiff_t>(n));
  const std::int64_t mad =
      (n % 2 == 1) ? vals[n / 2] : (vals[n / 2 - 1] + vals[n / 2]) / 2;
  std::int64_t sigma = static_cast<std::int64_t>(
      std::llround(1.4826 * static_cast<double>(mad)));
  if (sigma < cfg_.long_sigma_floor_ns) {
    sigma = cfg_.long_sigma_floor_ns;
  }
  long_median_ns_ = median;
  long_sigma_ns_ = sigma;
  long_ready_ = true;
}

void RttThresholdModel::rebase_long(std::int64_t now_ns, std::int64_t rtt_ns) {
  long_next_ = 0;
  long_count_ = 0;
  long_t_[0] = now_ns;
  long_v_[0] = rtt_ns;
  long_next_ = 1;
  long_count_ = 1;
  long_ready_ = false;
  long_median_ns_ = 0;
  long_sigma_ns_ = 0;
  shift_since_ns_ = -1;
}

}  // namespace ga::wire
