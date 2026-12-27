#include "wire/rtt_threshold.h"

#include <algorithm>
#include <cmath>

namespace ga::wire {

namespace {

std::size_t quantile_index(std::size_t n, double q) {
  if (n == 0 || !(q > 0.0)) {
    return 0;
  }
  if (q >= 1.0) {
    return n - 1;
  }
  const long idx = std::lround(q * static_cast<double>(n - 1));
  if (idx <= 0) {
    return 0;
  }
  const std::size_t u = static_cast<std::size_t>(idx);
  return u < n ? u : n - 1;
}

}  // namespace

std::int64_t RttThresholdModel::slack_and_serial_ns(
    double rate_bps, std::size_t frame_bytes) const {
  const double serial =
      static_cast<double>(frame_bytes) * 8.0 / std::max(1.0, rate_bps) * 1e9;
  const double cap =
      std::min(static_cast<double>(cfg_.frame_ser_cap_ns), serial);
  return cfg_.rtt_slack_ns + static_cast<std::int64_t>(cap);
}

std::int64_t RttThresholdModel::threshold_ns(double rate_bps,
                                             std::size_t frame_bytes) const {
  if (!have_rtt_) {
    return 0;
  }
  return rtt_peak_ns_ + slack_and_serial_ns(rate_bps, frame_bytes);
}

std::int64_t RttThresholdModel::base_threshold_ns(
    double rate_bps, std::size_t frame_bytes) const {
  if (!have_rtt_) {
    return 0;
  }
  return rtt_base_ns_ + slack_and_serial_ns(rate_bps, frame_bytes);
}

void RttThresholdModel::configure(const RttThresholdConfig& cfg,
                                  std::int64_t now_ns) {
  (void)now_ns;
  cfg_ = cfg;
  configured_ = true;
  have_rtt_ = false;
  rtt_base_ns_ = 0;
  rtt_peak_ns_ = 0;
  rtt_last_ns_ = 0;
  rtt_jitter_ns_ = 0;
  have_jitter_ = false;
  last_jitter_eligible_ = false;
  last_rtt_sample_ns_ = -1;
  rtt_window_count_ = 0;
  rtt_window_next_ = 0;
  rtt_mdev_ms_ = -1.0;
  shift_count_ = 0;
  shift_next_ = 0;
  long_next_ = 0;
  long_count_ = 0;
  long_ready_ = false;
  long_base_ns_ = 0;
  long_peak_ns_ = 0;
  long_median_ns_ = 0;
  long_mean_ns_ = 0;
  long_sigma_ns_ = 0;
  shift_up_since_ns_ = -1;
  shift_down_since_ns_ = -1;
  reacquire_left_ = 0;
}

void RttThresholdModel::reset_transient(std::int64_t now_ns) {
  (void)now_ns;
  have_rtt_ = false;
  rtt_base_ns_ = 0;
  rtt_peak_ns_ = 0;
  rtt_last_ns_ = 0;
  rtt_window_count_ = 0;
  rtt_window_next_ = 0;
  last_jitter_eligible_ = false;
  last_rtt_sample_ns_ = -1;
  rtt_mdev_ms_ = -1.0;
  shift_count_ = 0;
  shift_next_ = 0;
  shift_up_since_ns_ = -1;
  shift_down_since_ns_ = -1;
  reacquire_left_ = 0;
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
  if (last_rtt_sample_ns_ >= 0 && cfg_.reacquire_gap_ns > 0 &&
      now_ns - last_rtt_sample_ns_ > cfg_.reacquire_gap_ns) {
    rtt_window_count_ = 0;
    rtt_window_next_ = 0;
    shift_count_ = 0;
    shift_next_ = 0;
    shift_up_since_ns_ = -1;
    shift_down_since_ns_ = -1;
    long_next_ = 0;
    long_count_ = 0;
    long_ready_ = false;
    long_base_ns_ = 0;
    long_peak_ns_ = 0;
    long_median_ns_ = 0;
    long_mean_ns_ = 0;
    long_sigma_ns_ = 0;
    last_jitter_eligible_ = false;
    have_rtt_ = false;
    const std::size_t need =
        std::max(cfg_.reacquire_samples, cfg_.long_min_samples);
    reacquire_left_ = need > 0 ? need : 1;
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
  shift_t_[shift_next_] = now_ns;
  shift_v_[shift_next_] = rtt_ns;
  shift_next_ = (shift_next_ + 1) % kShiftWindow;
  if (shift_count_ < kShiftWindow) {
    ++shift_count_;
  }
  // 先用历史长期包络判定当前样本, 分类后再把合格样本写进长期窗口, 避免
  // 当前尖刺把自己的阈值撑大.
  update_long_stats(now_ns);
  const bool reacquiring = reacquire_left_ > 0;
  const bool envelope_ready = long_ready_ && !reacquiring;
  const std::int64_t serial_slack = slack_and_serial_ns(rate_bps, frame_bytes);
  std::int64_t base = 0;
  std::int64_t peak = 0;
  if (envelope_ready) {
    base = long_base_ns_;
    peak = long_peak_ns_;
  } else {
    base = rtt_window_[0];
    for (std::size_t i = 1; i < rtt_window_count_; ++i) {
      if (rtt_window_[i] < base) {
        base = rtt_window_[i];
      }
    }
    peak = base;
  }
  const std::int64_t threshold = peak + serial_slack;
  rtt_base_ns_ = base;
  rtt_peak_ns_ = peak;
  have_rtt_ = true;
  res.base_ns = base;
  res.peak_ns = peak;
  res.threshold_ns = threshold;
  res.high = reacquiring ? false : rtt_ns > threshold;
  // 活跃期的高样本是排队证据, 不参与抖动估计; 空载样本 (路径自身抖动) 与
  // 活跃期的干净样本才更新. 且要求前后两个样本都合格, 避免从高样本跌回
  // 干净样本那一下的大差值被当成路径抖动. 干净线用基础阈值 (base + 固定
  // 余量 + 串行化), 抖动只作诊断, 不再进拥塞阈值.
  res.jitter_eligible =
      !reacquiring && (!active || rtt_ns <= base + serial_slack);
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
  // 路径漂移检测: 短窗均值相对长期均值持续偏移. 向下漂移跟随更快 (排队不会
  // 让路径变快); 向上漂移只在空闲样本上确认, 活跃期的持续抬升先按拥塞走
  // RateProbe 退让, 避免把本机排队学成新基线.
  bool rebased = false;
  if (envelope_ready && shift_count_ >= kShiftWindow) {
    double sum = 0.0;
    for (std::size_t i = 0; i < shift_count_; ++i) {
      sum += static_cast<double>(shift_v_[i]);
    }
    const double short_mean = sum / static_cast<double>(shift_count_);
    const double delta = short_mean - static_cast<double>(long_mean_ns_);
    const double shift_thr =
        std::max(static_cast<double>(cfg_.shift_min_delta_ns),
                 cfg_.shift_k * static_cast<double>(long_sigma_ns_) /
                     std::sqrt(static_cast<double>(kShiftWindow)));
    if (delta < -shift_thr) {
      shift_up_since_ns_ = -1;
      if (shift_down_since_ns_ < 0) {
        shift_down_since_ns_ = now_ns;
      } else if (now_ns - shift_down_since_ns_ >= cfg_.shift_down_hold_ns) {
        rebase_from_shift_window(now_ns);
        rebased = true;
      }
    } else if (delta > shift_thr) {
      shift_down_since_ns_ = -1;
      if (active) {
        shift_up_since_ns_ = -1;
      } else if (shift_up_since_ns_ < 0) {
        shift_up_since_ns_ = now_ns;
      } else if (now_ns - shift_up_since_ns_ >= cfg_.shift_hold_ns) {
        rebase_from_shift_window(now_ns);
        rebased = true;
      }
    } else {
      shift_up_since_ns_ = -1;
      shift_down_since_ns_ = -1;
    }
  }
  if (rebased) {
    res.base_ns = rtt_base_ns_;
    res.peak_ns = rtt_peak_ns_;
    res.threshold_ns = rtt_peak_ns_ + serial_slack;
    res.high = rtt_ns > res.threshold_ns;
  } else {
    // 启动/再捕获 bootstrap 阶段全收, 让长期包络先看到完整分布; 稳定后
    // 只收空载的非 high 样本, 活跃期即使暂时没越线的样本也不进包络,
    // 否则持续排队会把 P95 一点点抬上去, 阈值被自己撑大后失去退让.
    const bool eligible = !envelope_ready || (!active && !res.high);
    if (eligible) {
      long_t_[long_next_] = now_ns;
      long_v_[long_next_] = rtt_ns;
      long_next_ = (long_next_ + 1) % kLongWindow;
      if (long_count_ < kLongWindow) {
        ++long_count_;
      }
      update_long_stats(now_ns);
      if (long_ready_) {
        rtt_base_ns_ = long_base_ns_;
        rtt_peak_ns_ = long_peak_ns_;
      }
    }
  }
  if (reacquire_left_ > 0) {
    --reacquire_left_;
  }
  update_mdev();
  return res;
}

void RttThresholdModel::update_long_stats(std::int64_t now_ns) {
  if (long_count_ == 0 || cfg_.long_min_samples == 0) {
    long_ready_ = false;
    long_base_ns_ = 0;
    long_peak_ns_ = 0;
    long_median_ns_ = 0;
    long_mean_ns_ = 0;
    long_sigma_ns_ = 0;
    return;
  }
  const std::int64_t cutoff =
      now_ns > cfg_.long_window_ns ? now_ns - cfg_.long_window_ns : 0;
  std::array<std::int64_t, kLongWindow> vals{};
  std::size_t n = 0;
  double sum = 0.0;
  for (std::size_t i = 0; i < long_count_; ++i) {
    if (long_t_[i] >= cutoff) {
      vals[n++] = long_v_[i];
      sum += static_cast<double>(long_v_[i]);
    }
  }
  if (n < cfg_.long_min_samples) {
    long_ready_ = false;
    long_base_ns_ = 0;
    long_peak_ns_ = 0;
    long_median_ns_ = 0;
    long_mean_ns_ = 0;
    long_sigma_ns_ = 0;
    return;
  }
  std::sort(vals.begin(), vals.begin() + static_cast<std::ptrdiff_t>(n));
  const std::int64_t median =
      (n % 2 == 1) ? vals[n / 2] : (vals[n / 2 - 1] + vals[n / 2]) / 2;
  const std::int64_t base = vals[quantile_index(n, cfg_.base_quantile)];
  const std::int64_t peak = vals[quantile_index(n, cfg_.peak_quantile)];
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
  long_base_ns_ = base;
  long_peak_ns_ = peak;
  long_median_ns_ = median;
  long_mean_ns_ =
      static_cast<std::int64_t>(std::llround(sum / static_cast<double>(n)));
  long_sigma_ns_ = sigma;
  long_ready_ = true;
}

void RttThresholdModel::rebase_from_shift_window(std::int64_t now_ns) {
  long_next_ = 0;
  long_count_ = 0;
  long_ready_ = false;
  long_base_ns_ = 0;
  long_peak_ns_ = 0;
  long_median_ns_ = 0;
  long_mean_ns_ = 0;
  long_sigma_ns_ = 0;
  for (std::size_t k = 0; k < shift_count_; ++k) {
    const std::size_t idx =
        (shift_next_ + kShiftWindow - shift_count_ + k) % kShiftWindow;
    long_t_[long_next_] = shift_t_[idx];
    long_v_[long_next_] = shift_v_[idx];
    long_next_ = (long_next_ + 1) % kLongWindow;
    ++long_count_;
  }
  shift_up_since_ns_ = -1;
  shift_down_since_ns_ = -1;
  update_long_stats(now_ns);
  if (long_ready_) {
    rtt_base_ns_ = long_base_ns_;
    rtt_peak_ns_ = long_peak_ns_;
  }
}

}  // namespace ga::wire
