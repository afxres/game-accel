#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

// RTT 基线与越线阈值的纯状态模型: 只吃 RTT 样本和时间戳, 不碰速率控制.
// 窗口/基线/抖动/mdev 与阈值公式都收在这里, 便于单独做时间序列单测;
// RateProbe 只负责按阈值结果做 trim/backoff/pause/growth.
namespace ga::wire {

struct RttThresholdConfig {
  // RTT 超过 base + max(slack, jitter_k*jitter) 判为排队拥塞; 阈值由基础
  // 余量, 帧串行化时间 (按最大帧字节 / 估算速率折算并封顶) 与路径抖动余量
  // 组成. 不按 base 比例放大: 高基础延迟链路上固定比例会把允许排队量
  // 放大到几十上百毫秒, 把真实排队盖掉.
  std::int64_t rtt_slack_ns = 6'000'000;
  double jitter_k = 4.0;
  double jitter_cap_ratio = 3.0;
  std::int64_t frame_ser_cap_ns = 12'000'000;
  // 长期记忆: 60s 窗口内的稳健中位数/MAD 决定额外余量. 长期方差大时
  // 放宽阈值, 弱化最近几秒的摆动; 持续偏移超过 hold 后重基线, 避免把
  // 路径延迟整体抬升误判成拥塞; 低样本不把 base 拉崩.
  std::int64_t long_window_ns = 60'000'000'000;
  std::size_t long_min_samples = 20;
  std::int64_t long_sigma_floor_ns = 1'000'000;
  double long_sigma_k = 3.0;
  double long_sigma_cap_ratio = 3.0;
  double outlier_k = 3.0;
  double shift_k = 4.0;
  std::int64_t shift_min_delta_ns = 15'000'000;
  std::int64_t shift_hold_ns = 5'000'000'000;
};

struct RttThresholdSampleResult {
  std::int64_t base_ns = 0;
  std::int64_t threshold_ns = 0;
  bool high = false;
  bool jitter_eligible = false;
};

class RttThresholdModel {
 public:
  void configure(const RttThresholdConfig& cfg, std::int64_t now_ns);
  // 同一路径重连/换代时清掉样本窗口与基线, 但保留已经学到的路径抖动.
  void reset_transient(std::int64_t now_ns);

  // 样本必须是正数; 非正数调用方应先丢弃. 更新窗口/基线/阈值/jitter/mdev
  // 后返回本次样本的分类结果 (阈值与 jitter 都用样本进入前的历史抖动算).
  RttThresholdSampleResult add_sample(std::int64_t rtt_ns, std::int64_t now_ns,
                                      bool active, double rate_bps,
                                      std::size_t frame_bytes);

  bool have_rtt() const { return have_rtt_; }
  // 仅单测使用.
  bool have_jitter() const { return have_jitter_; }
  std::int64_t base_ns() const { return rtt_base_ns_; }
  std::int64_t last_rtt_ns() const { return rtt_last_ns_; }
  std::int64_t last_sample_ns() const { return last_rtt_sample_ns_; }
  std::int64_t jitter_ns() const { return rtt_jitter_ns_; }
  double jitter_ms() const {
    return have_jitter_ ? static_cast<double>(rtt_jitter_ns_) / 1e6 : 0.0;
  }
  double mdev_ms() const { return rtt_mdev_ms_; }
  bool long_ready() const { return long_ready_; }
  std::int64_t long_median_ns() const { return long_median_ns_; }
  std::int64_t long_sigma_ns() const { return long_sigma_ns_; }

  // 当前基线的越线阈值与不含抖动项的基础阈值; rate_bps 用于串行化项.
  std::int64_t threshold_ns(double rate_bps, std::size_t frame_bytes) const;
  // 仅单测使用.
  std::int64_t base_threshold_ns(double rate_bps,
                                 std::size_t frame_bytes) const;

 private:
  std::int64_t threshold_for_base_ns(std::int64_t base, double rate_bps,
                                     std::size_t frame_bytes) const;
  std::int64_t base_threshold_for_base_ns(std::int64_t base, double rate_bps,
                                          std::size_t frame_bytes) const;
  void update_mdev();
  void update_long_stats(std::int64_t now_ns);
  void rebase_long(std::int64_t now_ns, std::int64_t rtt_ns);

  RttThresholdConfig cfg_{};
  bool configured_ = false;
  bool have_rtt_ = false;
  std::int64_t rtt_base_ns_ = 0;
  std::int64_t rtt_last_ns_ = 0;
  // 相邻 RTT 样本差绝对值的 EWMA (alpha 1/8); 跨同路径重连保留.
  std::int64_t rtt_jitter_ns_ = 0;
  bool have_jitter_ = false;
  bool last_jitter_eligible_ = false;
  std::int64_t last_rtt_sample_ns_ = -1;
  static constexpr std::size_t kRttWindow = 16;
  std::array<std::int64_t, kRttWindow> rtt_window_{};
  std::size_t rtt_window_count_ = 0;
  std::size_t rtt_window_next_ = 0;
  double rtt_mdev_ms_ = -1.0;
  // 长期记忆环形缓冲; 60s × 10Hz = 600 样本, 1024 足够并留余量.
  static constexpr std::size_t kLongWindow = 1024;
  std::array<std::int64_t, kLongWindow> long_t_{};
  std::array<std::int64_t, kLongWindow> long_v_{};
  std::size_t long_next_ = 0;
  std::size_t long_count_ = 0;
  bool long_ready_ = false;
  std::int64_t long_median_ns_ = 0;
  std::int64_t long_sigma_ns_ = 0;
  std::int64_t shift_since_ns_ = -1;
};

}  // namespace ga::wire
