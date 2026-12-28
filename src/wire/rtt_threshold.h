#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

// RTT 基线与越线阈值的纯状态模型: 只吃 RTT 样本和时间戳, 不碰速率控制.
// 窗口/基线/高包络/抖动/mdev 与阈值公式都收在这里, 便于单独做时间序列单测;
// RateProbe 只负责按阈值结果做 trim/backoff/pause/growth.
namespace ga::wire {

struct RttThresholdConfig {
  // 排队拥塞阈值 = 长期高包络 (默认 60s 窗口 P95) + rtt_slack + 帧串行化时间
  // (按最大帧字节 / 估算速率折算并封顶). 长期低分位 (P5) 是面板的 rtt_base.
  // 不按 base 比例放大: 高基础延迟链路上固定比例会把允许排队量放大到几十
  // 上百毫秒, 把真实排队盖掉. 也不用短窗最小值和 MADσ: 路径自身有周期波动
  // 时短窗最小值随相位摆, 双峰分布的 MAD 也随相位占比漂.
  std::int64_t rtt_slack_ns = 6'000'000;
  std::int64_t frame_ser_cap_ns = 12'000'000;
  double base_quantile = 0.05;
  double peak_quantile = 0.95;
  // 长期包络窗口: 只收空载的非 high 样本 (启动 bootstrap/reacquire 阶段全收),
  // 避免本机排队或外部拥塞把阈值自己撑大.
  std::int64_t long_window_ns = 60'000'000'000;
  std::size_t long_min_samples = 20;
  std::int64_t long_sigma_floor_ns = 1'000'000;
  // 路径基线漂移: 短窗 (kShiftWindow 样本) 均值相对长期均值的持续偏移.
  // 向下漂移跟随更快 (排队不会让路径变快); 向上漂移只在空闲样本上确认,
  // 避免把本机持续排队学成新基线; 确认后从最近短窗重建长期包络.
  double shift_k = 4.0;
  std::int64_t shift_min_delta_ns = 10'000'000;
  std::int64_t shift_hold_ns = 5'000'000'000;
  std::int64_t shift_down_hold_ns = 1'500'000'000;
  // PONG 长空窗 (断流/线路切换) 恢复后先冻结判定并重建包络, 期间不按 RTT
  // 触发新的退让; 样本数与 long_min_samples 取大, 保证重建后长期包络就绪.
  std::int64_t reacquire_gap_ns = 2'000'000'000;
  std::size_t reacquire_samples = 20;
};

struct RttThresholdSampleResult {
  std::int64_t base_ns = 0;
  std::int64_t peak_ns = 0;
  std::int64_t threshold_ns = 0;
  bool high = false;
  bool jitter_eligible = false;
};

class RttThresholdModel {
 public:
  void configure(const RttThresholdConfig& cfg, std::int64_t now_ns);
  // 同一路径重连/换代时清掉样本窗口与基线, 但保留已经学到的路径抖动和长期
  // 包络.
  void reset_transient(std::int64_t now_ns);

  // 样本必须是正数; 非正数调用方应先丢弃. 更新窗口/基线/高包络/阈值/jitter/mdev
  // 后返回本次样本的分类结果 (阈值与 jitter 都用样本进入前的长期包络算).
  RttThresholdSampleResult add_sample(std::int64_t rtt_ns, std::int64_t now_ns,
                                      bool active, double rate_bps,
                                      std::size_t frame_bytes);

  bool have_rtt() const { return have_rtt_; }
  // 是否已有有效抖动样本; 至少两个连续合格 RTT 样本才会建立.
  bool have_jitter() const { return have_jitter_; }
  std::int64_t base_ns() const { return rtt_base_ns_; }
  std::int64_t peak_ns() const { return rtt_peak_ns_; }
  std::int64_t last_rtt_ns() const { return rtt_last_ns_; }
  std::int64_t last_sample_ns() const { return last_rtt_sample_ns_; }
  std::int64_t jitter_ns() const { return rtt_jitter_ns_; }
  // 相邻 RTT 样本差绝对值的 EWMA (ms); 未知返回 -1, 0.0 是合法零抖动.
  double jitter_ms() const {
    return have_jitter_ ? static_cast<double>(rtt_jitter_ns_) / 1e6 : -1.0;
  }
  double mdev_ms() const { return rtt_mdev_ms_; }
  bool long_ready() const { return long_ready_; }
  // PONG 长空窗恢复后的包络重建期: 冻结抬速与越线动作.
  bool reacquiring() const { return reacquire_left_ > 0; }
  std::int64_t long_median_ns() const { return long_median_ns_; }
  std::int64_t long_sigma_ns() const { return long_sigma_ns_; }

  // 当前高包络的越线阈值与不含高包络余量的基础阈值; rate_bps 用于串行化项.
  std::int64_t threshold_ns(double rate_bps, std::size_t frame_bytes) const;
  // 仅单测使用.
  std::int64_t base_threshold_ns(double rate_bps,
                                 std::size_t frame_bytes) const;

 private:
  static constexpr std::size_t kRttWindow = 16;
  static constexpr std::size_t kShiftWindow = 32;
  static constexpr std::size_t kLongWindow = 1024;

  std::int64_t slack_and_serial_ns(double rate_bps,
                                   std::size_t frame_bytes) const;
  void update_mdev();
  // 样本过期时返回 false, 保留最后一个可用的空载包络.
  bool update_long_stats(std::int64_t now_ns);
  void rebase_from_shift_window(std::int64_t now_ns);

  RttThresholdConfig cfg_{};
  bool configured_ = false;
  bool have_rtt_ = false;
  std::int64_t rtt_base_ns_ = 0;
  std::int64_t rtt_peak_ns_ = 0;
  std::int64_t rtt_last_ns_ = 0;
  // 相邻 RTT 样本差绝对值的 EWMA (alpha 1/8); 跨同路径重连保留; 只作诊断.
  std::int64_t rtt_jitter_ns_ = 0;
  bool have_jitter_ = false;
  bool last_jitter_eligible_ = false;
  std::int64_t last_rtt_sample_ns_ = -1;
  std::array<std::int64_t, kRttWindow> rtt_window_{};
  std::size_t rtt_window_count_ = 0;
  std::size_t rtt_window_next_ = 0;
  double rtt_mdev_ms_ = -1.0;
  // 路径漂移检测用的短窗, 同时保存时间戳用于重基线时直接重建长期窗口.
  std::array<std::int64_t, kShiftWindow> shift_t_{};
  std::array<std::int64_t, kShiftWindow> shift_v_{};
  std::size_t shift_count_ = 0;
  std::size_t shift_next_ = 0;
  // 长期包络环形缓冲; 60s x 10Hz = 600 样本, 1024 足够并留余量.
  std::array<std::int64_t, kLongWindow> long_t_{};
  std::array<std::int64_t, kLongWindow> long_v_{};
  std::size_t long_next_ = 0;
  std::size_t long_count_ = 0;
  bool long_ready_ = false;
  std::int64_t long_base_ns_ = 0;
  std::int64_t long_peak_ns_ = 0;
  std::int64_t long_median_ns_ = 0;
  std::int64_t long_mean_ns_ = 0;
  std::int64_t long_sigma_ns_ = 0;
  std::int64_t shift_up_since_ns_ = -1;
  std::int64_t shift_down_since_ns_ = -1;
  std::size_t reacquire_left_ = 0;
};

}  // namespace ga::wire
