#pragma once

#include <cstddef>
#include <cstdint>
#include <limits>

#include "wire/rtt_threshold.h"

// 发送速率的共享探测/退让逻辑: 生产路径由 LinkBudget 持有一个实例, SendPacer
// (含直通中继的 RecordPacer) 与 TCP 流代理共用; 独立 SendPacer 回退用法各自持有
// 一个实例. 它只算速率与死线, 不碰队列, 令牌桶与线上协议.
//
// 形状是"积压 + RTT 干净才慢慢抬, RTT 越线先暂停/轻削, 连续或严重越线乘性
// 退让, 之后冷却一段时间才继续探". 丢包本身不是这里的核心信号: 丢包时队列
// 已经堆起来了, RTT 能更早看到. 调用方仍可用 allow_growth 冻结抬速.
namespace ga::wire {

struct RateProbeConfig {
  // 起始速率刻意保守: 先保证不把未知容量的链路瞬间灌满, 有积压且 RTT 干净
  // 时再由 feedback 抬上去.
  double initial_bps = 320'000.0;
  double min_bps = 128'000.0;
  // 0 = 不设硬上限; 调用方通常给一个安全顶避免长时间探测后溢出.
  double max_bps = 200'000'000.0;
  // 有积压时每份干净 RTT 样本最多抬速一次; 判拥塞时乘性退让.
  double growth = 1.10;
  double growth_add_bps = 40'000.0;
  double backoff = 0.5;
  // RTT 基线与越线阈值由 RttThresholdModel 维护; 抖动只作诊断, 不进阈值.
  RttThresholdConfig threshold{};
  // 拥塞保持与最短退让间隔: 防止单个窗口里重复乘性退让.
  std::int64_t congestion_hold_ns = 1'000'000'000;
  std::int64_t backoff_min_gap_ns = 100'000'000;
  // RTT 一旦高过阈值 (哪怕单个样本) 就暂停新发数据这么久, 让瓶颈队列排空.
  std::int64_t stream_pause_ns = 120'000'000;
  // 任意一次越线后至少这么久且无新的越线样本才允许再抬速.
  std::int64_t grow_cooldown_ns = 600'000'000;
  // 单次越线 (还没到连续/严重退让) 时顺手削一点, 让工作点回到瓶颈下.
  double high_trim = 0.9;
  // 交付比极低且连续多个 feedback 窗口时的补充拥塞判据 (用于 UDP stream).
  double loss_congest_ratio = 0.35;
  double min_probe_bps = 100'000.0;
  int loss_congest_feedback = 2;
  // RTT 样本新鲜度: 抬速要求最近这么久内有样本 (10Hz PING 下 4 发);
  // 独立 SendPacer 也用它判定 stream 最近是否活跃.
  std::int64_t rtt_stale_ns = 400'000'000;
  // 活跃但这么久没有任何 RTT 样本才按失联退让, 且同一段无样本期只退一次.
  // 高丢包链路上 PONG 回收率可能只有一半, 400ms 空窗很常见; 10Hz PING 下
  // 1.5s 允许连续丢 15 发, 真断流仍能在秒级发现. 短空窗只冻结抬速.
  std::int64_t rtt_lost_ns = 1'500'000'000;
};

struct RateProbeStats {
  double rate_bps = 0.0;
  double delivered_bps = 0.0;
  double rtt_base_ms = 0.0;
  double rtt_last_ms = 0.0;
  // 相邻合格 RTT 样本差绝对值的 EWMA (ms); 未知时为 -1, 0.0 是合法零抖动.
  double rtt_jitter_ms = -1.0;
  // 最近 16 个 RTT 样本的标准差 (ms), 至少 2 个样本才有值; 供 watch 显示.
  double rtt_mdev_ms = -1.0;
  // 长期窗口 (60s) 的稳健 RTT 标准差 (ms); 样本不足时为 -1.
  double rtt_long_sigma_ms = -1.0;
  std::uint64_t backed_off = 0;
  bool have_rtt = false;
};

class RateProbe {
 public:
  void configure(const RateProbeConfig& cfg, std::int64_t now_ns);
  bool configured() const { return configured_; }

  // 同一路径重连/换代时保留速率估计, 只清掉暂停/拥塞/陈旧 RTT 标记,
  // 避免新会话第一轮把旧的 rtt_stale 当成失联再退让一次.
  void reset_transient(std::int64_t now_ns);

  // 最大待发帧的字节数, 用于 RTT 阈值里的串行化项. 只增不减.
  void note_frame_bytes(std::size_t bytes);

  // active: 本层当前确实有流量在跑 (队列/在途数据). 空载时 RTT 抖动是路径
  // 自身的, 不算本层排队, 不削速也不暂停.
  void on_rtt_sample(std::int64_t rtt_ns, std::int64_t now_ns, bool active);

  // 每个 feedback 周期调用一次.
  // active: 有流量在跑 (参与 RTT 失联退让判定与抬速前提).
  // allow_growth: 允许本轮抬速 (例如丢包高时仍响应 RTT 退让, 但不抬速).
  // sent_bytes/dropped_bytes: 自上次 feedback 以来的累计计数 (用于交付比).
  void on_feedback(std::int64_t now_ns, bool active, bool allow_growth,
                   bool have_delivered, double delivered_bps,
                   std::uint64_t sent_bytes, std::uint64_t dropped_bytes);

  // 外部拥塞信号: 立即乘性退让 + 暂停窗口. 仅单测/嵌入用法直接注入, 生产
  // 路径由 RTT 与交付比触发, 不调用本函数.
  void note_congestion(std::int64_t now_ns);

  bool congested(std::int64_t now_ns) const {
    return configured_ && now_ns < congested_until_ns_;
  }
  bool paused(std::int64_t now_ns) const {
    return configured_ && now_ns < stream_paused_until_ns_;
  }
  std::int64_t paused_until_ns() const { return stream_paused_until_ns_; }
  double rate_bps() const { return rate_bps_; }
  const RateProbeStats& stats() const { return stats_; }
  // 当前 RTT 越线阈值 (ns); 还没有 RTT 样本时为 0. 面板只看不改状态.
  std::int64_t rtt_threshold_ns() const {
    return configured_ ? rtt_.threshold_ns(rate_bps_, frame_bytes_) : 0;
  }
  std::int64_t congested_until_ns() const { return congested_until_ns_; }

 private:
  void backoff(std::int64_t now_ns);
  double floor_bps() const;
  double ceil_bps() const;
  void sync_stats();

  RateProbeConfig cfg_{};
  bool configured_ = false;
  double rate_bps_ = 0.0;
  std::size_t frame_bytes_ = 0;
  RttThresholdModel rtt_{};
  bool rtt_lost_backoff_done_ = false;
  std::int64_t last_fb_ns_ = -1;
  std::int64_t last_growth_sample_ns_ = -1;
  std::uint64_t last_fb_sent_bytes_ = 0;
  std::uint64_t last_fb_dropped_ = 0;
  int loss_streak_ = 0;
  int high_streak_ = 0;
  double delivered_bps_ = 0.0;
  bool have_delivered_ = false;
  std::int64_t congested_until_ns_ = std::numeric_limits<std::int64_t>::min();
  std::int64_t last_backoff_ns_ = std::numeric_limits<std::int64_t>::min();
  std::int64_t stream_paused_until_ns_ =
      std::numeric_limits<std::int64_t>::min();
  std::int64_t last_high_rtt_ns_ = std::numeric_limits<std::int64_t>::min();
  RateProbeStats stats_{};
};

}  // namespace ga::wire
