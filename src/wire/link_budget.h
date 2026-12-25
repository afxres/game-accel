#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

#include "wire/rate_probe.h"

// 一条路径共享的速率估计与带宽预算.
//
// 之前 UDP stream 的 SendPacer 与 TCP 代理各自持有一个 RateProbe: 两条路径
// 各爬各的 (都在 320 kbps 起步), 每次重连各自重置, 还会把对方造成的排队算成
// 自己的拥塞. 这条路径实际只有一个瓶颈, 估计也应当只有一份.
//
// 预算分配: 探测到的总速率 R 只放行 90%, 留 10% 给 critical 和瓶颈队列;
// UDP stream 仍最多吃 0.70R; TCP 使用 "0.90R - 最近 UDP 实际用量", 空闲时
// 可以用满 0.90R, 不把总带宽超卖. 丢包只做温和折扣, 不再把速率按档位直接
// 打到 128 kbps 地板.
namespace ga::wire {

// 一条路径的共享预算快照, 只给日志/面板看, 不携带可变状态. 单独抽出来是
// 为了把 `[link]` 行的字段口径钉在一个地方, 也让阈值/剩余暂停时间这些私有
// 状态不必在调用方重复推导.
struct LinkBudgetStats {
  double rate_bps = 0.0;
  double udp_cap_bps = 0.0;
  double udp_recent_bps = 0.0;
  double tcp_budget_bps = 0.0;
  double loss = -1.0;
  // 当前丢包对 TCP 预算的折扣 (1.0 / 0.90 / 0.75 / 0.50).
  double loss_scale = 1.0;
  std::uint64_t backed_off = 0;
  bool have_rtt = false;
  // 最近 16 个 PING/PONG 样本的最小值, 用作越线阈值的基线; 原始最新样本
  // 只在 CABLE 面板的 rtt 瞬时值里展示, 这里不再重复.
  double rtt_base_ms = 0.0;
  // 相邻 RTT 样本差绝对值的 EWMA (ms), 阈值用它给路径抖动留余量.
  double rtt_jitter_ms = 0.0;
  // 最近 16 个 RTT 样本的标准差 (ms), 至少 2 个样本才有值.
  double rtt_mdev_ms = -1.0;
  // 长期窗口 (60s) 的稳健 RTT 标准差 (ms), 样本不足时为 -1.
  double rtt_long_sigma_ms = -1.0;
  double rtt_threshold_ms = 0.0;
  std::int64_t paused_remaining_ns = 0;
  std::int64_t congested_remaining_ns = 0;
};

struct LinkBudgetConfig {
  RateProbeConfig probe{};
  // 总预算里允许发送类占用的比例; 余下的是 critical/队列余量.
  double usable_share = 0.90;
  // UDP stream 最多占用探测速率的比例 (沿用原 PaceConfig::stream_share).
  double udp_stream_share = 0.70;
  // TCP 预算的下限 (bps). 极小速率/极端丢包下仍保留一个可工作的底.
  double tcp_min_bps = 64'000.0;
  // 抬速/反馈节拍, 与 PING/PONG 10Hz 对齐.
  std::int64_t tick_ns = 100'000'000;
  // 最近这么久内有积压, 才认为这条路径在参与探测 (RTT 尖刺才算拥塞).
  std::int64_t backlog_hold_ns = 300'000'000;
  // UDP 实际用量 EWMA 的时间常数.
  std::int64_t udp_rate_tau_ns = 200'000'000;
  // 同一条路径空闲超过这么久再连上时, 不沿用旧容量估计.
  std::int64_t session_reset_ns = 600'000'000'000;
};

class LinkBudget {
 public:
  static LinkBudgetConfig default_config();

  // 首次配置. 只调用一次; 之后跨会话保留速率估计.
  void configure(const LinkBudgetConfig& cfg, std::int64_t now_ns);
  bool configured() const { return configured_; }
  const LinkBudgetConfig& config() const { return cfg_; }

  // 每次会话建立时调用. peer_key 变化或空闲过久则重置到初始速率; 同一路径
  // 的重连保留上次估计, 只清掉暂停/陈旧样本这些瞬时状态.
  void begin_session(const std::string& peer_key, std::int64_t now_ns);
  const std::string& peer_key() const { return peer_key_; }

  // 最近一次 UDP 丢包估计 (<0 = 未知). 只影响 TCP 的温和折扣.
  void set_loss(double loss);
  double loss() const { return loss_; }
  double loss_scale() const;

  // PONG RTT 样本. 同一时刻同一 RTT 的重复调用会被去重 (UDP/TCP 两边可能
  // 都转发同一个样本), 再转给 RateProbe 更新基线, 抖动与阈值.
  void on_rtt_sample(std::int64_t rtt_ns, std::int64_t now_ns);

  // 有发送积压 (UDP stream 队列非空, TCP 可读数据被令牌/窗口卡住).
  void note_backlog(std::int64_t now_ns);
  void note_udp_stream_tx(std::size_t bytes, std::int64_t now_ns);
  void note_frame_bytes(std::size_t bytes);

  // 主循环每轮调用; 内部按 tick_ns 节流. 处理 UDP 用量衰减与抬速.
  void tick(std::int64_t now_ns);

  bool paused(std::int64_t now_ns) const;
  std::int64_t paused_until_ns() const;
  bool congested(std::int64_t now_ns) const;

  double rate_bps() const;
  double udp_stream_bps() const;
  double udp_recent_bps() const;
  // TCP 当前可用预算: (0.90R - 最近 UDP stream 实际用量) * 温和丢包折扣,
  // 不低于 tcp_min_bps. 不包含调用方自己的显式硬上限.
  double tcp_budget_bps() const;
  // 当前预算/探测状态快照 (now_ns 用来算暂停与拥塞保持的剩余时间).
  LinkBudgetStats stats(std::int64_t now_ns) const;

  const RateProbeStats& probe_stats() const { return probe_.stats(); }
  std::int64_t next_deadline_ns() const;

 private:
  void reset_state(std::int64_t now_ns, bool keep_rate);

  LinkBudgetConfig cfg_{};
  RateProbe probe_;
  bool configured_ = false;
  std::string peer_key_;
  std::int64_t last_seen_ns_ = 0;
  std::int64_t last_tick_ns_ = 0;
  std::int64_t next_tick_ns_ = 0;
  std::int64_t last_backlog_ns_ = 0;
  double udp_tx_pending_bytes_ = 0.0;
  double udp_recent_bps_ = 0.0;
  double loss_ = -1.0;
  std::int64_t last_input_rtt_ns_ = -1;
  std::int64_t last_input_now_ns_ = -1;
};

}  // namespace ga::wire
