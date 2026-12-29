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
// 预算分配: 探测到的总速率 R 只放行 90%, 留 10% 给 critical 和瓶颈队列.
// UDP stream 单独活跃时最多 0.70R (额外留出 critical/队列余量); 只有 TCP
// 活跃时 TCP 可用 0.90R; 两边都活跃时按 usable 总预算名义平分, 各 0.45R.
// 实际生效份额还会动态调整: stream 提供需求长期低于名义份额 25% 时把闲置
// 份额借给 TCP (UDP 保留探针余量, 两边上限之和不超过 usable); TCP 被 floss
// 折扣或显式硬上限压低时, 未用份额反向借给 UDP. 低需求看提供的线上字节,
// 暂停/拥塞导致的实际出线下降不算低需求.
// (0.70R 单边上限来自既有压测: 放到 0.90R 会吃掉 critical 的队头余量.)
// 闲置流不占份额: TCP 以"有未确认段或本地待读数据"为活跃 (与窗口均分同一
// 口径), UDP stream 以整形队列/最近真的发过 stream 为活跃; 空闲 UDP 流没有
// 帧, 自然不占预算. floss (出方向底层数据帧丢包样本) 只对 TCP 做温和折扣.
// 显式 TCP 速率硬上限也在这里截断, 日志/快照/面板共用同一个生效值.
namespace ga::wire {

// 实际出线字节按流量类别统一记账. 包含封装/FEC 副本/重传的实际发送字节,
// 不再用名义载荷估算份额占用.
enum class LinkTrafficClass : std::uint8_t {
  kCritical = 0,
  kStream = 1,
  kTcp = 2,
};

// 一条路径的共享预算快照, 只给日志/面板看, 不携带可变状态. 单独抽出来是
// 为了把 `[link]` 行的字段口径钉在一个地方, 也让阈值/剩余暂停时间这些私有
// 状态不必在调用方重复推导.
struct LinkBudgetStats {
  double rate_bps = 0.0;
  // 当前 UDP stream 上限: TCP 不活跃时 0.70R (单边上限), 与活跃 TCP
  // 平分时 0.45R.
  double udp_cap_bps = 0.0;
  double udp_recent_bps = 0.0;
  double stream_demand_bps = 0.0;
  double critical_recent_bps = 0.0;
  double tcp_recent_bps = 0.0;
  // 当前 TCP 生效预算: 共享分配 * floss 折扣, 地板不超过分到的份额,
  // 再受显式 tcp_rate_cap_bps 硬上限截断.
  double tcp_budget_bps = 0.0;
  // 最近一次出方向底层数据帧丢包样本 (<0 = 未知).
  double floss = -1.0;
  // 当前 floss 对 TCP 预算的折扣 (1.0 / 0.90 / 0.75 / 0.50).
  double floss_scale = 1.0;
  std::uint64_t backed_off = 0;
  bool have_rtt = false;
  // 长期窗口 (60s) 的 P5 低基线 (长期窗口未就绪时为短窗最小值); 原始最新样本
  // 只在 [CABLE] 的窗口平均 rtt 里展示, 这里不再重复.
  double rtt_base_ms = -1.0;
  // 相邻合格 RTT 样本差绝对值的 EWMA (ms); 只作诊断, 不进阈值; 未知时为 -1.
  double rtt_jitter_ms = -1.0;
  // 最近 16 个 RTT 样本的标准差 (ms), 至少 2 个样本才有值.
  double rtt_mdev_ms = -1.0;
  // 长期窗口 (60s) 的稳健 RTT 标准差 (ms), 样本不足时为 -1.
  double rtt_long_sigma_ms = -1.0;
  double rtt_threshold_ms = -1.0;
  std::int64_t paused_remaining_ns = 0;
  std::int64_t congested_remaining_ns = 0;
};

struct LinkBudgetConfig {
  RateProbeConfig probe{};
  // 总预算里允许发送类占用的比例; 余下的是 critical/队列余量.
  double usable_share = 0.90;
  // UDP stream 单边活跃时的上限 (沿用原 PaceConfig::stream_share); 与活跃
  // TCP 并存时改用下面的平分份额.
  double udp_stream_share = 0.70;
  // 活跃 UDP stream 与活跃 TCP 平分 usable 预算时各占的比例; 默认 0.5.
  // 夹在 (0, 0.5]: 超过 0.5 会让两边加起来超卖总预算.
  double active_split_share = 0.50;
  // TCP 折扣后的地板 (bps), 至多为折扣前的份额.
  double tcp_min_bps = 64'000.0;
  // 显式 TCP 发送速率硬上限 (bps). 0 = 不限制; 在共享分配, floss 折扣与
  // tcp_min_bps 地板之后应用, 所以低于地板的显式上限仍然生效.
  double tcp_rate_cap_bps = 0.0;
  // 抬速/反馈节拍, 与 PING/PONG 10Hz 对齐.
  std::int64_t tick_ns = 100'000'000;
  // 最近这么久内有积压, 才认为这条路径在参与探测 (RTT 尖刺才算拥塞).
  std::int64_t backlog_hold_ns = 300'000'000;
  // UDP 实际用量 EWMA 的时间常数.
  std::int64_t udp_rate_tau_ns = 200'000'000;
  // UDP 实际出线低于名义份额这个比例时, 视为需求偏低, 剩余借给 TCP.
  double low_demand_borrow_ratio = 0.25;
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

  // 最近一次出方向底层数据帧丢包估计 (<0 = 未知). 只影响 TCP 的温和折扣.
  void set_floss(double floss);
  double floss() const { return floss_; }
  double floss_scale() const;

  // 活跃状态: UDP stream 由 SendPacer 按整形队列/最近发送维护; TCP 由
  // TcpStreamManager 按是否有未确认段或待读数据维护 (与窗口均分同一口径).
  // 闲置的一侧不占份额, 另一侧可以用满 usable.
  void set_udp_stream_active(bool active) { udp_stream_active_ = active; }
  void set_tcp_active(bool active) { tcp_active_ = active; }
  bool udp_stream_active() const { return udp_stream_active_; }
  bool tcp_active() const { return tcp_active_; }

  // PONG RTT 样本. 同一时刻同一 RTT 的重复调用会被去重 (UDP/TCP 两边可能
  // 都转发同一个样本), 再转给 RateProbe 更新基线, 抖动与阈值.
  void on_rtt_sample(std::int64_t rtt_ns, std::int64_t now_ns);

  // 有发送积压 (UDP stream 队列非空, TCP 可读数据被令牌/窗口卡住).
  void note_backlog(std::int64_t now_ns);
  void note_udp_stream_tx(std::size_t bytes, std::int64_t now_ns);
  // 实际出线字节统一记账入口. 按 tick 周期折算 EWMA, 供面板与用量观测.
  void note_wire_bytes(LinkTrafficClass cls, std::size_t bytes);
  // stream 侧提供的线上字节需求 (入队即记, 含随后因队列/暂停被丢弃的帧).
  // 需求与容量分开: 暂停或拥塞导致实际出线低时不能被当成低需求让出份额.
  void note_stream_demand(std::size_t bytes);
  void note_frame_bytes(std::size_t bytes);

  // 主循环每轮调用; 内部按 tick_ns 节流. 处理 UDP 用量衰减与抬速.
  void tick(std::int64_t now_ns);

  bool paused(std::int64_t now_ns) const;
  std::int64_t paused_until_ns() const;
  bool congested(std::int64_t now_ns) const;

  double rate_bps() const;
  // 当前 UDP stream 速率上限: TCP 闲置时 udp_stream_share*R (0.70R), TCP
  // 活跃时与 TCP 平分 usable (各 0.45R), 再从 TCP 被丢包折扣/硬上限压低后
  // 的未用份额里借用; UDP 实际出线低需求时保留探针余量, 其余借给 TCP.
  double udp_stream_bps() const;
  double udp_recent_bps() const;
  double stream_demand_bps() const;
  double critical_recent_bps() const;
  double tcp_recent_bps() const;
  // 当前 TCP 生效预算: UDP stream 闲置时 0.90R, 活跃时按共享份额, 再从
  // 实际出线持续低需求的 UDP 名义份额借用; 再乘温和丢包折扣并应用地板,
  // 最后受 tcp_rate_cap_bps 截断. 这是令牌桶/窗口/日志/快照共用的唯一值,
  // 调用方不再自行套显式硬上限.
  double tcp_budget_bps() const;
  // 当前预算/探测状态快照 (now_ns 用来算暂停与拥塞保持的剩余时间).
  LinkBudgetStats stats(std::int64_t now_ns) const;

  const RateProbeStats& probe_stats() const { return probe_.stats(); }
  // 仅单测使用.
  std::int64_t next_deadline_ns() const;

 private:
  struct Allocation {
    double udp_bps = 0.0;
    double tcp_bps = 0.0;
  };
  void reset_state(std::int64_t now_ns);
  void reset_transient(std::int64_t now_ns);
  double discounted_tcp_bps(double raw_bps) const;
  Allocation allocation() const;

  LinkBudgetConfig cfg_{};
  RateProbe probe_;
  bool configured_ = false;
  std::string peer_key_;
  std::int64_t last_seen_ns_ = 0;
  std::int64_t last_tick_ns_ = 0;
  std::int64_t next_tick_ns_ = 0;
  std::int64_t last_backlog_ns_ = 0;
  double wire_pending_bytes_[3] = {0.0, 0.0, 0.0};
  double wire_recent_bps_[3] = {0.0, 0.0, 0.0};
  double stream_demand_pending_bytes_ = 0.0;
  double stream_demand_recent_bps_ = 0.0;
  bool stream_demand_known_ = false;
  bool udp_stream_active_ = false;
  bool tcp_active_ = false;
  double floss_ = -1.0;
  std::int64_t last_input_rtt_ns_ = -1;
  std::int64_t last_input_now_ns_ = -1;
};

}  // namespace ga::wire
