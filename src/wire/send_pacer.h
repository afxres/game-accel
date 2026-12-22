#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <limits>
#include <memory>
#include <vector>

#include "wire/link_budget.h"
#include "wire/rate_probe.h"

// 发送侧整形器: 有界优先级队列 + stream 令牌桶 (critical 不排队, 立即发).
//
// 为什么放在这里而不是 carrier/: carrier 是冻结层, 只管报文的收发. 拥塞控制,
// 优先级与丢弃策略属于载荷层策略; 而且 fakeTCP 本身不重传也不减速, 不在上层
// 限速就只能靠丢包替我们限速.
//
// 关键包的低延迟不能只靠 poll() 里的先后顺序: 一旦字节交给内核, 下游瓶颈的
// FIFO 队列不认优先级, 排在它前面的 stream 字节会让 critical 既晚到又在队尾
// 被 tail drop. 所以这里做三件事:
//  1. 总速率永远留出余量: stream 只能花 rate * stream_share, 其余容量留给
//     critical 与瓶颈队列;
//  2. critical 与 stream 各用各的令牌桶: stream 有积压也花不掉 critical 的令牌,
//     关键包到达即可发;
//  3. stream 队列按"批"准入, 满了直接丢新批而不是从队头挤掉几片: FEC 块缺一片
//     就整块作废, 挤掉半块只是白占带宽.
// 代价是 stream 的吞吐与整体带宽利用率.
namespace ga::wire {

enum class SendClass : std::uint8_t {
  kCritical = 0,  // 稀疏流/控制数据: 先发, 尽量不丢
  kStream = 1,    // 密集流/批量流: 让路
};

struct OutFrame {
  std::vector<std::uint8_t> bytes;
  SendClass cls = SendClass::kStream;
};

struct PaceConfig : RateProbeConfig {
  // stream 最多花估算速率的这个比例; 余下的留给 critical 与瓶颈队列.
  double stream_share = 0.70;
  // stream 队列预算. 字节上限按"当前速率下最多排多久"折算, 夹在 min/max 之间.
  // 至少要能装下一个完整块 (k=6 片 x ~1.45KB ≈ 8.7KB), 否则整批准入永远失败.
  std::int64_t max_queue_ns = 80'000'000;
  std::size_t min_queue_bytes = 16 * 1024;
  std::size_t max_queue_bytes = 64 * 1024;
  // critical 队列预算: 只装关键包, 溢出时丢最旧的. 关键流本身很小, 这里只是
  // 防误标/失控的关键流把延迟堆到秒级.
  std::size_t max_crit_queue_bytes = 8 * 1024;
  // 令牌桶突发: 至少装得下一个最大片 (片长上限 1427 + 外层头 20).
  double burst_ms = 2.0;
  std::size_t min_burst_bytes = 1536;
};

struct PaceStats {
  double rate_bps = 0.0;
  double delivered_bps = 0.0;
  double rtt_base_ms = 0.0;
  double rtt_last_ms = 0.0;
  std::uint64_t queued_bytes = 0;
  std::uint64_t queued_peak_bytes = 0;
  std::uint64_t sent_bytes = 0;
  std::uint64_t sent_frames = 0;
  std::uint64_t dropped_stream = 0;
  std::uint64_t dropped_critical = 0;
  std::uint64_t backed_off = 0;
  bool have_rtt = false;
};

class SendPacer {
 public:
  // 打开整形. budget 非空时速率估计/暂停状态来自共享 LinkBudget (进程内一条
  // 路径一份), 自己的 probe_ 不参与; 为空时保持单测/嵌入用法的旧行为.
  void configure(const PaceConfig& cfg, std::int64_t now_ns,
                 std::shared_ptr<LinkBudget> budget = nullptr);
  bool enabled() const { return enabled_; }

  // 单帧入队. critical 帧总是收; 队列超预算时先丢最旧的 critical 帧 (它们
  // 已经过期). stream 帧走准入: 放不下就丢这一帧, 不挤占已入队的块.
  void enqueue(OutFrame&& frame, std::int64_t now_ns);

  // stream 块整批准入: 这一批 (通常是一个块的 k 片) 要么全收, 要么全丢.
  void enqueue_stream_batch(std::vector<OutFrame>&& frames,
                            std::int64_t now_ns);

  // 按优先级出队: critical 立即发 (不受估算速率限制, 避免空载退让后反而把
  // 关键包压住); stream 按令牌桶限速, 发不出去的留在队列里等 next_deadline_ns.
  void poll(std::int64_t now_ns, std::vector<std::vector<std::uint8_t>>* out);

  // 收尾时无视令牌桶把队列排空.
  void flush(std::vector<std::vector<std::uint8_t>>* out);

  std::int64_t next_deadline_ns(std::int64_t now_ns) const;
  bool idle() const { return crit_.empty() && stream_.empty(); }

  // 每个 feedback 周期调用一次. delivered_bps 是对端交付速率估计 (可缺省).
  // 只有队列里真的有积压且 RTT 干净时才抬速:
  // 空闲时把速率抬满会在下一次突发灌爆链路.
  void on_feedback(bool have_delivered, double delivered_bps,
                   std::int64_t now_ns);

  // 收到 PONG 时把 RTT 样本喂进来. 相对 base 的抬升就是排队延迟.
  void on_rtt_sample(std::int64_t rtt_ns, std::int64_t now_ns);

  bool congested(std::int64_t now_ns) const { return probe_.congested(now_ns); }

  const PaceStats& stats() const { return stats_; }
  std::uint64_t queue_bytes() const { return queued_bytes_; }

 private:
  void refill(std::int64_t now_ns);
  double burst_bytes() const;
  std::size_t queue_cap_bytes() const;
  void trim_crit();
  void sync_stats(std::int64_t now_ns);
  double rate_bps() const;
  double stream_rate_bps() const;
  bool paused(std::int64_t now_ns) const;
  std::int64_t paused_until_ns() const;

  PaceConfig cfg_{};
  bool enabled_ = false;
  std::shared_ptr<LinkBudget> budget_;
  std::deque<OutFrame> crit_;
  std::deque<OutFrame> stream_;
  std::size_t queued_bytes_ = 0;
  std::size_t crit_bytes_ = 0;
  double stream_tokens_ = 0.0;
  std::int64_t last_refill_ns_ = 0;
  bool have_refill_ = false;
  RateProbe probe_;
  // 最近一次真的发出了 stream 帧的时刻. RTT 抖动只有在 stream 确实在跑时才算
  // 本整形器造成的排队证据, 否则空载/纯关键流的路径抖动不该压低速率.
  std::int64_t last_stream_send_ns_ = std::numeric_limits<std::int64_t>::min();
  PaceStats stats_{};
};

}  // namespace ga::wire
