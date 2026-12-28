#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <unordered_map>
#include <vector>

#include "fec/shard.h"
#include "wire/flow_density.h"
#include "wire/link_budget.h"
#include "wire/send_pacer.h"

namespace ga::wire {

// 直通模式 (没有块层/FEC) 的中继 UDP 发送整形.
//
// 直通只省掉块编码与线缆格式, 不应该省掉"别把瓶颈队列灌满"这一层:
// 一条路径的 `probe R`/UDP cap 是共享预算, 直通 UDP 绕过去的话, 既会在
// `--tcp` 并存时超卖带宽, 也会让面板上的 `probe R` 变成没人消费的假数.
//
// 这里把封好的记录层数据帧直接交给 SendPacer, 不改线上格式 (仍然是一个
// 应用包 = 一个记录帧 = 一个 datagram). 稀疏/密集分类复用 LayeredSender
// 的 FlowDensity: adaptive 模式下稀疏游戏流走 critical 直发, 密集流进
// stream 令牌桶受当前 UDP 份额限制 (单边 0.70R, 与活跃 TCP 平分时 0.45R);
// stream/critical 显式策略直接照办.
class RecordPacer {
 public:
  void configure(const PaceConfig& cfg, std::int64_t now_ns,
                 std::shared_ptr<LinkBudget> budget, std::uint8_t policy_cls);
  bool enabled() const { return pacer_.enabled(); }

  // 提交一帧已封好的记录层数据帧. flow_hint 用于自适应分类.
  void submit(std::vector<std::uint8_t>&& frame, std::uint32_t flow_hint,
              std::int64_t now_ns);

  void poll(std::int64_t now_ns, std::vector<std::vector<std::uint8_t>>* out) {
    pacer_.poll(now_ns, out);
  }
  void flush(std::vector<std::vector<std::uint8_t>>* out) { pacer_.flush(out); }
  std::int64_t next_deadline_ns(std::int64_t now_ns) const {
    return pacer_.next_deadline_ns(now_ns);
  }
  void on_rtt_sample(std::int64_t rtt_ns, std::int64_t now_ns) {
    pacer_.on_rtt_sample(rtt_ns, now_ns);
  }
  const PaceStats& stats() const { return pacer_.stats(); }
  bool idle() const { return pacer_.idle(); }
  // 仅单测使用.
  std::size_t flows() const { return flows_.size(); }
  static constexpr std::size_t kMaxFlows = 128;

 private:
  bool is_dense(std::uint32_t flow_hint, std::int64_t now_ns);

  SendPacer pacer_;
  std::uint8_t policy_cls_ = fec::kAdaptiveMode;
  std::int64_t dense_delay_ns_ = 4'000'000;
  std::unordered_map<std::uint32_t, FlowDensity> flows_;
  ByteRateMeter critical_meter_;
};

}  // namespace ga::wire
