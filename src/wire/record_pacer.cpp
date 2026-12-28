#include "wire/record_pacer.h"

#include <algorithm>
#include <utility>

#include "wire/block_link.h"

namespace ga::wire {

void RecordPacer::configure(const PaceConfig& cfg, std::int64_t now_ns,
                            std::shared_ptr<LinkBudget> budget,
                            std::uint8_t policy_cls) {
  policy_cls_ = policy_cls;
  dense_delay_ns_ = BlockConfig{}.block_delay_ns;
  flows_.clear();
  critical_meter_.clear();
  pacer_.configure(cfg, now_ns, std::move(budget));
}

bool RecordPacer::is_dense(std::uint32_t flow_hint, std::int64_t now_ns) {
  if (policy_cls_ == fec::kClassStream) {
    return true;
  }
  if (policy_cls_ == fec::kClassCritical) {
    return false;
  }
  // 未知流 (0) 没有节奏可判, 按关键包直发, 不把它误关进 stream 队列.
  if (flow_hint == 0) {
    return false;
  }
  auto it = flows_.find(flow_hint);
  if (it == flows_.end()) {
    if (flows_.size() >= kMaxFlows) {
      auto victim = flows_.begin();
      for (auto i = flows_.begin(); i != flows_.end(); ++i) {
        if (i->second.last_ns < victim->second.last_ns) {
          victim = i;
        }
      }
      flows_.erase(victim);
    }
    it = flows_.emplace(flow_hint, FlowDensity{}).first;
  }
  return it->second.observe(now_ns, dense_delay_ns_);
}

void RecordPacer::submit(std::vector<std::uint8_t>&& frame,
                         std::uint32_t flow_hint, std::int64_t now_ns) {
  if (!pacer_.enabled() || frame.empty()) {
    return;
  }
  bool dense = is_dense(flow_hint, now_ns);
  if (!dense) {
    critical_meter_.note(now_ns, frame.size());
    const double critical_budget =
        std::max(64'000.0, pacer_.estimated_rate_bps() * 0.10);
    if (critical_meter_.rate_bps(now_ns) > critical_budget) {
      dense = true;
    }
  }
  OutFrame out;
  out.cls = dense ? SendClass::kStream : SendClass::kCritical;
  out.bytes = std::move(frame);
  pacer_.enqueue(std::move(out), now_ns);
}

}  // namespace ga::wire
