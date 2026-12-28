#include "wire/send_pacer.h"

#include <algorithm>
#include <cmath>
#include <limits>
#include <unordered_map>
#include <utility>

namespace ga::wire {

namespace {
constexpr double kTokenEps = 1e-6;
constexpr std::int64_t kDropPressureHoldNs = 1'000'000'000;
}  // namespace

void SendPacer::configure(const PaceConfig& cfg, std::int64_t now_ns,
                          std::shared_ptr<LinkBudget> budget) {
  cfg_ = cfg;
  enabled_ = true;
  budget_ = std::move(budget);
  if (budget_ == nullptr) {
    probe_.configure(cfg_, now_ns);
  }
  stream_tokens_ = 0.0;
  last_refill_ns_ = now_ns;
  have_refill_ = true;
  last_stream_send_ns_ = std::numeric_limits<std::int64_t>::min();
  last_stream_drop_ns_ = std::numeric_limits<std::int64_t>::min();
  stats_ = PaceStats{};
  sync_stats(now_ns);
}

double SendPacer::rate_bps() const {
  return budget_ != nullptr ? budget_->rate_bps() : probe_.rate_bps();
}

double SendPacer::stream_rate_bps() const {
  if (budget_ != nullptr) {
    return budget_->udp_stream_bps();
  }
  return probe_.rate_bps() * cfg_.stream_share;
}

std::int64_t SendPacer::paused_until_ns() const {
  return budget_ != nullptr ? budget_->paused_until_ns()
                            : probe_.paused_until_ns();
}

double SendPacer::burst_bytes() const {
  const double by_rate = rate_bps() / 8.0 * cfg_.burst_ms / 1000.0;
  const double floor = static_cast<double>(cfg_.min_burst_bytes);
  return std::max(floor, by_rate);
}

std::size_t SendPacer::queue_cap_bytes() const {
  const double secs = static_cast<double>(cfg_.max_queue_ns) / 1e9;
  const double bytes = std::max(static_cast<double>(cfg_.min_queue_bytes),
                                stream_rate_bps() / 8.0 * secs);
  return static_cast<std::size_t>(
      std::min(bytes, static_cast<double>(cfg_.max_queue_bytes)));
}

std::size_t SendPacer::service_cap_bytes(std::int64_t now_ns) const {
  if (cfg_.block_service_ns <= 0) {
    return cfg_.max_queue_bytes;
  }
  const std::int64_t pause = std::max(now_ns, paused_until_ns()) - now_ns;
  const std::int64_t remaining = cfg_.block_service_ns - pause;
  const double bytes =
      stream_rate_bps() / 8.0 *
      (static_cast<double>(std::max<std::int64_t>(0, remaining)) / 1e9);
  return static_cast<std::size_t>(
      std::min(bytes, static_cast<double>(cfg_.max_queue_bytes)));
}

void SendPacer::refill(std::int64_t now_ns) {
  if (!have_refill_) {
    last_refill_ns_ = now_ns;
    have_refill_ = true;
    return;
  }
  if (now_ns <= last_refill_ns_) {
    return;
  }
  const double dt = static_cast<double>(now_ns - last_refill_ns_) / 1e9;
  const double cap = burst_bytes();
  const double stream_rate = stream_rate_bps();
  stream_tokens_ = std::min(cap, stream_tokens_ + dt * stream_rate / 8.0);
  last_refill_ns_ = now_ns;
}

void SendPacer::trim_crit() {
  while (crit_bytes_ > cfg_.max_crit_queue_bytes && !crit_.empty()) {
    const std::size_t n = crit_.front().bytes.size();
    crit_bytes_ -= n;
    queued_bytes_ -= n;
    crit_.pop_front();
    stats_.dropped_critical += 1;
  }
}

void SendPacer::sync_stats(std::int64_t now_ns) {
  const RateProbeStats rp =
      budget_ != nullptr ? budget_->probe_stats() : probe_.stats();
  stats_.rate_bps = rate_bps();
  stats_.delivered_bps = rp.delivered_bps;
  stats_.queued_bytes = queued_bytes_;
  if (queued_bytes_ > stats_.queued_peak_bytes) {
    stats_.queued_peak_bytes = queued_bytes_;
  }
  stats_.backed_off = rp.backed_off;
  stats_.have_rtt = rp.have_rtt;
  if (rp.have_rtt) {
    stats_.rtt_base_ms = rp.rtt_base_ms;
    stats_.rtt_last_ms = rp.rtt_last_ms;
  }
  (void)now_ns;
}

void SendPacer::enqueue(OutFrame&& frame, std::int64_t now_ns) {
  if (!enabled_ || frame.bytes.empty()) {
    return;
  }
  const std::size_t n = frame.bytes.size();
  frame.queued_ns = now_ns;
  if (frame.cls == SendClass::kCritical) {
    queued_bytes_ += n;
    crit_bytes_ += n;
    crit_.push_back(std::move(frame));
    trim_crit();
  } else {
    if (budget_ != nullptr) {
      budget_->note_frame_bytes(n);
      budget_->note_stream_demand(n);
      budget_->set_udp_stream_active(true);
    } else {
      probe_.note_frame_bytes(n);
    }
    // stream 单帧: 放得下才收, 不从队头挤. 整块由 enqueue_stream_batch 负责.
    if (queued_bytes_ + n >
        std::min(queue_cap_bytes(), service_cap_bytes(now_ns))) {
      stats_.dropped_stream += 1;
      last_stream_drop_ns_ = now_ns;
    } else {
      queued_bytes_ += n;
      stream_.push_back(std::move(frame));
    }
  }
  sync_stats(now_ns);
}

void SendPacer::enqueue_stream_batch(std::vector<OutFrame>&& frames,
                                     std::int64_t now_ns) {
  if (!enabled_ || frames.empty()) {
    return;
  }
  struct Block {
    std::size_t bytes = 0;
    bool admitted = false;
  };
  std::unordered_map<std::uint32_t, std::size_t> index;
  std::vector<Block> blocks;
  for (const OutFrame& f : frames) {
    if (f.bytes.empty()) {
      continue;
    }
    const auto [it, inserted] = index.try_emplace(f.block_id, blocks.size());
    if (inserted) {
      blocks.emplace_back();
    }
    blocks[it->second].bytes += f.bytes.size();
    if (budget_ != nullptr) {
      budget_->note_frame_bytes(f.bytes.size());
      budget_->note_stream_demand(f.bytes.size());
    } else {
      probe_.note_frame_bytes(f.bytes.size());
    }
  }
  if (budget_ != nullptr) {
    budget_->set_udp_stream_active(true);
  }
  const std::size_t cap = queue_cap_bytes();
  const std::size_t service_cap = service_cap_bytes(now_ns);
  for (Block& block : blocks) {
    // 空队列允许一个合法大块超过常规队列水位, 但仍受发送时限和硬上限约束.
    const auto limit = std::min(
        queued_bytes_ == 0 ? std::max(cap, block.bytes) : cap, service_cap);
    if (block.bytes > 0 && queued_bytes_ + block.bytes <= limit) {
      block.admitted = true;
      queued_bytes_ += block.bytes;
    }
  }
  // 一个 poll 可能同时放行多个交织块. 逐批准入完整的块, 保持片的交织顺序.
  for (OutFrame& f : frames) {
    if (f.bytes.empty()) {
      continue;
    }
    if (blocks[index.at(f.block_id)].admitted) {
      f.cls = SendClass::kStream;
      f.queued_ns = now_ns;
      stream_.push_back(std::move(f));
    } else {
      ++stats_.dropped_stream;
      last_stream_drop_ns_ = now_ns;
    }
  }
  sync_stats(now_ns);
}

void SendPacer::poll(std::int64_t now_ns,
                     std::vector<std::vector<std::uint8_t>>* out) {
  poll_impl(now_ns, out, nullptr);
}

void SendPacer::poll_tagged(std::int64_t now_ns, std::vector<OutFrame>* out) {
  poll_impl(now_ns, nullptr, out);
}

namespace {

void emit_frame(OutFrame&& frame, std::vector<std::vector<std::uint8_t>>* out,
                std::vector<OutFrame>* tagged) {
  if (tagged != nullptr) {
    tagged->push_back(std::move(frame));
  } else {
    out->push_back(std::move(frame.bytes));
  }
}

}  // namespace

void SendPacer::poll_impl(std::int64_t now_ns,
                          std::vector<std::vector<std::uint8_t>>* out,
                          std::vector<OutFrame>* tagged) {
  if (!enabled_ || (out == nullptr && tagged == nullptr)) {
    return;
  }
  while (cfg_.block_service_ns > 0 && !stream_.empty() &&
         now_ns - stream_.front().queued_ns >= cfg_.block_service_ns) {
    queued_bytes_ -= stream_.front().bytes.size();
    stream_.pop_front();
    ++stats_.dropped_stream;
    last_stream_drop_ns_ = now_ns;
  }
  if (budget_ != nullptr) {
    // 有积压或最近 400ms 真的发过 stream = UDP stream 活跃, 参与预算平分;
    // 空闲或只有 critical 帧时不占 TCP 的份额.
    const bool stream_active =
        !stream_.empty() ||
        (last_stream_send_ns_ != std::numeric_limits<std::int64_t>::min() &&
         now_ns - last_stream_send_ns_ <= cfg_.rtt_stale_ns);
    budget_->set_udp_stream_active(stream_active);
  }
  refill(now_ns);
  for (;;) {
    if (!crit_.empty()) {
      // critical 不排令牌桶: 估算速率是为 stream 设的, 不能让关键包等它.
      const std::size_t need = crit_.front().bytes.size();
      queued_bytes_ -= need;
      crit_bytes_ -= need;
      emit_frame(std::move(crit_.front()), out, tagged);
      crit_.pop_front();
      stats_.sent_bytes += need;
      stats_.sent_frames += 1;
      if (budget_ != nullptr) {
        budget_->note_wire_bytes(LinkTrafficClass::kCritical, need);
      }
      continue;
    }
    if (!stream_.empty() && now_ns >= paused_until_ns()) {
      const std::size_t need = stream_.front().bytes.size();
      if (stream_tokens_ + kTokenEps < static_cast<double>(need)) {
        break;
      }
      stream_tokens_ =
          std::max(0.0, stream_tokens_ - static_cast<double>(need));
      queued_bytes_ -= need;
      emit_frame(std::move(stream_.front()), out, tagged);
      stream_.pop_front();
      last_stream_send_ns_ = now_ns;
      stats_.sent_bytes += need;
      stats_.sent_frames += 1;
      if (budget_ != nullptr) {
        budget_->note_udp_stream_tx(need, now_ns);
      }
      continue;
    }
    break;
  }
  if (budget_ != nullptr && !stream_.empty()) {
    // stream 队列仍被令牌/暂停卡住 = 这条路径确实有积压, 允许探测抬速.
    budget_->note_backlog(now_ns);
  }
  sync_stats(now_ns);
}

void SendPacer::flush(std::vector<std::vector<std::uint8_t>>* out) {
  flush_impl(out, nullptr);
}

void SendPacer::flush_tagged(std::vector<OutFrame>* out) {
  flush_impl(nullptr, out);
}

void SendPacer::flush_impl(std::vector<std::vector<std::uint8_t>>* out,
                           std::vector<OutFrame>* tagged) {
  if (out != nullptr || tagged != nullptr) {
    for (OutFrame& f : crit_) {
      stats_.sent_bytes += f.bytes.size();
      stats_.sent_frames += 1;
      if (budget_ != nullptr) {
        budget_->note_wire_bytes(LinkTrafficClass::kCritical, f.bytes.size());
      }
      emit_frame(std::move(f), out, tagged);
    }
    for (OutFrame& f : stream_) {
      stats_.sent_bytes += f.bytes.size();
      stats_.sent_frames += 1;
      if (budget_ != nullptr) {
        budget_->note_wire_bytes(LinkTrafficClass::kStream, f.bytes.size());
      }
      emit_frame(std::move(f), out, tagged);
    }
  }
  crit_.clear();
  stream_.clear();
  queued_bytes_ = 0;
  crit_bytes_ = 0;
  stream_tokens_ = 0.0;
  stats_.queued_bytes = 0;
  if (budget_ != nullptr) {
    budget_->set_udp_stream_active(false);
  }
}

std::uint32_t SendPacer::sent_through(std::uint32_t upper) const {
  for (const auto* queue : {&crit_, &stream_}) {
    for (const OutFrame& f : *queue) {
      if (f.data_shards != 0) {
        upper = std::min(upper, f.block_id);
      }
    }
  }
  return upper;
}

std::uint32_t SendPacer::sent_through_for_class(std::uint32_t upper,
                                                std::uint8_t fec_class) const {
  for (const auto* queue : {&crit_, &stream_}) {
    for (const OutFrame& f : *queue) {
      if (f.data_shards != 0 && f.fec_class == fec_class) {
        upper = std::min(upper, f.block_id);
      }
    }
  }
  return upper;
}

bool SendPacer::stream_pressure(std::int64_t now_ns) const {
  if (!enabled_) {
    return false;
  }
  if (paused(now_ns) || congested(now_ns) || stream_delayed(now_ns)) {
    return true;
  }
  if (last_stream_drop_ns_ != std::numeric_limits<std::int64_t>::min() &&
      now_ns >= last_stream_drop_ns_ &&
      now_ns - last_stream_drop_ns_ <= kDropPressureHoldNs) {
    return true;
  }
  if (queued_bytes_ == 0) {
    return false;
  }
  const std::size_t cap = queue_cap_bytes();
  if (cap > 0 && queued_bytes_ * 4 >= cap * 3) {
    return true;
  }
  const std::size_t service = service_cap_bytes(now_ns);
  return service > 0 && queued_bytes_ * 4 >= service * 3;
}

std::uint8_t SendPacer::interleave_depth_cap(std::uint8_t desired,
                                             std::size_t block_bytes,
                                             std::int64_t now_ns) const {
  if (desired <= 1) {
    return 1;
  }
  if (!enabled_ || block_bytes == 0) {
    return desired;
  }
  const std::size_t cap = queue_cap_bytes();
  const std::size_t service = service_cap_bytes(now_ns);
  std::size_t queued = queued_bytes_;
  std::uint8_t admitted = 0;
  for (std::uint8_t d = 1; d <= desired; ++d) {
    const std::size_t limit =
        std::min(queued == 0 ? std::max(cap, block_bytes) : cap, service);
    if (queued + block_bytes > limit) {
      break;
    }
    queued += block_bytes;
    admitted = d;
  }
  return admitted > 0 ? admitted : 1;
}

std::int64_t SendPacer::next_deadline_ns(std::int64_t now_ns) const {
  if (!enabled_ || idle() || rate_bps() <= 0.0) {
    return std::numeric_limits<std::int64_t>::max();
  }
  double dt_s = 0.0;
  if (have_refill_ && now_ns > last_refill_ns_) {
    dt_s = static_cast<double>(now_ns - last_refill_ns_) / 1e9;
  }
  const double cap = burst_bytes();
  if (!crit_.empty()) {
    return now_ns;
  }
  // critical 队列为空, stream 才有资格排.
  const auto expiry = cfg_.block_service_ns > 0
                          ? stream_.front().queued_ns + cfg_.block_service_ns
                          : std::numeric_limits<std::int64_t>::max();
  if (paused(now_ns)) {
    return std::min(expiry, paused_until_ns());
  }
  const double stream_rate = stream_rate_bps();
  if (stream_rate <= 0.0) {
    return expiry;
  }
  const double avail = std::min(cap, stream_tokens_ + dt_s * stream_rate / 8.0);
  const double need = static_cast<double>(stream_.front().bytes.size());
  if (avail + kTokenEps >= need) {
    return now_ns;
  }
  // 多算 1 字节, 避免浮点舍入导致提前醒来时令牌仍差一点点而空转.
  const double deficit = need - avail + 1.0;
  double dt_ns = deficit * 8.0 / stream_rate * 1e9;
  if (dt_ns < 1.0) {
    dt_ns = 1.0;
  }
  const double wake = static_cast<double>(now_ns) + std::ceil(dt_ns);
  if (wake >= static_cast<double>(std::numeric_limits<std::int64_t>::max())) {
    return expiry;
  }
  return std::min(expiry, static_cast<std::int64_t>(wake));
}

void SendPacer::on_feedback(bool have_delivered, double delivered_bps,
                            std::int64_t now_ns) {
  if (!enabled_) {
    return;
  }
  if (budget_ != nullptr) {
    // 速率抬升/退让由共享 LinkBudget 在主循环 tick 中统一驱动; 这里不重复
    // 喂样本, 只做面板同步.
    (void)have_delivered;
    (void)delivered_bps;
    sync_stats(now_ns);
    return;
  }
  const bool active = !stream_.empty();
  probe_.on_feedback(now_ns, active, active, have_delivered, delivered_bps,
                     stats_.sent_bytes,
                     stats_.dropped_stream + stats_.dropped_critical);
  sync_stats(now_ns);
}

void SendPacer::on_rtt_sample(std::int64_t rtt_ns, std::int64_t now_ns) {
  if (!enabled_ || rtt_ns <= 0) {
    return;
  }
  if (budget_ != nullptr) {
    // 共享预算的 RTT 样本由主循环统一喂; 这里转发会被 LinkBudget 按
    // (now, rtt) 去重, 因此多一条调用链不会重复计样本.
    budget_->on_rtt_sample(rtt_ns, now_ns);
    return;
  }
  // 整形器当前根本没在发 stream (空载, 或只有稀疏 critical 帧) 时, RTT 抬升
  // 是路径自身的抖动/基线漂移, 不是本整形器排出来的队列.
  const bool stream_active =
      !stream_.empty() ||
      (last_stream_send_ns_ != std::numeric_limits<std::int64_t>::min() &&
       now_ns - last_stream_send_ns_ <= cfg_.rtt_stale_ns);
  probe_.on_rtt_sample(rtt_ns, now_ns, stream_active);
  sync_stats(now_ns);
}

}  // namespace ga::wire
