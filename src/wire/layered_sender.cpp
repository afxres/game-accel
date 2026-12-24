#include <algorithm>
#include <cmath>
#include <cstring>
#include <utility>

#include "fec/block_codec.h"
#include "wire/block_link.h"
#include "wire/block_link_internal.h"

namespace ga::wire {

using detail::div_ceil;

// ---------------------------------------------------------------------------
// 分层: 关键小包走 k=1 副本, 连续流走块编码, 共用一条块号序列.

namespace {

// 类别由构造方决定, 不从传入的配置里取.
//
// 这不是洁癖: 一旦调用方漏填 cls, 两条流就会用同一个类别上线, 接收侧照样能
// 收, 照样能解, 只是两份统计从此混在一起 — 一个只在"看面板"时才暴露的错.
BlockConfig force_cls(BlockConfig c, std::uint8_t cls) {
  c.cls = cls;
  return c;
}

}  // namespace

LayeredSender::LayeredSender(crypto::Session* session,
                             const BlockConfig& stream_cfg)
    : LayeredSender(session, stream_cfg, make_critical_config(stream_cfg)) {}

LayeredSender::LayeredSender(crypto::Session* session,
                             const BlockConfig& stream_cfg,
                             const BlockConfig& critical_cfg)
    : stream_(session, force_cls(stream_cfg, fec::kClassStream), &ids_),
      critical_(session, force_cls(critical_cfg, fec::kClassCritical), &ids_) {
  adaptive_ = stream_cfg.cls == fec::kAdaptiveMode;
  // 控制环从配置的当前值起步. 运行期 (main) 传的是 m=0, 也就是"先按直通跑,
  // 观测到丢包再加副本"; 仿真/单测若传满档, 就从满档开始降.
  ctl_.configure(critical_.config().max_m, critical_cfg.target_ppm,
                 critical_.parity());
}

void LayeredSender::add(std::uint8_t cls, std::span<const std::uint8_t> plain,
                        std::int64_t now_ns, std::uint32_t flow_hint) {
  if (adaptive_ && cls == fec::kAdaptiveMode) {
    adaptive_add(flow_hint, plain, now_ns);
    return;
  }
  if (cls != fec::kClassCritical) {
    stream_.add(plain, now_ns, SendClass::kStream);
    return;
  }
  // 关键包装不进一个片时不能丢, 也不能硬塞进 k=1 — 那会让 BlockSender 走到
  // "s*k < need" 那条路上, 整份载荷被静默丢弃. 降级成块编码是这里唯一正确的
  // 动作, 同时把次数记下来: 降级本身说明调用方把大类流量误标成了关键.
  if (plain.size() + crypto::kTagLen > critical_.config().shard_max) {
    demoted_ += 1;
    stream_.add(plain, now_ns, SendClass::kStream);
    return;
  }
  critical_.add(plain, now_ns, SendClass::kCritical);
  sync_critical_ids();
}

namespace {

// RS(k,m) 在独立片擦除率 p 下整块不可恢复的概率 P(Bin(k+m,p) > m).
double binom_block_fail(std::uint8_t k, std::uint8_t m, double p) {
  if (p <= 0.0) {
    return 0.0;
  }
  if (p >= 1.0) {
    return 1.0;
  }
  const int n = static_cast<int>(k) + static_cast<int>(m);
  double fail = 0.0;
  double comb = 1.0;
  const double q = 1.0 - p;
  for (int i = 0; i <= n; ++i) {
    if (i > 0) {
      comb = comb * static_cast<double>(n - i + 1) / static_cast<double>(i);
    }
    if (i > static_cast<int>(m)) {
      fail += comb * std::pow(p, static_cast<double>(i)) *
              std::pow(q, static_cast<double>(n - i));
    }
  }
  return std::clamp(fail, 0.0, 1.0);
}

}  // namespace

double LayeredSender::adaptive_loss_est(std::int64_t now_ns) {
  constexpr std::int64_t kFreshNs = 10'000'000'000LL;
  const bool fresh_s = last_stream_sample_ns_ >= 0 &&
                       now_ns - last_stream_sample_ns_ <= kFreshNs;
  const bool fresh_c =
      last_crit_sample_ns_ >= 0 && now_ns - last_crit_sample_ns_ <= kFreshNs;
  double ps = 0.0;
  if (stream_.stats().blocks > 0) {
    ps = stream_.snapshot(now_ns).pre_fec_loss_slow;
  }
  const double pc = ctl_.loss_estimate();
  if (fresh_s && fresh_c) {
    if (last_stream_sample_ns_ > last_crit_sample_ns_) {
      return std::clamp(ps, 0.0, 1.0);
    }
    if (last_crit_sample_ns_ > last_stream_sample_ns_) {
      return std::clamp(pc, 0.0, 1.0);
    }
    return std::clamp(std::max(ps, pc), 0.0, 1.0);
  }
  if (fresh_s) {
    return std::clamp(ps, 0.0, 1.0);
  }
  if (fresh_c) {
    return std::clamp(pc, 0.0, 1.0);
  }
  return std::clamp(stream_.stats().blocks > 0 ? ps : pc, 0.0, 1.0);
}

std::uint8_t LayeredSender::adaptive_copies_for(double p,
                                                std::int64_t now_ns) const {
  // 排队拥塞时不再加副本: 这一刻的丢包是排队溢出, 加副本只会把同一条
  // 已经满的路径压得更满, 把"丢一点"变成"全部排队十几秒".
  if (congested(now_ns)) {
    return 0;
  }
  const double q = static_cast<double>(ctl_.target_ppm()) / 1e6;
  const std::uint8_t max_m =
      std::min<std::uint8_t>(critical_.config().max_m, kCriticalMaxParity);
  // 突发口径沿用关键控制环的判断: 阈值减半, 提前加档.
  const double scale = ctl_.bursty() ? 0.5 : 1.0;
  std::uint8_t m = 0;
  while (m < max_m &&
         p > std::pow(q, 1.0 / (static_cast<double>(m) + 1.0)) * scale) {
    ++m;
  }
  return m;
}

void LayeredSender::adaptive_flush_encoding(
    std::vector<std::vector<std::uint8_t>>& frames, double p,
    std::int64_t now_ns) {
  if (frames.empty()) {
    return;
  }
  const double q = static_cast<double>(ctl_.target_ppm()) / 1e6;
  const auto& ccfg = critical_.config();
  const auto& scfg = stream_.config();
  const std::size_t outer = crypto::kOuterHdrLen;
  const std::size_t tag = crypto::kTagLen;

  bool copies_ok = true;
  std::size_t total_bytes = 0;
  for (const auto& fr : frames) {
    total_bytes += fr.size();
    if (fr.size() + tag > ccfg.shard_max) {
      copies_ok = false;
    }
  }
  const std::uint8_t mc = adaptive_copies_for(p, now_ns);
  const double fail_c =
      copies_ok ? std::pow(p, static_cast<double>(mc) + 1.0) : 2.0;
  std::uint64_t cost_c = 0;
  if (copies_ok) {
    for (const auto& fr : frames) {
      std::size_t s = fr.size() + tag;
      if (s < ccfg.shard_min) {
        s = ccfg.shard_min;
      }
      if (s > ccfg.shard_max) {
        s = ccfg.shard_max;
      }
      cost_c += static_cast<std::uint64_t>(mc + 1) * (outer + s);
    }
  }

  const std::size_t need = total_bytes + tag;
  std::size_t kk = div_ceil(need, scfg.shard_min);
  if (kk < 1) {
    kk = 1;
  }
  if (kk > scfg.k) {
    kk = scfg.k;
  }
  const std::uint8_t k_s = static_cast<std::uint8_t>(kk);
  std::size_t s_s = div_ceil(need, kk);
  if (s_s < scfg.shard_min) {
    s_s = scfg.shard_min;
  }
  if (s_s > scfg.shard_max) {
    s_s = scfg.shard_max;
  }
  const bool stream_ok = s_s * kk >= need;
  std::uint8_t ms = 0;
  const int max_ms_room =
      static_cast<int>(fec::kMaxTotalShards) - static_cast<int>(kk);
  const std::uint8_t max_ms = static_cast<std::uint8_t>(
      std::max(0, std::min(static_cast<int>(scfg.max_m), max_ms_room)));
  bool stream_meets = false;
  while (true) {
    if (binom_block_fail(k_s, ms, p) <= q) {
      stream_meets = true;
      break;
    }
    if (ms >= max_ms) {
      break;
    }
    ++ms;
  }
  const double fail_s = stream_ok ? binom_block_fail(k_s, ms, p) : 2.0;
  const std::uint64_t cost_s =
      stream_ok ? static_cast<std::uint64_t>(k_s + ms) * (outer + s_s) : ~0ull;

  // 流块是在极短时间内连发的, 成簇丢包时 RS 的 k-of-n 往往整块一起丢;
  // 实测残损高于目标时及时退回副本, 不能继续相信独立擦除模型.
  const bool stream_failing =
      stream_obs_have_ && stream_obs_fail_ > std::max(q * 2.0, 0.003);
  const bool stream_blocked = stream_failing || ctl_.bursty();
  bool use_stream = false;
  if (!copies_ok) {
    use_stream = stream_ok;
  } else if (!stream_ok || stream_blocked) {
    use_stream = false;
  } else {
    const bool copies_meets = fail_c <= q;
    if (stream_meets && !copies_meets) {
      use_stream = true;
    } else if (!stream_meets && copies_meets) {
      use_stream = false;
    } else if (stream_meets && copies_meets) {
      // 字节差距 5% 以内偏向 k=1 副本: 对突发丢包更稳.
      use_stream = cost_s * 100u < cost_c * 95u;
    } else if (fail_s < fail_c) {
      use_stream = true;
    } else if (fail_s > fail_c) {
      use_stream = false;
    } else {
      use_stream = cost_s < cost_c;
    }
  }

  const bool cong = congested(now_ns);
  if (cong && stream_ok) {
    // 拥塞期强制走块编码且不追加校验: 块编码本身不妨碍让路,
    // 多副本放大才是正反馈的来源.
    use_stream = true;
  }
  if (use_stream) {
    stream_.apply_parity(cong ? 0 : ms);
    for (const auto& fr : frames) {
      stream_.add_deferred(fr, now_ns, SendClass::kStream);
    }
    stream_.flush(now_ns, nullptr);
    return;
  }
  if (copies_ok) {
    critical_.apply_parity(mc);
    for (const auto& fr : frames) {
      // 来自自适应池的一定是密集流, 即使退化成关键编码也不该排在
      // 稀疏关键包前面 — 优先级跟流的需求走, 不跟线上 cls 走.
      critical_.add(fr, now_ns, SendClass::kStream);
    }
    sync_critical_ids();
    return;
  }
  // 两侧都装不下(极端参数): 走 stream 自己的降级路径, 至少不静默丢.
  for (const auto& fr : frames) {
    demoted_ += 1;
    stream_.add(fr, now_ns, SendClass::kStream);
  }
}

void LayeredSender::adaptive_flush_flow(AdaptiveFlow& f, std::int64_t now_ns) {
  if (f.pending.empty()) {
    return;
  }
  auto frames = std::move(f.pending);
  f.pending.clear();
  f.pending_bytes = 0;
  f.open_ns = 0;
  const double p = adaptive_loss_est(now_ns);
  adaptive_flush_encoding(frames, p, now_ns);
}

void LayeredSender::adaptive_add(std::uint32_t flow,
                                 std::span<const std::uint8_t> plain,
                                 std::int64_t now_ns) {
  if (plain.empty()) {
    return;
  }
  auto it = aflows_.find(flow);
  if (it == aflows_.end()) {
    if (aflows_.size() >= kMaxAdaptiveFlows) {
      // 先挑没有待发包的最旧条目, 只丢它的节奏记忆; 全都在攒批时把最旧的
      // 那一批按当前死线 flush 出去再丢状态, 不能把包本身吞掉.
      auto victim = aflows_.end();
      for (auto i = aflows_.begin(); i != aflows_.end(); ++i) {
        if (!i->second.pending.empty()) {
          continue;
        }
        if (victim == aflows_.end() ||
            i->second.last_ns < victim->second.last_ns) {
          victim = i;
        }
      }
      if (victim == aflows_.end()) {
        for (auto i = aflows_.begin(); i != aflows_.end(); ++i) {
          if (victim == aflows_.end() ||
              i->second.last_ns < victim->second.last_ns) {
            victim = i;
          }
        }
        adaptive_flush_flow(victim->second, now_ns);
      }
      aflows_.erase(victim);
      ++adaptive_evicted_;
    }
    it = aflows_.emplace(flow, AdaptiveFlow{}).first;
  }
  AdaptiveFlow& f = it->second;
  const bool had_last = f.have_last;
  const std::int64_t gap =
      had_last ? now_ns - f.last_ns : static_cast<std::int64_t>(1'000'000'000);
  f.have_last = true;
  f.last_ns = now_ns;

  const double q = static_cast<double>(ctl_.target_ppm()) / 1e6;
  const double p = adaptive_loss_est(now_ns);
  const std::int64_t delay = stream_.config().block_delay_ns;
  const std::size_t tag = crypto::kTagLen;

  // 密集确认需要连续 kDenseConfirm 个短间隔包. 两种流区别对待:
  //  · 从出现起一直发快包的流 (大块流量): 保持原行为, 首个短间隔即按密集走;
  //  · 已经表现出稀疏节奏的流 (游戏 60Hz): 单次短间隔很常见 (网络排队把两个
  //    包挤到一起, 或调度补发), 必须先连续 6 个短间隔才确认成密集流. 未确认
  //    的单次快包仍按关键包直发, 否则会被丢进 stream 队列排在大块流量后面,
  //    延迟从几毫秒变成几百毫秒.
  // 确认后在 kDenseHoldNs 的抖动窗内即使偶发一次超过 block_delay 的间隔,
  // 也仍按密集流走 stream 队列.
  constexpr int kDenseConfirm = 6;
  constexpr std::int64_t kDenseHoldNs = 100'000'000;
  bool dense_flow = false;
  if (had_last && delay > 0) {
    if (gap < delay) {
      if (!f.dense_confirmed) {
        if (++f.dense_run >= kDenseConfirm) {
          f.dense_confirmed = true;
          f.dense_until_ns = now_ns + kDenseHoldNs;
        }
      } else if (now_ns + kDenseHoldNs > f.dense_until_ns) {
        f.dense_until_ns = now_ns + kDenseHoldNs;
      }
      dense_flow = f.dense_confirmed || !f.sparse_seen;
    } else if (f.dense_confirmed && now_ns <= f.dense_until_ns) {
      // 抖动窗内: 保持密集身份, 但不刷新截止时间.
      dense_flow = true;
    } else {
      f.dense_confirmed = false;
      f.dense_run = 0;
      f.sparse_seen = true;
    }
  }
  const auto flush_pending = [&]() {
    if (!f.pending.empty()) {
      adaptive_flush_flow(f, now_ns);
    }
  };

  // 低丢包: 直接 k=1 m=0, 不攒批也不加副本. m=0 的攒批没有冗余,
  // 只会把多个包绑在同一个整块里, 丢一片就整块全丢.
  if (p <= q) {
    flush_pending();
    if (plain.size() + tag <= critical_.config().shard_max) {
      critical_.apply_parity(0);
      critical_.add(plain, now_ns,
                    dense_flow ? SendClass::kStream : SendClass::kCritical);
      sync_critical_ids();
    } else {
      demoted_ += 1;
      stream_.add(plain, now_ns, SendClass::kStream);
    }
    return;
  }

  // 间隔 >= Y: 稀疏/冷却后的首包直接按 k=1 副本发出, 不进池.
  if (!had_last || delay <= 0 || !dense_flow) {
    flush_pending();
    if (plain.size() + tag <= critical_.config().shard_max) {
      critical_.apply_parity(adaptive_copies_for(p, now_ns));
      critical_.add(plain, now_ns, SendClass::kCritical);
      sync_critical_ids();
    } else {
      demoted_ += 1;
      stream_.add(plain, now_ns, SendClass::kStream);
    }
    return;
  }

  // 密集包进本 flow 的池, 最多等一个 block_delay 或到池满.
  const std::size_t cap = static_cast<std::size_t>(stream_.config().k) *
                              stream_.config().shard_max -
                          tag;
  if (!f.pending.empty() && f.pending_bytes + plain.size() > cap) {
    adaptive_flush_flow(f, now_ns);
  }
  if (f.pending.empty()) {
    f.open_ns = now_ns;
  }
  f.pending.emplace_back(plain.begin(), plain.end());
  f.pending_bytes += plain.size();
  if (f.pending_bytes >= cap || (delay > 0 && now_ns - f.open_ns >= delay)) {
    adaptive_flush_flow(f, now_ns);
  }
}

void LayeredSender::adaptive_flush_due(std::int64_t now_ns) {
  const std::int64_t delay = stream_.config().block_delay_ns;
  for (auto& kv : aflows_) {
    AdaptiveFlow& f = kv.second;
    if (!f.pending.empty() && (delay <= 0 || now_ns - f.open_ns >= delay)) {
      adaptive_flush_flow(f, now_ns);
    }
  }
}

void LayeredSender::adaptive_flush_all(std::int64_t now_ns) {
  for (auto& kv : aflows_) {
    AdaptiveFlow& f = kv.second;
    if (!f.pending.empty()) {
      adaptive_flush_flow(f, now_ns);
    }
  }
}

std::int64_t LayeredSender::adaptive_next_deadline() const {
  const std::int64_t delay = stream_.config().block_delay_ns;
  std::int64_t at = kNoDeadlineNs;
  for (const auto& kv : aflows_) {
    const AdaptiveFlow& f = kv.second;
    if (f.pending.empty()) {
      continue;
    }
    const std::int64_t d = delay > 0 ? f.open_ns + delay : f.open_ns;
    if (d < at) {
      at = d;
    }
  }
  return at;
}

bool LayeredSender::idle() const {
  if (!stream_.idle() || !critical_.idle() || !pacer_.idle()) {
    return false;
  }
  for (const auto& kv : aflows_) {
    if (!kv.second.pending.empty()) {
      return false;
    }
  }
  return true;
}

void LayeredSender::sync_critical_ids() {
  const std::uint64_t total = critical_.stats().blocks;
  while (crit_seen_ < total) {
    std::uint32_t id = 0;
    if (!critical_.sealed_id(crit_seen_, &id)) {
      // 块号记录被挤出去了 (极高速率 + 长时间没有反馈). 这一窗口的口径已经
      // 不完整, 直接从头开始, 而不是拿半截数据去猜.
      crit_seen_ = total;
      crit_ids_.clear();
      break;
    }
    crit_ids_.push_back(id);
    ++crit_seen_;
  }
}

int LayeredSender::poll(std::int64_t now_ns,
                        std::vector<std::vector<std::uint8_t>>* out) {
  if (out == nullptr) {
    return 0;
  }
  if (adaptive_) {
    adaptive_flush_due(now_ns);
  }
  if (!pacer_.enabled()) {
    // 关键流先出. 同一个事件循环里两批都有东西时, 把低延迟的那批排在前面 —
    // 排在后面不会改变它自己的延迟, 但会在一瞬间把 socket 缓冲让给大块流量.
    const int c = critical_.poll(now_ns, out);
    const int s = stream_.poll(now_ns, out);
    sync_critical_ids();
    return c + s;
  }
  std::vector<OutFrame> crit;
  std::vector<OutFrame> strm;
  critical_.poll_tagged(now_ns, &crit);
  stream_.poll_tagged(now_ns, &strm);
  sync_critical_ids();
  for (OutFrame& f : crit) {
    pacer_.enqueue(std::move(f), now_ns);
  }
  pacer_.enqueue_stream_batch(std::move(strm), now_ns);
  const std::size_t before = out->size();
  pacer_.poll(now_ns, out);
  return static_cast<int>(out->size() - before);
}

int LayeredSender::flush(std::int64_t now_ns,
                         std::vector<std::vector<std::uint8_t>>* out) {
  if (out == nullptr) {
    return 0;
  }
  if (adaptive_) {
    adaptive_flush_all(now_ns);
  }
  if (!pacer_.enabled()) {
    const int c = critical_.flush(now_ns, out);
    const int s = stream_.flush(now_ns, out);
    sync_critical_ids();
    return c + s;
  }
  std::vector<OutFrame> crit;
  std::vector<OutFrame> strm;
  critical_.flush_tagged(now_ns, &crit);
  stream_.flush_tagged(now_ns, &strm);
  sync_critical_ids();
  for (OutFrame& f : crit) {
    pacer_.enqueue(std::move(f), now_ns);
  }
  pacer_.enqueue_stream_batch(std::move(strm), now_ns);
  const std::size_t before = out->size();
  pacer_.flush(out);
  return static_cast<int>(out->size() - before);
}

std::int64_t LayeredSender::next_deadline_ns(std::int64_t now_ns) const {
  const std::int64_t a = stream_.next_deadline_ns(now_ns);
  const std::int64_t b = critical_.next_deadline_ns(now_ns);
  std::int64_t at = a < b ? a : b;
  if (adaptive_) {
    const std::int64_t c = adaptive_next_deadline();
    if (c < at) {
      at = c;
    }
  }
  if (pacer_.enabled()) {
    const std::int64_t d = pacer_.next_deadline_ns(now_ns);
    if (d < at) {
      at = d;
    }
  }
  return at;
}

void LayeredSender::on_feedback(const Feedback& fb, std::int64_t now_ns) {
  // 发送整形器的交付速率样本: 两条流各自用累计平均块长换算成字节/秒.
  // 只作面板与温和的拥塞参考, 真正的退让判据是 RTT 相对基线的抬升.
  if (pacer_.enabled()) {
    bool have_sample = false;
    double sample_bps = 0.0;
    if (rate_prev_fb_ns_ >= 0 && now_ns > rate_prev_fb_ns_) {
      const std::uint32_t d_stream = fb.delivered >= rate_prev_delivered_
                                         ? fb.delivered - rate_prev_delivered_
                                         : 0;
      const std::uint32_t d_crit =
          fb.crit_delivered >= rate_prev_crit_delivered_
              ? fb.crit_delivered - rate_prev_crit_delivered_
              : 0;
      const auto& sst = stream_.stats();
      const auto& cst = critical_.stats();
      const double avg_stream =
          sst.blocks > 0
              ? static_cast<double>(sst.wire) / static_cast<double>(sst.blocks)
              : 0.0;
      const double avg_crit =
          cst.blocks > 0
              ? static_cast<double>(cst.wire) / static_cast<double>(cst.blocks)
              : 0.0;
      const double bytes = static_cast<double>(d_stream) * avg_stream +
                           static_cast<double>(d_crit) * avg_crit;
      const double dt = static_cast<double>(now_ns - rate_prev_fb_ns_) / 1e9;
      if (dt > 0.01) {
        have_sample = true;
        sample_bps = bytes * 8.0 / dt;
      }
    }
    pacer_.on_feedback(have_sample, sample_bps, now_ns);
    rate_prev_fb_ns_ = now_ns;
    rate_prev_delivered_ = fb.delivered;
    rate_prev_crit_delivered_ = fb.crit_delivered;
  }
  if (fb.shards_expected != prev_stream_exp_) {
    prev_stream_exp_ = fb.shards_expected;
    last_stream_sample_ns_ = now_ns;
  }
  if (fb.crit_expected != prev_crit_exp_ ||
      fb.crit_delivered != prev_crit_delivered_) {
    prev_crit_exp_ = fb.crit_expected;
    prev_crit_delivered_ = fb.crit_delivered;
    last_crit_sample_ns_ = now_ns;
  }
  if (fb.blocks >= prev_fb_blocks_ && fb.blocks_lost >= prev_fb_blocks_lost_) {
    const std::uint32_t d_blocks = fb.blocks - prev_fb_blocks_;
    const std::uint32_t d_lost = fb.blocks_lost - prev_fb_blocks_lost_;
    if (d_blocks > 0) {
      const double q_obs =
          static_cast<double>(d_lost) / static_cast<double>(d_blocks);
      const double alpha =
          1.0 - std::exp(-static_cast<double>(d_blocks) / 64.0);
      if (!stream_obs_have_) {
        stream_obs_fail_ = q_obs;
        stream_obs_have_ = true;
      } else {
        stream_obs_fail_ += alpha * (q_obs - stream_obs_fail_);
      }
    }
    prev_fb_blocks_ = fb.blocks;
    prev_fb_blocks_lost_ = fb.blocks_lost;
  }
  // 连续流: 解二项式方程, 目标块失效率.
  stream_.on_feedback(fb, now_ns);

  // 交付前沿: 对端报回的最高交付块号. 块号不超过它的关键块已经定论 —
  // k=1 的块首片到达即交付, 所以"号更小却没交"就是整块全丢, 不需要等死线,
  // 也没有时间滞后 (这是最早那版"拿现在封了多少减现在交了多少"最大的坑:
  // 在途的块会被算成丢块, 干净链路上也会一路升档).
  if (fb.highest_ok > 0) {
    while (!crit_ids_.empty() && crit_ids_.front() <= fb.highest_ok) {
      crit_ids_.pop_front();
      ++crit_settled_;
    }
  }

  // 关键流: k=1, 只看"要不要多发一份", 按目标残损率定档. 两个控制环算法
  // 不同, 口径不同, 但入口同一个 — 它们看到的是同一份对端观测.
  if (ctl_.update(crit_settled_, fb, now_ns)) {
    critical_.set_parity(ctl_.parity());
  }

  // 对账. 累计量相减, 所以对"反馈自己丢了"免疫, 也天然包含整块全丢的块 —
  // 那些块在片级计数器里连痕迹都没有, 只在这里留下"封了却没交"的差额.
  //
  // 瞬时会偏高 (对端还在路上, 宽限期还没过), 但它是累计比值, 滞后自己会收敛.
  // 要看瞬时值就该看片级擦除率, 这两个数回答的是不同的问题.
  const std::uint64_t st_sealed = stream_.stats().blocks;
  if (st_sealed > 0) {
    const std::uint64_t ok =
        fb.delivered < st_sealed ? fb.delivered : st_sealed;
    obs_.stream_loss =
        1.0 - static_cast<double>(ok) / static_cast<double>(st_sealed);
  }
  if (crit_settled_ > 0) {
    const std::uint64_t ok =
        fb.crit_delivered < crit_settled_ ? fb.crit_delivered : crit_settled_;
    obs_.crit_lost = crit_settled_ - ok;
    obs_.critical_loss = static_cast<double>(obs_.crit_lost) /
                         static_cast<double>(crit_settled_);
  }
  obs_.crit_expected = fb.crit_expected;
  obs_.crit_erased = fb.crit_erased;
  obs_.crit_delivered = fb.crit_delivered;
  obs_.stream_expected = fb.shards_expected;
  obs_.stream_erased = fb.shards_erased;
}

}  // namespace ga::wire
