#include <algorithm>
#include <cmath>
#include <cstring>
#include <limits>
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

bool fresh_sample(std::int64_t sample_ns, std::int64_t now_ns) {
  return sample_ns >= 0 && sample_ns <= now_ns &&
         now_ns - sample_ns <= 10'000'000'000LL;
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
  adaptive_interleave_enabled_ =
      stream_cfg.adaptive_interleave && stream_.config().interleave > 1;
  if (adaptive_interleave_enabled_) {
    max_interleave_ = std::min<std::uint8_t>(stream_.config().interleave,
                                             kAdaptiveInterleaveCap);
    desired_interleave_ = 1;
    active_interleave_ = 1;
    stream_.set_interleave(1);
  } else {
    max_interleave_ = stream_.config().interleave;
    desired_interleave_ = max_interleave_;
    active_interleave_ = max_interleave_;
  }
  crit_gap_base_ns_ = critical_.config().parity_gap_ns;
  crit_gap_high_ns_ = crit_gap_base_ns_ > 0
                          ? std::max(crit_gap_base_ns_, kCriticalAdaptiveGapNs)
                          : 0;
}

void LayeredSender::add(std::uint8_t cls, std::span<const std::uint8_t> plain,
                        std::int64_t now_ns, std::uint32_t flow_hint) {
  apply_stream_fec_budget(now_ns);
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
  // 拥塞期只封数据片. 保留控制环档位, 链路恢复时不必从 0 重新学习.
  const auto parity = critical_.parity();
  if (congested(now_ns)) {
    critical_.set_parity(0);
  }
  critical_.add(plain, now_ns, SendClass::kCritical);
  critical_.set_parity(parity);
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
  const bool fresh_s = fresh_sample(last_stream_sample_ns_, now_ns);
  const bool fresh_c = fresh_sample(last_crit_sample_ns_, now_ns);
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
  return 0.0;
}

bool LayeredSender::critical_bursty(std::int64_t now_ns) const {
  return fresh_sample(last_crit_sample_ns_, now_ns) && ctl_.bursty();
}

void LayeredSender::update_adaptive_controls(std::int64_t now_ns) {
  const bool run_fresh =
      last_run_evidence_ns_ >= 0 && now_ns >= last_run_evidence_ns_ &&
      now_ns - last_run_evidence_ns_ <= kBurstEvidenceFreshNs;
  const double ratio = run_fresh ? stream_.snapshot(now_ns).burst_ratio : 0.0;
  const bool burst_now = run_fresh && ratio >= kAdaptiveInterleaveOnRatio;
  const bool crit_burst = critical_bursty(now_ns);
  const bool continuing =
      (run_fresh && ratio > kAdaptiveInterleaveOffRatio) || crit_burst;

  if (adaptive_interleave_enabled_ && max_interleave_ > 1) {
    if (desired_interleave_ == 1) {
      if (burst_now) {
        desired_interleave_ = max_interleave_;
        interleave_since_ns_ = now_ns;
        ++interleave_changes_;
      }
    } else if (now_ns - interleave_since_ns_ >= kAdaptiveInterleaveDwellNs &&
               !continuing) {
      desired_interleave_ = 1;
      interleave_since_ns_ = now_ns;
      ++interleave_changes_;
    }
  }

  if (crit_gap_base_ns_ > 0 && crit_gap_high_ns_ > crit_gap_base_ns_) {
    if (!crit_gap_high_) {
      if (burst_now || crit_burst) {
        crit_gap_high_ = true;
        crit_gap_since_ns_ = now_ns;
        critical_.set_parity_gap(crit_gap_high_ns_);
        ++crit_gap_changes_;
      }
    } else if (now_ns - crit_gap_since_ns_ >= kAdaptiveInterleaveDwellNs &&
               !continuing) {
      crit_gap_high_ = false;
      crit_gap_since_ns_ = now_ns;
      critical_.set_parity_gap(crit_gap_base_ns_);
      ++crit_gap_changes_;
    }
  }
}

void LayeredSender::apply_effective_interleave(std::int64_t now_ns) {
  update_adaptive_controls(now_ns);
  std::uint8_t want = desired_interleave_;
  if (want > max_interleave_) {
    want = max_interleave_;
  }
  if (want > 1) {
    want = pacer_.interleave_depth_cap(want, stream_.average_wire_block_bytes(),
                                       now_ns);
  }
  if (want < 1) {
    want = 1;
  }
  if (want != active_interleave_) {
    active_interleave_ = want;
    stream_.set_interleave(want);
  }
}

void LayeredSender::apply_stream_fec_budget(std::int64_t now_ns) {
  const bool pressure = pacer_.stream_pressure(now_ns);
  if (!stream_fec_capped_) {
    if (pressure) {
      stream_fec_capped_ = true;
      stream_fec_clear_since_ns_ = -1;
      ++stream_fec_cap_changes_;
    }
  } else if (pressure) {
    stream_fec_clear_since_ns_ = -1;
  } else {
    if (stream_fec_clear_since_ns_ < 0) {
      stream_fec_clear_since_ns_ = now_ns;
    }
    if (now_ns >= stream_fec_clear_since_ns_ &&
        now_ns - stream_fec_clear_since_ns_ >= kStreamFecCapHoldNs) {
      stream_fec_capped_ = false;
      stream_fec_clear_since_ns_ = -1;
      ++stream_fec_cap_changes_;
    }
  }
  stream_.set_parity_cap(stream_fec_capped_ ? 0 : stream_.config().max_m);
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
  const double scale = critical_bursty(now_ns) ? 0.5 : 1.0;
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
  while (binom_block_fail(k_s, ms, p) > q && ms < max_ms) {
    ++ms;
  }
  const double fail_s = stream_ok ? binom_block_fail(k_s, ms, p) : 2.0;
  const std::uint64_t cost_s =
      stream_ok ? static_cast<std::uint64_t>(k_s + ms) * (outer + s_s) : ~0ull;

  // 成簇丢包时不能只看"谁的残损更低"就无脑退回副本: 4 份副本把出线
  // 字节放大到 4x, 密集 bulk 在高丢包链路上会长期锁死在副本上, 交织+
  // RS 根本没有机会生效. 这里按"每交付一份块要花多少出线字节"比较:
  // cost / (1 - fail); 只有 stream 真的坏到副本更省字节, 或 stream
  // 装不进块时才退回副本. 新鲜的实际 stream 残损作为模型下界, 避免
  // 独立擦除模型在成簇链路上低估 stream 失败率.
  double stream_fail = fail_s;
  if (fresh_sample(last_stream_sample_ns_, now_ns)) {
    stream_fail = std::max(stream_fail, std::clamp(stream_obs_fail_, 0.0, 1.0));
  }
  const double inf = std::numeric_limits<double>::infinity();
  const auto wire_per_delivered = [inf](std::uint64_t cost, double fail) {
    if (fail >= 1.0 || cost == ~std::uint64_t{0}) {
      return inf;
    }
    return static_cast<double>(cost) / (1.0 - fail);
  };
  const double eff_s = wire_per_delivered(cost_s, stream_fail);
  const double eff_c = copies_ok ? wire_per_delivered(cost_c, fail_c) : inf;

  bool use_stream = false;
  if (!copies_ok) {
    use_stream = stream_ok;
  } else if (!stream_ok) {
    use_stream = false;
  } else {
    const bool copies_meets = fail_c <= q;
    const bool stream_meets = stream_fail <= q;
    // 字节效率不能单独决定: 30% 级别持续丢包时 RS 块残损会高到完全不可用
    // (即使每交付字节仍比 4 份副本便宜). 给 stream 保底残损上限, 超过且副本
    // 本身更可靠时退回副本; 有成簇交织上限时允许更高一点, 让交织有机会生效.
    // 保底看模型残损 fail_s, 新鲜实测只在真正灾难 (>30%) 时才强制退回,
    // 否则成簇初期的实测高残损会在交织还没来及升档前就锁回副本.
    const double guard = (adaptive_interleave_enabled_ && max_interleave_ > 1)
                             ? std::max(q * 8.0, 0.08)
                             : std::max(q * 5.0, 0.05);
    const bool stream_unusable = fail_s > guard || stream_fail > 0.30;
    if (stream_meets && !copies_meets) {
      use_stream = true;
    } else if (stream_meets && copies_meets) {
      // 字节差距 5% 以内偏向 k=1 副本: 对突发丢包更稳.
      use_stream = cost_s * 100u < cost_c * 95u;
    } else if (stream_unusable && fail_c < stream_fail) {
      use_stream = false;
    } else {
      // 包括"只有副本达标"和"两边都不达标": 在残损可接受前提下都不能
      // 绕过出线字节成本.
      use_stream = eff_s <= eff_c;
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
            i->second.density.last_ns < victim->second.density.last_ns) {
          victim = i;
        }
      }
      if (victim == aflows_.end()) {
        for (auto i = aflows_.begin(); i != aflows_.end(); ++i) {
          if (victim == aflows_.end() ||
              i->second.density.last_ns < victim->second.density.last_ns) {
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
  const double q = static_cast<double>(ctl_.target_ppm()) / 1e6;
  const double p = adaptive_loss_est(now_ns);
  const std::int64_t delay = stream_.config().block_delay_ns;
  const std::size_t tag = crypto::kTagLen;
  const bool had_last = f.density.have_last;
  const bool flow_dense = f.density.observe(now_ns, delay);
  bool dense_flow = flow_dense;
  bool forced_dense = false;
  if (!flow_dense) {
    // 多条各自低频的流也会合计绕过 critical 的小额优先预算; 用短窗类别
    // 总字节速率把它们推回 stream 整形, 而不是让大包都走关键类直发.
    critical_meter_.note(now_ns, plain.size() + tag + crypto::kOuterHdrLen);
    const double critical_budget =
        std::max(64'000.0, pacer_.estimated_rate_bps() * 0.10);
    if (critical_meter_.rate_bps(now_ns) > critical_budget) {
      dense_flow = true;
      forced_dense = true;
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
    } else {
      demoted_ += 1;
      stream_.add(plain, now_ns, SendClass::kStream);
    }
    return;
  }

  // 间隔 >= Y: 稀疏/冷却后的首包直接按 k=1 副本发出, 不进池.
  if (!forced_dense && (!had_last || delay <= 0 || !dense_flow)) {
    flush_pending();
    if (plain.size() + tag <= critical_.config().shard_max) {
      critical_.apply_parity(adaptive_copies_for(p, now_ns));
      critical_.add(plain, now_ns, SendClass::kCritical);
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

int LayeredSender::poll(std::int64_t now_ns,
                        std::vector<std::vector<std::uint8_t>>* out) {
  if (out == nullptr) {
    return 0;
  }
  std::vector<OutFrame> frames;
  const int count = poll_tagged(now_ns, &frames);
  for (OutFrame& frame : frames) {
    note_shard_sent(frame);
    out->push_back(std::move(frame.bytes));
  }
  return count;
}

int LayeredSender::poll_tagged(std::int64_t now_ns,
                               std::vector<OutFrame>* out) {
  if (out == nullptr) {
    return 0;
  }
  apply_stream_fec_budget(now_ns);
  apply_effective_interleave(now_ns);
  if (adaptive_) {
    adaptive_flush_due(now_ns);
  }
  if (!pacer_.enabled()) {
    // 关键流先出. 同一个事件循环里两批都有东西时, 把低延迟的那批排在前面 —
    // 排在后面不会改变它自己的延迟, 但会在一瞬间把 socket 缓冲让给大块流量.
    const int c = critical_.poll_tagged(now_ns, out);
    const int s = stream_.poll_tagged(now_ns, out);
    return c + s;
  }
  std::vector<OutFrame> crit;
  std::vector<OutFrame> strm;
  critical_.poll_tagged(now_ns, &crit);
  stream_.poll_tagged(now_ns, &strm);
  for (OutFrame& f : crit) {
    pacer_.enqueue(std::move(f), now_ns);
  }
  pacer_.enqueue_stream_batch(std::move(strm), now_ns);
  const std::size_t before = out->size();
  pacer_.poll_tagged(now_ns, out);
  return static_cast<int>(out->size() - before);
}

int LayeredSender::flush(std::int64_t now_ns,
                         std::vector<std::vector<std::uint8_t>>* out) {
  if (out == nullptr) {
    return 0;
  }
  std::vector<OutFrame> frames;
  const int count = flush_tagged(now_ns, &frames);
  for (OutFrame& frame : frames) {
    note_shard_sent(frame);
    out->push_back(std::move(frame.bytes));
  }
  return count;
}

int LayeredSender::flush_tagged(std::int64_t now_ns,
                                std::vector<OutFrame>* out) {
  if (out == nullptr) {
    return 0;
  }
  apply_stream_fec_budget(now_ns);
  apply_effective_interleave(now_ns);
  if (adaptive_) {
    adaptive_flush_all(now_ns);
  }
  if (!pacer_.enabled()) {
    const int c = critical_.flush_tagged(now_ns, out);
    const int s = stream_.flush_tagged(now_ns, out);
    return c + s;
  }
  std::vector<OutFrame> crit;
  std::vector<OutFrame> strm;
  critical_.flush_tagged(now_ns, &crit);
  stream_.flush_tagged(now_ns, &strm);
  for (OutFrame& f : crit) {
    pacer_.enqueue(std::move(f), now_ns);
  }
  pacer_.enqueue_stream_batch(std::move(strm), now_ns);
  const std::size_t before = out->size();
  pacer_.flush_tagged(out);
  return static_cast<int>(out->size() - before);
}

std::uint32_t LayeredSender::sent_through_stream() const {
  return pacer_.sent_through_for_class(stream_.sent_through(),
                                       fec::kClassStream);
}

std::uint32_t LayeredSender::sent_through_critical() const {
  return pacer_.sent_through_for_class(critical_.sent_through(),
                                       fec::kClassCritical);
}

std::uint32_t LayeredSender::sent_through() const {
  return std::min(sent_through_stream(), sent_through_critical());
}

void LayeredSender::note_shard_sent(const OutFrame& frame) {
  if (frame.data_shards == 0) {
    return;
  }
  sent_wire_bytes_ += frame.bytes.size();
  if (frame.block_id < sent_history_floor_) {
    return;
  }
  SentBlock& block = sent_blocks_[frame.block_id];
  block.cls = frame.fec_class;
  block.data_shards = frame.data_shards;
  block.total_shards = frame.total_shards;
  ++block.sent;
  block.bytes += static_cast<std::uint32_t>(frame.bytes.size());
  if (sent_blocks_.size() > kFeedbackHistoryBlocks) {
    sent_history_floor_ = sent_blocks_.begin()->first + 1;
    sent_blocks_.erase(sent_blocks_.begin());
  }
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
  ++obs_.feedback_received;
  if (rate_prev_fb_ns_ < 0) {
    stream_.on_feedback(loss_sample_, now_ns);
    ctl_.update(0, loss_sample_, now_ns);
    rate_prev_fb_ns_ = now_ns;
  }
  const Feedback before = last_receipt_;
  if (fb.settled_through_stream < before.settled_through_stream ||
      fb.settled_through_critical < before.settled_through_critical) {
    return;
  }
  const bool stream_adv =
      fb.settled_through_stream > before.settled_through_stream;
  const bool crit_adv =
      fb.settled_through_critical > before.settled_through_critical;
  if (!stream_adv && !crit_adv) {
    return;
  }
  if (fb.settled_through_stream > sent_through_stream() ||
      fb.settled_through_critical > sent_through_critical()) {
    return;
  }
  last_receipt_ = fb;
  const double dt = static_cast<double>(now_ns - rate_prev_fb_ns_) / 1e9;
  rate_prev_fb_ns_ = now_ns;
  const auto skip_interval = [&] {
    // 保留档位, 但不把空洞两边的干净块当作连续证据.
    ++obs_.feedback_skipped;
    ctl_.skip_interval(obs_.critical_settled, loss_sample_, now_ns);
    pacer_.on_feedback(false, 0.0, now_ns);
  };

  struct SentInterval {
    std::uint32_t blocks = 0;
    std::uint64_t shards = 0;
    std::uint64_t bytes = 0;
    bool partial = false;
  };
  std::array<SentInterval, 2> sent{};
  for (auto it = sent_blocks_.begin(); it != sent_blocks_.end();) {
    const SentBlock& block = it->second;
    const std::uint32_t boundary = block.cls == fec::kClassStream
                                       ? fb.settled_through_stream
                                       : fb.settled_through_critical;
    if (it->first >= boundary) {
      ++it;
      continue;
    }
    SentInterval& tally = sent[block.cls];
    tally.shards += block.sent;
    tally.bytes += block.bytes;
    tally.partial |= block.sent < block.total_shards;
    // 少于 k 片在本机就已无法交付, 不把它归咎于链路.
    tally.blocks += block.sent >= block.data_shards ? 1u : 0u;
    it = sent_blocks_.erase(it);
  }
  const std::uint32_t floor_ = std::max(fb.history_floor, sent_history_floor_);
  const bool history_gap =
      (stream_adv && before.settled_through_stream < floor_) ||
      (crit_adv && before.settled_through_critical < floor_);
  if (history_gap || fb.delivered < before.delivered ||
      fb.crit_delivered < before.crit_delivered ||
      fb.shards_expected < before.shards_expected ||
      fb.shards_erased < before.shards_erased ||
      fb.crit_expected < before.crit_expected ||
      fb.crit_erased < before.crit_erased || fb.run_sum < before.run_sum ||
      fb.run_count < before.run_count) {
    skip_interval();
    return;
  }
  const auto& stream = sent[fec::kClassStream];
  const auto& critical = sent[fec::kClassCritical];
  const auto stream_expected = fb.shards_expected - before.shards_expected;
  const auto stream_erased = fb.shards_erased - before.shards_erased;
  const auto crit_expected = fb.crit_expected - before.crit_expected;
  const auto crit_erased = fb.crit_erased - before.crit_erased;
  const auto stream_ok = fb.delivered - before.delivered;
  const auto crit_ok = fb.crit_delivered - before.crit_delivered;
  if (stream_erased > stream_expected || crit_erased > crit_expected ||
      stream_expected - stream_erased > stream.shards ||
      crit_expected - crit_erased > critical.shards ||
      stream_ok > stream.blocks || crit_ok > critical.blocks) {
    skip_interval();
    return;
  }
  const auto stream_got = stream_expected - stream_erased;
  const auto crit_got = crit_expected - crit_erased;
  const auto stream_lost = stream.shards - stream_got;
  const auto crit_lost = critical.shards - crit_got;

  if (stream.blocks != 0) {
    const double residual = 1.0 - static_cast<double>(stream_ok) /
                                      static_cast<double>(stream.blocks);
    const double alpha =
        fresh_sample(last_stream_sample_ns_, now_ns)
            ? 1.0 - std::exp(-static_cast<double>(stream.blocks) / 64.0)
            : 1.0;
    stream_obs_fail_ += alpha * (residual - stream_obs_fail_);
    last_stream_sample_ns_ = now_ns;
  }
  if (critical.shards != 0) {
    last_crit_sample_ns_ = now_ns;
  }

  loss_sample_.blocks += stream.blocks;
  loss_sample_.blocks_lost += stream.blocks - stream_ok;
  loss_sample_.shards_expected += stream.shards;
  loss_sample_.shards_erased += stream_lost;
  // 对端的游程无法分辨链路擦除与本地未发片, 有半块时弃用这段游程样本.
  if (!stream.partial) {
    loss_sample_.run_sum += fb.run_sum - before.run_sum;
    loss_sample_.run_count += fb.run_count - before.run_count;
  }
  loss_sample_.crit_expected += critical.shards;
  loss_sample_.crit_erased += crit_lost;
  loss_sample_.crit_delivered += crit_ok;
  stream_.on_feedback(loss_sample_, now_ns);
  if (!stream.partial && fb.run_count > before.run_count &&
      fb.run_sum > before.run_sum) {
    last_run_evidence_ns_ = now_ns;
  }
  obs_.critical_settled += critical.blocks;
  if (ctl_.update(obs_.critical_settled, loss_sample_, now_ns)) {
    critical_.set_parity(ctl_.parity());
  }

  if (pacer_.enabled()) {
    const auto received_bytes = [](const SentInterval& tx, std::uint64_t rx) {
      return tx.shards == 0
                 ? 0.0
                 : static_cast<double>(tx.bytes) * static_cast<double>(rx) /
                       static_cast<double>(tx.shards);
    };
    const double bytes =
        received_bytes(stream, stream_got) + received_bytes(critical, crit_got);
    pacer_.on_feedback(dt > 0.01, dt > 0.01 ? bytes * 8.0 / dt : 0.0, now_ns);
  }
  obs_.stream_settled = loss_sample_.blocks;
  obs_.stream_delivered += stream_ok;
  if (obs_.stream_settled != 0) {
    obs_.stream_loss = static_cast<double>(loss_sample_.blocks_lost) /
                       static_cast<double>(obs_.stream_settled);
  }
  obs_.crit_delivered = loss_sample_.crit_delivered;
  obs_.crit_lost = obs_.critical_settled - obs_.crit_delivered;
  if (obs_.critical_settled != 0) {
    obs_.critical_loss = static_cast<double>(obs_.crit_lost) /
                         static_cast<double>(obs_.critical_settled);
  }
  obs_.crit_expected += crit_expected;
  obs_.crit_erased += crit_erased;
  obs_.stream_expected += stream_expected;
  obs_.stream_erased += stream_erased;
  obs_.sent_shards += stream.shards + critical.shards;
  obs_.lost_shards += stream_lost + crit_lost;
  apply_stream_fec_budget(now_ns);
  apply_effective_interleave(now_ns);
}

}  // namespace ga::wire
