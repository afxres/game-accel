#include "metrics/loss_monitor.h"

#include <algorithm>
#include <bit>
#include <cmath>

namespace ga::metrics {
namespace {

constexpr std::int64_t kOneSecNs = 1'000'000'000;
constexpr std::int64_t kLongWindowNs = 5'000'000'000;
constexpr double kNsPerMs = 1'000'000.0;

// 二项分布的 pmf 直接按递推算, n <= 64 时不会溢出, 也不用 gamma 函数.
double binom_pmf_next(double pmf, int n, int i, double p, double q) {
  return pmf * static_cast<double>(n - i) / static_cast<double>(i + 1) *
         (p / q);
}

}  // namespace

void Hist::add(double ms) {
  if (!(ms > 0.0)) {
    ms = kBaseMs;
  }
  // 每倍频程 4 个桶: idx = 4 * log2(ms / kBaseMs), 约 18% 一档.
  // 2 个桶时 22.7ms 与 18.1ms 落在同一档, p50 和 p95 会显示成同一个数.
  const double idx_f = 4.0 * std::log2(ms / kBaseMs);
  int idx = static_cast<int>(std::floor(idx_f));
  if (idx < 0) {
    idx = 0;
  }
  if (idx >= kBuckets) {
    idx = kBuckets - 1;
  }
  count[static_cast<std::size_t>(idx)] += 1;
  total += 1;
}

void Hist::reset() {
  count.fill(0);
  total = 0;
}

double Hist::quantile(double q) const {
  if (total == 0) {
    return 0.0;
  }
  const double want = q * static_cast<double>(total);
  std::uint32_t acc = 0;
  for (int i = 0; i < kBuckets; ++i) {
    acc += count[static_cast<std::size_t>(i)];
    if (static_cast<double>(acc) >= want) {
      return kBaseMs * std::pow(2.0, static_cast<double>(i + 1) / 4.0);
    }
  }
  return kBaseMs * std::pow(2.0, static_cast<double>(kBuckets) / 4.0);
}

// P(X >= r), X ~ Bin(n, p). 块不可解就是"擦除片数 > 校验片数".
double LossMonitor::binom_ge(std::uint8_t n, std::uint8_t r, double p) {
  if (r == 0) {
    return 1.0;
  }
  if (r > n) {
    return 0.0;
  }
  if (p <= 0.0) {
    return 0.0;
  }
  if (p >= 1.0) {
    return 1.0;
  }
  const double q = 1.0 - p;
  const int ni = static_cast<int>(n);
  double pmf = std::pow(q, ni);  // i = 0
  double sum = 0.0;
  for (int i = 0; i <= ni; ++i) {
    if (i >= static_cast<int>(r)) {
      sum += pmf;
    }
    if (i < ni) {
      pmf = binom_pmf_next(pmf, ni, i, p, q);
    }
  }
  return std::min(1.0, std::max(0.0, sum));
}

// 求最小的校验片数 m, 使 P (块不可解) <= target. 这是"倍率"唯一的正当来源:
// 不是查表拍出来的, 是从目标失效率和当前擦除率解出来的.
std::uint8_t LossMonitor::required_parity(std::uint8_t k, double p,
                                          double target) {
  if (k == 0) {
    return 0;
  }
  for (std::uint8_t m = 0; m <= k; ++m) {
    const int n = static_cast<int>(k) + static_cast<int>(m);
    if (n > 64) {
      break;
    }
    const double fail =
        binom_ge(static_cast<std::uint8_t>(n),
                 static_cast<std::uint8_t>(static_cast<int>(m) + 1), p);
    if (fail <= target) {
      return m;
    }
  }
  return k;
}

LossMonitor::LossMonitor() : LossMonitor(Config{}) {}

LossMonitor::LossMonitor(const Config& cfg) : cfg_(cfg) {}

LossMonitor::Slot& LossMonitor::slot_for(std::uint32_t id, std::uint8_t k,
                                         std::uint8_t n, std::int64_t now_ns) {
  Slot& s =
      slots_[static_cast<std::size_t>(id % static_cast<std::uint32_t>(kSlots))];
  if (!s.used || s.id != id) {
    s = Slot{};
    s.used = true;
    s.id = id;
    s.k = k;
    s.n = n;
    s.open_ns = now_ns;
    // 预测值必须按"编码当时"的擦除率算, 否则 burst 判据会自己骗自己.
    const double p = ema_fast_init_ ? ema_fast_ : 0.0;
    const int parity = static_cast<int>(n) - static_cast<int>(k);
    s.pred_fail = binom_ge(n, static_cast<std::uint8_t>(parity + 1), p);
  }
  return s;
}

void LossMonitor::on_shard(std::uint32_t block_id, std::uint8_t index,
                           std::uint8_t k, std::uint8_t n,
                           std::int64_t now_ns) {
  if (index >= n || n > 64) {
    return;
  }
  Slot& s = slot_for(block_id, k, n, now_ns);
  const std::uint64_t bit = std::uint64_t{1} << index;
  if ((s.seen & bit) != 0) {
    return;  // 重复片, 不算到达
  }
  // 游程: 相邻两次到达之间缺了几个片, 就是一个多长的连续丢失.
  // 这是判"随机丢包还是成簇丢包"最直接的量, 与 FEC 档位无关.
  const int idx = static_cast<int>(index);
  if (s.arrived > 0 && idx > static_cast<int>(s.last_idx) + 1) {
    const std::uint64_t missing =
        static_cast<std::uint64_t>(idx - static_cast<int>(s.last_idx) - 1);
    run_sum_ += missing;
    run_count_ += 1;
    // 累计版另记一份: 接收侧报给发送侧的必须是累计值, 否则"这段时间一条游程
    // 都没有"和"没有样本"在差值里分不开.
    snap_.counters.run_sum += missing;
    snap_.counters.run_count += 1;
  }
  if (idx > static_cast<int>(s.last_idx)) {
    s.last_idx = static_cast<std::int16_t>(idx);
  }
  s.seen |= bit;
  s.arrived = static_cast<std::uint8_t>(s.arrived + 1);
  if (!s.complete && s.arrived >= s.k) {
    s.complete = true;
    s.complete_ns = now_ns;
  }
}

void LossMonitor::resolve(std::uint32_t block_id, bool recovered,
                          bool deadline_met, std::int64_t now_ns) {
  Slot& s = slots_[static_cast<std::size_t>(
      block_id % static_cast<std::uint32_t>(kSlots))];
  if (!s.used || s.id != block_id) {
    return;  // 已被挤出环形窗口, 丢掉比算错好
  }
  BlockReport r;
  r.id = s.id;
  r.k = s.k;
  r.n = s.n;
  r.arrived = s.arrived;
  const std::uint64_t data_mask =
      s.k >= 64 ? ~std::uint64_t{0} : ((std::uint64_t{1} << s.k) - 1);
  r.arrived_data = static_cast<std::uint8_t>(std::popcount(s.seen & data_mask));
  r.recovered = recovered;
  r.deadline_met = deadline_met;
  const int n_i = static_cast<int>(s.n);
  const int arr_i = static_cast<int>(s.arrived);
  r.erasure = n_i > 0
                  ? static_cast<double>(n_i - arr_i) / static_cast<double>(n_i)
                  : 0.0;
  const std::int64_t end_ns = s.complete ? s.complete_ns : now_ns;
  r.fill_ms = static_cast<double>(end_ns - s.open_ns) / kNsPerMs;
  r.recover_ms = (recovered && s.complete)
                     ? static_cast<double>(now_ns - s.complete_ns) / kNsPerMs
                     : 0.0;
  const double pred = s.pred_fail;
  s.used = false;
  observe(r);
  long_pred_sum_ += pred;
}

void LossMonitor::resolve_missing(std::uint32_t block_id, std::uint8_t k,
                                  std::uint8_t n, std::int64_t now_ns) {
  BlockReport r;
  r.id = block_id;
  r.k = k;
  r.n = n;
  r.arrived = 0;
  r.arrived_data = 0;
  r.recovered = false;
  r.deadline_met = false;
  r.erasure = n > 0 ? 1.0 : 0.0;
  r.fill_ms = 0.0;
  r.recover_ms = 0.0;
  observe(r);
  // 整块无到达, 预测值只能按当前擦除率反推 (编码当时的 p 已无法得知).
  const double p = ema_fast_init_ ? ema_fast_ : 0.0;
  const int parity = static_cast<int>(n) - static_cast<int>(k);
  long_pred_sum_ += binom_ge(n, static_cast<std::uint8_t>(parity + 1), p);
  (void)now_ns;
}

void LossMonitor::observe(const BlockReport& r) {
  Counters& c = snap_.counters;
  c.blocks += 1;
  win_blocks_ += 1;
  long_blocks_ += 1;
  blocks_seen_ += 1;
  if (r.recovered) {
    c.blocks_recovered += 1;
  } else {
    c.blocks_lost += 1;
    win_blocks_lost_ += 1;
    long_blocks_lost_ += 1;
  }

  // 交付侧丢失: 块解出来了就等于一片都没丢 — FEC 把缺的数据片补回来了.
  // 这一行是 post_fec_loss 与 pre_fec_loss 的全部区别所在.
  const std::uint64_t data_lost =
      r.recovered ? 0
                  : static_cast<std::uint64_t>(r.k) -
                        static_cast<std::uint64_t>(
                            std::min<std::uint8_t>(r.arrived_data, r.k));
  c.data_shards_total += r.k;
  c.data_shards_lost += data_lost;
  c.shards_expected += r.n;
  c.shards_arrived += r.arrived;
  c.shards_erased += static_cast<std::uint64_t>(static_cast<int>(r.n) -
                                                static_cast<int>(r.arrived));
  win_data_total_ += r.k;
  win_data_lost_ += data_lost;

  if (r.fill_ms > 0.0) {
    fill_hist_.add(r.fill_ms);
  }
  if (r.recover_ms > 0.0) {
    recover_hist_.add(r.recover_ms);
  }

  if (!ema_fast_init_) {
    ema_fast_ = r.erasure;
    ema_slow_ = r.erasure;
    ema_fast_init_ = true;
    ema_slow_init_ = true;
  } else {
    ema_fast_ += cfg_.alpha_fast * (r.erasure - ema_fast_);
    ema_slow_ += cfg_.alpha_slow * (r.erasure - ema_slow_);
  }
}

void LossMonitor::roll_window(std::int64_t now_ns) {
  if (win_start_ns_ == 0) {
    win_start_ns_ = now_ns;
    long_start_ns_ = now_ns;
    return;
  }
  // 长窗: 模型比对必须有足够样本. 窗口内块数 >= 100 才发布,
  // 否则沿用上一次的值 — 把噪声喂给控制器就是自激的源头.
  // 游程估计与 5s 长窗解耦: 成簇时游程条数反而更少 (130 次丢失只凑出 26
  // 条游程), 按窗口重置会让它在最该起作用的场景里样本不足而永远不发布.
  if (run_count_ >= 8) {
    const double mean_run =
        static_cast<double>(run_sum_) / static_cast<double>(run_count_);
    const double p = std::min(0.999, std::max(1e-4, ema_slow_));
    const double expect_run = 1.0 / (1.0 - p);
    snap_.mean_loss_run = mean_run;
    snap_.burst_ratio = expect_run > 0.0 ? mean_run / expect_run : 0.0;
    if (run_count_ >= 128) {
      run_sum_ = 0;
      run_count_ = 0;
    }
  }

  if (now_ns - long_start_ns_ >= kLongWindowNs) {
    if (long_blocks_ >= 100) {
      snap_.observed_fail = static_cast<double>(long_blocks_lost_) /
                            static_cast<double>(long_blocks_);
      snap_.predicted_fail = long_pred_sum_ / static_cast<double>(long_blocks_);
    }
    long_blocks_ = 0;
    long_blocks_lost_ = 0;
    long_pred_sum_ = 0.0;
    long_start_ns_ = now_ns;
  }

  if (now_ns - win_start_ns_ < kOneSecNs) {
    return;
  }
  if (win_data_total_ > 0) {
    snap_.post_fec_loss = static_cast<double>(win_data_lost_) /
                          static_cast<double>(win_data_total_);
  }
  win_blocks_ = 0;
  win_blocks_lost_ = 0;
  win_data_total_ = 0;
  win_data_lost_ = 0;
  win_start_ns_ = now_ns;
}

void LossMonitor::on_remote(const RemoteSample& s) {
  // shards == 0 的含义是"这份样本没有带来新观测", 不是"擦除率是 0".
  // 这两者混起来的后果很具体: 反馈被丢了几份时, 发送侧会周期性地相信
  // "擦除率 0%", 把冗余降到 0, 然后被下一份真样本打回去 — 倍率变成方波.
  if (s.shards == 0) {
    return;
  }
  const double p = std::min(0.999, std::max(0.0, s.erasure));

  // 增益按证据量给, 而不是按"收到了一份"给:
  //
  // α = 1 − exp(−shards / W)
  //
  // 这个式子的性质是"等效时间常数 = W 片, 与反馈频率无关". 25ms 反馈一次
  // 是每份 α≈0.07, 1s 反馈一次是每份 α≈0.94, 两者对同一条链路的跟踪速度
  // 一样. 用固定 α 做不到这一点: 固定 α 下反馈越勤, 控制器越快也越抖,
  // 而"抖动"在这个系统里的代价是倍率来回跳, 不是性能差一点.
  const double a_fast = 1.0 - std::exp(-static_cast<double>(s.shards) / 64.0);
  const double a_slow = 1.0 - std::exp(-static_cast<double>(s.shards) / 512.0);

  if (!ema_fast_init_) {
    ema_fast_ = p;
    ema_slow_ = p;
    ema_fast_init_ = true;
    ema_slow_init_ = true;
  } else {
    ema_fast_ += a_fast * (p - ema_fast_);
    ema_slow_ += a_slow * (p - ema_slow_);
  }
  remote_blocks_ += s.blocks;

  if (s.mean_run > 0.0) {
    const double pp = std::min(0.999, std::max(1e-4, ema_slow_));
    const double expect_run = 1.0 / (1.0 - pp);
    snap_.mean_loss_run = s.mean_run;
    snap_.burst_ratio = expect_run > 0.0 ? s.mean_run / expect_run : 0.0;
  }
  // 让紧跟着读 snapshot() 的调用方看到新值 —
  // 否则"决策已经变了, 面板还是旧的",
  // 而那种不一致会让人怀疑控制器, 实际是读取顺序的问题.
  snap_.pre_fec_loss = ema_fast_;
  snap_.pre_fec_loss_slow = ema_slow_;
}

void LossMonitor::on_bytes(std::uint64_t payload, std::uint64_t wire) {
  snap_.counters.payload_bytes += payload;
  snap_.counters.wire_bytes += wire;
}

void LossMonitor::tick(std::int64_t now_ns) {
  roll_window(now_ns);

  // 停码必须要求"持续": 只看快 EWMA 的话, 单个块擦除 50% 就能把快线推过 25%,
  // 于是每一秒都重新续期 2s, 停码永不解除 (第一版就这么错了).
  //
  // 样本数取两侧之和: 发送侧一条本地块都没结算过, 用 blocks_seen_ 判"见过
  // 足够多块"会让停码在这条路径上永远不生效 — 而它恰恰是唯一会走到这里的路径.
  const std::uint64_t evidence = blocks_seen_ + remote_blocks_;
  if (ema_fast_init_ && evidence >= 32 && ema_fast_ > cfg_.pause_loss &&
      ema_slow_ > cfg_.pause_loss) {
    pause_until_ns_ = now_ns + cfg_.pause_hold_ns;
  }
  if (last_adjust_ns_ != 0 &&
      now_ns - last_adjust_ns_ < cfg_.adjust_period_ns) {
    return;
  }
  last_adjust_ns_ = now_ns;

  if (now_ns < pause_until_ns_) {
    decision_.action = FecAction::kOff;
    decision_.parity = 0;
    decision_.overhead = 0.0;
    decision_.k = cfg_.k;
    decision_.predicted_fail = 1.0;
    decision_.paused = true;
    decision_.reason = "guard: erase>25% sustained, paused";
    return;
  }
  if (!ema_fast_init_ || cfg_.k == 0) {
    decision_.action = FecAction::kOff;
    decision_.paused = false;
    decision_.reason = "warmup";
    return;
  }

  const double p = ema_fast_;
  const int k = static_cast<int>(cfg_.k);
  int m = static_cast<int>(required_parity(cfg_.k, p, cfg_.target_fail));
  const bool burst = snap_.burst_ratio > cfg_.burst_ratio_limit;
  const char* reason = "adapt: solve p+target";
  if (burst) {
    // 擦除成簇时二项模型低估失效率, 按 boost 补偿, 但仍然受上限约束.
    m = static_cast<int>(std::ceil(static_cast<double>(m) * cfg_.burst_boost));
    reason = "adapt: clustered, ovh x1.5";
  }

  // m 是整数, k=6 时相邻档就是 17%, 死区按 overhead 做没有意义 — 会在两个
  // 相邻档之间来回翻. 改用迟滞: 加冗余立即生效, 减冗余要"再悲观 20% 也够用".
  if (have_parity_ && m < static_cast<int>(prev_parity_)) {
    const int hold = static_cast<int>(required_parity(
        cfg_.k, p * (1.0 + cfg_.decrease_margin), cfg_.target_fail));
    if (hold >= static_cast<int>(prev_parity_)) {
      m = prev_parity_;
      reason = "hold: hysteresis, cut needs p+20%";
    }
  }

  const int m_cap =
      static_cast<int>(std::floor(cfg_.max_overhead * static_cast<double>(k)));
  if (m > m_cap) {
    m = m_cap;
    reason = burst ? "cap: clustered at 50% ovh" : "cap: 50% ovh limit";
  }
  if (m < 0) {
    m = 0;
  }
  prev_parity_ = static_cast<std::uint8_t>(m);
  have_parity_ = true;

  decision_.action = FecAction::kAdaptive;
  decision_.paused = false;
  decision_.k = cfg_.k;
  decision_.parity = static_cast<std::uint8_t>(m);
  decision_.overhead = static_cast<double>(m) / static_cast<double>(k);
  decision_.predicted_fail = binom_ge(static_cast<std::uint8_t>(k + m),
                                      static_cast<std::uint8_t>(m + 1), p);
  decision_.reason = reason;
}

const Snapshot& LossMonitor::snapshot(std::int64_t now_ns) {
  roll_window(now_ns);
  snap_.pre_fec_loss = ema_fast_;
  snap_.pre_fec_loss_slow = ema_slow_;
  snap_.fill_p50_ms = fill_hist_.quantile(0.50);
  snap_.fill_p95_ms = fill_hist_.quantile(0.95);
  snap_.recover_p50_ms = recover_hist_.quantile(0.50);
  snap_.recover_p95_ms = recover_hist_.quantile(0.95);
  const Counters& c = snap_.counters;
  snap_.amplification = c.payload_bytes > 0
                            ? static_cast<double>(c.wire_bytes) /
                                  static_cast<double>(c.payload_bytes)
                            : 0.0;
  return snap_;
}

}  // namespace ga::metrics
