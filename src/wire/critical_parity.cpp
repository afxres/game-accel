#include <algorithm>
#include <cmath>
#include <cstring>
#include <utility>

#include "fec/block_codec.h"
#include "wire/block_link.h"
#include "wire/block_link_internal.h"

namespace ga::wire {

// ---------------------------------------------------------------------------
// 关键类的自适应副本数.

void CriticalParityController::configure(std::uint8_t max_m,
                                         std::uint16_t target_ppm,
                                         std::uint8_t initial_m) {
  // 关键类的硬上限是 3: 再多的副本换不来可用的链路, 只换来 5 倍带宽.
  max_m_ = std::min<std::uint8_t>(max_m, kCriticalMaxParity);
  target_ppm_ = target_ppm == 0 ? 1 : target_ppm;
  m_ = std::min<std::uint8_t>(initial_m, max_m_);
  have_base_ = false;
  clean_blocks_ = 0;
  last_change_ns_ = 0;
  have_sample_ = false;
  sample_p_ = 0.0;
  sample_burst_ = false;
  changes_ = 0;
  reason_ = "idle";
}

double CriticalParityController::threshold(std::uint8_t m) const {
  // 第 m 档够用的充要条件 (独立擦除): p^(m+1) <= q*, 即
  // p <= q*^(1/(m+1)). 返回右边这个边界.
  const double q = static_cast<double>(target_ppm_) / 1e6;
  return std::pow(q, 1.0 / (static_cast<double>(m) + 1.0));
}

void CriticalParityController::reset(std::uint64_t settled, const Feedback& fb,
                                     std::int64_t now_ns) {
  base_settled_ = settled;
  base_delivered_ = fb.crit_delivered;
  base_expected_ = fb.crit_expected;
  base_erased_ = fb.crit_erased;
  last_settled_ = settled;
  last_delivered_ = fb.crit_delivered;
  last_erased_ = fb.crit_erased;
  have_base_ = true;
  win_start_ns_ = now_ns;
}

void CriticalParityController::skip_interval(std::uint64_t settled,
                                             const Feedback& fb,
                                             std::int64_t now_ns) {
  clean_blocks_ = 0;
  reset(settled, fb, now_ns);
}

bool CriticalParityController::update(std::uint64_t settled, const Feedback& fb,
                                      std::int64_t now_ns) {
  if (!have_base_) {
    reset(settled, fb, now_ns);
    reason_ = "idle";
    return false;
  }
  if (settled <= last_settled_ || fb.crit_delivered < last_delivered_ ||
      fb.crit_erased < last_erased_ || fb.crit_expected < base_expected_) {
    return false;
  }
  const std::uint64_t new_blocks = settled - last_settled_;
  const bool clean = fb.crit_delivered - last_delivered_ == new_blocks &&
                     fb.crit_erased == last_erased_;
  clean_blocks_ = clean ? clean_blocks_ + new_blocks : 0;
  last_settled_ = settled;
  last_delivered_ = fb.crit_delivered;
  last_erased_ = fb.crit_erased;

  // 累计量的差分会覆盖丢失的反馈. 1→0 用独立的连续干净块计数, 旧擦除
  // 不应一直留在判据里.
  constexpr std::int64_t kDwellNs = 2'500'000'000;
  const std::int64_t dwell = now_ns - last_change_ns_;
  if (m_ == 1 && clean_blocks_ >= 500 && dwell >= kDwellNs) {
    m_ = 0;
    sample_p_ = 0.0;
    sample_burst_ = false;
    have_sample_ = true;
    ++changes_;
    reason_ = "downgrade";
    clean_blocks_ = 0;
    last_change_ns_ = now_ns;
    reset(settled, fb, now_ns);
    return true;
  }

  const std::uint64_t d_settled =
      settled > base_settled_ ? settled - base_settled_ : 0;
  const std::uint32_t d_delivered = fb.crit_delivered > base_delivered_
                                        ? fb.crit_delivered - base_delivered_
                                        : 0;
  const std::uint64_t d_expected =
      fb.crit_expected > base_expected_ ? fb.crit_expected - base_expected_ : 0;
  const std::uint64_t d_erased =
      fb.crit_erased > base_erased_ ? fb.crit_erased - base_erased_ : 0;

  const std::uint64_t n = static_cast<std::uint64_t>(m_) + 1;
  const std::uint64_t lost =
      d_settled > d_delivered ? d_settled - d_delivered : 0;

  // 快升必须排在证据门槛前面. 它的门槛是"≤20 块里丢 ≥3", 本身已经排除了
  // 噪声; 而 100 块的主口径在低速业务 (10 pps) 上要等 10 秒 — 那段时间每个
  // 关键包都在裸奔, 正是最该保护的开局. 旧版固定 m=3 掩盖了这条路径不可达.
  // 跳到几档照常走阈值阶梯: 3/20 已经等于 15% 丢包, 本来就该到满档.
  if (d_settled <= 20 && lost >= 3 && m_ < max_m_) {
    const double q_fast =
        static_cast<double>(lost) / static_cast<double>(d_settled);
    const double p_fast =
        std::pow(q_fast, 1.0 / (static_cast<double>(m_) + 1.0));
    std::uint8_t target = std::min<std::uint8_t>(
        max_m_, static_cast<std::uint8_t>(std::max<unsigned>(2, m_ + 1u)));
    while (target < max_m_ && p_fast > threshold(target)) {
      ++target;
    }
    if (target > m_) {
      m_ = target;
      sample_p_ = p_fast;
      sample_burst_ = false;
      have_sample_ = true;
      ++changes_;
      reason_ = "fast";
      clean_blocks_ = 0;
      last_change_ns_ = now_ns;
      reset(settled, fb, now_ns);
      return true;
    }
  }

  const bool enough =
      d_settled >= 100 || (d_expected >= 4 * n && d_settled >= 50);
  const bool expired =
      now_ns - win_start_ns_ >= 60'000'000'000 ||
      ((lost > 0 || d_erased > 0) && now_ns - win_start_ns_ >= 10'000'000'000);
  if (!enough) {
    if (expired) {
      reset(settled, fb, now_ns);
    }
    reason_ = "wait";
    return false;
  }

  const double q_obs =
      d_settled > 0 ? static_cast<double>(lost) / static_cast<double>(d_settled)
                    : 0.0;
  const double p_shard = d_expected > 0 ? static_cast<double>(d_erased) /
                                              static_cast<double>(d_expected)
                                        : 0.0;
  // 交付对账能看见"整块全丢", 但它的分辨率很低: 100 块里丢 1 块就是 1%,
  // 而目标量级是 0.1%. 少于 3 块时不拿它做反解 — 否则一次随机丢块会把 p
  // 抬到 20%, 直接跳满档. 片级统计没有这个问题 (每块 n 片, 样本多一个量级).
  const bool deliver_evidence = lost >= 3;
  const double p_from_deliver =
      (deliver_evidence && q_obs > 0.0)
          ? std::pow(q_obs, 1.0 / (static_cast<double>(m_) + 1.0))
          : 0.0;
  const double p = std::max(p_shard, p_from_deliver);
  const double predicted = std::pow(p_shard, static_cast<double>(m_) + 1.0);
  // 突发: 实测整块失效率明显高于独立假设, 说明副本可能一起丢.
  const bool bursty =
      m_ > 0 && deliver_evidence && q_obs >= 0.005 && q_obs > predicted * 2.0;
  sample_p_ = p;
  sample_burst_ = bursty;
  have_sample_ = true;

  // 最短停留 2.5s: 每份反馈都改档会让形状一直在变, 而接收侧的观测窗口
  // (100 块) 本来就跨好几秒 — 改得比样本快就是在追自己的尾巴.
  if (dwell < kDwellNs) {
    reason_ = "dwell";
    return false;
  }

  // 升档: 可以一次跳多级 (p 0.5 时 0→3 一步到位). 降档刻意只走一级,
  // 因为"其实没那么糟"永远比"确实很糟"更容易是估计噪声.
  const double scale = bursty ? 0.5 : 1.0;
  std::uint8_t target = m_;
  while (target < max_m_ && p > threshold(target) * scale) {
    ++target;
  }
  if (target > m_) {
    m_ = target;
    ++changes_;
    reason_ = bursty ? "burst-up" : "raise";
    clean_blocks_ = 0;
    last_change_ns_ = now_ns;
    reset(settled, fb, now_ns);
    return true;
  }

  // 降档: 用一半阈值做迟滞. 1→0 还要求连续 500 块**全无丢失** — 少一份
  // 副本是唯一会改变线上形状的动作, 它需要比"大概干净"强得多的证据.
  if (m_ > 1 && !bursty &&
      p < threshold(static_cast<std::uint8_t>(m_ - 1)) * 0.5) {
    --m_;
    ++changes_;
    reason_ = "downgrade";
    clean_blocks_ = 0;
    last_change_ns_ = now_ns;
    reset(settled, fb, now_ns);
    return true;
  }

  if (expired) {
    reset(settled, fb, now_ns);
    reason_ = "expire";
    return false;
  }
  reason_ = m_ == 1 ? "hold-0" : (bursty ? "hold-burst" : "hold");
  return false;
}

BlockConfig make_critical_config(const BlockConfig& stream_cfg) {
  BlockConfig c = stream_cfg;
  c.cls = fec::kClassCritical;
  // k=1: 整份密文就是一片, 任何一片 (含校验片) 都能重建整块.
  c.k = 1;
  // m 取到协商上限: 这一档"发满"就是 4 副本. 低丢包时实际用几份由
  // CriticalParityController 决定, 见 make_adaptive_critical_config.
  c.max_m = stream_cfg.max_m < kCriticalMaxParity ? stream_cfg.max_m
                                                  : kCriticalMaxParity;
  c.m = c.max_m;
  // 不攒批. 攒批省的是片头, 而这里片头只有 11 字节.
  c.eager = true;
  c.block_delay_ns = 0;
  // 交织关掉. 4 片本来就是 4 份独立可用的副本, 交织只会把它们在线上摊得更开,
  // 让"最早到达的那一份"来得更晚 — 正好与这一档的目标相反.
  c.interleave = 1;
  c.adaptive_interleave = false;
  // 校验片之间默认隔 1ms (由协商的 crit-gap 覆盖). 一起发时它们会整组落进
  // 同一次突发丢包; 错开 1ms 把突发拆开, 代价是首片丢了最晚多等 m*1ms.
  c.parity_gap_ns = kCriticalParityGapNs;
  // 下限调小: k=1 时"切几片"已由 k 定死, 下限只剩"补多少零".
  // 留 64 会让一个 12 字节的输入包变成 4×75 字节, 比该有的开销贵一倍.
  c.shard_min = 16;
  return c;
}

BlockConfig make_adaptive_critical_config(const BlockConfig& stream_cfg,
                                          std::int64_t parity_gap_ns) {
  BlockConfig c = make_critical_config(stream_cfg);
  // 起点是 0 份校验. 干净链路上的行为必须与直通完全一致 — 一份数据, 一份
  // 载荷; 只有控制环观测到丢包之后才加副本. 这是"低丢包不加税"的唯一实现,
  // 也是和旧版固定 4 副本最大的区别.
  c.m = 0;
  c.parity_gap_ns = parity_gap_ns;
  return c;
}

}  // namespace ga::wire
