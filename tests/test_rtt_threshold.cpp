#include <algorithm>
#include <array>
#include <cstdint>

#include "doctest.h"
#include "wire/rtt_threshold.h"

using ga::wire::RttThresholdConfig;
using ga::wire::RttThresholdModel;
using ga::wire::RttThresholdSampleResult;

namespace {
constexpr std::int64_t kMs = 1'000'000;
}

TEST_CASE("RttThresholdModel: 启动用 16 样本最小值, 长期包络就绪后用 P5/P95") {
  RttThresholdModel m;
  RttThresholdConfig c;
  c.rtt_slack_ns = 20 * kMs;
  c.frame_ser_cap_ns = 6 * kMs;
  c.long_min_samples = 8;
  m.configure(c, 0);
  CHECK_FALSE(m.have_rtt());
  CHECK_FALSE(m.have_jitter());
  CHECK(m.jitter_ms() == doctest::Approx(-1.0));
  CHECK(m.threshold_ns(1'000'000.0, 0) == 0);
  CHECK(m.mdev_ms() == doctest::Approx(-1.0));

  const auto r1 = m.add_sample(100 * kMs, 0, false, 1'000'000.0, 0);
  CHECK(r1.base_ns == 100 * kMs);
  CHECK(r1.peak_ns == 100 * kMs);
  CHECK(r1.threshold_ns == 120 * kMs);
  CHECK_FALSE(r1.high);
  CHECK_FALSE(m.have_jitter());
  CHECK(m.jitter_ms() == doctest::Approx(-1.0));
  CHECK(m.mdev_ms() == doctest::Approx(-1.0));

  const auto r2 = m.add_sample(110 * kMs, 100 * kMs, false, 1'000'000.0, 0);
  CHECK(r2.base_ns == 100 * kMs);
  CHECK(r2.threshold_ns == 120 * kMs);
  CHECK_FALSE(r2.high);
  CHECK(m.mdev_ms() == doctest::Approx(5.0));
  // 第二个样本才建立 jitter = |110-100| = 10ms; jitter 只作诊断.
  CHECK(m.have_jitter());
  CHECK(m.jitter_ns() == 10 * kMs);
  CHECK(m.jitter_ms() == doctest::Approx(10.0));

  // 补满 bootstrap: 历史里有一个 110ms 样本, P5=100ms, P95=110ms.
  for (int i = 2; i < 8; ++i) {
    m.add_sample(100 * kMs, i * 100 * kMs, false, 1'000'000.0, 0);
  }
  CHECK(m.long_ready());
  const auto r = m.add_sample(100 * kMs, 800 * kMs, false, 1'000'000.0, 0);
  CHECK(r.base_ns == 100 * kMs);
  CHECK(r.peak_ns == 110 * kMs);
  CHECK(r.threshold_ns == 130 * kMs);
  CHECK(m.base_threshold_ns(1'000'000.0, 0) == 120 * kMs);
  // 串行化项封顶 6ms: 1Mbps 下 1500B 理论 12ms, 只加 6ms.
  CHECK(m.threshold_ns(1'000'000.0, 1500) == 136 * kMs);
  CHECK(m.base_threshold_ns(1'000'000.0, 1500) == 126 * kMs);
}

TEST_CASE("RttThresholdModel: 连续合格样本才建立 jitter, 零抖动有效") {
  RttThresholdModel m;
  RttThresholdConfig c;
  c.rtt_slack_ns = 20 * kMs;
  c.long_min_samples = 8;
  m.configure(c, 0);
  std::int64_t t = 0;
  m.add_sample(100 * kMs, t, true, 1'000'000.0, 0);
  CHECK(m.have_rtt());
  CHECK_FALSE(m.have_jitter());
  CHECK(m.jitter_ms() == doctest::Approx(-1.0));
  t += 100 * kMs;
  // 活跃期越线样本不合格, 与下一拍干净样本之间也不建立 jitter.
  const auto high = m.add_sample(300 * kMs, t, true, 1'000'000.0, 0);
  CHECK(high.high);
  CHECK_FALSE(high.jitter_eligible);
  CHECK_FALSE(m.have_jitter());
  CHECK(m.jitter_ms() == doctest::Approx(-1.0));
  t += 100 * kMs;
  const auto clean1 = m.add_sample(100 * kMs, t, true, 1'000'000.0, 0);
  CHECK(clean1.jitter_eligible);
  CHECK_FALSE(m.have_jitter());
  t += 100 * kMs;
  // 两个连续合格且相等: jitter 0.0ms 是合法值, 不是未知.
  const auto clean2 = m.add_sample(100 * kMs, t, true, 1'000'000.0, 0);
  CHECK(clean2.jitter_eligible);
  CHECK(m.have_jitter());
  CHECK(m.jitter_ms() == doctest::Approx(0.0));
  t += 100 * kMs;
  // 下一个合格样本的差值按 EWMA (alpha 1/8) 累加.
  m.add_sample(108 * kMs, t, true, 1'000'000.0, 0);
  CHECK(m.jitter_ms() == doctest::Approx(1.0));
}

TEST_CASE("RttThresholdModel: 0.8s 周期路径用 P95 高包络, base/thr 稳定不误判") {
  RttThresholdModel m;
  RttThresholdConfig c;
  c.rtt_slack_ns = 20 * kMs;
  c.frame_ser_cap_ns = 6 * kMs;
  c.long_min_samples = 20;
  m.configure(c, 0);
  // 0.8s 周期三角波: 100ms 采样, 幅度 78..122ms, 模拟线路周期性波动.
  const std::array<double, 8> wave = {100, 112, 122, 112,
                                      100, 88,  78,  88};
  std::int64_t min_base = 1'000 * kMs;
  std::int64_t max_base = 0;
  std::int64_t min_thr = 1'000 * kMs;
  std::int64_t max_thr = 0;
  int high_after_warmup = 0;
  for (int i = 0; i < 400; ++i) {
    const std::int64_t rtt =
        static_cast<std::int64_t>(wave[i % 8] * kMs);
    const auto r = m.add_sample(rtt, i * 100 * kMs, true, 1'000'000.0, 0);
    if (i >= 40) {
      CHECK_FALSE(r.high);
      if (r.high) {
        ++high_after_warmup;
      }
      min_base = std::min(min_base, r.base_ns);
      max_base = std::max(max_base, r.base_ns);
      min_thr = std::min(min_thr, r.threshold_ns);
      max_thr = std::max(max_thr, r.threshold_ns);
    }
  }
  CHECK(m.long_ready());
  CHECK(high_after_warmup == 0);
  // P5 落在低包络附近 (~80ms), P95 落在高包络 (~122ms), 不再跟着相位大摆.
  CHECK(min_base >= 75 * kMs);
  CHECK(max_base <= 90 * kMs);
  CHECK(max_base - min_base <= 10 * kMs);
  CHECK(min_thr >= 140 * kMs);
  CHECK(max_thr <= 145 * kMs);
  CHECK(max_thr - min_thr <= 3 * kMs);
}

TEST_CASE("RttThresholdModel: 活跃期高样本不污染包络, 低离群点不拉崩 base") {
  RttThresholdModel m;
  RttThresholdConfig c;
  c.rtt_slack_ns = 20 * kMs;
  c.long_min_samples = 8;
  m.configure(c, 0);
  std::int64_t t = 0;
  for (int i = 0; i < 20; ++i) {
    m.add_sample(100 * kMs, t, true, 1'000'000.0, 0);
    t += 100 * kMs;
  }
  CHECK(m.long_ready());
  // 1s 的 +60ms 突发拥塞: 每个样本都越线, 但不进长期窗口.
  for (int i = 0; i < 10; ++i) {
    const auto r = m.add_sample(160 * kMs, t, true, 1'000'000.0, 0);
    CHECK(r.high);
    t += 100 * kMs;
  }
  for (int i = 0; i < 20; ++i) {
    const auto r = m.add_sample(100 * kMs, t, true, 1'000'000.0, 0);
    CHECK_FALSE(r.high);
    CHECK(r.threshold_ns <= 121 * kMs);
    t += 100 * kMs;
  }
  CHECK(m.base_ns() == 100 * kMs);
  CHECK(m.peak_ns() == 100 * kMs);
  // 活跃期没越线的 115ms 样本也不进长期包络, 否则持续排队会慢慢把 P95 抬高.
  for (int i = 0; i < 80; ++i) {
    const auto r = m.add_sample(115 * kMs, t, true, 1'000'000.0, 0);
    CHECK_FALSE(r.high);
    CHECK(r.threshold_ns <= 121 * kMs);
    t += 100 * kMs;
  }
  CHECK(m.peak_ns() == 100 * kMs);
  // 单个 50ms 低样本不把 P5 拉低.
  const auto low = m.add_sample(50 * kMs, t, false, 1'000'000.0, 0);
  CHECK(low.base_ns >= 90 * kMs);
  CHECK(low.threshold_ns >= 110 * kMs);
}

TEST_CASE("RttThresholdModel: 空闲向上漂移才重基线, 向下漂移跟随更快") {
  RttThresholdModel m;
  RttThresholdConfig c;
  c.rtt_slack_ns = 20 * kMs;
  c.long_min_samples = 8;
  c.shift_min_delta_ns = 10 * kMs;
  c.shift_hold_ns = 1'000 * kMs;
  c.shift_down_hold_ns = 500 * kMs;
  m.configure(c, 0);
  std::int64_t t = 0;
  for (int i = 0; i < 20; ++i) {
    m.add_sample(100 * kMs, t, false, 1'000'000.0, 0);
    t += 100 * kMs;
  }
  CHECK(m.long_ready());
  // 活跃期整体漂到 150ms: 先当拥塞, 不重基线.
  for (int i = 0; i < 60; ++i) {
    const auto r = m.add_sample(150 * kMs, t, true, 1'000'000.0, 0);
    CHECK(r.high);
    t += 100 * kMs;
  }
  CHECK(m.base_ns() == 100 * kMs);
  CHECK(m.peak_ns() == 100 * kMs);
  // 同一水平改成空闲样本: 短窗满 32 个后持续 1s 才重基线到 150ms.
  for (int i = 0; i < 50; ++i) {
    m.add_sample(150 * kMs, t, false, 1'000'000.0, 0);
    t += 100 * kMs;
  }
  CHECK(m.base_ns() == 150 * kMs);
  CHECK(m.peak_ns() == 150 * kMs);
  const auto up_done = m.add_sample(150 * kMs, t, false, 1'000'000.0, 0);
  CHECK_FALSE(up_done.high);
  CHECK(up_done.threshold_ns == 170 * kMs);
  t += 100 * kMs;
  // 活跃期向下漂到 100ms: 排队不会让路径变快, 约 32 样本 + 0.5s 后重基线.
  for (int i = 0; i < 50; ++i) {
    m.add_sample(100 * kMs, t, true, 1'000'000.0, 0);
    t += 100 * kMs;
  }
  CHECK(m.base_ns() == 100 * kMs);
  CHECK(m.peak_ns() == 100 * kMs);
  const auto down_done = m.add_sample(100 * kMs, t, true, 1'000'000.0, 0);
  CHECK_FALSE(down_done.high);
  CHECK(down_done.threshold_ns == 120 * kMs);
}

TEST_CASE("RttThresholdModel: reset_transient 清窗口但保留 jitter 与长期包络") {
  RttThresholdModel m;
  RttThresholdConfig c;
  c.rtt_slack_ns = 20 * kMs;
  c.long_min_samples = 8;
  m.configure(c, 0);
  std::int64_t t = 0;
  for (int i = 0; i < 10; ++i) {
    const std::int64_t rtt = ((i % 2) == 0 ? 100 : 110) * kMs;
    m.add_sample(rtt, t, false, 1'000'000.0, 0);
    t += 100 * kMs;
  }
  CHECK(m.long_ready());
  CHECK(m.jitter_ns() == 10 * kMs);
  m.reset_transient(t);
  CHECK_FALSE(m.have_rtt());
  CHECK(m.have_jitter());
  CHECK(m.jitter_ns() == 10 * kMs);
  CHECK(m.mdev_ms() == doctest::Approx(-1.0));
  CHECK(m.threshold_ns(1'000'000.0, 0) == 0);
  const auto r = m.add_sample(120 * kMs, t, false, 1'000'000.0, 0);
  // 长期包络保留: P5=100ms, P95=110ms, 阈值 110+20=130ms.
  CHECK(r.base_ns == 100 * kMs);
  CHECK(r.peak_ns == 110 * kMs);
  CHECK(r.threshold_ns == 130 * kMs);
  CHECK_FALSE(r.high);
}

TEST_CASE("RttThresholdModel: PONG 长空窗恢复后冻结判定并重建包络") {
  RttThresholdModel m;
  RttThresholdConfig c;
  c.rtt_slack_ns = 20 * kMs;
  c.long_min_samples = 8;
  c.reacquire_gap_ns = 1'000 * kMs;
  c.reacquire_samples = 8;
  m.configure(c, 0);
  std::int64_t t = 0;
  for (int i = 0; i < 20; ++i) {
    m.add_sample(100 * kMs, t, true, 1'000'000.0, 0);
    t += 100 * kMs;
  }
  CHECK(m.long_ready());
  // 1s 空窗后路径已经漂到 150ms: 再捕获期间不判 high, 重建完包络才恢复.
  t += 5'000 * kMs;
  for (int i = 0; i < 8; ++i) {
    const auto r = m.add_sample(150 * kMs, t, true, 1'000'000.0, 0);
    CHECK_FALSE(r.high);
    t += 100 * kMs;
  }
  CHECK(m.long_ready());
  const auto r = m.add_sample(150 * kMs, t, true, 1'000'000.0, 0);
  CHECK_FALSE(r.high);
  CHECK(r.base_ns == 150 * kMs);
  CHECK(r.peak_ns == 150 * kMs);
  CHECK(r.threshold_ns == 170 * kMs);
}

TEST_CASE("RttThresholdModel: 非正样本和未配置被忽略") {
  RttThresholdModel m;
  RttThresholdConfig c;
  m.configure(c, 0);
  const auto r0 = m.add_sample(0, 0, true, 1'000'000.0, 0);
  CHECK_FALSE(m.have_rtt());
  CHECK(r0.base_ns == 0);
  CHECK(r0.threshold_ns == 0);
  const auto r1 = m.add_sample(-5 * kMs, 0, true, 1'000'000.0, 0);
  CHECK_FALSE(m.have_rtt());
  CHECK(r1.base_ns == 0);
  CHECK(r1.threshold_ns == 0);
  RttThresholdModel unconfigured;
  const auto r2 = unconfigured.add_sample(100 * kMs, 0, true, 1'000'000.0, 0);
  CHECK_FALSE(unconfigured.have_rtt());
  CHECK(r2.base_ns == 0);
}

TEST_CASE("RttThresholdModel: 超出 60s 窗口的旧样本不再影响长期统计") {
  RttThresholdConfig c;
  c.long_window_ns = 5'000 * kMs;
  c.long_min_samples = 8;
  c.rtt_slack_ns = 20 * kMs;

  RttThresholdModel m;
  m.configure(c, 0);
  std::int64_t t = 0;
  for (int i = 0; i < 20; ++i) {
    m.add_sample(100 * kMs, t, false, 1'000'000.0, 0);
    t += 100 * kMs;
  }
  CHECK(m.long_ready());
  CHECK(m.long_median_ns() == 100 * kMs);
  // 跳过 10s 后喂 8 个新水平样本, 旧窗口样本全部过期.
  t += 10'000 * kMs;
  for (int i = 0; i < 8; ++i) {
    m.add_sample(200 * kMs, t, false, 1'000'000.0, 0);
    t += 100 * kMs;
  }
  CHECK(m.long_ready());
  CHECK(m.long_median_ns() == 200 * kMs);
}
