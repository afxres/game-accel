#include <cstdint>

#include "doctest.h"
#include "wire/rtt_threshold.h"

using ga::wire::RttThresholdConfig;
using ga::wire::RttThresholdModel;
using ga::wire::RttThresholdSampleResult;

namespace {
constexpr std::int64_t kMs = 1'000'000;
}

TEST_CASE("RttThresholdModel: 16 样本最小值基线, mdev 与阈值公式") {
  RttThresholdModel m;
  RttThresholdConfig c;
  c.rtt_slack_ns = 20 * kMs;
  c.jitter_k = 4.0;
  c.jitter_cap_ratio = 3.0;
  c.frame_ser_cap_ns = 6 * kMs;
  m.configure(c, 0);
  CHECK_FALSE(m.have_rtt());
  CHECK(m.threshold_ns(1'000'000.0, 0) == 0);
  CHECK(m.mdev_ms() == doctest::Approx(-1.0));

  const auto r1 = m.add_sample(100 * kMs, 0, true, 1'000'000.0, 0);
  CHECK(r1.base_ns == 100 * kMs);
  CHECK(r1.threshold_ns == 120 * kMs);
  CHECK_FALSE(r1.high);
  CHECK(m.mdev_ms() == doctest::Approx(-1.0));

  const auto r2 = m.add_sample(110 * kMs, 100 * kMs, true, 1'000'000.0, 0);
  CHECK(r2.base_ns == 100 * kMs);
  CHECK(r2.threshold_ns == 120 * kMs);
  CHECK(m.mdev_ms() == doctest::Approx(5.0));
  // 第二个样本才建立 jitter = |110-100| = 10ms, 本次阈值仍用旧 jitter.
  CHECK(m.jitter_ns() == 10 * kMs);

  const auto r3 = m.add_sample(120 * kMs, 200 * kMs, true, 1'000'000.0, 0);
  // 4 * jitter = 40ms > slack 20ms; 阈值用 100ms 基线和旧 jitter.
  CHECK(r3.threshold_ns == 140 * kMs);
  CHECK_FALSE(r3.high);
  CHECK(m.mdev_ms() == doctest::Approx(8.1649658));

  // 串行化项封顶 6ms: 1Mbps 下 1500B 理论 12ms, 只加 6ms.
  CHECK(m.threshold_ns(1'000'000.0, 1500) == 146 * kMs);
  CHECK(m.base_threshold_ns(1'000'000.0, 1500) == 126 * kMs);
}

TEST_CASE("RttThresholdModel: 活跃期高样本不参与 jitter, 基础阈值判干净线") {
  RttThresholdModel m;
  RttThresholdConfig c;
  c.rtt_slack_ns = 20 * kMs;
  c.jitter_k = 4.0;
  m.configure(c, 0);
  // 先建立 jitter = 5ms.
  m.add_sample(100 * kMs, 0, true, 1'000'000.0, 0);
  m.add_sample(105 * kMs, 100 * kMs, true, 1'000'000.0, 0);
  CHECK(m.jitter_ns() == 5 * kMs);
  // 基础阈值 120ms; 活跃期 130ms 越线, 不是 jitter 合格样本.
  const auto high = m.add_sample(130 * kMs, 200 * kMs, true, 1'000'000.0, 0);
  CHECK(high.high);
  CHECK_FALSE(high.jitter_eligible);
  CHECK(m.jitter_ns() == 5 * kMs);
  // 下一个 102ms 虽然不高, 但前一个样本不合格, 不更新 jitter.
  const auto low = m.add_sample(102 * kMs, 300 * kMs, true, 1'000'000.0, 0);
  CHECK_FALSE(low.high);
  CHECK(low.jitter_eligible);
  CHECK(m.jitter_ns() == 5 * kMs);
  // 再下一个 104ms 与 102ms 都是合格样本, 才更新 jitter.
  m.add_sample(104 * kMs, 400 * kMs, true, 1'000'000.0, 0);
  CHECK(m.jitter_ns() == (7 * 5 + 2) * kMs / 8);
}

TEST_CASE("RttThresholdModel: reset_transient 清窗口但保留 jitter") {
  RttThresholdModel m;
  RttThresholdConfig c;
  c.rtt_slack_ns = 20 * kMs;
  m.configure(c, 0);
  m.add_sample(100 * kMs, 0, true, 1'000'000.0, 0);
  m.add_sample(110 * kMs, 100 * kMs, true, 1'000'000.0, 0);
  CHECK(m.jitter_ns() == 10 * kMs);
  m.reset_transient(200 * kMs);
  CHECK_FALSE(m.have_rtt());
  CHECK(m.have_jitter());
  CHECK(m.jitter_ns() == 10 * kMs);
  CHECK(m.mdev_ms() == doctest::Approx(-1.0));
  const auto r = m.add_sample(120 * kMs, 300 * kMs, true, 1'000'000.0, 0);
  CHECK(r.base_ns == 120 * kMs);
  // 4 * jitter = 40ms, 仍高于 slack 20ms.
  CHECK(r.threshold_ns == 160 * kMs);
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
  RttThresholdModel unconfigured;
  const auto r2 = unconfigured.add_sample(100 * kMs, 0, true, 1'000'000.0, 0);
  CHECK_FALSE(unconfigured.have_rtt());
  CHECK(r2.base_ns == 0);
}

TEST_CASE("RttThresholdModel: 长期方差小立即响应, 长期方差大弱化近期变化") {
  RttThresholdConfig c;
  c.rtt_slack_ns = 5 * kMs;
  c.long_min_samples = 8;
  c.long_sigma_floor_ns = 1 * kMs;
  c.long_sigma_k = 4.0;
  c.shift_min_delta_ns = 100 * kMs;

  RttThresholdModel stable;
  stable.configure(c, 0);
  for (int i = 0; i < 20; ++i) {
    const std::int64_t rtt = (i % 2 == 0 ? 100 : 102) * kMs;
    stable.add_sample(rtt, i * 100 * kMs, true, 1'000'000.0, 0);
  }
  CHECK(stable.long_ready());
  CHECK(stable.long_sigma_ns() < 2 * kMs);
  const auto stable_high =
      stable.add_sample(110 * kMs, 2000 * kMs, true, 1'000'000.0, 0);
  // 长期稳定时余量窄: 110ms 超过 ~106ms 阈值, 立即判越线.
  CHECK(stable_high.high);

  RttThresholdModel noisy;
  noisy.configure(c, 0);
  for (int i = 0; i < 20; ++i) {
    const std::int64_t rtt = (i % 2 == 0 ? 80 : 120) * kMs;
    noisy.add_sample(rtt, i * 100 * kMs, true, 1'000'000.0, 0);
  }
  CHECK(noisy.long_ready());
  CHECK(noisy.long_sigma_ns() > 20 * kMs);
  const auto noisy_sample =
      noisy.add_sample(110 * kMs, 2000 * kMs, true, 1'000'000.0, 0);
  // 长期高方差时余量被放宽到 ~200ms, 110ms 不触发.
  CHECK_FALSE(noisy_sample.high);
}

TEST_CASE("RttThresholdModel: 持续路径漂移会重基线, 不长期卡在旧阈值") {
  RttThresholdConfig c;
  c.rtt_slack_ns = 20 * kMs;
  c.long_min_samples = 8;
  c.shift_min_delta_ns = 10 * kMs;
  c.shift_hold_ns = 1'000 * kMs;

  RttThresholdModel m;
  m.configure(c, 0);
  std::int64_t t = 0;
  for (int i = 0; i < 20; ++i) {
    m.add_sample(100 * kMs, t, true, 1'000'000.0, 0);
    t += 100 * kMs;
  }
  CHECK(m.long_ready());
  CHECK(m.long_median_ns() == 100 * kMs);

  for (int i = 0; i < 40; ++i) {
    m.add_sample(150 * kMs, t, true, 1'000'000.0, 0);
    t += 100 * kMs;
  }
  CHECK(m.base_ns() == 150 * kMs);
  CHECK(m.long_ready());
  CHECK(m.long_median_ns() == 150 * kMs);
  CHECK(m.threshold_ns(1'000'000.0, 0) >= 170 * kMs);
}

TEST_CASE("RttThresholdModel: 单个低样本不把 base 拉崩") {
  RttThresholdConfig c;
  c.rtt_slack_ns = 20 * kMs;
  c.long_min_samples = 8;
  c.long_sigma_floor_ns = 1 * kMs;
  c.outlier_k = 3.0;

  RttThresholdModel m;
  m.configure(c, 0);
  for (int i = 0; i < 20; ++i) {
    const std::int64_t rtt = (i % 2 == 0 ? 100 : 102) * kMs;
    m.add_sample(rtt, i * 100 * kMs, true, 1'000'000.0, 0);
  }
  CHECK(m.long_ready());
  const auto low =
      m.add_sample(50 * kMs, 2000 * kMs, true, 1'000'000.0, 0);
  CHECK_FALSE(low.high);
  // 长期中位数 ~101ms, sigma ~1.5ms, 离群下限 ~96ms; 不能被 50ms 拉低.
  CHECK(low.base_ns >= 90 * kMs);
  CHECK(m.threshold_ns(1'000'000.0, 0) >= 110 * kMs);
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
    m.add_sample(100 * kMs, t, true, 1'000'000.0, 0);
    t += 100 * kMs;
  }
  CHECK(m.long_ready());
  CHECK(m.long_median_ns() == 100 * kMs);
  // 跳过 10s 后喂 8 个新水平样本, 旧窗口样本全部过期.
  t += 10'000 * kMs;
  for (int i = 0; i < 8; ++i) {
    m.add_sample(200 * kMs, t, true, 1'000'000.0, 0);
    t += 100 * kMs;
  }
  CHECK(m.long_ready());
  CHECK(m.long_median_ns() == 200 * kMs);
}
