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
