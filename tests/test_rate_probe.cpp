#include <cstdint>

#include "doctest.h"
#include "wire/rate_probe.h"

using ga::wire::RateProbe;
using ga::wire::RateProbeConfig;

namespace {
constexpr std::int64_t kMs = 1'000'000;
}

TEST_CASE("RateProbe: 空闲或禁止抬速时不涨, 有积压且 RTT 干净才涨") {
  RateProbe p;
  RateProbeConfig c;
  c.initial_bps = 320'000.0;
  c.min_bps = 128'000.0;
  c.max_bps = 0.0;  // 不设硬上限
  p.configure(c, 0);
  CHECK(p.rate_bps() == doctest::Approx(320'000.0));
  p.on_rtt_sample(10 * kMs, 0, true);

  // 不允许抬速 / 没有 active 都不涨.
  p.on_feedback(200 * kMs, true, false, false, 0.0, 0, 0);
  CHECK(p.rate_bps() == doctest::Approx(320'000.0));
  p.on_feedback(400 * kMs, false, true, false, 0.0, 0, 0);
  CHECK(p.rate_bps() == doctest::Approx(320'000.0));

  // RTT 仍然新鲜 (400ms 边界内), active + allow_growth 才涨.
  p.on_feedback(400 * kMs, true, true, false, 0.0, 0, 0);
  CHECK(p.rate_bps() == doctest::Approx(392'000.0));

  // max_bps=0 时继续涨, 不被默认 200M 之外的硬顶压住.
  for (int i = 0; i < 20; ++i) {
    const std::int64_t t = (600 + i * 200) * kMs;
    p.on_rtt_sample(10 * kMs, t, true);
    p.on_feedback(t + 100 * kMs, true, true, false, 0.0, 0, 0);
  }
  CHECK(p.rate_bps() > 2'000'000.0);
}

TEST_CASE("RateProbe: max_bps 是硬上限, min_bps 是退让地板") {
  RateProbe p;
  RateProbeConfig c;
  c.initial_bps = 1'000'000.0;
  c.min_bps = 128'000.0;
  c.max_bps = 512'000.0;
  p.configure(c, 0);
  CHECK(p.rate_bps() == doctest::Approx(512'000.0));  // initial 被上限压住
  p.on_rtt_sample(10 * kMs, 0, true);
  p.on_feedback(200 * kMs, true, true, false, 0.0, 0, 0);
  CHECK(p.rate_bps() <= doctest::Approx(512'000.0));
  CHECK(p.rate_bps() >= doctest::Approx(128'000.0));

  // 严重越线乘性退让, 但不会低于 min_bps.
  for (int i = 0; i < 30; ++i) {
    p.note_congestion(300 * kMs + i * 200 * kMs);
  }
  CHECK(p.rate_bps() == doctest::Approx(128'000.0));
}

TEST_CASE("RateProbe: RTT 越线先暂停/削速, 连续或严重才退让, 空载不误伤") {
  RateProbe p;
  RateProbeConfig c;
  c.initial_bps = 4'000'000.0;
  c.min_bps = 100'000.0;
  c.max_bps = 0.0;
  p.configure(c, 0);
  p.on_rtt_sample(10 * kMs, 0, false);
  // 空载时路径自己的 RTT 抖动: 不削速, 不退让.
  p.on_rtt_sample(300 * kMs, 100 * kMs, false);
  CHECK(p.rate_bps() == doctest::Approx(4'000'000.0));
  CHECK(p.stats().backed_off == 0);
  CHECK_FALSE(p.congested(100 * kMs));

  // 有流量时单个严重越线直接退让并暂停, 保持期内不重复退让.
  p.on_rtt_sample(300 * kMs, 200 * kMs, true);
  CHECK(p.stats().backed_off == 1);
  CHECK(p.rate_bps() == doctest::Approx(2'000'000.0));
  CHECK(p.paused(200 * kMs));
  CHECK(p.congested(200 * kMs));
  p.on_rtt_sample(300 * kMs, 250 * kMs, true);
  CHECK(p.stats().backed_off == 1);

  // 抬速需要冷却时间过去且 RTT 恢复干净; 冷却内即使样本干净也不涨.
  const std::int64_t t_resume = 900 * kMs;
  p.on_rtt_sample(10 * kMs, t_resume, true);
  p.on_feedback(t_resume + 10 * kMs, true, true, false, 0.0, 0, 0);
  CHECK(p.rate_bps() == doctest::Approx(2'000'000.0));
}

TEST_CASE("RateProbe: RTT 样本断流且仍有流量时退让, 同一段只退一次") {
  RateProbe p;
  RateProbeConfig c;
  c.initial_bps = 2'000'000.0;
  c.min_bps = 100'000.0;
  c.max_bps = 0.0;
  p.configure(c, 0);
  p.on_rtt_sample(10 * kMs, 0, true);
  p.on_feedback(1000 * kMs, true, true, false, 0.0, 0, 0);
  CHECK(p.stats().backed_off == 1);
  CHECK(p.rate_bps() == doctest::Approx(1'000'000.0));
  // 同一次断流在恢复前不应每个 feedback 都退让.
  p.on_feedback(1200 * kMs, true, true, false, 0.0, 0, 0);
  CHECK(p.stats().backed_off == 1);
}
