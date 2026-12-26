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

TEST_CASE("RateProbe: 高丢包空窗不退让, 断流只退一次") {
  RateProbe p;
  RateProbeConfig c;
  c.initial_bps = 2'000'000.0;
  c.min_bps = 100'000.0;
  c.max_bps = 0.0;
  p.configure(c, 0);
  p.on_rtt_sample(10 * kMs, 0, true);
  // 400ms 的 PONG 空窗在高丢包链路上很常见: 只冻结抬速, 不能乘性退让.
  p.on_feedback(500 * kMs, true, true, false, 0.0, 0, 0);
  CHECK(p.stats().backed_off == 0);
  CHECK(p.rate_bps() == doctest::Approx(2'000'000.0));
  // 超过 rtt_lost_ns (1.5s) 仍无样本才退让一次; 同一段无样本期不重复退让.
  p.on_feedback(1'600 * kMs, true, true, false, 0.0, 0, 0);
  CHECK(p.stats().backed_off == 1);
  CHECK(p.rate_bps() == doctest::Approx(1'000'000.0));
  p.on_feedback(1'800 * kMs, true, true, false, 0.0, 0, 0);
  p.on_feedback(3'500 * kMs, true, true, false, 0.0, 0, 0);
  CHECK(p.stats().backed_off == 1);
  // 新样本恢复后再断流是新的一段, 应重新允许退让.
  p.on_rtt_sample(10 * kMs, 4'000 * kMs, true);
  p.on_feedback(5'600 * kMs, true, true, false, 0.0, 0, 0);
  CHECK(p.stats().backed_off == 2);
}

TEST_CASE("RateProbe: 路径抖动计入阈值, 不把常态摆动当拥塞") {
  RateProbe p;
  RateProbeConfig c;
  c.initial_bps = 4'000'000.0;
  c.min_bps = 100'000.0;
  c.max_bps = 0.0;
  c.threshold.rtt_slack_ns = 20 * kMs;
  p.configure(c, 0);
  // 100ms 基线 + 20ms 抖动: 固定余量会把 140ms 判成越线; 先由一个干净样本
  // 对学到 20ms 抖动, 阈值应放宽到 180ms, 后续 140ms 不再越线.
  p.on_rtt_sample(100 * kMs, 0, true);
  p.on_rtt_sample(120 * kMs, 100 * kMs, true);
  CHECK(p.stats().backed_off == 0);
  CHECK(p.stats().rtt_jitter_ms == doctest::Approx(20.0));
  CHECK(p.stats().rtt_mdev_ms == doctest::Approx(10.0));
  CHECK(p.rtt_threshold_ns() > 150 * kMs);
  const double after_learn = p.rate_bps();
  for (int i = 0; i < 10; ++i) {
    const std::int64_t t = (200 + i * 100) * kMs;
    p.on_rtt_sample(((i % 2) == 0 ? 100 : 140) * kMs, t, true);
  }
  CHECK(p.stats().backed_off == 0);
  CHECK(p.rate_bps() >= after_learn);
  // 高出抖动包络的持续排队仍然会乘性退让.
  p.on_rtt_sample(400 * kMs, 1'500 * kMs, true);
  p.on_rtt_sample(400 * kMs, 1'600 * kMs, true);
  CHECK(p.stats().backed_off >= 1);
}

TEST_CASE("RateProbe: 高丢包 + 抖动链路不退让到地板") {
  RateProbe p;
  RateProbeConfig c;
  c.initial_bps = 4'000'000.0;
  c.min_bps = 256'000.0;
  c.max_bps = 0.0;
  c.threshold.rtt_slack_ns = 20 * kMs;
  p.configure(c, 0);
  // 10Hz 采样, 每 10 拍丢 3 个 PONG; RTT 在 120..140ms 间摆动.
  for (int tick = 0; tick < 600; ++tick) {
    const std::int64_t t = tick * 100 * kMs;
    if ((tick % 10) >= 3) {
      const std::int64_t rtt = (120 + (tick % 5) * 5) * kMs;
      p.on_rtt_sample(rtt, t, true);
    }
    p.on_feedback(t, true, true, false, 0.0, 0, 0);
  }
  CHECK(p.stats().backed_off == 0);
  CHECK(p.rate_bps() > 2'000'000.0);
}

TEST_CASE("RateProbe: 空载 RTT 越线不暂停也不阻塞抬速") {
  RateProbe p;
  RateProbeConfig c;
  c.initial_bps = 4'000'000.0;
  c.min_bps = 100'000.0;
  c.max_bps = 0.0;
  p.configure(c, 0);
  p.on_rtt_sample(10 * kMs, 0, false);
  p.on_rtt_sample(300 * kMs, 100 * kMs, false);
  CHECK(p.stats().backed_off == 0);
  CHECK_FALSE(p.paused(100 * kMs));
  CHECK_FALSE(p.congested(100 * kMs));
  // 空载尖刺不更新 last_high: 紧接着的干净样本 + 有积压的反馈应能抬速.
  p.on_rtt_sample(10 * kMs, 200 * kMs, true);
  p.on_feedback(250 * kMs, true, true, false, 0.0, 0, 0);
  CHECK(p.rate_bps() > 4'000'000.0);
}

TEST_CASE("RateProbe: 未配置调用安全且抬速被上限夹住") {
  RateProbe p;
  p.note_congestion(100);
  p.on_rtt_sample(10, 20, true);
  p.on_feedback(30, true, true, true, 1000.0, 0, 0);
  CHECK(p.rate_bps() == 0.0);
  CHECK_FALSE(p.congested(30));
  CHECK_FALSE(p.paused(30));
  CHECK(p.rtt_threshold_ns() == 0);

  RateProbeConfig c;
  c.initial_bps = 1'000'000.0;
  c.min_bps = 100'000.0;
  c.max_bps = 1'100'000.0;
  RateProbe q;
  q.configure(c, 0);
  CHECK(q.rate_bps() == doctest::Approx(1'000'000.0));
  q.on_rtt_sample(10 * kMs, 0, true);
  q.on_feedback(200 * kMs, true, true, false, 0.0, 0, 0);
  CHECK(q.rate_bps() == doctest::Approx(1'100'000.0));  // 抬速被上限夹住
  q.note_congestion(300 * kMs);
  CHECK(q.rate_bps() < 1'100'000.0);
}
