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

TEST_CASE("RateProbe: 单样本 jitter 为 -1, 第二个合格样本才建立") {
  RateProbe p;
  RateProbeConfig c;
  c.initial_bps = 2'000'000.0;
  c.min_bps = 100'000.0;
  c.max_bps = 0.0;
  p.configure(c, 0);
  CHECK(p.stats().rtt_jitter_ms == doctest::Approx(-1.0));
  p.on_rtt_sample(100 * kMs, 0, false);
  CHECK(p.stats().have_rtt);
  CHECK(p.stats().rtt_jitter_ms == doctest::Approx(-1.0));
  p.on_rtt_sample(110 * kMs, 100 * kMs, false);
  CHECK(p.stats().rtt_jitter_ms == doctest::Approx(10.0));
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

TEST_CASE("RateProbe: 长期高包络吸收周期摆动, 抖动只作诊断") {
  RateProbe p;
  RateProbeConfig c;
  c.initial_bps = 4'000'000.0;
  c.min_bps = 100'000.0;
  c.max_bps = 0.0;
  c.threshold.rtt_slack_ns = 20 * kMs;
  c.threshold.long_min_samples = 8;
  p.configure(c, 0);
  // 100/140ms 周期摆动: 先空载喂满 bootstrap, 让 P95 高包络学到 140ms.
  for (int i = 0; i < 40; ++i) {
    const std::int64_t rtt = ((i % 2) == 0 ? 100 : 140) * kMs;
    p.on_rtt_sample(rtt, i * 100 * kMs, false);
  }
  CHECK(p.stats().rtt_jitter_ms == doctest::Approx(40.0));
  CHECK(p.stats().rtt_mdev_ms == doctest::Approx(20.0));
  CHECK(p.rtt_threshold_ns() >= 155 * kMs);
  CHECK(p.rtt_threshold_ns() <= 165 * kMs);
  const double after_learn = p.rate_bps();
  for (int i = 40; i < 100; ++i) {
    const std::int64_t rtt = ((i % 2) == 0 ? 100 : 140) * kMs;
    p.on_rtt_sample(rtt, i * 100 * kMs, true);
  }
  CHECK(p.stats().backed_off == 0);
  CHECK(p.rate_bps() >= after_learn);
  // 高出高包络的持续排队仍然会乘性退让; 单次不严重只削速.
  p.on_rtt_sample(180 * kMs, 10'000 * kMs, true);
  CHECK(p.stats().backed_off == 0);
  p.on_rtt_sample(100 * kMs, 10'100 * kMs, true);
  p.on_rtt_sample(180 * kMs, 10'200 * kMs, true);
  CHECK(p.stats().backed_off == 0);
  p.on_rtt_sample(180 * kMs, 10'300 * kMs, true);
  CHECK(p.stats().backed_off == 1);
  // 单个远超阈值 (peak + 3*queue_slack) 的尖刺直接退让.
  p.on_rtt_sample(400 * kMs, 12'000 * kMs, true);
  CHECK(p.stats().backed_off == 2);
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

TEST_CASE("RateProbe: 长 PONG 空窗后的再捕获期冻结越线与抬速") {
  RateProbe p;
  RateProbeConfig c;
  c.initial_bps = 4'000'000.0;
  c.min_bps = 100'000.0;
  c.max_bps = 0.0;
  c.threshold.rtt_slack_ns = 20 * kMs;
  c.threshold.long_min_samples = 8;
  c.threshold.reacquire_gap_ns = 1'000 * kMs;
  c.threshold.reacquire_samples = 8;
  p.configure(c, 0);
  p.on_rtt_sample(100 * kMs, 0, true);
  p.on_feedback(100 * kMs, true, true, false, 0.0, 0, 0);
  const double grown = p.rate_bps();
  CHECK(grown > 4'000'000.0);
  // 5s 空窗后 RTT 跳到 150ms: 再捕获期不判 high/退让, 也不抬速.
  p.on_rtt_sample(150 * kMs, 5'000 * kMs, true);
  CHECK(p.stats().backed_off == 0);
  CHECK(p.rate_bps() == doctest::Approx(grown));
  p.on_feedback(5'100 * kMs, true, true, false, 0.0, 0, 0);
  CHECK(p.rate_bps() == doctest::Approx(grown));
  for (int i = 1; i < 8; ++i) {
    p.on_rtt_sample(150 * kMs, (5'000 + i * 100) * kMs, true);
  }
  CHECK(p.stats().backed_off == 0);
  // 8 个新鲜样本重建完包络, 之后干净样本可以恢复抬速.
  p.on_feedback(5'900 * kMs, true, true, false, 0.0, 0, 0);
  CHECK(p.rate_bps() > grown);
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
