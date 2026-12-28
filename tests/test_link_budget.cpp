#include <cstdint>
#include <memory>

#include "doctest.h"
#include "wire/link_budget.h"

using ga::wire::LinkBudget;
using ga::wire::LinkBudgetConfig;
using ga::wire::LinkBudgetStats;

namespace {
constexpr std::int64_t kMs = 1'000'000;
}

TEST_CASE("LinkBudget: 默认从 4 Mbps 起步, 活跃 UDP/TCP 平分 90% 预算") {
  LinkBudget b;
  b.configure(LinkBudget::default_config(), 0);
  CHECK(b.rate_bps() == doctest::Approx(4'000'000.0));
  // 只有 UDP stream 活跃时保留单边 0.70R 上限 (给 critical 留余量);
  // 只有 TCP 活跃时 TCP 用 0.90R.
  CHECK_FALSE(b.udp_stream_active());
  CHECK_FALSE(b.tcp_active());
  CHECK(b.udp_stream_bps() == doctest::Approx(2'800'000.0));
  CHECK(b.tcp_budget_bps() == doctest::Approx(3'600'000.0));

  // TCP 活跃时 UDP 让到与 TCP 平分的 0.45R; 反过来 UDP stream 活跃时
  // TCP 也只留一半.
  b.set_tcp_active(true);
  CHECK(b.udp_stream_bps() == doctest::Approx(1'800'000.0));
  CHECK(b.tcp_budget_bps() == doctest::Approx(3'600'000.0));
  b.set_tcp_active(false);
  b.set_udp_stream_active(true);
  CHECK(b.udp_stream_bps() == doctest::Approx(2'800'000.0));
  CHECK(b.tcp_budget_bps() == doctest::Approx(1'800'000.0));

  // 两边都活跃: 各 0.45R.
  b.set_tcp_active(true);
  CHECK(b.udp_stream_bps() == doctest::Approx(1'800'000.0));
  CHECK(b.tcp_budget_bps() == doctest::Approx(1'800'000.0));

  // 非法比例被夹回 0.5, 不会把可用预算超卖.
  LinkBudgetConfig c = LinkBudget::default_config();
  c.active_split_share = 0.9;
  LinkBudget clamped;
  clamped.configure(c, 0);
  clamped.set_udp_stream_active(true);
  clamped.set_tcp_active(true);
  CHECK(clamped.udp_stream_bps() == doctest::Approx(1'800'000.0));
  CHECK(clamped.tcp_budget_bps() == doctest::Approx(1'800'000.0));
  CHECK(b.next_deadline_ns() == 0);
}

TEST_CASE("LinkBudget: 实际出线字节分类记账并让闲置份额借用") {
  LinkBudget b;
  b.configure(LinkBudget::default_config(), 0);
  b.set_udp_stream_active(true);
  b.set_tcp_active(true);
  // 实际出线字节按类别进入 EWMA.
  b.note_wire_bytes(ga::wire::LinkTrafficClass::kStream, 1000);
  b.note_wire_bytes(ga::wire::LinkTrafficClass::kCritical, 2000);
  b.note_wire_bytes(ga::wire::LinkTrafficClass::kTcp, 3000);
  b.tick(100 * kMs);
  CHECK(b.udp_recent_bps() > 0.0);
  CHECK(b.critical_recent_bps() > 0.0);
  CHECK(b.tcp_recent_bps() > 0.0);
  const auto st = b.stats(100 * kMs);
  CHECK(st.critical_recent_bps == doctest::Approx(b.critical_recent_bps()));
  CHECK(st.tcp_recent_bps == doctest::Approx(b.tcp_recent_bps()));

  // TCP 丢包折扣 / 显式上限压低的份额借给 UDP stream.
  LinkBudget d;
  d.configure(LinkBudget::default_config(), 0);
  d.set_udp_stream_active(true);
  d.set_tcp_active(true);
  d.set_floss(0.20);  // x0.50
  CHECK(d.tcp_budget_bps() == doctest::Approx(900'000.0));
  CHECK(d.udp_stream_bps() == doctest::Approx(2'700'000.0));

  LinkBudgetConfig capped_cfg = LinkBudget::default_config();
  capped_cfg.tcp_rate_cap_bps = 500'000.0;
  LinkBudget capped;
  capped.configure(capped_cfg, 0);
  capped.set_udp_stream_active(true);
  capped.set_tcp_active(true);
  CHECK(capped.tcp_budget_bps() == doctest::Approx(500'000.0));
  CHECK(capped.udp_stream_bps() == doctest::Approx(2'800'000.0));

  // stream 实际提供的需求持续远低于名义份额时, TCP 借走闲置部分;
  // 需求起来后归还. 暂停/拥塞让实际出线掉低但需求仍在时不能误判成低需求.
  LinkBudget borrow;
  borrow.configure(LinkBudget::default_config(), 0);
  borrow.set_udp_stream_active(true);
  borrow.set_tcp_active(true);
  borrow.note_stream_demand(1000);
  borrow.note_wire_bytes(ga::wire::LinkTrafficClass::kStream, 0);
  borrow.tick(100 * kMs);
  CHECK(borrow.stream_demand_bps() > 0.0);
  CHECK(borrow.stats(100 * kMs).stream_demand_bps ==
        doctest::Approx(borrow.stream_demand_bps()));
  CHECK(borrow.tcp_budget_bps() > 3'000'000.0);
  CHECK(borrow.udp_stream_bps() > 0.0);
  CHECK(borrow.tcp_budget_bps() + borrow.udp_stream_bps() <=
        doctest::Approx(4'000'000.0 * 0.90));
  // 实际出线为 0 但需求很高: TCP 不得借用.
  borrow.note_stream_demand(200'000);
  borrow.tick(200 * kMs);
  CHECK(borrow.stream_demand_bps() > 1'000'000.0);
  CHECK(borrow.udp_recent_bps() == doctest::Approx(0.0));
  CHECK(borrow.tcp_budget_bps() < 2'000'000.0);
  CHECK(borrow.udp_stream_bps() == doctest::Approx(1'800'000.0));
  // 需求消退后重新借用.
  for (int i = 3; i <= 9; ++i) {
    borrow.note_stream_demand(1000);
    borrow.tick(i * 100 * kMs);
  }
  CHECK(borrow.stream_demand_bps() < 500'000.0);
  CHECK(borrow.tcp_budget_bps() > 3'000'000.0);
}

TEST_CASE("LinkBudget: 有积压 + 干净 RTT 才抬速, 空闲不涨") {
  LinkBudget b;
  b.configure(LinkBudget::default_config(), 0);
  // 没有 backlog: 跑多久都不涨.
  for (int i = 1; i <= 10; ++i) {
    const std::int64_t t = i * 100 * kMs;
    b.on_rtt_sample(3 * kMs, t);
    b.tick(t);
  }
  CHECK(b.rate_bps() == doctest::Approx(4'000'000.0));

  b.note_backlog(1'100 * kMs);
  b.on_rtt_sample(3 * kMs, 1'100 * kMs);
  b.tick(1'100 * kMs);
  CHECK(b.rate_bps() == doctest::Approx(4'000'000.0 * 1.25 + 100'000.0));

  // 持续积压与 RTT 干净, 每一拍都涨.
  for (int i = 1; i <= 5; ++i) {
    const std::int64_t t = (1'100 + i * 100) * kMs;
    b.note_backlog(t);
    b.on_rtt_sample(3 * kMs, t);
    b.tick(t);
  }
  CHECK(b.rate_bps() > 10'000'000.0);
}

TEST_CASE("LinkBudget: 同路径重连保留速率, 换对端重置") {
  LinkBudget b;
  b.configure(LinkBudget::default_config(), 0);
  b.begin_session("192.0.2.10", 0);
  const std::int64_t t0 = 1'000 * kMs;
  b.note_backlog(t0);
  b.on_rtt_sample(3 * kMs, t0);
  b.tick(t0);
  CHECK(b.rate_bps() == doctest::Approx(5'100'000.0));

  b.set_floss(1.0);
  b.set_udp_stream_active(true);
  b.set_tcp_active(true);
  b.begin_session("192.0.2.10", t0 + 100 * kMs);
  CHECK(b.rate_bps() == doctest::Approx(5'100'000.0));
  CHECK(b.floss() == -1.0);
  CHECK_FALSE(b.udp_stream_active());
  CHECK_FALSE(b.tcp_active());
  // 空闲超过 session_reset 再连, 从初始重新开始.
  b.begin_session("192.0.2.10", t0 + 700'000 * kMs);
  CHECK(b.rate_bps() == doctest::Approx(4'000'000.0));

  // 不同对端立刻重置.
  const std::int64_t t1 = 800'000 * kMs;
  b.note_backlog(t1);
  b.on_rtt_sample(3 * kMs, t1);
  b.tick(t1);
  CHECK(b.rate_bps() > 4'000'000.0);
  b.begin_session("192.0.2.20", t1 + kMs);
  CHECK(b.rate_bps() == doctest::Approx(4'000'000.0));
}

TEST_CASE("LinkBudget: 同一个 PONG 只允许一次抬速") {
  LinkBudget b;
  b.configure(LinkBudget::default_config(), 0);
  b.on_rtt_sample(100 * kMs, kMs);
  for (int i = 1; i <= 4; ++i) {
    const auto now = i * 100 * kMs;
    b.note_backlog(now);
    b.tick(now);
    CHECK(b.rate_bps() == doctest::Approx(5'100'000.0));
  }
  b.on_rtt_sample(100 * kMs, 500 * kMs);
  b.tick(500 * kMs);
  CHECK(b.rate_bps() == doctest::Approx(6'475'000.0));
}

TEST_CASE("LinkBudget: 持续带载超过 60 秒不能抬高空载 RTT 包络") {
  LinkBudget b;
  b.configure(LinkBudget::default_config(), 0);
  for (int i = 1; i <= 20; ++i) {
    b.on_rtt_sample(100 * kMs, i * 100 * kMs);
  }
  for (int i = 21; i <= 680; ++i) {
    const auto now = i * 100 * kMs;
    b.note_backlog(now);
    b.on_rtt_sample(145 * kMs, now);
    b.tick(now);
  }
  auto snapshot = b.stats(68'000 * kMs);
  CHECK(snapshot.rtt_base_ms == doctest::Approx(100.0));
  CHECK(snapshot.rtt_threshold_ms == doctest::Approx(120.0));
  CHECK(snapshot.congested_remaining_ns > 0);

  // 停灌后链路自身的 RTT 变到 130ms, 可以在空载下重建包络.
  for (int i = 681; i <= 750; ++i) {
    b.on_rtt_sample(130 * kMs, i * 100 * kMs);
    b.tick(i * 100 * kMs);
  }
  snapshot = b.stats(75'000 * kMs);
  CHECK(snapshot.rtt_base_ms == doctest::Approx(130.0));
  CHECK(snapshot.rtt_threshold_ms == doctest::Approx(150.0));
  CHECK(snapshot.congested_remaining_ns == 0);
}

TEST_CASE("LinkBudget: TCP 地板不能超过低速链路的实际份额") {
  LinkBudget b;
  auto cfg = LinkBudget::default_config();
  cfg.probe.max_bps = 32'000.0;
  b.configure(cfg, 0);
  b.set_tcp_active(true);
  b.set_udp_stream_active(true);
  b.set_floss(1.0);
  CHECK(b.udp_stream_bps() == doctest::Approx(14'400.0));
  CHECK(b.tcp_budget_bps() == doctest::Approx(14'400.0));
  CHECK(b.tcp_budget_bps() + b.udp_stream_bps() <= 0.90 * b.rate_bps());
}

TEST_CASE("LinkBudget: UDP 用量只做 EWMA 统计, TCP 预算按活跃平分与丢包折扣") {
  LinkBudget b;
  b.configure(LinkBudget::default_config(), 0);
  // 每 100ms 25KB -> 2 Mbps 的接收端用量 EWMA 接近 2 Mbps (面板 udp_tx).
  for (int i = 0; i < 40; ++i) {
    b.note_udp_stream_tx(25'000, i * 100 * kMs);
    b.tick((i + 1) * 100 * kMs);
  }
  CHECK(b.udp_recent_bps() > 1'500'000.0);
  CHECK(b.udp_recent_bps() < 2'500'000.0);
  // 只记字节不自动算活跃; 活跃由 SendPacer 按队列/发送维护.
  CHECK_FALSE(b.udp_stream_active());
  CHECK(b.tcp_budget_bps() == doctest::Approx(3'600'000.0));
  b.set_udp_stream_active(true);
  const double half = 4'000'000.0 * 0.90 * 0.5;
  CHECK(b.tcp_budget_bps() == doctest::Approx(half));

  // 10% floss: 0.75 折扣, 不是打到 64 kbps TCP 预算地板.
  b.set_floss(0.10);
  CHECK(b.floss() == doctest::Approx(0.10));
  CHECK(b.floss_scale() == doctest::Approx(0.75));
  CHECK(b.tcp_budget_bps() == doctest::Approx(half * 0.75));
  // UDP 闲置后 TCP 恢复整份 0.90R * 折扣.
  b.set_udp_stream_active(false);
  CHECK(b.tcp_budget_bps() == doctest::Approx(3'600'000.0 * 0.75));
  b.set_udp_stream_active(true);
  b.set_floss(0.20);
  CHECK(b.floss_scale() == doctest::Approx(0.50));
  CHECK(b.tcp_budget_bps() == doctest::Approx(half * 0.50));
  CHECK(b.tcp_budget_bps() > 64'000.0);
}

TEST_CASE("LinkBudget: 显式 TCP 硬上限截断生效预算且不影响 UDP 份额") {
  LinkBudget b;
  LinkBudgetConfig c = LinkBudget::default_config();
  c.tcp_rate_cap_bps = 160'000.0;
  b.configure(c, 0);
  CHECK(b.rate_bps() == doctest::Approx(4'000'000.0));
  CHECK(b.tcp_budget_bps() == doctest::Approx(160'000.0));
  CHECK(b.stats(0).tcp_budget_bps == doctest::Approx(160'000.0));
  // 显式上限只约束 TCP, UDP 份额仍按探测速率与活跃状态分配.
  CHECK(b.udp_stream_bps() == doctest::Approx(2'800'000.0));

  // 上限高于共享预算时不影响结果; floss 折扣先于上限应用.
  LinkBudgetConfig high = LinkBudget::default_config();
  high.tcp_rate_cap_bps = 10'000'000.0;
  LinkBudget hb;
  hb.configure(high, 0);
  CHECK(hb.tcp_budget_bps() == doctest::Approx(3'600'000.0));
  high.tcp_rate_cap_bps = 3'000'000.0;
  LinkBudget fb;
  fb.configure(high, 0);
  fb.set_floss(0.10);  // 3.6M * 0.75 = 2.7M < 3M cap
  CHECK(fb.tcp_budget_bps() == doctest::Approx(2'700'000.0));

  // 显式上限可以低于 64 kbps 的共享预算地板, 因为 cap 在地板之后截断.
  LinkBudgetConfig tiny = LinkBudget::default_config();
  tiny.tcp_rate_cap_bps = 32'000.0;
  LinkBudget tb;
  tb.configure(tiny, 0);
  CHECK(tb.tcp_budget_bps() == doctest::Approx(32'000.0));
  CHECK(tb.stats(0).tcp_budget_bps == doctest::Approx(32'000.0));

  // 0 仍表示不设上限.
  LinkBudgetConfig off = LinkBudget::default_config();
  off.tcp_rate_cap_bps = 0.0;
  LinkBudget ob;
  ob.configure(off, 0);
  CHECK(ob.tcp_budget_bps() == doctest::Approx(3'600'000.0));
}

TEST_CASE("LinkBudget: 单次 RTT 尖刺只轻度削速, 连续两次才乘性退让") {
  LinkBudget b;
  LinkBudgetConfig c = LinkBudget::default_config();
  c.probe.initial_bps = 20'000'000.0;
  c.probe.min_bps = 1'000'000.0;
  b.configure(c, 0);
  // now=0 会被当成"没有积压", 所以从 1ms 起算.
  b.note_backlog(kMs);
  b.on_rtt_sample(3 * kMs, kMs);
  b.tick(100 * kMs);
  const double grown = b.rate_bps();
  CHECK(grown > 20'000'000.0);

  // 单次 60ms (> 3+20=23ms 阈值, 但 < 严重线 ~63ms): 只削 10%.
  b.note_backlog(200 * kMs);
  b.on_rtt_sample(60 * kMs, 200 * kMs);
  CHECK(b.rate_bps() < grown);
  CHECK(b.rate_bps() > grown * 0.85);
  CHECK(b.probe_stats().backed_off == 0);

  // 干净样本打断连击后再来一次尖刺, 仍不乘性退让.
  b.note_backlog(300 * kMs);
  b.on_rtt_sample(3 * kMs, 300 * kMs);
  b.note_backlog(400 * kMs);
  b.on_rtt_sample(60 * kMs, 400 * kMs);
  CHECK(b.probe_stats().backed_off == 0);

  // 连续两次越线: 乘性退让并暂停.
  b.note_backlog(500 * kMs);
  b.on_rtt_sample(60 * kMs, 500 * kMs);
  CHECK(b.probe_stats().backed_off == 1);
  CHECK(b.paused(500 * kMs));
  CHECK(b.congested(500 * kMs));
}

TEST_CASE("LinkBudget: stats snapshot reports shares, threshold and remaining pauses") {
  LinkBudget b;
  b.configure(LinkBudget::default_config(), 0);
  LinkBudgetStats s = b.stats(0);
  CHECK(s.rate_bps == doctest::Approx(4'000'000.0));
  CHECK(s.udp_cap_bps == doctest::Approx(2'800'000.0));
  CHECK(s.udp_recent_bps == doctest::Approx(0.0));
  CHECK(s.tcp_budget_bps == doctest::Approx(3'600'000.0));
  b.set_tcp_active(true);
  b.set_udp_stream_active(true);
  s = b.stats(0);
  CHECK(s.udp_cap_bps == doctest::Approx(1'800'000.0));
  CHECK(s.tcp_budget_bps == doctest::Approx(1'800'000.0));
  b.set_tcp_active(false);
  b.set_udp_stream_active(false);
  CHECK(s.floss == doctest::Approx(-1.0));
  CHECK(s.floss_scale == doctest::Approx(1.0));
  CHECK(s.rtt_base_ms == doctest::Approx(-1.0));
  CHECK(s.rtt_threshold_ms == doctest::Approx(-1.0));
  CHECK(s.rtt_jitter_ms == doctest::Approx(-1.0));
  CHECK(s.rtt_mdev_ms == doctest::Approx(-1.0));
  CHECK(s.rtt_long_sigma_ms == doctest::Approx(-1.0));
  CHECK_FALSE(s.have_rtt);
  CHECK(s.paused_remaining_ns == 0);
  CHECK(s.congested_remaining_ns == 0);

  b.note_backlog(kMs);
  b.on_rtt_sample(3 * kMs, kMs);
  s = b.stats(kMs);
  CHECK(s.have_rtt);
  CHECK(s.rtt_base_ms == doctest::Approx(3.0));
  CHECK(s.rtt_threshold_ms == doctest::Approx(23.0));

  // 连续两个高 RTT 样本触发退让: 80ms 暂停与 1s 拥塞保持都应反映在快照里.
  b.note_backlog(2 * kMs);
  b.on_rtt_sample(60 * kMs, 2 * kMs);
  b.note_backlog(3 * kMs);
  b.on_rtt_sample(60 * kMs, 3 * kMs);
  s = b.stats(3 * kMs);
  CHECK(s.backed_off == 1);
  CHECK(s.paused_remaining_ns > 0);
  CHECK(s.congested_remaining_ns > 0);
  s = b.stats(3 * kMs + 2'000 * kMs);
  CHECK(s.paused_remaining_ns == 0);
  CHECK(s.congested_remaining_ns == 0);
}

TEST_CASE("LinkBudget: 长期高包络决定阈值, 快照仍带抖动与 mdev") {
  LinkBudget b;
  LinkBudgetConfig c = LinkBudget::default_config();
  c.probe.initial_bps = 4'000'000.0;
  c.probe.min_bps = 1'000'000.0;
  b.configure(c, 0);
  b.note_backlog(kMs);
  b.on_rtt_sample(200 * kMs, kMs);
  LinkBudgetStats one = b.stats(kMs);
  CHECK(one.have_rtt);
  CHECK(one.rtt_jitter_ms == doctest::Approx(-1.0));
  CHECK(one.rtt_mdev_ms == doctest::Approx(-1.0));
  b.note_backlog(101 * kMs);
  b.on_rtt_sample(215 * kMs, 101 * kMs);
  LinkBudgetStats s = b.stats(101 * kMs);
  CHECK(s.have_rtt);
  CHECK(s.rtt_jitter_ms == doctest::Approx(15.0));
  CHECK(s.rtt_mdev_ms == doctest::Approx(7.5));
  // 长期包络就绪后: P95=215ms, 阈值 = 215 + 20ms 固定余量 = 235ms.
  for (int i = 2; i < 20; ++i) {
    b.note_backlog(i * 100 * kMs);
    b.on_rtt_sample(((i % 2) == 0 ? 200 : 215) * kMs, i * 100 * kMs);
  }
  s = b.stats(2'000 * kMs);
  CHECK(s.rtt_base_ms == doctest::Approx(200.0));
  CHECK(s.rtt_threshold_ms >= 230.0);
  CHECK(s.rtt_threshold_ms <= 240.0);
}

TEST_CASE("LinkBudget: 快照带丢包折扣与长期 RTT sigma") {
  LinkBudget b;
  b.configure(LinkBudget::default_config(), 0);
  CHECK(b.stats(0).floss_scale == doctest::Approx(1.0));
  CHECK(b.stats(0).rtt_long_sigma_ms == doctest::Approx(-1.0));
  b.set_floss(0.10);
  CHECK(b.stats(0).floss == doctest::Approx(0.10));
  CHECK(b.stats(0).floss_scale == doctest::Approx(0.75));
  // 20 个样本填满长期窗口门槛; 常数 RTT 的 MAD 为 0, sigma 落到 1ms 下限.
  for (int i = 1; i <= 20; ++i) {
    b.on_rtt_sample(3 * kMs, i * 100 * kMs);
  }
  const LinkBudgetStats s = b.stats(2'000 * kMs);
  CHECK(s.rtt_long_sigma_ms == doctest::Approx(1.0));
}

TEST_CASE("LinkBudget: 同一 (now, rtt) 样本去重") {
  LinkBudget b;
  b.configure(LinkBudget::default_config(), 0);
  b.note_backlog(100 * kMs);
  b.on_rtt_sample(100 * kMs, 100 * kMs);
  // 同一个样本喂两次 (UDP/TCP 两条调用链): 只应算一次越线, 不触发背靠背退让.
  b.on_rtt_sample(100 * kMs, 100 * kMs);
  CHECK(b.probe_stats().backed_off == 0);
  CHECK_FALSE(b.paused(100 * kMs));
}

TEST_CASE("LinkBudget: 未配置、延迟配置与零配置默认值") {
  LinkBudget b;
  CHECK(b.rate_bps() == 0.0);
  CHECK(b.tcp_budget_bps() == 0.0);
  CHECK_FALSE(b.paused(0));
  CHECK_FALSE(b.congested(0));
  const LinkBudgetStats s = b.stats(0);
  CHECK(s.rate_bps == 0.0);
  CHECK(s.tcp_budget_bps == 0.0);
  CHECK_FALSE(s.have_rtt);
  CHECK(s.rtt_base_ms == doctest::Approx(-1.0));
  CHECK(s.rtt_threshold_ms == doctest::Approx(-1.0));
  CHECK(s.rtt_jitter_ms == doctest::Approx(-1.0));
  CHECK(s.rtt_mdev_ms == doctest::Approx(-1.0));
  CHECK(s.rtt_long_sigma_ms == doctest::Approx(-1.0));

  // 未显式 configure 时 begin_session 会自动按默认探测参数配置.
  b.begin_session("192.0.2.1", 0);
  CHECK(b.configured());
  CHECK(b.rate_bps() == doctest::Approx(320'000.0));
  CHECK(b.tcp_budget_bps() > 0.0);

  // 非正 RTT 样本被忽略.
  b.on_rtt_sample(0, 1 * kMs);
  b.on_rtt_sample(-1, 2 * kMs);
  CHECK_FALSE(b.stats(2 * kMs).have_rtt);

  // tick/backlog_hold/tau 为 0 时填回默认值, 积压探测仍能抬速.
  LinkBudgetConfig c = LinkBudget::default_config();
  c.tick_ns = 0;
  c.backlog_hold_ns = 0;
  c.udp_rate_tau_ns = 0;
  LinkBudget z;
  z.configure(c, 0);
  z.note_backlog(1 * kMs);
  z.on_rtt_sample(3 * kMs, 1 * kMs);
  z.tick(100 * kMs);
  CHECK(z.rate_bps() > 4'000'000.0);
}
