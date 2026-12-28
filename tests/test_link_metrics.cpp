#include <cstdint>

#include "doctest.h"
#include "tunnel/link_metrics.h"

// 链路观测窗口与对账口径. 面板和 watch 共用这一份, 口径漂了不会报错,
// 只会让日志和实时图给出两个数.

using ga::tunnel::LinkMetrics;
using ga::tunnel::LinkWindow;
using ga::tunnel::RttMdev;
using ga::tunnel::update_link_metrics;

TEST_SUITE("link_metrics") {
  TEST_CASE("零交付进入 floss, 空载与乱序回报不会延长样本寿命") {
    constexpr std::int64_t sec = 1'000'000'000;
    ga::tunnel::PeerFrameLoss loss;
    loss.report(0, 100, 100);
    loss.report(sec, 100, 130);
    loss.report(2 * sec, 100, 130);
    double ratio = -1.0;
    REQUIRE(loss.loss(2 * sec, &ratio));
    CHECK(ratio == doctest::Approx(1.0));

    loss.report(3 * sec, 99, 130);
    REQUIRE(loss.loss(3 * sec, &ratio));
    CHECK(ratio == doctest::Approx(1.0));

    // t=0 仍可作差分基线, 但没有新帧时不能刷新已经采到的 100%.
    loss.report(4 * sec, 100, 130);
    loss.report(6 * sec, 100, 130);
    REQUIRE(loss.loss(6 * sec, &ratio));
    CHECK(ratio == doctest::Approx(1.0));
    CHECK_FALSE(loss.loss(8 * sec, &ratio));

    loss.report(8 * sec, 120, 150);
    REQUIRE(loss.loss(8 * sec, &ratio));
    CHECK(ratio == doctest::Approx(0.0));
  }

  TEST_CASE("LinkWindow 按 log 窗口平均 rtt, 瞬时速率用相邻采样") {
    LinkWindow win;
    win.configure(1000, 2000);  // span = 2
    LinkMetrics m;
    update_link_metrics(nullptr, &win, 0, 0, 10.0, 0, 0, 0, &m);
    update_link_metrics(nullptr, &win, 10, 9, 20.0, 1'000'000, 2'000'000,
                        1'000'000'000, &m);
    update_link_metrics(nullptr, &win, 20, 18, 30.0, 3'000'000, 6'000'000,
                        2'000'000'000, &m);

    CHECK(win.has_span());
    CHECK(m.rtt_10s_ms == doctest::Approx(25.0));   // (20 + 30) / 2
    CHECK(m.tx_mbps == doctest::Approx(16.0));      // Δ2MB / 1s
    CHECK(m.rx_mbps == doctest::Approx(32.0));      // Δ4MB / 1s
    CHECK(m.tx_avg_mbps == doctest::Approx(12.0));  // Δ3MB / 2s
    CHECK(m.rx_avg_mbps == doctest::Approx(24.0));  // Δ6MB / 2s
    // 直通模式没有块层, 三个块层丢包字段必须保持未知.
    CHECK_FALSE(m.closs_10s_known);
    CHECK_FALSE(m.rloss_10s_known);
    CHECK_FALSE(m.ploss_10s_known);
    // 心跳对账: 20 发 18 回, 最近一发还在路上 -> 1 / 19.
    CHECK(m.hbloss_10s_known);
    CHECK(m.hbloss_10s == doctest::Approx(100.0 / 19.0));
  }

  TEST_CASE("LinkWindow 样本不足时不发布窗口指标") {
    LinkWindow win;
    win.configure(1000, 2000);
    LinkMetrics m;
    update_link_metrics(nullptr, &win, 0, 0, 10.0, 0, 0, 0, &m);
    update_link_metrics(nullptr, &win, 10, 9, 20.0, 1000, 2000, 1'000'000'000,
                        &m);
    CHECK_FALSE(win.has_span());
    CHECK_FALSE(m.hbloss_10s_known);
  }

  TEST_CASE("RttMdev 按 log 窗口算标准差并忽略过期样本") {
    RttMdev d;
    d.configure(1000);
    const std::int64_t ms = 1'000'000;
    d.add(0, 100 * ms);
    d.add(100 * ms, 120 * ms);
    double out = -1.0;
    CHECK(d.mdev_ms(200 * ms, &out));
    CHECK(out == doctest::Approx(10.0));
    // 1000ms 窗口滑过后只剩 1 个样本, 不发布.
    d.add(2000 * ms, 140 * ms);
    CHECK_FALSE(d.mdev_ms(2000 * ms, &out));
    d.add(2100 * ms, 160 * ms);
    CHECK(d.mdev_ms(2100 * ms, &out));
    CHECK(out == doctest::Approx(10.0));
  }

  TEST_CASE("RttMdev 忽略非正样本并拒绝空输出指针") {
    RttMdev d;
    d.configure(1000);
    const std::int64_t ms = 1'000'000;
    d.add(0, 0);
    d.add(0, -5 * ms);  // 非正 RTT 不入环
    double out = -1.0;
    CHECK_FALSE(d.mdev_ms(0, &out));
    CHECK_FALSE(d.mdev_ms(0, nullptr));
    d.add(1 * ms, 5 * ms);
    d.add(2 * ms, 7 * ms);
    CHECK(d.mdev_ms(2 * ms, &out));
    CHECK(out == doctest::Approx(1.0));
    CHECK_FALSE(d.mdev_ms(2 * ms, nullptr));
  }

  TEST_CASE("probe_loss 样本不足时未知") {
    using ga::tunnel::probe_loss;
    CHECK_FALSE(probe_loss(0, 0).known);
    CHECK_FALSE(probe_loss(1, 0).known);  // 最近一发还在路上, 分母为 0
    const auto r = probe_loss(10, 8);
    CHECK(r.known);
    CHECK(r.value == doctest::Approx(1.0 / 9.0));  // 9 个已定论, 丢 1
    const auto capped = probe_loss(5, 99);         // 回收数超过已定论数: 夹住
    CHECK(capped.known);
    CHECK(capped.value == doctest::Approx(0.0));
  }
}
