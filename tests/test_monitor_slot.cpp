#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstdint>
#include <memory>
#include <vector>

#include "doctest.h"
#include "net/cable.h"
#include "proxy/tcp_stream.h"
#include "support/handshake.h"
#include "tunnel/monitor_slot.h"
#include "wire/block_link.h"
#include "wire/link_budget.h"
#include "wire/send_pacer.h"

// 把运行时计数装进 watch 快照槽位. 字段映射错不会报错, 只会让面板显示
// 另一个实例/另一个口径的数.

using ga::tunnel::LinkMetrics;
using ga::tunnel::make_monitor_slot;
using ga::tunnel::ProtoRates;

TEST_SUITE("monitor_slot") {
  TEST_CASE("make_monitor_slot maps cable, metrics and per-protocol rates") {
    auto cable = ga::net::make_cable(ga::net::CableKind::kUdp);
    REQUIRE(cable != nullptr);

    LinkMetrics m;
    m.tx_mbps = 1.5;
    m.rx_mbps = 2.5;
    m.tx_avg_mbps = 1.25;
    m.rx_avg_mbps = 2.25;
    m.rtt_ms = 10.0;
    m.rtt_10s_ms = 12.0;
    m.rtt_mdev_ms = 4.25;
    m.closs_10s_known = true;
    m.closs_10s = 1.25;
    m.ploss_10s_known = false;

    ProtoRates proto;
    proto.tcp_tx_mbps = 3.0;
    proto.tcp_rx_mbps = 4.0;
    proto.udp_tx_mbps = 5.0;
    proto.udp_rx_mbps = 6.0;

    const ga::monitor::SlotSnapshot s = make_monitor_slot(
        *cable, m, nullptr, false, 64, nullptr, nullptr, nullptr, proto, 12345);
    CHECK(s.active == 1);
    CHECK(s.sampled_ns == 12345);
    CHECK(s.cable_kind == 0);
    CHECK(s.tx_mbps == doctest::Approx(1.5));
    CHECK(s.rx_mbps == doctest::Approx(2.5));
    CHECK(s.tx_avg_mbps == doctest::Approx(1.25));
    CHECK(s.rx_avg_mbps == doctest::Approx(2.25));
    CHECK(s.rtt_ms == doctest::Approx(10.0));
    CHECK(s.rtt_10s_ms == doctest::Approx(12.0));
    CHECK(s.rtt_mdev_avg_ms == doctest::Approx(4.25));
    CHECK(s.rtt_mdev_ms == doctest::Approx(-1.0));
    CHECK(s.closs_pct == doctest::Approx(1.25));
    CHECK(s.ploss_pct == doctest::Approx(-1.0));
    CHECK(s.rloss_pct == doctest::Approx(-1.0));
    CHECK(s.hbloss_pct == doctest::Approx(-1.0));
    CHECK(s.tcp_tx_mbps == doctest::Approx(3.0));
    CHECK(s.tcp_rx_mbps == doctest::Approx(4.0));
    CHECK(s.udp_tx_mbps == doctest::Approx(5.0));
    CHECK(s.udp_rx_mbps == doctest::Approx(6.0));
    CHECK(s.tcp_active == 0);
    CHECK(s.fec_enabled == 0);
    CHECK(s.rtt_jitter_ms == doctest::Approx(-1.0));
    CHECK(s.rtt_long_sigma_ms == doctest::Approx(-1.0));
    CHECK(s.floss_pct == doctest::Approx(-1.0));
    CHECK(s.floss_scale == doctest::Approx(1.0));
    CHECK(s.udp_recent_bps == doctest::Approx(0.0));
    CHECK(s.critical_recent_bps == doctest::Approx(0.0));
    CHECK(s.tcp_recent_bps == doctest::Approx(0.0));
    CHECK(s.stream_demand_bps == doctest::Approx(0.0));
    CHECK(s.fec_blocks == 0);
    CHECK(s.fec_loss_pct == doctest::Approx(-1.0));
    CHECK(s.cable_tx_retx == 0);
    CHECK(s.relay_pace_drop_stream == 0);
    CHECK(s.relay_pace_drop_critical == 0);

    ga::wire::PaceStats pace;
    pace.dropped_stream = 7;
    pace.dropped_critical = 3;
    const ga::monitor::SlotSnapshot with_pace = make_monitor_slot(
        *cable, m, nullptr, false, 64, nullptr, nullptr, nullptr, proto, 12345,
        &pace);
    CHECK(with_pace.relay_pace_drop_stream == 7);
    CHECK(with_pace.relay_pace_drop_critical == 3);
  }

  TEST_CASE("make_monitor_slot maps LinkBudget rtt jitter") {
    auto cable = ga::net::make_cable(ga::net::CableKind::kUdp);
    REQUIRE(cable != nullptr);
    auto budget = std::make_shared<ga::wire::LinkBudget>();
    budget->configure(ga::wire::LinkBudget::default_config(), 0);
    budget->note_backlog(1'000'000);
    budget->on_rtt_sample(200'000'000, 1'000'000);

    ProtoRates proto;
    const ga::monitor::SlotSnapshot one = make_monitor_slot(
        *cable, LinkMetrics{}, nullptr, false, 64, budget.get(), nullptr,
        nullptr, proto, 1'000'000);
    CHECK(one.rtt_jitter_ms == doctest::Approx(-1.0));
    CHECK(one.rtt_mdev_ms == doctest::Approx(-1.0));

    budget->note_backlog(2'000'000);
    budget->on_rtt_sample(215'000'000, 2'000'000);
    const ga::monitor::SlotSnapshot s = make_monitor_slot(
        *cable, LinkMetrics{}, nullptr, false, 64, budget.get(), nullptr,
        nullptr, proto, 2'000'000);
    CHECK(s.rtt_jitter_ms == doctest::Approx(15.0));
    CHECK(s.rtt_mdev_ms == doctest::Approx(7.5));
  }

  TEST_CASE("make_monitor_slot keeps unknown jitter at -1 until two eligible samples") {
    auto cable = ga::net::make_cable(ga::net::CableKind::kUdp);
    REQUIRE(cable != nullptr);
    auto budget = std::make_shared<ga::wire::LinkBudget>();
    budget->configure(ga::wire::LinkBudget::default_config(), 0);
    ProtoRates proto;
    const auto slot = [&](std::int64_t tns) {
      return make_monitor_slot(*cable, LinkMetrics{}, nullptr, false, 64,
                               budget.get(), nullptr, nullptr, proto, tns);
    };
    budget->note_backlog(1'000'000);
    budget->on_rtt_sample(100'000'000, 1'000'000);
    CHECK(slot(1'000'000).rtt_jitter_ms == doctest::Approx(-1.0));
    // 活跃期高样本不合格, 与下一拍干净样本之间不建立 jitter.
    budget->note_backlog(101'000'000);
    budget->on_rtt_sample(300'000'000, 101'000'000);
    CHECK(slot(101'000'000).rtt_jitter_ms == doctest::Approx(-1.0));
    budget->note_backlog(201'000'000);
    budget->on_rtt_sample(100'000'000, 201'000'000);
    CHECK(slot(201'000'000).rtt_jitter_ms == doctest::Approx(-1.0));
    // 两个连续合格且相等: 0.0 是合法零抖动, 必须以 0.0 而不是 -1 透传.
    budget->note_backlog(301'000'000);
    budget->on_rtt_sample(100'000'000, 301'000'000);
    const ga::monitor::SlotSnapshot s = slot(301'000'000);
    CHECK(s.rtt_jitter_ms == doctest::Approx(0.0));
  }

  TEST_CASE("make_monitor_slot maps capped TCP budget from LinkBudget") {
    auto cable = ga::net::make_cable(ga::net::CableKind::kUdp);
    REQUIRE(cable != nullptr);
    auto budget = std::make_shared<ga::wire::LinkBudget>();
    ga::wire::LinkBudgetConfig cfg = ga::wire::LinkBudget::default_config();
    cfg.tcp_rate_cap_bps = 160'000.0;
    budget->configure(cfg, 0);
    ProtoRates proto;
    const ga::monitor::SlotSnapshot s = make_monitor_slot(
        *cable, LinkMetrics{}, nullptr, false, 64, budget.get(), nullptr,
        nullptr, proto, 1'000'000);
    CHECK(s.tcp_budget_bps == doctest::Approx(160'000.0));
  }

  TEST_CASE("make_monitor_slot maps actual wire usage and stream demand") {
    auto cable = ga::net::make_cable(ga::net::CableKind::kUdp);
    REQUIRE(cable != nullptr);
    auto budget = std::make_shared<ga::wire::LinkBudget>();
    budget->configure(ga::wire::LinkBudget::default_config(), 0);
    budget->note_wire_bytes(ga::wire::LinkTrafficClass::kStream, 1000);
    budget->note_wire_bytes(ga::wire::LinkTrafficClass::kCritical, 2000);
    budget->note_wire_bytes(ga::wire::LinkTrafficClass::kTcp, 3000);
    budget->note_stream_demand(4000);
    budget->tick(100'000'000);
    ProtoRates proto;
    const ga::monitor::SlotSnapshot s = make_monitor_slot(
        *cable, LinkMetrics{}, nullptr, false, 64, budget.get(), nullptr,
        nullptr, proto, 100'000'000);
    CHECK(s.udp_recent_bps ==
          doctest::Approx(budget->udp_recent_bps()));
    CHECK(s.critical_recent_bps ==
          doctest::Approx(budget->critical_recent_bps()));
    CHECK(s.tcp_recent_bps == doctest::Approx(budget->tcp_recent_bps()));
    CHECK(s.stream_demand_bps ==
          doctest::Approx(budget->stream_demand_bps()));
    CHECK(s.critical_recent_bps > 0.0);
    CHECK(s.tcp_recent_bps > 0.0);
    CHECK(s.stream_demand_bps > 0.0);
  }

  TEST_CASE("make_monitor_slot maps block config clamp count") {
    auto cable = ga::net::make_cable(ga::net::CableKind::kUdp);
    REQUIRE(cable != nullptr);
    ga::test::SessionPair pair;
    REQUIRE(pair.ready);
    ga::wire::BlockConfig cfg;
    cfg.k = 6;
    cfg.m = 0;
    cfg.shard_min = 0;  // 触发配置夹取
    ga::wire::LayeredSender tx(pair.tx.get(), cfg);
    ga::wire::BlockReceiver rx(pair.rx.get(), cfg);
    ProtoRates proto;
    const ga::monitor::SlotSnapshot s = make_monitor_slot(
        *cable, LinkMetrics{}, nullptr, false, 64, nullptr, &tx, &rx, proto,
        1'000'000);
    const std::uint64_t expect = tx.stream().stats().config_clamped +
                                 tx.critical().stats().config_clamped +
                                 rx.stats().config_clamped;
    CHECK(expect >= 1);
    CHECK(s.fec_config_clamped == expect);
  }

  TEST_CASE("make_monitor_slot maps TCP keepalive enable counters") {
    auto cable = ga::net::make_cable(ga::net::CableKind::kUdp);
    REQUIRE(cable != nullptr);
    auto sender = [](std::span<const std::uint8_t>) { return true; };
    ga::proxy::TcpStreamManager mgr(ga::proxy::TcpStreamManager::Config{},
                                    sender);
    const std::vector<std::uint8_t> target = {1, 127, 0, 0, 1, 0, 80};

    // 非 TCP fd 上 keepalive 开启失败, 映射到 tcp_ka_fail.
    int unix_sv[2] = {-1, -1};
    REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, unix_sv) == 0);
    mgr.on_local_connect(unix_sv[0], target, 0);

    // 真实 TCP fd 上开启成功, 映射到 tcp_ka_ok.
    const int lfd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    REQUIRE(lfd >= 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    REQUIRE(::bind(lfd, reinterpret_cast<const sockaddr*>(&addr),
                   sizeof(addr)) == 0);
    REQUIRE(::listen(lfd, 4) == 0);
    socklen_t len = sizeof(addr);
    REQUIRE(::getsockname(lfd, reinterpret_cast<sockaddr*>(&addr), &len) == 0);
    const int app = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    REQUIRE(app >= 0);
    REQUIRE(::connect(app, reinterpret_cast<const sockaddr*>(&addr),
                      sizeof(addr)) == 0);
    const int local = ::accept4(lfd, nullptr, nullptr, SOCK_CLOEXEC);
    REQUIRE(local >= 0);
    mgr.on_local_connect(local, target, 0);
    ::close(lfd);
    ::close(app);
    ::close(unix_sv[1]);

    ProtoRates proto;
    const ga::monitor::SlotSnapshot s = make_monitor_slot(
        *cable, LinkMetrics{}, &mgr, true, 64, nullptr, nullptr, nullptr, proto,
        12345);
    CHECK(s.tcp_ka_ok == 1);
    CHECK(s.tcp_ka_fail == 1);
    CHECK(s.tcp_accepted == 2);
    CHECK(s.tcp_resfail == mgr.stats().resolve_fail);
  }

  TEST_CASE("make_monitor_slot maps floss scale and long RTT sigma") {
    auto cable = ga::net::make_cable(ga::net::CableKind::kUdp);
    REQUIRE(cable != nullptr);
    auto budget = std::make_shared<ga::wire::LinkBudget>();
    budget->configure(ga::wire::LinkBudget::default_config(), 0);
    budget->set_floss(0.10);
    for (int i = 1; i <= 20; ++i) {
      budget->on_rtt_sample(3'000'000,
                            static_cast<std::int64_t>(i) * 100'000'000);
    }

    ProtoRates proto;
    const ga::monitor::SlotSnapshot s = make_monitor_slot(
        *cable, LinkMetrics{}, nullptr, false, 64, budget.get(), nullptr,
        nullptr, proto, 2'000'000'000);
    CHECK(s.floss_pct == doctest::Approx(10.0));
    CHECK(s.floss_scale == doctest::Approx(0.75));
    CHECK(s.rtt_long_sigma_ms == doctest::Approx(1.0));
  }
}
