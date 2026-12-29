#include <cstdint>
#include <cstring>
#include <span>
#include <string>
#include <vector>

#include "doctest.h"
#include "monitor/monitor.h"
#include "monitor/process_stats.h"

// 快照线格式与结构校验. 长度, magic, 协议版本, worker 数任何一项错都必须拒绝.

using ga::monitor::ProcessStats;
using ga::monitor::Role;
using ga::monitor::Snapshot;

TEST_CASE("monitor: snapshot encode/decode roundtrip and validation") {
  Snapshot s;
  s.header.role = static_cast<std::uint32_t>(Role::kServer);
  s.header.pid = 1234;
  s.header.sample_ms = 2000;
  s.header.start_ns = 10;
  s.header.sampled_ns = 20;
  s.header.cpu_pct = 12.5;
  s.header.cpu_log_avg_pct = 9.5;
  s.header.rss_bytes = 128'000'000;
  s.header.rss_log_avg_bytes = 120'000'000;
  std::snprintf(s.header.build, sizeof(s.header.build), "abc123");
  s.slots.resize(2);
  s.slots[0].active = 1;
  s.slots[0].link_rate_bps = 42'000'000.0;
  s.slots[0].tx_avg_mbps = 1.25;
  s.slots[0].rx_avg_mbps = 2.25;
  s.slots[0].rtt_jitter_ms = 8.5;
  s.slots[0].rtt_mdev_ms = 4.3;
  s.slots[0].rtt_mdev_avg_ms = 4.6;
  s.slots[0].rtt_long_sigma_ms = 5.5;
  s.slots[0].peer_ploss_pct = 3.25;
  s.slots[0].peer_closs_pct = 0.25;
  s.slots[0].peer_hbloss_pct = 4.5;
  s.slots[0].floss_pct = 10.0;
  s.slots[0].floss_scale = 0.75;
  s.slots[0].tcp_budget_bps = 2.5e6;
  s.slots[0].udp_recent_bps = 1.25e6;
  s.slots[0].critical_recent_bps = 0.75e6;
  s.slots[0].tcp_recent_bps = 3.25e6;
  s.slots[0].stream_demand_bps = 1.75e6;
  s.slots[0].cable_tx_retx = 4;
  s.slots[0].cable_tx_retx_bytes = 512;
  s.slots[0].cable_rx_dups = 3;
  s.slots[0].relay_unknown = 5;
  s.slots[0].rx_outer_bad = 6;
  s.slots[0].tx_outer_pad = 7;
  s.slots[0].tcp_forward_maps = 2;
  s.slots[0].tcp_forward_accepted = 8;
  s.slots[0].tcp_forward_acceptfail = 1;
  s.slots[0].socks_ka_ok = 13;
  s.slots[0].socks_ka_fail = 1;
  s.slots[0].tcp_ka_ok = 21;
  s.slots[0].tcp_ka_fail = 2;
  s.slots[0].fec_blocks = 11;
  s.slots[0].fec_shards = 77;
  s.slots[0].fec_fb = 12;
  s.slots[0].fec_mchg_a = 1;
  s.slots[0].fec_mchg_b = 2;
  s.slots[0].fec_m = 1;
  s.slots[0].fec_k = 6;
  s.slots[0].fec_crit_m = 2;
  s.slots[0].fec_crit_m_max = 3;
  s.slots[0].fec_dlv_ok = 9;
  s.slots[0].fec_dlv_blocks = 10;
  s.slots[0].fec_blkmiss_pct = 1.5;
  s.slots[0].fec_crit_ok = 4;
  s.slots[0].fec_crit_total = 5;
  s.slots[0].fec_hold_ms = 4.0;
  s.slots[0].fec_gap_ms = 0.4;
  s.slots[0].fec_loss_pct = 0.5;
  s.slots[0].fec_amp = 1.25;
  s.slots[0].fec_peer_m_stream = 1;
  s.slots[0].fec_peer_m_crit = 2;
  s.slots[0].fec_rx_blocks_ok = 9;
  s.slots[0].fec_rx_blocks_lost = 1;
  s.slots[0].fec_rx_auth_fail = 1;
  s.slots[0].fec_drop_critical = 2;
  s.slots[0].fec_pace_bo = 1;
  s.slots[0].fec_config_clamped = 3;
  s.slots[0].relay_pace_drop_stream = 3;
  s.slots[0].relay_pace_drop_critical = 4;
  s.slots[0].relay_flows = 3;
  s.slots[0].relay_max = 96;
  s.slots[1].active = 0;

  const std::vector<std::uint8_t> wire = ga::monitor::encode_snapshot(s);
  REQUIRE_FALSE(wire.empty());
  CHECK(ga::monitor::peek_frame_total(wire) ==
        static_cast<std::int32_t>(wire.size()));

  Snapshot out;
  std::string err;
  REQUIRE(ga::monitor::decode_snapshot(wire, &out, &err));
  CHECK(out.header.magic == ga::monitor::kMagic);
  CHECK(out.header.proto == ga::monitor::kProtoVersion);
  CHECK(out.header.workers == 2);
  CHECK(out.header.pid == 1234);
  CHECK(out.header.sample_ms == 2000);
  CHECK(out.header.cpu_pct == doctest::Approx(12.5));
  CHECK(out.header.cpu_log_avg_pct == doctest::Approx(9.5));
  CHECK(out.header.rss_bytes == 128'000'000);
  CHECK(out.header.rss_log_avg_bytes == 120'000'000);
  CHECK(std::string(out.header.build) == "abc123");
  REQUIRE(out.slots.size() == 2);
  CHECK(out.slots[0].active == 1);
  CHECK(out.slots[0].link_rate_bps == doctest::Approx(42'000'000.0));
  CHECK(out.slots[0].tx_avg_mbps == doctest::Approx(1.25));
  CHECK(out.slots[0].rx_avg_mbps == doctest::Approx(2.25));
  CHECK(out.slots[0].rtt_jitter_ms == doctest::Approx(8.5));
  CHECK(out.slots[0].rtt_mdev_ms == doctest::Approx(4.3));
  CHECK(out.slots[0].rtt_mdev_avg_ms == doctest::Approx(4.6));
  CHECK(out.slots[0].rtt_long_sigma_ms == doctest::Approx(5.5));
  CHECK(out.slots[0].peer_ploss_pct == doctest::Approx(3.25));
  CHECK(out.slots[0].peer_closs_pct == doctest::Approx(0.25));
  CHECK(out.slots[0].peer_hbloss_pct == doctest::Approx(4.5));
  CHECK(out.slots[0].floss_pct == doctest::Approx(10.0));
  CHECK(out.slots[0].floss_scale == doctest::Approx(0.75));
  CHECK(out.slots[0].tcp_budget_bps == doctest::Approx(2.5e6));
  CHECK(out.slots[0].udp_recent_bps == doctest::Approx(1.25e6));
  CHECK(out.slots[0].critical_recent_bps == doctest::Approx(0.75e6));
  CHECK(out.slots[0].tcp_recent_bps == doctest::Approx(3.25e6));
  CHECK(out.slots[0].stream_demand_bps == doctest::Approx(1.75e6));
  CHECK(out.slots[0].cable_tx_retx == 4);
  CHECK(out.slots[0].cable_tx_retx_bytes == 512);
  CHECK(out.slots[0].cable_rx_dups == 3);
  CHECK(out.slots[0].relay_unknown == 5);
  CHECK(out.slots[0].rx_outer_bad == 6);
  CHECK(out.slots[0].tx_outer_pad == 7);
  CHECK(out.slots[0].tcp_forward_maps == 2);
  CHECK(out.slots[0].tcp_forward_accepted == 8);
  CHECK(out.slots[0].tcp_forward_acceptfail == 1);
  CHECK(out.slots[0].socks_ka_ok == 13);
  CHECK(out.slots[0].socks_ka_fail == 1);
  CHECK(out.slots[0].tcp_ka_ok == 21);
  CHECK(out.slots[0].tcp_ka_fail == 2);
  CHECK(out.slots[0].fec_blocks == 11);
  CHECK(out.slots[0].fec_shards == 77);
  CHECK(out.slots[0].fec_fb == 12);
  CHECK(out.slots[0].fec_mchg_a == 1);
  CHECK(out.slots[0].fec_mchg_b == 2);
  CHECK(out.slots[0].fec_m == 1);
  CHECK(out.slots[0].fec_k == 6);
  CHECK(out.slots[0].fec_crit_m == 2);
  CHECK(out.slots[0].fec_crit_m_max == 3);
  CHECK(out.slots[0].fec_dlv_ok == 9);
  CHECK(out.slots[0].fec_dlv_blocks == 10);
  CHECK(out.slots[0].fec_blkmiss_pct == doctest::Approx(1.5));
  CHECK(out.slots[0].fec_crit_ok == 4);
  CHECK(out.slots[0].fec_crit_total == 5);
  CHECK(out.slots[0].fec_hold_ms == doctest::Approx(4.0));
  CHECK(out.slots[0].fec_gap_ms == doctest::Approx(0.4));
  CHECK(out.slots[0].fec_loss_pct == doctest::Approx(0.5));
  CHECK(out.slots[0].fec_amp == doctest::Approx(1.25));
  CHECK(out.slots[0].fec_peer_m_stream == 1);
  CHECK(out.slots[0].fec_peer_m_crit == 2);
  CHECK(out.slots[0].fec_rx_blocks_ok == 9);
  CHECK(out.slots[0].fec_rx_blocks_lost == 1);
  CHECK(out.slots[0].fec_rx_auth_fail == 1);
  CHECK(out.slots[0].fec_drop_critical == 2);
  CHECK(out.slots[0].fec_pace_bo == 1);
  CHECK(out.slots[0].fec_config_clamped == 3);
  CHECK(out.slots[0].relay_pace_drop_stream == 3);
  CHECK(out.slots[0].relay_pace_drop_critical == 4);
  CHECK(out.slots[0].relay_flows == 3);
  CHECK(out.slots[0].relay_max == 96);
  CHECK(out.slots[1].active == 0);

  // 长度, magic, 协议版本, worker 数任何一项错都必须拒绝.
  std::vector<std::uint8_t> bad = wire;
  bad.pop_back();
  err.clear();
  CHECK_FALSE(ga::monitor::decode_snapshot(bad, &out, &err));
  CHECK_FALSE(err.empty());

  bad = wire;
  bad[4] ^= 0xFFu;
  err.clear();
  CHECK_FALSE(ga::monitor::decode_snapshot(bad, &out, &err));

  bad = wire;
  std::uint32_t proto = 999;
  std::memcpy(bad.data() + 8, &proto, sizeof(proto));
  err.clear();
  CHECK_FALSE(ga::monitor::decode_snapshot(bad, &out, &err));
  CHECK(err.find("protocol") != std::string::npos);

  CHECK(ga::monitor::peek_frame_total(std::span<const std::uint8_t>(
            wire.data(), 2)) == 0);
  CHECK(ga::monitor::peek_frame_total(std::span<const std::uint8_t>(
            wire.data(), 4)) == static_cast<std::int32_t>(wire.size()));
}

TEST_CASE("monitor: decode validation guards and bad header fields") {
  Snapshot s;
  s.header.role = static_cast<std::uint32_t>(Role::kClient);
  s.slots.resize(1);
  s.slots[0].active = 1;
  s.slots[0].rx_mbps = 3.5;
  const std::vector<std::uint8_t> wire = ga::monitor::encode_snapshot(s);
  REQUIRE(!wire.empty());

  Snapshot out;
  std::string err;
  CHECK_FALSE(ga::monitor::decode_snapshot(wire, nullptr, &err));
  CHECK(err == "decode: null output");

  err.clear();
  CHECK_FALSE(ga::monitor::decode_snapshot(
      std::span<const std::uint8_t>(wire.data(), 3), &out, &err));
  CHECK(err.find("short frame") != std::string::npos);

  auto mutate_header = [&](void (*fn)(ga::monitor::SnapshotHeader*)) {
    std::vector<std::uint8_t> bad = wire;
    ga::monitor::SnapshotHeader hdr{};
    std::memcpy(&hdr, bad.data() + 4, sizeof(hdr));
    fn(&hdr);
    std::memcpy(bad.data() + 4, &hdr, sizeof(hdr));
    std::string e;
    CHECK_FALSE(ga::monitor::decode_snapshot(bad, &out, &e));
    return e;
  };
  err = mutate_header([](ga::monitor::SnapshotHeader* h) { h->role = 99; });
  CHECK(err.find("bad role") != std::string::npos);
  err = mutate_header([](ga::monitor::SnapshotHeader* h) { h->workers = 0; });
  CHECK(err.find("bad worker count") != std::string::npos);
  err = mutate_header(
      [](ga::monitor::SnapshotHeader* h) { h->workers = ga::monitor::kMaxWorkers + 1; });
  CHECK(err.find("bad worker count") != std::string::npos);
  err = mutate_header([](ga::monitor::SnapshotHeader* h) { h->workers = 2; });
  CHECK(err.find("payload size mismatch") != std::string::npos);

  Snapshot empty;
  empty.slots.clear();
  CHECK(ga::monitor::encode_snapshot(empty).empty());
  Snapshot too_many;
  too_many.slots.resize(ga::monitor::kMaxWorkers + 1);
  CHECK(ga::monitor::encode_snapshot(too_many).empty());

  std::vector<std::uint8_t> tiny(4, 0);
  std::uint32_t small = 1;
  std::memcpy(tiny.data(), &small, sizeof(small));
  CHECK(ga::monitor::peek_frame_total(tiny) == -1);
  std::uint32_t huge = 0x7fffffffu;
  std::memcpy(tiny.data(), &huge, sizeof(huge));
  CHECK(ga::monitor::peek_frame_total(tiny) == -1);
}

TEST_CASE("monitor: process stats keeps instant and log-window averages") {
  ProcessStats ps;
  ps.configure(10000);
  CHECK(ps.instant_cpu_pct(0) == doctest::Approx(-1.0));
  CHECK(ps.current_rss_bytes() == 0);
  REQUIRE(ps.add_sample(0, 0, 100'000'000));
  CHECK(ps.current_rss_bytes() == 100'000'000);
  CHECK(ps.instant_cpu_pct(0) == doctest::Approx(-1.0));
  CHECK_FALSE(ps.add_sample(20'000'000, 1, 200'000'000));  // < 50ms ignored

  REQUIRE(ps.add_sample(1'000'000'000, 500'000'000, 200'000'000));
  CHECK(ps.instant_cpu_pct(1'000'000'000) == doctest::Approx(50.0));
  CHECK(ps.log_avg_cpu_pct(1'000'000'000) == doctest::Approx(50.0));
  CHECK(ps.log_avg_rss_bytes(1'000'000'000) == 150'000'000);

  REQUIRE(ps.add_sample(2'000'000'000, 1'500'000'000, 300'000'000));
  CHECK(ps.instant_cpu_pct(2'000'000'000) == doctest::Approx(100.0));
  CHECK(ps.log_avg_cpu_pct(2'000'000'000) == doctest::Approx(75.0));
  CHECK(ps.log_avg_rss_bytes(2'000'000'000) == 200'000'000);
  CHECK(ps.current_rss_bytes() == 300'000'000);
}

