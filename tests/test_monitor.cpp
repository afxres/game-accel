#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>

#include "doctest.h"
#include "monitor/monitor.h"
#include "monitor/process_stats.h"

// JSON 快照线格式与严格版本校验.

using ga::monitor::ProcessStats;
using ga::monitor::Role;
using ga::monitor::Snapshot;
using ga::monitor::SnapshotHeader;
using ga::monitor::SlotSnapshot;

TEST_CASE("monitor: JSON snapshot encode/decode roundtrip and validation") {
  Snapshot s;
  s.header.role = static_cast<std::uint32_t>(Role::kServer);
  s.header.pid = 1234;
  s.header.sample_ms = 2000;
  s.header.start_ns = 10;
  s.header.sampled_ns = 20;
  s.header.start_wall_ms = 1'700'000'000'000LL;
  s.header.sampled_wall_ms = 1'700'000'001'000LL;
  s.header.cpu_pct = 12.5;
  s.header.cpu_log_avg_pct = 9.5;
  s.header.rss_bytes = 128'000'000;
  s.header.rss_log_avg_bytes = 120'000'000;
  s.header.instance = "ga-server";
  s.header.peer = "203.0.113.10:4042";
  s.header.socks5_bind = "0.0.0.0";
  s.header.tcp_enabled = 1;
  s.header.socks5_port = 1080;
  s.header.listen_port = 4042;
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

  const std::string wire = ga::monitor::encode_snapshot(s);
  REQUIRE_FALSE(wire.empty());
  CHECK(wire.back() == '\n');
  CHECK(wire.find('\n') == wire.size() - 1);
  CHECK(wire.size() <= ga::monitor::kMaxSnapshotJsonBytes);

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
  CHECK(out.header.instance == "ga-server");
  CHECK(out.header.peer == "203.0.113.10:4042");
  CHECK(out.header.socks5_bind == "0.0.0.0");
  CHECK(out.header.tcp_enabled == 1);
  CHECK(out.header.socks5_port == 1080);
  CHECK(out.header.listen_port == 4042);
  CHECK(out.header.sampled_wall_ms == 1'700'000'001'000LL);
  REQUIRE(out.slots.size() == 2);
  CHECK(out.slots[0].active == 1);
  CHECK(out.slots[0].link_rate_bps == doctest::Approx(42'000'000.0));
  CHECK(out.slots[0].tx_avg_mbps == doctest::Approx(1.25));
  CHECK(out.slots[0].rx_avg_mbps == doctest::Approx(2.25));
  CHECK(out.slots[0].rtt_jitter_ms == doctest::Approx(8.5));
  CHECK(out.slots[0].rtt_mdev_ms == doctest::Approx(4.3));
  CHECK(out.slots[0].rtt_mdev_avg_ms == doctest::Approx(4.6));
  CHECK(out.slots[0].rtt_long_sigma_ms == doctest::Approx(5.5));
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

  std::string compact = wire;
  compact.pop_back();
  Snapshot out2;
  CHECK(ga::monitor::decode_snapshot(compact, &out2, &err));

  // Bad inputs must be rejected cleanly.
  err.clear();
  CHECK_FALSE(ga::monitor::decode_snapshot(compact, nullptr, &err));
  CHECK(err == "decode: null output");

  err.clear();
  CHECK_FALSE(ga::monitor::decode_snapshot("not json", &out, &err));
  CHECK_FALSE(err.empty());

  auto replace_once = [](std::string in, const std::string& from,
                         const std::string& to) {
    const std::size_t p = in.find(from);
    if (p != std::string::npos) {
      in.replace(p, from.size(), to);
    }
    return in;
  };
  err.clear();
  const std::string proto_key =
      "\"proto\":" + std::to_string(ga::monitor::kProtoVersion);
  CHECK_FALSE(ga::monitor::decode_snapshot(
      replace_once(compact, proto_key, "\"proto\":999"), &out, &err));
  CHECK(err.find("protocol") != std::string::npos);
  err.clear();
  const std::string magic_key =
      "\"magic\":" + std::to_string(ga::monitor::kMagic);
  CHECK_FALSE(ga::monitor::decode_snapshot(
      replace_once(compact, magic_key, "\"magic\":1"), &out, &err));
  CHECK(err.find("magic") != std::string::npos);
  err.clear();
  CHECK_FALSE(ga::monitor::decode_snapshot(
      replace_once(compact, "\"role\":\"server\"", "\"role\":\"bogus\""), &out, &err));
  CHECK(err.find("role") != std::string::npos);

  // 所有 header/slot 字段都是必填项, 缺字段不能被静默填默认值.
  err.clear();
  CHECK_FALSE(ga::monitor::decode_snapshot(
      replace_once(compact, "\"build\":\"abc123\",", ""), &out, &err));
  CHECK(err.find("build") != std::string::npos);
  err.clear();
  CHECK_FALSE(ga::monitor::decode_snapshot(
      replace_once(compact, "\"seq\":0,", ""), &out, &err));
  CHECK_FALSE(err.empty());

  // Version check: magic / proto / build strict equality.
  SnapshotHeader h = out.header;
  CHECK(ga::monitor::check_snapshot_version(h, "abc123", &err));
  CHECK_FALSE(ga::monitor::check_snapshot_version(h, "other", &err));
  CHECK(err.find("build mismatch") != std::string::npos);
  h.proto = ga::monitor::kProtoVersion + 1;
  CHECK_FALSE(ga::monitor::check_snapshot_version(h, "abc123", &err));
  CHECK(err.find("proto") != std::string::npos);
  h = out.header;
  h.magic = 0;
  CHECK_FALSE(ga::monitor::check_snapshot_version(h, "abc123", &err));

  Snapshot empty;
  empty.slots.clear();
  CHECK(ga::monitor::encode_snapshot(empty).empty());
  Snapshot too_many;
  too_many.slots.resize(ga::monitor::kMaxWorkers + 1);
  CHECK(ga::monitor::encode_snapshot(too_many).empty());
}

TEST_CASE("monitor: process stats keeps instant and log-window averages") {
  ProcessStats ps;
  ps.configure(10000);
  CHECK(ps.instant_cpu_pct(0) == doctest::Approx(-1.0));
  CHECK(ps.current_rss_bytes() == 0);
  REQUIRE(ps.add_sample(0, 0, 100'000'000));
  CHECK(ps.current_rss_bytes() == 100'000'000);
  CHECK(ps.instant_cpu_pct(0) == doctest::Approx(-1.0));
  CHECK_FALSE(ps.add_sample(20'000'000, 1, 200'000'000));

  REQUIRE(ps.add_sample(1'000'000'000, 500'000'000, 200'000'000));
  CHECK(ps.instant_cpu_pct(1'000'000'000) == doctest::Approx(50.0));
  CHECK(ps.log_avg_cpu_pct(1'000'000'000) == doctest::Approx(50.0));
  CHECK(ps.log_avg_rss_bytes(1'000'000'000) == doctest::Approx(150'000'000));

  REQUIRE(ps.add_sample(2'000'000'000, 1'500'000'000, 300'000'000));
  CHECK(ps.instant_cpu_pct(2'000'000'000) == doctest::Approx(100.0));
  CHECK(ps.log_avg_cpu_pct(2'000'000'000) == doctest::Approx(75.0));
  CHECK(ps.log_avg_rss_bytes(2'000'000'000) == doctest::Approx(200'000'000));
  CHECK(ps.current_rss_bytes() == 300'000'000);
}
