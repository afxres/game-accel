#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "doctest.h"
#include "fec/shard.h"
#include "monitor/hub.h"
#include "net/cable.h"
#include "tools/cli.h"
#include "tunnel/probe.h"
#include "tunnel/runtime.h"
#include "wire/block_link.h"
#include "wire/fec_negotiation.h"

// 隧道运行时的小件: 帧边界拼接, 探活载荷编解码, 协商参数到块层配置的翻译.

using ga::tunnel::append_frame;
using ga::tunnel::apply_relay_defaults;
using ga::tunnel::budget_config;
using ga::tunnel::decode_probe;
using ga::tunnel::encode_probe;
using ga::tunnel::fec_params_from_args;
using ga::tunnel::foreach_frame;
using ga::tunnel::load_psk;
using ga::tunnel::make_tunnel_block_config;
using ga::tunnel::peer_path_key;
using ga::tunnel::Probe;

TEST_SUITE("tunnel_runtime") {
  TEST_CASE("append_frame / foreach_frame 保留每条消息边界") {
    const std::array<std::uint8_t, 3> a{'a', 'b', 'c'};
    const std::array<std::uint8_t, 2> b{'x', 'y'};
    std::vector<std::uint8_t> whole;
    append_frame(&whole, a);
    append_frame(&whole, b);
    CHECK(whole.size() == 2 + a.size() + 2 + b.size());

    std::vector<std::vector<std::uint8_t>> got;
    foreach_frame(whole, [&got](std::span<const std::uint8_t> frame) {
      got.emplace_back(frame.begin(), frame.end());
    });
    REQUIRE(got.size() == 2);
    CHECK(got[0] == std::vector<std::uint8_t>(a.begin(), a.end()));
    CHECK(got[1] == std::vector<std::uint8_t>(b.begin(), b.end()));
  }

  TEST_CASE("foreach_frame 遇到截断长度就停, 不越界读") {
    const std::array<std::uint8_t, 4> bad{0, 5, 'a', 'b'};
    int frames = 0;
    foreach_frame(bad, [&frames](std::span<const std::uint8_t>) { ++frames; });
    CHECK(frames == 0);
  }

  TEST_CASE("Probe 编解码往返且拒绝错长度") {
    Probe p;
    p.seq = 0x0102030405060708ull;
    p.tns = 0x1122334455667788ll;
    p.rx_frames = 0x0a0b0c0d0e0f1011ull;
    p.ploss_bp = 1234;
    p.closs_bp = 56;
    p.hbloss_bp = 789;
    const auto raw = encode_probe(p);
    REQUIRE(raw.size() == ga::tunnel::kProbeWireLen);
    Probe out;
    REQUIRE(decode_probe(raw, &out));
    CHECK(out.seq == p.seq);
    CHECK(out.tns == p.tns);
    CHECK(out.rx_frames == p.rx_frames);
    CHECK(out.ploss_bp == p.ploss_bp);
    CHECK(out.closs_bp == p.closs_bp);
    CHECK(out.hbloss_bp == p.hbloss_bp);

    std::array<std::uint8_t, ga::tunnel::kProbeWireLen - 1> short_buf{};
    CHECK_FALSE(decode_probe(short_buf, &out));
  }

  TEST_CASE("note_peer_probe 解出对侧观测并把哨兵转成无效") {
    Probe p;
    p.ploss_bp = 250;
    p.closs_bp = 10;
    p.hbloss_bp = 500;
    ga::tunnel::PeerObservation obs;
    ga::tunnel::note_peer_probe(p, 999, &obs);
    CHECK(obs.report_ns == 999);
    CHECK(obs.ploss_pct == doctest::Approx(2.5));
    CHECK(obs.closs_pct == doctest::Approx(0.1));
    CHECK(obs.hbloss_pct == doctest::Approx(5.0));
    p.ploss_bp = ga::tunnel::kProbeLossInvalid;
    ga::tunnel::note_peer_probe(p, 1000, &obs);
    CHECK(obs.ploss_pct < 0.0);
  }

  TEST_CASE("fec_params_from_args 按 relay-class 映射类别并保留数值项") {
    ga::cli::TunnelArgs args;
    args.fec = true;
    args.tcp = true;
    args.fec_k = 5;
    args.fec_m = 2;
    args.shard_max = 1100;
    args.interleave = 3;
    args.fb_ms = 250;
    args.fec_target_pct = 0.8;
    args.crit_gap_ms = 4;

    args.relay_class = "stream";
    CHECK(fec_params_from_args(args).cls == ga::fec::kClassStream);
    args.relay_class = "adaptive";
    CHECK(fec_params_from_args(args).cls == ga::fec::kAdaptiveMode);
    args.relay_class = "critical";
    CHECK(fec_params_from_args(args).cls == ga::fec::kClassCritical);

    const ga::wire::FecParams p = fec_params_from_args(args);
    CHECK(p.enabled);
    CHECK(p.tcp);
    CHECK(p.k == 5);
    CHECK(p.max_m == 2);
    CHECK(p.shard_max == 1100);
    CHECK(p.interleave == 3);
    CHECK(p.fb_ms == 250);
    CHECK(p.target_ppm == 8000);
    CHECK(p.crit_gap_ms == 4);
  }

  TEST_CASE("budget_config 把探测上限与显式 TCP 上限映射进 LinkBudget") {
    ga::cli::TunnelArgs args;
    args.probe_max_kbps = 5'000;
    args.tcp_rate_kbps = 256;
    ga::wire::LinkBudgetConfig cfg = budget_config(args);
    CHECK(cfg.probe.max_bps == doctest::Approx(5'000'000.0));
    CHECK(cfg.tcp_rate_cap_bps == doctest::Approx(256'000.0));

    args.probe_max_kbps = 0;
    args.tcp_rate_kbps = 0;
    cfg = budget_config(args);
    CHECK(cfg.probe.max_bps == doctest::Approx(0.0));
    CHECK(cfg.tcp_rate_cap_bps == doctest::Approx(0.0));
  }

  TEST_CASE("make_tunnel_block_config 从协商结果建配置且初始 m=0") {
    ga::wire::FecParams p;
    p.k = 6;
    p.max_m = 3;
    p.target_ppm = 8000;
    p.cls = ga::fec::kAdaptiveMode;
    p.shard_max = 1427;
    p.interleave = 2;
    const ga::wire::BlockConfig cfg = make_tunnel_block_config(p);
    CHECK(cfg.k == 6);
    CHECK(cfg.m == 0);
    CHECK(cfg.max_m == 3);
    CHECK(cfg.target_ppm == 8000);
    CHECK(cfg.cls == ga::fec::kAdaptiveMode);
    CHECK(cfg.shard_max == 1427);
    CHECK(cfg.interleave == 2);
    CHECK(cfg.adaptive_interleave);
  }

  TEST_CASE("apply_relay_defaults 只给未显式设 shard-max 的 FEC 中继抬到 1427") {
    ga::cli::TunnelArgs args;
    args.fec = true;
    args.relay = true;
    args.shard_max = 1200;
    apply_relay_defaults(&args);
    CHECK(args.shard_max == 1427);

    ga::cli::TunnelArgs explicit_args;
    explicit_args.fec = true;
    explicit_args.relay = true;
    explicit_args.shard_max = 1200;
    explicit_args.shard_max_set = true;
    apply_relay_defaults(&explicit_args);
    CHECK(explicit_args.shard_max == 1200);

    ga::cli::TunnelArgs no_fec;
    no_fec.relay = true;
    no_fec.shard_max = 1200;
    apply_relay_defaults(&no_fec);
    CHECK(no_fec.shard_max == 1200);
  }

  TEST_CASE("peer_path_key 只取对端 IP 文本, IPv4/IPv6 都可表示") {
    sockaddr_storage v4{};
    auto* in4 = reinterpret_cast<sockaddr_in*>(&v4);
    in4->sin_family = AF_INET;
    in4->sin_port = htons(12345);
    in4->sin_addr.s_addr = htonl(0xc000020au);
    CHECK(peer_path_key(v4) == "192.0.2.10");

    sockaddr_storage v6{};
    auto* in6 = reinterpret_cast<sockaddr_in6*>(&v6);
    in6->sin6_family = AF_INET6;
    in6->sin6_port = htons(12345);
    REQUIRE(::inet_pton(AF_INET6, "2001:db8::1", &in6->sin6_addr) == 1);
    CHECK(peer_path_key(v6) == "2001:db8::1");

    sockaddr_storage other{};
    other.ss_family = AF_UNIX;
    CHECK_FALSE(peer_path_key(other).empty());
  }

  TEST_CASE("load_psk 的缺失/权限/格式错误与正常文件") {
    ga::cli::TunnelArgs args;
    ga::crypto::Psk psk{};
    CHECK_FALSE(load_psk(args, &psk));

    args.psk_file = "/tmp/ga-psk-nonexistent-" + std::to_string(::getpid());
    CHECK_FALSE(load_psk(args, &psk));

    char dir[] = "/tmp/ga-psk-XXXXXX";
    REQUIRE(::mkdtemp(dir) != nullptr);
    const std::string path = std::string(dir) + "/psk";
    const std::string hex(64, 'a');
    std::FILE* f = std::fopen(path.c_str(), "w");
    REQUIRE(f != nullptr);
    REQUIRE(std::fwrite(hex.data(), 1, hex.size(), f) == hex.size());
    std::fclose(f);

    // 组/其他用户可读的文件必须拒绝.
    REQUIRE(::chmod(path.c_str(), 0644) == 0);
    args.psk_file = path;
    CHECK_FALSE(load_psk(args, &psk));

    REQUIRE(::chmod(path.c_str(), 0600) == 0);
    CHECK(load_psk(args, &psk));
    CHECK(psk[0] == 0xaa);
    CHECK(psk[31] == 0xaa);

    // 命令行 hex 路径也按同样格式校验.
    args.psk_file.clear();
    args.psk_hex = "xyz";
    CHECK_FALSE(load_psk(args, &psk));
    args.psk_hex = hex;
    CHECK(load_psk(args, &psk));
    CHECK(psk[0] == 0xaa);
    ::unlink(path.c_str());
    ::rmdir(dir);
  }

  TEST_CASE("wait_ms_until 向上取整并夹到最大空闲等待") {
    using ga::tunnel::earlier;
    using ga::tunnel::wait_ms_until;
    CHECK(wait_ms_until(ga::tunnel::kNoDeadline, 0) ==
          ga::tunnel::kMaxIdleWaitMs);
    CHECK(wait_ms_until(100, 100) == 0);
    CHECK(wait_ms_until(99, 100) == 0);
    CHECK(wait_ms_until(1, 0) == 1);
    CHECK(wait_ms_until(1'000'000, 0) == 1);
    CHECK(wait_ms_until(1'000'001, 0) == 2);
    CHECK(wait_ms_until(250'000'000, 0) == 250);
    CHECK(wait_ms_until(10'000'000'000, 0) == ga::tunnel::kMaxIdleWaitMs);
    CHECK(earlier(5, 9) == 5);
    CHECK(earlier(9, 5) == 5);
    CHECK(ga::tunnel::ms_to_deadline(1.5, 100) == 1'500'100);
    CHECK(ga::tunnel::ms_to_deadline(-1.0, 100) == -999'900);

    // 空 fd 集合退化成 sleep; 死线已过也至少睡 1ms, 不空转.
    std::vector<pollfd> none;
    ga::tunnel::wait_events(&none, /*deadline_ns=*/0, /*now=*/100);
    ga::tunnel::wait_events(&none, /*deadline_ns=*/101, /*now=*/100);
  }

  TEST_CASE("send_shards 超长片报错, consume_feedback 拒绝畸形帧") {
    auto cable = ga::net::make_cable(ga::net::CableKind::kUdp);
    REQUIRE(cable != nullptr);
    sockaddr_storage to{};
    to.ss_family = AF_INET;
    std::string err;
    const std::vector<std::uint8_t> too_big(2000, 0x5a);
    const std::vector<ga::wire::OutFrame> shards{{too_big}};
    ga::wire::LayeredSender tx(nullptr, {});
    ga::wire::BlockReceiver rx(nullptr, {});
    ga::tunnel::send_shards(*cable, to, shards, tx, nullptr, &err);
    CHECK(err.find("exceeds cable payload cap") != std::string::npos);
    CHECK(err.find("2000") != std::string::npos);

    CHECK_FALSE(ga::tunnel::consume_feedback({}, tx, rx, 0));
  }

  TEST_CASE("next_reconnect_plan 按已建立与连续失败退避") {
    using ga::tunnel::kReconnectMaxMs;
    using ga::tunnel::kReconnectMinMs;
    using ga::tunnel::next_reconnect_plan;
    const auto fresh = next_reconnect_plan(true, 5000);
    CHECK(fresh.backoff_ms == 0);
    CHECK(fresh.wait_lo_ms == doctest::Approx(0.0));
    CHECK(fresh.wait_hi_ms == doctest::Approx(0.0));

    const auto first = next_reconnect_plan(false, 0);
    CHECK(first.backoff_ms == kReconnectMinMs);
    CHECK(first.wait_lo_ms == doctest::Approx(800.0));
    CHECK(first.wait_hi_ms == doctest::Approx(1200.0));

    const auto second = next_reconnect_plan(false, 1000);
    CHECK(second.backoff_ms == 2000);
    CHECK(second.wait_lo_ms == doctest::Approx(1600.0));
    CHECK(second.wait_hi_ms == doctest::Approx(2400.0));

    const auto capped = next_reconnect_plan(false, 20000);
    CHECK(capped.backoff_ms == kReconnectMaxMs);
    CHECK(next_reconnect_plan(false, kReconnectMaxMs).backoff_ms ==
          kReconnectMaxMs);
  }

  TEST_CASE("start_watch_socket 失败只打印并继续") {
    ga::cli::TunnelArgs args;
    const std::string missing =
        "/tmp/ga-watch-missing-" + std::to_string(::getpid()) +
        "/monitor.sock";
    args.watch_socket = missing;
    ga::monitor::MonitorHub hub(ga::monitor::Role::kClient, 1, "watch-test");
    ga::monitor::WatchServer server;
    ga::tunnel::start_watch_socket(args, &hub, &server);
    server.stop();
  }
}
