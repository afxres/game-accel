#include <array>
#include <cstdint>
#include <span>
#include <vector>

#include "doctest.h"
#include "fec/shard.h"
#include "tools/cli.h"
#include "tunnel/probe.h"
#include "tunnel/runtime.h"
#include "wire/block_link.h"
#include "wire/fec_negotiation.h"

// 隧道运行时的小件: 帧边界拼接, 探活载荷编解码, 协商参数到块层配置的翻译.

using ga::tunnel::append_frame;
using ga::tunnel::apply_relay_defaults;
using ga::tunnel::decode_probe;
using ga::tunnel::encode_probe;
using ga::tunnel::fec_params_from_args;
using ga::tunnel::foreach_frame;
using ga::tunnel::make_tunnel_block_config;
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
}
