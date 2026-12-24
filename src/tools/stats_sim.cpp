#include "tools/stats_sim.h"

#include <cstdio>
#include <cstdlib>
#include <random>
#include <string_view>

#include "metrics/loss_monitor.h"
#include "tools/format.h"

namespace ga::tools {

// 观测层的离线验收入口. 两件事:
// --table 在给定速率/擦除率下, 把 k -> 冗余 -> 延迟 -> 失块率 算出来
// --trace 喂合成的丢包轨迹 (Gilbert-Elliott 两状态), 看控制环怎么走
// 之所以先用仿真: 不能拿真实对局去调倍率, 抖动会把参数调到不可复现的位置.
int cmd_stats_sim(int argc, char** argv) {
  using namespace ga::metrics;

  double rate_kbps = 2540.0;
  double shard_bytes = 1200.0;
  double loss = 0.09;
  double burst = 1.4;  // 平均突发长度 (片); 1.0 即均匀随机
  double seconds = 60.0;
  int k_fixed = 6;
  bool table = false;
  bool trace = false;
  std::uint32_t seed = 12345;

  for (int i = 0; i < argc; ++i) {
    const bool has_next = i + 1 < argc;
    const std::string_view arg = argv[i];
    if (arg == "--table") {
      table = true;
    } else if (arg == "--trace") {
      trace = true;
    } else if (arg == "--rate-kbps" && has_next) {
      rate_kbps = std::atof(argv[++i]);
    } else if (arg == "--shard-bytes" && has_next) {
      shard_bytes = std::atof(argv[++i]);
    } else if (arg == "--loss" && has_next) {
      loss = std::atof(argv[++i]);
    } else if (arg == "--burst" && has_next) {
      burst = std::atof(argv[++i]);
    } else if (arg == "--seconds" && has_next) {
      seconds = std::atof(argv[++i]);
    } else if (arg == "--k" && has_next) {
      k_fixed = std::atoi(argv[++i]);
    } else if (arg == "--seed" && has_next) {
      seed = static_cast<std::uint32_t>(std::strtoul(argv[++i], nullptr, 10));
    } else {
      std::fprintf(stderr, "stats-sim: unknown arg %s\n", argv[i]);
      return 2;
    }
  }
  if (loss < 0.0 || loss >= 1.0) {
    std::fprintf(stderr, "stats-sim: --loss must be in [0,1)\n");
    return 2;
  }

  const double shards_per_s = rate_kbps * 1000.0 / 8.0 / shard_bytes;
  if (shards_per_s <= 0.0) {
    std::fprintf(stderr, "stats-sim: bad rate/shard size\n");
    return 2;
  }

  if (table) {
    char rate_buf[24];
    ga::fmt::bitrate(rate_kbps / 1000.0, rate_buf, sizeof(rate_buf));
    std::printf("link %s, shard %.0fB -> %.1f shd/s\n", rate_buf, shard_bytes,
                shards_per_s);
    std::printf("loss %.2f%%, target blkmiss 1e-2\n\n", loss * 100.0);
    std::printf("%3s %3s %8s %9s %9s %9s\n", "k", "n", "ovh", "blk_ms",
                "blkmiss", "note");
    for (int k = 2; k <= 16; ++k) {
      const std::uint8_t m = LossMonitor::required_parity(
          static_cast<std::uint8_t>(k), loss, 1e-2);
      const int n = k + static_cast<int>(m);
      const double pf = LossMonitor::binom_ge(
          static_cast<std::uint8_t>(n), static_cast<std::uint8_t>(m + 1), loss);
      const double latency_ms = static_cast<double>(k) / shards_per_s * 1000.0;
      const double overhead = static_cast<double>(m) / static_cast<double>(k);
      const char* note =
          overhead > 0.5 ? "over 50% cap" : (overhead > 0.4 ? "high" : "ok");
      std::printf("%3d %3d %7.0f%% %9.1f %9.4f %9s\n", k, n, overhead * 100.0,
                  latency_ms, pf, note);
    }
    std::printf(
        "\nread: shorter blocks cut fill latency but raise ovh; this is a "
        "math\n"
        "      constraint, not a preference. At 2.5Mbps, 12ms forces k=3, and\n"
        "      reaching blkmiss 1e-2 then needs >=60%% ovh.\n");
    return 0;
  }

  if (!trace) {
    std::fprintf(stderr, "stats-sim: need --table or --trace\n");
    return 2;
  }

  // Gilbert-Elliott: 好态不丢, 坏态必丢; 坏态占比 = loss, 平均突发长度 =
  // burst. burst <= 1 时退化成均匀随机.
  const double l = burst > 1.0 ? burst : 1.0;
  const double p = loss;
  const double r_bg = 1.0 / l;               // 坏态 -> 好态
  const double r_gb = p * r_bg / (1.0 - p);  // 好态 -> 坏态
  std::mt19937 rng(seed);
  std::uniform_real_distribution<double> uni(0.0, 1.0);
  bool bad = false;

  LossMonitor::Config cfg;
  cfg.k = static_cast<std::uint8_t>(k_fixed);
  LossMonitor mon(cfg);

  std::int64_t now_ns = 0;
  const std::int64_t dt_ns = static_cast<std::int64_t>(1e9 / shards_per_s);
  std::uint32_t next_block = 0;

  char trace_rate_buf[24];
  ga::fmt::bitrate(rate_kbps / 1000.0, trace_rate_buf, sizeof(trace_rate_buf));
  std::printf("link %s, shard %.0fB, loss %.2f%%, burst %.1f shd, k=%d\n",
              trace_rate_buf, shard_bytes, loss * 100.0, burst, k_fixed);
  std::printf("%4s %8s %8s %7s %11s %11s %7s %9s %7s %7s %7s %s\n", "t",
              "pre_FEC", "slow", "ovh", "obs_blkmiss", "pred_blkmiss", "clump",
              "post_FEC", "fill50", "fill95", "amp", "dec");

  const std::int64_t total_ns = static_cast<std::int64_t>(seconds * 1e9);
  std::int64_t next_report = 1'000'000'000;
  int sec = 1;

  while (now_ns < total_ns) {
    const Decision d = mon.decision();
    const int k = d.action == FecAction::kAdaptive ? d.k : cfg.k;
    const int parity = d.action == FecAction::kAdaptive ? d.parity : 0;
    const int n = k + parity;

    int arrived = 0;
    for (int i = 0; i < n; ++i) {
      // 先按当前状态决定丢不丢, 再迁移状态. 若在同一拍里既丢又迁移,
      // 进入坏态的那一片会被重复计入, 实测擦除率会高出 60% 以上.
      const bool drop = bad;
      if (bad) {
        if (uni(rng) < r_bg) {
          bad = false;
        }
      } else if (uni(rng) < r_gb) {
        bad = true;
      }
      now_ns += dt_ns;
      if (!drop) {
        arrived += 1;
        mon.on_shard(next_block, static_cast<std::uint8_t>(i),
                     static_cast<std::uint8_t>(k), static_cast<std::uint8_t>(n),
                     now_ns);
      }
    }
    const bool recovered = arrived >= k;
    mon.on_bytes(
        static_cast<std::uint64_t>(k) * static_cast<std::uint64_t>(shard_bytes),
        static_cast<std::uint64_t>(n) *
            static_cast<std::uint64_t>(shard_bytes));
    if (arrived == 0) {
      mon.resolve_missing(next_block, static_cast<std::uint8_t>(k),
                          static_cast<std::uint8_t>(n), now_ns);
    } else {
      mon.resolve(next_block, recovered, recovered, now_ns);
    }
    ++next_block;
    mon.tick(now_ns);

    if (now_ns >= next_report) {
      const Snapshot& s = mon.snapshot(now_ns);
      std::printf(
          "%3ds %8.4f %8.4f %6.0f%% %11.4f %11.4f %7.1f %9.4f %7.1f %7.1f "
          "%7.2f "
          "%s\n",
          sec, s.pre_fec_loss, s.pre_fec_loss_slow,
          mon.decision().overhead * 100.0, s.observed_fail, s.predicted_fail,
          s.burst_ratio, s.post_fec_loss, s.fill_p50_ms, s.fill_p95_ms,
          s.amplification, mon.decision().reason);
      next_report += 1'000'000'000;
      ++sec;
    }
  }

  const Snapshot& f = mon.snapshot(now_ns);
  const Counters& c = f.counters;
  std::printf("\ntotal %llu blk: rec %llu, lost %llu (%.2f%%)\n",
              static_cast<unsigned long long>(c.blocks),
              static_cast<unsigned long long>(c.blocks_recovered),
              static_cast<unsigned long long>(c.blocks_lost),
              c.blocks > 0 ? 100.0 * static_cast<double>(c.blocks_lost) /
                                 static_cast<double>(c.blocks)
                           : 0.0);
  std::printf(
      "shard: exp %llu rx %llu erase %llu (%.2f%%) -> post-FEC miss %.2f%%\n",
      static_cast<unsigned long long>(c.shards_expected),
      static_cast<unsigned long long>(c.shards_arrived),
      static_cast<unsigned long long>(c.shards_erased),
      c.shards_expected > 0 ? 100.0 * static_cast<double>(c.shards_erased) /
                                  static_cast<double>(c.shards_expected)
                            : 0.0,
      f.post_fec_loss * 100.0);
  std::printf(
      "amp %.2fx; mean loss run %.2f shd, clump %.1f (>%.1f = clustered, "
      "binomial model off)\n",
      f.amplification, f.mean_loss_run, f.burst_ratio, cfg.burst_ratio_limit);
  return 0;
}

}  // namespace ga::tools
