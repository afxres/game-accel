#include "tools/fec_sim.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <random>
#include <string>
#include <vector>

#include "crypto/handshake.h"
#include "crypto/session.h"
#include "fec/block_codec.h"
#include "fec/gf256.h"
#include "fec/shard.h"
#include "metrics/loss_monitor.h"
#include "tools/fec_test_util.h"
#include "tools/format.h"
#include "wire/block_link.h"

namespace ga::fec {
namespace {

using detail::make_session_pair;
using detail::parse_wire_shard;

struct SimResult {
  std::uint64_t blocks = 0;
  std::uint64_t blocks_ok = 0;
  std::uint64_t shards_sent = 0;
  std::uint64_t shards_dropped = 0;
  std::uint64_t payload = 0;
  std::uint64_t wire = 0;
  std::uint64_t delivered = 0;
  double theory = 0.0;
  double amplification = 0.0;
  double block_loss = 0.0;
  double shard_loss = 0.0;
  double delivered_ratio = 0.0;
  // 交织额外付出的等待 (封出到上线): 按块平均, 以及最坏的那一块.
  double ilv_hold_ms = 0.0;
  double ilv_hold_max_ms = 0.0;
  // 攒批能不能成立: 入包间隔, 生效上限, 被自适应关掉的块数.
  // 三者一起看才能解释"配置写 12ms 到底付了多少".
  double gap_ms = 0.0;
  double hold_limit_ms = 0.0;
  std::uint64_t hold_disabled = 0;
};

// 一行说清"攒批到底有没有用". 三个数缺一不可: 没有间隔就解释不了生效值
// 为什么是 0, 没有生效值就不知道玩家实际付了多少延迟, 没有块数就看不出
// 这是偶发还是常态.
void print_hold_diag(const SimResult& r, std::int64_t cfg_delay_ns) {
  const double cfg_ms = static_cast<double>(cfg_delay_ns) / 1e6;
  std::printf("  hold: gap %.2fms  deadline %.2fms  eff %.2fms", r.gap_ms,
              cfg_ms, r.hold_limit_ms);
  if (r.hold_limit_ms < cfg_ms - 1e-9) {
    std::printf(" (gap fits no 2nd pkt; %llu/%llu blk per-pkt, tax gone)\n\n",
                static_cast<unsigned long long>(r.hold_disabled),
                static_cast<unsigned long long>(r.blocks));
  } else {
    std::printf(" (hold on: blocks pack multiple pkts)\n\n");
  }
}

SimResult run_once(double p_loss, double burst, std::uint8_t k, std::uint8_t m,
                   std::size_t shard_max, std::size_t shard_min,
                   double rate_kbps, std::size_t pkt_size, double seconds,
                   std::uint32_t seed, std::uint8_t interleave = 1) {
  SimResult r;
  r.theory =
      metrics::LossMonitor::binom_ge(static_cast<std::uint8_t>(k + m),
                                     static_cast<std::uint8_t>(m + 1), p_loss);

  std::unique_ptr<crypto::Session> a;
  std::unique_ptr<crypto::Session> b;
  crypto::Psk psk{};
  if (!make_session_pair(psk, &a, &b)) {
    return r;
  }
  wire::BlockConfig cfg;
  cfg.k = k;
  cfg.m = m;
  cfg.max_m = m;
  cfg.shard_max = shard_max;
  cfg.shard_min = shard_min;
  cfg.block_delay_ns = 12'000'000;
  cfg.reassembly_ns = 120'000'000;
  cfg.interleave = interleave;
  wire::BlockSender tx(a.get(), cfg);
  wire::BlockReceiver rx(b.get(), cfg);

  // Gilbert-Elliott: 坏态必丢, 好态以 r_gb 转坏. 稳态丢包率 = p,
  // 平均突发长度 = 1/r_bg = burst. 和 stats-sim 用的是同一套参数化,
  // 这样两处的数字能对得上.
  const double r_gb = p_loss / (burst * (1.0 - p_loss));
  const double r_bg = 1.0 / burst;
  bool bad = false;
  std::mt19937 rng(seed);
  std::uniform_real_distribution<double> uni(0.0, 1.0);

  const int64_t pkt_ns = static_cast<int64_t>(static_cast<double>(pkt_size) *
                                              8.0 * 1e9 / (rate_kbps * 1000.0));
  const int64_t end_ns = static_cast<int64_t>(seconds * 1e9);
  std::vector<std::vector<std::uint8_t>> dgs;
  std::uint64_t seq = 0;

  auto ship = [&](std::int64_t now) {
    for (const auto& dg : dgs) {
      r.shards_sent += 1;
      // 只在"已经处于坏态"时丢包, 转入坏态的那一片不丢.
      // 这一行是实测擦除率能不能等于设定值的关键: 如果在转入那一步就丢,
      // 稳态丢包率会变成 P (坏) + P (好)·r_gb, 实测量出来比设定值高五成,
      // 于是整张表都在跟一个错误的横轴比较.
      bool drop = false;
      if (bad) {
        drop = true;
        if (uni(rng) < r_bg) {
          bad = false;
        }
      } else if (uni(rng) < r_gb) {
        bad = true;
      }
      if (drop) {
        r.shards_dropped += 1;
        continue;
      }
      std::vector<std::uint8_t> out;
      std::uint32_t bid = 0;
      if (rx.feed(dg, now, &out, &bid)) {
        r.delivered += out.size();
      }
    }
    dgs.clear();
  };

  for (std::int64_t now = 0; now < end_ns; now += pkt_ns) {
    std::vector<std::uint8_t> pkt(pkt_size);
    for (std::size_t i = 0; i < pkt_size; ++i) {
      pkt[i] = static_cast<std::uint8_t>((seq + i * 17) & 0xff);
    }
    ++seq;
    tx.add(pkt, now);
    tx.poll(now, &dgs);
    ship(now);
    rx.poll(now);
  }
  tx.flush(end_ns, &dgs);
  ship(end_ns);
  rx.poll(end_ns + 1'000'000'000);

  r.blocks = tx.stats().blocks;
  r.payload = tx.stats().payload;
  r.wire = tx.stats().wire;
  r.blocks_ok = rx.stats().rx_blocks_ok;
  const double ok = static_cast<double>(r.blocks_ok);
  const double total = static_cast<double>(r.blocks);
  r.block_loss = total > 0.0 ? 1.0 - ok / total : 0.0;
  r.amplification = r.payload > 0 ? static_cast<double>(r.wire) /
                                        static_cast<double>(r.payload)
                                  : 0.0;
  r.shard_loss = r.shards_sent > 0 ? static_cast<double>(r.shards_dropped) /
                                         static_cast<double>(r.shards_sent)
                                   : 0.0;
  r.delivered_ratio = r.payload > 0 ? static_cast<double>(r.delivered) /
                                          static_cast<double>(r.payload)
                                    : 0.0;
  // 注意: 这里**不能**报块内跨度 (fill). 这个台子没有串行化 — 一块的所有片
  // 都在同一个时间戳到达, 于是交付块的跨度恒为 0, 被直方图的 >0 判断滤掉,
  // 剩下的只有失败块按宽限期记的 240ms, 读出来 p50 = p95 = 243.5ms.
  // 那是"这个台子没有时间轴", 不是"块要等 243ms". 要看块内跨度得用闭环台.
  if (r.blocks > 0) {
    r.ilv_hold_ms = static_cast<double>(tx.stats().ilv_hold_ns) /
                    (static_cast<double>(r.blocks) * 1e6);
    r.ilv_hold_max_ms = static_cast<double>(tx.stats().ilv_hold_ns_max) / 1e6;
    r.gap_ms = static_cast<double>(tx.stats().gap_ns) / 1e6;
    r.hold_limit_ms = static_cast<double>(tx.hold_limit_ns()) / 1e6;
    r.hold_disabled = tx.stats().hold_disabled;
  }
  return r;
}

// ── 分层仿真: 关键包走副本, 连续流走块编码, 同一条坏线上跑 ─────────────────
//
// 这个台子要回答的问题只有一个: **分层到底买到了什么, 代价是多少. **
// 所以它必须让两类流量走同一条丢包通道 — 一次突发不区分包里装的是什么,
// 谁能躲过它, 靠的是发送方式, 不是靠类别标签.
struct LayeredResult {
  double shard_loss = 0.0;  // 线路片级擦除率 (两类合计, 就是"链路有多坏")
  // 关键包
  std::uint64_t crit_pkts = 0;
  std::uint64_t crit_lost = 0;
  double crit_loss = 0.0;    // 4 份全丢才算丢
  double crit_single = 0.0;  // 对照: 只发 1 份会丢多少 (= 该类片级擦除率)
  double crit_amp = 0.0;     // 关键流的带宽放大
  // 连续流
  std::uint64_t st_blocks = 0;
  double st_block_loss = 0.0;
  double st_amp = 0.0;
  std::uint8_t st_m = 0;
};

LayeredResult run_layered(double p_loss, double burst, std::uint8_t k,
                          std::uint8_t m, std::size_t shard_max,
                          std::size_t shard_min, double rate_kbps,
                          std::size_t pkt_size, double seconds,
                          int crit_per_sec, std::uint32_t seed) {
  LayeredResult r;
  constexpr std::int64_t kOneSec = 1'000'000'000;
  std::unique_ptr<crypto::Session> a;
  std::unique_ptr<crypto::Session> b;
  crypto::Psk psk{};
  if (!make_session_pair(psk, &a, &b)) {
    return r;
  }
  wire::BlockConfig cfg;
  cfg.k = k;
  cfg.m = m;
  cfg.max_m = m;
  cfg.shard_max = shard_max;
  cfg.shard_min = shard_min;
  cfg.block_delay_ns = 12'000'000;
  cfg.reassembly_ns = 120'000'000;
  wire::LayeredSender tx(a.get(), cfg);
  wire::BlockReceiver rx(b.get(), cfg);

  const double r_gb = p_loss / (burst * (1.0 - p_loss));
  const double r_bg = 1.0 / burst;
  bool bad = false;
  std::mt19937 rng(seed);
  std::uniform_real_distribution<double> uni(0.0, 1.0);

  const int64_t pkt_ns = static_cast<int64_t>(static_cast<double>(pkt_size) *
                                              8.0 * 1e9 / (rate_kbps * 1000.0));
  const int64_t end_ns = static_cast<int64_t>(seconds * 1e9);
  const int64_t crit_ns =
      crit_per_sec > 0 ? kOneSec / crit_per_sec : kOneSec * 1000;
  std::vector<std::vector<std::uint8_t>> dgs;
  std::uint64_t seq = 0;
  std::uint64_t crit_seq = 0;
  std::uint64_t crit_shards = 0;
  std::uint64_t crit_dropped = 0;
  std::uint64_t all_shards = 0;
  std::uint64_t all_dropped = 0;
  int64_t next_crit = 0;

  auto ship = [&](std::int64_t now) {
    for (const auto& dg : dgs) {
      fec::ShardHeader h;
      const bool is_crit =
          parse_wire_shard(b.get(), dg, &h) && h.cls == fec::kClassCritical;
      all_shards += 1;
      if (is_crit) {
        crit_shards += 1;
      }
      bool drop = false;
      if (bad) {
        drop = true;
        if (uni(rng) < r_bg) {
          bad = false;
        }
      } else if (uni(rng) < r_gb) {
        bad = true;
      }
      if (drop) {
        all_dropped += 1;
        if (is_crit) {
          crit_dropped += 1;
        }
        continue;
      }
      std::vector<std::uint8_t> out;
      std::uint32_t bid = 0;
      rx.feed(dg, now, &out, &bid);
    }
    dgs.clear();
  };

  for (std::int64_t now = 0; now < end_ns; now += pkt_ns) {
    // 关键包: 输入 / 开火那一类, 24 字节, 按固定频率来.
    while (crit_per_sec > 0 && now >= next_crit) {
      std::vector<std::uint8_t> cp(24);
      for (std::size_t i = 0; i < cp.size(); ++i) {
        cp[i] = static_cast<std::uint8_t>((crit_seq * 7 + i * 13) & 0xff);
      }
      ++crit_seq;
      tx.add(fec::kClassCritical, cp, next_crit);
      tx.poll(next_crit, &dgs);
      ship(next_crit);
      next_crit += crit_ns;
    }

    std::vector<std::uint8_t> pkt(pkt_size);
    for (std::size_t i = 0; i < pkt_size; ++i) {
      pkt[i] = static_cast<std::uint8_t>((seq + i * 17) & 0xff);
    }
    ++seq;
    tx.add(fec::kClassStream, pkt, now);
    tx.poll(now, &dgs);
    ship(now);
  }
  tx.flush(end_ns, &dgs);
  ship(end_ns);
  rx.poll(end_ns + 1'000'000'000);

  const wire::BlockStats& cs = tx.stream().stats();
  const wire::BlockStats& cc = tx.critical().stats();
  const wire::BlockStats& rs = rx.stats();

  r.crit_pkts = cc.blocks;
  // 关键包的丢失**只能**用"封了多少 − 交了多少"来算. 片级口径在这里彻底失效:
  // 4 份全丢是关键包唯一的失败形态, 而那种块在接收侧连槽位都没建过,
  // 所以它的分子分母同时消失 — 读出来永远是 0.000%, 一片祥和.
  const std::uint64_t cr_sealed = cc.blocks;
  const std::uint64_t cr_ok =
      rs.rx_crit_ok < cr_sealed ? rs.rx_crit_ok : cr_sealed;
  r.crit_lost = cr_sealed - cr_ok;
  r.crit_loss = cr_sealed > 0 ? static_cast<double>(r.crit_lost) /
                                    static_cast<double>(cr_sealed)
                              : 0.0;
  r.shard_loss = all_shards > 0 ? static_cast<double>(all_dropped) /
                                      static_cast<double>(all_shards)
                                : 0.0;
  // 单份对照: 这个类的片级擦除率. 它是"如果把 3 个校验片省掉"会丢多少 —
  // 也是"多副本值不值"的分母.
  r.crit_single = crit_shards > 0 ? static_cast<double>(crit_dropped) /
                                        static_cast<double>(crit_shards)
                                  : 0.0;
  // 关键流的开销要跟"不保护的同一个包"比, 而不是跟裸载荷比.
  // 一个普通的加密数据报 = 20 字节外层头 + 载荷 + 16 字节 tag, 这部分开销
  // 任何方案都要付. 拿它当分母量出来是 3.9x; 拿裸载荷当分母会量出 8.5x,
  // 把 FEC 没造成的那一半记账记到了 FEC 头上.
  const double crit_nofec =
      static_cast<double>(cc.payload) +
      static_cast<double>(cc.blocks) * (crypto::kOuterHdrLen + crypto::kTagLen);
  r.crit_amp =
      crit_nofec > 0.0 ? static_cast<double>(cc.wire) / crit_nofec : 0.0;
  r.st_blocks = cs.blocks;
  const std::uint64_t st_ok =
      rs.rx_blocks_ok > rs.rx_crit_ok ? rs.rx_blocks_ok - rs.rx_crit_ok : 0;
  r.st_block_loss = cs.blocks > 0 ? 1.0 - static_cast<double>(st_ok) /
                                              static_cast<double>(cs.blocks)
                                  : 0.0;
  r.st_amp = cs.payload > 0 ? static_cast<double>(cs.wire) /
                                  static_cast<double>(cs.payload)
                            : 0.0;
  r.st_m = tx.stream().parity();
  return r;
}

// ── 闭环仿真: 反馈真的走一遍线缆 ─────────────────────────────────────────
//
// 这个台子存在的理由: `run_once` 只能回答"给定 m, 失块率是多少", 而真正的
// 问题是"没人告诉发送侧 m 该是多少时, 它能自己找到吗". 这两件事差着一条
// 反馈链路, 而那条链路本身也会丢包, 有延迟, 有采样周期.
constexpr std::int64_t kOneSecNs = 1'000'000'000;
//
// 刻意模拟的三件事:
// · 串行化: 片不是瞬间到线的, 按 8·len/rate 一个个排出去;
// · 单向时延: 数据与反馈都要走一段传播延迟, 反馈因此永远是"过时的";
// · 反馈丢失与重排: 反馈也走同一条会丢包的通道.
// 少了任何一条, 闭环都会显得比真实情况好得多 — 这是仿真最容易骗自己的地方.
struct LoopResult {
  double erasure_true = 0.0;
  double block_loss = 0.0;
  double amplification = 0.0;
  double delivered_ratio = 0.0;
  double fill_p50 = 0.0;
  double fill_p95 = 0.0;
  double parity_avg = 0.0;
  std::uint8_t parity_min = 0;
  std::uint8_t parity_max = 0;
  std::uint64_t blocks = 0;
  std::uint64_t blocks_ok = 0;
  std::uint64_t fb_sent = 0;
  std::uint64_t fb_lost = 0;
};

LoopResult run_closed_loop(double p_loss, double burst, std::uint8_t k,
                           std::uint8_t m0, std::size_t shard_max,
                           std::size_t shard_min, double rate_kbps,
                           double line_kbps, std::size_t pkt_size,
                           double seconds, double one_way_ms,
                           double fb_period_ms, bool adaptive, bool trace,
                           std::uint32_t seed, std::uint8_t interleave) {
  LoopResult out;
  out.parity_min = m0;
  out.parity_max = m0;

  std::unique_ptr<crypto::Session> a;
  std::unique_ptr<crypto::Session> b;
  crypto::Psk psk{};
  if (!make_session_pair(psk, &a, &b)) {
    return out;
  }
  wire::BlockConfig cfg;
  cfg.k = k;
  cfg.m = m0;
  cfg.max_m = std::max(m0, static_cast<std::uint8_t>(k / 2));
  cfg.shard_max = shard_max;
  cfg.shard_min = shard_min;
  cfg.block_delay_ns = 12'000'000;
  // 重组死线必须容得下交织带来的跨度: 一块的最后一片要等后面 d-1 块都开出来,
  // 所以跨度最长 d×block_delay. 死线还是按"整块 + 余量"给, 不按 d 缩放 —
  // 缩放会让交织把死线也一起放宽, 于是"块丢了"变成"块永远不会丢".
  cfg.reassembly_ns = 120'000'000;
  cfg.interleave = interleave;
  wire::BlockSender tx(a.get(), cfg);
  wire::BlockReceiver rx(b.get(), cfg);

  const double r_gb = p_loss / (burst * (1.0 - p_loss));
  const double r_bg = 1.0 / burst;
  bool bad = false;
  std::mt19937 rng(seed);
  std::uniform_real_distribution<double> uni(0.0, 1.0);

  const int64_t pkt_ns = static_cast<int64_t>(static_cast<double>(pkt_size) *
                                              8.0 * 1e9 / (rate_kbps * 1000.0));
  const int64_t end_ns = static_cast<int64_t>(seconds * 1e9);
  const int64_t owd_ns = static_cast<int64_t>(one_way_ms * 1e6);
  const int64_t fb_period_ns = static_cast<int64_t>(fb_period_ms * 1e6);

  struct Pending {
    std::int64_t at;
    std::vector<std::uint8_t> dg;
  };
  std::vector<Pending> wire_q;
  std::size_t wire_head = 0;
  struct FbPending {
    std::int64_t at;
    wire::Feedback fb;
  };
  std::vector<FbPending> fb_q;
  std::size_t fb_head = 0;

  std::vector<std::vector<std::uint8_t>> dgs;
  std::uint64_t seq = 0;
  std::uint64_t shards_sent = 0;
  std::uint64_t shards_dropped = 0;
  std::uint64_t delivered = 0;
  double parity_sum = 0.0;
  std::uint64_t parity_n = 0;
  std::int64_t tx_clock = 0;  // 串行化时钟, 只在出片时前进
  std::int64_t next_fb_ns = fb_period_ns;
  std::int64_t next_trace_ns = kOneSecNs;

  auto deliver_due = [&](std::int64_t now) {
    while (wire_head < wire_q.size() && wire_q[wire_head].at <= now) {
      std::vector<std::uint8_t> plain_out;
      std::uint32_t bid = 0;
      if (rx.feed(wire_q[wire_head].dg, now, &plain_out, &bid)) {
        delivered += plain_out.size();
      }
      ++wire_head;
    }
    while (fb_head < fb_q.size() && fb_q[fb_head].at <= now) {
      const wire::Feedback& f = fb_q[fb_head].fb;
      if (adaptive) {
        tx.on_feedback(f, now);
      }
      ++fb_head;
    }
    // 队列只增不减会一直涨; 定期压缩, 代价是偶尔一次 memmove.
    if (wire_head > 4096 && wire_head * 2 > wire_q.size()) {
      wire_q.erase(wire_q.begin(),
                   wire_q.begin() + static_cast<std::ptrdiff_t>(wire_head));
      wire_head = 0;
    }
    if (fb_head > 256 && fb_head * 2 > fb_q.size()) {
      fb_q.erase(fb_q.begin(),
                 fb_q.begin() + static_cast<std::ptrdiff_t>(fb_head));
      fb_head = 0;
    }
  };

  auto ship = [&](std::int64_t now) {
    for (const auto& dg : dgs) {
      shards_sent += 1;
      // 串行化: 这一片占用的线路时间.
      //
      // 这里必须用**线路速率**而不是应用速率. 第一版把两者当成一个数, 于是
      // 每发 120 字节载荷要占 120×1.1 字节的线时, 线路时钟比真实时钟快 10%,
      // 排队延迟一路涨到超过重组死线 — 表现是"擦除率莫名 50%, 块大面积丢",
      // 看起来像控制环坏了, 其实是仿真里的线路被自己写成了负数带宽.
      const int64_t bits = static_cast<int64_t>(dg.size()) * 8;
      const int64_t ser_ns =
          bits * 1'000'000'000LL / static_cast<int64_t>(line_kbps * 1000.0);
      tx_clock = (tx_clock > now ? tx_clock : now) + ser_ns;
      bool drop = false;
      if (bad) {
        drop = true;
        if (uni(rng) < r_bg) {
          bad = false;
        }
      } else if (uni(rng) < r_gb) {
        bad = true;
      }
      if (drop) {
        shards_dropped += 1;
        continue;
      }
      wire_q.push_back(Pending{tx_clock + owd_ns, dg});
    }
    dgs.clear();
  };

  for (std::int64_t now = 0; now <= end_ns; now += pkt_ns) {
    deliver_due(now);

    std::vector<std::uint8_t> pkt(pkt_size);
    for (std::size_t i = 0; i < pkt_size; ++i) {
      pkt[i] = static_cast<std::uint8_t>((seq + i * 17) & 0xff);
    }
    ++seq;
    tx.add(pkt, now);
    tx.poll(now, &dgs);
    ship(now);
    rx.poll(now);

    // 反馈: 接收侧算, 走同一条会丢包的通道回去.
    if (adaptive && now >= next_fb_ns) {
      next_fb_ns += fb_period_ns;
      const wire::Feedback f = rx.feedback(now);
      out.fb_sent += 1;
      bool drop = false;
      if (bad) {
        drop = true;
        if (uni(rng) < r_bg) {
          bad = false;
        }
      } else if (uni(rng) < r_gb) {
        bad = true;
      }
      if (drop) {
        out.fb_lost += 1;
      } else {
        fb_q.push_back(FbPending{now + owd_ns, f});
      }
    }

    if (trace && now >= next_trace_ns) {
      const auto& ts = tx.snapshot(now);
      const auto& rs = rx.snapshot(now);
      const auto& bs = rx.stats();
      const double settled = static_cast<double>(bs.rx_settled);
      const double lost = static_cast<double>(bs.rx_blocks_lost);
      const std::uint8_t m_now = tx.parity();
      if (m_now < out.parity_min) {
        out.parity_min = m_now;
      }
      if (m_now > out.parity_max) {
        out.parity_max = m_now;
      }
      parity_sum += static_cast<double>(m_now);
      parity_n += 1;
      std::printf(
          "  %4llds  %6.2f%%  %6.2f%%   %2u   %4.0f%%   %6.2f%%   %6.2f%%   "
          "%5.1fms  %5.2fx\n",
          static_cast<long long>(now / kOneSecNs), 100.0 * p_loss,
          100.0 * ts.pre_fec_loss, static_cast<unsigned>(m_now),
          100.0 * static_cast<double>(m_now) / static_cast<double>(k),
          settled > 0.0 ? 100.0 * lost / settled : 0.0,
          100.0 * rs.post_fec_loss, rs.fill_p50_ms,
          tx.stats().payload > 0 ? static_cast<double>(tx.stats().wire) /
                                       static_cast<double>(tx.stats().payload)
                                 : 0.0);
      std::printf(
          "        q=%zu lag=%.1fms  settled=%llu/%llu  ok=%llu to=%llu "
          "late=%llu"
          "  arr=%.2f/%.2f\n",
          wire_q.size() - wire_head, static_cast<double>(tx_clock - now) / 1e6,
          static_cast<unsigned long long>(bs.rx_settled),
          static_cast<unsigned long long>(tx.stats().blocks),
          static_cast<unsigned long long>(bs.rx_blocks_ok),
          static_cast<unsigned long long>(bs.rx_timeouts),
          static_cast<unsigned long long>(bs.rx_shards_late),
          rs.counters.blocks > 0
              ? static_cast<double>(rs.counters.shards_arrived) /
                    static_cast<double>(rs.counters.blocks)
              : 0.0,
          rs.counters.blocks > 0
              ? static_cast<double>(rs.counters.shards_expected) /
                    static_cast<double>(rs.counters.blocks)
              : 0.0);
      std::printf("        sent_sh=%llu drop_sh=%llu\n",
                  static_cast<unsigned long long>(shards_sent),
                  static_cast<unsigned long long>(shards_dropped));
      next_trace_ns += kOneSecNs;
    }
  }

  // 把剩下的发完再结算.
  std::int64_t tail = end_ns + 2'000'000'000LL;
  tx.flush(end_ns, &dgs);
  ship(end_ns);
  deliver_due(tail);
  rx.poll(tail);
  deliver_due(tail);

  out.blocks = tx.stats().blocks;
  out.blocks_ok = rx.stats().rx_blocks_ok;
  const double ok = static_cast<double>(out.blocks_ok);
  const double total = static_cast<double>(out.blocks);
  out.block_loss = total > 0.0 ? 1.0 - ok / total : 0.0;
  out.amplification = tx.stats().payload > 0
                          ? static_cast<double>(tx.stats().wire) /
                                static_cast<double>(tx.stats().payload)
                          : 0.0;
  out.delivered_ratio = tx.stats().payload > 0
                            ? static_cast<double>(delivered) /
                                  static_cast<double>(tx.stats().payload)
                            : 0.0;
  out.erasure_true = shards_sent > 0 ? static_cast<double>(shards_dropped) /
                                           static_cast<double>(shards_sent)
                                     : 0.0;
  const auto& rs = rx.snapshot(tail);
  out.fill_p50 = rs.fill_p50_ms;
  out.fill_p95 = rs.fill_p95_ms;
  out.parity_avg =
      parity_n > 0 ? parity_sum / static_cast<double>(parity_n) : m0;
  return out;
}

const char* arg_or(int argc, char** argv, const char* key, const char* dflt) {
  for (int i = 0; i < argc - 1; ++i) {
    if (std::strcmp(argv[i], key) == 0) {
      return argv[i + 1];
    }
  }
  return dflt;
}

}  // namespace

int cmd_sim(int argc, char** argv) {
  const std::uint8_t k =
      static_cast<std::uint8_t>(std::atoi(arg_or(argc, argv, "--k", "6")));
  const int m_hi = std::atoi(arg_or(argc, argv, "--m", "6"));
  const double p_loss = std::atof(arg_or(argc, argv, "--loss", "0.09"));
  const double burst = std::atof(arg_or(argc, argv, "--burst", "2.0"));
  const double rate_kbps = std::atof(arg_or(argc, argv, "--rate-kbps", "2540"));
  const std::size_t pkt_size = static_cast<std::size_t>(
      std::atoi(arg_or(argc, argv, "--pkt-size", "120")));
  const double seconds = std::atof(arg_or(argc, argv, "--seconds", "20"));
  const std::size_t shard_max = static_cast<std::size_t>(
      std::atoi(arg_or(argc, argv, "--shard-max", "1200")));
  const std::size_t shard_min = static_cast<std::size_t>(
      std::atoi(arg_or(argc, argv, "--shard-min", "64")));

  bool ilv_table = false;
  bool layered = false;
  for (int i = 0; i < argc; ++i) {
    if (std::strcmp(argv[i], "--ilv-table") == 0) {
      ilv_table = true;
    }
    if (std::strcmp(argv[i], "--layered") == 0) {
      layered = true;
    }
  }
  // 交织深度. --ilv-table 时它表示"测到几重", 缺省 3; 其余模式缺省 1 (关闭).
  std::uint8_t interleave = static_cast<std::uint8_t>(
      std::atoi(arg_or(argc, argv, "--interleave", ilv_table ? "3" : "1")));
  if (interleave < 1) {
    interleave = 1;
  }
  if (interleave > 8) {
    interleave = 8;
  }

  if (k == 0 || k > kMaxDataShards || m_hi < 0 || seconds <= 0.0) {
    std::fprintf(stderr, "invalid argument\n");
    return 2;
  }

  // ── 闭环模式 ────────────────────────────────────────────────────────
  bool closed = false;
  for (int i = 0; i < argc; ++i) {
    if (std::strcmp(argv[i], "--feedback") == 0) {
      closed = true;
    }
  }
  if (closed) {
    const std::uint8_t m0 =
        static_cast<std::uint8_t>(std::atoi(arg_or(argc, argv, "--m0", "0")));
    const double owd = std::atof(arg_or(argc, argv, "--one-way-ms", "15"));
    const double fb_ms = std::atof(arg_or(argc, argv, "--fb-ms", "25"));
    // 线路速率默认给到应用速率的 2 倍. 给足余量不是为了让数字好看, 而是因为
    // 游戏流量本来就用不满带宽; 一旦线路被打满, 排队延迟会主导一切, 那时
    // 讨论"FEC 加多少"没有意义 — 该讨论的是降码率.
    const double line_kbps =
        std::atof(arg_or(argc, argv, "--line-kbps", "0")) > 0.0
            ? std::atof(arg_or(argc, argv, "--line-kbps", "0"))
            : rate_kbps * 2.0;
    char app_rate_buf[24];
    char line_rate_buf[24];
    ga::fmt::bitrate(rate_kbps / 1000.0, app_rate_buf, sizeof(app_rate_buf));
    ga::fmt::bitrate(line_kbps / 1000.0, line_rate_buf, sizeof(line_rate_buf));
    if (m0 > kMaxTotalShards - k || fb_ms <= 0.0 || owd < 0.0 ||
        line_kbps <= rate_kbps) {
      std::fprintf(
          stderr,
          "invalid argument (line rate must exceed app rate: %s vs %s)\n",
          line_rate_buf, app_rate_buf);
      return 2;
    }
    std::printf(
        "closed: k=%u  loss %.1f%%  mean burst %.1f shd  app %s  line %s  "
        "pkt %zuB  ilv %u\n"
        "        owd %.0fms  fb %.0fms  m0=%u\n\n",
        static_cast<unsigned>(k), p_loss * 100.0, burst, app_rate_buf,
        line_rate_buf, pkt_size, static_cast<unsigned>(interleave), owd, fb_ms,
        static_cast<unsigned>(m0));
    std::printf(
        "    t  line_erase  tx_est  m   ovh  blkmiss_sum  post_FEC  "
        "fill_p50  amp\n");
    const LoopResult r = run_closed_loop(
        p_loss, burst, k, m0, shard_max, shard_min, rate_kbps, line_kbps,
        pkt_size, seconds, owd, fb_ms, true, true, 0x1234567u, interleave);
    std::printf(
        "\n  obs line_erase %.2f%%   blkmiss %.2f%%   dlv %.2f%%\n"
        "  mean amp %.2fx   ovh %.1f%% (m in %u..%u)   fill p50 %.1fms / p95 "
        "%.1fms\n"
        "  fb sent %llu, lost %llu (%.1f%%)\n",
        r.erasure_true * 100.0, r.block_loss * 100.0, r.delivered_ratio * 100.0,
        r.amplification, 100.0 * r.parity_avg / static_cast<double>(k),
        static_cast<unsigned>(r.parity_min),
        static_cast<unsigned>(r.parity_max), r.fill_p50, r.fill_p95,
        static_cast<unsigned long long>(r.fb_sent),
        static_cast<unsigned long long>(r.fb_lost),
        r.fb_sent > 0 ? 100.0 * static_cast<double>(r.fb_lost) /
                            static_cast<double>(r.fb_sent)
                      : 0.0);
    std::printf(
        "\nread:\n"
        "  tx_est is the erasure rate learned from feedback; its gap to "
        "line_erase is\n"
        "  the control loop steady-state error. It always lags (feedback "
        "takes a trip\n"
        "  and blocks must fill); watch the first seconds to see it catch up.\n"
        "  m starts at m0 and follows feedback.\n"
        "  blkmiss_sum covers blocks seen and settled by the receiver. "
        "The final\n"
        "  blkmiss also counts blocks that never reached the receiver.\n");
    return 0;
  }

  // ── 分层对比: 关键包 4 副本 vs 连续流块编码, 同一条坏线 ────────────────
  if (layered) {
    const int crit_hz =
        static_cast<int>(std::atoi(arg_or(argc, argv, "--crit-hz", "30")));
    const std::uint8_t m_fix = static_cast<std::uint8_t>(m_hi);
    if (m_fix > kMaxTotalShards - k) {
      std::fprintf(stderr, "m too large\n");
      return 2;
    }
    std::printf(
        "layered: crit k=1 + 3 copies (24B @ %dHz), stream k=%u + fixed "
        "m=%u\n"
        "         both share one loss channel; a burst ignores the class "
        "inside\n\n",
        crit_hz, static_cast<unsigned>(k), static_cast<unsigned>(m_fix));
    std::printf(
        "  burst  line_erase  crit_loss  single  crit_amp  st_blkmiss   "
        "ovh  st_amp\n");
    for (int b = 1; b <= 6; ++b) {
      const LayeredResult r =
          run_layered(p_loss, static_cast<double>(b), k, m_fix, shard_max,
                      shard_min, rate_kbps, pkt_size, seconds, crit_hz,
                      0x51ed270bu + static_cast<std::uint32_t>(b) * 4099u);
      std::printf(
          "  %7d   %6.2f%%    %7.3f%%   %6.2f%%   %6.1fx  %7.2f%%  "
          "%5.0f%%  %5.2fx\n",
          b, r.shard_loss * 100.0, r.crit_loss * 100.0, r.crit_single * 100.0,
          r.crit_amp, r.st_block_loss * 100.0,
          100.0 * static_cast<double>(m_fix) / static_cast<double>(k),
          r.st_amp);
    }
    std::printf(
        "\nread:\n"
        "  single is the shard-level erasure of the same critical packets: "
        "what is lost with\n"
        "  1 copy. 4 copies cut it to crit_loss; crit_amp is the bandwidth\n"
        "  multiplier paid. Both numbers together are the answer.\n"
        "  Copies are nearly free under independent erasure (all 4 must be "
        "lost), but die\n"
        "  together in a long burst: the 4 copies go out back-to-back, so a "
        "burst of\n"
        "  >=4 shards wipes them all out. That is why it suits input/fire "
        "(a few pkts,\n"
        "  tens of bytes), while continuous streams like position sync "
        "need block\n"
        "  coding: its overhead is spread over time and cannot be eaten by "
        "one burst.\n");
    return 0;
  }

  char rate_buf[24];
  ga::fmt::bitrate(rate_kbps / 1000.0, rate_buf, sizeof(rate_buf));
  std::printf(
      "k=%u  loss %.1f%%  mean burst %.1f shd  rate %s  pkt %zuB"
      "  shard_max %zuB\n",
      static_cast<unsigned>(k), p_loss * 100.0, burst, rate_buf, pkt_size,
      shard_max);
  std::printf("block fill 12ms (~%zu B payload)\n\n",
              static_cast<std::size_t>(static_cast<double>(rate_kbps) * 1000.0 *
                                       0.012 / 8.0));

  // ── 交织对比表: 只动一个变量 ──────────────────────────────────────────
  //
  // 固定 m, 同一段码流, 同一个种子, 只改交织深度. 想知道"交织值不值",
  // 别的办法都不干净: 换 m 会同时改变冗余, 换种子会在成簇链路上制造
  // 几十个百分点的抖动 (burst>1 时仿真噪声本来就大).
  if (ilv_table) {
    const std::uint8_t m_fix = static_cast<std::uint8_t>(m_hi);
    if (static_cast<int>(k) + static_cast<int>(m_fix) >
        static_cast<int>(kMaxTotalShards)) {
      std::fprintf(stderr, "k+m over limit\n");
      return 2;
    }
    std::printf(
        "ilv_table: k=%u  m=%u (fixed)  loss %.1f%%  mean burst %.1f shd  "
        "rate %s\n\n",
        static_cast<unsigned>(k), static_cast<unsigned>(m_fix), p_loss * 100.0,
        burst, rate_buf);
    std::printf(
        "  d    ovh  obs_erase  obs_blkmiss  pred_blkmiss   dlv   "
        "amp  hold_mean  hold_max\n");
    SimResult last;
    for (std::uint8_t d = 1; d <= interleave; ++d) {
      // 种子必须与 d 无关. 第一版按 d 派生种子, 于是每行跑的是不同的码流和
      // 不同的丢包实现 — 那不是"只动一个变量", 而是三个变量一起动,
      // 读出来的差值一半是交织, 一半是抽签.
      const SimResult r =
          run_once(p_loss, burst, k, m_fix, shard_max, shard_min, rate_kbps,
                   pkt_size, seconds, 0x9e3779b9u, d);
      last = r;
      std::printf(
          "  %-2d %5.0f%%   %7.2f%%  %8.2f%%  %8.2f%%  %6.2f%%   "
          "%6.2fx   %6.1fms   %6.1fms\n",
          static_cast<int>(d),
          100.0 * static_cast<double>(m_fix) / static_cast<double>(k),
          r.shard_loss * 100.0, r.block_loss * 100.0, r.theory * 100.0,
          r.delivered_ratio * 100.0, r.amplification, r.ilv_hold_ms,
          r.ilv_hold_max_ms);
    }
    print_hold_diag(last, 12'000'000);
    std::printf(
        "\nread:\n"
        "  pred_blkmiss is the independent-erasure prediction; its gap to "
        "obs_blkmiss is\n"
        "  the cost of clustering. d=1 has the largest gap (one block n "
        "shards go out\n"
        "  back-to-back, one burst hits them all); larger d shrinks it, which "
        "is what\n"
        "  interleaving buys.\n"
        "  hold_mean is the only cost of interleave: a sealed block waits for "
        "later blocks.\n"
        "  mean ~ (d-1)/2 * blk period, worst ~ (d-1) * period; players feel "
        "the worst,\n"
        "  so larger d is not always better: trade latency for blkmiss, pick "
        "by game tolerance.\n"
        "  This table has no time axis (shards arrive instantly), so read "
        "blkmiss and hold only;\n"
        "  real in-block span needs ga fec-sim --feedback, which models "
        "serialization and delay.\n");
    return 0;
  }

  std::printf(
      "  m    ovh  obs_erase  obs_blkmiss  pred_blkmiss   dlv   amp  "
      "blk_tx/rx\n");
  SimResult last;
  for (int m = 0; m <= m_hi; ++m) {
    if (static_cast<int>(k) + m > static_cast<int>(kMaxTotalShards)) {
      break;
    }
    const SimResult r = run_once(
        p_loss, burst, k, static_cast<std::uint8_t>(m), shard_max, shard_min,
        rate_kbps, pkt_size, seconds,
        0x9e3779b9u + static_cast<std::uint32_t>(m) * 7919u, interleave);
    last = r;
    std::printf(
        "  %-3d %5.0f%%   %7.2f%%  %8.2f%%  %8.2f%%  %6.2f%%   %6.2fx   "
        "%llu/%llu\n",
        m, 100.0 * static_cast<double>(m) / static_cast<double>(k),
        r.shard_loss * 100.0, r.block_loss * 100.0, r.theory * 100.0,
        r.delivered_ratio * 100.0, r.amplification,
        static_cast<unsigned long long>(r.blocks),
        static_cast<unsigned long long>(r.blocks_ok));
  }
  print_hold_diag(last, 12'000'000);

  std::printf(
      "\nread:\n"
      "  obs_blkmiss is measured this run (encode -> loss -> rebuild -> "
      "decrypt -> compare).\n"
      "  pred_blkmiss is the independent-erasure model P(Bin(k+m,p) >= m+1). "
      "A gap means\n"
      "  clustered erasure: extra parity buys less than expected, switch to "
      "copies or lower rate.\n"
      "  amp = wire bytes / payload bytes, incl. shard hdr, tag, padding and "
      "parity shards.\n");
  return 0;
}

}  // namespace ga::fec
