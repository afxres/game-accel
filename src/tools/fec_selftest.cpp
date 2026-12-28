#include "tools/fec_selftest.h"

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

int g_fail = 0;

void check(const char* what, bool ok) {
  // 不用 %-46s 对齐: 中文是双宽字符, printf 按字节数补空格, 补出来的结果
  // 在等宽终端里必然错位. 标记在前, 名字不补, 才是唯一不会错位的写法.
  std::printf("  %-4s %s\n", ok ? "ok" : "FAIL", what);
  if (!ok) {
    ++g_fail;
  }
}

std::vector<std::uint8_t> pattern(std::size_t len, std::uint8_t seed) {
  std::vector<std::uint8_t> v(len);
  for (std::size_t i = 0; i < len; ++i) {
    v[i] = static_cast<std::uint8_t>(seed + (i * 31) + (i >> 3));
  }
  return v;
}

// 穷举"任意 k 片"都够恢复. 这条断言是 MDS 的全部内容, 也是整个 FEC 层的
// 正确性根 — 不能只抽查几种丢法, 因为坏掉的正是"某一种特定组合".
bool all_subsets_recover(std::uint8_t k, std::uint8_t m, std::size_t s) {
  const std::uint8_t n = static_cast<std::uint8_t>(k + m);
  if (n > 12) {
    return false;  // 2^n 次枚举, 超过 12 片就不叫自检了
  }
  std::vector<std::vector<std::uint8_t>> data(k);
  for (std::uint8_t i = 0; i < k; ++i) {
    data[i] = pattern(s, static_cast<std::uint8_t>(i + 1));
  }
  std::vector<std::vector<std::uint8_t>> par(m, std::vector<std::uint8_t>(s));
  std::vector<const std::uint8_t*> dp(k);
  std::vector<std::uint8_t*> pp(m);
  for (std::uint8_t i = 0; i < k; ++i) {
    dp[i] = data[i].data();
  }
  for (std::uint8_t i = 0; i < m; ++i) {
    pp[i] = par[i].data();
  }
  encode(k, m, s, dp.data(), m > 0 ? pp.data() : nullptr);

  const std::uint32_t masks = 1u << n;
  for (std::uint32_t mask = 0; mask < masks; ++mask) {
    int bits = 0;
    for (std::uint8_t i = 0; i < n; ++i) {
      if ((mask & (1u << i)) != 0) {
        ++bits;
      }
    }
    if (bits != static_cast<int>(k)) {
      continue;
    }
    bool present[kMaxTotalShards] = {};
    const std::uint8_t* in[kMaxTotalShards] = {};
    std::vector<std::vector<std::uint8_t>> got(
        k, std::vector<std::uint8_t>(s, 0xee));
    std::vector<std::uint8_t*> out(k);
    for (std::uint8_t i = 0; i < k; ++i) {
      out[i] = got[i].data();
    }
    std::vector<std::uint8_t> copy[kMaxDataShards];
    for (std::uint8_t i = 0; i < n; ++i) {
      if ((mask & (1u << i)) == 0) {
        continue;
      }
      present[i] = true;
      if (i < k) {
        in[i] = data[i].data();
        copy[i] = data[i];  // 输出缓冲必须先放着已到达的数据片
        got[i] = copy[i];
      } else {
        in[i] = par[i - k].data();
      }
    }
    if (!reconstruct(k, m, s, present, in, out.data())) {
      return false;
    }
    for (std::uint8_t i = 0; i < k; ++i) {
      if (got[i] != data[i]) {
        return false;
      }
    }
  }
  return true;
}

// 把一组片按"丢哪些"喂进接收器, 看解不解得出来.
struct LinkProbe {
  std::unique_ptr<crypto::Session> tx;
  std::unique_ptr<crypto::Session> rx;
  std::unique_ptr<wire::BlockSender> sender;
  std::unique_ptr<wire::BlockReceiver> receiver;
  bool ready = false;

  LinkProbe(std::uint8_t k, std::uint8_t m, std::size_t shard_max,
            std::size_t shard_min, std::uint8_t interleave = 1,
            std::int64_t hold_ns = -1) {
    crypto::Psk psk{};
    ready = make_session_pair(psk, &tx, &rx);
    if (!ready) {
      return;
    }
    wire::BlockConfig cfg;
    cfg.k = k;
    cfg.m = m;
    cfg.shard_max = shard_max;
    cfg.shard_min = shard_min;
    cfg.block_delay_ns = 1'000'000;
    cfg.interleave = interleave;
    cfg.interleave_hold_ns = hold_ns;
    sender = std::make_unique<wire::BlockSender>(tx.get(), cfg);
    receiver = std::make_unique<wire::BlockReceiver>(rx.get(), cfg);
  }
};

}  // namespace

int selftest() {
  std::printf("\n[FEC: GF(256)]\n");
  {
    const GfTables& t = gf_tables();
    bool rt = true;
    for (int a = 1; a < 256; ++a) {
      const std::uint8_t v = static_cast<std::uint8_t>(a);
      if (t.exp[t.log[v]] != v) {
        rt = false;
      }
    }
    check("exp/log cover all 255 non-zero elements (no dup/miss)", rt);

    bool inv_ok = true;
    bool mul_ok = true;
    for (int a = 1; a < 256; ++a) {
      const std::uint8_t v = static_cast<std::uint8_t>(a);
      if (gf_mul(v, gf_inv(v)) != 1) {
        inv_ok = false;
      }
      if (gf_mul(v, 1) != v || gf_mul(v, 0) != 0) {
        mul_ok = false;
      }
    }
    check("a * a^-1 = 1 for all 255 non-zero elements", inv_ok);
    check("mul by 0 / 1 is identity", mul_ok);

    bool dist = true;
    for (int a = 1; a < 40; ++a) {
      for (int b = 1; b < 40; ++b) {
        for (int c = 1; c < 40; ++c) {
          const auto x = static_cast<std::uint8_t>(a);
          const auto y = static_cast<std::uint8_t>(b);
          const auto z = static_cast<std::uint8_t>(c);
          const std::uint8_t lhs = gf_mul(x, static_cast<std::uint8_t>(y ^ z));
          const std::uint8_t rhs =
              static_cast<std::uint8_t>(gf_mul(x, y) ^ gf_mul(x, z));
          if (lhs != rhs) {
            dist = false;
          }
        }
      }
    }
    check("distributive law spot check (39^3 triples)", dist);
  }

  std::printf("\n[FEC: Cauchy matrix / MDS]\n");
  check("k=4 m=4: all 70 drop sets recover", all_subsets_recover(4, 4, 5));
  check("k=6 m=3: all 84 drop sets recover", all_subsets_recover(6, 3, 7));
  check("k=1 m=3: any 1 shard recovers (copy equiv)",
        all_subsets_recover(1, 3, 9));
  check("k=2 m=6: all 28 drop sets recover", all_subsets_recover(2, 6, 3));

  std::printf("\n[FEC: shard hdr + AAD]\n");
  {
    ShardHeader h;
    h.block_id = 0x12345678u;
    h.index = 5;
    h.k = 6;
    h.m = 3;
    h.plain_len = 0x0abc;
    std::vector<std::uint8_t> wire(kShardHeaderLen + 4, 0);
    write_shard_header(wire.data(), h);
    ShardHeader g;
    const bool ok = parse_shard_header(wire, &g) && g.block_id == h.block_id &&
                    g.index == h.index && g.k == h.k && g.m == h.m &&
                    g.plain_len == h.plain_len;
    check("shard hdr serialize round-trip", ok);

    ShardHeader bad = h;
    bad.k = 2;
    bad.m = 1;
    bad.index = 3;  // == k+m, 越界
    write_shard_header(wire.data(), bad);
    check("shard with index >= k+m rejected", !parse_shard_header(wire, &g));

    std::array<std::uint8_t, 9> a1{};
    std::array<std::uint8_t, 9> a2{};
    block_aad(h, &a1);
    ShardHeader h2 = h;
    h2.plain_len = static_cast<std::uint16_t>(h.plain_len + 1);
    block_aad(h2, &a2);
    check("AAD covers block id / k / m / len", a1 != a2);

    // 类别也必须被 AAD 覆盖. 不覆盖的话, 中间人把"关键包"改标成"连续流"
    // 数据仍然完好, 只是它进不了关键流那套统计 — 被污染的是我们的观测,
    // 而观测正是控制环的输入.
    std::array<std::uint8_t, 9> a3{};
    ShardHeader h3 = h;
    h3.cls = static_cast<std::uint8_t>(h3.cls == kClassStream ? kClassCritical
                                                              : kClassStream);
    block_aad(h3, &a3);
    check("AAD covers traffic class", a1 != a3);

    // 块 nonce 与记录层 nonce 必须落在不相交的空间里. 两者共用一个 Session,
    // 两套编号都从 0 起 — 没有域标记的话, block_id=0/dir=0 与 counter=0 会
    // 得到同一个全零 nonce, 同一个密钥加密两份明文. 这不是理论风险:
    // tunnel 一旦同时开块模式和反馈帧, 这就是每局开头必然发生的事.
    std::array<std::uint8_t, 12> rec{};
    std::array<std::uint8_t, 12> blk{};
    crypto::make_nonce(0, &rec);
    block_nonce(0, 0, &blk);
    check("block nonce disjoint from record nonce (no reuse)", rec != blk);
    // 域标记放在最高字节, 所以记录层的 counter 必须到不了那一位.
    crypto::make_nonce((std::uint64_t{1} << 56) - 1, &rec);
    check("record counter up to 2^56-1 stays out of block domain",
          rec[11] == 0);
  }

  std::printf("\n[FEC: block link]\n");
  {
    LinkProbe p(6, 3, 200, 32);
    check("session setup (in-memory handshake)", p.ready);
    if (p.ready) {
      std::vector<std::uint8_t> a = pattern(100, 1);
      std::vector<std::uint8_t> b = pattern(120, 2);
      std::vector<std::uint8_t> c = pattern(90, 3);
      std::int64_t now = 0;
      p.sender->add(a, now);
      p.sender->add(b, now);
      p.sender->add(c, now);
      std::vector<std::vector<std::uint8_t>> dgs;
      p.sender->flush(now, &dgs);
      check("one block from 3 plaintext segments", dgs.size() == 9);

      std::vector<std::uint8_t> got;
      std::uint32_t bid = 0;
      int delivered = 0;
      for (const auto& dg : dgs) {
        std::vector<std::uint8_t> out;
        if (p.receiver->feed(dg, now, &out, &bid)) {
          ++delivered;
          got = out;
        }
      }
      std::vector<std::uint8_t> want = a;
      want.insert(want.end(), b.begin(), b.end());
      want.insert(want.end(), c.begin(), c.end());
      check("no loss: block bytes match exactly",
            delivered == 1 && got == want && bid == 0);

      // 丢 3 片 (2 数据 + 1 校验), 还剩 6 片 = k, 仍应解出.
      LinkProbe q(6, 3, 200, 32);
      std::vector<std::vector<std::uint8_t>> d2;
      q.sender->add(a, 0);
      q.sender->add(b, 0);
      q.sender->add(c, 0);
      q.sender->flush(0, &d2);
      std::vector<std::uint8_t> got2;
      int ok2 = 0;
      for (std::size_t i = 0; i < d2.size(); ++i) {
        if (i == 0 || i == 2 || i == 7) {
          continue;  // 丢掉两片数据 + 一片校验
        }
        std::vector<std::uint8_t> out;
        if (q.receiver->feed(d2[i], 0, &out, &bid)) {
          ++ok2;
          got2 = out;
        }
      }
      check("drop 3 shards (2 data) still recovers", ok2 == 1 && got2 == want);

      // 只丢 4 片, 但把剩下 k=5 片喂进去: 不够, 不该交付.
      LinkProbe r(6, 3, 200, 32);
      std::vector<std::vector<std::uint8_t>> d3;
      r.sender->add(a, 0);
      r.sender->add(b, 0);
      r.sender->add(c, 0);
      r.sender->flush(0, &d3);
      int ok3 = 0;
      for (std::size_t i = 0; i < 5; ++i) {
        std::vector<std::uint8_t> out;
        if (r.receiver->feed(d3[i], 0, &out, &bid)) {
          ++ok3;
        }
      }
      r.receiver->poll(1'000'000'000);
      // 观测要等宽限期结束才结算 (见 BlockReceiver::finalize): 先判交付失败,
      // 再等尾片可能到达的那段时间过去, 才允许说"这块丢了".
      const std::uint64_t lost_before = r.receiver->stats().rx_blocks_lost;
      r.receiver->poll(2'000'000'000);
      check("only 5 shards: not delivered, counted lost",
            ok3 == 0 && lost_before == 0 &&
                r.receiver->stats().rx_blocks_lost == 1);

      // 改一个字节: 片数够, 但认证必须失败.
      LinkProbe s(6, 3, 200, 32);
      std::vector<std::vector<std::uint8_t>> d4;
      s.sender->add(a, 0);
      s.sender->add(b, 0);
      s.sender->add(c, 0);
      s.sender->flush(0, &d4);
      d4[1][crypto::kOuterHdrLen + 3] =
          static_cast<std::uint8_t>(d4[1][crypto::kOuterHdrLen + 3] ^ 0x5a);
      int ok4 = 0;
      for (const auto& dg : d4) {
        std::vector<std::uint8_t> out;
        if (s.receiver->feed(dg, 0, &out, &bid)) {
          ++ok4;
        }
      }
      check("flip 1 byte: block auth fails, not delivered",
            ok4 == 0 && s.receiver->stats().rx_auth_fail == 1);

      // 外层头篡改: 改 seed 会让整段掩码错位. 它必须在 unwrap 阶段被拒
      // (rx_outer_bad), 而不是靠后面的块级 AEAD.
      LinkProbe t(6, 0, 200, 32);
      std::vector<std::vector<std::uint8_t>> d6;
      t.sender->add(a, 0);
      t.sender->add(b, 0);
      t.sender->add(c, 0);
      t.sender->flush(0, &d6);
      d6[0][0] ^= 0x01;
      int ok6 = 0;
      for (const auto& dg : d6) {
        std::vector<std::uint8_t> out;
        if (t.receiver->feed(dg, 0, &out, &bid)) {
          ++ok6;
        }
      }
      check("tamper outer hdr: not delivered, outer_bad++",
            ok6 == 0 && t.rx->stats().rx_outer_bad >= 1);

      // 交叉投递: 记录帧送进片路径, 片送进记录路径, 两边都必须失败.
      LinkProbe x(6, 3, 200, 32);
      std::vector<std::vector<std::uint8_t>> d7;
      x.sender->add(a, 0);
      x.sender->flush(0, &d7);
      std::vector<std::uint8_t> cross_out;
      std::uint8_t cross_type = 0;
      check("shard fed to the record path is rejected",
            !d7.empty() && !x.tx->open(d7[0], &cross_out, &cross_type));
      std::vector<std::uint8_t> rec;
      const std::vector<std::uint8_t> tiny_msg = pattern(16, 4);
      check("record fed to the shard path is rejected",
            x.tx->seal(tiny_msg, &rec) &&
                !x.receiver->feed(rec, 0, &cross_out, &bid));

      // 重复片: 先到 3 片, 再把同样 3 片重放一遍, 最后补齐到 6 片.
      // 重放的那 3 片不能算"到达"— 算的话就变成"丢一半也能解", 而那是假的.
      LinkProbe u(6, 3, 200, 32);
      std::vector<std::vector<std::uint8_t>> d5;
      u.sender->add(a, 0);
      u.sender->add(b, 0);
      u.sender->add(c, 0);
      u.sender->flush(0, &d5);
      int ok5 = 0;
      const std::size_t first3[] = {0, 1, 2};
      for (std::size_t idx : first3) {
        std::vector<std::uint8_t> out;
        u.receiver->feed(d5[idx], 0, &out, &bid);
      }
      for (std::size_t idx : first3) {
        std::vector<std::uint8_t> out;
        u.receiver->feed(d5[idx], 0, &out, &bid);
      }
      for (std::size_t idx = 3; idx <= 5; ++idx) {
        std::vector<std::uint8_t> out;
        if (u.receiver->feed(d5[idx], 0, &out, &bid)) {
          ++ok5;
        }
      }
      check("dup shards not counted (3 replays ignored)",
            ok5 == 1 && u.receiver->stats().rx_shards_dup == 3);
    }
  }

  std::printf("\n[FEC: block id rule]\n");
  {
    LinkProbe p(4, 2, 200, 32);
    if (p.ready) {
      std::array<std::uint8_t, 8> aad{};
      std::vector<std::uint8_t> plain(32, 0x5a);
      std::vector<std::uint8_t> out(32 + crypto::kTagLen);
      const bool first = p.tx->seal_block(7, aad, plain, out.data());
      const bool same = p.tx->seal_block(7, aad, plain, out.data());
      const bool back = p.tx->seal_block(6, aad, plain, out.data());
      const bool next = p.tx->seal_block(8, aad, plain, out.data());
      check("block id strictly increases (dup/back rejected)",
            first && !same && !back && next);
    }
  }

  std::printf("\n[FEC: small payload lowers k]\n");
  {
    LinkProbe p(6, 3, 200, 64);
    if (p.ready) {
      std::vector<std::uint8_t> tiny = pattern(12, 7);
      std::vector<std::vector<std::uint8_t>> dgs;
      p.sender->add(tiny, 0);
      p.sender->flush(0, &dgs);
      const auto& st = p.sender->stats();
      check("12B -> k drops to 1, 4 shards (1 data + 3 parity)",
            st.blocks == 1 && st.shards == 4 && dgs.size() == 4);
      std::vector<std::uint8_t> got;
      std::uint32_t bid = 0;
      bool ok = false;
      // 只喂校验片: k=1 时任意一片就够.
      for (std::size_t i = 1; i < dgs.size(); ++i) {
        std::vector<std::uint8_t> out;
        if (p.receiver->feed(dgs[i], 0, &out, &bid)) {
          ok = true;
          got = out;
        }
      }
      check("one parity shard alone recovers 12B", ok && got == tiny);
    }
  }

  std::printf("\n[FEC: tail shard keeps erase rate clean]\n");
  {
    // 回归用例. 交付发生在"凑够 k 片"那一刻, 而其余 m 片校验片通常还在路上.
    // 若把交付时刻当成结算时刻, 这 9 片全到的块会被记成"到 6 片, 缺 3 片",
    // 擦除率变成 33% — 而真实擦除率是 0. 症状是控制环老老实实按 33% 定冗余,
    // 越修越糟, 且永远查不出来 (因为每一个数字看上去都自洽).
    LinkProbe p(6, 3, 200, 32);
    if (p.ready) {
      std::vector<std::uint8_t> a = pattern(300, 3);
      std::vector<std::vector<std::uint8_t>> dgs;
      p.sender->add(a, 0);
      p.sender->flush(0, &dgs);
      int delivered = 0;
      for (const auto& dg : dgs) {
        std::vector<std::uint8_t> out;
        std::uint32_t bid = 0;
        if (p.receiver->feed(dg, 0, &out, &bid)) {
          ++delivered;
        }
      }
      p.receiver->poll(1'000'000'000);
      p.receiver->poll(2'000'000'000);
      const auto& snap = p.receiver->snapshot(2'000'000'000);
      check("all 9 shards: erase 0%, not m/n = 33%",
            delivered == 1 && dgs.size() == 9 && snap.pre_fec_loss < 0.01);
    }
  }

  std::printf("\n[FEC: feedback frame]\n");
  {
    wire::Feedback f;
    f.blocks = 1234;
    f.blocks_lost = 12;
    f.sent_through_stream = 5555;
    f.sent_through_critical = 6666;
    f.settled_through_stream = 2222;
    f.settled_through_critical = 3333;
    f.history_floor = 3;
    f.shards_expected = 1ull << 37;
    f.shards_erased = 200421;
    f.run_sum = 90300;
    f.run_count = 70012;
    // 关键流那两个数必须取非零值. 全 0 会让往返一致性对它们形同虚设:
    // 偏移算错也照样"通过", 因为它们读到的本来就是 0.
    f.crit_expected = 4000;
    f.crit_erased = 137;
    // 交付数也必须取非零. 这两个字段是发送侧对账的唯一输入, 全 0 会让往返
    // 一致性对它们形同虚设 (偏移写错也照样通过), 而分层副本的失块率全靠它.
    f.delivered = f.blocks - f.blocks_lost;
    f.crit_delivered = 380;
    // 定长报文, 宽计数器往返保真.
    std::vector<std::uint8_t> buf(wire::kFeedbackLen, 0);
    wire::write_feedback(buf.data(), f);
    wire::Feedback g;
    check("feedback serialize round-trip",
          wire::parse_feedback(buf, &g) && g.blocks == f.blocks &&
              g.blocks_lost == f.blocks_lost &&
              g.sent_through_stream == f.sent_through_stream &&
              g.sent_through_critical == f.sent_through_critical &&
              g.settled_through_stream == f.settled_through_stream &&
              g.settled_through_critical == f.settled_through_critical &&
              g.history_floor == f.history_floor &&
              g.shards_expected == f.shards_expected &&
              g.shards_erased == f.shards_erased && g.run_sum == f.run_sum &&
              g.run_count == f.run_count &&
              g.crit_expected == f.crit_expected &&
              g.crit_erased == f.crit_erased && g.delivered == f.delivered &&
              g.crit_delivered == f.crit_delivered);

    check("wrong length rejected",
          !wire::parse_feedback(
              std::span<const std::uint8_t>(buf.data(), wire::kFeedbackLen - 1),
              &g));

    // 自相矛盾: 缺失片多于应有片. 只可能来自伪造或 bug, 不能当成"擦除率 100%".
    std::vector<std::uint8_t> lie = buf;
    wire::Feedback over = f;
    over.shards_erased = f.shards_expected + 1;
    wire::write_feedback(lie.data(), over);
    check("erased > expected rejected", !wire::parse_feedback(lie, &g));
  }

  std::printf("\n[FEC: parity driven by remote obs]\n");
  {
    metrics::LossMonitor::Config mc;
    mc.k = 6;
    metrics::LossMonitor mon(mc);
    metrics::RemoteSample rs;
    rs.erasure = 0.09;
    rs.shards = 600;
    rs.blocks = 100;
    for (int i = 0; i < 5; ++i) {
      mon.on_remote(rs);
    }
    mon.tick(1'000'000'000);
    const std::uint8_t want =
        metrics::LossMonitor::required_parity(6, 0.09, mc.target_fail);
    check("9% erase -> m matches binomial solve (no table)",
          mon.decision().action == metrics::FecAction::kAdaptive &&
              mon.decision().parity == want);

    // 没有证据 ≠ 擦除率 0. 这条区分错了, 倍率就会在两个极端之间做方波.
    metrics::LossMonitor blank(mc);
    metrics::RemoteSample none;
    none.erasure = 0.0;
    none.shards = 0;
    for (int i = 0; i < 20; ++i) {
      blank.on_remote(none);
    }
    blank.tick(1'000'000'000);
    check("no evidence -> no decision",
          blank.decision().action == metrics::FecAction::kOff);
  }

  std::printf("\n[FEC: interleave]\n");
  {
    // 交织不是"顺序看起来差不多", 它可以逐片断言: d 交织的定义就是
    // **线上第 p 片属于第 (p mod d) 块, 是这块的第 (p / d) 片**.
    //
    // 测试手法: 用"装到容量上限"来封块, 而不是 flush(). flush 会强制放行
    // (收尾不能扣包), 那样一块封好就立刻发走, 没有任何东西可交织 —
    // 拿 flush 去测交织, 测出来永远是"通过了".
    struct Order {
      bool ok = true;
      std::size_t n = 0;  // 每块片数
      std::vector<std::vector<std::uint8_t>> dgs;
      std::vector<ShardHeader> heads;  // 与 dgs 一一对应, build 时解好
    };

    // 塞 4 段 600 字节: 容量上限 6*200-16 = 1184, 于是每两段挤出一块,
    // 一共封出 3 块, 每块 8 片, 剩下 600 字节留在手里等.
    auto build3 = [](std::uint8_t depth, Order* o) {
      LinkProbe p(6, 2, 200, 32, depth);
      if (!p.ready) {
        o->ok = false;
        return;
      }
      const std::vector<std::uint8_t> chunk = pattern(600, 5);
      for (int i = 0; i < 4; ++i) {
        p.sender->add(chunk, 0);
      }
      p.sender->poll(0, &o->dgs);
      o->n = static_cast<std::size_t>(6 + 2);
      o->heads.resize(o->dgs.size());
      for (std::size_t i = 0; i < o->dgs.size(); ++i) {
        if (!parse_wire_shard(p.rx.get(), o->dgs[i], &o->heads[i])) {
          o->ok = false;
        }
      }
      if (p.sender->stats().blocks != 3) {
        o->ok = false;
      }
    };

    Order d1;
    Order d2;
    Order d3;
    build3(1, &d1);
    build3(2, &d2);
    build3(3, &d3);

    auto expect_order = [](const Order& o, std::uint8_t depth) {
      // 前 min(depth,3) 块轮转; 剩下不足一组时按剩余组数轮转.
      const std::size_t total_blocks = 3;
      const std::size_t n = o.n;
      std::size_t p = 0;
      std::size_t first = 0;
      while (first < total_blocks) {
        const std::size_t take =
            (total_blocks - first) < static_cast<std::size_t>(depth)
                ? (total_blocks - first)
                : static_cast<std::size_t>(depth);
        const std::size_t cnt = take * n;
        for (std::size_t i = 0; i < cnt; ++i, ++p) {
          if (p >= o.heads.size()) {
            return false;
          }
          const ShardHeader& h = o.heads[p];
          const std::uint32_t want_block =
              static_cast<std::uint32_t>(first + i % take);
          const std::uint8_t want_index = static_cast<std::uint8_t>(i / take);
          if (h.block_id != want_block || h.index != want_index) {
            return false;
          }
        }
        first += take;
      }
      return p == o.dgs.size();
    };

    check("d=1: all n shards of a block sent back-to-back (baseline)",
          d1.ok && expect_order(d1, 1));
    check("d=2: adjacent shards in different blocks, round-robin",
          d2.ok && expect_order(d2, 2));
    check("d=3: adjacent 3 shards belong to 3 blocks",
          d3.ok && expect_order(d3, 3));

    // 交织只改顺序, 不该改任何计数. 这条如果挂了, 说明暂存队列在丢或复制片.
    check("interleave keeps block/shard/byte counts (order only)",
          d1.ok && d2.ok && d3.ok && d1.dgs.size() == 24 &&
              d2.dgs.size() == 24 && d3.dgs.size() == 24);

    // 慢速流: 每秒出不了 2 块, 永远凑不齐交织组. 必须靠等待上限放行,
    // 否则包被静默扣住 — 这是交织唯一能造成的"新的丢包".
    {
      LinkProbe p(6, 3, 200, 32, 2);
      std::vector<std::vector<std::uint8_t>> first;
      std::vector<std::vector<std::uint8_t>> second;
      const std::vector<std::uint8_t> chunk = pattern(300, 9);
      p.sender->add(chunk, 0);
      p.sender->poll(0, &first);           // 还没到出块死线
      p.sender->poll(1'000'000, &second);  // 刚封出 1 块, 等交织组
      const std::size_t after_seal = second.size();
      // 等待上限 = 2 × block_delay = 2ms(见 BlockConfig::interleave_hold_ns:
      // 必须大于一个块周期, 否则阀门会早于第二块封出就打开).
      p.sender->poll(2'000'000, &second);  // 还在等, 不能放
      const std::size_t before_valve = second.size();
      p.sender->poll(3'000'000, &second);  // 等待上限到, 单块放行
      check(
          "slow stream: release at hold limit when group incomplete (no drop)",
          first.empty() && after_seal == 0 && before_valve == 0 &&
              second.size() == 9 && p.sender->stats().ilv_fallbacks == 1);
    }

    // 全部价值都压在这一条上: 同一段码流, 同一个 2 片突发, d=1 丢一块,
    // d=2 两块都活. 这不是"改善", 是"能救"与"救不了"的区别.
    {
      auto run_with_burst = [](std::uint8_t depth, int* delivered_out,
                               std::uint64_t* blocks_out) {
        LinkProbe p(6, 1, 200, 32, depth);
        if (!p.ready) {
          *delivered_out = -1;
          return;
        }
        const std::vector<std::uint8_t> chunk = pattern(600, 11);
        for (int i = 0; i < 4; ++i) {
          p.sender->add(chunk, 0);
        }
        std::vector<std::vector<std::uint8_t>> dgs;
        p.sender->flush(0, &dgs);
        *blocks_out = p.sender->stats().blocks;
        // 连续丢 2 片. 块内连续 = 一次真实突发落在线上相邻两个包上.
        int delivered = 0;
        for (std::size_t i = 0; i < dgs.size(); ++i) {
          if (i == 3 || i == 4) {
            continue;
          }
          std::vector<std::uint8_t> out;
          std::uint32_t bid = 0;
          if (p.receiver->feed(dgs[i], 0, &out, &bid)) {
            ++delivered;
          }
        }
        *delivered_out = delivered;
      };
      int flat = 0;
      int ilv = 0;
      std::uint64_t flat_blocks = 0;
      std::uint64_t ilv_blocks = 0;
      run_with_burst(1, &flat, &flat_blocks);
      run_with_burst(2, &ilv, &ilv_blocks);
      // 4 块, 每块 7 片 (k=6 m=1). d=1: 2 片突发整个落在一块里, 7 片丢 2 片
      // 只剩 5 片 < k=6, 这块死; d=2: 同样的突发被拆成"两块各丢 1 片",
      // 每块剩 6 片 = k, 一块不死. 同一段输入, 同一个突发, 只差发送顺序.
      check("same 2-shard burst: d=1 loses a block, d=2 loses none",
            flat_blocks == 4 && ilv_blocks == 4 && flat == 3 && ilv == 4);
    }
  }

  std::printf("\n[FEC: obs settle]\n");
  {
    // 槽位回收不能把观测吞掉.
    //
    // 交付 300 块, 槽位 256 个: 前 44 块交付后, 它们的槽位还压在宽限期里
    // 等尾片, 但新的块号已经在抢位置了. 抢之前必须先替它结算 — 否则那一块
    // 的"收到过几片"永远不会被记账, 擦除率的分母悄悄少 44.
    //
    // 这个错没有任何症状: 不报错, 不崩溃, 链路看起来更好. 它只会让整体
    // 失块率算出负数 (因为分母是发送侧的封块数, 分子却少了), 而那又会
    // 让人以为是别的地方坏了.
    LinkProbe p(6, 3, 200, 32);
    std::vector<std::vector<std::uint8_t>> dgs;
    int delivered = 0;
    for (int i = 0; i < 300; ++i) {
      p.sender->add(pattern(300, static_cast<std::uint8_t>(i)), 0);
      p.sender->flush(0, &dgs);
      for (const auto& dg : dgs) {
        std::vector<std::uint8_t> out;
        std::uint32_t bid = 0;
        if (p.receiver->feed(dg, 0, &out, &bid)) {
          ++delivered;
        }
      }
      dgs.clear();
    }
    p.receiver->poll(200'000'000);
    check("reclaimed slots still settle: 300 delivered = 300 settles",
          delivered == 300 && p.receiver->stats().rx_blocks_ok == 300 &&
              p.receiver->stats().rx_settled == 300);

    // 交付可以领先结算. 提前发反馈应合法且不包含尚未结算的交付.
    LinkProbe lead(6, 3, 200, 32);
    std::vector<std::vector<std::uint8_t>> lead_dgs;
    int lead_delivered = 0;
    for (int i = 0; i < 3; ++i) {
      lead.sender->add(pattern(300, static_cast<std::uint8_t>(i)), 0);
      lead.sender->flush(0, &lead_dgs);
      for (const auto& dg : lead_dgs) {
        std::vector<std::uint8_t> out;
        std::uint32_t bid = 0;
        if (lead.receiver->feed(dg, 0, &out, &bid)) {
          ++lead_delivered;
        }
      }
      lead_dgs.clear();
    }
    constexpr std::int64_t fence_ns = 1'000'000;
    const auto through = lead.sender->sent_through();
    lead.receiver->note_peer_sent_through(through, 0, fence_ns);
    const auto early = lead.receiver->wire_feedback(fence_ns, 0, 0);
    std::vector<std::uint8_t> lbuf(wire::kFeedbackLen, 0);
    wire::write_feedback(lbuf.data(), early);
    wire::Feedback lg;
    check("feedback valid when delivered leads settle",
          lead_delivered == 3 && lead.receiver->stats().rx_settled == 0 &&
              wire::parse_feedback(lbuf, &lg) &&
              lg.settled_through_stream == 0 && lg.blocks == 0 &&
              lg.delivered == 0);

    const auto settled = lead.receiver->wire_feedback(
        fence_ns + lead.sender->config().reassembly_ns, 0, 0);
    wire::write_feedback(lbuf.data(), settled);
    check("feedback includes delivered blocks once settled",
          wire::parse_feedback(lbuf, &lg) &&
              lg.settled_through_stream == through && lg.blocks == 3 &&
              lg.delivered == 3);
  }

  std::printf("\n[FEC: layered copies]\n");
  {
    // 分层探针: 两条流共用一个块号空间, 一个接收侧. 和线上完全一样.
    struct LayeredProbe {
      std::unique_ptr<crypto::Session> tx;
      std::unique_ptr<crypto::Session> rx;
      std::unique_ptr<wire::LayeredSender> sender;
      std::unique_ptr<wire::BlockReceiver> receiver;
      bool ready = false;

      LayeredProbe() {
        crypto::Psk psk{};
        ready = make_session_pair(psk, &tx, &rx);
        if (!ready) {
          return;
        }
        wire::BlockConfig cfg;
        cfg.k = 6;
        cfg.m = 3;
        cfg.shard_max = 200;
        cfg.shard_min = 32;
        cfg.block_delay_ns = 12'000'000;
        cfg.reassembly_ns = 60'000'000;
        sender = std::make_unique<wire::LayeredSender>(tx.get(), cfg);
        receiver = std::make_unique<wire::BlockReceiver>(rx.get(), cfg);
      }
    };

    const std::vector<std::uint8_t> input = pattern(12, 7);

    // 一, 关键包占几片, 片子长什么样.
    {
      LayeredProbe p;
      std::vector<std::vector<std::uint8_t>> dgs;
      p.sender->add(kClassCritical, input, 0);
      p.sender->flush(0, &dgs);
      fec::ShardHeader h;
      const bool parsed =
          dgs.size() == 4 && parse_wire_shard(p.rx.get(), dgs[0], &h);
      // k=1 + m=3 = 4 片. 这 4 片**就是** 4 副本 — 校验片是数据的常数倍,
      // 任意一片单独解密就能还原整块, 复用的是已有的全链路, 没有新机制.
      check("crit 12B -> k=1 m=3, 4 shards on wire (4 copies)",
            parsed && h.k == 1 && h.m == 3 && h.cls == kClassCritical &&
                h.block_id == 0);
    }

    // 二, 任意单片到达即可还原. 这才是"副本"这个词该有的意思.
    {
      int ok = 0;
      for (std::size_t drop_to = 0; drop_to < 4; ++drop_to) {
        LayeredProbe p;
        std::vector<std::vector<std::uint8_t>> dgs;
        p.sender->add(kClassCritical, input, 0);
        p.sender->flush(0, &dgs);
        if (dgs.size() != 4) {
          continue;
        }
        std::vector<std::uint8_t> out;
        std::uint32_t bid = 0;
        if (p.receiver->feed(dgs[drop_to], 0, &out, &bid) && out == input) {
          ++ok;
        }
      }
      // 4 片各试一次: 只喂 1 片, 其余 3 片当作全丢.
      check("crit: any 1 of 4 shards recovers (other 3 lost)", ok == 4);
    }

    // 三, 关键包不攒批. 这是这一档"零延迟"的全部内容: 数据片马上发,
    // 校验片按间隔随后发 — 但都不等流量的 12ms 死线.
    {
      LayeredProbe p;
      std::vector<std::vector<std::uint8_t>> dgs;
      p.sender->add(kClassStream, pattern(300, 3), 0);
      p.sender->add(kClassCritical, input, 0);
      p.sender->poll(0, &dgs);
      // 同一时刻: 连续流的块还没到 12ms 死线, 一片都没出;
      // 关键包的数据片已经上线, 校验片按 1ms 间隔在后面的死线上发.
      check("crit does not hold: data shard sent now, stream block waits",
            dgs.size() == 1);
    }

    // 四, 关键流的缺失进它自己的分项, 绝不进控制环的分母.
    {
      LayeredProbe p;
      std::vector<std::vector<std::uint8_t>> dgs;
      p.sender->add(kClassCritical, input, 0);
      p.sender->flush(0, &dgs);
      if (dgs.size() == 4) {
        // 只喂 2 片, 剩下 2 片丢.
        std::vector<std::uint8_t> out;
        std::uint32_t bid = 0;
        p.receiver->feed(dgs[0], 0, &out, &bid);
        p.receiver->feed(dgs[1], 0, &out, &bid);
        p.receiver->poll(200'000'000);
        const wire::Feedback fb = p.receiver->feedback(200'000'000);
        // 这块是 k=1/m=3, 到了 2 片 → 缺 2 片.
        // 而**连续流那一组必须是 0**: 控制器看不见关键流的一个字节.
        // 混进去的后果是它按 k=1 的四档擦除率去给 k=6 的块定 m.
        check("crit loss only in crit counters, not control-loop denominator",
              fb.crit_expected == 4 && fb.crit_erased == 2 &&
                  fb.shards_expected == 0 && fb.shards_erased == 0);
      } else {
        check("crit loss only in crit counters, not control-loop denominator",
              false);
      }
    }

    // 五, 装不进一片的"关键包"降级, 而不是被静默丢弃.
    {
      LayeredProbe p;
      // shard_max=200, 载荷 210 加 16 字节 tag 已经装不进一片.
      p.sender->add(kClassCritical, pattern(210, 5), 0);
      std::vector<std::vector<std::uint8_t>> dgs;
      p.sender->flush(0, &dgs);
      check("crit pkt larger than a shard degrades to block code, not dropped",
            p.sender->demoted() == 1 && !dgs.empty() &&
                p.sender->stream().stats().dropped_oversize == 0);
    }

    // 六, 两类共用一条块号序列. 重放窗口只有一套, 编号一旦各数各的,
    // 接收侧会把插进来的那一类当成重放静默丢掉.
    {
      LayeredProbe p;
      std::vector<std::vector<std::uint8_t>> dgs;
      for (int i = 0; i < 3; ++i) {
        p.sender->add(kClassCritical, input, 0);
      }
      p.sender->add(kClassStream, pattern(600, 9), 0);
      p.sender->flush(0, &dgs);
      // 同一块的 n 片当然同号, 所以只在"块号变了"时判定: 新块号必须比上一个
      // 新块号更大, 且不能是已经出现过的块号 (那意味着回头重发一块).
      std::uint32_t prev_block = 0;
      std::uint32_t distinct[64] = {0};
      std::size_t uniq = 0;
      bool ok = true;
      for (const auto& dg : dgs) {
        fec::ShardHeader h;
        if (!parse_wire_shard(p.rx.get(), dg, &h)) {
          ok = false;
          break;
        }
        const bool is_new_block =
            (uniq == 0 || distinct[uniq - 1] != h.block_id);
        if (!is_new_block) {
          continue;
        }
        if (uniq > 0 && h.block_id <= prev_block) {
          ok = false;  // 倒退 = 接收侧会当成重放, 真包被静默丢掉
        }
        for (std::size_t j = 0; j < uniq; ++j) {
          if (distinct[j] == h.block_id) {
            ok = false;
          }
        }
        if (uniq < 64) {
          distinct[uniq++] = h.block_id;
        }
        prev_block = h.block_id;
      }
      check("both classes share one block id seq: strictly up, no rewind",
            ok && uniq == 4);
    }

    // 七, 类别被改 → 解不开. AAD 覆盖 cls, 所以改标只会让认证失败,
    // 不会让这个包"混进另一套统计".
    {
      LayeredProbe p;
      std::vector<std::vector<std::uint8_t>> dgs;
      p.sender->add(kClassCritical, input, 0);
      p.sender->flush(0, &dgs);
      if (!dgs.empty()) {
        std::vector<std::vector<std::uint8_t>> one{dgs[0]};
        // 片头在掩码里: 直接 XOR 掩码后的 cls 字节 (kind 之后第 2 字节).
        one[0][crypto::kOuterSeedLen + 2] ^= 0x01;  // 谎称这是连续流的片
        std::vector<std::uint8_t> out;
        std::uint32_t bid = 0;
        const bool delivered = p.receiver->feed(one[0], 0, &out, &bid);
        check("relabeled shard class not delivered (AAD covers class)",
              !delivered && p.receiver->stats().rx_auth_fail == 1);
      } else {
        check("relabeled shard class not delivered (AAD covers class)", false);
      }
    }
    // 八, 对账: 失块率 = (已定论的块 − 你交了多少) / 已定论的块.
    // 这是唯一能看见"整块全丢"的口径 — 那种块在接收侧的片级计数器里
    // 连槽位都没建过, 分子分母同时消失.
    //
    // 最后一块全丢也能定论: 发端公布放行边界, 接收侧等乱序宽限后回报.
    {
      LayeredProbe p;
      std::vector<std::vector<std::uint8_t>> dgs;
      for (int i = 0; i < 4; ++i) {
        p.sender->add(kClassCritical, input, 0);
      }
      p.sender->flush(0, &dgs);
      std::vector<std::uint8_t> out;
      if (dgs.size() == 16) {
        for (std::size_t i = 0; i < 12; ++i) {
          p.receiver->feed(dgs[i], 0, &out, nullptr);
        }
      }
      p.receiver->note_peer_sent_through(p.sender->sent_through_stream(),
                                         p.sender->sent_through_critical(), 0);
      constexpr std::int64_t at = 60'000'000;
      p.sender->on_feedback(p.receiver->wire_feedback(at, 0, 0), at);
      check("blkmiss from settled - delivered: whole-block loss is visible",
            p.sender->critical().stats().blocks == 4 &&
                std::fabs(p.sender->observed().critical_loss - 0.25) < 1e-9);
    }
  }

  // ── 攒批自适应: block_delay 是上限, 不是定值 ────────────────────────────
  //
  // 这一组守的是一个必然会出现的形状: 60/64 tick 的游戏每 16.7ms 才出一个包,
  // 12ms 的死线永远落在下一个包到达之前 — 每块只有 1 个包, 攒批攒不到东西,
  // 而税一秒没少付. 判据是闭式的: **包间隔 ≥ 死线 ⇒ 不等**.
  std::printf("\n[FEC: hold adapt]\n");
  {
    wire::BlockConfig cfg;
    cfg.k = 6;
    cfg.m = 2;
    cfg.shard_max = 400;
    cfg.shard_min = 32;
    cfg.block_delay_ns = 12'000'000;
    const std::vector<std::uint8_t> pkt = pattern(100, 3);

    // 稀疏: 20ms 一个包. 第一个包还没有间隔样本, 必须先按配置等; 一旦量到
    // 间隔, 就再也不该等 — 那是"已知等不来", 没有理由还去等.
    {
      std::unique_ptr<crypto::Session> a;
      std::unique_ptr<crypto::Session> b;
      crypto::Psk psk{};
      if (!make_session_pair(psk, &a, &b)) {
        return g_fail;
      }
      wire::BlockSender tx(a.get(), cfg);
      tx.add(pkt, 0);
      check("sparse: first pkt has no gap sample, waits per config",
            tx.stats().blocks == 0);
      tx.add(pkt, 20'000'000);
      check("sparse: measured gap ~20ms",
            tx.stats().gap_ns > 19'000'000 && tx.stats().gap_ns < 21'000'000);
      tx.add(pkt, 40'000'000);
      check("sparse: gap >= deadline -> per-pkt blocks, 12ms tax gone",
            tx.stats().blocks == 2 && tx.stats().hold_disabled >= 2 &&
                tx.stats().hold_ns == 0);
    }

    // 密集: 2ms 一个包. 攒批是它存在的理由, 绝不能退.
    {
      std::unique_ptr<crypto::Session> a;
      std::unique_ptr<crypto::Session> b;
      crypto::Psk psk{};
      if (!make_session_pair(psk, &a, &b)) {
        return g_fail;
      }
      wire::BlockSender tx(a.get(), cfg);
      tx.add(pkt, 0);
      tx.add(pkt, 2'000'000);
      tx.add(pkt, 4'000'000);
      check("dense: gap << deadline, hold waits as usual",
            tx.stats().blocks == 0 && tx.stats().hold_disabled == 0);
      std::vector<std::vector<std::uint8_t>> out;
      tx.poll(13'000'000, &out);
      check("dense: seal at deadline, 3 pkts in one block",
            tx.stats().blocks == 1 && tx.stats().payload == 300 &&
                tx.stats().hold_ns == 13'000'000);
    }

    // 60 tick 的真实形状: 20 字节输入包, 每 16.7ms 一个, 走 k=1 的关键流.
    // 要验的是"片数不因包小就乱涨"— cfg.k=1 钉死 kk, 哪怕 need 只有 36 字节
    // 也不会被切成 3 片 (那会把 4 副本变成 5 片却仍然只抗 3 丢).
    {
      std::unique_ptr<crypto::Session> a;
      std::unique_ptr<crypto::Session> b;
      crypto::Psk psk{};
      if (!make_session_pair(psk, &a, &b)) {
        return g_fail;
      }
      const wire::BlockConfig cc = wire::make_critical_config(cfg);
      wire::BlockSender tx(a.get(), cc);
      const std::vector<std::uint8_t> tiny = pattern(20, 5);
      std::vector<std::vector<std::uint8_t>> out;
      for (int i = 0; i < 3; ++i) {
        tx.add(tiny, static_cast<std::int64_t>(i) * 16'666'667);
        // flush 绕过校验片发送间隔, 这里只看结构 (k=1, 每包 4 片).
        tx.flush(static_cast<std::int64_t>(i) * 16'666'667, &out);
      }
      fec::ShardHeader h;
      check(
          "60Hz shape: 20B pkt stays k=1 (cfg.k cap), 3 blk 12 shards = 4 "
          "copies/pkt",
          !out.empty() && parse_wire_shard(b.get(), out[0], &h) && h.k == 1 &&
              h.m == 3 && out.size() == 12);
    }
  }

  return g_fail;
}

}  // namespace ga::fec
