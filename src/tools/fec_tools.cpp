#include "tools/fec_tools.h"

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
#include "tools/format.h"
#include "wire/block_link.h"

namespace ga::fec {
namespace {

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

// 内存里跑一遍握手, 拿到两端可用的会话. 不碰网络 — 自检必须能在任何机器上
// 无条件跑完, 包括没有网卡, 没有权限的构建机上.
bool make_session_pair(const crypto::Psk& psk,
                       std::unique_ptr<crypto::Session>* a,
                       std::unique_ptr<crypto::Session>* b) {
  crypto::Handshake hi(crypto::Role::kInitiator, psk, 1);
  crypto::Handshake hr(crypto::Role::kResponder, psk, 2);
  std::vector<std::uint8_t> init;
  std::vector<std::uint8_t> resp;
  std::vector<std::uint8_t> fin;
  std::vector<std::uint8_t> sink;
  if (!hi.begin(&init)) {
    return false;
  }
  if (hr.feed(init, &resp) != crypto::Step::kOk) {
    return false;
  }
  if (hi.feed(resp, &fin) != crypto::Step::kOk) {
    return false;
  }
  if (hr.feed(fin, &sink) != crypto::Step::kOk) {
    return false;
  }
  if (!hi.done() || !hr.done()) {
    return false;
  }
  *a = std::make_unique<crypto::Session>(crypto::Role::kInitiator, hi.keys());
  *b = std::make_unique<crypto::Session>(crypto::Role::kResponder, hr.keys());
  hi.wipe();
  hr.wipe();
  return true;
}

// 线上片现在带 20 字节外层头, 片头在掩码里. 测试用接收方向的会话把它拆开.
bool parse_wire_shard(crypto::Session* rx, std::span<const std::uint8_t> dg,
                      ShardHeader* h) {
  if (rx == nullptr || h == nullptr) {
    return false;
  }
  crypto::OuterHeader oh;
  std::span<const std::uint8_t> body;
  return rx->unwrap(dg, &oh, &body) && oh.kind == crypto::kOuterKindShard &&
         parse_shard_header(oh.shard, h);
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
    f.highest_ok = 1200;
    f.shards_expected = 9000;
    f.shards_erased = 421;
    f.run_sum = 30;
    f.run_count = 12;
    // 关键流那两个数必须取非零值. 全 0 会让往返一致性对它们形同虚设:
    // 偏移算错也照样"通过", 因为它们读到的本来就是 0.
    f.crit_expected = 4000;
    f.crit_erased = 137;
    // 交付数也必须取非零. 这两个字段是发送侧对账的唯一输入, 全 0 会让往返
    // 一致性对它们形同虚设 (偏移写错也照样通过), 而分层副本的失块率全靠它.
    f.delivered = 1100;
    f.crit_delivered = 380;
    // 44 字节定长, 序列化往返一致
    std::vector<std::uint8_t> buf(wire::kFeedbackLen, 0);
    wire::write_feedback(buf.data(), f);
    wire::Feedback g;
    check("fixed 44B, serialize round-trip",
          wire::parse_feedback(buf, &g) && g.blocks == f.blocks &&
              g.blocks_lost == f.blocks_lost && g.highest_ok == f.highest_ok &&
              g.shards_expected == f.shards_expected &&
              g.shards_erased == f.shards_erased && g.run_sum == f.run_sum &&
              g.run_count == f.run_count &&
              g.crit_expected == f.crit_expected &&
              g.crit_erased == f.crit_erased && g.delivered == f.delivered &&
              g.crit_delivered == f.crit_delivered);

    // 保留位在最后两个字节. 写死偏移会让这条用例在改长度时静默失效 —
    // 它会去改一个已经属于别的字段的字节, 然后照样"通过".
    std::vector<std::uint8_t> bad = buf;
    bad[wire::kFeedbackLen - 1] = 1;
    check("non-zero reserved bits rejected (no future guess)",
          !wire::parse_feedback(bad, &g));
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

    // 交付领先结算是**常态**, 不是异常: settle() 即时交付, finalize() 才在
    // 宽限期结束时结算. 真链路上接收侧长期处于\"已交付 N 块, 只结算了 M<N
    // 块\", 若反馈里的 delivered 取即时口径, blocks 取结算口径,
    // parse_feedback 的\"交付数不能超过结算数\"就会把每一份反馈都判非法 —
    // 两端都在发, 面板却一份都收不到. 仿真台里反馈是内存直传结构体, 绕过
    // write/parse, 所以这个错配只有上真线才现形. 这里故意不 poll, 复现它.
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
    const wire::Feedback lf = lead.receiver->feedback(1'000'000);
    std::vector<std::uint8_t> lbuf(wire::kFeedbackLen, 0);
    wire::write_feedback(lbuf.data(), lf);
    wire::Feedback lg;
    check("feedback valid when delivered leads settle (always on wire)",
          lead_delivered == 3 && lead.receiver->stats().rx_settled == 0 &&
              wire::parse_feedback(lbuf, &lg) && lg.delivered <= lg.blocks);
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
    // "已定论"由对端报回的交付前沿 (highest_ok) 划定: 块号不超过它的块,
    // 要么交了, 要么整块全丢. 不设前沿就等于把还在路上的块也算成丢失.
    {
      LayeredProbe p;
      std::vector<std::vector<std::uint8_t>> dgs;
      for (int i = 0; i < 4; ++i) {
        p.sender->add(kClassCritical, input, 0);
      }
      p.sender->flush(0, &dgs);
      wire::Feedback fb;  // 对端交回: 4 块里定论了 4 块, 交出了 3 块
      fb.highest_ok = 3;
      fb.crit_delivered = 3;
      p.sender->on_feedback(fb, 0);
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

namespace {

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
      const double ok = static_cast<double>(bs.rx_blocks_ok);
      const double blk = static_cast<double>(bs.rx_blocks);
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
          blk > 0.0 ? 100.0 * (1.0 - ok / blk) : 0.0, 100.0 * rs.post_fec_loss,
          rs.fill_p50_ms,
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
        "        owd %.0fms  fb %.0fms  m0=%u (starts at 0, controller "
        "finds it)\n\n",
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
        "  m starts at 0 because the controller has no preset assumption, "
        "it measures.\n"
        "  blkmiss_sum starts high and drops: that is the learning phase, "
        "not steady state.\n");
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
