#include <algorithm>
#include <array>
#include <cstdint>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <vector>

#include "crypto/session.h"
#include "crypto/session_set.h"
#include "doctest.h"
#include "support/handshake.h"
#include "wire/block_link.h"

// 多代会话 (无缝 rekey) 的切换语义.
//
// 这一层的每个错误都不带症状: 旧代被过早释放, 表现为"rekey 后偶尔丢一整块";
// 提升时不切发送方向, 表现为"能收不能发"; 每一代共用重放窗口, 表现为"新代的
// 前几个包被当成重放丢掉". 所以每条不变量都要有一条用例钉住.

using ga::crypto::OuterHeader;
using ga::crypto::Session;
using ga::crypto::SessionSet;
using ga::test::SessionPair;

namespace {

std::vector<std::uint8_t> seal_text(Session* s, const std::string& text) {
  std::vector<std::uint8_t> out;
  s->seal(std::span<const std::uint8_t>(
              reinterpret_cast<const std::uint8_t*>(text.data()), text.size()),
          &out);
  return out;
}

}  // namespace

TEST_SUITE("session_set") {
  TEST_CASE("adopt 之后当前代能解对端的帧, 不触发提升") {
    SessionPair g1;
    REQUIRE(g1.ready);
    SessionSet set;
    set.adopt(std::move(g1.tx));
    REQUIRE(set.has_current());
    CHECK_FALSE(set.has_staged());

    const auto dg = seal_text(g1.rx.get(), "hello");
    OuterHeader oh;
    std::span<const std::uint8_t> body;
    Session* hit = nullptr;
    REQUIRE(set.unwrap(dg, &oh, &body, 0, &hit, true));
    CHECK(hit == set.current());
    CHECK_FALSE(set.promote_if_staged(hit, 0));
    CHECK(body.size() == std::string("hello").size() + ga::crypto::kTagLen);
  }

  TEST_CASE("unwrap 命中 staged 不自动提升, 只有认证后显式提升才切代") {
    SessionPair g1;
    SessionPair g2;
    REQUIRE(g1.ready);
    REQUIRE(g2.ready);
    SessionSet set;
    set.adopt(std::move(g1.tx));

    Session* old_cur = set.current();
    set.stage(std::move(g2.tx));
    Session* staged = set.staged();
    REQUIRE(staged != nullptr);
    CHECK(set.current() == old_cur);

    // 旧代在途帧仍然走当前代, 不该提前切换.
    OuterHeader oh;
    std::span<const std::uint8_t> body;
    Session* hit = nullptr;
    REQUIRE(set.unwrap(seal_text(g1.rx.get(), "old"), &oh, &body, 100, &hit));
    CHECK(hit == old_cur);
    CHECK_FALSE(set.promote_if_staged(hit, 100));
    CHECK(set.has_staged());

    // 篡改密文/tag 的新代帧: unwrap 能拆外层头, 但绝不能提前提升.
    auto bad_new = seal_text(g2.rx.get(), "tampered");
    bad_new.back() ^= 0x01;
    REQUIRE(set.unwrap(bad_new, &oh, &body, 150, &hit));
    CHECK(hit == staged);
    CHECK(set.current() == old_cur);
    CHECK(set.has_staged());
    std::vector<std::uint8_t> plain;
    std::uint8_t type = 0;
    CHECK_FALSE(hit->open_record(oh, bad_new, body, &plain, &type));
    CHECK(set.current() == old_cur);
    CHECK(set.has_staged());

    // 新代合法帧通过 AEAD 认证后才提升.
    const auto good_new = seal_text(g2.rx.get(), "new");
    REQUIRE(set.unwrap(good_new, &oh, &body, 200, &hit));
    CHECK(hit == staged);
    CHECK(set.current() == old_cur);
    CHECK(set.has_staged());
    REQUIRE(hit->open_record(oh, good_new, body, &plain, &type));
    CHECK(set.promote_if_staged(hit, 200));
    Session* new_cur = set.current();
    CHECK(new_cur != old_cur);
    CHECK(hit == new_cur);
    CHECK_FALSE(set.has_staged());
    CHECK_FALSE(set.promote_if_staged(hit, 201));

    // 提升之后旧代只收不发: 新帧仍然要能解开 (对端切换前的尾巴).
    REQUIRE(set.unwrap(seal_text(g1.rx.get(), "tail"), &oh, &body, 300, &hit));
    CHECK(hit == old_cur);

    // 新代自己继续正常工作.
    REQUIRE(set.unwrap(seal_text(g2.rx.get(), "next"), &oh, &body, 400, &hit));
    CHECK(hit == new_cur);
    CHECK(new_cur == set.current());
  }

  TEST_CASE("任意随机未认证包撞成 staged shard 外层头时不会提升") {
    SessionPair g1;
    SessionPair g2;
    REQUIRE(g1.ready);
    REQUIRE(g2.ready);
    SessionSet set;
    set.adopt(std::move(g1.tx));
    Session* old_cur = set.current();
    set.stage(std::move(g2.tx));
    Session* staged = set.staged();

    // 构造能撞上 staged 外层 shard 校验的随机 >20 字节包.
    bool collided = false;
    std::array<std::uint8_t, 32> junk{};
    OuterHeader oh;
    std::span<const std::uint8_t> body;
    Session* hit = nullptr;
    for (std::uint32_t i = 0; i < 4096; ++i) {
      junk[0] = static_cast<std::uint8_t>(i & 0xffu);
      junk[1] = static_cast<std::uint8_t>((i >> 8) & 0xffu);
      junk[2] = 0x5au;
      if (set.unwrap(junk, &oh, &body, 500, &hit) && hit == staged &&
          oh.kind == ga::crypto::kOuterKindShard) {
        collided = true;
        break;
      }
    }
    REQUIRE(collided);
    CHECK(set.current() == old_cur);
    CHECK(set.has_staged());
  }

  TEST_CASE("drop_staged 不动当前代") {
    SessionPair g1;
    SessionPair g2;
    REQUIRE(g1.ready);
    REQUIRE(g2.ready);
    SessionSet set;
    set.adopt(std::move(g1.tx));
    Session* cur = set.current();
    set.stage(std::move(g2.tx));
    set.drop_staged();
    CHECK(set.current() == cur);
    CHECK_FALSE(set.has_staged());

    OuterHeader oh;
    std::span<const std::uint8_t> body;
    Session* hit = nullptr;
    REQUIRE(set.unwrap(seal_text(g1.rx.get(), "still"), &oh, &body, 0, &hit));
    CHECK(hit == cur);
  }

  TEST_CASE("旧代保留到 kRetireNs, 被引用时顺延") {
    SessionPair g1;
    SessionPair g2;
    REQUIRE(g1.ready);
    REQUIRE(g2.ready);
    SessionSet set;
    set.adopt(std::move(g1.tx));
    Session* old_cur = set.current();
    set.stage(std::move(g2.tx));

    OuterHeader oh;
    std::span<const std::uint8_t> body;
    Session* hit = nullptr;
    const std::int64_t t = 1'000'000'000;
    const auto new_dg = seal_text(g2.rx.get(), "new");
    REQUIRE(set.unwrap(new_dg, &oh, &body, t, &hit));
    REQUIRE(set.promote_if_staged(hit, t));

    // 仍被块槽位引用: 过期也不释放.
    const auto busy = [old_cur](const Session* s) { return s == old_cur; };
    set.expire(t + SessionSet::kRetireNs + 1, busy);
    REQUIRE(set.unwrap(seal_text(g1.rx.get(), "held"), &oh, &body, t + 2, &hit));
    CHECK(hit == old_cur);

    // 没人引用之后到点回收.
    set.expire(t + SessionSet::kRetireNs + 1, nullptr);
    const auto stale = seal_text(g1.rx.get(), "gone");
    CHECK_FALSE(set.unwrap(stale, &oh, &body, t + 3, &hit, false));
  }

  TEST_CASE("只有全部代都失败才记一次外层头错误") {
    SessionPair g1;
    REQUIRE(g1.ready);
    SessionSet set;
    set.adopt(std::move(g1.tx));

    // 短于外层头: 每一代都必然解不开, 与密钥无关.
    std::array<std::uint8_t, ga::crypto::kOuterHdrLen - 1> dg{};
    OuterHeader oh;
    std::span<const std::uint8_t> body;
    CHECK_FALSE(set.unwrap(dg, &oh, &body, 0, nullptr, false));
    CHECK(set.rx_outer_bad() == 0);
    CHECK_FALSE(set.unwrap(dg, &oh, &body, 0, nullptr, true));
    CHECK(set.rx_outer_bad() == 1);
  }
}

TEST_SUITE("block_link") {
  TEST_CASE("一块的片可以跨 rekey 到达, 但始终按首片的那一代解密") {
    SessionPair g1;
    SessionPair g2;
    REQUIRE(g1.ready);
    REQUIRE(g2.ready);

    ga::wire::BlockConfig cfg;
    cfg.k = 2;
    cfg.m = 0;
    cfg.shard_min = 16;
    cfg.shard_max = 512;
    cfg.eager = true;
    cfg.block_delay_ns = 0;

    // 块号必须跨代连续: 新代从 0 重新数会撞上一个还在宽限期里的旧块.
    ga::wire::BlockIdSpace ids;
    ga::wire::BlockSender snd(g1.tx.get(), cfg, &ids);
    const std::array<std::uint8_t, 40> payload = [] {
      std::array<std::uint8_t, 40> p{};
      for (std::size_t i = 0; i < p.size(); ++i) {
        p[i] = static_cast<std::uint8_t>(i + 1);
      }
      return p;
    }();
    snd.add(payload, 0);
    std::vector<std::vector<std::uint8_t>> shards;
    REQUIRE(snd.flush(0, &shards) > 0);
    REQUIRE(shards.size() == 2);

    ga::wire::BlockReceiver rx(g1.rx.get(), cfg);
    std::vector<std::uint8_t> out;
    std::uint32_t bid = 0;

    // 第一片按旧代解, 槽位记住旧代.
    ga::crypto::OuterHeader oh;
    std::span<const std::uint8_t> body;
    REQUIRE(g1.rx->unwrap(shards[0], &oh, &body));
    ga::fec::ShardHeader h{};
    REQUIRE(ga::fec::parse_shard_header(oh.shard, &h));
    CHECK(rx.holds_session(g1.rx.get()) == false);  // 还没进任何槽位
    CHECK_FALSE(rx.feed(h, body, g1.rx.get(), 1, &out, &bid));
    CHECK(rx.holds_session(g1.rx.get()));

    // 第二片送入时故意传新代的指针: 槽位已经记下首片的旧代, 整块必须继续
    // 按旧代解. 真实路径上抬头是用旧代拆的, 这里额外证明"参数不能覆盖槽位".
    REQUIRE(g1.rx->unwrap(shards[1], &oh, &body));
    REQUIRE(ga::fec::parse_shard_header(oh.shard, &h));
    ga::crypto::Session* auth_sess = nullptr;
    REQUIRE(rx.feed(h, body, g2.rx.get(), 2, &out, &bid, &auth_sess));
    CHECK(auth_sess == g1.rx.get());
    CHECK(out.size() == payload.size());
    CHECK(std::equal(out.begin(), out.end(), payload.begin()));
    // 交付之后槽位不再引用任何一代.
    CHECK_FALSE(rx.holds_session(g1.rx.get()));

    // 新一代自己发的一块照常工作.
    ga::wire::BlockSender snd2(g2.tx.get(), cfg, &ids);
    snd2.add(payload, 10);
    std::vector<std::vector<std::uint8_t>> shards2;
    REQUIRE(snd2.flush(10, &shards2) > 0);
    REQUIRE(shards2.size() == 2);
    bool delivered = false;
    for (const auto& dg : shards2) {
      REQUIRE(g2.rx->unwrap(dg, &oh, &body));
      REQUIRE(ga::fec::parse_shard_header(oh.shard, &h));
      delivered = rx.feed(h, body, g2.rx.get(), 11, &out, &bid);
    }
    CHECK(delivered);
    CHECK(out.size() == payload.size());
  }
  TEST_CASE("reset 清空当前与暂存代, 之后可重新 adopt") {
    SessionPair g1;
    SessionPair g2;
    REQUIRE(g1.ready);
    REQUIRE(g2.ready);
    SessionSet set;
    set.adopt(std::move(g1.tx));
    set.stage(std::move(g2.tx));
    REQUIRE(set.has_current());
    REQUIRE(set.has_staged());
    set.reset();
    CHECK_FALSE(set.has_current());
    CHECK_FALSE(set.has_staged());
    CHECK(set.current() == nullptr);
    CHECK(set.staged() == nullptr);
    SessionPair g3;
    REQUIRE(g3.ready);
    set.adopt(std::move(g3.tx));
    CHECK(set.has_current());
  }
}
