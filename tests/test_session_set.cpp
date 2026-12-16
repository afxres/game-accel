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

namespace {

struct Gen {
  std::unique_ptr<Session> a;  // 一端
  std::unique_ptr<Session> b;  // 另一端
  bool ready = false;
};

Gen make_gen() {
  Gen g;
  ga::crypto::Psk psk{};
  g.ready = ga::test::make_session_pair(psk, &g.a, &g.b);
  return g;
}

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
    Gen g1 = make_gen();
    REQUIRE(g1.ready);
    SessionSet set;
    set.adopt(std::move(g1.a));
    REQUIRE(set.has_current());
    CHECK_FALSE(set.has_staged());

    const auto dg = seal_text(g1.b.get(), "hello");
    OuterHeader oh;
    std::span<const std::uint8_t> body;
    Session* hit = nullptr;
    REQUIRE(set.unwrap(dg, &oh, &body, 0, &hit, true));
    CHECK(hit == set.current());
    CHECK_FALSE(set.promoted());
    CHECK(body.size() == std::string("hello").size() + ga::crypto::kTagLen);
  }

  TEST_CASE("收到 staged 的第一帧才提升, 旧代继续可解") {
    Gen g1 = make_gen();
    Gen g2 = make_gen();
    REQUIRE(g1.ready);
    REQUIRE(g2.ready);
    SessionSet set;
    set.adopt(std::move(g1.a));

    Session* old_cur = set.current();
    set.stage(std::move(g2.a));
    REQUIRE(set.has_staged());
    CHECK(set.current() == old_cur);

    // 旧代在途帧仍然走当前代, 不该提前切换.
    OuterHeader oh;
    std::span<const std::uint8_t> body;
    Session* hit = nullptr;
    REQUIRE(set.unwrap(seal_text(g1.b.get(), "old"), &oh, &body, 100, &hit));
    CHECK(hit == old_cur);
    CHECK_FALSE(set.promoted());
    CHECK(set.has_staged());

    // 新代第一帧到达: 提升.
    REQUIRE(set.unwrap(seal_text(g2.b.get(), "new"), &oh, &body, 200, &hit));
    CHECK(set.promoted());
    Session* new_cur = set.current();
    CHECK(new_cur != old_cur);
    CHECK(hit == new_cur);
    CHECK_FALSE(set.has_staged());

    // 提升之后旧代只收不发: 新帧仍然要能解开 (对端切换前的尾巴).
    REQUIRE(set.unwrap(seal_text(g1.b.get(), "tail"), &oh, &body, 300, &hit));
    CHECK(hit == old_cur);

    // 新代自己继续正常工作.
    REQUIRE(set.unwrap(seal_text(g2.b.get(), "next"), &oh, &body, 400, &hit));
    CHECK(hit == new_cur);
    CHECK(new_cur == set.current());
  }

  TEST_CASE("drop_staged 不动当前代") {
    Gen g1 = make_gen();
    Gen g2 = make_gen();
    REQUIRE(g1.ready);
    REQUIRE(g2.ready);
    SessionSet set;
    set.adopt(std::move(g1.a));
    Session* cur = set.current();
    set.stage(std::move(g2.a));
    set.drop_staged();
    CHECK(set.current() == cur);
    CHECK_FALSE(set.has_staged());

    OuterHeader oh;
    std::span<const std::uint8_t> body;
    Session* hit = nullptr;
    REQUIRE(set.unwrap(seal_text(g1.b.get(), "still"), &oh, &body, 0, &hit));
    CHECK(hit == cur);
  }

  TEST_CASE("旧代保留到 kRetireNs, 被引用时顺延") {
    Gen g1 = make_gen();
    Gen g2 = make_gen();
    REQUIRE(g1.ready);
    REQUIRE(g2.ready);
    SessionSet set;
    set.adopt(std::move(g1.a));
    Session* old_cur = set.current();
    set.stage(std::move(g2.a));

    OuterHeader oh;
    std::span<const std::uint8_t> body;
    Session* hit = nullptr;
    const std::int64_t t = 1'000'000'000;
    REQUIRE(set.unwrap(seal_text(g2.b.get(), "new"), &oh, &body, t, &hit));

    // 仍被块槽位引用: 过期也不释放.
    const auto busy = [old_cur](const Session* s) { return s == old_cur; };
    set.expire(t + SessionSet::kRetireNs + 1, busy);
    REQUIRE(set.unwrap(seal_text(g1.b.get(), "held"), &oh, &body, t + 2, &hit));
    CHECK(hit == old_cur);

    // 没人引用之后到点回收.
    set.expire(t + SessionSet::kRetireNs + 1, nullptr);
    const auto stale = seal_text(g1.b.get(), "gone");
    CHECK_FALSE(set.unwrap(stale, &oh, &body, t + 3, &hit, false));
  }

  TEST_CASE("只有全部代都失败才记一次外层头错误") {
    Gen g1 = make_gen();
    REQUIRE(g1.ready);
    SessionSet set;
    set.adopt(std::move(g1.a));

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
    Gen g1 = make_gen();
    Gen g2 = make_gen();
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
    ga::wire::BlockSender snd(g1.a.get(), cfg, &ids);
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

    ga::wire::BlockReceiver rx(g1.b.get(), cfg);
    std::vector<std::uint8_t> out;
    std::uint32_t bid = 0;

    // 第一片按旧代解, 槽位记住旧代.
    ga::crypto::OuterHeader oh;
    std::span<const std::uint8_t> body;
    REQUIRE(g1.b->unwrap(shards[0], &oh, &body));
    ga::fec::ShardHeader h{};
    REQUIRE(ga::fec::parse_shard_header(oh.shard, &h));
    CHECK(rx.holds_session(g1.b.get()) == false);  // 还没进任何槽位
    CHECK_FALSE(rx.feed(h, body, g1.b.get(), 1, &out, &bid));
    CHECK(rx.holds_session(g1.b.get()));

    // 第二片送入时故意传新代的指针: 槽位已经记下首片的旧代, 整块必须继续
    // 按旧代解. 真实路径上抬头是用旧代拆的, 这里额外证明"参数不能覆盖槽位".
    REQUIRE(g1.b->unwrap(shards[1], &oh, &body));
    REQUIRE(ga::fec::parse_shard_header(oh.shard, &h));
    REQUIRE(rx.feed(h, body, g2.b.get(), 2, &out, &bid));
    CHECK(out.size() == payload.size());
    CHECK(std::equal(out.begin(), out.end(), payload.begin()));
    // 交付之后槽位不再引用任何一代.
    CHECK_FALSE(rx.holds_session(g1.b.get()));

    // 新一代自己发的一块照常工作.
    ga::wire::BlockSender snd2(g2.a.get(), cfg, &ids);
    snd2.add(payload, 10);
    std::vector<std::vector<std::uint8_t>> shards2;
    REQUIRE(snd2.flush(10, &shards2) > 0);
    REQUIRE(shards2.size() == 2);
    bool delivered = false;
    for (const auto& dg : shards2) {
      REQUIRE(g2.b->unwrap(dg, &oh, &body));
      REQUIRE(ga::fec::parse_shard_header(oh.shard, &h));
      delivered = rx.feed(h, body, g2.b.get(), 11, &out, &bid);
    }
    CHECK(delivered);
    CHECK(out.size() == payload.size());
  }
}
