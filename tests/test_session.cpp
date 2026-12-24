#include <array>
#include <cstdint>
#include <cstring>
#include <memory>
#include <set>
#include <span>
#include <vector>

#include "crypto/handshake.h"
#include "crypto/record.h"
#include "crypto/session.h"
#include "doctest.h"
#include "support/handshake.h"

// 记录层与块模式的拒收路径.
//
// 这几个计数器 (rx_outer_bad / rx_malformed / rx_replay) 存在的唯一理由, 是
// 让"有人在改包"和"密钥不匹配"在面板上分得开. 它们不涨的时候没人会注意,
// 涨错了地方却会把归因引向完全相反的方向 — 所以每个都必须有一条用例钉住.

using ga::crypto::Handshake;
using ga::crypto::Role;
using ga::crypto::Session;
using ga::crypto::Step;
using ga::test::psk_filled;
using ga::test::SessionPair;

TEST_SUITE("session") {
  TEST_CASE("datagram shorter than the outer header bumps outer_bad") {
    SessionPair f;
    REQUIRE(f.ready);
    std::array<std::uint8_t, ga::crypto::kOuterHdrLen - 1> dg{};
    ga::crypto::OuterHeader oh;
    std::span<const std::uint8_t> body;
    CHECK_FALSE(f.rx->unwrap(dg, &oh, &body));
    CHECK(f.rx->stats().rx_outer_bad == 1);
  }

  TEST_CASE("block id 0xffffffff is refused before nonce wrap") {
    SessionPair f;
    REQUIRE(f.ready);
    std::array<std::uint8_t, 16> aad{};
    std::array<std::uint8_t, 16> plain{};
    std::array<std::uint8_t, 16 + ga::crypto::kTagLen> sealed{};
    // 再往前一步就是 nonce 回绕, 回绕等于两份明文一起被还原.
    CHECK_FALSE(f.tx->seal_block(0xffffffffu, aad, plain, sealed.data()));
  }

  TEST_CASE("sealed block shorter than a tag bumps malformed") {
    SessionPair f;
    REQUIRE(f.ready);
    std::array<std::uint8_t, 16> aad{};
    std::array<std::uint8_t, ga::crypto::kTagLen> sealed{};
    std::array<std::uint8_t, 16> out{};
    CHECK_FALSE(f.rx->open_block(1, aad, sealed, out.data()));
    CHECK(f.rx->stats().rx_malformed == 1);
  }

  TEST_CASE("replayed block id bumps replay") {
    SessionPair f;
    REQUIRE(f.ready);
    std::array<std::uint8_t, 16> aad{};
    std::array<std::uint8_t, 16> plain{};
    plain.fill(0x5a);
    std::array<std::uint8_t, 16 + ga::crypto::kTagLen> sealed{};
    REQUIRE(f.tx->seal_block(5, aad, plain, sealed.data()));

    std::array<std::uint8_t, 16> out{};
    REQUIRE(f.rx->open_block(5, aad, sealed, out.data()));
    // 同一块号第二次到达: 不是"解不开", 而是"见过", 必须记在 replay 上.
    CHECK_FALSE(f.rx->open_block(5, aad, sealed, out.data()));
    CHECK(f.rx->stats().rx_replay == 1);
  }

  TEST_CASE("block ids must strictly increase (equal and backwards refused)") {
    SessionPair f;
    REQUIRE(f.ready);
    std::array<std::uint8_t, 16> aad{};
    std::array<std::uint8_t, 16> plain{};
    std::array<std::uint8_t, 16 + ga::crypto::kTagLen> sealed{};
    REQUIRE(f.tx->seal_block(5, aad, plain, sealed.data()));
    // 相等 = nonce 复用; 倒退 = 复用, 且接收侧必然判重放. 两种都在源头拒掉.
    CHECK_FALSE(f.tx->seal_block(5, aad, plain, sealed.data()));
    CHECK_FALSE(f.tx->seal_block(4, aad, plain, sealed.data()));
    CHECK(f.tx->seal_block(6, aad, plain, sealed.data()));
  }

  TEST_CASE("tampered block tag bumps auth_fail, not replay") {
    SessionPair f;
    REQUIRE(f.ready);
    std::array<std::uint8_t, 16> aad{};
    std::array<std::uint8_t, 16> plain{};
    std::array<std::uint8_t, 16 + ga::crypto::kTagLen> sealed{};
    REQUIRE(f.tx->seal_block(9, aad, plain, sealed.data()));
    sealed.back() ^= 0x01;  // 只动 tag 的最后一个字节

    std::array<std::uint8_t, 16> out{};
    CHECK_FALSE(f.rx->open_block(9, aad, sealed, out.data()));
    CHECK(f.rx->stats().rx_auth_fail == 1);
    CHECK(f.rx->stats().rx_replay == 0);
  }

  TEST_CASE("replayed record is refused by the record window") {
    SessionPair f;
    REQUIRE(f.ready);
    const std::array<std::uint8_t, 8> payload{'r', 'e', 'p', 'l',
                                              'a', 'y', '!', 0};
    std::vector<std::uint8_t> dg;
    REQUIRE(f.tx->seal(payload, &dg));

    std::vector<std::uint8_t> plain;
    std::uint8_t type = 0;
    REQUIRE(f.rx->open(dg, &plain, &type));
    CHECK(plain == std::vector<std::uint8_t>(payload.begin(), payload.end()));
    CHECK_FALSE(f.rx->open(dg, &plain, &type));
    CHECK(f.rx->stats().rx_replay == 1);
  }

  TEST_CASE("tampered record tag bumps auth_fail") {
    SessionPair f;
    REQUIRE(f.ready);
    const std::array<std::uint8_t, 8> payload{'a', 'e', 'a', 'd',
                                              'f', 'a', 'i', 0};
    std::vector<std::uint8_t> dg;
    REQUIRE(f.tx->seal(payload, &dg));
    dg.back() ^= 0x01;

    std::vector<std::uint8_t> plain;
    CHECK_FALSE(f.rx->open(dg, &plain));
    CHECK(f.rx->stats().rx_auth_fail == 1);
  }

  TEST_CASE("many records roundtrip and outer seeds stay distinct") {
    SessionPair f;
    REQUIRE(f.ready);
    const std::array<std::uint8_t, 64> payload{};
    std::set<std::uint64_t> seeds;
    std::vector<std::uint8_t> dg;
    std::vector<std::uint8_t> plain;
    // 300 条 > 随机池 (1024B / 8B = 128 条), 覆盖多次补池与 EVP ctx 复用;
    // 外层 seed 决定 mask12 的 nonce, 任何重复都意味着掩码流复用.
    for (int i = 0; i < 300; ++i) {
      REQUIRE(f.tx->seal(payload, &dg));
      std::uint64_t seed = 0;
      std::memcpy(&seed, dg.data(), sizeof(seed));
      seeds.insert(seed);
      std::uint8_t type = 0;
      REQUIRE(f.rx->open(dg, &plain, &type));
      CHECK(plain.size() == payload.size());
    }
    CHECK(seeds.size() == 300);
  }
}

TEST_SUITE("session_edges") {
  TEST_CASE("seal_as refuses reserved record types") {
    SessionPair f;
    REQUIRE(f.ready);
    const std::array<std::uint8_t, 4> payload{'t', 'y', 'p', 'e'};
    std::vector<std::uint8_t> out;
    // 0 和 >=16 会撞进握手帧的编号空间 / 保留位.
    CHECK_FALSE(f.tx->seal_as(0, payload, &out));
    CHECK_FALSE(f.tx->seal_as(16, payload, &out));
    CHECK_FALSE(f.tx->seal_as(255, payload, &out));
    CHECK(f.tx->seal_as(ga::crypto::kRecordPing, payload, &out));
    CHECK(out.size() >= ga::crypto::kControlWireMin);
  }

  TEST_CASE("seal rejects an oversized plaintext and a null sink") {
    SessionPair f;
    REQUIRE(f.ready);
    std::array<std::uint8_t, Session::kMaxPlainLen + 1> big{};
    std::vector<std::uint8_t> out;
    CHECK_FALSE(f.tx->seal(big, &out));
    CHECK_FALSE(f.tx->seal({}, nullptr));

    CHECK_FALSE(f.tx->seal_pad(Session::kMaxPlainLen + 1, &out));
    CHECK(f.tx->seal_pad(Session::kMaxPlainLen, &out));
  }

  TEST_CASE("open refuses a null plaintext sink") {
    SessionPair f;
    REQUIRE(f.ready);
    std::array<std::uint8_t, 64> record{};
    CHECK_FALSE(f.rx->open(record, nullptr));
  }

  TEST_CASE("shard header needs exactly 11 bytes and carries a shard kind") {
    SessionPair f;
    REQUIRE(f.ready);
    std::array<std::uint8_t, ga::crypto::kOuterShardHdrLen> inner{};
    inner[0] = 0x04;
    std::array<std::uint8_t, ga::crypto::kOuterHdrLen> hdr{};
    CHECK_FALSE(f.tx->seal_shard_header(
        std::span<const std::uint8_t>(inner.data(), inner.size() - 1), hdr));
    REQUIRE(f.tx->seal_shard_header(inner, hdr));
    CHECK(hdr != std::array<std::uint8_t, ga::crypto::kOuterHdrLen>{});

    ga::crypto::OuterHeader oh;
    std::span<const std::uint8_t> body;
    // 只有外层头, 没有片体: kind=shard 至少要有一个字节可交付.
    CHECK_FALSE(f.rx->unwrap(hdr, &oh, &body));

    std::array<std::uint8_t, ga::crypto::kOuterHdrLen + 1> dg{};
    std::memcpy(dg.data(), hdr.data(), hdr.size());
    dg.back() = 0xaa;
    REQUIRE(f.rx->unwrap(dg, &oh, &body));
    CHECK(oh.kind == ga::crypto::kOuterKindShard);
    CHECK(oh.shard == inner);
    CHECK(body.size() == 1);
    CHECK(body[0] == 0xaa);
  }

  TEST_CASE("outer header rejects every structural violation it can see") {
    SessionPair f;
    REQUIRE(f.ready);
    const std::array<std::uint8_t, 4> payload{'t', 'e', 's', 't'};
    const std::uint64_t counter = f.tx->tx_counter();
    std::vector<std::uint8_t> base;
    REQUIRE(f.tx->seal(payload, &base));

    const std::uint16_t len = static_cast<std::uint16_t>(
        payload.size() + static_cast<std::size_t>(ga::crypto::kTagLen));
    std::array<std::uint8_t, ga::crypto::kOuterMaskedLen> inner{};
    inner[0] = ga::crypto::kOuterKindRecord;
    inner[1] = ga::crypto::kRecordData;
    inner[2] = static_cast<std::uint8_t>((len >> 8) & 0xffu);
    inner[3] = static_cast<std::uint8_t>(len & 0xffu);
    for (int i = 0; i < 8; ++i) {
      inner[4 + static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(
          (counter >> (56 - 8 * i)) & 0xffu);
    }

    // 只改掩码后的内层字段: 线上其他字节保持原样, 解掩码后正好是我们要的
    // 那一处违规, 不会顺带弄坏别的字段.
    const auto patch = [&](std::vector<std::uint8_t> dg, std::size_t idx,
                           std::uint8_t value) {
      dg[ga::crypto::kOuterSeedLen + idx] ^=
          static_cast<std::uint8_t>(inner[idx] ^ value);
      return dg;
    };
    ga::crypto::OuterHeader oh;
    std::span<const std::uint8_t> body;
    const auto expect_outer_bad = [&](const std::vector<std::uint8_t>& dg) {
      const std::uint64_t before = f.rx->stats().rx_outer_bad;
      CHECK_FALSE(f.rx->unwrap(dg, &oh, &body));
      CHECK(f.rx->stats().rx_outer_bad == before + 1);
    };

    // 保留类型 (7 现在是 kRecordStream).
    expect_outer_bad(patch(base, 1, 8));
    // len < tag: 解不出任何明文.
    expect_outer_bad(patch(patch(base, 2, 0), 3, 0));
    // 未知 kind.
    expect_outer_bad(patch(base, 0, 9));

    // 数据帧总长必须精确等于 20 + len: 少一个字节和多一个字节都拒.
    expect_outer_bad(std::vector<std::uint8_t>(base.begin(), base.end() - 1));
    std::vector<std::uint8_t> extended = base;
    extended.push_back(0);
    expect_outer_bad(extended);

    // 控制帧允许 tag 之后带 pad, 但整帧必须落在伪装区间里.
    std::vector<std::uint8_t> control;
    REQUIRE(f.tx->seal_as(ga::crypto::kRecordPing, payload, &control));
    REQUIRE(control.size() >= ga::crypto::kControlWireMin);
    control.resize(ga::crypto::kControlWireMin - 1);
    expect_outer_bad(control);

    // 静默版本对同样的坏包不计数 (多代会话逐代试解时, 旧代解不开是常态).
    const std::uint64_t before = f.rx->stats().rx_outer_bad;
    CHECK_FALSE(f.rx->unwrap_silent(
        std::vector<std::uint8_t>(base.begin(), base.end() - 1), &oh, &body));
    CHECK(f.rx->stats().rx_outer_bad == before);

    f.rx->note_outer_bad();
    CHECK(f.rx->stats().rx_outer_bad == before + 1);
  }

  TEST_CASE("open_record validates its arguments and counts outer_bad") {
    SessionPair f;
    REQUIRE(f.ready);
    ga::crypto::OuterHeader oh;
    std::vector<std::uint8_t> plain;
    std::array<std::uint8_t, ga::crypto::kOuterHdrLen> dg{};
    std::span<const std::uint8_t> body;

    const auto expect_bad = [&](std::vector<std::uint8_t>* sink) {
      const std::uint64_t before = f.rx->stats().rx_outer_bad;
      CHECK_FALSE(f.rx->open_record(oh, dg, body, sink, nullptr));
      CHECK(f.rx->stats().rx_outer_bad == before + 1);
    };

    oh = {};
    expect_bad(&plain);  // kind 0

    oh.kind = ga::crypto::kOuterKindRecord;
    expect_bad(&plain);  // len < tag

    oh.len = static_cast<std::uint16_t>(ga::crypto::kTagLen);
    body = {};
    expect_bad(&plain);  // body.size() != len

    body = std::span<const std::uint8_t>(dg.data(), oh.len);
    expect_bad(nullptr);  // plain == nullptr
  }

  TEST_CASE("block paths refuse null and empty inputs") {
    SessionPair f;
    REQUIRE(f.ready);
    std::array<std::uint8_t, 16> aad{};
    std::array<std::uint8_t, 16> plain{};
    std::array<std::uint8_t, 16 + ga::crypto::kTagLen> sealed{};
    std::array<std::uint8_t, 16> out{};

    CHECK_FALSE(f.tx->seal_block(1, aad, {}, out.data()));
    CHECK_FALSE(f.tx->seal_block(
        1, aad, std::span<const std::uint8_t>(plain.data(), plain.size()),
        nullptr));

    const std::uint64_t before = f.rx->stats().rx_malformed;
    CHECK_FALSE(f.rx->open_block(1, aad, {}, out.data()));
    CHECK(f.rx->stats().rx_malformed == before + 1);
    CHECK_FALSE(f.rx->open_block(
        1, aad, std::span<const std::uint8_t>(sealed.data(), sealed.size()),
        nullptr));
    CHECK(f.rx->stats().rx_malformed == before + 2);
  }

  TEST_CASE("Handshake::wipe clears the derived session keys in place") {
    const ga::crypto::Psk psk = psk_filled(0x3c);
    Handshake hi(Role::kInitiator, psk, 1);
    Handshake hr(Role::kResponder, psk, 2);
    std::vector<std::uint8_t> init;
    std::vector<std::uint8_t> resp;
    std::vector<std::uint8_t> fin;
    std::vector<std::uint8_t> sink;
    REQUIRE(hi.begin(&init));
    REQUIRE(hr.feed(init, &resp) == Step::kOk);
    REQUIRE(hi.feed(resp, &fin) == Step::kOk);
    REQUIRE(hr.feed(fin, &sink) == Step::kOk);

    const ga::crypto::Key zero{};
    REQUIRE(hi.keys().c2s != zero);
    hi.wipe();
    CHECK(hi.keys().c2s == zero);
    CHECK(hi.keys().s2c == zero);
    CHECK(hi.keys().kc_init == zero);
    CHECK(hi.keys().kc_resp == zero);
  }

  TEST_CASE("Session destructor wipes keys in place before storage reuse") {
    ga::crypto::KeySchedule ks{};
    ks.c2s.fill(0xa1);
    ks.s2c.fill(0xa2);
    ks.kc_init.fill(0xa3);
    ks.kc_resp.fill(0xa4);

    alignas(Session) std::uint8_t storage[sizeof(Session)];
    Session* s = new (storage) Session(Role::kInitiator, ks);
    s->~Session();

    const auto contains = [&](const ga::crypto::Key& needle) {
      for (std::size_t off = 0; off + needle.size() <= sizeof(storage); ++off) {
        if (std::memcmp(storage + off, needle.data(), needle.size()) == 0) {
          return true;
        }
      }
      return false;
    };
    CHECK_FALSE(contains(ks.c2s));
    CHECK_FALSE(contains(ks.s2c));
    CHECK_FALSE(contains(ks.kc_init));
    CHECK_FALSE(contains(ks.kc_resp));
  }
}
