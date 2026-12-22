#include <array>
#include <cstdint>
#include <cstring>
#include <memory>
#include <set>
#include <span>
#include <vector>

#include "crypto/session.h"
#include "doctest.h"
#include "support/handshake.h"

// 记录层与块模式的拒收路径.
//
// 这几个计数器 (rx_outer_bad / rx_malformed / rx_replay) 存在的唯一理由, 是
// 让"有人在改包"和"密钥不匹配"在面板上分得开. 它们不涨的时候没人会注意,
// 涨错了地方却会把归因引向完全相反的方向 — 所以每个都必须有一条用例钉住.

using ga::crypto::Session;

namespace {

struct Fixture {
  std::unique_ptr<Session> tx;  // 发起方, 发
  std::unique_ptr<Session> rx;  // 响应方, 收
  bool ready = false;

  Fixture() {
    ga::crypto::Psk psk{};
    ready = ga::test::make_session_pair(psk, &tx, &rx);
  }
};

}  // namespace

TEST_SUITE("session") {
  TEST_CASE("datagram shorter than the outer header bumps outer_bad") {
    Fixture f;
    REQUIRE(f.ready);
    std::array<std::uint8_t, ga::crypto::kOuterHdrLen - 1> dg{};
    ga::crypto::OuterHeader oh;
    std::span<const std::uint8_t> body;
    CHECK_FALSE(f.rx->unwrap(dg, &oh, &body));
    CHECK(f.rx->stats().rx_outer_bad == 1);
  }

  TEST_CASE("block id 0xffffffff is refused before nonce wrap") {
    Fixture f;
    REQUIRE(f.ready);
    std::array<std::uint8_t, 16> aad{};
    std::array<std::uint8_t, 16> plain{};
    std::array<std::uint8_t, 16 + ga::crypto::kTagLen> sealed{};
    // 再往前一步就是 nonce 回绕, 回绕等于两份明文一起被还原.
    CHECK_FALSE(f.tx->seal_block(0xffffffffu, aad, plain, sealed.data()));
  }

  TEST_CASE("sealed block shorter than a tag bumps malformed") {
    Fixture f;
    REQUIRE(f.ready);
    std::array<std::uint8_t, 16> aad{};
    std::array<std::uint8_t, ga::crypto::kTagLen> sealed{};
    std::array<std::uint8_t, 16> out{};
    CHECK_FALSE(f.rx->open_block(1, aad, sealed, out.data()));
    CHECK(f.rx->stats().rx_malformed == 1);
  }

  TEST_CASE("replayed block id bumps replay") {
    Fixture f;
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
    Fixture f;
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
    Fixture f;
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
    Fixture f;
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
    Fixture f;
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
    Fixture f;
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
