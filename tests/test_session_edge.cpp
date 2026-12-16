#include <array>
#include <array>
#include <cstdint>
#include <cstring>
#include <memory>
#include <span>
#include <string>
#include <vector>

#include "crypto/handshake.h"
#include "crypto/record.h"
#include "crypto/session.h"
#include "doctest.h"
#include "support/handshake.h"

// 握手与记录层的拒收路径.
//
// 正例只证明"能通"; 这里补的是"该拒绝的有没有拒绝". 密码学代码的 bug 几乎
// 从不表现为报错, 而是表现为某个本应 fatal 的帧被当成正常输入吞掉了 — 所以
// 每一类篡改都要有一条用例, 并且要断言它落在哪一档 (kIgnored 还是 kFatal).

using ga::crypto::Handshake;
using ga::crypto::Role;
using ga::crypto::Session;
using ga::crypto::Step;

namespace {

ga::crypto::Psk psk_filled(std::uint8_t b) {
  ga::crypto::Psk psk{};
  psk.fill(b);
  return psk;
}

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

TEST_SUITE("handshake_edges") {
  TEST_CASE("begin refuses the wrong role, a second call, and a null sink") {
    Handshake hi(Role::kInitiator, psk_filled(1), 1);
    CHECK_FALSE(hi.begin(nullptr));

    std::vector<std::uint8_t> init;
    REQUIRE(hi.begin(&init));
    CHECK(init.size() >= ga::crypto::kHsMinLen);
    CHECK(init.size() <= ga::crypto::kHsMaxLen);
    // 状态已经离开 kIdle, 再来一次会覆盖正在等回应的那轮握手.
    CHECK_FALSE(hi.begin(&init));

    Handshake hr(Role::kResponder, psk_filled(1), 2);
    std::vector<std::uint8_t> out;
    CHECK_FALSE(hr.begin(&out));
  }

  TEST_CASE("feed without a reply sink is ignored, not processed") {
    Handshake hi(Role::kInitiator, psk_filled(1), 1);
    std::array<std::uint8_t, ga::crypto::kHsMinLen> junk{};
    CHECK(hi.feed(junk, nullptr) == Step::kIgnored);
  }

  TEST_CASE("out-of-range handshake sizes are dropped before any crypto") {
    Handshake hr(Role::kResponder, psk_filled(1), 2);
    std::array<std::uint8_t, ga::crypto::kHsMinLen - 1> too_small{};
    std::array<std::uint8_t, ga::crypto::kHsMaxLen + 1> too_large{};
    std::vector<std::uint8_t> reply;
    CHECK(hr.feed(too_small, &reply) == Step::kIgnored);
    CHECK(hr.feed(too_large, &reply) == Step::kIgnored);
    CHECK(reply.empty());
    CHECK(hr.state() == Handshake::State::kIdle);
  }

  TEST_CASE("in-range garbage never authenticates") {
    Handshake hr(Role::kResponder, psk_filled(0x11), 2);
    std::array<std::uint8_t, ga::crypto::kHsMinLen> junk{};
    for (std::size_t i = 0; i < junk.size(); ++i) {
      junk[i] = static_cast<std::uint8_t>(i * 7 + 3);
    }
    std::vector<std::uint8_t> reply;
    CHECK(hr.feed(junk, &reply) == Step::kIgnored);
    CHECK(reply.empty());
    CHECK(hr.state() == Handshake::State::kIdle);
    CHECK_FALSE(hr.done());
    CHECK_FALSE(hr.failed());
  }

  TEST_CASE("initiator ignores a garbage RESP and keeps waiting") {
    Handshake hi(Role::kInitiator, psk_filled(1), 1);
    std::vector<std::uint8_t> init;
    REQUIRE(hi.begin(&init));

    std::vector<std::uint8_t> reply;
    std::array<std::uint8_t, ga::crypto::kHsMinLen> junk{};
    CHECK(hi.feed(junk, &reply) == Step::kIgnored);
    CHECK(hi.state() == Handshake::State::kWaitResp);

    // 短于 RESP 最小长度也在解覆盖之前就丢掉.
    std::array<std::uint8_t, ga::crypto::kRespLen - 1> tiny{};
    CHECK(hi.feed(tiny, &reply) == Step::kIgnored);
    CHECK(hi.state() == Handshake::State::kWaitResp);
  }

  TEST_CASE("a responder with a different psk silently drops the INIT") {
    Handshake ha(Role::kInitiator, psk_filled(1), 1);
    Handshake hb(Role::kResponder, psk_filled(2), 2);
    std::vector<std::uint8_t> init;
    std::vector<std::uint8_t> resp;
    REQUIRE(ha.begin(&init));

    // mac1 对不上: 不进入曲线运算, 也不回包, 更不能把状态推成 failed —
    // 否则端口扫描就能反复打断进行中的握手.
    CHECK(hb.feed(init, &resp) == Step::kIgnored);
    CHECK(resp.empty());
    CHECK(hb.state() == Handshake::State::kIdle);
    CHECK_FALSE(hb.failed());
  }

  TEST_CASE("a corrupted RESP key-confirmation tag is fatal") {
    Handshake hi(Role::kInitiator, psk_filled(1), 1);
    Handshake hr(Role::kResponder, psk_filled(1), 2);
    std::vector<std::uint8_t> init;
    std::vector<std::uint8_t> resp;
    std::vector<std::uint8_t> fin;
    REQUIRE(hi.begin(&init));
    REQUIRE(hr.feed(init, &resp) == Step::kOk);
    REQUIRE(resp.size() > ga::crypto::kRespPrefixLen);

    // RESP 的 tag 在覆盖流里; 直接翻线上字节, 解覆盖后正文仍完好, 只有确认
    // tag 变了一位 — 这正是"对端没有同一把 PSK"的形状.
    resp[ga::crypto::kRespPrefixLen] ^= 0x01;
    CHECK(hi.feed(resp, &fin) == Step::kFatal);
    CHECK(hi.failed());
    CHECK(std::string(hi.error()).find("key confirmation") !=
          std::string::npos);
  }

  TEST_CASE("a corrupted FINISH tag is fatal on the responder") {
    Handshake hi(Role::kInitiator, psk_filled(1), 1);
    Handshake hr(Role::kResponder, psk_filled(1), 2);
    std::vector<std::uint8_t> init;
    std::vector<std::uint8_t> resp;
    std::vector<std::uint8_t> fin;
    std::vector<std::uint8_t> sink;
    REQUIRE(hi.begin(&init));
    REQUIRE(hr.feed(init, &resp) == Step::kOk);
    REQUIRE(hi.feed(resp, &fin) == Step::kOk);
    REQUIRE(!fin.empty());

    // FINISH 整帧都在掩码里: 翻第 5 个字节 (头 4 字节之后) 就是翻 tag.
    fin[ga::crypto::kMsgHeaderLen] ^= 0x01;
    CHECK(hr.feed(fin, &sink) == Step::kFatal);
    CHECK(hr.failed());
    CHECK(std::string(hr.error()).find("key confirmation") !=
          std::string::npos);
  }

  TEST_CASE("responder rejects session options with the negotiator's reason") {
    Handshake hi(Role::kInitiator, psk_filled(1), 1);
    Handshake hr(Role::kResponder, psk_filled(1), 2);
    hr.set_negotiator([](const std::array<std::uint8_t, ga::crypto::kSessionOptLen>&) {
      ga::crypto::OptsDecision d;
      d.ok = false;
      d.error = "fec: bad session opts";
      return d;
    });
    std::vector<std::uint8_t> init;
    std::vector<std::uint8_t> resp;
    REQUIRE(hi.begin(&init));
    CHECK(hr.feed(init, &resp) == Step::kFatal);
    CHECK(hr.failed());
    CHECK(std::string(hr.error()) == "fec: bad session opts");

    // 拒绝但没给原因时也要落到固定的默认文案, 不能是空指针.
    Handshake hr2(Role::kResponder, psk_filled(1), 3);
    hr2.set_negotiator([](const std::array<std::uint8_t, ga::crypto::kSessionOptLen>&) {
      return ga::crypto::OptsDecision{};
    });
    Handshake hi2(Role::kInitiator, psk_filled(1), 4);
    REQUIRE(hi2.begin(&init));
    CHECK(hr2.feed(init, &resp) == Step::kFatal);
    CHECK(hr2.failed());
    CHECK(std::string(hr2.error()) == "session options rejected");
  }

  TEST_CASE("feed after done is ignored on both sides") {
    Handshake hi(Role::kInitiator, psk_filled(1), 1);
    Handshake hr(Role::kResponder, psk_filled(1), 2);
    std::vector<std::uint8_t> init;
    std::vector<std::uint8_t> resp;
    std::vector<std::uint8_t> fin;
    std::vector<std::uint8_t> sink;
    REQUIRE(hi.begin(&init));
    REQUIRE(hr.feed(init, &resp) == Step::kOk);
    REQUIRE(hi.feed(resp, &fin) == Step::kOk);
    REQUIRE(hr.feed(fin, &sink) == Step::kOk);
    REQUIRE(hi.done());
    REQUIRE(hr.done());

    std::array<std::uint8_t, ga::crypto::kHsMinLen> junk{};
    CHECK(hi.feed(junk, &sink) == Step::kIgnored);
    CHECK(hr.feed(junk, &sink) == Step::kIgnored);
    CHECK(hi.done());
    CHECK(hr.done());
  }
}

TEST_SUITE("session_edges") {
  TEST_CASE("seal_as refuses reserved record types") {
    Fixture f;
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
    Fixture f;
    REQUIRE(f.ready);
    std::array<std::uint8_t, Session::kMaxPlainLen + 1> big{};
    std::vector<std::uint8_t> out;
    CHECK_FALSE(f.tx->seal(big, &out));
    CHECK_FALSE(f.tx->seal({}, nullptr));

    CHECK_FALSE(f.tx->seal_pad(Session::kMaxPlainLen + 1, &out));
    CHECK(f.tx->seal_pad(Session::kMaxPlainLen, &out));
  }

  TEST_CASE("open refuses a null plaintext sink") {
    Fixture f;
    REQUIRE(f.ready);
    std::array<std::uint8_t, 64> record{};
    CHECK_FALSE(f.rx->open(record, nullptr));
  }

  TEST_CASE("shard header needs exactly 11 bytes and carries a shard kind") {
    Fixture f;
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
    Fixture f;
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

    // 保留类型.
    expect_outer_bad(patch(base, 1, 7));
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
    Fixture f;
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
    Fixture f;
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
}
