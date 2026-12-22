#include <array>
#include <cstdint>
#include <cstring>
#include <memory>
#include <new>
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

  TEST_CASE("corrupted RESP tag is ignored and a later valid RESP still wins") {
    using Opts = std::array<std::uint8_t, ga::crypto::kSessionOptLen>;
    ga::crypto::Psk psk = psk_filled(1);
    Opts opts{};
    opts.fill(0x5a);
    Handshake hi(Role::kInitiator, psk, 1, opts);
    Handshake hr(Role::kResponder, psk, 2);
    std::vector<std::uint8_t> init;
    std::vector<std::uint8_t> resp;
    std::vector<std::uint8_t> fin;
    REQUIRE(hi.begin(&init));
    REQUIRE(hr.feed(init, &resp) == Step::kOk);
    REQUIRE(resp.size() > ga::crypto::kRespPrefixLen);

    // 只翻 RESP 末尾真正的 tag 一位: 解覆盖后头, 选项与转录都完好, 只有
    // 密钥确认失败. 不能 kFatal, 也不能把回显选项写进 peer_opts.
    std::vector<std::uint8_t> bad = resp;
    REQUIRE(bad.size() > ga::crypto::kTagLen);
    bad[bad.size() - ga::crypto::kTagLen] ^= 0x01;
    CHECK(hi.feed(bad, &fin) == Step::kIgnored);
    CHECK_FALSE(hi.failed());
    CHECK(hi.state() == Handshake::State::kWaitResp);
    CHECK(hi.key_confirm_failures() == 1);
    CHECK(hi.peer_opts() == Opts{});
    CHECK(fin.empty());
    CHECK(std::string(hi.error()).find("key confirmation") !=
          std::string::npos);

    // 同一个坏帧反复来也只继续忽略, 状态与临时私钥仍在.
    CHECK(hi.feed(bad, &fin) == Step::kIgnored);
    CHECK(hi.key_confirm_failures() == 2);
    CHECK(hi.state() == Handshake::State::kWaitResp);

    // 真正的 RESP 随后到达, 仍能完成这次握手并拿到正确回显.
    REQUIRE(hi.feed(resp, &fin) == Step::kOk);
    CHECK(hi.done());
    CHECK(hi.peer_opts() == opts);
    REQUIRE(!fin.empty());
    std::vector<std::uint8_t> sink;
    CHECK(hr.feed(fin, &sink) == Step::kOk);
    CHECK(hr.done());
  }

  TEST_CASE("replayed old RESP cannot abort a fresh handshake") {
    using Opts = std::array<std::uint8_t, ga::crypto::kSessionOptLen>;
    ga::crypto::Psk psk = psk_filled(1);
    Opts old_opts{};
    old_opts.fill(0x11);
    Opts new_opts{};
    new_opts.fill(0x22);

    // 上一轮握手留下的一份合法 RESP.
    Handshake old_cli(Role::kInitiator, psk, 1, old_opts);
    Handshake old_srv(Role::kResponder, psk, 2);
    std::vector<std::uint8_t> old_init;
    std::vector<std::uint8_t> old_resp;
    REQUIRE(old_cli.begin(&old_init));
    REQUIRE(old_srv.feed(old_init, &old_resp) == Step::kOk);

    // 新一轮: 旧 RESP 能过覆盖流与头校验, 但 tag 对不上这一轮的转录.
    Handshake hi(Role::kInitiator, psk, 1, new_opts);
    Handshake hr(Role::kResponder, psk, 2);
    std::vector<std::uint8_t> init;
    std::vector<std::uint8_t> resp;
    std::vector<std::uint8_t> fin;
    REQUIRE(hi.begin(&init));
    REQUIRE(hr.feed(init, &resp) == Step::kOk);
    CHECK(hi.feed(old_resp, &fin) == Step::kIgnored);
    CHECK_FALSE(hi.failed());
    CHECK(hi.state() == Handshake::State::kWaitResp);
    CHECK(hi.key_confirm_failures() == 1);
    // 旧 RESP 里的旧选项不能污染这一轮 (0x11 不该出现在 peer_opts).
    CHECK(hi.peer_opts() == Opts{});

    REQUIRE(hi.feed(resp, &fin) == Step::kOk);
    CHECK(hi.done());
    CHECK(hi.peer_opts() == new_opts);
    std::vector<std::uint8_t> sink;
    CHECK(hr.feed(fin, &sink) == Step::kOk);
    CHECK(hr.done());
  }

  TEST_CASE("corrupted FINISH tag is ignored and a valid retransmit completes") {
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

    // FINISH 整帧都在掩码里: 翻头 4 字节之后的第一个字节就是翻 tag.
    std::vector<std::uint8_t> bad = fin;
    bad[ga::crypto::kMsgHeaderLen] ^= 0x01;
    CHECK(hr.feed(bad, &sink) == Step::kIgnored);
    CHECK_FALSE(hr.failed());
    CHECK(hr.state() == Handshake::State::kWaitFinish);
    CHECK(hr.key_confirm_failures() == 1);
    CHECK(sink.empty());
    CHECK(std::string(hr.error()).find("key confirmation") !=
          std::string::npos);
    // 重复的坏帧也只计数忽略, 待 FINISH 的密钥不被清掉.
    CHECK(hr.feed(bad, &sink) == Step::kIgnored);
    CHECK(hr.key_confirm_failures() == 2);
    CHECK(hr.state() == Handshake::State::kWaitFinish);

    // 合法 FINISH 重传仍能完成握手.
    REQUIRE(hr.feed(fin, &sink) == Step::kOk);
    CHECK(hr.done());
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

  TEST_CASE("InitReplayGuard admits only strictly newer timestamps") {
    ga::crypto::InitReplayGuard guard;
    CHECK_FALSE(guard.seen());
    // 首次接受任意值 (0 是单测里的默认时间戳, 旧端不传时的占位).
    CHECK(guard.accept(0));
    CHECK(guard.seen());
    CHECK(guard.high_water() == 0);
    CHECK_FALSE(guard.accept(0));
    CHECK(guard.accept(7));
    CHECK_FALSE(guard.accept(6));
    CHECK_FALSE(guard.accept(7));
    // 64 位无符号全范围, 不做符号/截断.
    CHECK(guard.accept(0xffffffffffffffffull));
    CHECK_FALSE(guard.accept(0xfffffffffffffffeull));
  }

  TEST_CASE("INIT body carries the initiator timestamp") {
    ga::crypto::InitMsg m;
    m.peer_id = 0x01020304u;
    m.timestamp_ns = 0x1122334455667788ull;
    std::vector<std::uint8_t> bytes;
    REQUIRE(ga::crypto::encode_init(m, &bytes));
    ga::crypto::InitMsg back;
    REQUIRE(ga::crypto::decode_init(bytes, &back));
    CHECK(back.peer_id == m.peer_id);
    CHECK(back.timestamp_ns == m.timestamp_ns);
    CHECK(back.e_i == m.e_i);
    CHECK(back.opts == m.opts);
  }

  TEST_CASE("replayed old INIT is dropped before curve work and state changes") {
    const auto psk = psk_filled(1);
    ga::crypto::InitReplayGuard guard;
    Handshake hr(Role::kResponder, psk, 2);
    hr.set_init_replay_guard(&guard);

    Handshake c1(Role::kInitiator, psk, 1);
    std::vector<std::uint8_t> init1;
    REQUIRE(c1.begin(&init1, 1000));
    std::vector<std::uint8_t> resp1;
    REQUIRE(hr.feed(init1, &resp1) == Step::kOk);
    REQUIRE(hr.state() == Handshake::State::kWaitFinish);
    REQUIRE(guard.seen());
    CHECK(guard.high_water() == 1000);

    // 完全相同的重传: 走缓存 RESP, 不查重放门, 也不算新 INIT.
    std::vector<std::uint8_t> resp_again;
    CHECK(hr.feed(init1, &resp_again) == Step::kOk);
    CHECK(resp_again == resp1);

    // 旧连接留下的 INIT (时间戳更小, 字节不同): 必须是 kReplay — 不回包,
    // 不替换当前 RESP, 不推进高水位, 也不能被当成 FINISH 解出致命失败.
    Handshake old_cli(Role::kInitiator, psk, 1);
    std::vector<std::uint8_t> old_init;
    REQUIRE(old_cli.begin(&old_init, 900));
    std::vector<std::uint8_t> sink;
    CHECK(hr.feed(old_init, &sink) == Step::kReplay);
    CHECK(sink.empty());
    CHECK(hr.state() == Handshake::State::kWaitFinish);
    CHECK(guard.high_water() == 1000);

    // 这一轮握手没有被旧 INIT 打断: 合法 FINISH 仍能完成.
    std::vector<std::uint8_t> fin;
    REQUIRE(c1.feed(resp1, &fin) == Step::kOk);
    CHECK(hr.feed(fin, &sink) == Step::kOk);
    CHECK(hr.done());

    // 新时间戳 (客户端重连/新一轮) 仍被接受并重启握手.
    Handshake hr2(Role::kResponder, psk, 2);
    hr2.set_init_replay_guard(&guard);
    Handshake c2(Role::kInitiator, psk, 1);
    std::vector<std::uint8_t> init2;
    REQUIRE(c2.begin(&init2, 1001));
    std::vector<std::uint8_t> resp2;
    CHECK(hr2.feed(init2, &resp2) == Step::kOk);
    REQUIRE(hr2.state() == Handshake::State::kWaitFinish);
    CHECK(guard.high_water() == 1001);

    // rekey: 新的响应方对象共用同一个门. 重放刚被接受的 INIT 与更早捕获的
    // INIT 都必须 kReplay — 不生成 RESP, 状态停在 kIdle (没有做 keygen),
    // 也就不会 stage 一份新代替换当前的 staged.
    Handshake rk(Role::kResponder, psk, 2);
    rk.set_init_replay_guard(&guard);
    CHECK(rk.feed(init2, &sink) == Step::kReplay);
    CHECK(sink.empty());
    CHECK(rk.state() == Handshake::State::kIdle);
    CHECK_FALSE(rk.failed());
    CHECK(rk.feed(init1, &sink) == Step::kReplay);
    CHECK(rk.state() == Handshake::State::kIdle);
    CHECK(guard.high_water() == 1001);

    // 更新的 INIT 正常走完流程.
    Handshake c3(Role::kInitiator, psk, 1);
    std::vector<std::uint8_t> init3;
    REQUIRE(c3.begin(&init3, 2000));
    CHECK(rk.feed(init3, &sink) == Step::kOk);
    CHECK(rk.state() == Handshake::State::kWaitFinish);
    CHECK(guard.high_water() == 2000);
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
