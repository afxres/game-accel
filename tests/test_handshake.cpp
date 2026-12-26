#include <array>
#include <cstdint>
#include <cstring>
#include <span>
#include <string>
#include <vector>

#include "crypto/handshake.h"
#include "crypto/record.h"
#include "crypto/session.h"
#include "doctest.h"
#include "support/handshake.h"

// 握手状态机的拒收路径.
//
// 正例只证明"能通"; 这里补的是"该拒绝的有没有拒绝". 密码学代码的 bug 几乎
// 从不表现为报错, 而是表现为某个本应 fatal 的帧被当成正常输入吞掉了 — 所以
// 每一类篡改都要有一条用例, 并且要断言它落在哪一档 (kIgnored 还是 kFatal).

using ga::crypto::Handshake;
using ga::crypto::Role;
using ga::crypto::Session;
using ga::crypto::Step;
using ga::test::psk_filled;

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

  TEST_CASE("handshake helpers reject short and null inputs") {
    const ga::crypto::Psk psk = psk_filled(1);
    std::array<std::uint8_t, ga::crypto::kTagLen> tag{};
    tag.fill(0x5a);
    std::array<std::uint8_t, ga::crypto::kTagLen> mac{};
    CHECK_FALSE(ga::crypto::compute_init_mac1(
        psk, std::span<const std::uint8_t>(), mac));

    std::array<std::uint8_t, ga::crypto::kSaltLen + ga::crypto::kTagLen - 1>
        short_frame{};
    CHECK_FALSE(ga::crypto::cover_frame(psk, short_frame));

    ga::crypto::InitMsg init_msg;
    CHECK_FALSE(ga::crypto::encode_init(init_msg, nullptr));
    std::array<std::uint8_t, ga::crypto::kInitLen - 1> short_init{};
    ga::crypto::InitMsg decoded_init;
    CHECK_FALSE(ga::crypto::decode_init(short_init, &decoded_init));
    CHECK_FALSE(ga::crypto::decode_init(std::span<const std::uint8_t>(), nullptr));

    ga::crypto::RespMsg resp_msg;
    CHECK_FALSE(ga::crypto::encode_resp(resp_msg, nullptr));
    std::array<std::uint8_t, ga::crypto::kRespLen - 1> short_resp{};
    ga::crypto::RespMsg decoded_resp;
    CHECK_FALSE(ga::crypto::decode_resp(short_resp, &decoded_resp));

    ga::crypto::Key key{};
    key.fill(0x33);
    ga::crypto::Hash th{};
    th.fill(0x44);
    std::vector<std::uint8_t> finish;
    CHECK_FALSE(ga::crypto::encode_finish(tag, key, th, nullptr));
    std::array<std::uint8_t, 1> short_tag{};
    CHECK_FALSE(ga::crypto::encode_finish(short_tag, key, th, &finish));
    REQUIRE(ga::crypto::encode_finish(tag, key, th, &finish));
    std::array<std::uint8_t, ga::crypto::kTagLen> got{};
    CHECK(ga::crypto::decode_finish(finish, key, th, got));
    CHECK(got == tag);
    ga::crypto::Key wrong_key = key;
    wrong_key[0] ^= 0x01;
    CHECK_FALSE(ga::crypto::decode_finish(finish, wrong_key, th, got));
    std::array<std::uint8_t, ga::crypto::kFinishLen - 1> short_finish{};
    CHECK_FALSE(ga::crypto::decode_finish(short_finish, key, th, got));

    ga::crypto::Key dh{};
    CHECK_FALSE(ga::crypto::derive_keys(psk, {}, th, nullptr));
    CHECK_FALSE(ga::crypto::derive_keys(
        psk, std::span<const std::uint8_t>(dh.data(), dh.size()), {}, nullptr));
    ga::crypto::wipe_key_schedule(nullptr);
  }

  TEST_CASE("covered INIT/RESP with valid cover and mac1 but bad body header") {
    const ga::crypto::Psk psk = psk_filled(1);

    // INIT: 先造一个 mac1 合法, 覆盖也合法的帧, 但在消息体头里写错类型.
    Handshake hr(Role::kResponder, psk, 2);
    ga::crypto::InitMsg m;
    m.peer_id = 1;
    m.timestamp_ns = 123;
    std::vector<std::uint8_t> init;
    REQUIRE(ga::crypto::encode_init(m, &init));
    REQUIRE(init.size() >= ga::crypto::kInitPrefixLen);
    init[ga::crypto::kSaltLen] ^= 0xFFu;
    std::array<std::uint8_t, ga::crypto::kTagLen> mac{};
    REQUIRE(ga::crypto::compute_init_mac1(psk, init, mac));
    init.insert(init.end(), mac.begin(), mac.end());
    REQUIRE(init.size() >= ga::crypto::kHsMinLen);
    REQUIRE(init.size() <= ga::crypto::kHsMaxLen);
    REQUIRE(ga::crypto::cover_frame(psk, init));
    std::vector<std::uint8_t> reply;
    CHECK(hr.feed(init, &reply) == Step::kIgnored);
    CHECK(reply.empty());
    CHECK(hr.state() == Handshake::State::kIdle);
    CHECK_FALSE(hr.failed());

    // RESP: 解覆盖后改坏消息体头, 再用同一 salt 盖回去.
    Handshake hi(Role::kInitiator, psk, 1);
    Handshake hr2(Role::kResponder, psk, 2);
    std::vector<std::uint8_t> client_init;
    std::vector<std::uint8_t> resp;
    REQUIRE(hi.begin(&client_init));
    REQUIRE(hr2.feed(client_init, &resp) == Step::kOk);
    std::vector<std::uint8_t> bad = resp;
    REQUIRE(ga::crypto::cover_frame(psk, bad));
    bad[ga::crypto::kSaltLen] ^= 0xFFu;
    REQUIRE(ga::crypto::cover_frame(psk, bad));
    std::vector<std::uint8_t> fin;
    CHECK(hi.feed(bad, &fin) == Step::kIgnored);
    CHECK(fin.empty());
    CHECK(hi.state() == Handshake::State::kWaitResp);
    CHECK(hi.key_confirm_failures() == 0);
    REQUIRE(hi.feed(resp, &fin) == Step::kOk);
    CHECK(hi.done());
  }
}
