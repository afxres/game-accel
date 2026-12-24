#include "tools/selftest.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <memory>
#include <numeric>
#include <random>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "carrier/raw_tcp_socket.h"
#include "carrier/tcp_header.h"
#include "carrier/tcp_state.h"
#include "crypto/handshake.h"
#include "crypto/keys.h"
#include "crypto/record.h"
#include "crypto/session.h"
#include "crypto/session_set.h"
#include "fec/block_codec.h"
#include "fec/gf256.h"
#include "fec/shard.h"
#include "metrics/loss_monitor.h"
#include "monitor/monitor.h"
#include "net/accept_gate.h"
#include "net/addr.h"
#include "net/cable.h"
#include "net/flow_table.h"
#include "net/forward_spec.h"
#include "net/probe_gate.h"
#include "net/udp_socket.h"
#include "proxy/socks5.h"
#include "proxy/tcp_protocol.h"
#include "tools/cli.h"
#include "tools/fec_selftest.h"
#include "tools/format.h"
#include "tunnel/exit_relay.h"
#include "tunnel/link_metrics.h"
#include "wire/block_link.h"
#include "wire/fec_negotiation.h"
#include "wire/feedback.h"
#include "wire/link_budget.h"
#include "wire/send_pacer.h"

namespace ga::tools {

using ga::cli::parse_socks5_spec;
using ga::tunnel::dns_cache_store;
using ga::tunnel::ExitRelay;
using ga::tunnel::ip_mbps;
using ga::tunnel::kDnsTtlNs;
using ga::tunnel::kMaxDnsCacheEntries;
using ga::tunnel::PeerFrameLoss;
using ga::tunnel::probe_loss;
using ga::tunnel::relay_target;
using ga::tunnel::rtt_is_fresh;
using ga::tunnel::strict_packet_loss;

// Pure-function checks for the fakeTCP header layer.
//
// These run without a socket on purpose. A wrong checksum or a wrong wrap
// comparison produces packets that look well-formed and simply never get
// answered, so there is no symptom to debug in the field -- only a silent
// carrier that "just doesn't work". Everything here must pass before any raw
// socket is opened.
// ---------------------------------------------------------------------------
// 密码学自检.
//
// 三类检查, 缺一不可:
// 1. 官方向量 (RFC 5869 / RFC 8439) — 证明"我们调的这组 OpenSSL 参数"确实
// 是标准说的那个算法. 参数错一个, 结果依然"看起来很正常", 这正是向量存在
// 的理由.
// 2. 协议自洽 (握手, 密钥方向, 记录层) — 证明两端对同一件事的理解一致.
// 3. 负例 (改一个字节, 放一个旧包, 拿错密钥) — 这一类比正例重要得多.
// 密码学代码的 bug 几乎从不表现为"出错", 而表现为"该拒绝的没拒绝".
// ---------------------------------------------------------------------------

namespace {

std::vector<uint8_t> selftest_hex(const char* hex) {
  std::vector<uint8_t> out;
  const std::size_t n = std::strlen(hex);
  const auto val = [](char c) -> int {
    if (c >= '0' && c <= '9') {
      return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
      return c - 'a' + 10;
    }
    return c - 'A' + 10;
  };
  for (std::size_t i = 0; i + 1 < n; i += 2) {
    out.push_back(static_cast<uint8_t>((val(hex[i]) << 4) | val(hex[i + 1])));
  }
  return out;
}

int selftest_crypto() {
  int failures = 0;
  const auto check = [&failures](const char* what, bool ok) {
    std::printf("  %-46s %s\n", what, ok ? "ok" : "FAIL");
    if (!ok) {
      ++failures;
    }
  };
  const auto span_of = [](const std::vector<uint8_t>& v) {
    return std::span<const uint8_t>(v.data(), v.size());
  };

  std::printf("\n[crypto: HKDF-SHA256]\n");
  {
    // RFC 5869 A.1
    const std::vector<uint8_t> ikm(22, 0x0b);
    const auto salt = selftest_hex("000102030405060708090a0b0c");
    const auto info = selftest_hex("f0f1f2f3f4f5f6f7f8f9");
    const auto want = selftest_hex(
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865");
    std::array<uint8_t, 42> out{};
    const bool ok =
        ga::crypto::hkdf(span_of(salt), span_of(ikm), span_of(info), out);
    check("RFC 5869 case 1 okm",
          ok && !std::memcmp(out.data(), want.data(), want.size()));
  }

  std::printf("\n[crypto: ChaCha20-Poly1305]\n");
  {
    // RFC 8439 §2.8.2
    const auto key_v = selftest_hex(
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    const auto nonce_v = selftest_hex("070000004041424344454647");
    const auto aad = selftest_hex("50515253c0c1c2c3c4c5c6c7");
    const std::string pt =
        "Ladies and Gentlemen of the class of '99: If I could offer you "
        "only one tip for the future, sunscreen would be it.";
    const auto want = selftest_hex(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
        "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
        "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
        "3ff4def08e4b7a9de576d26586cec64b6116"
        "1ae10b594f09e26a7e902ecbd0600691");
    ga::crypto::Key key{};
    std::memcpy(key.data(), key_v.data(), ga::crypto::kKeyLen);
    std::array<uint8_t, 12> nonce{};
    std::memcpy(nonce.data(), nonce_v.data(), nonce.size());

    std::vector<uint8_t> got;
    const bool sealed = ga::crypto::aead_seal(
        key, nonce, span_of(aad),
        {reinterpret_cast<const uint8_t*>(pt.data()), pt.size()}, &got);
    check("RFC 8439 §2.8.2 ciphertext + tag",
          sealed && got.size() == want.size() &&
              !std::memcmp(got.data(), want.data(), want.size()));

    std::vector<uint8_t> back;
    check(
        "RFC 8439 vector decrypts",
        ga::crypto::aead_open(key, nonce, span_of(aad), span_of(got), &back) &&
            back.size() == pt.size() &&
            !std::memcmp(back.data(), pt.data(), pt.size()));

    // 认证是"要么整体对, 要么整体错", 不存在"改了但还能解出来".
    got[0] ^= 0x01;
    check(
        "flipped ciphertext byte is rejected",
        !ga::crypto::aead_open(key, nonce, span_of(aad), span_of(got), &back));
    got[0] ^= 0x01;

    // AAD 也要被覆盖: 只改 AAD 同样必须失败, 否则头字段就形同虚设.
    std::vector<uint8_t> aad2 = aad;
    aad2[0] ^= 0x80;
    check(
        "flipped aad byte is rejected",
        !ga::crypto::aead_open(key, nonce, span_of(aad2), span_of(got), &back));
  }

  std::printf("\n[crypto: X25519]\n");
  {
    ga::crypto::EphemeralDh a;
    ga::crypto::EphemeralDh b;
    check("two keypairs generate", a.generate() && b.generate());
    ga::crypto::Key ab{};
    ga::crypto::Key ba{};
    const bool ok_ab = a.agree(b.pub(), &ab);
    const bool ok_ba = b.agree(a.pub(), &ba);
    check("shared secret matches both directions",
          ok_ab && ok_ba && ga::crypto::equal_ct(ab, ba));
    const std::array<uint8_t, 32> zero{};
    ga::crypto::Key dead{};
    check("all-zero shared secret is refused", !a.agree(zero, &dead));
    check("wrong-length peer key is refused",
          !a.agree(std::span<const uint8_t>(zero.data(), 16), &dead));
  }

  std::printf("\n[crypto: PSK encoding]\n");
  {
    ga::crypto::Psk psk{};
    ga::crypto::Psk back{};
    check("random psk generates",
          ga::crypto::random_bytes(psk.data(), psk.size()));
    const std::string hex = ga::crypto::psk_to_hex(psk);
    check("hex round-trips", hex.size() == 64 &&
                                 ga::crypto::parse_psk(hex, &back) &&
                                 ga::crypto::equal_ct(psk, back));
    check("0x prefix and separators tolerated",
          ga::crypto::parse_psk(
              "0x" + hex.substr(0, 8) + ":" + hex.substr(8, 56), &back));
    check("short hex rejected", !ga::crypto::parse_psk(hex.substr(2), &back));
    check("long hex rejected", !ga::crypto::parse_psk(hex + "ab", &back));
    check("non-hex rejected",
          !ga::crypto::parse_psk(std::string(64, 'z'), &back));
  }

  std::printf("\n[crypto: replay window]\n");
  {
    ga::crypto::ReplayWindow w;
    check("first counter allowed", w.allows(0));
    w.commit(0);
    check("duplicate rejected", !w.allows(0));
    check("reorder inside window allowed", w.allows(3));
    w.commit(3);
    check("committed reorder now rejected", !w.allows(3));
    check("gap backfilled", w.allows(1));
    w.commit(1);
    // 一次跳很远, 之前的位全都变"过旧", 这是正确行为而不是精度损失.
    w.commit(100000);
    check("jump forward then old counter rejected",
          w.allows(100000 - 8192) == false);
    check("jump forward then near counter allowed", w.allows(100000 - 8000));
    check("highest tracks the jump", w.highest() == 100000);
    w.reset();
    check("reset forgets history", w.allows(0));
  }

  std::printf("\n[crypto: handshake]\n");
  {
    ga::crypto::Psk psk{};
    ga::crypto::random_bytes(psk.data(), psk.size());

    ga::crypto::Handshake cli(ga::crypto::Role::kInitiator, psk, 7);
    ga::crypto::Handshake srv(ga::crypto::Role::kResponder, psk, 0);

    std::vector<uint8_t> init;
    std::vector<uint8_t> resp;
    std::vector<uint8_t> fin;
    check("initiator emits INIT", cli.begin(&init) &&
                                      init.size() >= ga::crypto::kHsMinLen &&
                                      init.size() <= ga::crypto::kHsMaxLen);
    check("initiator waits for RESP",
          cli.state() == ga::crypto::Handshake::State::kWaitResp);

    const auto s1 = srv.feed(init, &resp);
    check("responder accepts INIT", s1 == ga::crypto::Step::kOk &&
                                        resp.size() >= ga::crypto::kHsMinLen &&
                                        resp.size() <= ga::crypto::kHsMaxLen);
    check("responder learns the peer id", srv.remote_id() == 7);
    check("responder waits for FINISH",
          srv.state() == ga::crypto::Handshake::State::kWaitFinish);

    const auto c1 = cli.feed(resp, &fin);
    check("initiator accepts RESP", c1 == ga::crypto::Step::kOk &&
                                        fin.size() >= ga::crypto::kHsMinLen &&
                                        fin.size() <= ga::crypto::kHsMaxLen);
    check("initiator confirms keys", cli.done());

    const auto s2 = srv.feed(fin, &fin);
    std::vector<uint8_t> dummy;
    check("responder confirms keys", s2 == ga::crypto::Step::kOk && srv.done());

    check("both sides derive the same c2s key",
          ga::crypto::equal_ct(cli.keys().c2s, srv.keys().c2s));
    check("both sides derive the same s2c key",
          ga::crypto::equal_ct(cli.keys().s2c, srv.keys().s2c));
    check("direction keys differ",
          !ga::crypto::equal_ct(cli.keys().c2s, cli.keys().s2c));

    // 两轮独立握手必须给出不同密钥 (前向保密 + 每次会话新 salt).
    ga::crypto::Handshake cli2(ga::crypto::Role::kInitiator, psk, 7);
    std::vector<uint8_t> init2;
    cli2.begin(&init2);
    constexpr size_t kMaskedPubOff =
        ga::crypto::kSaltLen + ga::crypto::kMsgHeaderLen + 4;
    check("fresh handshake has a fresh ephemeral",
          std::memcmp(init.data() + kMaskedPubOff, init2.data() + kMaskedPubOff,
                      ga::crypto::kPubLen) != 0);
    // 前缀是随机 salt + 掩码体, 两轮握手的前 8 字节不应相同; 固定魔数 0x11
    // 已经不存在 (单次采样可能偶然等于某个值, 所以用两轮比较).
    check("INIT prefix is not a fixed magic",
          std::memcmp(init.data(), init2.data(), 8) != 0);

    // ga/3: 三帧总长都在 [kHsMinLen, kHsMaxLen] 内独立抽取, 不再有定长特征.
    std::array<bool, 256> seen{};
    std::size_t distinct = 0;
    bool in_range = true;
    for (int i = 0; i < 200; ++i) {
      ga::crypto::Handshake h(ga::crypto::Role::kInitiator, psk, 0);
      std::vector<uint8_t> frame;
      if (!h.begin(&frame) || frame.size() < ga::crypto::kHsMinLen ||
          frame.size() > ga::crypto::kHsMaxLen) {
        in_range = false;
        break;
      }
      if (!seen[frame.size()]) {
        seen[frame.size()] = true;
        ++distinct;
      }
    }
    check("INIT length is random within range", in_range && distinct >= 20);
  }

  std::printf("\n[crypto: handshake negatives]\n");
  {
    ga::crypto::Psk good{};
    ga::crypto::Psk bad{};
    ga::crypto::random_bytes(good.data(), good.size());
    ga::crypto::random_bytes(bad.data(), bad.size());

    // 密钥配错或篡改 INIT: 响应方必须在碰 ECDH 之前静默丢弃 (不回包, 不进
    // fatal), 且不能打断正在等待 FINISH 的合法握手.
    {
      ga::crypto::Handshake cli(ga::crypto::Role::kInitiator, good, 0);
      ga::crypto::Handshake srv(ga::crypto::Role::kResponder, bad, 0);
      std::vector<uint8_t> a;
      std::vector<uint8_t> b;
      cli.begin(&a);
      check("wrong psk INIT is ignored silently",
            srv.feed(a, &b) == ga::crypto::Step::kIgnored && b.empty() &&
                !srv.failed() &&
                srv.state() == ga::crypto::Handshake::State::kIdle);

      ga::crypto::Handshake srv_good(ga::crypto::Role::kResponder, good, 0);
      std::vector<uint8_t> bad_body = a;
      // salt 之后的第一个字节 (掩码后的 e_i 头部); 改 salt 同样会被丢弃,
      // 但这里要验证的是"消息体被改, mac1 必须挡住".
      bad_body[ga::crypto::kSaltLen + ga::crypto::kMsgHeaderLen] ^= 0x40;
      check("tampered INIT body is ignored silently",
            srv_good.feed(bad_body, &b) == ga::crypto::Step::kIgnored &&
                b.empty());
      std::vector<uint8_t> bad_mac = a;
      bad_mac[bad_mac.size() - ga::crypto::kTagLen] ^= 0x01;
      check("tampered INIT mac1 is ignored silently",
            srv_good.feed(bad_mac, &b) == ga::crypto::Step::kIgnored &&
                b.empty());
    }

    // 正在等 FINISH 时收到伪造 INIT: 必须被忽略且不能破坏进行中的握手.
    {
      ga::crypto::Handshake cli(ga::crypto::Role::kInitiator, good, 0);
      ga::crypto::Handshake srv(ga::crypto::Role::kResponder, good, 0);
      ga::crypto::Handshake attacker(ga::crypto::Role::kInitiator, bad, 0);
      std::vector<uint8_t> init;
      std::vector<uint8_t> resp;
      std::vector<uint8_t> fin;
      std::vector<uint8_t> forged;
      std::vector<uint8_t> sink;
      cli.begin(&init);
      attacker.begin(&forged);
      check("responder accepts real INIT",
            srv.feed(init, &resp) == ga::crypto::Step::kOk);
      check("forged INIT does not disrupt in-flight handshake",
            srv.feed(forged, &sink) == ga::crypto::Step::kIgnored &&
                sink.empty() &&
                srv.state() == ga::crypto::Handshake::State::kWaitFinish);
      check("initiator accepts RESP",
            cli.feed(resp, &fin) == ga::crypto::Step::kOk);
      check("real FINISH still completes after forged INIT",
            srv.feed(fin, &sink) == ga::crypto::Step::kOk && srv.done());
    }

    // 改 RESP 一个字节: tag 必须挂掉.
    {
      ga::crypto::Handshake cli(ga::crypto::Role::kInitiator, good, 0);
      ga::crypto::Handshake srv(ga::crypto::Role::kResponder, good, 0);
      std::vector<uint8_t> a;
      std::vector<uint8_t> b;
      cli.begin(&a);
      srv.feed(a, &b);
      // 落在掩码后的 e_r 中间 (salt 之后); 改 salt 会被当成畸形包静默丢弃,
      // 改消息体则能通过头部校验, 死在 tag 上: 这一帧只忽略, 握手仍在等.
      std::vector<uint8_t> bad_resp = b;
      bad_resp[ga::crypto::kSaltLen + ga::crypto::kMsgHeaderLen] ^= 0x40;
      check("tampered RESP is ignored, handshake keeps waiting",
            cli.feed(bad_resp, &a) == ga::crypto::Step::kIgnored &&
                cli.state() == ga::crypto::Handshake::State::kWaitResp &&
                !cli.failed() && cli.key_confirm_failures() == 1);
      // 合法 RESP 仍能完成这次握手 (一个坏包没有把状态机毁掉).
      check("valid RESP still completes after a tampered one",
            cli.feed(b, &a) == ga::crypto::Step::kOk && cli.done());
    }

    // 垃圾包不应该是 kFatal: 端口扫描天天发生, 那不是攻击信号.
    {
      ga::crypto::Handshake srv(ga::crypto::Role::kResponder, good, 0);
      std::vector<uint8_t> reply;
      const std::array<uint8_t, 3> junk{0x99, 0x99, 0x99};
      check("junk before handshake is ignored, not fatal",
            srv.feed(junk, &reply) == ga::crypto::Step::kIgnored &&
                !srv.failed());
      std::vector<uint8_t> shorts(ga::crypto::kInitLen - 1, 0);
      shorts[0] = ga::crypto::kMsgInit;
      shorts[1] = ga::crypto::kHandshakeVersion;
      check("truncated INIT is ignored",
            srv.feed(shorts, &reply) == ga::crypto::Step::kIgnored);
      std::vector<uint8_t> tiny(ga::crypto::kHsMinLen - 1, 0x33);
      check("sub-minimum frame is ignored",
            srv.feed(tiny, &reply) == ga::crypto::Step::kIgnored &&
                !srv.failed() &&
                srv.state() == ga::crypto::Handshake::State::kIdle);

      // 在合法 INIT 尾部追加 1 字节: tag 位置右移, mac1 必须挡住.
      ga::crypto::Handshake cli(ga::crypto::Role::kInitiator, good, 0);
      std::vector<uint8_t> frame;
      cli.begin(&frame);
      frame.push_back(0x5a);
      check("INIT with appended byte is ignored",
            srv.feed(frame, &reply) == ga::crypto::Step::kIgnored);
      // 线上首字节已经是随机 salt, 版本只在解掩码后的明文头里检查.
      const std::array<uint8_t, ga::crypto::kMsgHeaderLen> badver{
          ga::crypto::kMsgInit,
          static_cast<uint8_t>(ga::crypto::kHandshakeVersion + 1), 0, 0};
      check("wrong version header is rejected",
            !ga::crypto::check_header(badver, ga::crypto::kMsgInit));
    }

    // 重传. INIT 或 RESP 丢了怎么办?服务端必须能"原样"重发, 而不是重新算一遍.
    {
      ga::crypto::Handshake cli(ga::crypto::Role::kInitiator, good, 0);
      ga::crypto::Handshake srv(ga::crypto::Role::kResponder, good, 0);
      std::vector<uint8_t> init;
      std::vector<uint8_t> resp;
      std::vector<uint8_t> fin;
      cli.begin(&init);
      srv.feed(init, &resp);
      cli.feed(resp, &fin);
      std::vector<uint8_t> sink;
      srv.feed(fin, &sink);
      check("first handshake established", srv.done());
      check("finished handshake ignores further frames",
            srv.feed(init, &resp) == ga::crypto::Step::kIgnored && srv.done());

      ga::crypto::Handshake srv2(ga::crypto::Role::kResponder, good, 0);
      std::vector<uint8_t> r1;
      std::vector<uint8_t> r2;
      srv2.feed(init, &r1);
      const auto again = srv2.feed(init, &r2);
      check("retransmitted INIT resends the very same RESP",
            again == ga::crypto::Step::kOk && r1 == r2 &&
                srv2.state() == ga::crypto::Handshake::State::kWaitFinish);
    }
  }

  std::printf("\n[crypto: record layer]\n");
  {
    ga::crypto::Psk psk{};
    ga::crypto::random_bytes(psk.data(), psk.size());
    ga::crypto::Handshake cli(ga::crypto::Role::kInitiator, psk, 0);
    ga::crypto::Handshake srv(ga::crypto::Role::kResponder, psk, 0);
    std::vector<uint8_t> a;
    std::vector<uint8_t> b;
    cli.begin(&a);
    srv.feed(a, &b);
    cli.feed(b, &a);
    std::vector<uint8_t> sink;
    srv.feed(a, &sink);

    ga::crypto::Session c2s(ga::crypto::Role::kInitiator, cli.keys());
    ga::crypto::Session s2c(ga::crypto::Role::kResponder, srv.keys());

    std::vector<uint8_t> rec;
    std::vector<uint8_t> out;
    uint8_t type = 0;
    const std::array<uint8_t, 5> msg{'h', 'e', 'l', 'l', 'o'};
    check("seal produces a record",
          c2s.seal(msg, &rec) && rec.size() == ga::crypto::kOuterHdrLen +
                                                   msg.size() +
                                                   ga::crypto::kTagLen);
    check("record does not contain the plaintext",
          std::memcmp(rec.data() + ga::crypto::kOuterHdrLen, msg.data(),
                      msg.size()) != 0);
    check("peer opens it and gets the same bytes",
          s2c.open(rec, &out, &type) && type == ga::crypto::kRecordData &&
              out.size() == msg.size() &&
              !std::memcmp(out.data(), msg.data(), msg.size()));
    check("replay of the same record is rejected",
          !s2c.open(rec, &out, &type) && s2c.stats().rx_replay == 1);

    // 外层头每包随机 seed: 连续 100 条记录的前 20 字节必须两两不同.
    {
      std::vector<std::vector<uint8_t>> heads;
      heads.reserve(100);
      bool distinct = true;
      for (int i = 0; i < 100; ++i) {
        std::vector<uint8_t> r;
        if (!c2s.seal(msg, &r)) {
          distinct = false;
          break;
        }
        const std::vector<uint8_t> head(r.begin(),
                                        r.begin() + ga::crypto::kOuterHdrLen);
        for (const auto& prev : heads) {
          if (prev == head) {
            distinct = false;
          }
        }
        heads.push_back(head);
      }
      check("outer header is fresh for every record", distinct);
    }

    // 计数器在掩码后的头里; 改它 = 结构变或 AEAD 失败, 两种都必须拒.
    std::vector<uint8_t> tampered = rec;
    tampered[ga::crypto::kOuterHdrLen - 1] ^= 0x01;
    check("tampered counter is rejected", !s2c.open(tampered, &out, &type));

    // 改 seed: 掩码整个错位, 应在 unwrap 阶段失败并计 rx_outer_bad.
    {
      const std::uint64_t before = s2c.stats().rx_outer_bad;
      std::vector<uint8_t> bad_seed = rec;
      bad_seed[0] ^= 0x01;
      check("tampered seed fails before AEAD",
            !s2c.open(bad_seed, &out, &type) &&
                s2c.stats().rx_outer_bad == before + 1);
    }

    // 反向投递: 把自己的包发回给自己. 方向密钥不同, 必须失败.
    std::vector<uint8_t> rec2;
    c2s.seal(msg, &rec2);
    check("reflected record is rejected", !c2s.open(rec2, &out, &type));

    check("padding frame opens but is not data",
          c2s.seal_pad(32, &rec) && s2c.open(rec, &out, &type) &&
              type == ga::crypto::kRecordPad && out.size() == 32);

    // 数据帧不允许 tag 之后还有字节: 多一个都必须在 unwrap 被拒.
    {
      std::vector<uint8_t> padded = rec;
      padded.push_back(0x7e);
      check("data record with trailing pad is rejected",
            !s2c.open(padded, &out, &type));
    }

    // 控制帧: 总长必须落在 [kControlWireMin, kControlWireMax], 且能正常打开.
    {
      const std::array<uint8_t, 8> beat{};
      check("control record is padded into the disguise range",
            c2s.seal_as(ga::crypto::kRecordPing, beat, &rec) &&
                rec.size() >= ga::crypto::kControlWireMin &&
                rec.size() <= ga::crypto::kControlWireMax &&
                s2c.open(rec, &out, &type) && type == ga::crypto::kRecordPing &&
                out.size() == beat.size());
    }

    // 空载荷: 合法的边界. 它只有在 plain->data() 可能是 nullptr 这一层才危险.
    check("empty payload round-trips",
          c2s.seal({}, &rec) &&
              rec.size() == ga::crypto::kOuterHdrLen + ga::crypto::kTagLen &&
              s2c.open(rec, &out, &type) && out.empty());

    // 超长载荷: 单帧必须有一个硬上限, 否则内核会替我们分片.
    std::vector<uint8_t> big(ga::crypto::Session::kMaxPlainLen + 1, 0x41);
    check("oversized payload refused", !c2s.seal(big, &rec));

    // 截断帧.
    s2c.seal(msg, &rec);
    check("truncated record is rejected",
          !c2s.open(std::span<const uint8_t>(rec.data(), rec.size() - 1), &out,
                    &type));
    check("counter advances independently per direction",
          c2s.tx_counter() > 0 && s2c.tx_counter() > 0);
  }

  // ── SOCKS5 地址信封 ───────────────────────────────────────────────────────
  //
  // 这一段是整条中继路径上唯一的"格式"代码, 也是唯一一处"两侧必须逐字节
  // 一致"的约定. 它的错误形态全部是静默的 (地址错一字节 → 包发去一个不
  // 存在的地方, 谁都不报错), 所以用**往返**验证而不是逐字段断言: 往返过
  // 不了就说明有一侧的编码是错的, 而单看某一侧永远是对的.
  std::printf("\n[SOCKS5: address envelope]\n");
  {
    sockaddr_storage s4{};
    check("parse 127.0.0.1:1080", ga::net::parse_addr("127.0.0.1", 1080, &s4));

    std::string sbind;
    uint16_t sport = 0;
    check("--socks5 1080 -> 127.0.0.1:1080",
          parse_socks5_spec("1080", &sbind, &sport) && sbind == "127.0.0.1" &&
              sport == 1080);
    check("--socks5 0.0.0.0:1080 -> 0.0.0.0:1080",
          parse_socks5_spec("0.0.0.0:1080", &sbind, &sport) &&
              sbind == "0.0.0.0" && sport == 1080);
    check("--socks5 rejects bad specs",
          !parse_socks5_spec("1080x", &sbind, &sport) &&
              !parse_socks5_spec(":1080", &sbind, &sport) &&
              !parse_socks5_spec("0", &sbind, &sport) &&
              !parse_socks5_spec("127.0.0.1:", &sbind, &sport));

    std::vector<uint8_t> env;
    const std::array<uint8_t, 5> body{'h', 'e', 'l', 'l', 'o'};
    check("write_udp_request ok", ga::proxy::write_udp_request(s4, body, &env));
    check("udp request = 3 rsv/frag + 7 addr + 5 data",
          env.size() == 3 + 7 + 5);
    check("rsv and frag are zero", env[0] == 0 && env[1] == 0 && env[2] == 0);

    std::span<const uint8_t> inner;
    check("strip_udp_request ok", ga::proxy::strip_udp_request(env, &inner));
    check("envelope drops exactly three bytes", inner.size() == 7 + 5);

    ga::proxy::Envelope pe;
    check("parse_envelope ok", ga::proxy::parse_envelope(inner, &pe));
    check("atyp is ipv4", pe.atyp == ga::proxy::kAtypIpv4);
    check("port round-trips", pe.port == 1080);
    check("payload round-trips", pe.data.size() == 5 && pe.data[0] == 'h');

    sockaddr_storage back{};
    check("ipv4 address round-trips",
          ga::proxy::envelope_addr_to_sockaddr(pe.atyp, pe.addr, pe.port,
                                               &back) &&
              ga::net::format_addr(back) == ga::net::format_addr(s4));

    // 域名: 长度字节**在**地址字段里 (RFC 的写法), 这也是最容易写错的一处
    // — 把 len 当成独立字段, 就会差一个字节, 端口于是读进域名里去.
    std::vector<uint8_t> denv{ga::proxy::kAtypDomain, 7};
    denv.reserve(16);
    const char* host = "example";
    denv.insert(denv.end(), host, host + 7);
    denv.push_back(0x1F);  // 8080 高字节
    denv.push_back(0x90);
    denv.push_back('x');
    ga::proxy::Envelope de;
    check("domain envelope parses", ga::proxy::parse_envelope(denv, &de));
    check("domain name is readable",
          ga::proxy::domain_of(de.addr) == "example");
    check("domain port parses", de.port == 8080);
    check("domain payload is the tail",
          de.data.size() == 1 && de.data[0] == 'x');
    sockaddr_storage none{};
    check("domain is not a sockaddr", !ga::proxy::envelope_addr_to_sockaddr(
                                          de.atyp, de.addr, de.port, &none));

    // 截断: 少两个字节就是"端口只到一半". 必须拒, 而不是读到越界.
    check("truncated domain envelope rejected",
          !ga::proxy::parse_envelope(
              std::span<const uint8_t>(denv.data(), denv.size() - 2), &de));
    const std::array<uint8_t, 4> bad_atyp{0x09, 0, 0, 0};
    check("unknown atyp rejected", !ga::proxy::parse_envelope(bad_atyp, &de));
    // FRAG != 0: 本项目不分片, 假装支持只会让上层收到"看起来完整"的错包.
    std::vector<uint8_t> frag = env;  // 复用同一份请求, 只改 FRAG 字节
    frag[2] = 1;
    check("fragmented request rejected",
          !ga::proxy::strip_udp_request(frag, &inner));

    // IPv6: 头部形状不同 (16 字节地址), 走的却是同一套解析.
    sockaddr_storage s6{};
    auto* v6 = reinterpret_cast<sockaddr_in6*>(&s6);
    v6->sin6_family = AF_INET6;
    v6->sin6_port = htons(53);
    ::inet_pton(AF_INET6, "::1", &v6->sin6_addr);
    std::vector<uint8_t> env6;
    check("ipv6 request writes", ga::proxy::write_udp_request(s6, body, &env6));
    std::span<const uint8_t> inner6;
    ga::proxy::Envelope pe6;
    check("ipv6 round-trips", ga::proxy::strip_udp_request(env6, &inner6) &&
                                  ga::proxy::parse_envelope(inner6, &pe6) &&
                                  pe6.atyp == ga::proxy::kAtypIpv6 &&
                                  pe6.port == 53 && pe6.data.size() == 5);

    // ── 多会话流 ID ─────────────────────────────────────────────────────────
    // 前缀是 4 字节大端, 且 0 保留. 这两个约定必须逐字节钉住: 写反端序时
    // 往返照样能过 (两侧一起错), 只有直接检查字节才抓得到.
    std::vector<uint8_t> fenv;
    check("flow envelope writes",
          ga::proxy::write_flow_envelope(0x01020304, s4, body, &fenv));
    check("flow id is 4 bytes big endian", fenv.size() == 4 + 7 + 5 &&
                                               fenv[0] == 1 && fenv[1] == 2 &&
                                               fenv[2] == 3 && fenv[3] == 4);
    ga::proxy::FlowEnvelope fe;
    check("flow envelope parses", ga::proxy::parse_flow_envelope(fenv, &fe));
    check("flow id round-trips", fe.flow_id == 0x01020304);
    check("flow inner port round-trips", fe.env.port == 1080);
    check("flow payload round-trips",
          fe.env.data.size() == 5 && fe.env.data[0] == 'h');
    check("zero flow id not written",
          !ga::proxy::write_flow_envelope(0, s4, body, &fenv));
    fenv[0] = fenv[1] = fenv[2] = fenv[3] = 0;
    check("zero flow id not parsed",
          !ga::proxy::parse_flow_envelope(fenv, &fe));
    check("truncated flow envelope rejected",
          !ga::proxy::parse_flow_envelope(
              std::span<const uint8_t>(fenv.data(), fenv.size() - 3), &fe));

    // 最高位是"静态映射"标记: ID 本身必须能原样取回, 否则服务端会把它当成
    // 另一条流 (回程投错). 只有标记, 没有基 ID 的包仍是畸形.
    check("pinned flow id keeps its base",
          ga::proxy::flow_id_base(ga::proxy::kFlowIdPinned | 7u) == 7 &&
              ga::proxy::flow_id_is_pinned(ga::proxy::kFlowIdPinned | 7u) &&
              !ga::proxy::flow_id_is_pinned(7));
    check("pinned flow envelope round-trips",
          ga::proxy::write_flow_envelope(ga::proxy::kFlowIdPinned | 7u, s4,
                                         body, &fenv) &&
              ga::proxy::parse_flow_envelope(fenv, &fe) &&
              fe.flow_id == (ga::proxy::kFlowIdPinned | 7u) &&
              ga::proxy::flow_id_base(fe.flow_id) == 7);
    check("pinned-only flow id rejected",
          !ga::proxy::write_flow_envelope(ga::proxy::kFlowIdPinned, s4, body,
                                          &fenv));

    // 前缀函数在**已是信封**的缓冲上工作, 不能再把域名重新编码一遍.
    std::vector<uint8_t> fdenv;
    ga::proxy::write_flow_prefix(77, denv, &fdenv);
    ga::proxy::FlowEnvelope fde;
    check("domain flow envelope parses",
          ga::proxy::parse_flow_envelope(fdenv, &fde));
    check("domain flow keeps id and name",
          fde.flow_id == 77 && ga::proxy::domain_of(fde.env.addr) == "example");

    // 域名缓存有上限: 持续换域名不能让表随查询次数无限增长.
    ExitRelay relay;
    const sockaddr_storage addr{};
    for (std::size_t i = 0; i < kMaxDnsCacheEntries + 32; ++i) {
      dns_cache_store(&relay, "host" + std::to_string(i), addr, 1000);
    }
    check("dns cache stays bounded", relay.dns.size() == kMaxDnsCacheEntries);

    // 满表时的清理顺序: 先清已过期的, 仍满再淘汰最早过期的; 更新已有域名不
    // 挤掉别人. 只测"插 300 个等于 256"看不出淘汰的是不是该淘汰的那条.
    ExitRelay expired;
    for (std::size_t i = 0; i < kMaxDnsCacheEntries; ++i) {
      dns_cache_store(&expired, "old" + std::to_string(i), addr, 0);
    }
    dns_cache_store(&expired, "fresh", addr, kDnsTtlNs + 1);
    check("dns cache clears expired entries first",
          expired.dns.size() == 1 && expired.dns.count("fresh") == 1);

    ExitRelay full;
    for (std::size_t i = 0; i < kMaxDnsCacheEntries; ++i) {
      dns_cache_store(&full, "live" + std::to_string(i), addr,
                      static_cast<std::int64_t>(i) * 1000);
    }
    const std::int64_t batch_now =
        static_cast<std::int64_t>(kMaxDnsCacheEntries) * 1000;
    dns_cache_store(&full, "newest", addr, batch_now);
    check("dns cache evicts earliest expiry when full",
          full.dns.size() == kMaxDnsCacheEntries &&
              full.dns.count("live0") == 0 && full.dns.count("newest") == 1);
    dns_cache_store(&full, "live1", addr, batch_now + 1000);
    check(
        "dns cache overwrite keeps size and neighbors",
        full.dns.size() == kMaxDnsCacheEntries && full.dns.count("live1") == 1);
    check("dns cache overwrite refreshes expiry",
          full.dns["live1"].expires_ns == batch_now + 1000 + kDnsTtlNs);

    // 未过期命中直接返回缓存地址并覆盖端口, 不进入解析路径.
    sockaddr_storage cached{};
    auto* cached_in = reinterpret_cast<sockaddr_in*>(&cached);
    cached_in->sin_family = AF_INET;
    cached_in->sin_addr.s_addr = htonl(0xCB007107);  // 203.0.113.7
    ExitRelay hit;
    ExitRelay::Dns hit_entry;
    hit_entry.addr = cached;
    hit_entry.expires_ns = 100;
    hit.dns.emplace("game.test", hit_entry);
    std::array<std::uint8_t, 10> dom{};
    dom[0] = 9;
    std::memcpy(dom.data() + 1, "game.test", 9);
    ga::proxy::Envelope domain_env{};
    domain_env.atyp = ga::proxy::kAtypDomain;
    domain_env.addr = dom;
    domain_env.port = 27015;
    sockaddr_storage target{};
    const bool hit_ok = relay_target(&hit, domain_env, 50, &target);
    const auto* target_in = reinterpret_cast<const sockaddr_in*>(&target);
    check("dns cached domain target resolves without lookup",
          hit_ok && target_in->sin_addr.s_addr == htonl(0xCB007107) &&
              target_in->sin_port == htons(27015));
  }

  return failures;
}

// ---------------------------------------------------------------------------
// 收包自检: 巨型 datagram 必须被**看见**, 而不是被静默截断.
// MSG_TRUNC 的语义 (截断的包必须整包消费, 返回值是原始长度) 需要真实
// socket, 已搬进 tests/test_udp_socket.cpp 与 tests/test_cable.cpp —
// 自检保持"不开 socket".
}  // namespace

int cmd_selftest() {
  int failures = 0;
  const auto check = [&failures](const char* what, bool ok) {
    std::printf("  %-46s %s\n", what, ok ? "ok" : "FAIL");
    if (!ok) {
      ++failures;
    }
  };

  using namespace ga::carrier;

  Endpoints ep;
  ep.src_addr = 0xC000020A;  // 192.0.2.10 (文档保留段, 别换成真实地址)
  ep.dst_addr = 0xCB00710A;  // 203.0.113.10
  ep.src_port = 51000;
  ep.dst_port = 4042;

  const std::array<uint8_t, 12> payload{'G', 'A', '/', '1', ' ', 'p',
                                        'i', 'n', 'g', ' ', '0', '1'};
  TcpSegment seg;
  seg.ep = ep;
  seg.seq = 0xFFFFFFF0;  // deliberately near the wrap
  seg.ack = 0x12345678;
  seg.flags = kAck | kPsh;
  seg.window = 65535;
  seg.payload = payload;

  std::array<uint8_t, 256> wire{};
  const size_t n = build_segment(wire, seg);
  const std::array<uint8_t, 256> clean = wire;  // kept for the hex dump below
  check("build_segment length = 20 + 20 + payload",
        n == kHeaderLen + payload.size());

  ParsedSegment parsed;
  check("parse_segment accepts our own packet",
        parse_segment({wire.data(), n}, &parsed));
  check("ip checksum verifies", parsed.ip_checksum_ok);
  check("tcp checksum verifies", parsed.tcp_checksum_ok);
  check("ports round-trip",
        parsed.ep.src_port == ep.src_port && parsed.ep.dst_port == ep.dst_port);
  check("addresses round-trip",
        parsed.ep.src_addr == ep.src_addr && parsed.ep.dst_addr == ep.dst_addr);
  check("seq round-trip", parsed.seq == seg.seq);
  check("ack round-trip", parsed.ack == seg.ack);
  check("flags round-trip", parsed.flags == seg.flags);
  check("window round-trip", parsed.window == seg.window);
  check("payload round-trip",
        parsed.payload.size() == payload.size() &&
            std::memcmp(parsed.payload.data(), payload.data(),
                        payload.size()) == 0);

  // Empty payload must still produce a valid 20+20 packet (pure ACK).
  TcpSegment ack_only = seg;
  ack_only.payload = {};
  ack_only.flags = kAck;
  const size_t an = build_segment(wire, ack_only);
  check("pure ACK is 40 bytes", an == kHeaderLen);
  ParsedSegment parsed_ack;
  check("pure ACK parses with valid checksum",
        parse_segment({wire.data(), an}, &parsed_ack) &&
            parsed_ack.tcp_checksum_ok && parsed_ack.payload.empty());

  // One flipped payload bit must be caught.
  const size_t cn = build_segment(wire, seg);
  wire[kHeaderLen + 2] ^= 0x01;
  ParsedSegment corrupt;
  check("flipped payload byte breaks tcp checksum",
        parse_segment({wire.data(), cn}, &corrupt) && !corrupt.tcp_checksum_ok);

  // Truncation and wrong protocol must be rejected, not silently accepted.
  check("truncated header rejected",
        !parse_segment({wire.data(), 19}, &corrupt));
  check("ip total_len beyond buffer rejected",
        !parse_segment({wire.data(), kHeaderLen - 1}, &corrupt));

  // Sequence arithmetic across the 32-bit wrap.
  check("seq_before(wrap-1, small)", seq_before(0xFFFFFFFFu, 0x00000010u));
  check("seq_before(small, wrap-1) is false",
        !seq_before(0x00000010u, 0xFFFFFFFFu));
  check("seq_before_eq equal", seq_before_eq(1234u, 1234u));
  check("seq_before equal is false", !seq_before(1234u, 1234u));
  check("seq advance across wrap",
        static_cast<uint32_t>(0xFFFFFFF0u + 40u) == 0x00000018u);

  // Window scaling: the field is 16 bits, the actual window is not.
  check("scaled_window(65535, 7) = 8 MB", scaled_window(65535, 7) == 8388480u);
  check("bitrate 1 MB in 1 s = 8 Mbps",
        ip_mbps(1'000'000, 1'000'000'000) == 8.0);
  check("bitrate zero interval", ip_mbps(100, 0) == 0.0);
  char rate_buf[24];
  ga::fmt::bitrate(2.5, rate_buf, sizeof(rate_buf));
  check("bitrate format Mbps", std::string(rate_buf) == "2.50Mbps");
  ga::fmt::bitrate(0.0123, rate_buf, sizeof(rate_buf));
  check("bitrate format Kbps", std::string(rate_buf) == "12.30Kbps");
  ga::fmt::bitrate(0.0, rate_buf, sizeof(rate_buf));
  check("bitrate format zero", std::string(rate_buf) == "0.00Kbps");
  char vol_buf[24];
  ga::fmt::bytes(0, vol_buf, sizeof(vol_buf));
  check("bytes format zero", std::string(vol_buf) == "0B");
  ga::fmt::bytes(1536, vol_buf, sizeof(vol_buf));
  check("bytes format KB", std::string(vol_buf) == "1.5KB");
  ga::fmt::bytes(1024ull * 1024, vol_buf, sizeof(vol_buf));
  check("bytes format MB", std::string(vol_buf) == "1.0MB");
  ga::fmt::bytes(3ull * 1024 * 1024 * 1024, vol_buf, sizeof(vol_buf));
  check("bytes format GB", std::string(vol_buf) == "3.00GB");
  ga::fmt::bytes(1024ull * 1024 * 1024 * 1024 * 1024, vol_buf, sizeof(vol_buf));
  check("bytes format PB", std::string(vol_buf) == "1.00PB");

  PeerFrameLoss fl;
  double fl_p = -1.0;
  check("frame loss needs reports", !fl.loss(&fl_p));
  fl.report(0, 100, 100);
  fl.report(1'000'000'000, 150, 150);
  check("frame loss span too short", !fl.loss(&fl_p));
  fl.report(2'000'000'000, 190, 200);
  check("frame loss known", fl.loss(&fl_p));
  check("frame loss 10 percent", fl_p > 0.099 && fl_p < 0.101);
  PeerFrameLoss fl_clamp;
  fl_clamp.report(0, 100, 100);
  fl_clamp.report(2'000'000'000, 101, 300);
  check("frame loss clamp", fl_clamp.loss(&fl_p) && fl_p == 0.50);
  PeerFrameLoss fl_reorder;
  fl_reorder.report(0, 200, 200);
  fl_reorder.report(2'000'000'000, 190, 300);
  check("frame loss reorder unknown", !fl_reorder.loss(&fl_p));
  // 10Hz 心跳: 30 个 100ms 间隔的回报横跨 3 秒, 必须能算出比例; 旧版
  // 只留 10 个回报会把窗口压成 1 秒, 永远判未知.
  PeerFrameLoss fl_10hz;
  for (int i = 0; i <= 30; ++i) {
    const std::uint64_t idx = static_cast<std::uint64_t>(i);
    fl_10hz.report(static_cast<std::int64_t>(i) * 100'000'000, 100 + idx * 9,
                   100 + idx * 10);
  }
  check("frame loss at 10Hz heartbeat",
        fl_10hz.loss(&fl_p) && fl_p > 0.099 && fl_p < 0.101);
  check("scale clamped at 14", scaled_window(1, 20) == (1u << 14));

  // ISN: stable within a time bucket, different across tuples and secrets.
  const uint64_t secret = 0x1122334455667788ULL;
  const uint32_t i1 = generate_isn(ep, secret, 1000000000ULL);
  const uint32_t i2 = generate_isn(ep, secret, 1000000001ULL);
  check("ISN stable inside a 4ms bucket", i1 == i2);
  Endpoints ep2 = ep;
  ep2.src_port = 51001;
  check("ISN differs for a different tuple",
        generate_isn(ep2, secret, 1000000000ULL) != i1);
  check("ISN differs for a different secret",
        generate_isn(ep, secret ^ 1, 1000000000ULL) != i1);

  // GRO splitting. A merged read must come back as the segments the sender
  // actually wrote, with sequence numbers continuing across the pieces;
  // otherwise the next packet's seq looks like a gap and reads as loss.
  std::vector<uint8_t> block(3000);
  for (size_t i = 0; i < block.size(); ++i) {
    block[i] = static_cast<uint8_t>(i & 0xFFu);
  }
  TcpSegment gseg = seg;
  gseg.flags = static_cast<uint8_t>(kSyn | kAck);
  gseg.seq = 1000;
  gseg.payload = block;

  std::array<uint8_t, 4096> gwire{};
  const size_t gn = build_segment(gwire, gseg);
  check("3000-byte payload builds", gn == kHeaderLen + block.size());

  GroReader gro;
  check("gro accepts a merged read", gro.reset({gwire.data(), gn}, 1200));
  check("gro reports 3 pieces", gro.segment_count() == 3);

  ParsedSegment piece;
  size_t idx = 0;
  size_t pieces = 0;
  bool seq_ok = true;
  bool len_ok = true;
  bool flags_ok = true;
  while (gro.next(&piece)) {
    seq_ok = seq_ok && piece.seq == 1000u + static_cast<uint32_t>(idx * 1200);
    len_ok = len_ok && (idx < 2 ? piece.payload.size() == 1200
                                : piece.payload.size() == 600);
    if (idx + 1 < 3) {
      flags_ok = flags_ok && (piece.flags & kSyn) == 0;
    }
    ++pieces;
    ++idx;
  }
  check("gro yields 3 pieces", pieces == 3);
  check("gro advances seq by piece length", seq_ok);
  check("gro splits 1200/1200/600", len_ok);
  check("gro clears SYN on continuation pieces", flags_ok);

  std::printf("wire bytes: ");
  for (size_t i = 0; i < n; ++i) {
    std::printf("%02x", clean[i]);
  }
  std::printf("\n");

  // --- fakeTCP handshake state machine ---------------------------------
  //
  // Driven entirely in memory. A handshake that "mostly works" is the worst
  // case here: it establishes against a lenient peer and then fails against a
  // strict one, so each rule below is pinned by a test rather than by a live
  // attempt.
  {
    using ga::carrier::TcpMinConfig;
    using ga::carrier::TcpMinState;
    using ga::carrier::TcpState;
    using ga::carrier::TcpStep;

    Endpoints sep;
    sep.src_addr = 0x0A630002;  // 10.99.0.2
    sep.dst_addr = 0x0A630001;  // 10.99.0.1
    sep.src_port = 4042;
    sep.dst_port = 4042;

    TcpMinConfig cfg;
    cfg.ep = sep;
    cfg.mss = 1400;
    cfg.window_scale = 7;

    constexpr uint32_t kIss = 0x10000000u;
    constexpr uint32_t kPeerIss = 0x7F000000u;

    // Helper: synthesise an inbound segment the way parse_segment would.
    const auto inbound =
        [](uint8_t flags, uint32_t seq, uint32_t ack, uint16_t pmss,
           bool has_mss, uint8_t pws, bool has_ws,
           std::span<const uint8_t> pl = std::span<const uint8_t>()) {
          ga::carrier::ParsedSegment s;
          s.flags = flags;
          s.seq = seq;
          s.ack = ack;
          s.window = 65535;
          s.payload = pl;
          s.opt_mss = pmss;
          s.opt_has_mss = has_mss;
          s.opt_window_scale = pws;
          s.opt_has_window_scale = has_ws;
          return s;
        };
    constexpr uint8_t kSA = ga::carrier::kSyn | ga::carrier::kAck;
    constexpr uint8_t kPA = ga::carrier::kPsh | ga::carrier::kAck;
    // Default arguments cannot name a local, so the peer SYN-ACK is two
    // lambdas: one for the common case, one to drive the wrap test.
    const auto synack_at = [&](uint32_t seq) {
      return inbound(kSA, seq, kIss + 1, 1460, true, 7, true);
    };
    const auto synack = [&]() { return synack_at(kPeerIss); };

    // Active side: emit SYN.
    TcpMinState cli(true, cfg, kIss, 0);
    check("active begin() emits SYN", cli.begin() == TcpStep::kSendSyn);
    check("SYN seq is the ISN", cli.pending().seq == kIss);
    check("bare SYN carries no ack", cli.pending().ack == 0);
    check("SYN takes one sequence number", cli.snd_nxt() == kIss + 1);
    check("SYN carries 20 bytes of options",
          cli.pending().options_len == ga::carrier::kSynOptionsLen);

    // The options must survive a real serialise/parse round trip, not just
    // look right in the struct.
    {
      std::array<uint8_t, 128> ob{};
      const size_t on = cli.emit_pending(ob);
      check("SYN with options serialises",
            on == ga::carrier::kHeaderLen + ga::carrier::kSynOptionsLen);
      ga::carrier::ParsedSegment op;
      check("SYN with options parses",
            ga::carrier::parse_segment({ob.data(), on}, &op));
      check("SYN advertises MSS 1400", op.opt_has_mss && op.opt_mss == 1400);
      check("SYN advertises window scale 7",
            op.opt_has_window_scale && op.opt_window_scale == 7);
      check("SYN option segment passes checksum", op.tcp_checksum_ok);
      check("data offset reflects the options",
            op.payload.empty() && op.ip_total_len == on);
    }

    // A stale ACK before the SYN-ACK must not promote the connection: doing so
    // would let a single off-path packet complete our handshake.
    check("stale ACK in SynSent is ignored",
          cli.on_inbound(
              inbound(ga::carrier::kAck, 1, kIss + 1, 0, false, 0, false),
              1000) == TcpStep::kNone);
    check("still in SynSent after stale ACK",
          cli.state() == TcpState::kSynSent);

    // SYN-ACK completes the active handshake.
    check("SYN-ACK completes the handshake",
          cli.on_inbound(synack(), 2000) == TcpStep::kSendAck);
    check("active side is established", cli.established());
    check("rcv_nxt accounts for the peer SYN", cli.rcv_nxt() == kPeerIss + 1);
    check("final ACK acknowledges the peer SYN",
          cli.pending().ack == kPeerIss + 1);
    check("peer MSS honoured", cli.peer_mss() == 1460);
    check("peer window scale recorded", cli.peer_window_scale() == 7);

    // Data path: snd_nxt advances by payload length, ack tracks rcv_nxt.
    {
      std::array<uint8_t, 2048> db{};
      const std::array<uint8_t, 100> dpay{};
      const size_t dn = cli.emit_data(db, dpay);
      check("established emits a data segment", dn > 0);
      check("data segment is header + payload",
            dn == ga::carrier::kHeaderLen + dpay.size());
      check("data advances snd_nxt by payload",
            cli.snd_nxt() == kIss + 1 + 100);
      ga::carrier::ParsedSegment dp;
      check("data segment parses",
            ga::carrier::parse_segment({db.data(), dn}, &dp));
      check("data segment seq == snd_nxt before the call", dp.seq == kIss + 1);
      check("data segment carries PSH|ACK", dp.flags == kPA);
      check("data segment has no options", dp.payload.size() == dpay.size());

      // A payload larger than the peer's MSS cannot be one segment.
      std::array<uint8_t, 2048> big{};
      check("oversized payload refused",
            cli.emit_data(db, std::span<const uint8_t>(big.data(), 1461)) == 0);
    }

    // Timestamps: 对端 SYN 带了 TS, established 数据段必须回带 12 字节 TS,
    // 否则"数据段永远没有选项"仍是一条指纹.
    {
      TcpMinState tsc(true, cfg, kIss, 0);
      tsc.begin();
      ga::carrier::ParsedSegment sa =
          inbound(kSA, kPeerIss, kIss + 1, 1460, true, 7, true);
      sa.opt_has_ts = true;
      sa.opt_ts_val = 0x12345678;
      tsc.on_inbound(sa, 2'000'000'000ULL);  // 2s, TSval 才非 0
      std::array<uint8_t, 2048> db{};
      const std::array<uint8_t, 64> dpay{};
      const size_t dn = tsc.emit_data(db, dpay);
      check("data with timestamps carries 12-byte options",
            dn == ga::carrier::kHeaderLen + ga::carrier::kDataOptionsLen +
                      dpay.size());
      ga::carrier::ParsedSegment dp;
      check("data timestamps parse",
            ga::carrier::parse_segment({db.data(), dn}, &dp) && dp.opt_has_ts &&
                dp.opt_ts_val != 0);
    }

    // Inbound data advances rcv_nxt and produces an ack only once the byte
    // threshold is crossed.
    {
      const std::array<uint8_t, 100> pl{};
      cli.on_inbound(
          inbound(kPA, kPeerIss + 1, kIss + 1, 0, false, 0, false, pl), 3000);
      check("inbound data advances rcv_nxt", cli.rcv_nxt() == kPeerIss + 101);
      // 1400-byte threshold not crossed by 100 bytes yet -> delayed ack.
      const std::array<uint8_t, 1400> pl2{};
      const TcpStep st = cli.on_inbound(
          inbound(kPA, kPeerIss + 101, kIss + 1, 0, false, 0, false, pl2),
          3100);
      check("crossing the ack threshold emits ACK", st == TcpStep::kSendAck);
      check("ack covers all received bytes",
            cli.pending().ack == kPeerIss + 1 + 100 + 1400);
      check("rcv_nxt advanced by the second segment",
            cli.rcv_nxt() == kPeerIss + 1 + 100 + 1400);
    }

    // 延迟 ACK 的死线. 事件驱动主循环靠它决定"什么时候必须回来": 给早了
    // 只是多醒一次, 给晚了 ACK 就拖到下一个定时器 (最长 1s) 才发出去.
    {
      check("no ack timer once the threshold cleared unacked bytes",
            cli.next_timer_ns() == 0);
      const std::array<uint8_t, 10> pl{};
      cli.on_inbound(
          inbound(kPA, cli.rcv_nxt(), kIss + 1, 0, false, 0, false, pl), 4000);
      check("ack timer sits at last_rx + ack_delay",
            cli.next_timer_ns() == 4000 + cfg.ack_delay_ns);
      check("ack timer fires exactly at its deadline",
            cli.poll(4000 + cfg.ack_delay_ns) == TcpStep::kSendAck);
      check("ack timer disappears once it fired", cli.next_timer_ns() == 0);
    }

    // 已建立连接上的入向 RST 没有认证, 不能打掉会话 — 判活交给上层的
    // idle 超时. 握手期的 RST 仍然致命 (见下面 dead 的那组用例).
    check("established ignores an inbound RST",
          cli.on_inbound(inbound(ga::carrier::kRst, 0, 0, 0, false, 0, false),
                         3200) == TcpStep::kNone);
    check("still established after an inbound RST", cli.established());

    // 高水位 ACK: 重复段不推进, 但"洞后面的段"直接把 rcv_nxt_ 推到它的末尾.
    // 后者正是模拟重传要的形状 — 真栈在这里会冻结 ack, 而冻结的 ack 配上
    // 一路增长的 seq 是整条链路上最反常的形状.
    {
      const uint32_t before = cli.rcv_nxt();
      const std::array<uint8_t, 100> pl{};
      check("duplicate segment re-acks",
            cli.on_inbound(
                inbound(kPA, before - 100, kIss + 1, 0, false, 0, false, pl),
                3200) == TcpStep::kSendAck);
      check("duplicate does not advance rcv_nxt", cli.rcv_nxt() == before);
      check("duplicate counted", cli.rx_dups() == 1);
      check("gap emits no ack when below the byte threshold",
            cli.on_inbound(
                inbound(kPA, before + 100, kIss + 1, 0, false, 0, false, pl),
                3300) == TcpStep::kNone);
      check("gap jumps the high-water ack", cli.rcv_nxt() == before + 200);
      check("gap is not counted as duplicate", cli.rx_dups() == 1);
      // 部分重叠: 起点在已收区间内, 尾部带来新字节. 高水位只前进到新的末尾,
      // 同时它仍然是一次"重传形状", 记一次 dup.
      check("overlapping retransmission re-acks",
            cli.on_inbound(
                inbound(kPA, before + 150, kIss + 1, 0, false, 0, false, pl),
                3400) == TcpStep::kSendAck);
      check("overlapping retransmission advances to its end",
            cli.rcv_nxt() == before + 250);
      check("overlapping retransmission counted", cli.rx_dups() == 2);
    }

    // 模拟重传: credit 按速率累积, 到一帧就在对端确认点位置重贴标签 — 载荷
    // 是新的, snd_nxt_ 不前进. 速率取 0.5, 让节奏变成确定的两帧一次.
    {
      TcpMinConfig rcfg = cfg;
      TcpMinState r(true, rcfg, kIss, 0);
      r.begin();
      r.on_inbound(synack(), 1000);
      check("retx: handshake acknowledges the SYN", r.peer_ack() == kIss + 1);
      r.set_retx_rate(0.5);
      std::array<uint8_t, 2048> b{};
      const std::array<uint8_t, 100> pl{};
      ga::carrier::ParsedSegment p1;
      size_t rn = r.emit_data(b, pl);
      check("retx: first frame is normal",
            rn > 0 && ga::carrier::parse_segment({b.data(), rn}, &p1) &&
                p1.seq == kIss + 1 && r.retx_frames() == 0);
      rn = r.emit_data(b, pl);
      check("retx: second frame is normal, credit is still below one frame",
            rn > 0 && ga::carrier::parse_segment({b.data(), rn}, &p1) &&
                p1.seq == kIss + 101 && r.retx_frames() == 0);
      rn = r.emit_data(b, pl);
      check("retx: third frame reuses the peer ack as its seq",
            rn > 0 && ga::carrier::parse_segment({b.data(), rn}, &p1) &&
                p1.seq == kIss + 1 && r.retx_frames() == 1);
      check("retx: reusing a label does not advance snd_nxt",
            r.snd_nxt() == kIss + 201);
      check("retx: ack is absorbed up to snd_nxt",
            r.on_inbound(inbound(ga::carrier::kAck, kPeerIss + 1, kIss + 201, 0,
                                 false, 0, false),
                         2000) == TcpStep::kNone &&
                r.peer_ack() == kIss + 201);
      rn = r.emit_data(b, pl);
      check("retx: next frame is normal after a full ack",
            rn > 0 && ga::carrier::parse_segment({b.data(), rn}, &p1) &&
                p1.seq == kIss + 201 && r.retx_frames() == 1);
      // 伪造的 ack 越过已发水位: 采信会让标签落到从未发出的序位上.
      r.on_inbound(inbound(ga::carrier::kAck, kPeerIss + 1, kIss + 9999, 0,
                           false, 0, false),
                   2100);
      check("retx: ack beyond snd_nxt is ignored", r.peer_ack() == kIss + 201);
      // 在途量不足一帧时不许重贴, 否则接收侧高水位会反超 snd_nxt_.
      rn = r.emit_data(b, pl);  // snd_nxt = 301, credit 50
      rn = r.emit_data(b, pl);  // snd_nxt = 401, credit 100
      r.on_inbound(inbound(ga::carrier::kAck, kPeerIss + 1, kIss + 401, 0,
                           false, 0, false),
                   2200);
      const uint64_t frames_before = r.retx_frames();
      rn = r.emit_data(b, pl);
      check("retx: no old label without one frame in flight",
            rn > 0 && ga::carrier::parse_segment({b.data(), rn}, &p1) &&
                p1.seq == kIss + 401 && r.retx_frames() == frames_before);
      // 速率清零必须同时清掉攒下的 credit: 否则 --no-retx 之后还会冒出一帧.
      r.set_retx_rate(0.0);
      rn = r.emit_data(b, pl);
      check("retx: rate zero clears the accrued credit",
            rn > 0 && r.retx_frames() == frames_before);
    }

    // Delayed ack timer: fires once the deadline passes with bytes pending.
    {
      const std::array<uint8_t, 50> pl{};
      cli.on_inbound(
          inbound(kPA, cli.rcv_nxt(), kIss + 1, 0, false, 0, false, pl),
          4000000000ULL);
      check("delayed ack not due immediately",
            cli.poll(4000000000ULL) == TcpStep::kNone);
      check("delayed ack due after the delay",
            cli.poll(4000000000ULL + cfg.ack_delay_ns) == TcpStep::kSendAck);
      check("delayed ack drains the counter",
            cli.poll(4000000000ULL + 2 * cfg.ack_delay_ns) == TcpStep::kNone);
    }

    // Passive side.
    TcpMinState srv(false, cfg, kIss, 0);
    check("begin() on passive side emits nothing",
          srv.begin() == TcpStep::kNone);
    check("passive SYN-ACK answers the peer SYN",
          srv.on_inbound(
              inbound(ga::carrier::kSyn, kPeerIss, 0, 1460, true, 7, true),
              1000) == TcpStep::kSendSynAck);
    check("pending SYN-ACK marks the SYN consumed",
          srv.pending().ack == kPeerIss + 1);
    check("SYN-ACK starts at our ISN", srv.pending().seq == kIss);
    check("SYN-ACK carries options",
          srv.pending().options_len == ga::carrier::kSynOptionsLen);

    // A wrong ack in the final handshake packet must not promote it.
    check("SYN-ACK retransmit does not establish",
          srv.on_inbound(inbound(ga::carrier::kAck, kPeerIss + 1, kIss + 99, 0,
                                 false, 0, false),
                         2000) == TcpStep::kNone);
    check("still SynReceived after a bad ack",
          srv.state() == TcpState::kSynReceived);

    // Retransmitted SYN re-emits the SYN-ACK from the same ISN.
    check("retransmitted SYN re-emits SYN-ACK",
          srv.on_inbound(
              inbound(ga::carrier::kSyn, kPeerIss, 0, 1460, true, 7, true),
              2100) == TcpStep::kSendSynAck);
    check("re-emitted SYN-ACK keeps the ISN", srv.pending().seq == kIss);

    // Correct final ACK establishes, and emits nothing.
    check("final ACK establishes silently",
          srv.on_inbound(inbound(ga::carrier::kAck, kPeerIss + 1, kIss + 1, 0,
                                 false, 0, false),
                         2200) == TcpStep::kNone);
    check("passive side is established", srv.established());

    // RST tears the state down rather than inviting a retry here. 只有带
    // 可接受 ACK (ack == iss+1) 的 RST 才被认作真对端的复位.
    TcpMinState dead(true, cfg, kIss, 0);
    dead.begin();
    check("blind bare RST in SynSent is ignored",
          dead.on_inbound(inbound(ga::carrier::kRst, 0, 0, 0, false, 0, false),
                          480) == TcpStep::kNone &&
              dead.state() == TcpState::kSynSent);
    check("RST moves to kReset",
          dead.on_inbound(inbound(static_cast<uint8_t>(ga::carrier::kRst |
                                                       ga::carrier::kAck),
                                  0, kIss + 1, 0, false, 0, false),
                          500) == TcpStep::kNone &&
              dead.state() == TcpState::kReset);
    check("RST state rejects further input",
          dead.on_inbound(synack(), 600) == TcpStep::kNone);
    check("RST state emits no data", [&] {
      std::array<uint8_t, 256> b{};
      const std::array<uint8_t, 10> pl{};
      return dead.emit_data(b, pl) == 0;
    }());

    // Sequence wrap: an established connection must keep counting through
    // 2^32 without stalling. At 2.5 Mbps this happens every ~3.6 hours.
    {
      TcpMinConfig wrap_cfg = cfg;
      TcpMinState w(true, wrap_cfg, 0xFFFFFF00u, 0);
      w.begin();
      // 这一端的 ISN 是 0xFFFFFF00, 所以 SYN-ACK 的 ack 必须是 0xFFFFFF01,
      // 不能套用外层 cli 的 kIss+1.
      w.on_inbound(inbound(kSA, 0x00001000, 0xFFFFFF01u, 1460, true, 7, true),
                   1000);
      check("wrap handshake established", w.established());
      std::array<uint8_t, 2048> b{};
      const std::array<uint8_t, 300> pl{};
      bool all_ok = true;
      uint32_t expect = 0xFFFFFF01u;
      for (int i = 0; i < 4; ++i) {
        const size_t wn = w.emit_data(b, pl);
        all_ok = all_ok && wn > 0;
        ga::carrier::ParsedSegment wp;
        all_ok = all_ok && ga::carrier::parse_segment({b.data(), wn}, &wp);
        all_ok = all_ok && wp.seq == expect;
        expect += static_cast<uint32_t>(pl.size());
      }
      check("seq advances across the 32-bit wrap", all_ok);
      check("snd_nxt wrapped correctly", w.snd_nxt() == expect);
    }
  }

  // 严格全量外层包丢失率: 接收侧看不见"一片都没到"的块, 必须由发送侧补回 n 片.
  {
    const auto none = strict_packet_loss(10, 10, 40, 0, 4);
    check("ploss: no loss = 0%", none.known && none.value == 0.0);
    const auto shards = strict_packet_loss(10, 10, 40, 5, 4);
    check("ploss: shard loss only 5/40 = 12.5%",
          shards.known && std::fabs(shards.value - 0.125) < 1e-9);
    const auto whole = strict_packet_loss(10, 9, 36, 2, 4);
    check("ploss: whole-block loss adds 4 shards = 15%",
          whole.known && std::fabs(whole.value - 0.15) < 1e-9);
    const auto clamped = strict_packet_loss(5, 7, 20, 1, 4);
    check("ploss: delivered > sealed clamps = 5%",
          clamped.known && std::fabs(clamped.value - 0.05) < 1e-9);
    const auto empty = strict_packet_loss(0, 0, 0, 0, 4);
    check("ploss: no samples = unknown", !empty.known);
  }

  // 心跳丢包: 最近一发可能还在路上, 不能算丢; 全丢要能算到 100%.
  {
    const auto inflight = probe_loss(1, 0);
    check("hbloss: only 1 probe in flight = unknown", !inflight.known);
    const auto all_ok = probe_loss(10, 10);
    check("hbloss: all back (incl. in-flight) = 0%",
          all_ok.known && all_ok.value == 0.0);
    const auto one_lost = probe_loss(10, 8);
    check("hbloss: 9 sent 8 back = 11.11%",
          one_lost.known && std::fabs(one_lost.value - 1.0 / 9.0) < 1e-9);
    const auto all_lost = probe_loss(10, 0);
    check("hbloss: 9 sent all lost = 100%",
          all_lost.known && std::fabs(all_lost.value - 1.0) < 1e-9);
    const auto late = probe_loss(10, 99);
    check("hbloss: more PONG than PING clamps = 0%",
          late.known && late.value == 0.0);
  }

  // 面板格式: 没有样本写 -, 有样本保留两位.
  {
    char buf[48];
    ga::fmt::pct(false, 0.0, buf, sizeof(buf));
    check("pct: no samples = -", std::strcmp(buf, "-") == 0);
    ga::fmt::pct(true, 12.5, buf, sizeof(buf));
    check("pct: 12.50%", std::strcmp(buf, "12.50%") == 0);
    ga::fmt::rtt_ms(-1.0, -1.0, buf, sizeof(buf));
    check("rtt: no samples = -", std::strcmp(buf, "-") == 0);
    ga::fmt::rtt_ms(96.8, -1.0, buf, sizeof(buf));
    check("rtt: avg missing writes -", std::strcmp(buf, "-") == 0);
    ga::fmt::rtt_ms(96.8, 107.6, buf, sizeof(buf));
    check("rtt: log uses window avg only", std::strcmp(buf, "107.6ms") == 0);
    ga::fmt::rtt_ms(-1.0, 107.6, buf, sizeof(buf));
    check("rtt: stale instant writes -", std::strcmp(buf, "-") == 0);
    check("rtt: fresh within 4.9s", rtt_is_fresh(4'900'000'000, 0));
    check("rtt: fresh at 5s edge", rtt_is_fresh(5'000'000'000, 0));
    check("rtt: stale at 5.1s", !rtt_is_fresh(5'100'000'000, 0));
    check("rtt: never got PONG", !rtt_is_fresh(1'000'000'000, -1));
  }

  failures += selftest_crypto();
  failures += ga::fec::selftest();

  std::printf("selftest: %d failure(s)\n", failures);
  return failures == 0 ? 0 : 1;
}

}  // namespace ga::tools
