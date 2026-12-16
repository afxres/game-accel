#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "crypto/handshake.h"
#include "crypto/keys.h"
#include "doctest.h"

// 密码学原语与握手编解码的畸形输入.
//
// 这些路径正常流量永远走不到, 但每一个都是"调用方传错/对端乱填时不能
// 悄悄成功"的边界. 断言重点不是返回值之外的副作用 — 失败必须归零,
// 不能留下半个输出缓冲或可用的密钥.

namespace {

using ga::crypto::aead_open;
using ga::crypto::aead_open_into;
using ga::crypto::aead_seal;
using ga::crypto::aead_seal_into;
using ga::crypto::chacha20_keystream;
using ga::crypto::decode_resp;
using ga::crypto::decode_init;
using ga::crypto::decode_finish;
using ga::crypto::derive_keys;
using ga::crypto::encode_finish;
using ga::crypto::encode_init;
using ga::crypto::encode_resp;
using ga::crypto::EphemeralDh;
using ga::crypto::equal_ct;
using ga::crypto::Hash;
using ga::crypto::hkdf;
using ga::crypto::InitMsg;
using ga::crypto::Key;
using ga::crypto::KeySchedule;
using ga::crypto::kFinishLen;
using ga::crypto::kHsMaxLen;
using ga::crypto::kInitLen;
using ga::crypto::kMsgInit;
using ga::crypto::kNonceLen;
using ga::crypto::kRespLen;
using ga::crypto::kSaltLen;
using ga::crypto::kTagLen;
using ga::crypto::parse_psk;
using ga::crypto::Psk;
using ga::crypto::PubKey;
using ga::crypto::random_bytes;
using ga::crypto::RespMsg;
using ga::crypto::sha256;
using ga::crypto::wipe;

}  // namespace

TEST_SUITE("crypto malformed inputs") {
  TEST_CASE("random_bytes / equal_ct / wipe 的零长度与不等长边界") {
    std::uint8_t byte = 0;
    CHECK(random_bytes(&byte, 0));

    const std::uint8_t a[2] = {1, 2};
    const std::uint8_t b[1] = {1};
    CHECK_FALSE(equal_ct(std::span<const std::uint8_t>(a, 2),
                         std::span<const std::uint8_t>(b, 1)));
    CHECK(equal_ct(std::span<const std::uint8_t>{},
                   std::span<const std::uint8_t>{}));
    wipe(nullptr, 0);
    wipe(nullptr, 8);
    std::uint8_t z[3] = {1, 2, 3};
    wipe(z, 0);
    CHECK(z[0] == 1);
    wipe(z, sizeof(z));
    CHECK(z[0] == 0);
  }

  TEST_CASE("parse_psk 拒绝空输出指针与畸形编码, 接受大写") {
    CHECK_FALSE(parse_psk(std::string(64, 'a'), nullptr));
    Psk p{};
    CHECK(parse_psk(std::string(64, 'A'), &p));
    CHECK(p[0] == 0xaa);
    // 奇数个十六进制字符 / 非法字符 / 空串.
    CHECK_FALSE(parse_psk(std::string(63, 'a'), &p));
    CHECK_FALSE(parse_psk("", &p));
    CHECK_FALSE(parse_psk("0x", &p));
  }

  TEST_CASE("hkdf / sha256 拒绝空输出与空输入") {
    Key out{};
    const std::uint8_t one = 1;
    const std::span<const std::uint8_t> one_span(&one, 1);
    const std::span<std::uint8_t> out_span(out.data(), out.size());
    CHECK_FALSE(hkdf({}, one_span, {}, out_span));
    CHECK_FALSE(hkdf(one_span, {}, {}, out_span));
    CHECK_FALSE(hkdf(one_span, one_span, {}, {}));
    CHECK(hkdf(one_span, one_span, {}, out_span));

    Hash h{};
    CHECK_FALSE(
        sha256(std::span<const std::uint8_t>{},
               std::span<const std::uint8_t>{}, nullptr));
    CHECK(sha256(std::span<const std::uint8_t>{},
                 std::span<const std::uint8_t>{}, &h));
  }

  TEST_CASE("AEAD 与 ChaCha20 对空指针/错长度/坏 tag 全部拒绝且不留输出") {
    const Key key{};
    const std::array<std::uint8_t, kNonceLen> nonce{};
    const std::array<std::uint8_t, 11> short_nonce{};
    const std::uint8_t plain[4] = {9, 8, 7, 6};
    const auto plain_span = std::span<const std::uint8_t>(plain, sizeof(plain));
    const auto short_nonce_span =
        std::span<const std::uint8_t>(short_nonce.data(), short_nonce.size());

    CHECK_FALSE(aead_seal_into(key, short_nonce_span, {}, plain_span, nullptr));
    std::array<std::uint8_t, sizeof(plain) + kTagLen> dst{};
    CHECK_FALSE(
        aead_seal_into(key, short_nonce_span, {}, plain_span, dst.data()));
    std::vector<std::uint8_t> out;
    CHECK_FALSE(aead_seal(key, nonce, {}, plain_span, nullptr));
    CHECK_FALSE(aead_seal(key, short_nonce_span, {}, plain_span, &out));
    CHECK(out.empty());

    std::vector<std::uint8_t> sealed(sizeof(plain) + kTagLen, 0);
    CHECK_FALSE(aead_open(key, nonce, {}, sealed, nullptr));
    std::vector<std::uint8_t> too_short(kTagLen - 1, 0);
    CHECK_FALSE(aead_open(key, nonce, {}, too_short, &out));
    CHECK_FALSE(aead_open_into(key, nonce, {}, too_short, dst.data()));
    const std::uint8_t bad_sealed[kTagLen] = {};
    CHECK_FALSE(aead_open_into(key, short_nonce_span, {},
                               std::span<const std::uint8_t>(bad_sealed, kTagLen),
                               dst.data()));
    CHECK_FALSE(aead_open_into(key, nonce, {},
                               std::span<const std::uint8_t>(bad_sealed, kTagLen),
                               dst.data()));
    CHECK_FALSE(aead_open(key, nonce, {},
                          std::span<const std::uint8_t>(bad_sealed, kTagLen),
                          &out));
    CHECK(out.empty());

    CHECK(chacha20_keystream(key, nonce, std::span<std::uint8_t>{}));
    std::array<std::uint8_t, 5> stream{};
    CHECK(chacha20_keystream(key, nonce, stream));
  }

  TEST_CASE("EphemeralDh 未生成/空输出/错长度公钥时拒绝") {
    EphemeralDh dh;
    Key shared{};
    const PubKey zero{};
    CHECK_FALSE(dh.agree(zero, &shared));
    REQUIRE(dh.generate());
    CHECK_FALSE(dh.agree(zero, nullptr));
    CHECK_FALSE(dh.agree(
        std::span<const std::uint8_t>(zero.data(), zero.size() - 1), &shared));
    dh.reset();
    dh.reset();
    CHECK_FALSE(dh.agree(zero, &shared));
  }

  TEST_CASE("握手编解码拒绝空指针/截断/篡改头") {
    InitMsg init;
    std::vector<std::uint8_t> bytes;
    CHECK_FALSE(encode_init(init, nullptr));
    REQUIRE(encode_init(init, &bytes));
    InitMsg init_back;
    CHECK_FALSE(decode_init(bytes, nullptr));
    CHECK_FALSE(decode_init(
        std::span<const std::uint8_t>(bytes.data(), kInitLen - 1), &init_back));
    auto bad_init = bytes;
    bad_init[kSaltLen] ^= 0x01;  // 篡改 type 字节
    CHECK_FALSE(decode_init(bad_init, &init_back));

    RespMsg resp;
    CHECK_FALSE(encode_resp(resp, nullptr));
    REQUIRE(encode_resp(resp, &bytes));
    RespMsg resp_back;
    CHECK_FALSE(decode_resp(bytes, nullptr));
    CHECK_FALSE(decode_resp(
        std::span<const std::uint8_t>(bytes.data(), kRespLen - 1), &resp_back));
    auto bad_resp = bytes;
    bad_resp[kSaltLen] ^= 0x01;
    CHECK_FALSE(decode_resp(bad_resp, &resp_back));

    const std::array<std::uint8_t, kTagLen> tag{};
    const Key mask{};
    const std::array<std::uint8_t, 16> transcript{};
    CHECK_FALSE(encode_finish(
        std::span<const std::uint8_t>(tag.data(), kTagLen - 1), mask,
        transcript, &bytes));
    CHECK_FALSE(encode_finish(tag, mask, transcript, nullptr));
    REQUIRE(encode_finish(tag, mask, transcript, &bytes));
    std::array<std::uint8_t, kTagLen> got_tag{};
    CHECK_FALSE(decode_finish(
        std::span<const std::uint8_t>(bytes.data(), kFinishLen - 1), mask,
        transcript, got_tag));
    std::vector<std::uint8_t> too_long(kHsMaxLen + 1, 0);
    CHECK_FALSE(decode_finish(too_long, mask, transcript, got_tag));
    CHECK(decode_finish(bytes, mask, transcript, got_tag));
    auto bad_finish = bytes;
    bad_finish[0] ^= 0x01;
    CHECK_FALSE(decode_finish(bad_finish, mask, transcript, got_tag));

    KeySchedule ks;
    const std::array<std::uint8_t, 32> dh{};
    const std::array<std::uint8_t, 32> th{};
    CHECK_FALSE(derive_keys(Psk{}, dh, th, nullptr));
    CHECK_FALSE(derive_keys(
        Psk{}, std::span<const std::uint8_t>(dh.data(), 4),
        std::span<const std::uint8_t>(th.data(), th.size()), &ks));
    CHECK_FALSE(derive_keys(
        Psk{}, std::span<const std::uint8_t>(dh.data(), dh.size()),
        std::span<const std::uint8_t>(th.data(), 4), &ks));
    CHECK(derive_keys(Psk{}, dh, th, &ks));

    const std::array<std::uint8_t, 3> short_hdr{};
    CHECK_FALSE(ga::crypto::check_header(short_hdr, kMsgInit));
  }
}
