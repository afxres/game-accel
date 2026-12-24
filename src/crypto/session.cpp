#include "crypto/session.h"

#include <array>
#include <cstring>

#include "fec/shard.h"

namespace ga::crypto {
Session::Session(Role local_role, const KeySchedule& keys)
    : role_(local_role), keys_(keys) {
  // 外层头的方向外键: 每个会话, 每个方向各派生一次, 热路径只跑 ChaCha20.
  std::array<std::uint8_t, kKeyLen> zero_salt{};
  std::array<std::uint8_t, 16> info{};
  constexpr char kOuterInfo[] = "ga/5 outer-hdr";
  std::memcpy(info.data(), kOuterInfo, sizeof(kOuterInfo) - 1);
  outer_ready_ = hkdf(zero_salt, tx_key(), info, outer_tx_) &&
                 hkdf(zero_salt, rx_key(), info, outer_rx_);
  ga::crypto::wipe(zero_salt.data(), zero_salt.size());
  wipe(info.data(), info.size());
}

Session::~Session() {
  wipe_key_schedule(&keys_);
  ga::crypto::wipe(outer_tx_.data(), outer_tx_.size());
  ga::crypto::wipe(outer_rx_.data(), outer_rx_.size());
  ga::crypto::wipe(rand_pool_.data(), rand_pool_.size());
}

bool Session::seal(std::span<const std::uint8_t> plain,
                   std::vector<std::uint8_t>* out) {
  return seal_with_type(plain, kRecordData, out);
}

bool Session::seal_as(std::uint8_t type, std::span<const std::uint8_t> plain,
                      std::vector<std::uint8_t>* out) {
  // 类型必须落在记录层的取值范围内. 放行任意字节等于让调用方去碰握手帧的
  // 编号空间 (首字节 >= 0x10 会被当成握手帧解析), 那是一条无谓的歧义.
  if (type == 0 || type >= 16) {
    return false;
  }
  return seal_with_type(plain, type, out);
}

bool Session::seal_pad(std::size_t plain_len, std::vector<std::uint8_t>* out) {
  if (plain_len > kMaxPlainLen) {
    return false;
  }
  // 填充帧走独立的类型, 而不是在 seal 里加一个 bool: 头是 AAD 的一部分,
  // 类型必须**在加密时**就确定, 事后改一个字节会让帧自我失配. 把它做成独立
  // 路径, 就没有"忘了区分"的可能.
  std::array<std::uint8_t, kMaxPlainLen> zeros{};
  return seal_with_type(std::span<const std::uint8_t>(zeros.data(), plain_len),
                        kRecordPad, out);
}

bool Session::mask12(const Key& key,
                     std::span<const std::uint8_t, kOuterSeedLen> seed,
                     std::array<std::uint8_t, kOuterMaskedLen>* out) const {
  // iv = 0^4(32 位计数器)| seed[8] | 0^4. chacha20_keystream 内部再补 4 字节
  // 计数器, 所以这里传 12 字节 nonce = seed | 0^4.
  std::array<std::uint8_t, kNonceLen> nonce{};
  std::memcpy(nonce.data(), seed.data(), kOuterSeedLen);
  return chacha20_keystream(
      key, std::span<const std::uint8_t, kNonceLen>(nonce.data(), kNonceLen),
      *out);
}

bool Session::take_random(std::uint8_t* dst, std::size_t len) {
  if (len == 0) {
    return true;
  }
  if (dst == nullptr) {
    return false;
  }
  if (len > rand_pool_.size()) {
    return random_bytes(dst, len);
  }
  if (rand_pool_pos_ + len > rand_pool_.size()) {
    if (!random_bytes(rand_pool_.data(), rand_pool_.size())) {
      rand_pool_pos_ = rand_pool_.size();
      return false;
    }
    rand_pool_pos_ = 0;
  }
  std::memcpy(dst, rand_pool_.data() + rand_pool_pos_, len);
  rand_pool_pos_ += len;
  return true;
}

bool Session::seal_with_type(std::span<const std::uint8_t> plain,
                             std::uint8_t type,
                             std::vector<std::uint8_t>* out) {
  if (out == nullptr || plain.size() > kMaxPlainLen || !outer_ready_) {
    return false;
  }
  const std::size_t len = plain.size() + kTagLen;
  if (len > 0xffff) {
    return false;
  }
  // 记录层 nonce 的最高字节必须恒为 0: 那是 fec::block_nonce 的块域标记占的
  // 位置. 上限钉在这里, 而不是靠"计数器涨不到那么高"— 同一个 Session 上
  // 块和记录帧并行时, nonce 撞一次的后果是两份明文一起泄露.
  if (tx_counter_ >= (std::uint64_t{1} << 56)) {
    return false;
  }

  const bool control =
      type == kRecordFeedback || type == kRecordPing || type == kRecordPong;
  const std::size_t core = kOuterHdrLen + len;
  std::size_t pad = 0;
  if (control) {
    std::uint8_t r = 0;
    if (!take_random(&r, 1)) {
      return false;
    }
    constexpr std::size_t kSpan = kControlWireMax - kControlWireMin + 1;
    const std::size_t target = kControlWireMin + (r % kSpan);
    if (target > core) {
      pad = target - core;
    }
  }
  out->resize(core + pad);
  if (!take_random(out->data(), kOuterSeedLen)) {
    out->clear();
    return false;
  }

  // 内层 12 字节明文: kind | type | len(2) | counter(8).
  std::array<std::uint8_t, kOuterMaskedLen> inner{};
  inner[0] = kOuterKindRecord;
  inner[1] = type;
  inner[2] = static_cast<std::uint8_t>((len >> 8) & 0xffu);
  inner[3] = static_cast<std::uint8_t>(len & 0xffu);
  for (int i = 0; i < 8; ++i) {
    inner[4 + static_cast<std::size_t>(i)] =
        static_cast<std::uint8_t>((tx_counter_ >> (56 - 8 * i)) & 0xffu);
  }
  std::array<std::uint8_t, kOuterMaskedLen> mask{};
  if (!mask12(outer_tx_,
              std::span<const std::uint8_t, kOuterSeedLen>(out->data(),
                                                           kOuterSeedLen),
              &mask)) {
    out->clear();
    return false;
  }
  for (std::size_t i = 0; i < kOuterMaskedLen; ++i) {
    (*out)[kOuterSeedLen + i] = static_cast<std::uint8_t>(inner[i] ^ mask[i]);
  }

  std::array<std::uint8_t, kNonceLen> nonce{};
  make_nonce(tx_counter_, &nonce);
  // 外层头整段进 AAD: seed 与 masked 任一被改, 解密即失败.
  if (!aead_seal_into(tx_key(), nonce,
                      std::span<const std::uint8_t>(out->data(), kOuterHdrLen),
                      plain, out->data() + kOuterHdrLen)) {
    out->clear();
    return false;
  }
  if (pad > 0 && !take_random(out->data() + core, pad)) {
    out->clear();
    return false;
  }
  ++tx_counter_;
  stats_.tx_records += 1;
  stats_.tx_payload += plain.size();
  stats_.tx_wire += out->size();
  stats_.tx_outer_pad += pad;
  return true;
}

bool Session::unwrap(std::span<const std::uint8_t> dg, OuterHeader* out,
                     std::span<const std::uint8_t>* body) {
  return unwrap_impl(dg, out, body, true);
}

bool Session::unwrap_silent(std::span<const std::uint8_t> dg, OuterHeader* out,
                            std::span<const std::uint8_t>* body) {
  return unwrap_impl(dg, out, body, false);
}

bool Session::unwrap_impl(std::span<const std::uint8_t> dg, OuterHeader* out,
                          std::span<const std::uint8_t>* body,
                          bool count_fail) {
  const auto bad = [this, count_fail]() {
    if (count_fail) {
      stats_.rx_outer_bad += 1;
    }
  };
  if (out == nullptr || body == nullptr || dg.size() < kOuterHdrLen ||
      !outer_ready_) {
    bad();
    return false;
  }
  std::array<std::uint8_t, kOuterMaskedLen> mask{};
  if (!mask12(outer_rx_,
              std::span<const std::uint8_t, kOuterSeedLen>(dg.data(),
                                                           kOuterSeedLen),
              &mask)) {
    bad();
    return false;
  }
  std::array<std::uint8_t, kOuterMaskedLen> inner{};
  for (std::size_t i = 0; i < kOuterMaskedLen; ++i) {
    inner[i] = static_cast<std::uint8_t>(dg[kOuterSeedLen + i] ^ mask[i]);
  }

  *out = OuterHeader{};
  out->kind = inner[0];
  if (out->kind == kOuterKindRecord) {
    out->type = inner[1];
    out->len =
        static_cast<std::uint16_t>((static_cast<std::uint16_t>(inner[2]) << 8) |
                                   static_cast<std::uint16_t>(inner[3]));
    std::uint64_t counter = 0;
    for (int i = 0; i < 8; ++i) {
      counter = (counter << 8) | inner[4 + static_cast<std::size_t>(i)];
    }
    out->counter = counter;

    if (out->type != kRecordData && out->type != kRecordPad &&
        out->type != kRecordFeedback && out->type != kRecordPing &&
        out->type != kRecordPong && out->type != kRecordStream) {
      bad();
      return false;
    }
    if (out->len < kTagLen) {
      bad();
      return false;
    }
    const std::size_t core = kOuterHdrLen + static_cast<std::size_t>(out->len);
    const bool control = out->type == kRecordFeedback ||
                         out->type == kRecordPing || out->type == kRecordPong;
    if (control) {
      // 控制帧允许 tag 之后带 pad, 但整帧必须落在伪装区间里.
      if (dg.size() < kControlWireMin || dg.size() > kControlWireMax ||
          dg.size() < core) {
        bad();
        return false;
      }
    } else if (dg.size() != core) {
      // 数据 / 填充帧不允许 pad: 总长必须精确等于 20 + len.
      bad();
      return false;
    }
    *body = dg.subspan(kOuterHdrLen, out->len);
    return true;
  }

  if (out->kind == kOuterKindShard) {
    if (dg.size() <= kOuterHdrLen) {
      bad();
      return false;
    }
    std::memcpy(out->shard.data(), inner.data() + 1, kOuterShardHdrLen);
    *body = dg.subspan(kOuterHdrLen);
    return true;
  }

  bad();
  return false;
}

bool Session::open_record(const OuterHeader& h,
                          std::span<const std::uint8_t> dg,
                          std::span<const std::uint8_t> body,
                          std::vector<std::uint8_t>* plain,
                          std::uint8_t* out_type) {
  if (plain == nullptr || h.kind != kOuterKindRecord ||
      dg.size() < kOuterHdrLen || h.len < kTagLen || body.size() != h.len) {
    stats_.rx_outer_bad += 1;
    return false;
  }
  plain->clear();
  // 先非破坏性查重放, 再解密, 最后才推进窗口. 顺序反了就是给了对方一个
  // "用伪造的高计数器把真包全挤成过旧"的拒绝服务手段.
  if (!window_.allows(h.counter)) {
    stats_.rx_replay += 1;
    return false;
  }

  plain->resize(body.size() - kTagLen);
  std::array<std::uint8_t, kNonceLen> nonce{};
  make_nonce(h.counter, &nonce);
  // 空载荷记录 (只有 tag) 是合法的: seal({}) 就会产生一条. 此时 plain->data()
  // 可能是 nullptr, 而 EVP 不接受空输出指针, 所以给一个 1 字节的哑缓冲.
  std::array<std::uint8_t, 1> dummy{};
  std::uint8_t* dst = plain->empty() ? dummy.data() : plain->data();
  if (!aead_open_into(rx_key(), nonce, dg.subspan(0, kOuterHdrLen), body,
                      dst)) {
    plain->clear();
    stats_.rx_auth_fail += 1;
    return false;
  }
  window_.commit(h.counter);
  stats_.rx_records += 1;
  stats_.rx_payload += plain->size();
  stats_.rx_wire += dg.size();
  if (out_type != nullptr) {
    *out_type = h.type;
  }
  return true;
}

bool Session::open(std::span<const std::uint8_t> record,
                   std::vector<std::uint8_t>* plain, std::uint8_t* out_type) {
  if (plain == nullptr) {
    return false;
  }
  OuterHeader h;
  std::span<const std::uint8_t> body;
  if (!unwrap(record, &h, &body)) {
    plain->clear();
    return false;
  }
  return open_record(h, record, body, plain, out_type);
}

bool Session::seal_shard_header(std::span<const std::uint8_t> inner,
                                std::span<std::uint8_t, kOuterHdrLen> out) {
  if (!outer_ready_ || inner.size() != kOuterShardHdrLen) {
    return false;
  }
  if (!take_random(out.data(), kOuterSeedLen)) {
    return false;
  }
  std::array<std::uint8_t, kOuterMaskedLen> plain{};
  plain[0] = kOuterKindShard;
  std::memcpy(plain.data() + 1, inner.data(), kOuterShardHdrLen);
  std::array<std::uint8_t, kOuterMaskedLen> mask{};
  if (!mask12(outer_tx_,
              std::span<const std::uint8_t, kOuterSeedLen>(out.data(),
                                                           kOuterSeedLen),
              &mask)) {
    return false;
  }
  for (std::size_t i = 0; i < kOuterMaskedLen; ++i) {
    out[kOuterSeedLen + i] = static_cast<std::uint8_t>(plain[i] ^ mask[i]);
  }
  return true;
}

bool Session::seal_block(std::uint32_t block_id,
                         std::span<const std::uint8_t> aad,
                         std::span<const std::uint8_t> padded_plain,
                         std::uint8_t* dst) {
  if (dst == nullptr || padded_plain.empty()) {
    return false;
  }
  // 三条拒绝条件, 一个都不能省. 它们各自的失败模式都是静默的数据损坏.
  if (block_id == 0xffffffffu) {
    return false;  // 再往前一步就是回绕, 回绕就是 nonce 复用
  }
  if (tx_block_any_ && block_id <= tx_block_last_) {
    return false;  // 编号必须严格递增: 相等即 nonce 复用, 倒退即两者都有
  }
  std::array<std::uint8_t, kNonceLen> nonce{};
  ga::fec::block_nonce(block_id, static_cast<std::uint8_t>(role_), &nonce);
  if (!aead_seal_into(tx_key(), nonce, aad, padded_plain, dst)) {
    return false;
  }
  tx_block_any_ = true;
  tx_block_last_ = block_id;
  stats_.tx_records += 1;
  stats_.tx_payload += padded_plain.size();
  stats_.tx_wire += padded_plain.size() + kTagLen;
  return true;
}

bool Session::open_block(std::uint32_t block_id,
                         std::span<const std::uint8_t> aad,
                         std::span<const std::uint8_t> sealed,
                         std::uint8_t* dst) {
  if (dst == nullptr || sealed.size() <= kTagLen) {
    stats_.rx_malformed += 1;
    return false;
  }
  if (!block_window_.allows(block_id)) {
    stats_.rx_replay += 1;
    return false;
  }
  std::array<std::uint8_t, kNonceLen> nonce{};
  ga::fec::block_nonce(
      block_id,
      static_cast<std::uint8_t>(role_ == Role::kInitiator ? Role::kResponder
                                                          : Role::kInitiator),
      &nonce);
  if (!aead_open_into(rx_key(), nonce, aad, sealed, dst)) {
    stats_.rx_auth_fail += 1;
    return false;
  }
  block_window_.commit(block_id);
  stats_.rx_records += 1;
  stats_.rx_payload += sealed.size() - kTagLen;
  stats_.rx_wire += sealed.size();
  return true;
}

bool Session::allows_block(std::uint32_t block_id) const {
  return block_window_.allows(block_id);
}

}  // namespace ga::crypto
