#include "crypto/handshake.h"

#include <cstring>
#include <utility>

namespace ga::crypto {
namespace {

void put_u32(std::uint8_t* p, std::uint32_t v) {
  p[0] = static_cast<std::uint8_t>((v >> 24) & 0xff);
  p[1] = static_cast<std::uint8_t>((v >> 16) & 0xff);
  p[2] = static_cast<std::uint8_t>((v >> 8) & 0xff);
  p[3] = static_cast<std::uint8_t>(v & 0xff);
}

std::uint32_t get_u32(const std::uint8_t* p) {
  return (static_cast<std::uint32_t>(p[0]) << 24) |
         (static_cast<std::uint32_t>(p[1]) << 16) |
         (static_cast<std::uint32_t>(p[2]) << 8) |
         static_cast<std::uint32_t>(p[3]);
}

void put_u64(std::uint8_t* p, std::uint64_t v) {
  for (int i = 0; i < 8; ++i) {
    p[i] = static_cast<std::uint8_t>((v >> (56 - 8 * i)) & 0xffu);
  }
}

std::uint64_t get_u64(const std::uint8_t* p) {
  std::uint64_t v = 0;
  for (int i = 0; i < 8; ++i) {
    v = (v << 8) | static_cast<std::uint64_t>(p[i]);
  }
  return v;
}

// 头四字节: type | version | flags (保留, 必须 0) | reserved (必须 0)
void put_header(std::uint8_t* p, std::uint8_t type) {
  p[0] = type;
  p[1] = kHandshakeVersion;
  p[2] = 0;
  p[3] = 0;
}

void label_info(const char* tag, std::array<std::uint8_t, 16>* out) {
  // 定长 info: 13 字节标签 + 3 字节 0, 避免长度差异成为可观测特征.
  std::memset(out->data(), 0, out->size());
  std::memcpy(out->data(), tag, std::strlen(tag));
}

// PSK/会话密钥派生出来的掩码. 它只负责把固定字段藏起来, 不承担认证:
// 篡改仍然由 mac1 / tag_r / tag_i 拒绝.
bool mask_derive(std::span<const std::uint8_t> salt,
                 std::span<const std::uint8_t> ikm, const char* tag,
                 std::span<std::uint8_t> out) {
  std::array<std::uint8_t, 16> info{};
  label_info(tag, &info);
  const bool ok = hkdf(salt, ikm, info, out);
  wipe(info.data(), info.size());
  return ok;
}

void apply_mask(std::uint8_t* dst, std::size_t len,
                std::span<const std::uint8_t> mask) {
  for (std::size_t i = 0; i < len; ++i) {
    dst[i] ^= mask[i];
  }
}

// 把帧补到 [kHsMinLen, kHsMaxLen] 内的随机总长. core 是必须保留的前缀长度,
// reserve_tail 是调用方随后要追加的 mac/tag 字节数. pad 内容同样随机: 长度
// 均匀还不够, pad 全是 0 会让"这段是填充"重新变成一个可识别特征.
bool pad_frame(std::vector<std::uint8_t>* frame, std::size_t core,
               std::size_t reserve_tail) {
  std::uint8_t r = 0;
  if (frame == nullptr || !random_bytes(&r, 1)) {
    return false;
  }
  constexpr std::size_t kSpan = kHsMaxLen - kHsMinLen + 1;
  const std::size_t total = kHsMinLen + (static_cast<std::size_t>(r) % kSpan);
  if (total < core + reserve_tail) {
    return false;
  }
  frame->resize(total - reserve_tail);
  if (frame->size() > core &&
      !random_bytes(frame->data() + core, frame->size() - core)) {
    return false;
  }
  return true;
}

}  // namespace

void wipe_key_schedule(KeySchedule* keys) {
  if (keys == nullptr) {
    return;
  }
  wipe(keys->c2s.data(), keys->c2s.size());
  wipe(keys->s2c.data(), keys->s2c.size());
  wipe(keys->kc_init.data(), keys->kc_init.size());
  wipe(keys->kc_resp.data(), keys->kc_resp.size());
}

bool check_header(std::span<const std::uint8_t> in, std::uint8_t type) {
  if (in.size() < kMsgHeaderLen) {
    return false;
  }
  // 顺序刻意如此: 先比常量, 再比长度, 这样最常见的两种垃圾 (随机扫描,
  // 别的协议) 都在这里被挡掉.
  return in[0] == type && in[1] == kHandshakeVersion && in[2] == 0 &&
         in[3] == 0;
}

bool encode_init(const InitMsg& m, std::vector<std::uint8_t>* out) {
  if (out == nullptr) {
    return false;
  }
  std::array<std::uint8_t, kInitBodyLen> body{};
  put_header(body.data(), kMsgInit);
  put_u32(body.data() + kMsgHeaderLen, m.peer_id);
  put_u64(body.data() + kMsgHeaderLen + 4, m.timestamp_ns);
  std::memcpy(body.data() + kMsgHeaderLen + 4 + kInitTsLen, m.e_i.data(),
              kPubLen);
  std::memcpy(body.data() + kMsgHeaderLen + 4 + kInitTsLen + kPubLen,
              m.opts.data(), kSessionOptLen);

  // salt 在明处 (接收方要先拿到它才能派生覆盖流), 其余字节由调用方在
  // 追加 mac1 后统一覆盖.
  out->assign(kInitPrefixLen, 0);
  std::memcpy(out->data(), m.salt_i.data(), kSaltLen);
  std::memcpy(out->data() + kSaltLen, body.data(), body.size());
  return pad_frame(out, kInitPrefixLen, kTagLen);
}

bool compute_init_mac1(const Psk& psk,
                       std::span<const std::uint8_t> init_prefix,
                       std::span<std::uint8_t, kTagLen> out) {
  if (init_prefix.size() < kInitPrefixLen) {
    return false;
  }
  std::array<std::uint8_t, 16> info{};
  label_info("ga/5 init-mac", &info);
  const bool ok = hkdf(psk, init_prefix, info, out);
  wipe(info.data(), info.size());
  return ok;
}

bool cover_frame(const Psk& psk, std::span<std::uint8_t> frame) {
  if (frame.size() < kSaltLen + kTagLen) {
    return false;
  }
  const std::size_t n = frame.size() - kSaltLen;
  std::vector<std::uint8_t> cov(n, 0);
  if (!mask_derive(psk, frame.first(kSaltLen), "ga/5 frame-cover", cov)) {
    wipe(cov.data(), cov.size());
    return false;
  }
  apply_mask(frame.data() + kSaltLen, n, cov);
  wipe(cov.data(), cov.size());
  return true;
}

bool decode_init(std::span<const std::uint8_t> in, InitMsg* out) {
  if (out == nullptr || in.size() < kInitLen) {
    return false;
  }
  std::memcpy(out->salt_i.data(), in.data(), kSaltLen);

  std::array<std::uint8_t, kInitBodyLen> body{};
  std::memcpy(body.data(), in.data() + kSaltLen, body.size());

  if (!check_header(body, kMsgInit)) {
    return false;
  }
  out->peer_id = get_u32(body.data() + kMsgHeaderLen);
  out->timestamp_ns = get_u64(body.data() + kMsgHeaderLen + 4);
  std::memcpy(out->e_i.data(), body.data() + kMsgHeaderLen + 4 + kInitTsLen,
              kPubLen);
  std::memcpy(out->opts.data(),
              body.data() + kMsgHeaderLen + 4 + kInitTsLen + kPubLen,
              kSessionOptLen);
  return true;
}

bool encode_resp(const RespMsg& m, std::vector<std::uint8_t>* out) {
  if (out == nullptr) {
    return false;
  }
  std::array<std::uint8_t, kRespBodyLen> body{};
  put_header(body.data(), kMsgResp);
  std::memcpy(body.data() + kMsgHeaderLen, m.e_r.data(), kPubLen);
  std::memcpy(body.data() + kMsgHeaderLen + kPubLen, m.opts.data(),
              kSessionOptLen);

  // tag 由调用方算出转录哈希后追加, 这里只产出未覆盖的前缀.
  out->assign(kRespPrefixLen, 0);
  std::memcpy(out->data(), m.salt_r.data(), kSaltLen);
  std::memcpy(out->data() + kSaltLen, body.data(), body.size());
  return pad_frame(out, kRespPrefixLen, kTagLen);
}

bool decode_resp(std::span<const std::uint8_t> in, RespMsg* out) {
  if (out == nullptr || in.size() < kRespLen) {
    return false;
  }
  std::memcpy(out->salt_r.data(), in.data(), kSaltLen);

  std::array<std::uint8_t, kRespBodyLen> body{};
  std::memcpy(body.data(), in.data() + kSaltLen, body.size());

  if (!check_header(body, kMsgResp)) {
    return false;
  }
  std::memcpy(out->e_r.data(), body.data() + kMsgHeaderLen, kPubLen);
  std::memcpy(out->opts.data(), body.data() + kMsgHeaderLen + kPubLen,
              kSessionOptLen);
  return true;
}

bool encode_finish(std::span<const std::uint8_t> tag, const Key& mask_key,
                   std::span<const std::uint8_t> transcript,
                   std::vector<std::uint8_t>* out) {
  if (out == nullptr || tag.size() != kTagLen) {
    return false;
  }
  std::vector<std::uint8_t> body(kFinishBodyLen, 0);
  put_header(body.data(), kMsgFinish);
  std::memcpy(body.data() + kMsgHeaderLen, tag.data(), kTagLen);
  if (!pad_frame(&body, kFinishBodyLen, 0)) {
    wipe(body.data(), body.size());
    return false;
  }

  std::vector<std::uint8_t> mask(body.size(), 0);
  const std::span<const std::uint8_t> key(mask_key.data(), mask_key.size());
  if (!mask_derive(key, transcript, "ga/5 finish-mask", mask)) {
    wipe(mask.data(), mask.size());
    wipe(body.data(), body.size());
    return false;
  }
  apply_mask(body.data(), body.size(), mask);
  wipe(mask.data(), mask.size());
  *out = std::move(body);
  return true;
}

bool decode_finish(std::span<const std::uint8_t> in, const Key& mask_key,
                   std::span<const std::uint8_t> transcript,
                   std::span<std::uint8_t, kTagLen> tag) {
  if (in.size() < kFinishLen || in.size() > kHsMaxLen) {
    return false;
  }
  std::vector<std::uint8_t> mask(in.size(), 0);
  const std::span<const std::uint8_t> key(mask_key.data(), mask_key.size());
  if (!mask_derive(key, transcript, "ga/5 finish-mask", mask)) {
    wipe(mask.data(), mask.size());
    return false;
  }
  std::vector<std::uint8_t> body(in.begin(), in.end());
  apply_mask(body.data(), body.size(), mask);
  wipe(mask.data(), mask.size());

  if (!check_header(body, kMsgFinish)) {
    wipe(body.data(), body.size());
    return false;
  }
  std::memcpy(tag.data(), body.data() + kMsgHeaderLen, kTagLen);
  wipe(body.data(), body.size());
  return true;
}

bool derive_keys(const Psk& psk, std::span<const std::uint8_t> dh,
                 std::span<const std::uint8_t> th, KeySchedule* out) {
  if (out == nullptr || dh.size() != kKeyLen || th.size() != kHashLen) {
    return false;
  }
  std::array<std::uint8_t, 64> ikm{};
  std::memcpy(ikm.data(), dh.data(), kKeyLen);
  std::memcpy(ikm.data() + kKeyLen, th.data(), kHashLen);

  std::array<std::uint8_t, 16> info{};
  bool ok = true;
  label_info("ga/5 c2s", &info);
  ok = ok && hkdf(psk, ikm, info, out->c2s);
  label_info("ga/5 s2c", &info);
  ok = ok && hkdf(psk, ikm, info, out->s2c);
  label_info("ga/5 kc-i", &info);
  ok = ok && hkdf(psk, ikm, info, out->kc_init);
  label_info("ga/5 kc-r", &info);
  ok = ok && hkdf(psk, ikm, info, out->kc_resp);

  if (!ok) {
    wipe_key_schedule(out);
    *out = KeySchedule{};
  }
  wipe(ikm.data(), ikm.size());
  wipe(info.data(), info.size());
  return ok;
}

}  // namespace ga::crypto
