#include "crypto/keys.h"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <openssl/x509.h>

#include <algorithm>
#include <cstring>

namespace ga::crypto {
namespace {

// OSSL_PARAM 要的是 void*, 而我们手上是 const 数据. 用一个函数集中处理,
// 而不是在每个调用点散落 const_cast — 那样某天有人忘了就会漏掉一个.
void* mut(std::span<const std::uint8_t> s) {
  return const_cast<std::uint8_t*>(s.data());
}

// EVP 句柄不是"一次创建永久可用": cipher / ivlen 配好后, 每条记录只要换
// key 与 nonce 再走 update/final. 按线程各缓存一个方向一个槽, 省掉每条
// 记录一次的 EVP_CIPHER_CTX_new/free 与 cipher 查找; 失败时 drop 掉,
// 下一次重建, 不把半个坏状态留给后续记录.
struct EvpCtxSlot {
  EVP_CIPHER_CTX* ctx = nullptr;
  bool configured = false;

  ~EvpCtxSlot() {
    if (ctx != nullptr) {
      EVP_CIPHER_CTX_free(ctx);
    }
  }

  void drop() {
    if (ctx != nullptr) {
      EVP_CIPHER_CTX_free(ctx);
      ctx = nullptr;
    }
    configured = false;
  }

  EVP_CIPHER_CTX* acquire_aead(bool encrypt) {
    if (ctx == nullptr) {
      ctx = EVP_CIPHER_CTX_new();
      configured = false;
    }
    if (ctx == nullptr) {
      return nullptr;
    }
    if (!configured) {
      const int rc = encrypt ? EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(),
                                                  nullptr, nullptr, nullptr)
                             : EVP_DecryptInit_ex(ctx, EVP_chacha20_poly1305(),
                                                  nullptr, nullptr, nullptr);
      if (rc != 1 ||
          EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN,
                              static_cast<int>(kNonceLen), nullptr) != 1) {
        drop();
        return nullptr;
      }
      configured = true;
    }
    return ctx;
  }

  EVP_CIPHER_CTX* acquire_chacha20() {
    if (ctx == nullptr) {
      ctx = EVP_CIPHER_CTX_new();
      configured = false;
    }
    if (ctx == nullptr) {
      return nullptr;
    }
    if (!configured) {
      if (EVP_EncryptInit_ex(ctx, EVP_chacha20(), nullptr, nullptr, nullptr) !=
          1) {
        drop();
        return nullptr;
      }
      configured = true;
    }
    return ctx;
  }
};

}  // namespace

bool random_bytes(void* dst, std::size_t len) {
  if (len == 0) {
    return true;
  }
  return RAND_bytes(static_cast<unsigned char*>(dst), static_cast<int>(len)) ==
         1;
}

bool equal_ct(std::span<const std::uint8_t> a,
              std::span<const std::uint8_t> b) {
  if (a.size() != b.size()) {
    return false;
  }
  if (a.empty()) {
    return true;
  }
  return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

void wipe(void* dst, std::size_t len) {
  if (dst != nullptr && len > 0) {
    OPENSSL_cleanse(dst, len);
  }
}

namespace {

int hex_val(char c) {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return c - 'a' + 10;
  }
  if (c >= 'A' && c <= 'F') {
    return c - 'A' + 10;
  }
  return -1;
}

}  // namespace

bool parse_psk(std::string_view text, Psk* out) {
  if (out == nullptr) {
    return false;
  }
  std::array<std::uint8_t, kPskLen> buf{};
  std::size_t n = 0;
  bool high = true;
  int acc = 0;

  std::size_t i = 0;
  // 容忍 0x 前缀, 因为几乎所有工具都会把密钥印成 0x... 的样子.
  if (text.size() >= 2 && text[0] == '0' &&
      (text[1] == 'x' || text[1] == 'X')) {
    i = 2;
  }
  for (; i < text.size(); ++i) {
    const char c = text[i];
    if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ':') {
      continue;
    }
    const int v = hex_val(c);
    if (v < 0) {
      break;  // 非法字符: 直接拒绝, 不做"猜一下用户想要什么"
    }
    if (high) {
      acc = v << 4;
      high = false;
    } else {
      if (n >= kPskLen) {
        break;  // 长于 32 字节: 拒绝而不是截断
      }
      buf[n] = static_cast<std::uint8_t>(acc | v);
      ++n;
      high = true;
      acc = 0;
    }
  }
  // 所有返回路径统一走这里: 解析失败的 buf 里同样已经有半把或整把 PSK,
  // 不能只擦成功路径的那一份.
  bool ok = false;
  if (i == text.size() && high && n == kPskLen) {
    *out = buf;
    ok = true;
  }
  wipe(buf.data(), buf.size());
  return ok;
}

std::string psk_to_hex(const Psk& psk) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(kPskLen * 2);
  for (std::size_t i = 0; i < kPskLen; ++i) {
    out.push_back(kHex[psk[i] >> 4]);
    out.push_back(kHex[psk[i] & 0x0f]);
  }
  return out;
}

bool hkdf(std::span<const std::uint8_t> salt, std::span<const std::uint8_t> ikm,
          std::span<const std::uint8_t> info, std::span<std::uint8_t> out) {
  if (out.empty() || ikm.empty() || salt.empty()) {
    return false;
  }
  EVP_KDF* kdf = EVP_KDF_fetch(nullptr, "HKDF", nullptr);
  if (kdf == nullptr) {
    return false;
  }
  EVP_KDF_CTX* ctx = EVP_KDF_CTX_new(kdf);
  EVP_KDF_free(kdf);
  if (ctx == nullptr) {
    return false;
  }

  char digest[] = "SHA256";
  OSSL_PARAM params[5];
  params[0] =
      OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0);
  params[1] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, mut(ikm),
                                                ikm.size());
  params[2] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, mut(salt),
                                                salt.size());
  params[3] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, mut(info),
                                                info.size());
  params[4] = OSSL_PARAM_construct_end();

  // 默认 mode 就是 EXTRACT_AND_EXPAND, 这里刻意不显式设置: 显式写出 mode
  // 会让"我们用的是什么派生"看起来像个可调参数, 而它不是.
  const int rc = EVP_KDF_derive(ctx, out.data(), out.size(), params);
  EVP_KDF_CTX_free(ctx);
  return rc == 1;
}

bool sha256(std::span<const std::uint8_t> a, std::span<const std::uint8_t> b,
            Hash* out) {
  if (out == nullptr) {
    return false;
  }
  bool ok = false;
  EVP_MD_CTX* ctx = EVP_MD_CTX_new();
  if (ctx == nullptr) {
    return false;
  }
  unsigned int len = 0;
  do {
    if (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1) {
      break;
    }
    if (!a.empty() && EVP_DigestUpdate(ctx, a.data(), a.size()) != 1) {
      break;
    }
    if (!b.empty() && EVP_DigestUpdate(ctx, b.data(), b.size()) != 1) {
      break;
    }
    if (EVP_DigestFinal_ex(ctx, out->data(), &len) != 1) {
      break;
    }
    ok = len == kHashLen;
  } while (false);
  EVP_MD_CTX_free(ctx);
  return ok;
}

bool aead_seal_into(const Key& key, std::span<const std::uint8_t> nonce,
                    std::span<const std::uint8_t> aad,
                    std::span<const std::uint8_t> plain, std::uint8_t* dst) {
  if (dst == nullptr || nonce.size() != kNonceLen) {
    return false;
  }
  thread_local EvpCtxSlot slot;
  EVP_CIPHER_CTX* ctx = slot.acquire_aead(true);
  if (ctx == nullptr) {
    return false;
  }
  bool ok = false;
  int n = 0;
  int fin = 0;
  do {
    if (EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce.data()) !=
        1) {
      break;
    }
    if (!aad.empty() && EVP_EncryptUpdate(ctx, nullptr, &n, aad.data(),
                                          static_cast<int>(aad.size())) != 1) {
      break;
    }
    if (!plain.empty() &&
        EVP_EncryptUpdate(ctx, dst, &n, plain.data(),
                          static_cast<int>(plain.size())) != 1) {
      break;
    }
    std::size_t off = plain.empty() ? 0 : static_cast<std::size_t>(n);
    if (EVP_EncryptFinal_ex(ctx, dst + off, &fin) != 1) {
      break;
    }
    off += static_cast<std::size_t>(fin);
    if (off != plain.size()) {
      break;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG,
                            static_cast<int>(kTagLen), dst + off) != 1) {
      break;
    }
    ok = true;
  } while (false);
  if (!ok) {
    slot.drop();
  }
  return ok;
}

bool aead_open_into(const Key& key, std::span<const std::uint8_t> nonce,
                    std::span<const std::uint8_t> aad,
                    std::span<const std::uint8_t> sealed, std::uint8_t* dst) {
  if (dst == nullptr || nonce.size() != kNonceLen || sealed.size() < kTagLen) {
    return false;
  }
  const std::size_t ct_len = sealed.size() - kTagLen;

  thread_local EvpCtxSlot slot;
  EVP_CIPHER_CTX* ctx = slot.acquire_aead(false);
  if (ctx == nullptr) {
    return false;
  }
  bool ok = false;
  int n = 0;
  int fin = 0;
  do {
    if (EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce.data()) !=
        1) {
      break;
    }
    if (!aad.empty() && EVP_DecryptUpdate(ctx, nullptr, &n, aad.data(),
                                          static_cast<int>(aad.size())) != 1) {
      break;
    }
    if (ct_len > 0 && EVP_DecryptUpdate(ctx, dst, &n, sealed.data(),
                                        static_cast<int>(ct_len)) != 1) {
      break;
    }
    std::size_t off = ct_len > 0 ? static_cast<std::size_t>(n) : 0;
    // SET_TAG 要一个可写指针, 而入参是 const: 用局部副本, 而不是把接口写成
    // 可写的假象 (那样调用方就得为我们保留一块并不该由它管的内存).
    std::array<std::uint8_t, kTagLen> tag{};
    std::memcpy(tag.data(), sealed.data() + ct_len, kTagLen);
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG,
                            static_cast<int>(kTagLen), tag.data()) != 1) {
      break;
    }
    if (EVP_DecryptFinal_ex(ctx, dst + off, &fin) != 1) {
      break;  // 认证失败: 这是唯一正确的处理方式, 没有任何补救
    }
    ok = static_cast<std::size_t>(fin) == 0;
  } while (false);
  if (!ok) {
    slot.drop();
  }
  return ok;
}

bool chacha20_keystream(const Key& key,
                        std::span<const std::uint8_t, kNonceLen> nonce,
                        std::span<std::uint8_t> out) {
  if (out.empty()) {
    return true;
  }
  // EVP_chacha20 的 IV 是 16 字节: 前 4 字节是 32 位计数器 (小端, 这里恒 0),
  // 后 12 字节是 nonce. 用全零明文加密一遍, 输出就是 keystream.
  std::array<std::uint8_t, 16> iv{};
  std::memcpy(iv.data() + 4, nonce.data(), kNonceLen);

  thread_local EvpCtxSlot slot;
  EVP_CIPHER_CTX* ctx = slot.acquire_chacha20();
  if (ctx == nullptr) {
    return false;
  }
  bool ok = false;
  std::array<std::uint8_t, 256> zeros{};
  std::size_t off = 0;
  do {
    if (EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), iv.data()) != 1) {
      break;
    }
    while (off < out.size()) {
      const std::size_t chunk =
          std::min<std::size_t>(zeros.size(), out.size() - off);
      int n = 0;
      if (EVP_EncryptUpdate(ctx, out.data() + off, &n, zeros.data(),
                            static_cast<int>(chunk)) != 1 ||
          n != static_cast<int>(chunk)) {
        break;
      }
      off += chunk;
    }
    if (off != out.size()) {
      break;
    }
    ok = true;
  } while (false);
  if (!ok) {
    slot.drop();
  }
  return ok;
}

bool aead_seal(const Key& key, std::span<const std::uint8_t> nonce,
               std::span<const std::uint8_t> aad,
               std::span<const std::uint8_t> plain,
               std::vector<std::uint8_t>* out) {
  if (out == nullptr) {
    return false;
  }
  out->resize(plain.size() + kTagLen);
  if (!aead_seal_into(key, nonce, aad, plain, out->data())) {
    out->clear();
    return false;
  }
  return true;
}

bool aead_open(const Key& key, std::span<const std::uint8_t> nonce,
               std::span<const std::uint8_t> aad,
               std::span<const std::uint8_t> sealed,
               std::vector<std::uint8_t>* out) {
  if (out == nullptr || sealed.size() < kTagLen) {
    return false;
  }
  out->resize(sealed.size() - kTagLen);
  if (!aead_open_into(key, nonce, aad, sealed, out->data())) {
    out->clear();
    return false;
  }
  return true;
}

EphemeralDh::~EphemeralDh() { reset(); }

void EphemeralDh::reset() {
  if (key_ != nullptr) {
    EVP_PKEY_free(static_cast<EVP_PKEY*>(key_));
    key_ = nullptr;
  }
  wipe(pub_.data(), pub_.size());
}

bool EphemeralDh::generate() {
  reset();
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr);
  if (ctx == nullptr) {
    return false;
  }
  EVP_PKEY* pkey = nullptr;
  bool ok = false;
  do {
    if (EVP_PKEY_keygen_init(ctx) != 1) {
      break;
    }
    if (EVP_PKEY_keygen(ctx, &pkey) != 1) {
      break;
    }
    std::size_t len = kPubLen;
    if (EVP_PKEY_get_raw_public_key(pkey, pub_.data(), &len) != 1 ||
        len != kPubLen) {
      break;
    }
    ok = true;
  } while (false);
  EVP_PKEY_CTX_free(ctx);
  if (!ok) {
    if (pkey != nullptr) {
      EVP_PKEY_free(pkey);
    }
    return false;
  }
  key_ = pkey;
  return true;
}

bool EphemeralDh::agree(std::span<const std::uint8_t> peer_pub, Key* out) {
  if (key_ == nullptr || out == nullptr || peer_pub.size() != kPubLen) {
    return false;
  }
  EVP_PKEY* peer = EVP_PKEY_new_raw_public_key(
      EVP_PKEY_X25519, nullptr, peer_pub.data(), peer_pub.size());
  if (peer == nullptr) {
    return false;
  }
  bool ok = false;
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(static_cast<EVP_PKEY*>(key_), nullptr);
  do {
    if (ctx == nullptr) {
      break;
    }
    std::size_t len = kKeyLen;
    if (EVP_PKEY_derive_init(ctx) != 1) {
      break;
    }
    if (EVP_PKEY_derive_set_peer(ctx, peer) != 1) {
      break;
    }
    if (EVP_PKEY_derive(ctx, out->data(), &len) != 1 || len != kKeyLen) {
      break;
    }
    // 全零输出意味着对端给了一个低阶点. OpenSSL 新版会直接报错, 但不能依赖
    // 版本行为 — 这类检查属于"必须自己再做一遍"的少数情况.
    bool nonzero = false;
    for (std::size_t i = 0; i < kKeyLen; ++i) {
      nonzero = nonzero || (*out)[i] != 0;
    }
    ok = nonzero;
  } while (false);
  if (ctx != nullptr) {
    EVP_PKEY_CTX_free(ctx);
  }
  EVP_PKEY_free(peer);
  if (!ok) {
    wipe(out->data(), out->size());
  }
  return ok;
}

}  // namespace ga::crypto
