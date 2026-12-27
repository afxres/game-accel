#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

// 密码学原语层. 这里只做一件事: 把 OpenSSL 的 EVP 接口包成"不会用错"的形状.
//
// 一条纪律贯穿全文件: 任何失败都塌成 false, 没有"尽力而为". 密码学路径上的
// 默认值都是不安全的, 所以每个函数都必须显式成功才算数.
namespace ga::crypto {

inline constexpr std::size_t kPskLen = 32;
inline constexpr std::size_t kKeyLen = 32;
inline constexpr std::size_t kTagLen = 16;
inline constexpr std::size_t kPubLen = 32;
inline constexpr std::size_t kNonceLen = 12;
inline constexpr std::size_t kHashLen = 32;

using Key = std::array<std::uint8_t, kKeyLen>;
using Psk = std::array<std::uint8_t, kPskLen>;
using Hash = std::array<std::uint8_t, kHashLen>;
using PubKey = std::array<std::uint8_t, kPubLen>;

bool random_bytes(void* dst, std::size_t len);

// 定长比较, 不提前返回. 用途是比 tag — 用 memcmp 就是给了对方一个计时侧信道.
bool equal_ct(std::span<const std::uint8_t> a, std::span<const std::uint8_t> b);

// 归零一块内存. 用 OPENSSL_cleanse 而不是 memset: 后者会被编译器优化掉,
// 而这里恰恰不能让它被优化掉.
void wipe(void* dst, std::size_t len);

// 接受 64 位十六进制 (可带 0x 前缀, 空白, 冒号分隔). 不接受 base64:
// 两种编码并存只会让"我到底抄错了没有"变成每次配置都要重新怀疑的问题.
bool parse_psk(std::string_view text, Psk* out);
std::string psk_to_hex(const Psk& psk);

// HKDF-SHA256, 一次调用完成 Extract + Expand.
//
// 会话密钥派生用 PSK 作 salt, "临时公钥共享秘密 || 会话转录哈希"作 ikm;
// 外层头键用全零 salt + 会话密钥作 ikm; info 始终是用途标签.
// 这样每次会话的密钥都不同, 且密钥之间相互独立.
bool hkdf(std::span<const std::uint8_t> salt, std::span<const std::uint8_t> ikm,
          std::span<const std::uint8_t> info, std::span<std::uint8_t> out);

bool sha256(std::span<const std::uint8_t> a, std::span<const std::uint8_t> b,
            Hash* out);

// ChaCha20-Poly1305. 选它不选 AES-GCM 的唯一理由: 没有硬件 AES 的机器上
// 它是常数时间且快, 而 AES-GCM 只有靠 AES-NI 才对; 这里要跑在别人的 VPS 上.
// chacha20_keystream 只跑 ChaCha20 的计数器模式 (不认证), 给外层头做掩码:
// 每包一次, 不涉及 key 派生, 成本只有一次 EVP 上下文.
bool chacha20_keystream(const Key& key,
                        std::span<const std::uint8_t, kNonceLen> nonce,
                        std::span<std::uint8_t> out);

bool aead_seal(const Key& key, std::span<const std::uint8_t> nonce,
               std::span<const std::uint8_t> aad,
               std::span<const std::uint8_t> plain,
               std::vector<std::uint8_t>* out);

bool aead_open(const Key& key, std::span<const std::uint8_t> nonce,
               std::span<const std::uint8_t> aad,
               std::span<const std::uint8_t> sealed,
               std::vector<std::uint8_t>* out);

// 写进调用方给的缓冲: dst 长度 = plain.size() + kTagLen. 热路径上用这两个,
// 避免每包一次分配加一次拷贝 — 记录层是全项目唯一每包都跑一遍的密码学代码.
bool aead_seal_into(const Key& key, std::span<const std::uint8_t> nonce,
                    std::span<const std::uint8_t> aad,
                    std::span<const std::uint8_t> plain, std::uint8_t* dst);
bool aead_open_into(const Key& key, std::span<const std::uint8_t> nonce,
                    std::span<const std::uint8_t> aad,
                    std::span<const std::uint8_t> sealed, std::uint8_t* dst);

// 临时 X25519 密钥对. 存在只为前向保密: 私钥用完即弃, PSK 泄漏那天历史流量
// 仍然解不开. 这类"未来才会用到"的保护是最容易在重构中被悄悄删掉的,
// 所以它被单独做成一个类型, 好让删除时至少得动一次接口.
class EphemeralDh {
 public:
  EphemeralDh() = default;
  ~EphemeralDh();
  EphemeralDh(const EphemeralDh&) = delete;
  EphemeralDh& operator=(const EphemeralDh&) = delete;

  bool generate();
  const PubKey& pub() const { return pub_; }
  bool agree(std::span<const std::uint8_t> peer_pub, Key* out);
  void reset();

 private:
  void* key_ = nullptr;  // EVP_PKEY*
  PubKey pub_{};
};

}  // namespace ga::crypto
