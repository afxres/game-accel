#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "crypto/handshake.h"
#include "crypto/keys.h"
#include "crypto/record.h"

namespace ga::crypto {

// 已建立的记录层. 挥手之后才开始存在, 握手中不存在.
//
// 它同时只认一个方向的重放窗口 — 我们只接收对方发出的帧, 发送方向由对方检查.
class Session {
 public:
  struct Stats {
    std::uint64_t tx_records = 0;
    std::uint64_t tx_payload = 0;
    std::uint64_t tx_wire = 0;
    std::uint64_t rx_records = 0;
    std::uint64_t rx_payload = 0;
    std::uint64_t rx_wire = 0;
    std::uint64_t rx_replay = 0;
    std::uint64_t rx_auth_fail = 0;
    std::uint64_t rx_malformed = 0;
    // 外层头解不开 / 结构不合法 (seed 被改, kind 未知, len 与总长不符, 控制帧
    // pad 越界). 它必须独立计数: 这些包根本到不了 AEAD, 混进 rx_auth_fail 会
    // 让"有人在改外层头"和"密钥不匹配"看起来一模一样.
    std::uint64_t rx_outer_bad = 0;
    // 控制帧追加的匿名 pad 字节数. >0 说明形状伪装在工作.
    std::uint64_t tx_outer_pad = 0;
  };

  // 单帧明文上限. 刻意贴着 MTU 而不是 64KiB: 允许大帧的那一刻起, 就有人会写
  // 一个 60KB 的帧, 然后在内核里被分片, 被重排, 被丢弃, 而症状看起来像丢包.
  static constexpr std::size_t kMaxPlainLen = 1400;

  Session(Role local_role, const KeySchedule& keys);
  ~Session();
  Session(const Session&) = delete;
  Session& operator=(const Session&) = delete;

  bool seal(std::span<const std::uint8_t> plain,
            std::vector<std::uint8_t>* out);
  // 指定帧类型的记录. 类型字节在 AAD 里, 所以"把控制帧冒充成数据帧"在线上
  // 是不可能的 — 接收方看到的就是发送方写进去的那个值, 改不了.
  bool seal_as(std::uint8_t type, std::span<const std::uint8_t> plain,
               std::vector<std::uint8_t>* out);
  // 定长填充帧. 长度不泄漏, 内容不交付.
  bool seal_pad(std::size_t plain_len, std::vector<std::uint8_t>* out);

  // 解密一帧. out_type 返回帧类型 (数据 / 填充), 由调用方决定要不要交付.
  bool open(std::span<const std::uint8_t> record, std::vector<uint8_t>* plain,
            std::uint8_t* out_type = nullptr);

  // 拆外层头: 只做 mask, 结构校验与 len/pad 校验, 不碰重放窗口.
  // body 指向真正要送 AEAD 的字节 (record: len 字节, shard: 20 之后的全部).
  bool unwrap(std::span<const std::uint8_t> dg, OuterHeader* out,
              std::span<const std::uint8_t>* body);
  // 静默版本: 失败不计入 rx_outer_bad. 多代会话集合要拿每个在世的会话试解
  // 同一个包 — 旧代解不开新代的包是**正常**的, 记进掩码错误会把"真有人在改
  // 外层头"淹没在每条 GOP 的噪声里. 只有全部代都失败时才由集合统一记一次.
  bool unwrap_silent(std::span<const std::uint8_t> dg, OuterHeader* out,
                     std::span<const std::uint8_t>* body);
  // 在 unwrap 之后再过重放窗口 + AEAD. dg 用于 AAD (前 20 字节).
  bool open_record(const OuterHeader& h, std::span<const std::uint8_t> dg,
                   std::span<const std::uint8_t> body,
                   std::vector<std::uint8_t>* plain, std::uint8_t* out_type);
  // 给片组外层头: inner 是 fec::write_shard_header 产出的 11 字节.
  bool seal_shard_header(std::span<const std::uint8_t> inner,
                         std::span<std::uint8_t, kOuterHdrLen> out);
  // 主循环收到 kind=shard 但本端没开 FEC 时, 把这块算作外层头失败.
  void note_outer_bad() { stats_.rx_outer_bad += 1; }

  // ── 块模式 ───────────────────────────────────────────────────────────
  // 一次 AEAD 覆盖整块, 明文由调用方补零到"k 片 × 片长 − 16"字节, 输出
  // 恰好 k 片 × 片长. tag 因此摊薄成 16/k, 头也只剩片头那 10 字节.
  //
  // nonce 直接是块号 — 所以块号是密码学参数, 不是编号习惯. 三条纪律:
  // · 同一密钥下块号绝不重复 (本次连接内单调递增);
  // · 绝不持久化 (重启 = 新 salt = 新密钥, 从根上没有"上次的块号"这回事);
  // · 逼近 2^32 时宁可停摆也不回绕 — 回绕等于 nonce 复用, ChaCha20-Poly1305
  // 的 nonce 复用不是"变弱", 是两份明文一起被还原出来.
  bool seal_block(std::uint32_t block_id, std::span<const std::uint8_t> aad,
                  std::span<const std::uint8_t> padded_plain,
                  std::uint8_t* dst);
  bool open_block(std::uint32_t block_id, std::span<const std::uint8_t> aad,
                  std::span<const std::uint8_t> sealed, std::uint8_t* dst);
  // 只读查块重放窗口, 不推进窗口. BlockReceiver 在为新 block_id 建槽之前
  // 先查它, 拦住宽限期过期后的历史单片重放 (k>1 的单片永远到不了 open_block).
  bool allows_block(std::uint32_t block_id) const;

  Role role() const { return role_; }
  std::uint64_t tx_counter() const { return tx_counter_; }
  const Stats& stats() const { return stats_; }

 private:
  const Key& tx_key() const {
    return role_ == Role::kInitiator ? keys_.c2s : keys_.s2c;
  }
  const Key& rx_key() const {
    return role_ == Role::kInitiator ? keys_.s2c : keys_.c2s;
  }

  bool seal_with_type(std::span<const std::uint8_t> plain, std::uint8_t type,
                      std::vector<std::uint8_t>* out);
  bool unwrap_impl(std::span<const std::uint8_t> dg, OuterHeader* out,
                   std::span<const std::uint8_t>* body, bool count_fail);
  // 用 seed 与方向外键生成 12 字节掩码. 外键在构造时派生一次, 绝不在热路径
  // 上调用 HKDF (keys.cpp 的 hkdf 每次都要 EVP_KDF_fetch, 3–5µs/次).
  bool mask12(const Key& key, std::span<const std::uint8_t, kOuterSeedLen> seed,
              std::array<std::uint8_t, kOuterMaskedLen>* out) const;
  // 一次取一池公开随机字节, 分给记录 seed / 控制填充 / 片头 seed. 它们会
  // 原样上线, 不是密钥; 但 seed 决定 mask12 的 ChaCha20 nonce, 每条记录
  // 必须互不相同, 所以这里只减少 RAND_bytes 的调用次数, 不退化成固定值.
  bool take_random(std::uint8_t* dst, std::size_t len);

  Role role_;
  KeySchedule keys_{};
  Key outer_tx_{};
  Key outer_rx_{};
  bool outer_ready_ = false;
  std::uint64_t tx_counter_ = 0;
  static constexpr std::size_t kRandPoolBytes = 1024;
  std::array<std::uint8_t, kRandPoolBytes> rand_pool_{};
  std::size_t rand_pool_pos_ = kRandPoolBytes;
  ReplayWindow window_{};
  // 块模式单独一套窗口: 记录模式和块模式可能在同一进程里并存 (握手期用记录,
  // 稳态用块), 共用一套 8192 位窗口会让两边的编号互相挤占 —
  // 那不是"宽松一点", 而是把真包挤成"过旧"丢掉.
  ReplayWindow block_window_{};
  std::uint32_t tx_block_last_ = 0;
  bool tx_block_any_ = false;
  Stats stats_{};
};

}  // namespace ga::crypto
