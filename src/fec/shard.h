#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>

#include "fec/block_codec.h"

namespace ga::fec {

// 片帧类型. ga/3 起片头整体落进外层掩码, 这个字节不再用于分流; 它作为
// **解掩码后的内层校验**保留下来, 并继续避开记录层类型编号.
//
// 这里原本取 3, 与 crypto::kRecordFeedback 撞了. 当时不会出问题, 因为片还没
// 上过真实 socket; 一旦块模式接入隧道, 两种 datagram 走同一个端口, 接收侧
// 只能靠首字节分流 — 那时一条 FEEDBACK 帧会被当成片送进 parse_shard_header,
// 直接被判为畸形丢掉. 丢的不是数据, 是控制环的输入: 发送侧会以为链路干净.
//
// 现在分流看外层 kind, 冲突在结构上已经不可能; static_assert 仍保留, 作为
// 对"内层 0x04 不被记录层数值占用"的额外保险.
inline constexpr std::uint8_t kFrameShard = 4;

// 流量类别. **这一字节上了线, 不是发送侧的私有偏好**, 因为"这片是被当副本发的
// 还是当编码块的一段发的"决定了接收侧把它算进哪个口径. 混在一起统计的代价是
// 两边都失真: k=1 的块只要 1 片就交付, 剩下 3 片会被记成"迟到", 把关键包的
// 擦除率算成流量的擦除率, 再喂给控制环就是拿假数据调参.
enum TrafficClass : std::uint8_t {
  kClassStream = 0,    // 连续流: 块编码, 倍率由控制环给
  kClassCritical = 1,  // 关键小包: k=1 + 0..3 自适应校验片 (最多 4 份)
};
// 会话级模式, 不上线到片头: 片头仍然只允许 kClassStream / kClassCritical,
// 接收侧按每块的 cls 解码; 发送侧在 adaptive 模式下按实测为每块选编码.
inline constexpr std::uint8_t kAdaptiveMode = 2;
inline constexpr std::uint8_t kTrafficClassMax = 1;

// 片头 11 字节:
// type(1) | cls(1) | block_id(4 大端) | index(1) | k(1) | m(1) | plain_len(2)
//
// 为什么 k, m, plain_len 每片都带, 而不是只带在第 0 片上: 只带一次的代价是
// "第 0 片丢了就永远解不开这块"— 而那正是 FEC 存在的场景. 这 4 个字节
// 换掉一整类失败, 代价是每块 4×n 字节.
struct ShardHeader {
  std::uint8_t cls = kClassStream;
  std::uint32_t block_id = 0;
  std::uint8_t index = 0;
  std::uint8_t k = 0;
  std::uint8_t m = 0;
  std::uint16_t plain_len = 0;
};

// 10 → 11: 类别用了 1 字节. 在 64 字节的片上这是 +1.5% 的开销, 换的是
// "两类流量各自有擦除率"这个可观测性 — 那正是这套分层存在的理由.
inline constexpr std::size_t kShardHeaderLen = 11;

inline void write_shard_header(std::uint8_t* dst, const ShardHeader& h) {
  dst[0] = kFrameShard;
  dst[1] = h.cls;
  dst[2] = static_cast<std::uint8_t>((h.block_id >> 24) & 0xffu);
  dst[3] = static_cast<std::uint8_t>((h.block_id >> 16) & 0xffu);
  dst[4] = static_cast<std::uint8_t>((h.block_id >> 8) & 0xffu);
  dst[5] = static_cast<std::uint8_t>(h.block_id & 0xffu);
  dst[6] = h.index;
  dst[7] = h.k;
  dst[8] = h.m;
  dst[9] = static_cast<std::uint8_t>((h.plain_len >> 8) & 0xffu);
  dst[10] = static_cast<std::uint8_t>(h.plain_len & 0xffu);
}

inline bool parse_shard_header(std::span<const std::uint8_t> in,
                               ShardHeader* out) {
  if (in.size() < kShardHeaderLen || in[0] != kFrameShard) {
    return false;
  }
  // 未知类别直接拒, 而不是"当默认值用". 当默认值用的后果是: 将来新增一类流量,
  // 老版本会把它混进流量的擦除率里, 而不是干净地拒掉 — 那是一个只在升级时才
  // 出现, 且只在统计里出现的故障.
  out->cls = in[1];
  if (out->cls > kTrafficClassMax) {
    return false;
  }
  out->block_id = (static_cast<std::uint32_t>(in[2]) << 24) |
                  (static_cast<std::uint32_t>(in[3]) << 16) |
                  (static_cast<std::uint32_t>(in[4]) << 8) |
                  static_cast<std::uint32_t>(in[5]);
  out->index = in[6];
  out->k = in[7];
  out->m = in[8];
  out->plain_len =
      static_cast<std::uint16_t>((static_cast<std::uint16_t>(in[9]) << 8) |
                                 static_cast<std::uint16_t>(in[10]));
  const unsigned total =
      static_cast<unsigned>(out->k) + static_cast<unsigned>(out->m);
  if (out->k == 0 || out->k > kMaxDataShards || total > kMaxTotalShards ||
      out->index >= total) {
    return false;
  }
  return true;
}

// AEAD 的 AAD: 块级参数, 整块所有片完全一致.
//
// index 故意不在里面 — 它在每一片上都不一样, 没法作为公共 AAD. 那改 index
// 怎么办?改了就解不开: 片的位置错了, 重组出来的密文就是错的, AEAD 一样失败.
// 所以"逐片的完整性"由块级 AEAD 间接覆盖, 不需要逐片一个 tag(16 字节 × n).
//
// cls 在里面: 不覆盖它的话, 一个中间人可以把这个关键包改标成"连续流",
// 让它进另一套统计 — 数据仍然完好, 只是我们的观测被污染了. 这类攻击的目标
// 从来不是机密性, 是让我们对着错的数字调参.
inline void block_aad(const ShardHeader& h, std::array<std::uint8_t, 9>* out) {
  (*out)[0] = h.cls;
  (*out)[1] = static_cast<std::uint8_t>((h.block_id >> 24) & 0xffu);
  (*out)[2] = static_cast<std::uint8_t>((h.block_id >> 16) & 0xffu);
  (*out)[3] = static_cast<std::uint8_t>((h.block_id >> 8) & 0xffu);
  (*out)[4] = static_cast<std::uint8_t>(h.block_id & 0xffu);
  (*out)[5] = h.k;
  (*out)[6] = h.m;
  (*out)[7] = static_cast<std::uint8_t>((h.plain_len >> 8) & 0xffu);
  (*out)[8] = static_cast<std::uint8_t>(h.plain_len & 0xffu);
}

// 块号 → nonce. 块号是单调的, 从不复用的, 所以 nonce 从不重复 — 这是
// 计数器 nonce 唯一的正确性来源, 也是"块号绝对不能持久化/不能回绕"的原因.
//
// 但"块内不复用"不等于"与记录层不撞". 同一个 Session 既要发记录层帧
// (counter 当 nonce) 又要发块 (block_id 当 nonce), 两套编号都从 0 起:
// 第一个块 block_id=0/dir=0 得到全零 nonce, 第一帧 counter=0 也是全零.
// 那就是同一个密钥配同一个 nonce 加密两份不同明文 — ChaCha20 的 keystream
// 复用一次, 两份明文互为异或; Poly1305 的 one-time key 复用还能直接伪造.
//
// 所以这里必须有一个域字节, 不能靠"实际上不会同时用到"来省略: tunnel 一旦
// 同时开块模式和反馈帧, 两者就在同一条密钥上并行. 域字节放在**最后一个字节**
// 是刻意的 — 记录层 nonce 是 [0,0,0,0] + counter (小端 8 字节), 只要 counter
// 落在 2^56 以内, 它的最高字节恒为 0, 这一位就腾得出来. 上限由
// Session::seal_with_type 强制 (2^56 帧按 1000pps 是 228 万年).
inline void block_nonce(std::uint32_t block_id, std::uint8_t dir,
                        std::array<std::uint8_t, 12>* out) {
  (*out).fill(0);
  (*out)[0] = static_cast<std::uint8_t>((block_id >> 24) & 0xffu);
  (*out)[1] = static_cast<std::uint8_t>((block_id >> 16) & 0xffu);
  (*out)[2] = static_cast<std::uint8_t>((block_id >> 8) & 0xffu);
  (*out)[3] = static_cast<std::uint8_t>(block_id & 0xffu);
  // 方向字节只是让两套密钥下的 nonce 空间在任何实现错误下都不重叠. 密钥本身
  // 已经不同, 所以它不是安全边界的一部分, 而是一个便宜的断言.
  (*out)[4] = dir;
  // 块域标记. 这一位是块与记录层之间的唯一分隔, 见上面的注释.
  (*out)[11] = 0x01;
}

}  // namespace ga::fec
