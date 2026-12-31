#include "fec/shard.h"

namespace ga::fec {

void write_shard_header(std::uint8_t* dst, const ShardHeader& h) {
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

bool parse_shard_header(std::span<const std::uint8_t> in, ShardHeader* out) {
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

void block_aad(const ShardHeader& h, std::array<std::uint8_t, 9>* out) {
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

void block_nonce(std::uint32_t block_id, std::uint8_t dir,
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
