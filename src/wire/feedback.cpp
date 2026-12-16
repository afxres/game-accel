#include "wire/feedback.h"

namespace ga::wire {
namespace {

void put_u16(std::uint8_t* p, std::uint16_t v) {
  p[0] = static_cast<std::uint8_t>((v >> 8) & 0xffu);
  p[1] = static_cast<std::uint8_t>(v & 0xffu);
}

std::uint16_t get_u16(const std::uint8_t* p) {
  return static_cast<std::uint16_t>((static_cast<std::uint16_t>(p[0]) << 8) |
                                    static_cast<std::uint16_t>(p[1]));
}

void put_u32(std::uint8_t* p, std::uint32_t v) {
  p[0] = static_cast<std::uint8_t>((v >> 24) & 0xffu);
  p[1] = static_cast<std::uint8_t>((v >> 16) & 0xffu);
  p[2] = static_cast<std::uint8_t>((v >> 8) & 0xffu);
  p[3] = static_cast<std::uint8_t>(v & 0xffu);
}

std::uint32_t get_u32(const std::uint8_t* p) {
  return (static_cast<std::uint32_t>(p[0]) << 24) |
         (static_cast<std::uint32_t>(p[1]) << 16) |
         (static_cast<std::uint32_t>(p[2]) << 8) |
         static_cast<std::uint32_t>(p[3]);
}

}  // namespace

void write_feedback(std::uint8_t* dst, const Feedback& f) {
  put_u32(dst, f.blocks);
  put_u32(dst + 4, f.blocks_lost);
  put_u32(dst + 8, f.highest_ok);
  put_u32(dst + 12, f.shards_expected);
  put_u32(dst + 16, f.shards_erased);
  put_u32(dst + 20, f.run_sum);
  put_u16(dst + 24, f.run_count);
  put_u32(dst + 26, f.crit_expected);
  put_u32(dst + 30, f.crit_erased);
  put_u32(dst + 34, f.delivered);
  put_u32(dst + 38, f.crit_delivered);
  put_u16(dst + 42, 0);
}

bool parse_feedback(std::span<const std::uint8_t> in, Feedback* out) {
  if (out == nullptr || in.size() != kFeedbackLen) {
    return false;
  }
  Feedback f;
  f.blocks = get_u32(in.data());
  f.blocks_lost = get_u32(in.data() + 4);
  f.highest_ok = get_u32(in.data() + 8);
  f.shards_expected = get_u32(in.data() + 12);
  f.shards_erased = get_u32(in.data() + 16);
  f.run_sum = get_u32(in.data() + 20);
  f.run_count = get_u16(in.data() + 24);
  f.crit_expected = get_u32(in.data() + 26);
  f.crit_erased = get_u32(in.data() + 30);
  f.delivered = get_u32(in.data() + 34);
  f.crit_delivered = get_u32(in.data() + 38);
  f.reserved = get_u16(in.data() + 42);
  // 保留位非 0 = 未来的版本占用了这些字节. 宁可不认, 也不要误读.
  if (f.reserved != 0) {
    return false;
  }
  // 缺失片多于应有片 = 计数器自相矛盾, 只可能来自伪造或 bug.
  if (f.shards_erased > f.shards_expected) {
    return false;
  }
  if (f.crit_erased > f.crit_expected) {
    return false;
  }
  // 交付数不能超过结算数: 交了的块必然结算过, 反过来不成立 (全丢的块不结算).
  if (f.delivered > f.blocks) {
    return false;
  }
  if (f.blocks_lost > f.blocks) {
    return false;
  }
  *out = f;
  return true;
}

}  // namespace ga::wire
