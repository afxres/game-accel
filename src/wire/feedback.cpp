#include "wire/feedback.h"

#include "util/bytes.h"

namespace ga::wire {
namespace {

using ga::util::get_u32;
using ga::util::get_u64;
using ga::util::put_u32;
using ga::util::put_u64;

}  // namespace

void write_feedback(std::uint8_t* dst, const Feedback& f) {
  put_u32(dst, f.sent_through);
  put_u32(dst + 4, f.settled_through);
  put_u32(dst + 8, f.history_floor);
  put_u32(dst + 12, f.blocks);
  put_u32(dst + 16, f.blocks_lost);
  put_u32(dst + 20, f.delivered);
  put_u32(dst + 24, f.crit_delivered);
  put_u64(dst + 28, f.shards_expected);
  put_u64(dst + 36, f.shards_erased);
  put_u64(dst + 44, f.crit_expected);
  put_u64(dst + 52, f.crit_erased);
  put_u64(dst + 60, f.run_sum);
  put_u64(dst + 68, f.run_count);
}

bool parse_feedback(std::span<const std::uint8_t> in, Feedback* out) {
  if (out == nullptr || in.size() != kFeedbackLen) {
    return false;
  }
  Feedback f;
  f.sent_through = get_u32(in.data());
  f.settled_through = get_u32(in.data() + 4);
  f.history_floor = get_u32(in.data() + 8);
  f.blocks = get_u32(in.data() + 12);
  f.blocks_lost = get_u32(in.data() + 16);
  f.delivered = get_u32(in.data() + 20);
  f.crit_delivered = get_u32(in.data() + 24);
  f.shards_expected = get_u64(in.data() + 28);
  f.shards_erased = get_u64(in.data() + 36);
  f.crit_expected = get_u64(in.data() + 44);
  f.crit_erased = get_u64(in.data() + 52);
  f.run_sum = get_u64(in.data() + 60);
  f.run_count = get_u64(in.data() + 68);
  // 缺失片多于应有片 = 计数器自相矛盾, 只可能来自伪造或 bug.
  if (f.shards_erased > f.shards_expected) {
    return false;
  }
  if (f.crit_erased > f.crit_expected) {
    return false;
  }
  if (f.blocks_lost > f.blocks || f.delivered != f.blocks - f.blocks_lost ||
      f.run_count > f.run_sum || f.run_sum > f.shards_erased) {
    return false;
  }
  *out = f;
  return true;
}

}  // namespace ga::wire
