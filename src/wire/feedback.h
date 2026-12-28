#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

namespace ga::wire {

// 接收侧的观测, 回传给发送侧.
//
// 观测字段是累计值: 丢一份反馈由下一份覆盖, Δ片数还给出证据量. 见
// docs/DESIGN.md 的"反馈回传累计计数器, 不回传瞬时丢包率"一节.
struct Feedback {
  // 按类排他边界. 本端已处理完 sent_through_* 之前该类的所有待发片;
  // 接收计数器只累加 settled_through_* 之前该类的块. 边界按同一会话的
  // 块号, 不依赖时钟同步; 两类分开后一个慢 stream 块不会拖住 critical.
  std::uint32_t sent_through_stream = 0;
  std::uint32_t sent_through_critical = 0;
  std::uint32_t settled_through_stream = 0;
  std::uint32_t settled_through_critical = 0;
  // 若观测历史曾溢出, 跨过这一位置的区间没有完整的观测.
  std::uint32_t history_floor = 0;

  // 接收侧见过且已结算的 stream 块 (成功 / 认证失败 / 超时).
  std::uint32_t blocks = 0;
  std::uint32_t blocks_lost = 0;
  std::uint32_t delivered = 0;
  std::uint32_t crit_delivered = 0;

  // 见过的块中, 期望片数减去缺片数就是实际接收的唯一片数.
  std::uint64_t shards_expected = 0;
  std::uint64_t shards_erased = 0;
  std::uint64_t crit_expected = 0;
  std::uint64_t crit_erased = 0;
  // 结算时在块内按片序号数连续缺片.
  std::uint64_t run_sum = 0;
  std::uint64_t run_count = 0;
};

inline constexpr std::size_t kFeedbackLen = 84;
inline constexpr std::size_t kFeedbackHistoryBlocks = 8192;

void write_feedback(std::uint8_t* dst, const Feedback& f);
bool parse_feedback(std::span<const std::uint8_t> in, Feedback* out);

}  // namespace ga::wire
