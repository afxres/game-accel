#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

namespace ga::wire {

// 接收侧的观测, 回传给发送侧.
//
// 全部字段是累计计数器而不是瞬时擦除率: 差值让结果与反馈频率无关, 丢一份
// 反馈由下一份自然覆盖, Δ片数还给出证据量. 完整理由与第一版极限环的教训见
// docs/DESIGN.md 的"反馈回传累计计数器, 不回传瞬时丢包率"一节.
struct Feedback {
  // 已结算的块数 (解出 / 认证失败 / 超时放弃, 三种都算). 单调递增.
  std::uint32_t blocks = 0;
  // 其中判定失败的块数.
  std::uint32_t blocks_lost = 0;
  // 已成功交付的最高块号. 用来发现"对端活着但一块也解不出来"这种状态.
  std::uint32_t highest_ok = 0;

  // 累计应有片数 / 累计缺失片数. 两者之比就是 pre-FEC 擦除率,
  // 而且是在"这段时间里实际观测到的"口径下算出来的, 不是某个瞬时值.
  std::uint32_t shards_expected = 0;
  std::uint32_t shards_erased = 0;

  // 累计丢失游程: sum (连续丢失片数) / count (游程条数) = 平均游程.
  // 独立擦除下它的期望是 1/(1-p), 实测超过 1.8 倍即认为擦除成簇.
  std::uint32_t run_sum = 0;
  std::uint16_t run_count = 0;

  // 关键流的累计应有片数 / 缺失片数. 这两个数**不参与控制环**, 只回传用于显示,
  // 但必须回传: 发送侧看不到自己的关键包丢了几个, 而"关键包丢了多少"正是分层
  // 唯一要盯的数. 不带上它, 这个功能就是开着却看不见的.
  //
  // 为什么不和上面那对合并: 关键流的块是 k=1, 它的擦除率只有 0/25/50/75 四档,
  // 与连续流按 k=6 算出来的比例既不同分母也不同分布. 合并成一个比例就不是
  // "两者平均", 而是两者都不成立.
  std::uint32_t crit_expected = 0;
  std::uint32_t crit_erased = 0;

  // 累计**交付**块数 (连续流 / 关键流分开).
  //
  // 这两个数存在的理由只有一个, 但它足够硬: 块级计数器看不见整块全丢.
  // 一片都没到的块既不在 blocks 里, 也不在 blocks_lost 里 — 它在两边的分母
  // 里都不存在. 而"关键包的 4 份全丢"恰好就是这个形状, 于是不回传交付数,
  // 这一层的损失率会永远读到 0, 看起来完美无损.
  //
  // 有了它, 发送侧就能对账: 失块率 = (我封了多少 − 你交了多少) / 我封了多少.
  // 这个口径天然包含全丢的块, 不需要任何"块号缺口归因"— 在共用一条块号序列的
  // 分层里, 缺口归因本来也做不到: 缺口里的编号属于哪一类, 接收侧无从知道.
  // 归因放在发送侧做, 因为它只知道自己封了什么.
  std::uint32_t delivered = 0;
  std::uint32_t crit_delivered = 0;

  // 保留位, 必须为 0. 定长报文的兼容性全靠这里, 而不是靠改长度再让对端去猜.
  std::uint16_t reserved = 0;
};

inline constexpr std::size_t kFeedbackLen = 44;

void write_feedback(std::uint8_t* dst, const Feedback& f);
// 严格解析: 长度必须恰好 44, 保留位必须为 0. 宽松解析在这里没有好处 —
// 未来的版本会用这些字节, 现在放行它们就等于提前把兼容性弄坏了.
bool parse_feedback(std::span<const std::uint8_t> in, Feedback* out);

}  // namespace ga::wire
