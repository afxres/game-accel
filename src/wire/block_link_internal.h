#pragma once

#include <cstddef>

#include "crypto/record.h"
#include "fec/shard.h"

namespace ga::wire {

// ga/3 起 record/shard 由外层头的 kind 分流, 片首字节不再可见. 这条断言
// 保留为内层校验: 0x04 不能被任何记录层类型占用, 否则解掩码后两个编号空间
// 又会重叠 — 而那种重叠只会在"某天新增一个记录类型"时以静默误判出现.
static_assert(fec::kFrameShard < 0x10,
              "shard type must stay in shard id range (first byte < 0x10)");
static_assert(fec::kFrameShard != crypto::kRecordData &&
                  fec::kFrameShard != crypto::kRecordPad &&
                  fec::kFrameShard != crypto::kRecordFeedback,
              "shard type collides with a record frame type; rx cannot demux "
              "by first byte");

namespace detail {

inline std::size_t div_ceil(std::size_t a, std::size_t b) {
  return (a + b - 1) / b;
}

}  // namespace detail
}  // namespace ga::wire
