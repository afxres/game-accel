#pragma once

#include <cstdint>

namespace ga::wire {

// 单条流的发送节奏判定: "攒不攒得起批".
//
// 两种流区别对待:
//  · 从出现起一直发快包的流 (大块流量): 首个短间隔即按密集走;
//  · 已经表现出稀疏节奏的流 (游戏 60Hz): 单次短间隔很常见 (网络排队把两个
//    包挤到一起, 或调度补发), 必须先连续 kDenseConfirm 个短间隔才确认成
//    密集流; 未确认的单个快包仍按关键包直发.
// 确认后在 kDenseHoldNs 的抖动窗内即使偶发一次超过 delay_ns 的间隔, 也仍
// 按密集流走. 同一套判据给块模式的 LayeredSender 与直通模式的 RecordPacer
// 共用, 避免两条路径对"什么算密集流"各说各话.
struct FlowDensity {
  static constexpr int kDenseConfirm = 6;
  static constexpr std::int64_t kDenseHoldNs = 100'000'000;

  bool have_last = false;
  std::int64_t last_ns = 0;
  bool dense_confirmed = false;
  int dense_run = 0;
  std::int64_t dense_until_ns = 0;
  bool sparse_seen = false;

  // 返回这次包是否应按密集流处理. delay_ns <= 0 时永远不判密集.
  bool observe(std::int64_t now_ns, std::int64_t delay_ns) {
    const bool had_last = have_last;
    const std::int64_t gap =
        had_last ? now_ns - last_ns : static_cast<std::int64_t>(1'000'000'000);
    have_last = true;
    last_ns = now_ns;
    bool dense_flow = false;
    if (had_last && delay_ns > 0) {
      if (gap < delay_ns) {
        if (!dense_confirmed) {
          if (++dense_run >= kDenseConfirm) {
            dense_confirmed = true;
            dense_until_ns = now_ns + kDenseHoldNs;
          }
        } else if (now_ns + kDenseHoldNs > dense_until_ns) {
          dense_until_ns = now_ns + kDenseHoldNs;
        }
        dense_flow = dense_confirmed || !sparse_seen;
      } else if (dense_confirmed && now_ns <= dense_until_ns) {
        // 抖动窗内: 保持密集身份, 但不刷新截止时间.
        dense_flow = true;
      } else {
        dense_confirmed = false;
        dense_run = 0;
        sparse_seen = true;
      }
    }
    return dense_flow;
  }
};

}  // namespace ga::wire
