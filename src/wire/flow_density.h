#pragma once

#include <array>
#include <cstddef>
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
// 短窗聚合字节速率. 用于防止很多条各自"低频稀疏"的大包流合起来绕过
// 关键类的小额优先预算: 单条流节奏没变, 但类别总量已经超过 critical 份额.
struct ByteRateMeter {
  static constexpr std::int64_t kWindowNs = 200'000'000;
  static constexpr int kBuckets = 8;
  static constexpr std::int64_t kBucketNs = kWindowNs / kBuckets;

  ByteRateMeter();

  void clear();
  void note(std::int64_t now_ns, std::size_t bytes);
  double rate_bps(std::int64_t now_ns) const;

 private:
  std::array<std::int64_t, kBuckets> idx_{};
  std::array<std::size_t, kBuckets> bytes_{};
};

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
  bool observe(std::int64_t now_ns, std::int64_t delay_ns);
};

}  // namespace ga::wire
