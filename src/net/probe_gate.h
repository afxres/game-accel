#pragma once

#include <cstdint>

namespace ga::net {

// rekey 探针的固定窗口配额门.
//
// 服务端会话活着时, 每个外层头解不开的包都要按 rekey 握手试一次: 一次
// cover_frame + mac1 要花 2 次 HKDF, 不设限的话垃圾洪泛就能按包率烧 CPU.
// 旧实现是"一次探测后 50ms 内不再探", 且每个被挡的垃圾包还会把窗口再推后
// 50ms — 每秒 20 个垃圾包卡在每个 50ms 边界上, 就能让合法客户端每 150-400ms
// 重发一次的 INIT 永远被限流跳过, 整轮 rekey 被饿死 (会话不破, 但密钥永不
// 轮换).
//
// 这里改成固定 50ms 窗口的配额: 每个窗口最多 kWindowAttempts 次尝试, 一个
// 垃圾包只花掉一次配额, 不会把整个窗口锁死. 合法 INIT 只要落在还有配额的
// 窗口里就能被看见; 攻击者要把每个窗口的 K 次全抢光才能继续饿死它, 垃圾
// 包率得从 20 个/秒抬到 K*20 个/秒 (=160 个/秒) 以上. 配额仍把最坏探测
// 频率钳在 K*20 次/秒, 洪泛下 CPU 有上界.
class RekeyProbeGate {
 public:
  static constexpr std::int64_t kWindowNs = 50'000'000;
  static constexpr unsigned kWindowAttempts = 8;

  // 是否允许此刻做一次握手探测. 返回 true 时消耗本窗口的一次配额.
  bool allow(std::int64_t now_ns) {
    if (!window_open_ || now_ns < window_start_ns_ ||
        now_ns - window_start_ns_ >= kWindowNs) {
      window_open_ = true;
      window_start_ns_ = now_ns;
      used_ = 0;
    }
    if (used_ >= kWindowAttempts) {
      return false;
    }
    ++used_;
    return true;
  }

 private:
  bool window_open_ = false;
  std::int64_t window_start_ns_ = 0;
  unsigned used_ = 0;
};

}  // namespace ga::net
