#pragma once

#include <cstdint>

namespace ga::net {

// rekey 探针的固定窗口配额门.
//
// 服务端对每个外层头解不开的包按 rekey 握手试一次 (一次 cover_frame + mac1
// 要 2 次 HKDF), 固定 50ms 窗口内最多 kWindowAttempts 次尝试, 既不让垃圾流
// 锁死整个窗口饿死合法 INIT, 也给洪泛下的探测频率封顶. 推导与旧实现的教训见
// docs/DESIGN.md 的"已做: rekey 探针改为固定窗口配额"一节.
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
