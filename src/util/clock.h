#pragma once

#include <chrono>
#include <cstdint>

// 进程内统一的时间来源. 以前 main / cable / monitor hub / watch 各写一份
// steady_clock 换算; 这里只留一份, 语义与单位固定.
namespace ga::util {

inline std::int64_t steady_ns() {
  return std::chrono::duration_cast<std::chrono::nanoseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

inline std::uint64_t steady_ns_u64() {
  return static_cast<std::uint64_t>(steady_ns());
}

inline double steady_ms() {
  return std::chrono::duration<double, std::milli>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

inline std::uint64_t wall_ns() {
  return static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(
          std::chrono::system_clock::now().time_since_epoch())
          .count());
}

}  // namespace ga::util
