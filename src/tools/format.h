#pragma once

#include <cstddef>
#include <cstdint>
#include <cstdio>

namespace ga::fmt {

// 速率单位自适应: < 1 Mbps 写 Kbps, 否则写 Mbps (1 Mbps = 1000 Kbps).
// 面板, 启动日志与离线工具共用这一套, 只保留两个单位, 避免在 B/s, Kbps,
// Mbps, Gbps 之间来回跳. 两种单位都保留两位小数: 单位长度相同, 位数一致时
// 逐行小数点才能对齐.
inline void bitrate(double mbps, char* out, std::size_t size) {
  if (mbps < 0.0) {
    mbps = 0.0;
  }
  if (mbps < 1.0) {
    std::snprintf(out, size, "%.2fKbps", mbps * 1000.0);
  } else {
    std::snprintf(out, size, "%.2fMbps", mbps);
  }
}

// 累计流量格式化: 1024 进制, B/KB/MB/GB/TB/PB 六档自动换算.
// 周期日志的 vol 与 `ga watch` 的累计字节共用, 避免两端口径漂移.
inline void bytes(std::uint64_t n, char* out, std::size_t size) {
  constexpr double kKb = 1024.0;
  constexpr double kMb = kKb * 1024.0;
  constexpr double kGb = kMb * 1024.0;
  constexpr double kTb = kGb * 1024.0;
  constexpr double kPb = kTb * 1024.0;
  const double v = static_cast<double>(n);
  if (v < kKb) {
    std::snprintf(out, size, "%lluB", static_cast<unsigned long long>(n));
  } else if (v < kMb) {
    std::snprintf(out, size, "%.1fKB", v / kKb);
  } else if (v < kGb) {
    std::snprintf(out, size, "%.1fMB", v / kMb);
  } else if (v < kTb) {
    std::snprintf(out, size, "%.2fGB", v / kGb);
  } else if (v < kPb) {
    std::snprintf(out, size, "%.2fTB", v / kTb);
  } else {
    std::snprintf(out, size, "%.2fPB", v / kPb);
  }
}

}  // namespace ga::fmt
