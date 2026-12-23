#pragma once

#include <cstddef>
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

}  // namespace ga::fmt
