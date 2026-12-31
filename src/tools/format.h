#pragma once

#include <cstddef>
#include <cstdint>

namespace ga::fmt {

// 速率单位自适应: < 1 Mbps 写 Kbps, 否则写 Mbps (1 Mbps = 1000 Kbps).
// 面板, 启动日志与离线工具共用这一套, 只保留两个单位, 避免在 B/s, Kbps,
// Mbps, Gbps 之间来回跳. 两种单位都保留两位小数: 单位长度相同, 位数一致时
// 逐行小数点才能对齐.
void bitrate(double mbps, char* out, std::size_t size);

// 日志 RTT: 只输出日志窗口平均值 (窗口 = --log-ms); instant 只作新鲜度闸门,
// 5 秒没有 PONG 时整段写 -, 不展示窗口里的旧值.
void rtt_ms(double instant, double avg, char* out, std::size_t size);

// 单值百分比: 没有样本写 -, 有样本保留两位.
void pct(bool known, double value, char* out, std::size_t size);

// 累计流量格式化: 1024 进制, B/KB/MB/GB/TB/PB 六档自动换算.
// 周期日志的 vol 与 `ga watch` 的累计字节共用, 避免两端口径漂移.
void bytes(std::uint64_t n, char* out, std::size_t size);

}  // namespace ga::fmt
