#pragma once

#include <cstdint>
#include <deque>
#include <mutex>

namespace ga::monitor {

struct ProcSample {
  std::int64_t wall_ns = 0;
  std::int64_t cpu_ns = -1;
  std::uint64_t rss_bytes = 0;
};

// 进程级 CPU/RSS 采样: watch 快照和 [PROC] 周期日志共用, 避免两套口径.
// CPU 按 100% = 1 个核计, 多线程进程可以超过 100%.
class ProcessStats {
 public:
  ProcessStats() = default;

  // log_ms 是日志窗口 (--log-ms), 用于 log_avg_* 的滑动平均.
  void configure(int log_ms);

  // 读取 CLOCK_PROCESS_CPUTIME_ID 与 /proc/self/statm 并记录样本.
  // 距离上次样本不足 50ms 时忽略, 返回 false.
  bool sample(std::int64_t wall_ns);

  // 测试注入入口: 直接记录已读到的累计 CPU 纳秒和 RSS 字节.
  bool add_sample(std::int64_t wall_ns, std::int64_t cpu_ns,
                  std::uint64_t rss_bytes);

  // 实时值: CPU 用最近约 1 秒窗口, RSS 用最新样本.
  double instant_cpu_pct(std::int64_t now_ns) const;
  std::uint64_t current_rss_bytes() const;

  // --log-ms 窗口平均值: 用于 --once --recent-average / [PROC] 日志.
  double log_avg_cpu_pct(std::int64_t now_ns) const;
  std::uint64_t log_avg_rss_bytes(std::int64_t now_ns) const;

 private:
  struct WindowValue {
    double cpu_pct = -1.0;
    std::uint64_t rss_bytes = 0;
  };

  WindowValue window_value(std::int64_t now_ns, std::int64_t window_ns) const;

  mutable std::mutex mu_;
  int log_ms_ = 10000;
  std::deque<ProcSample> samples_;
};

}  // namespace ga::monitor
