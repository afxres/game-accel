#pragma once

#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "monitor/monitor.h"
#include "monitor/process_stats.h"

namespace ga::monitor {

// 进程内共享快照: 服务端每个 worker 写自己的槽, 客户端写槽 0.
// 读写在短互斥里完成, 主循环不碰 socket; watch server 线程只读拷贝.
class MonitorHub {
 public:
  MonitorHub(Role role, std::uint32_t workers, const char* build,
             int sample_ms = 0, int log_ms = 10000);

  void set_meta(const MonitorMeta& meta);
  void publish(std::uint32_t slot, const SlotSnapshot& snapshot);
  void clear(std::uint32_t slot);
  Snapshot snapshot() const;

  // 进程级 CPU/RSS 采样: 只更新 header 字段, 不 bump epoch, 随下一次
  // publish 的快照一起推送 (不做单独快刷新).
  void sample_resources(std::int64_t now_ns);

  // [PROC] 周期日志每进程每个日志周期只打印一次; 多 worker 共享时用 CAS 抢占.
  bool claim_proc_log(std::int64_t now_ns, std::int64_t log_period_ns);

  // [PROC] 周期日志用的 --log-ms 窗口平均值.
  void proc_log_window(std::int64_t now_ns, double* cpu_pct,
                       std::uint64_t* rss_bytes) const;

 private:
  mutable std::mutex mu_;
  SnapshotHeader header_{};
  std::vector<SlotSnapshot> slots_;
  ProcessStats proc_;
  std::atomic<std::int64_t> last_proc_log_ns_{0};
};

// 本地只读 Unix socket 服务. start 失败只返回错误文本, 由调用方打印并继续跑
// 隧道; 线程只负责接受连接与推送最新快照, 不参与数据面.
class WatchServer {
 public:
  WatchServer() = default;
  ~WatchServer();
  WatchServer(const WatchServer&) = delete;
  WatchServer& operator=(const WatchServer&) = delete;

  bool start(MonitorHub* hub, const std::string& path, std::string* err);
  void stop();

 private:
  void run();

  MonitorHub* hub_ = nullptr;
  std::string path_;
  int listen_fd_ = -1;
  std::atomic<bool> stop_{false};
  std::thread thread_;
};

}  // namespace ga::monitor
