#pragma once

#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "monitor/monitor.h"

namespace ga::monitor {

// 进程内共享快照: 服务端每个 worker 写自己的槽, 客户端写槽 0.
// 读写在短互斥里完成, 主循环不碰 socket; watch server 线程只读拷贝.
class MonitorHub {
 public:
  MonitorHub(Role role, std::uint32_t workers, const char* build);

  void publish(std::uint32_t slot, const SlotSnapshot& snapshot);
  void clear(std::uint32_t slot);
  Snapshot snapshot() const;

 private:
  mutable std::mutex mu_;
  SnapshotHeader header_{};
  std::vector<SlotSnapshot> slots_;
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
