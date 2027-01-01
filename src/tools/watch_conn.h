#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "monitor/monitor.h"

// 只给 `ga watch --once` 与单测用的最小 monitor socket 客户端.
namespace ga::watch {

std::string base_name(const std::string& path);
std::vector<std::string> discover_sockets();
bool connect_unix(const std::string& path, int* out_fd, std::string* err);

// 从 fd 读一行 JSON 快照 (直到 '\n'), 校验解码. 不检查版本; 调用方用
// monitor::check_snapshot_version 做严格 build/proto 校验.
bool read_snapshot_line(int fd, monitor::Snapshot* out, std::string* raw_line,
                        std::string* err, int timeout_ms = 2500);

}  // namespace ga::watch
