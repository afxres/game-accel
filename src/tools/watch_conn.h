#pragma once

#include <sys/types.h>

#include <cstdint>
#include <string>
#include <vector>

#include "monitor/monitor.h"
#include "tools/watch_render.h"

// watch 的连接/帧读写与重连状态. 拆出来是为了单测能直接构造 framing 错误,
// 不必启动真实 daemon 或 PTY. 只给 tools/watch.cpp 与单测用, 不是公开 API.
namespace ga::watch {

struct FileStamp {
  bool ok = false;
  dev_t dev = 0;
  ino_t ino = 0;
  off_t size = 0;
  timespec mtim{};
};

std::string base_name(const std::string& path);
std::vector<std::string> discover_sockets();
bool connect_unix(const std::string& path, int* out_fd, std::string* err);
std::string header_build(const monitor::SnapshotHeader& h);
bool header_needs_reexec(const monitor::SnapshotHeader& h,
                         const char* watch_build);
std::string header_mismatch_error(const monitor::SnapshotHeader& h,
                                  const char* watch_build);
// 原始帧: [u32 payload_len][SnapshotHeader][slots...]. 不依赖完整解码.
bool parse_header_bytes(const std::uint8_t* frame, std::size_t len,
                        monitor::SnapshotHeader* out);
std::string self_exe_path();
FileStamp file_stamp(const std::string& path);
bool same_file_stamp(const FileStamp& a, const FileStamp& b);
bool read_exact_timeout(int fd, std::uint8_t* dst, std::size_t n,
                        int timeout_ms);
// 读一帧并尽力回填帧头: 即使 proto/build 不一致或槽位数超限导致 decode
// 失败, hdr_out 仍可用于触发 build mismatch/re-exec 判断.
bool read_one_frame(int fd, monitor::Snapshot* out,
                    monitor::SnapshotHeader* hdr_out, std::string* err,
                    int timeout_ms = 2500);
void reset_history(std::vector<Conn>* conns);
void pump_conn(Conn* c, const char* watch_build, bool paused,
               std::int64_t chart_window_ns);
void try_reconnect(Conn* c, const char* watch_build, bool paused,
                   std::int64_t chart_window_ns);

}  // namespace ga::watch
