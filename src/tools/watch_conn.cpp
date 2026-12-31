#include "tools/watch_conn.h"

#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "util/clock.h"

namespace ga::watch {

std::string base_name(const std::string& path) {
  std::string p = path;
  while (!p.empty() && p.back() == '/') {
    p.pop_back();
  }
  const std::size_t slash = p.find_last_of('/');
  std::string last = slash == std::string::npos ? p : p.substr(slash + 1);
  if (last == "monitor.sock" && slash != std::string::npos) {
    const std::string parent = p.substr(0, slash);
    const std::size_t ps = parent.find_last_of('/');
    last = ps == std::string::npos ? parent : parent.substr(ps + 1);
  }
  if (last.empty()) {
    return p;
  }
  return last;
}

std::vector<std::string> discover_sockets() {
  std::vector<std::string> out;
  // 自动发现默认扫描 /run; 测试或开发机可用 GA_WATCH_RUN_DIR 指向别的根目录.
  const char* env_dir = std::getenv("GA_WATCH_RUN_DIR");
  const std::string base =
      env_dir != nullptr && env_dir[0] != '\0' ? env_dir : "/run";
  DIR* dir = ::opendir(base.c_str());
  if (dir == nullptr) {
    return out;
  }
  while (const dirent* ent = ::readdir(dir)) {
    const std::string name = ent->d_name;
    if (name.rfind("ga-", 0) != 0) {
      continue;
    }
    const std::string path = base + "/" + name + "/monitor.sock";
    struct stat st{};
    if (::stat(path.c_str(), &st) == 0 && S_ISSOCK(st.st_mode)) {
      out.push_back(path);
    }
  }
  ::closedir(dir);
  std::sort(out.begin(), out.end());
  return out;
}

bool connect_unix(const std::string& path, int* out_fd, std::string* err) {
  if (path.empty() || path.size() >= sizeof(sockaddr_un::sun_path) - 1) {
    *err = "socket path must be 1..107 bytes";
    return false;
  }
  const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    *err = std::string("socket: ") + std::strerror(errno);
    return false;
  }
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  std::memcpy(addr.sun_path, path.c_str(), path.size() + 1);
  if (::connect(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) !=
      0) {
    *err = std::string("connect ") + path + ": " + std::strerror(errno);
    ::close(fd);
    return false;
  }
  const int flags = ::fcntl(fd, F_GETFL, 0);
  if (flags >= 0) {
    (void)::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
  }
  *out_fd = fd;
  return true;
}

std::string header_build(const monitor::SnapshotHeader& h) {
  char b[monitor::kBuildMax + 1] = {};
  std::memcpy(b, h.build, monitor::kBuildMax);
  return b;
}

// 协议版本或 build id 不一致都视为"对端不是本端这版": 解码器会在 proto
// 校验处直接失败, 所以必须在 decode 之前从原始帧头识别, 否则旧 watch 永远
// 走不到 build_mismatch 分支 (不 re-exec, 只反复重连报 protocol mismatch).
bool header_needs_reexec(const monitor::SnapshotHeader& h,
                         const char* watch_build) {
  if (h.magic != monitor::kMagic) {
    return false;
  }
  if (h.proto != monitor::kProtoVersion) {
    return true;
  }
  return watch_build != nullptr && header_build(h) != watch_build;
}

std::string header_mismatch_error(const monitor::SnapshotHeader& h,
                                  const char* watch_build) {
  std::string out =
      "build mismatch: daemon build " + header_build(h) + ", watch build " +
      (watch_build != nullptr ? std::string(watch_build) : std::string("?"));
  if (h.proto != monitor::kProtoVersion) {
    out += " (protocol daemon " + std::to_string(h.proto) + ", watch " +
           std::to_string(monitor::kProtoVersion) + ")";
  }
  return out;
}

// 原始帧: [u32 payload_len][SnapshotHeader][slots...]. 不依赖完整解码.
bool parse_header_bytes(const std::uint8_t* frame, std::size_t len,
                        monitor::SnapshotHeader* out) {
  if (len < sizeof(std::uint32_t) + sizeof(monitor::SnapshotHeader)) {
    return false;
  }
  std::memcpy(out, frame + sizeof(std::uint32_t),
              sizeof(monitor::SnapshotHeader));
  return out->magic == monitor::kMagic;
}

std::string self_exe_path() {
  std::array<char, 4096> buf{};
  const ssize_t n = ::readlink("/proc/self/exe", buf.data(), buf.size() - 1);
  if (n <= 0) {
    return {};
  }
  return std::string(buf.data(), static_cast<std::size_t>(n));
}

FileStamp file_stamp(const std::string& path) {
  FileStamp out;
  struct stat st{};
  if (path.empty() || ::stat(path.c_str(), &st) != 0) {
    return out;
  }
  out.ok = true;
  out.dev = st.st_dev;
  out.ino = st.st_ino;
  out.size = st.st_size;
  out.mtim = st.st_mtim;
  return out;
}

bool same_file_stamp(const FileStamp& a, const FileStamp& b) {
  return a.ok && b.ok && a.dev == b.dev && a.ino == b.ino && a.size == b.size &&
         a.mtim.tv_sec == b.mtim.tv_sec && a.mtim.tv_nsec == b.mtim.tv_nsec;
}

bool read_exact_timeout(int fd, std::uint8_t* dst, std::size_t n,
                        int timeout_ms) {
  std::size_t off = 0;
  const std::int64_t deadline =
      ga::util::steady_ns() + static_cast<std::int64_t>(timeout_ms) * 1'000'000;
  while (off < n) {
    const std::int64_t left = deadline - ga::util::steady_ns();
    if (left <= 0) {
      return false;
    }
    pollfd p{fd, POLLIN, 0};
    const int ms = static_cast<int>(
        std::min<std::int64_t>((left + 999'999) / 1'000'000, 1000));
    const int rc = ::poll(&p, 1, ms);
    if (rc < 0 && errno == EINTR) {
      continue;
    }
    if (rc <= 0 || (p.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
      return false;
    }
    const ssize_t got = ::recv(fd, dst + off, n - off, 0);
    if (got > 0) {
      off += static_cast<std::size_t>(got);
      continue;
    }
    if (got < 0 &&
        (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
      continue;
    }
    return false;
  }
  return true;
}

// 读一帧并尽力回填帧头: 即使 proto/build 不一致或槽位数超限导致 decode
// 失败, hdr_out 仍可用于触发 build mismatch/re-exec 判断.
bool read_one_frame(int fd, monitor::Snapshot* out,
                    monitor::SnapshotHeader* hdr_out, std::string* err,
                    int timeout_ms) {
  if (hdr_out != nullptr) {
    *hdr_out = monitor::SnapshotHeader{};
  }
  std::uint8_t prefix[4] = {};
  if (!read_exact_timeout(fd, prefix, sizeof(prefix), timeout_ms)) {
    *err = "timeout waiting for snapshot";
    return false;
  }
  std::uint32_t payload = 0;
  std::memcpy(&payload, prefix, sizeof(payload));
  if (payload < sizeof(monitor::SnapshotHeader)) {
    *err = "bad frame length";
    return false;
  }
  std::uint8_t hdr_buf[sizeof(monitor::SnapshotHeader)] = {};
  if (!read_exact_timeout(fd, hdr_buf, sizeof(hdr_buf), timeout_ms)) {
    *err = "truncated snapshot frame";
    return false;
  }
  if (hdr_out != nullptr) {
    std::memcpy(hdr_out, hdr_buf, sizeof(*hdr_out));
  }
  const std::uint64_t rest =
      static_cast<std::uint64_t>(payload) - sizeof(monitor::SnapshotHeader);
  const std::uint64_t max_rest =
      static_cast<std::uint64_t>(monitor::kMaxWorkers) *
      sizeof(monitor::SlotSnapshot);
  if (rest > max_rest) {
    *err = "bad frame length";
    return false;
  }
  std::vector<std::uint8_t> wire(4 + static_cast<std::size_t>(payload));
  std::memcpy(wire.data(), prefix, sizeof(prefix));
  std::memcpy(wire.data() + sizeof(prefix), hdr_buf, sizeof(hdr_buf));
  if (rest > 0 &&
      !read_exact_timeout(fd, wire.data() + sizeof(prefix) + sizeof(hdr_buf),
                          static_cast<std::size_t>(rest), timeout_ms)) {
    *err = "truncated snapshot frame";
    return false;
  }
  return monitor::decode_snapshot(wire, out, err);
}

void apply_snapshot(Conn* c, const monitor::Snapshot& snap, bool paused,
                    std::int64_t chart_window_ns) {
  // 暂停时冻结已有画面; 还没拿到第一份快照时仍收下, 避免暂停在 waiting.
  if (paused && c->have) {
    return;
  }
  c->snap = snap;
  c->have = true;
  c->last_rx_ns = ga::util::steady_ns();
  const std::size_t n =
      std::min<std::size_t>(snap.slots.size(), c->history.size());
  for (std::size_t i = 0; i < n; ++i) {
    const monitor::SlotSnapshot& sl = snap.slots[i];
    if (sl.active == 0) {
      continue;
    }
    ChartSample cs;
    // sampled_ns 是 daemon 采样时刻 (同机 CLOCK_MONOTONIC), 用它避免把
    // watch 读到帧的到达抖动带进横轴; 老帧没带时间时回退到本地到达时刻.
    cs.t_ns = sl.sampled_ns > 0 ? sl.sampled_ns : c->last_rx_ns;
    cs.link_mbps = sl.link_rate_bps / 1e6;
    cs.tcp_mbps = sl.tcp_budget_bps / 1e6;
    cs.udp_cap_mbps = sl.udp_cap_bps / 1e6;
    cs.up_mbps = direction_up(snap.header, sl);
    cs.down_mbps = direction_down(snap.header, sl);
    cs.rtt_ms = sl.rtt_ms;
    cs.rtt_base_ms = sl.rtt_base_ms;
    cs.rtt_thr_ms = sl.rtt_thr_ms;
    cs.ploss_pct = sl.ploss_pct;
    cs.closs_pct = sl.closs_pct;
    cs.hbloss_pct = sl.hbloss_pct;
    cs.peer_ploss_pct = sl.peer_ploss_pct;
    cs.peer_closs_pct = sl.peer_closs_pct;
    cs.peer_hbloss_pct = sl.peer_hbloss_pct;
    append_chart_sample(&c->history[i], cs, chart_window_ns);
  }
}

void reset_history(std::vector<Conn>* conns) {
  for (Conn& c : *conns) {
    for (auto& h : c.history) {
      h.clear();
    }
  }
}

void close_conn(Conn* c, const std::string& why) {
  if (c->fd >= 0) {
    ::close(c->fd);
    c->fd = -1;
  }
  if (!why.empty()) {
    c->err = why;
  }
}

void pump_conn(Conn* c, const char* watch_build, bool paused,
               std::int64_t chart_window_ns) {
  if (c->fd < 0) {
    return;
  }
  std::uint8_t tmp[4096];
  for (;;) {
    const ssize_t n = ::recv(c->fd, tmp, sizeof(tmp), MSG_DONTWAIT);
    if (n > 0) {
      c->buf.insert(c->buf.end(), tmp, tmp + n);
      if (c->buf.size() > 1'000'000) {
        close_conn(c, "frame buffer overflow");
        return;
      }
      continue;
    }
    if (n == 0) {
      close_conn(c, "daemon closed socket");
      return;
    }
    if (errno == EINTR) {
      continue;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      break;
    }
    close_conn(c, std::string("recv: ") + std::strerror(errno));
    return;
  }
  for (;;) {
    const std::int32_t total = monitor::peek_frame_total(c->buf);
    if (total == 0) {
      return;
    }
    if (total < 0) {
      // 可能是未来结构体变大超过本端旧上限: 先看原始帧头能否识别出对端
      // 是另一版, 能识别就置 build_mismatch 交给主循环 re-exec.
      monitor::SnapshotHeader hdr{};
      if (parse_header_bytes(c->buf.data(), c->buf.size(), &hdr)) {
        if (header_needs_reexec(hdr, watch_build)) {
          c->build_mismatch = true;
          c->have = false;
          close_conn(c, header_mismatch_error(hdr, watch_build));
          return;
        }
        close_conn(c, "bad frame length");
        return;
      }
      if (c->buf.size() <
          sizeof(std::uint32_t) + sizeof(monitor::SnapshotHeader)) {
        return;  // 等帧头到齐再判断
      }
      close_conn(c, "bad frame length");
      return;
    }
    if (c->buf.size() < static_cast<std::size_t>(total)) {
      return;
    }
    monitor::Snapshot snap;
    std::string err;
    const std::span<const std::uint8_t> wire(c->buf.data(),
                                             static_cast<std::size_t>(total));
    if (!monitor::decode_snapshot(wire, &snap, &err)) {
      monitor::SnapshotHeader hdr{};
      if (parse_header_bytes(c->buf.data(), static_cast<std::size_t>(total),
                             &hdr) &&
          header_needs_reexec(hdr, watch_build)) {
        c->build_mismatch = true;
        c->have = false;
        close_conn(c, header_mismatch_error(hdr, watch_build));
      } else {
        close_conn(c, err);
      }
      return;
    }
    if (header_needs_reexec(snap.header, watch_build)) {
      c->build_mismatch = true;
      c->have = false;
      close_conn(c, header_mismatch_error(snap.header, watch_build));
      return;
    }
    c->build_mismatch = false;
    apply_snapshot(c, snap, paused, chart_window_ns);
    c->buf.erase(c->buf.begin(), c->buf.begin() + total);
  }
}

void try_reconnect(Conn* c, const char* watch_build, bool paused,
                   std::int64_t chart_window_ns) {
  const std::int64_t now = ga::util::steady_ns();
  if (c->fd >= 0 || now < c->next_retry_ns) {
    return;
  }
  c->next_retry_ns = now + 1'000'000'000;
  int fd = -1;
  std::string err;
  if (!connect_unix(c->path, &fd, &err)) {
    c->err = err;
    return;
  }
  monitor::Snapshot snap;
  monitor::SnapshotHeader hdr{};
  if (!read_one_frame(fd, &snap, &hdr, &err)) {
    ::close(fd);
    if (header_needs_reexec(hdr, watch_build)) {
      c->build_mismatch = true;
      c->have = false;
      c->err = header_mismatch_error(hdr, watch_build);
    } else {
      c->err = err;
    }
    return;
  }
  if (header_needs_reexec(snap.header, watch_build)) {
    ::close(fd);
    c->build_mismatch = true;
    c->have = false;
    c->err = header_mismatch_error(snap.header, watch_build);
    return;
  }
  c->fd = fd;
  c->buf.clear();
  c->build_mismatch = false;
  c->err.clear();
  apply_snapshot(c, snap, paused, chart_window_ns);
}

}  // namespace ga::watch
