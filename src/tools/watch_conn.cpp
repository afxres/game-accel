#include "tools/watch_conn.h"

#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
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

bool read_snapshot_line(int fd, monitor::Snapshot* out, std::string* raw_line,
                        std::string* err, int timeout_ms) {
  const std::int64_t deadline =
      ga::util::steady_ns() + static_cast<std::int64_t>(timeout_ms) * 1'000'000;
  std::string line;
  for (;;) {
    const std::int64_t left = deadline - ga::util::steady_ns();
    if (left <= 0) {
      *err = "timeout waiting for snapshot";
      return false;
    }
    pollfd p{fd, POLLIN, 0};
    const int ms = static_cast<int>(
        std::min<std::int64_t>((left + 999'999) / 1'000'000, 1000));
    const int rc = ::poll(&p, 1, ms);
    if (rc < 0 && errno == EINTR) {
      continue;
    }
    if (rc < 0) {
      *err = std::string("poll: ") + std::strerror(errno);
      return false;
    }
    if (rc == 0) {
      continue;
    }
    char buf[4096];
    const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
    if (n > 0) {
      line.append(buf, static_cast<std::size_t>(n));
      const std::size_t nl = line.find('\n');
      if (nl != std::string::npos) {
        line.resize(nl);
        if (raw_line != nullptr) {
          *raw_line = line;
        }
        return monitor::decode_snapshot(line, out, err);
      }
      if (line.size() > monitor::kMaxSnapshotJsonBytes) {
        *err = "snapshot line too long";
        return false;
      }
      continue;
    }
    if (n == 0) {
      *err = "daemon closed socket";
      return false;
    }
    if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
      continue;
    }
    *err = std::string("recv: ") + std::strerror(errno);
    return false;
  }
}

}  // namespace ga::watch
