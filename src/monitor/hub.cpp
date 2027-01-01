#include "monitor/hub.h"

#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <limits>
#include <vector>

#include "util/clock.h"

namespace ga::monitor {
namespace {

bool send_all(int fd, const std::string& data) {
  std::size_t off = 0;
  while (off < data.size()) {
    const ssize_t n =
        ::send(fd, data.data() + off, data.size() - off, MSG_NOSIGNAL);
    if (n > 0) {
      off += static_cast<std::size_t>(n);
      continue;
    }
    if (n < 0 && errno == EINTR) {
      continue;
    }
    return false;
  }
  return true;
}

}  // namespace

MonitorHub::MonitorHub(Role role, std::uint32_t workers, const char* build,
                       int sample_ms, int log_ms) {
  if (workers < 1) {
    workers = 1;
  }
  if (workers > kMaxWorkers) {
    workers = kMaxWorkers;
  }
  header_.role = static_cast<std::uint32_t>(role);
  header_.workers = workers;
  header_.pid = static_cast<std::int32_t>(::getpid());
  header_.magic = kMagic;
  header_.proto = kProtoVersion;
  header_.sample_ms = sample_ms > 0 ? static_cast<std::uint32_t>(sample_ms) : 0;
  header_.start_ns = ga::util::steady_ns();
  header_.sampled_ns = header_.start_ns;
  header_.start_wall_ms =
      static_cast<std::int64_t>(ga::util::wall_ns() / 1'000'000ULL);
  header_.sampled_wall_ms = header_.start_wall_ms;
  if (build != nullptr) {
    std::snprintf(header_.build, sizeof(header_.build), "%s", build);
  }
  slots_.assign(workers, SlotSnapshot{});
  proc_.configure(log_ms);
  sample_resources(header_.start_ns);
}

void MonitorHub::set_meta(const MonitorMeta& meta) {
  std::lock_guard<std::mutex> lock(mu_);
  header_.instance = meta.instance;
  header_.peer = meta.peer;
  header_.socks5_bind = meta.socks5_bind;
  header_.tcp_enabled = meta.tcp_enabled;
  header_.socks5_port = meta.socks5_port;
  header_.listen_port = meta.listen_port;
}

void MonitorHub::sample_resources(std::int64_t now_ns) {
  if (!proc_.sample(now_ns)) {
    return;
  }
  const double instant_cpu = proc_.instant_cpu_pct(now_ns);
  const std::uint64_t rss = proc_.current_rss_bytes();
  const double log_cpu = proc_.log_avg_cpu_pct(now_ns);
  const std::uint64_t log_rss = proc_.log_avg_rss_bytes(now_ns);
  std::lock_guard<std::mutex> lock(mu_);
  header_.cpu_pct = instant_cpu;
  header_.rss_bytes = rss;
  header_.cpu_log_avg_pct = log_cpu;
  header_.rss_log_avg_bytes = log_rss;
}

bool MonitorHub::claim_proc_log(std::int64_t now_ns,
                                std::int64_t log_period_ns) {
  const std::int64_t period = log_period_ns > 0 ? log_period_ns : 1;
  std::int64_t prev = last_proc_log_ns_.load(std::memory_order_relaxed);
  if (prev != 0 && now_ns - prev < period * 3 / 4) {
    return false;
  }
  return last_proc_log_ns_.compare_exchange_strong(prev, now_ns,
                                                   std::memory_order_relaxed);
}

void MonitorHub::proc_log_window(std::int64_t now_ns, double* cpu_pct,
                                 std::uint64_t* rss_bytes) const {
  if (cpu_pct != nullptr) {
    *cpu_pct = proc_.log_avg_cpu_pct(now_ns);
  }
  if (rss_bytes != nullptr) {
    *rss_bytes = proc_.log_avg_rss_bytes(now_ns);
  }
}

void MonitorHub::publish(std::uint32_t slot,
                         const SlotSnapshot& slot_snapshot) {
  std::lock_guard<std::mutex> lock(mu_);
  if (slot >= slots_.size()) {
    return;
  }
  SlotSnapshot next = slot_snapshot;
  next.active = 1;
  next.seq = ++slots_[slot].seq;
  if (next.sampled_ns <= 0) {
    next.sampled_ns = ga::util::steady_ns();
  }
  slots_[slot] = next;
  header_.sampled_ns = ga::util::steady_ns();
  header_.sampled_wall_ms =
      static_cast<std::int64_t>(ga::util::wall_ns() / 1'000'000ULL);
  ++header_.epoch;
}

void MonitorHub::clear(std::uint32_t slot) {
  std::lock_guard<std::mutex> lock(mu_);
  if (slot >= slots_.size() || slots_[slot].active == 0) {
    return;
  }
  slots_[slot] = SlotSnapshot{};
  header_.sampled_ns = ga::util::steady_ns();
  header_.sampled_wall_ms =
      static_cast<std::int64_t>(ga::util::wall_ns() / 1'000'000ULL);
  ++header_.epoch;
}

Snapshot MonitorHub::snapshot() const {
  std::lock_guard<std::mutex> lock(mu_);
  Snapshot out;
  out.header = header_;
  out.slots = slots_;
  return out;
}

WatchServer::~WatchServer() { stop(); }

bool WatchServer::start(MonitorHub* hub, const std::string& path,
                        std::string* err) {
  if (hub == nullptr) {
    if (err != nullptr) {
      *err = "monitor hub is null";
    }
    return false;
  }
  if (path.empty() || path.size() >= sizeof(sockaddr_un::sun_path) - 1) {
    if (err != nullptr) {
      *err = "socket path must be 1..107 bytes";
    }
    return false;
  }
  stop();
  stop_.store(false);
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  std::memcpy(addr.sun_path, path.c_str(), path.size() + 1);
  if (::unlink(path.c_str()) != 0 && errno != ENOENT) {
    if (err != nullptr) {
      *err = std::string("unlink ") + path + ": " + std::strerror(errno);
    }
    return false;
  }
  const int fd =
      ::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    if (err != nullptr) {
      *err = std::string("socket: ") + std::strerror(errno);
    }
    return false;
  }
  if (::bind(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
    if (err != nullptr) {
      *err = std::string("bind ") + path + ": " + std::strerror(errno);
    }
    ::close(fd);
    return false;
  }
  (void)::chmod(path.c_str(), 0660);
  if (::listen(fd, 8) != 0) {
    if (err != nullptr) {
      *err = std::string("listen ") + path + ": " + std::strerror(errno);
    }
    ::close(fd);
    ::unlink(path.c_str());
    return false;
  }
  hub_ = hub;
  path_ = path;
  listen_fd_ = fd;
  thread_ = std::thread([this] { run(); });
  return true;
}

void WatchServer::run() {
  std::vector<int> clients;
  std::string wire;
  std::uint32_t sent_epoch = std::numeric_limits<std::uint32_t>::max();
  std::int64_t last_proc_sample_ns = 0;

  while (!stop_.load()) {
    const std::int64_t now_ns = ga::util::steady_ns();
    if (now_ns - last_proc_sample_ns >= 500'000'000LL) {
      hub_->sample_resources(now_ns);
      last_proc_sample_ns = now_ns;
    }
    const Snapshot snap = hub_->snapshot();
    bool broadcast = false;
    if (snap.header.epoch != sent_epoch) {
      wire = encode_snapshot(snap);
      sent_epoch = snap.header.epoch;
      broadcast = true;
    }

    std::vector<pollfd> fds;
    fds.reserve(1 + clients.size());
    fds.push_back(pollfd{listen_fd_, POLLIN, 0});
    for (const int cfd : clients) {
      fds.push_back(pollfd{cfd, POLLIN, 0});
    }
    const int rc = ::poll(fds.data(), fds.size(), 100);
    if (rc < 0 && errno != EINTR) {
      break;
    }

    if (rc > 0 && (fds[0].revents & POLLIN) != 0) {
      for (;;) {
        const int cfd = ::accept4(listen_fd_, nullptr, nullptr,
                                  SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (cfd < 0) {
          break;
        }
        if (clients.size() >= 16) {
          ::close(cfd);
          continue;
        }
        if (!broadcast && !wire.empty() && !send_all(cfd, wire)) {
          ::close(cfd);
          continue;
        }
        clients.push_back(cfd);
      }
    }

    std::vector<int> kept;
    kept.reserve(clients.size());
    for (std::size_t i = 0; i < clients.size(); ++i) {
      const int cfd = clients[i];
      bool drop = false;
      if (rc > 0 && i + 1 < fds.size() &&
          (fds[i + 1].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
        drop = true;
      }
      if (!drop && rc > 0 && i + 1 < fds.size() &&
          (fds[i + 1].revents & POLLIN) != 0) {
        std::uint8_t drain[64];
        const ssize_t n = ::recv(cfd, drain, sizeof(drain), MSG_DONTWAIT);
        if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK &&
                       errno != EINTR)) {
          drop = true;
        }
      }
      if (!drop && broadcast && !wire.empty() && !send_all(cfd, wire)) {
        drop = true;
      }
      if (drop) {
        ::close(cfd);
      } else {
        kept.push_back(cfd);
      }
    }
    clients.swap(kept);
  }

  for (const int cfd : clients) {
    ::close(cfd);
  }
  if (listen_fd_ >= 0) {
    ::close(listen_fd_);
    listen_fd_ = -1;
  }
}

void WatchServer::stop() {
  stop_.store(true);
  if (thread_.joinable()) {
    thread_.join();
  }
  if (!path_.empty()) {
    ::unlink(path_.c_str());
    path_.clear();
  }
}

}  // namespace ga::monitor
