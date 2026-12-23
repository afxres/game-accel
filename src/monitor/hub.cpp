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

namespace ga::monitor {
namespace {

std::int64_t now_ns() {
  return std::chrono::duration_cast<std::chrono::nanoseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

bool send_all(int fd, const std::vector<std::uint8_t>& data) {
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

MonitorHub::MonitorHub(Role role, std::uint32_t workers, const char* build) {
  if (workers < 1) {
    workers = 1;
  }
  if (workers > kMaxWorkers) {
    workers = kMaxWorkers;
  }
  header_.role = static_cast<std::uint32_t>(role);
  header_.workers = workers;
  header_.pid = static_cast<std::int32_t>(::getpid());
  header_.start_ns = now_ns();
  header_.sampled_ns = header_.start_ns;
  if (build != nullptr) {
    std::snprintf(header_.build, sizeof(header_.build), "%s", build);
  }
  slots_.assign(workers, SlotSnapshot{});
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
    next.sampled_ns = now_ns();
  }
  slots_[slot] = next;
  header_.sampled_ns = now_ns();
  ++header_.epoch;
}

void MonitorHub::clear(std::uint32_t slot) {
  std::lock_guard<std::mutex> lock(mu_);
  if (slot >= slots_.size() || slots_[slot].active == 0) {
    return;
  }
  slots_[slot] = SlotSnapshot{};
  header_.sampled_ns = now_ns();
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
  std::vector<std::uint8_t> wire;
  std::uint32_t sent_epoch = std::numeric_limits<std::uint32_t>::max();

  while (!stop_.load()) {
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
