#include "net/udp_socket.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <unistd.h>

#include <cerrno>
#include <charconv>
#include <cstring>

namespace ga::net {

UdpSocket::~UdpSocket() {
  if (fd_ >= 0) {
    ::close(fd_);
  }
}

UdpSocket::UdpSocket(UdpSocket&& other) noexcept
    : fd_(other.fd_), family_(other.family_) {
  other.fd_ = -1;
  other.family_ = AF_UNSPEC;
}

UdpSocket& UdpSocket::operator=(UdpSocket&& other) noexcept {
  if (this != &other) {
    if (fd_ >= 0) {
      ::close(fd_);
    }
    fd_ = other.fd_;
    family_ = other.family_;
    other.fd_ = -1;
    other.family_ = AF_UNSPEC;
  }
  return *this;
}

bool UdpSocket::bind(uint16_t port, const std::string& addr) {
  sockaddr_storage ss{};
  if (!parse_ip_literal(addr, port, &ss)) {
    errno = EINVAL;
    return false;
  }
  const int family = ss.ss_family;
  if (fd_ >= 0 && family_ != family) {
    ::close(fd_);
    fd_ = -1;
    family_ = AF_UNSPEC;
  }
  if (fd_ < 0) {
    fd_ = ::socket(family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd_ < 0) {
      return false;
    }
    family_ = family;
    if (family == AF_INET6) {
      // 出口流表按地址族分 socket; 不接收 v4-mapped, 否则 ::ffff:127.0.0.1
      // 这类对端会绕过按族判定的回环绑定与流重建逻辑.
      int one = 1;
      ::setsockopt(fd_, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
    }
  }

  // SO_REUSEADDR only; we never want SO_REUSEPORT here because two carriers
  // must not silently share the same port.
  int one = 1;
  ::setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

  const socklen_t len =
      family == AF_INET6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in);
  return ::bind(fd_, reinterpret_cast<const sockaddr*>(&ss), len) == 0;
}

void UdpSocket::set_buffers(int rcvbuf_bytes, int sndbuf_bytes) {
  if (fd_ < 0) {
    return;
  }
  if (rcvbuf_bytes > 0) {
    ::setsockopt(fd_, SOL_SOCKET, SO_RCVBUF, &rcvbuf_bytes,
                 sizeof(rcvbuf_bytes));
  }
  if (sndbuf_bytes > 0) {
    ::setsockopt(fd_, SOL_SOCKET, SO_SNDBUF, &sndbuf_bytes,
                 sizeof(sndbuf_bytes));
  }
}

ssize_t UdpSocket::recv(std::span<uint8_t> buf, sockaddr_storage* peer,
                        int timeout_ms, int flags) {
  if (fd_ < 0) {
    errno = EBADF;
    return -1;
  }

  pollfd pfd{fd_, POLLIN, 0};
  int n = ::poll(&pfd, 1, timeout_ms);
  if (n == 0) {
    errno = EAGAIN;  // timeout, reported the same way as "nothing to read"
    return -1;
  }
  if (n < 0) {
    return -1;
  }

  sockaddr_storage local_peer{};
  socklen_t len = sizeof(local_peer);
  ssize_t got = ::recvfrom(fd_, buf.data(), buf.size(), flags,
                           reinterpret_cast<sockaddr*>(&local_peer), &len);
  if (got >= 0 && peer != nullptr) {
    *peer = local_peer;
  }
  return got;
}

ssize_t UdpSocket::send(std::span<const uint8_t> data,
                        const sockaddr_storage& peer) {
  if (fd_ < 0) {
    errno = EBADF;
    return -1;
  }
  socklen_t peer_len = 0;
  if (peer.ss_family == AF_INET) {
    peer_len = sizeof(sockaddr_in);
  } else if (peer.ss_family == AF_INET6) {
    peer_len = sizeof(sockaddr_in6);
  } else {
    errno = EAFNOSUPPORT;
    return -1;
  }
  if (peer.ss_family != family_) {
    errno = EAFNOSUPPORT;
    return -1;
  }
  return ::sendto(fd_, data.data(), data.size(), 0,
                  reinterpret_cast<const sockaddr*>(&peer), peer_len);
}

uint16_t UdpSocket::local_port() const {
  if (fd_ < 0) {
    return 0;
  }
  sockaddr_storage ss{};
  socklen_t len = sizeof(ss);
  if (::getsockname(fd_, reinterpret_cast<sockaddr*>(&ss), &len) != 0) {
    return 0;
  }
  if (ss.ss_family == AF_INET6) {
    return ntohs(reinterpret_cast<sockaddr_in6*>(&ss)->sin6_port);
  }
  return ntohs(reinterpret_cast<sockaddr_in*>(&ss)->sin_port);
}

std::string format_addr(const sockaddr_storage& ss) {
  const auto* v4 = reinterpret_cast<const sockaddr_in*>(&ss);
  char ip[INET_ADDRSTRLEN] = {0};
  if (::inet_ntop(AF_INET, &v4->sin_addr, ip, sizeof(ip)) == nullptr) {
    return "?:?";
  }
  return std::string(ip) + ":" + std::to_string(ntohs(v4->sin_port));
}

bool parse_ip_literal(const std::string& ip, uint16_t port,
                      sockaddr_storage* out) {
  if (out == nullptr) {
    return false;
  }
  std::memset(out, 0, sizeof(*out));
  sockaddr_in v4{};
  v4.sin_family = AF_INET;
  v4.sin_port = htons(port);
  if (::inet_pton(AF_INET, ip.c_str(), &v4.sin_addr) == 1) {
    std::memcpy(out, &v4, sizeof(v4));
    return true;
  }
  sockaddr_in6 v6{};
  v6.sin6_family = AF_INET6;
  v6.sin6_port = htons(port);
  if (::inet_pton(AF_INET6, ip.c_str(), &v6.sin6_addr) == 1) {
    std::memcpy(out, &v6, sizeof(v6));
    return true;
  }
  return false;
}

bool parse_addr(const std::string& host, uint16_t default_port,
                sockaddr_storage* out) {
  std::string ip = host;
  uint16_t port = default_port;

  auto colon = host.find(':');
  if (colon != std::string::npos) {
    ip = host.substr(0, colon);
    long parsed = std::strtol(host.c_str() + colon + 1, nullptr, 10);
    if (parsed <= 0 || parsed > 65535) {
      return false;
    }
    port = static_cast<uint16_t>(parsed);
  }

  sockaddr_in v4{};
  v4.sin_family = AF_INET;
  v4.sin_port = htons(port);
  if (::inet_pton(AF_INET, ip.c_str(), &v4.sin_addr) != 1) {
    return false;
  }
  std::memset(out, 0, sizeof(*out));
  std::memcpy(out, &v4, sizeof(v4));
  return true;
}

bool resolve_peer(const std::string& spec, uint16_t default_port,
                  sockaddr_storage* out) {
  if (parse_addr(spec, default_port, out)) {
    return true;
  }
  std::string host = spec;
  uint16_t port = default_port;
  const auto colon = spec.rfind(':');
  if (colon != std::string::npos) {
    host = spec.substr(0, colon);
    const char* begin = spec.c_str() + colon + 1;
    const char* end = spec.c_str() + spec.size();
    unsigned v = 0;
    const auto rc = std::from_chars(begin, end, v);
    if (rc.ec != std::errc{} || rc.ptr != end || v == 0 || v > 65535) {
      return false;
    }
    port = static_cast<uint16_t>(v);
  }
  if (host.empty()) {
    return false;
  }
  addrinfo hints{};
  hints.ai_family = AF_INET;  // 与 parse_addr / 出口 UDP socket 一致
  hints.ai_socktype = SOCK_DGRAM;
  addrinfo* res = nullptr;
  if (::getaddrinfo(host.c_str(), nullptr, &hints, &res) != 0 ||
      res == nullptr) {
    return false;
  }
  std::memset(out, 0, sizeof(*out));
  std::memcpy(out, res->ai_addr, sizeof(sockaddr_in));
  reinterpret_cast<sockaddr_in*>(out)->sin_port = htons(port);
  ::freeaddrinfo(res);
  return true;
}

}  // namespace ga::net
