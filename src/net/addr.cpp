#include "net/addr.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>

namespace ga::net {

std::string format_ipv4(std::uint32_t addr) {
  char buf[16];
  std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
                static_cast<unsigned>((addr >> 24) & 0xffu),
                static_cast<unsigned>((addr >> 16) & 0xffu),
                static_cast<unsigned>((addr >> 8) & 0xffu),
                static_cast<unsigned>(addr & 0xffu));
  return buf;
}

std::uint32_t local_ipv4_for(std::uint32_t dst) {
  if ((dst >> 24) == 127u) {
    return 0x7f000001u;
  }
  const int fd =
      ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    return 0;
  }
  sockaddr_in d{};
  d.sin_family = AF_INET;
  d.sin_port = htons(9);
  d.sin_addr.s_addr = htonl(dst);
  std::uint32_t out = 0;
  const int rc =
      ::connect(fd, reinterpret_cast<const sockaddr*>(&d), sizeof(d));
  if (rc == 0 || errno == EINPROGRESS) {
    if (rc != 0) {
      // 非阻塞 UDP connect 正常立即完成; 若内核仍报进行中, 只做一次
      // 零超时 poll, 绝不在这里等待.
      pollfd p{fd, POLLOUT, 0};
      if (::poll(&p, 1, 0) <= 0 ||
          (p.revents & (POLLOUT | POLLERR | POLLHUP)) == 0) {
        ::close(fd);
        return 0;
      }
    }
    sockaddr_in self{};
    socklen_t len = sizeof(self);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&self), &len) == 0) {
      out = ntohl(self.sin_addr.s_addr);
    }
  }
  ::close(fd);
  return out;
}

bool is_loopback_addr(const sockaddr_storage& ss) {
  if (ss.ss_family == AF_INET) {
    const auto* v4 = reinterpret_cast<const sockaddr_in*>(&ss);
    return (ntohl(v4->sin_addr.s_addr) & 0xff000000u) == 0x7f000000u;
  }
  if (ss.ss_family == AF_INET6) {
    const auto* v6 = reinterpret_cast<const sockaddr_in6*>(&ss);
    if (IN6_IS_ADDR_LOOPBACK(&v6->sin6_addr)) {
      return true;
    }
    if (IN6_IS_ADDR_V4MAPPED(&v6->sin6_addr)) {
      return v6->sin6_addr.s6_addr[12] == 127u;
    }
  }
  return false;
}

}  // namespace ga::net
