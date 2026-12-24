#pragma once

#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstdint>

// 测试专用的 loopback 地址与连接构造, 避免每个网络测试各写一遍.
namespace ga::test {

inline sockaddr_storage loopback_addr(std::uint16_t port) {
  sockaddr_storage ss{};
  auto* in = reinterpret_cast<sockaddr_in*>(&ss);
  in->sin_family = AF_INET;
  in->sin_port = htons(port);
  in->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  return ss;
}

inline int connect_loopback(std::uint16_t port) {
  const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    return -1;
  }
  const sockaddr_storage ss = loopback_addr(port);
  if (::connect(fd, reinterpret_cast<const sockaddr*>(&ss), sizeof(ss)) != 0) {
    ::close(fd);
    return -1;
  }
  return fd;
}

}  // namespace ga::test
