#include "net/tcp_listener.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <utility>

namespace ga::net {

TcpListener::~TcpListener() {
  if (fd_ >= 0) {
    ::close(fd_);
  }
}

TcpListener::TcpListener(TcpListener&& other) noexcept : fd_(other.fd_) {
  other.fd_ = -1;
}

TcpListener& TcpListener::operator=(TcpListener&& other) noexcept {
  if (this != &other) {
    if (fd_ >= 0) {
      ::close(fd_);
    }
    fd_ = std::exchange(other.fd_, -1);
  }
  return *this;
}

bool TcpListener::listen(std::uint16_t port, const std::string& bind_addr,
                         std::string* err) {
  if (err == nullptr) {
    return false;
  }
  if (fd_ >= 0) {
    ::close(fd_);
    fd_ = -1;
  }
  const int fd =
      ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    *err = std::string("socket: ") + std::strerror(errno);
    return false;
  }
  const int one = 1;
  ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

  sockaddr_in v4{};
  v4.sin_family = AF_INET;
  v4.sin_port = htons(port);
  if (::inet_pton(AF_INET, bind_addr.c_str(), &v4.sin_addr) != 1) {
    *err = "bad bind address: " + bind_addr;
    ::close(fd);
    return false;
  }
  if (::bind(fd, reinterpret_cast<const sockaddr*>(&v4), sizeof(v4)) != 0) {
    *err = std::string("bind: ") + std::strerror(errno);
    ::close(fd);
    return false;
  }
  if (::listen(fd, 64) != 0) {
    *err = std::string("listen: ") + std::strerror(errno);
    ::close(fd);
    return false;
  }
  fd_ = fd;
  return true;
}

int TcpListener::accept_one() {
  if (fd_ < 0) {
    errno = EBADF;
    return -1;
  }
  for (;;) {
    const int fd =
        ::accept4(fd_, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (fd >= 0) {
      return fd;
    }
    if (errno == EINTR) {
      continue;
    }
    return -1;
  }
}

std::uint16_t TcpListener::local_port() const {
  if (fd_ < 0) {
    return 0;
  }
  sockaddr_in v4{};
  socklen_t len = sizeof(v4);
  if (::getsockname(fd_, reinterpret_cast<sockaddr*>(&v4), &len) != 0) {
    return 0;
  }
  return ntohs(v4.sin_port);
}

}  // namespace ga::net
