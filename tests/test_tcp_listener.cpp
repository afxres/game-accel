#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <string>
#include <utility>

#include "doctest.h"
#include "net/tcp_listener.h"

using ga::net::TcpListener;

TEST_CASE("TcpListener: bind, accept, and nonblocking empty accept") {
  TcpListener listener;
  std::string err;
  REQUIRE(listener.listen(0, "127.0.0.1", &err));
  CHECK(listener.valid());
  const std::uint16_t port = listener.local_port();
  REQUIRE(port != 0);

  const int c =
      ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  REQUIRE(c >= 0);
  sockaddr_in v4{};
  v4.sin_family = AF_INET;
  v4.sin_port = htons(port);
  v4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  REQUIRE(::connect(c, reinterpret_cast<sockaddr*>(&v4), sizeof(v4)) == 0);

  const int a = listener.accept_one();
  REQUIRE(a >= 0);
  CHECK(listener.accept_one() < 0);
  const int e = errno;
  CHECK(e == EAGAIN);
  ::close(a);
  ::close(c);

  // 坏地址必须显式失败, 不留半开的 fd.
  TcpListener bad;
  CHECK_FALSE(bad.listen(0, "not-an-ip", &err));
  CHECK(err.find("bad bind address") != std::string::npos);
  CHECK_FALSE(bad.valid());
}

TEST_CASE("TcpListener: default-invalid accept and local_port") {
  TcpListener l;
  CHECK_FALSE(l.valid());
  CHECK(l.fd() < 0);
  CHECK(l.local_port() == 0);
  errno = 0;
  CHECK(l.accept_one() < 0);
  CHECK(errno == EBADF);
}

TEST_CASE("TcpListener: null err and bind conflict are reported") {
  TcpListener l;
  CHECK_FALSE(l.listen(0, "127.0.0.1", nullptr));
  CHECK_FALSE(l.valid());

  TcpListener first;
  TcpListener second;
  std::string err;
  REQUIRE(first.listen(0, "127.0.0.1", &err));
  const std::uint16_t port = first.local_port();
  REQUIRE(port != 0);
  CHECK_FALSE(second.listen(port, "127.0.0.1", &err));
  CHECK(err.find("bind:") != std::string::npos);
  CHECK_FALSE(second.valid());
  // 失败不留下 fd, 旧监听仍可用.
  CHECK(first.valid());
  CHECK(first.local_port() == port);
}

TEST_CASE("TcpListener: listen again replaces the previous fd") {
  TcpListener l;
  std::string err;
  REQUIRE(l.listen(0, "127.0.0.1", &err));
  const std::uint16_t first_port = l.local_port();
  REQUIRE(first_port != 0);
  REQUIRE(l.listen(0, "127.0.0.1", &err));
  CHECK(l.valid());
  CHECK(l.local_port() != 0);
}
TEST_CASE("TcpListener: move transfers fd and closes overwritten fd") {
  TcpListener a;
  TcpListener b;
  std::string err;
  REQUIRE(a.listen(0, "127.0.0.1", &err));
  REQUIRE(b.listen(0, "127.0.0.1", &err));
  const std::uint16_t pa = a.local_port();
  const std::uint16_t pb = b.local_port();
  const int fd_b = b.fd();
  REQUIRE(pa != 0);
  REQUIRE(pb != 0);

  TcpListener moved(std::move(b));
  CHECK(b.fd() < 0);
  CHECK(b.local_port() == 0);
  CHECK(moved.fd() == fd_b);
  CHECK(moved.local_port() == pb);

  // 移动赋值覆盖一个已监听对象: 旧 fd 必须被关闭, 旧端口随即可绑.
  moved = std::move(a);
  CHECK(a.fd() < 0);
  CHECK(a.local_port() == 0);
  CHECK(moved.valid());
  CHECK(moved.local_port() == pa);

  const int probe = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  REQUIRE(probe >= 0);
  sockaddr_in v4{};
  v4.sin_family = AF_INET;
  v4.sin_port = htons(pb);
  v4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  CHECK(::bind(probe, reinterpret_cast<sockaddr*>(&v4), sizeof(v4)) == 0);
  ::close(probe);
}

TEST_CASE("TcpListener: socket failure surfaces errno text") {
  // 把软限制压到当前最低空闲 fd, 下一次 socket() 必然失败; 先算好再压,
  // 恢复限制之前不再打开任何 fd.
  int lowest_free = 0;
  while (::fcntl(lowest_free, F_GETFD) != -1) {
    ++lowest_free;
  }
  REQUIRE(lowest_free > 0);
  struct rlimit old_lim {};
  REQUIRE(::getrlimit(RLIMIT_NOFILE, &old_lim) == 0);
  struct rlimit lim = old_lim;
  lim.rlim_cur = static_cast<rlim_t>(lowest_free);
  REQUIRE(::setrlimit(RLIMIT_NOFILE, &lim) == 0);

  TcpListener l;
  std::string err;
  const bool ok = l.listen(0, "127.0.0.1", &err);
  REQUIRE(::setrlimit(RLIMIT_NOFILE, &old_lim) == 0);

  CHECK_FALSE(ok);
  CHECK(err.find("socket:") != std::string::npos);
  CHECK_FALSE(l.valid());
}
