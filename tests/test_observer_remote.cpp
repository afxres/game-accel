#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <utility>

#include "doctest.h"
#include "observer/remote.h"
#include "util/clock.h"

using ga::observer::Socks5HttpGet;

namespace {

std::int64_t now_ms() {
  return static_cast<std::int64_t>(ga::util::wall_ns() / 1'000'000ULL);
}

bool send_all(int fd, const std::string& data) {
  std::size_t off = 0;
  while (off < data.size()) {
    const ssize_t n =
        ::send(fd, data.data() + off, data.size() - off, MSG_NOSIGNAL);
    if (n <= 0) {
      return false;
    }
    off += static_cast<std::size_t>(n);
  }
  return true;
}

bool recv_exact(int fd, char* dst, std::size_t n) {
  std::size_t off = 0;
  while (off < n) {
    const ssize_t got = ::recv(fd, dst + off, n - off, 0);
    if (got <= 0) {
      return false;
    }
    off += static_cast<std::size_t>(got);
  }
  return true;
}

class FakeSocksHttpServer {
 public:
  explicit FakeSocksHttpServer(std::string response)
      : response_(std::move(response)) {
    lfd_ = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    REQUIRE(lfd_ >= 0);
    int one = 1;
    (void)::setsockopt(lfd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    REQUIRE(::bind(lfd_, reinterpret_cast<const sockaddr*>(&sa),
                   sizeof(sa)) == 0);
    REQUIRE(::listen(lfd_, 4) == 0);
    socklen_t len = sizeof(sa);
    REQUIRE(::getsockname(lfd_, reinterpret_cast<sockaddr*>(&sa), &len) == 0);
    port_ = ntohs(sa.sin_port);
    th_ = std::thread([this] { run(); });
  }

  ~FakeSocksHttpServer() { stop(); }

  std::uint16_t port() const { return port_; }

  std::string last_http() {
    std::lock_guard<std::mutex> lock(mu_);
    return last_http_;
  }

  void stop() {
    stop_.store(true);
    if (th_.joinable()) {
      th_.join();
    }
    if (lfd_ >= 0) {
      ::close(lfd_);
      lfd_ = -1;
    }
  }

 private:
  void run() {
    while (!stop_.load()) {
      pollfd p{lfd_, POLLIN, 0};
      const int rc = ::poll(&p, 1, 50);
      if (rc <= 0) {
        continue;
      }
      const int cfd = ::accept(lfd_, nullptr, nullptr);
      if (cfd < 0) {
        continue;
      }
      timeval tv{};
      tv.tv_sec = 2;
      (void)::setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
      char buf[3] = {};
      bool ok = recv_exact(cfd, buf, sizeof(buf));
      if (ok) {
        ok = buf[0] == 0x05 &&
             send_all(cfd, std::string("\x05\x00", 2));
      }
      char req[10] = {};
      if (ok) {
        ok = recv_exact(cfd, req, sizeof(req));
      }
      if (ok) {
        const std::string reply("\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00",
                                10);
        ok = send_all(cfd, reply);
      }
      std::string http;
      if (ok) {
        for (;;) {
          char chunk[256];
          const ssize_t got = ::recv(cfd, chunk, sizeof(chunk), 0);
          if (got <= 0) {
            ok = false;
            break;
          }
          http.append(chunk, static_cast<std::size_t>(got));
          if (http.find("\r\n\r\n") != std::string::npos) {
            break;
          }
        }
      }
      if (ok) {
        {
          std::lock_guard<std::mutex> lock(mu_);
          last_http_ = http;
        }
        (void)send_all(cfd, response_);
      }
      ::close(cfd);
    }
  }

  std::string response_;
  std::mutex mu_;
  std::string last_http_;
  int lfd_ = -1;
  std::uint16_t port_ = 0;
  std::atomic<bool> stop_{false};
  std::thread th_;
};

bool drive(Socks5HttpGet* http, int timeout_ms) {
  const std::int64_t deadline = now_ms() + timeout_ms;
  while (!http->finished() && now_ms() < deadline) {
    pollfd p{http->fd(), http->events(), 0};
    const int rc = ::poll(&p, 1, 20);
    const std::int64_t now = now_ms();
    if (rc > 0) {
      http->on_event(p.revents, now);
    } else {
      http->tick(now);
    }
  }
  return http->finished();
}

}  // namespace

TEST_CASE("observer remote: SOCKS5 + HTTP GET success and HTTP errors") {
  {
    FakeSocksHttpServer srv(
        "HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"ok\":true}");
    Socks5HttpGet http;
    REQUIRE(http.start("127.0.0.1", srv.port(), 4043, "/api/test?x=1",
                       now_ms()));
    REQUIRE(drive(&http, 2000));
    CHECK(http.ok());
    CHECK(http.body() == "{\"ok\":true}");
    CHECK(http.error().empty());
    srv.stop();
  }
  {
    FakeSocksHttpServer srv(
        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
    Socks5HttpGet http;
    REQUIRE(http.start("127.0.0.1", srv.port(), 4043, "/api/missing",
                       now_ms()));
    REQUIRE(drive(&http, 2000));
    CHECK_FALSE(http.ok());
    CHECK(http.error().find("remote http status 404") != std::string::npos);
    srv.stop();
  }
  {
    // 0.0.0.0 bind is mapped to loopback for the local SOCKS5 listener.
    FakeSocksHttpServer srv(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    Socks5HttpGet http;
    REQUIRE(http.start("0.0.0.0", srv.port(), 4043, "/", now_ms()));
    REQUIRE(drive(&http, 2000));
    CHECK(http.ok());
    CHECK(http.body() == "ok");
    srv.stop();
  }
}

TEST_CASE("observer remote: forwards remote token as X-Ga-Token") {
  FakeSocksHttpServer srv(
      "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
  Socks5HttpGet with_token;
  REQUIRE(with_token.start("127.0.0.1", srv.port(), 4043, "/api/instances",
                           now_ms(), "remote-secret"));
  REQUIRE(drive(&with_token, 2000));
  CHECK(with_token.ok());
  CHECK(srv.last_http().find("X-Ga-Token: remote-secret\r\n") !=
        std::string::npos);
  CHECK(srv.last_http().find("GET /api/instances HTTP/1.1\r\n") == 0);
  srv.stop();

  FakeSocksHttpServer no_token_srv(
      "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
  Socks5HttpGet without_token;
  REQUIRE(without_token.start("127.0.0.1", no_token_srv.port(), 4043,
                              "/api/instances", now_ms()));
  REQUIRE(drive(&without_token, 2000));
  CHECK(without_token.ok());
  CHECK(no_token_srv.last_http().find("X-Ga-Token:") == std::string::npos);
  no_token_srv.stop();

  Socks5HttpGet bad_token;
  CHECK_FALSE(bad_token.start("127.0.0.1", 1080, 4043, "/", now_ms(),
                              "bad\r\ntoken"));
  CHECK(bad_token.finished());
  CHECK(bad_token.error().find("token") != std::string::npos);
}

TEST_CASE("observer remote: invalid target/start failures") {
  {
    Socks5HttpGet http;
    CHECK_FALSE(http.start("::", 1080, 4043, "/", now_ms()));
    CHECK(http.finished());
    CHECK_FALSE(http.ok());
    CHECK(http.error().find("bad socks5 bind") != std::string::npos);
  }
  {
    Socks5HttpGet http;
    CHECK_FALSE(http.start("127.0.0.1", 0, 4043, "/", now_ms()));
    CHECK(http.finished());
    CHECK(http.error().find("socks5 port") != std::string::npos);
  }
  {
    // Closed loopback port: connect fails and finishes without hanging.
    const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    REQUIRE(fd >= 0);
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    REQUIRE(::bind(fd, reinterpret_cast<const sockaddr*>(&sa), sizeof(sa)) ==
            0);
    socklen_t len = sizeof(sa);
    REQUIRE(::getsockname(fd, reinterpret_cast<sockaddr*>(&sa), &len) == 0);
    const std::uint16_t closed_port = ntohs(sa.sin_port);
    ::close(fd);

    Socks5HttpGet http;
    http.start("127.0.0.1", closed_port, 4043, "/", now_ms());
    REQUIRE(drive(&http, 2000));
    CHECK_FALSE(http.ok());
    CHECK_FALSE(http.error().empty());
  }
}
