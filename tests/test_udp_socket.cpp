#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/socket.h>

#include <array>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <string>
#include <utility>

#include "doctest.h"
#include "net/dns_resolver.h"
#include "net/udp_socket.h"
#include "support/mock_dns.h"

// MSG_TRUNC 的语义.
//
// 原来在 `ga selftest` 里, 但它要真 bind 两个 loopback socket, 所以搬到这里.
// 真实链路上截断不报错, 会伪装成合法短包直到对端 AEAD 才失败 (见
// docs/DESIGN.md 的"超长 datagram 一律丢弃并计数, 绝不截断转发"一节).
// 三条性质: 1) 返回值是原始长度; 2) 整包被消费, 下一次 recv 是下一个
// datagram; 3) 恰好等于缓冲区大小的包不算超长.

namespace {

// 缓冲区大小刻意写死: 这里验的是 recvfrom 的语义, 与 `ga` 里那个同名常量
// 是否改动无关.
constexpr std::size_t kBufSize = 1500;

struct Loopback {
  ga::net::UdpSocket rx;
  ga::net::UdpSocket tx;
  sockaddr_storage to{};
  sockaddr_storage sender{};
  bool ready = false;

  Loopback() {
    ready = rx.bind(0, "127.0.0.1") && tx.bind(0, "127.0.0.1") &&
            ga::net::parse_addr("127.0.0.1", rx.local_port(), &to) &&
            ga::net::parse_addr("127.0.0.1", tx.local_port(), &sender);
  }
};

}  // namespace

TEST_SUITE("udp_socket") {
  TEST_CASE("loopback sockets bind") {
    Loopback l;
    CHECK(l.ready);
  }

  TEST_CASE("oversize datagram still reports original length and fills peer") {
    Loopback l;
    REQUIRE(l.ready);
    std::array<std::uint8_t, kBufSize> buf{};
    std::array<std::uint8_t, 1600> big{};
    big.fill(0x5a);
    REQUIRE(l.tx.send(big, l.to) == 1600);

    sockaddr_storage peer{};
    const ssize_t n = l.rx.recv(buf, &peer, 500, MSG_TRUNC);
    CHECK(n == 1600);
    CHECK(ga::net::format_addr(peer) == ga::net::format_addr(l.sender));
  }

  TEST_CASE(
      "truncated datagram is fully consumed (next read is the next one)") {
    Loopback l;
    REQUIRE(l.ready);
    std::array<std::uint8_t, kBufSize> buf{};
    std::array<std::uint8_t, 1600> big{};
    big.fill(0x5a);
    const std::array<std::uint8_t, 100> small{};
    REQUIRE(l.tx.send(big, l.to) == 1600);
    REQUIRE(l.tx.send(small, l.to) == 100);

    sockaddr_storage peer{};
    CHECK(l.rx.recv(buf, &peer, 500, MSG_TRUNC) == 1600);
    // 读到 100 说明大包已被整包消费, 队列里没有残渣.
    CHECK(l.rx.recv(buf, &peer, 500, MSG_TRUNC) == 100);
  }

  TEST_CASE("exactly buffer-size datagram is not over-long") {
    Loopback l;
    REQUIRE(l.ready);
    std::array<std::uint8_t, kBufSize> buf{};
    std::array<std::uint8_t, kBufSize> exact{};
    REQUIRE(l.tx.send(exact, l.to) == static_cast<ssize_t>(kBufSize));

    sockaddr_storage peer{};
    CHECK(l.rx.recv(buf, &peer, 500, MSG_TRUNC) ==
          static_cast<ssize_t>(kBufSize));
  }

  TEST_CASE("without MSG_TRUNC the oversize is invisible") {
    Loopback l;
    REQUIRE(l.ready);
    std::array<std::uint8_t, kBufSize> buf{};
    std::array<std::uint8_t, 1600> big{};
    big.fill(0x5a);
    REQUIRE(l.tx.send(big, l.to) == 1600);

    // 旧代码的行为: 内核只报"填满了缓冲", 超长信息彻底丢失. 留作反面样本,
    // 别让后来者以为不传 MSG_TRUNC 也行.
    sockaddr_storage peer{};
    CHECK(l.rx.recv(buf, &peer, 500) == static_cast<ssize_t>(kBufSize));
  }

  // --peer 的解析规则: 数字优先, 域名走 c-ares, 端口写了就必须合法.
  // 客户端每次重连都要走一遍这条路径 (服务端换 IP 不用重启客户端), 所以
  // 域名解析失败/端口非法这类回归必须在单测里拦住.
  TEST_CASE("resolve_peer: numeric address wins and keeps its port") {
    sockaddr_storage ss{};
    REQUIRE(ga::net::resolve_peer("127.0.0.1:1234", 80,
                                  ga::net::kDefaultDnsServers, &ss));
    CHECK(ga::net::format_addr(ss) == "127.0.0.1:1234");
    // 省略端口时用 default_port.
    REQUIRE(
        ga::net::resolve_peer("127.0.0.1", 4242,
                              ga::net::kDefaultDnsServers, &ss));
    CHECK(ga::net::format_addr(ss) == "127.0.0.1:4242");
  }

  TEST_CASE("resolve_peer: hostname goes through c-ares") {
    ga::test::MockDnsServer dns;
    REQUIRE(dns.ok());
    dns.set_a("peer.test", {"127.0.0.1"});
    sockaddr_storage ss{};
    REQUIRE(ga::net::resolve_peer("peer.test:5678", 80, dns.servers_csv(),
                                  &ss));
    CHECK(reinterpret_cast<const sockaddr_in*>(&ss)->sin_family == AF_INET);
    CHECK(ga::net::format_addr(ss) == "127.0.0.1:5678");
    CHECK(dns.queries() > 0);
  }

  TEST_CASE("resolve_peer: malformed specs are rejected, not defaulted") {
    ga::test::MockDnsServer dns;
    REQUIRE(dns.ok());
    const std::string servers = dns.servers_csv();
    sockaddr_storage ss{};
    // 端口不是整数 / 越界: 不能悄悄退回 default_port, 否则会连到错误端口.
    CHECK_FALSE(ga::net::resolve_peer("peer.test:abc", 80, servers, &ss));
    CHECK_FALSE(ga::net::resolve_peer("peer.test:70000", 80, servers, &ss));
    CHECK_FALSE(ga::net::resolve_peer(":1234", 80, servers, &ss));
    CHECK_FALSE(ga::net::resolve_peer("", 80, servers, &ss));
    // 不存在的名字: mock DNS 回 NXDOMAIN, 解析失败必须返回 false.
    CHECK_FALSE(
        ga::net::resolve_peer("does-not-exist.invalid:1234", 80, servers,
                              &ss));
  }

  TEST_CASE("parse_ip_literal accepts IPv4 and IPv6 literals") {
    sockaddr_storage ss{};
    REQUIRE(ga::net::parse_ip_literal("127.0.0.1", 1234, &ss));
    CHECK(ss.ss_family == AF_INET);
    CHECK(ntohs(reinterpret_cast<sockaddr_in*>(&ss)->sin_port) == 1234);

    REQUIRE(ga::net::parse_ip_literal("::1", 4321, &ss));
    CHECK(ss.ss_family == AF_INET6);
    CHECK(ntohs(reinterpret_cast<sockaddr_in6*>(&ss)->sin6_port) == 4321);
    CHECK(IN6_IS_ADDR_LOOPBACK(
        &reinterpret_cast<sockaddr_in6*>(&ss)->sin6_addr));

    CHECK_FALSE(ga::net::parse_ip_literal("not-an-ip", 0, &ss));
    CHECK_FALSE(ga::net::parse_ip_literal("127.0.0.1:80", 0, &ss));
  }

  TEST_CASE("IPv6 loopback sockets bind and round-trip") {
    ga::net::UdpSocket rx;
    REQUIRE(rx.bind(0, "::1"));
    sockaddr_storage to{};
    REQUIRE(ga::net::parse_ip_literal("::1", rx.local_port(), &to));

    ga::net::UdpSocket tx;
    REQUIRE(tx.bind(0, "::1"));
    sockaddr_storage sender{};
    REQUIRE(ga::net::parse_ip_literal("::1", tx.local_port(), &sender));

    const std::array<std::uint8_t, 5> payload{1, 2, 3, 4, 5};
    REQUIRE(tx.send(payload, to) == 5);

    std::array<std::uint8_t, 16> buf{};
    sockaddr_storage peer{};
    CHECK(rx.recv(buf, &peer, 500) == 5);
    CHECK(peer.ss_family == AF_INET6);
    const auto* want = reinterpret_cast<const sockaddr_in6*>(&sender);
    const auto* got = reinterpret_cast<const sockaddr_in6*>(&peer);
    CHECK(std::memcmp(&want->sin6_addr, &got->sin6_addr,
                      sizeof(want->sin6_addr)) == 0);
    CHECK(ntohs(got->sin6_port) == tx.local_port());
  }

  TEST_CASE("socket family mismatch is rejected") {
    Loopback l;
    REQUIRE(l.ready);
    sockaddr_storage v6{};
    REQUIRE(ga::net::parse_ip_literal("::1", 9999, &v6));
    const std::array<std::uint8_t, 1> payload{0};
    CHECK(l.tx.send(payload, v6) == -1);
    CHECK(errno == EAFNOSUPPORT);
  }

  TEST_CASE("default socket guards and move assignment") {
    ga::net::UdpSocket s;
    CHECK(s.fd() < 0);
    CHECK(s.local_port() == 0);
    s.set_buffers(1024, 1024);  // fd < 0: 直接返回

    std::array<std::uint8_t, 4> buf{};
    sockaddr_storage peer{};
    CHECK(s.recv(buf, &peer, 0) == -1);
    CHECK(errno == EBADF);
    CHECK(s.send(buf, peer) == -1);
    CHECK(errno == EBADF);

    // 非法地址文本: bind 失败并留下 EINVAL, 不发包也不崩.
    ga::net::UdpSocket bad;
    CHECK_FALSE(bad.bind(0, "not-an-ip"));
    CHECK(errno == EINVAL);

    // 移动赋值先关掉目标原来的 fd, 再接管源 fd; 源对象回到无效状态.
    Loopback a;
    Loopback b;
    REQUIRE(a.ready);
    REQUIRE(b.ready);
    const int old_fd = a.rx.fd();
    const std::uint16_t new_port = b.rx.local_port();
    const std::uint16_t old_port = a.rx.local_port();
    CHECK(old_port != new_port);
    a.rx = std::move(b.rx);
    CHECK(::fcntl(old_fd, F_GETFD) == -1);
    CHECK(errno == EBADF);
    CHECK(a.rx.local_port() == new_port);
    CHECK(b.rx.fd() < 0);
    CHECK(b.rx.local_port() == 0);
  }
}
