#include <netinet/in.h>
#include <sys/socket.h>

#include <cstdint>
#include <string>

#include "doctest.h"
#include "net/addr.h"

// net/addr: IPv4 文本格式化与回环判定. 路由查询依赖本机路由表, 只验回环短路.

TEST_SUITE("net_addr") {
  TEST_CASE("format_ipv4 prints dotted quads in network order") {
    CHECK(ga::net::format_ipv4(0x7f000001u) == "127.0.0.1");
    CHECK(ga::net::format_ipv4(0xc000020au) == "192.0.2.10");
    CHECK(ga::net::format_ipv4(0u) == "0.0.0.0");
  }

  TEST_CASE("local_ipv4_for short-circuits loopback") {
    CHECK(ga::net::local_ipv4_for(0x7f000001u) == 0x7f000001u);
    CHECK(ga::net::local_ipv4_for(0x7f123456u) == 0x7f000001u);
  }

  TEST_CASE("is_loopback_addr accepts only 127/8 IPv4") {
    sockaddr_storage lo{};
    auto* v4 = reinterpret_cast<sockaddr_in*>(&lo);
    v4->sin_family = AF_INET;
    v4->sin_addr.s_addr = htonl(0x7f000001u);
    CHECK(ga::net::is_loopback_addr(lo));

    v4->sin_addr.s_addr = htonl(0xc000020au);
    CHECK_FALSE(ga::net::is_loopback_addr(lo));

    sockaddr_storage v6{};
    v6.ss_family = AF_INET6;
    CHECK_FALSE(ga::net::is_loopback_addr(v6));
  }
}
