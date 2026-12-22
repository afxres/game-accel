#include <string>

#include "doctest.h"
#include "net/forward_spec.h"

using ga::net::parse_tcp_forward_spec;
using ga::net::parse_udp_forward_spec;
using ga::net::TcpForwardSpec;
using ga::net::UdpForwardSpec;

TEST_CASE("udp forward: accepts local=ipv4:port") {
  UdpForwardSpec s;
  REQUIRE(parse_udp_forward_spec("27015=203.0.113.10:27015", &s));
  CHECK(s.bind == "127.0.0.1");
  CHECK(s.local_port == 27015);
  CHECK(s.target == "203.0.113.10:27015");

  UdpForwardSpec t;
  REQUIRE(parse_udp_forward_spec("1=1.2.3.4:1", &t));
  CHECK(t.local_port == 1);
  CHECK(t.target == "1.2.3.4:1");

  // 每条映射自带 bind; 不同 bind 可以共用同一个本地端口.
  UdpForwardSpec b;
  REQUIRE(parse_udp_forward_spec("198.51.100.7:27015=203.0.113.10:27015",
                                 &b));
  CHECK(b.bind == "198.51.100.7");
  CHECK(b.local_port == 27015);
  CHECK(b.target == "203.0.113.10:27015");

  UdpForwardSpec w;
  REQUIRE(parse_udp_forward_spec("0.0.0.0:27015=203.0.113.10:27015", &w));
  CHECK(w.bind == "0.0.0.0");
}

TEST_CASE("tcp forward shares the udp forward spec grammar") {
  TcpForwardSpec s;
  REQUIRE(parse_tcp_forward_spec("127.0.0.1:27015=203.0.113.10:27015", &s));
  CHECK(s.bind == "127.0.0.1");
  CHECK(s.local_port == 27015);
  CHECK(s.target == "203.0.113.10:27015");

  TcpForwardSpec b;
  REQUIRE(parse_tcp_forward_spec("27016=1.2.3.4:80", &b));
  CHECK(b.bind == "127.0.0.1");
  CHECK(b.local_port == 27016);
  CHECK(b.target == "1.2.3.4:80");

  // 与 UDP 完全相同的一组畸形形态.
  CHECK_FALSE(parse_tcp_forward_spec("27015=1.2.3.4:5:6", &s));
  CHECK_FALSE(parse_tcp_forward_spec("27015=example.com:80", &s));
  CHECK_FALSE(parse_tcp_forward_spec("0=1.2.3.4:1", &s));
  CHECK_FALSE(parse_tcp_forward_spec("27015=1.2.3.4:0", &s));
  CHECK_FALSE(parse_tcp_forward_spec(":27015=1.2.3.4:1", &s));
  // 失败时不得改动输出.
  CHECK(s.bind == "127.0.0.1");
  CHECK(s.local_port == 27015);
  CHECK(s.target == "203.0.113.10:27015");
}

TEST_CASE("udp forward: rejects malformed specs") {
  UdpForwardSpec s;
  // 结构
  CHECK_FALSE(parse_udp_forward_spec("", &s));
  CHECK_FALSE(parse_udp_forward_spec("27015", &s));
  CHECK_FALSE(parse_udp_forward_spec("=1.2.3.4:1", &s));
  CHECK_FALSE(parse_udp_forward_spec("27015=", &s));
  CHECK_FALSE(parse_udp_forward_spec("27015=1.2.3.4", &s));
  CHECK_FALSE(parse_udp_forward_spec("27015=1.2.3.4:", &s));
  CHECK_FALSE(parse_udp_forward_spec("27015=:27015", &s));

  // 端口范围与非数字
  CHECK_FALSE(parse_udp_forward_spec("0=1.2.3.4:1", &s));
  CHECK_FALSE(parse_udp_forward_spec("65536=1.2.3.4:1", &s));
  CHECK_FALSE(parse_udp_forward_spec("-1=1.2.3.4:1", &s));
  CHECK_FALSE(parse_udp_forward_spec("27015=1.2.3.4:0", &s));
  CHECK_FALSE(parse_udp_forward_spec("27015=1.2.3.4:65536", &s));
  CHECK_FALSE(parse_udp_forward_spec("27015=1.2.3.4:1x", &s));
  CHECK_FALSE(parse_udp_forward_spec("27015=1.2.3.4: 1", &s));
  // 多一个冒号: parse_addr 按第一个冒号切, 会静默发到 5 而不是 6
  CHECK_FALSE(parse_udp_forward_spec("27015=1.2.3.4:5:6", &s));

  // 主机必须是 IPv4 字面量
  CHECK_FALSE(parse_udp_forward_spec("27015=1.2.3:1", &s));
  CHECK_FALSE(parse_udp_forward_spec("27015=example.com:1", &s));

  // 本地 bind 同样是非空 IPv4 字面量, 且端口不能省
  CHECK_FALSE(parse_udp_forward_spec(":27015=1.2.3.4:1", &s));
  CHECK_FALSE(parse_udp_forward_spec("1.2.3.4:5:27015=1.2.3.4:1", &s));
  CHECK_FALSE(parse_udp_forward_spec("example.com:27015=1.2.3.4:1", &s));
  CHECK_FALSE(parse_udp_forward_spec("1.2.3.4:=1.2.3.4:1", &s));

  // 失败时不得改动输出
  CHECK(s.bind == "127.0.0.1");
  CHECK(s.local_port == 0);
  CHECK(s.target.empty());
}
