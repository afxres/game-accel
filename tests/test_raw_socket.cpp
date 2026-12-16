#include <array>
#include <cstdint>
#include <string>
#include <utility>

#include "carrier/raw_tcp_socket.h"
#include "doctest.h"

// fakeTCP 承载的"没打开"分支.
//
// 开真 raw socket 要 CAP_NET_RAW, ctest 不能假设有 root. 但 fd == -1 这条
// 路径恰恰是最容易写错的一条: 少了返回值检查, send 会把"没发出去"报成成功,
// 上层于是把重传算在一条根本不存在的链路上. 这里不需要任何权限就能钉住它.

using ga::carrier::RawTcpSocket;

TEST_SUITE("raw_socket") {
  TEST_CASE("a closed socket reports every operation instead of faking one") {
    RawTcpSocket sock;
    CHECK_FALSE(sock.valid());
    CHECK(sock.fd() < 0);

    std::string err;
    CHECK_FALSE(sock.set_filter({}, &err));
    CHECK(err.find("closed socket") != std::string::npos);

    const std::array<std::uint8_t, 4> payload{'p', 'i', 'n', 'g'};
    ga::carrier::TcpSegment seg{};
    seg.ep.dst_addr = 0x7f000001;
    seg.ep.dst_port = 9;
    seg.flags = ga::carrier::kSyn;
    seg.payload = payload;
    err.clear();
    CHECK_FALSE(sock.send(seg, false, &err));
    CHECK(err.find("sendto") != std::string::npos);
    // 失败不能顺带把计数器加一: tx_packets 是面板上"重传比例"的分母.
    CHECK(sock.tx_packets() == 0);
    CHECK(sock.tx_bytes() == 0);

    std::array<std::uint8_t, ga::carrier::kHeaderLen + 4> wire{};
    err.clear();
    CHECK_FALSE(sock.send_wire(wire, 0x7f000001, 9, &err));
    CHECK(err.find("sendto") != std::string::npos);
    CHECK(sock.tx_packets() == 0);

    ga::carrier::ParsedSegment out;
    CHECK_FALSE(sock.recv(&out, 0));
    CHECK(sock.rx_packets() == 0);
    CHECK(sock.rx_malformed() == 0);
  }

  TEST_CASE("move leaves both sides in a closed, usable state") {
    RawTcpSocket a;
    RawTcpSocket b;
    b = std::move(a);
    CHECK_FALSE(a.valid());
    CHECK_FALSE(b.valid());

    RawTcpSocket c(std::move(b));
    CHECK_FALSE(c.valid());

    std::string err;
    CHECK_FALSE(c.set_filter({}, &err));
    CHECK(err.find("closed socket") != std::string::npos);
  }
}
