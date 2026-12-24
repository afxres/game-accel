#include <sys/socket.h>

#include <array>
#include <cerrno>
#include <cstdint>
#include <string>

#include "doctest.h"
#include "net/cable.h"
#include "net/udp_socket.h"

// UdpCable 把超长 datagram 变成一次可计数的丢弃, 而不是把残片交给上层.

namespace {

constexpr std::size_t kBufSize = 1500;

}  // namespace

TEST_SUITE("cable") {
  // 线缆层把"超长"变成一次可计数的丢弃, 而不是把一个残片交给上层.
  //
  // 上面的用例验的是内核语义; 这条验的是 UdpCable 用对了它: 返回 -1 +
  // EMSGSIZE (上层据此走"这一包不要"), 计数 +1, 且整包已从队列消费 —
  // 否则下一个 recv 会把残片当成新记录, 加密层只会报"偶发认证失败".
  TEST_CASE("udp cable counts the overflow instead of passing a fragment up") {
    ga::net::UdpSocket peer;
    REQUIRE(peer.bind(0, "127.0.0.1"));

    ga::net::CableConfig cfg;
    cfg.kind = ga::net::CableKind::kUdp;
    cfg.server = false;
    REQUIRE(ga::net::parse_addr("127.0.0.1", peer.local_port(), &cfg.peer));
    auto cable = ga::net::make_cable(ga::net::CableKind::kUdp);
    std::string err;
    REQUIRE(cable->open(cfg, &err) == ga::net::OpenStatus::kOk);

    // 先发一帧让对端学到线缆的地址, 再回一个大包 + 一个正常包.
    const std::array<std::uint8_t, 8> hello{};
    REQUIRE(cable->send(hello, cfg.peer, &err));
    std::array<std::uint8_t, 1800> buf{};
    sockaddr_storage from{};
    REQUIRE(peer.recv(buf, &from, 500) == 8);

    std::array<std::uint8_t, 1600> big{};
    big.fill(0x5a);
    const std::array<std::uint8_t, 64> small{};
    REQUIRE(peer.send(big, from) == 1600);
    REQUIRE(peer.send(small, from) == 64);

    std::array<std::uint8_t, kBufSize> out{};
    errno = 0;
    CHECK(cable->recv(out, &from, 500) == -1);
    CHECK(errno == EMSGSIZE);
    CHECK(cable->rx_truncated() == 1);
    // 大包已被整包消费: 下一个读到的必须是那个 64 字节的包.
    CHECK(cable->recv(out, &from, 500) == 64);
    CHECK(cable->rx_truncated() == 1);
    CHECK(cable->rx_frames() == 1);
  }
}
