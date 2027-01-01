#include <arpa/inet.h>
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
    REQUIRE(cable->begin_open(cfg, &err) == ga::net::OpenStatus::kOk);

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

  TEST_CASE("cable: unknown kind, closed fakeTCP guards and UDP errors") {
    using ga::net::CableConfig;
    using ga::net::CableKind;
    using ga::net::OpenStatus;
    CableKind kind = CableKind::kUdp;
    std::string err;
    CHECK_FALSE(ga::net::parse_cable("bogus", &kind, &err));
    CHECK(err.find("unknown cable") != std::string::npos);

    sockaddr_storage peer{};
    peer.ss_family = AF_INET;
    auto* v4 = reinterpret_cast<sockaddr_in*>(&peer);
    v4->sin_addr.s_addr = htonl(0x7f000001u);
    v4->sin_port = htons(9);
    const std::array<std::uint8_t, 4> payload{1, 2, 3, 4};

    auto fake = ga::net::make_cable(CableKind::kFakeTcp);
    REQUIRE(fake != nullptr);
    err.clear();
    CHECK_FALSE(fake->send(payload, peer, &err));
    CHECK(err.find("not established") != std::string::npos);
    CHECK(fake->tx_failed() == 1);
    sockaddr_storage from{};
    std::array<std::uint8_t, 4> rbuf{};
    errno = 0;
    CHECK(fake->recv(rbuf, &from, 0) == -1);
    CHECK(errno == ECONNRESET);
    CHECK(fake->next_timer_ns() == ga::net::kNoDeadlineNs);

    auto udp = ga::net::make_cable(CableKind::kUdp);
    REQUIRE(udp != nullptr);
    CableConfig bad_cfg;
    bad_cfg.kind = CableKind::kUdp;
    bad_cfg.server = true;
    bad_cfg.bind = "not-an-ip";
    bad_cfg.port = 0;
    err.clear();
    CHECK(udp->begin_open(bad_cfg, &err) == OpenStatus::kEnvBroken);
    CHECK(err.find("bind failed") != std::string::npos);

    CableConfig cfg;
    cfg.kind = CableKind::kUdp;
    cfg.server = false;
    REQUIRE(ga::net::parse_addr("127.0.0.1", 9, &cfg.peer));
    auto udp2 = ga::net::make_cable(CableKind::kUdp);
    REQUIRE(udp2 != nullptr);
    REQUIRE(udp2->begin_open(cfg, &err) == OpenStatus::kOk);
    sockaddr_storage weird{};
    weird.ss_family = AF_UNSPEC;
    err.clear();
    CHECK_FALSE(udp2->send(payload, weird, &err));
    CHECK(err.find("sendto failed") != std::string::npos);
    CHECK(udp2->tx_failed() == 1);

    CableConfig cfg6;
    cfg6.kind = CableKind::kUdp;
    cfg6.server = true;
    cfg6.bind = "::1";
    cfg6.port = 0;
    auto udp6 = ga::net::make_cable(CableKind::kUdp);
    REQUIRE(udp6 != nullptr);
    REQUIRE(udp6->begin_open(cfg6, &err) == OpenStatus::kOk);
    sockaddr_storage v6{};
    v6.ss_family = AF_INET6;
    auto* s6 = reinterpret_cast<sockaddr_in6*>(&v6);
    REQUIRE(::inet_pton(AF_INET6, "::1", &s6->sin6_addr) == 1);
    s6->sin6_port = htons(9);
    REQUIRE(udp6->send(payload, v6, &err));
    CHECK(udp6->tx_ip_bytes() == payload.size() + 48);
  }
}
