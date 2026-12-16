#include <sys/socket.h>

#include <array>
#include <cerrno>
#include <cstdint>
#include <string>

#include "doctest.h"
#include "net/cable.h"
#include "net/udp_socket.h"

// MSG_TRUNC 的语义.
//
// 这条用例原本在 `ga selftest` 里. 它不是纯函数, 要真 bind 两个 loopback
// socket, 放在"不开 socket, 不碰网络"的自检里名不副实 — 于是搬到这里,
// 和它同类的 IO 行为一起跑.
//
// 为什么必须在 socket 这一层把语义钉死: 真实链路上截断不报任何错, 它伪装成
// 一个合法的短包, 一路走到对端 AEAD 才失败, 症状是"偶发认证失败 / 游戏偶尔
// 抽一下", 归因成本极高. 三条性质都要成立:
// 1. 传 MSG_TRUNC 时返回值是**原始长度**, 可以大于缓冲区;
// 2. 整包仍然被消费 — 下一次 recv 读到的是下一个 datagram, 不是残渣.
// 这条比第一条更要紧: 内核若留下尾巴, 第二轮会把半截包当新串行解析,
// 出错的就不止那一个大包, 而是它后面所有的包;
// 3. 恰好等于缓冲区大小的包不算超长 (边界不能多切一刀).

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

TEST_SUITE("net_socket") {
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

  // --peer 的解析规则: 数字优先, 域名走 getaddrinfo, 端口写了就必须合法.
  // 客户端每次重连都要走一遍这条路径 (服务端换 IP 不用重启客户端), 所以
  // "localhost 被当成非法地址"这种回归必须在单测里拦住.
  TEST_CASE("resolve_peer: numeric address wins and keeps its port") {
    sockaddr_storage ss{};
    REQUIRE(ga::net::resolve_peer("127.0.0.1:1234", 80, &ss));
    CHECK(ga::net::format_addr(ss) == "127.0.0.1:1234");
    // 省略端口时用 default_port.
    REQUIRE(ga::net::resolve_peer("127.0.0.1", 4242, &ss));
    CHECK(ga::net::format_addr(ss) == "127.0.0.1:4242");
  }

  TEST_CASE("resolve_peer: hostname goes through getaddrinfo") {
    sockaddr_storage ss{};
    REQUIRE(ga::net::resolve_peer("localhost:5678", 80, &ss));
    CHECK(reinterpret_cast<const sockaddr_in*>(&ss)->sin_family == AF_INET);
    CHECK(ga::net::format_addr(ss) == "127.0.0.1:5678");
  }

  TEST_CASE("resolve_peer: malformed specs are rejected, not defaulted") {
    sockaddr_storage ss{};
    // 端口不是整数 / 越界: 不能悄悄退回 default_port, 否则会连到错误端口.
    CHECK_FALSE(ga::net::resolve_peer("localhost:abc", 80, &ss));
    CHECK_FALSE(ga::net::resolve_peer("localhost:70000", 80, &ss));
    CHECK_FALSE(ga::net::resolve_peer(":1234", 80, &ss));
    CHECK_FALSE(ga::net::resolve_peer("", 80, &ss));
    // 不存在的名字 (RFC 2606 保留 TLD), 解析失败必须返回 false.
    CHECK_FALSE(ga::net::resolve_peer("does-not-exist.invalid:1234", 80, &ss));
  }
}
