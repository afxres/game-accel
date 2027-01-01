#include <arpa/inet.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "doctest.h"
#include "proxy/socks5.h"
#include "support/net.h"

// SOCKS5 控制连接与信封的单元覆盖.
//
// 为什么这些用例值得写: 控制连接是**唯一**由外部输入 (玩家的游戏/主机) 驱动的
// 解析器, 它的错误路径以前只有端到端回归沾到一点边 — 而端到端跑的是"正常
// 握手成功"这一条, 拒绝, 半包, 坏版本这些分支从来没人走过. 它们的失效形态是
// 静默的: 回错一个 rep 码, 客户端只是"连不上代理", 日志里什么都没有.
//
// 这些用例只碰 loopback TCP/UDP, 不需要 root, 不碰 netns.

namespace {

using ga::proxy::Socks5Server;
using ga::test::connect_loopback;
using ga::test::loopback_addr;

// 一边推进服务端状态机, 一边收它写回来的字节.
//
// 必须这样交替: 服务端是**非阻塞状态机**, 不给它 poll 它一个字节都不会处理;
// 而客户端的 socket 是阻塞的, 只收不推进就会死等.
bool pump_until_reply(Socks5Server* srv, int fd, std::vector<std::uint8_t>* out,
                      std::size_t want, int timeout_ms = 1500) {
  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  while (out->size() < want) {
    srv->poll(0);
    pollfd p{fd, POLLIN, 0};
    if (::poll(&p, 1, 2) > 0) {
      std::uint8_t tmp[64];
      const ssize_t n = ::recv(fd, tmp, sizeof(tmp), 0);
      if (n <= 0) {
        return false;
      }
      out->insert(out->end(), tmp, tmp + n);
    }
    if (std::chrono::steady_clock::now() > deadline) {
      return false;
    }
  }
  return true;
}

// 服务端只推进, 不收: 用于"应当无任何回应"的断言.
void pump_only(Socks5Server* srv, int rounds = 30) {
  for (int i = 0; i < rounds; ++i) {
    srv->poll(0);
    ::usleep(1000);
  }
}

// 对端关闭: recv 返回 0.
bool read_eof(int fd, int timeout_ms = 1000) {
  pollfd p{fd, POLLIN, 0};
  if (::poll(&p, 1, timeout_ms) <= 0) {
    return false;
  }
  std::uint8_t b = 0;
  return ::recv(fd, &b, 1, 0) == 0;
}

// 驱动服务端直到它关掉这条连接. 收到任何字节都算失败 — 这条断言想证明的正是
// "一个字节都不回", 只看 EOF 会把"回了个错东西又关掉"也算通过.
bool pump_eof(Socks5Server* srv, int fd, int timeout_ms = 1500) {
  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  while (std::chrono::steady_clock::now() <= deadline) {
    srv->poll(0);
    pollfd p{fd, POLLIN, 0};
    if (::poll(&p, 1, 2) > 0) {
      std::uint8_t b = 0;
      return ::recv(fd, &b, 1, 0) == 0;
    }
  }
  return false;
}

// 完整握手的公共前缀: greeting 三字节, 等服务端回 05 00.
bool greet(Socks5Server* srv, int fd) {
  const std::uint8_t g[3] = {ga::proxy::kSocksVersion, 1,
                             ga::proxy::kMethodNoAuth};
  if (::send(fd, g, sizeof(g), MSG_NOSIGNAL) !=
      static_cast<ssize_t>(sizeof(g))) {
    return false;
  }
  std::vector<std::uint8_t> rep;
  if (!pump_until_reply(srv, fd, &rep, 2) || rep[1] != ga::proxy::kMethodNoAuth) {
    return false;
  }
  return true;
}

}  // namespace

TEST_CASE("socks5: UDP ASSOCIATE 成功, BND 是 relay 端点") {
  Socks5Server srv;
  std::string err;
  REQUIRE(srv.listen(0, "127.0.0.1", &err));
  constexpr std::uint16_t kRelayPort = 40000;
  srv.set_relay_endpoint(loopback_addr(kRelayPort));

  const int c = connect_loopback(srv.port());
  REQUIRE(c >= 0);
  REQUIRE(greet(&srv, c));
  CHECK(srv.keepalive_ok() == 1);
  CHECK(srv.keepalive_fail() == 0);

  // ATYP=IPv4 + 0.0.0.0:0: RFC 允许客户端在这里全填 0, 真实来源由 BND 决定.
  const std::uint8_t req[10] = {ga::proxy::kSocksVersion,
                                ga::proxy::kCmdUdpAssociate, 0x00,
                                ga::proxy::kAtypIpv4, 0, 0, 0, 0, 0, 0};
  REQUIRE(::send(c, req, sizeof(req), MSG_NOSIGNAL) ==
          static_cast<ssize_t>(sizeof(req)));

  std::vector<std::uint8_t> rep;
  REQUIRE(pump_until_reply(&srv, c, &rep, 10));
  CHECK(rep[0] == ga::proxy::kSocksVersion);
  CHECK(rep[1] == ga::proxy::kRepSuccess);
  CHECK(rep[3] == ga::proxy::kAtypIpv4);
  // BND 端口必须是 relay 的, 不是控制连接的 — 回错这个端口, 症状是
  // "关联成功, 包发不出去".
  const std::uint16_t bnd_port = static_cast<std::uint16_t>(
      (static_cast<std::uint16_t>(rep[8]) << 8) | rep[9]);
  CHECK(bnd_port == kRelayPort);
  CHECK(srv.associations() == 1);

  // 关掉控制连接, 关联必须跟着消失 — 只增不减的计数会让后面的流永远等不到
  // 回收.
  ::close(c);
  pump_only(&srv, 50);
  CHECK(srv.associations() == 0);
}

TEST_CASE("socks5: 已授权关联的读错误不计入 ctlbad") {
  Socks5Server srv;
  std::string err;
  REQUIRE(srv.listen(0, "127.0.0.1", &err));
  srv.set_relay_endpoint(loopback_addr(40000));

  const int c = connect_loopback(srv.port());
  REQUIRE(c >= 0);
  REQUIRE(greet(&srv, c));
  const std::uint8_t req[10] = {ga::proxy::kSocksVersion,
                                ga::proxy::kCmdUdpAssociate, 0x00,
                                ga::proxy::kAtypIpv4, 0, 0, 0, 0, 0, 0};
  REQUIRE(::send(c, req, sizeof(req), MSG_NOSIGNAL) ==
          static_cast<ssize_t>(sizeof(req)));
  std::vector<std::uint8_t> rep;
  REQUIRE(pump_until_reply(&srv, c, &rep, 10));
  REQUIRE(srv.associations() == 1);

  // SO_LINGER 0 让 close 发 RST: 服务端 recv 报错. 关联已授权, 这只是
  // 连接断开, 不是控制握手被拒, ctlbad 必须保持为 0.
  linger lg{1, 0};
  REQUIRE(::setsockopt(c, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg)) == 0);
  ::close(c);
  pump_only(&srv, 50);
  CHECK(srv.associations() == 0);
  CHECK(srv.control_bad() == 0);
}

TEST_CASE("socks5: CONNECT 被明确拒绝(rep=0x07)") {
  Socks5Server srv;
  std::string err;
  REQUIRE(srv.listen(0, "127.0.0.1", &err));
  const int c = connect_loopback(srv.port());
  REQUIRE(c >= 0);
  REQUIRE(greet(&srv, c));

  const std::uint8_t req[10] = {ga::proxy::kSocksVersion,
                                ga::proxy::kCmdConnect, 0x00,
                                ga::proxy::kAtypIpv4, 127, 0, 0, 1, 0, 80};
  REQUIRE(::send(c, req, sizeof(req), MSG_NOSIGNAL) ==
          static_cast<ssize_t>(sizeof(req)));

  std::vector<std::uint8_t> rep;
  REQUIRE(pump_until_reply(&srv, c, &rep, 10));
  CHECK(rep[1] == ga::proxy::kRepCmdNotSupported);
  CHECK(srv.associations() == 0);
  CHECK(read_eof(c));
  ::close(c);
}

TEST_CASE("socks5: CONNECT 移交给回调, fd 与目标原样交出") {
  Socks5Server srv;
  std::string err;
  REQUIRE(srv.listen(0, "127.0.0.1", &err));
  int got_fd = -1;
  std::vector<std::uint8_t> got_target;
  srv.set_connect_handler(
      [&](Socks5Server::ConnectRequest&& req) {
        got_fd = req.fd;
        got_target = std::move(req.target);
      });
  const int c = connect_loopback(srv.port());
  REQUIRE(c >= 0);
  REQUIRE(greet(&srv, c));

  const std::uint8_t req[10] = {ga::proxy::kSocksVersion,
                                ga::proxy::kCmdConnect, 0x00,
                                ga::proxy::kAtypIpv4, 127, 0, 0, 1, 0x1F, 0x90};
  REQUIRE(::send(c, req, sizeof(req), MSG_NOSIGNAL) ==
          static_cast<ssize_t>(sizeof(req)));
  for (int i = 0; i < 100 && got_fd < 0; ++i) {
    srv.poll(0);
    ::usleep(1000);
  }
  REQUIRE(got_fd >= 0);
  CHECK(got_target ==
        std::vector<std::uint8_t>{ga::proxy::kAtypIpv4, 127, 0, 0, 1, 0x1F,
                                  0x90});
  // 回调接管 fd 后主状态机不能再关闭它; 连接仍可收发.
  const std::uint8_t byte = 0x5a;
  REQUIRE(::send(c, &byte, 1, MSG_NOSIGNAL) == 1);
  pollfd p{got_fd, POLLIN, 0};
  REQUIRE(::poll(&p, 1, 1000) > 0);
  std::uint8_t back = 0;
  REQUIRE(::recv(got_fd, &back, 1, 0) == 1);
  CHECK(back == byte);
  CHECK(::send(got_fd, &byte, 1, MSG_NOSIGNAL) == 1);
  REQUIRE(::recv(c, &back, 1, 0) == 1);
  CHECK(back == byte);
  ::close(got_fd);
  ::close(c);
  srv.poll(0);
  CHECK(srv.associations() == 0);
}

TEST_CASE("socks5: 未知 ATYP 回 0x08") {
  Socks5Server srv;
  std::string err;
  REQUIRE(srv.listen(0, "127.0.0.1", &err));
  const int c = connect_loopback(srv.port());
  REQUIRE(c >= 0);
  REQUIRE(greet(&srv, c));

  const std::uint8_t req[6] = {ga::proxy::kSocksVersion,
                               ga::proxy::kCmdUdpAssociate, 0x00, 0x09, 0, 0};
  REQUIRE(::send(c, req, sizeof(req), MSG_NOSIGNAL) ==
          static_cast<ssize_t>(sizeof(req)));

  std::vector<std::uint8_t> rep;
  REQUIRE(pump_until_reply(&srv, c, &rep, 10));
  CHECK(rep[1] == ga::proxy::kRepAtypNotSupported);
  ::close(c);
}

TEST_CASE("socks5: 没有可接受的认证方式时回 0xFF 并关闭") {
  Socks5Server srv;
  std::string err;
  REQUIRE(srv.listen(0, "127.0.0.1", &err));
  const int c = connect_loopback(srv.port());
  REQUIRE(c >= 0);

  // 只提供 GSSAPI(0x01). 我们不支持任何需要认证的方法, 必须直接拒绝,
  // 而不是"挑一个最接近的"— 后者会让客户端以为认证成功了.
  const std::uint8_t g[3] = {ga::proxy::kSocksVersion, 1, 0x01};
  REQUIRE(::send(c, g, sizeof(g), MSG_NOSIGNAL) ==
          static_cast<ssize_t>(sizeof(g)));

  std::vector<std::uint8_t> rep;
  REQUIRE(pump_until_reply(&srv, c, &rep, 2));
  CHECK(rep[1] == ga::proxy::kMethodNoneAcceptable);
  CHECK(read_eof(c));
  ::close(c);
}

TEST_CASE("socks5: 版本号不对就直接断开, 不回任何字节") {
  Socks5Server srv;
  std::string err;
  REQUIRE(srv.listen(0, "127.0.0.1", &err));
  const int c = connect_loopback(srv.port());
  REQUIRE(c >= 0);

  const std::uint8_t g[3] = {0x04, 1, 0x00};  // SOCKS4 的 greeting
  REQUIRE(::send(c, g, sizeof(g), MSG_NOSIGNAL) ==
          static_cast<ssize_t>(sizeof(g)));

  CHECK(pump_eof(&srv, c));
  CHECK(srv.associations() == 0);
  CHECK(srv.control_bad() == 1);
  ::close(c);
}

TEST_CASE("socks5: 分片到达的 greeting 要等齐再处理") {
  Socks5Server srv;
  std::string err;
  REQUIRE(srv.listen(0, "127.0.0.1", &err));
  const int c = connect_loopback(srv.port());
  REQUIRE(c >= 0);

  // 只发 VER 一个字节. 服务端必须留着连接等 (半包是 TCP 的常态, 不是错误),
  // 而不是"读到了一点就按协议错断开".
  const std::uint8_t one = ga::proxy::kSocksVersion;
  REQUIRE(::send(c, &one, 1, MSG_NOSIGNAL) == 1);
  pump_only(&srv, 20);
  pollfd p{c, POLLIN, 0};
  CHECK(::poll(&p, 1, 0) == 0);  // 没有任何回应

  const std::uint8_t rest[2] = {1, ga::proxy::kMethodNoAuth};
  REQUIRE(::send(c, rest, sizeof(rest), MSG_NOSIGNAL) ==
          static_cast<ssize_t>(sizeof(rest)));
  std::vector<std::uint8_t> rep;
  REQUIRE(pump_until_reply(&srv, c, &rep, 2));
  CHECK(rep[1] == ga::proxy::kMethodNoAuth);
  ::close(c);
}

TEST_CASE("socks5: 控制连接超过上限时拒绝新连接而不是拖垮自己") {
  Socks5Server srv;
  std::string err;
  REQUIRE(srv.listen(0, "127.0.0.1", &err));

  std::vector<int> fds;
  for (int i = 0; i < 33; ++i) {  // kMaxConns = 32
    const int fd = connect_loopback(srv.port());
    REQUIRE(fd >= 0);
    fds.push_back(fd);
  }
  pump_only(&srv, 20);
  CHECK(srv.accepted() == 32);
  CHECK(srv.rejected() == 1);
  CHECK(srv.connections() == 32);

  for (int fd : fds) {
    ::close(fd);
  }
  pump_only(&srv, 20);
  CHECK(srv.connections() == 0);
}

TEST_CASE("socks5: 信封解析的边界") {
  using ga::proxy::Envelope;
  using ga::proxy::parse_envelope;

  // IPv4 + 载荷
  const std::uint8_t v4[9] = {ga::proxy::kAtypIpv4, 127, 0, 0, 1, 0x1F, 0x90,
                              'h', 'i'};
  Envelope e;
  REQUIRE(parse_envelope(v4, &e));
  CHECK(e.atyp == ga::proxy::kAtypIpv4);
  CHECK(e.addr.size() == 4);
  CHECK(e.port == 8080);
  CHECK(e.data.size() == 2);
  CHECK(e.data[0] == 'h');

  // 域名: 长度字节在地址字段里, 端口紧跟其后
  const std::uint8_t dom[11] = {ga::proxy::kAtypDomain, 7, 'e', 'x', 'a', 'm',
                                'p', 'l', 'e', 0x00, 0x35};
  REQUIRE(parse_envelope(dom, &e));
  CHECK(e.addr.size() == 8);  // 长度字节 + 7 个字符
  CHECK(e.port == 53);
  CHECK(e.data.empty());

  // 截断: 头不够, 地址不够, 长度为 0 的域名都拒绝
  const std::uint8_t short1[2] = {ga::proxy::kAtypIpv4, 1};
  CHECK_FALSE(parse_envelope(short1, &e));
  const std::uint8_t short2[6] = {ga::proxy::kAtypIpv4, 1, 2, 3, 4, 5};
  CHECK_FALSE(parse_envelope(short2, &e));
  const std::uint8_t short3[3] = {ga::proxy::kAtypDomain, 9, 'a'};
  CHECK_FALSE(parse_envelope(short3, &e));
  const std::uint8_t bad[3] = {0x09, 0, 0};
  CHECK_FALSE(parse_envelope(bad, &e));
}

TEST_CASE("socks5: 信封与 sockaddr 的双向转换") {
  using ga::proxy::envelope_addr_to_sockaddr;
  using ga::proxy::write_envelope;

  const sockaddr_storage v4 = loopback_addr(4042);
  std::vector<std::uint8_t> buf;
  const std::uint8_t payload[3] = {1, 2, 3};
  REQUIRE(write_envelope(v4, payload, &buf));
  CHECK(buf.size() == 1 + 4 + 2 + 3);

  sockaddr_storage back{};
  REQUIRE(envelope_addr_to_sockaddr(ga::proxy::kAtypIpv4, {buf.data() + 1, 4},
                                    4042, &back));
  CHECK(reinterpret_cast<sockaddr_in*>(&back)->sin_family == AF_INET);
  CHECK(ntohs(reinterpret_cast<sockaddr_in*>(&back)->sin_port) == 4042);

  // 域名不在这里解析 (DNS 属于出口侧), 所以一律 false
  const std::uint8_t dom[8] = {7, 'e', 'x', 'a', 'm', 'p', 'l', 'e'};
  CHECK_FALSE(envelope_addr_to_sockaddr(ga::proxy::kAtypDomain, dom, 53, &back));
  // IPv6 长度必须是 16
  const std::uint8_t v6short[4] = {0, 0, 0, 0};
  CHECK_FALSE(
      envelope_addr_to_sockaddr(ga::proxy::kAtypIpv6, v6short, 53, &back));
  const std::uint8_t v6[16] = {0, 0, 0, 0, 0, 0, 0, 0,
                               0, 0, 0, 0, 0, 0, 0, 1};
  REQUIRE(envelope_addr_to_sockaddr(ga::proxy::kAtypIpv6, v6, 53, &back));
  CHECK(reinterpret_cast<sockaddr_in6*>(&back)->sin6_family == AF_INET6);

  // 不支持的地址族: 写不出来, 且不能留下半个信封
  sockaddr_storage weird{};
  weird.ss_family = AF_UNIX;
  buf.assign({9, 9});
  CHECK_FALSE(write_envelope(weird, payload, &buf));
  CHECK(buf.empty());
}

TEST_CASE("socks5: 流前缀 isolate 内层信封") {
  using ga::proxy::FlowEnvelope;
  using ga::proxy::parse_flow_envelope;
  using ga::proxy::write_flow_envelope;

  std::vector<std::uint8_t> buf;
  const std::uint8_t payload[2] = {0xAA, 0xBB};
  REQUIRE(write_flow_envelope(7, loopback_addr(53), payload, &buf));
  CHECK(buf.size() == 4 + 1 + 4 + 2 + 2);

  FlowEnvelope fe;
  REQUIRE(parse_flow_envelope(buf, &fe));
  CHECK(fe.flow_id == 7);
  CHECK(fe.env.port == 53);
  CHECK(fe.env.data.size() == 2);

  // 完整 32 位非零 ID 都是普通流 ID, 最高位不再有特殊含义.
  REQUIRE(write_flow_envelope(0x80000003u, loopback_addr(53), payload, &buf));
  REQUIRE(parse_flow_envelope(buf, &fe));
  CHECK(fe.flow_id == 0x80000003u);

  // flow_id 0 是"没有流"的哨兵: 写和读都必须拒绝
  CHECK_FALSE(write_flow_envelope(0, loopback_addr(53), payload, &buf));
  const std::uint8_t zero[11] = {0, 0, 0, 0, ga::proxy::kAtypIpv4, 1, 2,
                                 3, 4, 0, 53};
  CHECK_FALSE(parse_flow_envelope(zero, &fe));
  // 长度不足 4 + 7
  const std::uint8_t too_short[6] = {0, 0, 0, 1, 1, 2};
  CHECK_FALSE(parse_flow_envelope(too_short, &fe));
  // 内层信封坏
  const std::uint8_t bad_inner[12] = {0, 0, 0, 1, 0x09, 1, 2, 3, 4, 0, 53, 0};
  CHECK_FALSE(parse_flow_envelope(bad_inner, &fe));
}

TEST_CASE("socks5: UDP 请求头剥离与 FRAG 拒绝") {
  using ga::proxy::strip_udp_request;
  using ga::proxy::write_udp_request;

  std::vector<std::uint8_t> req;
  const std::uint8_t payload[2] = {'o', 'k'};
  REQUIRE(write_udp_request(loopback_addr(53), payload, &req));
  CHECK(req.size() == 3 + 1 + 4 + 2 + 2);

  std::span<const std::uint8_t> env;
  REQUIRE(strip_udp_request(req, &env));
  CHECK(env.size() == 1 + 4 + 2 + 2);

  // FRAG != 0: 本项目不做分片重组, 必须拒绝而不是"假装支持"
  req[2] = 1;
  CHECK_FALSE(strip_udp_request(req, &env));
  req[2] = 0;
  // 连 RSV/FRAG 都放不下的包
  const std::uint8_t tiny[2] = {0, 0};
  CHECK_FALSE(strip_udp_request(tiny, &env));

  // RSV 非 0 同样拒绝; 不支持的地址族写不出请求头.
  req.assign({1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0});
  CHECK_FALSE(strip_udp_request(req, &env));
  sockaddr_storage weird{};
  weird.ss_family = AF_UNIX;
  std::vector<std::uint8_t> bad_req;
  CHECK_FALSE(write_udp_request(weird, payload, &bad_req));
  CHECK(bad_req.empty());

  // 域名字段边界: 空地址 / 长度字节超过实际内容.
  CHECK(ga::proxy::domain_of({}).empty());
  const std::uint8_t dom_short[2] = {5, 'a'};
  CHECK(ga::proxy::domain_of(dom_short).empty());
  const std::uint8_t dom_ok[4] = {3, 'a', 'b', 'c'};
  CHECK(ga::proxy::domain_of(dom_ok) == "abc");

  // IPv4 地址长度不对也要拒绝.
  sockaddr_storage back{};
  const std::uint8_t v4short[3] = {1, 2, 3};
  CHECK_FALSE(
      ga::proxy::envelope_addr_to_sockaddr(ga::proxy::kAtypIpv4, v4short, 53,
                                           &back));
}

TEST_CASE("socks5: 控制连接的各种畸形输入") {
  // 绑定地址不是 IPv4: 直接报错, 不留下半开的监听 socket.
  {
    Socks5Server bad;
    std::string err;
    CHECK_FALSE(bad.listen(0, "not-an-ip", &err));
    CHECK(err.find("bad bind address") != std::string::npos);
  }
  // 端口已被占用: bind 失败也要明确返回.
  {
    Socks5Server first;
    std::string err;
    REQUIRE(first.listen(0, "127.0.0.1", &err));
    Socks5Server second;
    CHECK_FALSE(second.listen(first.port(), "127.0.0.1", &err));
    CHECK(err.find("bind") != std::string::npos);
  }

  // greeting 声称有 2 种方法但只发了 1 个: 必须继续等, 不能提前处理.
  {
    Socks5Server srv;
    std::string err;
    REQUIRE(srv.listen(0, "127.0.0.1", &err));
    const int c = connect_loopback(srv.port());
    REQUIRE(c >= 0);
    const std::uint8_t partial[3] = {ga::proxy::kSocksVersion, 2,
                                     ga::proxy::kMethodNoAuth};
    REQUIRE(::send(c, partial, sizeof(partial), MSG_NOSIGNAL) ==
            static_cast<ssize_t>(sizeof(partial)));
    pump_only(&srv, 20);
    pollfd p{c, POLLIN, 0};
    CHECK(::poll(&p, 1, 0) == 0);
    const std::uint8_t last = 0x01;
    REQUIRE(::send(c, &last, 1, MSG_NOSIGNAL) == 1);
    std::vector<std::uint8_t> rep;
    REQUIRE(pump_until_reply(&srv, c, &rep, 2));
    CHECK(rep[1] == ga::proxy::kMethodNoAuth);
    ::close(c);
  }

  // 已通过 greeting, 但 request 的 VER 不是 5: 直接断开, 不回任何字节.
  {
    Socks5Server srv;
    std::string err;
    REQUIRE(srv.listen(0, "127.0.0.1", &err));
    const int c = connect_loopback(srv.port());
    REQUIRE(c >= 0);
    REQUIRE(greet(&srv, c));
    const std::uint8_t req[10] = {0x04, ga::proxy::kCmdUdpAssociate, 0,
                                  ga::proxy::kAtypIpv4, 0, 0, 0, 0, 0, 0};
    REQUIRE(::send(c, req, sizeof(req), MSG_NOSIGNAL) ==
            static_cast<ssize_t>(sizeof(req)));
    CHECK(pump_eof(&srv, c));
    CHECK(srv.associations() == 0);
    ::close(c);
  }

  // 域名请求分片到达, 齐了以后再成功.
  {
    Socks5Server srv;
    std::string err;
    REQUIRE(srv.listen(0, "127.0.0.1", &err));
    srv.set_relay_endpoint(loopback_addr(40001));
    const int c = connect_loopback(srv.port());
    REQUIRE(c >= 0);
    REQUIRE(greet(&srv, c));
    const std::uint8_t head[5] = {ga::proxy::kSocksVersion,
                                  ga::proxy::kCmdUdpAssociate, 0,
                                  ga::proxy::kAtypDomain, 3};
    REQUIRE(::send(c, head, sizeof(head), MSG_NOSIGNAL) ==
            static_cast<ssize_t>(sizeof(head)));
    pump_only(&srv, 10);
    pollfd p{c, POLLIN, 0};
    CHECK(::poll(&p, 1, 0) == 0);
    const std::uint8_t tail[5] = {'a', 'b', 'c', 0x1F, 0x90};
    REQUIRE(::send(c, tail, sizeof(tail), MSG_NOSIGNAL) ==
            static_cast<ssize_t>(sizeof(tail)));
    std::vector<std::uint8_t> rep;
    REQUIRE(pump_until_reply(&srv, c, &rep, 10));
    CHECK(rep[1] == ga::proxy::kRepSuccess);
    ::close(c);
  }

  // IPv6 目标地址也要能解析并回成功.
  {
    Socks5Server srv;
    std::string err;
    REQUIRE(srv.listen(0, "127.0.0.1", &err));
    srv.set_relay_endpoint(loopback_addr(40002));
    const int c = connect_loopback(srv.port());
    REQUIRE(c >= 0);
    REQUIRE(greet(&srv, c));
    std::uint8_t req[22] = {ga::proxy::kSocksVersion,
                            ga::proxy::kCmdUdpAssociate, 0,
                            ga::proxy::kAtypIpv6};
    req[21] = 53;
    REQUIRE(::send(c, req, sizeof(req), MSG_NOSIGNAL) ==
            static_cast<ssize_t>(sizeof(req)));
    std::vector<std::uint8_t> rep;
    REQUIRE(pump_until_reply(&srv, c, &rep, 10));
    CHECK(rep[1] == ga::proxy::kRepSuccess);
    ::close(c);
  }

  // relay 端点是通配地址时, BND 必须换回控制连接的本端地址, 而不是 0.0.0.0.
  {
    Socks5Server srv;
    std::string err;
    REQUIRE(srv.listen(0, "127.0.0.1", &err));
    sockaddr_storage any = loopback_addr(40003);
    reinterpret_cast<sockaddr_in*>(&any)->sin_addr.s_addr = htonl(INADDR_ANY);
    srv.set_relay_endpoint(any);
    const int c = connect_loopback(srv.port());
    REQUIRE(c >= 0);
    REQUIRE(greet(&srv, c));
    const std::uint8_t req[10] = {ga::proxy::kSocksVersion,
                                  ga::proxy::kCmdUdpAssociate, 0,
                                  ga::proxy::kAtypIpv4, 0, 0, 0, 0, 0, 0};
    REQUIRE(::send(c, req, sizeof(req), MSG_NOSIGNAL) ==
            static_cast<ssize_t>(sizeof(req)));
    std::vector<std::uint8_t> rep;
    REQUIRE(pump_until_reply(&srv, c, &rep, 10));
    CHECK(rep[1] == ga::proxy::kRepSuccess);
    CHECK(rep[4] == 127);
    CHECK(rep[7] == 1);

    // 已授权的控制连接收到垃圾字节也要丢弃而不是崩; 关联计数不变.
    const std::uint8_t junk[3] = {0xde, 0xad, 0xbe};
    REQUIRE(::send(c, junk, sizeof(junk), MSG_NOSIGNAL) ==
            static_cast<ssize_t>(sizeof(junk)));
    pump_only(&srv, 20);
    CHECK(srv.associations() == 1);
    ::close(c);
    pump_only(&srv, 30);
    CHECK(srv.associations() == 0);
  }

  // relay 端点族不可表示时, 回明确的失败码而不是发半个响应.
  {
    Socks5Server srv;
    std::string err;
    REQUIRE(srv.listen(0, "127.0.0.1", &err));
    sockaddr_storage bad_ep{};
    bad_ep.ss_family = AF_UNIX;
    srv.set_relay_endpoint(bad_ep);
    const int c = connect_loopback(srv.port());
    REQUIRE(c >= 0);
    REQUIRE(greet(&srv, c));
    const std::uint8_t req[10] = {ga::proxy::kSocksVersion,
                                  ga::proxy::kCmdUdpAssociate, 0,
                                  ga::proxy::kAtypIpv4, 0, 0, 0, 0, 0, 0};
    REQUIRE(::send(c, req, sizeof(req), MSG_NOSIGNAL) ==
            static_cast<ssize_t>(sizeof(req)));
    std::vector<std::uint8_t> rep;
    REQUIRE(pump_until_reply(&srv, c, &rep, 10));
    CHECK(rep[1] == ga::proxy::kRepAtypNotSupported);
    CHECK(srv.associations() == 0);
    ::close(c);
  }
}

TEST_CASE("socks5: 辅助函数空输入、不支持命令与分片域名请求") {
  // 写失败应答时 fd 无效直接返回 false; 未 listen 的 Socks5Server::poll 是空操作.
  CHECK_FALSE(ga::proxy::send_socks5_reply(-1, ga::proxy::kRepGeneralFailure));
  {
    Socks5Server idle;
    CHECK(idle.poll(0) == 0);
    CHECK(idle.associations() == 0);
  }

  // 流信封外层目标地址族不受支持: 写不出去, 不产出半条信封.
  {
    sockaddr_storage weird{};
    weird.ss_family = AF_UNIX;
    std::vector<std::uint8_t> buf;
    const std::uint8_t payload[1] = {0x42};
    CHECK_FALSE(
        ga::proxy::write_flow_envelope(7, weird, payload, &buf));
  }

  // BIND (0x02) 明确拒绝: 回 0x07 后关闭连接.
  {
    Socks5Server srv;
    std::string err;
    REQUIRE(srv.listen(0, "127.0.0.1", &err));
    const int c = connect_loopback(srv.port());
    REQUIRE(c >= 0);
    REQUIRE(greet(&srv, c));
    const std::uint8_t req[10] = {ga::proxy::kSocksVersion, 0x02, 0x00,
                                  ga::proxy::kAtypIpv4, 0, 0, 0, 0, 0, 0};
    REQUIRE(::send(c, req, sizeof(req), MSG_NOSIGNAL) ==
            static_cast<ssize_t>(sizeof(req)));
    std::vector<std::uint8_t> rep;
    REQUIRE(pump_until_reply(&srv, c, &rep, 10));
    CHECK(rep[1] == ga::proxy::kRepCmdNotSupported);
    CHECK(read_eof(c));
    ::close(c);
  }

  // 域名请求只到了 ATYP 还没到长度字节: 必须继续等, 补齐后正常授权.
  {
    Socks5Server srv;
    std::string err;
    REQUIRE(srv.listen(0, "127.0.0.1", &err));
    srv.set_relay_endpoint(loopback_addr(40010));
    const int c = connect_loopback(srv.port());
    REQUIRE(c >= 0);
    REQUIRE(greet(&srv, c));
    const std::uint8_t head[4] = {ga::proxy::kSocksVersion,
                                  ga::proxy::kCmdUdpAssociate, 0,
                                  ga::proxy::kAtypDomain};
    REQUIRE(::send(c, head, sizeof(head), MSG_NOSIGNAL) ==
            static_cast<ssize_t>(sizeof(head)));
    pump_only(&srv, 10);
    pollfd p{c, POLLIN, 0};
    CHECK(::poll(&p, 1, 0) == 0);
    const std::uint8_t rest[7] = {4, 't', 'e', 's', 't', 0x1F, 0x90};
    REQUIRE(::send(c, rest, sizeof(rest), MSG_NOSIGNAL) ==
            static_cast<ssize_t>(sizeof(rest)));
    std::vector<std::uint8_t> rep;
    REQUIRE(pump_until_reply(&srv, c, &rep, 10));
    CHECK(rep[1] == ga::proxy::kRepSuccess);
    ::close(c);
    pump_only(&srv, 20);
    CHECK(srv.associations() == 0);
  }
}
