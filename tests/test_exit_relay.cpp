#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

#include "doctest.h"
#include "net/addr.h"
#include "proxy/socks5.h"
#include "tunnel/exit_relay.h"

// 出口中继的纯逻辑: 流表准入/淘汰, TTL 回收, 域名缓存与目标解析.
// 不碰真实目标与网络 DNS (只用 /etc/hosts 里的 localhost 验证解析成功分支).

using ga::proxy::Envelope;
using ga::proxy::kAtypDomain;
using ga::proxy::kAtypIpv4;
using ga::proxy::kAtypIpv6;
using ga::tunnel::dns_cache_store;
using ga::tunnel::ExitRelay;
using ga::tunnel::expire_flows;
using ga::tunnel::kDefaultMaxUdpFlows;
using ga::tunnel::kDnsTtlNs;
using ga::tunnel::kMaxDnsCacheEntries;
using ga::tunnel::relay_flow;
using ga::tunnel::relay_target;

namespace {

constexpr std::int64_t kMs = 1'000'000;
constexpr std::int64_t kSec = 1'000 * kMs;

sockaddr_storage v4_addr(std::uint32_t host_order_ip, std::uint16_t port) {
  sockaddr_storage ss{};
  auto* in = reinterpret_cast<sockaddr_in*>(&ss);
  in->sin_family = AF_INET;
  in->sin_addr.s_addr = htonl(host_order_ip);
  in->sin_port = htons(port);
  return ss;
}

sockaddr_storage v6_addr(const char* ip, std::uint16_t port) {
  sockaddr_storage ss{};
  auto* in = reinterpret_cast<sockaddr_in6*>(&ss);
  in->sin6_family = AF_INET6;
  in->sin6_port = htons(port);
  REQUIRE(::inet_pton(AF_INET6, ip, &in->sin6_addr) == 1);
  return ss;
}

Envelope domain_envelope(const std::string& host,
                         std::vector<std::uint8_t>* storage) {
  storage->clear();
  storage->push_back(static_cast<std::uint8_t>(host.size()));
  storage->insert(storage->end(), host.begin(), host.end());
  Envelope e;
  e.atyp = kAtypDomain;
  e.addr = *storage;
  e.port = 5353;
  return e;
}

}  // namespace

TEST_CASE("exit relay: relay_target 解析 IPv4/IPv6 与非法类型") {
  ExitRelay relay;
  relay.bind_addr4 = "127.0.0.1";
  sockaddr_storage out{};

  const std::uint8_t v4[] = {127, 0, 0, 1};
  Envelope e;
  e.atyp = kAtypIpv4;
  e.addr = v4;
  e.port = 8080;
  REQUIRE(relay_target(&relay, e, 0, &out));
  const auto* in = reinterpret_cast<const sockaddr_in*>(&out);
  CHECK(in->sin_family == AF_INET);
  CHECK(ntohl(in->sin_addr.s_addr) == 0x7f000001u);
  CHECK(ntohs(in->sin_port) == 8080);

  std::uint8_t v6[16] = {};
  v6[15] = 1;
  e.atyp = kAtypIpv6;
  e.addr = v6;
  e.port = 443;
  REQUIRE(relay_target(&relay, e, 0, &out));
  CHECK(reinterpret_cast<const sockaddr_in6*>(&out)->sin6_family == AF_INET6);
  CHECK(ntohs(reinterpret_cast<const sockaddr_in6*>(&out)->sin6_port) == 443);

  // 未知 atyp 直接拒绝.
  e.atyp = 0x09;
  e.addr = v4;
  CHECK_FALSE(relay_target(&relay, e, 0, &out));

  // 域名长度字节为 0: domain_of 返回空串, 拒绝且不计 DNS 失败.
  const std::uint8_t empty_domain[1] = {0};
  e.atyp = kAtypDomain;
  e.addr = empty_domain;
  CHECK_FALSE(relay_target(&relay, e, 0, &out));
  CHECK(relay.unresolved == 0);

  // 域名非法 (内嵌 NUL): resolve_domain 拒绝, 计 unresolved.
  const std::uint8_t nul_domain[4] = {3, 'a', 0, 'b'};
  e.addr = nul_domain;
  CHECK_FALSE(relay_target(&relay, e, 0, &out));
  CHECK(relay.unresolved == 1);
}

TEST_CASE("exit relay: relay_target 命中/刷新域名缓存") {
  ExitRelay relay;
  relay.bind_addr4 = "127.0.0.1";
  sockaddr_storage out{};

  // 预先写入缓存: 直接命中, 不发 DNS; 端口取自信封, 地址取自缓存.
  const sockaddr_storage cached = v4_addr(0xc0000207u, 1);
  dns_cache_store(&relay, "game.example", cached, 100 * kSec);
  std::vector<std::uint8_t> storage;
  const Envelope e = domain_envelope("game.example", &storage);
  REQUIRE(relay_target(&relay, e, 120 * kSec, &out));
  const auto* in = reinterpret_cast<const sockaddr_in*>(&out);
  CHECK(ntohl(in->sin_addr.s_addr) == 0xc0000207u);
  CHECK(ntohs(in->sin_port) == 5353);

  // 缓存过期后重新解析 (localhost 在 /etc/hosts 里, 不依赖外网 DNS),
  // 并把新结果写回缓存.
  const Envelope local = domain_envelope("localhost", &storage);
  dns_cache_store(&relay, "localhost", cached, 0);
  REQUIRE(relay.dns.find("localhost") != relay.dns.end());
  relay.dns["localhost"].expires_ns = 1;
  const std::int64_t now = 200 * kSec;
  REQUIRE(relay_target(&relay, local, now, &out));
  const auto* lo = reinterpret_cast<const sockaddr_in*>(&out);
  CHECK(lo->sin_family == AF_INET);
  CHECK(ntohl(lo->sin_addr.s_addr) == 0x7f000001u);
  CHECK(ntohs(lo->sin_port) == 5353);
  CHECK(relay.dns["localhost"].expires_ns == now + kDnsTtlNs);
  CHECK(ntohl(reinterpret_cast<const sockaddr_in*>(&relay.dns["localhost"].addr)
                  ->sin_addr.s_addr) == 0x7f000001u);
}

TEST_CASE("exit relay: cached IPv6 domain target sets sin6_port") {
  ExitRelay relay;
  sockaddr_storage cached = v6_addr("2001:db8::7", 0);
  dns_cache_store(&relay, "game6.example", cached, 100 * kSec);
  std::vector<std::uint8_t> storage;
  const Envelope e = domain_envelope("game6.example", &storage);
  sockaddr_storage out{};
  REQUIRE(relay_target(&relay, e, 120 * kSec, &out));
  const auto* got = reinterpret_cast<const sockaddr_in6*>(&out);
  CHECK(got->sin6_family == AF_INET6);
  CHECK(ntohs(got->sin6_port) == 5353);
  const auto* want = reinterpret_cast<const sockaddr_in6*>(&cached);
  CHECK(std::memcmp(&got->sin6_addr, &want->sin6_addr,
                    sizeof(want->sin6_addr)) == 0);
}

TEST_CASE("exit relay: v4-mapped IPv6 literals normalize to IPv4") {
  ExitRelay relay;
  sockaddr_storage mapped = v6_addr("::ffff:127.0.0.1", 80);
  std::vector<std::uint8_t> addr_bytes(16);
  const auto* in = reinterpret_cast<const sockaddr_in6*>(&mapped);
  std::memcpy(addr_bytes.data(), &in->sin6_addr, 16);
  Envelope e;
  e.atyp = kAtypIpv6;
  e.addr = addr_bytes;
  e.port = 8080;
  sockaddr_storage out{};
  REQUIRE(relay_target(&relay, e, 0, &out));
  CHECK(out.ss_family == AF_INET);
  const auto* v4 = reinterpret_cast<const sockaddr_in*>(&out);
  CHECK(ntohl(v4->sin_addr.s_addr) == 0x7f000001u);
  CHECK(ntohs(v4->sin_port) == 8080);
  CHECK(ga::net::is_loopback_addr(out));
}

TEST_CASE("exit relay: flow socket follows target family and loopback bind") {
  ExitRelay relay;
  relay.bind_addr4 = "127.0.0.1";
  relay.bind_addr6 = "::1";
  const sockaddr_storage target4 = v4_addr(0x7f000001u, 5000);
  ExitRelay::Flow* f = relay_flow(&relay, 7, &target4, 10);
  REQUIRE(f != nullptr);
  CHECK(f->family == AF_INET);
  CHECK(f->loopback_bound);
  const int fd4 = f->sock.fd();
  REQUIRE(fd4 >= 0);
  sockaddr_storage bound4{};
  socklen_t len = sizeof(bound4);
  REQUIRE(::getsockname(fd4, reinterpret_cast<sockaddr*>(&bound4), &len) == 0);
  CHECK(bound4.ss_family == AF_INET);
  CHECK(ntohl(reinterpret_cast<sockaddr_in*>(&bound4)->sin_addr.s_addr) ==
        0x7f000001u);

  const sockaddr_storage target6 = v6_addr("::1", 5001);
  ExitRelay::Flow* f2 = relay_flow(&relay, 7, &target6, 20);
  CHECK(f2 == f);
  CHECK(f2->family == AF_INET6);
  CHECK(f2->loopback_bound);
  CHECK(f2->sock.fd() != fd4);
  CHECK(relay.bind_failed == 0);
  sockaddr_storage bound6{};
  len = sizeof(bound6);
  REQUIRE(::getsockname(f2->sock.fd(), reinterpret_cast<sockaddr*>(&bound6),
                        &len) == 0);
  CHECK(bound6.ss_family == AF_INET6);
  CHECK(IN6_IS_ADDR_LOOPBACK(
      &reinterpret_cast<const sockaddr_in6*>(&bound6)->sin6_addr));
}

TEST_CASE("exit relay: non-loopback IPv6 target binds relay-bind6") {
  ExitRelay relay;
  relay.bind_addr4 = "127.0.0.1";
  relay.bind_addr6 = "::";
  const sockaddr_storage target6 = v6_addr("2001:db8::9", 5002);
  ExitRelay::Flow* f = relay_flow(&relay, 9, &target6, 10);
  REQUIRE(f != nullptr);
  CHECK(f->family == AF_INET6);
  CHECK_FALSE(f->loopback_bound);
  CHECK(relay.bind_failed == 0);
  sockaddr_storage bound{};
  socklen_t len = sizeof(bound);
  REQUIRE(::getsockname(f->sock.fd(), reinterpret_cast<sockaddr*>(&bound),
                        &len) == 0);
  CHECK(bound.ss_family == AF_INET6);
  CHECK(IN6_IS_ADDR_UNSPECIFIED(
      &reinterpret_cast<const sockaddr_in6*>(&bound)->sin6_addr));
}

TEST_CASE("exit relay: resolve_domain_candidates rejects invalid names") {
  std::vector<sockaddr_storage> out;
  CHECK_FALSE(
      ga::proxy::resolve_domain_candidates("", 53, false, &out));
  CHECK_FALSE(ga::proxy::resolve_domain_candidates(std::string("a\0b", 3), 53,
                                                    false, &out));
  CHECK(out.empty());

  REQUIRE(ga::proxy::resolve_domain_candidates("localhost", 5353, false,
                                               &out));
  REQUIRE(!out.empty());
  CHECK(out.front().ss_family == AF_INET);
  CHECK(ntohs(reinterpret_cast<const sockaddr_in*>(&out.front())->sin_port) ==
        5353);
}

TEST_CASE("exit relay: order_domain_candidates prefers family stably") {
  const sockaddr_storage v4a = v4_addr(0xc0000201u, 1);
  const sockaddr_storage v4b = v4_addr(0xc0000202u, 1);
  const sockaddr_storage v6a = v6_addr("2001:db8::1", 1);
  const sockaddr_storage v6b = v6_addr("2001:db8::2", 1);
  const sockaddr_storage weird{};
  std::vector<sockaddr_storage> list{v6a, v4a, v6b, v4b, weird};
  ga::proxy::order_domain_candidates(&list, false);
  REQUIRE(list.size() == 4);
  CHECK(list[0].ss_family == AF_INET);
  CHECK(list[1].ss_family == AF_INET);
  CHECK(list[2].ss_family == AF_INET6);
  CHECK(list[3].ss_family == AF_INET6);
  CHECK(reinterpret_cast<const sockaddr_in*>(&list[0])->sin_addr.s_addr ==
        reinterpret_cast<const sockaddr_in*>(&v4a)->sin_addr.s_addr);
  CHECK(reinterpret_cast<const sockaddr_in*>(&list[1])->sin_addr.s_addr ==
        reinterpret_cast<const sockaddr_in*>(&v4b)->sin_addr.s_addr);

  ga::proxy::order_domain_candidates(&list, true);
  REQUIRE(list.size() == 4);
  CHECK(list[0].ss_family == AF_INET6);
  CHECK(list[1].ss_family == AF_INET6);
  CHECK(list[2].ss_family == AF_INET);
  CHECK(list[3].ss_family == AF_INET);
  CHECK(std::memcmp(&reinterpret_cast<const sockaddr_in6*>(&list[0])
                         ->sin6_addr,
                    &reinterpret_cast<const sockaddr_in6*>(&v6a)->sin6_addr,
                    sizeof(in6_addr)) == 0);
  CHECK(std::memcmp(&reinterpret_cast<const sockaddr_in6*>(&list[1])
                         ->sin6_addr,
                    &reinterpret_cast<const sockaddr_in6*>(&v6b)->sin6_addr,
                    sizeof(in6_addr)) == 0);
}

TEST_CASE("exit relay: dns_cache_store 过期清理、满员淘汰与原地更新") {
  ExitRelay relay;
  const sockaddr_storage a = v4_addr(0xc0000201u, 1);
  const std::int64_t t0 = 10'000 * kSec;

  dns_cache_store(&relay, "alpha", a, t0);
  REQUIRE(relay.dns.contains("alpha"));
  CHECK(relay.dns["alpha"].expires_ns == t0 + kDnsTtlNs);

  // 填满缓存, 每条错开一秒过期; 再插入新键时淘汰最早过期的一条.
  relay.dns.clear();
  for (std::size_t i = 0; i < kMaxDnsCacheEntries; ++i) {
    dns_cache_store(&relay, "h" + std::to_string(i), a, t0 + i * kSec);
  }
  REQUIRE(relay.dns.size() == kMaxDnsCacheEntries);
  dns_cache_store(&relay, "fresh", a, t0);
  CHECK(relay.dns.size() == kMaxDnsCacheEntries);
  CHECK(relay.dns.contains("fresh"));
  CHECK_FALSE(relay.dns.contains("h0"));
  CHECK(relay.dns.contains("h1"));
  CHECK(relay.dns.contains("h" + std::to_string(kMaxDnsCacheEntries - 1)));

  // 更新已存在的键不淘汰任何其它条目.
  const sockaddr_storage b = v4_addr(0xc0000202u, 2);
  dns_cache_store(&relay, "fresh", b, t0 + 1 * kSec);
  CHECK(relay.dns.size() == kMaxDnsCacheEntries);
  CHECK(relay.dns["fresh"].expires_ns == t0 + 1 * kSec + kDnsTtlNs);
  CHECK(ntohl(reinterpret_cast<const sockaddr_in*>(&relay.dns["fresh"].addr)
                  ->sin_addr.s_addr) == 0xc0000202u);

  // 缓存满且全部过期: 先清过期项, 新条目进来后只留它自己.
  relay.dns.clear();
  const std::int64_t now = 1'000 * kSec;
  for (std::size_t i = 0; i < kMaxDnsCacheEntries; ++i) {
    ExitRelay::Dns old;
    old.addr = a;
    old.expires_ns = now;
    relay.dns.emplace("old" + std::to_string(i), old);
  }
  dns_cache_store(&relay, "new", b, now);
  CHECK(relay.dns.size() == 1);
  CHECK(relay.dns.contains("new"));
}

TEST_CASE("exit relay: relay_flow 准入、全表 LRU 与上限可配") {
  CHECK(kDefaultMaxUdpFlows == 96);
  ExitRelay relay;
  relay.bind_addr4 = "127.0.0.1";
  const sockaddr_storage pub = v4_addr(0xc0000201u, 5000);
  const sockaddr_storage loop = v4_addr(0x7f000001u, 5000);

  // 0 是"没有流"的哨兵.
  CHECK(relay_flow(&relay, 0, &pub, 1) == nullptr);
  CHECK(relay.malformed == 1);
  CHECK(relay.flows.empty());

  // 新建流; 再次访问刷新 last_ns, 不换流对象.
  ExitRelay::Flow* f = relay_flow(&relay, 7, &pub, 100);
  REQUIRE(f != nullptr);
  CHECK(relay.flows.size() == 1);
  CHECK(f->last_ns == 100);
  ExitRelay::Flow* same = relay_flow(&relay, 7, &pub, 200);
  REQUIRE(same == f);
  CHECK(same->last_ns == 200);

  // 绑定失败只计数, 不留下半条流.
  ExitRelay bad;
  bad.bind_addr4 = "not-an-ip";
  CHECK(relay_flow(&bad, 1, &pub, 1) == nullptr);
  CHECK(bad.bind_failed == 1);
  CHECK(bad.flows.empty());

  // 表满时静态映射流与动态流一样参与 LRU 淘汰.
  ExitRelay full;
  full.bind_addr4 = "127.0.0.1";
  full.max_flows = 3;
  REQUIRE(relay_flow(&full, 2, &loop, 0) != nullptr);
  REQUIRE(relay_flow(&full, 1, &pub, 10) != nullptr);
  REQUIRE(relay_flow(&full, 3, &pub, 20) != nullptr);
  REQUIRE(full.flows.size() == 3);
  ExitRelay::Flow* added = relay_flow(&full, 100, &pub, 500);
  REQUIRE(added != nullptr);
  CHECK(full.flows.size() == 3);
  CHECK(full.flows.contains(100));
  CHECK(full.flows.contains(1));
  CHECK(full.flows.contains(3));
  CHECK_FALSE(full.flows.contains(2));
}

TEST_CASE("exit relay: 回环目标只绑 127.0.0.1, 目标切换时重绑") {
  ExitRelay relay;
  relay.bind_addr4 = "0.0.0.0";
  const sockaddr_storage pub = v4_addr(0xc0000201u, 5000);
  const sockaddr_storage loop = v4_addr(0x7f000001u, 5000);
  auto bound_v4 = [](const ExitRelay::Flow& f) {
    sockaddr_in in{};
    socklen_t len = sizeof(in);
    const int rc = ::getsockname(f.sock.fd(), reinterpret_cast<sockaddr*>(&in),
                                 &len);
    CHECK(rc == 0);
    return in;
  };

  ExitRelay::Flow* f = relay_flow(&relay, 7, &loop, 100);
  REQUIRE(f != nullptr);
  CHECK(f->loopback_bound);
  CHECK(ntohl(bound_v4(*f).sin_addr.s_addr) == 0x7f000001u);

  // SOCKS5 动态流同一 flow 切到公网目标: 必须重建为 --relay-bind4 绑定.
  ExitRelay::Flow* same = relay_flow(&relay, 7, &pub, 200);
  REQUIRE(same == f);
  CHECK_FALSE(f->loopback_bound);
  CHECK(bound_v4(*f).sin_addr.s_addr == htonl(INADDR_ANY));

  // 再切回回环目标: 重新收窄到 127.0.0.1, 不能沿用通配绑定的 socket.
  ExitRelay::Flow* back = relay_flow(&relay, 7, &loop, 300);
  REQUIRE(back == f);
  CHECK(f->loopback_bound);
  CHECK(ntohl(bound_v4(*f).sin_addr.s_addr) == 0x7f000001u);
}

TEST_CASE("exit relay: expire_flows 只回收严格超过 TTL 的流") {
  ExitRelay relay;
  relay.bind_addr4 = "127.0.0.1";
  const sockaddr_storage pub = v4_addr(0xc0000201u, 5000);
  REQUIRE(relay_flow(&relay, 1, &pub, 100) != nullptr);
  REQUIRE(relay_flow(&relay, 2, &pub, 200) != nullptr);
  REQUIRE(relay_flow(&relay, 3, &pub, 300) != nullptr);
  // 恰好等于 TTL (300 - 200 = 100) 不回收; 严格大于才回收.
  const std::size_t dropped = expire_flows(&relay, 400, 100);
  CHECK(dropped == 2);
  CHECK(relay.expired == 2);
  CHECK(relay.flows.size() == 1);
  CHECK(relay.flows.contains(3));
}
