#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "doctest.h"
#include "proxy/socks5.h"
#include "tunnel/exit_relay.h"

// 出口中继的纯逻辑: 流表准入/淘汰, TTL 回收, 域名缓存与目标解析.
// 不碰真实目标与网络 DNS (只用 /etc/hosts 里的 localhost 验证解析成功分支).

using ga::proxy::Envelope;
using ga::proxy::kAtypDomain;
using ga::proxy::kAtypIpv4;
using ga::proxy::kAtypIpv6;
using ga::proxy::kFlowIdPinned;
using ga::tunnel::dns_cache_store;
using ga::tunnel::ExitRelay;
using ga::tunnel::expire_flows;
using ga::tunnel::kDnsTtlNs;
using ga::tunnel::kMaxDnsCacheEntries;
using ga::tunnel::kMaxRelayFlows;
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
  relay.bind_addr = "127.0.0.1";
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
  relay.bind_addr = "127.0.0.1";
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

TEST_CASE("exit relay: relay_flow 准入、pinned 上限与 LRU 淘汰") {
  ExitRelay relay;
  relay.bind_addr = "127.0.0.1";

  // base id 0 (含带 pinned 标记的 0) 是畸形.
  CHECK(relay_flow(&relay, 0, nullptr, 1) == nullptr);
  CHECK(relay_flow(&relay, kFlowIdPinned, nullptr, 1) == nullptr);
  CHECK(relay.malformed == 2);
  CHECK(relay.flows.empty());

  // 新建流; 再次访问更新 last_ns; 带 pinned 标记访问同一行会升级为 pinned.
  ExitRelay::Flow* f = relay_flow(&relay, 7, nullptr, 100);
  REQUIRE(f != nullptr);
  CHECK(relay.flows.size() == 1);
  CHECK(f->last_ns == 100);
  CHECK_FALSE(f->pinned);
  ExitRelay::Flow* same = relay_flow(&relay, kFlowIdPinned | 7, nullptr, 200);
  REQUIRE(same == f);
  CHECK(same->last_ns == 200);
  CHECK(same->pinned);

  // 绑定失败只计数, 不留下半条流.
  ExitRelay bad;
  bad.bind_addr = "not-an-ip";
  CHECK(relay_flow(&bad, 1, nullptr, 1) == nullptr);
  CHECK(bad.bind_failed == 1);
  CHECK(bad.flows.empty());

  // 静态流上限: 16 条 pinned 后再来第 17 条置位协议违规标记.
  ExitRelay capped;
  capped.bind_addr = "127.0.0.1";
  for (std::uint32_t i = 1; i <= 16; ++i) {
    auto flow = std::make_unique<ExitRelay::Flow>();
    flow->pinned = true;
    flow->last_ns = i;
    capped.flows.emplace(i, std::move(flow));
  }
  CHECK(relay_flow(&capped, kFlowIdPinned | 17, nullptr, 100) == nullptr);
  CHECK(capped.pinned_limit_exceeded);
  CHECK(capped.flows.size() == 16);
  CHECK(capped.bind_failed == 0);

  // 64 条满员时淘汰最久未用的动态流, 且不淘汰更老的 pinned 流.
  ExitRelay full;
  full.bind_addr = "127.0.0.1";
  REQUIRE(relay_flow(&full, kFlowIdPinned | 2, nullptr, 0) != nullptr);
  for (std::uint32_t i = 1; i <= 63; ++i) {
    REQUIRE(relay_flow(&full, i == 2 ? 64 : i, nullptr, i) != nullptr);
  }
  REQUIRE(full.flows.size() == kMaxRelayFlows);
  REQUIRE(full.flows.contains(2));
  CHECK(full.flows.at(2)->pinned);
  ExitRelay::Flow* added = relay_flow(&full, 100, nullptr, 500);
  REQUIRE(added != nullptr);
  CHECK(full.flows.size() == kMaxRelayFlows);
  CHECK(full.flows.contains(100));
  CHECK(full.flows.contains(2));
  CHECK_FALSE(full.flows.contains(1));
}

TEST_CASE("exit relay: expire_flows 只回收严格超过 TTL 的流") {
  ExitRelay relay;
  relay.bind_addr = "127.0.0.1";
  REQUIRE(relay_flow(&relay, 1, nullptr, 100) != nullptr);
  REQUIRE(relay_flow(&relay, 2, nullptr, 200) != nullptr);
  REQUIRE(relay_flow(&relay, 3, nullptr, 300) != nullptr);
  // 恰好等于 TTL (300 - 200 = 100) 不回收; 严格大于才回收.
  const std::size_t dropped = expire_flows(&relay, 400, 100);
  CHECK(dropped == 2);
  CHECK(relay.expired == 2);
  CHECK(relay.flows.size() == 1);
  CHECK(relay.flows.contains(3));
}
