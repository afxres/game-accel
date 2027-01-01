#include "tunnel/exit_relay.h"

#include <arpa/inet.h>
#include <sys/socket.h>

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

#include "net/addr.h"
#include "net/flow_table.h"
#include "proxy/socks5.h"

namespace ga::tunnel {

// ── 出口中继 ────────────────────────────────────────────────────────────────
//
// 一条流一个独立 UDP socket (见下面的 Flow). 第一版是一个 socket 服务所有
// 目标: sendto (目标), 回包按 recvfrom 的源地址写回信封 — 单进程能对, 两个
// 游戏进程打同一个服务器必然串包, 因为源地址一模一样, 没有任何信息能区分.
// 分开之后"回包从哪个 socket 进来就属于哪条流", 什么都不用猜. 代价是每条流
// 一个 fd, 由流表上限的 LRU 兜住 (见 relay_flow()).
// 目标是回环时出口 socket 的绑定地址. 绑 0.0.0.0 会让这个随机端口对整个
// 网络可写: 任何外来包都会被当成"目标的回包"塞回隧道. 目标既然只在 lo 上,
// 收窄到回环是零代价的.
constexpr const char* kRelayLoopbackBind = "127.0.0.1";
constexpr const char* kRelayLoopbackBind6 = "::1";

// v4-mapped IPv6 (::ffff:a.b.c.d) 归一化成 IPv4 sockaddr, 让回环判定, 流表
// 地址族与出口 socket 都以真实族为准, 避免它绕过 ::1/127 的回环绑定保护.
void normalize_v4_mapped(sockaddr_storage* ss) {
  if (ss == nullptr || ss->ss_family != AF_INET6) {
    return;
  }
  auto* v6 = reinterpret_cast<sockaddr_in6*>(ss);
  if (!IN6_IS_ADDR_V4MAPPED(&v6->sin6_addr)) {
    return;
  }
  sockaddr_in v4{};
  v4.sin_family = AF_INET;
  v4.sin_port = v6->sin6_port;
  std::memcpy(&v4.sin_addr, &v6->sin6_addr.s6_addr[12], 4);
  std::memset(ss, 0, sizeof(*ss));
  std::memcpy(ss, &v4, sizeof(v4));
}

void set_target_port(sockaddr_storage* ss, std::uint16_t port) {
  if (ss->ss_family == AF_INET6) {
    reinterpret_cast<sockaddr_in6*>(ss)->sin6_port = htons(port);
  } else if (ss->ss_family == AF_INET) {
    reinterpret_cast<sockaddr_in*>(ss)->sin_port = htons(port);
  }
}

void relay_event_log(ExitRelay* r, const std::string& key, std::int64_t now_ns,
                     const std::string& msg) {
  const ga::util::LogLimiter::Result res = r->log_limit.allow(key, now_ns);
  if (!res.emit) {
    return;
  }
  std::printf("[%s] %s%s\n", r->log_tag.empty() ? "relay" : r->log_tag.c_str(),
              msg.c_str(), ga::util::suppressed_suffix(res.suppressed).c_str());
  std::fflush(stdout);
}

void relay_bind_failed(ExitRelay* r, const std::string& bind_addr, int err,
                       std::int64_t now_ns) {
  ++r->bind_failed;
  relay_event_log(
      r, "relay-bind:" + bind_addr + ":" + std::to_string(err), now_ns,
      "relay bind " + bind_addr + " failed: errno=" + std::to_string(err) +
          " " + std::strerror(err));
}

// target 是当前包的投递目标, 用来决定出口 socket 的绑定地址与地址族:
// 回环目标必须只绑回环 (IPv4 127.0.0.1 / IPv6 ::1), 其余绑 --relay-bind4 /
// --relay-bind6. 同一流后续包如果在回环/非回环或 IPv4/IPv6 之间切换
// (SOCKS5 动态流允许每包带不同目标), 重建出口 socket 以维持这些不变量;
// 静态 --udp-forward 目标固定, 正常不会触发重建.
ExitRelay::Flow* relay_flow(ExitRelay* r, std::uint32_t id,
                            const sockaddr_storage* target,
                            std::int64_t now_ns) {
  if (id == 0) {
    ++r->malformed;
    return nullptr;
  }
  const bool want_loopback =
      target != nullptr && ga::net::is_loopback_addr(*target);
  const bool want_v6 = target != nullptr && target->ss_family == AF_INET6;
  const std::string bind_addr =
      want_loopback ? (want_v6 ? std::string(kRelayLoopbackBind6)
                               : std::string(kRelayLoopbackBind))
                    : (want_v6 ? r->bind_addr6 : r->bind_addr4);
  const sa_family_t want_family = want_v6 ? AF_INET6 : AF_INET;
  auto it = r->flows.find(id);
  if (it != r->flows.end()) {
    ExitRelay::Flow* f = it->second.get();
    f->last_ns = now_ns;
    if (want_loopback != f->loopback_bound || want_family != f->family) {
      ga::net::UdpSocket replacement;
      if (!replacement.bind(0, bind_addr)) {
        const int e = errno;
        relay_bind_failed(r, bind_addr, e, now_ns);
        return nullptr;
      }
      replacement.set_buffers(1 << 20, 1 << 20);
      f->sock = std::move(replacement);
      f->loopback_bound = want_loopback;
      f->family = want_family;
    }
    return f;
  }
  if (r->flows.size() >= r->max_flows) {
    // 所有流一视同仁按最近使用时间淘汰; 静态映射流没有豁免.
    auto victim = ga::net::lru_victim(
        r->flows.begin(), r->flows.end(),
        [](const auto& entry) { return entry.second->last_ns; });
    if (victim != r->flows.end()) {
      r->flows.erase(victim);
      ++r->evicted;
      relay_event_log(r, "udp-evict", now_ns,
                      "udp flow table full (max " +
                          std::to_string(r->max_flows) +
                          "), evicting least recently used flow");
    }
  }
  auto f = std::make_unique<ExitRelay::Flow>();
  if (!f->sock.bind(0, bind_addr)) {
    const int e = errno;
    relay_bind_failed(r, bind_addr, e, now_ns);
    return nullptr;
  }
  f->sock.set_buffers(1 << 20, 1 << 20);
  f->last_ns = now_ns;
  f->loopback_bound = want_loopback;
  f->family = want_family;
  auto* out = f.get();
  r->flows.emplace(id, std::move(f));
  return out;
}

// 空闲回收. 和 LRU 是两回事: LRU 是"表满了, 挤掉最久没用的", 只在有新流进来
// 时发生; 没有新流时旧条目永远留着, 端口也就一直开着. TTL 收掉的是"游戏已经
// 退出, 只是没人再建新流"这种残留.
//
// 代价会以"游戏卡一下"的形式出现: 静默超过 TTL 的流被删后, 下一个包重建的是
// 一条新流 (新出口端口, 新源地址), 游戏服看到的是新连接. 所以 TTL 只能当清理,
// 不能当安全边界 — 窗口内的包仍然可以被伪造 (见 docs/DESIGN.md 的
// "流表按 LRU 淘汰, 空闲流另有 TTL"一节).
std::size_t expire_flows(ExitRelay* r, std::int64_t now_ns,
                         std::int64_t ttl_ns) {
  std::size_t dropped = 0;
  for (auto it = r->flows.begin(); it != r->flows.end();) {
    if (ga::net::flow_expired(now_ns, it->second->last_ns, ttl_ns)) {
      it = r->flows.erase(it);
      ++dropped;
    } else {
      ++it;
    }
  }
  r->expired += dropped;
  return dropped;
}

// 信封里的地址 → 可直接 sendto 的 sockaddr.
//
// 域名在出口侧解析 (见 proxy/socks5.h 的理由). 正缓存与负缓存共用一张表,
// 写入/淘汰走同一套上限逻辑; 负缓存条目 resolved=false, TTL 内不再查询.
namespace {

void dns_cache_put(ExitRelay* r, const std::string& host,
                   const ExitRelay::Dns& entry, std::int64_t now_ns) {
  if (r->dns.find(host) == r->dns.end() &&
      r->dns.size() >= kMaxDnsCacheEntries) {
    for (auto it = r->dns.begin(); it != r->dns.end();) {
      if (it->second.expires_ns <= now_ns) {
        it = r->dns.erase(it);
      } else {
        ++it;
      }
    }
    while (r->dns.size() >= kMaxDnsCacheEntries) {
      auto victim = r->dns.begin();
      for (auto it = r->dns.begin(); it != r->dns.end(); ++it) {
        if (it->second.expires_ns < victim->second.expires_ns) {
          victim = it;
        }
      }
      r->dns.erase(victim);
    }
  }
  r->dns.insert_or_assign(host, entry);
}

ga::net::CaresResolver* ensure_dns_resolver(ExitRelay* r) {
  if (!r->dns_resolver) {
    r->dns_resolver = std::make_unique<ga::net::CaresResolver>(r->dns_servers);
  }
  return r->dns_resolver.get();
}

}  // namespace

void dns_cache_store(ExitRelay* r, const std::string& host,
                     const sockaddr_storage& addr, std::int64_t now_ns) {
  ExitRelay::Dns entry;
  entry.addr = addr;
  entry.expires_ns = now_ns + kDnsTtlNs;
  entry.resolved = true;
  dns_cache_put(r, host, entry, now_ns);
}

void dns_cache_store_failure(ExitRelay* r, const std::string& host,
                             std::int64_t now_ns) {
  ExitRelay::Dns entry;
  entry.expires_ns = now_ns + kDnsFailTtlNs;
  entry.resolved = false;
  dns_cache_put(r, host, entry, now_ns);
}

void poll_dns(ExitRelay* r, std::int64_t now_ns) {
  if (r == nullptr || !r->dns_resolver) {
    return;
  }
  r->dns_resolver->tick(now_ns);
  std::vector<ga::net::DnsAnswer> results;
  r->dns_resolver->drain(&results);
  for (const ga::net::DnsAnswer& res : results) {
    if (res.ok && !res.addrs.empty()) {
      sockaddr_storage addr = res.addrs.front();
      normalize_v4_mapped(&addr);
      dns_cache_store(r, res.host, addr, now_ns);
    } else {
      dns_cache_store_failure(r, res.host, now_ns);
      relay_event_log(r, "dns:" + res.host, now_ns,
                      "dns " + ga::util::log_field(res.host) + " failed: " +
                          (res.error.empty() ? "unknown error" : res.error));
    }
  }
}

void exit_relay_append_pollfds(const ExitRelay* r, std::vector<pollfd>* out) {
  if (r == nullptr || !r->dns_resolver) {
    return;
  }
  r->dns_resolver->append_pollfds(out);
}

void exit_relay_process_poll(ExitRelay* r, const std::vector<pollfd>& poll_fds,
                             std::int64_t now_ns) {
  if (r == nullptr || !r->dns_resolver) {
    return;
  }
  r->dns_resolver->process_poll(poll_fds, now_ns);
}

std::int64_t exit_relay_next_deadline_ns(const ExitRelay* r,
                                         std::int64_t now_ns) {
  if (r == nullptr || !r->dns_resolver) {
    return std::numeric_limits<std::int64_t>::max();
  }
  return r->dns_resolver->next_deadline_ns(now_ns);
}

RelayTargetStatus relay_target_async(ExitRelay* r, const ga::proxy::Envelope& e,
                                     std::int64_t tns, sockaddr_storage* out) {
  if (r == nullptr || out == nullptr) {
    return RelayTargetStatus::kError;
  }
  sockaddr_storage target{};
  if (e.atyp == ga::proxy::kAtypIpv4 || e.atyp == ga::proxy::kAtypIpv6) {
    if (!ga::proxy::envelope_addr_to_sockaddr(e.atyp, e.addr, e.port,
                                              &target)) {
      return RelayTargetStatus::kError;
    }
    normalize_v4_mapped(&target);
    *out = target;
    return RelayTargetStatus::kOk;
  }
  if (e.atyp != ga::proxy::kAtypDomain) {
    return RelayTargetStatus::kError;
  }
  const std::string host = ga::proxy::domain_of(e.addr);
  if (host.empty()) {
    return RelayTargetStatus::kError;
  }
  poll_dns(r, tns);
  auto it = r->dns.find(host);
  if (it != r->dns.end() && it->second.expires_ns > tns) {
    if (!it->second.resolved) {
      ++r->unresolved;
      return RelayTargetStatus::kError;
    }
    target = it->second.addr;
    normalize_v4_mapped(&target);
    set_target_port(&target, e.port);
    *out = target;
    return RelayTargetStatus::kOk;
  }
  if (host.find('\0') != std::string::npos) {
    ++r->unresolved;
    dns_cache_store_failure(r, host, tns);
    relay_event_log(r, "dns-badhost", tns,
                    "dns invalid hostname (embedded NUL)");
    return RelayTargetStatus::kError;
  }
  ga::net::CaresResolver* dns = ensure_dns_resolver(r);
  if (!dns->valid()) {
    ++r->unresolved;
    dns_cache_store_failure(r, host, tns);
    relay_event_log(
        r, "dns-resolver", tns,
        "dns resolver unavailable: " +
            (dns->error().empty() ? std::string("unknown error")
                                  : ga::util::log_field(dns->error())));
    return RelayTargetStatus::kError;
  }
  (void)dns->submit(host, r->dns_prefer_v6, false, tns);
  // kStarted / kInFlight / kBusy 都表示现在还没有结果, 调用方稍后重试.
  return RelayTargetStatus::kPending;
}

}  // namespace ga::tunnel
