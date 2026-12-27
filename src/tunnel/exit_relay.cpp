#include "tunnel/exit_relay.h"

#include <sys/socket.h>

#include <cstdint>
#include <memory>
#include <string>
#include <unordered_map>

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
// 一个 fd, 由 kMaxRelayFlows 的 LRU 兜住 (见 relay_flow()).
// 目标是回环时出口 socket 的绑定地址. 静态映射的目标由配置固定, 常见的就是
// 127.0.0.1, 而绑 0.0.0.0 会让这个随机端口对整个网络可写: 任何外来包都会被
// 当成"目标的回包"塞回隧道. 目标既然只在 lo 上, 收窄到回环是零代价的.
constexpr const char* kRelayLoopbackBind = "127.0.0.1";

// target 只在新建流时用到: 静态流 (pinned) 的目标由映射固定, 可以据此把
// 绑定地址收窄到回环; 动态流的目标会随同一个客户端来源地址变 (SOCKS5 UDP
// 一条流可能先后打多个目标), 绑死回环会让后续的公网包发不出去, 所以照旧
// 绑 --relay-bind. 已存在的流不重绑, 见下面的 find 分支.
ExitRelay::Flow* relay_flow(ExitRelay* r, std::uint32_t id,
                            const sockaddr_storage* target,
                            std::int64_t now_ns) {
  // 最高位是"静态映射"标记, 不属于流 ID 本身: 键, 回程 ID 都用去掉标记的值.
  const bool pinned = ga::proxy::flow_id_is_pinned(id);
  const std::uint32_t base = ga::proxy::flow_id_base(id);
  if (base == 0) {
    ++r->malformed;
    return nullptr;
  }
  auto it = r->flows.find(base);
  if (it != r->flows.end()) {
    it->second->last_ns = now_ns;
    if (pinned) {
      it->second->pinned = true;
    }
    return it->second.get();
  }
  if (pinned) {
    // 静态流硬上限. 到了还来新的 = 客户端违约 (它自己不该产生), 不是可以
    // 优雅拒绝的"表满": 置位让调用方断开这条会话.
    std::size_t pinned_flows = 0;
    for (const auto& entry : r->flows) {
      if (entry.second->pinned) {
        ++pinned_flows;
      }
    }
    if (!ga::net::pinned_admissible(pinned_flows)) {
      r->pinned_limit_exceeded = true;
      return nullptr;
    }
  }
  if (r->flows.size() >= kMaxRelayFlows) {
    // 静态映射的流不参与淘汰: 换掉它等于让游戏服看到一个全新的源端口,
    // 而客户端那条流还钉在原位. 静态流有 16 条硬上限, 所以动态流总能找到
    // 淘汰对象.
    auto victim = ga::net::lru_victim(
        r->flows.begin(), r->flows.end(),
        [](const auto& entry) { return entry.second->pinned; },
        [](const auto& entry) { return entry.second->last_ns; });
    r->flows.erase(victim);
  }
  auto f = std::make_unique<ExitRelay::Flow>();
  const bool loopback_target =
      pinned && target != nullptr && ga::net::is_loopback_addr(*target);
  if (!f->sock.bind(0, loopback_target ? kRelayLoopbackBind : r->bind_addr)) {
    ++r->bind_failed;
    return nullptr;
  }
  f->sock.set_buffers(1 << 20, 1 << 20);
  f->last_ns = now_ns;
  f->pinned = pinned;
  auto* out = f.get();
  r->flows.emplace(base, std::move(f));
  return out;
}

// 空闲回收. 和 LRU 是两回事: LRU 是"表满了, 挤掉最久没用的", 只在有新流进来
// 时发生; 没有新流时旧条目永远留着, 端口也就一直开着. TTL 收掉的是"游戏已经
// 退出, 只是没人再建新流"这种残留.
//
// 代价会以"游戏卡一下"的形式出现: 静默超过 TTL 的流被删后, 下一个包重建的是
// 一条新流 (新出口端口, 新源地址), 游戏服看到的是新连接. 所以 TTL 只能当清理,
// 不能当安全边界 — 窗口内的包仍然可以被伪造 (见 docs/DESIGN.md 的
// "流表用 LRU 64, 空闲流另有 TTL"一节).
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
// 域名在这里解析 (解析属于出口侧, 见 proxy/socks5.h 的理由). 缓存未命中时
// 会阻塞一个 DNS 往返 — 这是全链路唯一的阻塞点, 也是最该被知道的一处代价:
// IP 目标完全不受影响, 域名目标只在 TTL 过期后的第一个包上付出它.
void dns_cache_store(ExitRelay* r, const std::string& host,
                     const sockaddr_storage& addr, std::int64_t now_ns) {
  ExitRelay::Dns entry;
  entry.addr = addr;
  entry.expires_ns = now_ns + kDnsTtlNs;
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

bool relay_target(ExitRelay* r, const ga::proxy::Envelope& e, std::int64_t tns,
                  sockaddr_storage* out) {
  if (e.atyp == ga::proxy::kAtypIpv4 || e.atyp == ga::proxy::kAtypIpv6) {
    return ga::proxy::envelope_addr_to_sockaddr(e.atyp, e.addr, e.port, out);
  }
  if (e.atyp != ga::proxy::kAtypDomain) {
    return false;
  }
  const std::string host = ga::proxy::domain_of(e.addr);
  if (host.empty()) {
    return false;
  }
  auto it = r->dns.find(host);
  if (it == r->dns.end() || it->second.expires_ns <= tns) {
    sockaddr_storage resolved{};
    if (!ga::proxy::resolve_domain(host, 0, &resolved)) {
      ++r->unresolved;
      return false;
    }
    dns_cache_store(r, host, resolved, tns);
    *out = resolved;
  } else {
    *out = it->second.addr;
  }
  reinterpret_cast<sockaddr_in*>(out)->sin_port = htons(e.port);
  return true;
}

}  // namespace ga::tunnel
