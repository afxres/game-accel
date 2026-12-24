#pragma once

#include <sys/socket.h>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <unordered_map>

#include "net/udp_socket.h"

namespace ga::proxy {
struct Envelope;
}

namespace ga::tunnel {

// 出口中继: 一条流一个独立 UDP socket. 第一版是一个 socket 服务所有目标:
// sendto(目标), 回包按 recvfrom 源地址写回信封 — 单进程能对, 两个游戏进程
// 打同一目标必然串包, 因为源地址一模一样. 分开之后"回包从哪个 socket 进来
// 就属于哪条流", 什么都不用猜. 代价是每条流一个 fd, 由 kMaxRelayFlows 的
// LRU 兜住 (见 relay_flow()).
struct ExitRelay {
  struct Flow {
    ga::net::UdpSocket sock;
    std::uint64_t last_ns = 0;
    std::uint64_t up = 0;
    std::uint64_t down = 0;
    bool pinned = false;  // 静态映射: 不参与 LRU 淘汰
  };

  std::unordered_map<std::uint32_t, std::unique_ptr<Flow>> flows;
  std::string bind_addr;
  std::uint64_t up = 0;          // 客户端 → 目标
  std::uint64_t down = 0;        // 目标 → 客户端
  std::uint64_t malformed = 0;   // 信封解不开
  std::uint64_t truncated = 0;   // 目标回包超过 kMaxDatagram: 丢弃并计数
  std::uint64_t unresolved = 0;  // 域名解析失败
  std::uint64_t send_failed = 0;
  std::uint64_t bind_failed = 0;  // 出口 socket 建不出来
  std::uint64_t expired = 0;      // 空闲超过 --flow-ttl-ms 被回收的流
  // 客户端发了第 17 条静态流: 协议违规, 调用方断开这条会话 (见 relay_flow).
  bool pinned_limit_exceeded = false;

  struct Dns {
    sockaddr_storage addr{};
    std::int64_t expires_ns = 0;
  };
  std::unordered_map<std::string, Dns> dns;
};

// 域名缓存 60s. TTL 存在的理由不是"省一次查询", 而是让 DNS 能变:
// 游戏用域名做分服与负载均衡, 永久缓存会把所有玩家钉死在同一台机器上.
inline constexpr std::int64_t kDnsTtlNs = 60LL * 1'000'000'000LL;
// 域名缓存上限. 满时先清过期项, 仍满就淘汰最早过期的一条.
inline constexpr std::size_t kMaxDnsCacheEntries = 256;
// 一条隧道同时承载的流数上限.
inline constexpr std::uint32_t kMaxRelayFlows = 64;

ExitRelay::Flow* relay_flow(ExitRelay* r, std::uint32_t id,
                            const sockaddr_storage* target,
                            std::int64_t now_ns);
std::size_t expire_flows(ExitRelay* r, std::int64_t now_ns,
                         std::int64_t ttl_ns);
void dns_cache_store(ExitRelay* r, const std::string& host,
                     const sockaddr_storage& addr, std::int64_t now_ns);
bool relay_target(ExitRelay* r, const ga::proxy::Envelope& e, std::int64_t tns,
                  sockaddr_storage* out);

}  // namespace ga::tunnel
