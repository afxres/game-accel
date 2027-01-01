#pragma once

#include <poll.h>
#include <sys/socket.h>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

#include "net/dns_resolver.h"
#include "net/udp_socket.h"
#include "util/log_limit.h"

namespace ga::proxy {
struct Envelope;
}

namespace ga::tunnel {

// 每会话 UDP 流表上限的默认值. 可用 --udp-max-flows 配置, 两端各自限制;
// 超过上限时所有流 (包括 --udp-forward 产生的) 一视同仁按 LRU 淘汰.
inline constexpr std::uint32_t kDefaultMaxUdpFlows = 96;

// 出口中继: 一条流一个独立 UDP socket. 第一版是一个 socket 服务所有目标:
// sendto(目标), 回包按 recvfrom 源地址写回信封 — 单进程能对, 两个游戏进程
// 打同一目标必然串包, 因为源地址一模一样. 分开之后"回包从哪个 socket 进来
// 就属于哪条流", 什么都不用猜. 代价是每条流一个 fd, 由流表上限的 LRU 兜住
// (见 relay_flow()).
struct ExitRelay {
  struct Flow {
    ga::net::UdpSocket sock;
    std::uint64_t last_ns = 0;
    std::uint64_t up = 0;
    std::uint64_t down = 0;
    // 当前出口 socket 是否绑在回环地址 (127.0.0.1 或 ::1; 目标是回环时必须
    // 只绑回环, 避免随机端口泄漏到公网). 同一流目标在回环/非回环之间切换
    // 时重绑.
    bool loopback_bound = false;
    // 当前出口 socket 的地址族. 动态 SOCKS5 流允许每包带不同目标, 目标在
    // IPv4/IPv6 之间切换或族变化时按新族重建 socket.
    sa_family_t family = AF_UNSPEC;
  };

  std::unordered_map<std::uint32_t, std::unique_ptr<Flow>> flows;
  std::string bind_addr4 = "0.0.0.0";
  // IPv6 出口 socket 的非回环绑定地址 (对应 --relay-bind6).
  std::string bind_addr6 = "::";
  // 域名目标解析偏好: false (默认 --relay-dns-prefer v4) 优先 A 再 AAAA,
  // true 优先 AAAA 再 A; 偏好族缺失时回退到另一族.
  bool dns_prefer_v6 = false;
  // 上游 DNS 服务器列表, 由服务端 --dns-servers 传入.
  std::string dns_servers = ga::net::kDefaultDnsServers;
  std::uint32_t max_flows = kDefaultMaxUdpFlows;
  std::uint64_t up = 0;           // 客户端 → 目标
  std::uint64_t down = 0;         // 目标 → 客户端
  std::uint64_t malformed = 0;    // 信封解不开
  std::uint64_t truncated = 0;    // 目标回包超过 kMaxDatagram: 丢弃并计数
  std::uint64_t unresolved = 0;   // 域名解析失败
  std::uint64_t dns_dropped = 0;  // DNS 等待队列满或无法提交而丢弃的包
  std::uint64_t send_failed = 0;
  std::uint64_t bind_failed = 0;  // 出口 socket 建不出来
  std::uint64_t expired = 0;      // 空闲超过 --flow-ttl-ms 被回收的流
  std::uint64_t evicted = 0;      // 表满时按 LRU 淘汰的流
  // 事件日志前缀 (服务端设成 srvN) 与失败/淘汰日志的限频状态.
  std::string log_tag = "relay";
  ga::util::LogLimiter log_limit;

  struct Dns {
    sockaddr_storage addr{};
    std::int64_t expires_ns = 0;
    // false 表示负缓存: 该域名在 expires_ns 前解析失败, 不再重复查 DNS.
    bool resolved = true;
  };
  std::unordered_map<std::string, Dns> dns;
  // c-ares 解析器按需创建.
  std::unique_ptr<ga::net::CaresResolver> dns_resolver;
};

// 域名缓存 60s. TTL 存在的理由不是"省一次查询", 而是让 DNS 能变:
// 游戏用域名做分服与负载均衡, 永久缓存会把所有玩家钉死在同一台机器上.
inline constexpr std::int64_t kDnsTtlNs = 60LL * 1'000'000'000LL;
// 解析失败/超时的负缓存 TTL. 失败不缓存会让同一坏域名每个包都重查一次.
inline constexpr std::int64_t kDnsFailTtlNs = 5LL * 1'000'000'000LL;
// 域名缓存上限. 满时先清过期项, 仍满就淘汰最早过期的一条.
inline constexpr std::size_t kMaxDnsCacheEntries = 256;

enum class RelayTargetStatus : std::uint8_t { kOk, kError, kPending };

ExitRelay::Flow* relay_flow(ExitRelay* r, std::uint32_t id,
                            const sockaddr_storage* target,
                            std::int64_t now_ns);
std::size_t expire_flows(ExitRelay* r, std::int64_t now_ns,
                         std::int64_t ttl_ns);
void dns_cache_store(ExitRelay* r, const std::string& host,
                     const sockaddr_storage& addr, std::int64_t now_ns);
void dns_cache_store_failure(ExitRelay* r, const std::string& host,
                             std::int64_t now_ns);
// 非阻塞解析: 缓存未命中提交 c-ares 查询并返回 kPending, 调用方稍后重试.
// 缓存命中与 IP 字面量同步返回 kOk/kError.
RelayTargetStatus relay_target_async(ExitRelay* r, const ga::proxy::Envelope& e,
                                     std::int64_t tns, sockaddr_storage* out);
// 输出一条限频的出口事件日志 ([log_tag] 前缀, 同 key 10 秒首条 + suppressed).
void relay_event_log(ExitRelay* r, const std::string& key, std::int64_t now_ns,
                     const std::string& msg);
// 收集解析完成/超时结果并写入缓存或负缓存. 服务端主循环每轮调用.
void poll_dns(ExitRelay* r, std::int64_t now_ns);
// c-ares 的 fd 接入主循环 poll 集合; poll 返回后把 revents 交回 c-ares.
void exit_relay_append_pollfds(const ExitRelay* r, std::vector<pollfd>* out);
void exit_relay_process_poll(ExitRelay* r, const std::vector<pollfd>& poll_fds,
                             std::int64_t now_ns);
std::int64_t exit_relay_next_deadline_ns(const ExitRelay* r,
                                         std::int64_t now_ns);

}  // namespace ga::tunnel
