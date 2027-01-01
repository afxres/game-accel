#pragma once

#include <poll.h>
#include <sys/socket.h>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace ga::net {

// 默认上游: Google DNS 和 Cloudflare DNS. 未指定 --dns-servers 时只用这两个,
// 不读系统 resolv.conf / hosts, 也不保留系统回退.
inline constexpr const char* kDefaultDnsServers = "8.8.8.8,1.1.1.1";
// 单次查询超时与重试次数 (每个上游), 与之前的语义保持一致.
inline constexpr int kDnsTimeoutMs = 2000;
inline constexpr int kDnsTries = 2;
inline constexpr std::size_t kMaxDnsInflight = 4;

struct DnsAnswer {
  std::string host;
  bool ok = false;
  // 失败时的原因 (c-ares 状态文本; 成功但没有可用地址时为 no usable address).
  std::string error;
  // 按族的偏好排序后的候选地址 (端口为 0, 调用方按信封填端口).
  std::vector<sockaddr_storage> addrs;
};

// 纯排序: 把 IPv4/IPv6 候选按偏好族重排, 族内顺序稳定, 过滤其它族.
void order_domain_candidates(std::vector<sockaddr_storage>* addrs,
                             bool prefer_v6);

// 校验 --dns-servers 的语法: ip[:port][,ip[:port]...], IPv6 带端口时用
// [addr]:port. 只接受字面地址, 不接受域名或 URI.
bool validate_dns_servers(const std::string& servers_csv, std::string* err);

// 一个事件循环一个的 c-ares 异步解析器. 非线程安全; 所有调用都应在同一
// 事件循环线程内, 解析完成由 poll/process_poll/tick 推进.
class CaresResolver {
 public:
  enum class Submit { kStarted, kInFlight, kBusy };

  explicit CaresResolver(const std::string& servers_csv,
                         std::size_t max_inflight = kMaxDnsInflight,
                         int timeout_ms = kDnsTimeoutMs, int tries = kDnsTries);
  ~CaresResolver();

  CaresResolver(const CaresResolver&) = delete;
  CaresResolver& operator=(const CaresResolver&) = delete;

  bool valid() const;
  const std::string& error() const;

  // ipv4_only=true 时只返回 A 记录 (客户端 --peer 兼容旧 AF_INET 行为).
  Submit submit(const std::string& host, bool prefer_v6, bool ipv4_only,
                std::int64_t now_ns);
  bool in_flight(const std::string& host) const;
  bool idle() const;

  void append_pollfds(std::vector<pollfd>* out) const;
  void process_poll(const std::vector<pollfd>& poll_fds, std::int64_t now_ns);
  void tick(std::int64_t now_ns);
  std::int64_t next_deadline_ns(std::int64_t now_ns) const;
  void drain(std::vector<DnsAnswer>* out);

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// 一次 --peer 地址解析的分步操作: 字面地址立即完成, 域名交给 CaresResolver.
// 调用方把 append_pollfds 的 fd 放进 poll, 每轮 poll 后调用 process_poll,
// 再调用 finish 取结果; 超时由 next_deadline_ns 给出. 全程不阻塞调用线程.
class PeerResolver {
 public:
  enum class Status { kPending, kOk, kFailed };

  PeerResolver(std::string spec, uint16_t default_port,
               std::string servers_csv);

  Status start(std::int64_t now_ns);
  void append_pollfds(std::vector<pollfd>* out) const;
  void process_poll(const std::vector<pollfd>& poll_fds, std::int64_t now_ns);
  Status finish();
  std::int64_t next_deadline_ns(std::int64_t now_ns) const;

  const sockaddr_storage& addr() const { return addr_; }
  // 最近一次失败的原因 (参数非法 / resolver 初始化失败 / c-ares 错误文本).
  const std::string& error() const { return error_; }

 private:
  std::string spec_;
  uint16_t default_port_ = 0;
  std::string servers_csv_;
  bool invalid_ = false;
  bool has_literal_ = false;
  bool started_ = false;
  sockaddr_storage literal_{};
  std::string host_;
  std::string error_;
  uint16_t port_ = 0;
  sockaddr_storage addr_{};
  std::unique_ptr<CaresResolver> resolver_;
};

// 同步解析, 仅供非事件循环路径 (CLI 工具/单测); 数据面与客户端控制面用
// PeerResolver 或 CaresResolver 分步驱动.
// 内部创建临时 channel 并用 poll 驱动 c-ares 完成; 上游列表/超时语义与
// 异步版一致.
bool resolve_hosts_sync(const std::string& host, std::uint16_t port,
                        bool prefer_v6, bool ipv4_only,
                        const std::string& servers_csv,
                        std::vector<sockaddr_storage>* out);

}  // namespace ga::net
