#include "net/dns_resolver.h"

#include <ares.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstring>
#include <limits>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "net/udp_socket.h"
#include "util/clock.h"

namespace ga::net {
namespace {

int init_cares_library() {
  static std::once_flag once;
  static int rc = 0;
  std::call_once(once, [] { rc = ares_library_init(ARES_LIB_INIT_ALL); });
  return rc;
}

bool parse_port_string(const std::string& s, uint16_t* port) {
  if (s.empty()) {
    return false;
  }
  unsigned v = 0;
  const auto rc = std::from_chars(s.data(), s.data() + s.size(), v);
  if (rc.ec != std::errc{} || rc.ptr != s.data() + s.size() || v == 0 ||
      v > 65535) {
    return false;
  }
  *port = static_cast<uint16_t>(v);
  return true;
}

bool validate_server_entry(const std::string& entry, std::string* err) {
  if (entry.empty()) {
    if (err != nullptr) {
      *err = "empty DNS server entry";
    }
    return false;
  }
  if (entry.find(char(0)) != std::string::npos) {
    if (err != nullptr) {
      *err = "DNS server contains NUL";
    }
    return false;
  }
  std::string host;
  std::string port_str;
  bool has_port = false;
  if (entry.front() == '[') {
    const std::size_t close = entry.find(']');
    if (close == std::string::npos || close == 1) {
      if (err != nullptr) {
        *err = "bad bracketed IPv6 DNS server: " + entry;
      }
      return false;
    }
    host = entry.substr(1, close - 1);
    if (close + 1 < entry.size()) {
      if (entry[close + 1] != ':') {
        if (err != nullptr) {
          *err = "bad DNS server: " + entry;
        }
        return false;
      }
      has_port = true;
      port_str = entry.substr(close + 2);
    }
  } else {
    const std::size_t colon = entry.find(':');
    if (colon == std::string::npos) {
      host = entry;
    } else if (entry.find(':', colon + 1) == std::string::npos) {
      host = entry.substr(0, colon);
      has_port = true;
      port_str = entry.substr(colon + 1);
    } else {
      // 裸 IPv6 字面量不带端口.
      host = entry;
    }
  }
  if (has_port) {
    uint16_t port = 0;
    if (!parse_port_string(port_str, &port)) {
      if (err != nullptr) {
        *err = "bad DNS server port: " + entry;
      }
      return false;
    }
  }
  in_addr v4{};
  in6_addr v6{};
  if (::inet_pton(AF_INET, host.c_str(), &v4) == 1 ||
      ::inet_pton(AF_INET6, host.c_str(), &v6) == 1) {
    return true;
  }
  if (err != nullptr) {
    *err = "DNS server must be an IP literal: " + entry;
  }
  return false;
}

}  // namespace

void order_domain_candidates(std::vector<sockaddr_storage>* addrs,
                             bool prefer_v6) {
  if (addrs == nullptr) {
    return;
  }
  std::vector<sockaddr_storage> preferred;
  std::vector<sockaddr_storage> fallback;
  for (const auto& a : *addrs) {
    if (a.ss_family != AF_INET && a.ss_family != AF_INET6) {
      continue;
    }
    const bool v6 = a.ss_family == AF_INET6;
    if (v6 == prefer_v6) {
      preferred.push_back(a);
    } else {
      fallback.push_back(a);
    }
  }
  addrs->clear();
  addrs->insert(addrs->end(), preferred.begin(), preferred.end());
  addrs->insert(addrs->end(), fallback.begin(), fallback.end());
}

bool validate_dns_servers(const std::string& servers_csv, std::string* err) {
  if (servers_csv.empty()) {
    if (err != nullptr) {
      *err = "must not be empty";
    }
    return false;
  }
  std::size_t start = 0;
  for (;;) {
    const std::size_t comma = servers_csv.find(',', start);
    const std::string entry = comma == std::string::npos
                                  ? servers_csv.substr(start)
                                  : servers_csv.substr(start, comma - start);
    if (!validate_server_entry(entry, err)) {
      return false;
    }
    if (comma == std::string::npos) {
      break;
    }
    start = comma + 1;
  }
  return true;
}

struct CaresResolver::Impl {
  struct Query {
    Impl* owner = nullptr;
    std::string host;
    bool prefer_v6 = false;
    bool ipv4_only = false;
  };
  struct Watch {
    int readable = 0;
    int writable = 0;
  };

  ares_channel_t* channel = nullptr;
  std::string error;
  std::size_t max_inflight = kMaxDnsInflight;
  std::unordered_map<std::string, Query*> by_host;
  std::unordered_set<Query*> live;
  std::unordered_map<int, Watch> watch;
  std::vector<DnsAnswer> answers;
  bool destroying = false;

  Impl(const std::string& servers_csv, std::size_t max_in, int timeout_ms,
       int tries)
      : max_inflight(max_in == 0 ? 1 : max_in) {
    const int init_rc = init_cares_library();
    if (init_rc != ARES_SUCCESS) {
      error = std::string("ares_library_init: ") + ares_strerror(init_rc);
      return;
    }
    std::string verr;
    if (!validate_dns_servers(servers_csv, &verr)) {
      error = "--dns-servers " + verr;
      return;
    }
    static char kLookups[] = "b";  // 只做 DNS 查询, 不读 hosts 文件.
    static char kDevNull[] = "/dev/null";
    ares_options opts{};
    opts.flags = ARES_FLAG_NOSEARCH | ARES_FLAG_NOALIASES;
    opts.timeout = timeout_ms > 0 ? timeout_ms : kDnsTimeoutMs;
    opts.tries = tries > 0 ? tries : kDnsTries;
    opts.lookups = kLookups;
    opts.resolvconf_path = kDevNull;
    opts.hosts_path = kDevNull;
    opts.sock_state_cb = &Impl::sock_state_cb;
    opts.sock_state_cb_data = this;
    const int mask = ARES_OPT_FLAGS | ARES_OPT_TIMEOUTMS | ARES_OPT_TRIES |
                     ARES_OPT_LOOKUPS | ARES_OPT_RESOLVCONF |
                     ARES_OPT_HOSTS_FILE | ARES_OPT_SOCK_STATE_CB;
    int rc = ares_init_options(&channel, &opts, mask);
    if (rc != ARES_SUCCESS) {
      error = std::string("ares_init_options: ") + ares_strerror(rc);
      channel = nullptr;
      return;
    }
    rc = ares_set_servers_ports_csv(channel, servers_csv.c_str());
    if (rc != ARES_SUCCESS) {
      error = std::string("ares_set_servers_ports_csv: ") + ares_strerror(rc);
      ares_destroy(channel);
      channel = nullptr;
      return;
    }
  }

  ~Impl() {
    destroying = true;
    if (channel != nullptr) {
      ares_destroy(channel);
      channel = nullptr;
    }
    for (Query* q : live) {
      delete q;
    }
    live.clear();
    by_host.clear();
    watch.clear();
  }

  static void sock_state_cb(void* data, ares_socket_t fd, int readable,
                            int writable) {
    Impl* self = static_cast<Impl*>(data);
    if (self == nullptr) {
      return;
    }
    if (readable == 0 && writable == 0) {
      self->watch.erase(static_cast<int>(fd));
    } else {
      self->watch[static_cast<int>(fd)] = Watch{readable, writable};
    }
  }

  static void addrinfo_cb(void* arg, int status, int /*timeouts*/,
                          struct ares_addrinfo* result) {
    Query* q = static_cast<Query*>(arg);
    if (q == nullptr || q->owner == nullptr) {
      if (result != nullptr) {
        ares_freeaddrinfo(result);
      }
      return;
    }
    q->owner->on_addrinfo(q, status, result);
  }

  void on_addrinfo(Query* q, int status, struct ares_addrinfo* result) {
    DnsAnswer answer;
    answer.host = q->host;
    if (status == ARES_SUCCESS && result != nullptr &&
        result->nodes != nullptr) {
      std::vector<sockaddr_storage> candidates;
      for (const ares_addrinfo_node* n = result->nodes; n != nullptr;
           n = n->ai_next) {
        if (n->ai_family != AF_INET && n->ai_family != AF_INET6) {
          continue;
        }
        if (q->ipv4_only && n->ai_family != AF_INET) {
          continue;
        }
        const std::size_t len = n->ai_family == AF_INET6 ? sizeof(sockaddr_in6)
                                                         : sizeof(sockaddr_in);
        if (n->ai_addr == nullptr ||
            static_cast<std::size_t>(n->ai_addrlen) < len) {
          continue;
        }
        sockaddr_storage ss{};
        std::memcpy(&ss, n->ai_addr, len);
        if (ss.ss_family == AF_INET6) {
          reinterpret_cast<sockaddr_in6*>(&ss)->sin6_port = 0;
        } else {
          reinterpret_cast<sockaddr_in*>(&ss)->sin_port = 0;
        }
        bool duplicate = false;
        for (const auto& prev : candidates) {
          if (prev.ss_family != ss.ss_family) {
            continue;
          }
          if (ss.ss_family == AF_INET6) {
            const auto* a = reinterpret_cast<const sockaddr_in6*>(&prev);
            const auto* b = reinterpret_cast<const sockaddr_in6*>(&ss);
            if (std::memcmp(&a->sin6_addr, &b->sin6_addr,
                            sizeof(a->sin6_addr)) == 0 &&
                a->sin6_scope_id == b->sin6_scope_id) {
              duplicate = true;
              break;
            }
          } else {
            const auto* a = reinterpret_cast<const sockaddr_in*>(&prev);
            const auto* b = reinterpret_cast<const sockaddr_in*>(&ss);
            if (a->sin_addr.s_addr == b->sin_addr.s_addr) {
              duplicate = true;
              break;
            }
          }
        }
        if (!duplicate) {
          candidates.push_back(ss);
        }
      }
      order_domain_candidates(&candidates, q->prefer_v6);
      answer.ok = !candidates.empty();
      if (!answer.ok) {
        answer.error = "no usable address";
      }
      answer.addrs = std::move(candidates);
    } else if (status == ARES_SUCCESS) {
      answer.error = "no usable address";
    } else {
      answer.error = ares_strerror(status);
    }
    if (result != nullptr) {
      ares_freeaddrinfo(result);
    }
    const auto it = by_host.find(q->host);
    if (it != by_host.end() && it->second == q) {
      by_host.erase(it);
    }
    live.erase(q);
    delete q;
    if (!destroying) {
      answers.push_back(std::move(answer));
    }
  }

  void process_fds() {
    if (channel == nullptr || by_host.empty()) {
      return;
    }
    (void)ares_process_fds(channel, nullptr, 0, ARES_PROCESS_FLAG_NONE);
  }
};

CaresResolver::CaresResolver(const std::string& servers_csv,
                             std::size_t max_inflight, int timeout_ms,
                             int tries)
    : impl_(std::make_unique<Impl>(servers_csv, max_inflight, timeout_ms,
                                   tries)) {}

CaresResolver::~CaresResolver() = default;

bool CaresResolver::valid() const { return impl_->channel != nullptr; }

const std::string& CaresResolver::error() const { return impl_->error; }

CaresResolver::Submit CaresResolver::submit(const std::string& host,
                                            bool prefer_v6, bool ipv4_only,
                                            std::int64_t /*now_ns*/) {
  if (impl_->channel == nullptr) {
    return Submit::kBusy;
  }
  if (host.empty() || host.find('\0') != std::string::npos) {
    return Submit::kBusy;
  }
  if (impl_->by_host.find(host) != impl_->by_host.end()) {
    return Submit::kInFlight;
  }
  if (impl_->by_host.size() >= impl_->max_inflight) {
    return Submit::kBusy;
  }
  auto* q = new Impl::Query{impl_.get(), host, prefer_v6, ipv4_only};
  impl_->by_host.emplace(host, q);
  impl_->live.insert(q);
  ares_addrinfo_hints hints{};
  hints.ai_flags = 0;
  hints.ai_family = ipv4_only ? AF_INET : AF_UNSPEC;
  hints.ai_socktype = SOCK_DGRAM;
  hints.ai_protocol = 0;
  ares_getaddrinfo(impl_->channel, host.c_str(), nullptr, &hints,
                   &Impl::addrinfo_cb, q);
  return Submit::kStarted;
}

bool CaresResolver::in_flight(const std::string& host) const {
  return impl_->by_host.find(host) != impl_->by_host.end();
}

bool CaresResolver::idle() const { return impl_->by_host.empty(); }

void CaresResolver::append_pollfds(std::vector<pollfd>* out) const {
  if (out == nullptr) {
    return;
  }
  for (const auto& entry : impl_->watch) {
    short events = 0;
    if (entry.second.readable != 0) {
      events |= POLLIN;
    }
    if (entry.second.writable != 0) {
      events |= POLLOUT;
    }
    if (events != 0) {
      out->push_back(pollfd{entry.first, events, 0});
    }
  }
}

void CaresResolver::process_poll(const std::vector<pollfd>& poll_fds,
                                 std::int64_t now_ns) {
  if (impl_->channel == nullptr || impl_->by_host.empty()) {
    return;
  }
  std::vector<ares_fd_events_t> events;
  events.reserve(impl_->watch.size());
  for (const pollfd& pfd : poll_fds) {
    const auto it = impl_->watch.find(pfd.fd);
    if (it == impl_->watch.end()) {
      continue;
    }
    unsigned int ev = ARES_FD_EVENT_NONE;
    if ((pfd.revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) != 0) {
      ev |= ARES_FD_EVENT_READ;
    }
    if ((pfd.revents & (POLLOUT | POLLERR | POLLHUP | POLLNVAL)) != 0) {
      ev |= ARES_FD_EVENT_WRITE;
    }
    if (ev != ARES_FD_EVENT_NONE) {
      events.push_back(ares_fd_events_t{pfd.fd, ev});
    }
  }
  if (!events.empty()) {
    (void)ares_process_fds(impl_->channel, events.data(), events.size(),
                           ARES_PROCESS_FLAG_NONE);
  } else {
    tick(now_ns);
  }
}

void CaresResolver::tick(std::int64_t now_ns) {
  if (impl_->channel == nullptr || impl_->by_host.empty()) {
    return;
  }
  // 主循环可能因为 skip_poll 连续收包而不进阻塞 poll; 这里做一次零超时
  // poll, 保证 c-ares 的就绪 fd 仍能被及时处理, 不必等到超时死线.
  std::vector<pollfd> fds;
  for (const auto& entry : impl_->watch) {
    short events = 0;
    if (entry.second.readable != 0) {
      events |= POLLIN;
    }
    if (entry.second.writable != 0) {
      events |= POLLOUT;
    }
    if (events != 0) {
      fds.push_back(pollfd{entry.first, events, 0});
    }
  }
  if (!fds.empty()) {
    const int rc = ::poll(fds.data(), fds.size(), 0);
    if (rc > 0) {
      std::vector<ares_fd_events_t> events;
      events.reserve(fds.size());
      for (const pollfd& pfd : fds) {
        unsigned int ev = ARES_FD_EVENT_NONE;
        if ((pfd.revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) != 0) {
          ev |= ARES_FD_EVENT_READ;
        }
        if ((pfd.revents & (POLLOUT | POLLERR | POLLHUP | POLLNVAL)) != 0) {
          ev |= ARES_FD_EVENT_WRITE;
        }
        if (ev != ARES_FD_EVENT_NONE) {
          events.push_back(ares_fd_events_t{pfd.fd, ev});
        }
      }
      if (!events.empty()) {
        (void)ares_process_fds(impl_->channel, events.data(), events.size(),
                               ARES_PROCESS_FLAG_NONE);
        return;
      }
    }
  }
  if (now_ns >= next_deadline_ns(now_ns)) {
    impl_->process_fds();
  }
}

std::int64_t CaresResolver::next_deadline_ns(std::int64_t now_ns) const {
  const std::int64_t kNoDeadline = std::numeric_limits<std::int64_t>::max();
  if (impl_->channel == nullptr || impl_->by_host.empty()) {
    return kNoDeadline;
  }
  timeval tv{};
  timeval* out = ares_timeout(impl_->channel, nullptr, &tv);
  if (out == nullptr) {
    return kNoDeadline;
  }
  const std::int64_t delta =
      static_cast<std::int64_t>(out->tv_sec) * 1'000'000'000LL +
      static_cast<std::int64_t>(out->tv_usec) * 1000LL;
  if (delta <= 0) {
    return now_ns;
  }
  return now_ns + delta;
}

void CaresResolver::drain(std::vector<DnsAnswer>* out) {
  if (out == nullptr) {
    return;
  }
  for (DnsAnswer& a : impl_->answers) {
    out->push_back(std::move(a));
  }
  impl_->answers.clear();
}

PeerResolver::PeerResolver(std::string spec, uint16_t default_port,
                           std::string servers_csv)
    : spec_(std::move(spec)),
      default_port_(default_port),
      servers_csv_(std::move(servers_csv)) {
  if (parse_addr(spec_, default_port_, &literal_)) {
    has_literal_ = true;
  } else {
    std::string host = spec_;
    uint16_t port = default_port_;
    const auto colon = spec_.rfind(':');
    if (colon != std::string::npos) {
      host = spec_.substr(0, colon);
      const char* begin = spec_.c_str() + colon + 1;
      const char* end = spec_.c_str() + spec_.size();
      unsigned v = 0;
      const auto rc = std::from_chars(begin, end, v);
      if (rc.ec != std::errc{} || rc.ptr != end || v == 0 || v > 65535) {
        invalid_ = true;
        return;
      }
      port = static_cast<uint16_t>(v);
    }
    if (host.empty()) {
      invalid_ = true;
      return;
    }
    if (parse_ip_literal(host, port, &literal_)) {
      has_literal_ = true;
      port_ = port;
      return;
    }
    host_ = std::move(host);
    port_ = port;
  }
  if (has_literal_) {
    if (literal_.ss_family == AF_INET) {
      port_ = ntohs(reinterpret_cast<const sockaddr_in*>(&literal_)->sin_port);
    } else if (literal_.ss_family == AF_INET6) {
      port_ =
          ntohs(reinterpret_cast<const sockaddr_in6*>(&literal_)->sin6_port);
    }
  }
}

PeerResolver::Status PeerResolver::start(std::int64_t now_ns) {
  if (started_) {
    return resolver_ == nullptr ? (has_literal_ ? Status::kOk : Status::kFailed)
                                : Status::kPending;
  }
  started_ = true;
  if (invalid_) {
    error_ = "bad peer address";
    return Status::kFailed;
  }
  if (has_literal_) {
    addr_ = literal_;
    return Status::kOk;
  }
  resolver_ = std::make_unique<CaresResolver>(servers_csv_, 1);
  if (!resolver_->valid()) {
    error_ = resolver_->error().empty() ? "dns resolver init failed"
                                        : resolver_->error();
    return Status::kFailed;
  }
  if (resolver_->submit(host_, false, true, now_ns) ==
      CaresResolver::Submit::kBusy) {
    error_ = "dns resolver busy";
    return Status::kFailed;
  }
  return Status::kPending;
}

void PeerResolver::append_pollfds(std::vector<pollfd>* out) const {
  if (resolver_ != nullptr) {
    resolver_->append_pollfds(out);
  }
}

void PeerResolver::process_poll(const std::vector<pollfd>& poll_fds,
                                std::int64_t now_ns) {
  if (resolver_ != nullptr) {
    resolver_->process_poll(poll_fds, now_ns);
  }
}

PeerResolver::Status PeerResolver::finish() {
  if (has_literal_) {
    return Status::kOk;
  }
  if (resolver_ == nullptr) {
    return Status::kFailed;
  }
  std::vector<DnsAnswer> answers;
  resolver_->drain(&answers);
  if (answers.empty()) {
    return Status::kPending;
  }
  const DnsAnswer& answer = answers.front();
  if (!answer.ok || answer.addrs.empty()) {
    error_ = answer.error.empty() ? "no address" : answer.error;
    return Status::kFailed;
  }
  addr_ = answer.addrs.front();
  if (addr_.ss_family == AF_INET) {
    reinterpret_cast<sockaddr_in*>(&addr_)->sin_port = htons(port_);
  } else if (addr_.ss_family == AF_INET6) {
    reinterpret_cast<sockaddr_in6*>(&addr_)->sin6_port = htons(port_);
  } else {
    error_ = "unsupported address family";
    return Status::kFailed;
  }
  return Status::kOk;
}

std::int64_t PeerResolver::next_deadline_ns(std::int64_t now_ns) const {
  if (resolver_ == nullptr) {
    return std::numeric_limits<std::int64_t>::max();
  }
  return resolver_->next_deadline_ns(now_ns);
}

bool resolve_hosts_sync(const std::string& host, std::uint16_t port,
                        bool prefer_v6, bool ipv4_only,
                        const std::string& servers_csv,
                        std::vector<sockaddr_storage>* out) {
  if (out == nullptr) {
    return false;
  }
  out->clear();
  if (host.empty() || host.find('\0') != std::string::npos) {
    return false;
  }
  sockaddr_storage literal{};
  if (parse_ip_literal(host, port, &literal)) {
    if (ipv4_only && literal.ss_family != AF_INET) {
      return false;
    }
    out->push_back(literal);
    return true;
  }
  CaresResolver resolver(servers_csv, 1);
  if (!resolver.valid()) {
    return false;
  }
  const std::int64_t start = ga::util::steady_ns();
  if (resolver.submit(host, prefer_v6, ipv4_only, start) ==
      CaresResolver::Submit::kBusy) {
    return false;
  }
  std::vector<DnsAnswer> answers;
  for (;;) {
    resolver.drain(&answers);
    if (!answers.empty()) {
      if (!answers.front().ok) {
        return false;
      }
      for (sockaddr_storage ss : answers.front().addrs) {
        if (ss.ss_family == AF_INET6) {
          reinterpret_cast<sockaddr_in6*>(&ss)->sin6_port = htons(port);
        } else {
          reinterpret_cast<sockaddr_in*>(&ss)->sin_port = htons(port);
        }
        out->push_back(ss);
      }
      return !out->empty();
    }
    std::vector<pollfd> fds;
    resolver.append_pollfds(&fds);
    const std::int64_t now = ga::util::steady_ns();
    const std::int64_t deadline = resolver.next_deadline_ns(now);
    int timeout_ms = 1000;
    if (deadline != std::numeric_limits<std::int64_t>::max()) {
      if (deadline <= now) {
        timeout_ms = 0;
      } else {
        const std::int64_t ms = (deadline - now + 999'999) / 1'000'000;
        timeout_ms = static_cast<int>(std::min<std::int64_t>(ms, 1000));
      }
    }
    const int rc =
        ::poll(fds.empty() ? nullptr : fds.data(), fds.size(), timeout_ms);
    const std::int64_t after = ga::util::steady_ns();
    if (rc > 0) {
      resolver.process_poll(fds, after);
    } else {
      resolver.tick(after);
    }
  }
}

}  // namespace ga::net
