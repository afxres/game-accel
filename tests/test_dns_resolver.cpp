#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>

#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <vector>

#include "doctest.h"
#include "net/dns_resolver.h"
#include "net/udp_socket.h"
#include "support/mock_dns.h"
#include "util/clock.h"

using ga::net::CaresResolver;
using ga::net::DnsAnswer;
using ga::net::kDefaultDnsServers;
using ga::net::order_domain_candidates;
using ga::net::PeerResolver;
using ga::net::resolve_hosts_sync;
using ga::net::validate_dns_servers;

namespace {

constexpr std::int64_t kMs = 1'000'000;

bool drive_resolver(CaresResolver* resolver, std::vector<DnsAnswer>* answers,
                    int max_ms = 2000) {
  const std::int64_t deadline =
      ga::util::steady_ns() + static_cast<std::int64_t>(max_ms) * kMs;
  for (;;) {
    resolver->tick(ga::util::steady_ns());
    resolver->drain(answers);
    if (!answers->empty()) {
      return true;
    }
    std::vector<pollfd> fds;
    resolver->append_pollfds(&fds);
    const std::int64_t now = ga::util::steady_ns();
    const std::int64_t d = resolver->next_deadline_ns(now);
    int timeout_ms = 20;
    if (d <= now) {
      timeout_ms = 0;
    } else if (d < now + 20 * kMs) {
      timeout_ms = static_cast<int>((d - now + 999'999) / 1'000'000);
    }
    const int rc =
        ::poll(fds.empty() ? nullptr : fds.data(), fds.size(), timeout_ms);
    const std::int64_t after = ga::util::steady_ns();
    if (rc > 0) {
      resolver->process_poll(fds, after);
    }
    if (ga::util::steady_ns() >= deadline) {
      resolver->drain(answers);
      return !answers->empty();
    }
  }
}

}  // namespace

TEST_CASE("dns resolver: validate and order helpers") {
  std::string err;
  CHECK(validate_dns_servers(kDefaultDnsServers, &err));
  CHECK(validate_dns_servers("1.1.1.1,8.8.8.8:53", &err));
  CHECK(validate_dns_servers("[2001:db8::1]:5353,192.0.2.1", &err));
  CHECK(validate_dns_servers("2001:db8::1", &err));
  CHECK_FALSE(validate_dns_servers("", &err));
  CHECK_FALSE(validate_dns_servers("1.1.1.1,", &err));
  CHECK_FALSE(validate_dns_servers(",1.1.1.1", &err));
  CHECK_FALSE(validate_dns_servers("not-an-ip", &err));
  CHECK_FALSE(validate_dns_servers("1.1.1.1:0", &err));
  CHECK_FALSE(validate_dns_servers("1.1.1.1:70000", &err));
  CHECK_FALSE(validate_dns_servers("1.1.1.1:", &err));
  CHECK_FALSE(validate_dns_servers(std::string("1.1.1.1\0x", 9), &err));
  CHECK_FALSE(validate_dns_servers("[2001:db8::1", &err));
  CHECK_FALSE(validate_dns_servers("[]:53", &err));
  CHECK_FALSE(validate_dns_servers("[2001:db8::1]x", &err));
  CHECK_FALSE(validate_dns_servers("[]", &err));
  CHECK(validate_dns_servers("1.1.1.1", nullptr));
  CHECK_FALSE(validate_dns_servers("bad", nullptr));

  auto v4 = [](const char* ip) {
    sockaddr_storage ss{};
    auto* in = reinterpret_cast<sockaddr_in*>(&ss);
    in->sin_family = AF_INET;
    REQUIRE(::inet_pton(AF_INET, ip, &in->sin_addr) == 1);
    return ss;
  };
  auto v6 = [](const char* ip) {
    sockaddr_storage ss{};
    auto* in = reinterpret_cast<sockaddr_in6*>(&ss);
    in->sin6_family = AF_INET6;
    REQUIRE(::inet_pton(AF_INET6, ip, &in->sin6_addr) == 1);
    return ss;
  };
  const sockaddr_storage v4a = v4("192.0.2.1");
  const sockaddr_storage v4b = v4("192.0.2.2");
  const sockaddr_storage v6a = v6("2001:db8::1");
  const sockaddr_storage v6b = v6("2001:db8::2");
  const sockaddr_storage weird{};
  std::vector<sockaddr_storage> list{v6a, v4a, v6b, v4b, weird};
  order_domain_candidates(&list, false);
  REQUIRE(list.size() == 4);
  CHECK(list[0].ss_family == AF_INET);
  CHECK(list[1].ss_family == AF_INET);
  CHECK(list[2].ss_family == AF_INET6);
  CHECK(list[3].ss_family == AF_INET6);
  CHECK(reinterpret_cast<const sockaddr_in*>(&list[0])->sin_addr.s_addr ==
        reinterpret_cast<const sockaddr_in*>(&v4a)->sin_addr.s_addr);
  CHECK(reinterpret_cast<const sockaddr_in*>(&list[1])->sin_addr.s_addr ==
        reinterpret_cast<const sockaddr_in*>(&v4b)->sin_addr.s_addr);
  order_domain_candidates(&list, true);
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
  order_domain_candidates(nullptr, false);
}

TEST_CASE("dns resolver: async c-ares lookup, family order and ipv4_only") {
  ga::test::MockDnsServer server;
  REQUIRE(server.ok());
  server.set_a("dual.test", {"203.0.113.7", "203.0.113.8"});
  server.set_aaaa("dual.test", {"2001:db8::7"});

  CaresResolver resolver(server.servers_csv());
  REQUIRE(resolver.valid());
  const std::int64_t now = ga::util::steady_ns();
  CHECK(resolver.submit("dual.test", false, false, now) ==
        CaresResolver::Submit::kStarted);
  // 同一域名在途时不重复提交.
  CHECK(resolver.submit("dual.test", true, false, now) ==
        CaresResolver::Submit::kInFlight);
  std::vector<DnsAnswer> answers;
  REQUIRE(drive_resolver(&resolver, &answers));
  REQUIRE(answers.size() == 1);
  CHECK(answers.front().ok);
  REQUIRE(answers.front().addrs.size() == 3);
  CHECK(answers.front().addrs[0].ss_family == AF_INET);
  CHECK(answers.front().addrs[1].ss_family == AF_INET);
  CHECK(answers.front().addrs[2].ss_family == AF_INET6);
  CHECK(server.queries() > 0);

  std::vector<sockaddr_storage> out;
  REQUIRE(resolve_hosts_sync("dual.test", 5353, true, false,
                             server.servers_csv(), &out));
  REQUIRE(out.size() == 3);
  CHECK(out[0].ss_family == AF_INET6);
  CHECK(ntohs(reinterpret_cast<const sockaddr_in6*>(&out[0])->sin6_port) ==
        5353);
  CHECK(out[1].ss_family == AF_INET);
  CHECK(ntohs(reinterpret_cast<const sockaddr_in*>(&out[1])->sin_port) ==
        5353);

  out.clear();
  REQUIRE(resolve_hosts_sync("dual.test", 80, false, true,
                             server.servers_csv(), &out));
  REQUIRE(out.size() == 2);
  for (const auto& ss : out) {
    CHECK(ss.ss_family == AF_INET);
  }

  // 重复记录去重 (v4/v6 各留一条).
  server.set_a("dup.test", {"203.0.113.9", "203.0.113.9"});
  server.set_aaaa("dup.test", {"2001:db8::9", "2001:db8::9"});
  out.clear();
  REQUIRE(resolve_hosts_sync("dup.test", 80, false, false,
                             server.servers_csv(), &out));
  CHECK(out.size() == 2);
}

TEST_CASE("dns resolver: invalid config, invalid submit and lifetime cleanup") {
  CaresResolver bad("not-an-ip");
  CHECK_FALSE(bad.valid());
  CHECK(bad.error().find("--dns-servers") != std::string::npos);
  CHECK(bad.submit("example.test", false, true, 0) ==
        CaresResolver::Submit::kBusy);
  std::vector<DnsAnswer> answers;
  bad.drain(&answers);
  CHECK(answers.empty());
  bad.drain(nullptr);
  bad.append_pollfds(nullptr);
  CHECK(bad.idle());
  CHECK_FALSE(bad.in_flight("example.test"));
  CHECK(bad.next_deadline_ns(0) ==
        std::numeric_limits<std::int64_t>::max());
  std::vector<pollfd> empty_poll;
  bad.process_poll(empty_poll, 0);
  bad.tick(0);

  ga::test::MockDnsServer server;
  REQUIRE(server.ok());
  CaresResolver good(server.servers_csv());
  REQUIRE(good.valid());
  CHECK(good.error().empty());
  CHECK(good.submit("", false, true, 0) == CaresResolver::Submit::kBusy);
  CHECK(good.submit(std::string("a\0b", 3), false, true, 0) ==
        CaresResolver::Submit::kBusy);
  // 在途销毁: MockDnsServer 丢弃查询, resolver 析构时仍要清掉未完成 Query.
  {
    CaresResolver pending(server.servers_csv(), 1, 200, 1);
    REQUIRE(pending.valid());
    CHECK(pending.submit("pending.test", false, true, 0) ==
          CaresResolver::Submit::kStarted);
    CHECK(pending.in_flight("pending.test"));
    CHECK_FALSE(pending.idle());
  }

  std::vector<sockaddr_storage> out;
  CHECK_FALSE(resolve_hosts_sync("example.test", 53, false, true,
                                 server.servers_csv(), nullptr));
  CHECK_FALSE(resolve_hosts_sync("::1", 53, false, true, server.servers_csv(),
                                 &out));
  CHECK_FALSE(resolve_hosts_sync("example.test", 53, false, true, "bad",
                                 &out));
}

TEST_CASE("dns resolver: hosts file is ignored, only configured DNS is used") {
  ga::test::MockDnsServer server;
  REQUIRE(server.ok());
  // /etc/hosts 里 ip6-localhost 指向 ::1; 这里 mock DNS 回一个 A 记录, 必须
  // 返回 mock 的 192.0.2.55 且确实发了查询.
  server.set_a("ip6-localhost", {"192.0.2.55"});
  std::vector<sockaddr_storage> out;
  REQUIRE(resolve_hosts_sync("ip6-localhost", 53, false, true,
                             server.servers_csv(), &out));
  REQUIRE(out.size() == 1);
  CHECK(ntohl(reinterpret_cast<const sockaddr_in*>(&out[0])->sin_addr.s_addr) ==
        0xc0000237u);
  CHECK(server.queries() > 0);

  // 不存在的名字由 mock DNS 回 NXDOMAIN.
  CHECK_FALSE(resolve_hosts_sync("missing.test", 53, false, true,
                                 server.servers_csv(), &out));
  CHECK(out.empty());
  // 非法名字不发查询.
  CHECK_FALSE(resolve_hosts_sync(std::string("a\0b", 3), 53, false, true,
                                 server.servers_csv(), &out));
  CHECK_FALSE(resolve_hosts_sync("", 53, false, true, server.servers_csv(),
                                 &out));
  // 字面地址直接返回, 不需要 DNS.
  const int before = server.queries();
  REQUIRE(resolve_hosts_sync("127.0.0.1", 8080, false, true,
                             "127.0.0.1:1", &out));
  REQUIRE(out.size() == 1);
  CHECK(ga::net::format_addr(out[0]) == "127.0.0.1:8080");
  CHECK(server.queries() == before);
}

TEST_CASE("dns resolver: udp TC response falls back to tcp") {
  ga::test::MockDnsServer server;
  REQUIRE(server.ok());
  REQUIRE(server.tcp_ready());
  server.set_a("tcpfallback.test", {"203.0.113.77"});
  server.set_udp_truncate(true);
  std::vector<sockaddr_storage> out;
  REQUIRE(resolve_hosts_sync("tcpfallback.test", 53, false, true,
                             server.servers_csv(), &out));
  REQUIRE(out.size() == 1);
  CHECK(ntohl(reinterpret_cast<const sockaddr_in*>(&out[0])->sin_addr.s_addr) ==
        0xcb00714du);
  // UDP 查询被截断后走 TCP 重试, 所以至少会有两条查询 (UDP+TCP).
  CHECK(server.queries() >= 2);

  // 只靠 tick (零超时 poll) 也要能推进 TCP 回退的 connect/可写事件.
  CaresResolver resolver(server.servers_csv(), 1, 2000, 2);
  REQUIRE(resolver.valid());
  REQUIRE(resolver.submit("tcpfallback.test", false, true,
                          ga::util::steady_ns()) ==
          CaresResolver::Submit::kStarted);
  std::vector<DnsAnswer> answers;
  const std::int64_t deadline =
      ga::util::steady_ns() + static_cast<std::int64_t>(1000) * kMs;
  while (answers.empty() && ga::util::steady_ns() < deadline) {
    resolver.tick(ga::util::steady_ns());
    resolver.drain(&answers);
    if (answers.empty()) {
      ::usleep(1000);
    }
  }
  REQUIRE(!answers.empty());
  CHECK(answers.front().ok);
}

TEST_CASE("dns resolver: tick processes ready sockets without blocking poll") {
  ga::test::MockDnsServer server;
  REQUIRE(server.ok());
  server.set_a("tick.test", {"203.0.113.44"});
  CaresResolver resolver(server.servers_csv(), 1, 2000, 2);
  REQUIRE(resolver.valid());
  REQUIRE(resolver.submit("tick.test", false, true,
                          ga::util::steady_ns()) ==
          CaresResolver::Submit::kStarted);
  std::vector<DnsAnswer> answers;
  const std::int64_t deadline =
      ga::util::steady_ns() + static_cast<std::int64_t>(1000) * kMs;
  while (answers.empty() && ga::util::steady_ns() < deadline) {
    resolver.tick(ga::util::steady_ns());
    resolver.drain(&answers);
    if (answers.empty()) {
      ::usleep(1000);
    }
  }
  REQUIRE(!answers.empty());
  CHECK(answers.front().ok);
  REQUIRE(answers.front().addrs.size() == 1);
  CHECK(ntohl(reinterpret_cast<const sockaddr_in*>(
                  &answers.front().addrs[0])
                  ->sin_addr.s_addr) == 0xcb00712cu);
}

TEST_CASE("dns resolver: timeout and in-flight cap") {
  ga::test::MockDnsServer server;
  REQUIRE(server.ok());
  server.set_drop(true);
  CaresResolver resolver(server.servers_csv(), 2, 250, 1);
  REQUIRE(resolver.valid());
  const std::int64_t now = ga::util::steady_ns();
  CHECK(resolver.submit("a.test", false, true, now) ==
        CaresResolver::Submit::kStarted);
  CHECK(resolver.submit("b.test", false, true, now) ==
        CaresResolver::Submit::kStarted);
  CHECK(resolver.submit("c.test", false, true, now) ==
        CaresResolver::Submit::kBusy);
  std::vector<DnsAnswer> answers;
  int failed = 0;
  const std::int64_t deadline = ga::util::steady_ns() + 3000 * kMs;
  while (failed < 2 && ga::util::steady_ns() < deadline) {
    std::vector<DnsAnswer> one;
    if (!drive_resolver(&resolver, &one, 1000)) {
      break;
    }
    for (const auto& ans : one) {
      if (!ans.ok) {
        ++failed;
      }
    }
  }
  CHECK(failed == 2);
  CHECK(resolver.submit("c.test", false, true, ga::util::steady_ns()) ==
        CaresResolver::Submit::kStarted);
  drive_resolver(&resolver, &answers, 1000);
  REQUIRE(!answers.empty());
  CHECK_FALSE(answers.front().ok);
  CHECK_FALSE(answers.front().error.empty());
}

TEST_CASE("peer resolver: non-blocking steps for literals and hostnames") {
  ga::test::MockDnsServer server;
  REQUIRE(server.ok());
  server.set_a("peer.test", {"203.0.113.9"});

  PeerResolver literal("127.0.0.1:1234", 80, server.servers_csv());
  CHECK(literal.start(ga::util::steady_ns()) == PeerResolver::Status::kOk);
  CHECK(ga::net::format_addr(literal.addr()) == "127.0.0.1:1234");
  CHECK(server.queries() == 0);

  PeerResolver bad("peer.test:abc", 80, server.servers_csv());
  CHECK(bad.start(ga::util::steady_ns()) == PeerResolver::Status::kFailed);
  CHECK_FALSE(bad.error().empty());

  auto drive = [](PeerResolver* r) {
    const std::int64_t deadline =
        ga::util::steady_ns() + static_cast<std::int64_t>(2000) * kMs;
    PeerResolver::Status st = r->finish();
    while (st == PeerResolver::Status::kPending &&
           ga::util::steady_ns() < deadline) {
      std::vector<pollfd> fds;
      r->append_pollfds(&fds);
      const std::int64_t now = ga::util::steady_ns();
      const std::int64_t d = r->next_deadline_ns(now);
      int timeout_ms = 20;
      if (d <= now) {
        timeout_ms = 0;
      } else if (d < now + 20 * kMs) {
        timeout_ms = static_cast<int>((d - now + 999'999) / 1'000'000);
      }
      (void)::poll(fds.empty() ? nullptr : fds.data(), fds.size(),
                   timeout_ms);
      const std::int64_t after = ga::util::steady_ns();
      r->process_poll(fds, after);
      st = r->finish();
    }
    return st;
  };

  PeerResolver name("peer.test:5678", 80, server.servers_csv());
  REQUIRE(name.start(ga::util::steady_ns()) == PeerResolver::Status::kPending);
  CHECK(drive(&name) == PeerResolver::Status::kOk);
  CHECK(ga::net::format_addr(name.addr()) == "203.0.113.9:5678");
  CHECK(server.queries() > 0);

  PeerResolver missing("missing.test", 80, server.servers_csv());
  REQUIRE(missing.start(ga::util::steady_ns()) ==
          PeerResolver::Status::kPending);
  CHECK(drive(&missing) == PeerResolver::Status::kFailed);
  CHECK_FALSE(missing.error().empty());
}
