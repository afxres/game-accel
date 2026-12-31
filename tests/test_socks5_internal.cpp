#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/un.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <vector>

#include "doctest.h"
#include "proxy/socks5_internal.h"

// collect_domain_candidates 的合成 addrinfo 用例: 不依赖本机 hosts/DNS,
// 专门覆盖 IPv4/IPv6 去重, scope_id 区分, 坏 addrlen 与非 IP 族过滤.

namespace {

sockaddr_in make_v4(const char* ip) {
  sockaddr_in a{};
  a.sin_family = AF_INET;
  REQUIRE(::inet_pton(AF_INET, ip, &a.sin_addr) == 1);
  return a;
}

sockaddr_in6 make_v6(const char* ip, std::uint32_t scope_id) {
  sockaddr_in6 a{};
  a.sin6_family = AF_INET6;
  a.sin6_scope_id = scope_id;
  REQUIRE(::inet_pton(AF_INET6, ip, &a.sin6_addr) == 1);
  return a;
}

void link_addrinfo(addrinfo* ai, addrinfo* next) {
  ai->ai_next = next;
}

}  // namespace

TEST_CASE("socks5 internal: collect_domain_candidates filters and dedups") {
  using ga::proxy::collect_domain_candidates;

  std::vector<sockaddr_storage> out;
  CHECK_FALSE(collect_domain_candidates(nullptr, 53, nullptr));
  CHECK_FALSE(collect_domain_candidates(nullptr, 53, &out));
  CHECK(out.empty());

  sockaddr_un un{};
  un.sun_family = AF_UNIX;
  sockaddr_in v4a = make_v4("192.0.2.1");
  sockaddr_in v4dup = make_v4("192.0.2.1");
  sockaddr_in v4b = make_v4("192.0.2.2");
  sockaddr_in6 v6a = make_v6("2001:db8::1", 0);
  sockaddr_in6 v6dup = make_v6("2001:db8::1", 0);
  sockaddr_in6 v6b = make_v6("2001:db8::1", 2);

  std::array<addrinfo, 10> ai{};
  ai[0].ai_family = AF_UNIX;
  ai[0].ai_addr = reinterpret_cast<sockaddr*>(&un);
  ai[0].ai_addrlen = sizeof(un);
  ai[1].ai_family = AF_INET;
  ai[1].ai_addr = reinterpret_cast<sockaddr*>(&v4a);
  ai[1].ai_addrlen = sizeof(v4a);
  ai[2].ai_family = AF_INET;
  ai[2].ai_addr = reinterpret_cast<sockaddr*>(&v4dup);
  ai[2].ai_addrlen = sizeof(v4dup);
  ai[3].ai_family = AF_INET;
  ai[3].ai_addr = nullptr;
  ai[3].ai_addrlen = sizeof(v4a);
  ai[4].ai_family = AF_INET;
  ai[4].ai_addr = reinterpret_cast<sockaddr*>(&v4b);
  ai[4].ai_addrlen = sizeof(v4b) - 1;
  ai[5].ai_family = AF_INET6;
  ai[5].ai_addr = reinterpret_cast<sockaddr*>(&v6a);
  ai[5].ai_addrlen = sizeof(v6a);
  ai[6].ai_family = AF_INET6;
  ai[6].ai_addr = reinterpret_cast<sockaddr*>(&v6dup);
  ai[6].ai_addrlen = sizeof(v6dup);
  ai[7].ai_family = AF_INET6;
  ai[7].ai_addr = reinterpret_cast<sockaddr*>(&v6b);
  ai[7].ai_addrlen = sizeof(v6b);
  ai[8].ai_family = AF_INET;
  ai[8].ai_addr = reinterpret_cast<sockaddr*>(&v4b);
  ai[8].ai_addrlen = sizeof(v4b);
  for (std::size_t i = 0; i + 1 < ai.size(); ++i) {
    link_addrinfo(&ai[i], &ai[i + 1]);
  }
  ai[9].ai_next = nullptr;

  REQUIRE(collect_domain_candidates(&ai[0], 5353, &out));
  REQUIRE(out.size() == 4);
  CHECK(out[0].ss_family == AF_INET);
  CHECK(ntohs(reinterpret_cast<const sockaddr_in*>(&out[0])->sin_port) == 5353);
  CHECK(reinterpret_cast<const sockaddr_in*>(&out[0])->sin_addr.s_addr ==
        v4a.sin_addr.s_addr);
  CHECK(out[1].ss_family == AF_INET6);
  CHECK(ntohs(reinterpret_cast<const sockaddr_in6*>(&out[1])->sin6_port) ==
        5353);
  CHECK(reinterpret_cast<const sockaddr_in6*>(&out[1])->sin6_scope_id == 0);
  CHECK(out[2].ss_family == AF_INET6);
  CHECK(reinterpret_cast<const sockaddr_in6*>(&out[2])->sin6_scope_id == 2);
  CHECK(out[3].ss_family == AF_INET);
  CHECK(reinterpret_cast<const sockaddr_in*>(&out[3])->sin_addr.s_addr ==
        v4b.sin_addr.s_addr);

  // 只有被过滤掉的条目时返回 false 并清空输出.
  std::array<addrinfo, 2> only_bad{};
  only_bad[0].ai_family = AF_UNIX;
  only_bad[0].ai_addr = reinterpret_cast<sockaddr*>(&un);
  only_bad[0].ai_addrlen = sizeof(un);
  only_bad[0].ai_next = &only_bad[1];
  only_bad[1].ai_family = AF_INET;
  only_bad[1].ai_addr = nullptr;
  only_bad[1].ai_addrlen = sizeof(v4a);
  CHECK_FALSE(collect_domain_candidates(&only_bad[0], 1, &out));
  CHECK(out.empty());
}
