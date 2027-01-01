#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <array>
#include <cerrno>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <vector>

#include "carrier/raw_tcp_socket.h"
#include "carrier/tcp_state.h"
#include "doctest.h"
#include "monitor/process_stats.h"
#include "net/accept_gate.h"
#include "net/addr.h"
#include "net/dns_resolver.h"
#include "net/forward_spec.h"
#include "net/udp_socket.h"
#include "proxy/socks5.h"
#include "tunnel/exit_relay.h"
#include "util/log_limit.h"
#include "wire/feedback.h"
#include "wire/link_budget.h"
#include "wire/record_pacer.h"

TEST_CASE("carrier edge: step names, malformed GRO reset and send guards") {
  using ga::carrier::TcpStep;
  CHECK(std::string(ga::carrier::tcp_step_name(TcpStep::kSendSyn)) == "SYN");
  CHECK(std::string(ga::carrier::tcp_step_name(TcpStep::kSendSynAck)) ==
        "SYN|ACK");
  CHECK(std::string(ga::carrier::tcp_step_name(TcpStep::kSendAck)) == "ACK");
  CHECK(std::string(ga::carrier::tcp_step_name(TcpStep::kSendRst)) == "RST");
  CHECK(std::string(ga::carrier::tcp_step_name(
            static_cast<TcpStep>(99))) == "");

  ga::carrier::GroReader gr;
  const std::array<std::uint8_t, 1> bad{0x45};
  CHECK_FALSE(gr.reset(std::span<const std::uint8_t>(bad.data(), bad.size()),
                       100));

  ga::carrier::RawTcpSocket sock;
  std::string err;
  std::vector<std::uint8_t> wire(70000, 0);
  CHECK_FALSE(sock.send_wire(
      std::span<const std::uint8_t>(wire.data(), wire.size()), 0x7f000001, 9,
      &err));
  CHECK(err.find("larger") != std::string::npos);

  ga::carrier::TcpSegment seg{};
  seg.flags = ga::carrier::kSyn;
  std::vector<std::uint8_t> payload(70000, 'x');
  seg.payload = std::span<const std::uint8_t>(payload.data(), payload.size());
  err.clear();
  CHECK_FALSE(sock.send(seg, false, &err));
  CHECK(err.find("build_segment") != std::string::npos);
}

TEST_CASE("wire edge: feedback validation guards") {
  using ga::wire::Feedback;
  using ga::wire::kFeedbackLen;
  using ga::wire::parse_feedback;
  using ga::wire::write_feedback;

  std::array<std::uint8_t, kFeedbackLen> buf{};
  auto roundtrip = [&](const Feedback& f) {
    write_feedback(buf.data(), f);
    Feedback out;
    return parse_feedback(std::span<const std::uint8_t>(buf.data(), buf.size()),
                          &out);
  };
  Feedback ok;
  ok.blocks = 2;
  ok.blocks_lost = 1;
  ok.delivered = 1;
  ok.shards_expected = 10;
  ok.shards_erased = 2;
  ok.crit_expected = 4;
  ok.crit_erased = 1;
  CHECK(roundtrip(ok));

  Feedback bad = ok;
  bad.crit_erased = 5;
  CHECK_FALSE(roundtrip(bad));

  bad = ok;
  bad.shards_erased = 11;
  CHECK_FALSE(roundtrip(bad));

  bad = ok;
  bad.blocks_lost = 3;
  CHECK_FALSE(roundtrip(bad));

  bad = ok;
  bad.delivered = 0;
  CHECK_FALSE(roundtrip(bad));

  bad = ok;
  bad.run_count = 1;
  CHECK_FALSE(roundtrip(bad));

  bad = ok;
  bad.run_sum = 11;
  bad.shards_erased = 2;
  bad.shards_expected = 20;
  CHECK_FALSE(roundtrip(bad));

  std::array<std::uint8_t, kFeedbackLen - 1> short_buf{};
  Feedback out;
  CHECK_FALSE(parse_feedback(
      std::span<const std::uint8_t>(short_buf.data(), short_buf.size()), &out));
  CHECK_FALSE(parse_feedback(
      std::span<const std::uint8_t>(buf.data(), buf.size()), nullptr));
}

TEST_CASE("wire edge: RecordPacer unknown flow and disabled/empty guards") {
  auto budget = std::make_shared<ga::wire::LinkBudget>();
  budget->configure(ga::wire::LinkBudget::default_config(), 0);
  ga::wire::RecordPacer rp;
  rp.configure(ga::wire::PaceConfig{}, 0, budget, ga::fec::kAdaptiveMode);
  std::vector<std::vector<std::uint8_t>> out;
  rp.submit(std::vector<std::uint8_t>(10, 1), 0, 1'000'000);
  rp.poll(1'000'000, &out);
  CHECK(rp.stats().sent_frames == 1);

  ga::wire::RecordPacer disabled;
  disabled.submit(std::vector<std::uint8_t>(10, 2), 1, 0);
  CHECK(disabled.idle());

  ga::wire::RecordPacer empty;
  empty.configure(ga::wire::PaceConfig{}, 0, budget, ga::fec::kAdaptiveMode);
  empty.submit({}, 1, 0);
  CHECK(empty.idle());
}

TEST_CASE("proxy edge: socks5 listen errors, envelope types and domain list") {
  using ga::proxy::Socks5Server;
  std::string err;
  Socks5Server a;
  REQUIRE(a.listen(0, "127.0.0.1", &err));
  CHECK(a.port() != 0);
  Socks5Server b;
  CHECK_FALSE(b.listen(a.port(), "127.0.0.1", &err));
  CHECK(err.find("bind") != std::string::npos);
  Socks5Server c;
  err.clear();
  CHECK_FALSE(c.listen(0, "not-an-ip", &err));
  CHECK(err.find("bad bind address") != std::string::npos);

  sockaddr_storage ss{};
  std::array<std::uint8_t, 16> v6{};
  v6[15] = 1;
  CHECK(ga::proxy::envelope_addr_to_sockaddr(
      ga::proxy::kAtypIpv6, std::span<const std::uint8_t>(v6.data(), v6.size()),
      8080, &ss));
  CHECK(ss.ss_family == AF_INET6);
  CHECK_FALSE(ga::proxy::envelope_addr_to_sockaddr(
      ga::proxy::kAtypIpv6, std::span<const std::uint8_t>(v6.data(), 4), 8080,
      &ss));
  std::array<std::uint8_t, 2> domain{3, 'a'};
  CHECK_FALSE(ga::proxy::envelope_addr_to_sockaddr(
      ga::proxy::kAtypDomain,
      std::span<const std::uint8_t>(domain.data(), domain.size()), 1, &ss));

  std::vector<sockaddr_storage> out;
  ga::net::order_domain_candidates(nullptr, false);
  std::string dns_err;
  CHECK(ga::net::validate_dns_servers("8.8.8.8,1.1.1.1", &dns_err));
  CHECK_FALSE(ga::net::validate_dns_servers("not-an-ip", &dns_err));
  CHECK(ga::net::resolve_hosts_sync("::1", 5353, true, false,
                                    "127.0.0.1:1", &out));
  REQUIRE(!out.empty());
  CHECK(out.front().ss_family == AF_INET6);
}

TEST_CASE("net edge: forward spec, accept gate and loopback families") {
  CHECK_FALSE(ga::net::parse_forward_spec("1=1.2.3.4:1", nullptr));
  ga::net::AcceptGate gate(2);
  CHECK_FALSE(gate.claim("1.2.3.4:1", 7, 0));

  sockaddr_storage mapped{};
  mapped.ss_family = AF_INET6;
  auto* v6 = reinterpret_cast<sockaddr_in6*>(&mapped);
  REQUIRE(::inet_pton(AF_INET6, "::ffff:127.0.0.1", &v6->sin6_addr) == 1);
  CHECK(ga::net::is_loopback_addr(mapped));
  REQUIRE(::inet_pton(AF_INET6, "::ffff:192.0.2.1", &v6->sin6_addr) == 1);
  CHECK_FALSE(ga::net::is_loopback_addr(mapped));

  CHECK_FALSE(ga::net::parse_ip_literal("127.0.0.1", 0, nullptr));

  ga::net::UdpSocket sock;
  REQUIRE(sock.bind(0, "127.0.0.1"));
  {
    std::array<std::uint8_t, 4> buf{};
    sockaddr_storage from{};
    errno = 0;
    CHECK(sock.recv(std::span<std::uint8_t>(buf.data(), buf.size()), &from,
                    1) == -1);
    CHECK(errno == EAGAIN);
  }
  CHECK(sock.local_port() != 0);
  REQUIRE(sock.bind(0, "::1"));
  CHECK(sock.local_port() != 0);
  sockaddr_storage bad{};
  bad.ss_family = AF_UNSPEC;
  const std::array<std::uint8_t, 1> data{0};
  errno = 0;
  CHECK(sock.send(std::span<const std::uint8_t>(data.data(), data.size()),
                  bad) == -1);
  CHECK(errno == EAFNOSUPPORT);
}

TEST_CASE("exit relay edge: null/bad envelope and rebuild bind failure") {
  using ga::proxy::Envelope;
  using ga::proxy::kAtypIpv4;
  ga::tunnel::ExitRelay relay;
  relay.bind_addr4 = "127.0.0.1";
  relay.bind_addr6 = "not-an-ip";
  Envelope e;
  sockaddr_storage out{};
  CHECK(ga::tunnel::relay_target_async(&relay, e, 0, nullptr) ==
        ga::tunnel::RelayTargetStatus::kError);

  e.atyp = kAtypIpv4;
  e.port = 9;
  CHECK(ga::tunnel::relay_target_async(&relay, e, 0, &out) ==
        ga::tunnel::RelayTargetStatus::kError);

  sockaddr_storage loop{};
  auto* v4 = reinterpret_cast<sockaddr_in*>(&loop);
  v4->sin_family = AF_INET;
  v4->sin_port = htons(5000);
  v4->sin_addr.s_addr = htonl(0x7f000001u);
  REQUIRE(ga::tunnel::relay_flow(&relay, 7, &loop, 1) != nullptr);

  sockaddr_storage v6{};
  v6.ss_family = AF_INET6;
  auto* s6 = reinterpret_cast<sockaddr_in6*>(&v6);
  REQUIRE(::inet_pton(AF_INET6, "2001:db8::1", &s6->sin6_addr) == 1);
  s6->sin6_port = htons(5000);
  CHECK(ga::tunnel::relay_flow(&relay, 7, &v6, 2) == nullptr);
  CHECK(relay.bind_failed == 1);
}

TEST_CASE("log limiter: same key once per window, suppressed carried forward") {
  ga::util::LogLimiter limiter(1000);
  auto first = limiter.allow("dns:a.test", 100);
  CHECK(first.emit);
  CHECK(first.suppressed == 0);
  CHECK_FALSE(limiter.allow("dns:a.test", 200).emit);
  CHECK_FALSE(limiter.allow("dns:a.test", 1099).emit);
  auto next = limiter.allow("dns:a.test", 1100);
  CHECK(next.emit);
  CHECK(next.suppressed == 2);
  CHECK(limiter.allow("dns:b.test", 1100).emit);
  // 时钟回到窗口起点之前按新窗口处理, 不能把限频卡死.
  CHECK(limiter.allow("dns:a.test", 500).emit);
  CHECK(ga::util::log_field(std::string("a\nb\0c", 5)) == "a?b?c");
  CHECK(ga::util::log_field("12345", 3) == "123...");
}

TEST_CASE("log limiter: full table evicts oldest key and still emits new key") {
  ga::util::LogLimiter limiter(1000);
  for (std::size_t i = 0; i < ga::util::LogLimiter::kMaxKeys; ++i) {
    REQUIRE(
        limiter.allow("k" + std::to_string(i), static_cast<std::int64_t>(i))
            .emit);
  }
  // 全部 key 仍在窗口内: 新 key 不能静默丢弃, 淘汰窗口起点最早的 k0 放行.
  const auto fresh = limiter.allow("fresh", 300);
  CHECK(fresh.emit);
  CHECK(fresh.suppressed == 0);
  // k1 仍在表内 (窗口内被压掉); k0 已被淘汰, 重新出现按新 key 放行.
  CHECK_FALSE(limiter.allow("k1", 300).emit);
  CHECK(limiter.allow("k0", 300).emit);
}

TEST_CASE("monitor edge: ProcessStats caps at 4096 and clamps stale windows") {
  ga::monitor::ProcessStats ps;
  ps.configure(24 * 3600 * 1000);
  for (int i = 0; i < 4097; ++i) {
    const std::int64_t wall =
        static_cast<std::int64_t>(i) * 60'000'000LL;
    REQUIRE(ps.add_sample(wall, static_cast<std::int64_t>(i) * 30'000'000LL,
                          1024));
  }
  CHECK(ps.log_avg_rss_bytes(4096LL * 60'000'000LL) == 1024);
  ps.configure(10'000);
  CHECK(ps.log_avg_cpu_pct(1'000'000'000'000LL) >= 0.0);
}
