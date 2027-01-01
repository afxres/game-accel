#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

#include "doctest.h"
#include "net/tcp_keepalive.h"
#include "proxy/socks5.h"
#include "proxy/tcp_stream.h"
#include "proxy/tcp_stream_internal.h"
#include "support/net.h"
#include "wire/link_budget.h"

using ga::proxy::TcpStreamManager;
using ga::wire::LinkBudget;
using ga::wire::LinkBudgetConfig;

namespace {
constexpr std::int64_t kMs = 1'000'000;

std::vector<std::uint8_t> socks_target() {
  return {1, 127, 0, 0, 1, 0, 80};
}

std::vector<std::uint8_t> ipv4_target(std::uint16_t port) {
  return {1,
          127,
          0,
          0,
          1,
          static_cast<std::uint8_t>(port >> 8),
          static_cast<std::uint8_t>(port & 0xff)};
}

int make_tcp_listener(std::uint16_t* port_out) {
  const int fd =
      ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    return -1;
  }
  const int one = 1;
  ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  if (::bind(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) !=
          0 ||
      ::listen(fd, 8) != 0) {
    ::close(fd);
    return -1;
  }
  socklen_t len = sizeof(addr);
  if (::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
    ::close(fd);
    return -1;
  }
  *port_out = ntohs(addr.sin_port);
  return fd;
}

std::uint16_t free_loopback_port() {
  const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    return 0;
  }
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  std::uint16_t port = 0;
  if (::bind(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) ==
      0) {
    socklen_t len = sizeof(addr);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0) {
      port = ntohs(addr.sin_port);
    }
  }
  ::close(fd);
  return port;
}

std::vector<std::uint8_t> encode_or_fail(const ga::proxy::tcp::Frame& f) {
  std::vector<std::uint8_t> wire;
  REQUIRE(ga::proxy::tcp::encode_frame(f, &wire));
  return wire;
}

// 客户端侧: 发起 SOCKS CONNECT, 注入 OPEN_OK 并读走 10 字节成功应答.
void open_stream_ok(TcpStreamManager* mgr, int* sv, std::uint32_t id,
                    std::int64_t now) {
  mgr->on_local_connect(sv[0], socks_target(), now);
  ga::proxy::tcp::Frame ok;
  ok.type = ga::proxy::tcp::kFrameOpenOk;
  ok.stream_id = id;
  mgr->on_frame(encode_or_fail(ok), now);
  std::uint8_t rep[10] = {};
  REQUIRE(::recv(sv[1], rep, sizeof(rep), 0) ==
          static_cast<ssize_t>(sizeof(rep)));
  REQUIRE(rep[1] == ga::proxy::kRepSuccess);
}

}  // namespace

TEST_CASE("TcpStreamManager: 共享预算起步 4 Mbps, TCP 拿 90%, 显式上限是硬顶") {
  auto make = [](double cap_bps) {
    auto budget = std::make_shared<LinkBudget>();
    LinkBudgetConfig bc = LinkBudget::default_config();
    bc.tcp_rate_cap_bps = cap_bps;
    budget->configure(bc, 0);
    TcpStreamManager::Config cfg;
    cfg.link_budget = budget;
    return std::make_unique<TcpStreamManager>(
        cfg, [](std::span<const std::uint8_t>) { return true; });
  };
  auto auto_mgr = make(0.0);
  auto_mgr->link_up(0);
  CHECK(auto_mgr->probed_rate_bps() == doctest::Approx(4'000'000.0));
  CHECK(auto_mgr->effective_rate_bps() == doctest::Approx(3'600'000.0));

  auto capped = make(160'000.0);  // 160 kbps < 3.6 Mbps
  capped->link_up(0);
  CHECK(capped->probed_rate_bps() == doctest::Approx(4'000'000.0));
  CHECK(capped->effective_rate_bps() == doctest::Approx(160'000.0));
  CHECK(capped->effective_rate_bps() ==
        doctest::Approx(capped->link_budget()->tcp_budget_bps()));
}

TEST_CASE("TcpStreamManager: 积压抬速, 丢包温和折扣, 跨会话保留估计") {
  int sv[2] = {-1, -1};
  REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

  TcpStreamManager::Config cfg;
  cfg.server = false;
  std::vector<std::vector<std::uint8_t>> sent;
  auto sender = [&](std::span<const std::uint8_t> frame) {
    sent.emplace_back(frame.begin(), frame.end());
    return true;
  };
  TcpStreamManager mgr(cfg, sender);

  std::int64_t now = 1'000 * kMs;
  mgr.link_up(now);
  mgr.on_local_connect(sv[0], socks_target(), now);

  ga::proxy::tcp::Frame ok;
  ok.type = ga::proxy::tcp::kFrameOpenOk;
  ok.stream_id = 1;
  std::vector<std::uint8_t> plain;
  REQUIRE(ga::proxy::tcp::encode_frame(ok, &plain));
  mgr.on_frame(plain, now);

  std::uint8_t rep[10] = {};
  REQUIRE(::recv(sv[1], rep, sizeof(rep), 0) ==
          static_cast<ssize_t>(sizeof(rep)));
  CHECK(rep[0] == 5);
  CHECK(rep[1] == 0);

  // 持续灌入本地数据, 让令牌桶/窗口一直是瓶颈; 对端及时回累计 ACK.
  const std::vector<std::uint8_t> chunk(4096, 0x5a);
  std::uint64_t acked = 0;
  std::uint64_t last_acked_sent = 0;
  std::size_t parsed = 0;
  std::size_t written = 0;
  bool grew = false;
  for (int step = 0; step < 400; ++step) {
    now += 2 * kMs;
    if (step % 50 == 0) {
      mgr.on_rtt_sample(10 * kMs, now);
    }
    if (written < (4u << 20)) {
      const ssize_t n = ::send(sv[1], chunk.data(), chunk.size(),
                               MSG_DONTWAIT | MSG_NOSIGNAL);
      if (n > 0) {
        written += static_cast<std::size_t>(n);
      }
    }
    mgr.poll(now);
    for (; parsed < sent.size(); ++parsed) {
      ga::proxy::tcp::Frame f;
      if (!ga::proxy::tcp::decode_frame(sent[parsed], &f)) {
        continue;
      }
      if (f.type == ga::proxy::tcp::kFrameData) {
        const std::uint64_t end =
            f.seq + static_cast<std::uint64_t>(f.payload.size());
        if (end > acked) {
          acked = end;
        }
      }
    }
    if (acked > last_acked_sent) {
      last_acked_sent = acked;
      ga::proxy::tcp::Frame ack;
      ack.type = ga::proxy::tcp::kFrameAck;
      ack.stream_id = 1;
      ack.seq = acked;
      std::vector<std::uint8_t> ack_wire;
      REQUIRE(ga::proxy::tcp::encode_frame(ack, &ack_wire));
      mgr.on_frame(ack_wire, now);
    }
    if (mgr.probed_rate_bps() > 8'000'000.0) {
      grew = true;
      break;
    }
  }
  CHECK(grew);
  CHECK(mgr.stats().tx_data_bytes > 0);
  // 无丢包且在 RTO 前都收到累计 ACK: 不应有重传.
  CHECK(mgr.stats().retx_frames == 0);
  const double clean_eff = mgr.effective_rate_bps();
  CHECK(clean_eff > 7'000'000.0);
  CHECK(clean_eff == doctest::Approx(mgr.probed_rate_bps() * 0.90));

  // 10% 丢包乘 0.75, 20% 丢包乘 0.50 (相对干净路径的 TCP 预算).
  mgr.set_floss(0.10);
  CHECK(mgr.effective_rate_bps() == doctest::Approx(clean_eff * 0.75));
  mgr.set_floss(0.20);
  CHECK(mgr.effective_rate_bps() == doctest::Approx(clean_eff * 0.50));
  mgr.set_floss(-1.0);
  CHECK(mgr.effective_rate_bps() == doctest::Approx(clean_eff));

  const double kept = mgr.probed_rate_bps();
  mgr.link_down(now);
  mgr.set_sender(sender);
  now += 1'000 * kMs;
  mgr.link_up(now);
  // 同一管理器自持的预算跨会话保留上次估计.
  CHECK(mgr.probed_rate_bps() == doctest::Approx(kept));
  ::close(sv[1]);
}

TEST_CASE("TcpStreamManager: 动态窗口随速率与数据面 RTT 缩放并夹在上下限") {
  int sv[2] = {-1, -1};
  REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
  auto budget = std::make_shared<LinkBudget>();
  budget->configure(LinkBudget::default_config(), 0);
  budget->begin_session("192.0.2.10", 0);

  std::vector<std::vector<std::uint8_t>> sent;
  auto sender = [&](std::span<const std::uint8_t> frame) {
    sent.emplace_back(frame.begin(), frame.end());
    return true;
  };
  TcpStreamManager::Config cfg;
  cfg.link_budget = budget;
  cfg.min_window_bytes = 16 * 1024;
  cfg.max_window_bytes = 512 * 1024;
  cfg.window_rtt_factor = 2.0;
  TcpStreamManager mgr(cfg, sender);

  mgr.link_up(0);
  const std::size_t initial = mgr.current_window_bytes();
  CHECK(initial > 16 * 1024);
  CHECK(initial < 32 * 1024);

  // 建一条流发 100B: 30ms 后回来的 ACK 给出数据面 RTT 样本.
  mgr.on_local_connect(sv[0], socks_target(), 0);
  ga::proxy::tcp::Frame ok;
  ok.type = ga::proxy::tcp::kFrameOpenOk;
  ok.stream_id = 1;
  std::vector<std::uint8_t> wire;
  REQUIRE(ga::proxy::tcp::encode_frame(ok, &wire));
  mgr.on_frame(wire, 0);
  std::uint8_t rep[10] = {};
  REQUIRE(::recv(sv[1], rep, sizeof(rep), 0) ==
          static_cast<ssize_t>(sizeof(rep)));
  const std::vector<std::uint8_t> data(100, 0x33);
  REQUIRE(::send(sv[1], data.data(), data.size(), 0) ==
          static_cast<ssize_t>(data.size()));
  mgr.poll(0);
  std::uint64_t acked = 0;
  for (const auto& raw : sent) {
    ga::proxy::tcp::Frame f;
    if (ga::proxy::tcp::decode_frame(raw, &f) &&
        f.type == ga::proxy::tcp::kFrameData) {
      acked = f.seq + static_cast<std::uint64_t>(f.payload.size());
    }
  }
  REQUIRE(acked == data.size());
  ga::proxy::tcp::Frame ack;
  ack.type = ga::proxy::tcp::kFrameAck;
  ack.stream_id = 1;
  ack.seq = acked;
  REQUIRE(ga::proxy::tcp::encode_frame(ack, &wire));
  mgr.on_frame(wire, 30 * kMs);

  // 两拍干净 RTT + 积压: 预算 0.9 * 6.475 Mbps, 数据面 srtt 30ms -> 约 87KB.
  for (int i = 1; i <= 2; ++i) {
    const std::int64_t t = i * 100 * kMs;
    budget->note_backlog(t);
    budget->on_rtt_sample(30 * kMs, t);
    budget->tick(t);
  }
  mgr.poll(200 * kMs);
  const std::size_t mid = mgr.current_window_bytes();
  CHECK(mid == doctest::Approx(87'412.0).epsilon(0.01));
  CHECK(mid > initial);

  // 继续抬速: 窗口最终被 max_window_bytes 夹住.
  for (int i = 3; i <= 13; ++i) {
    const std::int64_t t = i * 100 * kMs;
    budget->note_backlog(t);
    budget->on_rtt_sample(30 * kMs, t);
    budget->tick(t);
  }
  mgr.poll(1'300 * kMs);
  CHECK(mgr.current_window_bytes() == 512 * 1024);
  ::close(sv[1]);
}

TEST_CASE("TcpStreamManager: 低速率与低 RTT 时窗口守住下限") {
  auto budget = std::make_shared<LinkBudget>();
  budget->configure(LinkBudget::default_config(), 0);
  budget->begin_session("192.0.2.10", 0);

  TcpStreamManager::Config cfg;
  cfg.link_budget = budget;
  cfg.min_window_bytes = 16 * 1024;
  cfg.max_window_bytes = 512 * 1024;
  cfg.window_rtt_factor = 0.1;
  TcpStreamManager mgr(cfg, [](std::span<const std::uint8_t>) { return true; });

  mgr.link_up(0);
  // 4 Mbps * 0.9 -> 450000 B/s; 折算出的原始窗口只有 900B.
  CHECK(mgr.current_window_bytes() == 16 * 1024);
}


TEST_CASE("TcpStreamManager: 空闲长连接不摊薄活跃流窗口") {
  auto budget = std::make_shared<LinkBudget>();
  budget->configure(LinkBudget::default_config(), 0);
  budget->begin_session("192.0.2.10", 0);

  TcpStreamManager::Config cfg;
  cfg.link_budget = budget;
  cfg.min_window_bytes = 16 * 1024;
  cfg.max_window_bytes = 512 * 1024;
  cfg.max_total_window_bytes = 512 * 1024;
  cfg.window_rtt_factor = 100.0;  // 原始窗口远大于上限, 只看均分口径.

  int peers[4] = {-1, -1, -1, -1};
  {
    std::vector<std::vector<std::uint8_t>> sent;
    auto sender = [&](std::span<const std::uint8_t> frame) {
      sent.emplace_back(frame.begin(), frame.end());
      return true;
    };
    TcpStreamManager mgr(cfg, sender);
    mgr.link_up(0);

    // 开 4 条流: 3 条空闲长连接, 第 4 条随后有数据要发.
    for (int i = 0; i < 4; ++i) {
      int sv[2] = {-1, -1};
      REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
      peers[i] = sv[1];
      mgr.on_local_connect(sv[0], socks_target(), 0);
      ga::proxy::tcp::Frame ok;
      ok.type = ga::proxy::tcp::kFrameOpenOk;
      ok.stream_id = static_cast<std::uint32_t>(i + 1);
      std::vector<std::uint8_t> wire;
      REQUIRE(ga::proxy::tcp::encode_frame(ok, &wire));
      mgr.on_frame(wire, 0);
      std::uint8_t rep[10] = {};
      REQUIRE(::recv(peers[i], rep, sizeof(rep), 0) ==
              static_cast<ssize_t>(sizeof(rep)));
    }
    // 3 条空闲流不占份额: 上限全给唯一活跃流; 共享预算也不该给空闲 TCP
    // 预留一半, UDP stream 仍可用满 0.90R.
    mgr.poll(100 * kMs);
    CHECK(mgr.current_window_bytes() == 512 * 1024);
    CHECK_FALSE(budget->tcp_active());
    CHECK(budget->udp_stream_bps() == doctest::Approx(4'000'000.0 * 0.70));

    const std::vector<std::uint8_t> data(100, 0x44);
    REQUIRE(::send(peers[3], data.data(), data.size(), 0) ==
            static_cast<ssize_t>(data.size()));
    mgr.poll(200 * kMs);
    CHECK(mgr.current_window_bytes() == 512 * 1024);
    CHECK(mgr.stats().tx_data_bytes == data.size());
    // 有未确认/待读数据的流才算活跃 TCP: UDP 上限变为两家平分 0.45R.
    CHECK(budget->tcp_active());
    CHECK(budget->udp_stream_bps() == doctest::Approx(4'000'000.0 * 0.45));

    // 第 2 条流也有积压后, 两条活跃流平分总窗口.
    const std::vector<std::uint8_t> more(100, 0x55);
    REQUIRE(::send(peers[0], more.data(), more.size(), 0) ==
            static_cast<ssize_t>(more.size()));
    mgr.poll(300 * kMs);
    CHECK(mgr.current_window_bytes() == 256 * 1024);
  }
  for (int fd : peers) {
    if (fd >= 0) {
      ::close(fd);
    }
  }
}

TEST_CASE("TcpStreamManager: static forward does not write SOCKS replies") {
  int sv[2] = {-1, -1};
  REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

  TcpStreamManager::Config cfg;
  cfg.server = false;
  std::vector<std::vector<std::uint8_t>> sent;
  auto sender = [&](std::span<const std::uint8_t> frame) {
    sent.emplace_back(frame.begin(), frame.end());
    return true;
  };
  TcpStreamManager mgr(cfg, sender);
  mgr.link_up(0);
  mgr.on_local_forward(sv[0], socks_target(), 0);
  CHECK(mgr.stats().accepted_connects == 1);

  ga::proxy::tcp::Frame open;
  REQUIRE_FALSE(sent.empty());
  REQUIRE(ga::proxy::tcp::decode_frame(sent.back(), &open));
  CHECK(open.type == ga::proxy::tcp::kFrameOpen);
  CHECK(open.stream_id == 1);
  CHECK(open.target == socks_target());

  ga::proxy::tcp::Frame ok;
  ok.type = ga::proxy::tcp::kFrameOpenOk;
  ok.stream_id = 1;
  std::vector<std::uint8_t> wire;
  REQUIRE(ga::proxy::tcp::encode_frame(ok, &wire));
  mgr.on_frame(wire, 0);

  // 成功打开也不能往应用连接塞 10 字节 SOCKS 应答.
  std::uint8_t probe = 0;
  CHECK(::recv(sv[1], &probe, 1, MSG_DONTWAIT) < 0);
  const int rerr = errno;
  const bool again = rerr == EAGAIN || rerr == EWOULDBLOCK;
  CHECK(again);

  // 正常数据往返仍走同一条流帧路径.
  const std::vector<std::uint8_t> payload = {'h', 'e', 'l', 'l', 'o'};
  REQUIRE(::send(sv[1], payload.data(), payload.size(), 0) ==
          static_cast<ssize_t>(payload.size()));
  mgr.poll(1 * kMs);
  bool saw_data = false;
  for (const auto& raw : sent) {
    ga::proxy::tcp::Frame f;
    if (ga::proxy::tcp::decode_frame(raw, &f) &&
        f.type == ga::proxy::tcp::kFrameData) {
      CHECK(f.stream_id == 1);
      CHECK(std::vector<std::uint8_t>(f.payload.begin(), f.payload.end()) ==
            payload);
      saw_data = true;
    }
  }
  CHECK(saw_data);

  // 服务端拒绝目标: 关闭本地 fd 即可, 同样不能写 SOCKS 失败应答.
  int bad[2] = {-1, -1};
  REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, bad) == 0);
  mgr.on_local_forward(bad[0], socks_target(), 2 * kMs);
  REQUIRE(sent.size() >= 2);
  ga::proxy::tcp::Frame open2;
  REQUIRE(ga::proxy::tcp::decode_frame(sent.back(), &open2));
  CHECK(open2.type == ga::proxy::tcp::kFrameOpen);
  ga::proxy::tcp::Frame err;
  err.type = ga::proxy::tcp::kFrameOpenErr;
  err.stream_id = open2.stream_id;
  err.rep = ga::proxy::kRepConnectionRefused;
  REQUIRE(ga::proxy::tcp::encode_frame(err, &wire));
  mgr.on_frame(wire, 3 * kMs);
  std::uint8_t buf[16] = {};
  CHECK(::recv(bad[1], buf, sizeof(buf), 0) == 0);

  ::close(sv[1]);
  ::close(bad[1]);
}

TEST_CASE("TcpStreamManager: 畸形帧、未知流与本地拒绝路径计数") {
  TcpStreamManager::Config cfg;
  cfg.max_streams = 1;
  std::vector<std::vector<std::uint8_t>> sent;
  auto sender = [&](std::span<const std::uint8_t> frame) {
    sent.emplace_back(frame.begin(), frame.end());
    return true;
  };
  TcpStreamManager mgr(cfg, sender);
  mgr.link_up(0);

  const std::uint8_t junk[] = {0x00, 0x01, 0x02, 0x03};
  mgr.on_frame(junk, 0);
  CHECK(mgr.stats().bad_frames == 1);

  auto push = [&](const ga::proxy::tcp::Frame& f, std::int64_t t) {
    mgr.on_frame(encode_or_fail(f), t);
  };

  // 未知流的 DATA / FIN 要回 RST, ACK / RST 只计数.
  ga::proxy::tcp::Frame f;
  f.type = ga::proxy::tcp::kFrameData;
  f.stream_id = 77;
  f.seq = 5;
  f.payload = {1, 2, 3};
  push(f, 1 * kMs);
  CHECK(mgr.stats().unknown_stream == 1);
  CHECK(mgr.stats().reset_sent == 1);
  ga::proxy::tcp::Frame last;
  REQUIRE(ga::proxy::tcp::decode_frame(sent.back(), &last));
  CHECK(last.type == ga::proxy::tcp::kFrameRst);
  CHECK(last.stream_id == 77);

  const std::size_t sent_before_ack = sent.size();
  f = {};
  f.type = ga::proxy::tcp::kFrameAck;
  f.stream_id = 78;
  push(f, 1 * kMs);
  CHECK(mgr.stats().unknown_stream == 2);
  CHECK(sent.size() == sent_before_ack);

  f = {};
  f.type = ga::proxy::tcp::kFrameFin;
  f.stream_id = 79;
  push(f, 1 * kMs);
  CHECK(mgr.stats().unknown_stream == 3);
  CHECK(mgr.stats().reset_sent == 2);

  f = {};
  f.type = ga::proxy::tcp::kFrameRst;
  f.stream_id = 80;
  push(f, 1 * kMs);
  CHECK(mgr.stats().unknown_stream == 4);
  CHECK(mgr.stats().reset_sent == 2);

  // 客户端收到 OPEN / 未知 OPEN_OK / 未知 OPEN_ERR.
  f = {};
  f.type = ga::proxy::tcp::kFrameOpen;
  f.stream_id = 81;
  f.target = socks_target();
  push(f, 2 * kMs);
  CHECK(mgr.stats().bad_frames == 2);
  f = {};
  f.type = ga::proxy::tcp::kFrameOpenOk;
  f.stream_id = 82;
  push(f, 2 * kMs);
  CHECK(mgr.stats().unknown_stream == 5);
  f = {};
  f.type = ga::proxy::tcp::kFrameOpenErr;
  f.stream_id = 83;
  f.rep = ga::proxy::kRepGeneralFailure;
  push(f, 2 * kMs);
  CHECK(mgr.stats().unknown_stream == 6);

  // 非法本地接入: 空目标 / 超长目标 / 表满 / 服务端模式都回失败并关闭.
  int bad[2] = {-1, -1};
  REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, bad) == 0);
  mgr.on_local_connect(bad[0], {}, 3 * kMs);
  std::uint8_t rep[10] = {};
  REQUIRE(::recv(bad[1], rep, sizeof(rep), 0) ==
          static_cast<ssize_t>(sizeof(rep)));
  CHECK(rep[0] == 5);
  CHECK(rep[1] == ga::proxy::kRepGeneralFailure);
  CHECK(::recv(bad[1], rep, 1, 0) == 0);
  ::close(bad[1]);

  int big[2] = {-1, -1};
  REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, big) == 0);
  const std::vector<std::uint8_t> huge(600, 0x41);
  mgr.on_local_connect(big[0], huge, 3 * kMs);
  REQUIRE(::recv(big[1], rep, sizeof(rep), 0) ==
          static_cast<ssize_t>(sizeof(rep)));
  CHECK(rep[1] == ga::proxy::kRepGeneralFailure);
  CHECK(::recv(big[1], rep, 1, 0) == 0);
  ::close(big[1]);
  mgr.on_local_connect(-1, socks_target(), 3 * kMs);

  int first[2] = {-1, -1};
  REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, first) == 0);
  mgr.on_local_connect(first[0], socks_target(), 4 * kMs);
  CHECK(mgr.active_streams() == 1);
  int second[2] = {-1, -1};
  REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, second) == 0);
  mgr.on_local_connect(second[0], socks_target(), 4 * kMs);
  CHECK(mgr.stats().rejected_full == 1);
  REQUIRE(::recv(second[1], rep, sizeof(rep), 0) ==
          static_cast<ssize_t>(sizeof(rep)));
  CHECK(rep[1] == ga::proxy::kRepGeneralFailure);
  CHECK(::recv(second[1], rep, 1, 0) == 0);
  ::close(second[1]);

  TcpStreamManager::Config server_cfg;
  server_cfg.server = true;
  TcpStreamManager server(server_cfg, sender);
  server.link_up(0);
  int s3[2] = {-1, -1};
  REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, s3) == 0);
  server.on_local_connect(s3[0], socks_target(), 0);
  REQUIRE(::recv(s3[1], rep, sizeof(rep), 0) ==
          static_cast<ssize_t>(sizeof(rep)));
  CHECK(rep[1] == ga::proxy::kRepGeneralFailure);
  CHECK(::recv(s3[1], rep, 1, 0) == 0);
  ::close(s3[1]);
  ::close(first[1]);
}

TEST_CASE("TcpStreamManager: 打开超时、OPEN_ERR 与断链都通知 SOCKS 客户端") {
  TcpStreamManager::Config cfg;
  cfg.open_timeout_ns = 50 * kMs;
  std::vector<std::vector<std::uint8_t>> sent;
  auto sender = [&](std::span<const std::uint8_t> frame) {
    sent.emplace_back(frame.begin(), frame.end());
    return true;
  };
  TcpStreamManager mgr(cfg, sender);
  mgr.link_up(0);

  int sv[2] = {-1, -1};
  REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
  mgr.on_local_connect(sv[0], socks_target(), 0);
  mgr.poll(0);
  CHECK(mgr.has_pending_open());
  mgr.poll(60 * kMs);
  CHECK(mgr.stats().open_fail == 1);
  CHECK(mgr.stats().open_timeout == 1);
  CHECK(mgr.active_streams() == 0);
  CHECK_FALSE(mgr.has_pending_open());
  std::uint8_t rep[10] = {};
  REQUIRE(::recv(sv[1], rep, sizeof(rep), 0) ==
          static_cast<ssize_t>(sizeof(rep)));
  CHECK(rep[1] == ga::proxy::kRepGeneralFailure);
  CHECK(::recv(sv[1], rep, 1, 0) == 0);
  ::close(sv[1]);

  // OPEN_ERR: 合法 code 原样回给应用, 越界 code 归一成 general failure.
  int sv2[2] = {-1, -1};
  REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv2) == 0);
  mgr.on_local_connect(sv2[0], socks_target(), 100 * kMs);
  ga::proxy::tcp::Frame err;
  err.type = ga::proxy::tcp::kFrameOpenErr;
  err.stream_id = 2;
  err.rep = ga::proxy::kRepConnectionRefused;
  mgr.on_frame(encode_or_fail(err), 100 * kMs);
  CHECK(mgr.stats().open_fail == 2);
  REQUIRE(::recv(sv2[1], rep, sizeof(rep), 0) ==
          static_cast<ssize_t>(sizeof(rep)));
  CHECK(rep[1] == ga::proxy::kRepConnectionRefused);
  CHECK(::recv(sv2[1], rep, 1, 0) == 0);
  ::close(sv2[1]);

  int sv3[2] = {-1, -1};
  REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv3) == 0);
  mgr.on_local_connect(sv3[0], socks_target(), 101 * kMs);
  err.stream_id = 3;
  err.rep = 0x7f;
  mgr.on_frame(encode_or_fail(err), 101 * kMs);
  REQUIRE(::recv(sv3[1], rep, sizeof(rep), 0) ==
          static_cast<ssize_t>(sizeof(rep)));
  CHECK(rep[1] == ga::proxy::kRepGeneralFailure);
  CHECK(::recv(sv3[1], rep, 1, 0) == 0);
  ::close(sv3[1]);

  // 断链时还在 kOpening 的流也要通知应用, 重新 link_up 后可继续接入.
  int sv4[2] = {-1, -1};
  REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv4) == 0);
  mgr.on_local_connect(sv4[0], socks_target(), 102 * kMs);
  mgr.link_down(103 * kMs);
  CHECK(mgr.stats().link_down_closed == 1);
  CHECK(mgr.active_streams() == 0);
  REQUIRE(::recv(sv4[1], rep, sizeof(rep), 0) ==
          static_cast<ssize_t>(sizeof(rep)));
  CHECK(rep[1] == ga::proxy::kRepGeneralFailure);
  CHECK(::recv(sv4[1], rep, 1, 0) == 0);
  ::close(sv4[1]);

  mgr.set_sender(sender);
  mgr.link_up(200 * kMs);
  const std::size_t before = sent.size();
  int sv5[2] = {-1, -1};
  REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv5) == 0);
  mgr.on_local_connect(sv5[0], socks_target(), 200 * kMs);
  CHECK(mgr.has_pending_open());
  REQUIRE(sent.size() == before + 1);
  ga::proxy::tcp::Frame open;
  REQUIRE(ga::proxy::tcp::decode_frame(sent.back(), &open));
  CHECK(open.type == ga::proxy::tcp::kFrameOpen);
  ::close(sv5[1]);
}

TEST_CASE("TcpStreamManager: 服务端模式 OPEN 后数据双向中继与半关闭") {
  std::uint16_t port = 0;
  const int lfd = make_tcp_listener(&port);
  REQUIRE(lfd >= 0);

  TcpStreamManager::Config cfg;
  cfg.server = true;
  std::vector<std::vector<std::uint8_t>> sent;
  auto sender = [&](std::span<const std::uint8_t> frame) {
    sent.emplace_back(frame.begin(), frame.end());
    return true;
  };
  TcpStreamManager mgr(cfg, sender);
  mgr.link_up(0);

  ga::proxy::tcp::Frame open;
  open.type = ga::proxy::tcp::kFrameOpen;
  open.stream_id = 7;
  open.target = ipv4_target(port);
  const std::vector<std::uint8_t> open_wire = encode_or_fail(open);
  mgr.on_frame(open_wire, 0);

  int tfd = -1;
  for (int i = 0; i < 100 && tfd < 0; ++i) {
    mgr.poll(i * kMs);
    tfd = ::accept(lfd, nullptr, nullptr);
    if (tfd < 0) {
      ::usleep(1000);
    }
  }
  REQUIRE(tfd >= 0);
  mgr.poll(20 * kMs);
  CHECK(mgr.stats().open_ok == 1);
  CHECK(mgr.stats().keepalive_ok == 1);
  CHECK(mgr.stats().keepalive_fail == 0);
  bool saw_open_ok = false;
  for (const auto& raw : sent) {
    ga::proxy::tcp::Frame f;
    if (ga::proxy::tcp::decode_frame(raw, &f) &&
        f.type == ga::proxy::tcp::kFrameOpenOk && f.stream_id == 7) {
      saw_open_ok = true;
    }
  }
  CHECK(saw_open_ok);

  // 重复 OPEN 在已建立状态下重发 OPEN_OK.
  mgr.on_frame(open_wire, 25 * kMs);
  CHECK(mgr.stats().duplicate_open == 1);
  ga::proxy::tcp::Frame dup;
  REQUIRE(ga::proxy::tcp::decode_frame(sent.back(), &dup));
  CHECK(dup.type == ga::proxy::tcp::kFrameOpenOk);
  CHECK(dup.stream_id == 7);

  // 客户端 ACK 确认打开, 服务端才开始读目标.
  ga::proxy::tcp::Frame ack;
  ack.type = ga::proxy::tcp::kFrameAck;
  ack.stream_id = 7;
  ack.seq = 0;
  mgr.on_frame(encode_or_fail(ack), 26 * kMs);

  const std::vector<std::uint8_t> hello = {'h', 'e', 'l', 'l', 'o'};
  sent.clear();
  REQUIRE(::send(tfd, hello.data(), hello.size(), 0) ==
          static_cast<ssize_t>(hello.size()));
  mgr.poll(30 * kMs);
  bool saw_hello = false;
  for (const auto& raw : sent) {
    ga::proxy::tcp::Frame f;
    if (ga::proxy::tcp::decode_frame(raw, &f) &&
        f.type == ga::proxy::tcp::kFrameData && f.stream_id == 7) {
      CHECK(f.seq == 0);
      CHECK(std::vector<std::uint8_t>(f.payload.begin(), f.payload.end()) ==
            hello);
      saw_hello = true;
    }
  }
  CHECK(saw_hello);

  ga::proxy::tcp::Frame up;
  up.type = ga::proxy::tcp::kFrameData;
  up.stream_id = 7;
  up.seq = 0;
  up.payload = {'w', 'o', 'r', 'l', 'd'};
  mgr.on_frame(encode_or_fail(up), 40 * kMs);
  mgr.poll(41 * kMs);
  std::uint8_t got[16] = {};
  REQUIRE(::recv(tfd, got, sizeof(got), 0) == static_cast<ssize_t>(5));
  CHECK(std::vector<std::uint8_t>(got, got + 5) == up.payload);

  // 客户端 FIN: 半关闭写到目标侧.
  ga::proxy::tcp::Frame fin;
  fin.type = ga::proxy::tcp::kFrameFin;
  fin.stream_id = 7;
  fin.seq = 5;
  mgr.on_frame(encode_or_fail(fin), 50 * kMs);
  mgr.poll(51 * kMs);
  CHECK(::recv(tfd, got, sizeof(got), 0) == 0);

  // 目标侧关闭写端: 服务端发 FIN, 客户端 ACK 后流结束.
  sent.clear();
  REQUIRE(::shutdown(tfd, SHUT_WR) == 0);
  mgr.poll(60 * kMs);
  bool saw_fin = false;
  for (const auto& raw : sent) {
    ga::proxy::tcp::Frame f;
    if (ga::proxy::tcp::decode_frame(raw, &f) &&
        f.type == ga::proxy::tcp::kFrameFin && f.stream_id == 7) {
      CHECK(f.seq == 5);
      saw_fin = true;
    }
  }
  CHECK(saw_fin);
  ack.seq = 6;
  mgr.on_frame(encode_or_fail(ack), 61 * kMs);
  CHECK(mgr.active_streams() == 0);

  ::close(tfd);
  ::close(lfd);
}

TEST_CASE("TcpStreamManager: 服务端 OPEN 拒绝、未知目标、表满与确认超时") {
  TcpStreamManager::Config cfg;
  cfg.server = true;
  cfg.max_streams = 1;
  cfg.open_timeout_ns = 50 * kMs;
  std::vector<std::vector<std::uint8_t>> sent;
  auto sender = [&](std::span<const std::uint8_t> frame) {
    sent.emplace_back(frame.begin(), frame.end());
    return true;
  };
  TcpStreamManager mgr(cfg, sender);
  mgr.link_up(0);

  const std::uint16_t dead_port = free_loopback_port();
  REQUIRE(dead_port != 0);
  ga::proxy::tcp::Frame open;
  open.type = ga::proxy::tcp::kFrameOpen;
  open.stream_id = 11;
  open.target = ipv4_target(dead_port);
  const std::vector<std::uint8_t> dead_wire = encode_or_fail(open);
  mgr.on_frame(dead_wire, 0);
  mgr.poll(5 * kMs);
  CHECK(mgr.stats().open_fail == 1);
  CHECK(mgr.stats().connect_fail == 1);
  ga::proxy::tcp::Frame err;
  REQUIRE(ga::proxy::tcp::decode_frame(sent.back(), &err));
  CHECK(err.type == ga::proxy::tcp::kFrameOpenErr);
  CHECK(err.stream_id == 11);
  CHECK(err.rep == ga::proxy::kRepConnectionRefused);

  mgr.on_frame(dead_wire, 6 * kMs);
  CHECK(mgr.stats().duplicate_open == 1);
  REQUIRE(ga::proxy::tcp::decode_frame(sent.back(), &err));
  CHECK(err.type == ga::proxy::tcp::kFrameOpenErr);
  CHECK(err.stream_id == 11);
  CHECK(err.rep == ga::proxy::kRepConnectionRefused);

  ga::proxy::tcp::Frame bad_target;
  bad_target.type = ga::proxy::tcp::kFrameOpen;
  bad_target.stream_id = 12;
  bad_target.target = {9, 1, 2, 3, 4, 5, 6};
  mgr.on_frame(encode_or_fail(bad_target), 7 * kMs);
  REQUIRE(ga::proxy::tcp::decode_frame(sent.back(), &err));
  CHECK(err.type == ga::proxy::tcp::kFrameOpenErr);
  CHECK(err.stream_id == 12);
  CHECK(err.rep == ga::proxy::kRepHostUnreachable);
  CHECK(mgr.stats().open_fail == 2);
  CHECK(mgr.stats().connect_fail == 2);

  // 合法目标占满 1 条后, 第 2 条 OPEN 被表满拒绝.
  std::uint16_t port = 0;
  const int lfd = make_tcp_listener(&port);
  REQUIRE(lfd >= 0);
  open.stream_id = 21;
  open.target = ipv4_target(port);
  mgr.on_frame(encode_or_fail(open), 10 * kMs);
  int tfd = -1;
  for (int i = 0; i < 100 && tfd < 0; ++i) {
    mgr.poll((10 + i) * kMs);
    tfd = ::accept(lfd, nullptr, nullptr);
    if (tfd < 0) {
      ::usleep(1000);
    }
  }
  REQUIRE(tfd >= 0);
  mgr.poll(20 * kMs);
  CHECK(mgr.stats().open_ok == 1);

  ga::proxy::tcp::Frame second;
  second.type = ga::proxy::tcp::kFrameOpen;
  second.stream_id = 22;
  second.target = ipv4_target(port);
  mgr.on_frame(encode_or_fail(second), 25 * kMs);
  CHECK(mgr.stats().rejected_full == 1);
  REQUIRE(ga::proxy::tcp::decode_frame(sent.back(), &err));
  CHECK(err.type == ga::proxy::tcp::kFrameOpenErr);
  CHECK(err.stream_id == 22);
  CHECK(err.rep == ga::proxy::kRepGeneralFailure);

  // 未收到客户端确认: open_timeout 到点发 RST 并回收.
  sent.clear();
  mgr.poll(100 * kMs);
  CHECK(mgr.stats().open_timeout == 1);
  CHECK(mgr.active_streams() == 0);
  bool saw_rst = false;
  for (const auto& raw : sent) {
    ga::proxy::tcp::Frame f;
    if (ga::proxy::tcp::decode_frame(raw, &f) &&
        f.type == ga::proxy::tcp::kFrameRst && f.stream_id == 21) {
      saw_rst = true;
    }
  }
  CHECK(saw_rst);
  ::close(tfd);
  ::close(lfd);
}

TEST_CASE("TcpStreamManager: RTO 重传 DATA/FIN 与快速重传只补缺口") {
  {
    std::vector<std::vector<std::uint8_t>> sent;
    auto sender = [&](std::span<const std::uint8_t> frame) {
      sent.emplace_back(frame.begin(), frame.end());
      return true;
    };
    TcpStreamManager::Config cfg;
    TcpStreamManager mgr(cfg, sender);
    mgr.link_up(0);

    int sv[2] = {-1, -1};
    REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    open_stream_ok(&mgr, sv, 1, 0);

    sent.clear();
    const std::vector<std::uint8_t> data = {'h', 'e', 'l', 'l', 'o'};
    REQUIRE(::send(sv[1], data.data(), data.size(), 0) ==
            static_cast<ssize_t>(data.size()));
    mgr.poll(1 * kMs);
    REQUIRE(sent.size() == 1);
    ga::proxy::tcp::Frame first;
    REQUIRE(ga::proxy::tcp::decode_frame(sent[0], &first));
    CHECK(first.type == ga::proxy::tcp::kFrameData);
    CHECK(first.seq == 0);

    // 不 ACK: RTO 到点重传同一段.
    sent.clear();
    mgr.poll(1 * kMs + ga::proxy::tcp::kDefaultRtoNs + 1 * kMs);
    REQUIRE(sent.size() == 1);
    ga::proxy::tcp::Frame retx;
    REQUIRE(ga::proxy::tcp::decode_frame(sent.back(), &retx));
    CHECK(retx.type == ga::proxy::tcp::kFrameData);
    CHECK(retx.stream_id == 1);
    CHECK(retx.seq == 0);
    CHECK(std::vector<std::uint8_t>(retx.payload.begin(), retx.payload.end()) ==
          data);
    CHECK(mgr.stats().retx_frames == 1);
    CHECK(mgr.stats().retx_bytes == data.size());

    ga::proxy::tcp::Frame ack;
    ack.type = ga::proxy::tcp::kFrameAck;
    ack.stream_id = 1;
    ack.seq = 5;
    mgr.on_frame(encode_or_fail(ack), 210 * kMs);

    // 本地 EOF 产生 FIN; 不 ACK 也走 RTO 重传.
    REQUIRE(::shutdown(sv[1], SHUT_WR) == 0);
    sent.clear();
    mgr.poll(300 * kMs);
    bool saw_fin = false;
    for (const auto& raw : sent) {
      ga::proxy::tcp::Frame f;
      if (ga::proxy::tcp::decode_frame(raw, &f) &&
          f.type == ga::proxy::tcp::kFrameFin && f.stream_id == 1) {
        CHECK(f.seq == 5);
        saw_fin = true;
      }
    }
    CHECK(saw_fin);

    sent.clear();
    mgr.poll(600 * kMs);
    REQUIRE(sent.size() == 1);
    ga::proxy::tcp::Frame fin_retx;
    REQUIRE(ga::proxy::tcp::decode_frame(sent.back(), &fin_retx));
    CHECK(fin_retx.type == ga::proxy::tcp::kFrameFin);
    CHECK(fin_retx.stream_id == 1);
    CHECK(fin_retx.seq == 5);
    CHECK(mgr.stats().retx_frames == 2);
    ::close(sv[1]);
  }

  {
    std::vector<std::vector<std::uint8_t>> sent;
    auto sender = [&](std::span<const std::uint8_t> frame) {
      sent.emplace_back(frame.begin(), frame.end());
      return true;
    };
    TcpStreamManager::Config cfg;
    TcpStreamManager mgr(cfg, sender);
    mgr.link_up(0);

    int sv[2] = {-1, -1};
    REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    open_stream_ok(&mgr, sv, 1, 0);
    sent.clear();

    // 三段满载帧: 首段累计 ACK, 第三段 SACK, 中间缺口由第 3 个重复 ACK 触发快重传.
    const std::size_t chunk = ga::proxy::tcp::kMaxChunk;
    std::vector<std::uint8_t> data;
    data.insert(data.end(), chunk, 0x11);
    data.insert(data.end(), chunk, 0x22);
    data.insert(data.end(), chunk, 0x33);
    REQUIRE(::send(sv[1], data.data(), data.size(), 0) ==
            static_cast<ssize_t>(data.size()));
    mgr.poll(1 * kMs);
    REQUIRE(sent.size() == 3);
    for (std::size_t i = 0; i < 3; ++i) {
      ga::proxy::tcp::Frame f;
      REQUIRE(ga::proxy::tcp::decode_frame(sent[i], &f));
      CHECK(f.type == ga::proxy::tcp::kFrameData);
      CHECK(f.seq == static_cast<std::uint64_t>(i * chunk));
    }
    sent.clear();

    ga::proxy::tcp::Frame ack;
    ack.type = ga::proxy::tcp::kFrameAck;
    ack.stream_id = 1;
    ack.seq = chunk;
    mgr.on_frame(encode_or_fail(ack), 2 * kMs);
    mgr.on_frame(encode_or_fail(ack), 2 * kMs);
    mgr.on_frame(encode_or_fail(ack), 2 * kMs);
    ack.sacks.push_back(ga::proxy::tcp::SackRange{chunk * 2, chunk * 3});
    mgr.on_frame(encode_or_fail(ack), 2 * kMs);
    CHECK(mgr.stats().fast_retx == 1);

    mgr.poll(3 * kMs);
    CHECK(mgr.stats().retx_frames == 1);
    CHECK(mgr.stats().retx_bytes == chunk);
    REQUIRE(sent.size() == 1);
    ga::proxy::tcp::Frame retx;
    REQUIRE(ga::proxy::tcp::decode_frame(sent.back(), &retx));
    CHECK(retx.type == ga::proxy::tcp::kFrameData);
    CHECK(retx.stream_id == 1);
    CHECK(retx.seq == chunk);
    REQUIRE(retx.payload.size() == chunk);
    CHECK(retx.payload[0] == 0x22);
    ::close(sv[1]);
  }
}

TEST_CASE("TcpStreamManager: 发送回调失败计入 send_fail, 空 sender 不误计") {
  int sv[2] = {-1, -1};
  REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
  int calls = 0;
  auto sender = [&](std::span<const std::uint8_t>) {
    ++calls;
    return false;
  };
  TcpStreamManager::Config cfg;
  TcpStreamManager mgr(cfg, sender);
  mgr.link_up(0);
  mgr.on_local_connect(sv[0], socks_target(), 0);
  CHECK(calls == 1);
  CHECK(mgr.stats().send_fail == 1);
  CHECK(mgr.active_streams() == 1);
  CHECK(mgr.has_pending_open());

  ga::proxy::tcp::Frame ok;
  ok.type = ga::proxy::tcp::kFrameOpenOk;
  ok.stream_id = 1;
  mgr.on_frame(encode_or_fail(ok), 1 * kMs);
  std::uint8_t rep[10] = {};
  REQUIRE(::recv(sv[1], rep, sizeof(rep), 0) ==
          static_cast<ssize_t>(sizeof(rep)));
  CHECK(rep[1] == ga::proxy::kRepSuccess);
  CHECK(mgr.stats().open_ok == 1);
  CHECK(mgr.stats().send_fail == 2);

  const std::vector<std::uint8_t> data = {'a', 'b', 'c', 'd'};
  REQUIRE(::send(sv[1], data.data(), data.size(), 0) ==
          static_cast<ssize_t>(data.size()));
  mgr.poll(2 * kMs);
  CHECK(mgr.stats().tx_data_bytes == data.size());
  CHECK(mgr.stats().send_fail == 3);

  const int calls_before = calls;
  const std::uint8_t one = 'e';
  mgr.set_sender({});
  REQUIRE(::send(sv[1], &one, 1, 0) == 1);
  mgr.poll(3 * kMs);
  CHECK(calls == calls_before);
  CHECK(mgr.stats().send_fail == 3);
  CHECK(mgr.stats().tx_data_bytes == data.size() + 1);
  ::close(sv[1]);
}

TEST_CASE("TcpStreamManager: 窗口满与令牌不足都限流并给出下一死线") {
  {
    TcpStreamManager::Config cfg;
    cfg.min_window_bytes = 1024;
    cfg.max_window_bytes = 1024;
    cfg.max_total_window_bytes = 1024;
    std::vector<std::vector<std::uint8_t>> sent;
    auto sender = [&](std::span<const std::uint8_t> frame) {
      sent.emplace_back(frame.begin(), frame.end());
      return true;
    };
    TcpStreamManager mgr(cfg, sender);
    mgr.link_up(0);
    int sv[2] = {-1, -1};
    REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    open_stream_ok(&mgr, sv, 1, 0);
    sent.clear();

    const std::vector<std::uint8_t> data(4096, 0x11);
    REQUIRE(::send(sv[1], data.data(), data.size(), 0) ==
            static_cast<ssize_t>(data.size()));
    mgr.poll(1 * kMs);
    CHECK(mgr.stats().tx_data_bytes == 1024);
    CHECK(mgr.stats().window_limited >= 1);

    std::vector<pollfd> pfds;
    mgr.append_pollfds(&pfds, 2 * kMs);
    bool saw_local_pollin = false;
    for (const pollfd& p : pfds) {
      if (p.fd == sv[0] && (p.events & POLLIN) != 0) {
        saw_local_pollin = true;
      }
    }
    CHECK_FALSE(saw_local_pollin);
    ::close(sv[1]);
  }

  {
    auto budget = std::make_shared<LinkBudget>();
    LinkBudgetConfig bc = LinkBudget::default_config();
    bc.tcp_rate_cap_bps = 1500.0 * 8.0;
    budget->configure(bc, 0);
    TcpStreamManager::Config cfg;
    cfg.link_budget = budget;
    cfg.min_token_burst_bytes = 1500;
    cfg.max_token_burst_bytes = 1500;
    cfg.min_window_bytes = 64 * 1024;
    cfg.max_window_bytes = 64 * 1024;
    cfg.max_total_window_bytes = 64 * 1024;
    std::vector<std::vector<std::uint8_t>> sent;
    auto sender = [&](std::span<const std::uint8_t> frame) {
      sent.emplace_back(frame.begin(), frame.end());
      return true;
    };
    TcpStreamManager mgr(cfg, sender);
    mgr.link_up(0);
    int sv[2] = {-1, -1};
    REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    open_stream_ok(&mgr, sv, 1, 0);
    sent.clear();

    const std::vector<std::uint8_t> data(2000, 0x22);
    REQUIRE(::send(sv[1], data.data(), data.size(), 0) ==
            static_cast<ssize_t>(data.size()));
    mgr.poll(1 * kMs);
    CHECK(mgr.stats().tx_data_bytes == ga::proxy::tcp::kMaxChunk);
    CHECK(mgr.stats().throttle_waits >= 1);
    const std::int64_t first_deadline = mgr.next_deadline_ns(1 * kMs);
    CHECK(first_deadline > 1 * kMs);
    CHECK(first_deadline <= 401 * kMs);

    // 推进到 RTO 之后但令牌仍不够: 重传留在队列里, 死线也要给出.
    const std::int64_t rto_now =
        1 * kMs + ga::proxy::tcp::kDefaultRtoNs + 1 * kMs;
    mgr.poll(rto_now);
    CHECK(mgr.stats().retx_frames == 0);
    const std::int64_t retx_deadline = mgr.next_deadline_ns(rto_now);
    CHECK(retx_deadline > rto_now);
    CHECK(retx_deadline <= rto_now + 800 * kMs);
    ::close(sv[1]);
  }
}

TEST_CASE("TcpStreamManager: 预算暂停时停发并让死线指向解除时刻") {
  auto budget = std::make_shared<LinkBudget>();
  ga::wire::LinkBudgetConfig c = LinkBudget::default_config();
  c.probe.initial_bps = 20'000'000.0;
  c.probe.min_bps = 1'000'000.0;
  budget->configure(c, 0);
  budget->note_backlog(1 * kMs);
  budget->on_rtt_sample(3 * kMs, 1 * kMs);
  budget->tick(100 * kMs);
  budget->note_backlog(200 * kMs);
  budget->on_rtt_sample(60 * kMs, 200 * kMs);
  budget->note_backlog(300 * kMs);
  budget->on_rtt_sample(3 * kMs, 300 * kMs);
  budget->note_backlog(400 * kMs);
  budget->on_rtt_sample(60 * kMs, 400 * kMs);
  budget->note_backlog(500 * kMs);
  budget->on_rtt_sample(60 * kMs, 500 * kMs);
  const std::int64_t paused_at = 500 * kMs;
  REQUIRE(budget->paused(paused_at));
  REQUIRE(budget->paused_until_ns() > paused_at);

  std::vector<std::vector<std::uint8_t>> sent;
  auto sender = [&](std::span<const std::uint8_t> frame) {
    sent.emplace_back(frame.begin(), frame.end());
    return true;
  };
  TcpStreamManager::Config cfg;
  cfg.link_budget = budget;
  TcpStreamManager mgr(cfg, sender);
  mgr.link_up(paused_at);
  int sv[2] = {-1, -1};
  REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
  open_stream_ok(&mgr, sv, 1, paused_at);
  sent.clear();

  const std::vector<std::uint8_t> data(100, 0x33);
  REQUIRE(::send(sv[1], data.data(), data.size(), 0) ==
          static_cast<ssize_t>(data.size()));
  mgr.poll(paused_at);
  CHECK(mgr.stats().tx_data_bytes == 0);
  CHECK(mgr.stats().throttle_waits == 0);

  std::vector<pollfd> pfds;
  mgr.append_pollfds(&pfds, paused_at);
  bool saw_local_pollin = false;
  for (const pollfd& p : pfds) {
    if (p.fd == sv[0] && (p.events & POLLIN) != 0) {
      saw_local_pollin = true;
    }
  }
  CHECK_FALSE(saw_local_pollin);
  const std::int64_t deadline = mgr.next_deadline_ns(paused_at);
  CHECK(deadline > paused_at);
  CHECK(deadline <= budget->paused_until_ns());

  const std::int64_t resumed = budget->paused_until_ns() + 1 * kMs;
  mgr.poll(resumed);
  CHECK(mgr.stats().tx_data_bytes == data.size());
  ::close(sv[1]);
}

TEST_CASE("TcpStreamManager: OPEN 失败墓碑过旧时先淘汰最老一条") {
  TcpStreamManager::Config cfg;
  cfg.server = true;
  cfg.max_streams = 1;
  std::vector<std::vector<std::uint8_t>> sent;
  auto sender = [&](std::span<const std::uint8_t> frame) {
    sent.emplace_back(frame.begin(), frame.end());
    return true;
  };
  TcpStreamManager mgr(cfg, sender);
  mgr.link_up(0);

  const std::uint16_t dead_port = free_loopback_port();
  REQUIRE(dead_port != 0);
  auto open_for = [&](std::uint32_t id, std::int64_t t) {
    ga::proxy::tcp::Frame open;
    open.type = ga::proxy::tcp::kFrameOpen;
    open.stream_id = id;
    open.target = ipv4_target(dead_port);
    mgr.on_frame(encode_or_fail(open), t);
    mgr.poll(t + 5 * kMs);
  };

  const int tombstones = 18;  // max_streams * 2 + 16
  for (int i = 1; i <= tombstones; ++i) {
    open_for(static_cast<std::uint32_t>(i), static_cast<std::int64_t>(i) * 10 * kMs);
  }
  CHECK(mgr.stats().open_fail == tombstones);
  CHECK(mgr.stats().duplicate_open == 0);

  // 第 19 条墓碑插入前先淘汰最老的 id=1; 再发 id=1 必须重连, 而不是命中旧墓碑.
  open_for(19, 200 * kMs);
  CHECK(mgr.stats().open_fail == tombstones + 1);
  open_for(1, 210 * kMs);
  CHECK(mgr.stats().duplicate_open == 0);
  CHECK(mgr.stats().open_fail == tombstones + 2);

  // 最近插入的墓碑仍在, 重复 OPEN 复用缓存的 OPEN_ERR.
  ga::proxy::tcp::Frame again;
  again.type = ga::proxy::tcp::kFrameOpen;
  again.stream_id = 19;
  again.target = ipv4_target(dead_port);
  mgr.on_frame(encode_or_fail(again), 220 * kMs);
  CHECK(mgr.stats().duplicate_open == 1);
  ga::proxy::tcp::Frame err;
  REQUIRE(ga::proxy::tcp::decode_frame(sent.back(), &err));
  CHECK(err.type == ga::proxy::tcp::kFrameOpenErr);
  CHECK(err.stream_id == 19);
}

TEST_CASE("TcpStreamManager: 未打开流上的 DATA/ACK/FIN 计 bad_frames, RST 通知应用") {
  TcpStreamManager::Config cfg;
  std::vector<std::vector<std::uint8_t>> sent;
  auto sender = [&](std::span<const std::uint8_t> frame) {
    sent.emplace_back(frame.begin(), frame.end());
    return true;
  };
  TcpStreamManager mgr(cfg, sender);
  mgr.link_up(0);
  int sv[2] = {-1, -1};
  REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
  mgr.on_local_connect(sv[0], socks_target(), 0);

  auto push = [&](const ga::proxy::tcp::Frame& f, std::int64_t t) {
    mgr.on_frame(encode_or_fail(f), t);
  };
  ga::proxy::tcp::Frame f;
  f.type = ga::proxy::tcp::kFrameData;
  f.stream_id = 1;
  f.payload = {1, 2};
  push(f, 1 * kMs);
  f = {};
  f.type = ga::proxy::tcp::kFrameAck;
  f.stream_id = 1;
  push(f, 1 * kMs);
  f = {};
  f.type = ga::proxy::tcp::kFrameFin;
  f.stream_id = 1;
  push(f, 1 * kMs);
  CHECK(mgr.stats().bad_frames == 3);
  CHECK(mgr.active_streams() == 1);

  f = {};
  f.type = ga::proxy::tcp::kFrameRst;
  f.stream_id = 1;
  push(f, 2 * kMs);
  CHECK(mgr.stats().open_fail == 1);
  CHECK(mgr.stats().reset_recv == 1);
  CHECK(mgr.active_streams() == 0);
  std::uint8_t rep[10] = {};
  REQUIRE(::recv(sv[1], rep, sizeof(rep), 0) ==
          static_cast<ssize_t>(sizeof(rep)));
  CHECK(rep[1] == ga::proxy::kRepGeneralFailure);
  CHECK(::recv(sv[1], rep, 1, 0) == 0);
  ::close(sv[1]);
}

TEST_CASE("TcpStreamManager: 服务端目标解析回调成功与失败") {
  std::uint16_t port = 0;
  const int lfd = make_tcp_listener(&port);
  REQUIRE(lfd >= 0);
  TcpStreamManager::Config cfg;
  cfg.server = true;
  std::vector<std::vector<std::uint8_t>> sent;
  auto sender = [&](std::span<const std::uint8_t> frame) {
    sent.emplace_back(frame.begin(), frame.end());
    return true;
  };

  int calls = 0;
  TcpStreamManager mgr(
      cfg, sender,
      [&](std::span<const std::uint8_t>, std::int64_t, sockaddr_storage* out) {
        ++calls;
        *out = ga::test::loopback_addr(port);
        return true;
      });
  mgr.link_up(0);
  ga::proxy::tcp::Frame open;
  open.type = ga::proxy::tcp::kFrameOpen;
  open.stream_id = 3;
  open.target = ipv4_target(port);
  mgr.on_frame(encode_or_fail(open), 0);
  int tfd = -1;
  for (int i = 0; i < 100 && tfd < 0; ++i) {
    mgr.poll(i * kMs);
    tfd = ::accept(lfd, nullptr, nullptr);
    if (tfd < 0) {
      ::usleep(1000);
    }
  }
  REQUIRE(tfd >= 0);
  mgr.poll(20 * kMs);
  CHECK(calls == 1);
  CHECK(mgr.stats().open_ok == 1);

  int calls2 = 0;
  std::vector<std::vector<std::uint8_t>> sent2;
  auto sender2 = [&](std::span<const std::uint8_t> frame) {
    sent2.emplace_back(frame.begin(), frame.end());
    return true;
  };
  TcpStreamManager m2(
      cfg, sender2,
      [&](std::span<const std::uint8_t>, std::int64_t, sockaddr_storage*) {
        ++calls2;
        return false;
      });
  m2.link_up(0);
  open.stream_id = 4;
  m2.on_frame(encode_or_fail(open), 0);
  CHECK(calls2 == 1);
  CHECK(m2.stats().open_fail == 1);
  CHECK(m2.stats().connect_fail == 1);
  CHECK(m2.stats().resolve_fail == 1);
  ga::proxy::tcp::Frame err;
  REQUIRE(ga::proxy::tcp::decode_frame(sent2.back(), &err));
  CHECK(err.type == ga::proxy::tcp::kFrameOpenErr);
  CHECK(err.stream_id == 4);
  CHECK(err.rep == ga::proxy::kRepHostUnreachable);
  ::close(tfd);
  ::close(lfd);
}

TEST_CASE("TcpStreamManager: 服务端异步解析 pending, 成功/失败/超时") {
  std::uint16_t port = 0;
  const int lfd = make_tcp_listener(&port);
  REQUIRE(lfd >= 0);
  TcpStreamManager::Config cfg;
  cfg.server = true;
  cfg.connect_timeout_ns = 100 * kMs;
  std::vector<std::vector<std::uint8_t>> sent;
  auto sender = [&](std::span<const std::uint8_t> frame) {
    sent.emplace_back(frame.begin(), frame.end());
    return true;
  };
  TcpStreamManager mgr(cfg, sender);
  int calls = 0;
  TcpStreamManager::ResolveStatus mode =
      TcpStreamManager::ResolveStatus::kPending;
  mgr.set_async_resolver([&](std::span<const std::uint8_t>, std::int64_t,
                             sockaddr_storage* out) {
    ++calls;
    if (mode == TcpStreamManager::ResolveStatus::kResolved) {
      *out = ga::test::loopback_addr(port);
    }
    return mode;
  });
  mgr.link_up(0);
  ga::proxy::tcp::Frame open;
  open.type = ga::proxy::tcp::kFrameOpen;
  open.stream_id = 31;
  open.target = ipv4_target(port);
  const std::vector<std::uint8_t> open_wire = encode_or_fail(open);
  mgr.on_frame(open_wire, 0);
  CHECK(calls == 1);
  CHECK(mgr.active_streams() == 1);
  CHECK(mgr.stats().open_ok == 0);
  CHECK(mgr.stats().open_fail == 0);
  CHECK(sent.empty());

  // 在途重复 OPEN 只计 duplicate_open, 不提前回错误.
  mgr.on_frame(open_wire, 1 * kMs);
  CHECK(mgr.stats().duplicate_open == 1);
  CHECK(sent.empty());
  mgr.poll(2 * kMs);
  CHECK(mgr.stats().open_fail == 0);

  mode = TcpStreamManager::ResolveStatus::kResolved;
  mgr.poll(3 * kMs);
  int tfd = -1;
  for (int i = 0; i < 100 && tfd < 0; ++i) {
    mgr.poll((3 + i) * kMs);
    tfd = ::accept(lfd, nullptr, nullptr);
    if (tfd < 0) {
      ::usleep(1000);
    }
  }
  REQUIRE(tfd >= 0);
  mgr.poll(30 * kMs);
  CHECK(mgr.stats().open_ok == 1);
  bool saw_open_ok = false;
  for (const auto& raw : sent) {
    ga::proxy::tcp::Frame f;
    if (ga::proxy::tcp::decode_frame(raw, &f) &&
        f.type == ga::proxy::tcp::kFrameOpenOk && f.stream_id == 31) {
      saw_open_ok = true;
    }
  }
  CHECK(saw_open_ok);

  // 解析失败: 回 OPEN_ERR host unreachable, 记 open_fail/connect_fail.
  sent.clear();
  mode = TcpStreamManager::ResolveStatus::kPending;
  open.stream_id = 32;
  mgr.on_frame(encode_or_fail(open), 40 * kMs);
  mode = TcpStreamManager::ResolveStatus::kFailed;
  mgr.poll(41 * kMs);
  CHECK(mgr.stats().open_fail == 1);
  CHECK(mgr.stats().connect_fail == 1);
  ga::proxy::tcp::Frame err;
  REQUIRE_FALSE(sent.empty());
  REQUIRE(ga::proxy::tcp::decode_frame(sent.back(), &err));
  CHECK(err.type == ga::proxy::tcp::kFrameOpenErr);
  CHECK(err.stream_id == 32);
  CHECK(err.rep == ga::proxy::kRepHostUnreachable);

  // 解析在 OPEN 当轮立即失败: 不等 poll 就回 OPEN_ERR.
  sent.clear();
  mode = TcpStreamManager::ResolveStatus::kFailed;
  open.stream_id = 34;
  mgr.on_frame(encode_or_fail(open), 42 * kMs);
  CHECK(mgr.stats().open_fail == 2);
  CHECK(mgr.stats().connect_fail == 2);
  REQUIRE_FALSE(sent.empty());
  REQUIRE(ga::proxy::tcp::decode_frame(sent.back(), &err));
  CHECK(err.type == ga::proxy::tcp::kFrameOpenErr);
  CHECK(err.stream_id == 34);
  CHECK(err.rep == ga::proxy::kRepHostUnreachable);

  // 解析一直 pending 到连接超时: 同样按解析失败处理, 不永久占流槽.
  sent.clear();
  mode = TcpStreamManager::ResolveStatus::kPending;
  open.stream_id = 33;
  mgr.on_frame(encode_or_fail(open), 50 * kMs);
  mgr.poll(50 * kMs + cfg.connect_timeout_ns + 1);
  CHECK(mgr.stats().open_fail == 3);
  CHECK(mgr.stats().connect_fail == 3);
  REQUIRE_FALSE(sent.empty());
  REQUIRE(ga::proxy::tcp::decode_frame(sent.back(), &err));
  CHECK(err.type == ga::proxy::tcp::kFrameOpenErr);
  CHECK(err.stream_id == 33);
  CHECK(err.rep == ga::proxy::kRepHostUnreachable);
  ::close(tfd);
  ::close(lfd);
}

TEST_CASE("TcpStreamManager: 配置归一化与未 link_up 时的安全默认值") {
  auto sender = [](std::span<const std::uint8_t>) { return true; };
  TcpStreamManager::Config cfg;
  cfg.max_streams = 0;  // -> 1
  cfg.min_window_bytes = 0;  // -> 16 KiB
  cfg.max_window_bytes = 0;  // 小于下限: 抬到下限
  cfg.max_total_window_bytes = 0;
  cfg.window_rtt_factor = 0.0;  // -> 2.0
  cfg.window_update_period_ns = 0;
  cfg.token_burst_ms = 0.0;
  cfg.min_token_burst_bytes = 0;
  cfg.max_token_burst_bytes = 0;
  cfg.max_read_bytes_per_poll = 0;
  TcpStreamManager mgr(cfg, sender);

  // 尚未 link_up: 预算未配置, 速率与统计查询返回 0, 主循环接口安全.
  CHECK(mgr.effective_rate_bps() == 0.0);
  CHECK(mgr.probed_rate_bps() == 0.0);
  CHECK(mgr.rate_backoffs() == 0);
  mgr.poll(0);
  std::vector<pollfd> pfds;
  mgr.append_pollfds(&pfds, 0);
  CHECK(pfds.empty());
  mgr.append_pollfds(nullptr, 0);
  CHECK(mgr.next_deadline_ns(0) > 0);

  mgr.link_up(0);
  CHECK(mgr.effective_rate_bps() > 0.0);
  CHECK(mgr.current_window_bytes() >= 16 * 1024);
  CHECK(mgr.current_window_bytes() <= ga::proxy::tcp::kMaxWindow);

  // max_streams=0 被归一为 1: 第二条本地连接直接被表满拒绝.
  int sv[2] = {-1, -1};
  REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
  mgr.on_local_connect(sv[0], socks_target(), 0);
  CHECK(mgr.active_streams() == 1);
  int sv2[2] = {-1, -1};
  REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv2) == 0);
  mgr.on_local_connect(sv2[0], socks_target(), 0);
  CHECK(mgr.stats().rejected_full == 1);
  std::uint8_t rep[10] = {};
  REQUIRE(::recv(sv2[1], rep, sizeof(rep), 0) ==
          static_cast<ssize_t>(sizeof(rep)));
  CHECK(rep[1] == ga::proxy::kRepGeneralFailure);
  CHECK(::recv(sv2[1], rep, 1, 0) == 0);
  ::close(sv[1]);
  ::close(sv2[1]);

  // 超上限的 max_streams / max_window_bytes 也被夹住.
  TcpStreamManager::Config big;
  big.max_streams = static_cast<std::size_t>(ga::proxy::tcp::kHardMaxStreams) + 5;
  big.max_window_bytes = ga::proxy::tcp::kMaxWindow * 2;
  TcpStreamManager huge(big, sender);
  huge.link_up(0);
  CHECK(huge.current_window_bytes() <= ga::proxy::tcp::kMaxWindow);
}

TEST_CASE("TcpStreamManager: 服务端 socket/connect 失败与墓碑回收") {
  TcpStreamManager::Config cfg;
  cfg.server = true;
  cfg.max_streams = 4;
  std::vector<std::vector<std::uint8_t>> sent;
  auto sender = [&](std::span<const std::uint8_t> frame) {
    sent.emplace_back(frame.begin(), frame.end());
    return true;
  };

  // 解析回调给出不支持的地址族: socket() 直接失败, 记 OPEN_ERR 墓碑.
  TcpStreamManager bad_family(
      cfg, sender,
      [](std::span<const std::uint8_t>, std::int64_t, sockaddr_storage* out) {
        out->ss_family = 99;
        return true;
      });
  bad_family.link_up(0);
  ga::proxy::tcp::Frame open;
  open.type = ga::proxy::tcp::kFrameOpen;
  open.stream_id = 11;
  open.target = socks_target();
  bad_family.on_frame(encode_or_fail(open), 0);
  CHECK(bad_family.stats().open_fail == 1);
  CHECK(bad_family.stats().connect_fail == 1);
  CHECK(bad_family.active_streams() == 0);
  ga::proxy::tcp::Frame err;
  REQUIRE(ga::proxy::tcp::decode_frame(sent.back(), &err));
  CHECK(err.type == ga::proxy::tcp::kFrameOpenErr);
  CHECK(err.stream_id == 11);
  CHECK(err.rep == ga::proxy::kRepGeneralFailure);

  // 墓碑保留期间重复 OPEN 复用错误码; 过期后被删掉, 同 id 重新尝试.
  open.stream_id = 12;
  bad_family.on_frame(encode_or_fail(open), 1 * kMs);
  CHECK(bad_family.stats().open_fail == 2);
  CHECK(bad_family.stats().duplicate_open == 0);
  const std::uint64_t before = bad_family.stats().open_fail;
  bad_family.poll(ga::proxy::tcp::kTombstoneNs + 2 * kMs);
  bad_family.on_frame(encode_or_fail(open), ga::proxy::tcp::kTombstoneNs + 3 * kMs);
  CHECK(bad_family.stats().open_fail == before + 1);
  CHECK(bad_family.stats().duplicate_open == 0);

  // 合法 IPv4 广播地址: connect() 立即失败, 不走 EINPROGRESS.
  sockaddr_storage bcast{};
  auto* b4 = reinterpret_cast<sockaddr_in*>(&bcast);
  b4->sin_family = AF_INET;
  b4->sin_port = htons(80);
  b4->sin_addr.s_addr = htonl(INADDR_BROADCAST);
  std::vector<std::vector<std::uint8_t>> sent2;
  auto sender2 = [&](std::span<const std::uint8_t> frame) {
    sent2.emplace_back(frame.begin(), frame.end());
    return true;
  };
  TcpStreamManager bcast_mgr(
      cfg, sender2,
      [&](std::span<const std::uint8_t>, std::int64_t,
          sockaddr_storage* out) {
        *out = bcast;
        return true;
      });
  bcast_mgr.link_up(0);
  open.stream_id = 21;
  bcast_mgr.on_frame(encode_or_fail(open), 0);
  CHECK(bcast_mgr.stats().open_fail == 1);
  CHECK(bcast_mgr.stats().connect_fail == 1);
  CHECK(bcast_mgr.active_streams() == 0);
  REQUIRE(ga::proxy::tcp::decode_frame(sent2.back(), &err));
  CHECK(err.type == ga::proxy::tcp::kFrameOpenErr);
  CHECK(err.stream_id == 21);
  CHECK((err.rep == ga::proxy::kRepNetworkUnreachable ||
         err.rep == ga::proxy::kRepGeneralFailure));

  // 断链时清掉墓碑流 (close_fd 分支), 重新 link_up 后同 id 不命中旧墓碑.
  bcast_mgr.link_down(1 * kMs);
  CHECK(bcast_mgr.stats().link_down_closed == 0);
  bcast_mgr.set_sender(sender2);
  bcast_mgr.link_up(2 * kMs);
  const std::uint64_t failed_before = bcast_mgr.stats().open_fail;
  bcast_mgr.on_frame(encode_or_fail(open), 3 * kMs);
  CHECK(bcast_mgr.stats().open_fail == failed_before + 1);
  CHECK(bcast_mgr.stats().duplicate_open == 0);
}

TEST_CASE("TcpStreamManager: 服务端 kConnecting 期间的坏帧与就绪转换") {
  std::uint16_t port = 0;
  const int lfd = make_tcp_listener(&port);
  REQUIRE(lfd >= 0);
  std::vector<std::vector<std::uint8_t>> sent;
  auto sender = [&](std::span<const std::uint8_t> frame) {
    sent.emplace_back(frame.begin(), frame.end());
    return true;
  };
  TcpStreamManager::Config cfg;
  cfg.server = true;
  cfg.connect_timeout_ns = 10 * kMs;
  TcpStreamManager mgr(
      cfg, sender,
      [&](std::span<const std::uint8_t>, std::int64_t,
          sockaddr_storage* out) {
        *out = ga::test::loopback_addr(port);
        return true;
      });
  mgr.link_up(0);
  ga::proxy::tcp::Frame open;
  open.type = ga::proxy::tcp::kFrameOpen;
  open.stream_id = 5;
  open.target = ipv4_target(port);
  mgr.on_frame(encode_or_fail(open), 0);
  // 非阻塞 connect 刚发起: 仍在 kConnecting, 死线给 connect_timeout.
  REQUIRE(mgr.stats().open_ok == 0);
  CHECK(mgr.next_deadline_ns(0) == 10 * kMs);
  std::vector<pollfd> pfds;
  mgr.append_pollfds(&pfds, 0);
  REQUIRE(pfds.size() == 1);
  CHECK((pfds[0].events & POLLOUT) != 0);
  // 连接中再次 link_up 会按当前时刻刷新 connect 死线.
  mgr.link_up(1 * kMs);
  CHECK(mgr.next_deadline_ns(1 * kMs) == 11 * kMs);

  // 服务端流还没对本端确认: 收到 OPEN_OK / OPEN_ERR 都按坏帧计, 不改变状态.
  ga::proxy::tcp::Frame ok;
  ok.type = ga::proxy::tcp::kFrameOpenOk;
  ok.stream_id = 5;
  mgr.on_frame(encode_or_fail(ok), 1 * kMs);
  CHECK(mgr.stats().bad_frames == 1);
  ga::proxy::tcp::Frame err;
  err.type = ga::proxy::tcp::kFrameOpenErr;
  err.stream_id = 5;
  err.rep = ga::proxy::kRepConnectionRefused;
  mgr.on_frame(encode_or_fail(err), 1 * kMs);
  CHECK(mgr.stats().bad_frames == 2);

  // 推进一轮: 本端 connect 完成, 进入 kOpen 并发 OPEN_OK.
  mgr.poll(2 * kMs);
  CHECK(mgr.stats().open_ok == 1);
  ga::proxy::tcp::Frame out;
  REQUIRE(ga::proxy::tcp::decode_frame(sent.back(), &out));
  CHECK(out.type == ga::proxy::tcp::kFrameOpenOk);
  CHECK(out.stream_id == 5);
  // 服务端流 kOpen 但尚未确认时再次 link_up 会重发 OPEN_OK.
  mgr.link_up(2 * kMs + 100);
  REQUIRE(ga::proxy::tcp::decode_frame(sent.back(), &out));
  CHECK(out.type == ga::proxy::tcp::kFrameOpenOk);
  CHECK(out.stream_id == 5);
  // 已建立的流再收到 OPEN_OK 仍是坏帧.
  mgr.on_frame(encode_or_fail(ok), 3 * kMs);
  CHECK(mgr.stats().bad_frames == 3);
  mgr.link_down(4 * kMs);
  ::close(lfd);
}

TEST_CASE("TcpStreamManager: 回复失败与本地刷写失败都计入 fd_errors") {
  std::vector<std::vector<std::uint8_t>> sent;
  auto sender = [&](std::span<const std::uint8_t> frame) {
    sent.emplace_back(frame.begin(), frame.end());
    return true;
  };
  TcpStreamManager::Config cfg;
  TcpStreamManager mgr(cfg, sender);
  mgr.link_up(0);

  // 本地应用在 OPEN_OK 到达前已关闭: SOCKS 应答写失败, 流被回收.
  int sv[2] = {-1, -1};
  REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
  mgr.on_local_connect(sv[0], socks_target(), 0);
  ::close(sv[1]);
  ga::proxy::tcp::Frame ok;
  ok.type = ga::proxy::tcp::kFrameOpenOk;
  ok.stream_id = 1;
  mgr.on_frame(encode_or_fail(ok), 1 * kMs);
  CHECK(mgr.stats().fd_errors == 1);
  CHECK(mgr.stats().open_ok == 0);
  CHECK(mgr.active_streams() == 0);

  // 已建立流在刷写到本地 socket 时出错: 计 fd_errors, 发 RST 并清流.
  int sv2[2] = {-1, -1};
  REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv2) == 0);
  open_stream_ok(&mgr, sv2, 2, 2 * kMs);
  ::close(sv2[1]);
  sent.clear();
  ga::proxy::tcp::Frame data;
  data.type = ga::proxy::tcp::kFrameData;
  data.stream_id = 2;
  data.seq = 0;
  data.payload = {1, 2, 3};
  mgr.on_frame(encode_or_fail(data), 3 * kMs);
  CHECK(mgr.stats().fd_errors == 2);
  CHECK(mgr.stats().rx_data_bytes == 3);
  CHECK(mgr.stats().reset_sent == 1);
  CHECK(mgr.active_streams() == 0);
  REQUIRE(!sent.empty());
  ga::proxy::tcp::Frame rst;
  REQUIRE(ga::proxy::tcp::decode_frame(sent.back(), &rst));
  CHECK(rst.type == ga::proxy::tcp::kFrameRst);
  CHECK(rst.stream_id == 2);
}

TEST_CASE("TcpStreamManager: 延迟 ACK 批量阈值、死线与非法的 FIN") {
  std::vector<std::vector<std::uint8_t>> sent;
  auto sender = [&](std::span<const std::uint8_t> frame) {
    sent.emplace_back(frame.begin(), frame.end());
    return true;
  };
  TcpStreamManager mgr(TcpStreamManager::Config{}, sender);
  mgr.link_up(0);
  int sv[2] = {-1, -1};
  REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
  open_stream_ok(&mgr, sv, 1, 0);
  sent.clear();
  const std::uint64_t acks_after_open = mgr.stats().acks_sent;

  // 单个按序 DATA 不立刻 ACK, 5ms 延迟 ACK 死线到点才回.
  ga::proxy::tcp::Frame data;
  data.type = ga::proxy::tcp::kFrameData;
  data.stream_id = 1;
  data.seq = 0;
  data.payload = {0x41};
  mgr.on_frame(encode_or_fail(data), 1 * kMs);
  CHECK(mgr.stats().acks_sent == acks_after_open);
  CHECK(mgr.next_deadline_ns(1 * kMs) == 6 * kMs);
  mgr.poll(6 * kMs);
  CHECK(mgr.stats().acks_sent == acks_after_open + 1);

  // 8 个按序 DATA 触发批量 ACK.
  for (int i = 0; i < 8; ++i) {
    ga::proxy::tcp::Frame d;
    d.type = ga::proxy::tcp::kFrameData;
    d.stream_id = 1;
    d.seq = 1 + static_cast<std::uint64_t>(i);
    d.payload = {0x42};
    mgr.on_frame(encode_or_fail(d), (10 + i) * kMs);
  }
  CHECK(mgr.stats().acks_sent == acks_after_open + 2);

  // 超出接收窗口的 FIN 是坏帧, 不结束流也不发 ACK.
  ga::proxy::tcp::Frame bad_fin;
  bad_fin.type = ga::proxy::tcp::kFrameFin;
  bad_fin.stream_id = 1;
  bad_fin.seq = ga::proxy::tcp::kMaxWindow * 2;
  mgr.on_frame(encode_or_fail(bad_fin), 30 * kMs);
  CHECK(mgr.stats().bad_frames == 1);
  CHECK(mgr.active_streams() == 1);
  ::close(sv[1]);
}

TEST_CASE("TcpStreamManager: 真实 TCP 连接启用内核 keepalive") {
  // 非 TCP fd 上调用安全失败, 不影响单测常用的 AF_UNIX socketpair.
  int unix_sv[2] = {-1, -1};
  REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, unix_sv) == 0);
  CHECK_FALSE(ga::net::enable_tcp_keepalive(unix_sv[0]));
  CHECK_FALSE(ga::net::enable_tcp_keepalive(-1));
  ::close(unix_sv[0]);
  ::close(unix_sv[1]);

  // 本地应用↔客户端这一段: adopt_local 接管后 fd 上应能读到 keepalive 参数.
  std::uint16_t port = 0;
  const int lfd = make_tcp_listener(&port);
  REQUIRE(lfd >= 0);
  const int app = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  REQUIRE(app >= 0);
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = htons(port);
  REQUIRE(::connect(app, reinterpret_cast<const sockaddr*>(&addr),
                    sizeof(addr)) == 0);
  const int local = ::accept4(lfd, nullptr, nullptr, SOCK_CLOEXEC);
  REQUIRE(local >= 0);
  ::close(lfd);
  const int probe = ::dup(local);  // dup 共享同一 socket, 用来回读选项.
  REQUIRE(probe >= 0);

  auto sender = [](std::span<const std::uint8_t>) { return true; };
  TcpStreamManager mgr(TcpStreamManager::Config{}, sender);
  mgr.link_up(0);
  mgr.on_local_connect(local, socks_target(), 0);
  CHECK(mgr.stats().keepalive_ok == 1);
  CHECK(mgr.stats().keepalive_fail == 0);

  int on = 0;
  socklen_t len = sizeof(on);
  REQUIRE(::getsockopt(probe, SOL_SOCKET, SO_KEEPALIVE, &on, &len) == 0);
  CHECK(on != 0);
  int idle = 0;
  len = sizeof(idle);
  REQUIRE(::getsockopt(probe, IPPROTO_TCP, TCP_KEEPIDLE, &idle, &len) == 0);
  CHECK(idle == ga::net::kTcpKeepaliveIdleSec);
  int interval = 0;
  len = sizeof(interval);
  REQUIRE(::getsockopt(probe, IPPROTO_TCP, TCP_KEEPINTVL, &interval, &len) ==
          0);
  CHECK(interval == ga::net::kTcpKeepaliveIntervalSec);
  int count = 0;
  len = sizeof(count);
  REQUIRE(::getsockopt(probe, IPPROTO_TCP, TCP_KEEPCNT, &count, &len) == 0);
  CHECK(count == ga::net::kTcpKeepaliveCount);
  ::close(probe);
  ::close(app);
}

TEST_CASE("TcpStreamManager: connect errno mapping and poll/getsockopt checks") {
  using ga::proxy::map_connect_errno;
  using ga::proxy::tcp_connect_check;
  CHECK(map_connect_errno(ECONNREFUSED, false) ==
        ga::proxy::kRepConnectionRefused);
  CHECK(map_connect_errno(ENETUNREACH, false) ==
        ga::proxy::kRepNetworkUnreachable);
  CHECK(map_connect_errno(EHOSTUNREACH, false) ==
        ga::proxy::kRepHostUnreachable);
#ifdef EHOSTDOWN
  CHECK(map_connect_errno(EHOSTDOWN, false) ==
        ga::proxy::kRepHostUnreachable);
#endif
  CHECK(map_connect_errno(ETIMEDOUT, false) == ga::proxy::kRepHostUnreachable);
  CHECK(map_connect_errno(EINVAL, false) == ga::proxy::kRepGeneralFailure);
  CHECK(map_connect_errno(ECONNREFUSED, true) ==
        ga::proxy::kRepHostUnreachable);

  int err = 0;
  CHECK(tcp_connect_check(-1, &err) == 0);
  int sv[2] = {-1, -1};
  REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
  CHECK(tcp_connect_check(sv[0], &err) == 1);
  ::close(sv[0]);
  err = 0;
  CHECK(tcp_connect_check(sv[0], &err) == -1);
  CHECK(err == EBADF);
  ::close(sv[1]);
}

TEST_CASE("TcpStreamManager: 服务端 OPEN_OK 重发与确认超时") {
  std::uint16_t port = 0;
  const int lfd = make_tcp_listener(&port);
  REQUIRE(lfd >= 0);
  std::vector<std::vector<std::uint8_t>> sent;
  auto sender = [&](std::span<const std::uint8_t> frame) {
    sent.emplace_back(frame.begin(), frame.end());
    return true;
  };
  TcpStreamManager::Config cfg;
  cfg.server = true;
  cfg.connect_timeout_ns = 10 * kMs;
  cfg.open_timeout_ns = 700 * kMs;
  TcpStreamManager mgr(
      cfg, sender,
      [&](std::span<const std::uint8_t>, std::int64_t,
          sockaddr_storage* out) {
        *out = ga::test::loopback_addr(port);
        return true;
      });
  mgr.link_up(0);
  ga::proxy::tcp::Frame open;
  open.type = ga::proxy::tcp::kFrameOpen;
  open.stream_id = 7;
  open.target = ipv4_target(port);
  mgr.on_frame(encode_or_fail(open), 0);
  mgr.poll(1 * kMs);
  REQUIRE(mgr.stats().open_ok == 1);
  REQUIRE(mgr.active_streams() == 1);
  const std::size_t sent_before_retry = sent.size();

  mgr.poll(502 * kMs);
  CHECK(sent.size() == sent_before_retry + 1);
  CHECK(mgr.next_deadline_ns(502 * kMs) == 602 * kMs);

  mgr.poll(702 * kMs);
  CHECK(mgr.stats().open_timeout == 1);
  CHECK(mgr.active_streams() == 0);
  ::close(lfd);
}

TEST_CASE("TcpStreamManager: 重传队列遇到累计 ACK 直接丢弃") {
  auto budget = std::make_shared<LinkBudget>();
  LinkBudgetConfig bc = LinkBudget::default_config();
  bc.tcp_rate_cap_bps = 1500.0 * 8.0;
  budget->configure(bc, 0);
  TcpStreamManager::Config cfg;
  cfg.link_budget = budget;
  cfg.min_token_burst_bytes = 1500;
  cfg.max_token_burst_bytes = 1500;
  cfg.min_window_bytes = 64 * 1024;
  cfg.max_window_bytes = 64 * 1024;
  cfg.max_total_window_bytes = 64 * 1024;
  std::vector<std::vector<std::uint8_t>> sent;
  auto sender = [&](std::span<const std::uint8_t> frame) {
    sent.emplace_back(frame.begin(), frame.end());
    return true;
  };
  TcpStreamManager mgr(cfg, sender);
  mgr.link_up(0);
  int sv[2] = {-1, -1};
  REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
  open_stream_ok(&mgr, sv, 1, 0);
  sent.clear();

  const std::vector<std::uint8_t> data(2000, 0x22);
  REQUIRE(::send(sv[1], data.data(), data.size(), 0) ==
          static_cast<ssize_t>(data.size()));
  mgr.poll(1 * kMs);
  CHECK(mgr.stats().tx_data_bytes == ga::proxy::tcp::kMaxChunk);

  const std::int64_t rto_now =
      1 * kMs + ga::proxy::tcp::kDefaultRtoNs + 1 * kMs;
  mgr.poll(rto_now);
  CHECK(mgr.stats().retx_frames == 0);

  ga::proxy::tcp::Frame ack;
  ack.type = ga::proxy::tcp::kFrameAck;
  ack.stream_id = 1;
  ack.seq = ga::proxy::tcp::kMaxChunk;
  mgr.on_frame(encode_or_fail(ack), rto_now + 1 * kMs);
  mgr.poll(rto_now + 2 * kMs);
  CHECK(mgr.stats().retx_frames == 0);
  ::close(sv[1]);
}

TEST_CASE("TcpStreamManager: 本地缓冲满后 poll 与 FIN 路径的刷写失败") {
  auto fill_local = [](TcpStreamManager* mgr, int sv[2]) -> std::uint64_t {
    const int small = 4096;
    ::setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &small, sizeof(small));
    open_stream_ok(mgr, sv, 1, 0);
    std::uint64_t seq = 0;
    for (int i = 0; i < 200; ++i) {
      ga::proxy::tcp::Frame d;
      d.type = ga::proxy::tcp::kFrameData;
      d.stream_id = 1;
      d.seq = seq;
      d.payload.assign(ga::proxy::tcp::kMaxChunk, 0x41);
      mgr->on_frame(encode_or_fail(d), static_cast<std::int64_t>(i + 1) * kMs);
      seq += ga::proxy::tcp::kMaxChunk;
    }
    return seq;
  };
  {
    std::vector<std::vector<std::uint8_t>> sent;
    auto sender = [&](std::span<const std::uint8_t> frame) {
      sent.emplace_back(frame.begin(), frame.end());
      return true;
    };
    TcpStreamManager mgr(TcpStreamManager::Config{}, sender);
    mgr.link_up(0);
    int sv[2] = {-1, -1};
    REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sv) == 0);
    fill_local(&mgr, sv);
    ::close(sv[1]);
    sv[1] = -1;
    mgr.poll(205 * kMs);
    CHECK(mgr.stats().fd_errors == 1);
    CHECK(mgr.active_streams() == 0);
  }
  {
    std::vector<std::vector<std::uint8_t>> sent;
    auto sender = [&](std::span<const std::uint8_t> frame) {
      sent.emplace_back(frame.begin(), frame.end());
      return true;
    };
    TcpStreamManager mgr(TcpStreamManager::Config{}, sender);
    mgr.link_up(0);
    int sv[2] = {-1, -1};
    REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sv) == 0);
    const std::uint64_t next_seq = fill_local(&mgr, sv);
    ::close(sv[1]);
    sv[1] = -1;
    ga::proxy::tcp::Frame fin;
    fin.type = ga::proxy::tcp::kFrameFin;
    fin.stream_id = 1;
    fin.seq = next_seq;
    mgr.on_frame(encode_or_fail(fin), 205 * kMs);
    CHECK(mgr.stats().fd_errors == 1);
    CHECK(mgr.active_streams() == 0);
  }
}

TEST_CASE("TcpStreamManager: 本地写批处理合并相邻流帧并延迟确认") {
  std::vector<std::vector<std::uint8_t>> sent;
  auto sender = [&](std::span<const std::uint8_t> frame) {
    sent.emplace_back(frame.begin(), frame.end());
    return true;
  };
  TcpStreamManager mgr(TcpStreamManager::Config{}, sender);
  mgr.link_up(0);
  int sv[2] = {-1, -1};
  REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sv) == 0);
  open_stream_ok(&mgr, sv, 1, 0);
  sent.clear();

  // 批内先来乱序尾段 (立即 ACK seq 0), 再补上头部段; 批末一次写出并集.
  mgr.begin_local_batch();
  ga::proxy::tcp::Frame tail_frame;
  tail_frame.type = ga::proxy::tcp::kFrameData;
  tail_frame.stream_id = 1;
  tail_frame.seq = 10;
  tail_frame.payload = {'k', 'l', 'm', 'n', 'o'};
  mgr.on_frame(encode_or_fail(tail_frame), 1 * kMs);
  ga::proxy::tcp::Frame head_frame;
  head_frame.type = ga::proxy::tcp::kFrameData;
  head_frame.stream_id = 1;
  head_frame.seq = 0;
  head_frame.payload = {'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j'};
  mgr.on_frame(encode_or_fail(head_frame), 2 * kMs);
  std::uint8_t got[128] = {};
  CHECK(::recv(sv[1], got, sizeof(got), MSG_DONTWAIT) < 0);
  const bool would_block = errno == EAGAIN || errno == EWOULDBLOCK;
  CHECK(would_block);
  CHECK(sent.size() == 1);  // 乱序那条的 ACK, 补洞这条仍延迟

  mgr.end_local_batch(3 * kMs);
  const ssize_t nread = ::recv(sv[1], got, sizeof(got), MSG_DONTWAIT);
  REQUIRE(nread == 15);
  CHECK(got[0] == 'a');
  CHECK(got[9] == 'j');
  CHECK(got[10] == 'k');
  CHECK(got[14] == 'o');
  CHECK(sent.size() == 1);  // 1 个按序帧未到 8 帧阈值, 等 5ms 定时
  mgr.poll(7 * kMs);        // ack_due = 2ms + 5ms
  REQUIRE(sent.size() == 2);
  ga::proxy::tcp::Frame ack;
  REQUIRE(ga::proxy::tcp::decode_frame(sent.back(), &ack));
  CHECK(ack.type == ga::proxy::tcp::kFrameAck);
  CHECK(ack.stream_id == 1);
  CHECK(ack.seq == 15);

  // 8 个按序 DATA 帧同批: 批末合并成一次本地写, 且只回一个累计 ACK.
  sent.clear();
  mgr.begin_local_batch();
  std::uint64_t seq = 15;
  for (int i = 0; i < 8; ++i) {
    ga::proxy::tcp::Frame d;
    d.type = ga::proxy::tcp::kFrameData;
    d.stream_id = 1;
    d.seq = seq;
    d.payload.assign(10, static_cast<std::uint8_t>('x'));
    mgr.on_frame(encode_or_fail(d), (10 + i) * kMs);
    seq += 10;
  }
  mgr.end_local_batch(20 * kMs);
  std::uint8_t batch[128] = {};
  const ssize_t n2 = ::recv(sv[1], batch, sizeof(batch), MSG_DONTWAIT);
  REQUIRE(n2 == 80);
  CHECK(batch[79] == 'x');
  REQUIRE(sent.size() == 1);
  ga::proxy::tcp::Frame ack2;
  REQUIRE(ga::proxy::tcp::decode_frame(sent.back(), &ack2));
  CHECK(ack2.type == ga::proxy::tcp::kFrameAck);
  CHECK(ack2.seq == 95);
  ::close(sv[1]);
}

TEST_CASE("TcpStreamManager: 批内先按序后乱序在批末立即回 SACK") {
  std::vector<std::vector<std::uint8_t>> sent;
  auto sender = [&](std::span<const std::uint8_t> frame) {
    sent.emplace_back(frame.begin(), frame.end());
    return true;
  };
  TcpStreamManager mgr(TcpStreamManager::Config{}, sender);
  mgr.link_up(0);
  int sv[2] = {-1, -1};
  REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sv) == 0);
  open_stream_ok(&mgr, sv, 1, 0);
  sent.clear();

  // 同批先暂存按序段, 再到带空洞的乱序段: 批末 flush 后空洞仍在, 立即回
  // 累计 ACK + SACK, 不等 5ms 延迟定时.
  mgr.begin_local_batch();
  ga::proxy::tcp::Frame head;
  head.type = ga::proxy::tcp::kFrameData;
  head.stream_id = 1;
  head.seq = 0;
  head.payload = {'a', 'b', 'c', 'd', 'e'};
  mgr.on_frame(encode_or_fail(head), 1 * kMs);
  ga::proxy::tcp::Frame tail;
  tail.type = ga::proxy::tcp::kFrameData;
  tail.stream_id = 1;
  tail.seq = 10;
  tail.payload = {'x', 'y'};
  mgr.on_frame(encode_or_fail(tail), 2 * kMs);
  std::uint8_t got[64] = {};
  CHECK(::recv(sv[1], got, sizeof(got), MSG_DONTWAIT) < 0);
  CHECK(sent.empty());  // 批内不写出也不回 ACK

  mgr.end_local_batch(3 * kMs);
  const ssize_t nread = ::recv(sv[1], got, sizeof(got), MSG_DONTWAIT);
  REQUIRE(nread == 5);
  CHECK(got[0] == 'a');
  CHECK(got[4] == 'e');
  REQUIRE(sent.size() == 1);
  ga::proxy::tcp::Frame ack;
  REQUIRE(ga::proxy::tcp::decode_frame(sent.back(), &ack));
  CHECK(ack.type == ga::proxy::tcp::kFrameAck);
  CHECK(ack.stream_id == 1);
  CHECK(ack.seq == 5);
  REQUIRE(ack.sacks.size() == 1);
  CHECK(ack.sacks[0].start == 10);
  CHECK(ack.sacks[0].end == 12);
  mgr.poll(100 * kMs);  // 已立即回过 ACK, 5ms 定时不应再补一帧
  CHECK(sent.size() == 1);
  ::close(sv[1]);
}
