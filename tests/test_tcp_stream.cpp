#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

#include "doctest.h"
#include "proxy/socks5.h"
#include "proxy/tcp_stream.h"
#include "wire/link_budget.h"

using ga::proxy::TcpStreamManager;
using ga::wire::LinkBudget;

namespace {
constexpr std::int64_t kMs = 1'000'000;

std::vector<std::uint8_t> socks_target() {
  return {1, 127, 0, 0, 1, 0, 80};
}
}  // namespace

TEST_CASE("TcpStreamManager: 共享预算起步 4 Mbps, TCP 拿 90%, 显式上限是硬顶") {
  auto make = [](double cap) {
    TcpStreamManager::Config cfg;
    cfg.rate_cap_bytes_per_sec = cap;
    return std::make_unique<TcpStreamManager>(
        cfg, [](std::span<const std::uint8_t>) { return true; });
  };
  auto auto_mgr = make(0.0);
  auto_mgr->link_up(0);
  CHECK(auto_mgr->probed_rate_bps() == doctest::Approx(4'000'000.0));
  CHECK(auto_mgr->effective_rate_bps() == doctest::Approx(3'600'000.0));

  auto capped = make(20'000.0);  // 160 kbps < 3.6 Mbps
  capped->link_up(0);
  CHECK(capped->probed_rate_bps() == doctest::Approx(4'000'000.0));
  CHECK(capped->effective_rate_bps() == doctest::Approx(160'000.0));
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
  mgr.set_udp_loss(0.10);
  CHECK(mgr.effective_rate_bps() == doctest::Approx(clean_eff * 0.75));
  mgr.set_udp_loss(0.20);
  CHECK(mgr.effective_rate_bps() == doctest::Approx(clean_eff * 0.50));
  mgr.set_udp_loss(-1.0);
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
    // 3 条空闲流不占份额: 上限全给唯一活跃流.
    mgr.poll(100 * kMs);
    CHECK(mgr.current_window_bytes() == 512 * 1024);

    const std::vector<std::uint8_t> data(100, 0x44);
    REQUIRE(::send(peers[3], data.data(), data.size(), 0) ==
            static_cast<ssize_t>(data.size()));
    mgr.poll(200 * kMs);
    CHECK(mgr.current_window_bytes() == 512 * 1024);
    CHECK(mgr.stats().tx_data_bytes == data.size());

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
