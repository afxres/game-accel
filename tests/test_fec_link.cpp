#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <deque>
#include <memory>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "doctest.h"
#include "net/cable.h"
#include "net/tcp_listener.h"
#include "proxy/tcp_stream.h"
#include "support/handshake.h"
#include "support/net.h"
#include "tunnel/link_metrics.h"
#include "tunnel/runtime.h"
#include "util/bytes.h"

namespace {

using ga::fec::kAdaptiveMode;
using ga::fec::kClassCritical;
using ga::fec::kClassStream;
using ga::wire::BlockConfig;
using ga::wire::FecParams;
using ga::wire::Feedback;
using Datagram = std::vector<std::uint8_t>;
using Datagrams = std::vector<Datagram>;
constexpr std::int64_t kMs = 1'000'000;
constexpr std::int64_t kStart = 10'000 * kMs;

// 只替换 socket. 发片记账, 反馈封装和解析仍走隧道运行时代码.
class TestCable final : public ga::net::Cable {
 public:
  ga::net::OpenStatus begin_open(const ga::net::CableConfig&,
                                 std::string*) override {
    return ga::net::OpenStatus::kOk;
  }
  ga::net::OpenStatus step_open(std::string*) override {
    return ga::net::OpenStatus::kOk;
  }
  std::int64_t next_open_deadline_ns() const override {
    return ga::net::kNoDeadlineNs;
  }
  bool send(std::span<const std::uint8_t> data, const sockaddr_storage&,
            std::string*) override {
    if (!accept) {
      return false;
    }
    datagrams.emplace_back(data.begin(), data.end());
    return true;
  }
  ssize_t recv(std::span<std::uint8_t>, sockaddr_storage*, int) override {
    return -1;
  }
  ga::net::CableKind kind() const override { return ga::net::CableKind::kUdp; }
  std::size_t max_payload() const override { return 1448; }
  int fd() const override { return -1; }
  std::int64_t next_timer_ns() const override {
    return ga::wire::kNoDeadlineNs;
  }
  std::string describe() const override { return "test cable"; }
  std::uint64_t tx_frames() const override { return datagrams.size(); }
  std::uint64_t rx_frames() const override { return 0; }

  bool accept = true;
  Datagrams datagrams;
};

struct End {
  End(ga::crypto::Session* endpoint, const BlockConfig& cfg, double rate)
      : session(endpoint),
        tx(endpoint, cfg, ga::wire::make_adaptive_critical_config(cfg)),
        rx(endpoint, cfg) {
    auto options = ga::wire::LinkBudget::default_config();
    options.probe.initial_bps = rate;
    options.probe.max_bps = rate;
    budget->configure(options, kStart);
    tx.enable_pacing({}, kStart, budget);
  }

  Datagrams send(std::int64_t now, ga::tunnel::LinkSim* sim = nullptr) {
    std::vector<ga::wire::OutFrame> frames;
    tx.poll_tagged(now, &frames);
    ga::tunnel::send_shards(cable, {}, frames, tx, sim, &err);
    return std::exchange(cable.datagrams, {});
  }

  Datagram feedback(std::int64_t now) {
    ga::tunnel::send_feedback(cable, {}, session, &rx,
                              tx.sent_through_stream(),
                              tx.sent_through_critical(), now, &scratch, &err);
    REQUIRE(cable.datagrams.size() == 1);
    return std::move(std::exchange(cable.datagrams, {}).front());
  }

  void receive_feedback(const Datagram& dg, std::int64_t now) {
    std::uint8_t type = 0;
    const auto plain = open_record(dg, &type);
    REQUIRE(type == ga::crypto::kRecordFeedback);
    REQUIRE(ga::tunnel::consume_feedback(plain, tx, rx, now));
  }

  Datagram open_record(const Datagram& dg, std::uint8_t* type) {
    ga::crypto::OuterHeader oh;
    std::span<const std::uint8_t> body;
    REQUIRE(session->unwrap(dg, &oh, &body));
    Datagram plain;
    REQUIRE(session->open_record(oh, dg, body, &plain, type));
    return plain;
  }

  ga::fec::ShardHeader header(const Datagram& dg) {
    ga::crypto::OuterHeader oh;
    std::span<const std::uint8_t> body;
    REQUIRE(session->unwrap(dg, &oh, &body));
    REQUIRE(oh.kind == ga::crypto::kOuterKindShard);
    ga::fec::ShardHeader h;
    REQUIRE(ga::fec::parse_shard_header(oh.shard, &h));
    return h;
  }

  ga::crypto::Session* session;
  ga::wire::LayeredSender tx;
  ga::wire::BlockReceiver rx;
  std::shared_ptr<ga::wire::LinkBudget> budget =
      std::make_shared<ga::wire::LinkBudget>();
  TestCable cable;
  Datagram scratch;
  std::string err;
};

BlockConfig tunnel_config(FecParams params) {
  params.enabled = true;
  const auto decision = ga::wire::decide_fec_params(params);
  REQUIRE(decision.ok);
  return ga::tunnel::make_tunnel_block_config(decision.effective);
}

struct Link {
  explicit Link(const BlockConfig& cfg, double rate = 4'000'000.0)
      : a(pair.tx.get(), cfg, rate),
        b(pair.rx.get(), cfg, rate),
        grace(cfg.reassembly_ns) {
    REQUIRE(pair.ready);
  }

  void settle(std::int64_t now) {
    b.receive_feedback(a.feedback(now), now);
    a.receive_feedback(b.feedback(now + grace), now + grace);
  }

  ga::test::SessionPair pair;
  End a;
  End b;
  std::int64_t grace;
};

TEST_CASE("FEC 早反馈和乱序不升档, 末尾整块全丢仍按类结算") {
  Link link(tunnel_config({}));
  const Datagram pkt(80, 0x5a);
  const auto now = kStart + 10 * kMs;
  for (int i = 0; i < 4; ++i) {
    link.a.tx.add(kClassCritical, pkt, now);
  }
  auto shards = link.a.send(now);
  REQUIRE(shards.size() == 4);
  link.b.receive_feedback(link.a.feedback(now), now + kMs);
  Datagram payload;
  REQUIRE(link.b.rx.feed(shards[3], now + 2 * kMs, &payload, nullptr));
  const auto early = link.b.feedback(now + 3 * kMs);
  const auto delayed = link.b.feedback(now + 4 * kMs);
  link.a.receive_feedback(early, now + 5 * kMs);
  CHECK(link.a.tx.critical_ctl().parity() == 0);
  CHECK(link.a.tx.critical_settled() == 0);
  for (const int index : {2, 0, 1}) {
    REQUIRE(link.b.rx.feed(shards[static_cast<std::size_t>(index)],
                           now + 40 * kMs, &payload, nullptr));
  }
  link.a.receive_feedback(link.b.feedback(now + 62 * kMs), now + 62 * kMs);
  link.a.receive_feedback(delayed, now + 63 * kMs);
  CHECK(link.a.tx.critical_ctl().changes() == 0);
  CHECK(link.a.tx.observed().crit_delivered == 4);
  CHECK(link.a.tx.observed().lost_shards == 0);

  const auto tail = now + 100 * kMs;
  ga::tunnel::LinkSim lost(1.0);
  for (int i = 0; i < 4; ++i) {
    link.a.tx.add(kClassCritical, pkt, tail);
  }
  // 另有一块被本机 socket 拒收. 两种失败都推进发送边界, 只有前者算链路丢失.
  REQUIRE(link.a.send(tail, &lost).empty());
  REQUIRE(lost.dropped == 4);
  link.a.tx.add(kClassCritical, pkt, tail + kMs);
  link.a.cable.accept = false;
  REQUIRE(link.a.send(tail + kMs).empty());
  link.a.cable.accept = true;
  link.a.tx.add(kClassStream, Datagram(600, 0x6a), tail + 2 * kMs);
  REQUIRE(link.a.send(tail + 6 * kMs, &lost).empty());
  REQUIRE(lost.dropped == 10);
  link.settle(tail + 6 * kMs);

  const auto& obs = link.a.tx.observed();
  CHECK(obs.critical_settled == 8);
  CHECK(obs.crit_lost == 4);
  CHECK(obs.stream_settled == 1);
  CHECK(obs.stream_loss == doctest::Approx(1.0));
  CHECK(obs.sent_shards == 14);
  CHECK(obs.lost_shards == 10);
  CHECK(link.a.tx.critical_ctl().parity() > 0);
}

TEST_CASE("慢 stream 块不阻塞后续 critical 块的独立结算") {
  FecParams params;
  params.max_m = 0;
  params.interleave = 3;
  auto cfg = tunnel_config(params);
  cfg.adaptive_interleave = false;  // 固定 depth=3, 单块会暂存等待
  Link link(cfg);
  const Datagram stream_pkt(600, 0x5a);
  const Datagram crit_pkt(80, 0x6a);
  const auto t0 = kStart + 10 * kMs;
  link.a.tx.add(kClassStream, stream_pkt, t0);
  REQUIRE(link.a.send(t0 + 4 * kMs).empty());
  REQUIRE(link.a.tx.stream().stats().blocks == 1);
  REQUIRE(link.a.tx.sent_through_stream() == 0);

  link.a.tx.add(kClassCritical, crit_pkt, t0 + 5 * kMs);
  const auto shards = link.a.send(t0 + 5 * kMs);
  REQUIRE(shards.size() == 1);
  CHECK(link.b.header(shards.front()).cls == kClassCritical);
  Datagram plain;
  REQUIRE(link.b.rx.feed(shards.front(), t0 + 5 * kMs, &plain, nullptr));
  link.settle(t0 + 5 * kMs);
  // critical 边界独立推进并结算; 暂存的 stream 块仍未被误判为丢块.
  CHECK(link.a.tx.observed().critical_settled == 1);
  CHECK(link.a.tx.observed().crit_delivered == 1);
  CHECK(link.a.tx.observed().stream_settled == 0);
  CHECK(link.b.rx.stats().rx_crit_ok == 1);
}

TEST_CASE("共享拥塞时稀疏流只发数据片, 冷却后恢复副本") {
  FecParams params;
  params.cls = kAdaptiveMode;
  Link link(tunnel_config(params));
  const Datagram pkt(80, 0x5a);
  ga::tunnel::LinkSim lost(1.0);
  for (int i = 0; i < 4; ++i) {
    link.a.tx.add(kClassCritical, pkt, kStart);
  }
  link.a.send(kStart, &lost);
  link.settle(kStart);
  REQUIRE(link.a.tx.critical_ctl().parity() == 3);

  const auto now = kStart + 100 * kMs;
  link.a.budget->on_rtt_sample(100 * kMs, now);
  link.a.budget->note_backlog(now);  // TCP 忙, UDP 队列为空.
  link.a.budget->on_rtt_sample(400 * kMs, now + kMs);
  REQUIRE(link.a.budget->congested(now + kMs));
  link.a.tx.add(kAdaptiveMode, pkt, now + kMs, 1);
  auto shards = link.a.send(now + kMs);
  REQUIRE(shards.size() == 1);
  CHECK(link.b.header(shards[0]).m == 0);
  CHECK(link.a.send(now + 10 * kMs).empty());

  const auto recovery = now + 1200 * kMs;
  link.a.tx.add(kAdaptiveMode, pkt, recovery, 1);
  std::size_t redundancy_bytes = 0;
  for (int i = 0; i <= 3; ++i) {
    shards = link.a.send(recovery + i * kMs);
    REQUIRE(shards.size() == 1);
    const auto h = link.b.header(shards.front());
    CHECK(h.m == 3);
    CHECK(h.index == i);
    if (h.index >= h.k) {
      redundancy_bytes += shards.front().size();
    }
  }
  CHECK(redundancy_bytes ==
        3 * (pkt.size() + ga::crypto::kTagLen + ga::crypto::kOuterHdrLen));
}

TEST_CASE("双活低速时按 UDP 份额发片, 无损的慢块可重组") {
  FecParams params;
  params.k = 2;
  params.max_m = 0;
  params.shard_max = 1427;
  Link link(tunnel_config(params), 256'000.0);
  link.a.budget->set_tcp_active(true);
  REQUIRE(link.a.budget->udp_stream_bps() == doctest::Approx(115'200.0));

  const Datagram pkt(2786, 0x11);
  link.a.tx.add(kClassStream, pkt, kStart);
  REQUIRE(link.a.send(kStart + 4 * kMs).empty());
  const auto first = link.a.tx.next_deadline_ns(kStart + 4 * kMs);
  auto shards = link.a.send(first);
  REQUIRE(shards.size() == 1);
  Datagram payload;
  CHECK_FALSE(link.b.rx.feed(shards.front(), first, &payload, nullptr));
  CHECK(link.a.tx.sent_through() == 0);
  // 此时对端仍不能结算这个块, 即使控制报文抢在下一片前已到了.
  link.b.receive_feedback(link.a.feedback(first), first);
  const auto next = link.a.tx.next_deadline_ns(first);
  CHECK(next - first > 90 * kMs);
  CHECK(next - first < 110 * kMs);
  link.b.rx.poll(first + 60 * kMs);
  CHECK(link.b.rx.stats().rx_timeouts == 0);
  shards = link.a.send(next);
  REQUIRE(shards.size() == 1);
  REQUIRE(link.b.rx.feed(shards.front(), next, &payload, nullptr));
  CHECK(payload == pkt);
  link.settle(next);
  CHECK(link.a.tx.observed().stream_delivered == 1);
  CHECK(link.a.tx.observed().lost_shards == 0);
  CHECK(link.a.tx.pace_stats().dropped_stream == 0);
}

TEST_CASE("低速流块交付后释放槽位, 晚到的校验片仍能结算") {
  FecParams params;
  params.k = 2;
  params.max_m = 1;
  params.shard_max = 1427;
  auto cfg = tunnel_config(params);
  cfg.m = 1;
  Link link(cfg, 256'000.0);
  link.a.budget->set_tcp_active(true);
  const Datagram pkt(2786, 0x11);
  link.a.tx.add(kClassStream, pkt, kStart);
  auto now = kStart + 4 * kMs;
  CHECK(link.a.send(now).empty());
  Datagram plain;
  for (int i = 0; i < 3; ++i) {
    const auto next = link.a.tx.next_deadline_ns(now);
    if (i == 2) {
      REQUIRE(next > now + link.grace);
      link.b.rx.poll(now + link.grace);
      CHECK(link.b.rx.stats().rx_settled == 1);
      CHECK(link.a.tx.sent_through() == 0);
    }
    now = next;
    const auto shards = link.a.send(now);
    REQUIRE(shards.size() == 1);
    CHECK(link.b.rx.feed(shards.front(), now, &plain, nullptr) == (i == 1));
  }
  CHECK(plain == pkt);
  link.settle(now);
  CHECK(link.a.tx.observed().stream_delivered == 1);
  CHECK(link.a.tx.observed().sent_shards == 3);
  CHECK(link.a.tx.observed().lost_shards == 0);
}

TEST_CASE("流块发送中降速, 过期尾片从本地队列清掉") {
  FecParams params;
  params.max_m = 0;
  const auto cfg = tunnel_config(params);
  Link link(cfg);
  auto rate = ga::wire::LinkBudget::default_config();
  rate.probe.min_bps = 32'000.0;
  rate.probe.backoff = 0.008;
  link.a.budget->configure(rate, kStart);

  const Datagram pkt(6000, 0x11);
  link.a.tx.add(kClassStream, pkt, kStart);
  const auto admitted_at = kStart + 4 * kMs;
  auto now = admitted_at;
  auto shards = link.a.send(now);
  REQUIRE(shards.size() == 1);
  Datagram plain;
  CHECK_FALSE(link.b.rx.feed(shards.front(), now, &plain, nullptr));
  link.a.budget->on_rtt_sample(100 * kMs, now);
  link.a.budget->on_rtt_sample(400 * kMs, now + kMs);
  link.a.budget->set_tcp_active(true);
  REQUIRE(link.a.budget->udp_stream_bps() == doctest::Approx(14'400.0));

  const auto expires = admitted_at + cfg.paced_reassembly_ns - link.grace;
  std::size_t sent = 1;
  while (now < expires) {
    const auto next = link.a.tx.next_deadline_ns(now);
    REQUIRE(next > now);
    REQUIRE(next <= expires);
    now = next;
    shards = link.a.send(now);
    for (const auto& shard : shards) {
      CHECK_FALSE(link.b.rx.feed(shard, now, &plain, nullptr));
    }
    sent += shards.size();
  }
  CHECK(shards.empty());
  CHECK(link.a.tx.idle());
  CHECK(link.a.tx.sent_through() == 1);
  CHECK(link.a.tx.pace_stats().dropped_stream == 6 - sent);
  REQUIRE(sent < 6);
  link.settle(now);
  CHECK(link.a.tx.observed().sent_shards == sent);
  CHECK(link.a.tx.observed().stream_settled == 0);
  CHECK(link.a.tx.observed().lost_shards == 0);
  CHECK(link.a.tx.stream().snapshot(now + link.grace).mean_loss_run == 0.0);
}

TEST_CASE("超过硬顶的交织组仍能准入完整块, 本地丢弃不算链路损失") {
  FecParams params;
  params.k = 16;
  params.max_m = 0;
  params.interleave = 3;
  params.shard_max = 1401;
  auto cfg = tunnel_config(params);
  cfg.adaptive_interleave = false;  // 固定深度测试准入与顺序
  Link link(cfg, 8'000'000.0);
  const Datagram pkt(16 * 1401 - ga::crypto::kTagLen, 0x44);
  for (int i = 0; i < 3; ++i) {
    link.a.tx.add(kClassStream, pkt, kStart);
  }
  auto now = kStart + 4 * kMs;
  std::array<unsigned, 3> counts{};
  std::vector<std::uint32_t> order;
  Datagram payload;
  unsigned delivered = 0;
  for (int i = 0; i < 50; ++i) {
    for (const auto& shard : link.a.send(now)) {
      const auto h = link.b.header(shard);
      REQUIRE(h.block_id < counts.size());
      ++counts[h.block_id];
      order.push_back(h.block_id);
      link.b.rx.poll(now);
      if (link.b.rx.feed(shard, now, &payload, nullptr)) {
        CHECK(payload == pkt);
        ++delivered;
      }
    }
    if (link.a.tx.idle()) {
      break;
    }
    now = link.a.tx.next_deadline_ns(now);
  }
  REQUIRE(link.a.tx.idle());
  REQUIRE(order.size() == 32);
  for (std::size_t i = 0; i < order.size(); ++i) {
    CHECK(order[i] == i % 2);
  }
  CHECK(counts == std::array<unsigned, 3>{16, 16, 0});
  CHECK(delivered == 2);
  CHECK(link.a.tx.pace_stats().dropped_stream == 16);
  link.settle(now);
  CHECK(link.a.tx.observed().stream_settled == 2);
  CHECK(link.a.tx.observed().stream_loss == doctest::Approx(0.0));
  CHECK(link.a.tx.observed().sent_shards == 32);
  CHECK(link.a.tx.observed().lost_shards == 0);
}

TEST_CASE("forced stream 两种协商上限在真实反馈后仍限制线上 m") {
  for (const std::uint8_t max_m : {std::uint8_t{0}, std::uint8_t{1}}) {
    CAPTURE(max_m);
    FecParams params;
    params.max_m = max_m;
    const auto cfg = tunnel_config(params);
    Link link(cfg);
    const Datagram pkt(600, 0x91);
    Datagram plain;
    link.a.receive_feedback(link.b.feedback(kStart), kStart);
    for (int i = 0; i < 120; ++i) {
      const auto now = kStart + i * 10 * kMs;
      link.a.tx.add(kClassStream, pkt, now);
      const auto shards = link.a.send(now + 4 * kMs);
      REQUIRE(shards.size() == 6);
      for (std::size_t index = 0; index < shards.size(); ++index) {
        if (index != 2 || i % 5 < 2) {
          link.b.rx.feed(shards[index], now + 4 * kMs, &plain, nullptr);
        }
      }
    }
    link.settle(kStart + 1200 * kMs);
    REQUIRE(link.a.tx.stream().snapshot(kStart + 1270 * kMs).pre_fec_loss_slow >
            0.09);
    const auto next = kStart + 1300 * kMs;
    link.a.tx.add(kClassStream, pkt, next);
    const auto shards = link.a.send(next + 4 * kMs);
    REQUIRE(shards.size() == 6u + max_m);
    std::size_t bytes = 0;
    for (const auto& shard : shards) {
      const auto h = link.b.header(shard);
      CHECK(h.m == max_m);
      if (h.index >= h.k) {
        bytes += shard.size();
      }
    }
    CHECK(bytes == max_m * shards.front().size());
  }
}

TEST_CASE("ploss 一块只少一片按 1/6 算, 不重复加整块") {
  FecParams params;
  params.max_m = 0;
  Link link(tunnel_config(params));
  ga::tunnel::LinkWindow window;
  ga::tunnel::LinkMetrics metrics;
  window.configure(1000, 1000);
  ga::tunnel::update_link_metrics(&link.a.tx, &window, 0, 0, -1.0, 0, 0, kStart,
                                  &metrics);
  const Datagram pkt(600, 0x83);
  Datagram out;
  for (int i = 0; i < 5; ++i) {
    const auto now = kStart + i * 10 * kMs;
    link.a.tx.add(kClassStream, pkt, now);
    const auto shards = link.a.send(now + 4 * kMs);
    REQUIRE(shards.size() == 6);
    for (std::size_t index = 0; index < shards.size(); ++index) {
      if (index != 1) {
        CHECK_FALSE(
            link.b.rx.feed(shards[index], now + 4 * kMs, &out, nullptr));
      }
    }
  }
  link.settle(kStart + 50 * kMs);
  ga::tunnel::update_link_metrics(&link.a.tx, &window, 0, 0, -1.0, 0, 0,
                                  kStart + 1000 * kMs, &metrics);
  CHECK(link.a.tx.observed().stream_loss == doctest::Approx(1.0));
  REQUIRE(metrics.ploss_10s_known);
  CHECK(metrics.ploss_10s == doctest::Approx(100.0 / 6));
  CHECK(metrics.rloss_10s == doctest::Approx(100.0 / 6));
  CHECK(metrics.closs_10s == doctest::Approx(100.0));
  ga::tunnel::update_link_metrics(&link.a.tx, &window, 0, 0, -1.0, 0, 0,
                                  kStart + 2000 * kMs, &metrics);
  CHECK_FALSE(metrics.ploss_10s_known);
  CHECK_FALSE(metrics.rloss_10s_known);
  CHECK_FALSE(metrics.closs_10s_known);
}

TEST_CASE("游程按结算时的缺片数计算, 乱序补齐不算丢") {
  FecParams params;
  params.k = 3;
  params.max_m = 0;
  Link link(tunnel_config(params));
  link.a.tx.add(kClassStream, Datagram(240, 0x73), kStart);
  const auto shards = link.a.send(kStart + 4 * kMs);
  REQUIRE(shards.size() == 3);
  Datagram plain;
  CHECK_FALSE(link.b.rx.feed(shards[0], kStart + 5 * kMs, &plain, nullptr));
  CHECK_FALSE(link.b.rx.feed(shards[2], kStart + 6 * kMs, &plain, nullptr));
  CHECK(link.b.rx.feed(shards[1], kStart + 7 * kMs, &plain, nullptr));
  link.b.receive_feedback(link.a.feedback(kStart + 8 * kMs), kStart + 8 * kMs);
  const auto receipt = link.b.rx.wire_feedback(kStart + 68 * kMs, 0, 0);
  CHECK(receipt.shards_expected == 3);
  CHECK(receipt.shards_erased == 0);
  CHECK(receipt.run_count == 0);
  CHECK(link.b.rx.snapshot(kStart + 68 * kMs).counters.run_count == 0);
}

TEST_CASE("历史溢出跳过不完整区间, 面板随有效窗口恢复") {
  for (const bool deliver : {false, true}) {
    CAPTURE(deliver);
    Link link(tunnel_config({}));
    const Datagram pkt(80, 0x70);
    Datagram plain;
    auto now = kStart;
    for (std::size_t i = 0; i <= ga::wire::kFeedbackHistoryBlocks; ++i) {
      link.a.tx.add(kClassCritical, pkt, now);
      const auto shards = link.a.send(now);
      REQUIRE(shards.size() == 1);
      if (deliver) {
        link.b.rx.poll(now);
        REQUIRE(link.b.rx.feed(shards.front(), now, &plain, nullptr));
      }
      now += kMs;
    }
    ga::tunnel::LinkWindow window;
    ga::tunnel::LinkMetrics metrics;
    window.configure(1000, 1000);
    ga::tunnel::update_link_metrics(&link.a.tx, &window, 0, 0, -1.0, 0, 0, now,
                                    &metrics);
    link.settle(now);
    CHECK(link.b.rx.wire_feedback(now + link.grace, 0, 0).history_floor ==
          (deliver ? 1 : 0));
    CHECK(link.a.tx.observed().critical_settled == 0);
    CHECK(link.a.tx.observed().feedback_skipped == 1);
    CHECK(link.a.tx.critical_ctl().changes() == 0);

    now += 2 * link.grace;
    for (int i = 0; i < 3; ++i) {
      for (int block = 0; block < 20; ++block) {
        link.a.tx.add(kClassCritical, pkt, now);
        const auto shards = link.a.send(now);
        REQUIRE(shards.size() == 1);
        REQUIRE(link.b.rx.feed(shards.front(), now, &plain, nullptr));
      }
      link.b.receive_feedback(link.a.feedback(now), now);
      const auto at = now + link.grace;
      const auto report = link.b.feedback(at);
      if (i > 0) {
        // 略过第一份反馈; 后两份都够计数, 但第一段面板窗口跨过历史空洞.
        link.a.receive_feedback(report, at);
        ga::tunnel::update_link_metrics(&link.a.tx, &window, 0, 0, -1.0, 0, 0,
                                        at, &metrics);
        const bool known = i == 2;
        CHECK(metrics.closs_10s_known == known);
        CHECK(metrics.rloss_10s_known == known);
        CHECK(metrics.ploss_10s_known == known);
      }
      now += 1000 * kMs;
    }
    CHECK(link.a.tx.observed().crit_delivered == 60);
    CHECK(link.a.tx.observed().sent_shards == 60);
    CHECK(link.a.tx.observed().lost_shards == 0);
    CHECK(link.a.tx.observed().feedback_skipped == 1);
    CHECK(metrics.closs_10s == 0.0);
    CHECK(metrics.rloss_10s == 0.0);
    CHECK(metrics.ploss_10s == 0.0);
  }
}

TEST_CASE("连续干净块能解除 hold-0, 掉过的尾片不会一直扣住档位") {
  FecParams params;
  params.cls = kClassCritical;
  params.k = 1;
  params.max_m = 1;
  Link link(tunnel_config(params));
  const Datagram pkt(80, 0x43);
  Datagram plain;
  auto now = kStart;
  ga::tunnel::LinkSim lost(1.0);
  for (int i = 0; i < 4; ++i) {
    link.a.tx.add(kClassCritical, pkt, now);
  }
  CHECK(link.a.send(now, &lost).empty());
  link.settle(now);
  REQUIRE(link.a.tx.critical_ctl().parity() == 1);
  now += 2 * link.grace;

  for (int i = 0; i <= 500; ++i) {
    link.a.tx.add(kClassCritical, pkt, now);
    auto shards = link.a.send(now);
    REQUIRE(shards.size() == 1);
    REQUIRE(link.b.rx.feed(shards.front(), now, &plain, nullptr));
    shards = link.a.send(now + kMs, i == 0 ? &lost : nullptr);
    if (i > 0) {
      REQUIRE(shards.size() == 1);
      CHECK_FALSE(link.b.rx.feed(shards.front(), now + kMs, &plain, nullptr));
    }
    if (i % 20 == 0 || i >= 499) {
      // 先交换发片边界, 后续反馈再带回已结算的块.
      link.b.receive_feedback(link.a.feedback(now + 2 * kMs), now + 2 * kMs);
      link.a.receive_feedback(link.b.feedback(now + 3 * kMs), now + 3 * kMs);
    }
    now += 16 * kMs;
  }
  link.a.receive_feedback(link.b.feedback(now + link.grace), now + link.grace);
  CHECK(link.a.tx.observed().crit_delivered == 501);
  CHECK(link.a.tx.critical_ctl().parity() == 0);
  link.a.tx.add(kClassCritical, pkt, now + 2 * link.grace);
  const auto shards = link.a.send(now + 2 * link.grace);
  REQUIRE(shards.size() == 1);
  CHECK(link.b.header(shards.front()).m == 0);
}

TEST_CASE("旧 stream 残损样本过期后, 密集流会再试 RS") {
  FecParams params;
  params.cls = kAdaptiveMode;
  Link link(tunnel_config(params));
  Datagram plain;
  for (int i = 0; i < 20; ++i) {
    const auto now = kStart + i * 10 * kMs;
    link.a.tx.add(kClassStream, Datagram(600, 0x6a), now);
    const auto shards = link.a.send(now + 4 * kMs);
    REQUIRE(shards.size() == 6);
    for (std::size_t index = 0; index < shards.size(); ++index) {
      // 80% 整块丢失: 旧样本新鲜时 4 副本比 RS 更省出线字节, 用来验证
      // 旧样本过期后不会永久锁在副本路径.
      if (index != 2 || i % 5 == 0) {
        link.b.rx.feed(shards[index], now + 4 * kMs, &plain, nullptr);
      }
    }
  }
  link.settle(kStart + 200 * kMs);
  REQUIRE(link.a.tx.observed().stream_loss == doctest::Approx(0.80));

  const Datagram pkt(120, 0x85);
  auto run_dense = [&](std::int64_t start, std::uint32_t flow) {
    unsigned stream_shards = 0;
    for (int i = 0; i < 15; ++i) {
      const auto now = start + i * kMs;
      if (i < 5) {
        link.a.tx.add(kAdaptiveMode, pkt, now, flow);
      }
      for (const auto& shard : link.a.send(now)) {
        const auto h = link.b.header(shard);
        if (h.cls == kClassStream) {
          ++stream_shards;
          CHECK(h.m > 0);
        }
        link.b.rx.feed(shard, now, &plain, nullptr);
      }
    }
    return stream_shards;
  };
  CHECK(run_dense(kStart + 300 * kMs, 1) == 0);

  const auto retry = kStart + 11'000 * kMs;
  // 用当前关键帧样本单独提供 p≈2%, 旧的 stream 失败率不应继续挡住 RS.
  for (int i = 0; i < 60; ++i) {
    const auto now = retry + i * 10 * kMs;
    link.a.tx.add(kClassCritical, pkt, now);
    const auto shards = link.a.send(now);
    if (i != 8) {
      for (const auto& shard : shards) {
        link.b.rx.feed(shard, now, &plain, nullptr);
      }
    }
  }
  link.settle(retry + 620 * kMs);
  REQUIRE(link.a.tx.critical_ctl().loss_estimate() > 0.01);
  CHECK(run_dense(retry + 750 * kMs, 2) > 0);
}

TEST_CASE("长期运行的反馈游程越过 65535 后仍递增") {
  ga::test::SessionPair pair;
  REQUIRE(pair.ready);
  FecParams params;
  params.k = 2;
  params.max_m = 1;
  auto cfg = tunnel_config(params);
  cfg.m = 1;
  cfg.block_delay_ns = 0;
  ga::wire::BlockSender tx(pair.tx.get(), cfg);
  ga::wire::BlockReceiver rx(pair.rx.get(), cfg);
  const Datagram pkt(140, 0x5b);
  Datagram out;
  Datagrams shards;
  Feedback fb;
  auto now = kStart;
  for (int batch = 0; batch <= 256; ++batch) {
    for (int i = 0; i < 128; ++i) {
      tx.add(pkt, now);
      shards.clear();
      tx.poll(now, &shards);
      REQUIRE(shards.size() == 3);
      // 只收中间一片: 两端各有一条游程.
      rx.feed(shards[1], now, &out, nullptr);
    }
    rx.note_peer_sent_through(tx.sent_through(), 0, now);
    now += cfg.reassembly_ns;
    fb = rx.wire_feedback(now, 0, 0);
    if (batch == 255) {
      CHECK(fb.run_count == 65'536);
    }
  }
  std::array<std::uint8_t, ga::wire::kFeedbackLen> raw{};
  ga::wire::write_feedback(raw.data(), fb);
  Feedback parsed;
  REQUIRE(ga::wire::parse_feedback(raw, &parsed));
  CHECK(parsed.run_count == 65'792);
  CHECK(parsed.run_sum == parsed.run_count);
}

constexpr int kLoadStartMs = 2500;
constexpr int kLossStartMs = kLoadStartMs + 1000;
constexpr int kSpikeMs = kLoadStartMs + 63'000;
constexpr int kRecoveryMs = kLoadStartMs + 66'000;
// 有丢包的窗口最长保留 10s, 之后逐档停留, 1→0 还需 500 个干净块.
constexpr int kLoadEndMs = kRecoveryMs + 28'000;
constexpr int kRecoveryTailMs = kLoadEndMs - 2000;

std::size_t load_phase(std::int64_t elapsed_ms) {
  if (elapsed_ms < kLossStartMs) {
    return 0;
  }
  return elapsed_ms < kRecoveryMs ? 1 : 2;
}

struct AppFd {
  int fd = -1;
  ~AppFd() {
    if (fd >= 0) {
      ::close(fd);
    }
  }
};

struct MixedDirection {
  struct Phase {
    unsigned game_sent = 0;
    unsigned game_on_time = 0;
    unsigned bulk_sent = 0;
    unsigned bulk_on_time = 0;
    std::size_t game_bytes = 0;
    std::size_t bulk_bytes = 0;
    std::size_t tcp_bytes = 0;
    std::array<std::size_t, 2> parity_bytes{};
  };
  struct InFlight {
    std::int64_t ready_ns;
    bool shard;
    Datagram data;
  };
  MixedDirection(End& from, End& to, unsigned stride)
      : sender(from), receiver(to), loss_stride(stride) {}

  void enqueue(Datagram data, std::int64_t now, bool shard, bool erase) {
    // 每方向一条 2 Mbps FIFO, 单程 50ms. TCP 记录, UDP 片和反馈共用.
    const auto serial_ns = static_cast<std::int64_t>(data.size() + 28) * 4000;
    last_departure = std::max(now, last_departure) + serial_ns;
    if (!erase) {
      in_flight.push_back({last_departure + 50 * kMs, shard, std::move(data)});
    }
  }

  bool send_tcp(std::span<const std::uint8_t> data, std::int64_t now) {
    Datagram record;
    REQUIRE(sender.session->seal_as(ga::crypto::kRecordStream, data, &record));
    enqueue(std::move(record), now, false, false);
    return true;
  }

  void send_udp(std::int64_t now, int elapsed) {
    const auto phase = load_phase(elapsed);
    if (elapsed >= kLoadStartMs && elapsed < kLoadEndMs) {
      if (elapsed % 17 == 0) {
        ++phases[phase].game_sent;
        add_udp(kClassCritical, 80, now);
      }
      if (elapsed % 7 == 0) {
        ++phases[phase].bulk_sent;
        add_udp(kClassStream, 260, now);
      }
    }
    const bool lossy = phase == 1;
    for (auto& shard : sender.send(now)) {
      const auto h = receiver.header(shard);
      if (h.index >= h.k) {
        phases[phase].parity_bytes[h.cls] += shard.size();
        if (elapsed >= kRecoveryTailMs && elapsed < kLoadEndMs) {
          recovery_tail_parity_bytes += shard.size();
        }
        if (h.cls == kClassCritical && elapsed > kSpikeMs + 5 &&
            elapsed < kSpikeMs + 900) {
          critical_parity_while_congested += shard.size();
        }
      }
      bool erase = false;
      if (h.cls == kClassCritical && h.index == 0) {
        ++game_frames;
        erase = lossy && game_frames % loss_stride == 0;
      } else if (h.cls == kClassStream && h.index == 1) {
        erase = lossy && h.block_id % loss_stride == 0;
      }
      enqueue(std::move(shard), now, true, erase);
    }
  }

  void deliver(std::int64_t now, ga::proxy::TcpStreamManager& tcp) {
    receiver.rx.poll(now);
    while (!in_flight.empty() && in_flight.front().ready_ns <= now) {
      auto frame = std::move(in_flight.front());
      in_flight.pop_front();
      if (frame.shard) {
        if (receiver.rx.feed(frame.data, now, &payload, nullptr)) {
          ga::tunnel::foreach_frame(
              payload, [&](std::span<const std::uint8_t> pkt) {
                REQUIRE(pkt.size() > 8);
                const auto sent =
                    static_cast<std::int64_t>(ga::util::get_u64(pkt.data()));
                auto& phase = phases[load_phase((sent - kStart) / kMs)];
                if (pkt[8] == kClassCritical) {
                  phase.game_bytes += pkt.size();
                  phase.game_on_time += now - sent <= 80 * kMs ? 1u : 0u;
                } else {
                  phase.bulk_bytes += pkt.size();
                  phase.bulk_on_time += now - sent <= 200 * kMs ? 1u : 0u;
                }
              });
        }
      } else {
        std::uint8_t type = 0;
        const auto plain = receiver.open_record(frame.data, &type);
        if (type == ga::crypto::kRecordFeedback) {
          REQUIRE(ga::tunnel::consume_feedback(plain, receiver.tx, receiver.rx,
                                               now));
        } else {
          REQUIRE(type == ga::crypto::kRecordStream);
          tcp.on_frame(plain, now);
        }
      }
    }
  }

  End& sender;
  End& receiver;
  const unsigned loss_stride;
  std::array<Phase, 3> phases{};
  std::size_t critical_parity_while_congested = 0;
  std::size_t recovery_tail_parity_bytes = 0;

 private:
  void add_udp(std::uint8_t cls, std::size_t size, std::int64_t now) {
    Datagram pkt(size, 0x7d);
    ga::util::put_u64(pkt.data(), static_cast<std::uint64_t>(now));
    pkt[8] = cls;
    Datagram frame;
    ga::tunnel::append_frame(&frame, pkt);
    sender.tx.add(cls, frame, now);
  }

  std::int64_t last_departure = 0;
  unsigned game_frames = 0;
  std::deque<InFlight> in_flight;
  Datagram payload;
};

TEST_CASE("双向 TCP 与 UDP 持续混流: 首秒, 65 秒稳态和恢复") {
  Link link(tunnel_config({}), 1'600'000.0);
  MixedDirection up(link.a, link.b, 9);
  MixedDirection down(link.b, link.a, 13);
  ga::net::TcpListener listener;
  std::string err;
  REQUIRE(listener.listen(0, "127.0.0.1", &err));
  const auto port = listener.local_port();
  const auto addr = ga::test::loopback_addr(port);
  const std::array<std::uint8_t, 7> target{1,
                                           127,
                                           0,
                                           0,
                                           1,
                                           static_cast<std::uint8_t>(port >> 8),
                                           static_cast<std::uint8_t>(port)};
  auto now = kStart;
  ga::proxy::TcpStreamManager::Config client_config;
  client_config.link_budget = link.a.budget;
  auto server_config = client_config;
  server_config.server = true;
  server_config.link_budget = link.b.budget;
  ga::proxy::TcpStreamManager client(client_config,
                                     [&](std::span<const std::uint8_t> frame) {
                                       return up.send_tcp(frame, now);
                                     });
  ga::proxy::TcpStreamManager server(
      server_config,
      [&](std::span<const std::uint8_t> frame) {
        return down.send_tcp(frame, now);
      },
      [&](std::span<const std::uint8_t>, std::int64_t, sockaddr_storage* to) {
        *to = addr;
        return true;
      });
  int pair[2] = {-1, -1};
  REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
  AppFd client_app{pair[1]};
  AppFd server_app;
  client.link_up(now);
  server.link_up(now);
  client.on_local_forward(pair[0], target, now);

  std::array<std::uint8_t, 512> tcp_data{};
  std::array<std::uint8_t, 4096> received{};
  auto app_io = [&](const AppFd& app, bool offer) -> std::size_t {
    if (offer) {
      const auto n = ::send(app.fd, tcp_data.data(), tcp_data.size(),
                            MSG_DONTWAIT | MSG_NOSIGNAL);
      REQUIRE((n >= 0 || errno == EAGAIN));
    }
    const auto n =
        ::recv(app.fd, received.data(), received.size(), MSG_DONTWAIT);
    REQUIRE((n > 0 || (n < 0 && errno == EAGAIN)));
    return n > 0 ? static_cast<std::size_t>(n) : 0;
  };

  for (int step = 0; step < kLoadEndMs + 500; ++step) {
    now = kStart + step * kMs;
    up.deliver(now, server);
    down.deliver(now, client);
    if (server_app.fd < 0) {
      server_app.fd = listener.accept_one();
      if (server_app.fd >= 0) {
        const int one = 1;
        REQUIRE(::setsockopt(server_app.fd, IPPROTO_TCP, TCP_NODELAY, &one,
                             sizeof(one)) == 0);
      }
    }
    if (step >= kLoadStartMs && step < kLoadEndMs) {
      REQUIRE(server_app.fd >= 0);
      const auto phase = load_phase(step);
      down.phases[phase].tcp_bytes += app_io(client_app, true);
      up.phases[phase].tcp_bytes += app_io(server_app, true);
    } else if (step >= kLoadEndMs) {
      app_io(client_app, false);
      app_io(server_app, false);
    }
    if (step % 100 == 0) {
      const auto rtt = (step == kSpikeMs ? 190 : 100) * kMs;
      link.a.budget->on_rtt_sample(rtt, now);
      link.b.budget->on_rtt_sample(rtt, now);
    }
    up.send_udp(now, step);
    down.send_udp(now, step);
    if (step % 200 == 0) {
      up.enqueue(link.a.feedback(now), now, false, false);
      down.enqueue(link.b.feedback(now), now, false, false);
    }
    client.poll(now);
    server.poll(now);
    link.a.budget->tick(now);
    link.b.budget->tick(now);
  }

  constexpr std::array<double, 3> seconds{
      (kLossStartMs - kLoadStartMs) / 1000.0,
      (kRecoveryMs - kLossStartMs) / 1000.0,
      (kLoadEndMs - kRecoveryMs) / 1000.0};
  for (const auto* dir : {&up, &down}) {
    const doctest::String direction(dir == &up ? "client->server"
                                               : "server->client");
    CAPTURE(direction);
    CHECK(dir->sender.budget->probe_stats().backed_off >= 1);
    CHECK(dir->critical_parity_while_congested == 0);
    CHECK(dir->receiver.rx.stats().rx_auth_fail == 0);
    for (std::size_t i = 0; i < seconds.size(); ++i) {
      const auto& p = dir->phases[i];
      REQUIRE(p.game_sent > 0);
      REQUIRE(p.bulk_sent > 0);
      const double game_on_time =
          static_cast<double>(p.game_on_time) / p.game_sent;
      const double bulk_on_time =
          static_cast<double>(p.bulk_on_time) / p.bulk_sent;
      const double kbps = 0.008 / seconds[i];
      MESSAGE(direction, " ", seconds[i], "s: UDP critical on time ",
              p.game_on_time, "/", p.game_sent, ", goodput ",
              static_cast<double>(p.game_bytes) * kbps, " kbps; UDP stream ",
              "on time ", p.bulk_on_time, "/", p.bulk_sent, ", goodput ",
              static_cast<double>(p.bulk_bytes) * kbps, " kbps; TCP ",
              static_cast<double>(p.tcp_bytes) * kbps, " kbps; parity bytes ",
              p.parity_bytes[kClassCritical], "/",
              p.parity_bytes[kClassStream]);
      CAPTURE(i);
      CHECK(game_on_time >= (i == 1 ? 0.98 : 0.99));
      CHECK(bulk_on_time >= (i == 1 ? 0.97 : 0.99));
      CHECK(static_cast<double>(p.bulk_bytes) * kbps > 260.0);
      CHECK(static_cast<double>(p.tcp_bytes) * kbps > 500.0);
      CHECK(static_cast<double>(p.tcp_bytes) * kbps < 760.0);
    }
    CHECK(dir->phases[0].parity_bytes == std::array<std::size_t, 2>{});
    CHECK(dir->phases[1].parity_bytes[kClassCritical] > 0);
    CHECK(dir->phases[1].parity_bytes[kClassStream] > 0);
    CHECK(dir->recovery_tail_parity_bytes == 0);
    CHECK(dir->sender.tx.critical_ctl().parity() == 0);
    CHECK(dir->sender.tx.stream().parity() == 0);
  }
  CHECK(client.stats().bad_frames == 0);
  CHECK(server.stats().bad_frames == 0);
}

}  // namespace
