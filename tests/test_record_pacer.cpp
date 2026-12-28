#include <cstdint>
#include <memory>
#include <vector>

#include "doctest.h"
#include "fec/shard.h"
#include "wire/link_budget.h"
#include "wire/record_pacer.h"

using ga::wire::FlowDensity;
using ga::wire::LinkBudget;
using ga::wire::PaceConfig;
using ga::wire::RecordPacer;

namespace {
constexpr std::int64_t kMs = 1'000'000;
}

TEST_CASE("RecordPacer: adaptive 稀疏流直发, 密集流进 stream 并记入共享预算") {
  auto budget = std::make_shared<LinkBudget>();
  budget->configure(LinkBudget::default_config(), 0);
  RecordPacer rp;
  rp.configure(PaceConfig{}, kMs, budget, ga::fec::kAdaptiveMode);
  std::vector<std::vector<std::uint8_t>> out;

  // 60Hz 稀疏流: 每个包都按 critical 直发, 不进 udp_recent (与 FEC 路径一致).
  for (int i = 0; i < 30; ++i) {
    const std::int64_t now = (1 + i * 16) * kMs;
    rp.submit(std::vector<std::uint8_t>(100, 0x11), 7, now);
    rp.poll(now, &out);
  }
  CHECK(rp.stats().sent_frames == 30);
  CHECK(rp.stats().queued_bytes == 0);
  budget->tick(600 * kMs);
  CHECK(budget->udp_recent_bps() == doctest::Approx(0.0));
  CHECK(budget->critical_recent_bps() > 0.0);
  CHECK_FALSE(budget->udp_stream_active());
  CHECK(budget->tcp_budget_bps() == doctest::Approx(4'000'000.0 * 0.90));

  // 1ms 间隔的新流: 首包 critical, 第二个短间隔即确认密集, 走 stream 令牌桶,
  // UDP stream 进入活跃态, TCP 份额被平分为 0.45R.
  out.clear();
  rp.submit(std::vector<std::uint8_t>(100, 0x22), 8, 601 * kMs);
  rp.submit(std::vector<std::uint8_t>(100, 0x22), 8, 602 * kMs);
  CHECK(rp.stats().queued_bytes == 200);
  rp.poll(602 * kMs, &out);
  CHECK(out.size() == 2);
  CHECK(rp.stats().queued_bytes == 0);
  budget->tick(700 * kMs);
  CHECK(budget->udp_recent_bps() > 0.0);
  CHECK(budget->stream_demand_bps() > 0.0);
  CHECK(budget->udp_stream_active());
  // TCP 活跃且 UDP stream 需求很低: TCP 借走一部分闲置名义份额,
  // 但 UDP 保留探针余量, 两边上限之和不超过 usable.
  budget->set_tcp_active(true);
  CHECK(budget->tcp_budget_bps() > 4'000'000.0 * 0.45);
  CHECK(budget->tcp_budget_bps() <= 4'000'000.0 * 0.90);
  CHECK(budget->tcp_budget_bps() + budget->udp_stream_bps() <=
        doctest::Approx(4'000'000.0 * 0.90));
}

TEST_CASE("RecordPacer: 显式 stream/critical 策略覆盖, 队列超限只丢 stream") {
  auto budget = std::make_shared<LinkBudget>();
  budget->configure(LinkBudget::default_config(), 1 * kMs);
  std::vector<std::vector<std::uint8_t>> out;

  RecordPacer crit;
  crit.configure(PaceConfig{}, 1 * kMs, budget, ga::fec::kClassCritical);
  crit.submit(std::vector<std::uint8_t>(100, 0x33), 1, 1 * kMs);
  crit.poll(1 * kMs, &out);
  CHECK(out.size() == 1);  // critical 不等令牌, 即使令牌桶是空的也立刻出队.

  RecordPacer strm;
  strm.configure(PaceConfig{}, 1 * kMs, budget, ga::fec::kClassStream);
  out.clear();
  strm.submit(std::vector<std::uint8_t>(100, 0x44), 1, 1 * kMs);
  strm.poll(1 * kMs, &out);
  CHECK(out.empty());  // stream 要等令牌; 刚配置时令牌桶为空.
  CHECK(strm.stats().queued_bytes == 100);

  // 起始 4Mbps 下队列预算约 40KB, 远超 64 帧. 多出来的 stream 帧整帧丢弃.
  for (int i = 0; i < 100; ++i) {
    strm.submit(std::vector<std::uint8_t>(1400, 0x55), 2, 2 * kMs);
  }
  CHECK(strm.stats().dropped_stream > 0);
}

TEST_CASE("RecordPacer: 多路低频大包合计超过关键类预算后改走 stream 整形") {
  auto budget = std::make_shared<LinkBudget>();
  budget->configure(LinkBudget::default_config(), 0);
  RecordPacer rp;
  rp.configure(PaceConfig{}, kMs, budget, ga::fec::kAdaptiveMode);
  std::vector<std::vector<std::uint8_t>> out;
  // 12 条各自只发一包的大包流: 单看每条都是稀疏流, 合计 16.8KB 在
  // 200ms 窗口约 672kbps, 超过 4Mbps 探测下 10% 的关键类优先预算.
  for (std::uint32_t flow = 1; flow <= 12; ++flow) {
    rp.submit(std::vector<std::uint8_t>(1400, 0x55), flow, kMs);
  }
  rp.poll(kMs, &out);
  CHECK(out.size() < 12);
  CHECK(rp.stats().queued_bytes > 0);
}

TEST_CASE("RecordPacer: 流表有界, FlowDensity 只在确认后把稀疏流改判密集") {
  auto budget = std::make_shared<LinkBudget>();
  budget->configure(LinkBudget::default_config(), 0);
  RecordPacer rp;
  rp.configure(PaceConfig{}, kMs, budget, ga::fec::kAdaptiveMode);
  for (std::uint32_t flow = 1;
       flow <= static_cast<std::uint32_t>(RecordPacer::kMaxFlows + 50);
       ++flow) {
    rp.submit(std::vector<std::uint8_t>(8, 0x66), flow,
              static_cast<std::int64_t>(flow) * 20 * kMs);
  }
  CHECK(rp.flows() <= RecordPacer::kMaxFlows);

  FlowDensity d;
  // 稀疏流先发几拍, 单次快包不算密集; 连续 6 个短间隔才确认.
  CHECK_FALSE(d.observe(0, 4 * kMs));
  CHECK_FALSE(d.observe(16 * kMs, 4 * kMs));
  for (int i = 1; i <= 5; ++i) {
    CHECK_FALSE(d.observe(16 * kMs + i * kMs, 4 * kMs));
  }
  CHECK(d.observe(16 * kMs + 6 * kMs, 4 * kMs));
}
