#include <cstdint>
#include <string_view>

#include "doctest.h"
#include "metrics/loss_monitor.h"

// 控制环与观测结算的单测.
//
// 这些用例打的全是 selftest 打不到的分支: 护栏, 成簇补偿, 迟滞, 整块全丢,
// 窗口滚动. 它们共同的失败形态是"决策照常给出, 数字看起来更好"— 不报错,
// 不崩溃, 所以只能靠断言盯住.

using ga::metrics::FecAction;
using ga::metrics::Hist;
using ga::metrics::LossMonitor;

namespace {

constexpr std::int64_t kSec = 1'000'000'000;

bool reason_has(const char* reason, std::string_view needle) {
  return std::string_view(reason).find(needle) != std::string_view::npos;
}

// 喂一份"持续"的远端样本: shards 取大到 EWMA 一步到位, blocks 取 100 让
// 停码护栏的证据量条件稳定成立.
void feed(LossMonitor* mon, double erasure, std::uint32_t blocks = 100,
          double mean_run = 0.0, std::uint32_t shards = 600, int times = 6) {
  ga::metrics::RemoteSample rs;
  rs.erasure = erasure;
  rs.shards = shards;
  rs.blocks = blocks;
  rs.mean_run = mean_run;
  for (int i = 0; i < times; ++i) {
    mon->on_remote(rs);
  }
}

}  // namespace

TEST_SUITE("loss_monitor") {
  TEST_CASE("擦除 40% 持续 32 块 → 护栏停码(kOff + paused)") {
    LossMonitor::Config mc;
    mc.k = 6;
    LossMonitor mon(mc);
    feed(&mon, 0.40);
    mon.tick(kSec);
    CHECK(mon.decision().paused);
    CHECK(mon.decision().action == FecAction::kOff);
    CHECK(reason_has(mon.decision().reason, "guard"));
  }

  TEST_CASE("停码期间 parity 与 overhead 都归零") {
    LossMonitor::Config mc;
    mc.k = 6;
    LossMonitor mon(mc);
    feed(&mon, 0.40);
    mon.tick(kSec);
    CHECK(mon.decision().parity == 0);
    CHECK(mon.decision().overhead == doctest::Approx(0.0));
  }

  TEST_CASE("擦除回落后停码到期, 护栏自动解除") {
    LossMonitor::Config mc;
    mc.k = 6;
    LossMonitor mon(mc);
    feed(&mon, 0.40);
    mon.tick(kSec);
    REQUIRE(mon.decision().paused);
    // 链路恢复: 擦除回落到 0. 护栏在停码期内仍会看一眼 — 但两条 EWMA 都已低于
    // 25%, 不再续期, 于是到期就解除, 不需要新的停码条件.
    feed(&mon, 0.0);
    mon.tick(3 * kSec + 1);
    CHECK_FALSE(mon.decision().paused);
    CHECK(mon.decision().action == FecAction::kAdaptive);
  }

  TEST_CASE("停码期内擦除仍然很高 → 每次 tick 都续期, 不会自己解除") {
    LossMonitor::Config mc;
    mc.k = 6;
    LossMonitor mon(mc);
    feed(&mon, 0.40);
    mon.tick(kSec);
    REQUIRE(mon.decision().paused);
    // 没有新样本, 擦除也没降: 到期时刻那一拍必须把停码续上, 而不是放行.
    mon.tick(3 * kSec + 1);
    CHECK(mon.decision().paused);
  }

  TEST_CASE("证据不足 32 块时不进护栏") {
    LossMonitor::Config mc;
    mc.k = 6;
    LossMonitor mon(mc);
    // 单份样本片数足够把两条 EWMA 都推过 25%, 块数却只有 10 — 被证据量卡住.
    feed(&mon, 0.40, /*blocks=*/1, /*mean_run=*/0.0, /*shards=*/60,
         /*times=*/10);
    mon.tick(kSec);
    CHECK_FALSE(mon.decision().paused);
  }

  TEST_CASE("成簇(burst_ratio > 1.8)→ 冗余按 1.5 倍上调") {
    LossMonitor::Config mc;
    mc.k = 6;
    LossMonitor mon(mc);
    // p=5% 时二项式解出 m=2; 平均游程 6 片远高于独立假设, 触发 1.5 倍补偿 → 3.
    feed(&mon, 0.05, /*blocks=*/100, /*mean_run=*/6.0);
    mon.tick(kSec);
    CHECK(mon.decision().parity == 3);
    CHECK(reason_has(mon.decision().reason, "clustered"));
  }

  TEST_CASE("冗余上限: k=6 时 parity 封顶 3(50%), 成簇补偿也压不过") {
    LossMonitor::Config mc;
    mc.k = 6;
    LossMonitor mon(mc);
    feed(&mon, 0.20);
    mon.tick(kSec);
    CHECK(mon.decision().parity == 3);
    CHECK(reason_has(mon.decision().reason, "cap"));
  }

  TEST_CASE("减冗余要过迟滞: 再悲观 20% 仍够用才降") {
    LossMonitor::Config mc;
    mc.k = 6;
    LossMonitor mon(mc);
    feed(&mon, 0.09);
    mon.tick(kSec);
    REQUIRE(mon.decision().parity == 3);
    // p 降到 6% 时二项式解是 2, 但按 7.2% 再算一档仍是 3 — 维持 3, 不降.
    feed(&mon, 0.06);
    mon.tick(2 * kSec);
    CHECK(mon.decision().parity == 3);
    CHECK(reason_has(mon.decision().reason, "hold"));
  }

  TEST_CASE("加冗余不受迟滞影响 (上升方向立即采用)") {
    LossMonitor::Config mc;
    mc.k = 6;
    LossMonitor mon(mc);
    feed(&mon, 0.03);
    mon.tick(kSec);
    REQUIRE(mon.decision().parity == 2);
    feed(&mon, 0.09);
    mon.tick(2 * kSec);
    CHECK(mon.decision().parity == 3);
    CHECK_FALSE(reason_has(mon.decision().reason, "hold"));
  }

  TEST_CASE("调整周期内重复 tick 不再改决策") {
    LossMonitor::Config mc;
    mc.k = 6;
    LossMonitor mon(mc);
    feed(&mon, 0.03);
    mon.tick(kSec);
    REQUIRE(mon.decision().parity == 2);
    // 半个周期后又来一份更烂的样本: 这一拍必须什么都不做.
    feed(&mon, 0.20);
    mon.tick(kSec + kSec / 2);
    CHECK(mon.decision().parity == 2);
  }

  TEST_CASE("整块一片未到: 记一次观测失败, 擦除率记满") {
    LossMonitor::Config mc;
    mc.k = 6;
    LossMonitor mon(mc);
    mon.resolve_missing(7, 6, 9, 0);
    const ga::metrics::Snapshot& s = mon.snapshot(kSec);
    CHECK(s.counters.blocks == 1);
    CHECK(s.counters.blocks_lost == 1);
    CHECK(s.counters.shards_erased == 9);
    CHECK(s.counters.shards_arrived == 0);
    CHECK(s.counters.data_shards_total == 6);
    CHECK(s.counters.data_shards_lost == 6);
  }

  TEST_CASE("resolve_missing 不产生 fill / recover 时间") {
    LossMonitor::Config mc;
    mc.k = 6;
    LossMonitor mon(mc);
    mon.resolve_missing(7, 6, 9, 0);
    const ga::metrics::Snapshot& s = mon.snapshot(kSec);
    CHECK(s.fill_p50_ms == doctest::Approx(0.0));
    CHECK(s.recover_p50_ms == doctest::Approx(0.0));
  }

  TEST_CASE("1s 窗口滚动: post_fec_loss 只算窗口内数据片") {
    LossMonitor::Config mc;
    mc.k = 6;
    LossMonitor mon(mc);
    mon.snapshot(kSec);  // 定窗口起点
    // 一块九片全到并交付: 数据片一个不丢.
    for (std::uint8_t i = 0; i < 9; ++i) {
      mon.on_shard(0, i, 6, 9, kSec);
    }
    mon.resolve(0, true, true, kSec);
    // 一块一片未到: 六个数据片全算丢失.
    mon.resolve_missing(1, 6, 9, kSec);
    const ga::metrics::Snapshot& s = mon.snapshot(2 * kSec + 1);
    CHECK(s.post_fec_loss == doctest::Approx(0.5));
  }

  TEST_CASE("窗口内没有数据片时不改写 post_fec_loss") {
    LossMonitor::Config mc;
    mc.k = 6;
    LossMonitor mon(mc);
    mon.snapshot(kSec);
    mon.resolve_missing(1, 6, 9, kSec);
    const ga::metrics::Snapshot& first = mon.snapshot(2 * kSec + 1);
    REQUIRE(first.post_fec_loss == doctest::Approx(1.0));
    // 下一个窗口一片数据都没有: 发布的是"没有观测", 不是"擦除率 0".
    const ga::metrics::Snapshot& second = mon.snapshot(3 * kSec + 2);
    CHECK(second.post_fec_loss == doctest::Approx(1.0));
  }

  TEST_CASE("长窗不足 100 块时不发布 observed / predicted") {
    LossMonitor::Config mc;
    mc.k = 6;
    LossMonitor mon(mc);
    mon.snapshot(kSec);
    mon.resolve_missing(1, 6, 9, kSec);  // 唯一一块, 而且是全丢
    const ga::metrics::Snapshot& s = mon.snapshot(6 * kSec + 1);
    CHECK(s.observed_fail == doctest::Approx(0.0));
    CHECK(s.predicted_fail == doctest::Approx(0.0));
  }
}

TEST_SUITE("metrics_helpers") {
  TEST_CASE("binom_ge: r=0 恒为 1, r>n 恒为 0") {
    CHECK(LossMonitor::binom_ge(6, 0, 0.3) == doctest::Approx(1.0));
    CHECK(LossMonitor::binom_ge(6, 7, 0.3) == doctest::Approx(0.0));
  }

  TEST_CASE("binom_ge: p 的两个端点") {
    CHECK(LossMonitor::binom_ge(6, 1, 0.0) == doctest::Approx(0.0));
    CHECK(LossMonitor::binom_ge(6, 1, 1.0) == doctest::Approx(1.0));
  }

  TEST_CASE("binom_ge: 与手算值一致(n=3, r=1, p=0.5 → 0.875)") {
    CHECK(LossMonitor::binom_ge(3, 1, 0.5) == doctest::Approx(0.875));
  }

  TEST_CASE("required_parity: p=0 时不加冗余") {
    CHECK(LossMonitor::required_parity(6, 0.0, 0.01) == 0);
  }

  TEST_CASE("required_parity: 目标达不到时返回 k") {
    // p 极高, 任何 m<=k 都满足不了 1% 的失块目标: 返回 k, 而不是 m=k+1.
    CHECK(LossMonitor::required_parity(6, 0.9, 0.01) == 6);
  }

  TEST_CASE("required_parity: 随 p 单调不减") {
    std::uint8_t prev = 0;
    for (int i = 0; i <= 20; ++i) {
      const double p = static_cast<double>(i) / 100.0;
      const std::uint8_t m = LossMonitor::required_parity(6, p, 0.01);
      CHECK(m >= prev);
      prev = m;
    }
  }

  TEST_CASE("Hist: 空直方图各分位返回 0") {
    Hist h;
    CHECK(h.quantile(0.0) == doctest::Approx(0.0));
    CHECK(h.quantile(0.5) == doctest::Approx(0.0));
    CHECK(h.quantile(1.0) == doctest::Approx(0.0));
  }

  TEST_CASE("Hist: 非正样本夹到基桶, reset 清空") {
    Hist h;
    h.add(0.0);  // 非正值不能进 log2
    h.add(-1.0);
    CHECK(h.total == 2);
    // 0.05ms 的桶上界约 0.06ms: 只断言落在基桶附近, 不锁死分桶细节.
    const double q = h.quantile(0.5);
    CHECK(q > 0.0);
    CHECK(q < 0.1);

    h.reset();
    CHECK(h.total == 0);
    CHECK(h.quantile(0.5) == doctest::Approx(0.0));
  }
}
