#include <cstdint>

#include "doctest.h"
#include "metrics/loss_monitor.h"

// 控制环里两个纯函数的边界, 以及直方图本身.
//
// 这些边界原来一条都没被踩到: `binom_ge` 的 r==0 / r>n 是"数学上显然"的分支,
// 直方图的空表与负值夹取也只在脏数据下才走到. 它们一旦写错, 症状是决策悄悄
// 偏向一边, 没有任何报错.

using ga::metrics::Hist;
using ga::metrics::LossMonitor;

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
