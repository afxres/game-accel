#include "wire/flow_density.h"

namespace ga::wire {

ByteRateMeter::ByteRateMeter() { clear(); }

void ByteRateMeter::clear() {
  idx_.fill(-1);
  bytes_.fill(0);
}

void ByteRateMeter::note(std::int64_t now_ns, std::size_t bytes) {
  const std::int64_t idx = now_ns / kBucketNs;
  const int slot = static_cast<int>(idx % kBuckets);
  if (idx_[static_cast<std::size_t>(slot)] != idx) {
    idx_[static_cast<std::size_t>(slot)] = idx;
    bytes_[static_cast<std::size_t>(slot)] = 0;
  }
  bytes_[static_cast<std::size_t>(slot)] += bytes;
}

double ByteRateMeter::rate_bps(std::int64_t now_ns) const {
  const std::int64_t cur = now_ns / kBucketNs;
  std::uint64_t sum = 0;
  for (int i = 0; i < kBuckets; ++i) {
    const std::int64_t idx = idx_[static_cast<std::size_t>(i)];
    if (idx >= 0 && idx <= cur && cur - idx < kBuckets) {
      sum += bytes_[static_cast<std::size_t>(i)];
    }
  }
  return static_cast<double>(sum) * 8.0 *
         (1e9 / static_cast<double>(kWindowNs));
}

bool FlowDensity::observe(std::int64_t now_ns, std::int64_t delay_ns) {
  const bool had_last = have_last;
  const std::int64_t gap =
      had_last ? now_ns - last_ns : static_cast<std::int64_t>(1'000'000'000);
  have_last = true;
  last_ns = now_ns;
  bool dense_flow = false;
  if (had_last && delay_ns > 0) {
    if (gap < delay_ns) {
      if (!dense_confirmed) {
        if (++dense_run >= kDenseConfirm) {
          dense_confirmed = true;
          dense_until_ns = now_ns + kDenseHoldNs;
        }
      } else if (now_ns + kDenseHoldNs > dense_until_ns) {
        dense_until_ns = now_ns + kDenseHoldNs;
      }
      dense_flow = dense_confirmed || !sparse_seen;
    } else if (dense_confirmed && now_ns <= dense_until_ns) {
      // 抖动窗内: 保持密集身份, 但不刷新截止时间.
      dense_flow = true;
    } else {
      dense_confirmed = false;
      dense_run = 0;
      sparse_seen = true;
    }
  }
  return dense_flow;
}

}  // namespace ga::wire
