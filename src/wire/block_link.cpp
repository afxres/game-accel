#include "wire/block_link.h"

namespace ga::wire {

BlockConfig sanitize_block_config(BlockConfig cfg, bool* adjusted) {
  const auto mark = [&]() {
    if (adjusted != nullptr) {
      *adjusted = true;
    }
  };
  if (cfg.k < 1) {
    cfg.k = 1;
    mark();
  } else if (cfg.k > fec::kMaxDataShards) {
    cfg.k = fec::kMaxDataShards;
    mark();
  }
  const std::uint8_t room =
      static_cast<std::uint8_t>(fec::kMaxTotalShards - cfg.k);
  if (cfg.max_m > room) {
    cfg.max_m = room;
    mark();
  }
  if (cfg.m > cfg.max_m) {
    cfg.m = cfg.max_m;
    mark();
  }
  if (cfg.shard_min == 0) {
    cfg.shard_min = 1;
    mark();
  } else if (cfg.shard_min > kMaxShardBody) {
    cfg.shard_min = kMaxShardBody;
    mark();
  }
  if (cfg.shard_max < cfg.shard_min) {
    cfg.shard_max = cfg.shard_min;
    mark();
  }
  if (cfg.shard_max > kMaxShardBody) {
    cfg.shard_max = kMaxShardBody;
    mark();
  }
  const std::size_t min_fit =
      (crypto::kTagLen + 1 + static_cast<std::size_t>(cfg.k) - 1) /
      static_cast<std::size_t>(cfg.k);
  if (cfg.shard_max < min_fit) {
    cfg.shard_max = min_fit;
    mark();
  }
  if (cfg.interleave < 1) {
    cfg.interleave = 1;
    mark();
  } else if (cfg.interleave > 8) {
    cfg.interleave = 8;
    mark();
  }
  if (cfg.parity_gap_ns < 0) {
    cfg.parity_gap_ns = 0;
    mark();
  }
  return cfg;
}

}  // namespace ga::wire
