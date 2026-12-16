#include <cstdint>
#include <vector>

#include "doctest.h"
#include "net/flow_table.h"

using ga::net::flow_expired;
using ga::net::kMaxPinnedFlows;
using ga::net::lru_victim;
using ga::net::pinned_admissible;

namespace {

struct Slot {
  bool pinned = false;
  std::uint64_t last_ns = 0;
};

auto is_pinned = [](const Slot& s) { return s.pinned; };
auto last_used = [](const Slot& s) { return s.last_ns; };

}  // namespace

TEST_CASE("静态流: 16 条是硬上限") {
  CHECK(kMaxPinnedFlows == 16);
  CHECK(pinned_admissible(0));
  CHECK(pinned_admissible(kMaxPinnedFlows - 1));
  CHECK_FALSE(pinned_admissible(kMaxPinnedFlows));
  CHECK_FALSE(pinned_admissible(kMaxPinnedFlows + 1));
}

TEST_CASE("LRU: 淘汰最久没动的动态流") {
  std::vector<Slot> flows = {{false, 50}, {false, 10}, {false, 30}};
  auto v = lru_victim(flows.begin(), flows.end(), is_pinned, last_used);
  REQUIRE(v != flows.end());
  CHECK(v->last_ns == 10);
}

TEST_CASE("LRU: 静态流不参与淘汰") {
  // 静态流最老, 但仍必须跳过它, 淘汰最老的动态流.
  std::vector<Slot> flows = {{true, 1}, {false, 50}, {false, 10}, {true, 2}};
  auto v = lru_victim(flows.begin(), flows.end(), is_pinned, last_used);
  REQUIRE(v != flows.end());
  CHECK(v->last_ns == 10);
}

TEST_CASE("LRU: 全是静态流时没有淘汰对象") {
  std::vector<Slot> flows = {{true, 1}, {true, 2}};
  auto v = lru_victim(flows.begin(), flows.end(), is_pinned, last_used);
  CHECK(v == flows.end());
}

TEST_CASE("LRU: 空表没有淘汰对象") {
  std::vector<Slot> flows;
  auto v = lru_victim(flows.begin(), flows.end(), is_pinned, last_used);
  CHECK(v == flows.end());
}

TEST_CASE("LRU: 淘汰的是迭代器不是值, 调用方能 erase") {
  std::vector<Slot> flows = {{false, 5}, {true, 1}, {false, 9}};
  auto v = lru_victim(flows.begin(), flows.end(), is_pinned, last_used);
  REQUIRE(v != flows.end());
  const auto idx = static_cast<std::size_t>(v - flows.begin());
  CHECK(idx == 0);
  flows.erase(v);
  REQUIRE(flows.size() == 2);
  CHECK(flows[0].pinned);
  CHECK(flows[1].last_ns == 9);
}

TEST_CASE("空闲 TTL: 严格大于才过期") {
  constexpr std::int64_t kTtl = 600'000'000'000LL;  // 600s
  // 刚用过, 以及恰好等于 TTL 的都不算过期: 边界上多留一个采样周期, 比提前
  // 一秒杀掉正在用的流便宜.
  CHECK_FALSE(flow_expired(0, 0, kTtl));
  CHECK_FALSE(flow_expired(kTtl, 0, kTtl));
  CHECK(flow_expired(kTtl + 1, 0, kTtl));
  // now 用的是 steady clock 的纳秒, last_ns 也是同一个时钟.
  // now 与 last_ns 是同一个 steady clock 的纳秒, 差值恰好 TTL 时仍不过期.
  CHECK_FALSE(flow_expired(1'000'000'000'000LL, 400'000'000'000LL, kTtl));
  CHECK(flow_expired(1'000'000'000'001LL, 400'000'000'000LL, kTtl));
}
