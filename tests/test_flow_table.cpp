#include <cstdint>
#include <vector>

#include "doctest.h"
#include "net/flow_table.h"

using ga::net::flow_expired;
using ga::net::lru_victim;

namespace {

struct Slot {
  bool from_forward = false;
  std::uint64_t last_ns = 0;
};

auto last_used = [](const Slot& s) { return s.last_ns; };

}  // namespace

TEST_CASE("LRU: 淘汰最久没动的流") {
  std::vector<Slot> flows = {{false, 50}, {false, 10}, {false, 30}};
  auto v = lru_victim(flows.begin(), flows.end(), last_used);
  REQUIRE(v != flows.end());
  CHECK(v->last_ns == 10);
}

TEST_CASE("LRU: 静态映射流与动态流一视同仁") {
  // 静态映射流最老, 也要被选中淘汰, 没有豁免.
  std::vector<Slot> flows = {{true, 1}, {false, 50}, {false, 10}, {true, 2}};
  auto v = lru_victim(flows.begin(), flows.end(), last_used);
  REQUIRE(v != flows.end());
  CHECK(v->last_ns == 1);
  CHECK(v->from_forward);
}

TEST_CASE("LRU: 只有静态映射流时同样有淘汰对象") {
  std::vector<Slot> flows = {{true, 5}, {true, 2}};
  auto v = lru_victim(flows.begin(), flows.end(), last_used);
  REQUIRE(v != flows.end());
  CHECK(v->last_ns == 2);
}

TEST_CASE("LRU: 空表没有淘汰对象") {
  std::vector<Slot> flows;
  auto v = lru_victim(flows.begin(), flows.end(), last_used);
  CHECK(v == flows.end());
}

TEST_CASE("LRU: 淘汰的是迭代器不是值, 调用方能 erase") {
  std::vector<Slot> flows = {{false, 5}, {true, 1}, {false, 9}};
  auto v = lru_victim(flows.begin(), flows.end(), last_used);
  REQUIRE(v != flows.end());
  const auto idx = static_cast<std::size_t>(v - flows.begin());
  CHECK(idx == 1);
  flows.erase(v);
  REQUIRE(flows.size() == 2);
  CHECK(flows[0].last_ns == 5);
  CHECK(flows[1].last_ns == 9);
}

TEST_CASE("空闲 TTL: 严格大于才过期") {
  constexpr std::int64_t kTtl = 600'000'000'000LL;  // 600s
  // 刚用过, 以及恰好等于 TTL 的都不算过期: 边界上多留一个采样周期, 比提前
  // 一秒杀掉正在用的流便宜.
  CHECK_FALSE(flow_expired(0, 0, kTtl));
  CHECK_FALSE(flow_expired(kTtl, 0, kTtl));
  CHECK(flow_expired(kTtl + 1, 0, kTtl));
  // now 与 last_ns 是同一个 steady clock 的纳秒, 差值恰好 TTL 时仍不过期.
  CHECK_FALSE(flow_expired(1'000'000'000'000LL, 400'000'000'000LL, kTtl));
  CHECK(flow_expired(1'000'000'000'001LL, 400'000'000'000LL, kTtl));
}
