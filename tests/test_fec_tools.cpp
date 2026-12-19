#include <string>
#include <vector>

#include "doctest.h"
#include "tools/fec_tools.h"

// `ga fec-sim` 的离线验证台.
//
// 这条命令是仓库里唯一"用合成丢包轨迹量 FEC 行为"的地方, 但它的三个模式
// (单表 / 交织表 / 闭环) 以前只有人手跑过 — 改一次 block_link 的接口, 它坏了
// 也要等到某天想量数字时才发现. 这里不验数字对不对 (那是 DESIGN.md 实测数字与回归的事),
// 只钉两件事: 参数非法时必须拒绝, 合法输入必须真的跑完.

namespace {

int sim(const std::vector<std::string>& args) {
  std::vector<char*> ptrs;
  ptrs.reserve(args.size());
  for (const auto& a : args) {
    ptrs.push_back(const_cast<char*>(a.c_str()));
  }
  return ga::fec::cmd_sim(static_cast<int>(ptrs.size()), ptrs.data());
}

}  // namespace

TEST_SUITE("fec_tools") {
  TEST_CASE("cmd_sim rejects an impossible geometry before running") {
    // k=0: 编码器没有数据片可编.
    CHECK(sim({"--k", "0", "--seconds", "0.02"}) == 2);
    // 0 秒的仿真什么都量不出来, 却会打印一张全 0 的表.
    CHECK(sim({"--seconds", "0"}) == 2);
    // 分层模式的 m 是整个连续流的固定冗余, 超过总片数上限就是自相矛盾.
    CHECK(sim({"--layered", "--m", "40", "--seconds", "0.02"}) == 2);
    // 交织表里 k+m 超过 32 片, 与 block_codec 的硬上限一致.
    CHECK(sim({"--ilv-table", "--k", "15", "--m", "20", "--seconds", "0.02"}) ==
          2);
    // 闭环模式下线路速率必须大于应用速率, 否则队列只会无限增长.
    CHECK(sim({"--feedback", "--rate-kbps", "1000", "--line-kbps", "1000",
               "--seconds", "0.02"}) == 2);
  }

  TEST_CASE("cmd_sim parity table runs end to end") {
    CHECK(sim({"--seconds", "0.02", "--m", "1", "--loss", "0.1",
               "--rate-kbps", "2000", "--pkt-size", "120"}) == 0);
  }

  TEST_CASE("cmd_sim interleave table runs end to end") {
    CHECK(sim({"--ilv-table", "--seconds", "0.02", "--m", "1", "--k", "4",
               "--interleave", "2"}) == 0);
  }

  TEST_CASE("cmd_sim layered comparison runs end to end") {
    CHECK(sim({"--layered", "--seconds", "0.02", "--m", "2", "--k", "4",
               "--loss", "0.1"}) == 0);
  }

  TEST_CASE("cmd_sim closed loop runs end to end") {
    CHECK(sim({"--feedback", "--seconds", "0.02", "--k", "4", "--m0", "1",
               "--rate-kbps", "1000", "--line-kbps", "2000", "--fb-ms", "20",
               "--one-way-ms", "10"}) == 0);
  }
}
