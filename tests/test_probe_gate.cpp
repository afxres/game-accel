#include <algorithm>
#include <cstdint>
#include <vector>

#include "doctest.h"
#include "net/probe_gate.h"

// rekey 探针配额门的语义.
//
// 关键性质: 一个垃圾包只花掉一次配额, 不会把 50ms 窗口整个锁死; 合法
// INIT 的重发间隔 (150-400ms) 远大于窗口, 窗口里还有名额就能过. 旧实现
// (每个垃圾包把下一次允许时刻推后 50ms) 会被 20 个/秒的垃圾流饿死: 合法
// INIT 总在前一个垃圾包后 50ms 内到达.

using ga::net::RekeyProbeGate;

TEST_SUITE("rekey_probe_gate") {
  TEST_CASE("allows a bounded burst per 50ms window") {
    RekeyProbeGate gate;
    const std::int64_t t0 = 1'000'000'000;
    for (unsigned i = 0; i < RekeyProbeGate::kWindowAttempts; ++i) {
      CHECK(gate.allow(t0 + static_cast<std::int64_t>(i) * 1'000'000));
    }
    // 同一个窗口里的第 K+1 次被挡; 前面的尝试没有把窗口往后推.
    CHECK_FALSE(gate.allow(t0 + 49'999'999));
    // 窗口滚到下一个 50ms, 配额恢复.
    CHECK(gate.allow(t0 + RekeyProbeGate::kWindowNs));
    CHECK(gate.allow(t0 + RekeyProbeGate::kWindowNs + 1));
  }

  TEST_CASE("one garbage packet does not lock the rest of the window") {
    RekeyProbeGate gate;
    const std::int64_t t0 = 2'000'000'000;
    CHECK(gate.allow(t0));
    // 旧实现里, 这次 20ms 后的尝试必被挡 (上一次探测后 50ms 内全拒).
    CHECK(gate.allow(t0 + 20'000'000));
  }

  TEST_CASE("20 garbage packets per second no longer starve a 150ms retry") {
    RekeyProbeGate gate;
    const std::int64_t t0 = 3'000'000'000;
    const std::int64_t horizon = 1'000'000'000;
    struct Event {
      std::int64_t t = 0;
      bool legit = false;
    };
    // 垃圾包 20 个/秒 (每 50ms 一个, 紧跟窗口边界之后); 合法 INIT 每
    // 150ms 重发一次. 旧实现下合法 INIT 每次都落在垃圾包后的 50ms 内被挡.
    std::vector<Event> events;
    for (std::int64_t t = 0; t < horizon; t += 50'000'000) {
      events.push_back(Event{t + 49'000'000, false});
    }
    for (std::int64_t t = 25'000'000; t < horizon; t += 150'000'000) {
      events.push_back(Event{t, true});
    }
    std::sort(events.begin(), events.end(),
              [](const Event& a, const Event& b) { return a.t < b.t; });

    int total_legit = 0;
    int allowed_legit = 0;
    for (const auto& e : events) {
      const bool ok = gate.allow(t0 + e.t);
      if (e.legit) {
        ++total_legit;
        if (ok) {
          ++allowed_legit;
        }
      }
    }
    CHECK(total_legit >= 6);
    CHECK(allowed_legit == total_legit);
  }

  TEST_CASE("a stale or backwards clock never wedges the gate") {
    RekeyProbeGate gate;
    const std::int64_t t0 = 4'000'000'000;
    for (unsigned i = 0; i < RekeyProbeGate::kWindowAttempts; ++i) {
      REQUIRE(gate.allow(t0));
    }
    CHECK_FALSE(gate.allow(t0 + 1));
    // 时间回退按新窗口处理, 不让门卡死在"全拒"状态.
    CHECK(gate.allow(t0 - 1));
  }
}
