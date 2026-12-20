#include <cstdint>
#include <string>

#include "doctest.h"
#include "net/accept_gate.h"

// 多 worker 争抢同一个 SYN 的仲裁.
//
// 这段原来在 `ga selftest` 里, 只是因为 AcceptGate 定义在 main.cpp 内部,
// 测试够不着. 它是纯状态机 (时间由参数传入, 没有真时钟), 挪出来之后
// 三个抢占规则可以分别构造, 分别失败.

using ga::net::AcceptGate;
using ga::net::kPreemptAuthGraceNs;
using ga::net::kPreemptUnauthGraceNs;

namespace {

constexpr std::int64_t kT0 = 10'000'000'000LL;
constexpr const char* kPeer = "1.2.3.4:4042";

}  // namespace

TEST_SUITE("accept_gate") {
  TEST_CASE("first worker claims the SYN") {
    AcceptGate g(2);
    CHECK(g.claim(kPeer, 0, kT0));
  }

  TEST_CASE("sibling worker cannot steal within unauth grace") {
    AcceptGate g(2);
    REQUIRE(g.claim(kPeer, 0, kT0));
    CHECK_FALSE(g.claim(kPeer, 1, kT0 + 100'000'000LL));
  }

  TEST_CASE("unauthenticated slot is preempted after grace") {
    AcceptGate g(2);
    REQUIRE(g.claim(kPeer, 0, kT0));
    REQUIRE(g.claim(kPeer, 1, kT0 + kPreemptUnauthGraceNs));
    CHECK(g.is_aborted(0));
    CHECK_FALSE(g.is_aborted(1));
    // 被抢占方的 release 不能把新主人的认领一起清掉.
    g.release(0);
    CHECK_FALSE(g.claim(kPeer, 0, kT0 + kPreemptUnauthGraceNs + 1000));
  }

  TEST_CASE("active auth slot refuses preemption") {
    // 1 号在未认证宽限期后接手, 并在 3s 完成认证; 4.5s 仍在认证宽限内.
    AcceptGate g(2);
    REQUIRE(g.claim(kPeer, 0, kT0));
    REQUIRE(g.claim(kPeer, 1, kT0 + kPreemptUnauthGraceNs));
    g.mark_auth(1, kT0 + 3'000'000'000LL);
    CHECK_FALSE(g.claim(kPeer, 0, kT0 + 4'500'000'000LL));
    CHECK_FALSE(g.is_aborted(1));
  }

  TEST_CASE("stale auth slot allows preemption after auth grace") {
    AcceptGate g(2);
    REQUIRE(g.claim(kPeer, 0, kT0));
    REQUIRE(g.claim(kPeer, 1, kT0 + kPreemptUnauthGraceNs));
    g.mark_auth(1, kT0 + 3'000'000'000LL);
    CHECK(g.claim(kPeer, 0, kT0 + 3'000'000'000LL + kPreemptAuthGraceNs));
    CHECK(g.is_aborted(1));
    CHECK_FALSE(g.is_aborted(0));
  }

  TEST_CASE("unauthenticated pending slots are capped per source IP") {
    AcceptGate g(4);
    // 同一源 IP 换源端口伪造 SYN: 只能占 kMaxPendingPerIp 个未认证槽.
    CHECK(g.claim("1.2.3.4:1001", 0, kT0));
    CHECK(g.claim("1.2.3.4:1002", 1, kT0));
    CHECK_FALSE(g.claim("1.2.3.4:1003", 2, kT0));
    // 其它源 IP 不受影响.
    CHECK(g.claim("203.0.113.9:1001", 2, kT0));
    // 已认证会话不占未认证额度.
    g.mark_auth(0, kT0 + 1);
    CHECK(g.claim("1.2.3.4:1004", 3, kT0 + 2));
    // 释放一个未认证槽后恢复.
    g.release(1);
    CHECK(g.claim("1.2.3.4:1005", 1, kT0 + 3));
    // 受限的只是未认证槽: 认证过的同一源 IP 仍可再抢占/认领.
    g.mark_auth(1, kT0 + 4);
    g.mark_auth(3, kT0 + 5);
    CHECK(g.claim("1.2.3.4:1006", 2, kT0 + 6));
  }
}
