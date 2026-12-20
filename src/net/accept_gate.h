#pragma once

#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace ga::net {

// ── 多客户端接入闸门 ────────────────────────────────────────────────────────
//
// 每个 worker 持一根 raw socket, 而 raw socket 的 BPF 只按端口过滤: 所有
// worker 都会看到同一个 SYN. 没有这道闸门, N 个 worker 会和同一个客户端
// 各建一条 fakeTCP 会话, 双方的 seq 空间互相打架, 表现为"客户端偶尔通,
// 服务端面板上却有两套会话".
//
// 认领按对端地址 (ip:port) 做, 释放按 worker 编号做 — worker 不需要向线缆
// 反问"我刚才接的是谁", 也就不用给 Cable 再加一个 peer() 访问器.
//
// 安全抢占规则:
// - 未通过 ga/1 认证的槽位冷却 2s 后可被新 SYN 抢占 (同一次 SYN 广播到多个
// worker 时只有第一个拿走, 2s 内不会被兄弟 worker 抢走; 但对端半途重启后能
// 快速接管).
// - 已认证会话在最近 3s 内有过认证帧 (正常 PING 每 1s 刷新一次) 不允许抢占,
// 防止伪造同四元组 SYN 踢掉活跃玩家; 对端静默消失 >3s 后允许抢占.
// - 同一源 IP 最多同时占 kMaxPendingPerIp 个**未认证**槽位: 伪造 SYN 洪泛
// (同 IP 换源端口) 只能占住有限 worker 直到 tcp_ack_timeout; 已认证会话与
// 正被本次认领顶掉的旧槽不计入. 分布式伪造源 IP 仍要靠部署侧 nftables
// SYN 限速 (见 docs/OPERATIONS.md).
//
// 单独拆成头文件/实现, 是为了能直接单测: 原先是 main.cpp 里的文件内类型,
// 测试够不着, 只能把它塞进 `ga selftest`.
inline constexpr std::int64_t kPreemptUnauthGraceNs = 2'000'000'000;
inline constexpr std::int64_t kPreemptAuthGraceNs = 3'000'000'000;
inline constexpr std::size_t kMaxPendingPerIp = 2;

class AcceptGate {
 public:
  explicit AcceptGate(int num_workers);

  // 认领一个对端. wid 是 worker 编号; 返回 false 表示"这个 SYN 不该由你接".
  bool claim(const std::string& peer, int wid, std::int64_t now_ns);

  void mark_auth(int wid, std::int64_t now_ns);
  bool is_aborted(int wid) const;
  void release(int wid);

 private:
  struct Slot {
    bool in_use = false;
    bool authenticated = false;
    std::int64_t last_auth_ns = 0;
    bool aborted = false;
    std::string ip;  // 源 IP (peer 去掉 :port), 用于同源并发上限
  };

  mutable std::mutex mu_;
  std::unordered_map<std::string, int> owners_;
  std::vector<Slot> slots_;
};

}  // namespace ga::net
