#pragma once

#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace ga::net {

// ── 多客户端接入闸门 ────────────────────────────────────────────────────────
//
// raw socket 的 BPF 只按端口过滤, 所有 worker 都会看到同一个 SYN; 这里按
// 对端地址 (ip:port) 认领, 保证一个客户端只落到一个 worker.
//
// 抢占规则:
// - 未认证槽位冷却 kPreemptUnauthGraceNs 后可被新 SYN 抢占
// (半途重启能快速接管).
// - 已认证会话最近 kPreemptAuthGraceNs 内有过认证帧则不可抢占, 静默超过后允许.
// - 同源 IP 最多 kMaxPendingPerIp 个未认证槽位; 分布式伪造源 IP 靠部署侧
//   nftables SYN 限速 (见 docs/OPERATIONS.md 的"防火墙"一节).
//
// 拆成独立文件是为了能直接单测 (原先是 main.cpp 的内部类型, 单测够不着, 只能进
// selftest). 背景与理由见 docs/DESIGN.md 的"claim_peer 认领 +
// 必须比较源端口"一节.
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
