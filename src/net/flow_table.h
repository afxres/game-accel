#pragma once

#include <cstddef>
#include <cstdint>

// 多路复用流表的准入与淘汰策略.
//
// 表本身在 tunnel/client.cpp 与 tunnel/server.cpp / exit_relay.cpp (两端各一张,
// 键是流 ID), 但"谁不许进来, 该淘汰谁"是纯 策略, 抽出来是为了能单测:
// 这块一旦错, 症状是静默的 — 静态流被淘汰等于让 游戏服看到一个全新的源端口,
// 而面板上一切正常.
namespace ga::net {

// 静态流 (`--udp-forward`) 的硬上限. 两端共用: 客户端不允许建第 17 条
// (本地包丢掉并计 `over`); 服务端看到第 17 条就当成协议违规, 断开该会话.
//
// 正因为有这个上限, 64 条的流表不可能全被静态流占满, "满了只能拒新流"
// 不是合法状态 — 所以两端都没有 `full`.
inline constexpr std::size_t kMaxPinnedFlows = 16;

// 新 pinned 流能不能进: pinned_count 是当前已经在表里的 pinned 条数.
inline constexpr bool pinned_admissible(std::size_t pinned_count) {
  return pinned_count < kMaxPinnedFlows;
}

// 空闲超时的判定. LRU 只在表满时动手: 没有新流进来时, 那些出口 socket 会一直
// 绑在 --relay-bind (默认 0.0.0.0) 上, 游戏退出后也没人收 — 端口就一直对全网
// 可写. TTL 是第二道: 一段时间没有上下行就丢掉这条流.
//
// 严格大于才算过期: 恰好等于 TTL 时多留一个采样周期, 比提前一秒杀掉正在用的
// 流便宜. 两端各扫自己那张表, 判定规则必须一致 (见 docs/DESIGN.md 的
// "流表用 LRU 64, 空闲流另有 TTL"一节).
inline bool flow_expired(std::int64_t now_ns, std::uint64_t last_ns,
                         std::int64_t ttl_ns) {
  return now_ns - static_cast<std::int64_t>(last_ns) > ttl_ns;
}

// 在非 pinned 槽里挑 last_ns 最小的那个; 一个都没有时返回 end.
//
// 模板是为了客户端 (unordered_map 的值带 ingress 字段) 与服务端 (Flow 带
// pinned 字段) 共用同一套规则: 两边各写一份时, 最容易出现的就是"客户端还
// 钉着, 服务端已经把出口 socket 换掉".
template <typename Iter, typename IsPinned, typename LastUsed>
Iter lru_victim(Iter begin, Iter end, IsPinned is_pinned, LastUsed last_used) {
  Iter victim = end;
  for (Iter i = begin; i != end; ++i) {
    if (is_pinned(*i)) {
      continue;
    }
    if (victim == end || last_used(*i) < last_used(*victim)) {
      victim = i;
    }
  }
  return victim;
}

}  // namespace ga::net
