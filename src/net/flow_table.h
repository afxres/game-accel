#pragma once

#include <cstddef>
#include <cstdint>

// 多路复用流表的准入与淘汰策略.
//
// 表本身在 tunnel/client.cpp 与 tunnel/server.cpp / exit_relay.cpp (两端各一张,
// 键是流 ID), 但"表满淘汰谁"是纯策略, 抽出来是为了能单测: 这块一旦错, 症状
// 是静默的 — 淘汰错流会让游戏服看到一个全新的源端口, 而面板上一切正常.
namespace ga::net {

// 空闲超时的判定. LRU 只在表满时动手: 没有新流进来时, 那些出口 socket 会一直
// 绑在 --relay-bind4 (默认 0.0.0.0) 或回环目标的 127.0.0.1 上, 游戏退出后也
// 没人收. TTL 是第二道: 一段时间没有上下行就丢掉这条流.
//
// 严格大于才算过期: 恰好等于 TTL 时多留一个采样周期, 比提前一秒杀掉正在用的
// 流便宜. 两端各扫自己那张表, 判定规则必须一致 (见 docs/DESIGN.md 的
// "流表按 LRU 淘汰, 空闲流另有 TTL"一节).
inline bool flow_expired(std::int64_t now_ns, std::uint64_t last_ns,
                         std::int64_t ttl_ns) {
  return now_ns - static_cast<std::int64_t>(last_ns) > ttl_ns;
}

// 在全表里挑 last_ns 最小的那个; 一个都没有时返回 end.
// 静态映射 (--udp-forward) 与 SOCKS5 动态流一样参与 LRU, 没有豁免.
//
// 模板是为了客户端 (unordered_map 的值带 ingress 字段) 与服务端 (Flow 带
// loopback_bound 字段) 共用同一套规则: 两边各写一份时, 最容易出现的就是
// "客户端还留着, 服务端已经把出口 socket 换掉".
template <typename Iter, typename LastUsed>
Iter lru_victim(Iter begin, Iter end, LastUsed last_used) {
  Iter victim = end;
  for (Iter i = begin; i != end; ++i) {
    if (victim == end || last_used(*i) < last_used(*victim)) {
      victim = i;
    }
  }
  return victim;
}

}  // namespace ga::net
