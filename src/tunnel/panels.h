#pragma once

#include <cstddef>
#include <cstdint>

#include "net/cable.h"
#include "proxy/tcp_stream.h"
#include "tunnel/link_metrics.h"
#include "tunnel/runtime.h"
#include "wire/block_link.h"
#include "wire/link_budget.h"

namespace ga::tunnel {

// 面板字段缩写 (日志全英文, 靠缩写压宽度; 对照表见 web/glossary.json 与
// web/glossary.html): 用户真正要的那块面板: 丢包率, FEC 倍率,
// 以及"倍率为什么是这个值". 全部取自累计计数器与平滑后的观测,
// 没有一个数是本地猜的瞬时值.
void print_block_panel(const char* who, double elapsed_s,
                       ga::wire::LayeredSender* tx, ga::wire::BlockReceiver* rx,
                       const LinkSim& sim, std::int64_t tns);

// 线缆层单独一行. 和块面板分开打印: 块面板只在"块/片有变化"时才刷,
// 而链路卡死时恰恰是块数不再变化的时候 — 把线缆计数绑在块面板上,
// 正好会在最需要它的那一刻沉默.
void print_cable_panel(const char* who, const ga::net::Cable& cable,
                       const LinkMetrics& m, bool client_side);

// 进程级 CPU/RSS 周期日志 (单独一行, 每进程每个 --log-ms 周期只打一次).
// 两个值都是 --log-ms 窗口平均值; cpu 100% = 1 个核, 多线程可超过 100%.
void print_proc_panel(const char* who, double cpu_pct, std::uint64_t rss_bytes);

// 共享预算自己的面板: 只在确实有消费方 (FEC/直通中继整形或 --tcp) 时打印.
// pace 非空时追加直通中继整形器的队列丢弃计数 (直通模式没有 [FEC] 行);
// show_floss 仅在启用 TCP 消费方时为真, 否则不输出 floss 字段.
void print_link_panel(const char* who, const ga::wire::LinkBudget& budget,
                      std::int64_t now_ns,
                      const ga::wire::PaceStats* pace = nullptr,
                      bool show_floss = false);

void print_tcp_panel(const char* who,
                     const ga::proxy::TcpStreamManager::Stats& s,
                     std::size_t active, int max_streams, double rate_kbps,
                     std::uint64_t backoffs, double global_kbps,
                     std::size_t window_bytes);

}  // namespace ga::tunnel
