#pragma once

#include <poll.h>
#include <sys/socket.h>

#include <cstdint>
#include <limits>
#include <random>
#include <span>
#include <string>
#include <vector>

#include "crypto/keys.h"
#include "wire/block_link.h"
#include "wire/fec_negotiation.h"
#include "wire/link_budget.h"

namespace ga::cli {
struct TunnelArgs;
}
namespace ga::crypto {
class Session;
}
namespace ga::monitor {
class MonitorHub;
class WatchServer;
}  // namespace ga::monitor
namespace ga::net {
class Cable;
}

namespace ga::tunnel {

inline constexpr const char* kPingPrefix = "GA/1 ping ";

// 模拟重传只按实测丢包率的一半贴标签.
inline constexpr double kRetxScale = 0.5;

inline constexpr std::int64_t kNoDeadline =
    std::numeric_limits<std::int64_t>::max();
// 一次最多睡多久. 有些状态不体现在 fd 和死线上 (worker 抢占标记), 250ms 的
// 兜底让它们仍在原来直通模式的粒度内被看见.
inline constexpr int kMaxIdleWaitMs = 250;
// 主循环一轮最多连续从线缆排空的帧数. 批量处理线缆入包 (本地 socket 合并写)
// 的同时给延迟和单轮 CPU 占用一个上界; 超过后下一轮先跑本地/定时器再继续排空.
inline constexpr int kTunnelDrainMaxFrames = 32;

// 握手重传的抖动. 固定间隔重发完全相同的字节, 本身就是一条不依赖载荷
// 内容的行为指纹. 这里只改发送时刻 (150-400ms), 不改内容 — 重传必须逐字节相同.
double retry_jitter_ms(double lo, double hi);

// 客户端进程内重连的退避: 1s 起, 30s 封顶, ±20% 抖动.
// 正常建立过的会话断开后立即重连; 连续失败才退避. 纯函数便于单测.
inline constexpr int kReconnectMinMs = 1000;
inline constexpr int kReconnectMaxMs = 30000;

struct ReconnectPlan {
  int backoff_ms = 0;
  double wait_lo_ms = 0.0;
  double wait_hi_ms = 0.0;
};

ReconnectPlan next_reconnect_plan(bool prev_established,
                                  int current_backoff_ms);

// 路径身份只取对端 IP (不含端口): 客户端重连换源端口, 服务端 worker 复用,
// 但同一 IP 仍是同一条路径. 不同 IP 才重置容量估计.
std::string peer_path_key(const sockaddr_storage& addr);

// 块的公共参数. 两端必须完全一致: k/m/类别每片都带, 对不上会在接收侧被当成
// 参数自相矛盾而丢; shard_max 两端都用于校验/切块, 不一致会让一端的"合格片"
// 在另一端超长.
ga::wire::BlockConfig make_tunnel_block_config(const ga::wire::FecParams& p);
ga::wire::FecParams fec_params_from_args(const ga::cli::TunnelArgs& args);
void apply_relay_defaults(ga::cli::TunnelArgs* args);

// 密钥来源优先取文件. 命令行参数会出现在 `ps` 和 /proc/<pid>/cmdline 里.
bool load_psk(const ga::cli::TunnelArgs& args, ga::crypto::Psk* out);

ga::wire::LinkBudgetConfig budget_config(const ga::cli::TunnelArgs& args);

// ── 事件驱动的等待 ──────────────────────────────────────────────────────────
//
// 主循环把"会被等的东西"都变成 fd 交给 poll, 超时取最近的一个死线; 语义
// 不变, 有事件立刻醒, 块死线/反馈/探活仍按各自的时刻醒. 背景与实测见
// docs/DESIGN.md 的"主循环: 事件驱动, 不是轮询"一节.
void poll_add(std::vector<pollfd>* fds, int fd);
int wait_ms_until(std::int64_t deadline_ns, std::int64_t now);
std::int64_t earlier(std::int64_t a, std::int64_t b);
std::int64_t ms_to_deadline(double delta_ms, std::int64_t now);
void wait_events(std::vector<pollfd>* fds, std::int64_t deadline_ns,
                 std::int64_t now);

// 出方向丢片模拟器. 丢的是即将交给 send() 的本地 vector: 不改防火墙, 不动
// 内核队列, 不发一个字节到公网.
struct LinkSim {
  explicit LinkSim(double probability = 0.0) : p(probability) {}

  bool drop() {
    ++offered;
    if (p > 0.0 && std::uniform_real_distribution<double>(0.0, 1.0)(rng) < p) {
      ++dropped;
      return true;
    }
    return false;
  }

  double p = 0.0;
  // 固定种子: 同一组参数跑两次必须得到同一条丢包序列.
  std::mt19937_64 rng{0x9e3779b97f4a7c15ull};
  std::uint64_t offered = 0;
  std::uint64_t dropped = 0;
};

void send_frames(ga::net::Cable& cable, const sockaddr_storage& to,
                 const std::vector<std::vector<std::uint8_t>>& frames,
                 LinkSim* sim, std::string* err);
void send_shards(ga::net::Cable& cable, const sockaddr_storage& to,
                 const std::vector<ga::wire::OutFrame>& shards,
                 ga::wire::LayeredSender& tx, LinkSim* sim, std::string* err);

// 反馈走记录层而不是块层: 它的价值全在"及时", 让它先攒一个块的死线等于把
// 控制环的采样周期和块延迟绑在一起, 而这两者本该无关.
void send_feedback(ga::net::Cable& cable, const sockaddr_storage& to,
                   ga::crypto::Session* session, ga::wire::BlockReceiver* rx,
                   std::uint32_t sent_stream, std::uint32_t sent_critical,
                   std::int64_t tns, std::vector<std::uint8_t>* scratch,
                   std::string* err);

// 返回 false = 这份反馈不是合法的控制帧.
bool consume_feedback(std::span<const std::uint8_t> plain,
                      ga::wire::LayeredSender& tx, ga::wire::BlockReceiver& rx,
                      std::int64_t tns);

// 块会把多个应用包拼成一整块, 重组出来是一段拼接流. 没有边界就没法把回显
// 对回各自的 seq — 两字节大端长度, 够覆盖 1400 字节的单帧上限.
void append_frame(std::vector<std::uint8_t>* out,
                  std::span<const std::uint8_t> payload);

template <class Fn>
void foreach_frame(std::span<const std::uint8_t> whole, Fn&& fn) {
  std::size_t off = 0;
  while (off + 2 <= whole.size()) {
    const std::size_t n =
        (static_cast<std::size_t>(whole[off]) << 8) | whole[off + 1];
    if (off + 2 + n > whole.size()) {
      break;  // 畸形长度: 再往下读就是把随机字节当序号
    }
    fn(std::span<const std::uint8_t>(whole.data() + off + 2, n));
    off += 2 + n;
  }
}

// Local monitor socket is optional and observational: a bind failure is printed
// once and the tunnel continues.
void start_watch_socket(const ga::cli::TunnelArgs& args,
                        ga::monitor::MonitorHub* hub,
                        ga::monitor::WatchServer* server);

}  // namespace ga::tunnel
