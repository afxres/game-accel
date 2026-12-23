#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/crypto.h>
#include <openssl/opensslv.h>
#include <openssl/rand.h>
#include <poll.h>
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <memory>
#include <mutex>
#include <numeric>
#include <random>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <vector>

#include "carrier/raw_tcp_socket.h"
#include "carrier/tcp_header.h"
#include "carrier/tcp_state.h"
#include "crypto/handshake.h"
#include "crypto/keys.h"
#include "crypto/session.h"
#include "crypto/session_set.h"
#include "fec/block_codec.h"
#include "metrics/loss_monitor.h"
#include "monitor/hub.h"
#include "net/accept_gate.h"
#include "net/cable.h"
#include "net/flow_table.h"
#include "net/forward_spec.h"
#include "net/probe_gate.h"
#include "net/tcp_listener.h"
#include "net/udp_socket.h"
#include "proxy/socks5.h"
#include "proxy/tcp_stream.h"
#include "tools/cli.h"
#include "tools/fec_tools.h"
#include "tools/format.h"
#include "tools/watch.h"
#include "wire/block_link.h"
#include "wire/fec_negotiation.h"
#include "wire/link_budget.h"

namespace {

// 隧道参数的类型与解析/校验住在 tools/cli: 那张表同时喂解析和 --help,
// 以前 struct 默认值, if-else 解析, usage() 散文各写一遍, 加参数时忘掉
// 其中一处不会报错, 只会让 --help 悄悄变成谎话.
using ga::cli::parse_socks5_spec;
using ga::cli::parse_tunnel_args;
using ga::cli::TunnelArgs;
using ga::cli::validate_tunnel_args;

constexpr int kMaxDatagram = 1500;

// 静态映射的硬上限 (见 net/flow_table.h): 最多 16 条映射, 且一条隧道里最多
// 16 条静态流. 一条映射可以接多个本地源, 但静态流总数不能超过这个数.
//
// 两端各自检查: 客户端不允许建第 17 条 (本地包丢弃并计 `over`); 服务端看到
// 第 17 条静态流就当成协议违规, 直接断开该客户端 — 客户端自己不会产生,
// 出现即 bug 或恶用. 正因为有这个上限, 64 条的流表不可能被静态流占满,
// "满了只能拒新流"不是合法状态, 所以没有 `full`.
using ga::net::kMaxPinnedFlows;

constexpr const char* kPingPrefix = "GA/1 ping ";

// 客户端进程内重连的退避: 1s 起, 30s 封顶, ±20% 抖动 (见 cmd_tunnel_client).
// 成功建立会话后清零, 所以"业务闲时到点断开"的第一次重连是立即发生的.
constexpr int kReconnectMinMs = 1000;
constexpr int kReconnectMaxMs = 30000;

using Clock = std::chrono::steady_clock;

// 握手重传的抖动. 固定 200ms 重发完全相同的字节, 本身就是一条不依赖载荷
// 内容的行为指纹. 这里只改发送时刻, 不改内容 — 重传必须逐字节相同,
// on_init 靠"字节相等"识别重传并原样重发 RESP.
double retry_jitter_ms(double lo, double hi) {
  static thread_local std::mt19937_64 rng{std::random_device{}()};
  std::uniform_real_distribution<double> dist(lo, hi);
  return dist(rng);
}

// 路径身份只取对端 IP (不含端口): 客户端重连换源端口, 服务端 worker 复用,
// 但同一 IP 仍是同一条路径. 不同 IP 才重置容量估计.
std::string peer_path_key(const sockaddr_storage& addr) {
  char buf[INET6_ADDRSTRLEN] = {};
  if (addr.ss_family == AF_INET) {
    const auto* v4 = reinterpret_cast<const sockaddr_in*>(&addr);
    if (::inet_ntop(AF_INET, &v4->sin_addr, buf, sizeof(buf)) != nullptr) {
      return std::string(buf);
    }
  } else if (addr.ss_family == AF_INET6) {
    const auto* v6 = reinterpret_cast<const sockaddr_in6*>(&addr);
    if (::inet_ntop(AF_INET6, &v6->sin6_addr, buf, sizeof(buf)) != nullptr) {
      return std::string(buf);
    }
  }
  return ga::net::format_addr(addr);
}

int cmd_version() {
  std::printf("ga 0.0.4\n");
  std::printf("commit   %s\n", GA_GIT_REV);
  std::printf("openssl  %s\n", OpenSSL_version(OPENSSL_VERSION));
  std::printf("protocol ga/5 (psk + ephemeral x25519, chacha20-poly1305)\n");
  std::printf(
      "carriers udp, raw-faketcp (handshake + seq/ack, no retransmit)\n");
  return 0;
}

// Phase 0 smoke test: proves the socket layer gets bytes in and out, with no
// QUIC involvement. Deliberately loopback-only so nothing touches the wire.
int cmd_udp_echo(int argc, char** argv) {
  uint16_t listen_port = 0;
  std::string peer_spec;
  int count = 5;

  for (int i = 0; i < argc; ++i) {
    std::string arg = argv[i];
    if (arg == "--listen" && i + 1 < argc) {
      listen_port = static_cast<uint16_t>(std::atoi(argv[++i]));
    } else if (arg == "--peer" && i + 1 < argc) {
      peer_spec = argv[++i];
    } else if (arg == "--count" && i + 1 < argc) {
      count = std::atoi(argv[++i]);
    } else {
      std::fprintf(stderr, "unknown argument: %s\n", arg.c_str());
      return 2;
    }
  }

  ga::net::UdpSocket sock;

  if (!peer_spec.empty()) {
    sockaddr_storage peer{};
    if (!ga::net::parse_addr(peer_spec, 0, &peer)) {
      std::fprintf(stderr, "bad peer address: %s\n", peer_spec.c_str());
      return 2;
    }
    if (!sock.bind(0, "127.0.0.1")) {
      std::fprintf(stderr, "bind failed: %s\n", std::strerror(errno));
      return 1;
    }
    std::printf("client: local port %u, peer %s\n", sock.local_port(),
                ga::net::format_addr(peer).c_str());

    std::array<uint8_t, kMaxDatagram> buf{};
    int lost = 0;
    for (int seq = 0; seq < count; ++seq) {
      std::string payload = "GA/1 ping " + std::to_string(seq);
      auto t0 = Clock::now();
      ssize_t sent = sock.send(
          {reinterpret_cast<const uint8_t*>(payload.data()), payload.size()},
          peer);
      if (sent < 0) {
        std::fprintf(stderr, "send failed: %s\n", std::strerror(errno));
        return 1;
      }

      sockaddr_storage from{};
      ssize_t got = sock.recv(buf, &from, 500);
      auto t1 = Clock::now();
      if (got < 0) {
        ++lost;
        std::printf("  seq %-2d  timeout\n", seq);
        continue;
      }
      double us = std::chrono::duration<double, std::micro>(t1 - t0).count();
      std::printf("  seq %-2d  %zd bytes  %.1f us  from %s\n", seq, got, us,
                  ga::net::format_addr(from).c_str());
    }
    std::printf("done: %d sent, %d lost\n", count, lost);
    return 0;
  }

  if (listen_port == 0) {
    std::fprintf(stderr, "need --listen <port> or --peer <ip:port>\n");
    return 2;
  }
  sock.set_buffers(1 << 20, 1 << 20);
  if (!sock.bind(listen_port, "127.0.0.1")) {
    std::fprintf(stderr, "bind failed: %s\n", std::strerror(errno));
    return 1;
  }
  std::printf("server: listening on 127.0.0.1:%u (loopback only)\n",
              sock.local_port());

  std::array<uint8_t, kMaxDatagram> buf{};
  for (int served = 0; served < 64; ++served) {
    sockaddr_storage from{};
    ssize_t got = sock.recv(buf, &from, 5000);
    if (got < 0) {
      std::printf("server: idle timeout, exiting\n");
      break;
    }
    std::printf("  rx %zd bytes from %s\n", got,
                ga::net::format_addr(from).c_str());
    sock.send({buf.data(), static_cast<size_t>(got)}, from);
  }
  return 0;
}

// ---------------------------------------------------------------------------
// Phase 4: the record layer, on real UDP.
//
// 这是设计文档 §6 第一次整条跑起来的地方: PSK 握手 -> 会话密钥 -> AEAD 记录 ->
// 线上字节. 还没有 SOCKS, 还没有 FEC, 还没有线缆切换 — 那三样分别坐在这个
// 接缝的上方和下方, 而它们都不允许改变这个接缝.
//
// 端点刻意只做最少的事: 一个 UDP 套接字, 至多一个已建立会话, 至多一次进行中的
// 握手. 把"进行中的握手"和"活着的会话"分成两份状态, 是这里最重要的一条:
// 一个被重放的 INIT
// 最多让我们多做一次曲线运算, 绝不可能拆掉一条已经在跑的隧道.
// ---------------------------------------------------------------------------

// 块的公共参数. 两端必须完全一致: k/m/类别每片都带, 对不上会在接收侧被当成
// 参数自相矛盾而丢; shard_max 只在发送侧用, 但两端不一致会让一端的"合格片"
// 在另一端超长.
//
// ga/4 起这份参数不再各自配置: 客户端把策略写进握手的会话选项, 服务端按
// 回显的生效值建块层. 这里只负责"协商结果 → BlockConfig"这一步翻译.
ga::wire::BlockConfig make_tunnel_block_config(const ga::wire::FecParams& p) {
  ga::wire::BlockConfig cfg;
  cfg.k = p.k;
  // 初始倍率 0: 低丢包时行为与直通一致 (单份, 无额外发包), m 由控制环按
  // 实测丢包逐级加上去, 上限是协商的 max_m.
  cfg.m = 0;
  cfg.max_m = p.max_m;
  cfg.target_ppm = p.target_ppm;
  cfg.cls = p.cls;
  cfg.shard_max = p.shard_max;
  cfg.interleave = p.interleave;
  return cfg;
}

// 客户端的策略 → 协商请求. 服务端可能夹小某一项, 发起方以 RESP 回显为准.
ga::wire::FecParams fec_params_from_args(const TunnelArgs& args) {
  ga::wire::FecParams p;
  p.enabled = args.fec;
  p.tcp = args.tcp;
  if (args.relay_class == "stream") {
    p.cls = static_cast<std::uint8_t>(ga::fec::kClassStream);
  } else if (args.relay_class == "adaptive") {
    p.cls = ga::fec::kAdaptiveMode;
  } else {
    p.cls = static_cast<std::uint8_t>(ga::fec::kClassCritical);
  }
  p.k = static_cast<std::uint8_t>(args.fec_k);
  p.max_m = static_cast<std::uint8_t>(args.fec_m);
  p.shard_max = static_cast<std::size_t>(args.shard_max);
  p.interleave = static_cast<std::uint8_t>(args.interleave);
  p.fb_ms = static_cast<std::uint16_t>(args.fb_ms);
  // 百分比 → ppm (协议里存 ppm). 上限 10000 由 cli 校验保证, 这里只做取整.
  const double ppm = args.fec_target_pct * 10000.0 + 0.5;
  p.target_ppm = static_cast<std::uint16_t>(ppm < 1.0 ? 1.0 : ppm);
  p.crit_gap_ms = static_cast<std::uint8_t>(args.crit_gap_ms);
  return p;
}

// 中继模式的尺寸默认值.
//
// 一片必须装得下"帧长 (2) + 信封 (1+addr+2) + datagram"; k=1 (关键类) 时更严:
// 整块就是这一个帧, plain + 16 字节 tag 直接就是片体. 默认的 1200 是为探测包
// 定的 (那才几十字节), 装不下 1000 字节以上的游戏/语音包 — 而那种包会走
// LayeredSender 的"降级成流编码"路径, 能过, 但那一刻的延迟特征已经变了.
// 中继默认抬到 1427: 片上线 1427+20 = 1447 < 1448(带 TS
// 选项后的线缆单包上限). 关键类最大块 1400+16=1416 ≤ 1427, 所以 1400
// 字节的载荷仍走 k=1 副本, 不会触发 LayeredSender 的降级.
//
// 不覆盖用户显式写的 --shard-max: 那会让"我明明写了 900"变成一句谎话.
// 只在客户端生效: 服务端跟随协商结果, 它没有"自己的片长"这回事.
void apply_relay_defaults(TunnelArgs* args) {
  const bool relay_path = args->relay || args->socks5_port != 0 ||
                          !args->udp_forwards.empty() ||
                          !args->tcp_forwards.empty();
  if (relay_path && args->fec && !args->shard_max_set) {
    args->shard_max = 1427;
  }
}

// 密钥来源优先取文件. 命令行参数会出现在 `ps` 和 /proc/<pid>/cmdline 里,
// 而一条长期运行的隧道进程, 恰好就是那种"同一台机器上谁都能看到它命令行"的进程.
bool load_psk(const TunnelArgs& args, ga::crypto::Psk* out) {
  std::string text;
  if (!args.psk_file.empty()) {
    std::FILE* f = std::fopen(args.psk_file.c_str(), "r");
    if (f == nullptr) {
      std::fprintf(stderr, "cannot open psk file: %s\n", args.psk_file.c_str());
      return false;
    }
    // 密钥文件只给 owner 读: 组/其他人有任何权限都拒绝. 先 fstat 再读,
    // 不读到内容就退出; keygen --out 落盘的正是 0600, 正常路径不受影响.
    struct stat st{};
    if (::fstat(::fileno(f), &st) != 0) {
      std::fprintf(stderr, "cannot stat psk file: %s\n", args.psk_file.c_str());
      std::fclose(f);
      return false;
    }
    if ((st.st_mode & (S_IRWXG | S_IRWXO)) != 0) {
      std::fprintf(
          stderr, "psk file must be accessible by owner only (chmod 600): %s\n",
          args.psk_file.c_str());
      std::fclose(f);
      return false;
    }
    std::array<char, 256> buf{};
    const std::size_t n = std::fread(buf.data(), 1, buf.size() - 1, f);
    std::fclose(f);
    text.assign(buf.data(), n);
    ga::crypto::wipe(buf.data(), buf.size());
  } else {
    text = args.psk_hex;
  }
  bool ok = false;
  if (text.empty()) {
    std::fprintf(stderr, "need --psk-file <path>\n");
  } else if (!ga::crypto::parse_psk(text, out)) {
    std::fprintf(stderr, "psk must be exactly 32 bytes (64 hex chars)\n");
  } else {
    ok = true;
  }
  // text 是 PSK 的十六进制副本, 无论成功还是失败都要擦掉, 不能留到堆或
  // string 的栈内缓冲被复用为止.
  if (!text.empty()) {
    ga::crypto::wipe(text.data(), text.size());
  }
  return ok;
}

double now_ms() {
  return std::chrono::duration<double, std::milli>(
             Clock::now().time_since_epoch())
      .count();
}

// 块层要纳秒. 用毫秒的 double 会引入浮点误差, 而这里的比较全是"差了几纳秒"
// 这种量级 — 死线判断被舍入偏一点, 表现就是"偶发多等一个 poll 周期".
ga::wire::LinkBudgetConfig budget_config(const TunnelArgs& args) {
  auto cfg = ga::wire::LinkBudget::default_config();
  cfg.probe.max_bps = args.probe_max_kbps > 0
                          ? static_cast<double>(args.probe_max_kbps) * 1000.0
                          : 0.0;
  return cfg;
}

std::int64_t now_ns() {
  return std::chrono::duration_cast<std::chrono::nanoseconds>(
             Clock::now().time_since_epoch())
      .count();
}

// ── 事件驱动的等待 ──────────────────────────────────────────────────────────
//
// 主循环以前靠一个固定的 recv 超时空转: 中继/代理模式压到 1ms, 块模式 3ms,
// 直通 250ms. 压到 1ms 的理由是真的 — 中继回包和本地游戏包都在**别的**
// socket 上, 只有从 recv 醒来才会被看见, 轮询粒度直接变成每个包的固定延迟
// (见 docs/DESIGN.md\"轮询粒度就是固定延迟\"). 代价是空闲时每秒上千次唤醒,
// 而那条链路上一个字节都没有 — 中继模式下承载会话的 worker 稳态就有几个
// 百分点 CPU.
//
// 现在把"会被等的东西"都变成 fd 交给 poll, 超时取最近的一个死线. 语义不变:
// 有事件立刻醒, 块死线, 反馈, 探活仍按各自的时刻醒. 空闲唤醒从 1000/s 掉到
// 4/s 以下, 中继模式的实测 CPU 从几个百分点降到 jiffies 零增量.
constexpr std::int64_t kNoDeadline = std::numeric_limits<std::int64_t>::max();

// 一次最多睡多久. 有些状态不体现在 fd 和死线上 (worker 抢占标记), 250ms 的
// 兜底让它们仍在原来直通模式的粒度内被看见, 而空闲唤醒从 1000/s 掉到 4/s.
// 它是"最坏情况的响应上限", 不是轮询间隔: 有事件时根本睡不到它.
constexpr int kMaxIdleWaitMs = 250;

void poll_add(std::vector<pollfd>* fds, int fd) {
  if (fd >= 0) {
    fds->push_back(pollfd{fd, POLLIN, 0});
  }
}

// 绝对时刻 → poll 超时 (毫秒). **向上取整**: 截断会把"还剩 0.9ms"算成 0,
// 而 0 超时的 poll 只是一次空转 — 该醒的那一刻白跑一趟 (PITFALLS 1.6 是
// 同一个坑的另一个形态).
int wait_ms_until(std::int64_t deadline_ns, std::int64_t now) {
  if (deadline_ns == kNoDeadline) {
    return kMaxIdleWaitMs;
  }
  if (deadline_ns <= now) {
    return 0;
  }
  const std::int64_t ms = (deadline_ns - now + 999'999) / 1'000'000;
  return ms > kMaxIdleWaitMs ? kMaxIdleWaitMs : static_cast<int>(ms);
}

std::int64_t earlier(std::int64_t a, std::int64_t b) { return a < b ? a : b; }

// double 毫秒的"还有多久" → 绝对纳秒死线. 负数 (已经过期) 照样能算,
// wait_ms_until 会把它夹到 0.
std::int64_t ms_to_deadline(double delta_ms, std::int64_t now) {
  return now + static_cast<std::int64_t>(delta_ms * 1'000'000.0);
}

// 跑一次 poll. fd 集合每轮重建: 流表会因新建/回收而变化, 缓存一份 fd 列表
// 迟早会 poll 到一个已经关掉的数字 (EBADF, 或者更糟: 同一个数字被新 socket
// 复用, 于是醒来却读错对象).
void wait_events(std::vector<pollfd>* fds, std::int64_t deadline_ns,
                 std::int64_t now) {
  if (fds->empty()) {
    // 没有 fd 可等 (线缆还没建好时). 退化成一个纯 sleep, 至少 1ms —
    // 死线就在眼前也不能空转, 空转和不睡的区别只是烧 CPU.
    int ms = wait_ms_until(deadline_ns, now);
    if (ms <= 0) {
      ms = 1;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(ms));
    return;
  }
  ::poll(fds->data(), fds->size(), wait_ms_until(deadline_ns, now));
}

// ── 块模式的公共小件 ──────────────────────────────────────────────────────
//
// 下面这些不引入任何新机制: 首字节分流, 累计反馈, 按类对账, 都是 wire/ 里
// 已经在仿真台上验过的. 这里只负责把它们接到一个真 socket 上.

// 出方向丢片模拟器. 丢的是即将交给 send() 的本地 vector: 不改防火墙, 不动
// 内核队列, 不发一个字节到公网. 它存在的唯一理由是让 loopback 上也能验收
// "FEC 真的把丢包挡住了"以及"控制环真的会自己加冗余".
//
// 反馈帧不走这里. 累计计数器本来对丢反馈免疫, 让它也丢只是给演示多塞一个
// 变量, 还会把"控制环收敛慢"和"反馈丢了"混在一起.
struct LinkSim {
  explicit LinkSim(double probability) : p(probability) {}

  bool drop() {
    ++offered;
    if (p > 0.0 && std::uniform_real_distribution<double>(0.0, 1.0)(rng) < p) {
      ++dropped;
      return true;
    }
    return false;
  }

  double p = 0.0;
  // 固定种子: 同一组参数跑两次必须得到同一条丢包序列, 否则面板上的差值
  // 一半来自 FEC, 一半来自抽签.
  std::mt19937_64 rng{0x9e3779b97f4a7c15ull};
  std::uint64_t offered = 0;
  std::uint64_t dropped = 0;
};

void send_shards(ga::net::Cable& cable, const sockaddr_storage& to,
                 const std::vector<std::vector<uint8_t>>& shards, LinkSim* sim,
                 std::string* err) {
  for (const auto& s : shards) {
    if (sim != nullptr && sim->drop()) {
      continue;
    }
    // 超长片在 fakeTCP 下会被 emit_data 拒掉. 提前换算成一条能看懂的报错,
    // 而不是让它静默消失 — 那是"片发了但对面永远收不到"这类最难查的故障.
    //
    // 这里用 string 赋值而不是 snprintf(err->data(), err->size(), ...): 后者的
    // size() 是**当前长度不是容量**, 空串时一个字节都写不进去 (报错永远到不了
    // 调用方), 非空时又会写坏"长度 == 内容"的不变量.
    if (s.size() > cable.max_payload()) {
      *err = "shard " + std::to_string(s.size()) +
             " bytes exceeds cable payload cap " +
             std::to_string(cable.max_payload()) + " (lower --shard-max)";
      return;
    }
    cable.send(s, to, err);
  }
}

// 反馈走记录层而不是块层: 它的价值全在"及时", 让它先攒一个块的死线等于把
// 控制环的采样周期和块延迟绑在一起, 而这两者本该无关. 这是 FEEDBACK 第一次
// 真的上线缆 — 仿真台里它是内存里直接递过去的一个结构体.
void send_feedback(ga::net::Cable& cable, const sockaddr_storage& to,
                   ga::crypto::Session* session, ga::wire::BlockReceiver* rx,
                   std::int64_t tns, std::vector<uint8_t>* scratch,
                   std::string* err) {
  const ga::wire::Feedback fb = rx->feedback(tns);
  std::array<uint8_t, ga::wire::kFeedbackLen> raw{};
  ga::wire::write_feedback(raw.data(), fb);
  const std::span<const uint8_t> body(raw.data(), raw.size());
  if (session->seal_as(ga::crypto::kRecordFeedback, body, scratch)) {
    cable.send(*scratch, to, err);
  }
}

// 返回 false = 这份反馈不是合法的控制帧. 调用方据此把它当畸形帧静默丢掉,
// 不拖垮隧道 — 和认证失败同一个处置.
bool consume_feedback(std::span<const uint8_t> plain,
                      ga::wire::LayeredSender* tx, std::int64_t tns) {
  ga::wire::Feedback fb;
  if (!ga::wire::parse_feedback(plain, &fb)) {
    return false;
  }
  tx->on_feedback(fb, tns);
  return true;
}

// 块会把多个应用包拼成一整块, 重组出来是一段拼接流. 没有边界就没法把回显
// 对回各自的 seq — 而真实隧道接的本来就是"一个个 UDP 包", 边界必须存在.
// 两字节大端长度, 够覆盖 1400 字节的单帧上限.
void append_frame(std::vector<uint8_t>* out, std::span<const uint8_t> payload) {
  out->push_back(static_cast<uint8_t>((payload.size() >> 8) & 0xffu));
  out->push_back(static_cast<uint8_t>(payload.size() & 0xffu));
  out->insert(out->end(), payload.begin(), payload.end());
}

template <class Fn>
void foreach_frame(std::span<const uint8_t> whole, Fn&& fn) {
  std::size_t off = 0;
  while (off + 2 <= whole.size()) {
    const std::size_t n =
        (static_cast<std::size_t>(whole[off]) << 8) | whole[off + 1];
    if (off + 2 + n > whole.size()) {
      break;  // 畸形长度: 再往下读就是把随机字节当序号
    }
    fn(std::span<const uint8_t>(whole.data() + off + 2, n));
    off += 2 + n;
  }
}

// 对账比例反推交付块数. 反馈里带的是累计交付数, LayeredSender 只把比例留在
// observed() 里, 所以这里乘回去取整 — 仅用于显示, 不参与任何决策.
std::uint64_t delivered_of(std::uint64_t total, double loss) {
  if (total == 0) {
    return 0;
  }
  return static_cast<std::uint64_t>(static_cast<double>(total) * (1.0 - loss) +
                                    0.5);
}

// 面板字段缩写 (日志全英文, 靠缩写压宽度; 对照表见 README\"日志字段\"):
// rx 收包 dlv 交付 tx 发帧 bad 畸形 gso GRO 拆
// loss 丢包 (pre-FEC) amp 倍率 red 冗余 blkmiss 对账失块 crit 关键
// blk 出块 shard 片 fb 反馈 mchg 改 m rxblk 回向收到块 lost 丢块
// auth 认证失败 simdrop 模拟丢片 assoc 关联 flows 流 up/down 上行/下行
// noflow 无流 nores 解析失败 txfail 发送失败 hold 流攒批 gap 流间隔
// retx 被标成重传的帧 retxB 这些帧的载荷字节 dup 收到的不推进高水位的段
//
// 用户真正要的那块面板: 丢包率, FEC 倍率, 以及"倍率为什么是这个值".
// 全部取自累计计数器与平滑后的观测, 没有一个数是本地猜的瞬时值.
void print_block_panel(const char* who, double elapsed_s,
                       ga::wire::LayeredSender* tx, ga::wire::BlockReceiver* rx,
                       const LinkSim& sim, std::int64_t tns) {
  const auto& st = tx->stream().stats();
  const auto& cr = tx->critical().stats();
  const auto& snap = tx->stream().snapshot(tns);
  const auto& obs = tx->observed();
  const auto& rs = rx->stats();
  // 实测倍率直接从 BlockStats 算: 它是封块时累加的"真上线字节 / 载荷字节",
  // 含片头, tag, 填充与校验片, 不依赖观测层窗口滚动的时机.
  //
  // 必须**两类合计**. 只算连续流的话, --critical 下所有包都走关键流, 面板
  // 会显示 0.00x — 开着 4 副本却看不见倍率, 正好把用户要的那个数藏起来,
  // 而且不报任何错. 出块/片数同理, 否则纯关键流会显示 0/0.
  const std::uint64_t payload_bytes = st.payload + cr.payload;
  const std::uint64_t wire_bytes = st.wire + cr.wire;
  const double amp = payload_bytes > 0 ? static_cast<double>(wire_bytes) /
                                             static_cast<double>(payload_bytes)
                                       : 0.0;
  const std::uint8_t k = tx->stream().target_k();
  const std::uint8_t m = tx->stream().parity();
  // 关键类的档位与上限是两个数, 必须分开打: m=0/3 表示"上限够用, 现在不需要
  // 副本", 而 m=3/3 表示"已经在满档跑". 只看一个数会把这两种状态读成一样.
  const auto& ctl = tx->critical_ctl();
  const std::uint8_t cm = tx->critical().parity();
  const std::uint64_t st_ok = delivered_of(st.blocks, obs.stream_loss);
  // 关键类按"已定论"报: 块号被对端交付前沿覆盖的那些块. 用它做分母, 分子
  // 就是交付数, 差值恰好是整块全丢 — 不再有"封了还在路上"的虚账.
  const std::uint64_t cr_total = tx->critical_settled();
  const std::uint64_t cr_ok =
      obs.crit_delivered < cr_total ? obs.crit_delivered : cr_total;

  // pre-FEC 是**连续流控制环**从反馈里学到的估计. 纯 --critical 时连续流一块
  // 都没有, 这个数会是 0.00% — 不是"没丢包", 是"这条口径没有样本". 显示
  // n/a 而不是 0, 避免把"没测"读成"测出来是零". 关键流的擦除要看下面那行
  // 的\"关键 X/Y\"对账与模拟丢片数.
  char loss_str[32];
  if (st.blocks > 0) {
    std::snprintf(loss_str, sizeof(loss_str), "%5.2f%%",
                  snap.pre_fec_loss_slow * 100.0);
  } else if (tx->adaptive() && ctl.have_sample()) {
    std::snprintf(loss_str, sizeof(loss_str), "%5.2f%%",
                  ctl.loss_estimate() * 100.0);
  } else {
    std::snprintf(loss_str, sizeof(loss_str), "  n/a ");
  }

  // 两行面板的前缀必须等宽: 第一行带耗时, 第二行只补空格. 别手写空格数 —
  // 耗时过 999.9s 后 %5.1f 会变成 6 列, 手写的第二行立刻错位.
  char head1[64];
  char head2[64];
  std::snprintf(head1, sizeof(head1), "[%s FEC %5.1fs]", who, elapsed_s);
  std::snprintf(head2, sizeof(head2), "[%s FEC", who);
  const std::size_t head_used = std::strlen(head2);
  const std::size_t head_width = std::strlen(head1);
  if (head_width > head_used + 1 && head_width < sizeof(head2)) {
    std::memset(head2 + head_used, ' ', head_width - head_used - 1);
    head2[head_width - 1] = ']';
    head2[head_width] = '\0';
  }
  std::printf(
      "%s loss %s  amp %.2fx  red m=%u/%u (%.0f%%)  crit m=%u/%u  "
      "dlv %llu/%llu (blkmiss %5.2f%%)  crit %llu/%llu  hold %.2fms / gap "
      "%.2fms\n",
      head1, loss_str, amp, static_cast<unsigned>(m), static_cast<unsigned>(k),
      k > 0 ? 100.0 * static_cast<double>(m) / static_cast<double>(k) : 0.0,
      static_cast<unsigned>(cm), static_cast<unsigned>(ctl.max_parity()),
      static_cast<unsigned long long>(st_ok),
      static_cast<unsigned long long>(st.blocks), obs.stream_loss * 100.0,
      static_cast<unsigned long long>(cr_ok),
      static_cast<unsigned long long>(cr_total),
      static_cast<double>(tx->stream().hold_limit_ns()) / 1e6,
      static_cast<double>(st.gap_ns) / 1e6);
  // 第二行的 mchg 是"流/关键"两个控制环各自改了几次; rxm 是**对端**在本方向
  // 实际发的校验片数 (从片头读), 也就是面板上的下行 m.
  const auto& ps = tx->pace_stats();
  char pace_buf[24];
  ga::fmt::bitrate(ps.rate_bps / 1e6, pace_buf, sizeof(pace_buf));
  std::printf(
      "%s blk %llu / %llu shard  fb %llu (mchg %llu+%llu)  rxm %u/%u  "
      "rxblk %llu (lost %llu)  auth %llu  simdrop %llu/%llu (%.1f%%)  "
      "pace %s q %llu drop %llu/%llu bko %llu\n",
      head2, static_cast<unsigned long long>(st.blocks + cr.blocks),
      static_cast<unsigned long long>(st.shards + cr.shards),
      static_cast<unsigned long long>(st.fb_received),
      static_cast<unsigned long long>(st.parity_changes),
      static_cast<unsigned long long>(cr.parity_changes + ctl.changes()),
      static_cast<unsigned>(rs.peer_m_stream),
      static_cast<unsigned>(rs.peer_m_crit),
      static_cast<unsigned long long>(rs.rx_blocks_ok),
      static_cast<unsigned long long>(rs.rx_blocks_lost),
      static_cast<unsigned long long>(rs.rx_auth_fail),
      static_cast<unsigned long long>(sim.dropped),
      static_cast<unsigned long long>(sim.offered),
      sim.offered > 0 ? 100.0 * static_cast<double>(sim.dropped) /
                            static_cast<double>(sim.offered)
                      : 0.0,
      pace_buf, static_cast<unsigned long long>(ps.queued_bytes),
      static_cast<unsigned long long>(ps.dropped_stream),
      static_cast<unsigned long long>(ps.dropped_critical),
      static_cast<unsigned long long>(ps.backed_off));
  std::fflush(stdout);
}

// 链路健康指标: 瞬时值给 watch 快照, 日志只用窗口平均 (窗口长度 = log_ms).
struct LinkMetrics {
  double rtt_ms = -1.0;          // 最近一次 PING/PONG (快照用)
  double rtt_10s_ms = -1.0;      // 最近一个日志窗口的平均 (日志用)
  bool closs_10s_known = false;  // 关键流交付丢包 (post-FEC, 日志窗口)
  double closs_10s = 0.0;
  bool rloss_10s_known = false;  // 关键流片级丢包 (pre-FEC, 日志窗口)
  double rloss_10s = 0.0;
  // 严格全量外层包丢失率: 在片级擦除的基础上, 把"整块一片都没到"的块按 n 片
  // 补回分子和分母. 接收侧看不见那些块, 只有发送侧知道自己封过多少块.
  bool ploss_10s_known = false;
  double ploss_10s = 0.0;
  // 心跳丢包 (PING/PONG 对账, 日志窗口). 直通模式没有块层, 这是唯一能看见
  // 线缆丢包的观测; 1Hz 采样下窗口样本数随 log_ms 缩放, 分辨率有限.
  bool hbloss_10s_known = false;
  double hbloss_10s = 0.0;
  // 本端最近一个采样周期的线速 (Mbps), 按底层 IP 包字节算 (含 IP/传输层头),
  // 给 watch 快照使用. 由面板按角色映射成"上行/下行": 客户端 tx=up, 服务端
  // rx=up.
  double tx_mbps = 0.0;
  double rx_mbps = 0.0;
  // 最近一个日志窗口的平均线速 (Mbps), 日志面板的 up/down 用这一组.
  double tx_avg_mbps = 0.0;
  double rx_avg_mbps = 0.0;
};

// 日志窗口滑动窗口: 采样按 stats_ms 节拍, 窗口按 log_ms 长度. span 是
// log_ms 折算的采样间隔数 (默认 10s / 2s = 5), 用 span 个采样前的值做差分,
// 所以平均口径跟随 --log-ms 而不是写死 10 秒.
class LinkWindow {
 private:
  struct Sample {
    std::uint64_t sealed = 0;
    std::uint64_t delivered = 0;
    std::uint64_t raw_exp = 0;
    std::uint64_t raw_era = 0;
    std::uint64_t ping_sent = 0;
    std::uint64_t ping_pong = 0;
    double rtt_ms = -1.0;
    std::uint64_t tx_bytes = 0;
    std::uint64_t rx_bytes = 0;
    std::int64_t t_ns = 0;
  };

 public:
  void configure(int sample_ms, int log_ms) {
    const int per = sample_ms > 0 ? sample_ms : 2000;
    const int window = log_ms > 0 ? log_ms : 10000;
    span_ = (window + per / 2) / per;
    if (span_ < 1) {
      span_ = 1;
    }
    if (span_ > kMax - 1) {
      span_ = kMax - 1;
    }
  }

  void sample(std::uint64_t sealed, std::uint64_t delivered,
              std::uint64_t raw_exp, std::uint64_t raw_era,
              std::uint64_t ping_sent, std::uint64_t ping_pong, double rtt_ms,
              std::uint64_t tx_bytes, std::uint64_t rx_bytes,
              std::int64_t now_ns) {
    ring_[head_] = Sample{sealed,    delivered, raw_exp,  raw_era,  ping_sent,
                          ping_pong, rtt_ms,    tx_bytes, rx_bytes, now_ns};
    head_ = (head_ + 1) % kMax;
    if (count_ < kMax) {
      ++count_;
    }
  }

  bool has_span() const { return count_ > span_; }
  const Sample& current() const { return ring_[(head_ + kMax - 1) % kMax]; }
  const Sample& prev() const { return ring_[(head_ + kMax - 2) % kMax]; }
  bool has_prev() const { return count_ >= 2; }
  const Sample& base() const {
    return ring_[(head_ + kMax - 1 - span_) % kMax];
  }

  double rtt_avg() const {
    double sum = 0.0;
    int n = 0;
    for (int i = 0; i < span_ && i < count_; ++i) {
      const auto& s = ring_[(head_ + kMax - 1 - i) % kMax];
      if (s.rtt_ms >= 0.0) {
        sum += s.rtt_ms;
        ++n;
      }
    }
    return n > 0 ? sum / static_cast<double>(n) : -1.0;
  }

 private:
  // log_ms 上限 60000 / sample_ms 下限 100 = 600 个采样, 留一倍余量.
  static constexpr int kMax = 1024;
  Sample ring_[kMax]{};
  int head_ = 0;
  int count_ = 0;
  int span_ = 5;
};

// 严格全量外层包丢失率. 接收侧的片级计数器看不见"一片都没到"的块, 所以除了
// 它报回来的缺片, 还要用发送侧的封块数和对端的交付数对账, 把整块全丢的 n 片
// 补回分子和分母. 只有发送侧能算这个数: 它知道自己封过多少块.
struct LossRatio {
  bool known = false;
  double value = 0.0;  // 0.0 .. 1.0
};

LossRatio strict_packet_loss(std::uint64_t sealed, std::uint64_t delivered,
                             std::uint64_t expected, std::uint64_t erased,
                             std::uint64_t n) {
  // 交付数超过封块数只可能是对端重启后的旧反馈, 夹住即可.
  const std::uint64_t whole = sealed > delivered ? sealed - delivered : 0;
  const std::uint64_t lost = erased + n * whole;
  const std::uint64_t total = expected + n * whole;
  LossRatio r;
  r.known = total > 0;
  if (r.known) {
    r.value = static_cast<double>(lost) / static_cast<double>(total);
  }
  return r;
}

// 方向性底层数据帧丢包. 对端在 PING/PONG 里带回它累计收到的数据帧数,
// 本端拿自己的 tx_frames 对账: p = 1 - Δpeer_rx / Δown_tx.
// PING/PONG 本来就不走 FEC 块层, 所以这条口径与 FEC 开关, 有无载荷都无关;
// 整形器把心跳提到 10Hz 后, 固定按"最近 10 个回报"取窗只剩 1 秒, 连
// 2 秒的跨度下限都够不到; 所以环容量按 10Hz 算成 128 个 (约 12.8 秒),
// 窗口随实际回报跨度滑动; 对端乱序回带 (peer_rx 不增) 或样本太少时判为未知.
struct PeerFrameLoss {
  struct Report {
    std::int64_t ns = 0;
    std::uint64_t peer_rx = 0;
    std::uint64_t own_tx = 0;
  };
  static constexpr int kMax = 128;
  Report ring_[kMax]{};
  int head_ = 0;
  int count_ = 0;

  void report(std::int64_t ns, std::uint64_t peer_rx, std::uint64_t own_tx) {
    ring_[head_] = Report{ns, peer_rx, own_tx};
    head_ = (head_ + 1) % kMax;
    if (count_ < kMax) {
      ++count_;
    }
  }

  bool loss(double* out) const {
    if (count_ < 2) {
      return false;
    }
    const Report& cur = ring_[(head_ + kMax - 1) % kMax];
    const Report& old = ring_[count_ == kMax ? head_ : 0];
    if (cur.ns - old.ns < 2'000'000'000LL) {
      return false;  // 至少 2 秒, 避免 1 秒窗口的量化误差
    }
    if (cur.peer_rx <= old.peer_rx || cur.own_tx <= old.own_tx) {
      return false;  // 乱序回报或没有新帧
    }
    const std::uint64_t got = cur.peer_rx - old.peer_rx;
    const std::uint64_t sent = cur.own_tx - old.own_tx;
    if (sent < 16) {
      return false;
    }
    double p = 1.0 - static_cast<double>(got) / static_cast<double>(sent);
    if (p < 0.0) {
      p = 0.0;
    }
    if (p > 0.50) {
      // 实测丢失率封顶 50%: 极端丢包/测量异常时不能让 p 顶到 100%. 真正
      // 贴标签的比例还要再乘 kRetxScale.
      p = 0.50;
    }
    *out = p;
    return true;
  }
};

// 模拟重传只按实测丢包率的一半贴标签.
//
// 真 TCP 会重传几乎每一个丢失段, 重传比例与丢包率接近 1:1. 但这里的目标
// 只是让观察者看到"有重传且比例随丢包变化", 不是复刻 TCP 的精确计数;
// 减半后 seq 前进更平滑, 中高丢包下也不会让面板看起来像在"刷"重传.
constexpr double kRetxScale = 0.5;

// 心跳丢包: 周期 PING 的发送数与 PONG 回收数对账. 最近发出的一发可能还在
// 路上, 从分母里扣掉 — 1Hz 下不扣的话, 空载链路会长期显示 1/N 的假丢包.
LossRatio probe_loss(std::uint64_t sent, std::uint64_t pong) {
  LossRatio r;
  if (sent == 0) {
    return r;
  }
  const std::uint64_t settled = sent - 1;
  if (settled == 0) {
    return r;
  }
  const std::uint64_t ok = pong < settled ? pong : settled;
  r.known = true;
  r.value = static_cast<double>(settled - ok) / static_cast<double>(settled);
  return r;
}

// 线速换算: bytes / dt → Mbps (8 bit/byte). 时间戳取实际采样间隔, 面板被
// 事件推迟时不会把速率算高.
double ip_mbps(std::uint64_t bytes, std::int64_t dt_ns) {
  if (dt_ns <= 0) {
    return 0.0;
  }
  return static_cast<double>(bytes) * 8.0e9 /
         (static_cast<double>(dt_ns) * 1e6);
}

// 把发送侧观测, 心跳对账和日志窗口填进 LinkMetrics. 服务端与客户端共用
// 这一份, 免得两边各写一遍后口径漂移. tx 可以为空 (直通模式): 那三个块层
// 指标没有口径, 但心跳丢包照样有 — 它不吃块层, 每发一发 PING 就能对一次账.
void update_link_metrics(ga::wire::LayeredSender* tx, LinkWindow* win,
                         std::uint64_t pings_sent, std::uint64_t pongs_seen,
                         double rtt_ms, std::uint64_t tx_ip_bytes,
                         std::uint64_t rx_ip_bytes, std::int64_t now_ns,
                         LinkMetrics* m) {
  std::uint64_t sealed = 0;
  std::uint64_t delivered = 0;
  std::uint64_t crit_exp = 0;
  std::uint64_t crit_era = 0;
  std::uint64_t n = 0;
  if (tx != nullptr) {
    const auto& cr = tx->critical().stats();
    const auto& obs = tx->observed();
    if (tx->adaptive()) {
      const auto& st = tx->stream().stats();
      sealed = cr.blocks + st.blocks;
      delivered = obs.crit_delivered + delivered_of(st.blocks, obs.stream_loss);
      crit_exp = static_cast<std::uint64_t>(obs.crit_expected) +
                 static_cast<std::uint64_t>(obs.stream_expected);
      crit_era = static_cast<std::uint64_t>(obs.crit_erased) +
                 static_cast<std::uint64_t>(obs.stream_erased);
      // adaptive 的块 n 随批次变化; 用平均片数近似"整块全丢"补回口径.
      const std::uint64_t shards = cr.crit_shards + st.shards;
      n = sealed > 0
              ? std::max<std::uint64_t>((shards + sealed / 2) / sealed, 1)
              : 1;
    } else {
      sealed = cr.blocks;
      delivered = obs.crit_delivered;
      crit_exp = obs.crit_expected;
      crit_era = obs.crit_erased;
      const auto& ccfg = tx->critical().config();
      n = static_cast<std::uint64_t>(ccfg.k) +
          static_cast<std::uint64_t>(ccfg.m);
    }
  }
  win->sample(sealed, delivered, crit_exp, crit_era, pings_sent, pongs_seen,
              rtt_ms, tx_ip_bytes, rx_ip_bytes, now_ns);
  m->rtt_10s_ms = win->rtt_avg();

  // 瞬时线速用最近两个采样点算, 供 watch 快照; 日志的 up/down 用下面
  // 窗口平均. 时间戳取实际单调时钟, 面板被事件推迟时速率不会被算高.
  if (win->has_prev()) {
    const auto& cur = win->current();
    const auto& prev = win->prev();
    const std::int64_t dt_ns = cur.t_ns - prev.t_ns;
    if (dt_ns > 0) {
      m->tx_mbps = ip_mbps(cur.tx_bytes - prev.tx_bytes, dt_ns);
      m->rx_mbps = ip_mbps(cur.rx_bytes - prev.rx_bytes, dt_ns);
    }
  }

  if (!win->has_span()) {
    return;
  }
  const auto& cur = win->current();
  const auto& base = win->base();
  const std::int64_t dt_win_ns = cur.t_ns - base.t_ns;
  if (dt_win_ns > 0) {
    m->tx_avg_mbps = ip_mbps(cur.tx_bytes - base.tx_bytes, dt_win_ns);
    m->rx_avg_mbps = ip_mbps(cur.rx_bytes - base.rx_bytes, dt_win_ns);
  }
  const std::uint64_t ds = cur.sealed - base.sealed;
  std::uint64_t dd = cur.delivered - base.delivered;
  const std::uint64_t de = cur.raw_exp - base.raw_exp;
  const std::uint64_t dr = cur.raw_era - base.raw_era;
  if (dd > ds) {
    dd = ds;
  }
  if (ds >= 5) {
    m->closs_10s_known = true;
    m->closs_10s =
        100.0 * static_cast<double>(ds - dd) / static_cast<double>(ds);
  }
  if (de >= 20) {
    m->rloss_10s_known = true;
    m->rloss_10s = 100.0 * static_cast<double>(dr) / static_cast<double>(de);
  }
  const LossRatio pw = strict_packet_loss(ds, dd, de, dr, n);
  if (ds >= 5 && pw.known) {
    m->ploss_10s_known = true;
    m->ploss_10s = pw.value * 100.0;
  }
  const std::uint64_t dpi = cur.ping_sent - base.ping_sent;
  const std::uint64_t dpo = cur.ping_pong - base.ping_pong;
  // 1Hz 下默认 10 秒窗口约 10 发, 少于 5 发的窗口失去统计意义 (丢 1 发就是
  // 20%).
  if (dpi >= 5) {
    const LossRatio hp = probe_loss(dpi, dpo);
    if (hp.known) {
      m->hbloss_10s_known = true;
      m->hbloss_10s = hp.value * 100.0;
    }
  }
}

// 日志只输出日志窗口平均 rtt (窗口 = --log-ms); 瞬时值仍保留在 watch 快照里.
// instant 只作为新鲜度闸门: 5 秒没有 PONG 时整段写 -, 不展示窗口里的旧值.
void format_rtt_ms(double instant, double avg, char* out, std::size_t size) {
  if (instant < 0.0 || avg < 0.0) {
    std::snprintf(out, size, "-");
    return;
  }
  std::snprintf(out, size, "%.1fms", avg);
}

// 累计流量格式化: 1024 进制, 只保留 B/KB/MB/GB/TB 五档.
void format_bytes(std::uint64_t bytes, char* out, std::size_t size) {
  constexpr double kKb = 1024.0;
  constexpr double kMb = kKb * 1024.0;
  constexpr double kGb = kMb * 1024.0;
  constexpr double kTb = kGb * 1024.0;
  const double v = static_cast<double>(bytes);
  if (v < kKb) {
    std::snprintf(out, size, "%lluB", static_cast<unsigned long long>(bytes));
  } else if (v < kMb) {
    std::snprintf(out, size, "%.1fKB", v / kKb);
  } else if (v < kGb) {
    std::snprintf(out, size, "%.1fMB", v / kMb);
  } else if (v < kTb) {
    std::snprintf(out, size, "%.2fGB", v / kGb);
  } else {
    std::snprintf(out, size, "%.2fTB", v / kTb);
  }
}

// 单值百分比: 没有样本写 -, 有样本保留两位.
void format_pct(bool known, double pct, char* out, std::size_t size) {
  if (!known) {
    std::snprintf(out, size, "-");
    return;
  }
  std::snprintf(out, size, "%.2f%%", pct);
}

// RTT 过期: PING 每秒一次, 连续 5 次收不到 PONG 就认为没有可用的往返样本,
// 面板写 - 而不是一直挂着最后一次的旧值.
constexpr std::int64_t kRttStaleNs = 5'000'000'000;

bool rtt_is_fresh(std::int64_t now_ns, std::int64_t last_pong_ns) {
  return last_pong_ns >= 0 && now_ns - last_pong_ns <= kRttStaleNs;
}

// 线缆层单独一行. 和块面板分开打印: 块面板只在"块/片有变化"时才刷,
// 而链路卡死时恰恰是块数不再变化的时候 — 把线缆计数绑在块面板上,
// 正好会在最需要它的那一刻沉默.
void print_cable_panel(const char* who, const ga::net::Cable& cable,
                       const LinkMetrics& m, bool client_side) {
  // UDP 没有 raw socket 这一层, "收包/畸形/GRO 拆"三个数在那边恒为 0.
  // 打出来只会让人以为"一个包都没到", 所以按线缆类型分两种口径.
  if (cable.kind() == ga::net::CableKind::kFakeTcp) {
    std::printf(
        "[%s CABLE] rx %llu  dlv %llu  tx %llu  txfail %llu  bad %llu  gso "
        "%llu",
        who, static_cast<unsigned long long>(cable.rx_packets()),
        static_cast<unsigned long long>(cable.rx_frames()),
        static_cast<unsigned long long>(cable.tx_frames()),
        static_cast<unsigned long long>(cable.tx_failed()),
        static_cast<unsigned long long>(cable.rx_malformed()),
        static_cast<unsigned long long>(cable.rx_gro_split()));
  } else {
    std::printf("[%s CABLE] dlv %llu  tx %llu  txfail %llu  trunc %llu", who,
                static_cast<unsigned long long>(cable.rx_frames()),
                static_cast<unsigned long long>(cable.tx_frames()),
                static_cast<unsigned long long>(cable.tx_failed()),
                static_cast<unsigned long long>(cable.rx_truncated()));
  }
  // 上行 = 客户端→服务端, 下行 = 服务端→客户端; 服务端面板的 tx/rx 与客户端
  // 相反, 所以按角色映射, 两个面板看到的方向一致. 日志用日志窗口平均值.
  const double up_mbps = client_side ? m.tx_avg_mbps : m.rx_avg_mbps;
  const double down_mbps = client_side ? m.rx_avg_mbps : m.tx_avg_mbps;
  char up_rate[24];
  char down_rate[24];
  ga::fmt::bitrate(up_mbps, up_rate, sizeof(up_rate));
  ga::fmt::bitrate(down_mbps, down_rate, sizeof(down_rate));
  std::printf("  up %s  down %s", up_rate, down_rate);
  char up_vol[24];
  char down_vol[24];
  format_bytes(client_side ? cable.tx_ip_bytes() : cable.rx_ip_bytes(), up_vol,
               sizeof(up_vol));
  format_bytes(client_side ? cable.rx_ip_bytes() : cable.tx_ip_bytes(),
               down_vol, sizeof(down_vol));
  std::printf("  vol %s/%s", up_vol, down_vol);
  // 延迟和丢包放在同一条"链路健康"行里, log_ms 周期必打 (块面板只在计数
  // 变化时刷, 链路卡死时反而沉默). 所有平均值都按日志窗口 (--log-ms) 统计;
  // 没有样本写 -:
  //   closs 关键流交付丢包 (post-FEC)
  //   rloss 关键流片级丢包 (pre-FEC, 只含接收侧看见过的块)
  //   ploss 严格全量外层包丢失率 (pre-FEC, 含整块全丢)
  //   hbloss 心跳丢包 (PING/PONG 对账; 直通模式下前三个没有口径, 看这个)
  // rtt 只打日志窗口平均值; 瞬时与窗口明细在 `ga watch`.
  char rtt[32];
  format_rtt_ms(m.rtt_ms, m.rtt_10s_ms, rtt, sizeof(rtt));
  std::printf("  rtt %s", rtt);
  char closs[48];
  char rloss[48];
  char ploss[48];
  char hbloss[48];
  format_pct(m.closs_10s_known, m.closs_10s, closs, sizeof(closs));
  format_pct(m.rloss_10s_known, m.rloss_10s, rloss, sizeof(rloss));
  format_pct(m.ploss_10s_known, m.ploss_10s, ploss, sizeof(ploss));
  format_pct(m.hbloss_10s_known, m.hbloss_10s, hbloss, sizeof(hbloss));
  std::printf("  closs %s  rloss %s  ploss %s  hbloss %s", closs, rloss, ploss,
              hbloss);
  // 模拟重传只在真的发生过时出现. tx_retx 与对端的 rx_dups 应当接近相等
  // (差值就是重传那一帧自己又丢了); 差得远说明标签位置或高水位逻辑有问题.
  if (cable.tx_retx() != 0 || cable.rx_dups() != 0) {
    std::printf("  retx %llu  retxB %llu  dup %llu",
                static_cast<unsigned long long>(cable.tx_retx()),
                static_cast<unsigned long long>(cable.tx_retx_bytes()),
                static_cast<unsigned long long>(cable.rx_dups()));
  }
  std::printf("\n");
  std::fflush(stdout);
}

// 共享预算自己的面板: `g` 只在 `[tcp]` 出现, `pace` 只在 `[FEC]` 出现, 且
// 两者命名与单位不同, "这条路径探测到多少, 分给谁"没有一个统一的家. 这行只
// 在确实有消费方 (开了 FEC 整形或 --tcp) 时打印, 避免直通模式每拍输出一条
// 永远停在初始值的 4 Mbps.
void print_link_panel(const char* who, const ga::wire::LinkBudget& budget,
                      std::int64_t now_ns) {
  const ga::wire::LinkBudgetStats s = budget.stats(now_ns);
  char rtt_base[32] = "-";
  char thr[32] = "-";
  if (s.have_rtt) {
    std::snprintf(rtt_base, sizeof(rtt_base), "%.2fms", s.rtt_base_ms);
    std::snprintf(thr, sizeof(thr), "%.2fms", s.rtt_threshold_ms);
  }
  char loss[24] = "-";
  if (s.loss >= 0.0) {
    std::snprintf(loss, sizeof(loss), "%.1f%%", s.loss * 100.0);
  }
  const std::int64_t paused_ms = (s.paused_remaining_ns + 999'999) / 1'000'000;
  const std::int64_t cong_ms = (s.congested_remaining_ns + 999'999) / 1'000'000;
  char rate_buf[24];
  char udp_cap_buf[24];
  char udp_tx_buf[24];
  char tcp_buf[24];
  ga::fmt::bitrate(s.rate_bps / 1e6, rate_buf, sizeof(rate_buf));
  ga::fmt::bitrate(s.udp_cap_bps / 1e6, udp_cap_buf, sizeof(udp_cap_buf));
  ga::fmt::bitrate(s.udp_recent_bps / 1e6, udp_tx_buf, sizeof(udp_tx_buf));
  ga::fmt::bitrate(s.tcp_budget_bps / 1e6, tcp_buf, sizeof(tcp_buf));
  std::printf(
      "[%s][link] rate %s  bo %llu  rtt_base %s  thr %s  udp_cap %s  "
      "udp_tx %s  tcp %s  loss %s  paused %lldms  cong %lldms\n",
      who, rate_buf, static_cast<unsigned long long>(s.backed_off), rtt_base,
      thr, udp_cap_buf, udp_tx_buf, tcp_buf, loss,
      static_cast<long long>(paused_ms), static_cast<long long>(cong_ms));
  std::fflush(stdout);
}

void print_tcp_panel(const char* who,
                     const ga::proxy::TcpStreamManager::Stats& s,
                     std::size_t active, int max_streams, double rate_kbps,
                     std::uint64_t backoffs, double global_kbps,
                     std::size_t window_bytes) {
  char rate_buf[24];
  char global_buf[24];
  ga::fmt::bitrate(rate_kbps / 1000.0, rate_buf, sizeof(rate_buf));
  ga::fmt::bitrate(global_kbps / 1000.0, global_buf, sizeof(global_buf));
  std::printf(
      "[%s][tcp] streams %zu/%d  tx %llu  rx %llu  open %llu  fail %llu  "
      "timeout %llu  connfail %llu  full %llu  idle %llu  retx %llu/%llu  "
      "ack %llu  rst %llu/%llu  unk %llu  bad %llu  txsfail %llu  fderr %llu  "
      "thr %llu  rate %s  bo %llu  g %s  win %zu  fast %llu  "
      "wlim %llu\n",
      who, active, max_streams,
      static_cast<unsigned long long>(s.tx_data_bytes),
      static_cast<unsigned long long>(s.rx_data_bytes),
      static_cast<unsigned long long>(s.open_ok),
      static_cast<unsigned long long>(s.open_fail),
      static_cast<unsigned long long>(s.open_timeout),
      static_cast<unsigned long long>(s.connect_fail),
      static_cast<unsigned long long>(s.rejected_full),
      static_cast<unsigned long long>(s.idle_close),
      static_cast<unsigned long long>(s.retx_frames),
      static_cast<unsigned long long>(s.retx_bytes),
      static_cast<unsigned long long>(s.acks_sent),
      static_cast<unsigned long long>(s.reset_sent),
      static_cast<unsigned long long>(s.reset_recv),
      static_cast<unsigned long long>(s.unknown_stream),
      static_cast<unsigned long long>(s.bad_frames),
      static_cast<unsigned long long>(s.send_fail),
      static_cast<unsigned long long>(s.fd_errors),
      static_cast<unsigned long long>(s.throttle_waits), rate_buf,
      static_cast<unsigned long long>(backoffs), global_buf, window_bytes,
      static_cast<unsigned long long>(s.fast_retx),
      static_cast<unsigned long long>(s.window_limited));
  std::fflush(stdout);
}

// Local monitor socket is optional and observational: a bind failure is printed
// once and the tunnel continues. Failure must be visible, but monitoring must
// never take the data path down.
void start_watch_socket(const TunnelArgs& args, ga::monitor::MonitorHub* hub,
                        ga::monitor::WatchServer* server) {
  if (args.watch_socket.empty()) {
    return;
  }
  std::string err;
  if (!server->start(hub, args.watch_socket, &err)) {
    std::fprintf(stderr, "[monitor] disabled: %s\n", err.c_str());
    std::fflush(stderr);
    return;
  }
  std::printf("[monitor] listening on %s\n", args.watch_socket.c_str());
  std::fflush(stdout);
}

// 本地分协议线速 (Mbps): tx = 本端→隧道, rx = 隧道→本端; 与线缆 tx/rx 同向.
struct ProtoRates {
  double tcp_tx_mbps = 0.0;
  double tcp_rx_mbps = 0.0;
  double udp_tx_mbps = 0.0;
  double udp_rx_mbps = 0.0;
};

ga::monitor::SlotSnapshot make_monitor_slot(
    const ga::net::Cable& cable, const LinkMetrics& m,
    ga::proxy::TcpStreamManager* tcp_mgr, bool tcp_on, int tcp_max_streams,
    const ga::wire::LinkBudget* link_budget, ga::wire::LayeredSender* tx,
    ga::wire::BlockReceiver* rx, const ProtoRates& proto, std::int64_t tns) {
  ga::monitor::SlotSnapshot s{};
  s.active = 1;
  s.sampled_ns = tns;
  s.cable_kind = cable.kind() == ga::net::CableKind::kFakeTcp ? 1 : 0;
  s.rx_packets = cable.rx_packets();
  s.rx_frames = cable.rx_frames();
  s.tx_frames = cable.tx_frames();
  s.tx_failed = cable.tx_failed();
  s.rx_malformed = cable.rx_malformed();
  s.rx_gro_split = cable.rx_gro_split();
  s.rx_truncated = cable.rx_truncated();
  s.tx_ip_bytes = cable.tx_ip_bytes();
  s.rx_ip_bytes = cable.rx_ip_bytes();
  s.tx_mbps = m.tx_mbps;
  s.rx_mbps = m.rx_mbps;
  s.rtt_ms = m.rtt_ms;
  s.rtt_10s_ms = m.rtt_10s_ms;
  s.closs_pct = m.closs_10s_known ? m.closs_10s : -1.0;
  s.rloss_pct = m.rloss_10s_known ? m.rloss_10s : -1.0;
  s.ploss_pct = m.ploss_10s_known ? m.ploss_10s : -1.0;
  s.hbloss_pct = m.hbloss_10s_known ? m.hbloss_10s : -1.0;

  if (tcp_mgr != nullptr && tcp_on) {
    const auto& ts = tcp_mgr->stats();
    s.tcp_active = static_cast<std::uint32_t>(tcp_mgr->active_streams());
    s.tcp_max = static_cast<std::uint32_t>(tcp_max_streams);
    s.tcp_win = static_cast<std::uint32_t>(tcp_mgr->current_window_bytes());
    s.tcp_rate_kbps = tcp_mgr->effective_rate_bps() / 1000.0;
    s.tcp_g_kbps = tcp_mgr->probed_rate_bps() / 1000.0;
    s.tcp_bo = tcp_mgr->rate_backoffs();
    s.tcp_accepted = ts.accepted_connects;
    s.tcp_open = ts.open_ok;
    s.tcp_fail = ts.open_fail;
    s.tcp_timeout = ts.open_timeout;
    s.tcp_connfail = ts.connect_fail;
    s.tcp_full = ts.rejected_full;
    s.tcp_idle = ts.idle_close;
    s.tcp_tx = ts.tx_data_bytes;
    s.tcp_rx = ts.rx_data_bytes;
    s.tcp_retx_frames = ts.retx_frames;
    s.tcp_retx_bytes = ts.retx_bytes;
    s.tcp_ack = ts.acks_sent;
    s.tcp_rst_sent = ts.reset_sent;
    s.tcp_rst_recv = ts.reset_recv;
    s.tcp_unk = ts.unknown_stream;
    s.tcp_bad = ts.bad_frames;
    s.tcp_send_fail = ts.send_fail;
    s.tcp_fd_err = ts.fd_errors;
    s.tcp_thr = ts.throttle_waits;
    s.tcp_fast = ts.fast_retx;
    s.tcp_wlim = ts.window_limited;
  }

  if (link_budget != nullptr && link_budget->configured()) {
    const ga::wire::LinkBudgetStats lb = link_budget->stats(tns);
    s.link_rate_bps = lb.rate_bps;
    s.udp_cap_bps = lb.udp_cap_bps;
    s.tcp_budget_bps = lb.tcp_budget_bps;
    s.rtt_base_ms = lb.have_rtt ? lb.rtt_base_ms : -1.0;
    s.rtt_thr_ms = lb.have_rtt ? lb.rtt_threshold_ms : -1.0;
    s.loss_pct = lb.loss >= 0.0 ? lb.loss * 100.0 : -1.0;
    s.link_bo = lb.backed_off;
    s.paused_ms = (lb.paused_remaining_ns + 999'999) / 1'000'000;
    s.cong_ms = (lb.congested_remaining_ns + 999'999) / 1'000'000;
  }
  s.tcp_tx_mbps = proto.tcp_tx_mbps;
  s.tcp_rx_mbps = proto.tcp_rx_mbps;
  s.udp_tx_mbps = proto.udp_tx_mbps;
  s.udp_rx_mbps = proto.udp_rx_mbps;
  if (tx != nullptr) {
    const auto& ps = tx->pace_stats();
    s.fec_enabled = 1;
    s.blk_tx = tx->stream().stats().blocks;
    if (rx != nullptr) {
      s.blk_rx = rx->stats().rx_shards;
    }
    s.pace_mbps = ps.rate_bps / 1e6;
    s.blk_queued = ps.queued_bytes;
    s.blk_dropped = ps.dropped_stream;
  }
  return s;
}

int cmd_keygen(int argc, char** argv) {
  std::string out_path;
  for (int i = 0; i < argc; ++i) {
    const std::string arg = argv[i];
    if (arg == "--out" && i + 1 < argc) {
      out_path = argv[++i];
    } else {
      std::fprintf(stderr, "unknown argument: %s\n", arg.c_str());
      return 2;
    }
  }
  ga::crypto::Psk psk{};
  if (!ga::crypto::random_bytes(psk.data(), psk.size())) {
    std::fprintf(stderr, "rng failed\n");
    return 1;
  }
  const std::string hex = ga::crypto::psk_to_hex(psk);
  if (out_path.empty()) {
    std::printf("%s\n", hex.c_str());
    return 0;
  }
  // 0600, 且显式指定而不是事后 chmod: 事后再改权限, 中间有一个窗口期文件是
  // 全世界可读的.
  const int fd = ::open(out_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
  if (fd < 0) {
    std::fprintf(stderr, "cannot create %s: %s\n", out_path.c_str(),
                 std::strerror(errno));
    return 1;
  }
  const std::string line = hex + "\n";
  const ssize_t wrote = ::write(fd, line.data(), line.size());
  ::close(fd);
  if (wrote != static_cast<ssize_t>(line.size())) {
    std::fprintf(stderr, "short write to %s\n", out_path.c_str());
    return 1;
  }
  std::printf("wrote %s (32 bytes, hex, mode 0600)\n", out_path.c_str());
  std::printf("copy it to the peer, then delete every other copy\n");
  return 0;
}

// 探活帧载荷: 8 字节序号 + 8 字节时间戳. 只带时间戳时, 丢掉的 PING 在发起端
// 完全看不见 (没有回音和"还没回来"长得一样); 带上序号才能用 PONG 回收率算
// 心跳丢包. 序号 0 表示这不是周期采样 (rekey 确认用的 PING), 不进丢包统计.
struct Probe {
  std::uint64_t seq = 0;
  std::int64_t tns = 0;
  // 本端累计收到的数据帧数. 对端拿它和自己的 tx_frames 对账, 得到方向性
  // 数据帧丢包率; 这条口径不经过 FEC, 任意流量下都有样本.
  std::uint64_t rx_frames = 0;
};

// 探活前置声明 (定义在 server 之后, client 也要用).
void send_ping(ga::net::Cable& cable, const sockaddr_storage& to,
               ga::crypto::Session* session, const Probe& probe,
               std::vector<uint8_t>* scratch, std::string* err);
bool handle_ping(std::span<const uint8_t> plain, std::uint8_t type, Probe* out);
bool handle_pong(std::span<const uint8_t> plain, std::uint8_t type, Probe* out);
void send_pong(ga::net::Cable& cable, const sockaddr_storage& to,
               ga::crypto::Session* session, const Probe& probe,
               std::vector<uint8_t>* scratch, std::string* err);

// ── 出口中继 ────────────────────────────────────────────────────────────────
//
// 一条流一个独立 UDP socket (见下面的 Flow). 第一版是一个 socket 服务所有
// 目标: sendto (目标), 回包按 recvfrom 的源地址写回信封 — 单进程能对, 两个
// 游戏进程打同一个服务器必然串包, 因为源地址一模一样, 没有任何信息能区分.
// 分开之后"回包从哪个 socket 进来就属于哪条流", 什么都不用猜. 代价是每条流
// 一个 fd, 由 kMaxRelayFlows 的 LRU 兜住 (见 relay_flow()).
struct ExitRelay {
  struct Flow {
    ga::net::UdpSocket sock;
    std::uint64_t last_ns = 0;
    std::uint64_t up = 0;
    std::uint64_t down = 0;
    bool pinned = false;  // 静态映射: 不参与 LRU 淘汰
  };

  // 一条流一个出口 socket. 共用一个 socket 时"回包属于哪条流"只能靠源地址
  // 猜, 两个游戏进程打同一个服务器就必然串; 分开之后回包从哪个 socket 进来
  // 就是哪条流, 什么都不用猜. socket 数量由流表上限兜住 (见 kMaxRelayFlows).
  std::unordered_map<std::uint32_t, std::unique_ptr<Flow>> flows;
  std::string bind_addr;
  std::uint64_t up = 0;          // 客户端 → 目标
  std::uint64_t down = 0;        // 目标 → 客户端
  std::uint64_t malformed = 0;   // 信封解不开
  std::uint64_t truncated = 0;   // 目标回包超过 kMaxDatagram: 丢弃并计数
  std::uint64_t unresolved = 0;  // 域名解析失败
  std::uint64_t send_failed = 0;
  std::uint64_t bind_failed = 0;  // 出口 socket 建不出来
  std::uint64_t expired = 0;      // 空闲超过 --flow-ttl-ms 被回收的流
  // 客户端发了第 17 条静态流: 协议违规, 调用方断开这条会话 (见 relay_flow).
  bool pinned_limit_exceeded = false;

  struct Dns {
    sockaddr_storage addr{};
    std::int64_t expires_ns = 0;
  };
  std::unordered_map<std::string, Dns> dns;
};

// 域名缓存 60s. TTL 存在的理由不是"省一次查询", 而是**让 DNS 能变**:
// 游戏用域名做分服与负载均衡, 永久缓存会把所有玩家钉死在同一台机器上,
// 而那个现象看起来像"加速器把玩家分到了错误的区服".
constexpr std::int64_t kDnsTtlNs = 60LL * 1'000'000'000LL;
// 域名缓存上限. 过期项只在同域名再次查询时被覆盖, 不主动扫描; 对端不断换
// 域名时无上限表会一路涨. 满时先清过期项, 仍满就淘汰最早过期的一条.
constexpr std::size_t kMaxDnsCacheEntries = 256;

// 一条隧道同时承载的流数上限. 两端各自用 LRU 淘汰: 表满时挤掉最久没用的那条,
// 不管它闲了多久. LRU 单独不够 — 没有新流进来时它永远不触发, 出口 socket 就
// 一直挂在 --relay-bind 上, 所以另有一道空闲 TTL(--flow-ttl-ms). TTL 必须放宽
// 到分钟级: 挂机/过场几分钟不出包是常态, 回收后的第一个包会重建流, 换掉源端口,
// 游戏服看到的是新连接. 静态映射的流不参与 LRU (见 kFlowIdPinned), 但同样受
// TTL 约束 — 长期不用的固定映射没有保留价值.
constexpr std::uint32_t kMaxRelayFlows = 64;

// 目标是回环时出口 socket 的绑定地址. 静态映射的目标由配置固定, 常见的就是
// 127.0.0.1, 而绑 0.0.0.0 会让这个随机端口对整个网络可写: 任何外来包都会被
// 当成"目标的回包"塞回隧道. 目标既然只在 lo 上, 收窄到回环是零代价的.
constexpr const char* kRelayLoopbackBind = "127.0.0.1";

bool is_loopback_addr(const sockaddr_storage& ss) {
  const auto* v4 = reinterpret_cast<const sockaddr_in*>(&ss);
  return v4->sin_family == AF_INET &&
         (ntohl(v4->sin_addr.s_addr) & 0xff000000u) == 0x7f000000u;
}

// target 只在新建流时用到: 静态流 (pinned) 的目标由映射固定, 可以据此把
// 绑定地址收窄到回环; 动态流的目标会随同一个客户端来源地址变 (SOCKS5 UDP
// 一条流可能先后打多个目标), 绑死回环会让后续的公网包发不出去, 所以照旧
// 绑 --relay-bind. 已存在的流不重绑, 见下面的 find 分支.
ExitRelay::Flow* relay_flow(ExitRelay* r, std::uint32_t id,
                            const sockaddr_storage* target,
                            std::int64_t now_ns) {
  // 最高位是"静态映射"标记, 不属于流 ID 本身: 键, 回程 ID 都用去掉标记的值.
  const bool pinned = ga::proxy::flow_id_is_pinned(id);
  const std::uint32_t base = ga::proxy::flow_id_base(id);
  if (base == 0) {
    ++r->malformed;
    return nullptr;
  }
  auto it = r->flows.find(base);
  if (it != r->flows.end()) {
    it->second->last_ns = now_ns;
    if (pinned) {
      it->second->pinned = true;
    }
    return it->second.get();
  }
  if (pinned) {
    // 静态流硬上限. 到了还来新的 = 客户端违约 (它自己不该产生), 不是可以
    // 优雅拒绝的"表满": 置位让调用方断开这条会话.
    std::size_t pinned_flows = 0;
    for (const auto& entry : r->flows) {
      if (entry.second->pinned) {
        ++pinned_flows;
      }
    }
    if (!ga::net::pinned_admissible(pinned_flows)) {
      r->pinned_limit_exceeded = true;
      return nullptr;
    }
  }
  if (r->flows.size() >= kMaxRelayFlows) {
    // 静态映射的流不参与淘汰: 换掉它等于让游戏服看到一个全新的源端口,
    // 而客户端那条流还钉在原位. 静态流有 16 条硬上限, 所以动态流总能找到
    // 淘汰对象.
    auto victim = ga::net::lru_victim(
        r->flows.begin(), r->flows.end(),
        [](const auto& entry) { return entry.second->pinned; },
        [](const auto& entry) { return entry.second->last_ns; });
    r->flows.erase(victim);
  }
  auto f = std::make_unique<ExitRelay::Flow>();
  const bool loopback_target =
      pinned && target != nullptr && is_loopback_addr(*target);
  if (!f->sock.bind(0, loopback_target ? kRelayLoopbackBind : r->bind_addr)) {
    ++r->bind_failed;
    return nullptr;
  }
  f->sock.set_buffers(1 << 20, 1 << 20);
  f->last_ns = now_ns;
  f->pinned = pinned;
  auto* out = f.get();
  r->flows.emplace(base, std::move(f));
  return out;
}

// 空闲回收. 和 LRU 是两回事: LRU 是"表满了, 挤掉最久没用的", 只在有新流进来
// 时发生; 没有新流时旧条目永远留着, 端口也就一直开着. TTL 收掉的是"游戏已经
// 退出, 只是没人再建新流"这种残留.
//
// 代价会以"游戏卡一下"的形式出现: 静默超过 TTL 的流被删后, 下一个包重建的是
// 一条新流 (新出口端口, 新源地址), 游戏服看到的是新连接. 所以 TTL 只能当清理,
// 不能当安全边界 — 窗口内的包仍然可以被伪造 (见 docs/DESIGN.md 的流表一节).
std::size_t expire_flows(ExitRelay* r, std::int64_t now_ns,
                         std::int64_t ttl_ns) {
  std::size_t dropped = 0;
  for (auto it = r->flows.begin(); it != r->flows.end();) {
    if (ga::net::flow_expired(now_ns, it->second->last_ns, ttl_ns)) {
      it = r->flows.erase(it);
      ++dropped;
    } else {
      ++it;
    }
  }
  r->expired += dropped;
  return dropped;
}

// 信封里的地址 → 可直接 sendto 的 sockaddr.
//
// 域名在这里解析 (解析属于出口侧, 见 proxy/socks5.h 的理由). 缓存未命中时
// 会阻塞一个 DNS 往返 — 这是全链路唯一的阻塞点, 也是最该被知道的一处代价:
// IP 目标完全不受影响, 域名目标只在 TTL 过期后的第一个包上付出它.
void dns_cache_store(ExitRelay* r, const std::string& host,
                     const sockaddr_storage& addr, std::int64_t now_ns) {
  ExitRelay::Dns entry;
  entry.addr = addr;
  entry.expires_ns = now_ns + kDnsTtlNs;
  if (r->dns.find(host) == r->dns.end() &&
      r->dns.size() >= kMaxDnsCacheEntries) {
    for (auto it = r->dns.begin(); it != r->dns.end();) {
      if (it->second.expires_ns <= now_ns) {
        it = r->dns.erase(it);
      } else {
        ++it;
      }
    }
    while (r->dns.size() >= kMaxDnsCacheEntries) {
      auto victim = r->dns.begin();
      for (auto it = r->dns.begin(); it != r->dns.end(); ++it) {
        if (it->second.expires_ns < victim->second.expires_ns) {
          victim = it;
        }
      }
      r->dns.erase(victim);
    }
  }
  r->dns.insert_or_assign(host, entry);
}

bool relay_target(ExitRelay* r, const ga::proxy::Envelope& e, std::int64_t tns,
                  sockaddr_storage* out) {
  if (e.atyp == ga::proxy::kAtypIpv4 || e.atyp == ga::proxy::kAtypIpv6) {
    return ga::proxy::envelope_addr_to_sockaddr(e.atyp, e.addr, e.port, out);
  }
  if (e.atyp != ga::proxy::kAtypDomain) {
    return false;
  }
  const std::string host = ga::proxy::domain_of(e.addr);
  if (host.empty()) {
    return false;
  }
  auto it = r->dns.find(host);
  if (it == r->dns.end() || it->second.expires_ns <= tns) {
    sockaddr_storage resolved{};
    if (!ga::proxy::resolve_domain(host, 0, &resolved)) {
      ++r->unresolved;
      return false;
    }
    dns_cache_store(r, host, resolved, tns);
    *out = resolved;
  } else {
    *out = it->second.addr;
  }
  reinterpret_cast<sockaddr_in*>(out)->sin_port = htons(e.port);
  return true;
}

// 多客户端接入闸门: 类型与抢占规则见 net/accept_gate.h. 拆出去是为了能单测 —
// 它原先只存在于这个文件里, 测试够不着, 只能塞进 `ga selftest`.
// 服务端等最终 ACK 的窗口. 2s 足够覆盖客户端收到 SYN|ACK 后立即回 ACK 的
// 正常路径; 缩短占位时间, 降低伪造 SYN 占满 worker 池的成本 (公网仍建议在
// 入向端口加 SYN 限速, 见 docs/OPERATIONS.md).
constexpr int kServerTcpAckTimeoutMs = 2000;
constexpr std::int64_t kPreAuthTimeoutMs = 5000;
using ga::net::AcceptGate;

// 一个 worker 这一轮的结果: kDone 表示会话结束 (包括"这一轮根本没对端"),
// 回池子等下一个 SYN; kFatal 表示环境/配置问题, 重试没有意义, 整池退出.
//
// 用枚举而不是 int<0: 隐式的 -1 约定没有任何编译器或测试能守住. 历史上
// serve_one_client 把 open() 的失败按错误文案分成两类, 三种对端行为被判成
// 致命错误, 一个 worker 的失败带走整池 (PITFALLS 第 5 节).
enum class ServeResult { kDone, kFatal };

// 一个 worker 服务一个客户端, 结束后回池子里等下一个 SYN.
// announce_wait 由 worker 线程跨轮持有: 启动时打印一次 opening; 空闲超时
// (kNoPeer) 不再重复刷屏, 只有真的建过链, 会话结束回到等待池后才再打一次.
ServeResult serve_one_client(
    const TunnelArgs& args, const ga::crypto::Psk& psk, AcceptGate* gate,
    int wid, const std::shared_ptr<ga::wire::LinkBudget>& link_budget,
    ga::monitor::MonitorHub* monitor, bool* announce_wait) {
  // 多 worker 同时打面板, 标签必须带 worker 号, 否则四组计数搅在一起,
  // "哪一个客户端在丢包"这种最基本的问题都答不了.
  const std::string tag = "srv" + std::to_string(wid);
  ga::net::CableKind kind;
  std::string err;
  if (!ga::net::parse_cable(args.cable, &kind, &err)) {
    std::fprintf(stderr, "%s\n", err.c_str());
    return ServeResult::kFatal;
  }
  ga::net::CableConfig ccfg;
  ccfg.kind = kind;
  ccfg.server = true;
  ccfg.port = args.listen_port;
  ccfg.bind = args.bind;
  ccfg.handshake_timeout_ms = args.idle_ms;
  ccfg.tcp_ack_timeout_ms = kServerTcpAckTimeoutMs;
  ccfg.claim_peer = [gate, wid](const sockaddr_storage& peer) {
    return gate->claim(ga::net::format_addr(peer), wid, now_ns());
  };
  ccfg.should_abort = [gate, wid]() { return gate->is_aborted(wid); };
  auto cable = ga::net::make_cable(kind);
  if (announce_wait != nullptr && *announce_wait) {
    std::printf(
        "[srv%d] tunnel server: opening %s (waits for the peer's %s)...\n", wid,
        ga::net::cable_name(kind),
        kind == ga::net::CableKind::kFakeTcp ? "SYN" : "first packet");
    std::fflush(stdout);
    *announce_wait = false;
  }
  // 分类由 cable 层给 (OpenStatus), 不再匹配错误文本:
  // kNoPeer — 没有对端 / 握手被 RST / 握手超时: 空闲 worker 的常态.
  // 回池子继续等, 且**不打日志** — 八个 worker 每 idle-ms
  // 刷一行会把真正的启动错误淹掉.
  // kEnvBroken — socket/bind/BPF/权限/源地址: 重试没有意义, 整池退出.
  // 历史: 这里曾用 err.find("timed out waiting for SYN") 区分, 另外三种对端
  // 行为 (RST, 握手超时, 源地址) 因此被判成致命 — 客户端退出时内核回的 RST
  // 落进握手窗口, 8 个 worker 全退, 整个服务端消失 (PITFALLS 第 5 节).
  const auto opened = cable->open(ccfg, &err);
  if (opened != ga::net::OpenStatus::kOk) {
    if (opened == ga::net::OpenStatus::kEnvBroken) {
      std::fprintf(stderr, "[srv%d] cable open failed: %s\n", wid, err.c_str());
      return ServeResult::kFatal;
    }
    return ServeResult::kDone;
  }
  std::printf("[srv%d] tunnel server: %s  proto ga/5  %s\n", wid,
              cable->describe().c_str(), "FEC per session (client-negotiated)");
  std::printf("  stats %dms  log %dms  sim-loss %.1f%%\n", args.stats_ms,
              args.log_ms, args.sim_loss * 100.0);
  std::fflush(stdout);

  // 出口中继. 绑 0 让内核挑端口: 出口不需要一个固定端口, 因为没有谁需要"主动
  // 找到它"— 连接永远是出口这一侧发起的 (recvfrom 学会源地址之后回包).
  std::unique_ptr<ExitRelay> relay;
  // 中继下行流量用哪一类由**客户端**在握手里定: 它知道业务是游戏包还是大文件,
  // 而服务端只看得到信封. 会话建立前先按默认值, 拿到协商结果再覆盖.
  std::uint8_t relay_cls = ga::fec::kClassCritical;
  if (args.relay) {
    relay = std::make_unique<ExitRelay>();
    relay->bind_addr = args.relay_bind;
    std::printf("  exit relay: %s  flows<=%u  class=negotiated\n",
                args.relay_bind.c_str(), kMaxRelayFlows);
    std::fflush(stdout);
  }

  // 多代会话. session 只是 current() 的裸指针, 便于原来的分支保持可读:
  // 所有"有没有会话"的判断仍然是一个指针比较, 而换代由 SessionSet 负责.
  ga::crypto::SessionSet sessions;
  ga::crypto::Session* session = nullptr;
  // 这一轮是否真的完成过认证握手. open() 成功不等于有会话: UDP 的 open()
  // 只是 bind, 没对端也会返回成功; 只有走到 pending->done() 才是会话开始,
  // 也只有它结束回池后才需要再打一次 opening.
  bool authenticated = false;
  // INIT 重放门: 首次握手与之后每轮 rekey 共用同一个. 高水位只活在这条连线
  // (serve_one_client 的一次生命周期) 里, 新连接重新开始 — 重放旧 INIT 在
  // 任何曲线运算和 staged 替换之前就被挡下 (见 crypto/handshake.h).
  ga::crypto::InitReplayGuard init_guard;
  std::unique_ptr<ga::crypto::Handshake> pending;
  // rekey 的响应方状态. 与首次握手的 pending 严格分开: 首次握手只在没有
  // 会话时存在, 而 rekey 只在会话活着时存在 — 两者永远不会同时非空.
  std::unique_ptr<ga::crypto::Handshake> rekey_hs;
  std::vector<std::uint8_t> rekey_resp;
  std::int64_t rekey_expire_ns = 0;
  std::uint64_t rekey_seen = 0;
  std::uint64_t rekey_promoted = 0;
  std::uint64_t rekey_failed = 0;
  // 提升之后的一小段宽限: FINISH 与 PING 到达顺序不确定 (PING 先到就会先
  // 提升), 后到的 FINISH 会被一个空状态机判成"解不开". 那不是掩码损坏,
  // 计进 outer_bad 会把每次 rekey 都变成一次假故障.
  std::int64_t rekey_grace_until = 0;
  // 冷启动试握手的配额. 会话建立之后, 每一个解不开的包都要按握手试一次 —
  // 那是 2 次 HKDF. 合法 rekey 的 INIT 150-400ms 重发一次, 固定 50ms 窗口
  // 里给 K 次尝试, 单个垃圾包不会把窗口锁死; 洪泛下总频率仍有 160 次/秒的
  // 上界 (为什么不是"一次探测锁 50ms", 见 net/probe_gate.h).
  ga::net::RekeyProbeGate rekey_probe_gate;
  std::unique_ptr<ga::wire::LayeredSender> tx;
  std::unique_ptr<ga::wire::BlockReceiver> rx;
  // 本会话协商出的 FEC 参数. 服务端是**纯跟随者**: 它没有自己的 FEC 配置,
  // 块层是否建立, k/m 上限, 片长全部来自客户端的请求 (经校验与夹住).
  ga::wire::FecParams fec_session;
  bool fec_known = false;
  bool tcp_session = false;
  std::uint64_t tcp_unexpected = 0;

  // 收一个 datagram: 块模式下是片 (≤ shard_max ≤ 1500), 直通模式下是记录
  // (记录头 12 + 明文上限 1400 + tag 16 = 1428). 两者都装得进 1500, 所以
  // 这个缓冲不需要按记录层单独放大 — 超过它的只有"对端发了不该发的东西".
  std::array<uint8_t, kMaxDatagram> buf{};
  std::vector<uint8_t> reply;
  std::vector<uint8_t> plain;
  std::vector<uint8_t> sealed;
  std::vector<uint8_t> fb_scratch;
  std::vector<uint8_t> ping_scratch;
  std::vector<std::vector<uint8_t>> shards;
  // 每轮重建的 poll 集合: 线缆 + 每条中继流的出口 socket(见下面的
  // wait_events 调用). 流表会随新流/TTL 回收变化, 所以不能缓存.
  std::vector<pollfd> poll_fds;
  // 中继路径的临时缓冲: 一个目标回复 (最大 datagram), 一个信封, 一个帧.
  std::array<uint8_t, kMaxDatagram> relay_buf{};
  std::vector<uint8_t> env;
  std::vector<uint8_t> framed;

  // 块模式下"发给谁"必须跨轮记着: 一块要攒够死线才封, 出块那一刻未必刚好有
  // 入包 — 而 socket 的 send 需要一个地址. 会话绑密钥不绑地址 (见下面那条
  // 注释), 所以记住最近一次的来源是对的.
  sockaddr_storage last_from{};
  bool have_from = false;

  // TCP 流代理管理器. 流帧走记录层直发, 不进 FEC 块层; 出口目标由本端解析
  // 并建立非阻塞 TCP 连接. 会话结束时 link_down 会给所有流发 RST 并关闭 fd.
  std::unique_ptr<ga::proxy::TcpStreamManager> tcp_mgr;
  if (args.tcp && relay != nullptr) {
    ga::proxy::TcpStreamManager::Config tcfg;
    tcfg.server = true;
    tcfg.max_streams = static_cast<std::size_t>(args.tcp_max_streams);
    tcfg.idle_timeout_ns =
        static_cast<std::int64_t>(args.tcp_idle_ms) * 1'000'000;
    tcfg.rate_cap_bytes_per_sec =
        args.tcp_rate_kbps > 0
            ? static_cast<double>(args.tcp_rate_kbps) * 1000.0 / 8.0
            : 0.0;
    tcfg.link_budget = link_budget;
    auto resolver = [&](std::span<const std::uint8_t> target,
                        std::int64_t now_tns, sockaddr_storage* out) {
      ga::proxy::Envelope target_env;
      if (!ga::proxy::parse_envelope(target, &target_env)) {
        return false;
      }
      return relay_target(relay.get(), target_env, now_tns, out);
    };
    tcp_mgr = std::make_unique<ga::proxy::TcpStreamManager>(
        tcfg, ga::proxy::TcpStreamManager::FrameSender{}, resolver);
    tcp_mgr->set_sender([&](std::span<const std::uint8_t> frame) {
      if (session == nullptr || !have_from) {
        return false;
      }
      sealed.clear();
      if (!session->seal_as(ga::crypto::kRecordStream, frame, &sealed)) {
        return false;
      }
      std::string send_err;
      return cable->send(sealed, last_from, &send_err);
    });
  }

  LinkSim sim(args.sim_loss);
  // 面板只在统计真的动了才打. 空闲时每周期刷两行, 会把真正值得看的
  // 丢包那几行淹掉 — "时时观察"不等于一直刷屏.
  std::uint64_t last_panel_blocks = 0;
  std::uint64_t last_panel_rx_shards = 0;
  LinkWindow link_win;
  PeerFrameLoss frame_loss;
  double last_tcp_loss = -1.0;
  // 采样周期取 stats_ms 与 log_ms 的较小值: 日志周期比采样周期短时, 每次
  // 打日志前也必须已有足够新的采样; 默认 2s 采样 / 10s 日志.
  const int sample_ms = std::min(args.stats_ms, args.log_ms);
  link_win.configure(sample_ms, args.log_ms);
  LinkMetrics link_metrics;
  const std::int64_t t0_ns = now_ns();
  const std::int64_t fb_period_ns =
      static_cast<std::int64_t>(args.fb_ms) * 1'000'000;
  const std::int64_t stats_period_ns =
      static_cast<std::int64_t>(sample_ms) * 1'000'000;
  const std::int64_t log_period_ns =
      static_cast<std::int64_t>(args.log_ms) * 1'000'000;
  std::int64_t next_fb_ns = t0_ns + fb_period_ns;
  std::int64_t next_stats_ns = t0_ns + stats_period_ns;
  std::int64_t next_log_ns = t0_ns + log_period_ns;

  // 分协议本地速率: 累计字节按采样周期差分. local_udp_* 只计应用载荷
  // (信封 data); TCP 直接用 TcpStreamManager 的收发载荷累计.
  std::uint64_t local_udp_tx_bytes = 0;
  std::uint64_t local_udp_rx_bytes = 0;
  std::uint64_t prev_udp_tx_bytes = 0;
  std::uint64_t prev_udp_rx_bytes = 0;
  std::uint64_t prev_tcp_tx_bytes =
      tcp_mgr != nullptr ? tcp_mgr->stats().tx_data_bytes : 0;
  std::uint64_t prev_tcp_rx_bytes =
      tcp_mgr != nullptr ? tcp_mgr->stats().rx_data_bytes : 0;
  std::int64_t proto_rate_t0_ns = t0_ns;
  ProtoRates proto_rates;

  // 探活. PING 周期固定 1s: 比反馈慢一个数量级, 避免把控制环的观测当成
  // 链路探测; 又足够快, 让断线在几秒内可见. last_rx 记的是"最近一次任何
  // 认证过的帧"— 数据, 反馈, PONG 都算, 只有它才算对端真的活着.
  // 整形器打开后 PING 提到 10Hz: RTT 样本是排队拥塞的唯一快速证据, 1s 一次
  // 会让瓶颈队列先攒满再退让, critical 只能跟着一起排队或被 tail drop.
  std::int64_t ping_period_ns = 1'000'000'000;
  std::int64_t next_ping_ns = t0_ns + ping_period_ns;
  std::int64_t last_rx_ns = t0_ns;
  // 最近一帧业务帧 (数据/分片). PING/PONG/反馈/rekey 不刷新它 — 那正是它
  // 与 last_rx_ns 的区别, 也是 --business-idle-ms 的判据.
  std::int64_t last_business_ns = t0_ns;
  std::int64_t last_gate_touch_ns = t0_ns;
  std::int64_t ping_rtt_ns = -1;
  std::int64_t last_pong_ns = -1;
  std::uint64_t pings_sent = 0;
  std::uint64_t pongs_seen = 0;
  // t0 基线样本: 第一次日志周期到点时窗口正好覆盖完整 log_ms.
  update_link_metrics(tx.get(), &link_win, 0, 0, -1.0, cable->tx_ip_bytes(),
                      cable->rx_ip_bytes(), t0_ns, &link_metrics);

  // 把一个入包当成 rekey 握手帧试一次. 返回 true 表示它被握手消费了.
  //
  // 为什么需要把这件事做成可复用的: 握手帧与数据帧在线上不可区分, 而
  // SessionSet::unwrap 只看外层头的**结构** — 一个 RESP/INIT 有 2/256 的
  // 概率恰好解成合法外层头 (kind 只判 0/1). 一旦发生, 且对端每次重发的
  // 字节串完全相同, 这个分类结果就是**确定性**的: 它会永远走数据路径,
  // 永远失败, 对端永远等不到回应. 所以凡是"解开了但结构/认证不对"的分支,
  // 都必须再按握手试一次.
  auto feed_rekey = [&](std::span<const std::uint8_t> in,
                        const sockaddr_storage& from, std::int64_t now_tns,
                        bool* was_running) -> bool {
    if (was_running != nullptr) {
      *was_running = rekey_hs != nullptr;
    }
    if (!rekey_hs) {
      if (!rekey_probe_gate.allow(now_tns)) {
        return false;
      }
      rekey_hs = std::make_unique<ga::crypto::Handshake>(
          ga::crypto::Role::kResponder, psk, 0);
      rekey_hs->set_init_replay_guard(&init_guard);
      // rekey 不重新协商 FEC: 新代沿用当前会话的块层参数, 所以 INIT 选项
      // 必须全零. 不设 negotiator 会原样回显任意 12 字节, 等于留下一条
      // 没人解释的旁路.
      rekey_hs->set_negotiator(ga::wire::accept_zero_session_opts);
    }
    std::vector<std::uint8_t> rep;
    const std::uint64_t confirm_fails = rekey_hs->key_confirm_failures();
    const auto step = rekey_hs->feed(in, &rep);
    if (step == ga::crypto::Step::kFatal) {
      std::printf("[%s] rekey rejected: %s\n", tag.c_str(), rekey_hs->error());
      std::fflush(stdout);
      rekey_hs.reset();
      rekey_resp.clear();
      sessions.drop_staged();
      ++rekey_failed;
      return true;
    }
    if (step == ga::crypto::Step::kReplay) {
      // 旧 INIT 重放: mac1 合法但时间戳不新. 不回包, 不 stage, 不动当前
      // 握手; 也不能计入外层头错误 (它是合法握手帧).
      return true;
    }
    if (step == ga::crypto::Step::kIgnored) {
      // 密钥确认失败只忽略这一帧, 不销毁进行中的 rekey; 每个握手对象只
      // 记一次日志, 避免被重放帧刷屏.
      if (confirm_fails == 0 && rekey_hs->key_confirm_failures() != 0) {
        std::printf(
            "[%s] rekey key confirmation failed (ignored, still waiting): "
            "%s\n",
            tag.c_str(), rekey_hs->error());
        std::fflush(stdout);
      }
      return false;
    }
    if (!rep.empty()) {
      cable->send(rep, from, &err);
    }
    if (rekey_hs->state() == ga::crypto::Handshake::State::kWaitFinish) {
      // INIT 处理完 (RESP 已发) 立刻把新代放进 staged. 不等 FINISH:
      // FINISH 丢了也要能靠对端第一帧新一代数据提升.
      // 相同的 RESP 是重复 INIT 的重发, 不必重复 stage; 不同的 RESP 说明
      // 对端重启了这一轮握手 (新 salt), 旧 staged 必须换掉.
      if (rekey_resp.empty() || rep != rekey_resp) {
        sessions.stage(std::make_unique<ga::crypto::Session>(
            ga::crypto::Role::kResponder, rekey_hs->keys()));
        rekey_resp = rep;
        rekey_expire_ns = now_tns + 10'000'000'000;
        ++rekey_seen;
      }
    }
    if (rekey_hs->done()) {
      rekey_hs->wipe();
      rekey_hs.reset();
      rekey_resp.clear();
      rekey_grace_until = now_tns + 3'000'000'000;
      last_from = from;
      have_from = true;
      last_rx_ns = now_tns;
    }
    return true;
  };
  bool skip_poll = false;

  for (;;) {
    std::int64_t tns = now_ns();
    if (gate->is_aborted(wid)) {
      std::printf("[%s] slot preempted by newer connection, exiting\n",
                  tag.c_str());
      break;
    }
    // 定时器在这一处**无条件**兑现. 等待逻辑依赖一条不变量: 死线在过去 ⇒
    // 这一轮一定把它推走. 少了它, 一个被冻结的死线 (比如还没会话时的面板
    // 周期) 会让 poll 的超时恒为 0, 主循环退化成空转 — 而症状 (CPU 高)
    // 恰好和这次要修的问题一模一样, 很难想到是这里.
    const bool fb_due = tns >= next_fb_ns;
    const bool ping_due = tns >= next_ping_ns;
    if (fb_due) {
      next_fb_ns = tns + fb_period_ns;
    }
    if (ping_due) {
      next_ping_ns = tns + ping_period_ns;
    }
    // rekey 响应方的收尾. 空闲态说明上一个解不开的包根本不是 INIT (或是对
    // 端重发了一个已经完成的 FINISH), 没必要为一个垃圾包保留一份临时密钥.
    if (rekey_hs != nullptr &&
        (rekey_hs->state() == ga::crypto::Handshake::State::kIdle ||
         tns >= rekey_expire_ns)) {
      if (rekey_hs->state() != ga::crypto::Handshake::State::kIdle) {
        // 握手窗口到点仍未收到对端第一帧新一代数据: 新代作废, 旧代不动.
        if (sessions.has_staged()) {
          sessions.drop_staged();
          ++rekey_failed;
          std::printf("[%s] rekey handshake expired, keeping old generation\n",
                      tag.c_str());
          std::fflush(stdout);
        }
      }
      rekey_hs->wipe();
      rekey_hs.reset();
      rekey_resp.clear();
    }
    // 旧代到点回收. 块槽位还引用着的那一代顺延, 不能释放仍在解密的密钥.
    sessions.expire(tns, [&](const ga::crypto::Session* s) {
      return rx != nullptr && rx->holds_session(s);
    });
    // 存活判定放循环顶部而不是 recv 超时分支: 即使对端持续灌未认证垃圾包让
    // recv 每轮都返回 >0, 超时同样会生效. 未过 ga/1 认证前只等短握手窗口,
    // 防止真 TCP 扫描器 (curl 等) 空占 worker 槽一整分钟.
    const std::int64_t limit_ms =
        session ? static_cast<std::int64_t>(args.idle_ms)
                : std::min<std::int64_t>(args.idle_ms, kPreAuthTimeoutMs);
    const auto silent_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::nanoseconds(tns - last_rx_ns))
            .count();
    if (silent_ms > limit_ms) {
      std::printf("[%s] %s %.0f ms, exiting\n", tag.c_str(),
                  session ? "link idle (last auth frame)" : "pre-auth timeout",
                  static_cast<double>(silent_ms));
      break;
    }
    // 业务闲时. 上面的判据问"对端还活着吗" — 两端每秒 PING, 所以健康但空载
    // 的隧道永远不会触发它. 这一项问"这条隧道还有用吗": 半小时没有一帧数据
    // 就结束会话, worker 回池子等下一个人, 端口/流表随会话一起销毁. 0 = 关闭.
    if (session != nullptr && args.business_idle_ms > 0) {
      const auto business_silent_ms =
          std::chrono::duration_cast<std::chrono::milliseconds>(
              std::chrono::nanoseconds(tns - last_business_ns))
              .count();
      if (business_silent_ms > args.business_idle_ms) {
        std::printf(
            "[%s] business idle %.0f ms (no data frame), closing the session\n",
            tag.c_str(), static_cast<double>(business_silent_ms));
        break;
      }
    }

    // 等事件. 上轮刚从一个满队列里取到包时不 poll, 直接再取一发: 满吞吐
    // 时每包都 poll 一次, 重建一遍 fd 集会把单核先烧完.
    if (skip_poll) {
      skip_poll = false;
      tns = now_ns();
    } else {
      poll_fds.clear();
      poll_add(&poll_fds, cable->fd());
      if (relay != nullptr && session != nullptr) {
        for (const auto& entry : relay->flows) {
          poll_add(&poll_fds, entry.second->sock.fd());
        }
      }
      if (tcp_mgr != nullptr && tcp_session) {
        tcp_mgr->append_pollfds(&poll_fds, tns);
      }
      // 超时取最近的死线. 少算一个都会让对应动作晚半拍, 而"配置写 12ms, 实际
      // 却是 250ms"正是这个形态.
      std::int64_t wait_until =
          earlier(earlier(next_stats_ns, next_log_ns), next_ping_ns);
      if (tx != nullptr) {
        wait_until = earlier(wait_until, next_fb_ns);
        wait_until = earlier(wait_until, tx->next_deadline_ns(tns));
      }
      if (rx != nullptr) {
        wait_until = earlier(wait_until, rx->next_deadline_ns(tns));
      }
      if (tcp_mgr != nullptr && tcp_session) {
        wait_until = earlier(wait_until, tcp_mgr->next_deadline_ns(tns));
      }
      wait_until = earlier(wait_until, cable->next_timer_ns());
      // 判活本身也是个定时器: 睡过头会把 15s 的断线检测一起拖长. +1ms 是因为
      // 判据是严格大于 (silent_ms > limit_ms).
      wait_until = earlier(wait_until, last_rx_ns + (limit_ms + 1) * 1'000'000);
      if (session != nullptr && args.business_idle_ms > 0) {
        wait_until =
            earlier(wait_until,
                    last_business_ns +
                        (static_cast<std::int64_t>(args.business_idle_ms) + 1) *
                            1'000'000);
      }
      // rekey 握手过期 (INIT 已处理, 但对端再没动静) 也让主循环醒一次.
      if (rekey_hs != nullptr) {
        wait_until = earlier(wait_until, rekey_expire_ns);
      }
      wait_events(&poll_fds, wait_until, tns);
      // 醒来的时间才算数: 上面的 tns 是睡前取的, 而 poll 可能一直睡到死线
      // (空闲链路上就是下一个 PING). 拿它给 PING 打时间戳, 面板的 rtt 就会
      // 稳定地比真实往返大 150~250ms, 看起来像线路抖动, 其实是把等待算进去了;
      // 块层 flush 与反馈帧时间戳同样会晚一个周期.
      tns = now_ns();
    }  // !skip_poll

    // 目标 → 客户端. 必须先于 tx->poll: 排在它后面的话, 每个回复都要多等
    // 一整轮 (块模式 3ms, 直通模式 250ms), 而 250ms 在游戏里就是一条命.
    //
    // 每轮上限 64 个: 不限的话, 一个高速率目标 (比如 200pps 的语音) 能把主循环
    // 钉在这里, 而攒块, 反馈, 探活全在同一轮里推进 — 那会表现为"加了中继之后
    // FEC 面板不动了".
    if (relay != nullptr && session != nullptr) {
      for (auto& entry : relay->flows) {
        const std::uint32_t fid = entry.first;
        ExitRelay::Flow* fp = entry.second.get();
        for (int i = 0; i < 16; ++i) {
          sockaddr_storage src{};
          const ssize_t n = fp->sock.recv(relay_buf, &src, 0, MSG_TRUNC);
          if (n <= 0) {
            break;
          }
          // 回包也算活跃. 只按上行时间判空闲的话, 一条"目标在推, 客户端不回"
          // 的流会被 TTL 误杀, 而它恰恰是仍在工作的流.
          fp->last_ns = static_cast<std::uint64_t>(tns);
          last_business_ns = tns;  // 下行数据也是业务
          // 目标回了个比 kMaxDatagram 还大的 datagram. 截断之后照常封信封
          // 是最坏的选择: 对端 AEAD 看到的是"片长与 tag 不匹配", 只会报
          // 认证失败, 没人能想到是这里砍的. 整包丢, 计数留在面板上.
          if (static_cast<std::size_t>(n) > relay_buf.size()) {
            ++relay->truncated;
            continue;
          }
          const auto body = std::span<const uint8_t>(
              relay_buf.data(), static_cast<std::size_t>(n));
          if (!ga::proxy::write_flow_envelope(fid, src, body, &env)) {
            ++relay->malformed;
            continue;
          }
          if (tx != nullptr) {
            framed.clear();
            append_frame(&framed, env);
            tx->add(relay_cls, framed, tns, fid);
            ++relay->down;
            ++fp->down;
            local_udp_tx_bytes += body.size();
          } else if (have_from && session != nullptr) {
            // 直通模式: 没有块层可攒, 一个回复就是一个记录层数据帧.
            //
            // seal() 会因"明文超过记录层单帧上限 kMaxPlainLen(1400)"而返回
            // false — 那个上限比线缆 MTU 还小, 所以 1390 B 以上的游戏包在这里
            // 就过不去. 以前它与"还没握手"共用同一个条件分支, 失败即静默丢弃,
            // 任何计数器都不动; 现在计入 trunc (和 wire 超长是同一类处置).
            if (!session->seal(env, &sealed)) {
              ++relay->truncated;
              continue;
            }
            cable->send(sealed, last_from, &err);
            ++relay->down;
            ++fp->down;
            local_udp_tx_bytes += body.size();
          }
        }
      }
    }

    // 先把上一轮攒下的片放出去, 再进阻塞的 recv. 顺序不能反: 反了就是
    // "每块至少多等一个 recv 周期".
    if (tx != nullptr) {
      shards.clear();
      tx->poll(tns, &shards);
      if (!shards.empty()) {
        if (have_from) {
          send_shards(*cable, last_from, shards, &sim, &err);
        } else {
          // 握手完成但数据还没来过. 丢掉必须说出来 — 静默丢数据是这一层
          // 最坏的失败方式.
          std::printf("[%s] block: %zu shards dropped (peer address unknown)\n",
                      tag.c_str(), shards.size());
          std::fflush(stdout);
        }
      }
      // 反馈是控制环的采样, 与块死线无关, 所以按自己的时钟发.
      if (fb_due && rx != nullptr && have_from) {
        send_feedback(*cable, last_from, session, rx.get(), tns, &fb_scratch,
                      &err);
      }
    }
    if (tcp_mgr != nullptr && tcp_session) {
      // 最近一次 UDP 丢包样本持续沿用: 高丢包时心跳本身也可能丢, 样本暂时
      // 失效时把限速恢复成 100% 正好会在最需要限速的时候放行全部 TCP.
      double loss = 0.0;
      if (frame_loss.loss(&loss)) {
        last_tcp_loss = loss;
      }
      tcp_mgr->set_udp_loss(last_tcp_loss);
      tcp_mgr->poll(tns);
    }
    if (link_budget != nullptr) {
      link_budget->tick(tns);
    }
    // 探活与面板都不吃块层. 以前它们整段挂在 if (tx != nullptr) 里, 服务端在
    // 直通模式 (--relay 但不开 --fec) 下全程静默: 量不到 RTT, 也看不到 relay 的
    // 上下行 — 与"进程卡住"在 journal 里长得一模一样.
    //
    // 面板额外闸一道 session != nullptr: 八个 worker 里没接上客户端的那些要是也
    // 每周期打印, 真会话的那两行会被淹掉 (这个文件里反复付过这笔账).
    if (ping_due && session != nullptr && have_from) {
      send_ping(*cable, last_from, session,
                Probe{++pings_sent, tns, cable->rx_frames()}, &ping_scratch,
                &err);
    }
    // 采样 (stats_ms 节拍) 与周期日志 (log_ms 节拍) 分开: watch 快照一直
    // 保持 2s 级实时, journald 面板默认 10s 一行; 日志里的平均值按 log_ms
    // 窗口计算. 日志周期比采样周期短时 sample_ms 已经夹到 <= 采样, 两边
    // 用现在的 tns 判到期, 避免 poll 睡眠跨过死线后晚一拍.
    const bool log_due_now = tns >= next_log_ns;
    if (tns >= next_stats_ns || (log_due_now && session != nullptr)) {
      next_stats_ns = tns + stats_period_ns;
      // 分协议速率: 窗口 = 采样周期. 计数器只增不减, 用无符号差.
      {
        const std::uint64_t tcp_tx_now =
            tcp_mgr != nullptr ? tcp_mgr->stats().tx_data_bytes : 0;
        const std::uint64_t tcp_rx_now =
            tcp_mgr != nullptr ? tcp_mgr->stats().rx_data_bytes : 0;
        const std::int64_t dt_ns = tns - proto_rate_t0_ns;
        if (dt_ns > 0) {
          const double sec = static_cast<double>(dt_ns) / 1e9;
          const double scale = 8.0 / sec / 1e6;
          proto_rates.tcp_tx_mbps =
              static_cast<double>(tcp_tx_now - prev_tcp_tx_bytes) * scale;
          proto_rates.tcp_rx_mbps =
              static_cast<double>(tcp_rx_now - prev_tcp_rx_bytes) * scale;
          proto_rates.udp_tx_mbps =
              static_cast<double>(local_udp_tx_bytes - prev_udp_tx_bytes) *
              scale;
          proto_rates.udp_rx_mbps =
              static_cast<double>(local_udp_rx_bytes - prev_udp_rx_bytes) *
              scale;
          proto_rate_t0_ns = tns;
          prev_tcp_tx_bytes = tcp_tx_now;
          prev_tcp_rx_bytes = tcp_rx_now;
          prev_udp_tx_bytes = local_udp_tx_bytes;
          prev_udp_rx_bytes = local_udp_rx_bytes;
        }
      }
      if (session != nullptr) {
        const double rtt = rtt_is_fresh(tns, last_pong_ns)
                               ? static_cast<double>(ping_rtt_ns) / 1e6
                               : -1.0;
        LinkMetrics m;
        m.rtt_ms = rtt;
        // 链路指标分两路: 块层有样本时口径更细, 直通模式只剩心跳这一条
        // 往返证据, 所以 update_link_metrics 必须两种模式都调.
        update_link_metrics(tx.get(), &link_win, pings_sent, pongs_seen, rtt,
                            cable->tx_ip_bytes(), cable->rx_ip_bytes(), tns,
                            &m);
        // 重传比例取实测出方向帧丢包率的一半 (kRetxScale).
        //
        // 出方向丢包率只看底层数据帧: PING/PONG 带回对端 rx_frames, 与本端
        // tx_frames 对账. 不经过 FEC, FEC 开关和有无载荷都能工作; 样本不足
        // (刚启动, 心跳连续丢失) 时不模拟, 保持 0.
        double outbound_loss = 0.0;
        if (args.retx_sim) {
          double p = 0.0;
          if (frame_loss.loss(&p)) {
            outbound_loss = p * kRetxScale;
          }
        }
        cable->set_outbound_loss(outbound_loss);
        link_metrics = m;
        if (relay != nullptr) {
          // 空闲回收留在采样周期: 流 TTL 的清理粒度不该被日志周期拖慢.
          expire_flows(relay.get(), tns,
                       static_cast<std::int64_t>(args.flow_ttl_ms) * 1'000'000);
        }
        if (monitor != nullptr) {
          ga::monitor::SlotSnapshot ms = make_monitor_slot(
              *cable, link_metrics, tcp_mgr.get(),
              tcp_mgr != nullptr && tcp_session, args.tcp_max_streams,
              link_budget.get(), tx.get(), rx.get(), proto_rates, tns);
          if (relay != nullptr) {
            ms.relay_flows = static_cast<std::uint32_t>(relay->flows.size());
            std::size_t pinned = 0;
            for (const auto& entry : relay->flows) {
              if (entry.second->pinned) {
                ++pinned;
              }
            }
            ms.relay_pinned = static_cast<std::uint32_t>(pinned);
            ms.relay_max = kMaxRelayFlows;
            ms.relay_pinned_max = static_cast<std::uint32_t>(kMaxPinnedFlows);
            ms.relay_up = relay->up;
            ms.relay_down = relay->down;
            ms.relay_bad = relay->malformed;
            ms.relay_trunc = relay->truncated;
            ms.relay_unresolved = relay->unresolved;
            ms.relay_sendfail = relay->send_failed;
            ms.relay_bindfail = relay->bind_failed;
            ms.relay_expired = relay->expired;
          }
          ms.rekey_a = rekey_seen;
          ms.rekey_b = rekey_promoted;
          ms.rekey_c = rekey_failed;
          monitor->publish(static_cast<std::uint32_t>(wid), ms);
        }
      }
    }
    if (log_due_now) {
      next_log_ns = tns + log_period_ns;
      if (session != nullptr) {
        if (tx != nullptr) {
          const std::uint64_t blocks = tx->stream().stats().blocks;
          const std::uint64_t seen = rx->stats().rx_shards;
          if (blocks != last_panel_blocks || seen != last_panel_rx_shards) {
            print_block_panel(tag.c_str(),
                              static_cast<double>(tns - t0_ns) / 1e9, tx.get(),
                              rx.get(), sim, tns);
            last_panel_blocks = blocks;
            last_panel_rx_shards = seen;
          }
        }  // tx != nullptr: 块面板到此为止, 下面两种模式共用
        print_cable_panel(tag.c_str(), *cable, link_metrics, false);
        // rekey 只在会话活着且开启时才有意义. seen/promoted/failed 三个数分开:
        // "看到了 INIT 但没提升"和"根本没收到 INIT"是完全不同的故障.
        if (args.rekey_ms > 0) {
          std::printf("[%s][rekey] init %llu  promoted %llu  failed %llu\n",
                      tag.c_str(), static_cast<unsigned long long>(rekey_seen),
                      static_cast<unsigned long long>(rekey_promoted),
                      static_cast<unsigned long long>(rekey_failed));
          std::fflush(stdout);
        }
        if (relay != nullptr) {
          // 流数是"这一条隧道里到底有几个游戏进程"的唯一直接证据.
          // 上下行分开报: 上行有, 下行 0 是目标没回; 两个都停但流数不降
          // 是客户端已经不发而流表还没被 TTL 收掉. 后面几个数各自对应一条
          // 失败路径: 解不开信封, 目标回包超长, 域名解析失败, 出口 send 失败,
          // 出口 socket 建不出来. 静态流有 16 条硬上限, 超了直接断会话,
          // 不是"表满"这种可优雅拒绝的状态.
          std::size_t pinned = 0;
          for (const auto& entry : relay->flows) {
            if (entry.second->pinned) {
              ++pinned;
            }
          }
          std::printf(
              "[%s][relay] flows %zu/%u  pinned %zu/%zu  up %llu  down %llu  "
              "bad %llu  trunc %llu  unresolved %llu  sendfail %llu  "
              "bindfail %llu  expired %llu\n",
              tag.c_str(), relay->flows.size(), kMaxRelayFlows, pinned,
              kMaxPinnedFlows, static_cast<unsigned long long>(relay->up),
              static_cast<unsigned long long>(relay->down),
              static_cast<unsigned long long>(relay->malformed),
              static_cast<unsigned long long>(relay->truncated),
              static_cast<unsigned long long>(relay->unresolved),
              static_cast<unsigned long long>(relay->send_failed),
              static_cast<unsigned long long>(relay->bind_failed),
              static_cast<unsigned long long>(relay->expired));
          std::fflush(stdout);
        }
        if (tcp_mgr != nullptr && tcp_session) {
          print_tcp_panel(
              tag.c_str(), tcp_mgr->stats(), tcp_mgr->active_streams(),
              args.tcp_max_streams, tcp_mgr->effective_rate_bps() / 1000.0,
              tcp_mgr->rate_backoffs(), tcp_mgr->probed_rate_bps() / 1000.0,
              tcp_mgr->current_window_bytes());
        }
        if (link_budget != nullptr && link_budget->configured() &&
            (tx != nullptr || (tcp_mgr != nullptr && tcp_session))) {
          print_link_panel(tag.c_str(), *link_budget, tns);
        }
      }
    }
    if (rx != nullptr) {
      rx->poll(tns);  // 释放超时的半块, 否则缺片的槽位永远占着
    }

    sockaddr_storage from{};
    // 0 超时 = 这次已经 poll 过, 只做一次非阻塞读. 它仍然**至少读一次**:
    // fakeTCP 的 recv 会在"读不到"时顺手推进延迟 ACK, 语义与之前一致
    // (见 cable.cpp 中那段关于 0 超时的注释).
    const ssize_t got = cable->recv(buf, &from, 0);
    if (got > 0) {
      skip_poll = true;
    }
    if (got < 0) {
      if (errno == ECONNRESET) {
        std::printf("[%s] peer reset the carrier, exiting\n", tag.c_str());
        break;
      }
      continue;
    }
    const std::span<const uint8_t> dg(buf.data(),
                                      static_cast<std::size_t>(got));
    if (dg.empty()) {
      continue;
    }

    // 握手帧首字节现在是随机 salt, 不能再用首字节分流. 未建会话时所有入包
    // 都交给 handshake (内部按状态 + 定长判断); 建会话后一律走数据层.
    if (!session) {
      if (!pending) {
        pending = std::make_unique<ga::crypto::Handshake>(
            ga::crypto::Role::kResponder, psk, 0);
        pending->set_init_replay_guard(&init_guard);
        // 会话选项的唯一裁决点. 服务端没有"自己的 FEC 配置", 只有上限:
        // 非法就拒绝整条会话并指出是哪一项, 超上限就夹住并回显实际值.
        pending->set_negotiator(
            [&](const std::array<uint8_t, ga::crypto::kSessionOptLen>& req) {
              ga::crypto::OptsDecision out;
              ga::wire::FecParams want;
              if (!ga::wire::decode_fec_params(req, &want)) {
                out.ok = false;
                out.error = "session options malformed";
                return out;
              }
              const ga::wire::FecDecision d = ga::wire::decide_fec_params(want);
              if (!d.ok) {
                out.ok = false;
                out.error = d.error;
                return out;
              }
              if (want.tcp && !args.tcp) {
                out.ok = false;
                out.error = "tcp: server must run with --tcp";
                return out;
              }
              tcp_session = want.tcp;
              if (!d.note.empty()) {
                std::printf("[%s] fec params clamped: %s\n", tag.c_str(),
                            d.note.c_str());
                std::fflush(stdout);
              }
              ga::wire::encode_fec_params(d.effective, &out.reply);
              fec_session = d.effective;
              fec_known = true;
              out.ok = true;
              return out;
            });
      }
      const std::uint64_t confirm_fails = pending->key_confirm_failures();
      const auto step = pending->feed(dg, &reply);
      if (step == ga::crypto::Step::kFatal) {
        // 认证失败只销毁"进行中的握手", 不碰活着的会话.
        std::printf("handshake rejected from %s: %s\n",
                    ga::net::format_addr(from).c_str(), pending->error());
        std::fflush(stdout);
        pending.reset();
        continue;
      }
      if (step == ga::crypto::Step::kReplay) {
        // 旧 INIT 重放: 不重启进行中的握手, 不回包, 不报错.
        continue;
      }
      if (step == ga::crypto::Step::kIgnored) {
        // 密钥确认 tag 不匹配: 只忽略这一帧, 保留待 FINISH 的握手状态,
        // 等合法 FINISH 重传. 每个握手对象只报一次.
        if (confirm_fails == 0 && pending->key_confirm_failures() != 0) {
          std::printf(
              "handshake key confirmation failed from %s: %s (ignored, "
              "still waiting)\n",
              ga::net::format_addr(from).c_str(), pending->error());
          std::fflush(stdout);
        }
        continue;
      }
      if (!reply.empty()) {
        cable->send(reply, from, &err);
      }
      if (pending->done()) {
        sessions.adopt(std::make_unique<ga::crypto::Session>(
            ga::crypto::Role::kResponder, pending->keys()));
        pending->wipe();
        pending.reset();
        session = sessions.current();
        authenticated = true;
        // 业务空闲从"会话真正建立"起算. worker 等 SYN/握手的时间不是业务
        // 空载, 否则短 --business-idle-ms 下客户端刚连上就会被判空闲踢掉.
        last_business_ns = tns;
        if (link_budget != nullptr) {
          link_budget->begin_session(peer_path_key(from), tns);
        }
        if (tcp_mgr != nullptr && tcp_session) {
          // 速率探测和 UDP stream 的整形器一样需要 ~10Hz 的 RTT 样本; 否则
          // 1s 一次的心跳会把 rtt_stale (400ms) 判成失联并反复退让.
          if (ping_period_ns > 100'000'000) {
            ping_period_ns = 100'000'000;
            next_ping_ns = tns;
          }
          tcp_mgr->link_up(tns);
        }
        if (fec_known && fec_session.enabled) {
          const ga::wire::BlockConfig stream_cfg =
              make_tunnel_block_config(fec_session);
          tx = std::make_unique<ga::wire::LayeredSender>(
              session, stream_cfg,
              make_adaptive_critical_config(
                  stream_cfg,
                  static_cast<std::int64_t>(fec_session.crit_gap_ms) *
                      1'000'000));
          tx->enable_pacing(ga::wire::PaceConfig{}, tns, link_budget);
          ping_period_ns = 100'000'000;
          next_ping_ns = tns;
          rx = std::make_unique<ga::wire::BlockReceiver>(session, stream_cfg);
          relay_cls = fec_session.cls;
        }
        last_from = from;
        have_from = true;
        last_rx_ns = tns;
        last_gate_touch_ns = tns;
        gate->mark_auth(wid, tns);
        std::printf(
            "session up with %s  %s\n", ga::net::format_addr(from).c_str(),
            (fec_known && fec_session.enabled) ? "fec negotiated" : "fec off");
        if (fec_known && fec_session.enabled) {
          std::printf(
              "  fec: class=%s k=%u max_m=%u shard_max=%zu interleave=%u "
              "fb=%ums target=%.4g%% crit_gap=%ums\n",
              fec_session.cls == ga::fec::kClassStream
                  ? "stream"
                  : (fec_session.cls == ga::fec::kAdaptiveMode ? "adaptive"
                                                               : "critical"),
              static_cast<unsigned>(fec_session.k),
              static_cast<unsigned>(fec_session.max_m), fec_session.shard_max,
              static_cast<unsigned>(fec_session.interleave),
              static_cast<unsigned>(fec_session.fb_ms),
              static_cast<double>(fec_session.target_ppm) / 10000.0,
              static_cast<unsigned>(fec_session.crit_gap_ms));
        }
        std::fflush(stdout);
      }
      continue;
    }

    // 外层头把 record 与 shard 都藏进同一形状: 先解 20 字节, 再看 kind.
    ga::crypto::OuterHeader oh;
    std::span<const uint8_t> body;
    ga::crypto::Session* hit = nullptr;
    if (!sessions.unwrap(dg, &oh, &body, tns, &hit, /*count_miss=*/false)) {
      // 解不开: 会话在跑时, 唯一可能是 rekey 握手帧 (INIT / FINISH). 它们与
      // 垃圾帧在结构上无法区分, 只能交给握手状态机试; 不持有 PSK 的包在
      // mac1 那一步就被静默丢弃, 不会走到曲线运算.
      bool was_running = false;
      if (!feed_rekey(dg, from, tns, &was_running)) {
        // 没有 rekey 在跑时的解不开才是真的外层头错误. rekey 窗口里的重复
        // FINISH / 迟到 INIT 是正常的, 计进去会把掩码错误做成噪声.
        if (!was_running && tns >= rekey_grace_until) {
          sessions.note_outer_bad();
        }
      }
      continue;
    }
    // 仅在 AEAD 认证成功后提升 staged -> cur. 切换必须成对做: 接收层按新代
    // 解, 发送层按新代封; 只切一半的后果是"能收不能发", 而面板上看不出异常.
    const auto maybe_promote = [&](ga::crypto::Session* auth_sess) {
      if (!sessions.promote_if_staged(auth_sess, tns)) {
        return;
      }
      session = sessions.current();
      if (tx != nullptr) {
        tx->set_session(session);
      }
      if (rx != nullptr) {
        rx->set_session(session);
      }
      ++rekey_promoted;
      rekey_grace_until = tns + 3'000'000'000;
      std::printf("[%s] rekey promoted to the new generation\n", tag.c_str());
      std::fflush(stdout);
    };
    session = sessions.current();
    if (oh.kind == ga::crypto::kOuterKindShard) {
      if (rx == nullptr) {
        // 对端开了 FEC, 本端没开: 不是数据损坏, 是配置不一致.
        sessions.note_outer_bad();
        continue;
      }
      ga::fec::ShardHeader h;
      if (!ga::fec::parse_shard_header(oh.shard, &h)) {
        // 可能是握手帧恰好解成了"像 shard"的外层头. 再按握手试一次, 否则
        // 对端会一直重发同一个字节串, 永远被这里丢掉.
        if (feed_rekey(dg, from, tns, nullptr)) {
          continue;
        }
        sessions.note_outer_bad();
        continue;  // 畸形片: 和认证失败一样静默丢, 不拖垮隧道
      }
      std::vector<uint8_t> whole;
      std::uint32_t bid = 0;
      ga::crypto::Session* auth_sess = nullptr;
      if (rx->feed(h, body, hit, tns, &whole, &bid, &auth_sess)) {
        maybe_promote(auth_sess);
        // 只有整块通过 AEAD 认证才刷新回包地址: UDP 模式下外层头未认证,
        // 提前更新会让任意伪造 >20B 包以 1/256 概率劫持 last_from.
        last_from = from;
        have_from = true;
        last_rx_ns = tns;
        last_business_ns = tns;  // 块里装的就是业务帧
        if (tns - last_gate_touch_ns >= 500'000'000) {
          gate->mark_auth(wid, tns);
          last_gate_touch_ns = tns;
        }
        // 整块出来了. 中继模式下它是"一批待投递的信封", echo 模式下它是
        // 一个原样回显的块 — 两者在这里分叉, 因为它们的语义完全不同:
        // 前者要拆开逐个 sendto, 后者要把整块字节原封不动送回去.
        if (relay != nullptr) {
          foreach_frame(whole, [&](std::span<const uint8_t> frame) {
            ga::proxy::FlowEnvelope fe;
            if (!ga::proxy::parse_flow_envelope(frame, &fe)) {
              ++relay->malformed;
              return;
            }
            sockaddr_storage target{};
            if (!relay_target(relay.get(), fe.env, tns, &target)) {
              return;
            }
            ExitRelay::Flow* fp =
                relay_flow(relay.get(), fe.flow_id, &target, tns);
            if (fp == nullptr) {
              return;
            }
            if (fp->sock.send(fe.env.data, target) < 0) {
              ++relay->send_failed;
              return;
            }
            ++relay->up;
            ++fp->up;
            local_udp_rx_bytes += fe.env.data.size();
          });
          if (relay->pinned_limit_exceeded) {
            std::printf(
                "[%s] peer sent more than %zu static flows, dropping the "
                "session\n",
                tag.c_str(), kMaxPinnedFlows);
            std::fflush(stdout);
            break;
          }
          continue;
        }
        // 整块出来了就原样回显, **类别照搬片头**. 回显成连续流会让对端把
        // 关键包的往返算进流量的统计里 — 两侧的口径一起失真.
        tx->add(h.cls, whole, tns);
        shards.clear();
        tx->poll(tns, &shards);
        send_shards(*cable, from, shards, &sim, &err);
      }
      continue;
    }

    uint8_t type = 0;
    if (hit == nullptr || !hit->open_record(oh, dg, body, &plain, &type)) {
      // 认证失败不拖垮隧道. 真实链路上残包, 扫描, 被中间设备改过的包都会走到
      // 这里, 而它们全都长得一样: 不合法. 区别在于计数, 不在处置.
      // 唯一例外: 握手帧被 unwrap 误判成 record 时, 这里再按握手试一次.
      feed_rekey(dg, from, tns, nullptr);
      continue;
    }
    maybe_promote(hit);
    last_rx_ns = tns;  // 过了认证 = 对端此刻确实在这条线上
    if (tns - last_gate_touch_ns >= 500'000'000) {
      gate->mark_auth(wid, tns);
      last_gate_touch_ns = tns;
    }
    if (type == ga::crypto::kRecordPad) {
      continue;
    }
    if (type == ga::crypto::kRecordStream) {
      last_business_ns = tns;
      if (tcp_session && tcp_mgr != nullptr) {
        tcp_mgr->on_frame(plain, tns);
      } else {
        ++tcp_unexpected;
      }
      continue;
    }
    Probe probe;
    if (handle_ping(plain, type, &probe)) {
      if (probe.seq != 0) {
        frame_loss.report(tns, probe.rx_frames, cable->tx_frames());
      }
      // 回 PONG 用原样序号和时间戳: RTT 由发起端算, 回程不需要再记一次时钟;
      // 序号原样带回, 发起端才有办法把 PONG 和某一发 PING 对上.
      err.clear();
      send_pong(*cable, from, session, probe, &ping_scratch, &err);
      last_from = from;
      have_from = true;
      continue;
    }
    if (handle_pong(plain, type, &probe)) {
      if (probe.tns > 0 && probe.tns <= tns) {
        ping_rtt_ns = tns - probe.tns;
        last_pong_ns = tns;
        if (tx != nullptr) {
          tx->on_rtt_sample(ping_rtt_ns, tns);
        }
        if (tcp_mgr != nullptr && tcp_session) {
          tcp_mgr->on_rtt_sample(ping_rtt_ns, tns);
        }
      }
      // 只有周期探测 (seq != 0) 才进丢包对账; rekey 确认 PING 的 PONG
      // 不代表一次采样, 计进去会把分母和分子同时撑大.
      if (probe.seq != 0) {
        ++pongs_seen;
        frame_loss.report(tns, probe.rx_frames, cable->tx_frames());
      }
      last_from = from;
      have_from = true;
      continue;
    }
    if (type == ga::crypto::kRecordFeedback && tx != nullptr) {
      // 控制帧. 类型字节进了 AAD, 所以"把数据帧冒充成反馈"在线上不可能;
      // 累计计数器又让它天然对丢反馈免疫. 这是发送侧唯一能知道"对端到底
      // 收到了多少"的入口 — 没有它, 倍率只能靠猜.
      consume_feedback(plain, tx.get(), tns);
      last_from = from;
      have_from = true;
      continue;
    }
    // 走到这里的都是数据帧 (PING/PONG/反馈在上面已经 continue). 不管后面是
    // 中继还是回显, 哪怕配置不一致, 它都是"这条隧道还在承载业务"的证据.
    last_business_ns = tns;
    if (tx != nullptr) {
      // 块模式下的记录层只承载控制帧. 数据帧出现在这里 = 对端没开块模式.
      // 混着跑不可行 (一端的片在另一端会被当成畸形记录层帧), 所以宁可
      // 拒掉并说清楚, 也不要"顺手 echo"把两边的统计口径都搅坏.
      std::printf(
          "record-layer data on a block-mode session: peer negotiated fec "
          "off?\n");
      std::fflush(stdout);
      continue;
    }
    if (relay != nullptr) {
      // 直通模式的中继: 一个记录层数据帧就是一个信封, 直接投递, 不回显.
      ga::proxy::FlowEnvelope fe;
      if (!ga::proxy::parse_flow_envelope(plain, &fe)) {
        ++relay->malformed;
        continue;
      }
      sockaddr_storage target{};
      if (!relay_target(relay.get(), fe.env, tns, &target)) {
        continue;
      }
      ExitRelay::Flow* fp = relay_flow(relay.get(), fe.flow_id, &target, tns);
      if (fp == nullptr) {
        if (relay->pinned_limit_exceeded) {
          std::printf(
              "[%s] peer sent more than %zu static flows, dropping the "
              "session\n",
              tag.c_str(), kMaxPinnedFlows);
          std::fflush(stdout);
          break;
        }
        continue;
      }
      if (fp->sock.send(fe.env.data, target) < 0) {
        ++relay->send_failed;
        continue;
      }
      ++relay->up;
      ++fp->up;
      local_udp_rx_bytes += fe.env.data.size();
      continue;
    }
    if (!session->seal(plain, &sealed)) {
      continue;
    }
    // 回给 `from` 而不是"记住的那个对端地址". 会话绑定的是密钥, 不是地址:
    // 一条已经认证的会话换了出口 (换网, 换线缆), 只要包还是同一个密钥签的,
    // 就应该继续为它服务. 地址相等从来不是安全属性, 密钥才是.
    //
    // 注意 fakeTCP 下线缆本身是绑死四元组的 (Cable::send 会拒绝发给别的地址),
    // 所以"换出口继续服务"只在 UDP 下成立. 这不是回退: fakeTCP 的连接语义本就
    // 不允许无协商换出口, 换网必须重连 — 而重连由探活发现, 见下.
    cable->send(sealed, from, &err);
  }

  if (tcp_mgr != nullptr) {
    tcp_mgr->link_down(now_ns());
  }
  if (tcp_unexpected != 0) {
    std::printf("[%s] tcp: %llu unexpected stream frame(s) dropped\n",
                tag.c_str(), static_cast<unsigned long long>(tcp_unexpected));
    std::fflush(stdout);
  }

  char srv_rtt[32];
  if (rtt_is_fresh(now_ns(), last_pong_ns)) {
    std::snprintf(srv_rtt, sizeof(srv_rtt), "%.2f ms",
                  static_cast<double>(ping_rtt_ns) / 1e6);
  } else {
    std::snprintf(srv_rtt, sizeof(srv_rtt), "n/a");
  }
  std::printf(
      "[srv%d] server done: %llu frames out, %llu in  ping %llu/%llu  rtt %s\n",
      wid, static_cast<unsigned long long>(cable->tx_frames()),
      static_cast<unsigned long long>(cable->rx_frames()),
      static_cast<unsigned long long>(pongs_seen),
      static_cast<unsigned long long>(pings_sent), srv_rtt);
  if (relay != nullptr) {
    // 三个数分开报. "上游 0"和"上游有, 下游 0"是两种完全不同的故障:
    // 前者是客户端没把包送到出口, 后者是目标压根没回 — 而它们的共同症状
    // 在游戏里都是"卡住不动".
    std::printf(
        "[srv%d] relay: flows %zu  up %llu  down %llu  bad %llu  trunc %llu  "
        "nores %llu  txfail %llu\n",
        wid, relay->flows.size(), static_cast<unsigned long long>(relay->up),
        static_cast<unsigned long long>(relay->down),
        static_cast<unsigned long long>(relay->malformed),
        static_cast<unsigned long long>(relay->truncated),
        static_cast<unsigned long long>(relay->unresolved),
        static_cast<unsigned long long>(relay->send_failed));
  }
  if (announce_wait != nullptr && authenticated) {
    // 认证过的会话结束, 下一轮回池等新 SYN 时再说一次.
    *announce_wait = true;
  }
  return ServeResult::kDone;
}

int cmd_tunnel_server(int argc, char** argv) {
  TunnelArgs args;
  // 角色化的参数表: 客户端专用参数 (FEC, 中继类别, SOCKS5, 静态映射) 在服务端
  // 直接报错, 而不是收下再忽略 — "我明明配了"和"配了没生效"必须是两种症状.
  if (!parse_tunnel_args(argc, argv, ga::cli::OptScope::kServer, &args)) {
    return 2;
  }
  if (args.listen_port == 0) {
    std::fprintf(stderr, "need --listen <port>\n");
    return 2;
  }
  if (!validate_tunnel_args(args)) {
    return 2;
  }
  if (args.tcp && !args.relay) {
    std::fprintf(stderr, "--tcp on the server requires --relay\n");
    return 2;
  }
  ga::crypto::Psk psk{};
  if (!load_psk(args, &psk)) {
    return 2;
  }

  // UDP 服务端只能有一个 worker 持有端口.
  //
  // 多 worker 的前提是"每个 worker 都能看到全部报文, 再按四元组自己过滤"—
  // fakeTCP 靠 BPF 目的端口 + userspace 比较 src_port 满足它. UDP 拿不到这个
  // 前提: 内核把每个 datagram 只投给**一个** socket (实测是最后 bind 的那个),
  // 所以 N 个 worker 里从来只有一个在收包. 更要命的是空闲 worker 回池子会重新
  // bind, 新 bind 顶到内核查找链最前面, 把正在跑的会话的入向报文整个抢走 —
  // 症状是闲置几秒后上行彻底静默, 而下行和控制帧还通, 看着像对端死了.
  //
  // 压成 1 不是降级, 是 UDP 唯一能成立的行为. 真要多客户端请走 fakeTCP.
  ga::net::CableKind kind;
  std::string kind_err;
  if (!ga::net::parse_cable(args.cable, &kind, &kind_err)) {
    std::fprintf(stderr, "%s\n", kind_err.c_str());
    return 2;
  }
  if (kind == ga::net::CableKind::kUdp && args.workers > 1) {
    std::printf("  workers: %d -> 1 (udp: one kernel socket per port)\n",
                args.workers);
    args.workers = 1;
  }

  // 每个 worker 一根线缆, 一条会话; 对端 idle 或 RST 后回池子里接下一个.
  // 线程不是"一条连接一个线程"的永久占用: worker 数就是并发客户端数上限,
  // 而总客户端数没有上限.
  ga::monitor::MonitorHub monitor_hub(ga::monitor::Role::kServer,
                                      static_cast<std::uint32_t>(args.workers),
                                      GA_GIT_REV);
  ga::monitor::WatchServer watch_server;
  start_watch_socket(args, &monitor_hub, &watch_server);

  AcceptGate gate(args.workers);
  std::atomic<bool> fatal{false};
  std::vector<std::thread> workers;
  workers.reserve(static_cast<std::size_t>(args.workers));
  std::printf(
      "tunnel server: %d workers on %s:%u  proto ga/5  per-session fec\n",
      args.workers, args.bind.c_str(), args.listen_port);
  if (args.relay) {
    std::printf("  exit relay: %s  per-flow sockets  class=negotiated\n",
                args.relay_bind.c_str());
  }
  if (args.tcp) {
    char rate_buf[24];
    ga::fmt::bitrate(args.tcp_rate_kbps / 1000.0, rate_buf, sizeof(rate_buf));
    std::printf("  tcp proxy: max %d streams/session  idle %dms  rate %s%s\n",
                args.tcp_max_streams, args.tcp_idle_ms, rate_buf,
                args.tcp_rate_kbps > 0 ? "" : " (auto probe)");
  }
  std::fflush(stdout);

  for (int i = 0; i < args.workers; ++i) {
    workers.emplace_back([&, i] {
      auto link_budget = std::make_shared<ga::wire::LinkBudget>();
      link_budget->configure(budget_config(args), now_ns());
      bool announce_wait = true;
      while (!fatal.load(std::memory_order_relaxed)) {
        const ServeResult rc = serve_one_client(
            args, psk, &gate, i, link_budget, &monitor_hub, &announce_wait);
        monitor_hub.clear(static_cast<std::uint32_t>(i));
        gate.release(i);
        if (rc == ServeResult::kFatal) {
          fatal.store(true, std::memory_order_relaxed);
          break;
        }
        // 刚放掉对端的槽就立刻再抢同一个 SYN 没有意义; 给内核一点时间把
        // 上一会话的尾包收干净.
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
      }
    });
  }
  for (auto& t : workers) {
    t.join();
  }
  return fatal.load(std::memory_order_relaxed) ? 1 : 0;
}

// ── 探活: 记录层 PING/PONG ──────────────────────────────────────────────────
//
// 为什么不能用墙钟 idle 顶替: timeout 只会说"我多久没收到东西", 它分不清
// "链路断了"和"这局游戏正好 200ms 没有包". PING/PONG 给出的是**往返**证据:
// 发出去, 在对端被认证过, PONG 回来 — 这条链路此刻是活的. 它同时给出 RTT,
// 正好是面板上唯一缺的那一项线缆级观测 (FEC 的 RTT 包含攒批, 不是同一回事).
//
// 类型选 5: 1/2/3 是数据/pad/反馈, 4 是片类型首字节 (static_assert 钉住).

std::array<uint8_t, 24> encode_probe(const Probe& probe) {
  std::array<uint8_t, 24> raw{};
  std::uint64_t v = probe.seq;
  for (int i = 0; i < 8; ++i) {
    raw[static_cast<std::size_t>(i)] =
        static_cast<uint8_t>((v >> (i * 8)) & 0xffu);
  }
  v = static_cast<std::uint64_t>(probe.tns);
  for (int i = 0; i < 8; ++i) {
    raw[static_cast<std::size_t>(8 + i)] =
        static_cast<uint8_t>((v >> (i * 8)) & 0xffu);
  }
  v = probe.rx_frames;
  for (int i = 0; i < 8; ++i) {
    raw[static_cast<std::size_t>(16 + i)] =
        static_cast<uint8_t>((v >> (i * 8)) & 0xffu);
  }
  return raw;
}

void send_ping(ga::net::Cable& cable, const sockaddr_storage& to,
               ga::crypto::Session* session, const Probe& probe,
               std::vector<uint8_t>* scratch, std::string* err) {
  const std::array<uint8_t, 24> raw = encode_probe(probe);
  if (session->seal_as(ga::crypto::kRecordPing, raw, scratch)) {
    cable.send(*scratch, to, err);
  }
}

bool decode_probe(std::span<const uint8_t> plain, Probe* out) {
  if (plain.size() != 24) {
    return false;
  }
  std::uint64_t seq = 0;
  std::uint64_t tns = 0;
  std::uint64_t rx_frames = 0;
  for (int i = 0; i < 8; ++i) {
    seq |= static_cast<std::uint64_t>(plain[static_cast<std::size_t>(i)])
           << (i * 8);
    tns |= static_cast<std::uint64_t>(plain[static_cast<std::size_t>(8 + i)])
           << (i * 8);
    rx_frames |=
        static_cast<std::uint64_t>(plain[static_cast<std::size_t>(16 + i)])
        << (i * 8);
  }
  out->seq = seq;
  out->tns = static_cast<std::int64_t>(tns);
  out->rx_frames = rx_frames;
  return true;
}

// 返回 true = 这是 PING (调用方应回 PONG). PONG 走 handle_pong.
bool handle_ping(std::span<const uint8_t> plain, std::uint8_t type,
                 Probe* out) {
  return type == ga::crypto::kRecordPing && decode_probe(plain, out);
}

bool handle_pong(std::span<const uint8_t> plain, std::uint8_t type,
                 Probe* out) {
  return type == ga::crypto::kRecordPong && decode_probe(plain, out);
}

void send_pong(ga::net::Cable& cable, const sockaddr_storage& to,
               ga::crypto::Session* session, const Probe& probe,
               std::vector<uint8_t>* scratch, std::string* err) {
  // 序号和时间戳原样回带, 但 rx_frames 必须换成"本端当前收到了多少",
  // 否则发起端拿回去的还是自己的数, 对账恒等于 0 丢包.
  Probe pong = probe;
  pong.rx_frames = cable.rx_frames();
  const std::array<uint8_t, 24> raw = encode_probe(pong);
  if (!session->seal_as(ga::crypto::kRecordPong, raw, scratch)) {
    // 之前这里把 seal 失败静默吞掉 (只发不发, err 留空), PONG 凭空消失
    // 而调用方看到的是"发送成功". 错误必须说出来.
    *err = "seal PONG failed";
    return;
  }
  cable.send(*scratch, to, err);
}

// 客户端一次会话尝试的结局. 代理/映射模式下 kRetry 走进程内重连 (重新解析
// --peer, 重新握手, 重建线缆); 只有重试无意义的错误才 kFatal 退进程.
enum class SessionEnd { kProbeDone, kRetry, kFatal };

int cmd_tunnel_client(int argc, char** argv) {
  TunnelArgs args;
  if (!parse_tunnel_args(argc, argv, ga::cli::OptScope::kClient, &args)) {
    return 2;
  }
  if (args.peer.empty()) {
    std::fprintf(stderr, "need --peer <host:port>\n");
    return 2;
  }
  if (!validate_tunnel_args(args)) {
    return 2;
  }
  if (args.tcp && args.socks5_port == 0 && args.tcp_forwards.empty()) {
    std::fprintf(stderr,
                 "--tcp requires --socks5 or --tcp-forward on the client\n");
    return 2;
  }
  ga::crypto::Psk psk{};
  if (!load_psk(args, &psk)) {
    return 2;
  }
  apply_relay_defaults(&args);
  // 客户端是 FEC 策略的唯一所有者. 这份参数是**请求**, 实际生效值以服务端
  // RESP 回显为准 (见会话建立处); 服务端没有任何 FEC 命令行参数可配.
  const ga::wire::FecParams fec_want = fec_params_from_args(args);
  std::array<uint8_t, ga::crypto::kSessionOptLen> fec_opts{};
  ga::wire::encode_fec_params(fec_want, &fec_opts);
  ga::wire::FecParams fec_eff;
  bool fec_eff_known = false;
  ga::net::CableKind kind;
  std::string err;
  if (!ga::net::parse_cable(args.cable, &kind, &err)) {
    std::fprintf(stderr, "%s\n", err.c_str());
    return 2;
  }

  // ── 本地 SOCKS5 代理 ──────────────────────────────────────────────────────
  //
  // 两个 socket, 职责不同, 且不能合并:
  // · TCP 监听: 只跑 SOCKS5 控制握手. 它是"游戏允许我用这条 UDP 关联"的
  // 凭证, 对端关闭即撤销 — 所以它必须是一条真的, 会被关掉的连接,
  // 而不是一次性的握手响应.
  // · UDP: 收游戏的 datagram, 也把回复送回给游戏. 它的端口就是 BND.PORT,
  // 游戏拿到之后往这儿发.
  //
  // 两者绑同一地址 (默认 127.0.0.1; 要让局域网设备用就设 0.0.0.0).
  // BND 里回的必须是客户端真能到达的地址: 绑通配地址时由 Socks5Server 用控制
  // 连接的本端地址替换 (见 socks5.cpp), 否则一部分实现会把 UDP 打到自己
  // 那边的 0.0.0.0 — 关联成功, 包出不去, 且没有任何报错.
  //
  // 隧道本身仍然只有一条线缆, 一个会话: 多路复用发生在载荷的信封里, 不在
  // 传输层. 这正是本阶段不必先给线缆层加五元组分流的原因 — 控制连接是本机
  // TCP, 从不进隧道.
  std::unique_ptr<ga::proxy::Socks5Server> socks5;
  std::unique_ptr<ga::proxy::TcpStreamManager> tcp_mgr;
  std::uint64_t tcp_unexpected = 0;
  ga::net::UdpSocket relay_sock;
  std::uint8_t relay_cls = ga::fec::kClassCritical;
  if (args.relay_class == "stream") {
    relay_cls = ga::fec::kClassStream;
  } else if (args.relay_class == "adaptive") {
    relay_cls = ga::fec::kAdaptiveMode;
  }

  // ── 本地静态端口映射 ──────────────────────────────────────────────────────
  //
  // 一条映射 = 一个本地 UDP 监听 socket + 一个固定目标. 它和 SOCKS5 入口共用
  // 同一张流表: 每个本地源地址一条流, 服务端因此各自分到一个出口 socket,
  // 两台设备打同一个目标时回包也不会串.
  struct ForwardIngress {
    sockaddr_storage target{};
    ga::net::UdpSocket sock;
  };
  std::vector<ForwardIngress> forwards;
  // 静态 TCP 映射: 一个本地 listener + 固定目标信封. accept 到的每个连接
  // 是独立的 TCP 流 (一条 stream_id), 目标由这条映射固定. 与 UDP 不同,
  // 这里不存在"本地源地址 -> 流"的复用表: 每个连接本来就是新流.
  struct TcpForwardIngress {
    sockaddr_storage target{};
    std::vector<std::uint8_t> target_env;
    ga::net::TcpListener listener;
  };
  std::vector<TcpForwardIngress> tcp_forwards;
  std::uint64_t tcp_fwd_accepted = 0;
  std::uint64_t tcp_fwd_accept_fail = 0;
  // "有没有本地入口"取代原来的 "socks5 != nullptr": 静态映射既不发探测包,
  // 也只在有本地包时才有活干 — 那些 socket 现在直接进 poll 集合, 所以
  // "醒着才看得见"不再意味着"必须一直醒着".
  const bool local_ingress = args.socks5_port != 0 ||
                             !args.udp_forwards.empty() ||
                             !args.tcp_forwards.empty();

  // 共享入口上的多路复用表. key 是"入口序号 + 本地 UDP 源地址": 只按源地址
  // 会在两个本地端口上撞键, 把 A 端口的回包送给 B 端口.
  struct GameFlow {
    sockaddr_storage src{};
    std::uint64_t last_ns = 0;
    std::uint32_t ingress = 0;  // 0 = SOCKS5 relay_sock, i+1 = forwards[i]
  };
  std::unordered_map<std::uint32_t, GameFlow> game_flows;
  std::unordered_map<std::string, std::uint32_t> game_src_to_id;
  std::uint32_t next_flow_id = 1;
  std::uint64_t relay_up = 0;
  std::uint64_t relay_down = 0;
  std::uint64_t relay_bad = 0;
  std::uint64_t relay_truncated = 0;  // 游戏进程发了超过 kMaxDatagram 的包
  std::uint64_t relay_unknown = 0;
  // 静态映射单独记账: 和 SOCKS5 混在一起时, "到底哪条入口在丢包"就答不了.
  std::uint64_t fwd_up = 0;
  std::uint64_t fwd_down = 0;
  std::uint64_t fwd_truncated = 0;
  std::uint64_t fwd_over = 0;      // 静态流已到 16 条, 第 17 个本地源被丢
  std::uint64_t flow_expired = 0;  // 空闲超过 --flow-ttl-ms 被回收的流
  std::vector<uint8_t> flow_env;
  std::vector<uint8_t> game_out;
  std::array<uint8_t, kMaxDatagram> relay_buf{};

  const auto flow_key = [](std::uint32_t ingress, const sockaddr_storage& src) {
    std::string key = std::to_string(ingress);
    key.push_back('|');
    key += ga::net::format_addr(src);
    return key;
  };

  // 按"入口 + 本地源地址"取 (或分配) 流 ID. 淘汰是 LRU + 空闲 TTL 两道: LRU
  // 只在表满时动手, TTL (--flow-ttl-ms, 默认 10 分钟) 收掉的是没人再建新流时的
  // 残留. TTL 放宽到分钟级而不是秒级: 挂机复活那一刻会被当成新流 (新源端口),
  // 那正是"复活后卡一下"的来源.
  const auto flow_for = [&](std::uint32_t ingress, const sockaddr_storage& src,
                            std::int64_t tns) -> std::uint32_t {
    const std::string key = flow_key(ingress, src);
    auto it = game_src_to_id.find(key);
    if (it != game_src_to_id.end()) {
      game_flows[it->second].last_ns = static_cast<std::uint64_t>(tns);
      return it->second;
    }
    if (ingress != 0) {
      // 静态流硬上限是两端共同约束: 客户端不允许建第 17 条 (发出去服务端
      // 会断开整条会话), 本地这包直接丢并计 `over`.
      std::size_t pinned_flows = 0;
      for (const auto& entry : game_flows) {
        if (entry.second.ingress != 0) {
          ++pinned_flows;
        }
      }
      if (!ga::net::pinned_admissible(pinned_flows)) {
        return 0;
      }
    }
    if (game_flows.size() >= kMaxRelayFlows) {
      // 静态映射的流不参与淘汰: 换掉它等于让游戏服看到一个全新的源端口.
      // 静态流有 16 条硬上限, 所以动态流总能找到淘汰对象.
      auto victim = ga::net::lru_victim(
          game_flows.begin(), game_flows.end(),
          [](const auto& entry) { return entry.second.ingress != 0; },
          [](const auto& entry) { return entry.second.last_ns; });
      game_src_to_id.erase(
          flow_key(victim->second.ingress, victim->second.src));
      game_flows.erase(victim);
    }
    // 0 保留, 最高位留给静态映射标记 (kFlowIdPinned), 所以 ID 空间只有
    // 31 位. 长时间高频换源把计数推过 2^31 时必须回绕, 不能悄悄撞上标记.
    std::uint32_t id = ga::proxy::flow_id_base(next_flow_id);
    for (;;) {
      if (id == 0) {
        id = 1;
      }
      if (game_flows.find(id) == game_flows.end()) {
        break;
      }
      id = ga::proxy::flow_id_base(id + 1);
    }
    next_flow_id = id + 1;
    game_flows.emplace(id,
                       GameFlow{src, static_cast<std::uint64_t>(tns), ingress});
    game_src_to_id.emplace(key, id);
    return id;
  };

  // 一条路径共享的速率预算: 客户端只有 --peer 一个对端, 进程级单例, 会话
  // 重连时保留上次估计; UDP stream 整形器和 TCP 管理器共用这一份.
  auto link_budget = std::make_shared<ga::wire::LinkBudget>();
  link_budget->configure(budget_config(args), now_ns());

  if (args.tcp && (args.socks5_port != 0 || !args.tcp_forwards.empty())) {
    ga::proxy::TcpStreamManager::Config tcfg;
    tcfg.server = false;
    tcfg.max_streams = static_cast<std::size_t>(args.tcp_max_streams);
    tcfg.idle_timeout_ns =
        static_cast<std::int64_t>(args.tcp_idle_ms) * 1'000'000;
    tcfg.rate_cap_bytes_per_sec =
        args.tcp_rate_kbps > 0
            ? static_cast<double>(args.tcp_rate_kbps) * 1000.0 / 8.0
            : 0.0;
    tcfg.link_budget = link_budget;
    tcp_mgr = std::make_unique<ga::proxy::TcpStreamManager>(
        tcfg, ga::proxy::TcpStreamManager::FrameSender{});
  }

  if (args.socks5_port != 0) {
    // TCP 和 UDP 端口空间独立, UDP relay 固定绑与 SOCKS5 控制监听同号的端口:
    // 端口可预测, 防火墙只需按同一个端口号同时放行 TCP 与 UDP.
    if (!relay_sock.bind(args.socks5_port, args.socks5_bind)) {
      std::fprintf(stderr, "socks5 udp relay bind failed on %s: %s\n",
                   args.socks5_bind.c_str(), std::strerror(errno));
      return 1;
    }
    relay_sock.set_buffers(1 << 20, 1 << 20);
    socks5 = std::make_unique<ga::proxy::Socks5Server>();
    if (!socks5->listen(args.socks5_port, args.socks5_bind, &err)) {
      std::fprintf(stderr, "socks5 listen failed: %s\n", err.c_str());
      return 1;
    }
    sockaddr_storage ep{};
    if (!ga::net::parse_addr(args.socks5_bind, relay_sock.local_port(), &ep)) {
      std::fprintf(stderr, "bad --socks5 bind address: %s\n",
                   args.socks5_bind.c_str());
      return 1;
    }
    socks5->set_relay_endpoint(ep);
    if (tcp_mgr != nullptr) {
      socks5->set_connect_handler(
          [&](ga::proxy::Socks5Server::ConnectRequest&& req) {
            tcp_mgr->on_local_connect(req.fd, req.target, now_ns());
          });
    }
    std::printf("  socks5: %s:%u   udp relay %s:%u   class=%s",
                args.socks5_bind.c_str(), socks5->port(),
                args.socks5_bind.c_str(), relay_sock.local_port(),
                args.relay_class.c_str());
    if (tcp_mgr != nullptr) {
      char tcp_rate_buf[24];
      ga::fmt::bitrate(args.tcp_rate_kbps / 1000.0, tcp_rate_buf,
                       sizeof(tcp_rate_buf));
      std::printf("   tcp: max %d streams  idle %dms  rate %s%s",
                  args.tcp_max_streams, args.tcp_idle_ms, tcp_rate_buf,
                  args.tcp_rate_kbps > 0 ? "" : " (auto probe)");
    }
    std::printf("\n");
    std::fflush(stdout);
  }

  for (const auto& spec : args.udp_forwards) {
    ForwardIngress fi;
    if (!ga::net::parse_addr(spec.target, 0, &fi.target)) {
      std::fprintf(stderr, "bad --udp-forward target: %s\n",
                   spec.target.c_str());
      return 2;
    }
    if (!fi.sock.bind(spec.local_port, spec.bind)) {
      std::fprintf(stderr, "udp-forward bind %s:%u failed: %s\n",
                   spec.bind.c_str(), spec.local_port, std::strerror(errno));
      return 1;
    }
    fi.sock.set_buffers(1 << 20, 1 << 20);
    std::printf("  udp-forward: %s:%u -> %s   class=%s\n", spec.bind.c_str(),
                spec.local_port, spec.target.c_str(), args.relay_class.c_str());
    forwards.push_back(std::move(fi));
  }
  if (!forwards.empty()) {
    std::fflush(stdout);
  }

  for (const auto& spec : args.tcp_forwards) {
    TcpForwardIngress ti;
    if (!ga::net::parse_addr(spec.target, 0, &ti.target)) {
      std::fprintf(stderr, "bad --tcp-forward target: %s\n",
                   spec.target.c_str());
      return 2;
    }
    // OPEN 目标信封与 SOCKS5 CONNECT 的 ATYP|ADDR|PORT 同形. 目标固定为
    // IPv4 字面量, 所以这里只借 write_envelope 编码, 不在本地解析任何域名.
    if (!ga::proxy::write_envelope(ti.target, std::span<const std::uint8_t>(),
                                   &ti.target_env)) {
      std::fprintf(stderr, "bad --tcp-forward target: %s\n",
                   spec.target.c_str());
      return 2;
    }
    if (!ti.listener.listen(spec.local_port, spec.bind, &err)) {
      std::fprintf(stderr, "tcp-forward bind %s:%u failed: %s\n",
                   spec.bind.c_str(), spec.local_port, err.c_str());
      return 1;
    }
    std::printf("  tcp-forward: %s:%u -> %s   max %d streams  idle %dms\n",
                spec.bind.c_str(), spec.local_port, spec.target.c_str(),
                args.tcp_max_streams, args.tcp_idle_ms);
    tcp_forwards.push_back(std::move(ti));
  }
  if (!tcp_forwards.empty()) {
    std::fflush(stdout);
  }

  // 业务闲时断开之后的状态: 不主动建链, 等本地入口出现第一个 datagram.
  // SOCKS5 控制连接照常服务 (游戏先 ASSOCIATE 再发 UDP); 真正触发建链的是
  // relay_sock / 静态映射上的可读事件. 等待期间一个字节都不发, 触发连接的那
  // 个包留在内核接收缓冲里 (主循环在 established 之前不读入口), 握手完成后
  // 原样送出 — 所以按需重连不会丢第一个包.
  const auto wait_for_local_request = [&]() {
    std::printf("idle; waiting for local traffic to reconnect\n");
    std::fflush(stdout);
    std::vector<pollfd> fds;
    for (;;) {
      fds.clear();
      poll_add(&fds, relay_sock.fd());
      for (const auto& f : forwards) {
        poll_add(&fds, f.sock.fd());
      }
      // 静态 TCP 映射的 listener 同样算本地业务: 有待接连接才醒来建链,
      // 连接留在 listen backlog 里等主循环 accept (不在等待阶段接, 否则
      // 握手失败回退时会把刚接的连接带进 link_down 一起关掉).
      for (const auto& tf : tcp_forwards) {
        poll_add(&fds, tf.listener.fd());
      }
      // 这之后的 fd 属于 SOCKS5 控制连接: 只服务, 不算"有业务".
      const std::size_t udp_count = fds.size();
      if (udp_count == 0 && socks5 == nullptr) {
        return;  // 没有本地入口 (理论上到不了): 别在这里空转
      }
      if (socks5 != nullptr) {
        socks5->append_pollfds(&fds);
      }
      const int n = ::poll(fds.data(), fds.size(), -1);
      if (n < 0) {
        if (errno == EINTR) {
          continue;
        }
        return;  // poll 坏到这个程度, 交给下一轮尝试去报错
      }
      if (socks5 != nullptr) {
        socks5->poll(now_ns());
      }
      if (tcp_mgr != nullptr && tcp_mgr->has_pending_open()) {
        std::printf("local TCP CONNECT; reconnecting\n");
        std::fflush(stdout);
        return;
      }
      for (std::size_t i = 0; i < udp_count; ++i) {
        if ((fds[i].revents & POLLIN) != 0) {
          std::printf("local traffic; reconnecting\n");
          std::fflush(stdout);
          return;
        }
      }
    }
  };

  // ── 会话循环 ──────────────────────────────────────────────────────────────
  //
  // 一次尝试 = 一条完整的新连接: 重新解析 --peer (服务端换 IP 后不必重启
  // 客户端), 重新握手, 重建线缆 — fakeTCP 因此拿到新的 ISN, 旧连接在对端
  // 和内核里都是死的, 下一轮走完整的认证链路.
  //
  // 本地入口建在循环之外: 端口必须原地不动, 否则游戏看到的是"连接被拒"
  // 而不是"卡一下". 会话失败也不退出进程靠 systemd 重试 — 那样本地监听会
  // 消失再出现, 重试间隔还不受控. 只有 PSK 不符这类重试无意义的错误才退出.
  ga::monitor::MonitorHub monitor_hub(ga::monitor::Role::kClient, 1,
                                      GA_GIT_REV);
  ga::monitor::WatchServer watch_server;
  start_watch_socket(args, &monitor_hub, &watch_server);

  int reconnect_backoff_ms = 0;
  bool prev_established = false;
  bool wait_for_traffic = false;
  int rc = 0;
  // INIT 的单调时间戳 (纳秒). 服务端按"严格大于此前接受过的值"拒收旧 INIT
  // 重放, 所以本进程发出的每个不同的 INIT (首次, 每轮 rekey, 每次重连) 都要
  // 比上一个更大. now_ns() 是 steady_clock, 本身单调; +1 兜住同一时刻连发.
  std::uint64_t last_init_ts_ns = 0;
  const auto next_init_ts_ns = [&last_init_ts_ns]() -> std::uint64_t {
    const auto now = static_cast<std::uint64_t>(now_ns());
    last_init_ts_ns = now > last_init_ts_ns ? now : last_init_ts_ns + 1;
    return last_init_ts_ns;
  };
  for (int attempt = 1;; ++attempt) {
    monitor_hub.clear(0);
    if (wait_for_traffic) {
      // 业务闲时断开后不主动重连: 等到本地入口真的有人要用, 再花一次
      // DNS + 握手的代价. 等待期间零流量, 对端也已经把 worker 还回池子.
      wait_for_traffic = false;
      reconnect_backoff_ms = 0;
      wait_for_local_request();
    } else if (attempt > 1) {
      // 刚正常断开 (业务闲时/对端失联) 的会话立即重连; 连续失败才退避.
      if (prev_established) {
        reconnect_backoff_ms = 0;
      } else if (reconnect_backoff_ms == 0) {
        reconnect_backoff_ms = kReconnectMinMs;
      } else {
        reconnect_backoff_ms =
            std::min(reconnect_backoff_ms * 2, kReconnectMaxMs);
      }
      const int wait_ms =
          reconnect_backoff_ms == 0
              ? 0
              : static_cast<int>(retry_jitter_ms(reconnect_backoff_ms * 0.8,
                                                 reconnect_backoff_ms * 1.2));
      std::printf("reconnecting (attempt %d)", attempt);
      if (wait_ms > 0) {
        std::printf(" in %.1f s", static_cast<double>(wait_ms) / 1000.0);
      }
      std::printf("\n");
      std::fflush(stdout);
      if (wait_ms > 0) {
        std::this_thread::sleep_for(std::chrono::milliseconds(wait_ms));
      }
    }
    // 这一轮怎么结束: 探针模式原样退出; 代理/映射模式下 kRetry 走重连,
    // kFatal 才是真的退出. on_demand = 业务闲时断开, 下一轮先等本地流量.
    SessionEnd end = SessionEnd::kProbeDone;
    bool on_demand = false;

    sockaddr_storage dst{};
    if (!ga::net::resolve_peer(
            args.peer, args.listen_port != 0 ? args.listen_port : 4042, &dst)) {
      std::fprintf(stderr, "cannot resolve peer: %s (DNS?)\n",
                   args.peer.c_str());
      if (!local_ingress) {
        return 2;
      }
      prev_established = false;
      continue;
    }
    ga::net::CableConfig ccfg;
    ccfg.kind = kind;
    ccfg.server = false;
    // fakeTCP 两端同端口 (设计如此); 没给 --listen 就用对端端口.
    // UDP 下 port=0 让内核挑临时端口.
    const uint16_t peer_port =
        ntohs(reinterpret_cast<const sockaddr_in*>(&dst)->sin_port);
    ccfg.port = kind == ga::net::CableKind::kFakeTcp ? peer_port : 0;
    // fakeTCP 默认仍兼容旧的"两端同端口"; 显式给 --local-port (或 --listen)
    // 才启用 sport≠dport.
    ccfg.local_port =
        kind == ga::net::CableKind::kFakeTcp
            ? (args.local_port != 0 ? args.local_port : args.listen_port)
            : 0;
    ccfg.peer = dst;
    ccfg.handshake_timeout_ms = args.timeout_ms;
    auto cable = ga::net::make_cable(kind);
    std::printf("tunnel client: opening %s -> %s ...\n",
                ga::net::cable_name(kind), args.peer.c_str());
    std::fflush(stdout);
    const auto opened = cable->open(ccfg, &err);
    if (opened != ga::net::OpenStatus::kOk) {
      std::fprintf(stderr, "cable open failed: %s\n", err.c_str());
      if (opened == ga::net::OpenStatus::kEnvBroken || !local_ingress) {
        return 1;
      }
      prev_established = false;
      continue;
    }

    ga::crypto::Handshake hs(ga::crypto::Role::kInitiator, psk, 0, fec_opts);
    std::vector<uint8_t> init;
    if (!hs.begin(&init, next_init_ts_ns())) {
      std::fprintf(stderr, "handshake begin failed: %s\n", hs.error());
      return 1;
    }

    ga::crypto::SessionSet sessions;
    ga::crypto::Session* session = nullptr;
    // rekey 只由发起方 (客户端) 触发. 服务端只负责响应 — 两端同时发起会在
    // 对端各自 stage 一份新代, 提升顺序无法协调, 而收益是零.
    std::unique_ptr<ga::crypto::Handshake> rekey_hs;
    std::vector<uint8_t> rekey_init;
    std::vector<uint8_t> rekey_finish;
    double rekey_next_send = 0.0;
    double rekey_confirm_deadline = 0.0;
    double rekey_started_ms = 0.0;
    std::int64_t next_rekey_ns = 0;
    std::uint64_t rekey_starts = 0;
    std::uint64_t rekey_done = 0;
    std::uint64_t rekey_fallbacks = 0;
    // 提升后的宽限期: 对端可能还在重发 RESP / FINISH, 它们解不开是正常的.
    std::int64_t rekey_grace_until = 0;
    std::unique_ptr<ga::wire::LayeredSender> tx;
    std::unique_ptr<ga::wire::BlockReceiver> rx;
    std::array<double, 4096> sent_at{};
    std::array<double, 4096> rtt_ms{};
    std::array<bool, 4096> echoed{};
    std::vector<uint8_t> reply;
    std::vector<uint8_t> plain;
    std::vector<uint8_t> sealed;
    std::vector<uint8_t> fb_scratch;
    std::vector<uint8_t> ping_scratch;
    std::vector<uint8_t> framed;
    std::vector<uint8_t> whole;
    std::vector<std::vector<uint8_t>> shards;
    // 每轮重建的 poll 集合 (线缆, 本地入口, SOCKS5 控制连接).
    std::vector<pollfd> poll_fds;
    // 同上: 片 (块模式) 或记录 (直通模式), 都装得进 1500.
    std::array<uint8_t, kMaxDatagram> buf{};

    const double t0 = now_ms();
    double next_init = t0;
    double next_send = t0;
    double deadline = t0 + static_cast<double>(args.timeout_ms);
    int seq = 0;
    int received = 0;
    bool established = false;
    // 业务包能不能开始走: 密钥在收到 RESP 时就齐了, FINISH 发出后服务端就会
    // 装会话, 而线缆保序 — 所以不必等服务端回第一帧认证过的包才开始发.
    // "等确认"只该决定什么时候算握手真的完成, 不该让本地第一个包多等一个
    // 往返 (实测冷启动里这就是 100-130ms).
    bool forwarding_ready = false;
    // 握手的最后一帧 (FINISH) 是"发出即算完成"的; 对端没收到时, 它会静默丢弃
    // 我们所有数据帧, 而客户端还以为会话健在, 直到 --idle-ms (默认 15s) 才发现.
    // 所以 FINISH 在收到第一帧认证过的对端帧之前要重发; 3 秒还等不到就重连.
    std::vector<uint8_t> finish_msg;
    double next_finish = 0.0;
    double confirm_deadline = 0.0;
    std::uint64_t pings_sent = 0;
    std::uint64_t pongs_seen = 0;
    double cable_rtt_ms = -1.0;
    std::int64_t last_pong_ns = -1;

    LinkSim sim(args.sim_loss);
    // 面板只在统计真的动了才打. 空闲时每周期刷两行, 会把真正值得看的
    // 丢包那几行淹掉 — "时时观察"不等于一直刷屏.
    std::uint64_t last_panel_blocks = 0;
    std::uint64_t last_panel_rx_shards = 0;
    LinkWindow link_win;
    PeerFrameLoss frame_loss;
    double last_tcp_loss = -1.0;
    // 采样周期取 stats_ms 与 log_ms 的较小值 (理由见服务端同名注释).
    const int sample_ms = std::min(args.stats_ms, args.log_ms);
    link_win.configure(sample_ms, args.log_ms);
    LinkMetrics link_metrics;
    const std::int64_t t0_ns = now_ns();
    const std::int64_t fb_period_ns =
        static_cast<std::int64_t>(args.fb_ms) * 1'000'000;
    const std::int64_t stats_period_ns =
        static_cast<std::int64_t>(sample_ms) * 1'000'000;
    const std::int64_t log_period_ns =
        static_cast<std::int64_t>(args.log_ms) * 1'000'000;
    // 0 = 关闭. 负值/过小由 cli 校验拦住.
    const std::int64_t rekey_period_ns =
        static_cast<std::int64_t>(args.rekey_ms) * 1'000'000;
    std::int64_t next_fb_ns = t0_ns + fb_period_ns;
    std::int64_t next_stats_ns = t0_ns + stats_period_ns;
    std::int64_t next_log_ns = t0_ns + log_period_ns;
    std::uint64_t local_udp_tx_bytes = 0;
    std::uint64_t local_udp_rx_bytes = 0;
    std::uint64_t prev_udp_tx_bytes = 0;
    std::uint64_t prev_udp_rx_bytes = 0;
    std::uint64_t prev_tcp_tx_bytes =
        tcp_mgr != nullptr ? tcp_mgr->stats().tx_data_bytes : 0;
    std::uint64_t prev_tcp_rx_bytes =
        tcp_mgr != nullptr ? tcp_mgr->stats().rx_data_bytes : 0;
    std::int64_t proto_rate_t0_ns = t0_ns;
    ProtoRates proto_rates;
    // t0 基线样本: 第一次日志周期到点时窗口正好覆盖完整 log_ms.
    update_link_metrics(tx.get(), &link_win, 0, 0, -1.0, cable->tx_ip_bytes(),
                        cable->rx_ip_bytes(), t0_ns, &link_metrics);
    // PING 与反馈, 面板同在主循环顶部按时钟发. 放在 recv 超时分支里会被
    // 线缆的收包节奏绑住: 块模式下 recv 每 3ms 一次, PING 混在里面发,
    // 一旦线缆层在忙乱序段, PING 就永远发不出去 — 而它本该是独立于
    // 流量的定时控制帧.
    // 整形器打开后改成 10Hz (见 serve_one_client 的同一处注释).
    std::int64_t ping_period_ns = 1'000'000'000;
    std::int64_t next_ping_ns = t0_ns + ping_period_ns;
    // 最近一帧认证帧与业务帧的时刻. 前者是"对端还活着吗" (PING 每秒刷新它),
    // 后者是"这条隧道还有用吗" (PING/PONG/反馈/rekey 都不算). 两个窗口分开,
    // 所以健康但空载的隧道会在 --business-idle-ms 到点时主动断开重连.
    std::int64_t last_rx_ns = t0_ns;
    std::int64_t last_business_ns = t0_ns;
    const std::uint8_t cls =
        args.critical ? ga::fec::kClassCritical : ga::fec::kClassStream;

    if (tcp_mgr != nullptr) {
      tcp_mgr->set_sender([&](std::span<const std::uint8_t> frame) {
        if (session == nullptr || !forwarding_ready) {
          return false;
        }
        sealed.clear();
        if (!session->seal_as(ga::crypto::kRecordStream, frame, &sealed)) {
          return false;
        }
        std::string send_err;
        return cable->send(sealed, dst, &send_err);
      });
    }

    // 一个回显帧对回它的 seq. 直通模式下帧就是整个记录层载荷; 块模式下帧是
    // 从整块重组结果里按长度前缀切出来的一段 — 两种形状走同一个判定.
    const auto record_echo = [&](std::span<const uint8_t> frame, double now) {
      const std::string_view text(reinterpret_cast<const char*>(frame.data()),
                                  frame.size());
      const std::size_t prefix_len = std::strlen(kPingPrefix);
      if (text.size() <= prefix_len ||
          text.substr(0, prefix_len) != kPingPrefix) {
        return;
      }
      const int idx = std::atoi(std::string(text.substr(prefix_len)).c_str());
      if (idx < 0 || static_cast<std::size_t>(idx) >= echoed.size() ||
          echoed[idx]) {
        return;
      }
      echoed[idx] = true;
      ++received;
      // RTT 必须在"收到的这一刻"就记下来. 等到循环结束再减, 量到的是"我等了
      // 多久", 而不是"它走了多久"— 两者在收不齐的场景下能差一个数量级.
      rtt_ms[idx] = now - sent_at[idx];
      if (tx == nullptr) {
        std::printf("  seq %-3d  %zu bytes  %.2f ms\n", idx, frame.size(),
                    rtt_ms[idx]);
        std::fflush(stdout);
      }
    };

    // 上行: 把一条已经套好信封 (或已经是完整帧) 的载荷交给隧道. 直通与块模式
    // 共用这一段, 免得两边各写一份后在"seal 失败怎么计数"上分叉.
    // kNotReady 包含"还没握手"和"被 --sim-loss 丢掉", 两者都不该计入 up.
    enum class UpStatus { kNotReady, kSent, kTooBig };
    const auto forward_up = [&](std::span<const uint8_t> payload,
                                std::int64_t tns_now,
                                std::uint32_t flow_hint = 0) -> UpStatus {
      if (tx != nullptr) {
        framed.clear();
        append_frame(&framed, payload);
        tx->add(relay_cls, framed, tns_now, flow_hint);
        return UpStatus::kSent;
      }
      if (session == nullptr) {
        return UpStatus::kNotReady;
      }
      if (!session->seal(payload, &sealed)) {
        return UpStatus::kTooBig;
      }
      if (sim.drop()) {
        return UpStatus::kNotReady;
      }
      cable->send(sealed, dst, &err);
      return UpStatus::kSent;
    };

    // 隧道 → 游戏. 所有入口共用这一个交付点, 免得"有没有开代理"变成两个分支:
    // 那种分叉一旦出现, 症状是"代理模式下正常, 探测模式下异常", 而两边本来
    // 走的是同一条链路.
    const auto deliver = [&](std::span<const uint8_t> frame, double now) {
      if (!local_ingress) {
        record_echo(frame, now);
        return;
      }
      ga::proxy::FlowEnvelope fe;
      if (!ga::proxy::parse_flow_envelope(frame, &fe)) {
        ++relay_bad;
        return;
      }
      auto fit = game_flows.find(fe.flow_id);
      if (fit == game_flows.end()) {
        // 流已被淘汰, 回包来晚了. 丢比"猜一个游戏进程"安全 —
        // 猜错会把 A 的回显送给 B, 而两边都只会觉得游戏偶尔抽一下.
        ++relay_unknown;
        return;
      }
      // 回包也算活跃. 只按上行时间判空闲的话, 一条"目标在推, 客户端不回"的流
      // 会被 TTL 误杀, 而它恰恰是仍在工作的流.
      fit->second.last_ns = static_cast<std::uint64_t>(now_ns());
      if (fit->second.ingress != 0) {
        const std::size_t idx =
            static_cast<std::size_t>(fit->second.ingress - 1);
        if (idx >= forwards.size()) {
          ++relay_bad;
          return;
        }
        // 静态映射的应用不是 SOCKS5 客户端: 只回 data, 不补 RSV/FRAG,
        // 也不带地址. 补错了不会报错, 只是应用侧全丢.
        if (forwards[idx].sock.send(fe.env.data, fit->second.src) >= 0) {
          ++fwd_down;
          local_udp_rx_bytes += fe.env.data.size();
        }
        return;
      }
      // 剥掉 4 字节流 ID 后, 剩下的就是一条地道信封: 只差 RSV/FRAG 三个
      // 零字节. 原样补上即可, 不重新编码 — 否则域名/地址族会在翻译里走样.
      game_out.clear();
      game_out.push_back(0);
      game_out.push_back(0);
      game_out.push_back(0);
      game_out.insert(game_out.end(), frame.begin() + ga::proxy::kFlowIdSize,
                      frame.end());
      if (relay_sock.send(game_out, fit->second.src) >= 0) {
        ++relay_down;
        local_udp_rx_bytes += fe.env.data.size();
      }
    };

    std::printf("tunnel client: %s  proto ga/5  %s\n",
                cable->describe().c_str(),
                args.fec ? "fec requested" : "passthrough");
    if (args.fec) {
      std::printf(
          "  fec request: k=%d max_m=%d shard_max=%d interleave=%d class=%s "
          "target=%.4g%% crit_gap=%dms\n",
          args.fec_k, args.fec_m, args.shard_max, args.interleave,
          args.relay_class.c_str(), args.fec_target_pct, args.crit_gap_ms);
      std::printf("  feedback %dms  stats %dms  log %dms  sim-loss %.1f%%\n",
                  args.fb_ms, args.stats_ms, args.log_ms,
                  args.sim_loss * 100.0);
    }
    std::fflush(stdout);

    // rekey 握手帧与数据帧在线上不可区分. 客户端只在等 RESP 时有握手在跑,
    // 所以这里只在那段时间生效; 但"解开了却解析失败"的分支也要调用它 —
    // 否则一个恰好被 unwrap 误判的 RESP 会永远走不到握手状态机.
    auto feed_rekey = [&](std::span<const std::uint8_t> in,
                          std::int64_t now_tns, double now_d,
                          bool* was_running) -> bool {
      if (was_running != nullptr) {
        *was_running = rekey_hs != nullptr;
      }
      if (rekey_hs == nullptr) {
        return false;
      }
      std::vector<std::uint8_t> rep;
      const std::uint64_t confirm_fails = rekey_hs->key_confirm_failures();
      const auto step = rekey_hs->feed(in, &rep);
      if (step == ga::crypto::Step::kFatal) {
        std::fprintf(stderr, "[rekey] failed: %s\n", rekey_hs->error());
        rekey_hs.reset();
        ++rekey_fallbacks;
        next_rekey_ns = now_tns + 5'000'000'000;
        return true;
      }
      if (step == ga::crypto::Step::kReplay) {
        // 发起方不会收到 kReplay (重放门只在响应方); 保守按已消费处理,
        // 不计外层头错误.
        return true;
      }
      if (step == ga::crypto::Step::kIgnored) {
        // 重放/被改的 RESP: 只忽略, 继续等真正的 RESP 或重传 INIT, 不把
        // 本轮 rekey 直接打掉. 每个握手对象只报一次.
        if (confirm_fails == 0 && rekey_hs->key_confirm_failures() != 0) {
          std::fprintf(stderr, "[rekey] %s (ignored, still waiting)\n",
                       rekey_hs->error());
        }
        return false;
      }
      if (rekey_hs->done() &&
          !ga::wire::session_opts_all_zero(rekey_hs->peer_opts())) {
        // 对端回了非零选项: rekey 不允许改 FEC 配置, 这一代不能 stage, 也
        // 不必把 FINISH 发回去.
        std::fprintf(stderr,
                     "[rekey] server echoed non-zero session options\n");
        rekey_hs->wipe();
        rekey_hs.reset();
        ++rekey_fallbacks;
        next_rekey_ns = now_tns + 5'000'000'000;
        return true;
      }
      if (!rep.empty()) {
        cable->send(rep, dst, &err);
      }
      if (rekey_hs->done()) {
        sessions.stage(std::make_unique<ga::crypto::Session>(
            ga::crypto::Role::kInitiator, rekey_hs->keys()));
        // FINISH 留一份用于重发; 真正让服务端切换的是紧接着这一个 PING.
        rekey_finish = rep;
        rekey_hs->wipe();
        rekey_hs.reset();
        rekey_confirm_deadline = now_d + 3000.0;
        rekey_next_send = now_d + retry_jitter_ms(150.0, 400.0);
        // seq = 0: 这是 rekey 确认帧, 不是周期采样, 不进心跳丢包统计.
        send_ping(*cable, dst, sessions.staged(),
                  Probe{0, now_tns, cable->rx_frames()}, &ping_scratch, &err);
      }
      return true;
    };
    bool skip_poll = false;

    for (;;) {
      const double now = now_ms();
      std::int64_t tns = now_ns();

      // 定时器无条件兑现 (理由与服务端同一段注释): 死线在过去 ⇒ 这一轮一定把
      // 它推走, 否则 poll 的超时恒为 0, 主循环空转.
      const bool fb_due = tns >= next_fb_ns;
      const bool ping_due = tns >= next_ping_ns;
      if (fb_due) {
        next_fb_ns = tns + fb_period_ns;
      }
      if (ping_due) {
        next_ping_ns = tns + ping_period_ns;
      }

      // ── rekey: 发起 / 重传 / 确认超时 ─────────────────────────────────────
      //
      // 只有发起方驱动这件事. 首次握手尚未确认时不发起: 两轮握手会争同一组
      // 变量, 而它们要表达的状态完全不同.
      if (session != nullptr && args.rekey_ms > 0) {
        if (established && rekey_hs == nullptr && !sessions.has_staged() &&
            tns >= next_rekey_ns) {
          rekey_hs = std::make_unique<ga::crypto::Handshake>(
              ga::crypto::Role::kInitiator, psk, 0);
          if (!rekey_hs->begin(&rekey_init, next_init_ts_ns())) {
            std::fprintf(stderr, "[rekey] begin failed: %s\n",
                         rekey_hs->error());
            rekey_hs.reset();
            next_rekey_ns = tns + 5'000'000'000;
          } else {
            cable->send(rekey_init, dst, &err);
            rekey_next_send = now + retry_jitter_ms(150.0, 400.0);
            rekey_started_ms = now;
            ++rekey_starts;
            std::printf("[rekey] starting a new generation\n");
            std::fflush(stdout);
          }
        }
        if (rekey_hs != nullptr && now >= rekey_next_send) {
          // INIT 重发: 字节不变, 时刻抖动 — 与首次握手同一个理由.
          cable->send(rekey_init, dst, &err);
          rekey_next_send = now + retry_jitter_ms(150.0, 400.0);
        }
        if (sessions.has_staged()) {
          if (now >= rekey_next_send) {
            // FINISH 与 PING 一起重发. PING 才是让服务端提升的那一帧:
            // FINISH 只让握手状态机走到 done, 不产生任何回包, 丢一次就要
            // 干等 3 秒确认超时.
            if (!rekey_finish.empty()) {
              cable->send(rekey_finish, dst, &err);
            }
            send_ping(*cable, dst, sessions.staged(),
                      Probe{0, now_ns(), cable->rx_frames()}, &ping_scratch,
                      &err);
            rekey_next_send = now + retry_jitter_ms(150.0, 400.0);
          }
          if (now >= rekey_confirm_deadline) {
            sessions.drop_staged();
            rekey_finish.clear();
            ++rekey_fallbacks;
            next_rekey_ns = tns + 5'000'000'000;
            std::printf("[rekey] not confirmed, keeping the old generation\n");
            std::fflush(stdout);
          }
        }
      }
      // 旧代到点回收. 块槽位还引用着的那一代顺延.
      sessions.expire(tns, [&](const ga::crypto::Session* s) {
        return rx != nullptr && rx->holds_session(s);
      });

      // 等事件: 线缆 + 本地入口 (SOCKS5 的 BND socket, 各静态映射)+ SOCKS5
      // 控制连接. 以前本地入口靠 1ms 的 recv 超时保证"本地包尽快被看见",
      // 代价是空闲时 1000 次/秒空转; 现在有包就醒, 没包就睡.
      if (skip_poll) {
        skip_poll = false;
        tns = now_ns();
      } else {
        poll_fds.clear();
        poll_add(&poll_fds, cable->fd());
        // 本地 UDP 入口只在会话已建立时进 poll: 未建立时我们不读它们 (见下面的
        // gate), 若仍放进来, poll 会因"一直可读"立刻返回, 主循环空转.
        if (established) {
          poll_add(&poll_fds, relay_sock.fd());
          for (const auto& f : forwards) {
            poll_add(&poll_fds, f.sock.fd());
          }
        }
        // TCP listener 在握手密钥就绪后才进 poll: 之前 accept 了也只能建
        // kOpening 流等 OPEN 重发, 而可读的 listener 会让 poll 立刻返回.
        if (forwarding_ready) {
          for (const auto& tf : tcp_forwards) {
            poll_add(&poll_fds, tf.listener.fd());
          }
        }
        if (socks5 != nullptr) {
          socks5->append_pollfds(&poll_fds);
        }
        if (tcp_mgr != nullptr) {
          tcp_mgr->append_pollfds(&poll_fds, tns);
        }
        std::int64_t wait_until =
            earlier(earlier(next_ping_ns, next_stats_ns), next_log_ns);
        if (tx != nullptr) {
          wait_until = earlier(wait_until, next_fb_ns);
          wait_until = earlier(wait_until, tx->next_deadline_ns(tns));
        }
        if (rx != nullptr) {
          wait_until = earlier(wait_until, rx->next_deadline_ns(tns));
        }
        if (tcp_mgr != nullptr) {
          wait_until = earlier(wait_until, tcp_mgr->next_deadline_ns(tns));
        }
        // rekey 的两个死线: 重传时刻 (INIT / FINISH+PING) 与确认超时. 不参与
        // 取最早的话, 它们只能等下一个定时周期才被推进, 而那个粒度是秒.
        if (session != nullptr && args.rekey_ms > 0) {
          if (rekey_hs != nullptr || sessions.has_staged()) {
            wait_until =
                earlier(wait_until, ms_to_deadline(rekey_next_send - now, tns));
          }
          if (sessions.has_staged()) {
            wait_until = earlier(
                wait_until, ms_to_deadline(rekey_confirm_deadline - now, tns));
          } else if (established && rekey_hs == nullptr) {
            wait_until = earlier(wait_until, next_rekey_ns);
          }
        }
        wait_until = earlier(wait_until, cable->next_timer_ns());
        // 到期动作必须在这次 poll 里就做掉, 不能被线缆的延迟 ACK 定时器拖住:
        // 它最长 100ms, 而"会话刚建好, 立刻 PING"是握手确认的唯一触发点 —
        // 睡到 ACK 到点再发 PING, 握手就白多 100ms.
        if (ping_due && session != nullptr) {
          wait_until = tns;
        }
        if (session == nullptr) {
          // 握手重传与整体超时. 它们还是 double 毫秒 (重传要带抖动), 换算成
          // 绝对纳秒才能和别的死线取最早 — 负数由 wait_ms_until 夹到 0.
          wait_until =
              earlier(wait_until, ms_to_deadline(next_init - now, tns));
        }
        if (!established) {
          wait_until = earlier(wait_until, ms_to_deadline(deadline - now, tns));
          if (session != nullptr) {
            wait_until =
                earlier(wait_until, ms_to_deadline(next_finish - now, tns));
            wait_until = earlier(wait_until,
                                 ms_to_deadline(confirm_deadline - now, tns));
          }
        } else if (!local_ingress) {
          // 探测模式: 收不齐就到点收工; 下一次发送也是一个死线 (发完以后
          // next_send 停在过去, 所以只有"还有包要发"时它才参与).
          wait_until = earlier(wait_until, ms_to_deadline(deadline - now, tns));
          if (seq < args.count) {
            wait_until =
                earlier(wait_until, ms_to_deadline(next_send - now, tns));
          }
        } else {
          // 代理/映射模式: --timeout-ms 没有意义, 唯一的退出条件是链路静默
          // 超过 --idle-ms (判据与服务端同一套). 这里必须显式转成 int64 —
          // `(args.idle_ms + 1) * 1'000'000` 是两个 int 相乘, 30s 就溢出了,
          // 死线会落到过去, 于是 poll 恒 0 超时 (空转), 症状和这次要修的
          // CPU 问题一模一样.
          wait_until = earlier(
              wait_until,
              last_rx_ns +
                  (static_cast<std::int64_t>(args.idle_ms) + 1) * 1'000'000);
          // 业务闲时同样要参与取最早死线: 否则它只能等下一个 PING 周期才被看见,
          // 而那个粒度是一秒 (这里只是省一次空转, 判据本身在循环顶部).
          if (args.business_idle_ms > 0) {
            wait_until = earlier(
                wait_until,
                last_business_ns +
                    (static_cast<std::int64_t>(args.business_idle_ms) + 1) *
                        1'000'000);
          }
        }
        wait_events(&poll_fds, wait_until, tns);
        // 和服务端主循环同一个理由: 睡前取的 tns 不能用来给 PING 打时间戳,
        // 也不能 用来判块层 flush. 直通模式下 poll 会睡到下一个 PING,
        // 用它算出来的 rtt 稳定地比 ICMP 多出 150~250ms, 看起来像"线路问题".
        tns = now_ns();
      }  // !skip_poll

      // ── SOCKS5: 控制连接 + 游戏 datagram
      // ─────────────────────────────────────
      //
      // 必须先于 tx->poll: 这一轮收进来的包能在同一轮发出去, 否则每个游戏包
      // 都要白等一整轮 (块模式 3ms, 直通模式 20ms).
      if (socks5 != nullptr) {
        socks5->poll(tns);
        // 会话没建立起来时不要把 datagram 从内核缓冲里读出来: 那只会被
        // forward_up 判成 kNotReady 丢掉. 让它排着, 握手一完成就原样送出去 —
        // 按需重连时, 触发连接的那第一个包因此不会丢.
        if (forwarding_ready) {
          // 每轮上限 64 个. 游戏包是稀疏的 (60pps 就算高的), 这个上限只在
          // "本地某个程序灌 burst" 时起作用 — 那时候我们宁可丢本地包也不拖住
          // 主循环, 因为主循环里还挂着 FEC 与探活.
          for (int i = 0; i < 64; ++i) {
            sockaddr_storage src{};
            const ssize_t n = relay_sock.recv(relay_buf, &src, 0, MSG_TRUNC);
            if (n <= 0) {
              break;
            }
            // 游戏/应用往 BND 端口塞了个超过 kMaxDatagram 的 datagram
            // (SOCK_DGRAM 下应用完全可以发到 64 KB). 截断后转发出去, 对端只会
            // 看到认证失败, 而游戏侧的表现是"偶尔抽一下"— 所以这里只丢不转,
            // 并且计数.
            if (static_cast<std::size_t>(n) > relay_buf.size()) {
              ++relay_truncated;
              continue;
            }
            const auto dg2 = std::span<const uint8_t>(
                relay_buf.data(), static_cast<std::size_t>(n));
            std::span<const uint8_t> env_view;
            if (!ga::proxy::strip_udp_request(dg2, &env_view)) {
              ++relay_bad;
              continue;
            }
            ga::proxy::Envelope pe;
            if (!ga::proxy::parse_envelope(env_view, &pe)) {
              ++relay_bad;
              continue;
            }
            // 回程地址只能从"游戏发来的包"里学到: SOCKS5 的 UDP ASSOCIATE
            // 请求里那个 DST 字段常常是 0.0.0.0:0 (客户端此时还不知道自己的
            // 源端口). 以实到源地址为准并每包刷新 — 游戏重启换端口会自动拿到
            // 一条新流.
            const std::uint32_t fid = flow_for(0, src, tns);
            ga::proxy::write_flow_prefix(fid, env_view, &flow_env);
            // 计数放在真正交给线缆之后: 握手还没完成时收下的包是被丢掉的,
            // 把它算进"上行"会让"上 20 / 下 0"这种形态失去诊断价值.
            const UpStatus st = forward_up(flow_env, tns, fid);
            if (st == UpStatus::kSent) {
              ++relay_up;
              local_udp_tx_bytes += pe.data.size();
              last_business_ns = tns;
            } else if (st == UpStatus::kTooBig) {
              // 超过记录层单帧上限 (kMaxPlainLen) 的包 seal 会拒, 必须计数,
              // 否则"上 0 下 0 而 flow 有 1 条"这种形态没有任何解释.
              ++relay_truncated;
            }
          }
        }
      }

      // 静态映射入口. 和 SOCKS5 同一个顺序 (先于 tx->poll), 也同一个每轮上限;
      // 一个入口灌 burst 时宁可丢本地包, 也不拖住挂在这轮里的 FEC 与探活.
      // 和上面的 SOCKS5 一样, 会话还不可用时先不读: 让包留在内核缓冲里.
      if (forwarding_ready) {
        for (std::size_t mi = 0; mi < forwards.size(); ++mi) {
          const auto ingress_id = static_cast<std::uint32_t>(mi + 1);
          for (int i = 0; i < 64; ++i) {
            sockaddr_storage src{};
            const ssize_t n =
                forwards[mi].sock.recv(relay_buf, &src, 0, MSG_TRUNC);
            if (n <= 0) {
              break;
            }
            if (static_cast<std::size_t>(n) > relay_buf.size()) {
              ++fwd_truncated;
              continue;
            }
            const auto payload = std::span<const uint8_t>(
                relay_buf.data(), static_cast<std::size_t>(n));
            const std::uint32_t fid = flow_for(ingress_id, src, tns);
            if (fid == 0) {
              ++fwd_over;
              continue;
            }
            // 目标由映射固定. 流 ID 打上"静态映射"标记, 服务端的出口中继据此
            // 不淘汰这条流 — 淘汰等于让游戏服看到全新的源端口 (见
            // kFlowIdPinned).
            if (!ga::proxy::write_flow_envelope(fid | ga::proxy::kFlowIdPinned,
                                                forwards[mi].target, payload,
                                                &flow_env)) {
              ++relay_bad;
              continue;
            }
            const UpStatus st =
                forward_up(flow_env, tns, fid | ga::proxy::kFlowIdPinned);
            if (st == UpStatus::kSent) {
              ++fwd_up;
              local_udp_tx_bytes += payload.size();
              last_business_ns = tns;
            } else if (st == UpStatus::kTooBig) {
              ++fwd_truncated;
            }
          }
        }
      }

      // 静态 TCP 映射入口: accept 到的每条连接是一条独立流. 每轮每映射
      // 上限 64 个, 防止本地连接风暴把主循环钉在 accept 上; 流表满由
      // TcpStreamManager 拒绝 (计 rejected_full, 直接关 fd).
      if (forwarding_ready && tcp_mgr != nullptr) {
        for (auto& tf : tcp_forwards) {
          for (int i = 0; i < 64; ++i) {
            const int cfd = tf.listener.accept_one();
            if (cfd < 0) {
              const int e = errno;
              if (e != EAGAIN && e != EWOULDBLOCK) {
                ++tcp_fwd_accept_fail;
              }
              break;
            }
            const int one = 1;
            ::setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
            ++tcp_fwd_accepted;
            tcp_mgr->on_local_forward(cfd, tf.target_env, tns);
          }
        }
      }

      // 探活独立于块层: 即使 tx 为空 (直通模式) 也要发. 直通模式下这是唯一
      // 能看见链路丢包的往返证据.
      if (ping_due && session != nullptr) {
        err.clear();
        send_ping(*cable, dst, session,
                  Probe{++pings_sent, tns, cable->rx_frames()}, &ping_scratch,
                  &err);
        if (!err.empty()) {
          std::fprintf(stderr, "ping send failed: %s\n", err.c_str());
        }
      }

      // 与 server 同一个顺序: 先放片, 发反馈, 打面板, 再进阻塞 recv.
      if (tx != nullptr) {
        shards.clear();
        tx->poll(tns, &shards);
        if (!shards.empty()) {
          send_shards(*cable, dst, shards, &sim, &err);
        }
        if (fb_due && rx != nullptr) {
          send_feedback(*cable, dst, session, rx.get(), tns, &fb_scratch, &err);
        }
      }
      if (tcp_mgr != nullptr) {
        double loss = 0.0;
        if (frame_loss.loss(&loss)) {
          last_tcp_loss = loss;
        }
        tcp_mgr->set_udp_loss(last_tcp_loss);
        tcp_mgr->poll(tns);
      }
      if (link_budget != nullptr) {
        link_budget->tick(tns);
      }
      // 面板与块层解耦. 以前整段挂在 if (tx != nullptr) 里, 直通模式 (不开
      // --fec) 一句话都不打 — 那和"进程卡住"在 journal
      // 里长得一模一样. 现在块统计仍只在
      // 块模式打, 线缆与中继计数两种模式都打; PING/PONG 本来就不吃块层, RTT
      // 照旧.
      // 采样 (stats_ms 节拍) 与周期日志 (log_ms 节拍) 分开, 理由同服务端.
      const bool log_due_now = tns >= next_log_ns;
      if (tns >= next_stats_ns || log_due_now) {
        next_stats_ns = tns + stats_period_ns;
        {
          const std::uint64_t tcp_tx_now =
              tcp_mgr != nullptr ? tcp_mgr->stats().tx_data_bytes : 0;
          const std::uint64_t tcp_rx_now =
              tcp_mgr != nullptr ? tcp_mgr->stats().rx_data_bytes : 0;
          const std::int64_t dt_ns = tns - proto_rate_t0_ns;
          if (dt_ns > 0) {
            const double sec = static_cast<double>(dt_ns) / 1e9;
            const double scale = 8.0 / sec / 1e6;
            proto_rates.tcp_tx_mbps =
                static_cast<double>(tcp_tx_now - prev_tcp_tx_bytes) * scale;
            proto_rates.tcp_rx_mbps =
                static_cast<double>(tcp_rx_now - prev_tcp_rx_bytes) * scale;
            proto_rates.udp_tx_mbps =
                static_cast<double>(local_udp_tx_bytes - prev_udp_tx_bytes) *
                scale;
            proto_rates.udp_rx_mbps =
                static_cast<double>(local_udp_rx_bytes - prev_udp_rx_bytes) *
                scale;
            proto_rate_t0_ns = tns;
            prev_tcp_tx_bytes = tcp_tx_now;
            prev_tcp_rx_bytes = tcp_rx_now;
            prev_udp_tx_bytes = local_udp_tx_bytes;
            prev_udp_rx_bytes = local_udp_rx_bytes;
          }
        }
        const double rtt_now_ms =
            rtt_is_fresh(tns, last_pong_ns) ? cable_rtt_ms : -1.0;
        LinkMetrics m;
        m.rtt_ms = rtt_now_ms;
        // 直通模式没有块层, 丢包只能靠心跳往返估 (见 update_link_metrics).
        update_link_metrics(tx.get(), &link_win, pings_sent, pongs_seen,
                            rtt_now_ms, cable->tx_ip_bytes(),
                            cable->rx_ip_bytes(), tns, &m);
        // 出方向丢包率只看底层数据帧, 贴标签比例再乘 kRetxScale,
        // 口径见服务端同段注释.
        double outbound_loss = 0.0;
        if (args.retx_sim) {
          double p = 0.0;
          if (frame_loss.loss(&p)) {
            outbound_loss = p * kRetxScale;
          }
        }
        cable->set_outbound_loss(outbound_loss);
        link_metrics = m;
        // 空闲回收留在采样周期 (理由见 kMaxRelayFlows 与 flow_expired).
        // 删条目时必须同时删反向索引: 只删 game_flows 的话, 下一次同源查表会
        // 命中一个不存在的 ID, operator[] 又会静默补一条全零的空条目.
        for (auto it = game_flows.begin(); it != game_flows.end();) {
          if (ga::net::flow_expired(
                  tns, it->second.last_ns,
                  static_cast<std::int64_t>(args.flow_ttl_ms) * 1'000'000)) {
            game_src_to_id.erase(flow_key(it->second.ingress, it->second.src));
            it = game_flows.erase(it);
            ++flow_expired;
          } else {
            ++it;
          }
        }
        {
          ga::monitor::SlotSnapshot ms = make_monitor_slot(
              *cable, link_metrics, tcp_mgr.get(), tcp_mgr != nullptr,
              args.tcp_max_streams, link_budget.get(), tx.get(), rx.get(),
              proto_rates, tns);
          ms.relay_flows = static_cast<std::uint32_t>(game_flows.size());
          std::size_t pinned = 0;
          for (const auto& entry : game_flows) {
            if (entry.second.ingress != 0) {
              ++pinned;
            }
          }
          ms.relay_pinned = static_cast<std::uint32_t>(pinned);
          ms.relay_max = kMaxRelayFlows;
          ms.relay_pinned_max = static_cast<std::uint32_t>(kMaxPinnedFlows);
          ms.relay_up = relay_up;
          ms.relay_down = relay_down;
          ms.relay_bad = relay_bad;
          ms.relay_trunc = relay_truncated;
          ms.relay_expired = flow_expired;
          ms.relay_over = fwd_over;
          ms.relay_maps = static_cast<std::uint64_t>(forwards.size());
          ms.socks_assoc =
              socks5 != nullptr
                  ? static_cast<std::uint64_t>(socks5->associations())
                  : 0;
          ms.rekey_a = rekey_starts;
          ms.rekey_b = rekey_done;
          ms.rekey_c = rekey_fallbacks;
          monitor_hub.publish(0, ms);
        }
      }
      if (log_due_now) {
        next_log_ns = tns + log_period_ns;
        if (tx != nullptr) {
          const std::uint64_t blocks = tx->stream().stats().blocks;
          const std::uint64_t seen = rx->stats().rx_shards;
          if (blocks != last_panel_blocks || seen != last_panel_rx_shards) {
            print_block_panel("client", static_cast<double>(tns - t0_ns) / 1e9,
                              tx.get(), rx.get(), sim, tns);
            last_panel_blocks = blocks;
            last_panel_rx_shards = seen;
          }
        }  // tx != nullptr: 块面板到此为止, 下面两种模式共用
        print_cable_panel("client", *cable, link_metrics, true);
        if (args.rekey_ms > 0) {
          std::printf("[rekey] started %llu  promoted %llu  fallback %llu\n",
                      static_cast<unsigned long long>(rekey_starts),
                      static_cast<unsigned long long>(rekey_done),
                      static_cast<unsigned long long>(rekey_fallbacks));
          std::fflush(stdout);
        }
        if (socks5 != nullptr) {
          // 关联数是"有几个应用真的在通过我上网"的证据. 它掉到 0 而上下行
          // 还在涨, 说明有程序在用旧的关联 — SOCKS5 客户端不一定会重连.
          std::printf(
              "[socks5] assoc %d  flows %zu  up %llu  down %llu  bad %llu  "
              "trunc %llu  noflow %llu  outer %llu  pad %llu  expired %llu\n",
              socks5->associations(), game_flows.size(),
              static_cast<unsigned long long>(relay_up),
              static_cast<unsigned long long>(relay_down),
              static_cast<unsigned long long>(relay_bad),
              static_cast<unsigned long long>(relay_truncated),
              static_cast<unsigned long long>(relay_unknown),
              static_cast<unsigned long long>(sessions.rx_outer_bad()),
              static_cast<unsigned long long>(sessions.tx_outer_pad()),
              static_cast<unsigned long long>(flow_expired));
          std::fflush(stdout);
        }
        if (!forwards.empty()) {
          // 静态映射单独一行: 和 SOCKS5 混在一起时, "哪条入口在丢包"答不了.
          // `over` 是第 17 个本地源被丢 (静态流 16 条硬上限), 不是正常的满载.
          std::printf(
              "[forward] maps %zu  flows %zu  up %llu  down %llu  trunc %llu  "
              "over %llu  bad %llu  noflow %llu  expired %llu\n",
              forwards.size(), game_flows.size(),
              static_cast<unsigned long long>(fwd_up),
              static_cast<unsigned long long>(fwd_down),
              static_cast<unsigned long long>(fwd_truncated),
              static_cast<unsigned long long>(fwd_over),
              static_cast<unsigned long long>(relay_bad),
              static_cast<unsigned long long>(relay_unknown),
              static_cast<unsigned long long>(flow_expired));
          std::fflush(stdout);
        }
        if (tcp_mgr != nullptr) {
          print_tcp_panel(
              "client", tcp_mgr->stats(), tcp_mgr->active_streams(),
              args.tcp_max_streams, tcp_mgr->effective_rate_bps() / 1000.0,
              tcp_mgr->rate_backoffs(), tcp_mgr->probed_rate_bps() / 1000.0,
              tcp_mgr->current_window_bytes());
        }
        if (!tcp_forwards.empty()) {
          // 监听入口自己的账: tcp 面板的 open/fail/full 是连接级, 这里区分
          // accept 失败 (fd/资源) 与映射条数. 流级失败仍看 [tcp].
          std::printf(
              "[tcp-forward] maps %zu  accepted %llu  acceptfail %llu\n",
              tcp_forwards.size(),
              static_cast<unsigned long long>(tcp_fwd_accepted),
              static_cast<unsigned long long>(tcp_fwd_accept_fail));
          std::fflush(stdout);
        }
        if (link_budget != nullptr && link_budget->configured() &&
            (tx != nullptr || tcp_mgr != nullptr)) {
          print_link_panel("client", *link_budget, tns);
        }
      }
      if (rx != nullptr) {
        rx->poll(tns);
      }

      if (session == nullptr && now >= next_init && now < deadline) {
        cable->send(init, dst, &err);
        // INIT 丢了就再来一次: 整轮重来, 不复用旧状态. 时刻抖动, 字节不变.
        next_init = now + retry_jitter_ms(150.0, 400.0);
      }
      // FINISH 未被确认: 每 200ms 重发一次. 对端在收到 FINISH 之前会静默丢弃
      // 我们所有数据帧 — 不重发的话, 客户端会带着一个"对端不存在"的会话一直
      // 等到 --idle-ms (默认 15s) 才发现, 期间游戏流量全黑洞.
      if (session != nullptr && !established) {
        if (now >= next_finish) {
          if (!finish_msg.empty()) {
            cable->send(finish_msg, dst, &err);
          }
          next_finish = now + retry_jitter_ms(150.0, 400.0);
        }
        if (now >= confirm_deadline) {
          std::fprintf(stderr,
                       "handshake not confirmed (no authenticated frame)\n");
          // 探针模式保持原样退出 1; 代理/映射模式换一条新连接重来.
          end = local_ingress ? SessionEnd::kRetry : SessionEnd::kFatal;
          break;
        }
      }
      // 代理/映射模式下不发探测包: 这条隧道承载的是别人给的流量, 往里掺自己的
      // 合成包会同时污染两件事 — 面板上的块统计变成"探测包的账", 以及
      // 服务端会把这些包原样回显 (它并不知道哪些帧是真实的).
      if (!local_ingress && established && seq < args.count &&
          now >= next_send) {
        const std::string line = std::string(kPingPrefix) + std::to_string(seq);
        const std::span<const uint8_t> body(
            reinterpret_cast<const uint8_t*>(line.data()), line.size());
        if (tx != nullptr) {
          framed.clear();
          append_frame(&framed, body);
          tx->add(cls, framed, tns);
        } else {
          if (!session->seal(body, &sealed)) {
            std::fprintf(stderr, "seal failed\n");
            return 1;
          }
          // 直通模式也过同一个丢包模拟器, 这样"开 FEC / 不开 FEC"能在同一条
          // 坏线上直接对照, 而不是各跑一条不同的链路.
          if (!sim.drop()) {
            cable->send(sealed, dst, &err);
          }
        }
        // 块模式下这是"交给 FEC"的时刻, RTT 因此包含攒批等待 — 那正是要量的
        // 延迟税, 不是测量误差.
        sent_at[seq] = now;
        next_send = now + static_cast<double>(args.interval_ms);
        ++seq;
      }

      if (!established && now >= deadline) {
        std::fprintf(stderr, "handshake timeout (%s)\n",
                     hs.error()[0] != '\0' ? hs.error() : "no response");
        end = local_ingress ? SessionEnd::kRetry : SessionEnd::kFatal;
        break;
      }
      if (!local_ingress) {
        if (established && received >= args.count) {
          break;
        }
        if (established && now >= deadline) {
          break;  // 收不齐了, 下面把缺的按超时打印
        }
      } else if (forwarding_ready) {
        // 代理/映射模式下 --timeout-ms 没有意义: 它从"跑多久的探测"变成了"一条
        // 应该一直开着的隧道". 两种断开条件, 判据与服务端同一套:
        // · --idle-ms: 对端失联 (最后一次认证帧到现在);
        // · --business-idle-ms: 对端还活着, 但很久没有业务帧了.
        const auto silent_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::nanoseconds(tns - last_rx_ns))
                .count();
        if (silent_ms > args.idle_ms) {
          std::printf("link idle %.0f ms (last auth frame), reconnecting\n",
                      static_cast<double>(silent_ms));
          end = SessionEnd::kRetry;
          break;
        }
        if (args.business_idle_ms > 0) {
          const auto business_silent_ms =
              std::chrono::duration_cast<std::chrono::milliseconds>(
                  std::chrono::nanoseconds(tns - last_business_ns))
                  .count();
          if (business_silent_ms > args.business_idle_ms) {
            // 主动断开 = 释放对端的 worker/端口/流表; 但不再立刻连回来 —
            // 空载重连只是白花一次 DNS + 握手, 还让对端一直有人占着 worker.
            std::printf(
                "business idle %.0f ms (no data frame), disconnecting; idle "
                "until local traffic\n",
                static_cast<double>(business_silent_ms));
            end = SessionEnd::kRetry;
            on_demand = true;
            break;
          }
        }
      }

      sockaddr_storage from{};
      // 0 超时 = 这一轮已经 poll 过, 只做一次非阻塞读 (fakeTCP 仍会在读不到时
      // 推进延迟 ACK, 理由是 recv(0) 必须至少读一次).
      const ssize_t got = cable->recv(buf, &from, 0);
      if (got > 0) {
        skip_poll = true;
      }
      if (got < 0) {
        if (errno == ECONNRESET && established) {
          std::printf("peer reset the carrier -- link down\n");
          end = SessionEnd::kRetry;
          break;
        }
        continue;
      }
      const std::span<const uint8_t> dg(buf.data(),
                                        static_cast<std::size_t>(got));
      if (dg.empty()) {
        continue;
      }

      // 握手帧首字节现在是随机 salt, 未建会话时不能按字节分流.
      if (!session) {
        const std::uint64_t confirm_fails = hs.key_confirm_failures();
        const auto step = hs.feed(dg, &reply);
        if (step == ga::crypto::Step::kFatal) {
          std::fprintf(stderr, "handshake failed: %s\n", hs.error());
          return 1;
        }
        if (step == ga::crypto::Step::kIgnored ||
            step == ga::crypto::Step::kReplay) {
          // 重放/被改的 RESP: 忽略并继续等, 一个包不能把首次握手打掉.
          // 每个握手对象只报一次.
          if (confirm_fails == 0 && hs.key_confirm_failures() != 0) {
            std::fprintf(stderr, "handshake: %s (ignored, still waiting)\n",
                         hs.error());
          }
          continue;
        }
        if (!reply.empty()) {
          cable->send(reply, dst, &err);
        }
        if (hs.done()) {
          // 以 RESP 回显为准. 服务端可能把某一项夹小 (片长超线缆上限, 关键类
          // max_m>3 ...), 按请求值建块层就等于发一组对端并不接受的参数.
          ga::wire::FecParams eff;
          if (ga::wire::decode_fec_params(hs.peer_opts(), &eff)) {
            if (eff.enabled) {
              if (eff.k != fec_want.k || eff.max_m != fec_want.max_m ||
                  eff.shard_max != fec_want.shard_max ||
                  eff.interleave != fec_want.interleave) {
                std::printf(
                    "fec: server clamped params (k=%u max_m=%u shard_max=%zu "
                    "interleave=%u)\n",
                    static_cast<unsigned>(eff.k),
                    static_cast<unsigned>(eff.max_m), eff.shard_max,
                    static_cast<unsigned>(eff.interleave));
                std::fflush(stdout);
              }
              fec_eff = eff;
              fec_eff_known = true;
            } else {
              fec_eff = eff;
              fec_eff_known = true;
            }
          }
          sessions.adopt(std::make_unique<ga::crypto::Session>(
              ga::crypto::Role::kInitiator, hs.keys()));
          hs.wipe();
          session = sessions.current();
          if (fec_eff_known && fec_eff.enabled) {
            const ga::wire::BlockConfig stream_cfg =
                make_tunnel_block_config(fec_eff);
            tx = std::make_unique<ga::wire::LayeredSender>(
                session, stream_cfg,
                make_adaptive_critical_config(
                    stream_cfg, static_cast<std::int64_t>(fec_eff.crit_gap_ms) *
                                    1'000'000));
            tx->enable_pacing(ga::wire::PaceConfig{}, tns, link_budget);
            ping_period_ns = 100'000'000;
            rx = std::make_unique<ga::wire::BlockReceiver>(session, stream_cfg);
          }
          next_send = now_ms();
          deadline = now_ms() + static_cast<double>(args.timeout_ms);
          // 从这一刻起本地入口可以开始送包: 服务端收到 FINISH 就装会话, 而
          // 线缆保序, 之后的业务包一定排在 FINISH 后面.
          forwarding_ready = true;
          last_business_ns = tns;  // 握手等待不算业务空载
          if (link_budget != nullptr) {
            link_budget->begin_session(peer_path_key(dst), tns);
          }
          if (tcp_mgr != nullptr) {
            if (ping_period_ns > 100'000'000) {
              ping_period_ns = 100'000'000;
              next_ping_ns = tns;
            }
            tcp_mgr->link_up(tns);
          }
          // 先别庆祝: FINISH 是"发出即算完成"的, 对端可能根本没收到. 留一份
          // 原始字节重发, 收到第一帧认证过的对端帧才算真的通了.
          finish_msg = reply;
          next_finish = now_ms() + retry_jitter_ms(150.0, 400.0);
          confirm_deadline = now_ms() + 3000.0;
          next_ping_ns = tns;  // 立刻 PING 一次: 服务端一旦完成握手就能回 PONG
          // 第一次 rekey 从"确认之后"起算. 关掉时 next_rekey_ns 不再被使用.
          next_rekey_ns = tns + rekey_period_ns;
        }
        continue;
      }

      // 外层头: record 与 shard 共用 20 字节, 先解 kind 再分流.
      ga::crypto::OuterHeader oh;
      std::span<const uint8_t> body;
      ga::crypto::Session* hit = nullptr;
      if (!sessions.unwrap(dg, &oh, &body, tns, &hit, /*count_miss=*/false)) {
        // 解不开. 会话在跑时, 这只可能是 rekey 的 RESP; 也可能就是垃圾包.
        // 两者的区分全在握手状态机里 (mac1 + 密钥确认), 不在这里.
        bool was_running = false;
        if (!feed_rekey(dg, tns, now, &was_running)) {
          // 没有 rekey 在跑: 这就是一个解不开的包, 记在当前代上. 但 staged
          // 还在等确认, 或刚提升的宽限期里, 解不开可能只是对端重发的
          // RESP/FINISH.
          if (!was_running && !sessions.has_staged() &&
              tns >= rekey_grace_until) {
            sessions.note_outer_bad();
          }
        }
        continue;
      }
      // 仅在 AEAD 认证成功后提升 staged -> cur, 再切换发送方向.
      // 提前切会把所有在途帧封在新密钥下, 而对端可能还没准备好.
      const auto maybe_promote = [&](ga::crypto::Session* auth_sess) {
        if (!sessions.promote_if_staged(auth_sess, tns)) {
          return;
        }
        session = sessions.current();
        if (tx != nullptr) {
          tx->set_session(session);
        }
        if (rx != nullptr) {
          rx->set_session(session);
        }
        rekey_finish.clear();
        ++rekey_done;
        next_rekey_ns = tns + rekey_period_ns;
        rekey_grace_until = tns + 3'000'000'000;
        std::printf("[rekey] promoted to the new generation in %.1f ms\n",
                    now - rekey_started_ms);
        std::fflush(stdout);
      };
      session = sessions.current();
      if (oh.kind == ga::crypto::kOuterKindShard) {
        if (rx == nullptr) {
          sessions.note_outer_bad();
          continue;
        }
        ga::fec::ShardHeader h;
        if (!ga::fec::parse_shard_header(oh.shard, &h)) {
          // 握手帧被 unwrap 误判成 shard 时, 这里必须再按握手试一次.
          if (feed_rekey(dg, tns, now, nullptr)) {
            continue;
          }
          sessions.note_outer_bad();
          continue;
        }
        whole.clear();
        std::uint32_t bid = 0;
        ga::crypto::Session* auth_sess = nullptr;
        if (rx->feed(h, body, hit, tns, &whole, &bid, &auth_sess)) {
          maybe_promote(auth_sess);
          // 能解出一整块 = 对端此刻确实在这条线上. 块模式下这是最可靠的存活
          // 证据, 比 PONG 还密 (每块一次).
          last_rx_ns = tns;
          last_business_ns = tns;  // 块里装的就是业务帧
          if (!established) {
            established = true;
            finish_msg.clear();
            std::printf("handshake complete in %.1f ms\n", now_ms() - t0);
            std::fflush(stdout);
          }
          // 整块里可能攒了好几个包, 逐个切出来交付.
          foreach_frame(whole, [&](std::span<const uint8_t> frame) {
            deliver(frame, now_ms());
          });
        }
        continue;
      }

      uint8_t type = 0;
      if (hit == nullptr || !hit->open_record(oh, dg, body, &plain, &type)) {
        // 握手帧被 unwrap 误判成 record 时, 认证会失败. 再按握手试一次.
        feed_rekey(dg, tns, now, nullptr);
        continue;
      }
      maybe_promote(hit);
      last_rx_ns = tns;  // 过了认证 = 对端此刻确实在这条线上
      if (!established) {
        // 第一帧认证过的对端帧: 这才证明服务端真的过了握手 (收到了 FINISH).
        established = true;
        finish_msg.clear();
        std::printf("handshake complete in %.1f ms\n", now_ms() - t0);
        std::fflush(stdout);
      }
      if (type == ga::crypto::kRecordPad) {
        continue;
      }
      if (type == ga::crypto::kRecordStream) {
        last_business_ns = tns;
        if (tcp_mgr != nullptr) {
          tcp_mgr->on_frame(plain, tns);
        } else {
          ++tcp_unexpected;
        }
        continue;
      }
      Probe probe;
      if (handle_ping(plain, type, &probe)) {
        if (probe.seq != 0) {
          frame_loss.report(tns, probe.rx_frames, cable->tx_frames());
        }
        send_pong(*cable, dst, session, probe, &ping_scratch, &err);
        continue;
      }
      if (handle_pong(plain, type, &probe)) {
        if (probe.tns > 0 && probe.tns <= tns) {
          cable_rtt_ms = static_cast<double>(tns - probe.tns) / 1e6;
          last_pong_ns = tns;
          if (tx != nullptr) {
            tx->on_rtt_sample(tns - probe.tns, tns);
          }
          if (tcp_mgr != nullptr) {
            tcp_mgr->on_rtt_sample(tns - probe.tns, tns);
          }
        }
        // seq = 0 是 rekey 确认 PING 的回音, 不算一次周期采样.
        if (probe.seq != 0) {
          ++pongs_seen;
          frame_loss.report(tns, probe.rx_frames, cable->tx_frames());
        }
        continue;
      }
      if (type == ga::crypto::kRecordFeedback && tx != nullptr) {
        consume_feedback(plain, tx.get(), tns);
        continue;
      }
      // 走到这里的都是业务帧 (PING/PONG/反馈在上面的分支里已经 continue).
      last_business_ns = tns;
      deliver(plain, now_ms());
    }

    if (tcp_mgr != nullptr) {
      tcp_mgr->link_down(now_ns());
      tcp_mgr->set_sender({});
    }
    if (tcp_unexpected != 0) {
      std::printf("tcp: %llu unexpected stream frame(s) dropped\n",
                  static_cast<unsigned long long>(tcp_unexpected));
      std::fflush(stdout);
      tcp_unexpected = 0;
    }

    // 收尾: 把还扣在手里的一块放出去. 不做这一步的话, 超时退出时"最后一块
    // 没发"会被算成链路丢包, 而它其实一直躺在本地暂存队列里.
    if (tx != nullptr) {
      const std::int64_t tns = now_ns();
      shards.clear();
      tx->flush(tns, &shards);
      if (!shards.empty()) {
        send_shards(*cable, dst, shards, &sim, &err);
      }
      print_block_panel("client", static_cast<double>(tns - t0_ns) / 1e9,
                        tx.get(), rx.get(), sim, tns);
    }

    char rtt_buf[32];
    if (rtt_is_fresh(now_ns(), last_pong_ns)) {
      std::snprintf(rtt_buf, sizeof(rtt_buf), "%.2f ms", cable_rtt_ms);
    } else {
      std::snprintf(rtt_buf, sizeof(rtt_buf), "n/a");
    }
    std::printf("cable: %s  ping %llu sent, %llu pong, rtt %s\n",
                cable->describe().c_str(),
                static_cast<unsigned long long>(pings_sent),
                static_cast<unsigned long long>(pongs_seen), rtt_buf);

    if (local_ingress) {
      // 代理/映射模式没有"发了几包回了几包"— 包是别人给的. 上下行转发量与被拒
      // 的畸形包才是它的账. SOCKS5 的 bad 不为 0 通常说明有人把 HTTP 代理流量
      // 发到了 UDP relay 端口; 静态映射的 over 不为 0 说明本地源超过了 16 条
      // 静态流上限 (第 17 个源被丢, 服务端不会看到它).
      if (socks5 != nullptr) {
        std::printf(
            "socks5: flows %zu  up %llu  down %llu  bad %llu  trunc %llu  "
            "noflow %llu  assoc %llu  expired %llu\n",
            game_flows.size(), static_cast<unsigned long long>(relay_up),
            static_cast<unsigned long long>(relay_down),
            static_cast<unsigned long long>(relay_bad),
            static_cast<unsigned long long>(relay_truncated),
            static_cast<unsigned long long>(relay_unknown),
            static_cast<unsigned long long>(socks5->accepted()),
            static_cast<unsigned long long>(flow_expired));
      }
      if (!forwards.empty()) {
        std::printf(
            "forward: maps %zu  flows %zu  up %llu  down %llu  trunc %llu  "
            "over %llu  bad %llu  noflow %llu  expired %llu\n",
            forwards.size(), game_flows.size(),
            static_cast<unsigned long long>(fwd_up),
            static_cast<unsigned long long>(fwd_down),
            static_cast<unsigned long long>(fwd_truncated),
            static_cast<unsigned long long>(fwd_over),
            static_cast<unsigned long long>(relay_bad),
            static_cast<unsigned long long>(relay_unknown),
            static_cast<unsigned long long>(flow_expired));
      }
      if (!tcp_forwards.empty()) {
        std::printf("tcp-forward: maps %zu  accepted %llu  acceptfail %llu\n",
                    tcp_forwards.size(),
                    static_cast<unsigned long long>(tcp_fwd_accepted),
                    static_cast<unsigned long long>(tcp_fwd_accept_fail));
      }
      rc = 0;
    } else {
      double sum = 0.0;
      double min_ms = 1e9;
      double max_ms = 0.0;
      for (int i = 0; i < seq; ++i) {
        if (!echoed[i]) {
          std::printf("  seq %-3d  timeout\n", i);
          continue;
        }
        sum += rtt_ms[i];
        min_ms = rtt_ms[i] < min_ms ? rtt_ms[i] : min_ms;
        max_ms = rtt_ms[i] > max_ms ? rtt_ms[i] : max_ms;
      }
      const int lost = seq - received;
      std::printf("done: %d sent, %d echoed, %d lost\n", seq, received, lost);
      if (received > 0) {
        std::printf("rtt ms: min %.2f  avg %.2f  max %.2f\n", min_ms,
                    sum / static_cast<double>(received), max_ms);
      }
      rc = lost == 0 ? 0 : 1;
    }

    if (!local_ingress) {
      // 探针模式: 原样的退出码. 没有本地入口, 重试也就没有意义.
      return end == SessionEnd::kFatal ? 1 : rc;
    }
    if (end == SessionEnd::kFatal) {
      return 1;
    }
    prev_established = established;
    wait_for_traffic = on_demand;
    // 新会话在服务端是全新的: 流表里没有我们的任何 flow ID. 本地留着旧映射
    // 只会把回程指向已废弃的流 — 清了更诚实.
    game_flows.clear();
    game_src_to_id.clear();
    std::printf("session ended, local ingress stays up\n");
    std::fflush(stdout);
  }
}

// ---------------------------------------------------------------------------
// Phase 3a: raw-socket fakeTCP carrier -- send and receive only.
//
// No state machine yet, deliberately. The only question here is whether a
// hand-built IPv4+TCP segment survives a raw socket and is accepted as valid
// by a real TCP implementation. That question has to be answered first,
// because the failure mode of a wrong header or a wrong checksum is silence:
// the peer drops it and says nothing, which in the field is indistinguishable
// from packet loss.
//
// The trick used below: send to a port where nothing listens. Linux validates
// the TCP checksum *before* deciding there is no socket, so a well-formed
// segment gets an RST back and a malformed one gets nothing at all. The RST is
// therefore positive evidence that our construction is correct. It costs no
// external traffic -- everything stays on 127.0.0.1.
// ---------------------------------------------------------------------------

std::string ip_str(uint32_t addr) {
  char buf[16];
  std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
                static_cast<unsigned>((addr >> 24) & 0xFFu),
                static_cast<unsigned>((addr >> 16) & 0xFFu),
                static_cast<unsigned>((addr >> 8) & 0xFFu),
                static_cast<unsigned>(addr & 0xFFu));
  return std::string(buf);
}

std::string flag_str(uint8_t flags) {
  using namespace ga::carrier;
  std::string s;
  if ((flags & kFin) != 0) s += 'F';
  if ((flags & kSyn) != 0) s += 'S';
  if ((flags & kRst) != 0) s += 'R';
  if ((flags & kPsh) != 0) s += 'P';
  if ((flags & kAck) != 0) s += 'A';
  if ((flags & kUrg) != 0) s += 'U';
  return s.empty() ? std::string(".") : s;
}

void print_segment(const char* dir, const ga::carrier::ParsedSegment& s) {
  std::printf(
      "  %s %s:%u -> %s:%u  %-5s seq=0x%08x ack=0x%08x win=%u len=%zu "
      "ip=%s tcp=%s\n",
      dir, ip_str(s.ep.src_addr).c_str(), static_cast<unsigned>(s.ep.src_port),
      ip_str(s.ep.dst_addr).c_str(), static_cast<unsigned>(s.ep.dst_port),
      flag_str(s.flags).c_str(), s.seq, s.ack, static_cast<unsigned>(s.window),
      s.payload.size(), s.ip_checksum_ok ? "ok" : "BAD",
      s.tcp_checksum_ok ? "ok" : "BAD");
  std::fflush(stdout);
}

// Source address the kernel would pick for |dst_addr|. Uses a connected UDP
// socket, which performs a route lookup and transmits nothing. Names would
// drag in getaddrinfo/NSS, which breaks fully static builds.
uint32_t local_ipv4_for(uint32_t dst_addr) {
  if ((dst_addr >> 24) == 127u) {
    return 0x7F000001u;  // 127.0.0.1
  }
  const int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    return 0;
  }
  sockaddr_in dst{};
  dst.sin_family = AF_INET;
  dst.sin_port = htons(9);
  dst.sin_addr.s_addr = htonl(dst_addr);
  uint32_t out = 0;
  if (::connect(fd, reinterpret_cast<const sockaddr*>(&dst), sizeof(dst)) ==
      0) {
    sockaddr_in self{};
    socklen_t len = sizeof(self);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&self), &len) == 0) {
      out = ntohl(self.sin_addr.s_addr);
    }
  }
  ::close(fd);
  return out;
}

uint64_t wall_ns() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(
          std::chrono::system_clock::now().time_since_epoch())
          .count());
}

struct RawArgs {
  std::string peer;
  uint16_t port = 0;       // listen port, or client's local port
  uint16_t peer_port = 0;  // restrict incoming to this source port
  int count = 0;
  int interval_ms = 200;
  int timeout_ms = 1000;
  bool corrupt_checksum = false;
  std::string payload;
  size_t max_payload = 1200;
};

bool parse_raw_args(int argc, char** argv, RawArgs* out) {
  for (int i = 0; i < argc; ++i) {
    const std::string arg = argv[i];
    const bool has_next = i + 1 < argc;
    if (arg == "--peer" && has_next) {
      out->peer = argv[++i];
    } else if (arg == "--port" && has_next) {
      out->port = static_cast<uint16_t>(std::atoi(argv[++i]));
    } else if (arg == "--peer-port" && has_next) {
      out->peer_port = static_cast<uint16_t>(std::atoi(argv[++i]));
    } else if (arg == "--count" && has_next) {
      out->count = std::atoi(argv[++i]);
    } else if (arg == "--interval-ms" && has_next) {
      out->interval_ms = std::atoi(argv[++i]);
    } else if (arg == "--timeout-ms" && has_next) {
      out->timeout_ms = std::atoi(argv[++i]);
    } else if (arg == "--max-payload" && has_next) {
      out->max_payload = static_cast<size_t>(std::atoi(argv[++i]));
    } else if (arg == "--payload" && has_next) {
      out->payload = argv[++i];
    } else if (arg == "--corrupt-checksum") {
      out->corrupt_checksum = true;
    } else {
      std::fprintf(stderr, "unknown argument: %s\n", arg.c_str());
      return false;
    }
  }
  return true;
}

int cmd_raw_listen(int argc, char** argv) {
  RawArgs args;
  if (!parse_raw_args(argc, argv, &args)) {
    return 2;
  }
  if (args.port == 0 && args.peer_port == 0) {
    std::fprintf(stderr, "need --port <n> or --peer-port <n>\n");
    return 2;
  }
  if (args.timeout_ms <= 0) {
    args.timeout_ms = 3000;
  }

  ga::carrier::RawTcpConfig cfg;
  cfg.filter_dst_port = args.port;
  cfg.filter_src_port = args.peer_port;
  cfg.max_payload = args.max_payload;

  ga::carrier::RawTcpSocket sock;
  std::string err;
  if (!sock.open(cfg, &err)) {
    std::fprintf(stderr, "raw socket: %s\n", err.c_str());
    return 1;
  }
  std::string suffix;
  if (args.peer_port != 0) {
    suffix = " sport " + std::to_string(args.peer_port);
  }
  std::printf("raw listen: tcp dport %u%s (proto 6, bpf-filtered)\n",
              static_cast<unsigned>(args.port), suffix.c_str());
  std::fflush(stdout);

  int seen = 0;
  int bad_csum = 0;
  while (args.count == 0 || seen < args.count) {
    ga::carrier::ParsedSegment seg;
    if (!sock.recv(&seg, args.timeout_ms)) {
      break;
    }
    ++seen;
    if (!seg.tcp_checksum_ok) {
      ++bad_csum;
    }
    print_segment("rx", seg);
  }
  std::printf("summary: rx %llu packets, %llu malformed, %llu gro-split\n",
              static_cast<unsigned long long>(sock.rx_packets()),
              static_cast<unsigned long long>(sock.rx_malformed()),
              static_cast<unsigned long long>(sock.rx_gro_split()));
  if (bad_csum > 0) {
    std::printf(
        "note: %d of %d segments failed the TCP checksum.\n"
        "      Two causes produce this and they are indistinguishable here:\n"
        "        (a) the packet was deliberately built wrong, or\n"
        "        (b) it was copied out before the checksum was filled in --\n"
        "            locally generated TCP traffic reaches a raw socket while\n"
        "            the field is still a CHECKSUM_PARTIAL placeholder.\n"
        "      This diagnostic (verify_checksum=false) therefore only reports "
        "the\n"
        "      field. Production FakeTcpCable opts into\n"
        "      RawTcpConfig::verify_checksum: its peers always build the "
        "checksum\n"
        "      on a real wire, so a bad one there is corruption or a forgery "
        "and\n"
        "      is dropped as malformed. Tunnel payload integrity is still the\n"
        "      record layer's AEAD, end to end.\n",
        bad_csum, seen);
  }
  return 0;
}

int cmd_raw_probe(int argc, char** argv) {
  RawArgs args;
  if (!parse_raw_args(argc, argv, &args)) {
    return 2;
  }
  if (args.peer.empty()) {
    std::fprintf(stderr, "need --peer <ip:port>\n");
    return 2;
  }
  if (args.count <= 0) {
    args.count = 1;
  }

  sockaddr_storage peer{};
  if (!ga::net::parse_addr(args.peer, 0, &peer)) {
    std::fprintf(stderr, "bad peer address: %s\n", args.peer.c_str());
    return 2;
  }
  const auto* sin = reinterpret_cast<const sockaddr_in*>(&peer);
  if (sin->sin_family != AF_INET) {
    std::fprintf(stderr, "only IPv4 supported\n");
    return 2;
  }
  const uint32_t dst_addr = ntohl(sin->sin_addr.s_addr);
  const uint16_t dst_port = ntohs(sin->sin_port);
  const uint32_t src_addr = local_ipv4_for(dst_addr);
  if (src_addr == 0) {
    std::fprintf(stderr, "cannot determine a source address for %s\n",
                 ip_str(dst_addr).c_str());
    return 1;
  }
  if (args.port == 0) {
    // Fixed-ish local port: a random one is fine for the wire but makes the
    // BPF filter (and any packet capture) impossible to line up by eye.
    args.port = static_cast<uint16_t>(40000 + (::getpid() % 20000));
  }

  ga::carrier::RawTcpConfig cfg;
  cfg.filter_dst_port = args.port;  // replies come back to us
  cfg.filter_src_port = dst_port;   // ... and only from the peer's port
  cfg.max_payload = args.max_payload;

  ga::carrier::RawTcpSocket sock;
  std::string err;
  if (!sock.open(cfg, &err)) {
    std::fprintf(stderr, "raw socket: %s\n", err.c_str());
    return 1;
  }

  uint64_t secret = 0;
  if (RAND_bytes(reinterpret_cast<unsigned char*>(&secret), sizeof(secret)) !=
      1) {
    std::fprintf(stderr, "RAND_bytes failed\n");
    return 1;
  }

  ga::carrier::Endpoints ep;
  ep.src_addr = src_addr;
  ep.dst_addr = dst_addr;
  ep.src_port = args.port;
  ep.dst_port = dst_port;

  const std::string self = ip_str(src_addr) + ":" + std::to_string(args.port);
  std::printf("raw probe: %s -> %s%s\n", self.c_str(), args.peer.c_str(),
              args.corrupt_checksum ? "  [deliberately bad tcp checksum]" : "");
  std::fflush(stdout);

  int rst_seen = 0;
  int replied = 0;
  for (int i = 0; i < args.count; ++i) {
    ga::carrier::TcpSegment seg;
    seg.ep = ep;
    seg.seq = ga::carrier::generate_isn(ep, secret, wall_ns());
    seg.window = 65535;
    if (args.payload.empty()) {
      seg.flags = ga::carrier::kSyn;
      seg.ack = 0;
    } else {
      seg.flags = static_cast<uint8_t>(ga::carrier::kPsh | ga::carrier::kAck);
      seg.ack = 1;
      seg.payload = {reinterpret_cast<const uint8_t*>(args.payload.data()),
                     args.payload.size()};
    }

    if (!sock.send(seg, args.corrupt_checksum, &err)) {
      std::fprintf(stderr, "send: %s\n", err.c_str());
      return 1;
    }
    std::printf("  tx %s seq=0x%08x len=%zu\n", flag_str(seg.flags).c_str(),
                seg.seq, seg.payload.size());
    std::fflush(stdout);

    ga::carrier::ParsedSegment rx;
    while (sock.recv(&rx, args.timeout_ms)) {
      ++replied;
      print_segment("rx", rx);
      if ((rx.flags & ga::carrier::kRst) != 0) {
        ++rst_seen;
      }
    }

    if (i + 1 < args.count && args.interval_ms > 0) {
      ::usleep(static_cast<useconds_t>(args.interval_ms) * 1000);
    }
  }

  std::printf("summary: tx %llu, rx %llu, rst %d\n",
              static_cast<unsigned long long>(sock.tx_packets()),
              static_cast<unsigned long long>(sock.rx_packets()), rst_seen);

  if (args.corrupt_checksum) {
    std::printf(
        "verdict: %s\n",
        replied == 0
            ? "no reply, as expected -- the stack validated the TCP checksum "
              "and dropped the segment. This is the negative control: it "
              "proves "
              "the RST in the normal case is real evidence, not politeness."
            : "UNEXPECTED reply to a corrupt checksum -- the peer is not "
              "validating, so a green result means nothing.");
    return replied == 0 ? 0 : 1;
  }
  if (rst_seen > 0) {
    std::printf(
        "verdict: kernel parsed our hand-built IPv4+TCP segment and answered "
        "RST\n         (nothing listens on %u). IP header, length and TCP "
        "checksum are\n         all accepted by a real TCP implementation.\n",
        static_cast<unsigned>(dst_port));
    return 0;
  }
  std::printf(
      "verdict: no reply at all. Either the checksum/header is rejected, or\n"
      "         nothing on the path answers and the port is blackholed. On\n"
      "         loopback to a closed port, expect RST -- silence means the\n"
      "         segment never made it through validation.\n");
  return 1;
}

// --- fakeTCP handshake, driven by the state machine over a raw socket ------
//
// These two are the first commands where the carrier behaves like a carrier
// rather than a packet emitter: a real three-way handshake, then payload in
// both directions. They exist to answer one question before anything is built
// on top -- does a hand-built handshake with MSS + Window Scale options look
// enough like a real one to survive a strict peer?

uint64_t mono_ns() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

bool send_pending(ga::carrier::RawTcpSocket& sock,
                  ga::carrier::TcpMinState& sm) {
  std::array<uint8_t, 2048> buf{};
  const size_t n = sm.emit_pending(buf);
  if (n == 0) {
    return false;
  }
  std::string err;
  return sock.send_wire({buf.data(), n}, sm.ep().dst_addr, sm.ep().dst_port,
                        &err);
}

const char* step_name(ga::carrier::TcpStep s) {
  using ga::carrier::TcpStep;
  switch (s) {
    case TcpStep::kSendSyn:
      return "SYN";
    case TcpStep::kSendSynAck:
      return "SYN|ACK";
    case TcpStep::kSendAck:
      return "ACK";
    case TcpStep::kSendRst:
      return "RST";
    default:
      return nullptr;
  }
}

int cmd_tcp_accept(int argc, char** argv) {
  RawArgs args;
  if (!parse_raw_args(argc, argv, &args)) {
    return 2;
  }
  if (args.port == 0) {
    std::fprintf(stderr, "need --port <n>\n");
    return 2;
  }
  if (args.timeout_ms <= 0) {
    args.timeout_ms = 8000;
  }

  ga::carrier::RawTcpConfig rc;
  // Both directions use the same port, so a destination-port filter catches
  // every inbound segment regardless of which side is talking.
  rc.filter_dst_port = args.port;
  rc.max_payload = 1448;

  ga::carrier::RawTcpSocket sock;
  std::string err;
  if (!sock.open(rc, &err)) {
    std::fprintf(stderr, "raw socket: %s\n", err.c_str());
    return 1;
  }

  uint64_t secret = 0;
  if (RAND_bytes(reinterpret_cast<unsigned char*>(&secret), sizeof(secret)) !=
      1) {
    std::fprintf(stderr, "RAND_bytes failed\n");
    return 1;
  }

  std::printf("tcp-accept: port %u, waiting for SYN%s\n",
              static_cast<unsigned>(args.port),
              args.payload.empty() ? " and echoing payload" : "");
  std::fflush(stdout);

  const auto start = std::chrono::steady_clock::now();
  const auto deadline = start + std::chrono::milliseconds(args.timeout_ms);
  // Handshake timing is measured from the SYN, not from process start: the
  // difference is however long the operator took to start the other side, and
  // reporting that as handshake latency is how a 1 ms handshake gets logged as
  // 1000 ms.
  auto syn_at = start;

  // Built only once the SYN names both endpoints: the ISN hashes the four
  // tuple, so it cannot be chosen before the peer is known.
  std::unique_ptr<ga::carrier::TcpMinState> sm;
  uint32_t peer_addr = 0;
  int echoed = 0;
  bool announced = false;

  while (std::chrono::steady_clock::now() < deadline) {
    ga::carrier::ParsedSegment seg;
    if (!sock.recv(&seg, 100)) {
      if (sm && sm->poll(mono_ns()) != ga::carrier::TcpStep::kNone) {
        if (!send_pending(sock, *sm)) {
          std::fprintf(stderr, "send (delayed ack) failed\n");
          return 1;
        }
      }
      continue;
    }

    if (peer_addr == 0) {
      if ((seg.flags & ga::carrier::kSyn) == 0 ||
          (seg.flags & ga::carrier::kAck) != 0) {
        std::printf("  ignoring non-SYN before the handshake\n");
        continue;
      }
      peer_addr = seg.ep.src_addr;
      syn_at = std::chrono::steady_clock::now();
      ga::carrier::Endpoints ep;
      ep.src_addr = seg.ep.dst_addr;  // our address, learned from the SYN
      ep.dst_addr = peer_addr;
      ep.src_port = args.port;
      ep.dst_port = args.port;
      ga::carrier::TcpMinConfig cfg;
      cfg.ep = ep;
      cfg.mss = static_cast<uint16_t>(rc.max_payload);
      sm = std::make_unique<ga::carrier::TcpMinState>(
          false, cfg, ga::carrier::generate_isn(ep, secret, mono_ns()),
          mono_ns());
      std::printf("  peer %s:%u, our address %s\n", ip_str(peer_addr).c_str(),
                  static_cast<unsigned>(seg.ep.src_port),
                  ip_str(ep.src_addr).c_str());
      std::fflush(stdout);
    }
    if (seg.ep.src_addr != peer_addr) {
      continue;  // somebody else is talking to this port
    }

    const auto step = sm->on_inbound(seg, mono_ns());
    if (step == ga::carrier::TcpStep::kSendRst) {
      std::printf("  peer reset -- abandoning the connection\n");
      send_pending(sock, *sm);
      return 1;
    }
    if (step != ga::carrier::TcpStep::kNone) {
      if (!send_pending(sock, *sm)) {
        std::fprintf(stderr, "send (%s) failed\n", step_name(step));
        return 1;
      }
      std::printf("  tx %s seq=0x%08x ack=0x%08x\n", step_name(step),
                  sm->pending().seq, sm->pending().ack);
      std::fflush(stdout);
    }

    if (!announced && sm->established()) {
      announced = true;
      const auto dt = std::chrono::duration<double, std::milli>(
                          std::chrono::steady_clock::now() - syn_at)
                          .count();
      std::printf("handshake complete in %.1f ms (peer MSS %u, scale %u)\n", dt,
                  static_cast<unsigned>(sm->peer_mss()),
                  static_cast<unsigned>(sm->peer_window_scale()));
      std::fflush(stdout);
    }

    if (sm->established() && !seg.payload.empty()) {
      // Copy before the next recv(): the payload span points into the socket's
      // receive buffer, which the following read overwrites.
      std::array<uint8_t, 1448> pl{};
      const size_t len = std::min(pl.size(), seg.payload.size());
      std::memcpy(pl.data(), seg.payload.data(), len);
      std::array<uint8_t, 2048> ob{};
      const size_t on = sm->emit_data(ob, {pl.data(), len});
      if (on > 0) {
        if (!sock.send_wire({ob.data(), on}, sm->ep().dst_addr,
                            sm->ep().dst_port, &err)) {
          std::fprintf(stderr, "echo send failed: %s\n", err.c_str());
          return 1;
        }
        ++echoed;
        std::printf("  echo %zu bytes -> seq=0x%08x ack=0x%08x (%d)\n", len,
                    static_cast<uint32_t>(sm->snd_nxt() - len), sm->rcv_nxt(),
                    echoed);
        std::fflush(stdout);
      } else {
        std::printf("  echo refused: payload %zu exceeds peer MSS\n", len);
      }
    }

    if (args.count > 0 && echoed >= args.count) {
      break;
    }
  }

  std::printf("summary: rx %llu, tx %llu, echoed %d, state %s\n",
              static_cast<unsigned long long>(sock.rx_packets()),
              static_cast<unsigned long long>(sock.tx_packets()), echoed,
              sm && sm->established() ? "ESTABLISHED" : "not established");
  return sm && sm->established() ? 0 : 1;
}

int cmd_tcp_connect(int argc, char** argv) {
  RawArgs args;
  if (!parse_raw_args(argc, argv, &args)) {
    return 2;
  }
  if (args.peer.empty()) {
    std::fprintf(stderr, "need --peer <ip:port>\n");
    return 2;
  }
  if (args.count <= 0) {
    args.count = 10;
  }
  if (args.timeout_ms <= 0) {
    args.timeout_ms = 5000;
  }

  sockaddr_storage peer{};
  if (!ga::net::parse_addr(args.peer, 0, &peer)) {
    std::fprintf(stderr, "bad peer address: %s\n", args.peer.c_str());
    return 2;
  }
  const auto* sin = reinterpret_cast<const sockaddr_in*>(&peer);
  if (sin->sin_family != AF_INET) {
    std::fprintf(stderr, "only IPv4 supported\n");
    return 2;
  }
  const uint32_t dst_addr = ntohl(sin->sin_addr.s_addr);
  const uint16_t dst_port = ntohs(sin->sin_port);
  const uint32_t src_addr = local_ipv4_for(dst_addr);
  if (src_addr == 0) {
    std::fprintf(stderr, "cannot determine a source address for %s\n",
                 ip_str(dst_addr).c_str());
    return 1;
  }

  ga::carrier::RawTcpConfig rc;
  rc.filter_dst_port = args.port != 0 ? args.port : dst_port;
  rc.filter_src_port = dst_port;
  rc.max_payload = 1448;

  ga::carrier::RawTcpSocket sock;
  std::string err;
  if (!sock.open(rc, &err)) {
    std::fprintf(stderr, "raw socket: %s\n", err.c_str());
    return 1;
  }

  uint64_t secret = 0;
  if (RAND_bytes(reinterpret_cast<unsigned char*>(&secret), sizeof(secret)) !=
      1) {
    std::fprintf(stderr, "RAND_bytes failed\n");
    return 1;
  }

  ga::carrier::Endpoints ep;
  ep.src_addr = src_addr;
  ep.dst_addr = dst_addr;
  // Same port both ways: the design keeps one number for the whole carrier.
  ep.src_port = args.port != 0 ? args.port : dst_port;
  ep.dst_port = dst_port;

  ga::carrier::TcpMinConfig cfg;
  cfg.ep = ep;
  cfg.mss = static_cast<uint16_t>(rc.max_payload);

  ga::carrier::TcpMinState sm(
      true, cfg, ga::carrier::generate_isn(ep, secret, mono_ns()), mono_ns());

  std::printf("tcp-connect: %s -> %s\n",
              (ip_str(src_addr) + ":" + std::to_string(ep.src_port)).c_str(),
              args.peer.c_str());
  std::fflush(stdout);

  const auto start = std::chrono::steady_clock::now();
  const auto deadline = start + std::chrono::milliseconds(args.timeout_ms);

  const auto st = sm.begin();
  if (st != ga::carrier::TcpStep::kSendSyn || !send_pending(sock, sm)) {
    std::fprintf(stderr, "failed to send SYN\n");
    return 1;
  }
  std::printf("  tx SYN seq=0x%08x (options %zu bytes)\n", sm.pending().seq,
              sm.pending().options_len);
  std::fflush(stdout);

  // Retransmit the SYN on a timer: a single lost SYN against a real network
  // otherwise means waiting out the whole deadline.
  auto next_syn = start + std::chrono::milliseconds(500);
  int syn_retries = 0;

  while (!sm.established() && std::chrono::steady_clock::now() < deadline) {
    ga::carrier::ParsedSegment seg;
    if (!sock.recv(&seg, 100)) {
      if (!sm.established() && std::chrono::steady_clock::now() > next_syn &&
          syn_retries < 4) {
        ++syn_retries;
        if (!send_pending(sock, sm)) {
          break;
        }
        std::printf("  tx SYN (retry %d)\n", syn_retries);
        std::fflush(stdout);
        next_syn =
            std::chrono::steady_clock::now() + std::chrono::milliseconds(500);
      }
      continue;
    }
    if (seg.ep.src_addr != dst_addr) {
      continue;
    }
    if ((seg.flags & ga::carrier::kRst) != 0) {
      std::printf("  peer sent RST -- something real owns that port\n");
      return 1;
    }
    const auto step = sm.on_inbound(seg, mono_ns());
    if (step != ga::carrier::TcpStep::kNone) {
      if (!send_pending(sock, sm)) {
        std::fprintf(stderr, "send (%s) failed\n", step_name(step));
        return 1;
      }
      std::printf("  tx %s seq=0x%08x ack=0x%08x\n", step_name(step),
                  sm.pending().seq, sm.pending().ack);
      std::fflush(stdout);
    }
  }

  if (!sm.established()) {
    std::printf("summary: handshake FAILED (rx %llu)\n",
                static_cast<unsigned long long>(sock.rx_packets()));
    return 1;
  }

  const auto hs = std::chrono::duration<double, std::milli>(
                      std::chrono::steady_clock::now() - start)
                      .count();
  std::printf("handshake complete in %.1f ms (peer MSS %u, scale %u)\n", hs,
              static_cast<unsigned>(sm.peer_mss()),
              static_cast<unsigned>(sm.peer_window_scale()));
  std::fflush(stdout);

  // Send |count| payload segments and wait for each echo.
  std::vector<double> rtts;
  int sent = 0;
  int echoed = 0;
  for (int i = 0; i < args.count; ++i) {
    std::string payload = args.payload;
    if (payload.empty()) {
      char buf[64];
      const int n = std::snprintf(buf, sizeof(buf), "ga fake tcp seq %06d", i);
      payload.assign(buf, static_cast<size_t>(n));
    }

    const auto t0 = std::chrono::steady_clock::now();
    std::array<uint8_t, 2048> ob{};
    const size_t on = sm.emit_data(
        ob, {reinterpret_cast<const uint8_t*>(payload.data()), payload.size()});
    if (on == 0) {
      // emit_data returns 0 for two very different reasons -- the carrier is
      // no longer established, or the payload does not fit the peer's MSS --
      // and a message that names only one of them sends the reader looking in
      // the wrong place.
      std::printf("  cannot send %zu bytes: carrier %s, peer MSS %u\n",
                  payload.size(),
                  sm.established() ? "established" : "not established",
                  static_cast<unsigned>(sm.peer_mss()));
      break;
    }
    // The peer's ack covers our bytes, so the number to match against is our
    // own send cursor after this segment, not rcv_nxt (that is the peer's
    // sequence space). Mixing the two silently never matches and reads as
    // "no echo".
    const uint32_t expect_ack = sm.snd_nxt();
    if (!sock.send_wire({ob.data(), on}, dst_addr, dst_port, &err)) {
      std::fprintf(stderr, "send payload: %s\n", err.c_str());
      return 1;
    }
    ++sent;

    // The echo arrives as data whose sequence covers our payload; its own ack
    // field is what tells us the bytes landed.
    bool got = false;
    while (std::chrono::steady_clock::now() - t0 <
           std::chrono::milliseconds(args.timeout_ms)) {
      ga::carrier::ParsedSegment seg;
      if (!sock.recv(&seg, 50)) {
        continue;
      }
      if (seg.ep.src_addr != dst_addr) {
        continue;
      }
      sm.on_inbound(seg, mono_ns());
      // An echo carries payload; a real kernel stack answers with a pure ACK.
      // Both prove the same thing -- the peer accepted our bytes -- so match on
      // the ack field rather than on the echo shape.
      if (seg.ack == expect_ack) {
        const auto dt = std::chrono::duration<double, std::milli>(
                            std::chrono::steady_clock::now() - t0)
                            .count();
        rtts.push_back(dt);
        ++echoed;
        got = true;
        std::printf("  seq %-3d %3zu bytes  reply %3zu bytes  %.3f ms\n", i,
                    payload.size(), seg.payload.size(), dt);
        std::fflush(stdout);
        break;
      }
    }
    if (!got) {
      std::printf("  seq %-3d %3zu bytes  no echo within %d ms\n", i,
                  payload.size(), args.timeout_ms);
    }
    if (args.interval_ms > 0) {
      ::usleep(static_cast<useconds_t>(args.interval_ms) * 1000);
    }
  }

  std::printf("done: %d sent, %d echoed, rx %llu tx %llu, duplicates %llu\n",
              sent, echoed, static_cast<unsigned long long>(sock.rx_packets()),
              static_cast<unsigned long long>(sock.tx_packets()),
              static_cast<unsigned long long>(sm.rx_dups()));
  if (!rtts.empty()) {
    std::sort(rtts.begin(), rtts.end());
    const double avg = std::accumulate(rtts.begin(), rtts.end(), 0.0) /
                       static_cast<double>(rtts.size());
    std::printf("rtt ms: min %.3f  avg %.3f  max %.3f\n", rtts.front(), avg,
                rtts.back());
  }
  return echoed == sent ? 0 : 1;
}

// ── SOCKS5 探针 ─────────────────────────────────────────────────────────────
//
// 跨机验收用: 真的走一遍 UDP ASSOCIATE, 从服务端给的 BND 口打出去, 再逐个校验
// 回来的包"地址是不是我们发的那个目标, 载荷是不是原样".
//
// 为什么不写成脚本: 握手与 UDP 封装都是二进制, shell 里存不了 NUL 字节, 只能
// dd 到临时文件再 od 按偏移解析, 写出来比这段 C++ 更难读. 而 `ga` 本来就在两端
// 机器上, 不需要额外部署 — 之前那版是 python 探针, 只存在于跳板机的 /tmp 里,
// 机器一重启就没了, 而文档里所有跨机验收命令都指着它.
//
// 为什么逐个比对而不是只看总数: 丢包率取决于线路, 不取决于代码; 而"回程地址
// 错了"是代码问题, 且它没有症状 — 猜一个游戏进程会把 A 的回显送给 B, 两边都
// 只觉得"游戏偶尔抽一下". 所以这里不以聚合数字收工.
//
// 只做 IPv4: 与本项目其余部分一致 (fakeTCP 是 AF_INET raw socket).

bool read_all(int fd, std::span<uint8_t> buf) {
  std::size_t got = 0;
  while (got < buf.size()) {
    const ssize_t n = ::read(fd, buf.data() + got, buf.size() - got);
    if (n == 0) {
      return false;
    }
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return false;
    }
    got += static_cast<std::size_t>(n);
  }
  return true;
}

bool write_all(int fd, std::span<const uint8_t> buf) {
  std::size_t sent = 0;
  while (sent < buf.size()) {
    const ssize_t n = ::write(fd, buf.data() + sent, buf.size() - sent);
    if (n <= 0) {
      if (n < 0 && errno == EINTR) {
        continue;
      }
      return false;
    }
    sent += static_cast<std::size_t>(n);
  }
  return true;
}

bool split_host_port(const std::string& spec, std::string* host,
                     uint16_t* port) {
  const std::size_t colon = spec.rfind(':');
  if (colon == std::string::npos || colon == 0 || colon + 1 >= spec.size()) {
    return false;
  }
  const long v = std::strtol(spec.c_str() + colon + 1, nullptr, 10);
  if (v < 0 || v > 65535) {
    return false;
  }
  *host = spec.substr(0, colon);
  *port = static_cast<uint16_t>(v);
  return true;
}

int tcp_connect_timeout(const sockaddr_storage& dst, int timeout_ms) {
  const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    return -1;
  }
  timeval tv{};
  tv.tv_sec = timeout_ms / 1000;
  tv.tv_usec = (timeout_ms % 1000) * 1000;
  ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  if (::connect(fd, reinterpret_cast<const sockaddr*>(&dst),
                sizeof(sockaddr_in)) != 0) {
    ::close(fd);
    return -1;
  }
  return fd;
}

// 握手 + ASSOCIATE. 成功时 *bnd 就是往哪儿打 UDP; fd 必须一直开着 —
// 关联是绑在这条 TCP 上的, 关掉它服务端就回收了流表里的那一条.
bool socks_associate(int fd, const sockaddr_storage& proxy,
                     sockaddr_storage* bnd) {
  const std::array<uint8_t, 3> greet = {ga::proxy::kSocksVersion, 0x01,
                                        ga::proxy::kMethodNoAuth};
  std::array<uint8_t, 2> greet_rep{};
  if (!write_all(fd, greet) || !read_all(fd, greet_rep)) {
    return false;
  }
  if (greet_rep[0] != ga::proxy::kSocksVersion ||
      greet_rep[1] != ga::proxy::kMethodNoAuth) {
    std::fprintf(stderr, "socks-probe: greeting rejected (ver %u method %u)\n",
                 greet_rep[0], greet_rep[1]);
    return false;
  }

  // CMD=UDP ASSOCIATE, DST 全零: 让服务端自己决定 BND 地址与端口.
  const std::array<uint8_t, 10> req = {ga::proxy::kSocksVersion,
                                       ga::proxy::kCmdUdpAssociate,
                                       0x00,
                                       ga::proxy::kAtypIpv4,
                                       0x00,
                                       0x00,
                                       0x00,
                                       0x00,
                                       0x00,
                                       0x00};
  std::array<uint8_t, 4> head{};
  if (!write_all(fd, req) || !read_all(fd, head)) {
    return false;
  }
  if (head[0] != ga::proxy::kSocksVersion ||
      head[1] != ga::proxy::kRepSuccess) {
    std::fprintf(stderr, "socks-probe: associate rejected (ver %u rep %u)\n",
                 head[0], head[1]);
    return false;
  }

  // 回复的后半段正好是信封形状 (atyp|addr|port), 所以用同一个解析器 —
  // 探针自己再写一遍地址解码, 就等于给自己造了一个"两边不一致"的机会.
  std::array<uint8_t, 1 + 16 + 2> tail{};
  tail[0] = head[3];
  std::size_t rest = 0;
  switch (head[3]) {
    case ga::proxy::kAtypIpv4:
      rest = 4 + 2;
      break;
    case ga::proxy::kAtypIpv6:
      rest = 16 + 2;
      break;
    case ga::proxy::kAtypDomain:
      if (!read_all(fd, std::span<uint8_t>(tail.data() + 1, 1))) {
        return false;
      }
      rest = 1 + tail[1] + 2;
      break;
    default:
      std::fprintf(stderr, "socks-probe: bad atyp %u in reply\n", head[3]);
      return false;
  }
  if (1 + rest > tail.size()) {
    return false;
  }
  if (!read_all(fd, std::span<uint8_t>(tail.data() + 1, rest))) {
    return false;
  }

  ga::proxy::Envelope env;
  if (!ga::proxy::parse_envelope(
          std::span<const uint8_t>(tail.data(), 1 + rest), &env)) {
    return false;
  }
  if (!ga::proxy::envelope_addr_to_sockaddr(env.atyp, env.addr, env.port,
                                            bnd)) {
    std::fprintf(stderr, "socks-probe: BND address family unsupported\n");
    return false;
  }
  // 0.0.0.0 是"你自己看着办"(RFC 1928 §6): 那就是代理本身的地址.
  if (reinterpret_cast<sockaddr_in*>(bnd)->sin_addr.s_addr == INADDR_ANY) {
    *bnd = proxy;
  }
  return true;
}

int socks_probe_run(const std::string& proxy_spec,
                    const std::string& target_spec, int count,
                    double interval_s, int payload_bytes) {
  std::string phost;
  std::string thost;
  uint16_t pport = 0;
  uint16_t tport = 0;
  if (!split_host_port(proxy_spec, &phost, &pport)) {
    std::fprintf(stderr, "bad --proxy %s (want host:port)\n",
                 proxy_spec.c_str());
    return 2;
  }
  if (!split_host_port(target_spec, &thost, &tport)) {
    std::fprintf(stderr, "bad --target %s (want host:port)\n",
                 target_spec.c_str());
    return 2;
  }

  sockaddr_storage proxy{};
  sockaddr_storage target{};
  if (!ga::proxy::resolve_domain(phost, pport, &proxy)) {
    std::fprintf(stderr, "socks-probe: cannot resolve proxy %s\n",
                 phost.c_str());
    return 1;
  }
  // 目标用解析后的地址比对: 目标是域名时, 回程带的是出口侧解析出来的 IP,
  // 按字面比会永远报 wrong return addr (假失败).
  if (!ga::proxy::resolve_domain(thost, tport, &target)) {
    std::fprintf(stderr, "socks-probe: cannot resolve target %s\n",
                 thost.c_str());
    return 1;
  }
  const std::string expect = ga::net::format_addr(target);

  const int ctl = tcp_connect_timeout(proxy, 6000);
  if (ctl < 0) {
    std::fprintf(stderr, "socks-probe: connect %s failed: %s\n",
                 proxy_spec.c_str(), std::strerror(errno));
    return 1;
  }
  sockaddr_storage bnd{};
  if (!socks_associate(ctl, proxy, &bnd)) {
    ::close(ctl);
    return 1;
  }
  std::printf("associate ok: BND %s\n", ga::net::format_addr(bnd).c_str());
  std::fflush(stdout);

  ga::net::UdpSocket udp;
  if (!udp.bind(0, "0.0.0.0")) {
    std::fprintf(stderr, "socks-probe: udp bind failed: %s\n",
                 std::strerror(errno));
    ::close(ctl);
    return 1;
  }

  std::unordered_map<std::string, std::pair<std::string, Clock::time_point>>
      pending;
  std::vector<double> rtts;
  std::array<uint8_t, 4096> buf{};
  int sent = 0;
  int echoed = 0;
  int bad_addr = 0;
  int bad_data = 0;
  int send_failed = 0;

  const auto drain = [&]() {
    while (true) {
      sockaddr_storage from{};
      const ssize_t n = udp.recv(buf, &from, 0);
      if (n <= 0) {
        return;
      }
      if (static_cast<std::size_t>(n) > buf.size()) {
        ++bad_data;
        continue;
      }
      std::span<const uint8_t> inner;
      if (!ga::proxy::strip_udp_request(
              std::span<const uint8_t>(buf.data(), static_cast<std::size_t>(n)),
              &inner)) {
        ++bad_data;
        continue;
      }
      ga::proxy::Envelope env;
      if (!ga::proxy::parse_envelope(inner, &env)) {
        ++bad_data;
        continue;
      }
      ++echoed;
      sockaddr_storage got{};
      if (!ga::proxy::envelope_addr_to_sockaddr(env.atyp, env.addr, env.port,
                                                &got) ||
          ga::net::format_addr(got) != expect) {
        ++bad_addr;
      }
      if (env.data.size() < 6) {
        ++bad_data;
        continue;
      }
      const std::string key(reinterpret_cast<const char*>(env.data.data()), 6);
      const auto it = pending.find(key);
      if (it == pending.end()) {
        ++bad_data;
        continue;
      }
      const std::string& want = it->second.first;
      if (env.data.size() != want.size() ||
          std::memcmp(env.data.data(), want.data(), want.size()) != 0) {
        ++bad_data;
      } else {
        rtts.push_back(std::chrono::duration<double, std::milli>(
                           Clock::now() - it->second.second)
                           .count());
      }
      pending.erase(it);
    }
  };

  const auto t_start = Clock::now();
  auto next_at = t_start;
  const auto gap =
      std::chrono::microseconds(static_cast<long long>(interval_s * 1000000.0));
  // 兜底: 全部发完再多等这么久就收工, 不让一个丢包把探针挂住.
  const auto give_up = t_start + gap * count + std::chrono::seconds(15);

  while (sent < count || !pending.empty()) {
    const auto now = Clock::now();
    if (sent < count && now >= next_at) {
      // 6 字节序号手写而不是 snprintf("%04d"): 编译器无法证明 sent 不超过
      // 四位, 那条 -Wformat-truncation 会一直挂着; 而零警告是基线.
      char key[8] = {};
      key[0] = 'G';
      key[1] = 'A';
      key[2] = static_cast<char>('0' + (sent / 1000) % 10);
      key[3] = static_cast<char>('0' + (sent / 100) % 10);
      key[4] = static_cast<char>('0' + (sent / 10) % 10);
      key[5] = static_cast<char>('0' + sent % 10);
      const std::size_t size =
          static_cast<std::size_t>(payload_bytes < 6 ? 6 : payload_bytes);
      std::string payload(size, 'A');
      std::memcpy(payload.data(), key, 6);

      std::vector<uint8_t> pkt;
      if (!ga::proxy::write_udp_request(
              target,
              std::span<const uint8_t>(
                  reinterpret_cast<const uint8_t*>(payload.data()),
                  payload.size()),
              &pkt)) {
        ++send_failed;
      } else if (udp.send(pkt, bnd) < 0) {
        ++send_failed;
      } else {
        pending[std::string(key, 6)] = {payload, Clock::now()};
      }
      ++sent;
      next_at += gap;
    }
    drain();
    if (!pending.empty() && now > give_up) {
      break;
    }
    std::this_thread::sleep_for(std::chrono::microseconds(1000));
  }

  // 收尾: 最后的回程可能还在路上, 给 1 秒.
  const auto tail_deadline = Clock::now() + std::chrono::milliseconds(1000);
  while (!pending.empty() && Clock::now() < tail_deadline) {
    drain();
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }

  ::close(ctl);

  const int matched = static_cast<int>(rtts.size());
  std::printf("sent %d  echoed %d  matched %d  missing %d\n", sent, echoed,
              matched, count - matched);
  std::printf("wrong return addr %d  bad payload %d", bad_addr, bad_data);
  if (send_failed > 0) {
    std::printf("  send failed %d", send_failed);
  }
  std::printf("\n");
  if (!rtts.empty()) {
    const double avg = std::accumulate(rtts.begin(), rtts.end(), 0.0) /
                       static_cast<double>(rtts.size());
    const double mx = *std::max_element(rtts.begin(), rtts.end());
    std::printf("rtt avg %.2f ms  max %.2f ms\n", avg, mx);
  } else {
    std::printf("rtt avg 0.00 ms  max 0.00 ms\n");
  }
  const bool ok = matched == count && bad_addr == 0 && bad_data == 0;
  std::printf("RESULT %s\n", ok ? "OK" : "FAIL");
  return ok ? 0 : 1;
}

// 对端起一个临时回显. 存在的理由: `ga udp-echo` 空闲 5 秒就退, 它是自检用的
// 短命回显, 当不了跨机验证的对端.
int socks_probe_echo(uint16_t port, const std::string& bind_addr, int seconds) {
  ga::net::UdpSocket sock;
  if (!sock.bind(port, bind_addr)) {
    std::fprintf(stderr, "socks-probe: bind %s:%u failed: %s\n",
                 bind_addr.c_str(), port, std::strerror(errno));
    return 1;
  }
  std::printf("echo listening on %s:%u for %d s\n", bind_addr.c_str(),
              sock.local_port(), seconds);
  std::fflush(stdout);

  std::array<uint8_t, kMaxDatagram> buf{};
  const auto end = Clock::now() + std::chrono::seconds(seconds);
  int served = 0;
  while (Clock::now() < end) {
    sockaddr_storage src{};
    const ssize_t n = sock.recv(buf, &src, 200);
    if (n <= 0 || static_cast<std::size_t>(n) > buf.size()) {
      continue;
    }
    if (sock.send({buf.data(), static_cast<std::size_t>(n)}, src) > 0) {
      ++served;
    }
  }
  std::printf("echo served %d\n", served);
  return 0;
}

int cmd_socks_probe(int argc, char** argv) {
  std::string mode;
  std::string proxy_spec;
  std::string target_spec;
  std::string bind_addr = "127.0.0.1";
  uint16_t port = 0;
  int count = 30;
  int payload_bytes = 64;
  int seconds = 40;
  double interval_s = 0.02;

  for (int i = 0; i < argc; ++i) {
    const std::string arg = argv[i];
    if (arg == "probe" || arg == "echo") {
      mode = arg;
    } else if (arg == "--proxy" && i + 1 < argc) {
      proxy_spec = argv[++i];
    } else if (arg == "--target" && i + 1 < argc) {
      target_spec = argv[++i];
    } else if (arg == "--bind" && i + 1 < argc) {
      bind_addr = argv[++i];
    } else if (arg == "--port" && i + 1 < argc) {
      port = static_cast<uint16_t>(std::atoi(argv[++i]));
    } else if (arg == "--count" && i + 1 < argc) {
      count = std::atoi(argv[++i]);
    } else if (arg == "--payload" && i + 1 < argc) {
      payload_bytes = std::atoi(argv[++i]);
    } else if (arg == "--seconds" && i + 1 < argc) {
      seconds = std::atoi(argv[++i]);
    } else if (arg == "--interval" && i + 1 < argc) {
      interval_s = std::atof(argv[++i]);
    } else {
      std::fprintf(stderr, "unknown argument: %s\n", arg.c_str());
      return 2;
    }
  }

  if (mode == "probe") {
    if (count > 9999) {
      std::fprintf(stderr, "count must be <= 9999 (sequence is 4 digits)\n");
      return 2;
    }
    if (proxy_spec.empty() || target_spec.empty()) {
      std::fprintf(stderr,
                   "probe needs --proxy <host:port> and --target "
                   "<host:port>\n");
      return 2;
    }
    return socks_probe_run(proxy_spec, target_spec, count, interval_s,
                           payload_bytes);
  }
  if (mode == "echo") {
    if (port == 0) {
      std::fprintf(stderr, "echo needs --port <n>\n");
      return 2;
    }
    return socks_probe_echo(port, bind_addr, seconds);
  }
  std::fprintf(stderr,
               "usage: ga socks-probe probe --proxy <ip:port> --target "
               "<ip:port> [--count n] [--interval s] [--payload n]\n"
               "       ga socks-probe echo --port <n> [--bind 127.0.0.1] "
               "[--seconds n]\n");
  return 2;
}

// Pure-function checks for the fakeTCP header layer.
//
// These run without a socket on purpose. A wrong checksum or a wrong wrap
// comparison produces packets that look well-formed and simply never get
// answered, so there is no symptom to debug in the field -- only a silent
// carrier that "just doesn't work". Everything here must pass before any raw
// socket is opened.
// ---------------------------------------------------------------------------
// 密码学自检.
//
// 三类检查, 缺一不可:
// 1. 官方向量 (RFC 5869 / RFC 8439) — 证明"我们调的这组 OpenSSL 参数"确实
// 是标准说的那个算法. 参数错一个, 结果依然"看起来很正常", 这正是向量存在
// 的理由.
// 2. 协议自洽 (握手, 密钥方向, 记录层) — 证明两端对同一件事的理解一致.
// 3. 负例 (改一个字节, 放一个旧包, 拿错密钥) — 这一类比正例重要得多.
// 密码学代码的 bug 几乎从不表现为"出错", 而表现为"该拒绝的没拒绝".
// ---------------------------------------------------------------------------

std::vector<uint8_t> selftest_hex(const char* hex) {
  std::vector<uint8_t> out;
  const std::size_t n = std::strlen(hex);
  const auto val = [](char c) -> int {
    if (c >= '0' && c <= '9') {
      return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
      return c - 'a' + 10;
    }
    return c - 'A' + 10;
  };
  for (std::size_t i = 0; i + 1 < n; i += 2) {
    out.push_back(static_cast<uint8_t>((val(hex[i]) << 4) | val(hex[i + 1])));
  }
  return out;
}

int selftest_crypto() {
  int failures = 0;
  const auto check = [&failures](const char* what, bool ok) {
    std::printf("  %-46s %s\n", what, ok ? "ok" : "FAIL");
    if (!ok) {
      ++failures;
    }
  };
  const auto span_of = [](const std::vector<uint8_t>& v) {
    return std::span<const uint8_t>(v.data(), v.size());
  };

  std::printf("\n[crypto: HKDF-SHA256]\n");
  {
    // RFC 5869 A.1
    const std::vector<uint8_t> ikm(22, 0x0b);
    const auto salt = selftest_hex("000102030405060708090a0b0c");
    const auto info = selftest_hex("f0f1f2f3f4f5f6f7f8f9");
    const auto want = selftest_hex(
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865");
    std::array<uint8_t, 42> out{};
    const bool ok =
        ga::crypto::hkdf(span_of(salt), span_of(ikm), span_of(info), out);
    check("RFC 5869 case 1 okm",
          ok && !std::memcmp(out.data(), want.data(), want.size()));
  }

  std::printf("\n[crypto: ChaCha20-Poly1305]\n");
  {
    // RFC 8439 §2.8.2
    const auto key_v = selftest_hex(
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    const auto nonce_v = selftest_hex("070000004041424344454647");
    const auto aad = selftest_hex("50515253c0c1c2c3c4c5c6c7");
    const std::string pt =
        "Ladies and Gentlemen of the class of '99: If I could offer you "
        "only one tip for the future, sunscreen would be it.";
    const auto want = selftest_hex(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
        "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
        "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
        "3ff4def08e4b7a9de576d26586cec64b6116"
        "1ae10b594f09e26a7e902ecbd0600691");
    ga::crypto::Key key{};
    std::memcpy(key.data(), key_v.data(), ga::crypto::kKeyLen);
    std::array<uint8_t, 12> nonce{};
    std::memcpy(nonce.data(), nonce_v.data(), nonce.size());

    std::vector<uint8_t> got;
    const bool sealed = ga::crypto::aead_seal(
        key, nonce, span_of(aad),
        {reinterpret_cast<const uint8_t*>(pt.data()), pt.size()}, &got);
    check("RFC 8439 §2.8.2 ciphertext + tag",
          sealed && got.size() == want.size() &&
              !std::memcmp(got.data(), want.data(), want.size()));

    std::vector<uint8_t> back;
    check(
        "RFC 8439 vector decrypts",
        ga::crypto::aead_open(key, nonce, span_of(aad), span_of(got), &back) &&
            back.size() == pt.size() &&
            !std::memcmp(back.data(), pt.data(), pt.size()));

    // 认证是"要么整体对, 要么整体错", 不存在"改了但还能解出来".
    got[0] ^= 0x01;
    check(
        "flipped ciphertext byte is rejected",
        !ga::crypto::aead_open(key, nonce, span_of(aad), span_of(got), &back));
    got[0] ^= 0x01;

    // AAD 也要被覆盖: 只改 AAD 同样必须失败, 否则头字段就形同虚设.
    std::vector<uint8_t> aad2 = aad;
    aad2[0] ^= 0x80;
    check(
        "flipped aad byte is rejected",
        !ga::crypto::aead_open(key, nonce, span_of(aad2), span_of(got), &back));
  }

  std::printf("\n[crypto: X25519]\n");
  {
    ga::crypto::EphemeralDh a;
    ga::crypto::EphemeralDh b;
    check("two keypairs generate", a.generate() && b.generate());
    ga::crypto::Key ab{};
    ga::crypto::Key ba{};
    const bool ok_ab = a.agree(b.pub(), &ab);
    const bool ok_ba = b.agree(a.pub(), &ba);
    check("shared secret matches both directions",
          ok_ab && ok_ba && ga::crypto::equal_ct(ab, ba));
    const std::array<uint8_t, 32> zero{};
    ga::crypto::Key dead{};
    check("all-zero shared secret is refused", !a.agree(zero, &dead));
    check("wrong-length peer key is refused",
          !a.agree(std::span<const uint8_t>(zero.data(), 16), &dead));
  }

  std::printf("\n[crypto: PSK encoding]\n");
  {
    ga::crypto::Psk psk{};
    ga::crypto::Psk back{};
    check("random psk generates",
          ga::crypto::random_bytes(psk.data(), psk.size()));
    const std::string hex = ga::crypto::psk_to_hex(psk);
    check("hex round-trips", hex.size() == 64 &&
                                 ga::crypto::parse_psk(hex, &back) &&
                                 ga::crypto::equal_ct(psk, back));
    check("0x prefix and separators tolerated",
          ga::crypto::parse_psk(
              "0x" + hex.substr(0, 8) + ":" + hex.substr(8, 56), &back));
    check("short hex rejected", !ga::crypto::parse_psk(hex.substr(2), &back));
    check("long hex rejected", !ga::crypto::parse_psk(hex + "ab", &back));
    check("non-hex rejected",
          !ga::crypto::parse_psk(std::string(64, 'z'), &back));
  }

  std::printf("\n[crypto: replay window]\n");
  {
    ga::crypto::ReplayWindow w;
    check("first counter allowed", w.allows(0));
    w.commit(0);
    check("duplicate rejected", !w.allows(0));
    check("reorder inside window allowed", w.allows(3));
    w.commit(3);
    check("committed reorder now rejected", !w.allows(3));
    check("gap backfilled", w.allows(1));
    w.commit(1);
    // 一次跳很远, 之前的位全都变"过旧", 这是正确行为而不是精度损失.
    w.commit(100000);
    check("jump forward then old counter rejected",
          w.allows(100000 - 8192) == false);
    check("jump forward then near counter allowed", w.allows(100000 - 8000));
    check("highest tracks the jump", w.highest() == 100000);
    w.reset();
    check("reset forgets history", w.allows(0));
  }

  std::printf("\n[crypto: handshake]\n");
  {
    ga::crypto::Psk psk{};
    ga::crypto::random_bytes(psk.data(), psk.size());

    ga::crypto::Handshake cli(ga::crypto::Role::kInitiator, psk, 7);
    ga::crypto::Handshake srv(ga::crypto::Role::kResponder, psk, 0);

    std::vector<uint8_t> init;
    std::vector<uint8_t> resp;
    std::vector<uint8_t> fin;
    check("initiator emits INIT", cli.begin(&init) &&
                                      init.size() >= ga::crypto::kHsMinLen &&
                                      init.size() <= ga::crypto::kHsMaxLen);
    check("initiator waits for RESP",
          cli.state() == ga::crypto::Handshake::State::kWaitResp);

    const auto s1 = srv.feed(init, &resp);
    check("responder accepts INIT", s1 == ga::crypto::Step::kOk &&
                                        resp.size() >= ga::crypto::kHsMinLen &&
                                        resp.size() <= ga::crypto::kHsMaxLen);
    check("responder learns the peer id", srv.remote_id() == 7);
    check("responder waits for FINISH",
          srv.state() == ga::crypto::Handshake::State::kWaitFinish);

    const auto c1 = cli.feed(resp, &fin);
    check("initiator accepts RESP", c1 == ga::crypto::Step::kOk &&
                                        fin.size() >= ga::crypto::kHsMinLen &&
                                        fin.size() <= ga::crypto::kHsMaxLen);
    check("initiator confirms keys", cli.done());

    const auto s2 = srv.feed(fin, &fin);
    std::vector<uint8_t> dummy;
    check("responder confirms keys", s2 == ga::crypto::Step::kOk && srv.done());

    check("both sides derive the same c2s key",
          ga::crypto::equal_ct(cli.keys().c2s, srv.keys().c2s));
    check("both sides derive the same s2c key",
          ga::crypto::equal_ct(cli.keys().s2c, srv.keys().s2c));
    check("direction keys differ",
          !ga::crypto::equal_ct(cli.keys().c2s, cli.keys().s2c));

    // 两轮独立握手必须给出不同密钥 (前向保密 + 每次会话新 salt).
    ga::crypto::Handshake cli2(ga::crypto::Role::kInitiator, psk, 7);
    std::vector<uint8_t> init2;
    cli2.begin(&init2);
    constexpr size_t kMaskedPubOff =
        ga::crypto::kSaltLen + ga::crypto::kMsgHeaderLen + 4;
    check("fresh handshake has a fresh ephemeral",
          std::memcmp(init.data() + kMaskedPubOff, init2.data() + kMaskedPubOff,
                      ga::crypto::kPubLen) != 0);
    // 前缀是随机 salt + 掩码体, 两轮握手的前 8 字节不应相同; 固定魔数 0x11
    // 已经不存在 (单次采样可能偶然等于某个值, 所以用两轮比较).
    check("INIT prefix is not a fixed magic",
          std::memcmp(init.data(), init2.data(), 8) != 0);

    // ga/3: 三帧总长都在 [kHsMinLen, kHsMaxLen] 内独立抽取, 不再有定长特征.
    std::array<bool, 256> seen{};
    std::size_t distinct = 0;
    bool in_range = true;
    for (int i = 0; i < 200; ++i) {
      ga::crypto::Handshake h(ga::crypto::Role::kInitiator, psk, 0);
      std::vector<uint8_t> frame;
      if (!h.begin(&frame) || frame.size() < ga::crypto::kHsMinLen ||
          frame.size() > ga::crypto::kHsMaxLen) {
        in_range = false;
        break;
      }
      if (!seen[frame.size()]) {
        seen[frame.size()] = true;
        ++distinct;
      }
    }
    check("INIT length is random within range", in_range && distinct >= 20);
  }

  std::printf("\n[crypto: handshake negatives]\n");
  {
    ga::crypto::Psk good{};
    ga::crypto::Psk bad{};
    ga::crypto::random_bytes(good.data(), good.size());
    ga::crypto::random_bytes(bad.data(), bad.size());

    // 密钥配错或篡改 INIT: 响应方必须在碰 ECDH 之前静默丢弃 (不回包, 不进
    // fatal), 且不能打断正在等待 FINISH 的合法握手.
    {
      ga::crypto::Handshake cli(ga::crypto::Role::kInitiator, good, 0);
      ga::crypto::Handshake srv(ga::crypto::Role::kResponder, bad, 0);
      std::vector<uint8_t> a;
      std::vector<uint8_t> b;
      cli.begin(&a);
      check("wrong psk INIT is ignored silently",
            srv.feed(a, &b) == ga::crypto::Step::kIgnored && b.empty() &&
                !srv.failed() &&
                srv.state() == ga::crypto::Handshake::State::kIdle);

      ga::crypto::Handshake srv_good(ga::crypto::Role::kResponder, good, 0);
      std::vector<uint8_t> bad_body = a;
      // salt 之后的第一个字节 (掩码后的 e_i 头部); 改 salt 同样会被丢弃,
      // 但这里要验证的是"消息体被改, mac1 必须挡住".
      bad_body[ga::crypto::kSaltLen + ga::crypto::kMsgHeaderLen] ^= 0x40;
      check("tampered INIT body is ignored silently",
            srv_good.feed(bad_body, &b) == ga::crypto::Step::kIgnored &&
                b.empty());
      std::vector<uint8_t> bad_mac = a;
      bad_mac[bad_mac.size() - ga::crypto::kTagLen] ^= 0x01;
      check("tampered INIT mac1 is ignored silently",
            srv_good.feed(bad_mac, &b) == ga::crypto::Step::kIgnored &&
                b.empty());
    }

    // 正在等 FINISH 时收到伪造 INIT: 必须被忽略且不能破坏进行中的握手.
    {
      ga::crypto::Handshake cli(ga::crypto::Role::kInitiator, good, 0);
      ga::crypto::Handshake srv(ga::crypto::Role::kResponder, good, 0);
      ga::crypto::Handshake attacker(ga::crypto::Role::kInitiator, bad, 0);
      std::vector<uint8_t> init;
      std::vector<uint8_t> resp;
      std::vector<uint8_t> fin;
      std::vector<uint8_t> forged;
      std::vector<uint8_t> sink;
      cli.begin(&init);
      attacker.begin(&forged);
      check("responder accepts real INIT",
            srv.feed(init, &resp) == ga::crypto::Step::kOk);
      check("forged INIT does not disrupt in-flight handshake",
            srv.feed(forged, &sink) == ga::crypto::Step::kIgnored &&
                sink.empty() &&
                srv.state() == ga::crypto::Handshake::State::kWaitFinish);
      check("initiator accepts RESP",
            cli.feed(resp, &fin) == ga::crypto::Step::kOk);
      check("real FINISH still completes after forged INIT",
            srv.feed(fin, &sink) == ga::crypto::Step::kOk && srv.done());
    }

    // 改 RESP 一个字节: tag 必须挂掉.
    {
      ga::crypto::Handshake cli(ga::crypto::Role::kInitiator, good, 0);
      ga::crypto::Handshake srv(ga::crypto::Role::kResponder, good, 0);
      std::vector<uint8_t> a;
      std::vector<uint8_t> b;
      cli.begin(&a);
      srv.feed(a, &b);
      // 落在掩码后的 e_r 中间 (salt 之后); 改 salt 会被当成畸形包静默丢弃,
      // 改消息体则能通过头部校验, 死在 tag 上: 这一帧只忽略, 握手仍在等.
      std::vector<uint8_t> bad_resp = b;
      bad_resp[ga::crypto::kSaltLen + ga::crypto::kMsgHeaderLen] ^= 0x40;
      check("tampered RESP is ignored, handshake keeps waiting",
            cli.feed(bad_resp, &a) == ga::crypto::Step::kIgnored &&
                cli.state() == ga::crypto::Handshake::State::kWaitResp &&
                !cli.failed() && cli.key_confirm_failures() == 1);
      // 合法 RESP 仍能完成这次握手 (一个坏包没有把状态机毁掉).
      check("valid RESP still completes after a tampered one",
            cli.feed(b, &a) == ga::crypto::Step::kOk && cli.done());
    }

    // 垃圾包不应该是 kFatal: 端口扫描天天发生, 那不是攻击信号.
    {
      ga::crypto::Handshake srv(ga::crypto::Role::kResponder, good, 0);
      std::vector<uint8_t> reply;
      const std::array<uint8_t, 3> junk{0x99, 0x99, 0x99};
      check("junk before handshake is ignored, not fatal",
            srv.feed(junk, &reply) == ga::crypto::Step::kIgnored &&
                !srv.failed());
      std::vector<uint8_t> shorts(ga::crypto::kInitLen - 1, 0);
      shorts[0] = ga::crypto::kMsgInit;
      shorts[1] = ga::crypto::kHandshakeVersion;
      check("truncated INIT is ignored",
            srv.feed(shorts, &reply) == ga::crypto::Step::kIgnored);
      std::vector<uint8_t> tiny(ga::crypto::kHsMinLen - 1, 0x33);
      check("sub-minimum frame is ignored",
            srv.feed(tiny, &reply) == ga::crypto::Step::kIgnored &&
                !srv.failed() &&
                srv.state() == ga::crypto::Handshake::State::kIdle);

      // 在合法 INIT 尾部追加 1 字节: tag 位置右移, mac1 必须挡住.
      ga::crypto::Handshake cli(ga::crypto::Role::kInitiator, good, 0);
      std::vector<uint8_t> frame;
      cli.begin(&frame);
      frame.push_back(0x5a);
      check("INIT with appended byte is ignored",
            srv.feed(frame, &reply) == ga::crypto::Step::kIgnored);
      // 线上首字节已经是随机 salt, 版本只在解掩码后的明文头里检查.
      const std::array<uint8_t, ga::crypto::kMsgHeaderLen> badver{
          ga::crypto::kMsgInit,
          static_cast<uint8_t>(ga::crypto::kHandshakeVersion + 1), 0, 0};
      check("wrong version header is rejected",
            !ga::crypto::check_header(badver, ga::crypto::kMsgInit));
    }

    // 重传. INIT 或 RESP 丢了怎么办?服务端必须能"原样"重发, 而不是重新算一遍.
    {
      ga::crypto::Handshake cli(ga::crypto::Role::kInitiator, good, 0);
      ga::crypto::Handshake srv(ga::crypto::Role::kResponder, good, 0);
      std::vector<uint8_t> init;
      std::vector<uint8_t> resp;
      std::vector<uint8_t> fin;
      cli.begin(&init);
      srv.feed(init, &resp);
      cli.feed(resp, &fin);
      std::vector<uint8_t> sink;
      srv.feed(fin, &sink);
      check("first handshake established", srv.done());
      check("finished handshake ignores further frames",
            srv.feed(init, &resp) == ga::crypto::Step::kIgnored && srv.done());

      ga::crypto::Handshake srv2(ga::crypto::Role::kResponder, good, 0);
      std::vector<uint8_t> r1;
      std::vector<uint8_t> r2;
      srv2.feed(init, &r1);
      const auto again = srv2.feed(init, &r2);
      check("retransmitted INIT resends the very same RESP",
            again == ga::crypto::Step::kOk && r1 == r2 &&
                srv2.state() == ga::crypto::Handshake::State::kWaitFinish);
    }
  }

  std::printf("\n[crypto: record layer]\n");
  {
    ga::crypto::Psk psk{};
    ga::crypto::random_bytes(psk.data(), psk.size());
    ga::crypto::Handshake cli(ga::crypto::Role::kInitiator, psk, 0);
    ga::crypto::Handshake srv(ga::crypto::Role::kResponder, psk, 0);
    std::vector<uint8_t> a;
    std::vector<uint8_t> b;
    cli.begin(&a);
    srv.feed(a, &b);
    cli.feed(b, &a);
    std::vector<uint8_t> sink;
    srv.feed(a, &sink);

    ga::crypto::Session c2s(ga::crypto::Role::kInitiator, cli.keys());
    ga::crypto::Session s2c(ga::crypto::Role::kResponder, srv.keys());

    std::vector<uint8_t> rec;
    std::vector<uint8_t> out;
    uint8_t type = 0;
    const std::array<uint8_t, 5> msg{'h', 'e', 'l', 'l', 'o'};
    check("seal produces a record",
          c2s.seal(msg, &rec) && rec.size() == ga::crypto::kOuterHdrLen +
                                                   msg.size() +
                                                   ga::crypto::kTagLen);
    check("record does not contain the plaintext",
          std::memcmp(rec.data() + ga::crypto::kOuterHdrLen, msg.data(),
                      msg.size()) != 0);
    check("peer opens it and gets the same bytes",
          s2c.open(rec, &out, &type) && type == ga::crypto::kRecordData &&
              out.size() == msg.size() &&
              !std::memcmp(out.data(), msg.data(), msg.size()));
    check("replay of the same record is rejected",
          !s2c.open(rec, &out, &type) && s2c.stats().rx_replay == 1);

    // 外层头每包随机 seed: 连续 100 条记录的前 20 字节必须两两不同.
    {
      std::vector<std::vector<uint8_t>> heads;
      heads.reserve(100);
      bool distinct = true;
      for (int i = 0; i < 100; ++i) {
        std::vector<uint8_t> r;
        if (!c2s.seal(msg, &r)) {
          distinct = false;
          break;
        }
        const std::vector<uint8_t> head(r.begin(),
                                        r.begin() + ga::crypto::kOuterHdrLen);
        for (const auto& prev : heads) {
          if (prev == head) {
            distinct = false;
          }
        }
        heads.push_back(head);
      }
      check("outer header is fresh for every record", distinct);
    }

    // 计数器在掩码后的头里; 改它 = 结构变或 AEAD 失败, 两种都必须拒.
    std::vector<uint8_t> tampered = rec;
    tampered[ga::crypto::kOuterHdrLen - 1] ^= 0x01;
    check("tampered counter is rejected", !s2c.open(tampered, &out, &type));

    // 改 seed: 掩码整个错位, 应在 unwrap 阶段失败并计 rx_outer_bad.
    {
      const std::uint64_t before = s2c.stats().rx_outer_bad;
      std::vector<uint8_t> bad_seed = rec;
      bad_seed[0] ^= 0x01;
      check("tampered seed fails before AEAD",
            !s2c.open(bad_seed, &out, &type) &&
                s2c.stats().rx_outer_bad == before + 1);
    }

    // 反向投递: 把自己的包发回给自己. 方向密钥不同, 必须失败.
    std::vector<uint8_t> rec2;
    c2s.seal(msg, &rec2);
    check("reflected record is rejected", !c2s.open(rec2, &out, &type));

    check("padding frame opens but is not data",
          c2s.seal_pad(32, &rec) && s2c.open(rec, &out, &type) &&
              type == ga::crypto::kRecordPad && out.size() == 32);

    // 数据帧不允许 tag 之后还有字节: 多一个都必须在 unwrap 被拒.
    {
      std::vector<uint8_t> padded = rec;
      padded.push_back(0x7e);
      check("data record with trailing pad is rejected",
            !s2c.open(padded, &out, &type));
    }

    // 控制帧: 总长必须落在 [kControlWireMin, kControlWireMax], 且能正常打开.
    {
      const std::array<uint8_t, 8> beat{};
      check("control record is padded into the disguise range",
            c2s.seal_as(ga::crypto::kRecordPing, beat, &rec) &&
                rec.size() >= ga::crypto::kControlWireMin &&
                rec.size() <= ga::crypto::kControlWireMax &&
                s2c.open(rec, &out, &type) && type == ga::crypto::kRecordPing &&
                out.size() == beat.size());
    }

    // 空载荷: 合法的边界. 它只有在 plain->data() 可能是 nullptr 这一层才危险.
    check("empty payload round-trips",
          c2s.seal({}, &rec) &&
              rec.size() == ga::crypto::kOuterHdrLen + ga::crypto::kTagLen &&
              s2c.open(rec, &out, &type) && out.empty());

    // 超长载荷: 单帧必须有一个硬上限, 否则内核会替我们分片.
    std::vector<uint8_t> big(ga::crypto::Session::kMaxPlainLen + 1, 0x41);
    check("oversized payload refused", !c2s.seal(big, &rec));

    // 截断帧.
    s2c.seal(msg, &rec);
    check("truncated record is rejected",
          !c2s.open(std::span<const uint8_t>(rec.data(), rec.size() - 1), &out,
                    &type));
    check("counter advances independently per direction",
          c2s.tx_counter() > 0 && s2c.tx_counter() > 0);
  }

  // ── SOCKS5 地址信封 ───────────────────────────────────────────────────────
  //
  // 这一段是整条中继路径上唯一的"格式"代码, 也是唯一一处"两侧必须逐字节
  // 一致"的约定. 它的错误形态全部是静默的 (地址错一字节 → 包发去一个不
  // 存在的地方, 谁都不报错), 所以用**往返**验证而不是逐字段断言: 往返过
  // 不了就说明有一侧的编码是错的, 而单看某一侧永远是对的.
  std::printf("\n[SOCKS5: address envelope]\n");
  {
    sockaddr_storage s4{};
    check("parse 127.0.0.1:1080", ga::net::parse_addr("127.0.0.1", 1080, &s4));

    std::string sbind;
    uint16_t sport = 0;
    check("--socks5 1080 -> 127.0.0.1:1080",
          parse_socks5_spec("1080", &sbind, &sport) && sbind == "127.0.0.1" &&
              sport == 1080);
    check("--socks5 0.0.0.0:1080 -> 0.0.0.0:1080",
          parse_socks5_spec("0.0.0.0:1080", &sbind, &sport) &&
              sbind == "0.0.0.0" && sport == 1080);
    check("--socks5 rejects bad specs",
          !parse_socks5_spec("1080x", &sbind, &sport) &&
              !parse_socks5_spec(":1080", &sbind, &sport) &&
              !parse_socks5_spec("0", &sbind, &sport) &&
              !parse_socks5_spec("127.0.0.1:", &sbind, &sport));

    std::vector<uint8_t> env;
    const std::array<uint8_t, 5> body{'h', 'e', 'l', 'l', 'o'};
    check("write_udp_request ok", ga::proxy::write_udp_request(s4, body, &env));
    check("udp request = 3 rsv/frag + 7 addr + 5 data",
          env.size() == 3 + 7 + 5);
    check("rsv and frag are zero", env[0] == 0 && env[1] == 0 && env[2] == 0);

    std::span<const uint8_t> inner;
    check("strip_udp_request ok", ga::proxy::strip_udp_request(env, &inner));
    check("envelope drops exactly three bytes", inner.size() == 7 + 5);

    ga::proxy::Envelope pe;
    check("parse_envelope ok", ga::proxy::parse_envelope(inner, &pe));
    check("atyp is ipv4", pe.atyp == ga::proxy::kAtypIpv4);
    check("port round-trips", pe.port == 1080);
    check("payload round-trips", pe.data.size() == 5 && pe.data[0] == 'h');

    sockaddr_storage back{};
    check("ipv4 address round-trips",
          ga::proxy::envelope_addr_to_sockaddr(pe.atyp, pe.addr, pe.port,
                                               &back) &&
              ga::net::format_addr(back) == ga::net::format_addr(s4));

    // 域名: 长度字节**在**地址字段里 (RFC 的写法), 这也是最容易写错的一处
    // — 把 len 当成独立字段, 就会差一个字节, 端口于是读进域名里去.
    std::vector<uint8_t> denv{ga::proxy::kAtypDomain, 7};
    denv.reserve(16);
    const char* host = "example";
    denv.insert(denv.end(), host, host + 7);
    denv.push_back(0x1F);  // 8080 高字节
    denv.push_back(0x90);
    denv.push_back('x');
    ga::proxy::Envelope de;
    check("domain envelope parses", ga::proxy::parse_envelope(denv, &de));
    check("domain name is readable",
          ga::proxy::domain_of(de.addr) == "example");
    check("domain port parses", de.port == 8080);
    check("domain payload is the tail",
          de.data.size() == 1 && de.data[0] == 'x');
    sockaddr_storage none{};
    check("domain is not a sockaddr", !ga::proxy::envelope_addr_to_sockaddr(
                                          de.atyp, de.addr, de.port, &none));

    // 截断: 少两个字节就是"端口只到一半". 必须拒, 而不是读到越界.
    check("truncated domain envelope rejected",
          !ga::proxy::parse_envelope(
              std::span<const uint8_t>(denv.data(), denv.size() - 2), &de));
    const std::array<uint8_t, 4> bad_atyp{0x09, 0, 0, 0};
    check("unknown atyp rejected", !ga::proxy::parse_envelope(bad_atyp, &de));
    // FRAG != 0: 本项目不分片, 假装支持只会让上层收到"看起来完整"的错包.
    std::vector<uint8_t> frag = env;  // 复用同一份请求, 只改 FRAG 字节
    frag[2] = 1;
    check("fragmented request rejected",
          !ga::proxy::strip_udp_request(frag, &inner));

    // IPv6: 头部形状不同 (16 字节地址), 走的却是同一套解析.
    sockaddr_storage s6{};
    auto* v6 = reinterpret_cast<sockaddr_in6*>(&s6);
    v6->sin6_family = AF_INET6;
    v6->sin6_port = htons(53);
    ::inet_pton(AF_INET6, "::1", &v6->sin6_addr);
    std::vector<uint8_t> env6;
    check("ipv6 request writes", ga::proxy::write_udp_request(s6, body, &env6));
    std::span<const uint8_t> inner6;
    ga::proxy::Envelope pe6;
    check("ipv6 round-trips", ga::proxy::strip_udp_request(env6, &inner6) &&
                                  ga::proxy::parse_envelope(inner6, &pe6) &&
                                  pe6.atyp == ga::proxy::kAtypIpv6 &&
                                  pe6.port == 53 && pe6.data.size() == 5);

    // ── 多会话流 ID ─────────────────────────────────────────────────────────
    // 前缀是 4 字节大端, 且 0 保留. 这两个约定必须逐字节钉住: 写反端序时
    // 往返照样能过 (两侧一起错), 只有直接检查字节才抓得到.
    std::vector<uint8_t> fenv;
    check("flow envelope writes",
          ga::proxy::write_flow_envelope(0x01020304, s4, body, &fenv));
    check("flow id is 4 bytes big endian", fenv.size() == 4 + 7 + 5 &&
                                               fenv[0] == 1 && fenv[1] == 2 &&
                                               fenv[2] == 3 && fenv[3] == 4);
    ga::proxy::FlowEnvelope fe;
    check("flow envelope parses", ga::proxy::parse_flow_envelope(fenv, &fe));
    check("flow id round-trips", fe.flow_id == 0x01020304);
    check("flow inner port round-trips", fe.env.port == 1080);
    check("flow payload round-trips",
          fe.env.data.size() == 5 && fe.env.data[0] == 'h');
    check("zero flow id not written",
          !ga::proxy::write_flow_envelope(0, s4, body, &fenv));
    fenv[0] = fenv[1] = fenv[2] = fenv[3] = 0;
    check("zero flow id not parsed",
          !ga::proxy::parse_flow_envelope(fenv, &fe));
    check("truncated flow envelope rejected",
          !ga::proxy::parse_flow_envelope(
              std::span<const uint8_t>(fenv.data(), fenv.size() - 3), &fe));

    // 最高位是"静态映射"标记: ID 本身必须能原样取回, 否则服务端会把它当成
    // 另一条流 (回程投错). 只有标记, 没有基 ID 的包仍是畸形.
    check("pinned flow id keeps its base",
          ga::proxy::flow_id_base(ga::proxy::kFlowIdPinned | 7u) == 7 &&
              ga::proxy::flow_id_is_pinned(ga::proxy::kFlowIdPinned | 7u) &&
              !ga::proxy::flow_id_is_pinned(7));
    check("pinned flow envelope round-trips",
          ga::proxy::write_flow_envelope(ga::proxy::kFlowIdPinned | 7u, s4,
                                         body, &fenv) &&
              ga::proxy::parse_flow_envelope(fenv, &fe) &&
              fe.flow_id == (ga::proxy::kFlowIdPinned | 7u) &&
              ga::proxy::flow_id_base(fe.flow_id) == 7);
    check("pinned-only flow id rejected",
          !ga::proxy::write_flow_envelope(ga::proxy::kFlowIdPinned, s4, body,
                                          &fenv));

    // 前缀函数在**已是信封**的缓冲上工作, 不能再把域名重新编码一遍.
    std::vector<uint8_t> fdenv;
    ga::proxy::write_flow_prefix(77, denv, &fdenv);
    ga::proxy::FlowEnvelope fde;
    check("domain flow envelope parses",
          ga::proxy::parse_flow_envelope(fdenv, &fde));
    check("domain flow keeps id and name",
          fde.flow_id == 77 && ga::proxy::domain_of(fde.env.addr) == "example");

    // 域名缓存有上限: 持续换域名不能让表随查询次数无限增长.
    ExitRelay relay;
    const sockaddr_storage addr{};
    for (std::size_t i = 0; i < kMaxDnsCacheEntries + 32; ++i) {
      dns_cache_store(&relay, "host" + std::to_string(i), addr, 1000);
    }
    check("dns cache stays bounded", relay.dns.size() == kMaxDnsCacheEntries);

    // 满表时的清理顺序: 先清已过期的, 仍满再淘汰最早过期的; 更新已有域名不
    // 挤掉别人. 只测"插 300 个等于 256"看不出淘汰的是不是该淘汰的那条.
    ExitRelay expired;
    for (std::size_t i = 0; i < kMaxDnsCacheEntries; ++i) {
      dns_cache_store(&expired, "old" + std::to_string(i), addr, 0);
    }
    dns_cache_store(&expired, "fresh", addr, kDnsTtlNs + 1);
    check("dns cache clears expired entries first",
          expired.dns.size() == 1 && expired.dns.count("fresh") == 1);

    ExitRelay full;
    for (std::size_t i = 0; i < kMaxDnsCacheEntries; ++i) {
      dns_cache_store(&full, "live" + std::to_string(i), addr,
                      static_cast<std::int64_t>(i) * 1000);
    }
    const std::int64_t batch_now =
        static_cast<std::int64_t>(kMaxDnsCacheEntries) * 1000;
    dns_cache_store(&full, "newest", addr, batch_now);
    check("dns cache evicts earliest expiry when full",
          full.dns.size() == kMaxDnsCacheEntries &&
              full.dns.count("live0") == 0 && full.dns.count("newest") == 1);
    dns_cache_store(&full, "live1", addr, batch_now + 1000);
    check(
        "dns cache overwrite keeps size and neighbors",
        full.dns.size() == kMaxDnsCacheEntries && full.dns.count("live1") == 1);
    check("dns cache overwrite refreshes expiry",
          full.dns["live1"].expires_ns == batch_now + 1000 + kDnsTtlNs);

    // 未过期命中直接返回缓存地址并覆盖端口, 不进入解析路径.
    sockaddr_storage cached{};
    auto* cached_in = reinterpret_cast<sockaddr_in*>(&cached);
    cached_in->sin_family = AF_INET;
    cached_in->sin_addr.s_addr = htonl(0xCB007107);  // 203.0.113.7
    ExitRelay hit;
    ExitRelay::Dns hit_entry;
    hit_entry.addr = cached;
    hit_entry.expires_ns = 100;
    hit.dns.emplace("game.test", hit_entry);
    std::array<std::uint8_t, 10> dom{};
    dom[0] = 9;
    std::memcpy(dom.data() + 1, "game.test", 9);
    ga::proxy::Envelope domain_env{};
    domain_env.atyp = ga::proxy::kAtypDomain;
    domain_env.addr = dom;
    domain_env.port = 27015;
    sockaddr_storage target{};
    const bool hit_ok = relay_target(&hit, domain_env, 50, &target);
    const auto* target_in = reinterpret_cast<const sockaddr_in*>(&target);
    check("dns cached domain target resolves without lookup",
          hit_ok && target_in->sin_addr.s_addr == htonl(0xCB007107) &&
              target_in->sin_port == htons(27015));
  }

  return failures;
}

// ---------------------------------------------------------------------------
// 收包自检: 巨型 datagram 必须被**看见**, 而不是被静默截断.
// MSG_TRUNC 的语义 (截断的包必须整包消费, 返回值是原始长度) 需要真实
// socket, 已搬进 tests/test_net_socket.cpp — 自检保持"不开 socket".
int cmd_selftest() {
  int failures = 0;
  const auto check = [&failures](const char* what, bool ok) {
    std::printf("  %-46s %s\n", what, ok ? "ok" : "FAIL");
    if (!ok) {
      ++failures;
    }
  };

  using namespace ga::carrier;

  Endpoints ep;
  ep.src_addr = 0xC000020A;  // 192.0.2.10 (文档保留段, 别换成真实地址)
  ep.dst_addr = 0xCB00710A;  // 203.0.113.10
  ep.src_port = 51000;
  ep.dst_port = 4042;

  const std::array<uint8_t, 12> payload{'G', 'A', '/', '1', ' ', 'p',
                                        'i', 'n', 'g', ' ', '0', '1'};
  TcpSegment seg;
  seg.ep = ep;
  seg.seq = 0xFFFFFFF0;  // deliberately near the wrap
  seg.ack = 0x12345678;
  seg.flags = kAck | kPsh;
  seg.window = 65535;
  seg.payload = payload;

  std::array<uint8_t, 256> wire{};
  const size_t n = build_segment(wire, seg);
  const std::array<uint8_t, 256> clean = wire;  // kept for the hex dump below
  check("build_segment length = 20 + 20 + payload",
        n == kHeaderLen + payload.size());

  ParsedSegment parsed;
  check("parse_segment accepts our own packet",
        parse_segment({wire.data(), n}, &parsed));
  check("ip checksum verifies", parsed.ip_checksum_ok);
  check("tcp checksum verifies", parsed.tcp_checksum_ok);
  check("ports round-trip",
        parsed.ep.src_port == ep.src_port && parsed.ep.dst_port == ep.dst_port);
  check("addresses round-trip",
        parsed.ep.src_addr == ep.src_addr && parsed.ep.dst_addr == ep.dst_addr);
  check("seq round-trip", parsed.seq == seg.seq);
  check("ack round-trip", parsed.ack == seg.ack);
  check("flags round-trip", parsed.flags == seg.flags);
  check("window round-trip", parsed.window == seg.window);
  check("payload round-trip",
        parsed.payload.size() == payload.size() &&
            std::memcmp(parsed.payload.data(), payload.data(),
                        payload.size()) == 0);

  // Empty payload must still produce a valid 20+20 packet (pure ACK).
  TcpSegment ack_only = seg;
  ack_only.payload = {};
  ack_only.flags = kAck;
  const size_t an = build_segment(wire, ack_only);
  check("pure ACK is 40 bytes", an == kHeaderLen);
  ParsedSegment parsed_ack;
  check("pure ACK parses with valid checksum",
        parse_segment({wire.data(), an}, &parsed_ack) &&
            parsed_ack.tcp_checksum_ok && parsed_ack.payload.empty());

  // One flipped payload bit must be caught.
  const size_t cn = build_segment(wire, seg);
  wire[kHeaderLen + 2] ^= 0x01;
  ParsedSegment corrupt;
  check("flipped payload byte breaks tcp checksum",
        parse_segment({wire.data(), cn}, &corrupt) && !corrupt.tcp_checksum_ok);

  // Truncation and wrong protocol must be rejected, not silently accepted.
  check("truncated header rejected",
        !parse_segment({wire.data(), 19}, &corrupt));
  check("ip total_len beyond buffer rejected",
        !parse_segment({wire.data(), kHeaderLen - 1}, &corrupt));

  // Sequence arithmetic across the 32-bit wrap.
  check("seq_before(wrap-1, small)", seq_before(0xFFFFFFFFu, 0x00000010u));
  check("seq_before(small, wrap-1) is false",
        !seq_before(0x00000010u, 0xFFFFFFFFu));
  check("seq_before_eq equal", seq_before_eq(1234u, 1234u));
  check("seq_before equal is false", !seq_before(1234u, 1234u));
  check("seq advance across wrap",
        static_cast<uint32_t>(0xFFFFFFF0u + 40u) == 0x00000018u);

  // Window scaling: the field is 16 bits, the actual window is not.
  check("scaled_window(65535, 7) = 8 MB", scaled_window(65535, 7) == 8388480u);
  check("bitrate 1 MB in 1 s = 8 Mbps",
        ip_mbps(1'000'000, 1'000'000'000) == 8.0);
  check("bitrate zero interval", ip_mbps(100, 0) == 0.0);
  char rate_buf[24];
  ga::fmt::bitrate(2.5, rate_buf, sizeof(rate_buf));
  check("bitrate format Mbps", std::string(rate_buf) == "2.50Mbps");
  ga::fmt::bitrate(0.0123, rate_buf, sizeof(rate_buf));
  check("bitrate format Kbps", std::string(rate_buf) == "12.30Kbps");
  ga::fmt::bitrate(0.0, rate_buf, sizeof(rate_buf));
  check("bitrate format zero", std::string(rate_buf) == "0.00Kbps");
  char vol_buf[24];
  format_bytes(0, vol_buf, sizeof(vol_buf));
  check("bytes format zero", std::string(vol_buf) == "0B");
  format_bytes(1536, vol_buf, sizeof(vol_buf));
  check("bytes format KB", std::string(vol_buf) == "1.5KB");
  format_bytes(1024ull * 1024, vol_buf, sizeof(vol_buf));
  check("bytes format MB", std::string(vol_buf) == "1.0MB");
  format_bytes(3ull * 1024 * 1024 * 1024, vol_buf, sizeof(vol_buf));
  check("bytes format GB", std::string(vol_buf) == "3.00GB");

  PeerFrameLoss fl;
  double fl_p = -1.0;
  check("frame loss needs reports", !fl.loss(&fl_p));
  fl.report(0, 100, 100);
  fl.report(1'000'000'000, 150, 150);
  check("frame loss span too short", !fl.loss(&fl_p));
  fl.report(2'000'000'000, 190, 200);
  check("frame loss known", fl.loss(&fl_p));
  check("frame loss 10 percent", fl_p > 0.099 && fl_p < 0.101);
  PeerFrameLoss fl_clamp;
  fl_clamp.report(0, 100, 100);
  fl_clamp.report(2'000'000'000, 101, 300);
  check("frame loss clamp", fl_clamp.loss(&fl_p) && fl_p == 0.50);
  PeerFrameLoss fl_reorder;
  fl_reorder.report(0, 200, 200);
  fl_reorder.report(2'000'000'000, 190, 300);
  check("frame loss reorder unknown", !fl_reorder.loss(&fl_p));
  // 10Hz 心跳: 30 个 100ms 间隔的回报横跨 3 秒, 必须能算出比例; 旧版
  // 只留 10 个回报会把窗口压成 1 秒, 永远判未知.
  PeerFrameLoss fl_10hz;
  for (int i = 0; i <= 30; ++i) {
    const std::uint64_t idx = static_cast<std::uint64_t>(i);
    fl_10hz.report(static_cast<std::int64_t>(i) * 100'000'000, 100 + idx * 9,
                   100 + idx * 10);
  }
  check("frame loss at 10Hz heartbeat",
        fl_10hz.loss(&fl_p) && fl_p > 0.099 && fl_p < 0.101);
  check("scale clamped at 14", scaled_window(1, 20) == (1u << 14));

  // ISN: stable within a time bucket, different across tuples and secrets.
  const uint64_t secret = 0x1122334455667788ULL;
  const uint32_t i1 = generate_isn(ep, secret, 1000000000ULL);
  const uint32_t i2 = generate_isn(ep, secret, 1000000001ULL);
  check("ISN stable inside a 4ms bucket", i1 == i2);
  Endpoints ep2 = ep;
  ep2.src_port = 51001;
  check("ISN differs for a different tuple",
        generate_isn(ep2, secret, 1000000000ULL) != i1);
  check("ISN differs for a different secret",
        generate_isn(ep, secret ^ 1, 1000000000ULL) != i1);

  // GRO splitting. A merged read must come back as the segments the sender
  // actually wrote, with sequence numbers continuing across the pieces;
  // otherwise the next packet's seq looks like a gap and reads as loss.
  std::vector<uint8_t> block(3000);
  for (size_t i = 0; i < block.size(); ++i) {
    block[i] = static_cast<uint8_t>(i & 0xFFu);
  }
  TcpSegment gseg = seg;
  gseg.flags = static_cast<uint8_t>(kSyn | kAck);
  gseg.seq = 1000;
  gseg.payload = block;

  std::array<uint8_t, 4096> gwire{};
  const size_t gn = build_segment(gwire, gseg);
  check("3000-byte payload builds", gn == kHeaderLen + block.size());

  GroReader gro;
  check("gro accepts a merged read", gro.reset({gwire.data(), gn}, 1200));
  check("gro reports 3 pieces", gro.segment_count() == 3);

  ParsedSegment piece;
  size_t idx = 0;
  size_t pieces = 0;
  bool seq_ok = true;
  bool len_ok = true;
  bool flags_ok = true;
  while (gro.next(&piece)) {
    seq_ok = seq_ok && piece.seq == 1000u + static_cast<uint32_t>(idx * 1200);
    len_ok = len_ok && (idx < 2 ? piece.payload.size() == 1200
                                : piece.payload.size() == 600);
    if (idx + 1 < 3) {
      flags_ok = flags_ok && (piece.flags & kSyn) == 0;
    }
    ++pieces;
    ++idx;
  }
  check("gro yields 3 pieces", pieces == 3);
  check("gro advances seq by piece length", seq_ok);
  check("gro splits 1200/1200/600", len_ok);
  check("gro clears SYN on continuation pieces", flags_ok);

  std::printf("wire bytes: ");
  for (size_t i = 0; i < n; ++i) {
    std::printf("%02x", clean[i]);
  }
  std::printf("\n");

  // --- fakeTCP handshake state machine ---------------------------------
  //
  // Driven entirely in memory. A handshake that "mostly works" is the worst
  // case here: it establishes against a lenient peer and then fails against a
  // strict one, so each rule below is pinned by a test rather than by a live
  // attempt.
  {
    using ga::carrier::TcpMinConfig;
    using ga::carrier::TcpMinState;
    using ga::carrier::TcpState;
    using ga::carrier::TcpStep;

    Endpoints sep;
    sep.src_addr = 0x0A630002;  // 10.99.0.2
    sep.dst_addr = 0x0A630001;  // 10.99.0.1
    sep.src_port = 4042;
    sep.dst_port = 4042;

    TcpMinConfig cfg;
    cfg.ep = sep;
    cfg.mss = 1400;
    cfg.window_scale = 7;

    constexpr uint32_t kIss = 0x10000000u;
    constexpr uint32_t kPeerIss = 0x7F000000u;

    // Helper: synthesise an inbound segment the way parse_segment would.
    const auto inbound =
        [](uint8_t flags, uint32_t seq, uint32_t ack, uint16_t pmss,
           bool has_mss, uint8_t pws, bool has_ws,
           std::span<const uint8_t> pl = std::span<const uint8_t>()) {
          ga::carrier::ParsedSegment s;
          s.flags = flags;
          s.seq = seq;
          s.ack = ack;
          s.window = 65535;
          s.payload = pl;
          s.opt_mss = pmss;
          s.opt_has_mss = has_mss;
          s.opt_window_scale = pws;
          s.opt_has_window_scale = has_ws;
          return s;
        };
    constexpr uint8_t kSA = ga::carrier::kSyn | ga::carrier::kAck;
    constexpr uint8_t kPA = ga::carrier::kPsh | ga::carrier::kAck;
    // Default arguments cannot name a local, so the peer SYN-ACK is two
    // lambdas: one for the common case, one to drive the wrap test.
    const auto synack_at = [&](uint32_t seq) {
      return inbound(kSA, seq, kIss + 1, 1460, true, 7, true);
    };
    const auto synack = [&]() { return synack_at(kPeerIss); };

    // Active side: emit SYN.
    TcpMinState cli(true, cfg, kIss, 0);
    check("active begin() emits SYN", cli.begin() == TcpStep::kSendSyn);
    check("SYN seq is the ISN", cli.pending().seq == kIss);
    check("bare SYN carries no ack", cli.pending().ack == 0);
    check("SYN takes one sequence number", cli.snd_nxt() == kIss + 1);
    check("SYN carries 20 bytes of options",
          cli.pending().options_len == ga::carrier::kSynOptionsLen);

    // The options must survive a real serialise/parse round trip, not just
    // look right in the struct.
    {
      std::array<uint8_t, 128> ob{};
      const size_t on = cli.emit_pending(ob);
      check("SYN with options serialises",
            on == ga::carrier::kHeaderLen + ga::carrier::kSynOptionsLen);
      ga::carrier::ParsedSegment op;
      check("SYN with options parses",
            ga::carrier::parse_segment({ob.data(), on}, &op));
      check("SYN advertises MSS 1400", op.opt_has_mss && op.opt_mss == 1400);
      check("SYN advertises window scale 7",
            op.opt_has_window_scale && op.opt_window_scale == 7);
      check("SYN option segment passes checksum", op.tcp_checksum_ok);
      check("data offset reflects the options",
            op.payload.empty() && op.ip_total_len == on);
    }

    // A stale ACK before the SYN-ACK must not promote the connection: doing so
    // would let a single off-path packet complete our handshake.
    check("stale ACK in SynSent is ignored",
          cli.on_inbound(
              inbound(ga::carrier::kAck, 1, kIss + 1, 0, false, 0, false),
              1000) == TcpStep::kNone);
    check("still in SynSent after stale ACK",
          cli.state() == TcpState::kSynSent);

    // SYN-ACK completes the active handshake.
    check("SYN-ACK completes the handshake",
          cli.on_inbound(synack(), 2000) == TcpStep::kSendAck);
    check("active side is established", cli.established());
    check("rcv_nxt accounts for the peer SYN", cli.rcv_nxt() == kPeerIss + 1);
    check("final ACK acknowledges the peer SYN",
          cli.pending().ack == kPeerIss + 1);
    check("peer MSS honoured", cli.peer_mss() == 1460);
    check("peer window scale recorded", cli.peer_window_scale() == 7);

    // Data path: snd_nxt advances by payload length, ack tracks rcv_nxt.
    {
      std::array<uint8_t, 2048> db{};
      const std::array<uint8_t, 100> dpay{};
      const size_t dn = cli.emit_data(db, dpay);
      check("established emits a data segment", dn > 0);
      check("data segment is header + payload",
            dn == ga::carrier::kHeaderLen + dpay.size());
      check("data advances snd_nxt by payload",
            cli.snd_nxt() == kIss + 1 + 100);
      ga::carrier::ParsedSegment dp;
      check("data segment parses",
            ga::carrier::parse_segment({db.data(), dn}, &dp));
      check("data segment seq == snd_nxt before the call", dp.seq == kIss + 1);
      check("data segment carries PSH|ACK", dp.flags == kPA);
      check("data segment has no options", dp.payload.size() == dpay.size());

      // A payload larger than the peer's MSS cannot be one segment.
      std::array<uint8_t, 2048> big{};
      check("oversized payload refused",
            cli.emit_data(db, std::span<const uint8_t>(big.data(), 1461)) == 0);
    }

    // Timestamps: 对端 SYN 带了 TS, established 数据段必须回带 12 字节 TS,
    // 否则"数据段永远没有选项"仍是一条指纹.
    {
      TcpMinState tsc(true, cfg, kIss, 0);
      tsc.begin();
      ga::carrier::ParsedSegment sa =
          inbound(kSA, kPeerIss, kIss + 1, 1460, true, 7, true);
      sa.opt_has_ts = true;
      sa.opt_ts_val = 0x12345678;
      tsc.on_inbound(sa, 2'000'000'000ULL);  // 2s, TSval 才非 0
      std::array<uint8_t, 2048> db{};
      const std::array<uint8_t, 64> dpay{};
      const size_t dn = tsc.emit_data(db, dpay);
      check("data with timestamps carries 12-byte options",
            dn == ga::carrier::kHeaderLen + ga::carrier::kDataOptionsLen +
                      dpay.size());
      ga::carrier::ParsedSegment dp;
      check("data timestamps parse",
            ga::carrier::parse_segment({db.data(), dn}, &dp) && dp.opt_has_ts &&
                dp.opt_ts_val != 0);
    }

    // Inbound data advances rcv_nxt and produces an ack only once the byte
    // threshold is crossed.
    {
      const std::array<uint8_t, 100> pl{};
      cli.on_inbound(
          inbound(kPA, kPeerIss + 1, kIss + 1, 0, false, 0, false, pl), 3000);
      check("inbound data advances rcv_nxt", cli.rcv_nxt() == kPeerIss + 101);
      // 1400-byte threshold not crossed by 100 bytes yet -> delayed ack.
      const std::array<uint8_t, 1400> pl2{};
      const TcpStep st = cli.on_inbound(
          inbound(kPA, kPeerIss + 101, kIss + 1, 0, false, 0, false, pl2),
          3100);
      check("crossing the ack threshold emits ACK", st == TcpStep::kSendAck);
      check("ack covers all received bytes",
            cli.pending().ack == kPeerIss + 1 + 100 + 1400);
      check("rcv_nxt advanced by the second segment",
            cli.rcv_nxt() == kPeerIss + 1 + 100 + 1400);
    }

    // 延迟 ACK 的死线. 事件驱动主循环靠它决定"什么时候必须回来": 给早了
    // 只是多醒一次, 给晚了 ACK 就拖到下一个定时器 (最长 1s) 才发出去.
    {
      check("no ack timer once the threshold cleared unacked bytes",
            cli.next_timer_ns() == 0);
      const std::array<uint8_t, 10> pl{};
      cli.on_inbound(
          inbound(kPA, cli.rcv_nxt(), kIss + 1, 0, false, 0, false, pl), 4000);
      check("ack timer sits at last_rx + ack_delay",
            cli.next_timer_ns() == 4000 + cfg.ack_delay_ns);
      check("ack timer fires exactly at its deadline",
            cli.poll(4000 + cfg.ack_delay_ns) == TcpStep::kSendAck);
      check("ack timer disappears once it fired", cli.next_timer_ns() == 0);
    }

    // 已建立连接上的入向 RST 没有认证, 不能打掉会话 — 判活交给上层的
    // idle 超时. 握手期的 RST 仍然致命 (见下面 dead 的那组用例).
    check("established ignores an inbound RST",
          cli.on_inbound(inbound(ga::carrier::kRst, 0, 0, 0, false, 0, false),
                         3200) == TcpStep::kNone);
    check("still established after an inbound RST", cli.established());

    // 高水位 ACK: 重复段不推进, 但"洞后面的段"直接把 rcv_nxt_ 推到它的末尾.
    // 后者正是模拟重传要的形状 — 真栈在这里会冻结 ack, 而冻结的 ack 配上
    // 一路增长的 seq 是整条链路上最反常的形状.
    {
      const uint32_t before = cli.rcv_nxt();
      const std::array<uint8_t, 100> pl{};
      check("duplicate segment re-acks",
            cli.on_inbound(
                inbound(kPA, before - 100, kIss + 1, 0, false, 0, false, pl),
                3200) == TcpStep::kSendAck);
      check("duplicate does not advance rcv_nxt", cli.rcv_nxt() == before);
      check("duplicate counted", cli.rx_dups() == 1);
      check("gap emits no ack when below the byte threshold",
            cli.on_inbound(
                inbound(kPA, before + 100, kIss + 1, 0, false, 0, false, pl),
                3300) == TcpStep::kNone);
      check("gap jumps the high-water ack", cli.rcv_nxt() == before + 200);
      check("gap is not counted as duplicate", cli.rx_dups() == 1);
      // 部分重叠: 起点在已收区间内, 尾部带来新字节. 高水位只前进到新的末尾,
      // 同时它仍然是一次"重传形状", 记一次 dup.
      check("overlapping retransmission re-acks",
            cli.on_inbound(
                inbound(kPA, before + 150, kIss + 1, 0, false, 0, false, pl),
                3400) == TcpStep::kSendAck);
      check("overlapping retransmission advances to its end",
            cli.rcv_nxt() == before + 250);
      check("overlapping retransmission counted", cli.rx_dups() == 2);
    }

    // 模拟重传: credit 按速率累积, 到一帧就在对端确认点位置重贴标签 — 载荷
    // 是新的, snd_nxt_ 不前进. 速率取 0.5, 让节奏变成确定的两帧一次.
    {
      TcpMinConfig rcfg = cfg;
      TcpMinState r(true, rcfg, kIss, 0);
      r.begin();
      r.on_inbound(synack(), 1000);
      check("retx: handshake acknowledges the SYN", r.peer_ack() == kIss + 1);
      r.set_retx_rate(0.5);
      std::array<uint8_t, 2048> b{};
      const std::array<uint8_t, 100> pl{};
      ga::carrier::ParsedSegment p1;
      size_t rn = r.emit_data(b, pl);
      check("retx: first frame is normal",
            rn > 0 && ga::carrier::parse_segment({b.data(), rn}, &p1) &&
                p1.seq == kIss + 1 && r.retx_frames() == 0);
      rn = r.emit_data(b, pl);
      check("retx: second frame is normal, credit is still below one frame",
            rn > 0 && ga::carrier::parse_segment({b.data(), rn}, &p1) &&
                p1.seq == kIss + 101 && r.retx_frames() == 0);
      rn = r.emit_data(b, pl);
      check("retx: third frame reuses the peer ack as its seq",
            rn > 0 && ga::carrier::parse_segment({b.data(), rn}, &p1) &&
                p1.seq == kIss + 1 && r.retx_frames() == 1);
      check("retx: reusing a label does not advance snd_nxt",
            r.snd_nxt() == kIss + 201);
      check("retx: ack is absorbed up to snd_nxt",
            r.on_inbound(inbound(ga::carrier::kAck, kPeerIss + 1, kIss + 201, 0,
                                 false, 0, false),
                         2000) == TcpStep::kNone &&
                r.peer_ack() == kIss + 201);
      rn = r.emit_data(b, pl);
      check("retx: next frame is normal after a full ack",
            rn > 0 && ga::carrier::parse_segment({b.data(), rn}, &p1) &&
                p1.seq == kIss + 201 && r.retx_frames() == 1);
      // 伪造的 ack 越过已发水位: 采信会让标签落到从未发出的序位上.
      r.on_inbound(inbound(ga::carrier::kAck, kPeerIss + 1, kIss + 9999, 0,
                           false, 0, false),
                   2100);
      check("retx: ack beyond snd_nxt is ignored", r.peer_ack() == kIss + 201);
      // 在途量不足一帧时不许重贴, 否则接收侧高水位会反超 snd_nxt_.
      rn = r.emit_data(b, pl);  // snd_nxt = 301, credit 50
      rn = r.emit_data(b, pl);  // snd_nxt = 401, credit 100
      r.on_inbound(inbound(ga::carrier::kAck, kPeerIss + 1, kIss + 401, 0,
                           false, 0, false),
                   2200);
      const uint64_t frames_before = r.retx_frames();
      rn = r.emit_data(b, pl);
      check("retx: no old label without one frame in flight",
            rn > 0 && ga::carrier::parse_segment({b.data(), rn}, &p1) &&
                p1.seq == kIss + 401 && r.retx_frames() == frames_before);
      // 速率清零必须同时清掉攒下的 credit: 否则 --no-retx 之后还会冒出一帧.
      r.set_retx_rate(0.0);
      rn = r.emit_data(b, pl);
      check("retx: rate zero clears the accrued credit",
            rn > 0 && r.retx_frames() == frames_before);
    }

    // Delayed ack timer: fires once the deadline passes with bytes pending.
    {
      const std::array<uint8_t, 50> pl{};
      cli.on_inbound(
          inbound(kPA, cli.rcv_nxt(), kIss + 1, 0, false, 0, false, pl),
          4000000000ULL);
      check("delayed ack not due immediately",
            cli.poll(4000000000ULL) == TcpStep::kNone);
      check("delayed ack due after the delay",
            cli.poll(4000000000ULL + cfg.ack_delay_ns) == TcpStep::kSendAck);
      check("delayed ack drains the counter",
            cli.poll(4000000000ULL + 2 * cfg.ack_delay_ns) == TcpStep::kNone);
    }

    // Passive side.
    TcpMinState srv(false, cfg, kIss, 0);
    check("begin() on passive side emits nothing",
          srv.begin() == TcpStep::kNone);
    check("passive SYN-ACK answers the peer SYN",
          srv.on_inbound(
              inbound(ga::carrier::kSyn, kPeerIss, 0, 1460, true, 7, true),
              1000) == TcpStep::kSendSynAck);
    check("pending SYN-ACK marks the SYN consumed",
          srv.pending().ack == kPeerIss + 1);
    check("SYN-ACK starts at our ISN", srv.pending().seq == kIss);
    check("SYN-ACK carries options",
          srv.pending().options_len == ga::carrier::kSynOptionsLen);

    // A wrong ack in the final handshake packet must not promote it.
    check("SYN-ACK retransmit does not establish",
          srv.on_inbound(inbound(ga::carrier::kAck, kPeerIss + 1, kIss + 99, 0,
                                 false, 0, false),
                         2000) == TcpStep::kNone);
    check("still SynReceived after a bad ack",
          srv.state() == TcpState::kSynReceived);

    // Retransmitted SYN re-emits the SYN-ACK from the same ISN.
    check("retransmitted SYN re-emits SYN-ACK",
          srv.on_inbound(
              inbound(ga::carrier::kSyn, kPeerIss, 0, 1460, true, 7, true),
              2100) == TcpStep::kSendSynAck);
    check("re-emitted SYN-ACK keeps the ISN", srv.pending().seq == kIss);

    // Correct final ACK establishes, and emits nothing.
    check("final ACK establishes silently",
          srv.on_inbound(inbound(ga::carrier::kAck, kPeerIss + 1, kIss + 1, 0,
                                 false, 0, false),
                         2200) == TcpStep::kNone);
    check("passive side is established", srv.established());

    // RST tears the state down rather than inviting a retry here. 只有带
    // 可接受 ACK (ack == iss+1) 的 RST 才被认作真对端的复位.
    TcpMinState dead(true, cfg, kIss, 0);
    dead.begin();
    check("blind bare RST in SynSent is ignored",
          dead.on_inbound(inbound(ga::carrier::kRst, 0, 0, 0, false, 0, false),
                          480) == TcpStep::kNone &&
              dead.state() == TcpState::kSynSent);
    check("RST moves to kReset",
          dead.on_inbound(inbound(static_cast<uint8_t>(ga::carrier::kRst |
                                                       ga::carrier::kAck),
                                  0, kIss + 1, 0, false, 0, false),
                          500) == TcpStep::kNone &&
              dead.state() == TcpState::kReset);
    check("RST state rejects further input",
          dead.on_inbound(synack(), 600) == TcpStep::kNone);
    check("RST state emits no data", [&] {
      std::array<uint8_t, 256> b{};
      const std::array<uint8_t, 10> pl{};
      return dead.emit_data(b, pl) == 0;
    }());

    // Sequence wrap: an established connection must keep counting through
    // 2^32 without stalling. At 2.5 Mbps this happens every ~3.6 hours.
    {
      TcpMinConfig wrap_cfg = cfg;
      TcpMinState w(true, wrap_cfg, 0xFFFFFF00u, 0);
      w.begin();
      // 这一端的 ISN 是 0xFFFFFF00, 所以 SYN-ACK 的 ack 必须是 0xFFFFFF01,
      // 不能套用外层 cli 的 kIss+1.
      w.on_inbound(inbound(kSA, 0x00001000, 0xFFFFFF01u, 1460, true, 7, true),
                   1000);
      check("wrap handshake established", w.established());
      std::array<uint8_t, 2048> b{};
      const std::array<uint8_t, 300> pl{};
      bool all_ok = true;
      uint32_t expect = 0xFFFFFF01u;
      for (int i = 0; i < 4; ++i) {
        const size_t wn = w.emit_data(b, pl);
        all_ok = all_ok && wn > 0;
        ga::carrier::ParsedSegment wp;
        all_ok = all_ok && ga::carrier::parse_segment({b.data(), wn}, &wp);
        all_ok = all_ok && wp.seq == expect;
        expect += static_cast<uint32_t>(pl.size());
      }
      check("seq advances across the 32-bit wrap", all_ok);
      check("snd_nxt wrapped correctly", w.snd_nxt() == expect);
    }
  }

  // 严格全量外层包丢失率: 接收侧看不见"一片都没到"的块, 必须由发送侧补回 n 片.
  {
    const auto none = strict_packet_loss(10, 10, 40, 0, 4);
    check("ploss: no loss = 0%", none.known && none.value == 0.0);
    const auto shards = strict_packet_loss(10, 10, 40, 5, 4);
    check("ploss: shard loss only 5/40 = 12.5%",
          shards.known && std::fabs(shards.value - 0.125) < 1e-9);
    const auto whole = strict_packet_loss(10, 9, 36, 2, 4);
    check("ploss: whole-block loss adds 4 shards = 15%",
          whole.known && std::fabs(whole.value - 0.15) < 1e-9);
    const auto clamped = strict_packet_loss(5, 7, 20, 1, 4);
    check("ploss: delivered > sealed clamps = 5%",
          clamped.known && std::fabs(clamped.value - 0.05) < 1e-9);
    const auto empty = strict_packet_loss(0, 0, 0, 0, 4);
    check("ploss: no samples = unknown", !empty.known);
  }

  // 心跳丢包: 最近一发可能还在路上, 不能算丢; 全丢要能算到 100%.
  {
    const auto inflight = probe_loss(1, 0);
    check("hbloss: only 1 probe in flight = unknown", !inflight.known);
    const auto all_ok = probe_loss(10, 10);
    check("hbloss: all back (incl. in-flight) = 0%",
          all_ok.known && all_ok.value == 0.0);
    const auto one_lost = probe_loss(10, 8);
    check("hbloss: 9 sent 8 back = 11.11%",
          one_lost.known && std::fabs(one_lost.value - 1.0 / 9.0) < 1e-9);
    const auto all_lost = probe_loss(10, 0);
    check("hbloss: 9 sent all lost = 100%",
          all_lost.known && std::fabs(all_lost.value - 1.0) < 1e-9);
    const auto late = probe_loss(10, 99);
    check("hbloss: more PONG than PING clamps = 0%",
          late.known && late.value == 0.0);
  }

  // 面板格式: 没有样本写 -, 有样本保留两位.
  {
    char buf[48];
    format_pct(false, 0.0, buf, sizeof(buf));
    check("pct: no samples = -", std::strcmp(buf, "-") == 0);
    format_pct(true, 12.5, buf, sizeof(buf));
    check("pct: 12.50%", std::strcmp(buf, "12.50%") == 0);
    format_rtt_ms(-1.0, -1.0, buf, sizeof(buf));
    check("rtt: no samples = -", std::strcmp(buf, "-") == 0);
    format_rtt_ms(96.8, -1.0, buf, sizeof(buf));
    check("rtt: avg missing writes -", std::strcmp(buf, "-") == 0);
    format_rtt_ms(96.8, 107.6, buf, sizeof(buf));
    check("rtt: log uses window avg only", std::strcmp(buf, "107.6ms") == 0);
    format_rtt_ms(-1.0, 107.6, buf, sizeof(buf));
    check("rtt: stale instant writes -", std::strcmp(buf, "-") == 0);
    check("rtt: fresh within 4.9s", rtt_is_fresh(4'900'000'000, 0));
    check("rtt: fresh at 5s edge", rtt_is_fresh(5'000'000'000, 0));
    check("rtt: stale at 5.1s", !rtt_is_fresh(5'100'000'000, 0));
    check("rtt: never got PONG", !rtt_is_fresh(1'000'000'000, -1));
  }

  failures += selftest_crypto();
  failures += ga::fec::selftest();

  std::printf("selftest: %d failure(s)\n", failures);
  return failures == 0 ? 0 : 1;
}

void usage() {
  // 每条命令占一行, 说明另起一行, 缩进 4 空格: 说明的长短不再牵动命令的排版,
  // `#` 永远在第 5 列. 以前说明跟在命令后面, 短命令的 `#` 落在 43/44, 另起
  // 一行的落在 40/41, 读起来像没对齐.
  std::printf(
      "usage:\n"
      "  ga version\n"
      "  ga selftest\n"
      "    # header/seq arithmetic checks\n"
      "  ga udp-echo --listen <port>\n"
      "    # loopback server\n"
      "  ga udp-echo --peer <ip:port> [--count n]\n"
      "    # loopback client\n"
      "  ga keygen [--out <path>]\n"
      "    # generate a 32-byte PSK\n"
      "  ga tunnel-server --listen <port> --psk-file <path> [options]\n"
      "  ga tunnel-client --peer <ip:port> --psk-file <path> [options]\n"
      "    # see tunnel options below\n"
      "  ga raw-listen --port <n> [--peer-port n] [--count n] [--timeout-ms "
      "n]\n"
      "  ga raw-probe --peer <ip:port> [--count n] [--payload s] "
      "[--corrupt-checksum]\n"
      "    # negative control\n"
      "  ga tcp-accept --port <n> [--timeout-ms n] [--count n]\n"
      "    # passive fakeTCP handshake\n"
      "  ga tcp-connect --peer <ip:port> [--count n] [--interval-ms n] "
      "[--payload s]\n"
      "    # active handshake + echo test\n"
      "  ga socks-probe probe --proxy <ip:port> --target <ip:port> "
      "[--count n] [--interval s] [--payload n]\n"
      "    # full SOCKS5 UDP ASSOCIATE, checks return address\n"
      "  ga socks-probe echo --port <n> [--bind 127.0.0.1] [--seconds n]\n"
      "    # temporary peer echo (udp-echo exits after 5s idle)\n"
      "  ga watch [--socket <path>]... [--once] [--refresh-ms n]\n"
      "    # live table/chart from local monitor sockets\n"
      "  ga stats-sim --table [--rate-kbps n] [--loss p] [--shard-bytes n]\n"
      "    # table: k -> ovh -> latency -> blkmiss\n"
      "  ga stats-sim --trace [--seconds n] [--loss p] [--burst n] [--k n]\n"
      "    # control loop on synthetic loss trace\n"
      "  ga fec-sim [--k n] [--m hi] [--loss p] [--burst n] [--seconds n]\n"
      "    # encode -> loss -> rebuild -> decrypt, measures blkmiss\n"
      "  ga fec-sim --ilv-table [--k n] [--loss p] [--burst n] [--interleave "
      "n]\n"
      "    # fixed m and seed, vary interleave depth only\n"
      "  ga fec-sim --feedback [--m0 n] [--fb-ms n] [--one-way-ms n] "
      "[--line-kbps n]\n"
      "    # closed loop: feedback over wire, controller finds m\n"
      "  ga fec-sim --layered [--k n] [--m m] [--loss p] [--crit-hz n] "
      "[--seconds n]\n"
      "    # layered: 4 copies for crit vs stream block code, same loss\n"
      "\n"
      "raw-*, tcp-* need CAP_NET_RAW (root, or setcap cap_net_raw+ep).\n"
      "\ntunnel options (tunnel-server / tunnel-client):\n");
  std::printf("%s", ga::cli::tunnel_help().c_str());
}

// 观测层的离线验收入口. 两件事:
// --table 在给定速率/擦除率下, 把 k -> 冗余 -> 延迟 -> 失块率 算出来
// --trace 喂合成的丢包轨迹 (Gilbert-Elliott 两状态), 看控制环怎么走
// 之所以先用仿真: 不能拿真实对局去调倍率, 抖动会把参数调到不可复现的位置.
int cmd_stats_sim(int argc, char** argv) {
  using namespace ga::metrics;

  double rate_kbps = 2540.0;
  double shard_bytes = 1200.0;
  double loss = 0.09;
  double burst = 1.4;  // 平均突发长度 (片); 1.0 即均匀随机
  double seconds = 60.0;
  int k_fixed = 6;
  bool table = false;
  bool trace = false;
  std::uint32_t seed = 12345;

  for (int i = 0; i < argc; ++i) {
    const bool has_next = i + 1 < argc;
    const std::string_view arg = argv[i];
    if (arg == "--table") {
      table = true;
    } else if (arg == "--trace") {
      trace = true;
    } else if (arg == "--rate-kbps" && has_next) {
      rate_kbps = std::atof(argv[++i]);
    } else if (arg == "--shard-bytes" && has_next) {
      shard_bytes = std::atof(argv[++i]);
    } else if (arg == "--loss" && has_next) {
      loss = std::atof(argv[++i]);
    } else if (arg == "--burst" && has_next) {
      burst = std::atof(argv[++i]);
    } else if (arg == "--seconds" && has_next) {
      seconds = std::atof(argv[++i]);
    } else if (arg == "--k" && has_next) {
      k_fixed = std::atoi(argv[++i]);
    } else if (arg == "--seed" && has_next) {
      seed = static_cast<std::uint32_t>(std::strtoul(argv[++i], nullptr, 10));
    } else {
      std::fprintf(stderr, "stats-sim: unknown arg %s\n", argv[i]);
      return 2;
    }
  }
  if (loss < 0.0 || loss >= 1.0) {
    std::fprintf(stderr, "stats-sim: --loss must be in [0,1)\n");
    return 2;
  }

  const double shards_per_s = rate_kbps * 1000.0 / 8.0 / shard_bytes;
  if (shards_per_s <= 0.0) {
    std::fprintf(stderr, "stats-sim: bad rate/shard size\n");
    return 2;
  }

  if (table) {
    char rate_buf[24];
    ga::fmt::bitrate(rate_kbps / 1000.0, rate_buf, sizeof(rate_buf));
    std::printf("link %s, shard %.0fB -> %.1f shd/s\n", rate_buf, shard_bytes,
                shards_per_s);
    std::printf("loss %.2f%%, target blkmiss 1e-2\n\n", loss * 100.0);
    std::printf("%3s %3s %8s %9s %9s %9s\n", "k", "n", "ovh", "blk_ms",
                "blkmiss", "note");
    for (int k = 2; k <= 16; ++k) {
      const std::uint8_t m = LossMonitor::required_parity(
          static_cast<std::uint8_t>(k), loss, 1e-2);
      const int n = k + static_cast<int>(m);
      const double pf = LossMonitor::binom_ge(
          static_cast<std::uint8_t>(n), static_cast<std::uint8_t>(m + 1), loss);
      const double latency_ms = static_cast<double>(k) / shards_per_s * 1000.0;
      const double overhead = static_cast<double>(m) / static_cast<double>(k);
      const char* note =
          overhead > 0.5 ? "over 50% cap" : (overhead > 0.4 ? "high" : "ok");
      std::printf("%3d %3d %7.0f%% %9.1f %9.4f %9s\n", k, n, overhead * 100.0,
                  latency_ms, pf, note);
    }
    std::printf(
        "\nread: shorter blocks cut fill latency but raise ovh; this is a "
        "math\n"
        "      constraint, not a preference. At 2.5Mbps, 12ms forces k=3, and\n"
        "      reaching blkmiss 1e-2 then needs >=60%% ovh.\n");
    return 0;
  }

  if (!trace) {
    std::fprintf(stderr, "stats-sim: need --table or --trace\n");
    return 2;
  }

  // Gilbert-Elliott: 好态不丢, 坏态必丢; 坏态占比 = loss, 平均突发长度 =
  // burst. burst <= 1 时退化成均匀随机.
  const double l = burst > 1.0 ? burst : 1.0;
  const double p = loss;
  const double r_bg = 1.0 / l;               // 坏态 -> 好态
  const double r_gb = p * r_bg / (1.0 - p);  // 好态 -> 坏态
  std::mt19937 rng(seed);
  std::uniform_real_distribution<double> uni(0.0, 1.0);
  bool bad = false;

  LossMonitor::Config cfg;
  cfg.k = static_cast<std::uint8_t>(k_fixed);
  LossMonitor mon(cfg);

  std::int64_t now_ns = 0;
  const std::int64_t dt_ns = static_cast<std::int64_t>(1e9 / shards_per_s);
  std::uint32_t next_block = 0;

  char trace_rate_buf[24];
  ga::fmt::bitrate(rate_kbps / 1000.0, trace_rate_buf, sizeof(trace_rate_buf));
  std::printf("link %s, shard %.0fB, loss %.2f%%, burst %.1f shd, k=%d\n",
              trace_rate_buf, shard_bytes, loss * 100.0, burst, k_fixed);
  std::printf("%4s %8s %8s %7s %11s %11s %7s %9s %7s %7s %7s %s\n", "t",
              "pre_FEC", "slow", "ovh", "obs_blkmiss", "pred_blkmiss", "clump",
              "post_FEC", "fill50", "fill95", "amp", "dec");

  const std::int64_t total_ns = static_cast<std::int64_t>(seconds * 1e9);
  std::int64_t next_report = 1'000'000'000;
  int sec = 1;

  while (now_ns < total_ns) {
    const Decision d = mon.decision();
    const int k = d.action == FecAction::kAdaptive ? d.k : cfg.k;
    const int parity = d.action == FecAction::kAdaptive ? d.parity : 0;
    const int n = k + parity;

    int arrived = 0;
    for (int i = 0; i < n; ++i) {
      // 先按当前状态决定丢不丢, 再迁移状态. 若在同一拍里既丢又迁移,
      // 进入坏态的那一片会被重复计入, 实测擦除率会高出 60% 以上.
      const bool drop = bad;
      if (bad) {
        if (uni(rng) < r_bg) {
          bad = false;
        }
      } else if (uni(rng) < r_gb) {
        bad = true;
      }
      now_ns += dt_ns;
      if (!drop) {
        arrived += 1;
        mon.on_shard(next_block, static_cast<std::uint8_t>(i),
                     static_cast<std::uint8_t>(k), static_cast<std::uint8_t>(n),
                     now_ns);
      }
    }
    const bool recovered = arrived >= k;
    mon.on_bytes(
        static_cast<std::uint64_t>(k) * static_cast<std::uint64_t>(shard_bytes),
        static_cast<std::uint64_t>(n) *
            static_cast<std::uint64_t>(shard_bytes));
    if (arrived == 0) {
      mon.resolve_missing(next_block, static_cast<std::uint8_t>(k),
                          static_cast<std::uint8_t>(n), now_ns);
    } else {
      mon.resolve(next_block, recovered, recovered, now_ns);
    }
    ++next_block;
    mon.tick(now_ns);

    if (now_ns >= next_report) {
      const Snapshot& s = mon.snapshot(now_ns);
      std::printf(
          "%3ds %8.4f %8.4f %6.0f%% %11.4f %11.4f %7.1f %9.4f %7.1f %7.1f "
          "%7.2f "
          "%s\n",
          sec, s.pre_fec_loss, s.pre_fec_loss_slow,
          mon.decision().overhead * 100.0, s.observed_fail, s.predicted_fail,
          s.burst_ratio, s.post_fec_loss, s.fill_p50_ms, s.fill_p95_ms,
          s.amplification, mon.decision().reason);
      next_report += 1'000'000'000;
      ++sec;
    }
  }

  const Snapshot& f = mon.snapshot(now_ns);
  const Counters& c = f.counters;
  std::printf("\ntotal %llu blk: rec %llu, lost %llu (%.2f%%)\n",
              static_cast<unsigned long long>(c.blocks),
              static_cast<unsigned long long>(c.blocks_recovered),
              static_cast<unsigned long long>(c.blocks_lost),
              c.blocks > 0 ? 100.0 * static_cast<double>(c.blocks_lost) /
                                 static_cast<double>(c.blocks)
                           : 0.0);
  std::printf(
      "shard: exp %llu rx %llu erase %llu (%.2f%%) -> post-FEC miss %.2f%%\n",
      static_cast<unsigned long long>(c.shards_expected),
      static_cast<unsigned long long>(c.shards_arrived),
      static_cast<unsigned long long>(c.shards_erased),
      c.shards_expected > 0 ? 100.0 * static_cast<double>(c.shards_erased) /
                                  static_cast<double>(c.shards_expected)
                            : 0.0,
      f.post_fec_loss * 100.0);
  std::printf(
      "amp %.2fx; mean loss run %.2f shd, clump %.1f (>%.1f = clustered, "
      "binomial model off)\n",
      f.amplification, f.mean_loss_run, f.burst_ratio, cfg.burst_ratio_limit);
  return 0;
}

#ifdef GA_COVERAGE
// 覆盖率构建专用 (-DGA_COVERAGE=ON).
//
// gcov 的计数器只在 exit() 时落盘. 可 tunnel-server 按设计永不退出, 所有端到端
// 回归也都是 kill 收场 — 于是服务端整条路径 (cable 的 open/recv, relay 的出
// 入口, 主循环) 在报表上是 0, 看起来像"没测过", 其实天天在测. 这个钩子就是
// 让 SIGTERM 变成一次正常收尾: 导完计数器再 _exit.
//
// __gcov_dump 不是异步信号安全的, 所以它只在覆盖率构建里存在, 绝不进产物;
// _exit 而不是 exit, 是为了不再跑析构和 atexit(那些也会往 stderr 写东西,
// 在 handler 里都不安全).
extern "C" void __gcov_dump(void);

void dump_coverage_and_exit(int /*sig*/) {
  __gcov_dump();
  _exit(0);
}

void install_coverage_hook() {
  struct sigaction sa{};
  sa.sa_handler = dump_coverage_and_exit;
  sigemptyset(&sa.sa_mask);
  for (int sig : {SIGTERM, SIGINT, SIGHUP}) {
    ::sigaction(sig, &sa, nullptr);
  }
}
#endif

}  // namespace

int main(int argc, char** argv) {
#ifdef GA_COVERAGE
  install_coverage_hook();
#endif
  if (argc < 2) {
    usage();
    return 2;
  }
  const std::string cmd = argv[1];
  if (cmd == "version" || cmd == "--version" || cmd == "-v") {
    return cmd_version();
  }
  if (cmd == "selftest") {
    return cmd_selftest();
  }
  if (cmd == "udp-echo") {
    return cmd_udp_echo(argc - 2, argv + 2);
  }
  if (cmd == "keygen") {
    return cmd_keygen(argc - 2, argv + 2);
  }
  if (cmd == "tunnel-server") {
    return cmd_tunnel_server(argc - 2, argv + 2);
  }
  if (cmd == "tunnel-client") {
    return cmd_tunnel_client(argc - 2, argv + 2);
  }
  if (cmd == "raw-listen") {
    return cmd_raw_listen(argc - 2, argv + 2);
  }
  if (cmd == "raw-probe") {
    return cmd_raw_probe(argc - 2, argv + 2);
  }
  if (cmd == "tcp-accept") {
    return cmd_tcp_accept(argc - 2, argv + 2);
  }
  if (cmd == "tcp-connect") {
    return cmd_tcp_connect(argc - 2, argv + 2);
  }
  if (cmd == "socks-probe") {
    return cmd_socks_probe(argc - 2, argv + 2);
  }
  if (cmd == "watch") {
    return ga::watch::cmd_watch(argc - 2, argv + 2, GA_GIT_REV);
  }
  if (cmd == "stats-sim") {
    return cmd_stats_sim(argc - 2, argv + 2);
  }
  if (cmd == "fec-sim") {
    return ga::fec::cmd_sim(argc - 2, argv + 2);
  }
  usage();
  return 2;
}
