#include "tunnel/runtime.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>

#include "crypto/keys.h"
#include "crypto/session.h"
#include "fec/shard.h"
#include "monitor/hub.h"
#include "net/cable.h"
#include "net/udp_socket.h"
#include "tools/cli.h"
#include "wire/feedback.h"

namespace ga::tunnel {

using ga::cli::TunnelArgs;

// 握手重传的抖动. 固定间隔重发完全相同的字节, 本身就是一条不依赖载荷
// 内容的行为指纹. 这里只改发送时刻 (150-400ms), 不改内容 — 重传必须逐字节相同,
// on_init 靠"字节相等"识别重传并原样重发 RESP.
double retry_jitter_ms(double lo, double hi) {
  static thread_local std::mt19937_64 rng{std::random_device{}()};
  std::uniform_real_distribution<double> dist(lo, hi);
  return dist(rng);
}

ReconnectPlan next_reconnect_plan(bool prev_established,
                                  int current_backoff_ms) {
  ReconnectPlan plan;
  if (prev_established) {
    return plan;
  }
  if (current_backoff_ms == 0) {
    plan.backoff_ms = kReconnectMinMs;
  } else {
    plan.backoff_ms = std::min(current_backoff_ms * 2, kReconnectMaxMs);
  }
  plan.wait_lo_ms = static_cast<double>(plan.backoff_ms) * 0.8;
  plan.wait_hi_ms = static_cast<double>(plan.backoff_ms) * 1.2;
  return plan;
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

// 块的公共参数. 两端必须完全一致: k/m/类别每片都带, 对不上会在接收侧被当成
// 参数自相矛盾而丢; shard_max 两端都用于校验/切块, 不一致会让一端的"合格片"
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
  // 协商值 >1 时作为自适应交织上限: 干净链路保持 d=1, 观测到成簇后才升档.
  cfg.adaptive_interleave = p.interleave > 1;
  cfg.paced_reassembly_ns = ga::wire::kPacedReassemblyNs;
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

// 中继模式的尺寸默认值: 抬到 1427 让 1400 字节的载荷仍走关键类 k=1 副本,
// 不触发降级 (推导见 docs/DESIGN.md 的"片长上限由线缆单包倒推 (硬上限 1428,
// 中继默认 1427)"一节). 不覆盖用户显式写的 --shard-max; 只在客户端生效,
// 服务端跟随协商结果.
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

// 块层要纳秒. 用毫秒的 double 会引入浮点误差, 而这里的比较全是"差了几纳秒"
// 这种量级 — 死线判断被舍入偏一点, 表现就是"偶发多等一个 poll 周期".
ga::wire::LinkBudgetConfig budget_config(const TunnelArgs& args) {
  auto cfg = ga::wire::LinkBudget::default_config();
  cfg.probe.max_bps = args.probe_max_kbps > 0
                          ? static_cast<double>(args.probe_max_kbps) * 1000.0
                          : 0.0;
  cfg.tcp_rate_cap_bps = args.tcp_rate_kbps > 0
                             ? static_cast<double>(args.tcp_rate_kbps) * 1000.0
                             : 0.0;
  return cfg;
}

void poll_add(std::vector<pollfd>* fds, int fd) {
  if (fd >= 0) {
    fds->push_back(pollfd{fd, POLLIN, 0});
  }
}

// 绝对时刻 → poll 超时 (毫秒). **向上取整**: 截断会把"还剩 0.9ms"算成 0,
// 而 0 超时的 poll 只是一次空转 — 该醒的那一刻白跑一趟 (见 docs/PITFALLS.md
// 的"recv(1ms) 被截断成 0"一节, 是同一个坑的另一个形态).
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
    // 没有 fd 可等 (线缆还没建好时). 退化成一次纯定时等待, 至少 1ms —
    // 死线就在眼前也不能空转, 空转和不睡的区别只是烧 CPU.
    int ms = wait_ms_until(deadline_ns, now);
    if (ms <= 0) {
      ms = 1;
    }
    (void)::poll(nullptr, 0, ms);
    return;
  }
  ::poll(fds->data(), fds->size(), wait_ms_until(deadline_ns, now));
}

namespace {

bool send_data_frame(ga::net::Cable& cable, const sockaddr_storage& to,
                     std::span<const std::uint8_t> frame, LinkSim* sim,
                     std::string* err) {
  if (frame.size() > cable.max_payload()) {
    *err = "shard " + std::to_string(frame.size()) +
           " bytes exceeds cable payload cap " +
           std::to_string(cable.max_payload()) + " (lower --shard-max)";
    return false;
  }
  // 模拟丢片发生在链路上: 仍算一片已发, 本地 socket 失败则不算.
  return (sim != nullptr && sim->drop()) || cable.send(frame, to, err);
}

}  // namespace

void send_frames(ga::net::Cable& cable, const sockaddr_storage& to,
                 const std::vector<std::vector<std::uint8_t>>& frames,
                 LinkSim* sim, std::string* err) {
  for (const auto& frame : frames) {
    send_data_frame(cable, to, frame, sim, err);
  }
}

void send_shards(ga::net::Cable& cable, const sockaddr_storage& to,
                 const std::vector<ga::wire::OutFrame>& shards,
                 ga::wire::LayeredSender& tx, LinkSim* sim, std::string* err) {
  for (const auto& shard : shards) {
    if (send_data_frame(cable, to, shard.bytes, sim, err)) {
      tx.note_shard_sent(shard);
    }
  }
}

// 反馈走记录层而不是块层: 它的价值全在"及时", 让它先攒一个块的死线等于把
// 控制环的采样周期和块延迟绑在一起.
void send_feedback(ga::net::Cable& cable, const sockaddr_storage& to,
                   ga::crypto::Session* session, ga::wire::BlockReceiver* rx,
                   std::uint32_t sent_stream, std::uint32_t sent_critical,
                   std::int64_t tns, std::vector<uint8_t>* scratch,
                   std::string* err) {
  const ga::wire::Feedback fb =
      rx->wire_feedback(tns, sent_stream, sent_critical);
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
                      ga::wire::LayeredSender& tx, ga::wire::BlockReceiver& rx,
                      std::int64_t tns) {
  ga::wire::Feedback fb;
  if (!ga::wire::parse_feedback(plain, &fb)) {
    return false;
  }
  rx.note_peer_sent_through(fb.sent_through_stream, fb.sent_through_critical,
                            tns);
  tx.on_feedback(fb, tns);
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

// Local monitor socket is optional and observational: a bind failure is printed
// once and the tunnel continues. Failure must be visible, but monitoring must
// never take the data path down.
void start_watch_socket(const TunnelArgs& args, ga::monitor::MonitorHub* hub,
                        ga::monitor::WatchServer* server) {
  if (args.watch_socket.empty()) {
    return;
  }
  // Instance name: `ga-client-<profile>` / `ga-server` from the runtime
  // directory, or the socket's own file name for ad-hoc / test sockets.
  std::string instance;
  {
    std::string path = args.watch_socket;
    while (path.size() > 1 && path.back() == '/') {
      path.pop_back();
    }
    const std::size_t slash = path.find_last_of('/');
    const std::string file =
        slash == std::string::npos ? path : path.substr(slash + 1);
    if (file == "monitor.sock" && slash != std::string::npos) {
      const std::string parent = path.substr(0, slash);
      const std::size_t ps = parent.find_last_of('/');
      instance = ps == std::string::npos ? parent : parent.substr(ps + 1);
    } else {
      instance = file;
    }
  }
  ga::monitor::MonitorMeta meta;
  meta.instance = std::move(instance);
  meta.peer = args.peer;
  meta.socks5_bind = args.socks5_bind;
  meta.socks5_port = args.socks5_port;
  meta.tcp_enabled = (args.tcp || !args.tcp_forwards.empty()) ? 1u : 0u;
  meta.listen_port =
      args.listen_port != 0 ? static_cast<std::uint32_t>(args.listen_port) : 0u;
  hub->set_meta(meta);
  std::string err;
  if (!server->start(hub, args.watch_socket, &err)) {
    std::fprintf(stderr, "[monitor] disabled: %s\n", err.c_str());
    std::fflush(stderr);
    return;
  }
  std::printf("[monitor] listening on %s\n", args.watch_socket.c_str());
  std::fflush(stdout);
}

}  // namespace ga::tunnel
