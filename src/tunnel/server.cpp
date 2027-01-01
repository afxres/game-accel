#include "tunnel/server.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <poll.h>
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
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
#include "crypto/record.h"
#include "crypto/session.h"
#include "crypto/session_set.h"
#include "fec/block_codec.h"
#include "fec/shard.h"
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
#include "tools/format.h"
#include "tunnel/exit_relay.h"
#include "tunnel/link_metrics.h"
#include "tunnel/monitor_slot.h"
#include "tunnel/panels.h"
#include "tunnel/probe.h"
#include "tunnel/runtime.h"
#include "util/clock.h"
#include "util/control_loop.h"
#include "util/log_limit.h"
#include "util/task.h"
#include "wire/block_link.h"
#include "wire/fec_negotiation.h"
#include "wire/feedback.h"
#include "wire/link_budget.h"
#include "wire/record_pacer.h"

namespace ga::tunnel {

using ga::cli::parse_tunnel_args;
using ga::cli::TunnelArgs;
using ga::cli::validate_tunnel_args;
using ga::net::kMaxDatagram;
using ga::util::ControlLoop;
using ga::util::steady_ns;
using ga::util::Task;

namespace {

// 多客户端接入闸门: 类型与抢占规则见 net/accept_gate.h. 拆出去是为了能单测 —
// 它原先只存在于这个文件里, 测试够不着, 只能塞进 `ga selftest`.
// 服务端等最终 ACK 的窗口. 2s 足够覆盖客户端收到 SYN|ACK 后立即回 ACK 的
// 正常路径; 缩短占位时间, 降低伪造 SYN 占满 worker 池的成本 (公网仍建议在
// 入向端口加 SYN 限速, 见 docs/OPERATIONS.md 的"防火墙"一节).
constexpr int kServerTcpAckTimeoutMs = 2000;
constexpr std::int64_t kPreAuthTimeoutMs = 5000;
// 域名解析在途时暂存的 UDP 帧上限; 每帧最大一条信封, 防止坏域名洪水撑大内存.
constexpr std::size_t kMaxPendingRelayFrames = 64;
using ga::net::AcceptGate;

std::string format_endpoint(const sockaddr_storage& ss) {
  char ip[INET6_ADDRSTRLEN] = {};
  if (ss.ss_family == AF_INET) {
    const auto* v4 = reinterpret_cast<const sockaddr_in*>(&ss);
    if (::inet_ntop(AF_INET, &v4->sin_addr, ip, sizeof(ip)) != nullptr) {
      return std::string(ip) + ":" + std::to_string(ntohs(v4->sin_port));
    }
  } else if (ss.ss_family == AF_INET6) {
    const auto* v6 = reinterpret_cast<const sockaddr_in6*>(&ss);
    if (::inet_ntop(AF_INET6, &v6->sin6_addr, ip, sizeof(ip)) != nullptr) {
      return "[" + std::string(ip) +
             "]:" + std::to_string(ntohs(v6->sin6_port));
    }
  }
  return "?";
}

// 一个 worker 这一轮的结果: kDone 表示会话结束 (包括"这一轮根本没对端"),
// 回池子等下一个 SYN; kFatal 表示环境/配置问题, 重试没有意义, 整池退出.
//
// 用枚举而不是 int<0: 隐式的 -1 约定没有任何编译器或测试能守住. 历史上
// serve_one_client 把 open() 的失败按错误文案分成两类, 三种对端行为被判成
// 致命错误, 一个 worker 的失败带走整池 (见 docs/PITFALLS.md
// 的"致命性误判"一节).
enum class ServeResult { kDone, kFatal };

// 一个 worker 服务一个客户端的一轮会话. 原先整个 serve_one_client 是 1100
// 多行的单个函数; 现在状态收进成员, 按打开线缆/握手/中继/TCP/采样/面板/
// 收包分派拆成方法, run() 只保留主循环骨架.
class ServerSession {
 public:
  ServerSession(const TunnelArgs& in_args, const ga::crypto::Psk& in_psk,
                AcceptGate* in_gate, int in_wid,
                const std::shared_ptr<ga::wire::LinkBudget>& in_budget,
                ga::monitor::MonitorHub* in_monitor, bool* in_announce)
      : args(in_args),
        psk(in_psk),
        gate(in_gate),
        wid(in_wid),
        link_budget(in_budget),
        monitor(in_monitor),
        announce_wait(in_announce),
        tag("srv" + std::to_string(in_wid)),
        sim(in_args.sim_loss) {}

  Task<ServeResult> run(ControlLoop& loop);

 private:
  Task<ga::net::OpenStatus> open_cable(ControlLoop& loop);
  void init_tcp_manager();
  void init_metrics();
  bool feed_rekey(std::span<const std::uint8_t> in,
                  const sockaddr_storage& from, std::int64_t now_tns,
                  bool* was_running);
  void expire_rekey(std::int64_t tns);
  std::int64_t idle_limit_ms() const;
  bool check_idle(std::int64_t tns);
  void wait_for_events(std::int64_t& tns);
  void relay_down(std::int64_t tns);
  void send_relay_up(const ga::proxy::FlowEnvelope& fe,
                     const sockaddr_storage& target, std::int64_t tns);
  void deliver_relay_frame(const ga::proxy::FlowEnvelope& fe,
                           std::span<const std::uint8_t> frame,
                           std::int64_t tns);
  void flush_pending_relay(std::int64_t tns);
  void poll_tx(std::int64_t tns, bool fb_due);
  void poll_tcp_and_budget(std::int64_t tns);
  void maybe_send_ping(std::int64_t tns, bool ping_due);
  void sample_stats(std::int64_t tns);
  void print_panels(std::int64_t tns);
  void on_handshake(std::span<const std::uint8_t> dg,
                    const sockaddr_storage& from, std::int64_t tns);
  void maybe_promote(ga::crypto::Session* auth_sess, std::int64_t tns);
  bool on_shard(const ga::crypto::OuterHeader& oh,
                std::span<const std::uint8_t> body,
                std::span<const std::uint8_t> dg, const sockaddr_storage& from,
                std::int64_t tns, ga::crypto::Session* hit);
  bool on_record(const ga::crypto::OuterHeader& oh,
                 std::span<const std::uint8_t> body,
                 std::span<const std::uint8_t> dg, ga::crypto::Session* hit,
                 const sockaddr_storage& from, std::int64_t tns);
  void cleanup_and_report();
  bool send_cable(std::span<const std::uint8_t> frame,
                  const sockaddr_storage& to, const char* what);
  void note_send_failure(const char* what, const std::string& detail);

  const TunnelArgs& args;
  const ga::crypto::Psk& psk;
  AcceptGate* gate;
  int wid;
  std::shared_ptr<ga::wire::LinkBudget> link_budget;
  ga::monitor::MonitorHub* monitor;
  bool* announce_wait;
  std::string tag;
  std::string err;
  std::unique_ptr<ga::net::Cable> cable;
  std::unique_ptr<ExitRelay> relay;
  std::uint8_t relay_cls = ga::fec::kClassCritical;
  ga::crypto::SessionSet sessions;
  ga::crypto::Session* session = nullptr;
  bool authenticated = false;
  ga::crypto::InitReplayGuard init_guard;
  std::unique_ptr<ga::crypto::Handshake> pending;
  std::unique_ptr<ga::crypto::Handshake> rekey_hs;
  std::vector<std::uint8_t> rekey_resp;
  std::int64_t rekey_expire_ns = 0;
  std::uint64_t rekey_seen = 0;
  std::uint64_t rekey_promoted = 0;
  std::uint64_t rekey_failed = 0;
  std::int64_t rekey_grace_until = 0;
  ga::net::RekeyProbeGate rekey_probe_gate;
  std::unique_ptr<ga::wire::LayeredSender> tx;
  std::unique_ptr<ga::wire::BlockReceiver> rx;
  std::unique_ptr<ga::wire::RecordPacer> record_pacer;
  ga::wire::FecParams fec_session;
  bool fec_known = false;
  bool tcp_session = false;
  std::uint64_t tcp_unexpected = 0;
  // 预认证阶段收包分类: rx 总数, badlen 长度越界, drop 解不开/验不过,
  // replay 旧 INIT, reject 被握手裁决拒绝. 只在 pre-auth timeout 行汇总.
  std::uint64_t preauth_rx = 0;
  std::uint64_t preauth_badlen = 0;
  std::uint64_t preauth_drop = 0;
  std::uint64_t preauth_replay = 0;
  std::uint64_t preauth_reject = 0;
  ga::util::LogLimiter log_limit_;
  std::array<uint8_t, kMaxDatagram> buf{};
  std::vector<uint8_t> reply;
  std::vector<uint8_t> plain;
  std::vector<uint8_t> sealed;
  std::vector<uint8_t> fb_scratch;
  std::vector<uint8_t> ping_scratch;
  std::vector<ga::wire::OutFrame> shards;
  std::vector<std::vector<uint8_t>> records;
  std::vector<pollfd> poll_fds;
  std::array<uint8_t, kMaxDatagram> relay_buf{};
  std::vector<uint8_t> env;
  std::vector<uint8_t> framed;
  struct PendingRelayFrame {
    std::vector<uint8_t> frame;
  };
  std::deque<PendingRelayFrame> pending_relay;
  sockaddr_storage last_from{};
  bool have_from = false;
  std::unique_ptr<ga::proxy::TcpStreamManager> tcp_mgr;
  LinkSim sim;
  std::uint64_t last_panel_blocks = 0;
  std::uint64_t last_panel_rx_shards = 0;
  LinkWindow link_win;
  RttMdev rtt_mdev;
  PeerFrameLoss frame_loss;
  PeerObservation peer_obs;
  int sample_ms = 0;
  LinkMetrics link_metrics;
  std::int64_t t0_ns = 0;
  std::int64_t fb_period_ns = 0;
  std::int64_t stats_period_ns = 0;
  std::int64_t log_period_ns = 0;
  std::int64_t next_fb_ns = 0;
  std::int64_t next_stats_ns = 0;
  std::int64_t next_log_ns = 0;
  std::uint64_t local_udp_tx_bytes = 0;
  std::uint64_t local_udp_rx_bytes = 0;
  std::uint64_t prev_udp_tx_bytes = 0;
  std::uint64_t prev_udp_rx_bytes = 0;
  std::uint64_t prev_tcp_tx_bytes = 0;
  std::uint64_t prev_tcp_rx_bytes = 0;
  std::int64_t proto_rate_t0_ns = 0;
  ProtoRates proto_rates;
  std::int64_t ping_period_ns = 1'000'000'000;
  std::int64_t next_ping_ns = 0;
  std::int64_t last_rx_ns = 0;
  std::int64_t last_business_ns = 0;
  std::int64_t last_gate_touch_ns = 0;
  std::int64_t ping_rtt_ns = -1;
  std::int64_t last_pong_ns = -1;
  std::uint64_t pings_sent = 0;
  std::uint64_t pongs_seen = 0;
  bool skip_poll = false;
};

Task<ga::net::OpenStatus> ServerSession::open_cable(ControlLoop& loop) {
  ga::net::CableKind kind;
  if (!ga::net::parse_cable(args.cable, &kind, &err)) {
    std::fprintf(stderr, "%s\n", err.c_str());
    co_return ga::net::OpenStatus::kEnvBroken;
  }
  ga::net::CableConfig ccfg;
  ccfg.kind = kind;
  ccfg.server = true;
  ccfg.port = args.listen_port;
  ccfg.bind = args.bind;
  ccfg.handshake_timeout_ms = args.idle_ms;
  ccfg.tcp_ack_timeout_ms = kServerTcpAckTimeoutMs;
  ccfg.claim_peer = [this](const sockaddr_storage& peer) {
    return gate->claim(ga::net::format_addr(peer), wid, steady_ns());
  };
  ccfg.should_abort = [this]() { return gate->is_aborted(wid); };
  cable = ga::net::make_cable(kind);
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
  // 落进握手窗口, 8 个 worker 全退, 整个服务端消失 (见 docs/PITFALLS.md 的
  // "致命性误判"一节).
  ga::net::OpenStatus opened = cable->begin_open(ccfg, &err);
  while (opened == ga::net::OpenStatus::kInProgress) {
    std::vector<pollfd> fds;
    poll_add(&fds, cable->fd());
    const std::int64_t now = steady_ns();
    const std::int64_t deadline =
        earlier(cable->next_open_deadline_ns(), now + 100'000'000);
    co_await loop.await_poll(&fds, deadline);
    opened = cable->step_open(&err);
  }
  if (opened == ga::net::OpenStatus::kEnvBroken) {
    std::fprintf(stderr, "[srv%d] cable open failed: %s\n", wid, err.c_str());
  }
  if (opened != ga::net::OpenStatus::kOk) {
    co_return opened;
  }
  std::printf("[srv%d] tunnel server: %s  proto ga/%u  %s\n", wid,
              cable->describe().c_str(),
              static_cast<unsigned>(ga::crypto::kHandshakeVersion),
              "FEC per session (client-negotiated)");
  std::printf("  stats %dms  log %dms  sim-loss %.1f%%\n", args.stats_ms,
              args.log_ms, args.sim_loss * 100.0);
  std::fflush(stdout);
  co_return opened;
}

void ServerSession::init_tcp_manager() {
  // TCP 流代理管理器. 流帧走记录层直发, 不进 FEC 块层; 出口目标由本端解析
  // 并建立非阻塞 TCP 连接. 会话结束时 link_down 会给所有流发 RST 并关闭 fd.
  if (args.tcp && relay != nullptr) {
    ga::proxy::TcpStreamManager::Config tcfg;
    tcfg.server = true;
    tcfg.max_streams = static_cast<std::size_t>(args.tcp_max_streams);
    tcfg.idle_timeout_ns =
        static_cast<std::int64_t>(args.tcp_idle_ms) * 1'000'000;
    tcfg.link_budget = link_budget;
    tcfg.log_tag = tag;
    tcp_mgr = std::make_unique<ga::proxy::TcpStreamManager>(
        tcfg, ga::proxy::TcpStreamManager::FrameSender{});
    tcp_mgr->set_async_resolver([this](std::span<const std::uint8_t> target,
                                       std::int64_t now_tns,
                                       sockaddr_storage* out) {
      ga::proxy::Envelope target_env;
      if (!ga::proxy::parse_envelope(target, &target_env)) {
        return ga::proxy::TcpStreamManager::ResolveStatus::kFailed;
      }
      const RelayTargetStatus status =
          relay_target_async(relay.get(), target_env, now_tns, out);
      if (status == RelayTargetStatus::kOk) {
        return ga::proxy::TcpStreamManager::ResolveStatus::kResolved;
      }
      if (status == RelayTargetStatus::kPending) {
        return ga::proxy::TcpStreamManager::ResolveStatus::kPending;
      }
      return ga::proxy::TcpStreamManager::ResolveStatus::kFailed;
    });
    tcp_mgr->set_sender([this](std::span<const std::uint8_t> frame) {
      if (session == nullptr || !have_from) {
        return false;
      }
      sealed.clear();
      if (!session->seal_as(ga::crypto::kRecordStream, frame, &sealed)) {
        return false;
      }
      std::string send_err;
      const bool sent = send_cable(sealed, last_from, "tcp");
      if (sent && link_budget != nullptr) {
        link_budget->note_wire_bytes(ga::wire::LinkTrafficClass::kTcp,
                                     sealed.size());
      }
      return sent;
    });
  }
}

void ServerSession::init_metrics() {
  // 面板只在统计真的动了才打. 空闲时每周期刷两行, 会把真正值得看的
  // 丢包那几行淹掉 — "时时观察"不等于一直刷屏.
  last_panel_blocks = 0;
  last_panel_rx_shards = 0;
  link_win = LinkWindow{};
  rtt_mdev.configure(args.log_ms);
  frame_loss = PeerFrameLoss{};
  peer_obs = PeerObservation{};
  // 采样周期取 stats_ms 与 log_ms 的较小值: 日志周期比采样周期短时, 每次
  // 打日志前也必须已有足够新的采样; 默认 2s 采样 / 10s 日志.
  sample_ms = std::min(args.stats_ms, args.log_ms);
  link_win.configure(sample_ms, args.log_ms);
  link_metrics = LinkMetrics{};
  t0_ns = steady_ns();
  fb_period_ns = static_cast<std::int64_t>(args.fb_ms) * 1'000'000;
  stats_period_ns = static_cast<std::int64_t>(sample_ms) * 1'000'000;
  log_period_ns = static_cast<std::int64_t>(args.log_ms) * 1'000'000;
  next_fb_ns = t0_ns + fb_period_ns;
  next_stats_ns = t0_ns + stats_period_ns;
  next_log_ns = t0_ns + log_period_ns;

  // 分协议本地速率: 累计字节按采样周期差分. local_udp_* 只计应用载荷
  // (信封 data); TCP 直接用 TcpStreamManager 的收发载荷累计.
  local_udp_tx_bytes = 0;
  local_udp_rx_bytes = 0;
  prev_udp_tx_bytes = 0;
  prev_udp_rx_bytes = 0;
  prev_tcp_tx_bytes = tcp_mgr != nullptr ? tcp_mgr->stats().tx_data_bytes : 0;
  prev_tcp_rx_bytes = tcp_mgr != nullptr ? tcp_mgr->stats().rx_data_bytes : 0;
  proto_rate_t0_ns = t0_ns;
  proto_rates = ProtoRates{};

  // 探活. PING 周期固定 1s: 比反馈慢一个数量级, 避免把控制环的观测当成
  // 链路探测; 又足够快, 让断线在几秒内可见. last_rx 记的是"最近一次任何
  // 认证过的帧"— 数据, 反馈, PONG 都算, 只有它才算对端真的活着.
  // 整形器打开后 PING 提到 10Hz: RTT 样本是排队拥塞的唯一快速证据, 1s 一次
  // 会让瓶颈队列先攒满再退让, critical 只能跟着一起排队或被 tail drop.
  ping_period_ns = 1'000'000'000;
  next_ping_ns = t0_ns + ping_period_ns;
  last_rx_ns = t0_ns;
  // 最近一帧业务帧 (数据/分片). PING/PONG/反馈/rekey 不刷新它 — 那正是它
  // 与 last_rx_ns 的区别, 也是 --business-idle-ms 的判据.
  last_business_ns = t0_ns;
  last_gate_touch_ns = t0_ns;
  ping_rtt_ns = -1;
  last_pong_ns = -1;
  pings_sent = 0;
  pongs_seen = 0;
  // t0 基线样本: 第一次日志周期到点时窗口正好覆盖完整 log_ms.
  update_link_metrics(tx.get(), &link_win, 0, 0, -1.0, cable->tx_ip_bytes(),
                      cable->rx_ip_bytes(), t0_ns, &link_metrics);
}

bool ServerSession::send_cable(std::span<const std::uint8_t> frame,
                               const sockaddr_storage& to, const char* what) {
  err.clear();
  const bool ok = cable->send(frame, to, &err);
  if (!ok && !err.empty()) {
    note_send_failure(what, err);
  }
  return ok;
}

void ServerSession::note_send_failure(const char* what,
                                      const std::string& detail) {
  const ga::util::LogLimiter::Result res =
      log_limit_.allow(std::string("cable:") + what, steady_ns());
  if (!res.emit) {
    return;
  }
  std::printf("[%s] cable send failed (%s): %s%s\n", tag.c_str(), what,
              ga::util::log_field(detail).c_str(),
              ga::util::suppressed_suffix(res.suppressed).c_str());
  std::fflush(stdout);
}

bool ServerSession::feed_rekey(std::span<const std::uint8_t> in,
                               const sockaddr_storage& from,
                               std::int64_t now_tns, bool* was_running) {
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
    send_cable(rep, from, "rekey-resp");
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
}

void ServerSession::expire_rekey(std::int64_t tns) {
  // FINISH 已处理并 reset 了 rekey_hs, 但 staged 还在等对端第一帧新代数据:
  // 同样受 10s 窗口约束, 到期作废并保留旧代.
  if (rekey_hs == nullptr) {
    if (sessions.has_staged() && tns >= rekey_expire_ns) {
      sessions.drop_staged();
      ++rekey_failed;
      std::printf("[%s] rekey handshake expired, keeping old generation\n",
                  tag.c_str());
      std::fflush(stdout);
    }
    return;
  }
  // rekey 响应方的收尾. 空闲态说明上一个解不开的包根本不是 INIT (或是对
  // 端重发了一个已经完成的 FINISH), 没必要为一个垃圾包保留一份临时密钥.
  if (rekey_hs->state() == ga::crypto::Handshake::State::kIdle ||
      tns >= rekey_expire_ns) {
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
}

std::int64_t ServerSession::idle_limit_ms() const {
  return session ? static_cast<std::int64_t>(args.idle_ms)
                 : std::min<std::int64_t>(args.idle_ms, kPreAuthTimeoutMs);
}

bool ServerSession::check_idle(std::int64_t tns) {
  // 存活判定放循环顶部而不是 recv 超时分支: 即使对端持续灌未认证垃圾包让
  // recv 每轮都返回 >0, 超时同样会生效. 未通过握手认证前只等短握手窗口,
  // 防止真 TCP 扫描器 (curl 等) 空占 worker 槽一整分钟.
  const std::int64_t limit_ms = idle_limit_ms();
  const auto silent_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                             std::chrono::nanoseconds(tns - last_rx_ns))
                             .count();
  if (silent_ms > limit_ms) {
    if (session != nullptr) {
      std::printf("[%s] link idle (last auth frame) %.0f ms, exiting\n",
                  tag.c_str(), static_cast<double>(silent_ms));
    } else {
      std::printf(
          "[%s] pre-auth timeout %.0f ms (rx %llu badlen %llu drop %llu "
          "replay %llu reject %llu), exiting\n",
          tag.c_str(), static_cast<double>(silent_ms),
          static_cast<unsigned long long>(preauth_rx),
          static_cast<unsigned long long>(preauth_badlen),
          static_cast<unsigned long long>(preauth_drop),
          static_cast<unsigned long long>(preauth_replay),
          static_cast<unsigned long long>(preauth_reject));
    }
    return false;
  }
  // 业务闲时. 上面的判据问"对端还活着吗" — PING/PONG 持续刷新 last_rx_ns,
  // 所以健康但空载的隧道永远不会触发它. 这一项问"这条隧道还有用吗":
  // 半小时没有一帧数据 就结束会话, worker 回池子等下一个人,
  // 端口/流表随会话一起销毁. 0 = 关闭.
  if (session != nullptr && args.business_idle_ms > 0) {
    const auto business_silent_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::nanoseconds(tns - last_business_ns))
            .count();
    if (business_silent_ms > args.business_idle_ms) {
      std::printf(
          "[%s] business idle %.0f ms (no data frame), closing the session\n",
          tag.c_str(), static_cast<double>(business_silent_ms));
      return false;
    }
  }
  return true;
}

void ServerSession::wait_for_events(std::int64_t& tns) {
  // 等事件. 上轮刚从一个满队列里取到包时不 poll, 直接再取一发: 满吞吐
  // 时每包都 poll 一次, 重建一遍 fd 集会把单核先烧完.
  if (skip_poll) {
    skip_poll = false;
    tns = steady_ns();
  } else {
    poll_fds.clear();
    poll_add(&poll_fds, cable->fd());
    if (relay != nullptr && session != nullptr) {
      for (const auto& entry : relay->flows) {
        poll_add(&poll_fds, entry.second->sock.fd());
      }
      exit_relay_append_pollfds(relay.get(), &poll_fds);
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
    if (record_pacer != nullptr) {
      wait_until = earlier(wait_until, record_pacer->next_deadline_ns(tns));
    }
    if (tcp_mgr != nullptr && tcp_session) {
      wait_until = earlier(wait_until, tcp_mgr->next_deadline_ns(tns));
    }
    if (relay != nullptr) {
      wait_until =
          earlier(wait_until, exit_relay_next_deadline_ns(relay.get(), tns));
    }
    wait_until = earlier(wait_until, cable->next_timer_ns());
    const std::int64_t limit_ms = idle_limit_ms();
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
    // rekey 握手/staged 过期 (INIT 已处理, 但对端再没动静或没发新代数据)
    // 也让主循环醒一次.
    if (rekey_hs != nullptr || sessions.has_staged()) {
      wait_until = earlier(wait_until, rekey_expire_ns);
    }
    wait_events(&poll_fds, wait_until, tns);
    // 醒来的时间才算数: 上面的 tns 是睡前取的, 而 poll 可能一直睡到死线
    // (空闲链路上就是下一个 PING). 拿它给 PING 打时间戳, 面板的 rtt 就会
    // 稳定地比真实往返大 150~250ms, 看起来像线路抖动, 其实是把等待算进去了;
    // 块层 flush 与反馈帧时间戳同样会晚一个周期.
    tns = steady_ns();
    if (relay != nullptr && session != nullptr) {
      exit_relay_process_poll(relay.get(), poll_fds, tns);
    }
  }  // !skip_poll
}

void ServerSession::send_relay_up(const ga::proxy::FlowEnvelope& fe,
                                  const sockaddr_storage& target,
                                  std::int64_t tns) {
  ExitRelay::Flow* fp = relay_flow(relay.get(), fe.flow_id, &target, tns);
  if (fp == nullptr) {
    return;
  }
  if (fp->sock.send(fe.env.data, target) < 0) {
    const int e = errno;
    ++relay->send_failed;
    relay_event_log(relay.get(), "relay-send:" + std::to_string(e), tns,
                    "relay sendto " + format_endpoint(target) +
                        " failed: errno=" + std::to_string(e) + " " +
                        std::strerror(e));
    return;
  }
  ++relay->up;
  ++fp->up;
  local_udp_rx_bytes += fe.env.data.size();
}

void ServerSession::deliver_relay_frame(const ga::proxy::FlowEnvelope& fe,
                                        std::span<const std::uint8_t> frame,
                                        std::int64_t tns) {
  sockaddr_storage target{};
  const RelayTargetStatus status =
      relay_target_async(relay.get(), fe.env, tns, &target);
  if (status == RelayTargetStatus::kPending) {
    if (pending_relay.size() < kMaxPendingRelayFrames) {
      PendingRelayFrame item;
      item.frame.assign(frame.begin(), frame.end());
      pending_relay.push_back(std::move(item));
    } else {
      ++relay->dns_dropped;
    }
    return;
  }
  if (status == RelayTargetStatus::kOk) {
    send_relay_up(fe, target, tns);
  }
}

void ServerSession::flush_pending_relay(std::int64_t tns) {
  if (relay == nullptr || pending_relay.empty()) {
    return;
  }
  for (auto it = pending_relay.begin(); it != pending_relay.end();) {
    ga::proxy::FlowEnvelope fe;
    if (!ga::proxy::parse_flow_envelope(it->frame, &fe)) {
      ++relay->malformed;
      it = pending_relay.erase(it);
      continue;
    }
    sockaddr_storage target{};
    const RelayTargetStatus status =
        relay_target_async(relay.get(), fe.env, tns, &target);
    if (status == RelayTargetStatus::kPending) {
      ++it;
      continue;
    }
    if (status == RelayTargetStatus::kOk) {
      send_relay_up(fe, target, tns);
    }
    it = pending_relay.erase(it);
  }
}

void ServerSession::relay_down(std::int64_t tns) {
  // 目标 → 客户端. 必须先于 tx->poll: 排在它后面的话, 每个回复都要多等
  // 一整轮 (块模式攒批死线, 直通模式兜底 250ms), 而 250ms 在游戏里就是一条命.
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
        const auto body = std::span<const uint8_t>(relay_buf.data(),
                                                   static_cast<std::size_t>(n));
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
          if (record_pacer != nullptr) {
            record_pacer->submit(std::move(sealed), fid, tns);
          } else {
            send_cable(sealed, last_from, "record");
          }
          ++relay->down;
          ++fp->down;
          local_udp_tx_bytes += body.size();
        }
      }
    }
  }
}

void ServerSession::poll_tx(std::int64_t tns, bool fb_due) {
  // 先把上一轮攒下的片放出去, 再进阻塞的 recv. 顺序不能反: 反了就是
  // "每块至少多等一个 recv 周期".
  if (tx != nullptr) {
    shards.clear();
    tx->poll_tagged(tns, &shards);
    if (!shards.empty()) {
      if (have_from) {
        err.clear();
        send_shards(*cable, last_from, shards, *tx, &sim, &err);
        if (!err.empty()) {
          note_send_failure("shards", err);
        }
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
      err.clear();
      send_feedback(*cable, last_from, session, rx.get(),
                    tx->sent_through_stream(), tx->sent_through_critical(), tns,
                    &fb_scratch, &err);
      if (!err.empty()) {
        note_send_failure("feedback", err);
      }
    }
  }
  if (record_pacer != nullptr) {
    records.clear();
    record_pacer->poll(tns, &records);
    if (!records.empty()) {
      if (have_from) {
        err.clear();
        send_frames(*cable, last_from, records, &sim, &err);
        if (!err.empty()) {
          note_send_failure("frames", err);
        }
      } else {
        std::printf("[%s] record: %zu frames dropped (peer address unknown)\n",
                    tag.c_str(), records.size());
        std::fflush(stdout);
      }
    }
  }
}

void ServerSession::poll_tcp_and_budget(std::int64_t tns) {
  if (tcp_mgr != nullptr && tcp_session) {
    double floss = 0.0;
    tcp_mgr->set_floss(frame_loss.loss(tns, &floss) ? floss : -1.0);
    tcp_mgr->poll(tns);
  }
  if (link_budget != nullptr) {
    link_budget->tick(tns);
  }
}

void ServerSession::maybe_send_ping(std::int64_t tns, bool ping_due) {
  // 探活与面板都不吃块层. 以前它们整段挂在 if (tx != nullptr) 里, 服务端在
  // 直通模式 (--relay 但不开 --fec) 下全程静默: 量不到 RTT, 也看不到 relay 的
  // 上下行 — 与"进程卡住"在 journal 里长得一模一样.
  //
  // 面板额外闸一道 session != nullptr: 八个 worker 里没接上客户端的那些要是也
  // 每周期打印, 真会话的那两行会被淹掉 (这个文件里反复付过这笔账).
  if (ping_due && session != nullptr && have_from) {
    ++pings_sent;
    err.clear();
    send_ping(*cable, last_from, session,
              make_probe(pings_sent, tns, *cable, link_metrics), &ping_scratch,
              &err);
    if (!err.empty()) {
      note_send_failure("ping", err);
    }
  }
}

void ServerSession::sample_stats(std::int64_t tns) {
  if (monitor != nullptr) {
    monitor->sample_resources(tns);
  }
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
          static_cast<double>(local_udp_tx_bytes - prev_udp_tx_bytes) * scale;
      proto_rates.udp_rx_mbps =
          static_cast<double>(local_udp_rx_bytes - prev_udp_rx_bytes) * scale;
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
                        cable->tx_ip_bytes(), cable->rx_ip_bytes(), tns, &m);
    double mdev_ms = -1.0;
    if (rtt_mdev.mdev_ms(tns, &mdev_ms)) {
      m.rtt_mdev_ms = mdev_ms;
    }
    if (peer_obs.report_ns >= 0 && tns - peer_obs.report_ns <= kRttStaleNs) {
      m.peer_ploss_pct = peer_obs.ploss_pct;
      m.peer_closs_pct = peer_obs.closs_pct;
      m.peer_hbloss_pct = peer_obs.hbloss_pct;
    }
    // 重传比例取实测出方向帧丢包率的一半 (kRetxScale).
    //
    // 出方向丢包率只看底层数据帧: PING/PONG 带回对端 rx_frames, 与本端
    // tx_frames 对账. 不经过 FEC, FEC 开关和有无载荷都能工作; 样本不足
    // (刚启动, 心跳连续丢失) 时不模拟, 保持 0.
    double outbound_loss = 0.0;
    if (args.retx_sim) {
      double p = 0.0;
      if (frame_loss.loss(tns, &p)) {
        outbound_loss = std::min(p, 0.50) * kRetxScale;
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
          link_budget.get(), tx.get(), rx.get(), proto_rates, tns,
          record_pacer != nullptr ? &record_pacer->stats() : nullptr);
      if (relay != nullptr) {
        ms.relay_flows = static_cast<std::uint32_t>(relay->flows.size());
        ms.relay_max = relay->max_flows;
        ms.relay_up = relay->up;
        ms.relay_down = relay->down;
        ms.relay_bad = relay->malformed;
        ms.relay_trunc = relay->truncated;
        ms.relay_unresolved = relay->unresolved;
        ms.relay_sendfail = relay->send_failed;
        ms.relay_bindfail = relay->bind_failed;
        ms.relay_expired = relay->expired;
        ms.relay_evicted = relay->evicted;
        ms.relay_dnsdrop = relay->dns_dropped;
      }
      ms.rx_outer_bad = sessions.rx_outer_bad();
      ms.tx_outer_pad = sessions.tx_outer_pad();
      ms.rekey_a = rekey_seen;
      ms.rekey_b = rekey_promoted;
      ms.rekey_c = rekey_failed;
      monitor->publish(static_cast<std::uint32_t>(wid), ms);
    }
  }
}

void ServerSession::print_panels(std::int64_t tns) {
  if (tx != nullptr) {
    const std::uint64_t blocks = tx->stream().stats().blocks;
    const std::uint64_t seen = rx->stats().rx_shards;
    if (blocks != last_panel_blocks || seen != last_panel_rx_shards) {
      print_block_panel(tag.c_str(), static_cast<double>(tns - t0_ns) / 1e9,
                        tx.get(), rx.get(), sim, tns);
      last_panel_blocks = blocks;
      last_panel_rx_shards = seen;
    }
  }  // tx != nullptr: 块面板到此为止, 下面两种模式共用
  print_cable_panel(tag.c_str(), *cable, link_metrics, false);
  if (monitor != nullptr && monitor->claim_proc_log(tns, log_period_ns)) {
    double cpu_pct = -1.0;
    std::uint64_t rss_bytes = 0;
    monitor->proc_log_window(tns, &cpu_pct, &rss_bytes);
    print_proc_panel("server", cpu_pct, rss_bytes);
  }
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
    // 出口 socket 建不出来.
    std::printf(
        "[%s][relay] flows %zu/%u  up %llu  down %llu  "
        "bad %llu  trunc %llu  unresolved %llu  dnsdrop %llu  sendfail %llu  "
        "bindfail %llu  expired %llu  evict %llu  outer %llu  pad %llu\n",
        tag.c_str(), relay->flows.size(), relay->max_flows,
        static_cast<unsigned long long>(relay->up),
        static_cast<unsigned long long>(relay->down),
        static_cast<unsigned long long>(relay->malformed),
        static_cast<unsigned long long>(relay->truncated),
        static_cast<unsigned long long>(relay->unresolved),
        static_cast<unsigned long long>(relay->dns_dropped),
        static_cast<unsigned long long>(relay->send_failed),
        static_cast<unsigned long long>(relay->bind_failed),
        static_cast<unsigned long long>(relay->expired),
        static_cast<unsigned long long>(relay->evicted),
        static_cast<unsigned long long>(sessions.rx_outer_bad()),
        static_cast<unsigned long long>(sessions.tx_outer_pad()));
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
      (tx != nullptr || record_pacer != nullptr ||
       (tcp_mgr != nullptr && tcp_session))) {
    print_link_panel(tag.c_str(), *link_budget, tns,
                     record_pacer != nullptr ? &record_pacer->stats() : nullptr,
                     tcp_mgr != nullptr && tcp_session);
  }
}

void ServerSession::on_handshake(std::span<const std::uint8_t> dg,
                                 const sockaddr_storage& from,
                                 std::int64_t tns) {
  ++preauth_rx;
  const bool hs_len_ok =
      dg.size() >= ga::crypto::kHsMinLen && dg.size() <= ga::crypto::kHsMaxLen;
  if (!hs_len_ok) {
    ++preauth_badlen;
  }
  if (!session) {
    if (!pending) {
      pending = std::make_unique<ga::crypto::Handshake>(
          ga::crypto::Role::kResponder, psk, 0);
      pending->set_init_replay_guard(&init_guard);
      // 会话选项的唯一裁决点. 服务端没有"自己的 FEC 配置", 只有上限:
      // 非法就拒绝整条会话并指出是哪一项, 超上限就夹住并回显实际值.
      pending->set_negotiator(
          [&](const std::array<uint8_t, ga::crypto::kSessionOptLen>& req) {
            const ga::wire::ServerOptsDecision d =
                ga::wire::evaluate_server_session_opts(req, args.tcp);
            ga::crypto::OptsDecision out;
            out.ok = d.ok;
            out.error = d.error;
            out.reply = d.reply;
            if (!d.ok) {
              return out;
            }
            tcp_session = d.tcp;
            if (!d.note.empty()) {
              std::printf("[%s] fec params clamped: %s\n", tag.c_str(),
                          d.note.c_str());
              std::fflush(stdout);
            }
            fec_session = d.effective;
            fec_known = true;
            return out;
          });
    }
    const std::uint64_t confirm_fails = pending->key_confirm_failures();
    const auto step = pending->feed(dg, &reply);
    if (step == ga::crypto::Step::kFatal) {
      // 认证失败只销毁"进行中的握手", 不碰活着的会话.
      ++preauth_reject;
      std::printf("[%s] handshake rejected from %s: %s\n", tag.c_str(),
                  ga::net::format_addr(from).c_str(), pending->error());
      std::fflush(stdout);
      pending.reset();
      return;
    }
    if (step == ga::crypto::Step::kReplay) {
      // 旧 INIT 重放: 不重启进行中的握手, 不回包, 不报错.
      ++preauth_replay;
      return;
    }
    if (step == ga::crypto::Step::kIgnored) {
      if (hs_len_ok) {
        ++preauth_drop;
      }
      // 密钥确认 tag 不匹配: 只忽略这一帧, 保留待 FINISH 的握手状态,
      // 等合法 FINISH 重传. 每个握手对象只报一次.
      if (confirm_fails == 0 && pending->key_confirm_failures() != 0) {
        std::printf(
            "[%s] handshake key confirmation failed from %s: %s (ignored, "
            "still waiting)\n",
            tag.c_str(), ga::net::format_addr(from).c_str(), pending->error());
        std::fflush(stdout);
      }
      return;
    }
    if (!reply.empty()) {
      send_cable(reply, from, "handshake");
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
      if (fec_known) {
        relay_cls = fec_session.cls;
      }
      if (fec_known && fec_session.enabled) {
        const ga::wire::BlockConfig stream_cfg =
            make_tunnel_block_config(fec_session);
        tx = std::make_unique<ga::wire::LayeredSender>(
            session, stream_cfg,
            make_adaptive_critical_config(
                stream_cfg, static_cast<std::int64_t>(fec_session.crit_gap_ms) *
                                1'000'000));
        tx->enable_pacing(ga::wire::PaceConfig{}, tns, link_budget);
        ping_period_ns = 100'000'000;
        next_ping_ns = tns;
        rx = std::make_unique<ga::wire::BlockReceiver>(session, stream_cfg);
      } else if (relay != nullptr) {
        // 直通中继: 记录层数据帧也走发送整形/共享预算, 线缆格式不变.
        record_pacer = std::make_unique<ga::wire::RecordPacer>();
        record_pacer->configure(ga::wire::PaceConfig{}, tns, link_budget,
                                relay_cls);
        if (ping_period_ns > 100'000'000) {
          ping_period_ns = 100'000'000;
          next_ping_ns = tns;
        }
      }
      last_from = from;
      have_from = true;
      last_rx_ns = tns;
      last_gate_touch_ns = tns;
      gate->mark_auth(wid, tns);
      std::printf(
          "[%s] session up with %s  %s\n", tag.c_str(),
          ga::net::format_addr(from).c_str(),
          (fec_known && fec_session.enabled) ? "fec negotiated" : "fec off");
      if (fec_known && fec_session.enabled) {
        std::printf(
            "[%s] fec: class=%s k=%u max_m=%u shard_max=%zu interleave=%u "
            "fb=%ums target=%.4g%% crit_gap=%ums\n",
            tag.c_str(),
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
    return;
  }
}

void ServerSession::maybe_promote(ga::crypto::Session* auth_sess,
                                  std::int64_t tns) {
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
}

bool ServerSession::on_shard(const ga::crypto::OuterHeader& oh,
                             std::span<const std::uint8_t> body,
                             std::span<const std::uint8_t> dg,
                             const sockaddr_storage& from, std::int64_t tns,
                             ga::crypto::Session* hit) {
  if (rx == nullptr) {
    // 对端开了 FEC, 本端没开: 不是数据损坏, 是配置不一致.
    sessions.note_outer_bad();
    return true;
  }
  ga::fec::ShardHeader h;
  if (!ga::fec::parse_shard_header(oh.shard, &h)) {
    // 可能是握手帧恰好解成了"像 shard"的外层头. 再按握手试一次, 否则
    // 对端会一直重发同一个字节串, 永远被这里丢掉.
    if (feed_rekey(dg, from, tns, nullptr)) {
      return true;
    }
    sessions.note_outer_bad();
    return true;  // 畸形片: 和认证失败一样静默丢, 不拖垮隧道
  }
  std::vector<uint8_t> whole;
  std::uint32_t bid = 0;
  ga::crypto::Session* auth_sess = nullptr;
  if (rx->feed(h, body, hit, tns, &whole, &bid, &auth_sess)) {
    maybe_promote(auth_sess, tns);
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
        deliver_relay_frame(fe, frame, tns);
      });
      return true;
    }
    // 整块出来了就原样回显, **类别照搬片头**. 回显成连续流会让对端把
    // 关键包的往返算进流量的统计里 — 两侧的口径一起失真.
    tx->add(h.cls, whole, tns);
    shards.clear();
    tx->poll_tagged(tns, &shards);
    err.clear();
    send_shards(*cable, from, shards, *tx, &sim, &err);
    if (!err.empty()) {
      note_send_failure("shards", err);
    }
  }
  return true;
}

bool ServerSession::on_record(const ga::crypto::OuterHeader& oh,
                              std::span<const std::uint8_t> body,
                              std::span<const std::uint8_t> dg,
                              ga::crypto::Session* hit,
                              const sockaddr_storage& from, std::int64_t tns) {
  uint8_t type = 0;
  if (hit == nullptr || !hit->open_record(oh, dg, body, &plain, &type)) {
    // 认证失败不拖垮隧道. 真实链路上残包, 扫描, 被中间设备改过的包都会走到
    // 这里, 而它们全都长得一样: 不合法. 区别在于计数, 不在处置.
    // 唯一例外: 握手帧被 unwrap 误判成 record 时, 这里再按握手试一次.
    feed_rekey(dg, from, tns, nullptr);
    return true;
  }
  maybe_promote(hit, tns);
  last_rx_ns = tns;  // 过了认证 = 对端此刻确实在这条线上
  if (tns - last_gate_touch_ns >= 500'000'000) {
    gate->mark_auth(wid, tns);
    last_gate_touch_ns = tns;
  }
  if (type == ga::crypto::kRecordPad) {
    return true;
  }
  if (type == ga::crypto::kRecordStream) {
    last_business_ns = tns;
    if (tcp_session && tcp_mgr != nullptr) {
      tcp_mgr->on_frame(plain, tns);
    } else {
      ++tcp_unexpected;
    }
    return true;
  }
  Probe probe;
  if (handle_ping(plain, type, &probe)) {
    if (probe.seq != 0) {
      frame_loss.report(tns, probe.rx_frames, cable->tx_frames());
      note_peer_probe(probe, tns, &peer_obs);
    }
    // 回 PONG 用原样序号和时间戳: RTT 由发起端算, 回程不需要再记一次时钟;
    // 序号原样带回, 发起端才有办法把 PONG 和某一发 PING 对上.
    const Probe local = make_probe(0, tns, *cable, link_metrics);
    err.clear();
    send_pong(*cable, from, session, probe, local, &ping_scratch, &err);
    if (!err.empty()) {
      note_send_failure("pong", err);
    }
    last_from = from;
    have_from = true;
    return true;
  }
  if (handle_pong(plain, type, &probe)) {
    if (probe.tns > 0 && probe.tns <= tns) {
      ping_rtt_ns = tns - probe.tns;
      last_pong_ns = tns;
      rtt_mdev.add(tns, ping_rtt_ns);
      if (tx != nullptr) {
        tx->on_rtt_sample(ping_rtt_ns, tns);
      }
      if (record_pacer != nullptr) {
        record_pacer->on_rtt_sample(ping_rtt_ns, tns);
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
      note_peer_probe(probe, tns, &peer_obs);
    }
    last_from = from;
    have_from = true;
    return true;
  }
  if (type == ga::crypto::kRecordFeedback && tx != nullptr && rx != nullptr) {
    // 控制帧. 类型字节进了 AAD, 所以"把数据帧冒充成反馈"在线上不可能;
    // 累计计数器又让它天然对丢反馈免疫. 这是发送侧唯一能知道"对端到底
    // 收到了多少"的入口 — 没有它, 倍率只能靠猜.
    consume_feedback(plain, *tx, *rx, tns);
    last_from = from;
    have_from = true;
    return true;
  }
  // 走到这里的都是数据帧 (PING/PONG/反馈在上面已经 continue). 不管后面是
  // 中继还是回显, 哪怕配置不一致, 它都是"这条隧道还在承载业务"的证据.
  last_business_ns = tns;
  if (tx != nullptr) {
    // 块模式下的记录层只承载控制帧. 数据帧出现在这里 = 对端没开块模式.
    // 混着跑不可行 (一端的片在另一端会被当成畸形记录层帧), 所以宁可
    // 拒掉并说清楚, 也不要"顺手 echo"把两边的统计口径都搅坏.
    std::printf(
        "[%s] record-layer data on a block-mode session: peer negotiated fec "
        "off?\n",
        tag.c_str());
    std::fflush(stdout);
    return true;
  }
  if (relay != nullptr) {
    // 直通模式的中继: 一个记录层数据帧就是一个信封, 直接投递, 不回显.
    ga::proxy::FlowEnvelope fe;
    if (!ga::proxy::parse_flow_envelope(plain, &fe)) {
      ++relay->malformed;
      return true;
    }
    deliver_relay_frame(fe, plain, tns);
    return true;
  }
  if (!session->seal(plain, &sealed)) {
    return true;
  }
  // 回给 `from` 而不是"记住的那个对端地址". 会话绑定的是密钥, 不是地址:
  // 一条已经认证的会话换了出口 (换网, 换线缆), 只要包还是同一个密钥签的,
  // 就应该继续为它服务. 地址相等从来不是安全属性, 密钥才是.
  //
  // 注意 fakeTCP 下线缆本身是绑死四元组的 (Cable::send 会拒绝发给别的地址),
  // 所以"换出口继续服务"只在 UDP 下成立. 这不是回退: fakeTCP 的连接语义本就
  // 不允许无协商换出口, 换网必须重连 — 而重连由探活发现, 见下.
  send_cable(sealed, from, "record");
  return true;
}

void ServerSession::cleanup_and_report() {
  if (tcp_mgr != nullptr) {
    tcp_mgr->link_down(steady_ns());
  }
  if (tcp_unexpected != 0) {
    std::printf("[%s] tcp: %llu unexpected stream frame(s) dropped\n",
                tag.c_str(), static_cast<unsigned long long>(tcp_unexpected));
    std::fflush(stdout);
  }

  char srv_rtt[32];
  if (rtt_is_fresh(steady_ns(), last_pong_ns)) {
    std::snprintf(srv_rtt, sizeof(srv_rtt), "%.2f ms",
                  static_cast<double>(ping_rtt_ns) / 1e6);
  } else {
    std::snprintf(srv_rtt, sizeof(srv_rtt), "n/a");
  }
  std::printf(
      "[srv%d] server done: %s  %llu frames out, %llu in  ping %llu/%llu  "
      "rtt %s\n",
      wid, have_from ? format_endpoint(last_from).c_str() : "-",
      static_cast<unsigned long long>(cable->tx_frames()),
      static_cast<unsigned long long>(cable->rx_frames()),
      static_cast<unsigned long long>(pongs_seen),
      static_cast<unsigned long long>(pings_sent), srv_rtt);
  if (relay != nullptr) {
    // 三个数分开报. "上游 0"和"上游有, 下游 0"是两种完全不同的故障:
    // 前者是客户端没把包送到出口, 后者是目标压根没回 — 而它们的共同症状
    // 在游戏里都是"卡住不动".
    std::printf(
        "[srv%d] relay: flows %zu  up %llu  down %llu  bad %llu  trunc %llu  "
        "unresolved %llu  dnsdrop %llu  sendfail %llu  bindfail %llu  "
        "expired %llu  evict %llu  outer %llu  pad %llu\n",
        wid, relay->flows.size(), static_cast<unsigned long long>(relay->up),
        static_cast<unsigned long long>(relay->down),
        static_cast<unsigned long long>(relay->malformed),
        static_cast<unsigned long long>(relay->truncated),
        static_cast<unsigned long long>(relay->unresolved),
        static_cast<unsigned long long>(relay->dns_dropped),
        static_cast<unsigned long long>(relay->send_failed),
        static_cast<unsigned long long>(relay->bind_failed),
        static_cast<unsigned long long>(relay->expired),
        static_cast<unsigned long long>(relay->evicted),
        static_cast<unsigned long long>(sessions.rx_outer_bad()),
        static_cast<unsigned long long>(sessions.tx_outer_pad()));
  }
  if (announce_wait != nullptr && authenticated) {
    // 认证过的会话结束, 下一轮回池等新 SYN 时再说一次.
    *announce_wait = true;
  }
}

Task<ServeResult> ServerSession::run(ControlLoop& loop) {
  const auto opened = co_await open_cable(loop);
  if (opened != ga::net::OpenStatus::kOk) {
    co_return opened == ga::net::OpenStatus::kEnvBroken ? ServeResult::kFatal
                                                        : ServeResult::kDone;
  }

  // 出口中继. 绑 0 让内核挑端口: 出口不需要一个固定端口, 因为没有谁需要"主动
  // 找到它"— 连接永远是出口这一侧发起的 (recvfrom 学会源地址之后回包).
  // 中继下行流量用哪一类由**客户端**在握手里定: 它知道业务是游戏包还是大文件,
  // 而服务端只看得到信封. 会话建立前先按默认值, 拿到协商结果再覆盖.
  if (args.relay) {
    relay = std::make_unique<ExitRelay>();
    relay->log_tag = tag;
    relay->bind_addr4 = args.relay_bind4;
    relay->bind_addr6 = args.relay_bind6;
    relay->dns_prefer_v6 = args.relay_dns_prefer == "v6";
    relay->dns_servers = args.dns_servers;
    relay->max_flows = static_cast<std::uint32_t>(args.udp_max_flows);
  }
  init_tcp_manager();
  init_metrics();

  for (;;) {
    std::int64_t tns = steady_ns();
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
    expire_rekey(tns);
    // 旧代到点回收. 块槽位还引用着的那一代顺延, 不能释放仍在解密的密钥.
    sessions.expire(tns, [this](const ga::crypto::Session* s) {
      return rx != nullptr && rx->holds_session(s);
    });
    if (!check_idle(tns)) {
      break;
    }
    wait_for_events(tns);
    if (relay != nullptr) {
      poll_dns(relay.get(), tns);
      flush_pending_relay(tns);
    }
    relay_down(tns);
    poll_tx(tns, fb_due);
    poll_tcp_and_budget(tns);
    maybe_send_ping(tns, ping_due);

    // 采样 (stats_ms 节拍) 与周期日志 (log_ms 节拍) 分开: watch 快照一直
    // 保持 2s 级实时, journald 面板默认 10s 一行; 日志里的平均值按 log_ms
    // 窗口计算. 日志周期比采样周期短时 sample_ms 已经夹到 <= 采样, 两边
    // 用现在的 tns 判到期, 避免 poll 睡眠跨过死线后晚一拍.
    const bool log_due_now = tns >= next_log_ns;
    if (tns >= next_stats_ns || (log_due_now && session != nullptr)) {
      next_stats_ns = tns + stats_period_ns;
      sample_stats(tns);
    }
    if (log_due_now) {
      next_log_ns = tns + log_period_ns;
      if (session != nullptr) {
        print_panels(tns);
      }
    }
    if (rx != nullptr) {
      rx->poll(tns);  // 释放超时的半块, 否则缺片的槽位永远占着
    }

    // 一轮连续排空线缆: 先非阻塞读, 把同一批入包交给上层; 流帧经
    // TcpStreamManager 合并写本地 socket. 0 超时仍**至少读一次**: fakeTCP 的
    // recv 会在"读不到"时顺手推进延迟 ACK, 语义与之前一致 (见 cable.cpp 中
    // 那段关于 0 超时的注释). 超过 kTunnelDrainMaxFrames 或读空就收批.
    bool drain_got = false;
    bool drain_stop = false;
    if (tcp_mgr != nullptr) {
      tcp_mgr->begin_local_batch();
    }
    for (int drained = 0; drained < kTunnelDrainMaxFrames;) {
      sockaddr_storage from{};
      const ssize_t got = cable->recv(buf, &from, 0);
      if (got < 0) {
        if (errno == ECONNRESET) {
          std::printf("[%s] peer reset the carrier, exiting\n", tag.c_str());
          drain_stop = true;
        }
        break;
      }
      if (got == 0) {
        break;
      }
      drain_got = true;
      ++drained;
      tns = steady_ns();
      const std::span<const uint8_t> dg(buf.data(),
                                        static_cast<std::size_t>(got));
      if (dg.empty()) {
        continue;
      }

      // 握手帧首字节现在是随机 salt, 不能再用首字节分流. 未建会话时所有入包
      // 都交给 handshake (内部按状态 + 定长判断); 建会话后一律走数据层.
      if (!session) {
        on_handshake(dg, from, tns);
        // 握手阶段后续入包交给下一轮外层循环处理.
        break;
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
        // 控制/异常帧收批, 让外层先推进 rekey 定时器.
        break;
      }
      session = sessions.current();
      if (oh.kind == ga::crypto::kOuterKindShard) {
        if (!on_shard(oh, body, dg, from, tns, hit)) {
          drain_stop = true;
          break;
        }
        continue;
      }
      if (!on_record(oh, body, dg, hit, from, tns)) {
        drain_stop = true;
        break;
      }
    }
    if (tcp_mgr != nullptr) {
      tcp_mgr->end_local_batch(tns);
    }
    if (drain_got) {
      skip_poll = true;
    }
    if (drain_stop) {
      break;
    }
  }

  cleanup_and_report();
  co_return ServeResult::kDone;
}

// 一个 worker 服务一个客户端, 结束后回池子里等下一个 SYN.
// announce_wait 由 worker 线程跨轮持有: 启动时打印一次 opening; 空闲超时
// (kNoPeer) 不再重复刷屏, 只有真的建过链, 会话结束回到等待池后才再打一次.
Task<ServeResult> serve_one_client(
    ControlLoop& loop, const TunnelArgs& args, const ga::crypto::Psk& psk,
    AcceptGate* gate, int wid,
    const std::shared_ptr<ga::wire::LinkBudget>& link_budget,
    ga::monitor::MonitorHub* monitor, bool* announce_wait) {
  ServerSession session(args, psk, gate, wid, link_budget, monitor,
                        announce_wait);
  co_return co_await session.run(loop);
}

// worker 线程的控制面: 等新会话 (open_cable 的 fd/定时等待) -> 同步跑数据面
// 会话主循环 -> 回池子前的 50ms 冷却. 数据面 run_session 本体仍是同步函数,
// 协程只负责把外层顺序流程写成线性代码; 不新增调度线程, 不引入三方运行时.
Task<void> server_worker(
    ControlLoop& loop, const TunnelArgs& args, const ga::crypto::Psk& psk,
    AcceptGate* gate, int wid,
    const std::shared_ptr<ga::wire::LinkBudget>& link_budget,
    ga::monitor::MonitorHub* monitor, bool* announce_wait,
    std::atomic<bool>* fatal) {
  while (!fatal->load(std::memory_order_relaxed)) {
    const ServeResult rc = co_await serve_one_client(
        loop, args, psk, gate, wid, link_budget, monitor, announce_wait);
    monitor->clear(static_cast<std::uint32_t>(wid));
    gate->release(wid);
    if (rc == ServeResult::kFatal) {
      fatal->store(true, std::memory_order_relaxed);
      break;
    }
    // 刚放掉对端的槽就立刻再抢同一个 SYN 没有意义; 给内核一点时间把
    // 上一会话的尾包收干净.
    co_await loop.sleep_ms(50);
  }
  co_return;
}

}  // namespace

int cmd_tunnel_server(int argc, char** argv, const char* build_rev) {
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
  ga::monitor::MonitorHub monitor_hub(
      ga::monitor::Role::kServer, static_cast<std::uint32_t>(args.workers),
      build_rev, std::min(args.stats_ms, args.log_ms), args.log_ms);
  ga::monitor::WatchServer watch_server;
  start_watch_socket(args, &monitor_hub, &watch_server);

  AcceptGate gate(args.workers);
  std::atomic<bool> fatal{false};
  std::vector<std::thread> workers;
  workers.reserve(static_cast<std::size_t>(args.workers));
  std::printf(
      "tunnel server: %d workers on %s:%u  proto ga/%u  per-session fec\n",
      args.workers, args.bind.c_str(), args.listen_port,
      static_cast<unsigned>(ga::crypto::kHandshakeVersion));
  if (args.relay) {
    std::printf(
        "  exit relay: %s / %s  per-flow sockets  dns=%s  flows<=%d  "
        "class=negotiated\n",
        args.relay_bind4.c_str(), args.relay_bind6.c_str(),
        args.relay_dns_prefer.c_str(), args.udp_max_flows);
    std::printf("  dns-servers: %s\n", args.dns_servers.c_str());
  }
  if (args.tcp) {
    char rate_buf[24];
    ga::fmt::bitrate(args.tcp_rate_kbps / 1000.0, rate_buf, sizeof(rate_buf));
    std::printf("  tcp proxy: max %d streams/session  idle %dms  rate %s%s\n",
                args.tcp_max_streams, args.tcp_idle_ms, rate_buf,
                args.tcp_rate_kbps > 0 ? "" : " (auto probe)");
  }
  std::printf(
      "  idle %dms  business-idle %dms  rekey %dms  flow-ttl %dms  "
      "probe-max %dKbps  stats %dms  log %dms  sim-loss %.1f%%\n",
      args.idle_ms, args.business_idle_ms, args.rekey_ms, args.flow_ttl_ms,
      args.probe_max_kbps, args.stats_ms, args.log_ms, args.sim_loss * 100.0);
  std::fflush(stdout);

  for (int i = 0; i < args.workers; ++i) {
    workers.emplace_back([&, i] {
      auto link_budget = std::make_shared<ga::wire::LinkBudget>();
      link_budget->configure(budget_config(args), steady_ns());
      bool announce_wait = true;
      ControlLoop loop;
      loop.run(server_worker(loop, args, psk, &gate, i, link_budget,
                             &monitor_hub, &announce_wait, &fatal));
    });
  }
  for (auto& t : workers) {
    t.join();
  }
  return fatal.load(std::memory_order_relaxed) ? 1 : 0;
}

}  // namespace ga::tunnel
