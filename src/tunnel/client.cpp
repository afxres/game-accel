#include "tunnel/client.h"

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
#include "net/dns_resolver.h"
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

using ga::cli::parse_socks5_spec;
using ga::cli::parse_tunnel_args;
using ga::cli::TunnelArgs;
using ga::cli::validate_tunnel_args;
using ga::net::kMaxDatagram;
using ga::util::ControlLoop;
using ga::util::steady_ms;
using ga::util::steady_ns;
using ga::util::Task;
using ga::util::WaitStatus;

// 客户端一次会话尝试的结局. 代理/映射模式下 kRetry 走进程内重连 (重新解析
// --peer, 重新握手, 重建线缆); 只有启动/配置类不可恢复错误才 kFatal 退进程.
enum class SessionEnd { kProbeDone, kRetry, kFatal };

namespace {

// 客户端一次进程生命周期. 本地入口/共享预算/重连退避跨重连保留; 单次连接
// 尝试的状态由 init_session_state 重置, run_session 保留主循环骨架, 其余
// 按握手/rekey/本地入口/采样/面板/收包分派拆成方法.
class TunnelClient {
 public:
  int run(int argc, char** argv, const char* build_rev);

 private:
  int setup_ingress();
  std::string flow_key(std::uint32_t ingress,
                       const sockaddr_storage& src) const;
  std::uint32_t flow_for(std::uint32_t ingress, const sockaddr_storage& src,
                         std::int64_t tns);
  Task<void> wait_for_local_request(ControlLoop& loop);
  Task<bool> resolve_peer_async(ControlLoop& loop, sockaddr_storage* out,
                                std::string* out_err);
  Task<ga::net::OpenStatus> open_cable_async(ControlLoop& loop,
                                             const ga::net::CableConfig& cfg,
                                             std::string* out_err);
  Task<int> control_flow(ControlLoop& loop);
  std::uint64_t next_init_ts_ns();

  void init_session_state();
  bool run_session();
  void handle_rekey_timers(double now, std::int64_t tns);
  void wait_for_events(double now, std::int64_t& tns, bool ping_due);
  void poll_local_socks5(std::int64_t tns);
  void poll_udp_forwards(std::int64_t tns);
  void poll_tcp_forwards(std::int64_t tns);
  void maybe_send_ping(std::int64_t tns, bool ping_due);
  void poll_tx(std::int64_t tns, bool fb_due);
  void poll_tcp_and_budget(std::int64_t tns);
  void sample_stats(std::int64_t tns);
  void print_panels(std::int64_t tns);
  enum class ProbeStep { kContinue, kBreakLoop, kExitFatal };
  ProbeStep send_timers_and_probe(double now, std::int64_t tns);
  bool check_timeouts(double now, std::int64_t tns);
  void record_echo(std::span<const std::uint8_t> frame, double now);
  enum class UpStatus { kNotReady, kSent, kTooBig };
  UpStatus forward_up(std::span<const std::uint8_t> payload,
                      std::int64_t tns_now, std::uint32_t flow_hint = 0);
  void deliver(std::span<const std::uint8_t> frame, double now);
  bool feed_rekey(std::span<const std::uint8_t> in, std::int64_t now_tns,
                  double now_d, bool* was_running);
  bool send_cable(std::span<const std::uint8_t> frame,
                  const sockaddr_storage& to, const char* what);
  void note_send_failure(const char* what, const std::string& detail);
  void note_deliver_failure(const char* what, int err_no);
  bool on_handshake_packet(std::span<const std::uint8_t> dg, std::int64_t tns);
  void maybe_promote(ga::crypto::Session* auth_sess, std::int64_t tns,
                     double now);
  void on_shard(const ga::crypto::OuterHeader& oh,
                std::span<const std::uint8_t> body,
                std::span<const std::uint8_t> dg, ga::crypto::Session* hit,
                std::int64_t tns, double now);
  void on_record(const ga::crypto::OuterHeader& oh,
                 std::span<const std::uint8_t> body,
                 std::span<const std::uint8_t> dg, ga::crypto::Session* hit,
                 std::int64_t tns, double now);
  void cleanup_and_report();

  struct ForwardIngress {
    sockaddr_storage target{};
    ga::net::UdpSocket sock;
  };
  struct TcpForwardIngress {
    sockaddr_storage target{};
    std::vector<std::uint8_t> target_env;
    ga::net::TcpListener listener;
  };
  struct GameFlow {
    sockaddr_storage src{};
    std::uint64_t last_ns = 0;
    std::uint32_t ingress = 0;  // 0 = SOCKS5 relay_sock, i+1 = forwards[i]
  };

  // 进程级状态 (跨重连保留).
  TunnelArgs args;
  ga::crypto::Psk psk{};
  ga::wire::FecParams fec_want;
  std::array<uint8_t, ga::crypto::kSessionOptLen> fec_opts{};
  ga::wire::FecParams fec_eff;
  bool fec_eff_known = false;
  ga::net::CableKind kind = ga::net::CableKind::kUdp;
  std::string err;
  std::unique_ptr<ga::proxy::Socks5Server> socks5;
  std::unique_ptr<ga::proxy::TcpStreamManager> tcp_mgr;
  std::uint64_t tcp_unexpected = 0;
  ga::net::UdpSocket relay_sock;
  std::uint8_t relay_cls = ga::fec::kClassCritical;
  std::vector<ForwardIngress> forwards;
  std::vector<TcpForwardIngress> tcp_forwards;
  std::uint64_t tcp_fwd_accepted = 0;
  std::uint64_t tcp_fwd_accept_fail = 0;
  bool local_ingress = false;
  std::unordered_map<std::uint32_t, GameFlow> game_flows;
  std::unordered_map<std::string, std::uint32_t> game_src_to_id;
  std::uint32_t next_flow_id = 1;
  std::uint64_t relay_up = 0;
  std::uint64_t relay_down = 0;
  std::uint64_t relay_bad = 0;
  std::uint64_t relay_truncated = 0;
  std::uint64_t relay_unknown = 0;
  std::uint64_t fwd_up = 0;
  std::uint64_t fwd_down = 0;
  std::uint64_t fwd_truncated = 0;
  std::uint64_t flow_expired = 0;
  std::uint64_t flow_evicted = 0;
  std::uint64_t deliver_failed = 0;
  ga::util::LogLimiter log_limit_;
  std::vector<uint8_t> flow_env;
  std::vector<uint8_t> game_out;
  std::array<uint8_t, kMaxDatagram> relay_buf{};
  std::shared_ptr<ga::wire::LinkBudget> link_budget;
  std::unique_ptr<ga::monitor::MonitorHub> monitor_hub;
  ga::monitor::WatchServer watch_server;
  int reconnect_backoff_ms = 0;
  bool prev_established = false;
  bool wait_for_traffic = false;
  std::uint64_t last_init_ts_ns = 0;

  // 单次连接尝试的状态.
  sockaddr_storage dst{};
  std::unique_ptr<ga::net::Cable> cable;
  std::unique_ptr<ga::crypto::Handshake> hs;
  std::vector<uint8_t> init;
  ga::crypto::SessionSet sessions;
  ga::crypto::Session* session = nullptr;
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
  std::int64_t rekey_grace_until = 0;
  std::unique_ptr<ga::wire::LayeredSender> tx;
  std::unique_ptr<ga::wire::BlockReceiver> rx;
  std::unique_ptr<ga::wire::RecordPacer> record_pacer;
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
  std::vector<ga::wire::OutFrame> shards;
  std::vector<std::vector<uint8_t>> records;
  std::vector<pollfd> poll_fds;
  std::array<uint8_t, kMaxDatagram> buf{};
  double t0 = 0.0;
  double next_init = 0.0;
  double next_send = 0.0;
  double deadline = 0.0;
  int seq = 0;
  int received = 0;
  bool established = false;
  bool forwarding_ready = false;
  std::vector<uint8_t> finish_msg;
  double next_finish = 0.0;
  double confirm_deadline = 0.0;
  std::uint64_t pings_sent = 0;
  std::uint64_t pongs_seen = 0;
  double cable_rtt_ms = -1.0;
  std::int64_t last_pong_ns = -1;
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
  std::int64_t rekey_period_ns = 0;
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
  std::uint8_t cls = ga::fec::kClassStream;
  bool skip_poll = false;
  SessionEnd end = SessionEnd::kProbeDone;
  bool on_demand = false;
  int rc = 0;
  int exit_code_ = 0;
};

int TunnelClient::setup_ingress() {
  // ── 本地 SOCKS5 代理 ──────────────────────────────────────────────────────
  //
  // TCP 监听只跑控制握手 (对端关闭即撤销关联), UDP socket 收游戏的 datagram
  // 并把回复送回, 端口就是 BND.PORT. 两者绑同一地址; 绑通配时 BND 由
  // Socks5Server 用控制连接本端地址回填 (见 socks5.cpp), 否则客户端会把
  // UDP 打到 0.0.0.0 而静默不通. 控制连接是本机 TCP, 从不进隧道, 多路复用
  // 只在载荷信封里.
  if (args.relay_class == "stream") {
    relay_cls = ga::fec::kClassStream;
  } else if (args.relay_class == "adaptive") {
    relay_cls = ga::fec::kAdaptiveMode;
  }

  // "有没有本地入口"取代原来的 "socks5 != nullptr": 静态映射既不发探测包,
  // 也只在有本地包时才有活干 — 那些 socket 现在直接进 poll 集合, 所以
  // "醒着才看得见"不再意味着"必须一直醒着".
  local_ingress = args.socks5_port != 0 || !args.udp_forwards.empty() ||
                  !args.tcp_forwards.empty();

  // 一条路径共享的速率预算: 客户端只有 --peer 一个对端, 进程级单例, 会话
  // 重连时保留上次估计; UDP stream 整形器和 TCP 管理器共用这一份.
  link_budget = std::make_shared<ga::wire::LinkBudget>();
  link_budget->configure(budget_config(args), steady_ns());

  if (args.tcp && (args.socks5_port != 0 || !args.tcp_forwards.empty())) {
    ga::proxy::TcpStreamManager::Config tcfg;
    tcfg.server = false;
    tcfg.max_streams = static_cast<std::size_t>(args.tcp_max_streams);
    tcfg.idle_timeout_ns =
        static_cast<std::int64_t>(args.tcp_idle_ms) * 1'000'000;
    tcfg.link_budget = link_budget;
    tcfg.log_tag = "client";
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
            tcp_mgr->on_local_connect(req.fd, req.target, steady_ns());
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

  return 0;
}

std::string TunnelClient::flow_key(std::uint32_t ingress,
                                   const sockaddr_storage& src) const {
  std::string key = std::to_string(ingress);
  key.push_back('|');
  key += ga::net::format_addr(src);
  return key;
}

std::uint32_t TunnelClient::flow_for(std::uint32_t ingress,
                                     const sockaddr_storage& src,
                                     std::int64_t tns) {
  const std::string key = flow_key(ingress, src);
  auto it = game_src_to_id.find(key);
  if (it != game_src_to_id.end()) {
    game_flows[it->second].last_ns = static_cast<std::uint64_t>(tns);
    return it->second;
  }
  if (game_flows.size() >= static_cast<std::size_t>(args.udp_max_flows)) {
    // 所有流 (含静态映射) 一视同仁按 LRU 淘汰; 被淘汰后同一本地源的下个包
    // 会重建新流, 出口源端口随之变化.
    auto victim = ga::net::lru_victim(
        game_flows.begin(), game_flows.end(),
        [](const auto& entry) { return entry.second.last_ns; });
    game_src_to_id.erase(flow_key(victim->second.ingress, victim->second.src));
    game_flows.erase(victim);
    ++flow_evicted;
    const ga::util::LogLimiter::Result res = log_limit_.allow("udp-evict", tns);
    if (res.emit) {
      std::printf(
          "[client] udp flow table full (max %d), evicting least recently "
          "used flow%s\n",
          args.udp_max_flows,
          ga::util::suppressed_suffix(res.suppressed).c_str());
      std::fflush(stdout);
    }
  }
  // 0 保留给"没有流"; 其余 32 位都是普通流 ID. 长时间高频换源把计数推过
  // 2^32 时回绕, 跳过 0 和仍在表里的 ID.
  std::uint32_t id = next_flow_id;
  for (;;) {
    if (id == 0) {
      id = 1;
    }
    if (game_flows.find(id) == game_flows.end()) {
      break;
    }
    ++id;
  }
  next_flow_id = id + 1;
  game_flows.emplace(id,
                     GameFlow{src, static_cast<std::uint64_t>(tns), ingress});
  game_src_to_id.emplace(key, id);
  return id;
}

Task<void> TunnelClient::wait_for_local_request(ControlLoop& loop) {
  // 业务闲时断开之后的状态: 不主动建链, 等本地入口出现第一个 datagram.
  // SOCKS5 控制连接照常服务 (游戏先 ASSOCIATE 再发 UDP); 真正触发建链的是
  // relay_sock / 静态映射上的可读事件. 等待期间一个字节都不发, 触发连接的那
  // 个包留在内核接收缓冲里 (主循环在 established 之前不读入口), 握手完成后
  // 原样送出 — 所以按需重连不会丢第一个包.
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
      co_return;  // 没有本地入口 (理论上到不了): 别在这里空转
    }
    if (socks5 != nullptr) {
      socks5->append_pollfds(&fds);
    }
    if (fds.empty()) {
      co_return;
    }
    const WaitStatus waited =
        co_await loop.await_poll(&fds, ga::util::kNoDeadlineNs);
    if (waited != WaitStatus::kReady) {
      co_return;
    }
    if (socks5 != nullptr) {
      socks5->poll(steady_ns());
    }
    if (tcp_mgr != nullptr && tcp_mgr->has_pending_open()) {
      std::printf("local TCP CONNECT; reconnecting\n");
      std::fflush(stdout);
      co_return;
    }
    for (std::size_t i = 0; i < udp_count; ++i) {
      if ((fds[i].revents & POLLIN) != 0) {
        std::printf("local traffic; reconnecting\n");
        std::fflush(stdout);
        co_return;
      }
    }
  }
}

Task<bool> TunnelClient::resolve_peer_async(ControlLoop& loop,
                                            sockaddr_storage* out,
                                            std::string* out_err) {
  ga::net::PeerResolver resolver(
      args.peer, args.listen_port != 0 ? args.listen_port : 4042,
      args.dns_servers);
  auto status = resolver.start(steady_ns());
  while (status == ga::net::PeerResolver::Status::kPending) {
    std::vector<pollfd> fds;
    resolver.append_pollfds(&fds);
    const std::int64_t now = steady_ns();
    const std::int64_t max_slice =
        now + static_cast<std::int64_t>(kMaxIdleWaitMs) * 1'000'000LL;
    const std::int64_t wait_deadline =
        std::min(resolver.next_deadline_ns(now), max_slice);
    const WaitStatus waited = co_await loop.await_poll(&fds, wait_deadline);
    if (waited == WaitStatus::kCancelled) {
      if (out_err != nullptr) {
        *out_err = "cancelled";
      }
      co_return false;
    }
    const std::int64_t after = steady_ns();
    resolver.process_poll(fds, after);
    status = resolver.finish();
  }
  if (status != ga::net::PeerResolver::Status::kOk) {
    if (out_err != nullptr) {
      *out_err = resolver.error();
    }
    co_return false;
  }
  *out = resolver.addr();
  co_return true;
}

bool TunnelClient::send_cable(std::span<const std::uint8_t> frame,
                              const sockaddr_storage& to, const char* what) {
  err.clear();
  const bool ok = cable->send(frame, to, &err);
  if (!ok && !err.empty()) {
    note_send_failure(what, err);
  }
  return ok;
}

void TunnelClient::note_send_failure(const char* what,
                                     const std::string& detail) {
  const ga::util::LogLimiter::Result res =
      log_limit_.allow(std::string("cable:") + what, steady_ns());
  if (!res.emit) {
    return;
  }
  std::printf("[client] cable send failed (%s): %s%s\n", what,
              ga::util::log_field(detail).c_str(),
              ga::util::suppressed_suffix(res.suppressed).c_str());
  std::fflush(stdout);
}

void TunnelClient::note_deliver_failure(const char* what, int err_no) {
  ++deliver_failed;
  const ga::util::LogLimiter::Result res = log_limit_.allow(
      std::string("deliver:") + what + ":" + std::to_string(err_no),
      steady_ns());
  if (!res.emit) {
    return;
  }
  std::printf("[client] local delivery failed (%s): errno=%d %s%s\n", what,
              err_no, std::strerror(err_no),
              ga::util::suppressed_suffix(res.suppressed).c_str());
  std::fflush(stdout);
}

Task<ga::net::OpenStatus> TunnelClient::open_cable_async(
    ControlLoop& loop, const ga::net::CableConfig& cfg, std::string* out_err) {
  cable = ga::net::make_cable(cfg.kind);
  ga::net::OpenStatus opened = cable->begin_open(cfg, out_err);
  while (opened == ga::net::OpenStatus::kInProgress) {
    std::vector<pollfd> fds;
    poll_add(&fds, cable->fd());
    const WaitStatus waited =
        co_await loop.await_poll(&fds, cable->next_open_deadline_ns());
    if (waited == WaitStatus::kCancelled) {
      co_return ga::net::OpenStatus::kNoPeer;
    }
    opened = cable->step_open(out_err);
  }
  co_return opened;
}

std::uint64_t TunnelClient::next_init_ts_ns() {
  const auto now = static_cast<std::uint64_t>(steady_ns());
  last_init_ts_ns = now > last_init_ts_ns ? now : last_init_ts_ns + 1;
  return last_init_ts_ns;
}

void TunnelClient::init_session_state() {
  sessions.reset();
  session = nullptr;
  // rekey 只由发起方 (客户端) 触发. 服务端只负责响应 — 两端同时发起会在
  // 对端各自 stage 一份新代, 提升顺序无法协调, 而收益是零.
  rekey_hs.reset();
  rekey_init.clear();
  rekey_finish.clear();
  rekey_next_send = 0.0;
  rekey_confirm_deadline = 0.0;
  rekey_started_ms = 0.0;
  next_rekey_ns = 0;
  rekey_starts = 0;
  rekey_done = 0;
  rekey_fallbacks = 0;
  // 提升后的宽限期: 对端可能还在重发 RESP / FINISH, 它们解不开是正常的.
  rekey_grace_until = 0;
  tx.reset();
  rx.reset();
  record_pacer.reset();
  sent_at.fill(0.0);
  rtt_ms.fill(0.0);
  echoed.fill(false);
  reply.clear();
  plain.clear();
  sealed.clear();
  fb_scratch.clear();
  ping_scratch.clear();
  framed.clear();
  whole.clear();
  shards.clear();
  records.clear();
  // 每轮重建的 poll 集合 (线缆, 本地入口, SOCKS5 控制连接).
  poll_fds.clear();
  // 同上: 片 (块模式) 或记录 (直通模式), 都装得进 1500.
  buf.fill(0);

  t0 = steady_ms();
  next_init = t0;
  next_send = t0;
  deadline = t0 + static_cast<double>(args.timeout_ms);
  seq = 0;
  received = 0;
  established = false;
  // 业务包能不能开始走: 密钥在收到 RESP 时就齐了, FINISH 发出后服务端就会
  // 装会话, 而线缆保序 — 所以不必等服务端回第一帧认证过的包才开始发.
  // "等确认"只该决定什么时候算握手真的完成, 不该让本地第一个包多等一个
  // 往返 (实测冷启动里这就是 100-130ms).
  forwarding_ready = false;
  // 握手的最后一帧 (FINISH) 是"发出即算完成"的; 对端没收到时, 它会静默丢弃
  // 我们所有数据帧, 而客户端还以为会话健在, 直到 --idle-ms (默认 15s) 才发现.
  // 所以 FINISH 在收到第一帧认证过的对端帧之前要重发; 3 秒还等不到就重连.
  finish_msg.clear();
  next_finish = 0.0;
  confirm_deadline = 0.0;
  pings_sent = 0;
  pongs_seen = 0;
  cable_rtt_ms = -1.0;
  last_pong_ns = -1;

  sim = LinkSim(args.sim_loss);
  // 面板只在统计真的动了才打. 空闲时每周期刷两行, 会把真正值得看的
  // 丢包那几行淹掉 — "时时观察"不等于一直刷屏.
  last_panel_blocks = 0;
  last_panel_rx_shards = 0;
  link_win = LinkWindow{};
  rtt_mdev.configure(args.log_ms);
  frame_loss = PeerFrameLoss{};
  peer_obs = PeerObservation{};
  // 采样周期取 stats_ms 与 log_ms 的较小值 (理由见服务端同名注释).
  sample_ms = std::min(args.stats_ms, args.log_ms);
  link_win.configure(sample_ms, args.log_ms);
  link_metrics = LinkMetrics{};
  t0_ns = steady_ns();
  fb_period_ns = static_cast<std::int64_t>(args.fb_ms) * 1'000'000;
  stats_period_ns = static_cast<std::int64_t>(sample_ms) * 1'000'000;
  log_period_ns = static_cast<std::int64_t>(args.log_ms) * 1'000'000;
  // 0 = 关闭. 负值/过小由 cli 校验拦住.
  rekey_period_ns = static_cast<std::int64_t>(args.rekey_ms) * 1'000'000;
  next_fb_ns = t0_ns + fb_period_ns;
  next_stats_ns = t0_ns + stats_period_ns;
  next_log_ns = t0_ns + log_period_ns;
  local_udp_tx_bytes = 0;
  local_udp_rx_bytes = 0;
  prev_udp_tx_bytes = 0;
  prev_udp_rx_bytes = 0;
  prev_tcp_tx_bytes = tcp_mgr != nullptr ? tcp_mgr->stats().tx_data_bytes : 0;
  prev_tcp_rx_bytes = tcp_mgr != nullptr ? tcp_mgr->stats().rx_data_bytes : 0;
  proto_rate_t0_ns = t0_ns;
  proto_rates = ProtoRates{};
  // t0 基线样本: 第一次日志周期到点时窗口正好覆盖完整 log_ms.
  update_link_metrics(tx.get(), &link_win, 0, 0, -1.0, cable->tx_ip_bytes(),
                      cable->rx_ip_bytes(), t0_ns, &link_metrics);
  // PING 与反馈, 面板同在主循环顶部按时钟发. 放在 recv 超时分支里会被
  // 线缆的收包节奏绑住: 旧实现块模式下 recv 周期很短, PING 混在里面发,
  // 一旦线缆层在忙乱序段, PING 就永远发不出去 — 而它本该是独立于
  // 流量的定时控制帧.
  // 整形器打开后改成 10Hz (见 serve_one_client 的同一处注释).
  ping_period_ns = 1'000'000'000;
  next_ping_ns = t0_ns + ping_period_ns;
  // 最近一帧认证帧与业务帧的时刻. 前者是"对端还活着吗" (PING 每秒刷新它),
  // 后者是"这条隧道还有用吗" (PING/PONG/反馈/rekey 都不算). 两个窗口分开,
  // 所以健康但空载的隧道会在 --business-idle-ms 到点时主动断开重连.
  last_rx_ns = t0_ns;
  last_business_ns = t0_ns;
  cls = args.critical ? ga::fec::kClassCritical : ga::fec::kClassStream;
  skip_poll = false;
  end = SessionEnd::kProbeDone;
  on_demand = false;
  rc = 0;
  exit_code_ = 0;

  if (tcp_mgr != nullptr) {
    tcp_mgr->set_sender([this](std::span<const std::uint8_t> frame) {
      if (session == nullptr || !forwarding_ready) {
        return false;
      }
      sealed.clear();
      if (!session->seal_as(ga::crypto::kRecordStream, frame, &sealed)) {
        return false;
      }
      const bool sent = send_cable(sealed, dst, "tcp");
      if (sent && link_budget != nullptr) {
        link_budget->note_wire_bytes(ga::wire::LinkTrafficClass::kTcp,
                                     sealed.size());
      }
      return sent;
    });
  }

  std::printf("tunnel client: %s  proto ga/%u  %s\n", cable->describe().c_str(),
              static_cast<unsigned>(ga::crypto::kHandshakeVersion),
              args.fec ? "fec requested" : "passthrough");
  std::printf("  dns-servers: %s\n", args.dns_servers.c_str());
  std::printf(
      "  idle %dms  business-idle %dms  rekey %dms  flow-ttl %dms  "
      "udp-max-flows %d  timeout %dms  probe-max %dKbps\n",
      args.idle_ms, args.business_idle_ms, args.rekey_ms, args.flow_ttl_ms,
      args.udp_max_flows, args.timeout_ms, args.probe_max_kbps);
  std::printf("  feedback %dms  stats %dms  log %dms  sim-loss %.1f%%\n",
              args.fb_ms, args.stats_ms, args.log_ms, args.sim_loss * 100.0);
  if (args.fec) {
    std::printf(
        "  fec request: k=%d max_m=%d shard_max=%d interleave=%d class=%s "
        "target=%.4g%% crit_gap=%dms\n",
        args.fec_k, args.fec_m, args.shard_max, args.interleave,
        args.relay_class.c_str(), args.fec_target_pct, args.crit_gap_ms);
  }
  std::fflush(stdout);
}

void TunnelClient::record_echo(std::span<const std::uint8_t> frame,
                               double now) {
  const std::string_view text(reinterpret_cast<const char*>(frame.data()),
                              frame.size());
  const std::size_t prefix_len = std::strlen(kPingPrefix);
  if (text.size() <= prefix_len || text.substr(0, prefix_len) != kPingPrefix) {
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
}

TunnelClient::UpStatus TunnelClient::forward_up(
    std::span<const std::uint8_t> payload, std::int64_t tns_now,
    std::uint32_t flow_hint) {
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
  if (record_pacer == nullptr) {
    if (sim.drop()) {
      return UpStatus::kNotReady;
    }
    send_cable(sealed, dst, "record");
    return UpStatus::kSent;
  }
  // 直通模式也把已经封好的记录帧交给同一份发送整形: 线缆上仍然是一包一帧,
  // 但密集流和 `probe R`/TCP 共享预算, 不再绕过 LinkBudget.
  record_pacer->submit(std::move(sealed), flow_hint, tns_now);
  return UpStatus::kSent;
}

void TunnelClient::deliver(std::span<const std::uint8_t> frame, double now) {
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
    // 流已被淘汰, 回包来晚了.
    // 丢比"猜一个游戏进程"安全 — 猜错会把 A
    // 的回显送给 B,
    // 而两边都只会觉得游戏偶尔抽一下.
    ++relay_unknown;
    return;
  }
  // 回包也算活跃. 只按上行时间判空闲的话, 一条"目标在推, 客户端不回"的流会被
  // TTL 误杀, 而它恰恰是仍在工作的流.
  fit->second.last_ns = static_cast<std::uint64_t>(steady_ns());
  if (fit->second.ingress != 0) {
    const std::size_t idx = static_cast<std::size_t>(fit->second.ingress - 1);
    if (idx >= forwards.size()) {
      ++relay_bad;
      return;
    }
    // 静态映射的应用不是 SOCKS5 客户端: 只回
    // data, 不补 RSV/FRAG, 也不带地址.
    // 补错了不会报错, 只是应用侧全丢.
    if (forwards[idx].sock.send(fe.env.data, fit->second.src) >= 0) {
      ++fwd_down;
      local_udp_rx_bytes += fe.env.data.size();
    } else {
      note_deliver_failure("forward", errno);
    }
    return;
  }
  // 剥掉 4 字节流 ID 后,
  // 剩下的就是一条地道信封: 只差 RSV/FRAG 三个
  // 零字节. 原样补上即可, 不重新编码 —
  // 否则域名/地址族会在翻译里走样.
  game_out.clear();
  game_out.push_back(0);
  game_out.push_back(0);
  game_out.push_back(0);
  game_out.insert(game_out.end(), frame.begin() + ga::proxy::kFlowIdSize,
                  frame.end());
  if (relay_sock.send(game_out, fit->second.src) >= 0) {
    ++relay_down;
    local_udp_rx_bytes += fe.env.data.size();
  } else {
    note_deliver_failure("socks5", errno);
  }
}

bool TunnelClient::feed_rekey(std::span<const std::uint8_t> in,
                              std::int64_t now_tns, double now_d,
                              bool* was_running) {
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
    // 发起方不会收到 kReplay
    // (重放门只在响应方); 保守按已消费处理,
    // 不计外层头错误.
    return true;
  }
  if (step == ga::crypto::Step::kIgnored) {
    // 重放/被改的 RESP: 只忽略, 继续等真正的 RESP 或重传 INIT, 不把本轮 rekey
    // 直接打掉. 每个握手对象只报一次.
    if (confirm_fails == 0 && rekey_hs->key_confirm_failures() != 0) {
      std::fprintf(stderr,
                   "[rekey] %s (ignored, still "
                   "waiting)\n",
                   rekey_hs->error());
    }
    return false;
  }
  if (rekey_hs->done() &&
      !ga::wire::session_opts_all_zero(rekey_hs->peer_opts())) {
    // 对端回了非零选项: rekey 不允许改 FEC 配置, 这一代不能 stage, 也不必把
    // FINISH 发回去.
    std::fprintf(stderr,
                 "[rekey] server echoed "
                 "non-zero session options\n");
    rekey_hs->wipe();
    rekey_hs.reset();
    ++rekey_fallbacks;
    next_rekey_ns = now_tns + 5'000'000'000;
    return true;
  }
  if (!rep.empty()) {
    send_cable(rep, dst, "rekey-resp");
  }
  if (rekey_hs->done()) {
    sessions.stage(std::make_unique<ga::crypto::Session>(
        ga::crypto::Role::kInitiator, rekey_hs->keys()));
    // FINISH 留一份用于重发;
    // 真正让服务端切换的是紧接着这一个 PING.
    rekey_finish = rep;
    rekey_hs->wipe();
    rekey_hs.reset();
    rekey_confirm_deadline = now_d + 3000.0;
    rekey_next_send = now_d + retry_jitter_ms(150.0, 400.0);
    // seq = 0: 这是 rekey 确认帧, 不是周期采样,
    // 不进心跳丢包统计.
    err.clear();
    send_ping(*cable, dst, sessions.staged(),
              make_probe(0, now_tns, *cable, link_metrics), &ping_scratch,
              &err);
    if (!err.empty()) {
      note_send_failure("rekey-ping", err);
    }
  }
  return true;
}

void TunnelClient::handle_rekey_timers(double now, std::int64_t tns) {
  // ── rekey: 发起 / 重传 / 确认超时
  // ─────────────────────────────────────
  //
  // 只有发起方驱动这件事.
  // 首次握手尚未确认时不发起:
  // 两轮握手会争同一组变量,
  // 而它们要表达的状态完全不同.
  if (session != nullptr && args.rekey_ms > 0) {
    if (established && rekey_hs == nullptr && !sessions.has_staged() &&
        tns >= next_rekey_ns) {
      rekey_hs = std::make_unique<ga::crypto::Handshake>(
          ga::crypto::Role::kInitiator, psk, 0);
      if (!rekey_hs->begin(&rekey_init, next_init_ts_ns())) {
        std::fprintf(stderr, "[rekey] begin failed: %s\n", rekey_hs->error());
        rekey_hs.reset();
        next_rekey_ns = tns + 5'000'000'000;
      } else {
        send_cable(rekey_init, dst, "rekey-init");
        rekey_next_send = now + retry_jitter_ms(150.0, 400.0);
        rekey_started_ms = now;
        ++rekey_starts;
        std::printf(
            "[rekey] starting a new "
            "generation\n");
        std::fflush(stdout);
      }
    }
    if (rekey_hs != nullptr && now >= rekey_next_send) {
      // INIT 重发: 字节不变, 时刻抖动 —
      // 与首次握手同一个理由.
      send_cable(rekey_init, dst, "rekey-init");
      rekey_next_send = now + retry_jitter_ms(150.0, 400.0);
    }
    if (sessions.has_staged()) {
      if (now >= rekey_next_send) {
        // FINISH 与 PING 一起重发. PING 才是让服务端提升的那一帧: FINISH
        // 只让握手状态机走到 done, 不产生任何回包, 丢一次就要干等 3 秒确认超时.
        if (!rekey_finish.empty()) {
          send_cable(rekey_finish, dst, "rekey-finish");
        }
        const std::int64_t ptns = steady_ns();
        err.clear();
        send_ping(*cable, dst, sessions.staged(),
                  make_probe(0, ptns, *cable, link_metrics), &ping_scratch,
                  &err);
        if (!err.empty()) {
          note_send_failure("rekey-ping", err);
        }
        rekey_next_send = now + retry_jitter_ms(150.0, 400.0);
      }
      if (now >= rekey_confirm_deadline) {
        sessions.drop_staged();
        rekey_finish.clear();
        ++rekey_fallbacks;
        next_rekey_ns = tns + 5'000'000'000;
        std::printf(
            "[rekey] not confirmed, keeping "
            "the old generation\n");
        std::fflush(stdout);
      }
    }
  }
}

void TunnelClient::wait_for_events(double now, std::int64_t& tns,
                                   bool ping_due) {
  // 等事件: 线缆 + 本地入口 (SOCKS5 的 BND
  // socket, 各静态映射)+ SOCKS5 控制连接.
  // 以前本地入口靠 1ms 的 recv
  // 超时保证"本地包尽快被看见", 代价是空闲时
  // 1000 次/秒空转; 现在有包就醒, 没包就睡.
  if (skip_poll) {
    skip_poll = false;
    tns = steady_ns();
  } else {
    poll_fds.clear();
    poll_add(&poll_fds, cable->fd());
    // 本地 UDP 入口只在会话已建立时进 poll:
    // 未建立时我们不读它们 (见下面的 gate),
    // 若仍放进来, poll 会因"一直可读"立刻返回,
    // 主循环空转.
    if (established) {
      poll_add(&poll_fds, relay_sock.fd());
      for (const auto& f : forwards) {
        poll_add(&poll_fds, f.sock.fd());
      }
    }
    // TCP listener 在握手密钥就绪后才进 poll:
    // 之前 accept 了也只能建 kOpening 流等 OPEN
    // 重发, 而可读的 listener 会让 poll
    // 立刻返回.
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
    if (record_pacer != nullptr) {
      wait_until = earlier(wait_until, record_pacer->next_deadline_ns(tns));
    }
    if (tcp_mgr != nullptr) {
      wait_until = earlier(wait_until, tcp_mgr->next_deadline_ns(tns));
    }
    // rekey 的两个死线: 重传时刻 (INIT /
    // FINISH+PING) 与确认超时. 不参与
    // 取最早的话,
    // 它们只能等下一个定时周期才被推进,
    // 而那个粒度是秒.
    if (session != nullptr && args.rekey_ms > 0) {
      if (rekey_hs != nullptr || sessions.has_staged()) {
        wait_until =
            earlier(wait_until, ms_to_deadline(rekey_next_send - now, tns));
      }
      if (sessions.has_staged()) {
        wait_until = earlier(wait_until,
                             ms_to_deadline(rekey_confirm_deadline - now, tns));
      } else if (established && rekey_hs == nullptr) {
        wait_until = earlier(wait_until, next_rekey_ns);
      }
    }
    wait_until = earlier(wait_until, cable->next_timer_ns());
    // 到期动作必须在这次 poll 里就做掉,
    // 不能被线缆的延迟 ACK 定时器拖住: 它最长
    // 100ms, 而"会话刚建好, 立刻
    // PING"是握手确认的唯一触发点 — 睡到 ACK
    // 到点再发 PING, 握手就白多 100ms.
    if (ping_due && session != nullptr) {
      wait_until = tns;
    }
    if (session == nullptr) {
      // 握手重传与整体超时. 它们还是 double
      // 毫秒 (重传要带抖动), 换算成
      // 绝对纳秒才能和别的死线取最早 — 负数由
      // wait_ms_until 夹到 0.
      wait_until = earlier(wait_until, ms_to_deadline(next_init - now, tns));
    }
    if (!established) {
      wait_until = earlier(wait_until, ms_to_deadline(deadline - now, tns));
      if (session != nullptr) {
        wait_until =
            earlier(wait_until, ms_to_deadline(next_finish - now, tns));
        wait_until =
            earlier(wait_until, ms_to_deadline(confirm_deadline - now, tns));
      }
    } else if (!local_ingress) {
      // 探测模式: 收不齐就到点收工;
      // 下一次发送也是一个死线 (发完以后
      // next_send 停在过去,
      // 所以只有"还有包要发"时它才参与).
      wait_until = earlier(wait_until, ms_to_deadline(deadline - now, tns));
      if (seq < args.count) {
        wait_until = earlier(wait_until, ms_to_deadline(next_send - now, tns));
      }
    } else {
      // 代理/映射模式: --timeout-ms 没有意义, 唯一的退出条件是链路静默超过
      // --idle-ms (判据与服务端同一套). 这里必须显式转成 int64 — `(args.idle_ms
      // + 1) * 1'000'000` 是两个 int 相乘, 30s 就溢出了, 死线会落到过去, 于是
      // poll 恒 0 超时 (空转), 症状和这次要修的 CPU 问题一模一样.
      wait_until =
          earlier(wait_until,
                  last_rx_ns + (static_cast<std::int64_t>(args.idle_ms) + 1) *
                                   1'000'000);
      // 业务闲时同样要参与取最早死线:
      // 否则它只能等下一个 PING 周期才被看见,
      // 而那个粒度是一秒 (这里只是省一次空转,
      // 判据本身在循环顶部).
      if (args.business_idle_ms > 0) {
        wait_until =
            earlier(wait_until,
                    last_business_ns +
                        (static_cast<std::int64_t>(args.business_idle_ms) + 1) *
                            1'000'000);
      }
    }
    wait_events(&poll_fds, wait_until, tns);
    // 和服务端主循环同一个理由: 睡前取的 tns
    // 不能用来给 PING 打时间戳, 也不能
    // 用来判块层 flush. 直通模式下 poll
    // 会睡到下一个 PING, 用它算出来的 rtt
    // 稳定地比 ICMP 多出 150~250ms,
    // 看起来像"线路问题".
    tns = steady_ns();
  }  // !skip_poll
}

void TunnelClient::poll_local_socks5(std::int64_t tns) {
  // ── SOCKS5: 控制连接 + 游戏 datagram
  // ─────────────────────────────────────
  //
  // 必须先于 tx->poll:
  // 这一轮收进来的包能在同一轮发出去,
  // 否则每个游戏包都要白等一整轮 (块模式攒批死线,
  // 直通模式下一个事件/兜底 250ms).
  if (socks5 != nullptr) {
    socks5->poll(tns);
    // 会话没建立起来时不要把 datagram
    // 从内核缓冲里读出来: 那只会被 forward_up
    // 判成 kNotReady 丢掉. 让它排着,
    // 握手一完成就原样送出去 — 按需重连时,
    // 触发连接的那第一个包因此不会丢.
    if (forwarding_ready) {
      // 每轮上限 64 个. 游戏包是稀疏的 (60pps 就算高的), 这个上限只在
      // "本地某个程序灌 burst" 时起作用 — 那时候我们宁可丢本地包也不拖住主循环,
      // 因为主循环里还挂着 FEC 与探活.
      for (int i = 0; i < 64; ++i) {
        sockaddr_storage src{};
        const ssize_t n = relay_sock.recv(relay_buf, &src, 0, MSG_TRUNC);
        if (n <= 0) {
          break;
        }
        // 游戏/应用往 BND 端口塞了个超过
        // kMaxDatagram 的 datagram (SOCK_DGRAM
        // 下应用完全可以发到 64 KB).
        // 截断后转发出去, 对端只会
        // 看到认证失败,
        // 而游戏侧的表现是"偶尔抽一下"—
        // 所以这里只丢不转, 并且计数.
        if (static_cast<std::size_t>(n) > relay_buf.size()) {
          ++relay_truncated;
          continue;
        }
        const auto dg2 = std::span<const uint8_t>(relay_buf.data(),
                                                  static_cast<std::size_t>(n));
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
        // 请求里那个 DST 字段常常是 0.0.0.0:0 (客户端此时还不知道自己的源端口).
        // 以实到源地址为准并每包刷新 — 游戏重启换端口会自动拿到一条新流.
        const std::uint32_t fid = flow_for(0, src, tns);
        ga::proxy::write_flow_prefix(fid, env_view, &flow_env);
        // 计数放在真正交给线缆之后:
        // 握手还没完成时收下的包是被丢掉的,
        // 把它算进"上行"会让"上 20 / 下
        // 0"这种形态失去诊断价值.
        const UpStatus st = forward_up(flow_env, tns, fid);
        if (st == UpStatus::kSent) {
          ++relay_up;
          local_udp_tx_bytes += pe.data.size();
          last_business_ns = tns;
        } else if (st == UpStatus::kTooBig) {
          // 超过记录层单帧上限 (kMaxPlainLen)
          // 的包 seal 会拒, 必须计数, 否则"上 0
          // 下 0 而 flow 有 1
          // 条"这种形态没有任何解释.
          ++relay_truncated;
        }
      }
    }
  }
}

void TunnelClient::poll_udp_forwards(std::int64_t tns) {
  // 静态映射入口. 和 SOCKS5 同一个顺序 (先于
  // tx->poll), 也同一个每轮上限; 一个入口灌
  // burst 时宁可丢本地包, 也不拖住挂在这轮里的
  // FEC 与探活. 和上面的 SOCKS5 一样,
  // 会话还不可用时先不读: 让包留在内核缓冲里.
  if (forwarding_ready) {
    for (std::size_t mi = 0; mi < forwards.size(); ++mi) {
      const auto ingress_id = static_cast<std::uint32_t>(mi + 1);
      for (int i = 0; i < 64; ++i) {
        sockaddr_storage src{};
        const ssize_t n = forwards[mi].sock.recv(relay_buf, &src, 0, MSG_TRUNC);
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
        // 目标由映射固定; 静态映射流与动态流使用同一套流 ID 与 LRU 规则.
        if (!ga::proxy::write_flow_envelope(fid, forwards[mi].target, payload,
                                            &flow_env)) {
          ++relay_bad;
          continue;
        }
        const UpStatus st = forward_up(flow_env, tns, fid);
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
}

void TunnelClient::poll_tcp_forwards(std::int64_t tns) {
  // 静态 TCP 映射入口: accept 到的每条连接是一条独立流. 每轮每映射上限 64 个,
  // 防止本地连接风暴把主循环钉在 accept 上; 流表满由 TcpStreamManager 拒绝 (计
  // rejected_full, 直接关 fd).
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
}

void TunnelClient::maybe_send_ping(std::int64_t tns, bool ping_due) {
  // 探活独立于块层: 即使 tx 为空 (直通模式)
  // 也要发. 直通模式下这是唯一
  // 能看见链路丢包的往返证据.
  if (ping_due && session != nullptr) {
    err.clear();
    ++pings_sent;
    send_ping(*cable, dst, session,
              make_probe(pings_sent, tns, *cable, link_metrics), &ping_scratch,
              &err);
    if (!err.empty()) {
      note_send_failure("ping", err);
    }
  }
}

void TunnelClient::poll_tx(std::int64_t tns, bool fb_due) {
  // 与 server 同一个顺序: 先放片, 发反馈,
  // 打面板, 再进阻塞 recv.
  if (tx != nullptr) {
    shards.clear();
    tx->poll_tagged(tns, &shards);
    if (!shards.empty()) {
      err.clear();
      send_shards(*cable, dst, shards, *tx, &sim, &err);
      if (!err.empty()) {
        note_send_failure("shards", err);
      }
    }
    if (fb_due && rx != nullptr) {
      err.clear();
      send_feedback(*cable, dst, session, rx.get(), tx->sent_through_stream(),
                    tx->sent_through_critical(), tns, &fb_scratch, &err);
      if (!err.empty()) {
        note_send_failure("feedback", err);
      }
    }
  }
  if (record_pacer != nullptr) {
    records.clear();
    record_pacer->poll(tns, &records);
    err.clear();
    send_frames(*cable, dst, records, &sim, &err);
    if (!err.empty()) {
      note_send_failure("frames", err);
    }
  }
}

void TunnelClient::poll_tcp_and_budget(std::int64_t tns) {
  if (tcp_mgr != nullptr) {
    double floss = 0.0;
    tcp_mgr->set_floss(frame_loss.loss(tns, &floss) ? floss : -1.0);
    tcp_mgr->poll(tns);
  }
  if (link_budget != nullptr) {
    link_budget->tick(tns);
  }
}

void TunnelClient::sample_stats(std::int64_t tns) {
  if (monitor_hub != nullptr) {
    monitor_hub->sample_resources(tns);
  }
  // 面板与块层解耦. 以前整段挂在 if (tx !=
  // nullptr) 里, 直通模式 (不开
  // --fec) 一句话都不打 — 那和"进程卡住"在
  // journal 里长得一模一样. 现在块统计仍只在
  // 块模式打, 线缆与中继计数两种模式都打;
  // PING/PONG 本来就不吃块层, RTT 照旧. 采样
  // (stats_ms 节拍) 与周期日志 (log_ms 节拍)
  // 分开, 理由同服务端.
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
  const double rtt_now_ms =
      rtt_is_fresh(tns, last_pong_ns) ? cable_rtt_ms : -1.0;
  LinkMetrics m;
  m.rtt_ms = rtt_now_ms;
  // 直通模式没有块层, 丢包只能靠心跳往返估 (见
  // update_link_metrics).
  update_link_metrics(tx.get(), &link_win, pings_sent, pongs_seen, rtt_now_ms,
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
  // 出方向丢包率只看底层数据帧, 贴标签比例再乘
  // kRetxScale, 口径见服务端同段注释.
  double outbound_loss = 0.0;
  if (args.retx_sim) {
    double p = 0.0;
    if (frame_loss.loss(tns, &p)) {
      outbound_loss = std::min(p, 0.50) * kRetxScale;
    }
  }
  cable->set_outbound_loss(outbound_loss);
  link_metrics = m;
  // 空闲回收留在采样周期 (理由见 flow_expired).
  // 删条目时必须同时删反向索引: 只删 game_flows 的话,
  // 下一次同源查表会命中一个不存在的 ID, operator[] 又会静默补一条全零的空条目.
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
        proto_rates, tns,
        record_pacer != nullptr ? &record_pacer->stats() : nullptr);
    ms.relay_flows = static_cast<std::uint32_t>(game_flows.size());
    ms.relay_max = static_cast<std::uint32_t>(args.udp_max_flows);
    ms.relay_up = relay_up;
    ms.relay_down = relay_down;
    ms.relay_bad = relay_bad;
    ms.relay_trunc = relay_truncated;
    ms.relay_expired = flow_expired;
    ms.relay_evicted = flow_evicted;
    ms.relay_deliverfail = deliver_failed;
    ms.relay_maps = static_cast<std::uint64_t>(forwards.size());
    ms.socks_assoc = socks5 != nullptr
                         ? static_cast<std::uint64_t>(socks5->associations())
                         : 0;
    ms.socks_conns = socks5 != nullptr
                         ? static_cast<std::uint64_t>(socks5->connections())
                         : 0;
    ms.socks_rejected =
        socks5 != nullptr ? static_cast<std::uint64_t>(socks5->rejected()) : 0;
    ms.socks_ctlbad = socks5 != nullptr
                          ? static_cast<std::uint64_t>(socks5->control_bad())
                          : 0;
    ms.socks_ka_ok = socks5 != nullptr ? socks5->keepalive_ok() : 0;
    ms.socks_ka_fail = socks5 != nullptr ? socks5->keepalive_fail() : 0;
    ms.relay_unknown = relay_unknown;
    ms.rx_outer_bad = sessions.rx_outer_bad();
    ms.tx_outer_pad = sessions.tx_outer_pad();
    ms.tcp_forward_maps = static_cast<std::uint64_t>(tcp_forwards.size());
    ms.tcp_forward_accepted = tcp_fwd_accepted;
    ms.tcp_forward_acceptfail = tcp_fwd_accept_fail;
    ms.rekey_a = rekey_starts;
    ms.rekey_b = rekey_done;
    ms.rekey_c = rekey_fallbacks;
    monitor_hub->publish(0, ms);
  }
}

void TunnelClient::print_panels(std::int64_t tns) {
  if (tx != nullptr) {
    const std::uint64_t blocks = tx->stream().stats().blocks;
    const std::uint64_t seen = rx->stats().rx_shards;
    if (blocks != last_panel_blocks || seen != last_panel_rx_shards) {
      print_block_panel("client", static_cast<double>(tns - t0_ns) / 1e9,
                        tx.get(), rx.get(), sim, tns);
      last_panel_blocks = blocks;
      last_panel_rx_shards = seen;
    }
  }  // tx != nullptr: 块面板到此为止,
     // 下面两种模式共用
  print_cable_panel("client", *cable, link_metrics, true);
  if (monitor_hub != nullptr &&
      monitor_hub->claim_proc_log(tns, log_period_ns)) {
    double cpu_pct = -1.0;
    std::uint64_t rss_bytes = 0;
    monitor_hub->proc_log_window(tns, &cpu_pct, &rss_bytes);
    print_proc_panel("client", cpu_pct, rss_bytes);
  }
  if (args.rekey_ms > 0) {
    std::printf(
        "[rekey] started %llu  promoted %llu  "
        "fallback %llu\n",
        static_cast<unsigned long long>(rekey_starts),
        static_cast<unsigned long long>(rekey_done),
        static_cast<unsigned long long>(rekey_fallbacks));
    std::fflush(stdout);
  }
  if (socks5 != nullptr) {
    // 关联数是"有几个应用真的在通过我上网"的证据. 它掉到 0 而上下行还在涨,
    // 说明有程序在用旧的关联 — SOCKS5 客户端不一定会重连.
    std::printf(
        "[socks5] assoc %d  conns %zu  reject %llu  ctlbad %llu  ka %llu/%llu  "
        "flows %zu  up %llu "
        " down %llu  bad %llu  "
        "trunc %llu  noflow %llu  outer %llu  "
        "pad %llu  expired %llu  evict %llu  deliverfail %llu\n",
        socks5->associations(), socks5->connections(),
        static_cast<unsigned long long>(socks5->rejected()),
        static_cast<unsigned long long>(socks5->control_bad()),
        static_cast<unsigned long long>(socks5->keepalive_ok()),
        static_cast<unsigned long long>(socks5->keepalive_fail()),
        game_flows.size(), static_cast<unsigned long long>(relay_up),
        static_cast<unsigned long long>(relay_down),
        static_cast<unsigned long long>(relay_bad),
        static_cast<unsigned long long>(relay_truncated),
        static_cast<unsigned long long>(relay_unknown),
        static_cast<unsigned long long>(sessions.rx_outer_bad()),
        static_cast<unsigned long long>(sessions.tx_outer_pad()),
        static_cast<unsigned long long>(flow_expired),
        static_cast<unsigned long long>(flow_evicted),
        static_cast<unsigned long long>(deliver_failed));
    std::fflush(stdout);
  }
  if (!forwards.empty()) {
    // 静态映射单独一行: 和 SOCKS5 混在一起时,
    // "哪条入口在丢包"答不了.
    std::printf(
        "[forward] maps %zu  flows %zu  up "
        "%llu  down %llu  trunc %llu  "
        "bad %llu  noflow %llu  "
        "expired %llu  evict %llu  deliverfail %llu\n",
        forwards.size(), game_flows.size(),
        static_cast<unsigned long long>(fwd_up),
        static_cast<unsigned long long>(fwd_down),
        static_cast<unsigned long long>(fwd_truncated),
        static_cast<unsigned long long>(relay_bad),
        static_cast<unsigned long long>(relay_unknown),
        static_cast<unsigned long long>(flow_expired),
        static_cast<unsigned long long>(flow_evicted),
        static_cast<unsigned long long>(deliver_failed));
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
    // 监听入口自己的账: tcp 面板的
    // open/fail/full 是连接级, 这里区分 accept
    // 失败 (fd/资源) 与映射条数. 流级失败仍看
    // [tcp].
    std::printf(
        "[tcp-forward] maps %zu  accepted %llu "
        " acceptfail %llu\n",
        tcp_forwards.size(), static_cast<unsigned long long>(tcp_fwd_accepted),
        static_cast<unsigned long long>(tcp_fwd_accept_fail));
    std::fflush(stdout);
  }
  if (link_budget != nullptr && link_budget->configured() &&
      (tx != nullptr || record_pacer != nullptr || tcp_mgr != nullptr)) {
    print_link_panel("client", *link_budget, tns,
                     record_pacer != nullptr ? &record_pacer->stats() : nullptr,
                     tcp_mgr != nullptr);
  }
}

TunnelClient::ProbeStep TunnelClient::send_timers_and_probe(double now,
                                                            std::int64_t tns) {
  if (session == nullptr && now >= next_init && now < deadline) {
    send_cable(init, dst, "init");
    // INIT 丢了就再来一次: 整轮重来,
    // 不复用旧状态. 时刻抖动, 字节不变.
    next_init = now + retry_jitter_ms(150.0, 400.0);
  }
  // FINISH 未被确认: 每 150-400ms 抖动重发一次. 对端在收到 FINISH
  // 之前会静默丢弃我们所有数据帧 — 不重发的话,
  // 客户端会带着一个"对端不存在"的会话一直等到 --idle-ms (默认 15s) 才发现,
  // 期间游戏流量全黑洞.
  if (session != nullptr && !established) {
    if (now >= next_finish) {
      if (!finish_msg.empty()) {
        send_cable(finish_msg, dst, "finish");
      }
      next_finish = now + retry_jitter_ms(150.0, 400.0);
    }
    if (now >= confirm_deadline) {
      std::fprintf(stderr,
                   "handshake not confirmed (no "
                   "authenticated frame)\n");
      // 探针模式保持原样退出 1;
      // 代理/映射模式换一条新连接重来.
      end = local_ingress ? SessionEnd::kRetry : SessionEnd::kFatal;
      return ProbeStep::kBreakLoop;
    }
  }
  // 代理/映射模式下不发探测包:
  // 这条隧道承载的是别人给的流量, 往里掺自己的
  // 合成包会同时污染两件事 —
  // 面板上的块统计变成"探测包的账", 以及
  // 服务端会把这些包原样回显
  // (它并不知道哪些帧是真实的).
  if (!local_ingress && established && seq < args.count && now >= next_send) {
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
        exit_code_ = 1;
        return ProbeStep::kExitFatal;
      }
      // 直通模式也过同一个丢包模拟器, 这样"开
      // FEC / 不开 FEC"能在同一条
      // 坏线上直接对照,
      // 而不是各跑一条不同的链路.
      if (!sim.drop()) {
        send_cable(sealed, dst, "probe");
      }
    }
    // 块模式下这是"交给 FEC"的时刻, RTT 因此包含攒批等待 — 那正是要量的延迟税,
    // 不是测量误差.
    sent_at[seq] = now;
    next_send = now + static_cast<double>(args.interval_ms);
    ++seq;
  }
  return ProbeStep::kContinue;
}

bool TunnelClient::check_timeouts(double now, std::int64_t tns) {
  if (!established && now >= deadline) {
    std::fprintf(stderr, "handshake timeout (%s)\n",
                 hs->error()[0] != '\0' ? hs->error() : "no response");
    end = local_ingress ? SessionEnd::kRetry : SessionEnd::kFatal;
    return false;
  }
  if (!local_ingress) {
    if (established && received >= args.count) {
      return false;
    }
    if (established && now >= deadline) {
      return false;  // 收不齐了,
                     // 下面把缺的按超时打印
    }
  } else if (forwarding_ready) {
    // 代理/映射模式下 --timeout-ms 没有意义:
    // 它从"跑多久的探测"变成了"一条
    // 应该一直开着的隧道". 两种断开条件,
    // 判据与服务端同一套: · --idle-ms: 对端失联
    // (最后一次认证帧到现在); ·
    // --business-idle-ms: 对端还活着,
    // 但很久没有业务帧了.
    const auto silent_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::nanoseconds(tns - last_rx_ns))
            .count();
    if (silent_ms > args.idle_ms) {
      std::printf(
          "link idle %.0f ms (last auth "
          "frame), reconnecting\n",
          static_cast<double>(silent_ms));
      end = SessionEnd::kRetry;
      return false;
    }
    if (args.business_idle_ms > 0) {
      const auto business_silent_ms =
          std::chrono::duration_cast<std::chrono::milliseconds>(
              std::chrono::nanoseconds(tns - last_business_ns))
              .count();
      if (business_silent_ms > args.business_idle_ms) {
        // 主动断开 = 释放对端的
        // worker/端口/流表; 但不再立刻连回来 —
        // 空载重连只是白花一次 DNS + 握手,
        // 还让对端一直有人占着 worker.
        std::printf(
            "business idle %.0f ms (no data "
            "frame), disconnecting; idle "
            "until local traffic\n",
            static_cast<double>(business_silent_ms));
        end = SessionEnd::kRetry;
        on_demand = true;
        return false;
      }
    }
  }
  return true;
}

bool TunnelClient::on_handshake_packet(std::span<const std::uint8_t> dg,
                                       std::int64_t tns) {
  const std::uint64_t confirm_fails = hs->key_confirm_failures();
  const auto step = hs->feed(dg, &reply);
  if (step == ga::crypto::Step::kFatal) {
    std::fprintf(stderr, "handshake failed: %s\n", hs->error());
    exit_code_ = 1;
    return false;
  }
  if (step == ga::crypto::Step::kIgnored || step == ga::crypto::Step::kReplay) {
    // 重放/被改的 RESP: 忽略并继续等,
    // 一个包不能把首次握手打掉.
    // 每个握手对象只报一次.
    if (confirm_fails == 0 && hs->key_confirm_failures() != 0) {
      std::fprintf(stderr,
                   "handshake: %s (ignored, "
                   "still waiting)\n",
                   hs->error());
    }
    return true;
  }
  if (!reply.empty()) {
    send_cable(reply, dst, "handshake");
  }
  if (hs->done()) {
    // 以 RESP 回显为准. 服务端可能把某一项夹小
    // (片长超线缆上限, 关键类 max_m>3 ...),
    // 按请求值建块层就等于发一组对端并不接受的参数.
    ga::wire::FecParams eff;
    if (ga::wire::decode_fec_params(hs->peer_opts(), &eff)) {
      if (eff.enabled) {
        if (eff.k != fec_want.k || eff.max_m != fec_want.max_m ||
            eff.shard_max != fec_want.shard_max ||
            eff.interleave != fec_want.interleave) {
          std::printf(
              "fec: server clamped params "
              "(k=%u max_m=%u shard_max=%zu "
              "interleave=%u)\n",
              static_cast<unsigned>(eff.k), static_cast<unsigned>(eff.max_m),
              eff.shard_max, static_cast<unsigned>(eff.interleave));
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
        ga::crypto::Role::kInitiator, hs->keys()));
    hs->wipe();
    session = sessions.current();
    if (fec_eff_known && fec_eff.enabled) {
      const ga::wire::BlockConfig stream_cfg =
          make_tunnel_block_config(fec_eff);
      tx = std::make_unique<ga::wire::LayeredSender>(
          session, stream_cfg,
          make_adaptive_critical_config(
              stream_cfg,
              static_cast<std::int64_t>(fec_eff.crit_gap_ms) * 1'000'000));
      tx->enable_pacing(ga::wire::PaceConfig{}, tns, link_budget);
      ping_period_ns = 100'000'000;
      rx = std::make_unique<ga::wire::BlockReceiver>(session, stream_cfg);
    } else if (local_ingress) {
      // 直通: 只有记录层帧, 但中继 UDP 仍经同一套发送整形/共享预算.
      record_pacer = std::make_unique<ga::wire::RecordPacer>();
      record_pacer->configure(ga::wire::PaceConfig{}, tns, link_budget,
                              relay_cls);
      if (ping_period_ns > 100'000'000) {
        ping_period_ns = 100'000'000;
        next_ping_ns = tns;
      }
    }
    next_send = steady_ms();
    deadline = steady_ms() + static_cast<double>(args.timeout_ms);
    // 从这一刻起本地入口可以开始送包: 服务端收到 FINISH 就装会话, 而线缆保序,
    // 之后的业务包一定排在 FINISH 后面.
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
    // 先别庆祝: FINISH 是"发出即算完成"的, 对端可能根本没收到.
    // 留一份原始字节重发, 收到第一帧认证过的对端帧才算真的通了.
    finish_msg = reply;
    next_finish = steady_ms() + retry_jitter_ms(150.0, 400.0);
    confirm_deadline = steady_ms() + 3000.0;
    next_ping_ns = tns;  // 立刻 PING 一次:
                         // 服务端一旦完成握手就能回 PONG
    // 第一次 rekey 从"确认之后"起算. 关掉时
    // next_rekey_ns 不再被使用.
    next_rekey_ns = tns + rekey_period_ns;
  }
  return true;
}

void TunnelClient::maybe_promote(ga::crypto::Session* auth_sess,
                                 std::int64_t tns, double now) {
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
  std::printf(
      "[rekey] promoted to the new generation "
      "in %.1f ms\n",
      now - rekey_started_ms);
  std::fflush(stdout);
}

void TunnelClient::on_shard(const ga::crypto::OuterHeader& oh,
                            std::span<const std::uint8_t> body,
                            std::span<const std::uint8_t> dg,
                            ga::crypto::Session* hit, std::int64_t tns,
                            double now) {
  if (rx == nullptr) {
    sessions.note_outer_bad();
    return;
  }
  ga::fec::ShardHeader h;
  if (!ga::fec::parse_shard_header(oh.shard, &h)) {
    // 握手帧被 unwrap 误判成 shard 时,
    // 这里必须再按握手试一次.
    if (feed_rekey(dg, tns, now, nullptr)) {
      return;
    }
    sessions.note_outer_bad();
    return;
  }
  whole.clear();
  std::uint32_t bid = 0;
  ga::crypto::Session* auth_sess = nullptr;
  if (rx->feed(h, body, hit, tns, &whole, &bid, &auth_sess)) {
    maybe_promote(auth_sess, tns, now);
    // 能解出一整块 = 对端此刻确实在这条线上. 块模式下这是最可靠的存活证据, 比
    // PONG 还密 (每块一次).
    last_rx_ns = tns;
    last_business_ns = tns;  // 块里装的就是业务帧
    if (!established) {
      established = true;
      finish_msg.clear();
      std::printf("handshake complete in %.1f ms\n", steady_ms() - t0);
      std::fflush(stdout);
    }
    // 整块里可能攒了好几个包, 逐个切出来交付.
    foreach_frame(whole, [&](std::span<const uint8_t> frame) {
      deliver(frame, steady_ms());
    });
  }
  return;
}

void TunnelClient::on_record(const ga::crypto::OuterHeader& oh,
                             std::span<const std::uint8_t> body,
                             std::span<const std::uint8_t> dg,
                             ga::crypto::Session* hit, std::int64_t tns,
                             double now) {
  uint8_t type = 0;
  if (hit == nullptr || !hit->open_record(oh, dg, body, &plain, &type)) {
    // 握手帧被 unwrap 误判成 record 时,
    // 认证会失败. 再按握手试一次.
    feed_rekey(dg, tns, now, nullptr);
    return;
  }
  maybe_promote(hit, tns, now);
  last_rx_ns = tns;  // 过了认证 = 对端此刻确实在这条线上
  if (!established) {
    // 第一帧认证过的对端帧:
    // 这才证明服务端真的过了握手 (收到了
    // FINISH).
    established = true;
    finish_msg.clear();
    std::printf("handshake complete in %.1f ms\n", steady_ms() - t0);
    std::fflush(stdout);
  }
  if (type == ga::crypto::kRecordPad) {
    return;
  }
  if (type == ga::crypto::kRecordStream) {
    last_business_ns = tns;
    if (tcp_mgr != nullptr) {
      tcp_mgr->on_frame(plain, tns);
    } else {
      ++tcp_unexpected;
    }
    return;
  }
  Probe probe;
  if (handle_ping(plain, type, &probe)) {
    if (probe.seq != 0) {
      frame_loss.report(tns, probe.rx_frames, cable->tx_frames());
      note_peer_probe(probe, tns, &peer_obs);
    }
    const Probe local = make_probe(0, tns, *cable, link_metrics);
    err.clear();
    send_pong(*cable, dst, session, probe, local, &ping_scratch, &err);
    if (!err.empty()) {
      note_send_failure("pong", err);
    }
    return;
  }
  if (handle_pong(plain, type, &probe)) {
    if (probe.tns > 0 && probe.tns <= tns) {
      const std::int64_t rtt_ns = tns - probe.tns;
      cable_rtt_ms = static_cast<double>(rtt_ns) / 1e6;
      last_pong_ns = tns;
      rtt_mdev.add(tns, rtt_ns);
      if (tx != nullptr) {
        tx->on_rtt_sample(rtt_ns, tns);
      }
      if (record_pacer != nullptr) {
        record_pacer->on_rtt_sample(rtt_ns, tns);
      }
      if (tcp_mgr != nullptr) {
        tcp_mgr->on_rtt_sample(rtt_ns, tns);
      }
    }
    // seq = 0 是 rekey 确认 PING 的回音,
    // 不算一次周期采样.
    if (probe.seq != 0) {
      ++pongs_seen;
      frame_loss.report(tns, probe.rx_frames, cable->tx_frames());
      note_peer_probe(probe, tns, &peer_obs);
    }
    return;
  }
  if (type == ga::crypto::kRecordFeedback && tx != nullptr && rx != nullptr) {
    consume_feedback(plain, *tx, *rx, tns);
    return;
  }
  // 走到这里的都是业务帧
  // (PING/PONG/反馈在上面的分支里已经返回).
  last_business_ns = tns;
  deliver(plain, steady_ms());
}

void TunnelClient::cleanup_and_report() {
  if (tcp_mgr != nullptr) {
    tcp_mgr->link_down(steady_ns());
    tcp_mgr->set_sender({});
  }
  if (tcp_unexpected != 0) {
    std::printf(
        "tcp: %llu unexpected stream frame(s) "
        "dropped\n",
        static_cast<unsigned long long>(tcp_unexpected));
    std::fflush(stdout);
    tcp_unexpected = 0;
  }

  // 收尾: 把还扣在手里的一块放出去.
  // 不做这一步的话, 超时退出时"最后一块
  // 没发"会被算成链路丢包,
  // 而它其实一直躺在本地暂存队列里.
  if (tx != nullptr) {
    const std::int64_t tns = steady_ns();
    shards.clear();
    tx->flush_tagged(tns, &shards);
    if (!shards.empty()) {
      err.clear();
      send_shards(*cable, dst, shards, *tx, &sim, &err);
      if (!err.empty()) {
        note_send_failure("shards", err);
      }
    }
    print_block_panel("client", static_cast<double>(tns - t0_ns) / 1e9,
                      tx.get(), rx.get(), sim, tns);
  }
  if (record_pacer != nullptr) {
    records.clear();
    record_pacer->flush(&records);
    err.clear();
    send_frames(*cable, dst, records, &sim, &err);
    if (!err.empty()) {
      note_send_failure("frames", err);
    }
  }

  char rtt_buf[32];
  if (rtt_is_fresh(steady_ns(), last_pong_ns)) {
    std::snprintf(rtt_buf, sizeof(rtt_buf), "%.2f ms", cable_rtt_ms);
  } else {
    std::snprintf(rtt_buf, sizeof(rtt_buf), "n/a");
  }
  std::printf(
      "cable: %s  ping %llu sent, %llu pong, "
      "rtt %s\n",
      cable->describe().c_str(), static_cast<unsigned long long>(pings_sent),
      static_cast<unsigned long long>(pongs_seen), rtt_buf);

  if (local_ingress) {
    // 代理/映射模式没有"发了几包回了几包"— 包是别人给的.
    // 上下行转发量与被拒的畸形包才是它的账. SOCKS5 的 bad 不为 0 通常说明有人把
    // HTTP 代理流量发到了 UDP relay 端口.
    if (socks5 != nullptr) {
      std::printf(
          "socks5: flows %zu  up %llu  down "
          "%llu  bad %llu  trunc %llu  "
          "noflow %llu  assoc %llu  expired "
          "%llu  evict %llu  deliverfail %llu\n",
          game_flows.size(), static_cast<unsigned long long>(relay_up),
          static_cast<unsigned long long>(relay_down),
          static_cast<unsigned long long>(relay_bad),
          static_cast<unsigned long long>(relay_truncated),
          static_cast<unsigned long long>(relay_unknown),
          static_cast<unsigned long long>(socks5->accepted()),
          static_cast<unsigned long long>(flow_expired),
          static_cast<unsigned long long>(flow_evicted),
          static_cast<unsigned long long>(deliver_failed));
    }
    if (!forwards.empty()) {
      std::printf(
          "forward: maps %zu  flows %zu  up "
          "%llu  down %llu  trunc %llu  "
          "bad %llu  noflow %llu  "
          "expired %llu  evict %llu  deliverfail %llu\n",
          forwards.size(), game_flows.size(),
          static_cast<unsigned long long>(fwd_up),
          static_cast<unsigned long long>(fwd_down),
          static_cast<unsigned long long>(fwd_truncated),
          static_cast<unsigned long long>(relay_bad),
          static_cast<unsigned long long>(relay_unknown),
          static_cast<unsigned long long>(flow_expired),
          static_cast<unsigned long long>(flow_evicted),
          static_cast<unsigned long long>(deliver_failed));
    }
    if (!tcp_forwards.empty()) {
      std::printf(
          "tcp-forward: maps %zu  accepted "
          "%llu  acceptfail %llu\n",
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
      std::printf(
          "rtt ms: min %.2f  avg %.2f  max "
          "%.2f\n",
          min_ms, sum / static_cast<double>(received), max_ms);
    }
    rc = lost == 0 ? 0 : 1;
  }
}

bool TunnelClient::run_session() {
  for (;;) {
    double now = steady_ms();
    std::int64_t tns = steady_ns();

    // 定时器无条件兑现 (理由与服务端同一段注释): 死线在过去 ⇒
    // 这一轮一定把它推走, 否则 poll 的超时恒为 0, 主循环空转.
    const bool fb_due = tns >= next_fb_ns;
    const bool ping_due = tns >= next_ping_ns;
    if (fb_due) {
      next_fb_ns = tns + fb_period_ns;
    }
    if (ping_due) {
      next_ping_ns = tns + ping_period_ns;
    }
    handle_rekey_timers(now, tns);
    // 旧代到点回收. 块槽位还引用着的那一代顺延.
    sessions.expire(tns, [this](const ga::crypto::Session* s) {
      return rx != nullptr && rx->holds_session(s);
    });
    wait_for_events(now, tns, ping_due);
    poll_local_socks5(tns);
    poll_udp_forwards(tns);
    poll_tcp_forwards(tns);
    maybe_send_ping(tns, ping_due);
    poll_tx(tns, fb_due);
    poll_tcp_and_budget(tns);

    const bool log_due_now = tns >= next_log_ns;
    if (tns >= next_stats_ns || log_due_now) {
      next_stats_ns = tns + stats_period_ns;
      sample_stats(tns);
    }
    if (log_due_now) {
      next_log_ns = tns + log_period_ns;
      print_panels(tns);
    }
    if (rx != nullptr) {
      rx->poll(tns);
    }

    const ProbeStep step = send_timers_and_probe(now, tns);
    if (step == ProbeStep::kExitFatal) {
      return false;
    }
    if (step == ProbeStep::kBreakLoop || !check_timeouts(now, tns)) {
      break;
    }

    // 一轮连续排空线缆: 先非阻塞读 (fakeTCP 仍会在读不到时推进延迟 ACK,
    // 理由是 recv(0) 必须至少读一次), 把同一批入包交给上层; 流帧经
    // TcpStreamManager 合并写本地 socket. 超过 kTunnelDrainMaxFrames 或
    // 读空就收批, 回到外层的本地入口/定时器处理.
    bool drain_got = false;
    bool drain_reset = false;
    if (tcp_mgr != nullptr) {
      tcp_mgr->begin_local_batch();
    }
    for (int drained = 0; drained < kTunnelDrainMaxFrames;) {
      sockaddr_storage from{};
      const ssize_t got = cable->recv(buf, &from, 0);
      if (got < 0) {
        if (errno == ECONNRESET && established) {
          std::printf(
              "peer reset the carrier -- link "
              "down\n");
          end = SessionEnd::kRetry;
          drain_reset = true;
        }
        break;
      }
      if (got == 0) {
        break;
      }
      drain_got = true;
      ++drained;
      tns = steady_ns();
      now = steady_ms();
      const std::span<const uint8_t> dg(buf.data(),
                                        static_cast<std::size_t>(got));
      if (dg.empty()) {
        continue;
      }

      // 握手帧首字节现在是随机 salt,
      // 未建会话时不能按字节分流.
      if (!session) {
        if (!on_handshake_packet(dg, tns)) {
          if (tcp_mgr != nullptr) {
            tcp_mgr->end_local_batch(tns);
          }
          return false;
        }
        // 握手阶段后续入包交给下一轮外层循环处理.
        break;
      }

      // 外层头: record 与 shard 共用 20 字节,
      // 先解 kind 再分流.
      ga::crypto::OuterHeader oh;
      std::span<const uint8_t> body;
      ga::crypto::Session* hit = nullptr;
      if (!sessions.unwrap(dg, &oh, &body, tns, &hit,
                           /*count_miss=*/false)) {
        // 解不开. 会话在跑时, 这只可能是 rekey 的
        // RESP; 也可能就是垃圾包.
        // 两者的区分全在握手状态机里 (mac1 +
        // 密钥确认), 不在这里.
        bool was_running = false;
        if (!feed_rekey(dg, tns, now, &was_running)) {
          // 没有 rekey 在跑:
          // 这就是一个解不开的包, 记在当前代上.
          // 但 staged 还在等确认,
          // 或刚提升的宽限期里,
          // 解不开可能只是对端重发的 RESP/FINISH.
          if (!was_running && !sessions.has_staged() &&
              tns >= rekey_grace_until) {
            sessions.note_outer_bad();
          }
        }
        // 控制/异常帧收批, 让外层先推进 rekey 定时器.
        break;
      }
      session = sessions.current();
      if (oh.kind == ga::crypto::kOuterKindShard) {
        on_shard(oh, body, dg, hit, tns, now);
        continue;
      }
      on_record(oh, body, dg, hit, tns, now);
    }
    if (tcp_mgr != nullptr) {
      tcp_mgr->end_local_batch(tns);
    }
    if (drain_got) {
      skip_poll = true;
    }
    if (drain_reset) {
      break;
    }
  }

  cleanup_and_report();
  if (!local_ingress) {
    // 探针模式: 原样的退出码. 没有本地入口,
    // 重试也就没有意义.
    exit_code_ = end == SessionEnd::kFatal ? 1 : rc;
    return false;
  }
  if (end == SessionEnd::kFatal) {
    exit_code_ = 1;
    return false;
  }
  return true;
}

int TunnelClient::run(int argc, char** argv, const char* build_rev) {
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
                 "--tcp requires --socks5 or "
                 "--tcp-forward on the client\n");
    return 2;
  }
  if (!load_psk(args, &psk)) {
    return 2;
  }
  apply_relay_defaults(&args);
  // 客户端是 FEC 策略的唯一所有者.
  // 这份参数是**请求**, 实际生效值以服务端 RESP
  // 回显为准 (见会话建立处); 服务端没有任何 FEC
  // 命令行参数可配.
  fec_want = fec_params_from_args(args);
  ga::wire::encode_fec_params(fec_want, &fec_opts);
  if (!ga::net::parse_cable(args.cable, &kind, &err)) {
    std::fprintf(stderr, "%s\n", err.c_str());
    return 2;
  }
  const int setup_rc = setup_ingress();
  if (setup_rc != 0) {
    return setup_rc;
  }

  // ── 会话循环
  // ──────────────────────────────────────────────────────────────
  //
  // 一次尝试 = 一条完整的新连接: 重新解析
  // --peer (服务端换 IP 后不必重启客户端),
  // 重新握手, 重建线缆 — fakeTCP 因此拿到新的
  // ISN, 旧连接在对端和内核里都是死的,
  // 下一轮走完整的认证链路.
  //
  // 本地入口建在循环之外: 端口必须原地不动,
  // 否则游戏看到的是"连接被拒" 而不是"卡一下".
  // 会话失败也不退出进程靠 systemd 重试 —
  // 那样本地监听会消失再出现,
  // 重试间隔还不受控. 启动/配置类不可恢复错误 (PSK 文件不可读/格式错)
  // 才退出; 运行期握手超时/PSK 不符会按退避重试.
  // (仅本地入口模式如此; 纯探测模式握手超时直接退出失败.)
  monitor_hub = std::make_unique<ga::monitor::MonitorHub>(
      ga::monitor::Role::kClient, 1, build_rev,
      std::min(args.stats_ms, args.log_ms), args.log_ms);
  start_watch_socket(args, monitor_hub.get(), &watch_server);

  reconnect_backoff_ms = 0;
  prev_established = false;
  wait_for_traffic = false;
  last_init_ts_ns = 0;
  ControlLoop loop;
  return loop.run(control_flow(loop));
}

Task<int> TunnelClient::control_flow(ControlLoop& loop) {
  for (int attempt = 1;; ++attempt) {
    monitor_hub->clear(0);
    if (wait_for_traffic) {
      // 业务闲时断开后不主动重连:
      // 等到本地入口真的有人要用, 再花一次 DNS
      // + 握手的代价. 等待期间零流量,
      // 对端也已经把 worker 还回池子.
      wait_for_traffic = false;
      reconnect_backoff_ms = 0;
      co_await wait_for_local_request(loop);
    } else if (attempt > 1) {
      // 刚正常断开 (业务闲时/对端失联)
      // 的会话立即重连; 连续失败才退避.
      const ReconnectPlan plan =
          next_reconnect_plan(prev_established, reconnect_backoff_ms);
      reconnect_backoff_ms = plan.backoff_ms;
      const int wait_ms = plan.backoff_ms == 0
                              ? 0
                              : static_cast<int>(retry_jitter_ms(
                                    plan.wait_lo_ms, plan.wait_hi_ms));
      std::printf("reconnecting (attempt %d)", attempt);
      if (wait_ms > 0) {
        std::printf(" in %.1f s", static_cast<double>(wait_ms) / 1000.0);
      }
      std::printf("\n");
      std::fflush(stdout);
      if (wait_ms > 0) {
        co_await loop.sleep_ms(wait_ms);
      }
    }
    // 这一轮怎么结束: 探针模式原样退出;
    // 代理/映射模式下 kRetry 走重连, kFatal
    // 才是真的退出. on_demand = 业务闲时断开,
    // 下一轮先等本地流量.
    end = SessionEnd::kProbeDone;
    on_demand = false;

    std::string resolve_err;
    if (!co_await resolve_peer_async(loop, &dst, &resolve_err)) {
      const std::string reason = resolve_err.empty()
                                     ? std::string("DNS?")
                                     : ga::util::log_field(resolve_err);
      std::fprintf(stderr, "cannot resolve peer: %s (%s)\n", args.peer.c_str(),
                   reason.c_str());
      if (!local_ingress) {
        co_return 2;
      }
      prev_established = false;
      continue;
    }
    ga::net::CableConfig ccfg;
    ccfg.kind = kind;
    ccfg.server = false;
    // fakeTCP 两端同端口 (设计如此); 没给
    // --listen 就用对端端口. UDP 下 port=0
    // 让内核挑临时端口.
    const uint16_t peer_port =
        ntohs(reinterpret_cast<const sockaddr_in*>(&dst)->sin_port);
    ccfg.port = kind == ga::net::CableKind::kFakeTcp ? peer_port : 0;
    // fakeTCP 默认仍兼容旧的"两端同端口";
    // 显式给 --local-port (或 --listen) 才启用
    // sport≠dport.
    ccfg.local_port =
        kind == ga::net::CableKind::kFakeTcp
            ? (args.local_port != 0 ? args.local_port : args.listen_port)
            : 0;
    ccfg.peer = dst;
    ccfg.handshake_timeout_ms = args.timeout_ms;
    std::printf("tunnel client: opening %s -> %s ...\n",
                ga::net::cable_name(kind), args.peer.c_str());
    std::fflush(stdout);
    const auto opened = co_await open_cable_async(loop, ccfg, &err);
    if (opened != ga::net::OpenStatus::kOk) {
      std::fprintf(stderr, "cable open failed: %s\n", err.c_str());
      if (opened == ga::net::OpenStatus::kEnvBroken || !local_ingress) {
        co_return 1;
      }
      prev_established = false;
      continue;
    }

    hs = std::make_unique<ga::crypto::Handshake>(ga::crypto::Role::kInitiator,
                                                 psk, 0, fec_opts);
    init.clear();
    if (!hs->begin(&init, next_init_ts_ns())) {
      std::fprintf(stderr, "handshake begin failed: %s\n", hs->error());
      co_return 1;
    }
    init_session_state();
    if (!run_session()) {
      co_return exit_code_;
    }
    prev_established = established;
    wait_for_traffic = on_demand;
    // 新会话在服务端是全新的: 流表里没有我们的任何 flow ID.
    // 本地留着旧映射只会把回程指向已废弃的流 — 清了更诚实.
    game_flows.clear();
    game_src_to_id.clear();
    std::printf(
        "session ended, local ingress stays "
        "up\n");
    std::fflush(stdout);
  }
  co_return exit_code_;
}

}  // namespace

int cmd_tunnel_client(int argc, char** argv, const char* build_rev) {
  TunnelClient client;
  return client.run(argc, argv, build_rev);
}

}  // namespace ga::tunnel
