#pragma once

#include <poll.h>
#include <sys/socket.h>

#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "proxy/tcp_protocol.h"
#include "util/log_limit.h"
#include "wire/link_budget.h"

namespace ga::proxy {

// SOCKS5 CONNECT 的可靠流表. 客户端与服务端共用一份实现, 角色由 Config::server
// 区分:
//   · 客户端: 本地 TCP fd (SOCKS CONNECT 移交进来) ↔ 流帧;
//   · 服务端: 流帧 OPEN ↔ 出口目标 TCP fd.
//
// 加密与线缆发送由外部回调注入, 管理器不持有密钥也不认识 fakeTCP. 所有 socket
// 操作非阻塞; 主循环只需把 append_pollfds 的 fd 放进 poll, 每轮调用 poll(now).
class TcpStreamManager {
 public:
  struct Config {
    bool server = false;
    std::size_t max_streams = static_cast<std::size_t>(tcp::kDefaultMaxStreams);
    // 连续无数据超时. 0 = 关闭. 超时流由定时扫描回收; 表满准入前也会先
    // 清扫一遍, 仍满则拒绝新流.
    std::int64_t idle_timeout_ns = tcp::kDefaultIdleNs;
    std::int64_t open_timeout_ns = tcp::kOpenTimeoutNs;
    std::int64_t connect_timeout_ns = tcp::kConnectTimeoutNs;
    // 共享路径速率预算. 非空时与 UDP stream 整形器共用一份估计并跨会话保留;
    // 为空时管理器自己建一份 (单测/嵌入用法). 显式 TCP 硬上限由 LinkBudget
    // 统一截断, 这里不再单独配置.
    std::shared_ptr<ga::wire::LinkBudget> link_budget;
    // 动态发送窗口: 按 TCP 预算速率 * 数据面 RTT * window_rtt_factor 计算,
    // 夹在 [min_window_bytes, max_window_bytes], 会话内所有流合计不超过
    // max_total_window_bytes. 总窗口只在有未确认段或待读数据的流之间均分,
    // 空闲长连接只保留 min_window_bytes, 不摊薄活跃流; 同一活跃判定也会
    // 通知 LinkBudget, 空闲 TCP 不占与 UDP stream 平分的速率预算.
    std::size_t min_window_bytes = 16 * 1024;
    std::size_t max_window_bytes = tcp::kMaxWindow;
    std::size_t max_total_window_bytes = 8 * 1024 * 1024;
    double window_rtt_factor = 2.0;
    std::int64_t window_update_period_ns = 100'000'000;
    // 令牌桶突发随速率放大: rate_bytes_per_sec * token_burst_ms, 夹在
    // [min_token_burst_bytes, max_token_burst_bytes]. 1ms 的 poll 粒度下,
    // 突发至少要覆盖 1ms 的额度, 否则高速率会被令牌桶切成 4KiB/ms 的小水龙头.
    double token_burst_ms = 2.0;
    std::size_t min_token_burst_bytes = 8 * 1024;
    std::size_t max_token_burst_bytes = 256 * 1024;
    // 每流每次 poll 最多读出的字节数; 避免一条大流把一轮事件循环钉死.
    std::size_t max_read_bytes_per_poll = 128 * 1024;
    // 事件日志前缀: 客户端 "client", 服务端 worker "srvN"; 空时直接用 [tcp].
    std::string log_tag;
  };

  struct Stats {
    std::uint64_t accepted_connects = 0;  // 本地 CONNECT 数
    std::uint64_t open_ok = 0;            // 目标连接成功 / 收到 OPEN_OK
    std::uint64_t open_fail = 0;
    std::uint64_t open_timeout = 0;
    std::uint64_t connect_fail = 0;
    // 出口目标域名解析失败 (含在 connect_fail 内).
    std::uint64_t resolve_fail = 0;
    std::uint64_t rejected_full = 0;  // 表满且清扫超时流后仍无候选
    std::uint64_t idle_close = 0;  // 无数据超时回收 (定时扫描及表满准入前清扫)
    std::uint64_t link_down_closed = 0;
    std::uint64_t tx_data_bytes = 0;
    std::uint64_t rx_data_bytes = 0;
    std::uint64_t retx_frames = 0;
    std::uint64_t retx_bytes = 0;
    std::uint64_t acks_sent = 0;
    std::uint64_t reset_sent = 0;
    std::uint64_t reset_recv = 0;
    std::uint64_t unknown_stream = 0;
    std::uint64_t bad_frames = 0;
    std::uint64_t duplicate_open = 0;
    std::uint64_t send_fail = 0;
    std::uint64_t fd_errors = 0;
    std::uint64_t throttle_waits = 0;
    std::uint64_t fast_retx = 0;
    std::uint64_t window_limited = 0;
    // 真实 TCP 连接上内核 keepalive 开启成功/失败次数 (本地 accept fd 与出口
    // connect fd 都算). 失败通常是非 TCP fd 或平台拒绝; 正常 Linux 上 fail=0.
    std::uint64_t keepalive_ok = 0;
    std::uint64_t keepalive_fail = 0;
  };

  using FrameSender = std::function<bool(std::span<const std::uint8_t>)>;
  // 返回 true 时把目标信封解析成 sockaddr (出口侧做 DNS). 仅服务端需要.
  using TargetResolver = std::function<bool(std::span<const std::uint8_t>,
                                            std::int64_t, sockaddr_storage*)>;
  enum class ResolveStatus : std::uint8_t {
    kResolved,
    kFailed,
    kPending,
  };
  using AsyncTargetResolver = std::function<ResolveStatus(
      std::span<const std::uint8_t>, std::int64_t, sockaddr_storage*)>;

  TcpStreamManager(Config cfg, FrameSender sender,
                   TargetResolver resolver = {});
  ~TcpStreamManager();

  TcpStreamManager(const TcpStreamManager&) = delete;
  TcpStreamManager& operator=(const TcpStreamManager&) = delete;

  void set_sender(FrameSender sender);
  // 非阻塞目标解析 (服务端出口侧异步 DNS). 设置后优先于同步 resolver_:
  // kPending 时流停在 kResolving, 之后每次 poll 重试直到有结果或超时.
  void set_async_resolver(AsyncTargetResolver resolver);
  // floss < 0 = 未知; 有样本时为 0..1. 仅调整后续令牌桶速率.
  void set_floss(double floss);
  // PONG 的往返样本 (与 UDP stream 的 SendPacer 同源): 驱动速率探测/退让.
  void on_rtt_sample(std::int64_t rtt_ns, std::int64_t now_ns);
  void link_up(std::int64_t now_ns);
  void link_down(std::int64_t now_ns);

  // 客户端: 接管 SOCKS CONNECT 的本地 TCP fd. 负责回 SOCKS 应答和关闭.
  void on_local_connect(int fd, std::span<const std::uint8_t> target,
                        std::int64_t now_ns);

  // 客户端: 接管静态 TCP 映射 (--tcp-forward) accept 到的本地 fd. 与
  // on_local_connect 同一条流路径, 但本地应用不是 SOCKS5 客户端 — 成功/失败
  // 都不向 fd 写任何应答字节, 失败直接关闭连接.
  void on_local_forward(int fd, std::span<const std::uint8_t> target,
                        std::int64_t now_ns);

  // 收到一条已认证的记录层流帧 (明文).
  void on_frame(std::span<const std::uint8_t> plain, std::int64_t now_ns);

  void poll(std::int64_t now_ns);
  // 传入流帧批处理期间延后写本地 socket, 批末一次合并写出.
  // 主循环把同一轮从线缆读到的多个流帧交给 on_frame 前后包住这两个调用;
  // 不调用时行为与逐帧立即写完全一致.
  void begin_local_batch();
  void end_local_batch(std::int64_t now_ns);
  void append_pollfds(std::vector<pollfd>* out, std::int64_t now_ns);
  std::int64_t next_deadline_ns(std::int64_t now_ns);
  bool has_pending_open() const;

  std::size_t active_streams() const;
  const Stats& stats() const { return stats_; }
  // 当前生效的 TCP 发送速率 (含共享预算分配/温和丢包折扣/显式硬上限)
  // 与全局探测速率.
  double effective_rate_bps() const;
  double probed_rate_bps() const;
  std::uint64_t rate_backoffs() const;
  std::size_t current_window_bytes() const { return current_window_bytes_; }
  std::shared_ptr<ga::wire::LinkBudget> link_budget() const { return budget_; }

 private:
  enum class State : std::uint8_t {
    kOpening,     // 客户端: 已回? 等 OPEN_OK/OPEN_ERR
    kResolving,   // 服务端: 等异步 DNS 解析目标
    kConnecting,  // 服务端: 非阻塞 connect 目标中
    kOpen,        // 已建立 (服务端未确认前不读目标)
    kOpenErr,     // 服务端: 连接失败墓碑, 重发 OPEN_ERR 直到过期
  };

  struct Stream {
    std::uint32_t id = 0;
    State state = State::kOpening;
    bool local_opened = false;  // 客户端发起的流
    // 本地 fd 是 SOCKS5 控制连接移交来的: 打开/失败要回 10 字节 SOCKS
    // 应答. 静态 TCP 映射为 false, 往应用连接写应答等于往应用数据流里掺
    // 协议字节.
    bool socks5_reply = false;
    int fd = -1;
    std::vector<std::uint8_t> target;
    std::uint64_t last_data_ns = 0;
    std::int64_t created_ns = 0;
    std::int64_t open_retry_ns = 0;
    std::int64_t open_deadline_ns = 0;
    std::int64_t connect_deadline_ns = 0;
    std::uint8_t err_rep = 0;
    bool open_confirmed = false;  // 服务端: 已收到客户端任一帧确认 OPEN_OK
    bool read_eof = false;
    // 本地 socket 可读字节的下界缓存. FIONREAD 在 TCP socket 上是一整条
    // ioctl 路径, 高包率下每帧查一次会明显吃掉 CPU. 记下上次 FIONREAD 的
    // 值, 每次 recv 扣掉读走的字节; 对端新到的数据只会让它变多, 所以它
    // 始终是下界, >= kMaxChunk 时可以直接当"有整帧可读", 不必再查.
    mutable std::size_t rx_pending_hint = 0;
    // 延迟 ACK: 每 8 个按序 DATA 或 5ms 内凑不齐时回一个. 每个小 ACK 都是
    // 一条独立加密记录, 走一次用户态主循环; 每 2 帧回一个时 ACK 包数能到
    // DATA 的一半, 单核吞吐先被它吃掉.
    std::uint32_t rx_ack_pending = 0;
    std::int64_t ack_due_ns = 0;
    // 批处理期间该流有已收未写的数据, 以及需要立即回 ACK 的标记 (重复/乱序).
    bool local_dirty = false;
    bool ack_now = false;
    tcp::SendState send;
    tcp::RecvState recv;
  };

  bool send_frame(const tcp::Frame& f);
  bool send_data_frame(std::uint32_t stream_id, std::uint64_t seq,
                       std::span<const std::uint8_t> payload);
  bool send_open(Stream* s, std::int64_t now_ns);
  bool send_ack(Stream* s);
  void sweep_idle(std::int64_t now_ns);
  bool ensure_capacity(std::int64_t now_ns);
  void send_rst_and_close(Stream* s, std::uint8_t code, bool count_sent);
  void close_fd(Stream* s);
  void adopt_local(int fd, std::span<const std::uint8_t> target,
                   std::int64_t now_ns, bool socks5_reply);
  void fail_client_open(Stream* s, std::uint8_t rep, std::int64_t now_ns,
                        bool timeout);
  void fail_server_connect(Stream* s, int err, std::int64_t now_ns,
                           bool timeout);
  void fail_server_resolve(Stream* s, std::int64_t now_ns);
  void start_server_connect(Stream* s, const sockaddr_storage& dst,
                            std::int64_t now_ns);
  void enter_open_ok(Stream* s, std::int64_t now_ns);
  bool handle_open(const tcp::Frame& f, std::int64_t now_ns);
  void handle_open_ok(const tcp::Frame& f, std::int64_t now_ns);
  void handle_open_err(const tcp::Frame& f, std::int64_t now_ns);
  void handle_data(const tcp::Frame& f, std::int64_t now_ns);
  void handle_ack(const tcp::Frame& f, std::int64_t now_ns);
  void handle_fin(const tcp::Frame& f, std::int64_t now_ns);
  void handle_rst(const tcp::Frame& f, std::int64_t now_ns);
  bool flush_to_local(Stream* s, bool* progressed);
  bool apply_fin_if_ready(Stream* s, bool* progressed);
  bool read_and_send(Stream* s, std::int64_t now_ns);
  bool stream_done(const Stream& s) const;
  void refill_tokens(std::int64_t now_ns);
  double token_burst_bytes() const;
  double effective_rate() const;
  std::int64_t base_rto_ns() const;
  void note_tcp_rtt(std::int64_t rtt_ns);
  void refresh_rate_windows(std::int64_t now_ns);
  void enqueue_retransmit(Stream* s, std::size_t max_count = 0);
  void drain_retx(std::int64_t now_ns);
  // 限频判定通过后才调用 make_msg 构造日志正文, 避免被压掉的事件白做
  // 字符串拼接/地址格式化.
  template <typename MsgFn>
  void event(const std::string& key, std::int64_t now_ns, MsgFn&& make_msg) {
    const ga::util::LogLimiter::Result res = log_limit_.allow(key, now_ns);
    if (!res.emit) {
      return;
    }
    emit_event(make_msg(), res.suppressed);
  }
  void emit_event(std::string_view msg, std::uint64_t suppressed);
  bool stream_has_pending_input(const Stream& s) const;
  std::size_t pending_input_bytes(const Stream& s) const;
  bool can_read_local(const Stream& s) const;

  Config cfg_;
  FrameSender sender_;
  TargetResolver resolver_;
  AsyncTargetResolver async_resolver_;
  // 复用编码与解码缓冲, 避免每帧一次堆分配.
  std::vector<std::uint8_t> wire_buf_;
  // 合并写本地 socket 的临时缓冲, 也跨帧复用.
  std::vector<std::uint8_t> local_write_buf_;
  bool local_batch_ = false;
  std::vector<std::uint32_t> dirty_streams_;
  tcp::Frame rx_frame_;
  std::unordered_map<std::uint32_t, Stream> streams_;
  std::uint32_t next_id_ = 1;
  bool link_ready_ = false;
  Stats stats_;
  ga::util::LogLimiter log_limit_;

  std::shared_ptr<ga::wire::LinkBudget> budget_;
  bool owns_budget_ = false;
  double tokens_ = 0.0;
  std::int64_t last_refill_ns_ = 0;
  bool tokens_ready_ = false;
  std::size_t current_window_bytes_ = tcp::kSendWindow;
  std::int64_t next_window_update_ns_ = 0;
  // 数据面 RTT (由 ACK 覆盖的未重传段测得). 与 PING/PONG 的探活 RTT 分开:
  // PING 可能绕开数据队列, 用它会低估实际排在路上的时间, 窗口和 RTO 都偏小.
  std::int64_t tcp_srtt_ns_ = 0;
  std::int64_t tcp_rttvar_ns_ = 0;
  struct RetxItem {
    std::uint32_t stream_id = 0;
    std::uint64_t seq = 0;
    bool fin = false;
  };
  // 重传帧走和首次发送同一个令牌桶, 否则一次 RTO/快速重传会把整窗未确认段
  // 未经限速地倒进线缆 (实测会打爆 fakeTCP 的 sendto 并把整条流拖进重传风暴).
  // 队列只存 (流, seq), 载荷留在 SendState::unacked 里, 发送时再取.
  std::deque<RetxItem> retx_queue_;
};

}  // namespace ga::proxy
