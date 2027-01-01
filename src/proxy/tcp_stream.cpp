#include "proxy/tcp_stream.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/tcp.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <limits>
#include <utility>

#include "net/tcp_keepalive.h"
#include "proxy/socks5.h"
#include "proxy/tcp_stream_internal.h"

namespace ga::proxy {

namespace {

std::string target_label(std::span<const std::uint8_t> target) {
  Envelope env;
  if (!parse_envelope(target, &env)) {
    return "<invalid-target>";
  }
  if (env.atyp == kAtypDomain) {
    return ga::util::log_field(domain_of(env.addr)) + ":" +
           std::to_string(env.port);
  }
  sockaddr_storage ss{};
  if (!envelope_addr_to_sockaddr(env.atyp, env.addr, env.port, &ss)) {
    return "<invalid-target>";
  }
  char ip[INET6_ADDRSTRLEN] = {};
  if (env.atyp == kAtypIpv4) {
    const auto* v4 = reinterpret_cast<const sockaddr_in*>(&ss);
    if (::inet_ntop(AF_INET, &v4->sin_addr, ip, sizeof(ip)) != nullptr) {
      return std::string(ip) + ":" + std::to_string(env.port);
    }
  } else {
    const auto* v6 = reinterpret_cast<const sockaddr_in6*>(&ss);
    if (::inet_ntop(AF_INET6, &v6->sin6_addr, ip, sizeof(ip)) != nullptr) {
      return "[" + std::string(ip) + "]:" + std::to_string(env.port);
    }
  }
  return "<invalid-target>";
}

}  // namespace

std::uint8_t map_connect_errno(int err, bool timeout) {
  if (timeout) {
    return kRepHostUnreachable;
  }
  switch (err) {
    case ECONNREFUSED:
      return kRepConnectionRefused;
    case ENETUNREACH:
      return kRepNetworkUnreachable;
    case EHOSTUNREACH:
#ifdef EHOSTDOWN
    case EHOSTDOWN:
#endif
      return kRepHostUnreachable;
    case ETIMEDOUT:
      return kRepHostUnreachable;
    default:
      return kRepGeneralFailure;
  }
}

// 0 = 还在连, 1 = 成功, -1 = 失败 (err_out).
int tcp_connect_check(int fd, int* err_out) {
  pollfd p{fd, POLLOUT, 0};
  const int pr = ::poll(&p, 1, 0);
  if (pr < 0) {
    if (errno == EINTR) {
      return 0;
    }
    *err_out = errno;
    return -1;
  }
  if (pr == 0) {
    return 0;
  }
  int err = 0;
  socklen_t len = sizeof(err);
  if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) != 0) {
    *err_out = errno;
    return -1;
  }
  if (err != 0) {
    *err_out = err;
    return -1;
  }
  return 1;
}

TcpStreamManager::TcpStreamManager(Config cfg, FrameSender sender,
                                   TargetResolver resolver)
    : cfg_(cfg),
      sender_(std::move(sender)),
      resolver_(std::move(resolver)),
      local_write_buf_(64 * 1024, 0) {
  if (cfg_.max_streams == 0) {
    cfg_.max_streams = 1;
  }
  if (cfg_.max_streams > static_cast<std::size_t>(tcp::kHardMaxStreams)) {
    cfg_.max_streams = static_cast<std::size_t>(tcp::kHardMaxStreams);
  }
  if (cfg_.min_window_bytes == 0) {
    cfg_.min_window_bytes = 16 * 1024;
  }
  if (cfg_.max_window_bytes < cfg_.min_window_bytes) {
    cfg_.max_window_bytes = cfg_.min_window_bytes;
  }
  if (cfg_.max_window_bytes > tcp::kMaxWindow) {
    cfg_.max_window_bytes = tcp::kMaxWindow;
  }
  if (cfg_.max_total_window_bytes < cfg_.min_window_bytes) {
    cfg_.max_total_window_bytes = cfg_.min_window_bytes;
  }
  if (!(cfg_.window_rtt_factor > 0.0)) {
    cfg_.window_rtt_factor = 2.0;
  }
  if (cfg_.window_update_period_ns <= 0) {
    cfg_.window_update_period_ns = 100'000'000;
  }
  if (!(cfg_.token_burst_ms > 0.0)) {
    cfg_.token_burst_ms = 2.0;
  }
  if (cfg_.min_token_burst_bytes == 0) {
    cfg_.min_token_burst_bytes = 8 * 1024;
  }
  if (cfg_.max_token_burst_bytes < cfg_.min_token_burst_bytes) {
    cfg_.max_token_burst_bytes = cfg_.min_token_burst_bytes;
  }
  if (cfg_.max_read_bytes_per_poll == 0) {
    cfg_.max_read_bytes_per_poll = 128 * 1024;
  }
  if (cfg_.link_budget != nullptr) {
    budget_ = cfg_.link_budget;
    owns_budget_ = false;
  } else {
    budget_ = std::make_shared<ga::wire::LinkBudget>();
    owns_budget_ = true;
  }
  tokens_ = 0.0;
}

TcpStreamManager::~TcpStreamManager() {
  for (auto& entry : streams_) {
    if (entry.second.fd >= 0) {
      ::close(entry.second.fd);
      entry.second.fd = -1;
    }
  }
}

void TcpStreamManager::set_sender(FrameSender sender) {
  sender_ = std::move(sender);
}

void TcpStreamManager::set_async_resolver(AsyncTargetResolver resolver) {
  async_resolver_ = std::move(resolver);
}

void TcpStreamManager::set_floss(double floss) {
  if (budget_ != nullptr) {
    budget_->set_floss(floss);
  }
}

void TcpStreamManager::on_rtt_sample(std::int64_t rtt_ns, std::int64_t now_ns) {
  if (budget_ != nullptr) {
    budget_->on_rtt_sample(rtt_ns, now_ns);
  }
}

bool TcpStreamManager::can_read_local(const Stream& s) const {
  if (s.fd < 0 || s.read_eof || s.state != State::kOpen) {
    return false;
  }
  if (cfg_.server && !s.open_confirmed) {
    return false;
  }
  return s.send.can_queue(1);
}

std::size_t TcpStreamManager::pending_input_bytes(const Stream& s) const {
  if (s.state != State::kOpen || s.fd < 0 || s.read_eof) {
    return 0;
  }
  if (cfg_.server && !s.open_confirmed) {
    return 0;
  }
  if (s.rx_pending_hint >= tcp::kMaxChunk) {
    return s.rx_pending_hint;
  }
  int n = 0;
  if (::ioctl(s.fd, FIONREAD, &n) != 0 || n <= 0) {
    s.rx_pending_hint = 0;
    return 0;
  }
  s.rx_pending_hint = static_cast<std::size_t>(n);
  return s.rx_pending_hint;
}

bool TcpStreamManager::stream_has_pending_input(const Stream& s) const {
  return pending_input_bytes(s) > 0;
}

double TcpStreamManager::effective_rate() const {
  if (budget_ == nullptr || !budget_->configured()) {
    return 0.0;
  }
  return std::max(0.0, budget_->tcp_budget_bps() / 8.0);
}

double TcpStreamManager::effective_rate_bps() const {
  return effective_rate() * 8.0;
}

double TcpStreamManager::probed_rate_bps() const {
  return budget_ != nullptr && budget_->configured() ? budget_->rate_bps()
                                                     : 0.0;
}

std::uint64_t TcpStreamManager::rate_backoffs() const {
  return budget_ != nullptr && budget_->configured()
             ? budget_->probe_stats().backed_off
             : 0;
}

double TcpStreamManager::token_burst_bytes() const {
  const double by_rate = effective_rate() * cfg_.token_burst_ms / 1000.0;
  const double burst =
      std::max(static_cast<double>(cfg_.min_token_burst_bytes), by_rate);
  return std::min(burst, static_cast<double>(cfg_.max_token_burst_bytes));
}

void TcpStreamManager::refill_tokens(std::int64_t now_ns) {
  if (budget_ == nullptr || !budget_->configured()) {
    return;
  }
  if (!tokens_ready_) {
    tokens_ = token_burst_bytes();
    last_refill_ns_ = now_ns;
    tokens_ready_ = true;
    return;
  }
  if (now_ns <= last_refill_ns_) {
    return;
  }
  const double rate = effective_rate();
  if (rate <= 0.0) {
    return;
  }
  const double add =
      static_cast<double>(now_ns - last_refill_ns_) * rate / 1.0e9;
  tokens_ = std::min(token_burst_bytes(), tokens_ + add);
  last_refill_ns_ = now_ns;
}

std::int64_t TcpStreamManager::base_rto_ns() const {
  const std::int64_t srtt = tcp_srtt_ns_;
  if (srtt <= 0) {
    return tcp::kDefaultRtoNs;
  }
  const std::int64_t var = tcp_rttvar_ns_;
  const std::int64_t rto = 2 * (srtt + std::min<std::int64_t>(4 * var, srtt));
  return std::clamp(rto, tcp::kMinRtoNs, tcp::kMaxRtoNs);
}

void TcpStreamManager::note_tcp_rtt(std::int64_t rtt_ns) {
  if (rtt_ns <= 0) {
    return;
  }
  if (tcp_srtt_ns_ <= 0) {
    tcp_srtt_ns_ = rtt_ns;
    tcp_rttvar_ns_ = rtt_ns / 2;
    return;
  }
  const std::int64_t err =
      rtt_ns > tcp_srtt_ns_ ? rtt_ns - tcp_srtt_ns_ : tcp_srtt_ns_ - rtt_ns;
  tcp_rttvar_ns_ = (3 * tcp_rttvar_ns_ + err) / 4;
  tcp_srtt_ns_ = (7 * tcp_srtt_ns_ + rtt_ns) / 8;
}

bool TcpStreamManager::send_frame(const tcp::Frame& f) {
  if (!sender_) {
    return false;
  }
  if (!tcp::encode_frame(f, &wire_buf_)) {
    ++stats_.bad_frames;
    return false;
  }
  if (!sender_(wire_buf_)) {
    if (link_ready_) {
      ++stats_.send_fail;
    }
    return false;
  }
  return true;
}

bool TcpStreamManager::send_data_frame(std::uint32_t stream_id,
                                       std::uint64_t seq,
                                       std::span<const std::uint8_t> payload) {
  if (!sender_) {
    return false;
  }
  if (!tcp::encode_data_frame(stream_id, seq, payload, &wire_buf_)) {
    ++stats_.bad_frames;
    return false;
  }
  if (!sender_(wire_buf_)) {
    if (link_ready_) {
      ++stats_.send_fail;
    }
    return false;
  }
  return true;
}

bool TcpStreamManager::send_open(Stream* s, std::int64_t now_ns) {
  tcp::Frame f;
  f.type = tcp::kFrameOpen;
  f.stream_id = s->id;
  f.target = s->target;
  const bool ok = send_frame(f);
  s->open_retry_ns = now_ns + tcp::kOpenRetryNs;
  return ok;
}

bool TcpStreamManager::send_ack(Stream* s) {
  tcp::Frame f;
  f.type = tcp::kFrameAck;
  f.stream_id = s->id;
  f.seq = s->recv.ack();
  s->recv.sack_ranges(tcp::kMaxSackRanges, &f.sacks);
  const bool ok = send_frame(f);
  if (ok) {
    ++stats_.acks_sent;
  }
  s->rx_ack_pending = 0;
  s->ack_due_ns = 0;
  s->ack_now = false;
  return ok;
}

void TcpStreamManager::close_fd(Stream* s) {
  if (s->fd >= 0) {
    ::close(s->fd);
    s->fd = -1;
  }
}

void TcpStreamManager::send_rst_and_close(Stream* s, std::uint8_t code,
                                          bool count_sent) {
  if (link_ready_ && s->state != State::kOpenErr) {
    tcp::Frame f;
    f.type = tcp::kFrameRst;
    f.stream_id = s->id;
    f.rep = code;
    if (send_frame(f) && count_sent) {
      ++stats_.reset_sent;
    }
  }
  close_fd(s);
}

void TcpStreamManager::sweep_idle(std::int64_t now_ns) {
  if (cfg_.idle_timeout_ns <= 0) {
    return;
  }
  for (auto it = streams_.begin(); it != streams_.end();) {
    Stream& s = it->second;
    if (s.state == State::kOpen &&
        tcp::idle_expired(now_ns, s.last_data_ns, cfg_.idle_timeout_ns)) {
      const std::string target = target_label(s.target);
      event("idle:" + target, now_ns, [&] {
        return "stream " + std::to_string(s.id) + " idle closed: " + target;
      });
      send_rst_and_close(&s, 0, true);
      ++stats_.idle_close;
      it = streams_.erase(it);
    } else {
      ++it;
    }
  }
}

void TcpStreamManager::emit_event(std::string_view msg,
                                  std::uint64_t suppressed) {
  if (cfg_.log_tag.empty()) {
    std::printf("[tcp] %.*s%s\n", static_cast<int>(msg.size()), msg.data(),
                ga::util::suppressed_suffix(suppressed).c_str());
  } else {
    std::printf("[%s][tcp] %.*s%s\n", cfg_.log_tag.c_str(),
                static_cast<int>(msg.size()), msg.data(),
                ga::util::suppressed_suffix(suppressed).c_str());
  }
  std::fflush(stdout);
}

bool TcpStreamManager::ensure_capacity(std::int64_t now_ns) {
  sweep_idle(now_ns);
  return active_streams() < cfg_.max_streams;
}

std::size_t TcpStreamManager::active_streams() const {
  std::size_t n = 0;
  for (const auto& entry : streams_) {
    if (entry.second.state != State::kOpenErr) {
      ++n;
    }
  }
  return n;
}

bool TcpStreamManager::has_pending_open() const {
  for (const auto& entry : streams_) {
    if (entry.second.state == State::kOpening) {
      return true;
    }
  }
  return false;
}

bool TcpStreamManager::stream_done(const Stream& s) const {
  return s.recv.fin_applied && s.send.done();
}

void TcpStreamManager::enqueue_retransmit(Stream* s, std::size_t max_count) {
  if (s == nullptr) {
    return;
  }
  std::vector<tcp::RetxId> retx;
  s->send.append_retransmit_ids(&retx, max_count);
  for (const tcp::RetxId& id : retx) {
    retx_queue_.push_back(RetxItem{s->id, id.seq, id.fin});
  }
}

void TcpStreamManager::drain_retx(std::int64_t now_ns) {
  if (budget_ == nullptr || !budget_->configured()) {
    return;
  }
  while (!retx_queue_.empty()) {
    if (budget_->paused(now_ns)) {
      budget_->note_backlog(now_ns);
      break;
    }
    const RetxItem front = retx_queue_.front();
    auto it = streams_.find(front.stream_id);
    if (it == streams_.end()) {
      retx_queue_.pop_front();
      continue;
    }
    Stream& s = it->second;
    const bool is_fin = front.fin;
    if (is_fin) {
      if (!s.send.retx_needed(front.seq, true)) {
        retx_queue_.pop_front();
        continue;
      }
    } else {
      if (s.send.discard_if_sacked(front.seq, false)) {
        retx_queue_.pop_front();
        continue;
      }
      if (!s.send.retx_needed(front.seq, false)) {
        retx_queue_.pop_front();
        continue;
      }
    }
    const tcp::SendState::Segment* seg =
        is_fin ? nullptr : s.send.find_segment(front.seq);
    const std::size_t need = (seg == nullptr) ? 0 : seg->data.size();
    refill_tokens(now_ns);
    if (need > 0 && tokens_ + 1e-6 < static_cast<double>(need)) {
      budget_->note_backlog(now_ns);
      break;
    }
    retx_queue_.pop_front();
    if (need > 0) {
      tokens_ = std::max(0.0, tokens_ - static_cast<double>(need));
    }
    bool ok = false;
    if (is_fin) {
      tcp::Frame f;
      f.type = tcp::kFrameFin;
      f.stream_id = front.stream_id;
      f.seq = front.seq;
      ok = send_frame(f);
    } else if (seg != nullptr) {
      ok = send_data_frame(front.stream_id, front.seq, seg->data);
    }
    s.send.mark_retx_sent(front.seq, is_fin);
    if (ok) {
      ++stats_.retx_frames;
      if (!is_fin) {
        stats_.retx_bytes += static_cast<std::uint64_t>(need);
      }
    }
  }
}

void TcpStreamManager::refresh_rate_windows(std::int64_t now_ns) {
  if (budget_ == nullptr || !budget_->configured()) {
    return;
  }
  if (next_window_update_ns_ != 0 && now_ns < next_window_update_ns_) {
    return;
  }
  next_window_update_ns_ = now_ns + cfg_.window_update_period_ns;
  // 只让真正有数据要发的流参与窗口/预算平分: 有未确认段, 或本地 fd 可读但
  // 还没发出去. 游戏平台常驻十几条空闲长连接, 按全部活流均分会把 8 MiB
  // 摊成每流几百 KiB, 高 RTT 路径上单流吞吐就被压成窗口/RTT (134ms 下只有
  // ~3 MB/s); 同理共享速率预算也不该给空闲 TCP 留一半.
  std::vector<Stream*> sharing;
  for (auto& entry : streams_) {
    Stream& s = entry.second;
    if (s.state == State::kOpenErr) {
      continue;
    }
    if (s.send.has_unacked() || stream_has_pending_input(s)) {
      sharing.push_back(&s);
    }
  }
  budget_->set_tcp_active(!sharing.empty());
  const double rate = effective_rate();  // bytes/s
  const std::int64_t srtt = tcp_srtt_ns_ > 0 ? tcp_srtt_ns_ : 20 * tcp::kMs;
  const std::int64_t var = tcp_rttvar_ns_;
  // 抖动项最多再加一个 srtt: WiFi 尖刺会把 rttvar 抬高, 不能让它把窗口
  // 无界放大 (大窗口 + 丢一个 ACK 会逼出整窗重传).
  const std::int64_t extra = std::min<std::int64_t>(4 * var, srtt);
  const double rtt_s =
      std::clamp(static_cast<double>(srtt + extra) / 1e9, 0.001, 1.0);
  double raw = rate * rtt_s * cfg_.window_rtt_factor;
  const std::size_t shares = std::max<std::size_t>(1, sharing.size());
  const std::size_t per_stream_total =
      std::max(cfg_.min_window_bytes, cfg_.max_total_window_bytes / shares);
  const std::size_t cap = std::min(cfg_.max_window_bytes, per_stream_total);
  const std::size_t floor = std::min(cfg_.min_window_bytes, cap);
  if (raw <= static_cast<double>(floor)) {
    current_window_bytes_ = floor;
  } else if (raw >= static_cast<double>(cap)) {
    current_window_bytes_ = cap;
  } else {
    current_window_bytes_ = static_cast<std::size_t>(raw);
  }
  const std::int64_t base_rto = base_rto_ns();
  for (auto& entry : streams_) {
    Stream& s = entry.second;
    s.send.window = floor;
    s.send.base_rto_ns = base_rto;
    if (!s.send.has_unacked()) {
      s.send.rto_ns = base_rto;
    }
  }
  for (Stream* s : sharing) {
    s->send.window = current_window_bytes_;
  }
}

void TcpStreamManager::link_up(std::int64_t now_ns) {
  if (owns_budget_ || !budget_->configured()) {
    if (!budget_->configured()) {
      budget_->configure(ga::wire::LinkBudget::default_config(), now_ns);
    }
    // 自持预算没有外部 peer key: 用固定 key 让同一管理器跨会话保留速率估计.
    budget_->begin_session("local", now_ns);
  }
  // 一条 DATA 记录的线长近似: 帧头 13 + 最大载荷 + 记录层封装 36 字节
  // (按上限保守取 kMaxChunk + 128).
  budget_->note_frame_bytes(tcp::kMaxChunk + 128);
  link_ready_ = true;
  tokens_ready_ = false;
  tokens_ = 0.0;
  refill_tokens(now_ns);
  next_window_update_ns_ = 0;
  refresh_rate_windows(now_ns);
  for (auto& entry : streams_) {
    Stream& s = entry.second;
    if (s.state == State::kOpening) {
      send_open(&s, now_ns);
    } else if (s.state == State::kConnecting) {
      s.connect_deadline_ns = now_ns + cfg_.connect_timeout_ns;
    } else if (s.state == State::kOpen) {
      if (cfg_.server && !s.open_confirmed) {
        tcp::Frame ok;
        ok.type = tcp::kFrameOpenOk;
        ok.stream_id = s.id;
        send_frame(ok);
        s.open_retry_ns = now_ns + tcp::kOpenRetryNs;
      }
      if (s.send.has_unacked()) {
        s.send.next_retx_ns = now_ns;
      }
    }
  }
}

void TcpStreamManager::link_down(std::int64_t now_ns) {
  (void)now_ns;
  for (auto& entry : streams_) {
    Stream& s = entry.second;
    if (s.state == State::kOpening && s.local_opened && s.fd >= 0 &&
        s.socks5_reply) {
      send_socks5_reply(s.fd, kRepGeneralFailure);
    }
    if (s.state != State::kOpenErr) {
      send_rst_and_close(&s, 0, true);
      ++stats_.link_down_closed;
    } else {
      close_fd(&s);
    }
  }
  streams_.clear();
  local_batch_ = false;
  dirty_streams_.clear();
  link_ready_ = false;
  sender_ = nullptr;
  tokens_ready_ = false;
  tokens_ = 0.0;
  if (budget_ != nullptr) {
    budget_->set_tcp_active(false);
  }
  next_window_update_ns_ = 0;
  tcp_srtt_ns_ = 0;
  tcp_rttvar_ns_ = 0;
  retx_queue_.clear();
}

void TcpStreamManager::fail_client_open(Stream* s, std::uint8_t rep,
                                        std::int64_t now_ns, bool timeout) {
  if (s->fd >= 0 && s->socks5_reply) {
    send_socks5_reply(s->fd, rep);
  }
  close_fd(s);
  ++stats_.open_fail;
  if (timeout) {
    ++stats_.open_timeout;
    const std::string target = target_label(s->target);
    event("open-timeout:" + target, now_ns, [&] {
      return "stream " + std::to_string(s->id) + " open timeout: " + target;
    });
  } else {
    char rep_buf[16];
    std::snprintf(rep_buf, sizeof(rep_buf), "0x%02x", rep);
    const std::string target = target_label(s->target);
    event("open-fail:" + target + ":" + rep_buf, now_ns, [&] {
      return "stream " + std::to_string(s->id) + " open failed: " + target +
             " rep=" + rep_buf;
    });
  }
}

void TcpStreamManager::fail_server_connect(Stream* s, int err,
                                           std::int64_t now_ns, bool timeout) {
  close_fd(s);
  s->state = State::kOpenErr;
  s->err_rep = map_connect_errno(err, timeout);
  s->open_deadline_ns = now_ns + tcp::kTombstoneNs;
  ++stats_.open_fail;
  const std::string target = target_label(s->target);
  if (timeout) {
    ++stats_.open_timeout;
    event("connect-timeout:" + target, now_ns, [&] {
      return "stream " + std::to_string(s->id) + " connect timeout: " + target;
    });
  } else {
    ++stats_.connect_fail;
    event("connect-fail:" + target + ":" + std::to_string(err), now_ns, [&] {
      return "stream " + std::to_string(s->id) + " connect failed: " + target +
             " errno=" + std::to_string(err) + " " + std::strerror(err);
    });
  }
  tcp::Frame f;
  f.type = tcp::kFrameOpenErr;
  f.stream_id = s->id;
  f.rep = s->err_rep;
  send_frame(f);
}

void TcpStreamManager::fail_server_resolve(Stream* s, std::int64_t now_ns) {
  close_fd(s);
  s->state = State::kOpenErr;
  s->err_rep = kRepHostUnreachable;
  s->open_deadline_ns = now_ns + tcp::kTombstoneNs;
  ++stats_.open_fail;
  ++stats_.connect_fail;
  ++stats_.resolve_fail;
  const std::string target = target_label(s->target);
  event("resolve-fail:" + target, now_ns, [&] {
    return "stream " + std::to_string(s->id) + " resolve failed: " + target;
  });
  tcp::Frame f;
  f.type = tcp::kFrameOpenErr;
  f.stream_id = s->id;
  f.rep = kRepHostUnreachable;
  send_frame(f);
}

void TcpStreamManager::start_server_connect(Stream* s,
                                            const sockaddr_storage& dst,
                                            std::int64_t now_ns) {
  s->state = State::kConnecting;
  s->connect_deadline_ns = now_ns + cfg_.connect_timeout_ns;
  const int fd =
      ::socket(dst.ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    const int e = errno;
    s->fd = -1;
    fail_server_connect(s, e, now_ns, false);
    return;
  }
  const int one = 1;
  ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
  // 服务端↔出口目标这一段同样是真实 TCP, 与本地段同一套 keepalive 参数.
  if (net::enable_tcp_keepalive(fd)) {
    ++stats_.keepalive_ok;
  } else {
    ++stats_.keepalive_fail;
  }
  const socklen_t dst_len = dst.ss_family == AF_INET6
                                ? static_cast<socklen_t>(sizeof(sockaddr_in6))
                                : static_cast<socklen_t>(sizeof(sockaddr_in));
  const int rc =
      ::connect(fd, reinterpret_cast<const sockaddr*>(&dst), dst_len);
  if (rc == 0) {
    s->fd = fd;
    s->state = State::kOpen;
    enter_open_ok(s, now_ns);
    return;
  }
  if (errno == EINPROGRESS) {
    s->fd = fd;
    return;
  }
  const int e = errno;
  ::close(fd);
  s->fd = -1;
  fail_server_connect(s, e, now_ns, false);
}

void TcpStreamManager::enter_open_ok(Stream* s, std::int64_t now_ns) {
  s->state = State::kOpen;
  s->open_confirmed = false;
  s->open_retry_ns = now_ns + tcp::kOpenRetryNs;
  s->open_deadline_ns = now_ns + cfg_.open_timeout_ns;
  s->last_data_ns = static_cast<std::uint64_t>(now_ns);
  ++stats_.open_ok;
  tcp::Frame f;
  f.type = tcp::kFrameOpenOk;
  f.stream_id = s->id;
  send_frame(f);
}

void TcpStreamManager::on_local_connect(int fd,
                                        std::span<const std::uint8_t> target,
                                        std::int64_t now_ns) {
  adopt_local(fd, target, now_ns, /*socks5_reply=*/true);
}

void TcpStreamManager::on_local_forward(int fd,
                                        std::span<const std::uint8_t> target,
                                        std::int64_t now_ns) {
  adopt_local(fd, target, now_ns, /*socks5_reply=*/false);
}

void TcpStreamManager::adopt_local(int fd, std::span<const std::uint8_t> target,
                                   std::int64_t now_ns, bool socks5_reply) {
  ++stats_.accepted_connects;
  if (cfg_.server || fd < 0 || target.empty() ||
      target.size() > tcp::kMaxTargetLen) {
    if (fd >= 0) {
      if (socks5_reply) {
        send_socks5_reply(fd, kRepGeneralFailure);
      }
      ::close(fd);
    }
    return;
  }
  if (!ensure_capacity(now_ns)) {
    ++stats_.rejected_full;
    event("full", now_ns, [&] {
      return "rejected stream (" + target_label(target) +
             "): table full (max " + std::to_string(cfg_.max_streams) + ")";
    });
    if (socks5_reply) {
      send_socks5_reply(fd, kRepGeneralFailure);
    }
    ::close(fd);
    return;
  }
  // 本地应用↔客户端这一段是真实 TCP: 对端静默消失 (无 FIN/RST) 时只能靠
  // 内核 keepalive 发现, 超时后 recv 报错走 fd_errors + RST 回收.
  if (net::enable_tcp_keepalive(fd)) {
    ++stats_.keepalive_ok;
  } else {
    ++stats_.keepalive_fail;
  }
  std::uint32_t id = 0;
  for (;;) {
    id = next_id_++;
    if (id == 0) {
      continue;
    }
    if (streams_.find(id) == streams_.end()) {
      break;
    }
  }
  Stream s;
  s.id = id;
  s.state = State::kOpening;
  s.local_opened = true;
  s.socks5_reply = socks5_reply;
  s.fd = fd;
  s.target.assign(target.begin(), target.end());
  s.created_ns = now_ns;
  s.last_data_ns = static_cast<std::uint64_t>(now_ns);
  s.open_deadline_ns = now_ns + cfg_.open_timeout_ns;
  s.open_retry_ns = now_ns;
  s.send.window = current_window_bytes_;
  s.send.base_rto_ns = base_rto_ns();
  s.send.rto_ns = s.send.base_rto_ns;
  auto [it, inserted] = streams_.emplace(id, std::move(s));
  (void)inserted;
  send_open(&it->second, now_ns);
}

bool TcpStreamManager::handle_open(const tcp::Frame& f, std::int64_t now_ns) {
  if (!cfg_.server) {
    ++stats_.bad_frames;
    return true;
  }
  auto existing = streams_.find(f.stream_id);
  if (existing != streams_.end()) {
    Stream& s = existing->second;
    ++stats_.duplicate_open;
    if (s.state == State::kOpen) {
      tcp::Frame ok;
      ok.type = tcp::kFrameOpenOk;
      ok.stream_id = s.id;
      send_frame(ok);
    } else if (s.state == State::kOpenErr) {
      tcp::Frame err;
      err.type = tcp::kFrameOpenErr;
      err.stream_id = s.id;
      err.rep = s.err_rep;
      send_frame(err);
    }
    return true;
  }
  // 失败墓碑 (kOpenErr) 不占并发名额, 但不能无限堆积: 超过阈值先淘汰最老的
  // 一个墓碑. 活流数量已由 ensure_capacity 限制, 正常不会走到这里.
  if (streams_.size() >= cfg_.max_streams * 2 + 16) {
    auto oldest = streams_.end();
    for (auto it = streams_.begin(); it != streams_.end(); ++it) {
      if (it->second.state != State::kOpenErr) {
        continue;
      }
      if (oldest == streams_.end() ||
          it->second.open_deadline_ns < oldest->second.open_deadline_ns) {
        oldest = it;
      }
    }
    if (oldest != streams_.end()) {
      streams_.erase(oldest);
    }
  }
  if (!ensure_capacity(now_ns)) {
    ++stats_.rejected_full;
    event("full", now_ns, [&] {
      return "stream " + std::to_string(f.stream_id) + " rejected (" +
             target_label(f.target) + "): table full (max " +
             std::to_string(cfg_.max_streams) + ")";
    });
    tcp::Frame err;
    err.type = tcp::kFrameOpenErr;
    err.stream_id = f.stream_id;
    err.rep = kRepGeneralFailure;
    send_frame(err);
    return true;
  }

  Stream s;
  s.id = f.stream_id;
  s.state = State::kResolving;
  s.local_opened = false;
  s.target = f.target;
  s.created_ns = now_ns;
  s.last_data_ns = static_cast<std::uint64_t>(now_ns);
  s.connect_deadline_ns = now_ns + cfg_.connect_timeout_ns;
  s.send.window = current_window_bytes_;
  s.send.base_rto_ns = base_rto_ns();
  s.send.rto_ns = s.send.base_rto_ns;
  auto [it, inserted] = streams_.emplace(s.id, std::move(s));
  (void)inserted;
  Stream& slot = it->second;

  if (async_resolver_) {
    sockaddr_storage dst{};
    const ResolveStatus status = async_resolver_(f.target, now_ns, &dst);
    if (status == ResolveStatus::kPending) {
      slot.state = State::kResolving;
      return true;
    }
    if (status == ResolveStatus::kFailed) {
      fail_server_resolve(&slot, now_ns);
      return true;
    }
    start_server_connect(&slot, dst, now_ns);
    return true;
  }

  Envelope env;
  sockaddr_storage dst{};
  bool resolved = false;
  if (parse_envelope(f.target, &env)) {
    if (resolver_) {
      resolved = resolver_(f.target, now_ns, &dst);
    } else {
      resolved = envelope_addr_to_sockaddr(env.atyp, env.addr, env.port, &dst);
    }
  }
  if (!resolved) {
    fail_server_resolve(&slot, now_ns);
    return true;
  }
  start_server_connect(&slot, dst, now_ns);
  return true;
}

void TcpStreamManager::handle_open_ok(const tcp::Frame& f,
                                      std::int64_t now_ns) {
  auto it = streams_.find(f.stream_id);
  if (it == streams_.end()) {
    ++stats_.unknown_stream;
    return;
  }
  Stream& s = it->second;
  if (!s.local_opened ||
      (s.state != State::kOpening && s.state != State::kOpen)) {
    ++stats_.bad_frames;
    return;
  }
  if (s.state == State::kOpening) {
    const bool replied =
        s.fd >= 0 && (!s.socks5_reply || send_socks5_reply(s.fd, kRepSuccess));
    if (!replied) {
      ++stats_.fd_errors;
      close_fd(&s);
      streams_.erase(it);
      return;
    }
    s.state = State::kOpen;
    s.open_confirmed = true;
    s.open_retry_ns = 0;
    s.open_deadline_ns = 0;
    s.last_data_ns = static_cast<std::uint64_t>(now_ns);
    ++stats_.open_ok;
    send_ack(&s);
    return;
  }
  // 重复的 OPEN_OK: 说明服务端没收到确认 ACK, 再回一次.
  send_ack(&s);
}

void TcpStreamManager::handle_open_err(const tcp::Frame& f,
                                       std::int64_t now_ns) {
  auto it = streams_.find(f.stream_id);
  if (it == streams_.end()) {
    ++stats_.unknown_stream;
    return;
  }
  Stream& s = it->second;
  if (!s.local_opened || s.state != State::kOpening) {
    ++stats_.bad_frames;
    return;
  }
  const std::uint8_t rep =
      (f.rep >= kRepGeneralFailure && f.rep <= kRepAtypNotSupported)
          ? f.rep
          : kRepGeneralFailure;
  const std::uint32_t id = s.id;
  fail_client_open(&s, rep, now_ns, false);
  streams_.erase(id);
}

bool TcpStreamManager::apply_fin_if_ready(Stream* s, bool* progressed) {
  if (s->recv.fin_ready()) {
    s->recv.apply_fin();
    if (s->fd >= 0) {
      ::shutdown(s->fd, SHUT_WR);
    }
    if (progressed != nullptr) {
      *progressed = true;
    }
    return true;
  }
  return false;
}

bool TcpStreamManager::flush_to_local(Stream* s, bool* progressed) {
  if (progressed != nullptr) {
    *progressed = false;
  }
  if (s->fd < 0) {
    return true;
  }
  for (;;) {
    // 同一批到达的连续流帧合并成一次 send: 本地回环连接上的一次写会被
    // 内核切成一个 loopback 段并在发送上下文里立刻跑接收软中断, 逐帧写
    // 让这部分开销按帧数放大. 最多一次写 64 KiB.
    const std::size_t len =
        s->recv.copy_head(local_write_buf_.data(), local_write_buf_.size());
    if (len == 0) {
      break;
    }
    const ssize_t n = ::send(s->fd, local_write_buf_.data(), len, MSG_NOSIGNAL);
    if (n > 0) {
      s->recv.consume_contiguous(static_cast<std::size_t>(n));
      if (progressed != nullptr) {
        *progressed = true;
      }
      continue;
    }
    if (n < 0 && errno == EINTR) {
      continue;
    }
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      break;
    }
    return false;
  }
  return true;
}

void TcpStreamManager::begin_local_batch() { local_batch_ = true; }

void TcpStreamManager::end_local_batch(std::int64_t now_ns) {
  local_batch_ = false;
  if (dirty_streams_.empty()) {
    return;
  }
  // 直接遍历成员表, 批末统一 clear() 保留容量, 不在每批进出时丢 buffer.
  for (const std::uint32_t id : dirty_streams_) {
    auto it = streams_.find(id);
    if (it == streams_.end()) {
      continue;
    }
    Stream& s = it->second;
    s.local_dirty = false;
    if (s.fd < 0) {
      continue;
    }
    bool progressed = false;
    if (!flush_to_local(&s, &progressed)) {
      ++stats_.fd_errors;
      send_rst_and_close(&s, 0, true);
      streams_.erase(it);
      continue;
    }
    bool fin_progressed = false;
    apply_fin_if_ready(&s, &fin_progressed);
    // 与逐帧路径 flush 后的判据一致: 有暂存段但 rcv_nxt 处不可交付 = 本批
    // 收到过乱序帧, 立刻回 ACK/SACK, 不等 5ms 延迟定时.
    const bool out_of_order = !s.recv.segs.empty() && s.recv.head().empty();
    if (s.ack_now || out_of_order || s.rx_ack_pending >= 8) {
      send_ack(&s);
    } else if (s.rx_ack_pending > 0 && s.ack_due_ns == 0) {
      s.ack_due_ns = now_ns + 5 * tcp::kMs;
    }
    if (stream_done(s)) {
      send_ack(&s);
      close_fd(&s);
      streams_.erase(it);
    }
  }
  dirty_streams_.clear();
}

bool TcpStreamManager::read_and_send(Stream* s, std::int64_t now_ns) {
  if (s->fd < 0 || s->read_eof || s->state != State::kOpen ||
      (cfg_.server && !s->open_confirmed)) {
    return true;
  }
  if (budget_ == nullptr || !budget_->configured()) {
    return true;
  }
  std::array<std::uint8_t, tcp::kMaxChunk> buf;
  std::size_t read_poll = 0;
  while (!s->read_eof && read_poll < cfg_.max_read_bytes_per_poll) {
    if (!s->send.can_queue(1)) {
      if (stream_has_pending_input(*s)) {
        ++stats_.window_limited;
        budget_->note_backlog(now_ns);
      }
      break;
    }
    const std::size_t win = s->send.in_flight();
    const std::size_t room = s->send.window - win;
    if (budget_->paused(now_ns)) {
      if (stream_has_pending_input(*s)) {
        budget_->note_backlog(now_ns);
      }
      break;
    }
    // 正常路径按整帧等令牌并直接 recv, 不再每帧做一次 FIONREAD: poll 已经
    // 告诉我们可读, 令牌够发一满帧时只需读走它; 只有令牌不足一整帧时才去
    // 查 socket 里是不是只有一小段, 免得交互小包为凑整帧白等一个令牌周期.
    const std::size_t left = cfg_.max_read_bytes_per_poll - read_poll;
    const std::size_t chunk =
        std::min<std::size_t>(tcp::kMaxChunk, std::min(room, left));
    if (chunk == 0) {
      break;
    }
    refill_tokens(now_ns);
    std::size_t want = chunk;
    if (tokens_ + 1e-6 < static_cast<double>(want)) {
      std::size_t avail = pending_input_bytes(*s);
      if (avail == 0) {
        // FIONREAD 为 0 可能是 EOF, 也可能只是数据还没到. 用 peek 区分:
        // 0 = 对端关闭, 这里补 FIN; EAGAIN 直接回去睡.
        std::uint8_t byte = 0;
        const ssize_t pn = ::recv(s->fd, &byte, 1, MSG_PEEK | MSG_DONTWAIT);
        if (pn == 0) {
          s->read_eof = true;
          s->send.queue_fin();
          tcp::Frame f;
          f.type = tcp::kFrameFin;
          f.stream_id = s->id;
          f.seq = s->send.fin_seq;
          send_frame(f);
          s->send.arm_timer(now_ns);
          break;
        }
        if (pn < 0 && errno == EINTR) {
          continue;
        }
        if (pn < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
          break;
        }
        if (pn < 0) {
          return false;
        }
        avail = pending_input_bytes(*s);
        if (avail == 0) {
          avail = 1;  // FIONREAD 的瞬时 0: 至少有刚才 peek 到的那一个字节
        }
      }
      want = std::min(chunk, avail);
      if (want == 0) {
        break;
      }
      if (tokens_ + 1e-6 < static_cast<double>(want)) {
        ++stats_.throttle_waits;
        budget_->note_backlog(now_ns);
        break;
      }
    }
    const ssize_t n = ::recv(s->fd, buf.data(), want, MSG_DONTWAIT);
    if (n > 0) {
      read_poll += static_cast<std::size_t>(n);
      tokens_ = std::max(0.0, tokens_ - static_cast<double>(n));
      const std::size_t got = static_cast<std::size_t>(n);
      s->rx_pending_hint =
          s->rx_pending_hint > got ? s->rx_pending_hint - got : 0;
      const std::uint64_t seq = s->send.next_seq;
      const auto payload = std::span<const std::uint8_t>(
          buf.data(), static_cast<std::size_t>(n));
      if (!s->send.queue_data(payload)) {
        ++stats_.fd_errors;
        return false;
      }
      s->send.mark_data_sent(seq, now_ns);
      (void)send_data_frame(s->id, seq, payload);
      s->send.arm_timer(now_ns);
      s->last_data_ns = static_cast<std::uint64_t>(now_ns);
      stats_.tx_data_bytes += static_cast<std::uint64_t>(n);
      continue;
    }
    if (n == 0) {
      s->read_eof = true;
      s->rx_pending_hint = 0;
      s->send.queue_fin();
      tcp::Frame f;
      f.type = tcp::kFrameFin;
      f.stream_id = s->id;
      f.seq = s->send.fin_seq;
      send_frame(f);
      s->send.arm_timer(now_ns);
      break;
    }
    if (errno == EINTR) {
      continue;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      break;
    }
    return false;
  }
  return true;
}

void TcpStreamManager::handle_data(const tcp::Frame& f, std::int64_t now_ns) {
  auto it = streams_.find(f.stream_id);
  if (it == streams_.end()) {
    ++stats_.unknown_stream;
    // 流在本端已结束 (例如最后的 ACK 丢了), 对端还在重发 DATA/FIN. 回一个
    // RST 让对端立刻释放, 否则它会一直重传到空闲超时.
    tcp::Frame rst;
    rst.type = tcp::kFrameRst;
    rst.stream_id = f.stream_id;
    if (send_frame(rst)) {
      ++stats_.reset_sent;
    }
    return;
  }
  Stream& s = it->second;
  if (s.state != State::kOpen) {
    ++stats_.bad_frames;
    return;
  }
  if (cfg_.server && !s.open_confirmed) {
    s.open_confirmed = true;
    s.open_retry_ns = 0;
    s.open_deadline_ns = 0;
  }
  if (!s.local_opened && !s.open_confirmed) {
    return;
  }
  bool accepted = false;
  if (!s.recv.on_data(f.seq, f.payload, &accepted)) {
    ++stats_.bad_frames;
    return;
  }
  if (accepted) {
    s.last_data_ns = static_cast<std::uint64_t>(now_ns);
    stats_.rx_data_bytes += static_cast<std::uint64_t>(f.payload.size());
  }
  // 批处理: 同一轮从线缆读进来的流帧先留在 RecvState, 批末一次合并写本地
  // socket. ACK 也推迟到批末, 因为 rcv_nxt 只有在数据真正写进本地 socket 后
  // 才前移, 提前 ACK 会把旧序号发回去. 批内已有连续数据时, 后续乱序帧也会
  // 落进这里: 批末 flush 后若仍有空洞或本批收到过重复帧, 由 end_local_batch
  // 立刻回 ACK/SACK. 若 rcv_nxt 处本身就是空洞 (head() 为空), 走下面原路径.
  if (local_batch_ && !s.recv.head().empty()) {
    if (!s.local_dirty) {
      s.local_dirty = true;
      dirty_streams_.push_back(s.id);
    }
    if (accepted) {
      ++s.rx_ack_pending;
      if (s.ack_due_ns == 0) {
        s.ack_due_ns = now_ns + 5 * tcp::kMs;
      }
    } else {
      s.ack_now = true;
    }
    return;
  }
  bool progressed = false;
  if (!flush_to_local(&s, &progressed)) {
    ++stats_.fd_errors;
    send_rst_and_close(&s, 0, true);
    streams_.erase(it);
    return;
  }
  bool fin_progressed = false;
  apply_fin_if_ready(&s, &fin_progressed);
  const bool out_of_order = !s.recv.segs.empty() && s.recv.head().empty();
  if (!accepted || out_of_order) {
    send_ack(&s);
  } else {
    ++s.rx_ack_pending;
    if (s.rx_ack_pending >= 8) {
      send_ack(&s);
    } else if (s.ack_due_ns == 0) {
      s.ack_due_ns = now_ns + 5 * tcp::kMs;
    }
  }
  if (stream_done(s)) {
    send_ack(&s);
    close_fd(&s);
    streams_.erase(it);
  }
}

void TcpStreamManager::handle_ack(const tcp::Frame& f, std::int64_t now_ns) {
  auto it = streams_.find(f.stream_id);
  if (it == streams_.end()) {
    ++stats_.unknown_stream;
    return;
  }
  Stream& s = it->second;
  if (s.state != State::kOpen) {
    ++stats_.bad_frames;
    return;
  }
  if (cfg_.server && !s.open_confirmed) {
    s.open_confirmed = true;
    s.open_retry_ns = 0;
    s.open_deadline_ns = 0;
  }
  const bool advanced = s.send.on_ack(f.seq, now_ns, f.sacks);
  if (s.send.rtt_sample_ns > 0) {
    note_tcp_rtt(s.send.rtt_sample_ns);
  }
  // 重复 ACK 要凑够 3 个才快重传: 两个包在 WiFi/用户态发送路径上互相
  // 超车很常见, 阈值太低会把乱序当丢包, 重传又制造更多乱序.
  if (!advanced && s.send.dup_acks >= 3 && s.send.has_unacked() &&
      f.seq == s.send.acked_seq && !f.sacks.empty()) {
    // 重复 ACK + SACK 已经指出哪个段没到; 不等 RTO, 直接选择重传 (仍走令牌桶).
    s.send.dup_acks = 0;
    ++stats_.fast_retx;
    enqueue_retransmit(&s);
    s.send.next_retx_ns = now_ns + s.send.rto_ns;
  }
  if (stream_done(s)) {
    close_fd(&s);
    streams_.erase(it);
  }
}

void TcpStreamManager::handle_fin(const tcp::Frame& f,
                                  std::int64_t /*now_ns*/) {
  auto it = streams_.find(f.stream_id);
  if (it == streams_.end()) {
    ++stats_.unknown_stream;
    tcp::Frame rst;
    rst.type = tcp::kFrameRst;
    rst.stream_id = f.stream_id;
    if (send_frame(rst)) {
      ++stats_.reset_sent;
    }
    return;
  }
  Stream& s = it->second;
  if (s.state != State::kOpen) {
    ++stats_.bad_frames;
    return;
  }
  if (cfg_.server && !s.open_confirmed) {
    s.open_confirmed = true;
    s.open_retry_ns = 0;
    s.open_deadline_ns = 0;
  }
  bool accepted = false;
  if (!s.recv.on_fin(f.seq, &accepted)) {
    ++stats_.bad_frames;
    return;
  }
  bool progressed = false;
  if (!flush_to_local(&s, &progressed)) {
    ++stats_.fd_errors;
    send_rst_and_close(&s, 0, true);
    streams_.erase(it);
    return;
  }
  bool fin_progressed = false;
  apply_fin_if_ready(&s, &fin_progressed);
  send_ack(&s);
  if (stream_done(s)) {
    close_fd(&s);
    streams_.erase(it);
  }
}

void TcpStreamManager::handle_rst(const tcp::Frame& f, std::int64_t now_ns) {
  auto it = streams_.find(f.stream_id);
  if (it == streams_.end()) {
    ++stats_.unknown_stream;
    return;
  }
  Stream& s = it->second;
  if (s.local_opened && s.state == State::kOpening && s.fd >= 0) {
    if (s.socks5_reply) {
      send_socks5_reply(s.fd, kRepGeneralFailure);
    }
    ++stats_.open_fail;
    const std::string target = target_label(s.target);
    event("rst-open:" + target, now_ns, [&] {
      return "stream " + std::to_string(s.id) + " reset during open: " + target;
    });
  }
  ++stats_.reset_recv;
  close_fd(&s);
  streams_.erase(it);
}

void TcpStreamManager::on_frame(std::span<const std::uint8_t> plain,
                                std::int64_t now_ns) {
  tcp::Frame& f = rx_frame_;
  if (!tcp::decode_frame(plain, &f)) {
    ++stats_.bad_frames;
    return;
  }
  switch (f.type) {
    case tcp::kFrameOpen:
      handle_open(f, now_ns);
      break;
    case tcp::kFrameOpenOk:
      handle_open_ok(f, now_ns);
      break;
    case tcp::kFrameOpenErr:
      handle_open_err(f, now_ns);
      break;
    case tcp::kFrameData:
      handle_data(f, now_ns);
      break;
    case tcp::kFrameAck:
      handle_ack(f, now_ns);
      break;
    case tcp::kFrameFin:
      handle_fin(f, now_ns);
      break;
    case tcp::kFrameRst:
      handle_rst(f, now_ns);
      break;
  }
}

void TcpStreamManager::poll(std::int64_t now_ns) {
  if (owns_budget_ && budget_ != nullptr && budget_->configured()) {
    budget_->tick(now_ns);
  }
  refill_tokens(now_ns);
  refresh_rate_windows(now_ns);
  sweep_idle(now_ns);
  drain_retx(now_ns);
  for (auto it = streams_.begin(); it != streams_.end();) {
    Stream& s = it->second;
    if (s.state == State::kOpenErr) {
      if (now_ns >= s.open_deadline_ns) {
        it = streams_.erase(it);
      } else {
        ++it;
      }
      continue;
    }
    if (s.state == State::kResolving) {
      if (!async_resolver_ || now_ns >= s.connect_deadline_ns) {
        fail_server_resolve(&s, now_ns);
        ++it;
        continue;
      }
      sockaddr_storage dst{};
      const ResolveStatus status = async_resolver_(s.target, now_ns, &dst);
      if (status == ResolveStatus::kResolved) {
        start_server_connect(&s, dst, now_ns);
      } else if (status == ResolveStatus::kFailed) {
        fail_server_resolve(&s, now_ns);
      }
      ++it;
      continue;
    }
    if (s.state == State::kConnecting) {
      int err = 0;
      const int rc = tcp_connect_check(s.fd, &err);
      if (rc == 1) {
        enter_open_ok(&s, now_ns);
        ++it;
        continue;
      }
      if (rc < 0) {
        fail_server_connect(&s, err, now_ns, false);
        ++it;
        continue;
      }
      if (now_ns >= s.connect_deadline_ns) {
        fail_server_connect(&s, ETIMEDOUT, now_ns, true);
        ++it;
        continue;
      }
      ++it;
      continue;
    }
    if (s.state == State::kOpening) {
      if (now_ns >= s.open_deadline_ns) {
        fail_client_open(&s, kRepGeneralFailure, now_ns, true);
        it = streams_.erase(it);
        continue;
      }
      if (now_ns >= s.open_retry_ns) {
        send_open(&s, now_ns);
      }
      ++it;
      continue;
    }

    // kOpen
    if (cfg_.server && !s.open_confirmed) {
      if (now_ns >= s.open_deadline_ns) {
        ++stats_.open_timeout;
        const std::string target = target_label(s.target);
        event("open-confirm:" + target, now_ns, [&] {
          return "stream " + std::to_string(s.id) +
                 " open confirm timeout: " + target;
        });
        send_rst_and_close(&s, 0, true);
        it = streams_.erase(it);
        continue;
      }
      if (now_ns >= s.open_retry_ns) {
        tcp::Frame ok;
        ok.type = tcp::kFrameOpenOk;
        ok.stream_id = s.id;
        send_frame(ok);
        s.open_retry_ns = now_ns + tcp::kOpenRetryNs;
      }
      ++it;
      continue;
    }

    bool progressed = false;
    if (!flush_to_local(&s, &progressed)) {
      ++stats_.fd_errors;
      send_rst_and_close(&s, 0, true);
      it = streams_.erase(it);
      continue;
    }
    bool fin_progressed = false;
    apply_fin_if_ready(&s, &fin_progressed);
    if (progressed || fin_progressed) {
      send_ack(&s);
    } else if (s.ack_due_ns != 0 && now_ns >= s.ack_due_ns) {
      send_ack(&s);
    }

    if (s.send.retransmit_due(now_ns)) {
      // RTO 往往分不清真丢包和 ACK 延迟; 一次只重发最早几个缺口, 其余靠
      // SACK/重复 ACK 选择重传, 避免把整窗未确认段全部倒出去造成风暴.
      enqueue_retransmit(&s, 8);
    }

    if (!read_and_send(&s, now_ns)) {
      ++stats_.fd_errors;
      send_rst_and_close(&s, 0, true);
      it = streams_.erase(it);
      continue;
    }
    if (stream_done(s)) {
      send_ack(&s);
      close_fd(&s);
      it = streams_.erase(it);
      continue;
    }
    ++it;
  }
  drain_retx(now_ns);
}

void TcpStreamManager::append_pollfds(std::vector<pollfd>* out,
                                      std::int64_t now_ns) {
  if (out == nullptr) {
    return;
  }
  refill_tokens(now_ns);
  const bool paused =
      budget_ != nullptr && budget_->configured() && budget_->paused(now_ns);
  for (const auto& entry : streams_) {
    const Stream& s = entry.second;
    if (s.fd < 0) {
      continue;
    }
    short events = 0;
    if (s.state == State::kConnecting) {
      events |= POLLOUT;
    } else if (s.state == State::kOpen) {
      if (!cfg_.server || s.open_confirmed) {
        bool can = can_read_local(s) && !paused;
        if (can) {
          const std::size_t room = s.send.window - s.send.in_flight();
          const std::size_t chunk = std::min(tcp::kMaxChunk, room);
          if (tokens_ + 1e-6 < static_cast<double>(chunk)) {
            // 令牌不足一整帧时, 才需要 FIONREAD 看 socket 里是不是只有
            // 一小段可读数据. 令牌够时直接监听 POLLIN: 数据来了就发,
            // 没数据就睡, 每轮主循环省掉一次 ioctl.
            const std::size_t pending = pending_input_bytes(s);
            const std::size_t target = std::min(pending, chunk);
            can = target > 0 && tokens_ + 1e-6 >= static_cast<double>(target);
          }
        }
        if (can) {
          events |= POLLIN;
        }
      }
      if (!s.recv.head().empty()) {
        events |= POLLOUT;
      }
    }
    if (events != 0) {
      out->push_back(pollfd{s.fd, events, 0});
    }
  }
}

std::int64_t TcpStreamManager::next_deadline_ns(std::int64_t now_ns) {
  refill_tokens(now_ns);
  std::int64_t deadline = std::numeric_limits<std::int64_t>::max();
  const bool configured = budget_ != nullptr && budget_->configured();
  const bool paused = configured && budget_->paused(now_ns);
  if (configured) {
    if (next_window_update_ns_ > 0) {
      deadline = std::min(deadline, next_window_update_ns_);
    }
    if (paused) {
      deadline = std::min(deadline, budget_->paused_until_ns());
    }
  }
  for (const auto& entry : streams_) {
    const Stream& s = entry.second;
    if (s.state == State::kOpenErr) {
      deadline = std::min(deadline, s.open_deadline_ns);
    } else if (s.state == State::kResolving || s.state == State::kConnecting) {
      deadline = std::min(deadline, s.connect_deadline_ns);
    } else if (s.state == State::kOpening) {
      deadline = std::min(deadline, s.open_retry_ns);
      deadline = std::min(deadline, s.open_deadline_ns);
    } else {
      if (cfg_.server && !s.open_confirmed) {
        deadline = std::min(deadline, s.open_retry_ns);
        deadline = std::min(deadline, s.open_deadline_ns);
      }
      if (s.send.has_unacked() && s.send.next_retx_ns > 0) {
        deadline = std::min(deadline, s.send.next_retx_ns);
      }
      if (s.ack_due_ns != 0) {
        deadline = std::min(deadline, s.ack_due_ns);
      }
      if (cfg_.idle_timeout_ns > 0) {
        const std::int64_t idle_deadline =
            static_cast<std::int64_t>(s.last_data_ns) + cfg_.idle_timeout_ns +
            1;
        deadline = std::min(deadline, idle_deadline);
      }
      if (!paused && can_read_local(s) && configured) {
        const std::size_t room = s.send.window > s.send.in_flight()
                                     ? s.send.window - s.send.in_flight()
                                     : 0;
        const std::size_t chunk = std::min(tcp::kMaxChunk, room);
        const double burst = token_burst_bytes();
        const double gate = std::min(static_cast<double>(chunk), burst);
        // 令牌够发一满帧时不需要知道 socket 里有多少数据: 可读事件会由
        // poll 唤醒. 只有令牌不足时才用 FIONREAD 估算等多少令牌合适.
        if (chunk > 0 && tokens_ + 1e-6 < gate) {
          const std::size_t pending = pending_input_bytes(s);
          const std::size_t target = std::min(pending, chunk);
          const double need = std::min(static_cast<double>(target), burst);
          if (target > 0 && tokens_ + 1e-6 < need) {
            const double rate = effective_rate();
            if (rate > 0.0) {
              const double wait_ns = (need - tokens_) / rate * 1.0e9;
              const auto wait = static_cast<std::int64_t>(std::ceil(wait_ns));
              deadline =
                  std::min(deadline, now_ns + std::max<std::int64_t>(wait, 1));
            }
          }
        }
      }
    }
  }
  if (!retx_queue_.empty() && configured && !paused) {
    const auto& front = retx_queue_.front();
    double need = 0.0;
    if (!front.fin) {
      auto it = streams_.find(front.stream_id);
      if (it != streams_.end()) {
        const tcp::SendState::Segment* seg =
            it->second.send.find_segment(front.seq);
        if (seg != nullptr) {
          need = static_cast<double>(seg->data.size());
        }
      }
    }
    if (tokens_ + 1e-6 >= need) {
      // 令牌足够: 立刻回来把它发掉, 不能等下一个外部事件.
      deadline = std::min(deadline, now_ns);
    } else {
      const double rate = effective_rate();
      if (rate > 0.0) {
        const double wait_ns = (need - tokens_) / rate * 1.0e9;
        const auto wait = static_cast<std::int64_t>(std::ceil(wait_ns));
        deadline = std::min(deadline, now_ns + std::max<std::int64_t>(wait, 1));
      }
    }
  }
  return deadline;
}

}  // namespace ga::proxy
