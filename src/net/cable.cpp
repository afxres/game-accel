#include "net/cable.h"

#include <arpa/inet.h>
#include <errno.h>
#include <openssl/rand.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <cstring>

#include "carrier/raw_tcp_socket.h"
#include "carrier/tcp_header.h"
#include "carrier/tcp_state.h"
#include "net/udp_socket.h"

namespace ga::net {
namespace {

using Clock = std::chrono::steady_clock;

uint64_t mono_ns() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(
          Clock::now().time_since_epoch())
          .count());
}

std::string ip_str(uint32_t addr) {
  char buf[16];
  std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
                static_cast<unsigned>((addr >> 24) & 0xffu),
                static_cast<unsigned>((addr >> 16) & 0xffu),
                static_cast<unsigned>((addr >> 8) & 0xffu),
                static_cast<unsigned>(addr & 0xffu));
  return buf;
}

uint32_t addr_of(const sockaddr_storage& ss) {
  const auto* in = reinterpret_cast<const sockaddr_in*>(&ss);
  return in->sin_family == AF_INET ? ntohl(in->sin_addr.s_addr) : 0;
}

uint16_t port_of(const sockaddr_storage& ss) {
  const auto* in = reinterpret_cast<const sockaddr_in*>(&ss);
  return in->sin_family == AF_INET ? ntohs(in->sin_port) : 0;
}

sockaddr_storage make_addr(uint32_t ip, uint16_t port) {
  sockaddr_storage ss{};
  auto* in = reinterpret_cast<sockaddr_in*>(&ss);
  in->sin_family = AF_INET;
  in->sin_addr.s_addr = htonl(ip);
  in->sin_port = htons(port);
  return ss;
}

// 源地址选择: connect 一个 UDP socket 到目标, 读 getsockname. 只做路由查询,
// 不发包. DNS 会拖进 getaddrinfo/NSS, 破坏全静态构建, 所以只吃点分十进制.
uint32_t local_ipv4_for(uint32_t dst) {
  if ((dst >> 24) == 127u) {
    return 0x7f000001u;
  }
  const int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    return 0;
  }
  sockaddr_in d{};
  d.sin_family = AF_INET;
  d.sin_port = htons(9);
  d.sin_addr.s_addr = htonl(dst);
  uint32_t out = 0;
  if (::connect(fd, reinterpret_cast<const sockaddr*>(&d), sizeof(d)) == 0) {
    sockaddr_in self{};
    socklen_t len = sizeof(self);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&self), &len) == 0) {
      out = ntohl(self.sin_addr.s_addr);
    }
  }
  ::close(fd);
  return out;
}

// 密码学安全随机数. 失败必须让调用方知道: ISN 的 secret 不能悄悄退化成
// 单调时钟 (可预测), 否则那条连接从一开始就不是不可猜的.
bool random_u64(uint64_t* out) {
  return out != nullptr &&
         RAND_bytes(reinterpret_cast<unsigned char*>(out), sizeof(*out)) == 1;
}

// SYN 重传间隔: 退避 + 抖动. 固定 500ms 重发一模一样的 SYN, 本身就是一条
// 不依赖载荷内容的行为指纹; 退避也让丢包恢复更接近真实栈.
int syn_retry_delay_ms(int attempt) {
  int base = 300;
  for (int i = 0; i < attempt && base < 2000; ++i) {
    base *= 2;
  }
  if (base > 2000) {
    base = 2000;
  }
  uint64_t jitter = 0;
  if (!random_u64(&jitter)) {
    // 重传抖动不是安全参数: 允许退回单调时钟. ISN 的 secret 是 fail-closed
    // 的 (RAND 失败时 open() 直接 kEnvBroken), 这里不会把可预测性带进 ISN.
    jitter = mono_ns();
  }
  return base + static_cast<int>(jitter % 401ULL);
}

bool send_pending(ga::carrier::RawTcpSocket& sock, ga::carrier::TcpMinState& sm,
                  std::string* err) {
  std::array<uint8_t, 2048> out{};
  const size_t n = sm.emit_pending(out);
  if (n == 0) {
    *err = "emit_pending returned 0";
    return false;
  }
  return sock.send_wire({out.data(), n}, sm.ep().dst_addr, sm.ep().dst_port,
                        err);
}

const char* step_name(ga::carrier::TcpStep s) {
  switch (s) {
    case ga::carrier::TcpStep::kSendSyn:
      return "SYN";
    case ga::carrier::TcpStep::kSendSynAck:
      return "SYN|ACK";
    case ga::carrier::TcpStep::kSendAck:
      return "ACK";
    case ga::carrier::TcpStep::kSendRst:
      return "RST";
    default:
      return "";
  }
}

// ── UDP 线缆 ────────────────────────────────────────────────────────────────

// IP 包长度 = 载荷 + UDP 头 8 + IP 头 (IPv4 20 / IPv6 40).
size_t udp_ip_overhead(const sockaddr_storage* peer) {
  const bool v6 = peer != nullptr && peer->ss_family == AF_INET6;
  return (v6 ? 40u : 20u) + 8u;
}

class UdpCable final : public Cable {
 public:
  OpenStatus open(const CableConfig& cfg, std::string* err) override {
    cfg_ = cfg;
    sock_.set_buffers(cfg.rcvbuf, cfg.rcvbuf);
    if (!sock_.bind(cfg.server ? cfg.port : 0,
                    cfg.server ? cfg.bind : "0.0.0.0")) {
      std::snprintf(err_buf_, sizeof(err_buf_), "bind failed: %s",
                    std::strerror(errno));
      *err = err_buf_;
      return OpenStatus::kEnvBroken;
    }
    if (!cfg.server) {
      peer_ = cfg.peer;
    }
    return OpenStatus::kOk;
  }

  bool send(std::span<const uint8_t> data, const sockaddr_storage& peer,
            std::string* err) override {
    const bool ok = send_once(data, peer, err);
    if (!ok) {
      ++tx_failed_;
    }
    return ok;
  }

  bool send_once(std::span<const uint8_t> data, const sockaddr_storage& peer,
                 std::string* err) {
    if (sock_.send(data, peer) < 0) {
      std::snprintf(err_buf_, sizeof(err_buf_), "sendto failed: %s",
                    std::strerror(errno));
      *err = err_buf_;
      return false;
    }
    tx_ip_bytes_ += data.size() + udp_ip_overhead(&peer);
    ++tx_;
    return true;
  }

  ssize_t recv(std::span<uint8_t> buf, sockaddr_storage* peer,
               int timeout_ms) override {
    // MSG_TRUNC: 多出来的 datagram 必须被**看见**. 不传的话内核只拷前
    // buf.size() 字节并如实返回 buf.size() — 上层拿到的是一条"长度合法,
    // 内容是残片"的记录, 一路走到 AEAD 才失败, 症状是"偶发认证失败".
    // 传了之后返回值是原始长度, 整包照样从队列消费, 判超长即刻丢弃.
    const ssize_t n = sock_.recv(buf, peer, timeout_ms, MSG_TRUNC);
    if (n > 0) {
      // MSG_TRUNC 下 n 是原始 datagram 长度, 即便超长也已经上了线.
      rx_ip_bytes_ += static_cast<uint64_t>(n) + udp_ip_overhead(peer);
    }
    if (n > static_cast<ssize_t>(buf.size())) {
      ++rx_trunc_;
      errno = EMSGSIZE;  // 让上层走"这一包不要", 而不是拿残片去解密
      return -1;
    }
    if (n > 0) {
      ++rx_;
    }
    return n;
  }

  CableKind kind() const override { return CableKind::kUdp; }
  bool established() const override { return sock_.valid(); }
  size_t max_payload() const override { return 1500; }
  int fd() const override { return sock_.fd(); }
  // UDP 线缆没有定时器: 内核替我们记着一切, 没有要按时推进的状态.
  std::int64_t next_timer_ns() const override { return kNoDeadlineNs; }
  uint64_t tx_frames() const override { return tx_; }
  uint64_t rx_frames() const override { return rx_; }
  uint64_t tx_ip_bytes() const override { return tx_ip_bytes_; }
  uint64_t rx_ip_bytes() const override { return rx_ip_bytes_; }
  uint64_t tx_failed() const override { return tx_failed_; }
  uint64_t rx_truncated() const override { return rx_trunc_; }

  std::string describe() const override {
    if (cfg_.server) {
      return "udp " + cfg_.bind + ":" + std::to_string(sock_.local_port());
    }
    return "udp -> " + format_addr(peer_);
  }

 private:
  UdpSocket sock_;
  CableConfig cfg_{};
  sockaddr_storage peer_{};
  char err_buf_[256]{};
  uint64_t tx_ = 0;
  uint64_t rx_ = 0;
  uint64_t tx_ip_bytes_ = 0;
  uint64_t rx_ip_bytes_ = 0;
  uint64_t tx_failed_ = 0;
  uint64_t rx_trunc_ = 0;
};

// ── fakeTCP 线缆 ────────────────────────────────────────────────────────────
//
// TCP 三次握手封在 open() 里: 上层从未见过 SYN/SYN|ACK/ACK, 只见到
// established 之后的 PSH|ACK payload. 这就是"换线缆不改会话状态机"的那一刀.
//
// 一根线缆是**单条连接**: 一个 TcpMinState 绑一个四元组, 其它四元组的包
// 在 open/recv 里被丢掉. 多客户端不是把状态机拆成 map(那要重写 Carrier 的
// 收发语义), 而是每个 worker 各开一根线缆, 各自认领一个 SYN; BPF 在认领前
// 只放行 SYN, 认领后钉死该对端的四元组, 所以数据包只会进属主那一个 socket —
// userspace 仍比较一次四元组, 兜住"包在 filter 收窄之前已经入队"的握手窗口.
// 只比 IP 时, 同机两个只差端口的客户端会互相喂包, 见下面两处 src_port 比较.

class FakeTcpCable final : public Cable {
 public:
  OpenStatus open(const CableConfig& cfg, std::string* err) override {
    cfg_ = cfg;

    ga::carrier::RawTcpConfig rc;
    rc.max_payload = kMtuPayload;
    rc.rcvbuf = cfg.rcvbuf;
    // 跨主机生产流量: 校验和不符的段 (伪造或损坏) 不能进状态机.
    // raw-* 诊断命令不打开这个开关 (回环上有 CHECKSUM_PARTIAL 占位符).
    rc.verify_checksum = true;
    // server 只看目的端口; client 同时按对端端口过滤, 避免把同端口的其它
    // 连接误收进来. BPF 在包进 userspace 之前就滤掉, 这既是正确性也是礼貌:
    // 不过滤的 raw socket 在外部看起来就是一次端口扫描.
    if (cfg.server) {
      rc.filter_dst_port = cfg.port;
      // 空闲时只让 SYN 进来. 不收窄的话每个 worker 的 raw socket 都会各收
      // 一份全部数据包 (BPF 只看目的端口), 再在 userspace 按四元组丢掉,
      // CPU 与 --workers 成正比 — 实测 8 worker 服务 1 个客户端时, 复制成本
      // 比真正干活的那一份还高. 收窄到 SYN 后空闲 worker 在核心里就看不到数据.
      rc.filter_syn_only = true;
    } else {
      // 客户端: 回程包 eth src=对端端口, dst=本地端口. 两个方向都按
      // 四元组建前的已知值过滤; local_port=0 时沿用旧行为 (dst=对端端口).
      rc.filter_dst_port =
          cfg.local_port != 0 ? cfg.local_port : port_of(cfg.peer);
      rc.filter_src_port = port_of(cfg.peer);
    }
    if (!sock_.open(rc, err)) {
      return OpenStatus::kEnvBroken;
    }

    uint64_t secret = 0;
    if (!random_u64(&secret)) {
      *err = "RAND_bytes failed";
      return OpenStatus::kEnvBroken;
    }
    ga::carrier::Endpoints ep{};
    uint32_t initial_syn_seq = 0;

    if (cfg.server) {
      // 被动端: 等 SYN, 从 SYN 里学自己的地址和对端地址. ISN 依赖四元组,
      // 四元组在 SYN 到达前不存在, 所以状态机只能这时才建.
      ga::carrier::ParsedSegment syn;
      const auto deadline =
          Clock::now() + std::chrono::milliseconds(cfg.handshake_timeout_ms);
      bool got_syn = false;
      while (Clock::now() < deadline) {
        if (!sock_.recv(&syn, 100)) {
          continue;
        }
        if ((syn.flags & ga::carrier::kSyn) == 0 ||
            (syn.flags & ga::carrier::kAck) != 0) {
          continue;  // 半连接之外的包, 不回应 (回什么都会被内核 RST 盖掉)
        }
        // 多 worker 共用一个端口: 每个 raw socket 都会收到同一个 SYN.
        // 先认领再建状态机, 保证一个客户端只落到一个 worker 上.
        const sockaddr_storage candidate =
            make_addr(syn.ep.src_addr, syn.ep.src_port);
        if (cfg.claim_peer != nullptr && !cfg.claim_peer(candidate)) {
          continue;
        }
        got_syn = true;
        break;
      }
      if (!got_syn) {
        *err =
            "timed out waiting for SYN (peer may be absent, or its kernel "
            "RST the SYN because no nftables RST-drop rule is installed)";
        // 这一轮没有对端. 空闲 worker 的常态, 不是环境坏了.
        return OpenStatus::kNoPeer;
      }
      // 认领之后立刻把 BPF 收窄到这个对端. 必须赶在开状态机与发 SYN-ACK
      // 之前: 之后收到的 ACK, 数据, RST, SYN 重传都来自同一个四元组, 仍然
      // 命中; 而别的客户端的数据包从这一刻起在核心里就被丢掉, 不再进本
      // worker 的收包队列. 收窄失败是环境问题 (setsockopt), 不能带着旧 filter
      // 继续跑 — 那会退化成"每个 worker 收全部流量", 且面板上看不出来.
      rc.filter_syn_only = false;
      rc.filter_src_addr = syn.ep.src_addr;
      rc.filter_src_port = syn.ep.src_port;
      if (!sock_.set_filter(rc, err)) {
        return OpenStatus::kEnvBroken;
      }
      peer_addr_ = syn.ep.src_addr;
      local_addr_ = syn.ep.dst_addr;
      initial_syn_seq = syn.seq;
      ep.src_addr = local_addr_;
      ep.dst_addr = peer_addr_;
      ep.src_port = cfg.port;
      ep.dst_port = syn.ep.src_port;
      peer_port_ = syn.ep.src_port;
      ga::carrier::TcpMinConfig tc;
      tc.ep = ep;
      tc.mss = kMtuPayload;
      // 每个数据片都带满 MTU, 默认 1400 字节阈值下每一帧都触发一个纯 ACK 包,
      // 单向 1 Gbps 时一半 syscall 和内核收包路径都花在这些 ACK 上. 8 帧回
      // 一次仍落在主流通告延迟 ACK/大接收卸载的可观察形状内.
      tc.ack_every_bytes = 8 * kMtuPayload;
      sm_ = std::make_unique<ga::carrier::TcpMinState>(
          false, tc, ga::carrier::generate_isn(ep, secret, mono_ns()),
          mono_ns());
      // 这一个 SYN 已经在上面被读走了. 状态机必须看到它才会发 SYN|ACK —
      // 不喂进去的话, 被动端会一直等"下一个 SYN", 而客户端要等 300-700ms
      // 的重传才把 TCP 握手走完 (实测冷启动 540-640ms 全花在这里).
      const auto syn_step = sm_->on_inbound(syn, mono_ns());
      if (syn_step != ga::carrier::TcpStep::kSendSynAck ||
          !send_pending(sock_, *sm_, err)) {
        *err = "cannot answer the claimed SYN";
        return OpenStatus::kNoPeer;
      }
      hs_steps_++;
    } else {
      peer_addr_ = addr_of(cfg.peer);
      peer_port_ = port_of(cfg.peer);
      local_addr_ = local_ipv4_for(peer_addr_);
      if (local_addr_ == 0) {
        *err = "cannot determine a source address for peer";
        // 路由/源地址配置问题: 这个对端永远连不上, 重试没有意义.
        return OpenStatus::kEnvBroken;
      }
      ep.src_addr = local_addr_;
      ep.dst_addr = peer_addr_;
      ep.src_port = cfg.local_port != 0 ? cfg.local_port : peer_port_;
      ep.dst_port = peer_port_;
      ga::carrier::TcpMinConfig tc;
      tc.ep = ep;
      tc.mss = kMtuPayload;
      tc.ack_every_bytes = 8 * kMtuPayload;
      sm_ = std::make_unique<ga::carrier::TcpMinState>(
          true, tc, ga::carrier::generate_isn(ep, secret, mono_ns()),
          mono_ns());
      if (sm_->begin() != ga::carrier::TcpStep::kSendSyn ||
          !send_pending(sock_, *sm_, err)) {
        return OpenStatus::kEnvBroken;
      }
    }

    // 共同的收尾循环: 主动端等 SYN|ACK 发 ACK, 被动端等最终 ACK. 两边的
    // 状态机都由 on_inbound 驱动, 谁发什么完全由 carrier 决定, 这里不猜.
    const int ack_timeout_ms =
        (cfg.server && cfg.tcp_ack_timeout_ms > 0 &&
         cfg.tcp_ack_timeout_ms < cfg.handshake_timeout_ms)
            ? cfg.tcp_ack_timeout_ms
            : cfg.handshake_timeout_ms;
    const auto deadline =
        Clock::now() + std::chrono::milliseconds(ack_timeout_ms);
    auto next_syn =
        Clock::now() + std::chrono::milliseconds(syn_retry_delay_ms(0));
    int retries = 0;
    while (!sm_->established() && Clock::now() < deadline) {
      if (cfg.should_abort != nullptr && cfg.should_abort()) {
        *err = "aborted during TCP handshake (preempted)";
        return OpenStatus::kNoPeer;
      }
      ga::carrier::ParsedSegment seg;
      if (!sock_.recv(&seg, 100)) {
        if (!cfg.server && !sm_->established() && Clock::now() >= next_syn &&
            retries < 4) {
          ++retries;
          if (!send_pending(sock_, *sm_, err)) {
            return OpenStatus::kEnvBroken;
          }
          next_syn = Clock::now() +
                     std::chrono::milliseconds(syn_retry_delay_ms(retries));
        }
        continue;
      }
      // 认领后 BPF 已经把匹配集合钉死在本会话的四元组上, 这里再比一次是
      // 兜住收窄之前就已经入队的包 (握手窗口), 以及"同 IP 不同源端口"这种
      // 只按 IP 分不开的情况 — 只看 IP 会把对端客户端的包喂进本会话.
      //
      // 目的地址/端口也必须比: 多客户端同 IP 时 BPF 在 socket 建成后才挂上,
      // 从 socket() 到 setsockopt(SO_ATTACH_FILTER) 之间到达的包会绕过过滤
      // 直接入队 (覆盖率构建把这段窗口放大后实测抓到一个客户端读了另一个
      // 客户端端口的 SYN|ACK, 拿别人的 seq 回 ACK, 自己握手 5s 超时).
      if (seg.ep.src_addr != peer_addr_ || seg.ep.src_port != peer_port_ ||
          seg.ep.dst_addr != local_addr_ || seg.ep.dst_port != ep.src_port) {
        continue;
      }
      if (cfg.should_abort != nullptr && cfg.should_abort()) {
        *err = "aborted during TCP handshake (preempted)";
        return OpenStatus::kNoPeer;
      }
      if ((seg.flags & ga::carrier::kRst) != 0) {
        if (!sm_->acceptable_rst(seg)) {
          // seq/ack 对不上这一轮握手的 RST 是盲伪造: 丢弃, 不喂状态机,
          // 更不能当成"对端拒绝"中止握手 (一个包就能打断建链).
          continue;
        }
        *err =
            "peer sent RST during handshake -- a real socket owns that "
            "port, or the RST-suppression rule is missing on the peer";
        // 对端行为, 不是本机环境坏了: 客户端退出/重启时它的内核会回 RST.
        // 回池子等下一个 SYN 即可 — 把它当致命错误会让整池退出.
        return OpenStatus::kNoPeer;
      }
      if (cfg.server && (seg.flags & ga::carrier::kSyn) != 0 &&
          (seg.flags & ga::carrier::kAck) == 0 && seg.seq != initial_syn_seq) {
        *err = "peer restarted TCP handshake with a new SYN";
        return OpenStatus::kNoPeer;
      }
      const auto step = sm_->on_inbound(seg, mono_ns());
      if (step != ga::carrier::TcpStep::kNone) {
        if (!send_pending(sock_, *sm_, err)) {
          return OpenStatus::kEnvBroken;
        }
        hs_steps_++;
        (void)step_name(step);  // 保留可读的名字给将来诊断用
      }
    }
    if (!sm_->established()) {
      *err = "TCP handshake timed out";
      // 对端没走完握手 (掉线/被 RST/路径不通). 回池子, 别带走整池.
      return OpenStatus::kNoPeer;
    }
    // 握手完成后再把纯 ACK 在内核滤掉. 状态机仍然照常发纯 ACK (线上形状
    // 不变), 但本端不再为每个对端 ACK 付一次 recvfrom; ack 更新改由对端的
    // 数据段/流 ACK 帧携带. 必须在握手之后, 否则被动端收不到第三次 ACK.
    rc.filter_drop_pure_ack = true;
    if (!sock_.set_filter(rc, err)) {
      return OpenStatus::kEnvBroken;
    }
    peer_ = make_addr(peer_addr_, peer_port_);
    return OpenStatus::kOk;
  }

  bool send(std::span<const uint8_t> data, const sockaddr_storage& peer,
            std::string* err) override {
    const bool ok = send_once(data, peer, err);
    if (!ok) {
      ++tx_failed_;
    }
    return ok;
  }

  bool send_once(std::span<const uint8_t> data, const sockaddr_storage& peer,
                 std::string* err) {
    if (!sm_ || !sm_->established()) {
      *err = "carrier not established";
      return false;
    }
    if (addr_of(peer) != peer_addr_ || port_of(peer) != peer_port_) {
      *err = "cable is bound to one peer; refusing to send to a different one";
      return false;
    }
    if (data.size() > kMtuPayload) {
      // emit_data 对超长 payload 会返回 0, 调用方只看到"发送失败". 提前说清
      // 是 MTU 问题, 否则排查会往 seq/ack 方向跑偏.
      *err = "frame larger than fakeTCP payload cap";
      return false;
    }
    std::array<uint8_t, 2048> out;
    const size_t n = sm_->emit_data(out, data);
    if (n == 0) {
      *err =
          "emit_data returned 0 (carrier lost establishment, or payload "
          "exceeds peer MSS)";
      return false;
    }
    if (!sock_.send_wire({out.data(), n}, peer_addr_, peer_port_, err)) {
      return false;
    }
    ++tx_;
    return true;
  }

  ssize_t recv(std::span<uint8_t> buf, sockaddr_storage* peer,
               int timeout_ms) override {
    if (!sm_ || !sm_->established()) {
      errno = ECONNRESET;
      return -1;
    }
    // 一个 recv 调用可能要读多个纯 ACK 才等到有 payload 的段. 总超时必须
    // 按整个调用算; 若每次 sock_.recv 都给 timeout_ms, 连续 ACK 会把实际
    // 阻塞时间放大到 N × timeout, 面板的 poll 节奏就全乱了.
    //
    // 但**至少读一次**是硬要求: timeout_ms=0 的语义是"探测一下有没有", 不是
    // "什么都不做". 先判死线再读的实现会让 0 超时退化成纯空操作 — 调用方
    // (块模式发完最后一批后 wait_ms 归零) 看上去在正常轮转, PONG 与反馈却
    // 全堆在内核收包队列里: /proc/net/raw 的 rx_queue 一路上涨而 drops 为 0,
    // 面板上"收包/交付"两个计数彻底冻住. 这一条曾经让整条链路在爆发结束后
    // 静默死掉 5 秒, 却没有任何一处报错.
    const bool timed = timeout_ms > 0;
    std::chrono::steady_clock::time_point deadline;
    if (timed) {
      deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
    }
    bool attempted = false;
    for (;;) {
      int wait = 0;
      if (timed) {
        const auto remain_us =
            std::chrono::duration_cast<std::chrono::microseconds>(deadline -
                                                                  Clock::now())
                .count();
        if (attempted && remain_us <= 0) {
          // 收不到包也要推进延迟 ACK: 1pps 心跳下对端的 ack 字段会冻住几分钟.
          const auto step = sm_->poll(mono_ns());
          if (step != ga::carrier::TcpStep::kNone) {
            std::string err;
            send_pending(sock_, *sm_, &err);
          }
          errno = EAGAIN;
          return -1;
        }
        // 向上取整到毫秒. 截断会把"还剩 0.9ms"算成 0, 而 0 超时的 poll 只是
        // 一次探测, 并不等待, 循环就会空转.
        wait = remain_us <= 0 ? 0 : static_cast<int>((remain_us + 999) / 1000);
      } else if (attempted) {
        const auto step = sm_->poll(mono_ns());
        if (step != ga::carrier::TcpStep::kNone) {
          std::string err;
          send_pending(sock_, *sm_, &err);
        }
        errno = EAGAIN;
        return -1;
      }
      ga::carrier::ParsedSegment seg;
      const bool got_one = sock_.recv(&seg, wait);
      attempted = true;
      if (!got_one) {
        if (!timed) {
          const auto step = sm_->poll(mono_ns());
          if (step != ga::carrier::TcpStep::kNone) {
            std::string err;
            send_pending(sock_, *sm_, &err);
          }
          errno = EAGAIN;
          return -1;
        }
        continue;  // 时间没用完就再看一眼; 用完了下一轮走上面的 poll + EAGAIN
      }
      // 认领后 BPF 已经把匹配集合钉死在本会话的四元组上, 这里再比一次是
      // 兜住收窄之前就已经入队的包 (握手窗口), 以及"同 IP 不同源端口"这种
      // 只按 IP 分不开的情况 — 只看 IP 会把对端客户端的包喂进本会话.
      // 目的地址/端口也要比: socket() 到挂 BPF 之间入队的包不经过滤,
      // 同 IP 多客户端的 SYN|ACK 可能在那个窗口进错进程; 这里丢掉比回 ACK 好.
      if (seg.ep.src_addr != peer_addr_ || seg.ep.src_port != peer_port_ ||
          seg.ep.dst_addr != local_addr_ ||
          seg.ep.dst_port != sm_->ep().src_port) {
        continue;
      }
      // 已建立连接上的入向 RST 不可信: 它在记录层 AEAD 之外, 没有认证,
      // 中间盒 (NAT 超时, 防火墙 idle 清理, IDS 误判) 都能伪造. 丢掉它,
      // 判活交给 last_rx_ns + idle 超时; 握手期的 RST 仍然致命 (见 open()).
      if ((seg.flags & ga::carrier::kRst) != 0) {
        if (!rst_noted_) {
          rst_noted_ = true;
          std::fprintf(stderr,
                       "carrier: ignoring inbound RST on an established link "
                       "(idle timeout decides)\n");
        }
        continue;
      }

      // 关键: **先拷 payload, 再喂状态机**. TcpMinState::on_inbound 只对推进
      // 高水位的段更新 rcv_nxt_, 重复段与旧标签帧一律不交付 (对真 TCP 是对的:
      // 它要重排), 但本项目明确不做重排 — README 的"三个坑, 全都是静默失败"
      // 一节写的也是"丢一个段就是丢了, 由 FEC 决定". 块模式每秒几百片, veth
      // 上乱序是常态; 一片迟到就会让 rcv_nxt_ 卡住, 后续所有片被判 gap
      // 全吞, 表现为链路在 1.5s 后停摆, 连 PING
      // 都收不到. 所以这里按本项目的语义自己交付:
      // · on_inbound 照常调用, 只为推进状态机与发 ACK;
      // · payload 由 Cable 层直接交给上层, 重排与去重都由 FEC 负责.
      // TCP 的 seq 在这里正好是天然的帧号 (emit_data 每次按 payload
      // 长度推进), 不需要再加一层序号头, 零额外开销.
      const bool has_payload =
          !seg.payload.empty() && seg.payload.size() <= kMtuPayload;
      const uint32_t seg_seq = seg.seq;

      const auto step = sm_->on_inbound(seg, mono_ns());
      if (step != ga::carrier::TcpStep::kNone) {
        std::string err;
        send_pending(sock_, *sm_, &err);
      }
      if (!has_payload) {
        continue;  // 纯 ACK, 或超长畸形段
      }
      // 这里**不做序号去重**. 片头自带 block_id + index, FEC 收侧本来就把
      // 重复片当幂等事件 (同一片第二次到达只记一次到达); Cable 层再去重
      // 反而可能在跨连接的 ISN 回绕, 或重传 seq 复用时误杀合法帧. 让重复
      // 交给真正懂它的那一层.
      (void)seg_seq;
      // seg.payload 指向 RawTcpSocket 的接收缓冲, 在本函数返回前不会被下一次
      // recv 覆盖; 状态机只读它, 所以直接拷进调用方 buf, 不再先中转一份.
      const size_t n = std::min(buf.size(), seg.payload.size());
      std::memcpy(buf.data(), seg.payload.data(), n);
      if (peer != nullptr) {
        *peer = peer_;
      }
      ++rx_;
      return static_cast<ssize_t>(n);
    }
  }

  CableKind kind() const override { return CableKind::kFakeTcp; }
  bool established() const override {
    return sm_ != nullptr && sm_->established();
  }
  size_t max_payload() const override { return kMtuPayload; }
  int fd() const override { return sock_.fd(); }
  // 只有延迟 ACK 一个定时器, 而它只在"有未确认字节"时存在 — 空闲链路上
  // 返回 kNoDeadlineNs, 主循环就能一直睡到下一个 PING, 而不是每毫秒回来
  // 替 state machine 看一眼时钟.
  std::int64_t next_timer_ns() const override {
    if (!sm_) {
      return kNoDeadlineNs;
    }
    const uint64_t at = sm_->next_timer_ns();
    return at == 0 ? kNoDeadlineNs : static_cast<std::int64_t>(at);
  }
  uint64_t tx_frames() const override { return tx_; }
  uint64_t rx_frames() const override { return rx_; }
  uint64_t tx_ip_bytes() const override { return sock_.tx_bytes(); }
  uint64_t rx_ip_bytes() const override { return sock_.rx_bytes(); }
  uint64_t tx_failed() const override { return tx_failed_; }
  uint64_t rx_packets() const override { return sock_.rx_packets(); }
  uint64_t rx_malformed() const override { return sock_.rx_malformed(); }
  uint64_t rx_gro_split() const override { return sock_.rx_gro_split(); }
  void set_outbound_loss(double p) override {
    if (sm_) {
      sm_->set_retx_rate(p);
    }
  }
  uint64_t tx_retx() const override { return sm_ ? sm_->retx_frames() : 0; }
  uint64_t tx_retx_bytes() const override {
    return sm_ ? sm_->retx_bytes() : 0;
  }
  uint64_t rx_dups() const override { return sm_ ? sm_->rx_dups() : 0; }

  std::string describe() const override {
    const uint16_t local_port = sm_ ? sm_->ep().src_port : cfg_.port;
    return "faketcp " + ip_str(local_addr_) + ":" + std::to_string(local_port) +
           " <-> " + ip_str(peer_addr_) + ":" + std::to_string(peer_port_);
  }

 private:
  // IPv4 MTU 1500 − IP 头 20 − TCP 头 32(20 基础 + 12 字节 TS 选项).
  // 通告 MSS 1448, 发数据时带着 timestamps 也不超过 1500 字节.
  static constexpr size_t kMtuPayload = 1448;

  ga::carrier::RawTcpSocket sock_;
  std::unique_ptr<ga::carrier::TcpMinState> sm_;
  CableConfig cfg_{};
  uint32_t local_addr_ = 0;
  uint32_t peer_addr_ = 0;
  uint16_t peer_port_ = 0;
  sockaddr_storage peer_{};
  uint64_t hs_steps_ = 0;
  bool rst_noted_ = false;
  uint64_t tx_ = 0;
  uint64_t rx_ = 0;
  uint64_t tx_failed_ = 0;
};

}  // namespace

bool parse_cable(const std::string& text, CableKind* out, std::string* err) {
  if (text == "udp") {
    *out = CableKind::kUdp;
    return true;
  }
  if (text == "faketcp") {
    *out = CableKind::kFakeTcp;
    return true;
  }
  *err = "unknown cable '" + text + "' (expected udp or faketcp)";
  return false;
}

const char* cable_name(CableKind kind) {
  return kind == CableKind::kUdp ? "udp" : "faketcp";
}

std::unique_ptr<Cable> make_cable(CableKind kind) {
  if (kind == CableKind::kUdp) {
    return std::make_unique<UdpCable>();
  }
  return std::make_unique<FakeTcpCable>();
}

}  // namespace ga::net
