#include "carrier/raw_tcp_socket.h"

#include <fcntl.h>
#include <linux/filter.h>
#include <netinet/ip.h>
#include <poll.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>

#include "carrier/tcp_state.h"

namespace ga::carrier {
namespace {

// Result of a BPF jump, expressed as a label rather than an instruction offset.
enum Target : int {
  kFallThrough = -1,
  kToAccept = 0,
  kToReject = 1,
};

// Classic BPF program assembled with symbolic branch targets, then resolved in
// one pass. Hand-writing the offsets is how a filter silently ends up matching
// the wrong thing (and a filter that matches everything looks identical to a
// filter that is not attached at all, until you notice the CPU).
class Prog {
 public:
  void emit(uint16_t code, uint32_t k) {
    code_.push_back(sock_filter{code, 0, 0, k});
  }

  void branch(uint16_t code, uint32_t k, Target jt, Target jf) {
    jumps_.push_back(Jump{code_.size(), jt, jf});
    code_.push_back(sock_filter{code, 0, 0, k});
  }

  std::vector<sock_filter> finish() {
    const size_t accept_at = code_.size();
    code_.push_back(
        sock_filter{static_cast<uint16_t>(BPF_RET | BPF_K), 0, 0, 0xFFFFFFFFu});
    const size_t reject_at = code_.size();
    code_.push_back(
        sock_filter{static_cast<uint16_t>(BPF_RET | BPF_K), 0, 0, 0});

    for (const Jump& j : jumps_) {
      const auto resolve = [&](Target t) -> uint8_t {
        if (t == kFallThrough) {
          return 0;
        }
        const size_t at = (t == kToAccept) ? accept_at : reject_at;
        return static_cast<uint8_t>(at - (j.at + 1));
      };
      code_[j.at].jt = resolve(j.jt);
      code_[j.at].jf = resolve(j.jf);
    }
    return code_;
  }

 private:
  struct Jump {
    size_t at;
    Target jt;
    Target jf;
  };
  std::vector<sock_filter> code_;
  std::vector<Jump> jumps_;
};

// Accepts only IPv4 TCP packets whose ports match, with the TCP header located
// through the real IHL rather than assuming a 20-byte IP header.
//
// 三个可选条件都是"收窄"方向: 源地址钉死对端, 只放行 SYN, 或按端口过滤.
// 服务端空闲时用前两个把"所有 worker 各收一份数据包"降到"只有属主收";
// 认领之后再把匹配集合扩到该对端的完整四元组.
constexpr uint32_t kIpSrcAddrOffset = 12;
constexpr uint32_t kTcpFlagsOffset = 13;  // 相对 TCP 头起点
constexpr uint32_t kSynAckMask =
    static_cast<uint32_t>(kSyn) | static_cast<uint32_t>(kAck);

std::vector<sock_filter> build_filter(const RawTcpConfig& cfg) {
  Prog p;
  // Anything shorter than a minimal IPv4 header cannot be interesting, and
  // letting the later absolute loads run on a short packet just fails the
  // whole program, which is the same outcome but harder to reason about.
  p.emit(static_cast<uint16_t>(BPF_LD | BPF_W | BPF_LEN), 0);
  p.branch(static_cast<uint16_t>(BPF_JMP | BPF_JGE | BPF_K), kIpv4HeaderLen,
           kFallThrough, kToReject);

  p.emit(static_cast<uint16_t>(BPF_LD | BPF_B | BPF_ABS), 9);  // ip[9] = proto
  p.branch(static_cast<uint16_t>(BPF_JMP | BPF_JEQ | BPF_K), kProtoTcp,
           kFallThrough, kToReject);

  // X = (ip[0] & 0x0f) * 4, so the indirect loads below work with IP options.
  p.emit(static_cast<uint16_t>(BPF_LDX | BPF_B | BPF_MSH), 0);

  if (cfg.filter_src_addr != 0) {
    // 绝对偏移: 源地址在 IP 头里位置固定, 不受 IHL 影响. Endpoints 与这里
    // 都按"大端数值"解释, 所以不必再字节序转换.
    p.emit(static_cast<uint16_t>(BPF_LD | BPF_W | BPF_ABS), kIpSrcAddrOffset);
    p.branch(static_cast<uint16_t>(BPF_JMP | BPF_JEQ | BPF_K),
             cfg.filter_src_addr, kFallThrough, kToReject);
  }

  if (cfg.filter_syn_only) {
    // 只放行 SYN 且不带 ACK: 空闲 worker 只关心新连接, 数据/ACK/RST 全都
    // 与它无关. 掩掉 ACK 位再比, 顺便容下 SYN|ECE|CWR (ECN).
    p.emit(static_cast<uint16_t>(BPF_LD | BPF_B | BPF_IND), kTcpFlagsOffset);
    p.emit(static_cast<uint16_t>(BPF_ALU | BPF_AND | BPF_K), kSynAckMask);
    p.branch(static_cast<uint16_t>(BPF_JMP | BPF_JEQ | BPF_K), kSyn,
             kFallThrough, kToReject);
  }

  if (cfg.filter_drop_pure_ack) {
    // 本端与对端同版本, 数据段固定带 PSH|ACK, 纯 ACK 段只有 ACK 位.
    // 握手完成后再启用, 不能影响握手期的最终 ACK.
    p.emit(static_cast<uint16_t>(BPF_LD | BPF_B | BPF_IND), kTcpFlagsOffset);
    p.branch(static_cast<uint16_t>(BPF_JMP | BPF_JEQ | BPF_K), kAck, kToReject,
             kFallThrough);
  }

  if (cfg.filter_src_port != 0) {
    p.emit(static_cast<uint16_t>(BPF_LD | BPF_H | BPF_IND), 0);
    p.branch(static_cast<uint16_t>(BPF_JMP | BPF_JEQ | BPF_K),
             cfg.filter_src_port, kFallThrough, kToReject);
  }
  if (cfg.filter_dst_port != 0) {
    p.emit(static_cast<uint16_t>(BPF_LD | BPF_H | BPF_IND), 2);
    p.branch(static_cast<uint16_t>(BPF_JMP | BPF_JEQ | BPF_K),
             cfg.filter_dst_port, kFallThrough, kToReject);
  }
  return p.finish();
}

bool set_nonblocking(int fd) {
  const int flags = ::fcntl(fd, F_GETFL, 0);
  if (flags < 0) {
    return false;
  }
  return ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

constexpr const char* kCapHint =
    " (needs CAP_NET_RAW: run as root or `setcap cap_net_raw+ep <binary>`)";

}  // namespace

// ---------------------------------------------------------------------------
// GroReader
// ---------------------------------------------------------------------------

bool GroReader::reset(std::span<const uint8_t> wire, size_t max_payload) {
  if (!parse_segment(wire, &base_)) {
    valid_ = false;
    return false;
  }
  total_ = base_.payload.size();
  max_payload_ = max_payload == 0 ? total_ : max_payload;
  if (total_ == 0 || max_payload_ == 0) {
    count_ = 1;
  } else {
    count_ = (total_ + max_payload_ - 1) / max_payload_;
  }
  emitted_ = 0;
  valid_ = true;
  return true;
}

bool GroReader::next(ParsedSegment* out) {
  if (!valid_ || emitted_ >= count_) {
    return false;
  }
  *out = base_;
  const size_t start = emitted_ * max_payload_;
  const size_t len = std::min(max_payload_, total_ - start);
  out->payload = base_.payload.subspan(start, len);
  out->seq = base_.seq + static_cast<uint32_t>(start);
  // A merged packet can only show the first segment's control flags. Later
  // pieces must not repeat SYN/FIN/RST, or the peer sees a second connection
  // opening halfway through a stream.
  if (emitted_ + 1 < count_) {
    out->flags = static_cast<uint8_t>(base_.flags & ~(kSyn | kFin | kRst));
  }
  ++emitted_;
  return true;
}

// ---------------------------------------------------------------------------
// RawTcpSocket
// ---------------------------------------------------------------------------

RawTcpSocket::~RawTcpSocket() {
  if (fd_ >= 0) {
    ::close(fd_);
  }
}

RawTcpSocket::RawTcpSocket(RawTcpSocket&& other) noexcept
    : fd_(other.fd_),
      cfg_(other.cfg_),
      gro_(other.gro_),
      pending_(other.pending_),
      tx_packets_(other.tx_packets_),
      rx_packets_(other.rx_packets_),
      rx_malformed_(other.rx_malformed_),
      rx_gro_split_(other.rx_gro_split_) {
  other.fd_ = -1;
}

RawTcpSocket& RawTcpSocket::operator=(RawTcpSocket&& other) noexcept {
  if (this != &other) {
    if (fd_ >= 0) {
      ::close(fd_);
    }
    fd_ = other.fd_;
    cfg_ = other.cfg_;
    gro_ = other.gro_;
    pending_ = other.pending_;
    tx_packets_ = other.tx_packets_;
    rx_packets_ = other.rx_packets_;
    rx_malformed_ = other.rx_malformed_;
    rx_gro_split_ = other.rx_gro_split_;
    other.fd_ = -1;
  }
  return *this;
}

bool RawTcpSocket::open(const RawTcpConfig& cfg, std::string* err) {
  cfg_ = cfg;

  fd_ = ::socket(AF_INET, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_TCP);
  if (fd_ < 0) {
    *err = std::string("socket(SOCK_RAW, IPPROTO_TCP): ") +
           std::strerror(errno) + kCapHint;
    return false;
  }

  const int on = 1;
  if (::setsockopt(fd_, IPPROTO_IP, IP_HDRINCL, &on, sizeof(on)) < 0) {
    *err = std::string("setsockopt(IP_HDRINCL): ") + std::strerror(errno);
    return false;
  }
  if (cfg.rcvbuf > 0 && ::setsockopt(fd_, SOL_SOCKET, SO_RCVBUF, &cfg.rcvbuf,
                                     sizeof(cfg.rcvbuf)) < 0) {
    // Not fatal: the default buffer is small but functional.
    std::fprintf(stderr, "warning: SO_RCVBUF %d: %s\n", cfg.rcvbuf,
                 std::strerror(errno));
  }

  if (!set_filter(cfg, err)) {
    return false;
  }

  if (!set_nonblocking(fd_)) {
    *err = std::string("fcntl(O_NONBLOCK): ") + std::strerror(errno);
    return false;
  }
  return true;
}

bool RawTcpSocket::set_filter(const RawTcpConfig& cfg, std::string* err) {
  if (fd_ < 0) {
    *err = "set_filter on a closed socket";
    return false;
  }
  cfg_.filter_src_addr = cfg.filter_src_addr;
  cfg_.filter_src_port = cfg.filter_src_port;
  cfg_.filter_dst_port = cfg.filter_dst_port;
  cfg_.filter_syn_only = cfg.filter_syn_only;
  cfg_.filter_drop_pure_ack = cfg.filter_drop_pure_ack;

  std::vector<sock_filter> prog = build_filter(cfg_);
  sock_fprog fprog{};
  fprog.len = static_cast<unsigned short>(prog.size());
  fprog.filter = prog.data();
  if (::setsockopt(fd_, SOL_SOCKET, SO_ATTACH_FILTER, &fprog, sizeof(fprog)) <
      0) {
    *err = std::string("setsockopt(SO_ATTACH_FILTER): ") + std::strerror(errno);
    return false;
  }
  return true;
}

bool RawTcpSocket::send_wire(std::span<const uint8_t> wire, uint32_t dst_addr,
                             uint16_t dst_port, std::string* err) {
  if (wire.size() > txbuf_.size()) {
    *err = "segment larger than the tx buffer";
    return false;
  }

  sockaddr_in dst{};
  dst.sin_family = AF_INET;
  dst.sin_port = htons(dst_port);
  dst.sin_addr.s_addr = htonl(dst_addr);

  const ssize_t n =
      ::sendto(fd_, wire.data(), wire.size(), 0,
               reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
  if (n < 0) {
    *err = std::string("sendto: ") + std::strerror(errno);
    return false;
  }
  ++tx_packets_;
  tx_bytes_ += wire.size();
  return true;
}

bool RawTcpSocket::send(const TcpSegment& seg, bool corrupt_checksum,
                        std::string* err) {
  const size_t total = build_segment(std::span<uint8_t>(txbuf_), seg);
  if (total == 0) {
    *err = "build_segment failed (payload too large for one segment?)";
    return false;
  }
  if (corrupt_checksum) {
    // High byte of the TCP checksum field, one bit. The IP checksum stays
    // valid on purpose: the kernel recomputes it anyway, and the point is to
    // isolate the TCP-level check.
    txbuf_[kIpv4HeaderLen + 16] ^= 0x01;
  }

  sockaddr_in dst{};
  dst.sin_family = AF_INET;
  dst.sin_port = htons(seg.ep.dst_port);
  dst.sin_addr.s_addr = htonl(seg.ep.dst_addr);

  const ssize_t n =
      ::sendto(fd_, txbuf_.data(), total, 0,
               reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
  if (n < 0) {
    *err = std::string("sendto: ") + std::strerror(errno);
    return false;
  }
  ++tx_packets_;
  tx_bytes_ += total;
  return true;
}

bool RawTcpSocket::recv(ParsedSegment* out, int timeout_ms) {
  const bool timed = timeout_ms > 0;
  std::chrono::steady_clock::time_point deadline;
  if (timed) {
    deadline = std::chrono::steady_clock::now() +
               std::chrono::milliseconds(timeout_ms);
  }

  for (;;) {
    if (pending_) {
      if (gro_.next(out)) {
        return true;
      }
      pending_ = false;
    }

    // 超时必须向上取整到毫秒. 中继模式把 recv 粒度压到 1ms(每包少付一次
    // 固定延迟), 而 1ms 一旦被截断成 0, poll 就变成非阻塞: 主循环整圈空转,
    // 客户端和服务端各烧满一个核, 延迟一毫秒也没省下来. 向上取整让 1ms 真的
    // 睡 1ms; timeout_ms=0 仍然是"只探测一次", 语义不变.
    if (timed) {
      const auto remain_us =
          std::chrono::duration_cast<std::chrono::microseconds>(
              deadline - std::chrono::steady_clock::now())
              .count();
      const int wait_ms =
          remain_us <= 0 ? 0 : static_cast<int>((remain_us + 999) / 1000);
      pollfd pfd{fd_, POLLIN, 0};
      const int r = ::poll(&pfd, 1, wait_ms);
      if (r <= 0) {
        return false;
      }
    }

    // 主循环每次收到包后又调用 timeout_ms=0 的 recv 把队列排空; 此时调用方
    // 已经 poll 过一次, 这里直接对非阻塞 fd 做 recvfrom, 省掉每包一次
    // 多余的 poll 与时钟读取.
    const ssize_t n =
        ::recvfrom(fd_, rxbuf_.data(), rxbuf_.size(), 0, nullptr, nullptr);
    if (n <= 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
        if (!timed || std::chrono::steady_clock::now() >= deadline) {
          return false;
        }
        continue;
      }
      return false;
    }

    ++rx_packets_;
    rx_bytes_ += static_cast<uint64_t>(n);
    if (!gro_.reset({rxbuf_.data(), static_cast<size_t>(n)},
                    cfg_.max_payload)) {
      ++rx_malformed_;
      continue;
    }
    // 生产 fakeTCP 只收对端 build_segment 封出的段: IP/TCP 校验和错就是
    // 损坏或被伪造, 不能写进状态机. 记入 malformed, 面板的 bad 能看到.
    if (cfg_.verify_checksum && !gro_.checksum_ok()) {
      ++rx_malformed_;
      continue;
    }
    if (gro_.segment_count() > 1) {
      ++rx_gro_split_;
    }
    pending_ = true;
  }
}

bool send_pending_segment(RawTcpSocket& sock, TcpMinState& sm,
                          std::string* err) {
  std::array<uint8_t, 2048> out{};
  const size_t n = sm.emit_pending(out);
  if (n == 0) {
    if (err != nullptr) {
      *err = "emit_pending returned 0";
    }
    return false;
  }
  return sock.send_wire({out.data(), n}, sm.ep().dst_addr, sm.ep().dst_port,
                        err);
}

}  // namespace ga::carrier
