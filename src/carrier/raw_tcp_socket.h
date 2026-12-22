#pragma once

#include <netinet/in.h>
#include <sys/socket.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "carrier/tcp_header.h"

// Raw-socket fakeTCP carrier.
//
// This is the second cable: the same QUIC bytes, but wrapped in a hand-built
// IPv4+TCP header and sent through SOCK_RAW instead of SOCK_DGRAM. Nothing
// above this layer can tell the difference, because nothing above it ever sees
// the IP header.
//
// Two hazards it exists to handle, both of which are silent when mishandled:
//
// 1. GRO. The kernel can merge several contiguous TCP segments into one IP
// packet larger than the MTU. A raw socket sees the merged result with
// only the first TCP header, so naive parsing makes the *next* packet's
// sequence number look like a gap -- indistinguishable from loss.
// GroReader splits the read back into logical segments.
//
// 2. Protocol noise. An unfiltered raw socket receives every TCP packet on
// the machine. The BPF program attached in open() pins it to
// "proto == 6 and port == ours" before a single packet reaches userspace,
// which is both a correctness requirement and a politeness requirement
// (an unfiltered raw socket is what a port scan looks like from outside).
//
// 3. Checksums that are not checksums yet. Locally generated TCP packets
// reach a raw socket with the checksum field still holding a
// CHECKSUM_PARTIAL placeholder, because the NIC (or, on loopback, the
// software path) fills it in after the raw socket's copy is taken. On this
// kernel `tx-checksum-ip-generic` is `[fixed]` for lo and cannot be turned
// off. So the default raw diagnostic receive path never *rejects* on a bad
// checksum -- it only reports ip_checksum_ok / tcp_checksum_ok. Integrity of
// the tunnel itself is still the record layer's AEAD.
//
// `RawTcpConfig::verify_checksum` opts a socket into enforcement for
// cross-host production traffic (FakeTcpCable): segments there are built by
// the peer's own build_segment, so a bad checksum means corruption or a forged
// segment and must not reach the state machine. Local loopback diagnostics
// keep the default (false) because their placeholders would all be dropped.

namespace ga::carrier {

// Turns one raw-socket read into the logical segments it actually contains.
// Pure: no sockets, so the splitting rules are covered by `ga selftest`.
class GroReader {
 public:
  // Returns false on a malformed packet (bad version/IHL/length/protocol).
  bool reset(std::span<const uint8_t> wire, size_t max_payload);
  // Fills the next logical segment. Its payload span points into the buffer
  // passed to reset(), so it is only valid until the next reset().
  bool next(ParsedSegment* out);

  size_t segment_count() const { return count_; }
  // 原始读取的第一个 IP 段的 IP 与 TCP 校验和是否都正确. GRO 合并只会把
  // 第一段的 IP total length 内的字节算进校验和, 与 parse_segment 一致.
  bool checksum_ok() const {
    return base_.ip_checksum_ok && base_.tcp_checksum_ok;
  }

 private:
  ParsedSegment base_{};
  size_t total_ = 0;
  size_t max_payload_ = 0;
  size_t emitted_ = 0;
  size_t count_ = 0;
  bool valid_ = false;
};

struct RawTcpConfig {
  // Incoming packets are filtered on these, in host byte order; 0 means "any".
  // A server pins dst_port to its listen port; a client pins dst_port to its
  // own ephemeral port and src_port to the peer's port.
  uint16_t filter_src_port = 0;
  uint16_t filter_dst_port = 0;
  // 源地址 (host byte order, 0 = 任意). 服务端认领到对端之后填它, 把匹配集合
  // 钉死在一个四元组上: 其它对端的包从此连这个 socket 的队列都进不了.
  uint32_t filter_src_addr = 0;
  // 只放行 SYN (不带 ACK). 服务端空闲时用: 数据包在进 userspace 之前就被内核
  // 丢掉, 而不是让每个 worker 各收一份再按四元组丢弃 (成本与 workers 成正比).
  bool filter_syn_only = false;
  // 丢弃纯 ACK 段 (flags == ACK 且无载荷). 握手完成后用: 用户态只需要对端
  // 数据/流帧来推进状态, 纯 ACK 唯一用途是重传标签的 peer_ack_, 而每个数据
  // 段本身都携带 ack 字段. 在内核 BPF 里就滤掉, 省掉每包一次入队与 syscall.
  bool filter_drop_pure_ack = false;

  int rcvbuf = 4 << 20;
  // Logical payload cap used by GroReader. Should match the largest segment
  // payload we expect to send (MSS minus headers), not the MTU.
  size_t max_payload = 1200;

  // 丢弃 IP/TCP 校验和不正确的段 (计入 rx_malformed), 不给状态机看见.
  // FakeTcpCable 打开; raw-* 诊断命令保持默认关 (回环上 CHECKSUM_PARTIAL
  // 占位符会被全丢, 见文件头第 3 条).
  bool verify_checksum = false;
};

class RawTcpSocket {
 public:
  RawTcpSocket() = default;
  ~RawTcpSocket();

  RawTcpSocket(const RawTcpSocket&) = delete;
  RawTcpSocket& operator=(const RawTcpSocket&) = delete;
  RawTcpSocket(RawTcpSocket&& other) noexcept;
  RawTcpSocket& operator=(RawTcpSocket&& other) noexcept;

  // Opens the raw socket, sets IP_HDRINCL and attaches the BPF program.
  // Fails with a message that names the missing capability, because the bare
  // errno here ("Operation not permitted") sends people looking in the wrong
  // place for an hour.
  bool open(const RawTcpConfig& cfg, std::string* err);

  // 重新挂 BPF. 只改过滤条件, socket 本身 (fd / 缓冲区 / 状态机) 不动 —
  // 服务端认领到对端之后用它把匹配集合从"所有 SYN"收窄到"这一个四元组".
  // 收窄只会少收包, 不会多收; 调用方必须是确定该收那些包的那一层.
  bool set_filter(const RawTcpConfig& cfg, std::string* err);

  // Builds and sends one segment. The kernel recomputes the IP checksum and
  // total length (IP_HDRINCL behaviour); the TCP checksum is ours and is not
  // recomputed, so a wrong one is silently dropped by the peer.
  //
  // |corrupt_checksum| is a deliberate test hook: it flips one bit of the TCP
  // checksum after serialisation. It exists so that "the peer answered" can be
  // distinguished from "the peer never checks", which is the toxic case -- a
  // carrier whose checksum is wrong everywhere still loops back fine on a
  // machine that trusts its inputs.
  bool send(const TcpSegment& seg, bool corrupt_checksum, std::string* err);

  // Sends an already-serialised segment. The fakeTCP state machine builds its
  // own bytes (it owns seq/ack/options), so re-describing them as a TcpSegment
  // here would mean two places deciding what goes on the wire.
  bool send_wire(std::span<const uint8_t> wire, uint32_t dst_addr,
                 uint16_t dst_port, std::string* err);

  // Waits up to timeout_ms for one logical segment. Returns false on timeout
  // or error. Malformed packets are counted and skipped, not returned.
  bool recv(ParsedSegment* out, int timeout_ms);

  int fd() const { return fd_; }
  bool valid() const { return fd_ >= 0; }

  uint64_t tx_packets() const { return tx_packets_; }
  uint64_t rx_packets() const { return rx_packets_; }
  uint64_t tx_bytes() const { return tx_bytes_; }
  uint64_t rx_bytes() const { return rx_bytes_; }
  uint64_t rx_malformed() const { return rx_malformed_; }
  uint64_t rx_gro_split() const { return rx_gro_split_; }

 private:
  int fd_ = -1;
  RawTcpConfig cfg_{};
  std::array<uint8_t, 65535> txbuf_{};
  std::array<uint8_t, 65535> rxbuf_{};
  GroReader gro_;
  bool pending_ = false;

  uint64_t tx_packets_ = 0;
  uint64_t rx_packets_ = 0;
  uint64_t tx_bytes_ = 0;
  uint64_t rx_bytes_ = 0;
  uint64_t rx_malformed_ = 0;
  uint64_t rx_gro_split_ = 0;
};

}  // namespace ga::carrier
