#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

// Minimal IPv4 + TCP header arithmetic for the fakeTCP carrier.
//
// Only what a hand-built carrier needs: build a header with a correct
// checksum, parse one back, and do sequence arithmetic that survives 32-bit
// wrap. No options, no SACK blocks, no timestamps -- a SYN carrying an
// unexpected option is more suspicious than one carrying none, and the peer is
// the kernel stack on our own gateway, not an arbitrary host.
//
// Everything here is pure: no sockets, no syscalls. That is deliberate, because
// a wrong shift or a wrong wrap comparison produces packets that look perfectly
// well-formed and simply never work, with no error to grep for.

namespace ga::carrier {

constexpr uint8_t kProtoTcp = 6;
constexpr size_t kIpv4HeaderLen = 20;
constexpr size_t kTcpHeaderLen = 20;
constexpr size_t kHeaderLen = kIpv4HeaderLen + kTcpHeaderLen;
constexpr uint8_t kTcpDataOffset20 = 5;  // 5 * 4 bytes, i.e. no options

enum TcpFlag : uint8_t {
  kFin = 0x01,
  kSyn = 0x02,
  kRst = 0x04,
  kPsh = 0x08,
  kAck = 0x10,
  kUrg = 0x20,
};

struct Endpoints {
  uint32_t src_addr = 0;  // host byte order
  uint32_t dst_addr = 0;
  uint16_t src_port = 0;  // host byte order
  uint16_t dst_port = 0;
};

struct TcpSegment {
  Endpoints ep;
  uint32_t seq = 0;
  uint32_t ack = 0;
  uint8_t flags = 0;
  uint16_t window = 0;
  std::span<const uint8_t> payload;
  // Must be a multiple of 4 bytes (the data offset field counts in 32-bit
  // words, so an unaligned option block cannot be expressed). SYN / SYN-ACK
  // carry the full 20-byte profile; established data/ACK segments carry the
  // 12-byte timestamp block when the peer offered one.
  std::span<const uint8_t> options;
};

// Option kinds we care about. The profile mirrors a mainstream Linux stack:
// MSS + SACK permitted + Timestamps + Window Scale. The peer is our own
// gateway, so there is no interoperability surface, but a hand-built header
// with no options is one of the strongest passive fingerprints a middlebox
// can key on.
constexpr uint8_t kOptNop = 1;
constexpr uint8_t kOptMss = 2;
constexpr uint8_t kOptWindowScale = 3;
constexpr uint8_t kOptSackPerm = 4;
constexpr uint8_t kOptTimestamp = 8;
constexpr size_t kSynOptionsLen = 20;   // MSS(4)+SACK(2)+TS(10)+NOP(1)+WS(3)
constexpr size_t kDataOptionsLen = 12;  // TS(10) + NOP(1) + NOP(1)

// Writes the 20-byte SYN option block. |ts_ecr| is zero on a bare SYN and the
// peer's last TSval on a SYN-ACK, exactly as a real stack echoes it.
size_t build_syn_options(std::span<uint8_t> out, uint16_t mss, uint8_t scale,
                         uint32_t ts_val, uint32_t ts_ecr);

// Writes the 12-byte timestamp block used on established data/ACK segments.
size_t build_data_options(std::span<uint8_t> out, uint32_t ts_val,
                          uint32_t ts_ecr);

// Internet checksum (RFC 1071) over |data|.
// Returns the one's complement of the accumulated sum; feeding it a buffer
// that already contains a correct checksum yields 0.
//
// Multi-part use (TPC over a pseudo header plus a payload that is not
// contiguous with it) must go through the accumulator form: complements do not
// compose, so a finished checksum can never be passed back in as a seed.
uint32_t checksum_accum(const uint8_t* data, size_t len, uint32_t sum = 0);
uint16_t checksum_finish(uint32_t sum);
inline uint16_t checksum(const uint8_t* data, size_t len) {
  return checksum_finish(checksum_accum(data, len, 0));
}

// Serialises IP + TCP into |out| (which must hold at least kHeaderLen +
// payload). Returns total bytes written, or 0 if |out| is too small.
size_t build_segment(std::span<uint8_t> out, const TcpSegment& seg);

struct ParsedSegment {
  Endpoints ep;
  uint32_t seq = 0;
  uint32_t ack = 0;
  uint8_t flags = 0;
  uint16_t window = 0;
  std::span<const uint8_t> payload;
  size_t ip_total_len = 0;
  bool ip_checksum_ok = false;
  bool tcp_checksum_ok = false;
  // Parsed out of a SYN / SYN-ACK. Absent options stay at these defaults, which
  // are the values a peer that never negotiated anything would imply.
  uint16_t opt_mss = 0;
  uint8_t opt_window_scale = 0;
  uint32_t opt_ts_val = 0;
  bool opt_has_mss = false;
  bool opt_has_window_scale = false;
  bool opt_has_ts = false;
};

// Parses one segment. Returns false on anything malformed: bad version, bad
// IHL, truncated header, non-TCP protocol, or a payload that disagrees with the
// IP total length. Options are skipped but do not make the packet invalid.
bool parse_segment(std::span<const uint8_t> buf, ParsedSegment* out);

// Sequence comparison that is correct across the 32-bit wrap.
// At 2.5 Mbps the counter wraps roughly every 3.6 hours, so a naive unsigned
// compare misbehaves "every few hours" -- the classic symptom that gets
// misdiagnosed as packet loss.
inline bool seq_before(uint32_t a, uint32_t b) {
  return static_cast<int32_t>(a - b) < 0;
}
inline bool seq_before_eq(uint32_t a, uint32_t b) {
  return static_cast<int32_t>(a - b) <= 0;
}

// Advertised window is a 16-bit field scaled by 2^scale, negotiated in the SYN.
// Clamp matches what Linux accepts (scale > 14 is treated as 14).
constexpr uint8_t kMaxWindowScale = 14;
inline uint32_t scaled_window(uint16_t window, uint8_t scale) {
  const uint8_t s = scale > kMaxWindowScale ? kMaxWindowScale : scale;
  return static_cast<uint32_t>(window) << s;
}

// RFC 6528 style ISN: SipHash-2-4 keyed by |secret| over the four-tuple and a
// 4 ms clock bucket, so two connections between the same endpoints never reuse
// an ISN and an off-path observer cannot predict the next one.
uint32_t generate_isn(const Endpoints& ep, uint64_t secret, uint64_t epoch_ns);

}  // namespace ga::carrier
