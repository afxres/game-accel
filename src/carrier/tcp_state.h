#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

#include "carrier/tcp_header.h"

// Minimal TCP state machine for the fakeTCP carrier.
//
// Just enough RFC 793 for a middlebox: a three-way handshake with MSS/Window
// Scale/Timestamps, then monotonically advancing seq/ack. No reassembly, no
// receive window, no retransmission, no congestion control -- payload
// delivery, reordering and dedup belong to FEC/records one layer up.
//
// Two observer-only shapes live here: a high-water ack that skips holes, and
// relabelling a fraction of new payloads with an old seq. Neither resends
// bytes; delivery never looks at seq (see FakeTcpCable::recv). Rationale and
// cost are in docs/DESIGN.md 的"分层与边界"一节.
//
// Pure: no sockets, no clock reads (time is passed in). The failure modes it
// guards against have no runtime symptom, so tests drive it deterministically.

namespace ga::carrier {

enum class TcpState : uint8_t {
  kClosed,
  kSynSent,      // active side: SYN out, waiting for SYN-ACK
  kSynReceived,  // passive side: SYN-ACK out, waiting for the final ACK
  kEstablished,
  kReset,
};

// What the caller should put on the wire after a call. kNone means nothing.
enum class TcpStep : uint8_t {
  kNone,
  kSendSyn,
  kSendSynAck,
  kSendAck,
  kSendRst,
};

// 诊断输出用的步骤名; kNone 返回空串.
inline const char* tcp_step_name(TcpStep step) {
  switch (step) {
    case TcpStep::kSendSyn:
      return "SYN";
    case TcpStep::kSendSynAck:
      return "SYN|ACK";
    case TcpStep::kSendAck:
      return "ACK";
    case TcpStep::kSendRst:
      return "RST";
    default:
      return "";
  }
}

struct TcpMinConfig {
  Endpoints ep;  // src_* = us, dst_* = peer
  uint16_t mss = 1400;
  // Advertised window field, before scaling. 65535 with scale 7 is what a
  // Linux host puts on the wire for a fast path, and it is the least
  // surprising value to a middlebox.
  uint16_t advertised_window = 65535;
  uint8_t window_scale = 7;
  // Emit a pure ACK once this many payload bytes have accumulated, or after
  // |ack_delay_ns| with anything still unacknowledged. Both matter: the byte
  // trigger keeps a busy flow looking acknowledged, the timer keeps a 1 pps
  // lobby heartbeat from leaving the peer's ack field frozen for minutes.
  uint32_t ack_every_bytes = 1400;
  uint64_t ack_delay_ns = 100ULL * 1000ULL * 1000ULL;
  // Announce and echo TCP timestamps. On by default: a SYN without TS/SACK is
  // one of the cheapest passive fingerprints a DPI can match, and the peer
  // here is always our own stack.
  bool timestamps = true;
};

// The segment described by the last step returned. Filled by the state machine
// so the caller cannot desynchronise seq/ack from the machine's own view.
struct TcpOut {
  uint32_t seq = 0;
  uint32_t ack = 0;
  uint8_t flags = 0;
  uint16_t window = 0;
  std::array<uint8_t, kSynOptionsLen> options{};
  size_t options_len = 0;
};

class TcpMinState {
 public:
  TcpMinState(bool active, TcpMinConfig cfg, uint32_t isn, uint64_t now_ns);

  // Active side only: Closed -> SynSent. Returns kSendSyn, or kNone when
  // called on the passive side (which waits for the peer's SYN).
  TcpStep begin();

  // Drives the machine from one inbound segment.
  TcpStep on_inbound(const ParsedSegment& seg, uint64_t now_ns);

  // Handshake 期的 RST 是否带着这个阶段该有的 seq/ack.
  // SYN-SENT (主动端): 必须带 ACK 且 ack == 我们的 SYN 序号+1; 裸 RST 或任意
  // ack 都是 off-path 伪造, 不能让它中止握手.
  // SYN-RECEIVED (被动端): seq 必须精确等于 rcv_nxt_ (已收到的 SYN 之后那位).
  // 其它状态一律 false (已建立连接忽略入向 RST 由调用方/on_inbound 负责).
  bool acceptable_rst(const ParsedSegment& seg) const;

  // Delayed-ack timer. Call periodically; returns kSendAck when the ack delay
  // expired with bytes still unacknowledged.
  TcpStep poll(uint64_t now_ns);

  // 延迟 ACK 的下一个到期时刻 (绝对纳秒, 与 poll() 共用同一个时钟).
  // 0 = 没有待办定时器.
  //
  // 事件循环需要它才能算出准确的 poll 超时: 没有未确认字节时压根不该醒,
  // 有的话必须睡到这一刻而不是某个固定粒度 (见 docs/DESIGN.md 的
  // "主循环: 事件驱动, 不是轮询"一节).
  uint64_t next_timer_ns() const;

  // Serialises |pending_| (the segment the last step described).
  size_t emit_pending(std::span<uint8_t> out) const;

  // The segment the last step described, before serialisation.
  const TcpOut& pending() const { return pending_; }

  // Serialises an Established data segment carrying |payload| and advances
  // snd_nxt by its length. Returns 0 if not established or the payload does
  // not fit in one segment.
  size_t emit_data(std::span<uint8_t> out, std::span<const uint8_t> payload);

  TcpState state() const { return state_; }
  bool established() const { return state_ == TcpState::kEstablished; }
  const Endpoints& ep() const { return cfg_.ep; }

  // The passive side does not know who is calling until the SYN arrives, and
  // it learns its own address from that SYN's destination. Updating here keeps
  // the caller from having to rebuild the machine mid-handshake.
  void set_endpoints(const Endpoints& ep) { cfg_.ep = ep; }

  uint32_t snd_nxt() const { return snd_nxt_; }
  uint32_t rcv_nxt() const { return rcv_nxt_; }
  uint16_t peer_mss() const { return peer_mss_; }
  uint8_t peer_window_scale() const { return peer_window_scale_; }
  bool peer_negotiated() const { return peer_negotiated_; }

  // Diagnostics: inbound segments that do not extend the received high-water
  // mark. They are duplicates, retransmissions or the far end reusing an old
  // seq for a new payload -- not "the path reordered something", because with
  // a high-water ack every forward jump inside the receive window is accepted
  // as in order (jumps beyond it are dropped and counted in rx_out_of_window).
  // A rising count paired with a rising retx_frames() on the peer is the
  // expected shape; any other combination is worth looking at.
  uint64_t rx_dups() const { return rx_dups_; }

  // 超出通告接收窗口而被丢弃的入向段 (伪造远 seq 的窗口外段). 不推进
  // rcv_nxt_ 也不回 ACK, 所以不会把之后每一帧合法数据都变成 dup-ACK 源.
  uint64_t rx_out_of_window() const { return rx_out_of_window_; }

  // Simulated retransmission (design: docs/DESIGN.md 的"分层与边界"一节).
  // |rate| is the measured pre-FEC loss rate (0..0.5); each data frame accrues
  // |rate| * payload bytes of credit, and once credit covers a frame the next
  // payload is labelled with the oldest unacked seq instead of snd_nxt_.
  // No bytes are resent; rate 0 (--no-retx) disables it and drops the credit.
  void set_retx_rate(double rate);
  uint64_t retx_frames() const { return retx_frames_; }
  uint64_t retx_bytes() const { return retx_bytes_; }

  // The peer's cumulative ack, clamped to bytes we actually sent. Used both as
  // the retransmission label and as the "how much is in flight" bound.
  uint32_t peer_ack() const { return peer_ack_; }

 private:
  TcpOut make_syn(uint8_t flags) const;
  TcpOut make_ack() const;

  // Absorb the peer's cumulative ack. Clamped to [peer_ack_, snd_nxt_] and
  // monotonic: the ack sits outside the AEAD, so an off-path segment can carry
  // any number, and an ack beyond what we sent would poison the
  // retransmission label.
  void observe_ack(uint32_t ack);

  // True when this payload should go out under an old seq instead of snd_nxt_.
  // |seq| receives that label. Requires an unacked stretch at least as long as
  // the payload, so the receiver's high-water mark can never overtake
  // snd_nxt_ -- otherwise the next normal frame would land behind the ack and
  // never be acknowledged again. Pure: counters move only after the segment
  // has actually been serialised.
  bool pick_retx_seq(size_t payload_len, uint32_t* seq);

  bool active_ = false;
  TcpMinConfig cfg_;
  TcpState state_ = TcpState::kClosed;
  uint32_t iss_ = 0;
  uint32_t snd_nxt_ = 0;
  uint32_t rcv_nxt_ = 0;
  uint16_t peer_mss_ = 536;  // RFC 1122 default when none is advertised
  uint8_t peer_window_scale_ = 0;
  bool peer_negotiated_ = false;
  uint32_t unacked_bytes_ = 0;
  uint64_t last_rx_ns_ = 0;
  uint64_t rx_dups_ = 0;
  uint64_t rx_out_of_window_ = 0;
  // 本端 TSval 用毫秒时钟; 对端 TSval 回填进 TSecr. peer_ts_ok_ 只有在对端
  // SYN/SYN-ACK 带了 TS 时才置位 — 没协商就不发, 免得对端视为非法选项.
  uint32_t ts_val_ = 0;
  uint32_t peer_ts_ = 0;
  bool peer_ts_ok_ = false;

  // ── simulated retransmission ─────────────────────────────────────────────
  // peer_ack_ is the peer's cumulative ack (clamped to [start, snd_nxt_]). The
  // gap snd_nxt_ - peer_ack_ is what the peer has not acknowledged, and only
  // inside that gap may we put an old label. retx_credit_ carries the
  // fractional frames the measured loss rate says should look retransmitted;
  // capping it prevents a burst after a long clean stretch.
  uint32_t peer_ack_ = 0;
  double retx_rate_ = 0.0;
  double retx_credit_ = 0.0;
  uint64_t retx_frames_ = 0;
  uint64_t retx_bytes_ = 0;

  TcpOut pending_{};
};

}  // namespace ga::carrier
