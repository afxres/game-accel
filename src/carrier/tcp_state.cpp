#include "carrier/tcp_state.h"

#include <cstring>

namespace ga::carrier {

TcpMinState::TcpMinState(bool active, TcpMinConfig cfg, uint32_t isn,
                         uint64_t now_ns)
    : active_(active),
      cfg_(cfg),
      iss_(isn),
      snd_nxt_(isn),
      last_rx_ns_(now_ns),
      ts_val_(static_cast<uint32_t>(now_ns / 1'000'000ULL)),
      peer_ack_(isn) {}

TcpOut TcpMinState::make_syn(uint8_t flags) const {
  TcpOut out;
  out.seq = iss_;
  // A SYN carries no acknowledgement: the ack field is only meaningful once
  // the peer's sequence space exists, and a non-zero ack on a bare SYN is one
  // of the shapes a strict SYN-flood detector flags.
  out.ack = (flags & kAck) != 0 ? rcv_nxt_ : 0;
  out.flags = flags;
  out.window = cfg_.advertised_window;
  // SYN-ACK 回带对端 TSval; 裸 SYN 的 TSecr 为 0.
  out.options_len =
      cfg_.timestamps
          ? build_syn_options(out.options, cfg_.mss, cfg_.window_scale, ts_val_,
                              peer_ts_)
          : build_syn_options(out.options, cfg_.mss, cfg_.window_scale, 0, 0);
  return out;
}

TcpOut TcpMinState::make_ack() const {
  TcpOut out;
  out.seq = snd_nxt_;
  out.ack = rcv_nxt_;
  out.flags = kAck;
  out.window = cfg_.advertised_window;
  out.options_len = 0;
  if (cfg_.timestamps && peer_ts_ok_) {
    out.options_len = build_data_options(out.options, ts_val_, peer_ts_);
  }
  return out;
}

void TcpMinState::set_retx_rate(double rate) {
  // NaN 也要落进关闭分支: 之后每一帧都拿它去算 credit, 留着只会让重传
  // 判据永远为假, 面板上看着像开了实际没开.
  if (!(rate > 0.0)) {
    retx_rate_ = 0.0;
    retx_credit_ = 0.0;
    return;
  }
  retx_rate_ = rate > 0.5 ? 0.5 : rate;
}

void TcpMinState::observe_ack(uint32_t ack) {
  if (state_ != TcpState::kEstablished) {
    return;
  }
  // ack 在 AEAD 之外, 可以是任何值. 只收确认点单调前进, 且不能越过已经
  // 发出的最高水位 — 否则重传标签会落到一个从未发过的序位上, 接收侧的
  // 高水位会反过来超过 snd_nxt_, 之后所有正常帧都成了"重复".
  if (!seq_before(peer_ack_, ack) || seq_before(snd_nxt_, ack)) {
    return;
  }
  peer_ack_ = ack;
}

bool TcpMinState::pick_retx_seq(size_t payload_len, uint32_t* seq) {
  if (retx_rate_ <= 0.0 || payload_len == 0) {
    return false;
  }
  if (retx_credit_ < static_cast<double>(payload_len)) {
    return false;
  }
  const uint32_t inflight = snd_nxt_ - peer_ack_;
  if (inflight < static_cast<uint32_t>(payload_len)) {
    return false;
  }
  *seq = peer_ack_;
  return true;
}

TcpStep TcpMinState::begin() {
  if (!active_ || state_ != TcpState::kClosed) {
    return TcpStep::kNone;
  }
  state_ = TcpState::kSynSent;
  pending_ = make_syn(kSyn);
  // The SYN itself consumes one sequence number even though it carries no
  // payload; forgetting this is the classic off-by-one that makes the peer
  // reject the following ACK.
  snd_nxt_ = iss_ + 1;
  // Nothing has been acknowledged yet. Treating the SYN's own byte as acked is
  // only a lower bound; the SYN-ACK moves it via observe_ack().
  peer_ack_ = snd_nxt_;
  return TcpStep::kSendSyn;
}

bool TcpMinState::acceptable_rst(const ParsedSegment& seg) const {
  if ((seg.flags & kRst) == 0) {
    return false;
  }
  if (state_ == TcpState::kSynSent) {
    // SYN-SENT: 只有 ACK 认可了我们的 SYN (ack == iss+1) 的 RST 才有效.
    // 裸 RST 或任意 ack 都是盲伪造, 不能中止握手.
    return (seg.flags & kAck) != 0 && seg.ack == snd_nxt_;
  }
  if (state_ == TcpState::kSynReceived) {
    // 已收 SYN: 对端下一个序号就是 rcv_nxt_; 真栈的 RST (例如最终 ACK 与
    // close 竞态) 精确带这个 seq, 盲猜 32 位过不了.
    return seg.seq == rcv_nxt_;
  }
  return false;
}

TcpStep TcpMinState::on_inbound(const ParsedSegment& seg, uint64_t now_ns) {
  if (state_ == TcpState::kReset) {
    return TcpStep::kNone;
  }
  ts_val_ = static_cast<uint32_t>(now_ns / 1'000'000ULL);
  if (seg.opt_has_ts) {
    peer_ts_ = seg.opt_ts_val;
    peer_ts_ok_ = true;
  }

  // Closed means two different things depending on the role. Active: nothing
  // has been sent yet, so there is no state to drive. Passive: we are
  // listening, and the peer's SYN is what starts the connection.
  if (state_ == TcpState::kClosed) {
    if (active_ || (seg.flags & kSyn) == 0 || (seg.flags & kAck) != 0) {
      return TcpStep::kNone;
    }
    rcv_nxt_ = seg.seq + 1;
    peer_negotiated_ = true;
    if (seg.opt_has_mss) {
      peer_mss_ = seg.opt_mss;
    }
    if (seg.opt_has_window_scale) {
      peer_window_scale_ = seg.opt_window_scale > kMaxWindowScale
                               ? kMaxWindowScale
                               : seg.opt_window_scale;
    }
    state_ = TcpState::kSynReceived;
    pending_ = make_syn(static_cast<uint8_t>(kSyn | kAck));
    snd_nxt_ = iss_ + 1;
    // Our SYN occupies iss; the peer's final ACK will confirm iss + 1.
    peer_ack_ = snd_nxt_;
    last_rx_ns_ = now_ns;
    return TcpStep::kSendSynAck;
  }

  // A peer RST means something that owns a real TCP stack rejected us. On an
  // established connection it is also what an on-path middlebox forges: RST is
  // outside the AEAD, carries no seq worth trusting, and the common sources are
  // NAT timeout / firewall idle cleanup / IDS false positives. Liveness here is
  // decided by the caller's authenticated-frame timer, so ignoring it keeps a
  // healthy tunnel from being torn down by an unauthenticated segment. During
  // the handshake the same RST stays fatal -- that is the signal for "a real
  // socket owns the port" or "the RST-suppression rule is missing".
  if ((seg.flags & kRst) != 0) {
    if (state_ == TcpState::kEstablished) {
      return TcpStep::kNone;
    }
    // 握手期也只有带着本阶段应有 seq/ack 的 RST 才有效; 盲伪造的 RST 不能
    // 把状态推到 kReset. 调用方 (Cable) 还会用它决定是否中止 open().
    if (!acceptable_rst(seg)) {
      return TcpStep::kNone;
    }
    state_ = TcpState::kReset;
    return TcpStep::kNone;
  }

  if (state_ == TcpState::kSynSent) {
    if ((seg.flags & (kSyn | kAck)) == (kSyn | kAck)) {
      // SYN-ACK 必须确认我们的 SYN; 不对的 ack 是过期或被伪造的, 不能让它
      // 把连接推成 established.
      if (seg.ack != snd_nxt_) {
        return TcpStep::kNone;
      }
      rcv_nxt_ = seg.seq + 1;
      peer_negotiated_ = true;
      if (seg.opt_has_mss) {
        peer_mss_ = seg.opt_mss;
      }
      if (seg.opt_has_window_scale) {
        peer_window_scale_ = seg.opt_window_scale > kMaxWindowScale
                                 ? kMaxWindowScale
                                 : seg.opt_window_scale;
      }
      state_ = TcpState::kEstablished;
      pending_ = make_ack();
      // The SYN-ACK acknowledged our SYN; record it so the first data frame's
      // retransmission window starts from the right place.
      observe_ack(seg.ack);
      return TcpStep::kSendAck;
    }
    if ((seg.flags & kSyn) != 0) {
      // Simultaneous open. Not modelled: our deployment always has one side
      // dialling and one side listening, so reaching here means something is
      // replaying an old SYN and the safe answer is a reset.
      state_ = TcpState::kReset;
      pending_ = make_ack();
      pending_.flags = kRst | kAck;
      return TcpStep::kSendRst;
    }
    // A bare ACK while in SynSent is a stale segment from a previous
    // incarnation of this five-tuple. Ignoring it is required: behaving on it
    // would let an off-path attacker complete our handshake with one packet.
    return TcpStep::kNone;
  }

  if (state_ == TcpState::kSynReceived) {
    if ((seg.flags & kAck) != 0) {
      // The ACK must acknowledge our SYN. Anything else is stale and must not
      // promote the connection, for the same reason as above.
      if (seg.ack != iss_ + 1) {
        return TcpStep::kNone;
      }
      rcv_nxt_ = seg.seq;
      peer_negotiated_ = true;
      if (seg.opt_has_mss) {
        peer_mss_ = seg.opt_mss;
      }
      state_ = TcpState::kEstablished;
      last_rx_ns_ = now_ns;
      observe_ack(seg.ack);
      // Nothing to emit: the third handshake packet is the peer's ACK, and a
      // real stack sends nothing after receiving it.
      return TcpStep::kNone;
    }
    if ((seg.flags & kSyn) != 0) {
      // Retransmitted SYN: our SYN-ACK was lost. Re-send it, still from iss_.
      pending_ = make_syn(static_cast<uint8_t>(kSyn | kAck));
      return TcpStep::kSendSynAck;
    }
    return TcpStep::kNone;
  }

  // --- Established ---
  // 先吸收 ack 再谈载荷: 重传标签的候选位置与在途量都来自它, 纯 ACK 也必须喂.
  observe_ack(seg.ack);

  const size_t plen = seg.payload.size();
  if (plen == 0) {
    return TcpStep::kNone;  // pure ACK or FIN; nothing to answer
  }

  // 高水位接收: 只要这一段把 rcv_nxt_ 往前推, 中间的空洞就直接跳过 — 那些
  // 字节确实丢了, 等它们永远等不到 (这一层不重发内容, 可靠性在上层 FEC).
  // 冻结 ack 会造出"seq 一路涨, ack 一动不动"的形状, 那才是真正反常的.
  const uint32_t before = rcv_nxt_;
  const uint32_t end = seg.seq + static_cast<uint32_t>(plen);
  if (!seq_before(before, end)) {
    // 没有越过高水位: 重复段, 旧标签的重传帧, 或 FEC 副本. 回一个 dup ACK
    // 让对端知道这个位置已经收过, 但不推进任何状态.
    ++rx_dups_;
    pending_ = make_ack();
    return TcpStep::kSendAck;
  }
  // 单段把高水位推过通告接收窗口: 伪造的远 seq 会让 rcv_nxt_ 跃迁到 2GB
  // 以外, 此后每一帧合法数据都变成 dup-ACK 源. 真栈只接受窗口内的段, 这里
  // 同样丢弃 (不回 ACK, 免得又给伪造段一个放大器), 计数后由后续合法段恢复.
  const uint32_t advance = end - before;
  if (advance > scaled_window(cfg_.advertised_window, cfg_.window_scale)) {
    ++rx_out_of_window_;
    return TcpStep::kNone;
  }
  const bool overlap = seq_before(seg.seq, before);
  if (overlap) {
    // 部分重叠: 起点在已收区间内, 但尾部带来了新字节. 对观察者而言它仍然
    // 是一次重传, 记一次 dup; 只把真正新增的那段推进高水位.
    ++rx_dups_;
  }
  rcv_nxt_ = end;
  unacked_bytes_ += end - before;
  last_rx_ns_ = now_ns;
  if (overlap) {
    // 真栈收到重传会立刻回一个 ACK; 这里照做, 否则"重传没有回应"本身
    // 就是一条可疑形状. 它不回退任何状态, 所以不会自激.
    pending_ = make_ack();
    return TcpStep::kSendAck;
  }
  if (unacked_bytes_ >= cfg_.ack_every_bytes) {
    unacked_bytes_ = 0;
    pending_ = make_ack();
    return TcpStep::kSendAck;
  }
  return TcpStep::kNone;
}

TcpStep TcpMinState::poll(uint64_t now_ns) {
  ts_val_ = static_cast<uint32_t>(now_ns / 1'000'000ULL);
  if (state_ != TcpState::kEstablished || unacked_bytes_ == 0) {
    return TcpStep::kNone;
  }
  if (now_ns - last_rx_ns_ < cfg_.ack_delay_ns) {
    return TcpStep::kNone;
  }
  unacked_bytes_ = 0;
  pending_ = make_ack();
  return TcpStep::kSendAck;
}

uint64_t TcpMinState::next_timer_ns() const {
  if (state_ != TcpState::kEstablished || unacked_bytes_ == 0) {
    return 0;
  }
  return last_rx_ns_ + cfg_.ack_delay_ns;
}

size_t TcpMinState::emit_pending(std::span<uint8_t> out) const {
  TcpSegment seg;
  seg.ep = cfg_.ep;
  seg.seq = pending_.seq;
  seg.ack = pending_.ack;
  seg.flags = pending_.flags;
  seg.window = pending_.window;
  if (pending_.options_len != 0) {
    seg.options =
        std::span<const uint8_t>(pending_.options.data(), pending_.options_len);
  }
  return build_segment(out, seg);
}

size_t TcpMinState::emit_data(std::span<uint8_t> out,
                              std::span<const uint8_t> payload) {
  if (state_ != TcpState::kEstablished) {
    return 0;
  }
  // The peer's MSS bounds what we may put in one segment. A peer that never
  // advertised one gets the RFC 1122 default of 536, which peer_mss_ already
  // holds.
  if (payload.empty() || payload.size() > peer_mss_) {
    return 0;
  }
  std::array<uint8_t, kDataOptionsLen> opts{};
  const bool with_ts = cfg_.timestamps && peer_ts_ok_;
  if (with_ts) {
    build_data_options(opts, ts_val_, peer_ts_);
  }
  // 模拟重传只改这一帧的 seq 标签: 载荷是新的, 不重发任何字节. 候选位置是
  // 对端确认点 (最老的未确认字节), 与真栈快重传的位置一致.
  uint32_t seq = snd_nxt_;
  const bool retx = pick_retx_seq(payload.size(), &seq);
  TcpSegment seg;
  seg.ep = cfg_.ep;
  seg.seq = seq;
  seg.ack = rcv_nxt_;
  seg.flags = static_cast<uint8_t>(kAck | kPsh);
  seg.window = cfg_.advertised_window;
  seg.payload = payload;
  if (with_ts) {
    seg.options = std::span<const uint8_t>(opts.data(), opts.size());
  }
  const size_t n = build_segment(out, seg);
  if (n == 0) {
    return 0;
  }
  if (retx) {
    retx_credit_ -= static_cast<double>(payload.size());
    retx_bytes_ += payload.size();
    ++retx_frames_;
    return n;
  }
  snd_nxt_ += static_cast<uint32_t>(payload.size());
  retx_credit_ += retx_rate_ * static_cast<double>(payload.size());
  // 上限约 4 个满长载荷: 长时间干净链路攒下的 credit 不该在刚出丢包时
  // 变成一串重传.
  const double cap = 4.0 * static_cast<double>(peer_mss_);
  if (retx_credit_ > cap) {
    retx_credit_ = cap;
  }
  return n;
}

}  // namespace ga::carrier
