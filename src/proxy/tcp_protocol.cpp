#include "proxy/tcp_protocol.h"

#include <algorithm>
#include <cstring>

namespace ga::proxy::tcp {
namespace {

void put_u32(std::vector<std::uint8_t>* out, std::uint32_t v) {
  out->push_back(static_cast<std::uint8_t>((v >> 24) & 0xffu));
  out->push_back(static_cast<std::uint8_t>((v >> 16) & 0xffu));
  out->push_back(static_cast<std::uint8_t>((v >> 8) & 0xffu));
  out->push_back(static_cast<std::uint8_t>(v & 0xffu));
}

void put_u64(std::vector<std::uint8_t>* out, std::uint64_t v) {
  for (int i = 7; i >= 0; --i) {
    out->push_back(static_cast<std::uint8_t>((v >> (i * 8)) & 0xffu));
  }
}

bool get_u32(std::span<const std::uint8_t> in, std::size_t off,
             std::uint32_t* out) {
  if (off + 4 > in.size()) {
    return false;
  }
  *out = (static_cast<std::uint32_t>(in[off]) << 24) |
         (static_cast<std::uint32_t>(in[off + 1]) << 16) |
         (static_cast<std::uint32_t>(in[off + 2]) << 8) |
         static_cast<std::uint32_t>(in[off + 3]);
  return true;
}

bool get_u64(std::span<const std::uint8_t> in, std::size_t off,
             std::uint64_t* out) {
  if (off + 8 > in.size()) {
    return false;
  }
  std::uint64_t v = 0;
  for (std::size_t i = 0; i < 8; ++i) {
    v = (v << 8) | static_cast<std::uint64_t>(in[off + i]);
  }
  *out = v;
  return true;
}

}  // namespace

bool encode_frame(const Frame& f, std::vector<std::uint8_t>* out) {
  if (out == nullptr || f.stream_id == 0) {
    return false;
  }
  out->clear();
  out->push_back(f.type);
  put_u32(out, f.stream_id);
  switch (f.type) {
    case kFrameOpen:
      if (f.target.empty() || f.target.size() > kMaxTargetLen) {
        out->clear();
        return false;
      }
      out->insert(out->end(), f.target.begin(), f.target.end());
      return true;
    case kFrameOpenOk:
      return true;
    case kFrameOpenErr:
      out->push_back(f.rep);
      return true;
    case kFrameData:
      if (f.payload.empty() || f.payload.size() > kMaxChunk) {
        out->clear();
        return false;
      }
      put_u64(out, f.seq);
      out->insert(out->end(), f.payload.begin(), f.payload.end());
      return true;
    case kFrameAck:
      if (f.sacks.size() > kMaxSackRanges) {
        out->clear();
        return false;
      }
      put_u64(out, f.seq);
      {
        std::uint64_t prev_end = f.seq;
        for (const SackRange& r : f.sacks) {
          if (r.start >= r.end || r.start < prev_end || r.start < f.seq) {
            out->clear();
            return false;
          }
          put_u64(out, r.start);
          put_u64(out, r.end);
          prev_end = r.end;
        }
      }
      return true;
    case kFrameFin:
      put_u64(out, f.seq);
      return true;
    case kFrameRst:
      out->push_back(f.rep);
      return true;
    default:
      out->clear();
      return false;
  }
}

bool encode_data_frame(std::uint32_t stream_id, std::uint64_t seq,
                       std::span<const std::uint8_t> payload,
                       std::vector<std::uint8_t>* out) {
  if (out == nullptr || stream_id == 0 || payload.empty() ||
      payload.size() > kMaxChunk) {
    return false;
  }
  out->clear();
  out->reserve(13 + payload.size());
  out->push_back(kFrameData);
  put_u32(out, stream_id);
  put_u64(out, seq);
  out->insert(out->end(), payload.begin(), payload.end());
  return true;
}

bool decode_frame(std::span<const std::uint8_t> in, Frame* out) {
  if (out == nullptr || in.size() < 5) {
    return false;
  }
  out->type = in[0];
  out->stream_id = 0;
  out->seq = 0;
  out->rep = 0;
  out->payload.clear();
  out->target.clear();
  out->sacks.clear();
  std::uint32_t sid = 0;
  if (!get_u32(in, 1, &sid) || sid == 0) {
    return false;
  }
  out->stream_id = sid;
  const std::size_t body = in.subspan(5).size();
  switch (out->type) {
    case kFrameOpen:
      if (body == 0 || body > kMaxTargetLen) {
        return false;
      }
      out->target.assign(in.begin() + 5, in.end());
      break;
    case kFrameOpenOk:
      if (body != 0) {
        return false;
      }
      break;
    case kFrameOpenErr:
      if (body != 1) {
        return false;
      }
      out->rep = in[5];
      break;
    case kFrameData:
      if (body <= 8 || body - 8 > kMaxChunk) {
        return false;
      }
      if (!get_u64(in, 5, &out->seq)) {
        return false;
      }
      out->payload.assign(in.begin() + 13, in.end());
      break;
    case kFrameAck:
      if (body < 8 || (body - 8) % 16 != 0 ||
          (body - 8) / 16 > kMaxSackRanges || !get_u64(in, 5, &out->seq)) {
        return false;
      }
      {
        std::uint64_t prev_end = out->seq;
        for (std::size_t off = 8; off < body; off += 16) {
          SackRange r;
          if (!get_u64(in, 5 + off, &r.start) ||
              !get_u64(in, 5 + off + 8, &r.end)) {
            return false;
          }
          if (r.start >= r.end || r.start < prev_end) {
            return false;
          }
          prev_end = r.end;
          out->sacks.push_back(r);
        }
      }
      break;
    case kFrameFin:
      if (body != 8 || !get_u64(in, 5, &out->seq)) {
        return false;
      }
      break;
    case kFrameRst:
      if (body != 1) {
        return false;
      }
      out->rep = in[5];
      break;
    default:
      return false;
  }
  return true;
}

bool SendState::queue_data(std::span<const std::uint8_t> data) {
  if (data.empty() || data.size() > kMaxChunk || !can_queue(data.size())) {
    return false;
  }
  Segment seg;
  seg.seq = next_seq;
  seg.data.assign(data.begin(), data.end());
  next_seq += data.size();
  unacked.push_back(std::move(seg));
  return true;
}

void SendState::mark_data_sent(std::uint64_t seq, std::int64_t now_ns) {
  // 新排队的段总在队尾. 窗口较大时从队头线性找会让每帧 O(窗口段数); 先看
  // 队尾命中即可, 其余 (测试里的乱序标记) 才回退到遍历.
  if (!unacked.empty() && unacked.back().seq == seq) {
    unacked.back().sent_ns = now_ns;
    return;
  }
  for (Segment& seg : unacked) {
    if (seg.seq == seq) {
      seg.sent_ns = now_ns;
      return;
    }
  }
}

void SendState::queue_fin() {
  if (fin_queued) {
    return;
  }
  fin_queued = true;
  fin_seq = next_seq;
}

bool SendState::on_ack(std::uint64_t ack, std::int64_t now_ns,
                       std::span<const SackRange> sacks) {
  rtt_sample_ns = 0;
  if (ack < acked_seq || ack > max_ack()) {
    return false;
  }
  const bool advanced = ack > acked_seq;
  if (advanced) {
    acked_seq = ack;
    if (fin_queued && acked_seq >= fin_seq + 1) {
      fin_acked = true;
    }
    const std::uint64_t data_acked =
        fin_queued ? std::min(acked_seq, fin_seq) : acked_seq;
    while (!unacked.empty() &&
           unacked.front().seq + unacked.front().data.size() <= data_acked) {
      const Segment& seg = unacked.front();
      // 用累计确认新覆盖的最新一段采样数据面 RTT (含真实排队延迟);
      // 重传过的段按 Karn 不采样.
      if (!seg.retransmitted && !seg.rtt_sampled && seg.sent_ns >= 0 &&
          now_ns >= seg.sent_ns) {
        rtt_sample_ns = now_ns - seg.sent_ns;
      }
      unacked.pop_front();
    }
    dup_acks = 0;
  } else if (has_unacked()) {
    ++dup_acks;
  }
  bool marked = false;
  for (const SackRange& r : sacks) {
    if (r.start >= r.end) {
      continue;
    }
    // unacked 按 seq 有序; 从区间起点二分定位, 只扫 SACK 覆盖到的段.
    auto it = std::lower_bound(
        unacked.begin(), unacked.end(), r.start,
        [](const Segment& seg, std::uint64_t seq) { return seg.seq < seq; });
    for (; it != unacked.end() && it->seq < r.end; ++it) {
      Segment& seg = *it;
      if (!seg.sacked && seg.seq >= r.start &&
          seg.seq + seg.data.size() <= r.end) {
        seg.sacked = true;
        marked = true;
        if (!seg.retransmitted && !seg.rtt_sampled && seg.sent_ns >= 0 &&
            now_ns >= seg.sent_ns) {
          rtt_sample_ns = now_ns - seg.sent_ns;
          seg.rtt_sampled = true;
        }
      }
    }
  }
  if (advanced || marked) {
    rto_ns = base_rto_ns;
    if (has_unacked()) {
      next_retx_ns = now_ns + rto_ns;
    } else {
      next_retx_ns = 0;
    }
  }
  return advanced;
}

bool SendState::retransmit_due(std::int64_t now_ns) {
  if (!has_unacked() || next_retx_ns == 0 || now_ns < next_retx_ns) {
    return false;
  }
  rto_ns = std::min<std::int64_t>(rto_ns * 2, kMaxRtoNs);
  next_retx_ns = now_ns + rto_ns;
  return true;
}

void SendState::append_retransmit(std::vector<Frame>* out,
                                  std::uint32_t stream_id) {
  if (out == nullptr) {
    return;
  }
  for (Segment& seg : unacked) {
    if (seg.sacked || seg.retx_queued) {
      continue;  // 对端已收到, 或已在队列里: 只补缺口
    }
    seg.retx_queued = true;
    Frame f;
    f.type = kFrameData;
    f.stream_id = stream_id;
    f.seq = seg.seq;
    f.payload = seg.data;
    out->push_back(std::move(f));
  }
  if (fin_queued && !fin_acked && !fin_retx_queued) {
    fin_retx_queued = true;
    Frame f;
    f.type = kFrameFin;
    f.stream_id = stream_id;
    f.seq = fin_seq;
    out->push_back(std::move(f));
  }
}

void SendState::append_retransmit_ids(std::vector<RetxId>* out,
                                      std::size_t max_count) {
  if (out == nullptr) {
    return;
  }
  for (Segment& seg : unacked) {
    if (seg.sacked || seg.retx_queued) {
      continue;
    }
    if (max_count != 0 && out->size() >= max_count) {
      return;
    }
    seg.retx_queued = true;
    out->push_back(RetxId{seg.seq, false});
  }
  if (fin_queued && !fin_acked && !fin_retx_queued &&
      (max_count == 0 || out->size() < max_count)) {
    fin_retx_queued = true;
    out->push_back(RetxId{fin_seq, true});
  }
}

const SendState::Segment* SendState::find_segment(std::uint64_t seq) const {
  auto it = std::lower_bound(
      unacked.begin(), unacked.end(), seq,
      [](const Segment& seg, std::uint64_t v) { return seg.seq < v; });
  if (it == unacked.end() || it->seq != seq) {
    return nullptr;
  }
  return &*it;
}

void SendState::mark_retx_sent(std::uint64_t seq, bool fin) {
  if (fin) {
    if (fin_seq == seq) {
      fin_retx_queued = false;
    }
    return;
  }
  auto it = std::lower_bound(
      unacked.begin(), unacked.end(), seq,
      [](const Segment& seg, std::uint64_t v) { return seg.seq < v; });
  if (it != unacked.end() && it->seq == seq) {
    it->retx_queued = false;
    it->retransmitted = true;
  }
}

bool SendState::retx_needed(std::uint64_t seq, bool fin) const {
  if (fin) {
    return fin_queued && !fin_acked && fin_seq == seq;
  }
  const Segment* seg = find_segment(seq);
  return seg != nullptr && !seg->sacked;
}

bool SendState::discard_if_sacked(std::uint64_t seq, bool fin) {
  if (fin) {
    return false;
  }
  auto it = std::lower_bound(
      unacked.begin(), unacked.end(), seq,
      [](const Segment& seg, std::uint64_t v) { return seg.seq < v; });
  if (it == unacked.end() || it->seq != seq) {
    return true;  // 段已随累计 ACK 移除
  }
  if (it->sacked) {
    it->retx_queued = false;
    return true;
  }
  return false;
}

bool RecvState::on_data(std::uint64_t seq,
                        std::span<const std::uint8_t> payload,
                        bool* accepted_new) {
  if (accepted_new != nullptr) {
    *accepted_new = false;
  }
  if (payload.empty() || payload.size() > kMaxChunk) {
    return false;
  }
  if (fin_applied) {
    // FIN 交付之后仍可能收到对端重传的旧 DATA: 只要完全落在 FIN 之前就是
    // 重复, 返回 true 让上层继续回累计 ACK. 返回 false 会被当坏帧丢掉,
    // 对端等不到 ACK 就一直重传 FIN, 两边各自卡在"FIN 已交付"的流上.
    if (seq >= rcv_nxt) {
      return false;
    }
    return payload.size() <= rcv_nxt - 1 - seq;
  }
  if (seq < rcv_nxt) {
    const std::uint64_t drop = rcv_nxt - seq;
    if (drop >= payload.size()) {
      return true;  // 全是重复字节, 仍算合法帧
    }
    seq = rcv_nxt;
    payload = payload.subspan(static_cast<std::size_t>(drop));
  }
  const std::uint64_t end = seq + payload.size();
  if (seq > rcv_nxt + kMaxWindow || end > rcv_nxt + kMaxWindow) {
    return false;
  }
  if (fin_at.has_value() && end > *fin_at) {
    return false;
  }
  auto it = segs.lower_bound(seq);
  if (it != segs.end() && it->first < end) {
    return true;  // 已有覆盖/重叠, 当作重复忽略
  }
  if (it != segs.begin()) {
    auto prev = std::prev(it);
    if (prev->first + prev->second.size() > seq) {
      return true;
    }
  }
  // 段不重叠. 若正好重复已存在区间, lower_bound 已命中.
  segs.emplace(seq, std::vector<std::uint8_t>(payload.begin(), payload.end()));
  if (accepted_new != nullptr) {
    *accepted_new = true;
  }
  return true;
}

bool RecvState::on_fin(std::uint64_t seq, bool* accepted_new) {
  if (accepted_new != nullptr) {
    *accepted_new = false;
  }
  if (fin_applied) {
    return fin_at.has_value() && seq == *fin_at;
  }
  if (seq < rcv_nxt) {
    return seq + 1 == rcv_nxt;  // 已经消费过的 FIN 重复
  }
  if (seq > rcv_nxt + kMaxWindow) {
    return false;
  }
  if (fin_at.has_value()) {
    return *fin_at == seq;
  }
  fin_at = seq;
  if (accepted_new != nullptr) {
    *accepted_new = true;
  }
  return true;
}

std::span<const std::uint8_t> RecvState::head() const {
  if (segs.empty()) {
    return {};
  }
  const auto& first = *segs.begin();
  if (first.first != rcv_nxt) {
    return {};
  }
  return first.second;
}

void RecvState::consume(std::size_t n) {
  if (n == 0 || segs.empty()) {
    return;
  }
  auto it = segs.begin();
  if (it->first != rcv_nxt || n > it->second.size()) {
    return;
  }
  if (n == it->second.size()) {
    segs.erase(it);
  } else {
    std::vector<std::uint8_t> rest(
        it->second.begin() + static_cast<std::ptrdiff_t>(n), it->second.end());
    segs.erase(it);
    segs.emplace(rcv_nxt + n, std::move(rest));
  }
  rcv_nxt += n;
}

void RecvState::sack_ranges(std::size_t max,
                            std::vector<SackRange>* out) const {
  if (out == nullptr || max == 0) {
    return;
  }
  out->clear();
  auto it = segs.lower_bound(rcv_nxt);
  for (; it != segs.end(); ++it) {
    const std::uint64_t start = it->first;
    const std::uint64_t end = start + it->second.size();
    if (start < rcv_nxt || end <= start) {
      continue;
    }
    if (!out->empty() && out->back().end == start) {
      // 与上一区间相邻: 合并, 即使已经达到 max 个区间也要并进来.
      out->back().end = end;
    } else if (out->size() >= max) {
      break;
    } else {
      out->push_back(SackRange{start, end});
    }
  }
}

bool idle_expired(std::int64_t now_ns, std::uint64_t last_data_ns,
                  std::int64_t idle_ns) {
  if (idle_ns <= 0) {
    return false;
  }
  const std::int64_t last = static_cast<std::int64_t>(last_data_ns);
  return now_ns > last && now_ns - last > idle_ns;
}

}  // namespace ga::proxy::tcp
