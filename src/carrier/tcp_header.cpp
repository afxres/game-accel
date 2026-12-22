#include "carrier/tcp_header.h"

#include <array>
#include <cstring>

namespace ga::carrier {
namespace {

inline uint16_t get16(const uint8_t* p) {
  return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

inline uint32_t get32(const uint8_t* p) {
  return (static_cast<uint32_t>(p[0]) << 24) |
         (static_cast<uint32_t>(p[1]) << 16) |
         (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

inline void put16(uint8_t* p, uint16_t v) {
  p[0] = static_cast<uint8_t>(v >> 8);
  p[1] = static_cast<uint8_t>(v & 0xFF);
}

inline void put32(uint8_t* p, uint32_t v) {
  p[0] = static_cast<uint8_t>(v >> 24);
  p[1] = static_cast<uint8_t>((v >> 16) & 0xFF);
  p[2] = static_cast<uint8_t>((v >> 8) & 0xFF);
  p[3] = static_cast<uint8_t>(v & 0xFF);
}

// Pseudo header accumulator: src addr, dst addr, zero, protocol, TCP length.
uint32_t pseudo_accum(const Endpoints& ep, size_t tcp_len) {
  std::array<uint8_t, 12> ph{};
  put32(ph.data(), ep.src_addr);
  put32(ph.data() + 4, ep.dst_addr);
  ph[8] = 0;
  ph[9] = kProtoTcp;
  put16(ph.data() + 10, static_cast<uint16_t>(tcp_len));
  return checksum_accum(ph.data(), ph.size(), 0);
}

}  // namespace

uint32_t checksum_accum(const uint8_t* data, size_t len, uint32_t sum) {
  // 64 位累加器把进位折叠加到循环外: 每个包最多几十 KB, 不会溢出; 原来的
  // 每两字节一次分支折叠在 1 Gbps 压测里是用户态最热的函数之一.
  uint64_t acc = sum;
  size_t i = 0;
  for (; i + 1 < len; i += 2) {
    acc += get16(data + i);
  }
  if (i < len) {
    acc += static_cast<uint64_t>(data[i]) << 8;
  }
  while ((acc >> 16) != 0) {
    acc = (acc & 0xFFFF) + (acc >> 16);
  }
  return static_cast<uint32_t>(acc);
}

uint16_t checksum_finish(uint32_t sum) {
  while (sum >> 16) {
    sum = (sum & 0xFFFF) + (sum >> 16);
  }
  return static_cast<uint16_t>(~sum);
}

size_t build_syn_options(std::span<uint8_t> out, uint16_t mss, uint8_t scale,
                         uint32_t ts_val, uint32_t ts_ecr) {
  if (out.size() < kSynOptionsLen) {
    return 0;
  }
  // 布局与主流 Linux 一致: MSS | SACK_PERM | TS | NOP | WS.
  out[0] = kOptMss;
  out[1] = 4;
  put16(out.data() + 2, mss);
  out[4] = kOptSackPerm;
  out[5] = 2;
  out[6] = kOptTimestamp;
  out[7] = 10;
  put32(out.data() + 8, ts_val);
  put32(out.data() + 12, ts_ecr);
  out[16] = kOptNop;
  out[17] = kOptWindowScale;
  out[18] = 3;
  out[19] = scale;
  return kSynOptionsLen;
}

size_t build_data_options(std::span<uint8_t> out, uint32_t ts_val,
                          uint32_t ts_ecr) {
  if (out.size() < kDataOptionsLen) {
    return 0;
  }
  // TS 只有 10 字节, 补两个 NOP 才凑成 4 字节对齐的 12 字节.
  out[0] = kOptTimestamp;
  out[1] = 10;
  put32(out.data() + 2, ts_val);
  put32(out.data() + 6, ts_ecr);
  out[10] = kOptNop;
  out[11] = kOptNop;
  return kDataOptionsLen;
}

size_t build_segment(std::span<uint8_t> out, const TcpSegment& seg) {
  const size_t opt_len = seg.options.size();
  // The data offset field cannot express an unaligned option block, so refuse
  // it here rather than emit a header whose length disagrees with itself.
  if ((opt_len % 4) != 0 || opt_len > 40) {
    return 0;
  }
  const size_t tcp_hdr = kTcpHeaderLen + opt_len;
  const size_t tcp_len = tcp_hdr + seg.payload.size();
  const size_t total = kIpv4HeaderLen + tcp_len;
  if (out.size() < total || tcp_len > 0xFFFF) {
    return 0;
  }

  uint8_t* ip = out.data();
  ip[0] = 0x45;  // version 4, IHL 5 (no options)
  ip[1] = 0x00;  // DSCP/ECN
  put16(ip + 2, static_cast<uint16_t>(total));
  put16(ip + 4, 0x0000);  // id: meaningless without fragmentation
  put16(ip + 6, 0x4000);  // DF: we never fragment, and DF makes PMTU
                          // discovery failures audible instead of silent
  ip[8] = 64;             // ttl
  ip[9] = kProtoTcp;
  put16(ip + 10, 0);  // checksum placeholder
  put32(ip + 12, seg.ep.src_addr);
  put32(ip + 16, seg.ep.dst_addr);
  put16(ip + 10, checksum(ip, kIpv4HeaderLen));

  uint8_t* tcp = out.data() + kIpv4HeaderLen;
  put16(tcp + 0, seg.ep.src_port);
  put16(tcp + 2, seg.ep.dst_port);
  put32(tcp + 4, seg.seq);
  put32(tcp + 8, seg.ack);
  tcp[12] = static_cast<uint8_t>((tcp_hdr / 4) << 4);
  tcp[13] = seg.flags;
  put16(tcp + 14, seg.window);
  put16(tcp + 16, 0);  // checksum placeholder
  put16(tcp + 18, 0);  // urgent pointer
  if (opt_len != 0) {
    std::memcpy(tcp + kTcpHeaderLen, seg.options.data(), opt_len);
  }
  if (!seg.payload.empty()) {
    std::memcpy(tcp + tcp_hdr, seg.payload.data(), seg.payload.size());
  }

  const uint32_t seed = pseudo_accum(seg.ep, tcp_len);
  uint32_t acc = checksum_accum(tcp, tcp_hdr, seed);
  if (!seg.payload.empty()) {
    acc = checksum_accum(seg.payload.data(), seg.payload.size(), acc);
  }
  put16(tcp + 16, checksum_finish(acc));
  return total;
}

bool parse_segment(std::span<const uint8_t> buf, ParsedSegment* out) {
  if (buf.size() < kIpv4HeaderLen) {
    return false;
  }
  const uint8_t* ip = buf.data();
  if ((ip[0] >> 4) != 4) {
    return false;
  }
  const size_t ihl = static_cast<size_t>(ip[0] & 0x0F) * 4;
  if (ihl < kIpv4HeaderLen || buf.size() < ihl) {
    return false;
  }
  if (ip[9] != kProtoTcp) {
    return false;
  }
  const size_t total = get16(ip + 2);
  // A GRO-coalesced read is longer than the IP total length of its first
  // segment; that is legal and the caller decides what to do with the excess.
  if (total < ihl || total > buf.size()) {
    return false;
  }
  if (total < ihl + kTcpHeaderLen) {
    return false;
  }

  const uint8_t* tcp = ip + ihl;
  const size_t data_off = static_cast<size_t>(tcp[12] >> 4) * 4;
  if (data_off < kTcpHeaderLen || ihl + data_off > total) {
    return false;
  }
  const size_t tcp_len = total - ihl;

  out->ep.src_addr = get32(ip + 12);
  out->ep.dst_addr = get32(ip + 16);
  out->ep.src_port = get16(tcp + 0);
  out->ep.dst_port = get16(tcp + 2);
  out->seq = get32(tcp + 4);
  out->ack = get32(tcp + 8);
  out->flags = tcp[13];
  out->window = get16(tcp + 14);
  out->payload = buf.subspan(ihl + data_off, total - ihl - data_off);
  out->ip_total_len = total;
  out->ip_checksum_ok = checksum(ip, ihl) == 0;

  // Walk the option block. Unknown kinds are skipped by their length field, so
  // a peer that adds an option we do not model still parses cleanly -- the
  // handshake then simply proceeds without that negotiation.
  out->opt_mss = 0;
  out->opt_window_scale = 0;
  out->opt_has_mss = false;
  out->opt_has_window_scale = false;
  if (data_off > kTcpHeaderLen) {
    const uint8_t* opt = tcp + kTcpHeaderLen;
    size_t left = data_off - kTcpHeaderLen;
    while (left > 0) {
      const uint8_t kind = opt[0];
      if (kind == 0) {  // end of option list
        break;
      }
      if (kind == kOptNop) {
        ++opt;
        --left;
        continue;
      }
      if (left < 2) {
        break;
      }
      const uint8_t olen = opt[1];
      if (olen < 2 || olen > left) {
        break;  // malformed option block: stop, keep what we already have
      }
      if (kind == kOptMss && olen == 4) {
        out->opt_mss = get16(opt + 2);
        out->opt_has_mss = true;
      } else if (kind == kOptWindowScale && olen == 3) {
        out->opt_window_scale = opt[2];
        out->opt_has_window_scale = true;
      } else if (kind == kOptTimestamp && olen == 10) {
        out->opt_ts_val = get32(opt + 2);
        out->opt_has_ts = true;
      }
      opt += olen;
      left -= olen;
    }
  }

  // Verify by continuing the same accumulation the sender used, now including
  // the checksum field: a correct packet folds to 0xFFFF, i.e. finishes to 0.
  uint32_t acc = pseudo_accum(out->ep, tcp_len);
  acc = checksum_accum(tcp, tcp_len, acc);
  out->tcp_checksum_ok = checksum_finish(acc) == 0;
  return true;
}

namespace {

inline uint64_t rotl64(uint64_t x, int b) { return (x << b) | (x >> (64 - b)); }

inline void sip_round(uint64_t* v0, uint64_t* v1, uint64_t* v2, uint64_t* v3) {
  *v0 += *v1;
  *v1 = rotl64(*v1, 13);
  *v1 ^= *v0;
  *v0 = rotl64(*v0, 32);
  *v2 += *v3;
  *v3 = rotl64(*v3, 16);
  *v3 ^= *v2;
  *v0 += *v3;
  *v3 = rotl64(*v3, 21);
  *v3 ^= *v0;
  *v2 += *v1;
  *v1 = rotl64(*v1, 17);
  *v1 ^= *v2;
  *v2 = rotl64(*v2, 32);
}

inline uint64_t read64_le(const uint8_t* p) {
  uint64_t v = 0;
  for (int i = 7; i >= 0; --i) {
    v = (v << 8) | p[i];
  }
  return v;
}

// SipHash-2-4: a keyed PRF over the four-tuple and time bucket.
uint64_t siphash24(const uint8_t* in, size_t len, uint64_t k0, uint64_t k1) {
  uint64_t v0 = k0 ^ 0x736f6d6570736575ULL;
  uint64_t v1 = k1 ^ 0x646f72616e646f6dULL;
  uint64_t v2 = k0 ^ 0x6c7967656e657261ULL;
  uint64_t v3 = k1 ^ 0x7465646279746573ULL;

  const size_t blocks = len / 8;
  for (size_t i = 0; i < blocks; ++i) {
    const uint64_t m = read64_le(in + i * 8);
    v3 ^= m;
    sip_round(&v0, &v1, &v2, &v3);
    sip_round(&v0, &v1, &v2, &v3);
    v0 ^= m;
  }
  uint64_t b = static_cast<uint64_t>(len & 0xff) << 56;
  const uint8_t* tail = in + blocks * 8;
  for (size_t i = 0; i < (len & 7); ++i) {
    b |= static_cast<uint64_t>(tail[i]) << (8 * i);
  }
  v3 ^= b;
  sip_round(&v0, &v1, &v2, &v3);
  sip_round(&v0, &v1, &v2, &v3);
  v0 ^= b;

  v2 ^= 0xff;
  sip_round(&v0, &v1, &v2, &v3);
  sip_round(&v0, &v1, &v2, &v3);
  sip_round(&v0, &v1, &v2, &v3);
  sip_round(&v0, &v1, &v2, &v3);
  return v0 ^ v1 ^ v2 ^ v3;
}

inline uint64_t splitmix64(uint64_t x) {
  x += 0x9e3779b97f4a7c15ULL;
  x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
  x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
  return x ^ (x >> 31);
}

}  // namespace

uint32_t generate_isn(const Endpoints& ep, uint64_t secret, uint64_t epoch_ns) {
  // 用带密钥的 PRF (SipHash-2-4) 把四元组与时间桶压成 ISN; 之前是 FNV-1a,
  // 输出对输入是线性的, 观测若干 ISN 即可反推密钥/预测下一条连接.
  // 64-bit secret 先经 splitmix 展开成两个独立 key word, 密钥不同则输出不相关.
  uint8_t msg[24] = {};
  put32(msg + 0, ep.src_addr);
  put32(msg + 4, ep.dst_addr);
  put16(msg + 8, ep.src_port);
  put16(msg + 10, ep.dst_port);
  // 时间桶放最后 8 字节 (4 ms 一格, 与旧实现一致: 重连复用四元组也不会同 ISN).
  const uint64_t bucket = epoch_ns / 4000000ULL;
  put32(msg + 12, static_cast<uint32_t>(bucket));
  put32(msg + 16, static_cast<uint32_t>(bucket >> 32));

  const uint64_t k0 = splitmix64(secret);
  const uint64_t k1 = splitmix64(secret ^ 0xd6e8feb86659fd93ULL);
  const uint64_t h = siphash24(msg, sizeof(msg), k0, k1);
  return static_cast<uint32_t>(h >> 32);
}

}  // namespace ga::carrier
