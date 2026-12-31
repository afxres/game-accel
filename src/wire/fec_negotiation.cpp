#include "wire/fec_negotiation.h"

#include <cstdio>

#include "util/bytes.h"

namespace ga::wire {
namespace {

using ga::util::get_u16;
using ga::util::put_u16;

std::string clamp_note(const char* what, long from, long to) {
  char buf[96];
  std::snprintf(buf, sizeof(buf), "%s %ld -> %ld", what, from, to);
  return buf;
}

}  // namespace

void encode_fec_params(const FecParams& p,
                       std::array<std::uint8_t, kFecParamsLen>* out) {
  if (out == nullptr) {
    return;
  }
  (*out)[0] = (p.enabled ? 0x01u : 0x00u) | (p.tcp ? 0x02u : 0x00u);
  (*out)[1] = p.cls;
  (*out)[2] = p.k;
  (*out)[3] = p.max_m;
  put_u16(out->data() + 4, static_cast<std::uint16_t>(p.shard_max));
  (*out)[6] = p.interleave;
  put_u16(out->data() + 7, p.fb_ms);
  put_u16(out->data() + 9, p.target_ppm);
  (*out)[11] = p.crit_gap_ms;
}

bool decode_fec_params(std::span<const std::uint8_t> in, FecParams* out) {
  if (out == nullptr || in.size() != kFecParamsLen) {
    return false;
  }
  // 标志位只定义了 bit0 (enabled) 与 bit1 (tcp); 其余位仍必须为 0.
  if ((in[0] & ~0x03u) != 0) {
    return false;
  }
  if (in[1] > fec::kTrafficClassMax && in[1] != fec::kAdaptiveMode) {
    return false;
  }
  out->enabled = (in[0] & 0x01u) != 0;
  out->tcp = (in[0] & 0x02u) != 0;
  out->cls = in[1];
  out->k = in[2];
  out->max_m = in[3];
  out->shard_max = get_u16(in.data() + 4);
  out->interleave = in[6];
  out->fb_ms = get_u16(in.data() + 7);
  out->target_ppm = get_u16(in.data() + 9);
  out->crit_gap_ms = in[11];
  return true;
}

FecDecision decide_fec_params(const FecParams& req) {
  FecDecision d;
  d.effective = req;
  d.effective.tcp = req.tcp;
  if (!req.enabled) {
    // 关着 FEC 时其余字段没有含义, 原样回显即可: 客户端会忽略它们, 而这里
    // 拒绝一个不会生效的字段只会让"想关 FEC 却关不掉".
    d.ok = true;
    return d;
  }

  if (req.cls > fec::kTrafficClassMax && req.cls != fec::kAdaptiveMode) {
    d.error = "fec: unknown traffic class";
    return d;
  }
  if (req.k < 1 || req.k > fec::kMaxDataShards) {
    d.error = "fec: k must be 1..16";
    return d;
  }
  if (req.interleave < 1 || req.interleave > kFecMaxInterleave) {
    d.error = "fec: interleave must be 1..8";
    return d;
  }
  if (req.fb_ms < 10 || req.fb_ms > 1000) {
    d.error = "fec: feedback period must be 10..1000 ms";
    return d;
  }
  if (req.crit_gap_ms > kFecMaxCritGapMs) {
    d.error = "fec: crit-gap-ms must be 0..20";
    return d;
  }
  if (req.target_ppm < 1 || req.target_ppm > 10000) {
    d.error = "fec: target loss must be 1..10000 ppm";
    return d;
  }
  if (req.shard_max < kFecMinShardMax) {
    d.error = "fec: shard-max must be >= 64";
    return d;
  }

  // 超出硬上限: 夹住. 按类别封顶已保证 k+m 不超过 24 (k<=16, 流类 m<=k/2,
  // 关键类 m<=3), 所以不需要再按总片数上限兜底.
  const auto note_clamp = [&d](const char* what, long from, long to) {
    if (!d.note.empty()) {
      d.note += "; ";
    }
    d.note += clamp_note(what, from, to);
  };
  unsigned max_m = req.max_m;
  if (req.cls == fec::kClassCritical) {
    if (max_m > kCriticalMaxParity) {
      note_clamp("max-m", static_cast<long>(max_m),
                 static_cast<long>(kCriticalMaxParity));
      max_m = kCriticalMaxParity;
    }
  } else if (max_m > static_cast<unsigned>(req.k) / 2u) {
    // 连续流的 50% 上限: m > k/2 时块延迟换来的冗余已经不如"再等一个包".
    const unsigned cap = static_cast<unsigned>(req.k) / 2u;
    note_clamp("max-m", static_cast<long>(max_m), static_cast<long>(cap));
    max_m = cap;
  }
  d.effective.max_m = static_cast<std::uint8_t>(max_m);

  if (req.shard_max > kMaxShardBody) {
    note_clamp("shard-max", static_cast<long>(req.shard_max),
               static_cast<long>(kMaxShardBody));
    d.effective.shard_max = kMaxShardBody;
  }
  d.ok = true;
  return d;
}

ServerOptsDecision evaluate_server_session_opts(
    const std::array<std::uint8_t, ga::crypto::kSessionOptLen>& req,
    bool server_has_tcp) {
  ServerOptsDecision out;
  FecParams want;
  if (!decode_fec_params(req, &want)) {
    out.error = "session options malformed";
    return out;
  }
  const FecDecision d = decide_fec_params(want);
  if (!d.ok) {
    out.error = d.error;
    return out;
  }
  if (want.tcp && !server_has_tcp) {
    out.error = "tcp: server must run with --tcp";
    return out;
  }
  out.tcp = want.tcp;
  out.note = d.note;
  out.effective = d.effective;
  encode_fec_params(d.effective, &out.reply);
  out.ok = true;
  return out;
}

bool session_opts_all_zero(
    const std::array<std::uint8_t, ga::crypto::kSessionOptLen>& opts) {
  for (const std::uint8_t b : opts) {
    if (b != 0) {
      return false;
    }
  }
  return true;
}

ga::crypto::OptsDecision accept_zero_session_opts(
    const std::array<std::uint8_t, ga::crypto::kSessionOptLen>& req) {
  ga::crypto::OptsDecision out;
  if (!session_opts_all_zero(req)) {
    out.ok = false;
    out.error = "rekey session options must be zero";
    return out;
  }
  out.ok = true;
  return out;
}

}  // namespace ga::wire
