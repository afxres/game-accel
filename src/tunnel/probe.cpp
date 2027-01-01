#include "tunnel/probe.h"

#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "crypto/record.h"
#include "crypto/session.h"
#include "net/cable.h"

namespace ga::tunnel {

// ── 探活: 记录层 PING/PONG ──────────────────────────────────────────────────
//
// 为什么不能用墙钟 idle 顶替: timeout 只会说"我多久没收到东西", 它分不清
// "链路断了"和"这局游戏正好 200ms 没有包". PING/PONG 给出的是**往返**证据:
// 发出去, 在对端被认证过, PONG 回来 — 这条链路此刻是活的. 它同时给出 RTT,
// 正好是面板上唯一缺的那一项线缆级观测 (FEC 的 RTT 包含攒批, 不是同一回事).
//
// 类型选 5: 1/2/3 是数据/pad/反馈, 4 是片类型首字节 (static_assert 钉住).

namespace {

void put_u64(std::uint8_t* p, std::uint64_t v) {
  for (int i = 0; i < 8; ++i) {
    p[i] = static_cast<std::uint8_t>((v >> (i * 8)) & 0xffu);
  }
}

std::uint64_t get_u64(const std::uint8_t* p) {
  std::uint64_t v = 0;
  for (int i = 0; i < 8; ++i) {
    v |= static_cast<std::uint64_t>(p[i]) << (i * 8);
  }
  return v;
}

}  // namespace

std::array<uint8_t, kProbeWireLen> encode_probe(const Probe& probe) {
  std::array<uint8_t, kProbeWireLen> raw{};
  put_u64(raw.data(), probe.seq);
  put_u64(raw.data() + 8, static_cast<std::uint64_t>(probe.tns));
  put_u64(raw.data() + 16, probe.rx_frames);
  return raw;
}

Probe make_probe(std::uint64_t seq, std::int64_t tns,
                 const ga::net::Cable& cable) {
  Probe p;
  p.seq = seq;
  p.tns = tns;
  p.rx_frames = cable.rx_frames();
  return p;
}

void send_ping(ga::net::Cable& cable, const sockaddr_storage& to,
               ga::crypto::Session* session, const Probe& probe,
               std::vector<uint8_t>* scratch, std::string* err) {
  const std::array<uint8_t, kProbeWireLen> raw = encode_probe(probe);
  if (session->seal_as(ga::crypto::kRecordPing, raw, scratch)) {
    cable.send(*scratch, to, err);
  }
}

bool decode_probe(std::span<const uint8_t> plain, Probe* out) {
  if (plain.size() != kProbeWireLen) {
    return false;
  }
  const std::uint8_t* p = plain.data();
  out->seq = get_u64(p);
  out->tns = static_cast<std::int64_t>(get_u64(p + 8));
  out->rx_frames = get_u64(p + 16);
  return true;
}

// 返回 true = 这是 PING (调用方应回 PONG). PONG 走 handle_pong.
bool handle_ping(std::span<const uint8_t> plain, std::uint8_t type,
                 Probe* out) {
  return type == ga::crypto::kRecordPing && decode_probe(plain, out);
}

bool handle_pong(std::span<const uint8_t> plain, std::uint8_t type,
                 Probe* out) {
  return type == ga::crypto::kRecordPong && decode_probe(plain, out);
}

void send_pong(ga::net::Cable& cable, const sockaddr_storage& to,
               ga::crypto::Session* session, const Probe& request,
               const Probe& local, std::vector<uint8_t>* scratch,
               std::string* err) {
  // 序号和时间戳原样回带; rx_frames 必须换成应答方自己的, 否则发起端拿回去
  // 的还是自己的数, 丢包对账恒等于 0.
  Probe pong = local;
  pong.seq = request.seq;
  pong.tns = request.tns;
  const std::array<uint8_t, kProbeWireLen> raw = encode_probe(pong);
  if (!session->seal_as(ga::crypto::kRecordPong, raw, scratch)) {
    // 之前这里把 seal 失败静默吞掉 (只发不发, err 留空), PONG 凭空消失
    // 而调用方看到的是"发送成功". 错误必须说出来.
    *err = "seal PONG failed";
    return;
  }
  cable.send(*scratch, to, err);
}

}  // namespace ga::tunnel
