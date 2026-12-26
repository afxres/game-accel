#pragma once

#include <sys/socket.h>

#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace ga::net {
class Cable;
}
namespace ga::crypto {
class Session;
}

namespace ga::tunnel {

struct LinkMetrics;

// 探活帧载荷: 序号 + 时间戳 + 累计收到的数据帧计数 + 本端观测摘要.
// PING/PONG 共用这一份固定布局; PONG 只回带 seq/tns, 其余字段必须换成
// 应答方自己的观测. 无效观测用哨兵值, 不能拿 0 当"没丢包".
inline constexpr std::size_t kProbeWireLen = 30;
inline constexpr std::uint16_t kProbeLossInvalid = 0xFFFFu;

struct Probe {
  std::uint64_t seq = 0;
  std::int64_t tns = 0;
  // 本端累计收到的数据帧数. 对端拿它和自己的 tx_frames 对账, 得到对端
  // 出方向的数据帧丢包率; 这条口径不经过 FEC, 任意流量下都有样本.
  std::uint64_t rx_frames = 0;
  // 本端当前 loss 窗口值, 单位 0.01% (100% = 10000); 无效为哨兵.
  std::uint16_t ploss_bp = kProbeLossInvalid;
  std::uint16_t closs_bp = kProbeLossInvalid;
  std::uint16_t hbloss_bp = kProbeLossInvalid;
};

struct PeerObservation {
  double ploss_pct = -1.0;
  double closs_pct = -1.0;
  double hbloss_pct = -1.0;
  std::int64_t report_ns = -1;
};

std::array<std::uint8_t, kProbeWireLen> encode_probe(const Probe& probe);
bool decode_probe(std::span<const std::uint8_t> plain, Probe* out);
Probe make_probe(std::uint64_t seq, std::int64_t tns,
                 const ga::net::Cable& cable, const LinkMetrics& m);
void note_peer_probe(const Probe& probe, std::int64_t tns,
                     PeerObservation* out);

void send_ping(ga::net::Cable& cable, const sockaddr_storage& to,
               ga::crypto::Session* session, const Probe& probe,
               std::vector<std::uint8_t>* scratch, std::string* err);
bool handle_ping(std::span<const std::uint8_t> plain, std::uint8_t type,
                 Probe* out);
bool handle_pong(std::span<const std::uint8_t> plain, std::uint8_t type,
                 Probe* out);
void send_pong(ga::net::Cable& cable, const sockaddr_storage& to,
               ga::crypto::Session* session, const Probe& request,
               const Probe& local, std::vector<std::uint8_t>* scratch,
               std::string* err);

}  // namespace ga::tunnel
