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

// 探活帧载荷: 序号 + 时间戳 + 累计收到的数据帧计数.
// PING/PONG 共用这一份固定布局; PONG 只回带 seq/tns, `rx_frames` 必须换成
// 应答方自己的累计值, 否则丢包对账恒等于 0.
inline constexpr std::size_t kProbeWireLen = 24;

struct Probe {
  std::uint64_t seq = 0;
  std::int64_t tns = 0;
  // 本端累计收到的数据帧数. 对端拿它和自己的 tx_frames 对账, 得到对端
  // 出方向的数据帧丢包率; 这条口径不经过 FEC, 任意流量下都有样本.
  std::uint64_t rx_frames = 0;
};

std::array<std::uint8_t, kProbeWireLen> encode_probe(const Probe& probe);
bool decode_probe(std::span<const std::uint8_t> plain, Probe* out);
Probe make_probe(std::uint64_t seq, std::int64_t tns,
                 const ga::net::Cable& cable);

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
