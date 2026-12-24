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

// 探活帧载荷: 8 字节序号 + 8 字节时间戳. 只带时间戳时, 丢掉的 PING 在发起端
// 完全看不见 (没有回音和"还没回来"长得一样); 带上序号才能用 PONG 回收率算
// 心跳丢包. 序号 0 表示这不是周期采样 (rekey 确认用的 PING), 不进丢包统计.
struct Probe {
  std::uint64_t seq = 0;
  std::int64_t tns = 0;
  // 本端累计收到的数据帧数. 对端拿它和自己的 tx_frames 对账, 得到方向性
  // 数据帧丢包率; 这条口径不经过 FEC, 任意流量下都有样本.
  std::uint64_t rx_frames = 0;
};

std::array<std::uint8_t, 24> encode_probe(const Probe& probe);
bool decode_probe(std::span<const std::uint8_t> plain, Probe* out);

void send_ping(ga::net::Cable& cable, const sockaddr_storage& to,
               ga::crypto::Session* session, const Probe& probe,
               std::vector<std::uint8_t>* scratch, std::string* err);
bool handle_ping(std::span<const std::uint8_t> plain, std::uint8_t type,
                 Probe* out);
bool handle_pong(std::span<const std::uint8_t> plain, std::uint8_t type,
                 Probe* out);
void send_pong(ga::net::Cable& cable, const sockaddr_storage& to,
               ga::crypto::Session* session, const Probe& probe,
               std::vector<std::uint8_t>* scratch, std::string* err);

}  // namespace ga::tunnel
