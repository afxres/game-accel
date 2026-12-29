#pragma once

#include <charconv>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <system_error>

#include "net/udp_socket.h"

namespace ga::net {

// 一条静态固定端口映射: 本地监听地址 + 本地端口 -> 固定远端目标.
// UDP (`--udp-forward`) 与 TCP (`--tcp-forward`) 共用这一份形态与解析规则:
// 两条入口只是承载协议不同, "本地哪条地址哪个端口 -> 哪个 IPv4:端口" 是
// 同一件事, 分开各写一遍只会让两边对畸形参数的判定慢慢漂开.
//
// 本地地址是每条映射自己的: 同一台机器上可以一条绑回环给本机游戏, 另一条
// 绑局域网地址给主机/掌机, 互不影响. 只接受 IPv4 字面量, 边界和 parse_addr
// 一致: 目标地址会原样进隧道的信封 (TCP 则作为 OPEN 目标信封), 由出口侧
// 投递, 这里不做域名解析. 解析单独做成纯函数, 是为了能单测 — 参数错的形态
// (少个 =, 端口 0, 主机为空) 在运行时不会留下任何证据.
struct ForwardSpec {
  std::string bind = "127.0.0.1";  // 本地监听地址, "a.b.c.d"
  std::uint16_t local_port = 0;
  std::string target;  // "a.b.c.d:port", 原样保存, 绑定阶段再转 sockaddr
};

using UdpForwardSpec = ForwardSpec;
using TcpForwardSpec = ForwardSpec;

// 每条静态映射占一个本地常驻 socket/fd. 16 把 fd/poll 集合/配置行数钉在
// 可读范围; UDP 与 TCP 各自独立计数, 都不进入线上协议 (UDP 每条本地源各自
// 占一条普通流, TCP 每条连接各自拿流 ID).
inline constexpr std::size_t kMaxUdpForwards = 16;
inline constexpr std::size_t kMaxTcpForwards = 16;

// 解析 "[本地 IPv4:]本地端口=IPv4:端口". 省略本地地址即 127.0.0.1.
// 两端端口都必须在 1..65535, 主机必须是 IPv4 字面量, 且不接受端口后的多余
// 字符 (parse_addr 用 strtol, 会吞掉尾巴).
inline bool parse_forward_spec(std::string_view spec, ForwardSpec* out) {
  if (out == nullptr) {
    return false;
  }
  const std::size_t eq = spec.find('=');
  if (eq == std::string_view::npos || eq == 0 || eq + 1 >= spec.size()) {
    return false;
  }

  const std::string_view local_text = spec.substr(0, eq);
  std::string_view bind = "127.0.0.1";
  std::string_view port_text = local_text;
  const std::size_t bind_colon = local_text.rfind(':');
  if (bind_colon != std::string_view::npos) {
    bind = local_text.substr(0, bind_colon);
    port_text = local_text.substr(bind_colon + 1);
    // 本地地址里不能再有冒号: 多出来的那个只会被当成另一个分隔符.
    if (bind.empty() || bind.find(':') != std::string_view::npos) {
      return false;
    }
    sockaddr_storage bss{};
    if (!parse_addr(std::string(bind), 0, &bss)) {
      return false;
    }
  }

  std::uint32_t local = 0;
  const auto local_rc = std::from_chars(
      port_text.data(), port_text.data() + port_text.size(), local);
  if (local_rc.ec != std::errc{} ||
      local_rc.ptr != port_text.data() + port_text.size() || local == 0 ||
      local > 65535) {
    return false;
  }

  const std::string target(spec.substr(eq + 1));
  const std::size_t colon = target.rfind(':');
  // 主机部分不能再有冒号: parse_addr 按第一个冒号切, 多出来的那个会被
  // strtol 当成端口尾巴吞掉, 于是 "1.2.3.4:5:6" 会静默发到端口 5.
  if (colon == std::string::npos || colon == 0 || colon + 1 >= target.size() ||
      target.find(':') != colon) {
    return false;
  }
  const char* port_begin = target.data() + colon + 1;
  const char* port_end = target.data() + target.size();
  std::uint32_t port = 0;
  const auto port_rc = std::from_chars(port_begin, port_end, port);
  if (port_rc.ec != std::errc{} || port_rc.ptr != port_end || port == 0 ||
      port > 65535) {
    return false;
  }

  sockaddr_storage ss{};
  if (!parse_addr(target.substr(0, colon), 0, &ss)) {
    return false;
  }
  out->bind.assign(bind);
  out->local_port = static_cast<std::uint16_t>(local);
  out->target = target;
  return true;
}

// 两个协议各留一个名字: 调用点写清入口类型, 出错文案也能直接说
// `--udp-forward` 或 `--tcp-forward`.
inline bool parse_udp_forward_spec(std::string_view spec, UdpForwardSpec* out) {
  return parse_forward_spec(spec, out);
}

inline bool parse_tcp_forward_spec(std::string_view spec, TcpForwardSpec* out) {
  return parse_forward_spec(spec, out);
}

}  // namespace ga::net
