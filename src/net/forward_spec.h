#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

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
bool parse_forward_spec(std::string_view spec, ForwardSpec* out);

// 两个协议各留一个名字: 调用点写清入口类型, 出错文案也能直接说
// `--udp-forward` 或 `--tcp-forward`.
bool parse_udp_forward_spec(std::string_view spec, UdpForwardSpec* out);
bool parse_tcp_forward_spec(std::string_view spec, TcpForwardSpec* out);

}  // namespace ga::net
