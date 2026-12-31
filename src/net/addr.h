#pragma once

#include <sys/socket.h>

#include <cstdint>
#include <string>

// IPv4 地址文本与路由查询, 以及 IPv4/IPv6 回环判定. 从 main 的 raw 诊断与
// net/cable 里重复的两份实现收敛到这里; 不做 DNS (域名解析统一走
// net/dns_resolver 的 c-ares).
namespace ga::net {

// host byte order 的 IPv4 → 点分十进制.
std::string format_ipv4(std::uint32_t addr);

// 内核去往 dst 时会选的源地址. 用 connect 过的 UDP socket 做路由查询,
// 不发包; 只接受 IPv4 字面量.
std::uint32_t local_ipv4_for(std::uint32_t dst);

// 是否回环目标: IPv4 127.0.0.0/8, IPv6 ::1, 以及 v4-mapped 的 127/8
// (出口侧在进流表前已把 v4-mapped 归一化成 IPv4, 这里兜底).
bool is_loopback_addr(const sockaddr_storage& ss);

}  // namespace ga::net
