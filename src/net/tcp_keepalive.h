#pragma once

// 真实 TCP 连接的发送端内核 keepalive 参数.
//
// 只作用于本机与对端之间的真实 TCP 连接 (本地应用↔客户端, 服务端↔出口目标,
// 以及本地 SOCKS5 控制连接), 不穿过隧道 — 隧道侧 (UDP / fakeTCP) 的判活是
// 记录层 PING/PONG 加 --idle-ms/--business-idle-ms. 60s 空闲后每 10s 探测
// 一次, 连续 3 次失败约 90s 由内核判定连接死亡, 之后的 recv 错误会走流代理
// 现有的 fd_errors + RST 回收路径.
namespace ga::net {

inline constexpr int kTcpKeepaliveIdleSec = 60;
inline constexpr int kTcpKeepaliveIntervalSec = 10;
inline constexpr int kTcpKeepaliveCount = 3;

// 给一个真实 TCP fd 打开 SO_KEEPALIVE 并设置 IDLE/INTVL/CNT.
// 先设 IPPROTO_TCP 选项再开 SO_KEEPALIVE, 非 TCP fd (单测里的 AF_UNIX
// socketpair) 在第一步就失败, 返回 false, 不会只打开一半. 调用方按尽力而为
// 处理: 失败不影响连接本身.
bool enable_tcp_keepalive(int fd);

}  // namespace ga::net
