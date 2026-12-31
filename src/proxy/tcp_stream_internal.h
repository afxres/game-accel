#pragma once

#include <cstdint>

// tcp_stream.cpp 的连接检查辅助. 独立声明给单测直接覆盖 errno 映射与
// poll/getsockopt 失败分支, 不需要真实目标网络.
namespace ga::proxy {

// SOCKS5 CONNECT 应答码: connect errno/超时 → REP.
std::uint8_t map_connect_errno(int err, bool timeout);
// 0 = 还在连, 1 = 成功, -1 = 失败 (err_out).
int tcp_connect_check(int fd, int* err_out);

}  // namespace ga::proxy
