#pragma once

#include <netdb.h>
#include <sys/socket.h>

#include <cstdint>
#include <vector>

// socks5.cpp 内部辅助: 把一份 getaddrinfo 结果归一成去重后的候选地址列表
// (只留 IPv4/IPv6, 拒绝坏 addrlen, 按族去重并写入端口). 独立出来是为了单测
// 可以直接喂合成的 addrinfo 列表, 不依赖本机 hosts/DNS.
namespace ga::proxy {

bool collect_domain_candidates(const addrinfo* res, std::uint16_t port,
                               std::vector<sockaddr_storage>* out);

}  // namespace ga::proxy
