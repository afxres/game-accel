#pragma once

#include <netinet/in.h>
#include <sys/socket.h>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>

namespace ga::net {

// 单次接收缓冲上限 (与 MTU 对齐): 超过的 datagram 按 MSG_TRUNC 计数丢弃,
// 不截断转发. 命令行错误文案与主循环缓冲共用这一份.
inline constexpr std::size_t kMaxDatagram = 1500;

// Thin wrapper over a non-blocking UDP socket.
//
// Deliberately owns nothing but the fd: no buffering, no protocol state.
// The layer above only sees bytes in and bytes out; the raw-socket fakeTCP
// carrier is a sibling behind the Cable interface (net/cable.h), so swapping
// carriers does not touch the session state machine.
class UdpSocket {
 public:
  UdpSocket() = default;
  ~UdpSocket();

  UdpSocket(const UdpSocket&) = delete;
  UdpSocket& operator=(const UdpSocket&) = delete;
  UdpSocket(UdpSocket&& other) noexcept;
  UdpSocket& operator=(UdpSocket&& other) noexcept;

  // Binds to addr:port (IPv4 or IPv6 literal). port 0 lets the kernel pick.
  // Socket family follows addr; IPv6 sockets set IPV6_V6ONLY so v4-mapped
  // peers never appear in a v6 flow. Returns false on error with errno set.
  bool bind(uint16_t port, const std::string& addr = "0.0.0.0");

  // Waits up to timeout_ms for one datagram. Returns the number of bytes read,
  // or -1 on timeout/error (errno EAGAIN on timeout, EINTR is retried).
  //
  // flags is passed straight to recvfrom(). Pass MSG_TRUNC when the datagram is
  // untrusted in size: the kernel then still consumes the whole datagram but
  // reports its *original* length, which can exceed buf.size(). Callers must
  // compare the result against buf.size() and drop what does not fit — a
  // silently truncated datagram is worse than a missing one, because it looks
  // like a valid short frame all the way to the peer's AEAD check.
  ssize_t recv(std::span<uint8_t> buf, sockaddr_storage* peer, int timeout_ms,
               int flags = 0);

  // Sends one datagram. Returns bytes sent or -1.
  ssize_t send(std::span<const uint8_t> data, const sockaddr_storage& peer);

  // Sets kernel socket receive/send buffer sizes (SO_RCVBUF / SO_SNDBUF).
  // A non-positive value leaves that direction unchanged.
  void set_buffers(int rcvbuf_bytes, int sndbuf_bytes);

  int fd() const { return fd_; }
  uint16_t local_port() const;

 private:
  int fd_ = -1;
  int family_ = AF_UNSPEC;
};

// "1.2.3.4:5678" formatting, IPv4 only for now.
std::string format_addr(const sockaddr_storage& ss);

// Parses an IPv4 or IPv6 literal (no brackets, no port) with an explicit port.
// Used by bind addresses and exit-relay targets; unlike parse_addr it accepts
// both families and does not touch DNS.
bool parse_ip_literal(const std::string& ip, uint16_t port,
                      sockaddr_storage* out);

// Parses "1.2.3.4:port" or "1.2.3.4". IPv4 only, no DNS: resolving names
// would drag in getaddrinfo/NSS, which breaks fully static builds.
bool parse_addr(const std::string& host, uint16_t default_port,
                sockaddr_storage* out);

// 解析对端 spec: 数字 IPv4 (`1.2.3.4[:port]`) 走 parse_addr, 其余按
// `host[:port]` 交给 getaddrinfo(AF_INET). 省略端口时用 default_port; 写了
// 端口就必须整串是数字 (与 --socks5 同一理由: strtol 会把 `1080x` 吞成 1080).
//
// 单独成一个函数是因为客户端每次重连都要重新解析 --peer: 服务端换 IP 后,
// 长命进程必须能自己找到新地址, 而不是等一次人工重启. parse_addr 本身仍然
// 不碰 NSS; getaddrinfo 的依赖只在这一个函数里 (产物早就有: 出口中继的
// resolve_domain 用的是同一个接口).
bool resolve_peer(const std::string& spec, uint16_t default_port,
                  sockaddr_storage* out);

}  // namespace ga::net
