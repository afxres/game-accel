#pragma once

#include <cstdint>
#include <string>

namespace ga::net {

// 非阻塞 TCP 监听 socket. 只做 bind/listen/accept, 不持有连接状态.
//
// 拆成独立的小类是为了让 `--tcp-forward` 的监听端口与 SOCKS5 控制监听走
// 同一类错误语义: bind 失败在前台报清楚, accept 只由主循环按事件驱动.
// 监听 fd 归对象所有, 析构或移动赋值时关闭 — 客户端进程因为致命错误退出
// 时本地端口不会留下半开的监听.
class TcpListener {
 public:
  TcpListener() = default;
  ~TcpListener();

  TcpListener(const TcpListener&) = delete;
  TcpListener& operator=(const TcpListener&) = delete;
  TcpListener(TcpListener&& other) noexcept;
  TcpListener& operator=(TcpListener&& other) noexcept;

  // 绑定 IPv4 字面量地址并入队监听. port 0 由内核分配 (单测/临时端口用).
  // 失败返回 false 并写 *err; 已有旧 fd 先关闭.
  bool listen(std::uint16_t port, const std::string& bind_addr,
              std::string* err);

  // 非阻塞 accept 一个新连接 (SOCK_NONBLOCK | SOCK_CLOEXEC). 内部重试
  // EINTR; 没有待接连接时返回 -1 且 errno == EAGAIN/EWOULDBLOCK, 真错误
  // 返回 -1 并保留 errno.
  int accept_one();

  int fd() const { return fd_; }
  bool valid() const { return fd_ >= 0; }
  // 仅单测使用.
  std::uint16_t local_port() const;

 private:
  int fd_ = -1;
};

}  // namespace ga::net
