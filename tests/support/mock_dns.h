#pragma once

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

// 单元测试用的最小 DNS 应答器. 只支持 A/AAAA, 只监听 127.0.0.1 随机端口;
// 不依赖外网, 也不读 /etc/hosts 或 resolv.conf. 同一个端口同时支持 UDP 和
// TCP (DNS 响应被截断后的 TCP 回退).
namespace ga::test {

class MockDnsServer {
 public:
  MockDnsServer() {
    fd_ = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd_ < 0) {
      return;
    }
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (::bind(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
      ::close(fd_);
      fd_ = -1;
      return;
    }
    socklen_t len = sizeof(addr);
    if (::getsockname(fd_, reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
      ::close(fd_);
      fd_ = -1;
      return;
    }
    port_ = ntohs(addr.sin_port);
    tcp_fd_ = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (tcp_fd_ >= 0) {
      const int one = 1;
      ::setsockopt(tcp_fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
      sockaddr_in taddr = addr;
      taddr.sin_port = htons(port_);
      if (::bind(tcp_fd_, reinterpret_cast<sockaddr*>(&taddr),
                 sizeof(taddr)) != 0 ||
          ::listen(tcp_fd_, 8) != 0) {
        ::close(tcp_fd_);
        tcp_fd_ = -1;
      }
    }
    thread_ = std::thread([this] { run(); });
  }

  ~MockDnsServer() {
    stop_.store(true);
    if (thread_.joinable()) {
      thread_.join();
    }
    for (const TcpConn& c : tcp_conns_) {
      if (c.fd >= 0) {
        ::close(c.fd);
      }
    }
    if (tcp_fd_ >= 0) {
      ::close(tcp_fd_);
    }
    if (fd_ >= 0) {
      ::close(fd_);
    }
  }

  MockDnsServer(const MockDnsServer&) = delete;
  MockDnsServer& operator=(const MockDnsServer&) = delete;

  bool ok() const { return fd_ >= 0; }
  bool tcp_ready() const { return tcp_fd_ >= 0; }
  std::uint16_t port() const { return port_; }
  std::string servers_csv() const {
    return "127.0.0.1:" + std::to_string(port_);
  }

  void set_a(const std::string& name, const std::vector<std::string>& ips) {
    Record& r = records_[name];
    r.a = ips;
  }

  void set_aaaa(const std::string& name, const std::vector<std::string>& ips) {
    Record& r = records_[name];
    r.aaaa = ips;
  }

  void set_drop(bool drop) { drop_.store(drop); }
  void set_udp_truncate(bool truncate) { truncate_udp_.store(truncate); }
  int queries() const { return queries_.load(); }

 private:
  struct Record {
    std::vector<std::string> a;
    std::vector<std::string> aaaa;
  };
  struct TcpConn {
    int fd = -1;
    std::vector<std::uint8_t> in;
  };

  static std::string parse_name(const std::uint8_t* buf, std::size_t len,
                                std::size_t* off) {
    std::string out;
    std::size_t pos = *off;
    while (pos < len) {
      const std::uint8_t n = buf[pos++];
      if (n == 0) {
        *off = pos;
        return out;
      }
      if ((n & 0xc0u) != 0 || pos + n > len) {
        return {};
      }
      if (!out.empty()) {
        out.push_back('.');
      }
      for (std::uint8_t i = 0; i < n; ++i) {
        out.push_back(static_cast<char>(std::tolower(buf[pos + i])));
      }
      pos += n;
    }
    return {};
  }

  static void put16(std::vector<std::uint8_t>* out, std::uint16_t v) {
    out->push_back(static_cast<std::uint8_t>(v >> 8));
    out->push_back(static_cast<std::uint8_t>(v & 0xff));
  }

  static void put32(std::vector<std::uint8_t>* out, std::uint32_t v) {
    out->push_back(static_cast<std::uint8_t>((v >> 24) & 0xff));
    out->push_back(static_cast<std::uint8_t>((v >> 16) & 0xff));
    out->push_back(static_cast<std::uint8_t>((v >> 8) & 0xff));
    out->push_back(static_cast<std::uint8_t>(v & 0xff));
  }

  std::vector<std::uint8_t> build_response(const std::uint8_t* buf,
                                           std::size_t len, bool over_tcp) {
    std::vector<std::uint8_t> resp;
    if (len < 12) {
      return resp;
    }
    std::size_t off = 12;
    const std::string name = parse_name(buf, len, &off);
    if (off + 4 > len) {
      return resp;
    }
    const std::uint16_t qtype =
        static_cast<std::uint16_t>((buf[off] << 8) | buf[off + 1]);
    const std::size_t question_end = off + 4;
    const auto it = records_.find(name);
    const bool known = it != records_.end();
    std::vector<std::string> answers;
    if (known) {
      const Record& rec = it->second;
      if (qtype == 1) {
        answers = rec.a;
      } else if (qtype == 28) {
        answers = rec.aaaa;
      }
    }
    resp.push_back(buf[0]);
    resp.push_back(buf[1]);
    std::uint16_t flags = 0x8180;
    if (!over_tcp && truncate_udp_.load()) {
      flags = static_cast<std::uint16_t>(flags | 0x0200);  // TC
      answers.clear();
    } else if (!known) {
      flags = static_cast<std::uint16_t>(flags | 3);  // NXDOMAIN
    }
    put16(&resp, flags);
    put16(&resp, 1);
    put16(&resp, static_cast<std::uint16_t>(answers.size()));
    put16(&resp, 0);
    put16(&resp, 0);
    for (std::size_t i = 12; i < question_end; ++i) {
      resp.push_back(buf[i]);
    }
    for (const std::string& ip : answers) {
      put16(&resp, 0xc00c);
      put16(&resp, qtype);
      put16(&resp, 1);
      put32(&resp, 60);
      if (qtype == 1) {
        in_addr a{};
        if (::inet_pton(AF_INET, ip.c_str(), &a) != 1) {
          continue;
        }
        put16(&resp, 4);
        const auto* p = reinterpret_cast<const std::uint8_t*>(&a);
        resp.insert(resp.end(), p, p + 4);
      } else {
        in6_addr a{};
        if (::inet_pton(AF_INET6, ip.c_str(), &a) != 1) {
          continue;
        }
        put16(&resp, 16);
        const auto* p = reinterpret_cast<const std::uint8_t*>(&a);
        resp.insert(resp.end(), p, p + 16);
      }
    }
    return resp;
  }

  void handle_udp(const std::uint8_t* buf, std::size_t len,
                  const sockaddr_storage& peer, socklen_t peer_len) {
    if (len < 12) {
      return;
    }
    queries_.fetch_add(1);
    if (drop_.load()) {
      return;
    }
    std::vector<std::uint8_t> resp = build_response(buf, len, false);
    if (!resp.empty()) {
      (void)::sendto(fd_, resp.data(), resp.size(), 0,
                     reinterpret_cast<const sockaddr*>(&peer), peer_len);
    }
  }

  void handle_tcp_conn(TcpConn* c) {
    std::uint8_t buf[2048];
    for (;;) {
      const ssize_t n = ::recv(c->fd, buf, sizeof(buf), 0);
      if (n <= 0) {
        return;
      }
      c->in.insert(c->in.end(), buf, buf + n);
    }
  }

  bool process_tcp(TcpConn* c) {
    for (;;) {
      if (c->in.size() < 2) {
        return true;
      }
      const std::size_t need =
          (static_cast<std::size_t>(c->in[0]) << 8) | c->in[1];
      if (c->in.size() < 2 + need) {
        return true;
      }
      queries_.fetch_add(1);
      std::vector<std::uint8_t> resp =
          build_response(c->in.data() + 2, need, true);
      c->in.erase(c->in.begin(),
                  c->in.begin() + static_cast<std::ptrdiff_t>(2 + need));
      if (resp.empty()) {
        return false;
      }
      std::vector<std::uint8_t> framed;
      put16(&framed, static_cast<std::uint16_t>(resp.size()));
      framed.insert(framed.end(), resp.begin(), resp.end());
      std::size_t off = 0;
      while (off < framed.size()) {
        const ssize_t n = ::send(c->fd, framed.data() + off,
                                 framed.size() - off, MSG_NOSIGNAL);
        if (n <= 0) {
          if (n < 0 && errno == EAGAIN) {
            continue;
          }
          return false;
        }
        off += static_cast<std::size_t>(n);
      }
    }
  }

  void run() {
    std::vector<std::uint8_t> buf(2048);
    while (!stop_.load()) {
      std::vector<pollfd> fds;
      fds.push_back(pollfd{fd_, POLLIN, 0});
      const int tcp_idx = static_cast<int>(fds.size());
      if (tcp_fd_ >= 0) {
        fds.push_back(pollfd{tcp_fd_, POLLIN, 0});
      }
      const int conns_idx = static_cast<int>(fds.size());
      for (const TcpConn& c : tcp_conns_) {
        fds.push_back(pollfd{c.fd, POLLIN, 0});
      }
      const int rc = ::poll(fds.data(), fds.size(), 20);
      if (rc <= 0) {
        continue;
      }
      if ((fds[0].revents & POLLIN) != 0) {
        sockaddr_storage peer{};
        socklen_t peer_len = sizeof(peer);
        const ssize_t n =
            ::recvfrom(fd_, buf.data(), buf.size(), 0,
                       reinterpret_cast<sockaddr*>(&peer), &peer_len);
        if (n > 0) {
          handle_udp(buf.data(), static_cast<std::size_t>(n), peer, peer_len);
        }
      }
      if (tcp_fd_ >= 0 && (fds[static_cast<std::size_t>(tcp_idx)].revents &
                           POLLIN) != 0) {
        for (;;) {
          const int cfd = ::accept4(tcp_fd_, nullptr, nullptr,
                                    SOCK_NONBLOCK | SOCK_CLOEXEC);
          if (cfd < 0) {
            break;
          }
          tcp_conns_.push_back(TcpConn{cfd, {}});
        }
      }
      for (std::size_t i = 0; i < tcp_conns_.size();) {
        const bool ready =
            static_cast<int>(conns_idx + i) < static_cast<int>(fds.size()) &&
            (fds[static_cast<std::size_t>(conns_idx + i)].revents &
             (POLLIN | POLLERR | POLLHUP)) != 0;
        bool alive = true;
        if (ready) {
          handle_tcp_conn(&tcp_conns_[i]);
          if ((fds[static_cast<std::size_t>(conns_idx + i)].revents &
               (POLLERR | POLLHUP)) != 0) {
            alive = false;
          } else {
            alive = process_tcp(&tcp_conns_[i]);
          }
        }
        if (alive) {
          ++i;
        } else {
          ::close(tcp_conns_[i].fd);
          tcp_conns_.erase(tcp_conns_.begin() +
                           static_cast<std::ptrdiff_t>(i));
        }
      }
    }
  }

  int fd_ = -1;
  int tcp_fd_ = -1;
  std::uint16_t port_ = 0;
  std::atomic<bool> stop_{false};
  std::atomic<bool> drop_{false};
  std::atomic<int> queries_{0};
  std::atomic<bool> truncate_udp_{false};
  std::unordered_map<std::string, Record> records_;
  std::vector<TcpConn> tcp_conns_;
  std::thread thread_;
};

}  // namespace ga::test
