#include "proxy/socks5.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>

#include "net/tcp_keepalive.h"
#include "proxy/socks5_internal.h"

namespace ga::proxy {
namespace {

// 控制连接累计缓冲上限. SOCKS5 握手最大约 4+1+255+2 = 262 字节, 给 1KB 是留
// 余量, 同时挡住"本地某个进程连上来狂发字节"把内存顶起来 — 本地监听不等于
// 可信输入, 同机上任何用户都能连.
constexpr std::size_t kMaxConnBuf = 1024;
// 同时保持的控制连接数. 一条关联一个, 够用即可. 超出的直接拒掉而不是排队:
// 排队的语义是"稍后会服务你", 而我们并不会.
constexpr std::size_t kMaxConns = 32;

// 把一个 sockaddr 写成 RFC 1928 的 ATYP|ADDR|PORT. 返回写入字节数, 0 = 不支持.
std::size_t write_addr_port(const sockaddr_storage& a,
                            std::vector<std::uint8_t>* out) {
  if (a.ss_family == AF_INET) {
    const auto* v4 = reinterpret_cast<const sockaddr_in*>(&a);
    out->push_back(kAtypIpv4);
    const auto* p = reinterpret_cast<const std::uint8_t*>(&v4->sin_addr);
    out->insert(out->end(), p, p + 4);
    const std::uint16_t pn = ntohs(v4->sin_port);
    out->push_back(static_cast<std::uint8_t>((pn >> 8) & 0xFFu));
    out->push_back(static_cast<std::uint8_t>(pn & 0xFFu));
    return 1 + 4 + 2;
  }
  if (a.ss_family == AF_INET6) {
    const auto* v6 = reinterpret_cast<const sockaddr_in6*>(&a);
    out->push_back(kAtypIpv6);
    const auto* p = reinterpret_cast<const std::uint8_t*>(&v6->sin6_addr);
    out->insert(out->end(), p, p + 16);
    const std::uint16_t pn = ntohs(v6->sin6_port);
    out->push_back(static_cast<std::uint8_t>((pn >> 8) & 0xFFu));
    out->push_back(static_cast<std::uint8_t>(pn & 0xFFu));
    return 1 + 16 + 2;
  }
  return 0;
}

void reply_fail(int fd, std::uint8_t rep) {
  // 失败响应里的 BND 字段按惯例填 0.0.0.0:0.
  const std::uint8_t r[10] = {
      kSocksVersion, rep, 0x00, kAtypIpv4, 0, 0, 0, 0, 0, 0};
  ::send(fd, r, sizeof(r), MSG_NOSIGNAL);
}

// 1 = 读到了字节, 0 = EOF, 2 = 暂时没有, -1 = 错误/超限.
int read_into(int fd, std::vector<std::uint8_t>* buf) {
  std::uint8_t tmp[512];
  const ssize_t n = ::recv(fd, tmp, sizeof(tmp), 0);
  if (n > 0) {
    const auto add = static_cast<std::size_t>(n);
    if (buf->size() + add > kMaxConnBuf) {
      return -1;
    }
    buf->insert(buf->end(), tmp, tmp + add);
    return 1;
  }
  if (n == 0) {
    return 0;
  }
  if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
    return 2;
  }
  return -1;
}

}  // namespace

bool parse_envelope(std::span<const std::uint8_t> in, Envelope* out) {
  if (in.size() < 1 + 2) {
    return false;
  }
  const std::uint8_t atyp = in[0];
  std::size_t alen = 0;
  switch (atyp) {
    case kAtypIpv4:
      alen = 4;
      break;
    case kAtypIpv6:
      alen = 16;
      break;
    case kAtypDomain:
      // 长度字节就在地址字段里 (RFC 的写法), 所以 +1.
      alen = 1 + static_cast<std::size_t>(in[1]);
      break;
    default:
      return false;
  }
  const std::size_t need = 1 + alen + 2;
  if (in.size() < need) {
    return false;
  }
  out->atyp = atyp;
  out->addr = in.subspan(1, alen);
  out->port = static_cast<std::uint16_t>(
      (static_cast<std::uint16_t>(in[1 + alen]) << 8) |
      static_cast<std::uint16_t>(in[2 + alen]));
  out->data = in.subspan(need);
  return true;
}

bool write_envelope(const sockaddr_storage& dst,
                    std::span<const std::uint8_t> data,
                    std::vector<std::uint8_t>* out) {
  out->clear();
  if (write_addr_port(dst, out) == 0) {
    out->clear();
    return false;
  }
  out->insert(out->end(), data.begin(), data.end());
  return true;
}

void write_flow_prefix(std::uint32_t flow_id,
                       std::span<const std::uint8_t> envelope,
                       std::vector<std::uint8_t>* out) {
  out->clear();
  const std::uint32_t be = htonl(flow_id);
  const auto* p = reinterpret_cast<const std::uint8_t*>(&be);
  out->insert(out->end(), p, p + kFlowIdSize);
  out->insert(out->end(), envelope.begin(), envelope.end());
}

bool write_flow_envelope(std::uint32_t flow_id, const sockaddr_storage& dst,
                         std::span<const std::uint8_t> data,
                         std::vector<std::uint8_t>* out) {
  if (flow_id == 0) {
    return false;
  }
  std::vector<std::uint8_t> inner;
  if (!write_envelope(dst, data, &inner)) {
    return false;
  }
  write_flow_prefix(flow_id, inner, out);
  return true;
}

bool parse_flow_envelope(std::span<const std::uint8_t> in, FlowEnvelope* out) {
  // 4 字节 id + 最短信封 (atyp + 4 地址 + 2 端口).
  if (in.size() < kFlowIdSize + 7) {
    return false;
  }
  std::uint32_t be = 0;
  std::memcpy(&be, in.data(), kFlowIdSize);
  const std::uint32_t id = ntohl(be);
  if (id == 0) {
    return false;
  }
  Envelope env;
  if (!parse_envelope(in.subspan(kFlowIdSize), &env)) {
    return false;
  }
  out->flow_id = id;
  out->env = env;
  return true;
}

bool write_udp_request(const sockaddr_storage& dst,
                       std::span<const std::uint8_t> data,
                       std::vector<std::uint8_t>* out) {
  out->clear();
  out->push_back(0);  // RSV
  out->push_back(0);  // RSV
  out->push_back(0);  // FRAG: 本项目不分片, 恒 0
  if (write_addr_port(dst, out) == 0) {
    out->clear();
    return false;
  }
  out->insert(out->end(), data.begin(), data.end());
  return true;
}

bool strip_udp_request(std::span<const std::uint8_t> in,
                       std::span<const std::uint8_t>* envelope) {
  if (in.size() < 3) {
    return false;
  }
  if (in[0] != 0 || in[1] != 0) {
    return false;  // RSV 必须为零
  }
  // FRAG != 0: RFC 定义了分片, 本项目不实现重组. 假装支持比拒绝更糟 —
  // 只转第一片会让上层收到一个"看起来完整"的错误数据包.
  if (in[2] != 0) {
    return false;
  }
  *envelope = in.subspan(3);
  return true;
}

bool envelope_addr_to_sockaddr(std::uint8_t atyp,
                               std::span<const std::uint8_t> addr,
                               std::uint16_t port, sockaddr_storage* out) {
  std::memset(out, 0, sizeof(*out));
  if (atyp == kAtypIpv4) {
    if (addr.size() != 4) {
      return false;
    }
    auto* v4 = reinterpret_cast<sockaddr_in*>(out);
    v4->sin_family = AF_INET;
    v4->sin_port = htons(port);
    std::memcpy(&v4->sin_addr, addr.data(), 4);
    return true;
  }
  if (atyp == kAtypIpv6) {
    if (addr.size() != 16) {
      return false;
    }
    auto* v6 = reinterpret_cast<sockaddr_in6*>(out);
    v6->sin6_family = AF_INET6;
    v6->sin6_port = htons(port);
    std::memcpy(&v6->sin6_addr, addr.data(), 16);
    return true;
  }
  return false;  // 域名由出口解析, 不在这里变成地址
}

bool send_socks5_reply(int fd, std::uint8_t rep) {
  if (fd < 0) {
    return false;
  }
  const std::uint8_t r[10] = {
      kSocksVersion, rep, 0x00, kAtypIpv4, 0, 0, 0, 0, 0, 0};
  return ::send(fd, r, sizeof(r), MSG_NOSIGNAL) ==
         static_cast<ssize_t>(sizeof(r));
}

std::string domain_of(std::span<const std::uint8_t> addr) {
  if (addr.empty()) {
    return {};
  }
  const std::size_t n = addr[0];
  if (addr.size() < 1 + n) {
    return {};
  }
  return std::string(reinterpret_cast<const char*>(addr.data() + 1), n);
}

bool resolve_domain(const std::string& host, std::uint16_t port,
                    sockaddr_storage* out) {
  // 名字来自线上信封, 可能带内嵌 NUL: getaddrinfo 会在第一个 NUL 截断,
  // 把 "allowed.example\0.evil" 解析成另一台主机. 这种字节序列直接拒绝.
  if (host.empty() || host.find('\0') != std::string::npos || out == nullptr) {
    return false;
  }
  addrinfo hints{};
  hints.ai_family =
      AF_INET;  // socks_probe 仍按 IPv4 解析; 出口中继走 candidates
  hints.ai_socktype = SOCK_DGRAM;
  addrinfo* res = nullptr;
  if (::getaddrinfo(host.c_str(), nullptr, &hints, &res) != 0 ||
      res == nullptr) {
    return false;
  }
  std::memset(out, 0, sizeof(*out));
  std::memcpy(out, res->ai_addr, sizeof(sockaddr_in));
  reinterpret_cast<sockaddr_in*>(out)->sin_port = htons(port);
  ::freeaddrinfo(res);
  return true;
}

void order_domain_candidates(std::vector<sockaddr_storage>* addrs,
                             bool prefer_v6) {
  if (addrs == nullptr) {
    return;
  }
  std::vector<sockaddr_storage> preferred;
  std::vector<sockaddr_storage> fallback;
  for (const auto& a : *addrs) {
    if (a.ss_family != AF_INET && a.ss_family != AF_INET6) {
      continue;
    }
    const bool v6 = a.ss_family == AF_INET6;
    if (v6 == prefer_v6) {
      preferred.push_back(a);
    } else {
      fallback.push_back(a);
    }
  }
  addrs->clear();
  addrs->insert(addrs->end(), preferred.begin(), preferred.end());
  addrs->insert(addrs->end(), fallback.begin(), fallback.end());
}

bool collect_domain_candidates(const addrinfo* res, std::uint16_t port,
                               std::vector<sockaddr_storage>* out) {
  if (out == nullptr) {
    return false;
  }
  out->clear();
  for (const addrinfo* ai = res; ai != nullptr; ai = ai->ai_next) {
    if (ai->ai_family != AF_INET && ai->ai_family != AF_INET6) {
      continue;
    }
    const std::size_t len =
        ai->ai_family == AF_INET6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in);
    if (ai->ai_addr == nullptr ||
        static_cast<std::size_t>(ai->ai_addrlen) < len) {
      continue;
    }
    sockaddr_storage ss{};
    std::memcpy(&ss, ai->ai_addr, len);
    if (ss.ss_family == AF_INET6) {
      reinterpret_cast<sockaddr_in6*>(&ss)->sin6_port = htons(port);
    } else {
      reinterpret_cast<sockaddr_in*>(&ss)->sin_port = htons(port);
    }
    bool duplicate = false;
    for (const auto& prev : *out) {
      if (prev.ss_family != ss.ss_family) {
        continue;
      }
      if (ss.ss_family == AF_INET6) {
        const auto* a = reinterpret_cast<const sockaddr_in6*>(&prev);
        const auto* b = reinterpret_cast<const sockaddr_in6*>(&ss);
        if (std::memcmp(&a->sin6_addr, &b->sin6_addr, sizeof(a->sin6_addr)) ==
                0 &&
            a->sin6_scope_id == b->sin6_scope_id) {
          duplicate = true;
          break;
        }
      } else {
        const auto* a = reinterpret_cast<const sockaddr_in*>(&prev);
        const auto* b = reinterpret_cast<const sockaddr_in*>(&ss);
        if (a->sin_addr.s_addr == b->sin_addr.s_addr) {
          duplicate = true;
          break;
        }
      }
    }
    if (!duplicate) {
      out->push_back(ss);
    }
  }
  return !out->empty();
}

bool resolve_domain_candidates(const std::string& host, std::uint16_t port,
                               bool prefer_v6,
                               std::vector<sockaddr_storage>* out) {
  if (out == nullptr) {
    return false;
  }
  out->clear();
  // 与 resolve_domain 同一条边界: 线上名字可能带内嵌 NUL, getaddrinfo 会在
  // NUL 处截断成另一台主机.
  if (host.empty() || host.find('\0') != std::string::npos) {
    return false;
  }
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_DGRAM;
  addrinfo* res = nullptr;
  if (::getaddrinfo(host.c_str(), nullptr, &hints, &res) != 0 ||
      res == nullptr) {
    return false;
  }
  const bool ok = collect_domain_candidates(res, port, out);
  ::freeaddrinfo(res);
  if (!ok) {
    return false;
  }
  order_domain_candidates(out, prefer_v6);
  return true;
}

// ── 控制连接 ────────────────────────────────────────────────────────────────

Socks5Server::~Socks5Server() {
  for (auto& c : conns_) {
    if (c.fd >= 0) {
      ::close(c.fd);
    }
  }
  if (listen_fd_ >= 0) {
    ::close(listen_fd_);
  }
}

bool Socks5Server::listen(std::uint16_t port, const std::string& bind_addr,
                          std::string* err) {
  const int fd =
      ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    *err = std::string("socket: ") + std::strerror(errno);
    return false;
  }
  const int one = 1;
  ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

  sockaddr_in v4{};
  v4.sin_family = AF_INET;
  v4.sin_port = htons(port);
  if (::inet_pton(AF_INET, bind_addr.c_str(), &v4.sin_addr) != 1) {
    *err = "bad bind address: " + bind_addr;
    ::close(fd);
    return false;
  }
  if (::bind(fd, reinterpret_cast<sockaddr*>(&v4), sizeof(v4)) != 0) {
    *err = std::string("bind: ") + std::strerror(errno);
    ::close(fd);
    return false;
  }
  if (::listen(fd, 64) != 0) {
    *err = std::string("listen: ") + std::strerror(errno);
    ::close(fd);
    return false;
  }

  sockaddr_storage ss{};
  socklen_t len = sizeof(ss);
  if (::getsockname(fd, reinterpret_cast<sockaddr*>(&ss), &len) == 0) {
    port_ = ntohs(reinterpret_cast<sockaddr_in*>(&ss)->sin_port);
  }
  listen_fd_ = fd;
  return true;
}

bool Socks5Server::advance(Conn* c, int* granted) {
  for (;;) {
    if (c->state == 0) {
      // greeting: VER | NMETHODS | METHODS
      if (c->in.size() < 2) {
        return true;
      }
      if (c->in[0] != kSocksVersion) {
        return false;
      }
      const std::size_t nm = c->in[1];
      if (c->in.size() < 2 + nm) {
        return true;
      }
      bool no_auth = false;
      for (std::size_t i = 0; i < nm; ++i) {
        if (c->in[2 + i] == kMethodNoAuth) {
          no_auth = true;
        }
      }
      if (!no_auth) {
        // 我们没有别的认证方式. 回 0xFF 后关闭, 而不是"挑一个最接近的".
        const std::uint8_t r[2] = {kSocksVersion, kMethodNoneAcceptable};
        ::send(c->fd, r, sizeof(r), MSG_NOSIGNAL);
        return false;
      }
      const std::uint8_t r[2] = {kSocksVersion, kMethodNoAuth};
      if (::send(c->fd, r, sizeof(r), MSG_NOSIGNAL) !=
          static_cast<ssize_t>(sizeof(r))) {
        return false;
      }
      c->in.erase(c->in.begin(),
                  c->in.begin() + static_cast<std::ptrdiff_t>(2 + nm));
      c->state = 1;
      continue;
    }

    if (c->state == 1) {
      // request: VER | CMD | RSV | ATYP | ADDR | PORT
      if (c->in.size() < 4) {
        return true;
      }
      if (c->in[0] != kSocksVersion) {
        return false;
      }
      const std::uint8_t cmd = c->in[1];
      const std::uint8_t atyp = c->in[3];
      std::size_t alen = 0;
      if (atyp == kAtypIpv4) {
        alen = 4;
      } else if (atyp == kAtypIpv6) {
        alen = 16;
      } else if (atyp == kAtypDomain) {
        if (c->in.size() < 5) {
          return true;
        }
        alen = 1 + static_cast<std::size_t>(c->in[4]);
      } else {
        reply_fail(c->fd, kRepAtypNotSupported);
        return false;
      }
      if (c->in.size() < 4 + alen + 2) {
        return true;
      }
      if (cmd == kCmdConnect) {
        if (!connect_handler_) {
          reply_fail(c->fd, kRepCmdNotSupported);
          return false;
        }
        std::vector<std::uint8_t> target(
            c->in.begin() + 3,
            c->in.begin() + static_cast<std::ptrdiff_t>(4 + alen + 2));
        const int fd = c->fd;
        c->fd = -1;  // 所有权交给回调, drop() 不能再 close 它.
        connect_handler_(ConnectRequest{fd, std::move(target)});
        return false;
      }
      if (cmd != kCmdUdpAssociate) {
        // BIND 对加速器没有用途; 未知命令明确拒绝而不是半吊子支持.
        reply_fail(c->fd, kRepCmdNotSupported);
        return false;
      }

      // BND 必须是客户端真能到达的地址. --socks5 绑 0.0.0.0 时 relay_ep_ 的
      // 地址是通配地址, 直接回出去会让一部分 SOCKS5 实现 (手机, 游戏机) 把
      // UDP 打到自己那边的 0.0.0.0, 症状是"关联成功, 包出不去". 通配时改用
      // 控制连接的本端地址: 客户端本来就是连到那个地址来的, 一定可达.
      sockaddr_storage bnd = relay_ep_;
      if (bnd.ss_family == AF_INET &&
          reinterpret_cast<sockaddr_in*>(&bnd)->sin_addr.s_addr ==
              htonl(INADDR_ANY)) {
        sockaddr_in local{};
        socklen_t len = sizeof(local);
        if (::getsockname(c->fd, reinterpret_cast<sockaddr*>(&local), &len) ==
                0 &&
            local.sin_family == AF_INET &&
            local.sin_addr.s_addr != htonl(INADDR_ANY)) {
          // 只换地址; 端口取自 relay 端点 (固定与 SOCKS5 监听端口同号).
          reinterpret_cast<sockaddr_in*>(&bnd)->sin_addr = local.sin_addr;
        }
      }
      std::vector<std::uint8_t> r;
      r.push_back(kSocksVersion);
      r.push_back(kRepSuccess);
      r.push_back(0x00);
      if (write_addr_port(bnd, &r) == 0) {
        reply_fail(c->fd, kRepAtypNotSupported);
        return false;
      }
      if (::send(c->fd, r.data(), r.size(), MSG_NOSIGNAL) !=
          static_cast<ssize_t>(r.size())) {
        return false;
      }
      c->in.clear();
      c->state = 2;
      ++assoc_;
      ++(*granted);
      return true;
    }

    // 已授权: 这条连接的唯一作用就是"关联还活着"的证据. 内容全部丢弃,
    // 但仍然要读 — 不读就发现不了 EOF, 关联数会只增不减.
    c->in.clear();
    return true;
  }
}

void Socks5Server::drop(std::size_t idx) {
  Conn& c = conns_[idx];
  if (c.state == 2 && assoc_ > 0) {
    --assoc_;
  }
  if (c.fd >= 0) {
    ::close(c.fd);
  }
  conns_.erase(conns_.begin() + static_cast<std::ptrdiff_t>(idx));
}

int Socks5Server::poll(std::int64_t now_ns) {
  (void)now_ns;
  if (listen_fd_ < 0) {
    return 0;
  }
  int granted = 0;

  for (;;) {
    sockaddr_storage peer{};
    socklen_t len = sizeof(peer);
    const int fd = ::accept4(listen_fd_, reinterpret_cast<sockaddr*>(&peer),
                             &len, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (fd < 0) {
      break;
    }
    if (conns_.size() >= kMaxConns) {
      ::close(fd);
      ++rejected_;
      continue;
    }
    // 控制连接也是本地真实 TCP: 对端静默消失时靠内核 keepalive 让 recv
    // 报错, 否则这条关联会一直占着 kMaxConns 名额.
    if (net::enable_tcp_keepalive(fd)) {
      ++keepalive_ok_;
    } else {
      ++keepalive_fail_;
    }
    Conn c;
    c.fd = fd;
    conns_.push_back(std::move(c));
    ++accepted_;
  }

  for (std::size_t i = 0; i < conns_.size();) {
    bool alive = true;
    for (;;) {
      const int r = read_into(conns_[i].fd, &conns_[i].in);
      if (r == 2) {
        break;  // 没数据了, 留住连接等下一轮
      }
      if (r <= 0) {
        alive = false;
        break;
      }
      if (!advance(&conns_[i], &granted)) {
        alive = false;
        break;
      }
    }
    if (alive) {
      ++i;
    } else {
      drop(i);
    }
  }
  return granted;
}

void Socks5Server::append_pollfds(std::vector<pollfd>* out) const {
  if (listen_fd_ >= 0) {
    out->push_back(pollfd{listen_fd_, POLLIN, 0});
  }
  for (const Conn& c : conns_) {
    if (c.fd >= 0) {
      out->push_back(pollfd{c.fd, POLLIN, 0});
    }
  }
}

}  // namespace ga::proxy
