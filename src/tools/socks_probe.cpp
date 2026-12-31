#include "tools/socks_probe.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <numeric>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#include "net/dns_resolver.h"
#include "net/udp_socket.h"
#include "proxy/socks5.h"

namespace ga::tools {

using Clock = std::chrono::steady_clock;

// ── SOCKS5 探针 ─────────────────────────────────────────────────────────────
//
// 跨机验收用: 真的走一遍 UDP ASSOCIATE, 从服务端给的 BND 口打出去, 再逐个校验
// 回来的包"地址是不是我们发的那个目标, 载荷是不是原样".
//
// 为什么不写成脚本: 握手与 UDP 封装都是二进制, shell 里存不了 NUL 字节, 只能
// dd 到临时文件再 od 按偏移解析, 写出来比这段 C++ 更难读. 而 `ga` 本来就在两端
// 机器上, 不需要额外部署 — 之前那版是 python 探针, 只存在于跳板机的 /tmp 里,
// 机器一重启就没了, 而文档里所有跨机验收命令都指着它.
//
// 为什么逐个比对而不是只看总数: 丢包率取决于线路, 不取决于代码; 而"回程地址
// 错了"是代码问题, 且它没有症状 — 猜一个游戏进程会把 A 的回显送给 B, 两边都
// 只觉得"游戏偶尔抽一下". 所以这里不以聚合数字收工.
//
// 只做 IPv4: 与本项目其余部分一致 (fakeTCP 是 AF_INET raw socket).

namespace {

bool read_all(int fd, std::span<uint8_t> buf) {
  std::size_t got = 0;
  while (got < buf.size()) {
    const ssize_t n = ::read(fd, buf.data() + got, buf.size() - got);
    if (n == 0) {
      return false;
    }
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return false;
    }
    got += static_cast<std::size_t>(n);
  }
  return true;
}

bool write_all(int fd, std::span<const uint8_t> buf) {
  std::size_t sent = 0;
  while (sent < buf.size()) {
    const ssize_t n = ::write(fd, buf.data() + sent, buf.size() - sent);
    if (n <= 0) {
      if (n < 0 && errno == EINTR) {
        continue;
      }
      return false;
    }
    sent += static_cast<std::size_t>(n);
  }
  return true;
}

bool split_host_port(const std::string& spec, std::string* host,
                     uint16_t* port) {
  const std::size_t colon = spec.rfind(':');
  if (colon == std::string::npos || colon == 0 || colon + 1 >= spec.size()) {
    return false;
  }
  const long v = std::strtol(spec.c_str() + colon + 1, nullptr, 10);
  if (v < 0 || v > 65535) {
    return false;
  }
  *host = spec.substr(0, colon);
  *port = static_cast<uint16_t>(v);
  return true;
}

int tcp_connect_timeout(const sockaddr_storage& dst, int timeout_ms) {
  const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    return -1;
  }
  timeval tv{};
  tv.tv_sec = timeout_ms / 1000;
  tv.tv_usec = (timeout_ms % 1000) * 1000;
  ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  if (::connect(fd, reinterpret_cast<const sockaddr*>(&dst),
                sizeof(sockaddr_in)) != 0) {
    ::close(fd);
    return -1;
  }
  return fd;
}

// 握手 + ASSOCIATE. 成功时 *bnd 就是往哪儿打 UDP; fd 必须一直开着 —
// 关联是绑在这条 TCP 上的, 关掉它服务端就回收了流表里的那一条.
bool socks_associate(int fd, const sockaddr_storage& proxy,
                     sockaddr_storage* bnd) {
  const std::array<uint8_t, 3> greet = {ga::proxy::kSocksVersion, 0x01,
                                        ga::proxy::kMethodNoAuth};
  std::array<uint8_t, 2> greet_rep{};
  if (!write_all(fd, greet) || !read_all(fd, greet_rep)) {
    return false;
  }
  if (greet_rep[0] != ga::proxy::kSocksVersion ||
      greet_rep[1] != ga::proxy::kMethodNoAuth) {
    std::fprintf(stderr, "socks-probe: greeting rejected (ver %u method %u)\n",
                 greet_rep[0], greet_rep[1]);
    return false;
  }

  // CMD=UDP ASSOCIATE, DST 全零: 让服务端自己决定 BND 地址与端口.
  const std::array<uint8_t, 10> req = {ga::proxy::kSocksVersion,
                                       ga::proxy::kCmdUdpAssociate,
                                       0x00,
                                       ga::proxy::kAtypIpv4,
                                       0x00,
                                       0x00,
                                       0x00,
                                       0x00,
                                       0x00,
                                       0x00};
  std::array<uint8_t, 4> head{};
  if (!write_all(fd, req) || !read_all(fd, head)) {
    return false;
  }
  if (head[0] != ga::proxy::kSocksVersion ||
      head[1] != ga::proxy::kRepSuccess) {
    std::fprintf(stderr, "socks-probe: associate rejected (ver %u rep %u)\n",
                 head[0], head[1]);
    return false;
  }

  // 回复的后半段正好是信封形状 (atyp|addr|port), 所以用同一个解析器 —
  // 探针自己再写一遍地址解码, 就等于给自己造了一个"两边不一致"的机会.
  std::array<uint8_t, 1 + 16 + 2> tail{};
  tail[0] = head[3];
  std::size_t rest = 0;
  switch (head[3]) {
    case ga::proxy::kAtypIpv4:
      rest = 4 + 2;
      break;
    case ga::proxy::kAtypIpv6:
      rest = 16 + 2;
      break;
    case ga::proxy::kAtypDomain:
      if (!read_all(fd, std::span<uint8_t>(tail.data() + 1, 1))) {
        return false;
      }
      rest = 1 + tail[1] + 2;
      break;
    default:
      std::fprintf(stderr, "socks-probe: bad atyp %u in reply\n", head[3]);
      return false;
  }
  if (1 + rest > tail.size()) {
    return false;
  }
  if (!read_all(fd, std::span<uint8_t>(tail.data() + 1, rest))) {
    return false;
  }

  ga::proxy::Envelope env;
  if (!ga::proxy::parse_envelope(
          std::span<const uint8_t>(tail.data(), 1 + rest), &env)) {
    return false;
  }
  if (!ga::proxy::envelope_addr_to_sockaddr(env.atyp, env.addr, env.port,
                                            bnd)) {
    std::fprintf(stderr, "socks-probe: BND address family unsupported\n");
    return false;
  }
  // 0.0.0.0 是"你自己看着办"(RFC 1928 §6): 那就是代理本身的地址.
  if (reinterpret_cast<sockaddr_in*>(bnd)->sin_addr.s_addr == INADDR_ANY) {
    *bnd = proxy;
  }
  return true;
}

int socks_probe_run(const std::string& proxy_spec,
                    const std::string& target_spec, int count,
                    double interval_s, int payload_bytes) {
  std::string phost;
  std::string thost;
  uint16_t pport = 0;
  uint16_t tport = 0;
  if (!split_host_port(proxy_spec, &phost, &pport)) {
    std::fprintf(stderr, "bad --proxy %s (want host:port)\n",
                 proxy_spec.c_str());
    return 2;
  }
  if (!split_host_port(target_spec, &thost, &tport)) {
    std::fprintf(stderr, "bad --target %s (want host:port)\n",
                 target_spec.c_str());
    return 2;
  }

  sockaddr_storage proxy{};
  sockaddr_storage target{};
  std::vector<sockaddr_storage> proxy_addrs;
  if (!ga::net::resolve_hosts_sync(phost, pport, false, true,
                                   ga::net::kDefaultDnsServers, &proxy_addrs) ||
      proxy_addrs.empty()) {
    std::fprintf(stderr, "socks-probe: cannot resolve proxy %s\n",
                 phost.c_str());
    return 1;
  }
  proxy = proxy_addrs.front();
  // 目标用解析后的地址比对: 目标是域名时, 回程带的是出口侧解析出来的 IP,
  // 按字面比会永远报 wrong return addr (假失败).
  std::vector<sockaddr_storage> target_addrs;
  if (!ga::net::resolve_hosts_sync(thost, tport, false, true,
                                   ga::net::kDefaultDnsServers,
                                   &target_addrs) ||
      target_addrs.empty()) {
    std::fprintf(stderr, "socks-probe: cannot resolve target %s\n",
                 thost.c_str());
    return 1;
  }
  target = target_addrs.front();
  const std::string expect = ga::net::format_addr(target);

  const int ctl = tcp_connect_timeout(proxy, 6000);
  if (ctl < 0) {
    std::fprintf(stderr, "socks-probe: connect %s failed: %s\n",
                 proxy_spec.c_str(), std::strerror(errno));
    return 1;
  }
  sockaddr_storage bnd{};
  if (!socks_associate(ctl, proxy, &bnd)) {
    ::close(ctl);
    return 1;
  }
  std::printf("associate ok: BND %s\n", ga::net::format_addr(bnd).c_str());
  std::fflush(stdout);

  ga::net::UdpSocket udp;
  if (!udp.bind(0, "0.0.0.0")) {
    std::fprintf(stderr, "socks-probe: udp bind failed: %s\n",
                 std::strerror(errno));
    ::close(ctl);
    return 1;
  }

  std::unordered_map<std::string, std::pair<std::string, Clock::time_point>>
      pending;
  std::vector<double> rtts;
  std::array<uint8_t, 4096> buf{};
  int sent = 0;
  int echoed = 0;
  int bad_addr = 0;
  int bad_data = 0;
  int send_failed = 0;

  const auto drain = [&]() {
    while (true) {
      sockaddr_storage from{};
      const ssize_t n = udp.recv(buf, &from, 0);
      if (n <= 0) {
        return;
      }
      if (static_cast<std::size_t>(n) > buf.size()) {
        ++bad_data;
        continue;
      }
      std::span<const uint8_t> inner;
      if (!ga::proxy::strip_udp_request(
              std::span<const uint8_t>(buf.data(), static_cast<std::size_t>(n)),
              &inner)) {
        ++bad_data;
        continue;
      }
      ga::proxy::Envelope env;
      if (!ga::proxy::parse_envelope(inner, &env)) {
        ++bad_data;
        continue;
      }
      ++echoed;
      sockaddr_storage got{};
      if (!ga::proxy::envelope_addr_to_sockaddr(env.atyp, env.addr, env.port,
                                                &got) ||
          ga::net::format_addr(got) != expect) {
        ++bad_addr;
      }
      if (env.data.size() < 6) {
        ++bad_data;
        continue;
      }
      const std::string key(reinterpret_cast<const char*>(env.data.data()), 6);
      const auto it = pending.find(key);
      if (it == pending.end()) {
        ++bad_data;
        continue;
      }
      const std::string& want = it->second.first;
      if (env.data.size() != want.size() ||
          std::memcmp(env.data.data(), want.data(), want.size()) != 0) {
        ++bad_data;
      } else {
        rtts.push_back(std::chrono::duration<double, std::milli>(
                           Clock::now() - it->second.second)
                           .count());
      }
      pending.erase(it);
    }
  };

  const auto t_start = Clock::now();
  auto next_at = t_start;
  const auto gap =
      std::chrono::microseconds(static_cast<long long>(interval_s * 1000000.0));
  // 兜底: 全部发完再多等这么久就收工, 不让一个丢包把探针挂住.
  const auto give_up = t_start + gap * count + std::chrono::seconds(15);

  while (sent < count || !pending.empty()) {
    const auto now = Clock::now();
    if (sent < count && now >= next_at) {
      // 6 字节序号手写而不是 snprintf("%04d"): 编译器无法证明 sent 不超过
      // 四位, 那条 -Wformat-truncation 会一直挂着; 而零警告是基线.
      char key[8] = {};
      key[0] = 'G';
      key[1] = 'A';
      key[2] = static_cast<char>('0' + (sent / 1000) % 10);
      key[3] = static_cast<char>('0' + (sent / 100) % 10);
      key[4] = static_cast<char>('0' + (sent / 10) % 10);
      key[5] = static_cast<char>('0' + sent % 10);
      const std::size_t size =
          static_cast<std::size_t>(payload_bytes < 6 ? 6 : payload_bytes);
      std::string payload(size, 'A');
      std::memcpy(payload.data(), key, 6);

      std::vector<uint8_t> pkt;
      if (!ga::proxy::write_udp_request(
              target,
              std::span<const uint8_t>(
                  reinterpret_cast<const uint8_t*>(payload.data()),
                  payload.size()),
              &pkt)) {
        ++send_failed;
      } else if (udp.send(pkt, bnd) < 0) {
        ++send_failed;
      } else {
        pending[std::string(key, 6)] = {payload, Clock::now()};
      }
      ++sent;
      next_at += gap;
    }
    drain();
    if (!pending.empty() && now > give_up) {
      break;
    }
    std::this_thread::sleep_for(std::chrono::microseconds(1000));
  }

  // 收尾: 最后的回程可能还在路上, 给 1 秒.
  const auto tail_deadline = Clock::now() + std::chrono::milliseconds(1000);
  while (!pending.empty() && Clock::now() < tail_deadline) {
    drain();
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }

  ::close(ctl);

  const int matched = static_cast<int>(rtts.size());
  std::printf("sent %d  echoed %d  matched %d  missing %d\n", sent, echoed,
              matched, count - matched);
  std::printf("wrong return addr %d  bad payload %d", bad_addr, bad_data);
  if (send_failed > 0) {
    std::printf("  send failed %d", send_failed);
  }
  std::printf("\n");
  if (!rtts.empty()) {
    const double avg = std::accumulate(rtts.begin(), rtts.end(), 0.0) /
                       static_cast<double>(rtts.size());
    const double mx = *std::max_element(rtts.begin(), rtts.end());
    std::printf("rtt avg %.2f ms  max %.2f ms\n", avg, mx);
  } else {
    std::printf("rtt avg 0.00 ms  max 0.00 ms\n");
  }
  const bool ok = matched == count && bad_addr == 0 && bad_data == 0;
  std::printf("RESULT %s\n", ok ? "OK" : "FAIL");
  return ok ? 0 : 1;
}

// 对端起一个临时回显. 存在的理由: `ga udp-echo` 空闲 5 秒就退, 它是自检用的
// 短命回显, 当不了跨机验证的对端.
int socks_probe_echo(uint16_t port, const std::string& bind_addr, int seconds) {
  ga::net::UdpSocket sock;
  if (!sock.bind(port, bind_addr)) {
    std::fprintf(stderr, "socks-probe: bind %s:%u failed: %s\n",
                 bind_addr.c_str(), port, std::strerror(errno));
    return 1;
  }
  std::printf("echo listening on %s:%u for %d s\n", bind_addr.c_str(),
              sock.local_port(), seconds);
  std::fflush(stdout);

  std::array<uint8_t, ga::net::kMaxDatagram> buf{};
  const auto end = Clock::now() + std::chrono::seconds(seconds);
  int served = 0;
  while (Clock::now() < end) {
    sockaddr_storage src{};
    const ssize_t n = sock.recv(buf, &src, 200);
    if (n <= 0 || static_cast<std::size_t>(n) > buf.size()) {
      continue;
    }
    if (sock.send({buf.data(), static_cast<std::size_t>(n)}, src) > 0) {
      ++served;
    }
  }
  std::printf("echo served %d\n", served);
  return 0;
}

}  // namespace

int cmd_socks_probe(int argc, char** argv) {
  std::string mode;
  std::string proxy_spec;
  std::string target_spec;
  std::string bind_addr = "127.0.0.1";
  uint16_t port = 0;
  int count = 30;
  int payload_bytes = 64;
  int seconds = 40;
  double interval_s = 0.02;

  for (int i = 0; i < argc; ++i) {
    const std::string arg = argv[i];
    if (arg == "probe" || arg == "echo") {
      mode = arg;
    } else if (arg == "--proxy" && i + 1 < argc) {
      proxy_spec = argv[++i];
    } else if (arg == "--target" && i + 1 < argc) {
      target_spec = argv[++i];
    } else if (arg == "--bind" && i + 1 < argc) {
      bind_addr = argv[++i];
    } else if (arg == "--port" && i + 1 < argc) {
      port = static_cast<uint16_t>(std::atoi(argv[++i]));
    } else if (arg == "--count" && i + 1 < argc) {
      count = std::atoi(argv[++i]);
    } else if (arg == "--payload" && i + 1 < argc) {
      payload_bytes = std::atoi(argv[++i]);
    } else if (arg == "--seconds" && i + 1 < argc) {
      seconds = std::atoi(argv[++i]);
    } else if (arg == "--interval" && i + 1 < argc) {
      interval_s = std::atof(argv[++i]);
    } else {
      std::fprintf(stderr, "unknown argument: %s\n", arg.c_str());
      return 2;
    }
  }

  if (mode == "probe") {
    if (count > 9999) {
      std::fprintf(stderr, "count must be <= 9999 (sequence is 4 digits)\n");
      return 2;
    }
    if (proxy_spec.empty() || target_spec.empty()) {
      std::fprintf(stderr,
                   "probe needs --proxy <host:port> and --target "
                   "<host:port>\n");
      return 2;
    }
    return socks_probe_run(proxy_spec, target_spec, count, interval_s,
                           payload_bytes);
  }
  if (mode == "echo") {
    if (port == 0) {
      std::fprintf(stderr, "echo needs --port <n>\n");
      return 2;
    }
    return socks_probe_echo(port, bind_addr, seconds);
  }
  std::fprintf(stderr,
               "usage: ga socks-probe probe --proxy <ip:port> --target "
               "<ip:port> [--count n] [--interval s] [--payload n]\n"
               "       ga socks-probe echo --port <n> [--bind 127.0.0.1] "
               "[--seconds n]\n");
  return 2;
}

}  // namespace ga::tools
