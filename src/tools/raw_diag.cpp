#include "tools/raw_diag.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <openssl/rand.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <numeric>
#include <string>
#include <vector>

#include "carrier/raw_tcp_socket.h"
#include "carrier/tcp_header.h"
#include "carrier/tcp_state.h"
#include "net/addr.h"
#include "net/udp_socket.h"
#include "util/clock.h"

namespace ga::tools {
namespace {

// raw-socket fakeTCP 诊断 (raw-probe): 向没人监听的端口发一段手搓 IPv4+TCP,
// 内核先验校验和再回 RST — 格式正确才回 RST, 错误则静默丢弃, 所以 RST 就是
// 构造正确的正证据. 全程只走 127.0.0.1.

std::string flag_str(uint8_t flags) {
  using namespace ga::carrier;
  std::string s;
  if ((flags & kFin) != 0) s += 'F';
  if ((flags & kSyn) != 0) s += 'S';
  if ((flags & kRst) != 0) s += 'R';
  if ((flags & kPsh) != 0) s += 'P';
  if ((flags & kAck) != 0) s += 'A';
  if ((flags & kUrg) != 0) s += 'U';
  return s.empty() ? std::string(".") : s;
}

void print_segment(const char* dir, const ga::carrier::ParsedSegment& s) {
  std::printf(
      "  %s %s:%u -> %s:%u  %-5s seq=0x%08x ack=0x%08x win=%u len=%zu "
      "ip=%s tcp=%s\n",
      dir, ga::net::format_ipv4(s.ep.src_addr).c_str(),
      static_cast<unsigned>(s.ep.src_port),
      ga::net::format_ipv4(s.ep.dst_addr).c_str(),
      static_cast<unsigned>(s.ep.dst_port), flag_str(s.flags).c_str(), s.seq,
      s.ack, static_cast<unsigned>(s.window), s.payload.size(),
      s.ip_checksum_ok ? "ok" : "BAD", s.tcp_checksum_ok ? "ok" : "BAD");
  std::fflush(stdout);
}

struct RawArgs {
  std::string peer;
  uint16_t port = 0;       // listen port, or client's local port
  uint16_t peer_port = 0;  // restrict incoming to this source port
  int count = 0;
  int interval_ms = 200;
  int timeout_ms = 1000;
  bool corrupt_checksum = false;
  std::string payload;
  size_t max_payload = 1200;
};

bool parse_raw_args(int argc, char** argv, RawArgs* out) {
  for (int i = 0; i < argc; ++i) {
    const std::string arg = argv[i];
    const bool has_next = i + 1 < argc;
    if (arg == "--peer" && has_next) {
      out->peer = argv[++i];
    } else if (arg == "--port" && has_next) {
      out->port = static_cast<uint16_t>(std::atoi(argv[++i]));
    } else if (arg == "--peer-port" && has_next) {
      out->peer_port = static_cast<uint16_t>(std::atoi(argv[++i]));
    } else if (arg == "--count" && has_next) {
      out->count = std::atoi(argv[++i]);
    } else if (arg == "--interval-ms" && has_next) {
      out->interval_ms = std::atoi(argv[++i]);
    } else if (arg == "--timeout-ms" && has_next) {
      out->timeout_ms = std::atoi(argv[++i]);
    } else if (arg == "--max-payload" && has_next) {
      out->max_payload = static_cast<size_t>(std::atoi(argv[++i]));
    } else if (arg == "--payload" && has_next) {
      out->payload = argv[++i];
    } else if (arg == "--corrupt-checksum") {
      out->corrupt_checksum = true;
    } else {
      std::fprintf(stderr, "unknown argument: %s\n", arg.c_str());
      return false;
    }
  }
  return true;
}

}  // namespace

int cmd_raw_listen(int argc, char** argv) {
  RawArgs args;
  if (!parse_raw_args(argc, argv, &args)) {
    return 2;
  }
  if (args.port == 0 && args.peer_port == 0) {
    std::fprintf(stderr, "need --port <n> or --peer-port <n>\n");
    return 2;
  }
  if (args.timeout_ms <= 0) {
    args.timeout_ms = 3000;
  }

  ga::carrier::RawTcpConfig cfg;
  cfg.filter_dst_port = args.port;
  cfg.filter_src_port = args.peer_port;
  cfg.max_payload = args.max_payload;

  ga::carrier::RawTcpSocket sock;
  std::string err;
  if (!sock.open(cfg, &err)) {
    std::fprintf(stderr, "raw socket: %s\n", err.c_str());
    return 1;
  }
  std::string suffix;
  if (args.peer_port != 0) {
    suffix = " sport " + std::to_string(args.peer_port);
  }
  std::printf("raw listen: tcp dport %u%s (proto 6, bpf-filtered)\n",
              static_cast<unsigned>(args.port), suffix.c_str());
  std::fflush(stdout);

  int seen = 0;
  int bad_csum = 0;
  while (args.count == 0 || seen < args.count) {
    ga::carrier::ParsedSegment seg;
    if (!sock.recv(&seg, args.timeout_ms)) {
      break;
    }
    ++seen;
    if (!seg.tcp_checksum_ok) {
      ++bad_csum;
    }
    print_segment("rx", seg);
  }
  std::printf("summary: rx %llu packets, %llu malformed, %llu gro-split\n",
              static_cast<unsigned long long>(sock.rx_packets()),
              static_cast<unsigned long long>(sock.rx_malformed()),
              static_cast<unsigned long long>(sock.rx_gro_split()));
  if (bad_csum > 0) {
    std::printf(
        "note: %d of %d segments failed the TCP checksum.\n"
        "      Two causes produce this and they are indistinguishable here:\n"
        "        (a) the packet was deliberately built wrong, or\n"
        "        (b) it was copied out before the checksum was filled in --\n"
        "            locally generated TCP traffic reaches a raw socket while\n"
        "            the field is still a CHECKSUM_PARTIAL placeholder.\n"
        "      This diagnostic (verify_checksum=false) therefore only reports "
        "the\n"
        "      field. Production FakeTcpCable opts into\n"
        "      RawTcpConfig::verify_checksum: its peers always build the "
        "checksum\n"
        "      on a real wire, so a bad one there is corruption or a forgery "
        "and\n"
        "      is dropped as malformed. Tunnel payload integrity is still the\n"
        "      record layer's AEAD, end to end.\n",
        bad_csum, seen);
  }
  return 0;
}

int cmd_raw_probe(int argc, char** argv) {
  RawArgs args;
  if (!parse_raw_args(argc, argv, &args)) {
    return 2;
  }
  if (args.peer.empty()) {
    std::fprintf(stderr, "need --peer <ip:port>\n");
    return 2;
  }
  if (args.count <= 0) {
    args.count = 1;
  }

  sockaddr_storage peer{};
  if (!ga::net::parse_addr(args.peer, 0, &peer)) {
    std::fprintf(stderr, "bad peer address: %s\n", args.peer.c_str());
    return 2;
  }
  const auto* sin = reinterpret_cast<const sockaddr_in*>(&peer);
  if (sin->sin_family != AF_INET) {
    std::fprintf(stderr, "only IPv4 supported\n");
    return 2;
  }
  const uint32_t dst_addr = ntohl(sin->sin_addr.s_addr);
  const uint16_t dst_port = ntohs(sin->sin_port);
  const uint32_t src_addr = ga::net::local_ipv4_for(dst_addr);
  if (src_addr == 0) {
    std::fprintf(stderr, "cannot determine a source address for %s\n",
                 ga::net::format_ipv4(dst_addr).c_str());
    return 1;
  }
  if (args.port == 0) {
    // Fixed-ish local port: a random one is fine for the wire but makes the
    // BPF filter (and any packet capture) impossible to line up by eye.
    args.port = static_cast<uint16_t>(40000 + (::getpid() % 20000));
  }

  ga::carrier::RawTcpConfig cfg;
  cfg.filter_dst_port = args.port;  // replies come back to us
  cfg.filter_src_port = dst_port;   // ... and only from the peer's port
  cfg.max_payload = args.max_payload;

  ga::carrier::RawTcpSocket sock;
  std::string err;
  if (!sock.open(cfg, &err)) {
    std::fprintf(stderr, "raw socket: %s\n", err.c_str());
    return 1;
  }

  uint64_t secret = 0;
  if (RAND_bytes(reinterpret_cast<unsigned char*>(&secret), sizeof(secret)) !=
      1) {
    std::fprintf(stderr, "RAND_bytes failed\n");
    return 1;
  }

  ga::carrier::Endpoints ep;
  ep.src_addr = src_addr;
  ep.dst_addr = dst_addr;
  ep.src_port = args.port;
  ep.dst_port = dst_port;

  const std::string self =
      ga::net::format_ipv4(src_addr) + ":" + std::to_string(args.port);
  std::printf("raw probe: %s -> %s%s\n", self.c_str(), args.peer.c_str(),
              args.corrupt_checksum ? "  [deliberately bad tcp checksum]" : "");
  std::fflush(stdout);

  int rst_seen = 0;
  int replied = 0;
  for (int i = 0; i < args.count; ++i) {
    ga::carrier::TcpSegment seg;
    seg.ep = ep;
    seg.seq = ga::carrier::generate_isn(ep, secret, ga::util::wall_ns());
    seg.window = 65535;
    if (args.payload.empty()) {
      seg.flags = ga::carrier::kSyn;
      seg.ack = 0;
    } else {
      seg.flags = static_cast<uint8_t>(ga::carrier::kPsh | ga::carrier::kAck);
      seg.ack = 1;
      seg.payload = {reinterpret_cast<const uint8_t*>(args.payload.data()),
                     args.payload.size()};
    }

    if (!sock.send(seg, args.corrupt_checksum, &err)) {
      std::fprintf(stderr, "send: %s\n", err.c_str());
      return 1;
    }
    std::printf("  tx %s seq=0x%08x len=%zu\n", flag_str(seg.flags).c_str(),
                seg.seq, seg.payload.size());
    std::fflush(stdout);

    ga::carrier::ParsedSegment rx;
    while (sock.recv(&rx, args.timeout_ms)) {
      ++replied;
      print_segment("rx", rx);
      if ((rx.flags & ga::carrier::kRst) != 0) {
        ++rst_seen;
      }
    }

    if (i + 1 < args.count && args.interval_ms > 0) {
      ::usleep(static_cast<useconds_t>(args.interval_ms) * 1000);
    }
  }

  std::printf("summary: tx %llu, rx %llu, rst %d\n",
              static_cast<unsigned long long>(sock.tx_packets()),
              static_cast<unsigned long long>(sock.rx_packets()), rst_seen);

  if (args.corrupt_checksum) {
    std::printf(
        "verdict: %s\n",
        replied == 0
            ? "no reply, as expected -- the stack validated the TCP checksum "
              "and dropped the segment. This is the negative control: it "
              "proves "
              "the RST in the normal case is real evidence, not politeness."
            : "UNEXPECTED reply to a corrupt checksum -- the peer is not "
              "validating, so a green result means nothing.");
    return replied == 0 ? 0 : 1;
  }
  if (rst_seen > 0) {
    std::printf(
        "verdict: kernel parsed our hand-built IPv4+TCP segment and answered "
        "RST\n         (nothing listens on %u). IP header, length and TCP "
        "checksum are\n         all accepted by a real TCP implementation.\n",
        static_cast<unsigned>(dst_port));
    return 0;
  }
  std::printf(
      "verdict: no reply at all. Either the checksum/header is rejected, or\n"
      "         nothing on the path answers and the port is blackholed. On\n"
      "         loopback to a closed port, expect RST -- silence means the\n"
      "         segment never made it through validation.\n");
  return 1;
}

// --- fakeTCP handshake, driven by the state machine over a raw socket ------
//
// These two are the first commands where the carrier behaves like a carrier
// rather than a packet emitter: a real three-way handshake, then payload in
// both directions. They exist to answer one question before anything is built
// on top -- does a hand-built handshake with MSS + Window Scale options look

int cmd_tcp_accept(int argc, char** argv) {
  RawArgs args;
  if (!parse_raw_args(argc, argv, &args)) {
    return 2;
  }
  if (args.port == 0) {
    std::fprintf(stderr, "need --port <n>\n");
    return 2;
  }
  if (args.timeout_ms <= 0) {
    args.timeout_ms = 8000;
  }

  ga::carrier::RawTcpConfig rc;
  // Both directions use the same port, so a destination-port filter catches
  // every inbound segment regardless of which side is talking.
  rc.filter_dst_port = args.port;
  rc.max_payload = 1448;

  ga::carrier::RawTcpSocket sock;
  std::string err;
  if (!sock.open(rc, &err)) {
    std::fprintf(stderr, "raw socket: %s\n", err.c_str());
    return 1;
  }

  uint64_t secret = 0;
  if (RAND_bytes(reinterpret_cast<unsigned char*>(&secret), sizeof(secret)) !=
      1) {
    std::fprintf(stderr, "RAND_bytes failed\n");
    return 1;
  }

  std::printf("tcp-accept: port %u, waiting for SYN%s\n",
              static_cast<unsigned>(args.port),
              args.payload.empty() ? " and echoing payload" : "");
  std::fflush(stdout);

  const auto start = std::chrono::steady_clock::now();
  const auto deadline = start + std::chrono::milliseconds(args.timeout_ms);
  // Handshake timing is measured from the SYN, not from process start: the
  // difference is however long the operator took to start the other side, and
  // reporting that as handshake latency is how a 1 ms handshake gets logged as
  // 1000 ms.
  auto syn_at = start;

  // Built only once the SYN names both endpoints: the ISN hashes the four
  // tuple, so it cannot be chosen before the peer is known.
  std::unique_ptr<ga::carrier::TcpMinState> sm;
  uint32_t peer_addr = 0;
  int echoed = 0;
  bool announced = false;

  while (std::chrono::steady_clock::now() < deadline) {
    ga::carrier::ParsedSegment seg;
    if (!sock.recv(&seg, 100)) {
      if (sm &&
          sm->poll(ga::util::steady_ns_u64()) != ga::carrier::TcpStep::kNone) {
        if (!ga::carrier::send_pending_segment(sock, *sm, nullptr)) {
          std::fprintf(stderr, "send (delayed ack) failed\n");
          return 1;
        }
      }
      continue;
    }

    if (peer_addr == 0) {
      if ((seg.flags & ga::carrier::kSyn) == 0 ||
          (seg.flags & ga::carrier::kAck) != 0) {
        std::printf("  ignoring non-SYN before the handshake\n");
        continue;
      }
      peer_addr = seg.ep.src_addr;
      syn_at = std::chrono::steady_clock::now();
      ga::carrier::Endpoints ep;
      ep.src_addr = seg.ep.dst_addr;  // our address, learned from the SYN
      ep.dst_addr = peer_addr;
      ep.src_port = args.port;
      ep.dst_port = args.port;
      ga::carrier::TcpMinConfig cfg;
      cfg.ep = ep;
      cfg.mss = static_cast<uint16_t>(rc.max_payload);
      sm = std::make_unique<ga::carrier::TcpMinState>(
          false, cfg,
          ga::carrier::generate_isn(ep, secret, ga::util::steady_ns_u64()),
          ga::util::steady_ns_u64());
      std::printf("  peer %s:%u, our address %s\n",
                  ga::net::format_ipv4(peer_addr).c_str(),
                  static_cast<unsigned>(seg.ep.src_port),
                  ga::net::format_ipv4(ep.src_addr).c_str());
      std::fflush(stdout);
    }
    if (seg.ep.src_addr != peer_addr) {
      continue;  // somebody else is talking to this port
    }

    const auto step = sm->on_inbound(seg, ga::util::steady_ns_u64());
    if (step == ga::carrier::TcpStep::kSendRst) {
      std::printf("  peer reset -- abandoning the connection\n");
      ga::carrier::send_pending_segment(sock, *sm, nullptr);
      return 1;
    }
    if (step != ga::carrier::TcpStep::kNone) {
      if (!ga::carrier::send_pending_segment(sock, *sm, nullptr)) {
        std::fprintf(stderr, "send (%s) failed\n",
                     ga::carrier::tcp_step_name(step));
        return 1;
      }
      std::printf("  tx %s seq=0x%08x ack=0x%08x\n",
                  ga::carrier::tcp_step_name(step), sm->pending().seq,
                  sm->pending().ack);
      std::fflush(stdout);
    }

    if (!announced && sm->established()) {
      announced = true;
      const auto dt = std::chrono::duration<double, std::milli>(
                          std::chrono::steady_clock::now() - syn_at)
                          .count();
      std::printf("handshake complete in %.1f ms (peer MSS %u, scale %u)\n", dt,
                  static_cast<unsigned>(sm->peer_mss()),
                  static_cast<unsigned>(sm->peer_window_scale()));
      std::fflush(stdout);
    }

    if (sm->established() && !seg.payload.empty()) {
      // Copy before the next recv(): the payload span points into the socket's
      // receive buffer, which the following read overwrites.
      std::array<uint8_t, 1448> pl{};
      const size_t len = std::min(pl.size(), seg.payload.size());
      std::memcpy(pl.data(), seg.payload.data(), len);
      std::array<uint8_t, 2048> ob{};
      const size_t on = sm->emit_data(ob, {pl.data(), len});
      if (on > 0) {
        if (!sock.send_wire({ob.data(), on}, sm->ep().dst_addr,
                            sm->ep().dst_port, &err)) {
          std::fprintf(stderr, "echo send failed: %s\n", err.c_str());
          return 1;
        }
        ++echoed;
        std::printf("  echo %zu bytes -> seq=0x%08x ack=0x%08x (%d)\n", len,
                    static_cast<uint32_t>(sm->snd_nxt() - len), sm->rcv_nxt(),
                    echoed);
        std::fflush(stdout);
      } else {
        std::printf("  echo refused: payload %zu exceeds peer MSS\n", len);
      }
    }

    if (args.count > 0 && echoed >= args.count) {
      break;
    }
  }

  std::printf("summary: rx %llu, tx %llu, echoed %d, state %s\n",
              static_cast<unsigned long long>(sock.rx_packets()),
              static_cast<unsigned long long>(sock.tx_packets()), echoed,
              sm && sm->established() ? "ESTABLISHED" : "not established");
  return sm && sm->established() ? 0 : 1;
}

int cmd_tcp_connect(int argc, char** argv) {
  RawArgs args;
  if (!parse_raw_args(argc, argv, &args)) {
    return 2;
  }
  if (args.peer.empty()) {
    std::fprintf(stderr, "need --peer <ip:port>\n");
    return 2;
  }
  if (args.count <= 0) {
    args.count = 10;
  }
  if (args.timeout_ms <= 0) {
    args.timeout_ms = 5000;
  }

  sockaddr_storage peer{};
  if (!ga::net::parse_addr(args.peer, 0, &peer)) {
    std::fprintf(stderr, "bad peer address: %s\n", args.peer.c_str());
    return 2;
  }
  const auto* sin = reinterpret_cast<const sockaddr_in*>(&peer);
  if (sin->sin_family != AF_INET) {
    std::fprintf(stderr, "only IPv4 supported\n");
    return 2;
  }
  const uint32_t dst_addr = ntohl(sin->sin_addr.s_addr);
  const uint16_t dst_port = ntohs(sin->sin_port);
  const uint32_t src_addr = ga::net::local_ipv4_for(dst_addr);
  if (src_addr == 0) {
    std::fprintf(stderr, "cannot determine a source address for %s\n",
                 ga::net::format_ipv4(dst_addr).c_str());
    return 1;
  }

  ga::carrier::RawTcpConfig rc;
  rc.filter_dst_port = args.port != 0 ? args.port : dst_port;
  rc.filter_src_port = dst_port;
  rc.max_payload = 1448;

  ga::carrier::RawTcpSocket sock;
  std::string err;
  if (!sock.open(rc, &err)) {
    std::fprintf(stderr, "raw socket: %s\n", err.c_str());
    return 1;
  }

  uint64_t secret = 0;
  if (RAND_bytes(reinterpret_cast<unsigned char*>(&secret), sizeof(secret)) !=
      1) {
    std::fprintf(stderr, "RAND_bytes failed\n");
    return 1;
  }

  ga::carrier::Endpoints ep;
  ep.src_addr = src_addr;
  ep.dst_addr = dst_addr;
  // Same port both ways: the design keeps one number for the whole carrier.
  ep.src_port = args.port != 0 ? args.port : dst_port;
  ep.dst_port = dst_port;

  ga::carrier::TcpMinConfig cfg;
  cfg.ep = ep;
  cfg.mss = static_cast<uint16_t>(rc.max_payload);

  ga::carrier::TcpMinState sm(
      true, cfg,
      ga::carrier::generate_isn(ep, secret, ga::util::steady_ns_u64()),
      ga::util::steady_ns_u64());

  std::printf(
      "tcp-connect: %s -> %s\n",
      (ga::net::format_ipv4(src_addr) + ":" + std::to_string(ep.src_port))
          .c_str(),
      args.peer.c_str());
  std::fflush(stdout);

  const auto start = std::chrono::steady_clock::now();
  const auto deadline = start + std::chrono::milliseconds(args.timeout_ms);

  const auto st = sm.begin();
  if (st != ga::carrier::TcpStep::kSendSyn ||
      !ga::carrier::send_pending_segment(sock, sm, nullptr)) {
    std::fprintf(stderr, "failed to send SYN\n");
    return 1;
  }
  std::printf("  tx SYN seq=0x%08x (options %zu bytes)\n", sm.pending().seq,
              sm.pending().options_len);
  std::fflush(stdout);

  // Retransmit the SYN on a timer: a single lost SYN against a real network
  // otherwise means waiting out the whole deadline.
  auto next_syn = start + std::chrono::milliseconds(500);
  int syn_retries = 0;

  while (!sm.established() && std::chrono::steady_clock::now() < deadline) {
    ga::carrier::ParsedSegment seg;
    if (!sock.recv(&seg, 100)) {
      if (!sm.established() && std::chrono::steady_clock::now() > next_syn &&
          syn_retries < 4) {
        ++syn_retries;
        if (!ga::carrier::send_pending_segment(sock, sm, nullptr)) {
          break;
        }
        std::printf("  tx SYN (retry %d)\n", syn_retries);
        std::fflush(stdout);
        next_syn =
            std::chrono::steady_clock::now() + std::chrono::milliseconds(500);
      }
      continue;
    }
    if (seg.ep.src_addr != dst_addr) {
      continue;
    }
    if ((seg.flags & ga::carrier::kRst) != 0) {
      std::printf("  peer sent RST -- something real owns that port\n");
      return 1;
    }
    const auto step = sm.on_inbound(seg, ga::util::steady_ns_u64());
    if (step != ga::carrier::TcpStep::kNone) {
      if (!ga::carrier::send_pending_segment(sock, sm, nullptr)) {
        std::fprintf(stderr, "send (%s) failed\n",
                     ga::carrier::tcp_step_name(step));
        return 1;
      }
      std::printf("  tx %s seq=0x%08x ack=0x%08x\n",
                  ga::carrier::tcp_step_name(step), sm.pending().seq,
                  sm.pending().ack);
      std::fflush(stdout);
    }
  }

  if (!sm.established()) {
    std::printf("summary: handshake FAILED (rx %llu)\n",
                static_cast<unsigned long long>(sock.rx_packets()));
    return 1;
  }

  const auto hs = std::chrono::duration<double, std::milli>(
                      std::chrono::steady_clock::now() - start)
                      .count();
  std::printf("handshake complete in %.1f ms (peer MSS %u, scale %u)\n", hs,
              static_cast<unsigned>(sm.peer_mss()),
              static_cast<unsigned>(sm.peer_window_scale()));
  std::fflush(stdout);

  // Send |count| payload segments and wait for each echo.
  std::vector<double> rtts;
  int sent = 0;
  int echoed = 0;
  for (int i = 0; i < args.count; ++i) {
    std::string payload = args.payload;
    if (payload.empty()) {
      char buf[64];
      const int n = std::snprintf(buf, sizeof(buf), "ga fake tcp seq %06d", i);
      payload.assign(buf, static_cast<size_t>(n));
    }

    const auto t0 = std::chrono::steady_clock::now();
    std::array<uint8_t, 2048> ob{};
    const size_t on = sm.emit_data(
        ob, {reinterpret_cast<const uint8_t*>(payload.data()), payload.size()});
    if (on == 0) {
      // emit_data returns 0 for two very different reasons -- the carrier is
      // no longer established, or the payload does not fit the peer's MSS --
      // and a message that names only one of them sends the reader looking in
      // the wrong place.
      std::printf("  cannot send %zu bytes: carrier %s, peer MSS %u\n",
                  payload.size(),
                  sm.established() ? "established" : "not established",
                  static_cast<unsigned>(sm.peer_mss()));
      break;
    }
    // The peer's ack covers our bytes, so the number to match against is our
    // own send cursor after this segment, not rcv_nxt (that is the peer's
    // sequence space). Mixing the two silently never matches and reads as
    // "no echo".
    const uint32_t expect_ack = sm.snd_nxt();
    if (!sock.send_wire({ob.data(), on}, dst_addr, dst_port, &err)) {
      std::fprintf(stderr, "send payload: %s\n", err.c_str());
      return 1;
    }
    ++sent;

    // The echo arrives as data whose sequence covers our payload; its own ack
    // field is what tells us the bytes landed.
    bool got = false;
    while (std::chrono::steady_clock::now() - t0 <
           std::chrono::milliseconds(args.timeout_ms)) {
      ga::carrier::ParsedSegment seg;
      if (!sock.recv(&seg, 50)) {
        continue;
      }
      if (seg.ep.src_addr != dst_addr) {
        continue;
      }
      sm.on_inbound(seg, ga::util::steady_ns_u64());
      // An echo carries payload; a real kernel stack answers with a pure ACK.
      // Both prove the same thing -- the peer accepted our bytes -- so match on
      // the ack field rather than on the echo shape.
      if (seg.ack == expect_ack) {
        const auto dt = std::chrono::duration<double, std::milli>(
                            std::chrono::steady_clock::now() - t0)
                            .count();
        rtts.push_back(dt);
        ++echoed;
        got = true;
        std::printf("  seq %-3d %3zu bytes  reply %3zu bytes  %.3f ms\n", i,
                    payload.size(), seg.payload.size(), dt);
        std::fflush(stdout);
        break;
      }
    }
    if (!got) {
      std::printf("  seq %-3d %3zu bytes  no echo within %d ms\n", i,
                  payload.size(), args.timeout_ms);
    }
    if (args.interval_ms > 0) {
      ::usleep(static_cast<useconds_t>(args.interval_ms) * 1000);
    }
  }

  std::printf("done: %d sent, %d echoed, rx %llu tx %llu, duplicates %llu\n",
              sent, echoed, static_cast<unsigned long long>(sock.rx_packets()),
              static_cast<unsigned long long>(sock.tx_packets()),
              static_cast<unsigned long long>(sm.rx_dups()));
  if (!rtts.empty()) {
    std::sort(rtts.begin(), rtts.end());
    const double avg = std::accumulate(rtts.begin(), rtts.end(), 0.0) /
                       static_cast<double>(rtts.size());
    std::printf("rtt ms: min %.3f  avg %.3f  max %.3f\n", rtts.front(), avg,
                rtts.back());
  }
  return echoed == sent ? 0 : 1;
}

}  // namespace ga::tools
