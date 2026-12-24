#include "tools/udp_echo.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "net/udp_socket.h"

namespace ga::tools {

using ga::net::kMaxDatagram;

// Phase 0 smoke test: proves the socket layer gets bytes in and out, with no
// QUIC involvement. Deliberately loopback-only so nothing touches the wire.
int cmd_udp_echo(int argc, char** argv) {
  uint16_t listen_port = 0;
  std::string peer_spec;
  int count = 5;

  for (int i = 0; i < argc; ++i) {
    std::string arg = argv[i];
    if (arg == "--listen" && i + 1 < argc) {
      listen_port = static_cast<uint16_t>(std::atoi(argv[++i]));
    } else if (arg == "--peer" && i + 1 < argc) {
      peer_spec = argv[++i];
    } else if (arg == "--count" && i + 1 < argc) {
      count = std::atoi(argv[++i]);
    } else {
      std::fprintf(stderr, "unknown argument: %s\n", arg.c_str());
      return 2;
    }
  }

  ga::net::UdpSocket sock;

  if (!peer_spec.empty()) {
    sockaddr_storage peer{};
    if (!ga::net::parse_addr(peer_spec, 0, &peer)) {
      std::fprintf(stderr, "bad peer address: %s\n", peer_spec.c_str());
      return 2;
    }
    if (!sock.bind(0, "127.0.0.1")) {
      std::fprintf(stderr, "bind failed: %s\n", std::strerror(errno));
      return 1;
    }
    std::printf("client: local port %u, peer %s\n", sock.local_port(),
                ga::net::format_addr(peer).c_str());

    std::array<uint8_t, kMaxDatagram> buf{};
    int lost = 0;
    for (int seq = 0; seq < count; ++seq) {
      std::string payload = "GA/1 ping " + std::to_string(seq);
      auto t0 = std::chrono::steady_clock::now();
      ssize_t sent = sock.send(
          {reinterpret_cast<const uint8_t*>(payload.data()), payload.size()},
          peer);
      if (sent < 0) {
        std::fprintf(stderr, "send failed: %s\n", std::strerror(errno));
        return 1;
      }

      sockaddr_storage from{};
      ssize_t got = sock.recv(buf, &from, 500);
      auto t1 = std::chrono::steady_clock::now();
      if (got < 0) {
        ++lost;
        std::printf("  seq %-2d  timeout\n", seq);
        continue;
      }
      double us = std::chrono::duration<double, std::micro>(t1 - t0).count();
      std::printf("  seq %-2d  %zd bytes  %.1f us  from %s\n", seq, got, us,
                  ga::net::format_addr(from).c_str());
    }
    std::printf("done: %d sent, %d lost\n", count, lost);
    return 0;
  }

  if (listen_port == 0) {
    std::fprintf(stderr, "need --listen <port> or --peer <ip:port>\n");
    return 2;
  }
  sock.set_buffers(1 << 20, 1 << 20);
  if (!sock.bind(listen_port, "127.0.0.1")) {
    std::fprintf(stderr, "bind failed: %s\n", std::strerror(errno));
    return 1;
  }
  std::printf("server: listening on 127.0.0.1:%u (loopback only)\n",
              sock.local_port());

  std::array<uint8_t, kMaxDatagram> buf{};
  for (int served = 0; served < 64; ++served) {
    sockaddr_storage from{};
    ssize_t got = sock.recv(buf, &from, 5000);
    if (got < 0) {
      std::printf("server: idle timeout, exiting\n");
      break;
    }
    std::printf("  rx %zd bytes from %s\n", got,
                ga::net::format_addr(from).c_str());
    sock.send({buf.data(), static_cast<size_t>(got)}, from);
  }
  return 0;
}

}  // namespace ga::tools
