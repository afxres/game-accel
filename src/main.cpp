#include <openssl/crypto.h>
#include <openssl/opensslv.h>
#include <signal.h>
#include <unistd.h>

#include <cstdio>
#include <string>

#include "crypto/handshake.h"
#include "monitor/monitor.h"
#include "tools/cli.h"
#include "tools/fec_sim.h"
#include "tools/keygen.h"
#include "tools/raw_diag.h"
#include "tools/selftest.h"
#include "tools/socks_probe.h"
#include "tools/stats_sim.h"
#include "tools/udp_echo.h"
#include "tools/watch.h"
#include "tunnel/client.h"
#include "tunnel/server.h"
#include "util/version.h"

namespace {

static_assert(sizeof(GA_BUILD_ID) <= ga::monitor::kBuildMax,
              "GA_BUILD_ID does not fit in monitor SnapshotHeader::build");
constexpr char kBuildId[] = GA_BUILD_ID;

int cmd_version() {
  ga::version::print_header("ga");
  std::printf("openssl  %s\n", OpenSSL_version(OPENSSL_VERSION));
  std::printf(
      "protocol ga/%u (psk + ephemeral x25519, chacha20-poly1305), "
      "monitor/%u\n",
      static_cast<unsigned>(ga::crypto::kHandshakeVersion),
      static_cast<unsigned>(ga::monitor::kProtoVersion));
  std::printf(
      "carriers udp, raw-faketcp (handshake + seq/ack, no retransmit)\n");
  return 0;
}

void usage() {
  // 每条命令占一行, 说明另起一行, 缩进 4 空格: 说明的长短不再牵动命令的排版,
  // `#` 永远在第 5 列. 以前说明跟在命令后面, 短命令的 `#` 落在 43/44, 另起
  // 一行的落在 40/41, 读起来像没对齐.
  std::printf(
      "usage: ga <command> [options]\n"
      "  ga version\n"
      "    # alias of --version\n"
      "  ga selftest\n"
      "    # header/seq arithmetic checks\n"
      "  ga udp-echo --listen <port>\n"
      "    # loopback server\n"
      "  ga udp-echo --peer <ip:port> [--count n]\n"
      "    # loopback client\n"
      "  ga keygen [--out <path>]\n"
      "    # generate a 32-byte PSK\n"
      "  ga tunnel-server --listen <port> --psk-file <path> [options]\n"
      "  ga tunnel-client --peer <ip:port> --psk-file <path> [options]\n"
      "    # see tunnel options below\n"
      "  ga raw-listen --port <n> [--peer-port n] [--count n] [--timeout-ms "
      "n]\n"
      "  ga raw-probe --peer <ip:port> [--count n] [--payload s] "
      "[--corrupt-checksum]\n"
      "    # negative control\n"
      "  ga tcp-accept --port <n> [--timeout-ms n] [--count n]\n"
      "    # passive fakeTCP handshake\n"
      "  ga tcp-connect --peer <ip:port> [--count n] [--interval-ms n] "
      "[--payload s]\n"
      "    # active handshake + echo test\n"
      "  ga socks-probe probe --proxy <ip:port> --target <ip:port> "
      "[--count n] [--interval s] [--payload n]\n"
      "    # full SOCKS5 UDP ASSOCIATE, checks return address\n"
      "  ga socks-probe echo --port <n> [--bind 127.0.0.1] [--seconds n]\n"
      "    # temporary peer echo (udp-echo exits after 5s idle)\n"
      "  ga watch --once [--recent-average] [--socket <path>]...\n"
      "    # plain-text snapshot from local monitor sockets "
      "(interactive: ga-tui or ga-observer web)\n"
      "  ga stats-sim --table [--rate-kbps n] [--loss p] [--shard-bytes n]\n"
      "    # table: k -> ovh -> latency -> blkmiss\n"
      "  ga stats-sim --trace [--seconds n] [--loss p] [--burst n] [--k n]\n"
      "    # control loop on synthetic loss trace\n"
      "  ga fec-sim [--k n] [--m hi] [--loss p] [--burst n] [--seconds n]\n"
      "    # encode -> loss -> rebuild -> decrypt, measures blkmiss\n"
      "  ga fec-sim --ilv-table [--k n] [--loss p] [--burst n] [--interleave "
      "n]\n"
      "    # fixed m and seed, vary interleave depth only\n"
      "  ga fec-sim --feedback [--m0 n] [--fb-ms n] [--one-way-ms n] "
      "[--line-kbps n]\n"
      "    # closed loop: feedback over wire, controller finds m\n"
      "  ga fec-sim --layered [--k n] [--m m] [--loss p] [--crit-hz n] "
      "[--seconds n]\n"
      "    # layered: 4 copies for crit vs stream block code, same loss\n"
      "  ga --help, -h\n"
      "    # show this help\n"
      "  ga --version, -v\n"
      "    # print version, commit, build time\n"
      "\n"
      "raw-*, tcp-* need CAP_NET_RAW (root, or setcap cap_net_raw+ep).\n"
      "\ntunnel options (tunnel-server / tunnel-client):\n");
  std::printf("%s", ga::cli::tunnel_help().c_str());
}

#ifdef GA_COVERAGE
// 覆盖率构建专用 (-DGA_COVERAGE=ON).
//
// gcov 的计数器只在 exit() 时落盘. 可 tunnel-server 按设计永不退出, 所有端到端
// 回归也都是 kill 收场 — 于是服务端整条路径 (cable 的 open/recv, relay 的出
// 入口, 主循环) 在报表上是 0, 看起来像"没测过", 其实天天在测. 这个钩子就是
// 让 SIGTERM 变成一次正常收尾: 导完计数器再 _exit.
//
// __gcov_dump 不是异步信号安全的, 所以它只在覆盖率构建里存在, 绝不进产物;
// _exit 而不是 exit, 是为了不再跑析构和 atexit(那些也会往 stderr 写东西,
// 在 handler 里都不安全).
extern "C" void __gcov_dump(void);

void dump_coverage_and_exit(int /*sig*/) {
  __gcov_dump();
  _exit(0);
}

void install_coverage_hook() {
  struct sigaction sa{};
  sa.sa_handler = dump_coverage_and_exit;
  sigemptyset(&sa.sa_mask);
  for (int sig : {SIGTERM, SIGINT, SIGHUP}) {
    ::sigaction(sig, &sa, nullptr);
  }
}
#endif

}  // namespace

int main(int argc, char** argv) {
#ifdef GA_COVERAGE
  install_coverage_hook();
#endif
  if (argc < 2) {
    usage();
    return 2;
  }
  const std::string cmd = argv[1];
  if (cmd == "--help" || cmd == "-h") {
    usage();
    return 0;
  }
  if (cmd == "version" || cmd == "--version" || cmd == "-v") {
    return cmd_version();
  }
  if (cmd == "selftest") {
    return ga::tools::cmd_selftest();
  }
  if (cmd == "udp-echo") {
    return ga::tools::cmd_udp_echo(argc - 2, argv + 2);
  }
  if (cmd == "keygen") {
    return ga::tools::cmd_keygen(argc - 2, argv + 2);
  }
  if (cmd == "tunnel-server") {
    return ga::tunnel::cmd_tunnel_server(argc - 2, argv + 2, kBuildId);
  }
  if (cmd == "tunnel-client") {
    return ga::tunnel::cmd_tunnel_client(argc - 2, argv + 2, kBuildId);
  }
  if (cmd == "raw-listen") {
    return ga::tools::cmd_raw_listen(argc - 2, argv + 2);
  }
  if (cmd == "raw-probe") {
    return ga::tools::cmd_raw_probe(argc - 2, argv + 2);
  }
  if (cmd == "tcp-accept") {
    return ga::tools::cmd_tcp_accept(argc - 2, argv + 2);
  }
  if (cmd == "tcp-connect") {
    return ga::tools::cmd_tcp_connect(argc - 2, argv + 2);
  }
  if (cmd == "socks-probe") {
    return ga::tools::cmd_socks_probe(argc - 2, argv + 2);
  }
  if (cmd == "watch") {
    return ga::watch::cmd_watch(argc - 2, argv + 2, kBuildId);
  }
  if (cmd == "stats-sim") {
    return ga::tools::cmd_stats_sim(argc - 2, argv + 2);
  }
  if (cmd == "fec-sim") {
    return ga::fec::cmd_sim(argc - 2, argv + 2);
  }
  usage();
  return 2;
}
