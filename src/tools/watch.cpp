#include "tools/watch.h"

#include <unistd.h>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

#include "monitor/monitor.h"
#include "tools/format.h"
#include "tools/watch_conn.h"

namespace ga::watch {
namespace {

void usage() {
  std::printf(
      "usage: ga watch --once [--recent-average] [--socket <path>]...\n"
      "  --socket <path>  monitor socket to connect (repeatable)\n"
      "  --once           print one plain-text snapshot and exit\n"
      "  --recent-average with --once, use --log-ms window averages\n"
      "The interactive front-end is ga-tui (reading ga-observer); this command "
      "only prints snapshots.\n");
}

std::string fmt_rate(double mbps, bool space) {
  if (!(mbps >= 0.0)) {
    mbps = 0.0;
  }
  char buf[64];
  if (mbps < 1.0) {
    std::snprintf(buf, sizeof(buf), "%.2f%sKbps", mbps * 1000.0,
                  space ? " " : "");
  } else {
    std::snprintf(buf, sizeof(buf), "%.2f%sMbps", mbps, space ? " " : "");
  }
  return buf;
}

std::string fmt_rtt(double ms) {
  if (!(ms >= 0.0)) {
    return "-";
  }
  char buf[64];
  std::snprintf(buf, sizeof(buf), "%.1fms", ms);
  return buf;
}

std::string fmt_rtt_long(double ms) {
  if (!(ms >= 0.0)) {
    return "-";
  }
  char buf[64];
  std::snprintf(buf, sizeof(buf), "%.2fms", ms);
  return buf;
}

std::string fmt_pct(double pct) {
  if (!(pct >= 0.0)) {
    return "-";
  }
  char buf[64];
  std::snprintf(buf, sizeof(buf), "%.2f%%", pct);
  return buf;
}

std::string fmt_bytes(std::uint64_t n) {
  char buf[64];
  ga::fmt::bytes(n, buf, sizeof(buf));
  return buf;
}

std::string fmt_cpu(double pct) {
  if (!(pct >= 0.0)) {
    return "-";
  }
  char buf[64];
  std::snprintf(buf, sizeof(buf), "%.1f%%", pct);
  return buf;
}

std::string fmt_uptime(std::int64_t ns) {
  if (ns < 0) {
    ns = 0;
  }
  const long long sec = static_cast<long long>(ns / 1'000'000'000LL);
  char buf[64];
  std::snprintf(buf, sizeof(buf), "%llds", sec);
  return buf;
}

double direction_up(const monitor::SnapshotHeader& h,
                    const monitor::SlotSnapshot& s) {
  if (static_cast<monitor::Role>(h.role) == monitor::Role::kClient) {
    return s.tx_mbps;
  }
  return s.rx_mbps;
}

double direction_down(const monitor::SnapshotHeader& h,
                      const monitor::SlotSnapshot& s) {
  if (static_cast<monitor::Role>(h.role) == monitor::Role::kClient) {
    return s.rx_mbps;
  }
  return s.tx_mbps;
}

struct Conn {
  std::string path;
  std::string name;
  monitor::Snapshot snap;
  bool have = false;
  std::string err;
};

std::string plain_row(const Conn& c, std::size_t w, bool recent_average) {
  const monitor::SlotSnapshot& s = c.snap.slots[w];
  std::string strm = "-";
  if (s.tcp_max > 0) {
    strm = std::to_string(s.tcp_active) + "/" + std::to_string(s.tcp_max);
  }
  const bool is_client =
      static_cast<monitor::Role>(c.snap.header.role) == monitor::Role::kClient;
  const double up = recent_average ? (is_client ? s.tx_avg_mbps : s.rx_avg_mbps)
                                   : direction_up(c.snap.header, s);
  const double down = recent_average
                          ? (is_client ? s.rx_avg_mbps : s.tx_avg_mbps)
                          : direction_down(c.snap.header, s);
  const double rtt = recent_average ? s.rtt_10s_ms : s.rtt_ms;
  char line[256];
  std::snprintf(line, sizeof(line),
                "  %2zu %-6s %-5s %-9s %-9s %-7s %-7s %-9s %-9s %-2llu %-7s", w,
                s.active != 0 ? "active" : "idle", strm.c_str(),
                fmt_rate(up, true).c_str(), fmt_rate(down, true).c_str(),
                fmt_rtt(rtt).c_str(), fmt_pct(s.hbloss_pct).c_str(),
                fmt_rate(s.link_rate_bps / 1e6, true).c_str(),
                fmt_rate(s.tcp_budget_bps / 1e6, true).c_str(),
                static_cast<unsigned long long>(s.link_bo),
                fmt_bytes(s.tcp_win).c_str());
  return line;
}

std::vector<std::string> render_once_lines(const std::vector<Conn>& conns,
                                           bool recent_average) {
  std::vector<std::string> lines;
  lines.push_back(recent_average ? "GA WATCH once (recent-average)"
                                 : "GA WATCH once");
  lines.push_back(
      "  W STATE  STRM  UP        DOWN      RTT     HBLOSS  LINK      TCP      "
      " "
      "BO WIN");
  for (std::size_t i = 0; i < conns.size(); ++i) {
    const Conn& c = conns[i];
    std::string head = std::string(i == 0 ? "> " : "  ") + "[" +
                       std::to_string(i + 1) + "] " + c.name;
    if (c.have) {
      const auto& h = c.snap.header;
      head += std::string("  ") +
              (static_cast<monitor::Role>(h.role) == monitor::Role::kServer
                   ? "server"
                   : "client");
      head += "  pid " + std::to_string(h.pid) + "  up " +
              fmt_uptime(h.sampled_ns - h.start_ns);
      const double cpu_pct = recent_average ? h.cpu_log_avg_pct : h.cpu_pct;
      const std::uint64_t rss_bytes =
          recent_average ? h.rss_log_avg_bytes : h.rss_bytes;
      head += "  cpu " + fmt_cpu(cpu_pct);
      head +=
          "  mem " + (rss_bytes > 0 ? fmt_bytes(rss_bytes) : std::string("-"));
    } else {
      head += "  disconnected";
    }
    if (!c.err.empty()) {
      head += "  (" + c.err + ")";
    }
    lines.push_back(head);
    if (!c.have) {
      continue;
    }
    for (std::size_t w = 0; w < c.snap.slots.size(); ++w) {
      lines.push_back(plain_row(c, w, recent_average));
      const monitor::SlotSnapshot& s = c.snap.slots[w];
      if (s.active == 0) {
        continue;
      }
      char l1[384];
      std::snprintf(
          l1, sizeof(l1),
          "  relay flows %u/%u up %llu down %llu bad %llu trunc %llu "
          "exp %llu | tcp open %llu fail %llu timeout %llu full %llu idle "
          "%llu retx %llu/%llu wlim %llu thr %llu ka %llu/%llu",
          s.relay_flows, s.relay_max,
          static_cast<unsigned long long>(s.relay_up),
          static_cast<unsigned long long>(s.relay_down),
          static_cast<unsigned long long>(s.relay_bad),
          static_cast<unsigned long long>(s.relay_trunc),
          static_cast<unsigned long long>(s.relay_expired),
          static_cast<unsigned long long>(s.tcp_open),
          static_cast<unsigned long long>(s.tcp_fail),
          static_cast<unsigned long long>(s.tcp_timeout),
          static_cast<unsigned long long>(s.tcp_full),
          static_cast<unsigned long long>(s.tcp_idle),
          static_cast<unsigned long long>(s.tcp_retx_frames),
          static_cast<unsigned long long>(s.tcp_retx_bytes),
          static_cast<unsigned long long>(s.tcp_wlim),
          static_cast<unsigned long long>(s.tcp_thr),
          static_cast<unsigned long long>(s.tcp_ka_ok),
          static_cast<unsigned long long>(s.tcp_ka_fail));
      lines.push_back(l1);
      const auto& hdr = c.snap.header;
      const bool is_client =
          static_cast<monitor::Role>(hdr.role) == monitor::Role::kClient;
      const double tcp_up = is_client ? s.tcp_tx_mbps : s.tcp_rx_mbps;
      const double tcp_down = is_client ? s.tcp_rx_mbps : s.tcp_tx_mbps;
      const double udp_up = is_client ? s.udp_tx_mbps : s.udp_rx_mbps;
      const double udp_down = is_client ? s.udp_rx_mbps : s.udp_tx_mbps;
      char floss_buf[48] = "";
      if (s.tcp_max > 0) {
        std::snprintf(floss_buf, sizeof(floss_buf), "  floss %s",
                      fmt_pct(s.floss_pct).c_str());
      }
      char l2[640];
      std::snprintf(
          l2, sizeof(l2),
          "  link rate %s  udp_cap %s  tcp_bud %s  tcp_tx %s  tcp_rx %s  "
          "udp_tx %s  udp_rx %s  crit_tx %s  tcp_wire %s  udp_demand %s  "
          "rtt_base %s  thr %s  jit %s%s  paused %lldms  cong %lldms",
          fmt_rate(s.link_rate_bps / 1e6, true).c_str(),
          fmt_rate(s.udp_cap_bps / 1e6, true).c_str(),
          fmt_rate(s.tcp_budget_bps / 1e6, true).c_str(),
          fmt_rate(tcp_up, true).c_str(), fmt_rate(tcp_down, true).c_str(),
          fmt_rate(udp_up, true).c_str(), fmt_rate(udp_down, true).c_str(),
          fmt_rate(s.critical_recent_bps / 1e6, true).c_str(),
          fmt_rate(s.tcp_recent_bps / 1e6, true).c_str(),
          fmt_rate(s.stream_demand_bps / 1e6, true).c_str(),
          fmt_rtt_long(s.rtt_base_ms).c_str(),
          fmt_rtt_long(s.rtt_thr_ms).c_str(),
          fmt_rtt_long(s.rtt_jitter_ms).c_str(), floss_buf,
          static_cast<long long>(s.paused_ms),
          static_cast<long long>(s.cong_ms));
      lines.push_back(l2);
      const double rtt_val = recent_average ? s.rtt_10s_ms : s.rtt_ms;
      const double mdev_val =
          recent_average ? s.rtt_mdev_avg_ms : s.rtt_mdev_ms;
      char l3[384];
      std::snprintf(
          l3, sizeof(l3),
          "  cable %s  rx %llu  tx %llu  txfail %llu  bad %llu  trunc %llu  "
          "rtt %s  mdev %s  hbloss %s  blk %llu/%llu  pace %s",
          s.cable_kind == 1 ? "faketcp" : "udp",
          static_cast<unsigned long long>(s.rx_frames),
          static_cast<unsigned long long>(s.tx_frames),
          static_cast<unsigned long long>(s.tx_failed),
          static_cast<unsigned long long>(s.rx_malformed),
          static_cast<unsigned long long>(s.rx_truncated),
          fmt_rtt(rtt_val).c_str(), fmt_rtt(mdev_val).c_str(),
          fmt_pct(s.hbloss_pct).c_str(),
          static_cast<unsigned long long>(s.blk_tx),
          static_cast<unsigned long long>(s.blk_rx),
          fmt_rate(s.pace_mbps, false).c_str());
      lines.push_back(l3);
    }
  }
  return lines;
}

int run_once(const std::vector<std::string>& paths, const char* build,
             bool recent_average) {
  std::vector<Conn> conns;
  int failed = 0;
  for (const std::string& path : paths) {
    Conn c;
    c.path = path;
    c.name = base_name(path);
    int fd = -1;
    std::string err;
    if (!connect_unix(path, &fd, &err)) {
      std::fprintf(stderr, "watch: %s\n", err.c_str());
      ++failed;
      c.err = err;
      conns.push_back(std::move(c));
      continue;
    }
    monitor::Snapshot snap;
    std::string raw;
    if (!read_snapshot_line(fd, &snap, &raw, &err)) {
      ::close(fd);
      std::fprintf(stderr, "watch: %s: %s\n", path.c_str(), err.c_str());
      ++failed;
      c.err = err;
      conns.push_back(std::move(c));
      continue;
    }
    ::close(fd);
    if (!monitor::check_snapshot_version(snap.header, build, &err)) {
      std::fprintf(stderr, "watch: %s: %s\n", path.c_str(), err.c_str());
      ++failed;
      c.err = err;
      conns.push_back(std::move(c));
      continue;
    }
    c.snap = std::move(snap);
    c.have = true;
    conns.push_back(std::move(c));
  }
  const int loaded = static_cast<int>(std::count_if(
      conns.begin(), conns.end(), [](const Conn& c) { return c.have; }));
  if (loaded == 0) {
    return 1;
  }
  for (const std::string& line : render_once_lines(conns, recent_average)) {
    std::printf("%s\n", line.c_str());
  }
  return failed == 0 ? 0 : 1;
}

}  // namespace

int cmd_watch(int argc, char** argv, const char* build) {
  std::vector<std::string> sockets;
  bool once = false;
  bool recent_average = false;
  for (int i = 0; i < argc; ++i) {
    const std::string a = argv[i];
    if (a == "--help" || a == "-h") {
      usage();
      return 0;
    }
    if (a == "--socket" && i + 1 < argc) {
      sockets.emplace_back(argv[++i]);
      continue;
    }
    if (a == "--once") {
      once = true;
      continue;
    }
    if (a == "--recent-average") {
      recent_average = true;
      continue;
    }
    if (a == "--socket") {
      std::fprintf(stderr, "watch: %s needs a value\n", a.c_str());
      return 2;
    }
    std::fprintf(stderr, "watch: unknown argument: %s\n", a.c_str());
    return 2;
  }
  if (sockets.empty()) {
    sockets = discover_sockets();
  }
  if (sockets.empty()) {
    std::fprintf(stderr,
                 "watch: no monitor socket under /run/ga-*/monitor.sock "
                 "(pass --socket <path>)\n");
    return 2;
  }
  if (recent_average && !once) {
    std::fprintf(stderr, "watch: --recent-average requires --once\n");
    return 2;
  }
  if (!once) {
    std::fprintf(stderr,
                 "watch: interactive mode removed from ga; use ga-tui (via "
                 "ga-observer) or --once\n");
    return 2;
  }
  return run_once(sockets, build, recent_average);
}

}  // namespace ga::watch
