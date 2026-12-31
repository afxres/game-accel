#include "tools/watch.h"

#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <termios.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <deque>
#include <string>
#include <string_view>
#include <vector>

#include "monitor/monitor.h"
#include "tools/watch_conn.h"
#include "tools/watch_render.h"
#include "util/clock.h"

namespace ga::watch {
namespace {

volatile sig_atomic_t g_quit = 0;

void on_signal(int /*sig*/) { g_quit = 1; }

// ── 终端 / 主循环辅助 ───────────────────────────────────────────────────────

void write_all(int fd, const char* data, std::size_t n) {
  std::size_t off = 0;
  while (off < n) {
    const ssize_t w = ::write(fd, data + off, n - off);
    if (w > 0) {
      off += static_cast<std::size_t>(w);
      continue;
    }
    if (w < 0 && errno == EINTR) {
      continue;
    }
    break;
  }
}

struct TermGuard {
  termios orig{};
  bool active = false;

  bool enter(std::string* err) {
    if (::tcgetattr(STDIN_FILENO, &orig) != 0) {
      *err = std::string("stdin is not a tty: ") + std::strerror(errno);
      return false;
    }
    termios raw = orig;
    ::cfmakeraw(&raw);
    if (::tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw) != 0) {
      *err = std::string("tcsetattr: ") + std::strerror(errno);
      return false;
    }
    active = true;
    const char* start = "\x1b[?1049h\x1b[?25l\x1b[?7l\x1b[H\x1b[2J";
    write_all(STDOUT_FILENO, start, std::strlen(start));
    return true;
  }

  void restore() {
    if (!active) {
      return;
    }
    const char* end = "\x1b[?7h\x1b[?25h\x1b[?1049l";
    write_all(STDOUT_FILENO, end, std::strlen(end));
    ::tcsetattr(STDIN_FILENO, TCSAFLUSH, &orig);
    active = false;
  }

  ~TermGuard() { restore(); }
};

void term_size(int* cols, int* rows) {
  winsize ws{};
  if (::ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0 &&
      ws.ws_row > 0) {
    *cols = ws.ws_col;
    *rows = ws.ws_row;
  } else {
    *cols = 100;
    *rows = 30;
  }
}

void usage() {
  std::printf(
      "usage: ga watch [--socket <path>]... [--once] [--recent-average] "
      "[--refresh-ms <ms>] [--chart-window <s>] [--ascii]\n"
      "  --socket <path>  monitor socket to connect (repeatable)\n"
      "  --once           print one real-time plain-text snapshot and exit\n"
      "  --recent-average with --once, use --log-ms window averages\n"
      "  --refresh-ms     TUI redraw period in 100..5000 (default 500; data\n"
      "                   cadence follows daemon --stats-ms)\n"
      "  --chart-window   chart time window in 10..600 seconds (default 300)\n"
      "  --ascii          use ASCII glyphs instead of UTF-8 box drawing\n");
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
    monitor::SnapshotHeader hdr{};
    if (!read_one_frame(fd, &snap, &hdr, &err)) {
      ::close(fd);
      if (header_needs_reexec(hdr, build)) {
        err = header_mismatch_error(hdr, build);
      }
      std::fprintf(stderr, "watch: %s: %s\n", path.c_str(), err.c_str());
      ++failed;
      c.err = err;
      conns.push_back(std::move(c));
      continue;
    }
    ::close(fd);
    const std::string got = header_build(snap.header);
    if (build != nullptr && got != build) {
      err = "build mismatch: daemon " + got + ", watch " + std::string(build);
      std::fprintf(stderr, "watch: %s: %s\n", path.c_str(), err.c_str());
      ++failed;
      c.err = err;
      conns.push_back(std::move(c));
      continue;
    }
    c.snap = snap;
    c.have = true;
    c.last_rx_ns = ga::util::steady_ns();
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
  bool ascii = false;
  int refresh_ms = kDefaultRefreshMs;
  int chart_window_s = kDefaultChartWindowS;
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
    if (a == "--ascii") {
      ascii = true;
      continue;
    }
    if (a == "--refresh-ms" && i + 1 < argc) {
      char* end = nullptr;
      const long v = std::strtol(argv[++i], &end, 10);
      if (end == nullptr || *end != '\0' || v < kMinRefreshMs ||
          v > kMaxRefreshMs) {
        std::fprintf(stderr, "watch: --refresh-ms must be in %d..%d\n",
                     kMinRefreshMs, kMaxRefreshMs);
        return 2;
      }
      refresh_ms = static_cast<int>(v);
      continue;
    }
    if (a == "--chart-window" && i + 1 < argc) {
      char* end = nullptr;
      const long v = std::strtol(argv[++i], &end, 10);
      if (end == nullptr || *end != '\0' || v < kMinChartWindowS ||
          v > kMaxChartWindowS) {
        std::fprintf(stderr, "watch: --chart-window must be in %d..%d\n",
                     kMinChartWindowS, kMaxChartWindowS);
        return 2;
      }
      chart_window_s = static_cast<int>(v);
      continue;
    }
    if (a == "--socket" || a == "--refresh-ms" || a == "--chart-window") {
      std::fprintf(stderr, "watch: %s needs a value\n", a.c_str());
      return 2;
    }
    std::fprintf(stderr, "watch: unknown argument: %s\n", a.c_str());
    return 2;
  }
  if (const char* env = std::getenv("GA_WATCH_ASCII")) {
    if (env[0] != '\0' && std::strcmp(env, "0") != 0) {
      ascii = true;
    }
  }
  bool color = true;
  if (const char* env = std::getenv("NO_COLOR")) {
    if (env[0] != '\0') {
      color = false;
    }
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
  if (once) {
    return run_once(sockets, build, recent_average);
  }
  if (!::isatty(STDIN_FILENO) || !::isatty(STDOUT_FILENO)) {
    std::fprintf(stderr,
                 "watch: interactive mode needs a tty (use --once or --once "
                 "--recent-average)\n");
    return 2;
  }

  const std::int64_t chart_window_ns =
      static_cast<std::int64_t>(chart_window_s) * 1'000'000'000LL;
  std::vector<Conn> conns;
  for (const std::string& path : sockets) {
    Conn c;
    c.path = path;
    c.name = base_name(path);
    conns.push_back(std::move(c));
  }

  int sel_inst = 0;
  std::size_t sel_worker = 0;
  int metric = 0;
  bool paused = false;

  Theme theme;
  theme.color = color;
  const Glyphs glyphs = make_glyphs(!ascii);

  g_quit = 0;
  struct sigaction sa{};
  sa.sa_handler = on_signal;
  sigemptyset(&sa.sa_mask);
  ::sigaction(SIGINT, &sa, nullptr);
  ::sigaction(SIGTERM, &sa, nullptr);
  ::sigaction(SIGHUP, &sa, nullptr);

  TermGuard term;
  std::string term_err;
  if (!term.enter(&term_err)) {
    std::fprintf(stderr, "watch: %s\n", term_err.c_str());
    return 2;
  }

  int last_cols = -1;
  int last_rows = -1;
  bool dirty = true;
  std::int64_t next_draw_ns = 0;
  std::int64_t next_retry_scan_ns = 0;
  std::string exe_path = self_exe_path();
  const FileStamp self_stamp = file_stamp(exe_path);

  // 重新部署后旧 watch 连上新 daemon 会报 build mismatch; 如果磁盘上的二进制
  // 已经换新, 恢复终端并原地 exec 新二进制, 保持同一终端/参数继续看新面板.
  // 磁盘文件没变 (比如从旧 build 目录启动) 时不 exec, 避免死循环.
  auto handle_build_mismatch = [&]() -> bool {
    bool mismatch = false;
    for (const Conn& c : conns) {
      if (c.build_mismatch) {
        mismatch = true;
        break;
      }
    }
    if (!mismatch) {
      return false;
    }
    const FileStamp now_stamp = file_stamp(exe_path);
    if (self_stamp.ok && now_stamp.ok &&
        !same_file_stamp(self_stamp, now_stamp)) {
      term.restore();
      std::vector<char*> av;
      av.reserve(static_cast<std::size_t>(argc) + 3);
      av.push_back(exe_path.data());
      static char kWatch[] = "watch";
      av.push_back(kWatch);
      for (int i = 0; i < argc; ++i) {
        av.push_back(argv[i]);
      }
      av.push_back(nullptr);
      ::execv(exe_path.c_str(), av.data());
      std::fprintf(stderr, "watch: re-exec %s: %s\n", exe_path.c_str(),
                   std::strerror(errno));
      return true;
    }
    for (Conn& c : conns) {
      c.build_mismatch = false;
    }
    return false;
  };

  while (g_quit == 0) {
    const std::int64_t now = ga::util::steady_ns();
    if (now >= next_retry_scan_ns) {
      for (Conn& c : conns) {
        if (c.fd < 0 && now >= c.next_retry_ns) {
          try_reconnect(&c, build, paused, chart_window_ns);
          dirty = true;
        }
      }
      next_retry_scan_ns = now + 100'000'000;
      if (handle_build_mismatch()) {
        return 1;
      }
    }

    std::vector<pollfd> pfds;
    std::vector<int> map;
    pfds.push_back(pollfd{STDIN_FILENO, POLLIN, 0});
    map.push_back(-1);
    for (std::size_t i = 0; i < conns.size(); ++i) {
      if (conns[i].fd >= 0) {
        pfds.push_back(pollfd{conns[i].fd, POLLIN, 0});
        map.push_back(static_cast<int>(i));
      }
    }
    int timeout = refresh_ms;
    for (const Conn& c : conns) {
      if (c.fd < 0) {
        timeout = std::min(timeout, 200);
        break;
      }
    }
    const int rc = ::poll(pfds.data(), pfds.size(), timeout);
    if (rc < 0 && errno != EINTR) {
      term.restore();
      std::fprintf(stderr, "watch: poll: %s\n", std::strerror(errno));
      return 1;
    }
    if (rc > 0 && (pfds[0].revents & POLLIN) != 0) {
      std::uint8_t keys[64];
      const ssize_t n = ::read(STDIN_FILENO, keys, sizeof(keys));
      if (n > 0) {
        for (ssize_t i = 0; i < n; ++i) {
          const std::uint8_t k = keys[i];
          if (k == 'q' || k == 'Q' || k == 3 || k == 4) {
            g_quit = 1;
            break;
          }
          if (k == 'p' || k == 'P') {
            paused = !paused;
            dirty = true;
            continue;
          }
          if (k == 'c') {
            metric = (metric + 1) % kMetricCount;
            dirty = true;
            continue;
          }
          if (k == 'C') {
            metric = (metric + kMetricCount - 1) % kMetricCount;
            dirty = true;
            continue;
          }
          if (k == 'r' || k == 'R') {
            reset_history(&conns);
            dirty = true;
            continue;
          }
          if (k == 'l') {
            sel_inst = (sel_inst + 1) % static_cast<int>(conns.size());
            sel_worker = 0;
            dirty = true;
            continue;
          }
          if (k == 'h') {
            sel_inst = (sel_inst + static_cast<int>(conns.size()) - 1) %
                       static_cast<int>(conns.size());
            sel_worker = 0;
            dirty = true;
            continue;
          }
          if (k == '\t') {
            sel_inst = (sel_inst + 1) % static_cast<int>(conns.size());
            sel_worker = 0;
            dirty = true;
            continue;
          }
          if (k == 0x1b && i + 2 < n && keys[i + 1] == '[') {
            const std::uint8_t code = keys[i + 2];
            if (code == 'Z') {
              sel_inst = (sel_inst + static_cast<int>(conns.size()) - 1) %
                         static_cast<int>(conns.size());
              sel_worker = 0;
              dirty = true;
              i += 2;
              continue;
            }
            if (code == 'C') {
              sel_inst = (sel_inst + 1) % static_cast<int>(conns.size());
              sel_worker = 0;
              dirty = true;
              i += 2;
              continue;
            }
            if (code == 'D') {
              sel_inst = (sel_inst + static_cast<int>(conns.size()) - 1) %
                         static_cast<int>(conns.size());
              sel_worker = 0;
              dirty = true;
              i += 2;
              continue;
            }
            if (code == 'A') {
              if (sel_worker > 0) {
                --sel_worker;
              }
              dirty = true;
              i += 2;
              continue;
            }
            if (code == 'B') {
              ++sel_worker;
              dirty = true;
              i += 2;
              continue;
            }
          }
          if (k >= '1' && k <= '8') {
            sel_worker = static_cast<std::size_t>(k - '1');
            dirty = true;
            continue;
          }
          if (k == 'j') {
            ++sel_worker;
            dirty = true;
            continue;
          }
          if (k == 'k') {
            if (sel_worker > 0) {
              --sel_worker;
            }
            dirty = true;
            continue;
          }
        }
      }
    }
    for (std::size_t k = 1; k < pfds.size(); ++k) {
      if (rc > 0 && pfds[k].revents != 0 && map[k] >= 0) {
        pump_conn(&conns[static_cast<std::size_t>(map[k])], build, paused,
                  chart_window_ns);
        dirty = true;
      }
    }
    if (handle_build_mismatch()) {
      return 1;
    }

    const std::int64_t after = ga::util::steady_ns();
    int cols = 0;
    int rows = 0;
    term_size(&cols, &rows);
    if (cols != last_cols || rows != last_rows) {
      last_cols = cols;
      last_rows = rows;
      dirty = true;
    }
    if (dirty || after >= next_draw_ns) {
      const std::size_t inst = static_cast<std::size_t>(sel_inst);
      if (conns[inst].have) {
        const std::size_t workers = conns[inst].snap.slots.size();
        if (workers > 0) {
          sel_worker %= workers;
        } else {
          sel_worker = 0;
        }
      }
      RenderCtx ctx;
      ctx.conns = &conns;
      ctx.sel_inst = static_cast<std::size_t>(sel_inst);
      ctx.sel_worker = sel_worker;
      ctx.metric = metric;
      ctx.paused = paused;
      ctx.refresh_ms = refresh_ms;
      ctx.chart_window_ns = chart_window_ns;
      ctx.cols = cols;
      ctx.rows = rows;
      ctx.now = after;
      ctx.th = theme;
      ctx.gl = glyphs;
      const std::vector<std::string> lines = render_tui(ctx);
      std::string frame = "\x1b[H";
      for (int r = 0; r < rows; ++r) {
        const std::string line =
            static_cast<std::size_t>(r) < lines.size()
                ? lines[static_cast<std::size_t>(r)]
                : std::string(static_cast<std::size_t>(cols), ' ');
        frame += line;
        if (r + 1 < rows) {
          frame += "\r\n";
        }
      }
      write_all(STDOUT_FILENO, frame.data(), frame.size());
      dirty = false;
      next_draw_ns = after + static_cast<std::int64_t>(refresh_ms) * 1'000'000;
    }
  }
  term.restore();
  return 0;
}

}  // namespace ga::watch
