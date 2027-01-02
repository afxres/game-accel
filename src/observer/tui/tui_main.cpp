#include <poll.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "observer/tui/tui_client.h"
#include "observer/tui/tui_render.h"
#include "util/clock.h"
#include "util/version.h"

namespace ga::tui {
namespace {

volatile sig_atomic_t g_quit = 0;

void on_signal(int /*sig*/) { g_quit = 1; }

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
  const auto row = [](const char* left, const char* right) {
    std::printf("  %-18s  %s\n", left, right);
  };
  std::printf("usage: ga-tui [options]\n");
  row("--url <url>", "ga-observer base URL (default http://127.0.0.1:8080;");
  row("", "host must be an IPv4/IPv6 literal or localhost)");
  row("--token <token>", "read-only API token (same as ga-observer --token)");
  row("--refresh-ms <ms>", "redraw and poll period in 100..5000 (default 500)");
  row("--chart-window <s>",
      "chart time window in 10..600 seconds (default 300)");
  row("--ascii", "use ASCII glyphs instead of UTF-8 box drawing");
  row("--once", "print one plain-text snapshot from observer and exit");
  row("--help, -h", "show this help");
  row("--version, -v", "print version, commit, build time");
}

struct Options {
  std::string url = "http://127.0.0.1:8080";
  std::string token;
  int refresh_ms = kDefaultRefreshMs;
  int chart_window_s = kDefaultChartWindowS;
  bool ascii = false;
  bool once = false;
};

bool parse_args(int argc, char** argv, Options* out, std::string* err) {
  Options o;
  for (int i = 0; i < argc; ++i) {
    const std::string a = argv[i];
    auto need = [&](const char* name) -> const char* {
      if (i + 1 >= argc) {
        *err = std::string(name) + " needs a value";
        return nullptr;
      }
      return argv[++i];
    };
    if (a == "--url") {
      const char* v = need("--url");
      if (v == nullptr) {
        return false;
      }
      o.url = v;
    } else if (a == "--token") {
      const char* v = need("--token");
      if (v == nullptr) {
        return false;
      }
      o.token = v;
    } else if (a == "--refresh-ms") {
      const char* v = need("--refresh-ms");
      if (v == nullptr) {
        return false;
      }
      char* end = nullptr;
      const long n = std::strtol(v, &end, 10);
      if (end == nullptr || *end != '\0' || n < kMinRefreshMs ||
          n > kMaxRefreshMs) {
        *err = "--refresh-ms must be in " + std::to_string(kMinRefreshMs) +
               ".." + std::to_string(kMaxRefreshMs);
        return false;
      }
      o.refresh_ms = static_cast<int>(n);
    } else if (a == "--chart-window") {
      const char* v = need("--chart-window");
      if (v == nullptr) {
        return false;
      }
      char* end = nullptr;
      const long n = std::strtol(v, &end, 10);
      if (end == nullptr || *end != '\0' || n < kMinChartWindowS ||
          n > kMaxChartWindowS) {
        *err = "--chart-window must be in " + std::to_string(kMinChartWindowS) +
               ".." + std::to_string(kMaxChartWindowS);
        return false;
      }
      o.chart_window_s = static_cast<int>(n);
    } else if (a == "--ascii") {
      o.ascii = true;
    } else if (a == "--once") {
      o.once = true;
    } else {
      *err = "unknown argument: " + a;
      return false;
    }
  }
  *out = std::move(o);
  return true;
}

std::int64_t steady_ms() {
  return static_cast<std::int64_t>(ga::util::steady_ns() / 1'000'000);
}

}  // namespace
}  // namespace ga::tui

int main(int argc, char** argv) {
  using namespace ga::tui;
  for (int i = 1; i < argc; ++i) {
    const std::string a = argv[i];
    if (a == "--help" || a == "-h") {
      usage();
      return 0;
    }
    if (a == "--version" || a == "-v") {
      ga::version::print_header("ga-tui");
      std::printf("protocol monitor/%u\n",
                  static_cast<unsigned>(ga::monitor::kProtoVersion));
      return 0;
    }
  }
  Options opts;
  std::string err;
  if (!parse_args(argc - 1, argv + 1, &opts, &err)) {
    std::fprintf(stderr, "ga-tui: %s\n", err.c_str());
    return 2;
  }
  ObserverUrl url;
  if (!parse_observer_url(opts.url, &url, &err)) {
    std::fprintf(stderr, "ga-tui: %s\n", err.c_str());
    return 2;
  }
  ObserverClient client(url, opts.token, GA_BUILD_ID);
  int history_s = 0;
  if (!client.check_meta(&history_s, &err)) {
    std::fprintf(stderr, "ga-tui: %s\n", err.c_str());
    return 2;
  }
  if (history_s > 0 && opts.chart_window_s > history_s) {
    opts.chart_window_s = std::max(kMinChartWindowS, history_s);
  }

  if (opts.once) {
    std::vector<Conn> conns;
    if (!client.poll(opts.chart_window_s, &conns, &err)) {
      std::fprintf(stderr, "ga-tui: %s\n", err.c_str());
      return 1;
    }
    for (const std::string& line : render_once_lines(conns)) {
      std::printf("%s\n", line.c_str());
    }
    return 0;
  }

  if (!::isatty(STDIN_FILENO) || !::isatty(STDOUT_FILENO)) {
    std::fprintf(stderr,
                 "ga-tui: interactive mode needs a tty (use --once for plain "
                 "text)\n");
    return 2;
  }

  bool ascii = opts.ascii;
  if (const char* env = std::getenv("GA_TUI_ASCII")) {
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

  std::vector<Conn> conns;
  std::string selected_id;
  std::size_t sel_idx = 0;
  std::size_t sel_worker = 0;
  std::unordered_map<std::string, std::size_t> worker_memory;
  bool pending_worker_resolve = true;
  int metric = 0;
  bool paused = false;
  SseSubscription sse;
  Theme theme;
  theme.color = color;
  const Glyphs glyphs = make_glyphs(!ascii);
  const std::int64_t chart_window_ns =
      static_cast<std::int64_t>(opts.chart_window_s) * 1'000'000'000LL;

  auto remembered_worker = [&](const std::string& id) {
    const auto it = worker_memory.find(id);
    return it == worker_memory.end() ? std::size_t{0} : it->second;
  };
  auto clamp_worker = [&]() {
    if (!conns.empty() && sel_idx < conns.size() && conns[sel_idx].have &&
        !conns[sel_idx].snap.slots.empty()) {
      sel_worker = std::min(sel_worker, conns[sel_idx].snap.slots.size() - 1);
      if (!selected_id.empty()) {
        worker_memory[selected_id] = sel_worker;
      }
    } else {
      sel_worker = 0;
    }
  };
  auto resolve_selection = [&]() {
    if (conns.empty()) {
      sel_idx = 0;
      selected_id.clear();
      sel_worker = 0;
      pending_worker_resolve = true;
      return;
    }
    if (!selected_id.empty()) {
      for (std::size_t i = 0; i < conns.size(); ++i) {
        if (conns[i].path == selected_id) {
          sel_idx = i;
          break;
        }
      }
    }
    if (sel_idx >= conns.size()) {
      sel_idx = conns.size() - 1;
    }
    if (conns[sel_idx].path != selected_id) {
      selected_id = conns[sel_idx].path;
      pending_worker_resolve = true;
    }
    if (!conns[sel_idx].have || conns[sel_idx].snap.slots.empty()) {
      pending_worker_resolve = true;
      clamp_worker();
      return;
    }
    if (pending_worker_resolve) {
      sel_worker = resolve_active_worker(conns[sel_idx].snap.slots,
                                         remembered_worker(selected_id));
      worker_memory[selected_id] = sel_worker;
      pending_worker_resolve = false;
      return;
    }
    clamp_worker();
  };
  auto cycle_instance = [&](int delta) {
    if (conns.empty()) {
      return;
    }
    const int n = static_cast<int>(conns.size());
    const int cur = static_cast<int>(sel_idx);
    const int next = ((cur + delta) % n + n) % n;
    sel_idx = static_cast<std::size_t>(next);
    selected_id.clear();
    pending_worker_resolve = true;
    resolve_selection();
  };

  g_quit = 0;
  struct sigaction sa{};
  sa.sa_handler = on_signal;
  sigemptyset(&sa.sa_mask);
  ::sigaction(SIGINT, &sa, nullptr);
  ::sigaction(SIGTERM, &sa, nullptr);
  ::sigaction(SIGHUP, &sa, nullptr);

  TermGuard term;
  if (!term.enter(&err)) {
    std::fprintf(stderr, "ga-tui: %s\n", err.c_str());
    return 2;
  }

  std::int64_t next_sync_ms = 0;
  std::string sync_err;
  int last_cols = -1;
  int last_rows = -1;
  while (g_quit == 0) {
    if (!paused && steady_ms() >= next_sync_ms) {
      const bool ok = client.poll(opts.chart_window_s, &conns, &sync_err);
      if (!ok) {
        for (Conn& c : conns) {
          c.fd = -1;
          if (c.err.empty()) {
            c.err = sync_err;
          }
        }
      }
      resolve_selection();
      next_sync_ms = steady_ms() + opts.refresh_ms;
    }

    std::string remote_id;
    if (!conns.empty() && sel_idx < conns.size() && conns[sel_idx].remote) {
      remote_id = conns[sel_idx].path;
    }
    sse.set_target(url, opts.token, remote_id, steady_ms());
    sse.tick(steady_ms());

    std::vector<pollfd> pfds;
    pfds.push_back(pollfd{STDIN_FILENO, POLLIN, 0});
    if (sse.fd() >= 0) {
      pfds.push_back(pollfd{sse.fd(), POLLIN, 0});
    }
    const int rc = ::poll(pfds.data(), pfds.size(), opts.refresh_ms);
    if (rc < 0 && errno != EINTR) {
      term.restore();
      std::fprintf(stderr, "ga-tui: poll: %s\n", std::strerror(errno));
      return 1;
    }
    if (sse.fd() >= 0 && pfds.size() >= 2 && pfds[1].revents != 0) {
      sse.pump();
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
            if (!paused) {
              next_sync_ms = 0;
            }
            continue;
          }
          if (k == 'c') {
            metric = (metric + 1) % kMetricCount;
            continue;
          }
          if (k == 'C') {
            metric = (metric + kMetricCount - 1) % kMetricCount;
            continue;
          }
          if (k == 'r' || k == 'R') {
            for (Conn& c : conns) {
              for (auto& h : c.history) {
                h.clear();
              }
            }
            next_sync_ms = 0;
            continue;
          }
          if (k == 'l' || k == '\t') {
            cycle_instance(1);
            continue;
          }
          if (k == 'h') {
            cycle_instance(-1);
            continue;
          }
          if (k == 0x1b && i + 2 < n && keys[i + 1] == '[') {
            const std::uint8_t code = keys[i + 2];
            if (code == 'Z') {
              cycle_instance(-1);
              i += 2;
              continue;
            }
            if (code == 'C') {
              cycle_instance(1);
              i += 2;
              continue;
            }
            if (code == 'D') {
              cycle_instance(-1);
              i += 2;
              continue;
            }
            if (code == 'A') {
              if (sel_worker > 0) {
                --sel_worker;
              }
              clamp_worker();
              i += 2;
              continue;
            }
            if (code == 'B') {
              ++sel_worker;
              clamp_worker();
              i += 2;
              continue;
            }
          }
          if (k >= '1' && k <= '8') {
            sel_worker = static_cast<std::size_t>(k - '1');
            clamp_worker();
            continue;
          }
          if (k == 'j') {
            ++sel_worker;
            clamp_worker();
            continue;
          }
          if (k == 'k') {
            if (sel_worker > 0) {
              --sel_worker;
            }
            clamp_worker();
            continue;
          }
        }
      }
    }
    if (g_quit != 0) {
      break;
    }

    int cols = 0;
    int rows = 0;
    term_size(&cols, &rows);
    if (cols != last_cols || rows != last_rows) {
      last_cols = cols;
      last_rows = rows;
    }
    Conn placeholder;
    placeholder.name = "(no instances)";
    placeholder.fd = 1;
    placeholder.err = sync_err.empty() ? "waiting for instances" : sync_err;
    std::vector<Conn> placeholder_vec;
    placeholder_vec.push_back(std::move(placeholder));
    std::vector<Conn>* display = &conns;
    std::size_t render_sel = 0;
    if (conns.empty()) {
      display = &placeholder_vec;
    } else {
      render_sel = std::min(sel_idx, conns.size() - 1);
    }
    RenderCtx ctx;
    ctx.conns = display;
    ctx.sel_inst = render_sel;
    ctx.sel_worker = sel_worker;
    ctx.metric = metric;
    ctx.paused = paused;
    ctx.refresh_ms = opts.refresh_ms;
    ctx.chart_window_ns = chart_window_ns;
    ctx.cols = cols;
    ctx.rows = rows;
    ctx.now = static_cast<std::int64_t>(ga::util::wall_ns());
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
  }
  term.restore();
  return 0;
}
