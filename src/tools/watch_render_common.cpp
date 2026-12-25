#include <algorithm>
#include <cmath>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <string>
#include <string_view>
#include <vector>

#include "tools/format.h"
#include "tools/watch_render_internal.h"

namespace ga::watch {

int text_cols(std::string_view s) {
  int n = 0;
  for (const unsigned char c : s) {
    if ((c & 0xC0) != 0x80) {
      ++n;
    }
  }
  return n;
}

std::size_t utf8_char_len(unsigned char c) {
  if (c < 0x80) {
    return 1;
  }
  if ((c >> 5) == 0x6) {
    return 2;
  }
  if ((c >> 4) == 0xE) {
    return 3;
  }
  if ((c >> 3) == 0x1E) {
    return 4;
  }
  return 1;
}

std::string_view clip_cols(std::string_view s, int max_cols) {
  if (max_cols <= 0 || s.empty()) {
    return {};
  }
  int cols = 0;
  std::size_t i = 0;
  while (i < s.size()) {
    const std::size_t len =
        std::min(utf8_char_len(static_cast<unsigned char>(s[i])), s.size() - i);
    if (cols + 1 > max_cols) {
      break;
    }
    cols += 1;
    i += len;
  }
  return s.substr(0, i);
}

std::string clip_string(const std::string& s, int max_cols) {
  const std::string_view v = clip_cols(s, max_cols);
  return std::string(v.begin(), v.end());
}

Glyphs make_glyphs(bool utf8) {
  Glyphs g;
  g.utf8 = utf8;
  if (!utf8) {
    g.tl = "+";
    g.tr = "+";
    g.bl = "+";
    g.br = "+";
    g.h = "-";
    g.v = "|";
    g.lt = "+";
    g.rt = "+";
    g.dot = "*";
    g.ring = "o";
    g.arrow = ">";
    g.accent = "|";
    g.pause = "#";
    g.bar_full = "#";
    g.bar_empty = ".";
    g.partial[0] = " ";
    for (int i = 1; i < 8; ++i) {
      g.partial[i] = "+";
    }
    g.partial[8] = "#";
    g.guide = "-";
    g.axis_v = "|";
    g.bullet = "-";
    g.ellipsis = "~";
    g.pm = "+-";
    g.times = "x";
    g.sigma = "sig";
  }
  return g;
}

void put(UiLine* l, std::string_view text, int width, bool right, int fg,
         int bg, bool bold) {
  const std::string_view t = clip_cols(text, width);
  const int tw = text_cols(t);
  const int pad = std::max(0, width - tw);
  if (right) {
    l->repeat(" ", pad, fg, bg);
    l->add(t, fg, bg, bold);
  } else {
    l->add(t, fg, bg, bold);
    l->repeat(" ", pad, fg, bg);
  }
}

void panel_top(std::vector<std::string>* out, const Theme& th, const Glyphs& gl,
               int cols, const std::string& title, const std::string& right) {
  const int mid_w = std::max(0, cols - 4);
  const int rw =
      right.empty() ? 0
                    : std::min(text_cols(right), std::max(0, (mid_w - 10) / 2));
  UiLine mid(mid_w, th.panel, th.color);
  mid.add(gl.h, th.border, th.panel);
  mid.add(" ", th.text, th.panel);
  const int title_avail = mid_w - 2 - 1 - (rw > 0 ? rw + 4 : 0);
  if (title_avail > 0) {
    mid.add(clip_cols(title, title_avail), th.accent, th.panel, true);
  }
  mid.add(" ", th.text, th.panel);
  if (rw > 0 && mid.remaining() >= rw + 3) {
    mid.repeat(gl.h, mid.remaining() - rw - 3, th.border, th.panel);
    mid.add(" ", th.text, th.panel);
    mid.add(clip_cols(right, rw), th.muted, th.panel);
    mid.add(" ", th.text, th.panel);
    mid.add(gl.h, th.border, th.panel);
  } else {
    mid.repeat(gl.h, mid.remaining(), th.border, th.panel);
  }
  const std::string m = mid.finish(th.text, th.panel, gl.h);
  UiLine row(cols, th.bg, th.color);
  row.add(" ", th.text, th.bg);
  row.add(gl.tl, th.border, th.panel);
  row.raw(m, mid_w);
  row.add(gl.tr, th.border, th.panel);
  row.add(" ", th.text, th.bg);
  out->push_back(row.finish(th.text, th.bg));
}

void panel_rule(std::vector<std::string>* out, const Theme& th,
                const Glyphs& gl, int cols) {
  UiLine row(cols, th.bg, th.color);
  row.add(" ", th.text, th.bg);
  row.add(gl.lt, th.border, th.panel);
  row.repeat(gl.h, cols - 4, th.border, th.panel);
  row.add(gl.rt, th.border, th.panel);
  row.add(" ", th.text, th.bg);
  out->push_back(row.finish(th.text, th.bg));
}

void panel_bottom(std::vector<std::string>* out, const Theme& th,
                  const Glyphs& gl, int cols) {
  UiLine row(cols, th.bg, th.color);
  row.add(" ", th.text, th.bg);
  row.add(gl.bl, th.border, th.panel);
  row.repeat(gl.h, std::max(0, cols - 4), th.border, th.panel);
  row.add(gl.br, th.border, th.panel);
  row.add(" ", th.text, th.bg);
  out->push_back(row.finish(th.text, th.bg));
}

std::string wrap_inner(UiLine* content, int cols, const Theme& th,
                       const Glyphs& gl, int inner) {
  const std::string c = content->finish(th.text, th.panel);
  UiLine row(cols, th.bg, th.color);
  row.add(" ", th.text, th.bg);
  row.add(gl.v, th.border, th.panel);
  row.add(" ", th.text, th.panel);
  row.raw(c, inner);
  row.add(" ", th.text, th.panel);
  row.add(gl.v, th.border, th.panel);
  row.add(" ", th.text, th.bg);
  return row.finish(th.text, th.bg);
}

// ── 数值格式 ────────────────────────────────────────────────────────────────

std::string fmt_rate_short(double mbps) {
  char buf[24];
  if (!(mbps > 0.0)) {
    return "0";
  }
  if (mbps >= 10.0) {
    std::snprintf(buf, sizeof(buf), "%.1fM", mbps);
  } else if (mbps >= 1.0) {
    std::snprintf(buf, sizeof(buf), "%.2fM", mbps);
  } else if (mbps >= 0.001) {
    std::snprintf(buf, sizeof(buf), "%.0fK", mbps * 1000.0);
  } else {
    std::snprintf(buf, sizeof(buf), "%.0f", mbps * 1000.0);
  }
  return buf;
}

std::string fmt_rate_long(double mbps) {
  char buf[32];
  if (!(mbps > 0.0)) {
    return "0.00 Kbps";
  }
  if (mbps >= 1.0) {
    std::snprintf(buf, sizeof(buf), "%.2f Mbps", mbps);
  } else {
    std::snprintf(buf, sizeof(buf), "%.2f Kbps", mbps * 1000.0);
  }
  return buf;
}

std::string fmt_rtt_short(double ms) {
  char buf[24];
  if (!(ms >= 0.0)) {
    return "-";
  }
  if (ms >= 10.0) {
    std::snprintf(buf, sizeof(buf), "%.0fms", ms);
  } else {
    std::snprintf(buf, sizeof(buf), "%.1fms", ms);
  }
  return buf;
}

std::string fmt_rtt_long(double ms) {
  char buf[24];
  if (!(ms >= 0.0)) {
    return "-";
  }
  if (ms >= 10.0) {
    std::snprintf(buf, sizeof(buf), "%.0f ms", ms);
  } else if (ms >= 1.0) {
    std::snprintf(buf, sizeof(buf), "%.1f ms", ms);
  } else {
    std::snprintf(buf, sizeof(buf), "%.2f ms", ms);
  }
  return buf;
}

std::string fmt_pct(double pct) {
  char buf[24];
  if (!(pct >= 0.0)) {
    return "-";
  }
  std::snprintf(buf, sizeof(buf), "%.1f%%", pct);
  return buf;
}

std::string fmt_count(std::uint64_t n) {
  char buf[24];
  if (n < 1000) {
    std::snprintf(buf, sizeof(buf), "%llu", static_cast<unsigned long long>(n));
  } else if (n < 10000) {
    std::snprintf(buf, sizeof(buf), "%.1fk", static_cast<double>(n) / 1000.0);
  } else if (n < 1000000) {
    std::snprintf(buf, sizeof(buf), "%.0fk", static_cast<double>(n) / 1000.0);
  } else {
    std::snprintf(buf, sizeof(buf), "%.2fM",
                  static_cast<double>(n) / 1000000.0);
  }
  return buf;
}

std::string fmt_bytes_short(std::uint64_t bytes) {
  char buf[24];
  if (bytes >= 1024ULL * 1024ULL * 1024ULL) {
    std::snprintf(buf, sizeof(buf), "%.1fG",
                  static_cast<double>(bytes) / (1024.0 * 1024.0 * 1024.0));
  } else if (bytes >= 1024ULL * 1024ULL) {
    std::snprintf(buf, sizeof(buf), "%.1fM",
                  static_cast<double>(bytes) / (1024.0 * 1024.0));
  } else if (bytes >= 1024ULL) {
    std::snprintf(buf, sizeof(buf), "%.0fK",
                  static_cast<double>(bytes) / 1024.0);
  } else {
    std::snprintf(buf, sizeof(buf), "%llu",
                  static_cast<unsigned long long>(bytes));
  }
  return buf;
}

// 累计 IP 字节: 统一走 ga::fmt::bytes, 与周期日志 vol 同口径.
std::string fmt_volume(std::uint64_t bytes) {
  char buf[24];
  ga::fmt::bytes(bytes, buf, sizeof(buf));
  return buf;
}

std::string fmt_uptime(std::int64_t ns) {
  if (ns < 0) {
    ns = 0;
  }
  const long long secs = static_cast<long long>(ns / 1'000'000'000);
  char buf[32];
  std::snprintf(buf, sizeof(buf), "%02lld:%02lld:%02lld", secs / 3600,
                (secs / 60) % 60, secs % 60);
  return buf;
}

std::string local_hms() {
  const std::time_t t = std::time(nullptr);
  std::tm tm{};
  localtime_r(&t, &tm);
  char buf[16];
  std::strftime(buf, sizeof(buf), "%H:%M:%S", &tm);
  return buf;
}

// ── 指标定义 ────────────────────────────────────────────────────────────────

const char* const kMetricNames[] = {
    "link + TX/RX (Mbps)",  "TCP budget (Mbps)", "TX throughput (Mbps)",
    "RX throughput (Mbps)", "RTT (ms)",          "loss (%)",
};

double metric_value(const ChartSample& s, int metric) {
  switch (metric) {
    case 0:
      return s.link_mbps;
    case 1:
      return s.tcp_mbps;
    case 2:
      return s.up_mbps;
    case 3:
      return s.down_mbps;
    case 4:
      return s.rtt_ms;
    case 5:
      return s.loss_pct;
    default:
      return 0.0;
  }
}

int metric_color(int metric, const Theme& th) {
  switch (metric) {
    case 0:
      return th.accent;
    case 1:
      return th.good;
    case 2:
      return th.blue;
    case 3:
      return th.purple;
    case 4:
      return th.warn;
    default:
      return th.bad;
  }
}

double nice_ceiling(double v) {
  if (!(v > 0.0) || !std::isfinite(v)) {
    return 1.0;
  }
  static const double kSteps[] = {1.0, 1.2, 1.5, 2.0, 2.5, 3.0,
                                  4.0, 5.0, 6.0, 8.0, 10.0};
  const double exp = std::floor(std::log10(v));
  const double base = std::pow(10.0, exp);
  const double f = v / base;
  for (const double s : kSteps) {
    if (f <= s + 1e-9) {
      return s * base;
    }
  }
  return 10.0 * base;
}

std::size_t slot_count(const Conn& c) {
  return c.have && !c.snap.slots.empty() ? c.snap.slots.size() : 1;
}

int active_slots(const Conn& c) {
  if (!c.have) {
    return 0;
  }
  int n = 0;
  for (const auto& s : c.snap.slots) {
    if (s.active != 0) {
      ++n;
    }
  }
  return n;
}

std::size_t display_slot(const Conn& c, bool selected, std::size_t sel_worker) {
  if (!c.have || c.snap.slots.empty()) {
    return 0;
  }
  if (selected && sel_worker < c.snap.slots.size()) {
    return sel_worker;
  }
  for (std::size_t i = 0; i < c.snap.slots.size(); ++i) {
    if (c.snap.slots[i].active != 0) {
      return i;
    }
  }
  return 0;
}

int rtt_color(double rtt_ms, double thr_ms, const Theme& th) {
  if (!(rtt_ms >= 0.0)) {
    return th.muted;
  }
  if (thr_ms > 0.0) {
    if (rtt_ms >= thr_ms) {
      return th.bad;
    }
    if (rtt_ms >= thr_ms * 0.75) {
      return th.warn;
    }
  }
  return th.good;
}

int loss_color(double pct, const Theme& th) {
  if (!(pct >= 0.0)) {
    return th.muted;
  }
  if (pct >= 10.0) {
    return th.bad;
  }
  if (pct >= 3.0) {
    return th.warn;
  }
  return pct > 0.05 ? th.text : th.good;
}

double link_window_loss(const monitor::SlotSnapshot& s) {
  return s.loss_pct >= 0.0 ? s.loss_pct : s.hbloss_pct;
}

// ── 顶部栏 ──────────────────────────────────────────────────────────────────

}  // namespace ga::watch
