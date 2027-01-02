#include <algorithm>
#include <cmath>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <iterator>
#include <string>
#include <string_view>
#include <vector>

#include "observer/tui/tui_render_internal.h"
#include "tools/format.h"

namespace ga::tui {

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

Styles make_styles(const Theme& th) {
  Styles s;
  s.title = {th.accent, true};
  s.subtitle = {th.muted, false};
  s.header = {th.muted, true};
  s.label = {th.muted, false};
  s.primary = {th.bright, true};
  s.primary_soft = {th.bright, false};
  s.value = {th.text, false};
  s.value_strong = {th.text, true};
  s.secondary = {th.muted, false};
  s.placeholder = {th.muted, false};
  s.good = {th.good, false};
  s.good_strong = {th.good, true};
  s.warn = {th.warn, false};
  s.warn_strong = {th.warn, true};
  s.bad = {th.bad, false};
  s.bad_strong = {th.bad, true};
  s.accent = {th.accent, false};
  s.accent_strong = {th.accent, true};
  s.blue = {th.blue, false};
  s.blue_strong = {th.blue, true};
  s.purple = {th.purple, false};
  s.purple_strong = {th.purple, true};
  s.axis = {th.axis, false};
  s.grid = {th.grid, false};
  s.border = {th.border, false};
  return s;
}

UiLine::UiLine(int width, bool color)
    : width_(std::max(0, width)), color_(color) {}

int UiLine::used() const { return col_; }

int UiLine::remaining() const { return width_ - col_; }

void UiLine::add(std::string_view text, int fg, int bg, bool bold) {
  if (col_ >= width_ || text.empty()) {
    return;
  }
  const std::string_view t = clip_cols(text, width_ - col_);
  emit(fg, bg, bold);
  out_.append(t.data(), t.size());
  col_ += text_cols(t);
}

void UiLine::add(std::string_view text, Style st, int bg) {
  add(text, st.fg, bg, st.bold);
}

void UiLine::addf(Style st, int bg, const char* fmt, ...) {
  char buf[512];
  va_list ap;
  va_start(ap, fmt);
  std::vsnprintf(buf, sizeof(buf), fmt, ap);
  va_end(ap);
  add(buf, st, bg);
}

void UiLine::repeat(std::string_view glyph, int n, int fg, int bg, bool bold) {
  if (n <= 0 || glyph.empty() || col_ >= width_) {
    return;
  }
  const int gw = std::max(1, text_cols(glyph));
  const int fit = (width_ - col_) / gw;
  n = std::min(n, fit);
  if (n <= 0) {
    return;
  }
  emit(fg, bg, bold);
  for (int i = 0; i < n; ++i) {
    out_.append(glyph.data(), glyph.size());
  }
  col_ += n * gw;
}

void UiLine::repeat(std::string_view glyph, int n, Style st, int bg) {
  repeat(glyph, n, st.fg, bg, st.bold);
}

void UiLine::raw(const std::string& pre, int vis) {
  if (vis <= 0 || col_ + vis > width_) {
    return;
  }
  out_ += pre;
  col_ += vis;
}

void UiLine::pad(int fg, int bg, std::string_view fill) {
  if (col_ < width_) {
    repeat(fill, width_ - col_, fg, bg);
  }
}

std::string UiLine::finish(int fg, int bg, std::string_view fill) {
  pad(fg, bg, fill);
  if (color_) {
    out_ += "\x1b[0m";
  }
  return std::move(out_);
}

std::string UiLine::finish(Style st, int bg, std::string_view fill) {
  return finish(st.fg, bg, fill);
}

void UiLine::emit(int fg, int bg, bool bold) {
  if (!color_) {
    return;
  }
  char buf[48];
  std::snprintf(buf, sizeof(buf), "\x1b[0;38;5;%d;48;5;%dm", fg, bg);
  out_ += buf;
  if (bold) {
    out_ += "\x1b[1m";
  }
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

void put(UiLine* l, std::string_view text, int width, bool right, Style st,
         int bg) {
  put(l, text, width, right, st.fg, bg, st.bold);
}

void panel_top_parts(std::vector<std::string>* out, const Theme& th,
                     const Glyphs& gl, int cols, const std::string& title,
                     const std::vector<PanelSpan>& right, bool all_bold) {
  const Styles st = make_styles(th);
  const auto maybe_bold = [all_bold](Style s) {
    return all_bold ? with_bold(s, true) : s;
  };
  // 强制整行粗体时保留右侧灰色副标题的弱强调 (如 CHART 的 collecting
  // samples...).
  const auto maybe_bold_part = [&](Style s) {
    if (all_bold && s.fg == st.subtitle.fg && s.bold == st.subtitle.bold) {
      return s;
    }
    return maybe_bold(s);
  };
  const int mid_w = std::max(0, cols - 4);
  int desired = 0;
  for (const PanelSpan& part : right) {
    desired += text_cols(part.text);
  }
  int rw = 0;
  if (desired > 0) {
    const int title_full = text_cols(title);
    const int with_title = mid_w - 7 - title_full;
    const int cap =
        with_title >= 0 ? with_title : std::max(0, (mid_w - 10) / 2);
    rw = std::min(desired, cap);
  }
  UiLine mid(mid_w, th.color);
  mid.add(gl.h, maybe_bold(st.border), th.panel);
  mid.add(" ", maybe_bold(st.value), th.panel);
  const int title_avail = mid_w - 2 - 1 - (rw > 0 ? rw + 4 : 0);
  if (title_avail > 0) {
    mid.add(clip_cols(title, title_avail), maybe_bold(st.title), th.panel);
  }
  mid.add(" ", maybe_bold(st.value), th.panel);
  if (rw > 0 && mid.remaining() >= rw + 3) {
    mid.repeat(gl.h, mid.remaining() - rw - 3, maybe_bold(st.border), th.panel);
    mid.add(" ", maybe_bold(st.value), th.panel);
    int left = rw;
    for (const PanelSpan& part : right) {
      if (left <= 0) {
        break;
      }
      const std::string_view t = clip_cols(part.text, left);
      if (t.empty()) {
        break;
      }
      const int tw = text_cols(t);
      mid.add(t, maybe_bold_part(part.style), th.panel);
      left -= tw;
    }
    mid.add(" ", maybe_bold(st.value), th.panel);
    mid.add(gl.h, maybe_bold(st.border), th.panel);
  } else {
    mid.repeat(gl.h, mid.remaining(), maybe_bold(st.border), th.panel);
  }
  const std::string m = mid.finish(maybe_bold(st.value), th.panel, gl.h);
  UiLine row(cols, th.color);
  row.add(" ", maybe_bold(st.value), th.bg);
  row.add(gl.tl, maybe_bold(st.border), th.panel);
  row.raw(m, mid_w);
  row.add(gl.tr, maybe_bold(st.border), th.panel);
  row.add(" ", maybe_bold(st.value), th.bg);
  out->push_back(row.finish(maybe_bold(st.value), th.bg));
}

void panel_top(std::vector<std::string>* out, const Theme& th, const Glyphs& gl,
               int cols, const std::string& title, const std::string& right) {
  std::vector<PanelSpan> parts;
  if (!right.empty()) {
    parts.push_back({right, make_styles(th).subtitle});
  }
  panel_top_parts(out, th, gl, cols, title, parts);
}

void panel_rule(std::vector<std::string>* out, const Theme& th,
                const Glyphs& gl, int cols) {
  const Styles st = make_styles(th);
  UiLine row(cols, th.color);
  row.add(" ", st.value, th.bg);
  row.add(gl.lt, st.border, th.panel);
  row.repeat(gl.h, cols - 4, st.border, th.panel);
  row.add(gl.rt, st.border, th.panel);
  row.add(" ", st.value, th.bg);
  out->push_back(row.finish(st.value, th.bg));
}

void panel_bottom(std::vector<std::string>* out, const Theme& th,
                  const Glyphs& gl, int cols) {
  const Styles st = make_styles(th);
  UiLine row(cols, th.color);
  row.add(" ", st.value, th.bg);
  row.add(gl.bl, st.border, th.panel);
  row.repeat(gl.h, std::max(0, cols - 4), st.border, th.panel);
  row.add(gl.br, st.border, th.panel);
  row.add(" ", st.value, th.bg);
  out->push_back(row.finish(st.value, th.bg));
}

std::string wrap_inner(UiLine* content, int cols, const Theme& th,
                       const Glyphs& gl, int inner) {
  const Styles st = make_styles(th);
  const std::string c = content->finish(st.value, th.panel);
  UiLine row(cols, th.color);
  row.add(" ", st.value, th.bg);
  row.add(gl.v, st.border, th.panel);
  row.add(" ", st.value, th.panel);
  row.raw(c, inner);
  row.add(" ", st.value, th.panel);
  row.add(gl.v, st.border, th.panel);
  row.add(" ", st.value, th.bg);
  return row.finish(st.value, th.bg);
}

// ── 数值格式 ────────────────────────────────────────────────────────────────

std::string fmt_rate_short(double mbps) {
  char buf[24];
  if (!(mbps > 0.0)) {
    return "0";
  }
  if (mbps >= 999.95) {
    // 接近/超过 1000 Mbps 用 G/T 兜底, 避免 1000.0M 撑破宽度 6.
    double v = mbps / 1000.0;
    const char* unit = "G";
    if (v >= 1000.0) {
      v /= 1000.0;
      unit = "T";
    }
    if (v >= 999.95) {
      std::snprintf(buf, sizeof(buf), "%.0f%s", v, unit);
    } else {
      std::snprintf(buf, sizeof(buf), "%.1f%s", v, unit);
    }
    return buf;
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

std::string fmt_cpu_pct(double pct) {
  char buf[24];
  if (!(pct >= 0.0)) {
    return "-";
  }
  if (pct < 999.95) {
    std::snprintf(buf, sizeof(buf), "%.1f%%", pct);
  } else {
    std::snprintf(buf, sizeof(buf), "%.0f%%", pct);
  }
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
  if (bytes < 1024ULL) {
    std::snprintf(buf, sizeof(buf), "%llu",
                  static_cast<unsigned long long>(bytes));
    return buf;
  }
  if (bytes < 1024ULL * 1024ULL) {
    std::snprintf(buf, sizeof(buf), "%.0fK",
                  static_cast<double>(bytes) / 1024.0);
    return buf;
  }
  // M/G/T/P 自动缩放; 接近下一档时改整数, 避免 1000.0M 这类 7 字符
  // 撑破 OVERVIEW 的 6 列宽度.
  static const char kUnits[] = {'M', 'G', 'T', 'P'};
  double v = static_cast<double>(bytes) / (1024.0 * 1024.0);
  std::size_t unit = 0;
  while (v >= 1024.0 && unit + 1 < sizeof(kUnits)) {
    v /= 1024.0;
    ++unit;
  }
  if (v >= 999.95) {
    std::snprintf(buf, sizeof(buf), "%.0f%c", v, kUnits[unit]);
  } else {
    std::snprintf(buf, sizeof(buf), "%.1f%c", v, kUnits[unit]);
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
    "link + TX/RX (Mbps)",
    "budgets (Mbps)",
    "loss (%)",
    "RTT (ms)",
};

namespace {

double max_valid_loss(double a, double b, double c) {
  double out = -1.0;
  for (const double v : {a, b, c}) {
    if (std::isfinite(v) && v >= 0.0) {
      out = std::max(out, v);
    }
  }
  return out;
}

}  // namespace

double metric_value(const ChartSample& s, int metric) {
  switch (metric) {
    case 0:
      return s.link_mbps;
    case 1:
      return s.tcp_mbps;
    case 2:
      return max_valid_loss(s.ploss_pct, s.closs_pct, s.hbloss_pct);
    case 3:
      return s.rtt_ms;
    default:
      return 0.0;
  }
}

Style metric_style(int metric, const Styles& st) {
  switch (metric) {
    case 0:
      return st.accent_strong;
    case 1:
      return st.good_strong;
    case 2:
      return st.bad_strong;
    default:
      return st.warn_strong;
  }
}

void append_chart_sample(std::deque<ChartSample>* h, const ChartSample& cs,
                         std::int64_t window_ns) {
  if (window_ns > 0 && !h->empty() && cs.t_ns - h->back().t_ns > window_ns) {
    // 重连/长时间无快照: 旧样本已全在窗外, 别再把它们留成折线锚点.
    h->clear();
  }
  h->push_back(cs);
  if (window_ns <= 0) {
    return;
  }
  const std::int64_t cutoff = cs.t_ns - window_ns;
  // h[0] 是窗口左缘之外的锚点; 只有 h[1] 也已落在窗口外时 h[0] 才过期.
  while (h->size() >= 2 && (*h)[1].t_ns <= cutoff) {
    h->pop_front();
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
  constexpr std::size_t n = std::size(kSteps);
  for (std::size_t i = 0; i + 1 < n; ++i) {
    if (f <= kSteps[i] + 1e-9) {
      return kSteps[i] * base;
    }
  }
  return kSteps[n - 1] * base;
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

std::size_t resolve_active_worker(
    const std::vector<monitor::SlotSnapshot>& slots, std::size_t preferred) {
  if (slots.empty()) {
    return 0;
  }
  if (preferred < slots.size() && slots[preferred].active != 0) {
    return preferred;
  }
  for (std::size_t i = 0; i < slots.size(); ++i) {
    if (slots[i].active != 0) {
      return i;
    }
  }
  return preferred < slots.size() ? preferred : 0;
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

Style rtt_style(double rtt_ms, double thr_ms, const Styles& st) {
  if (!(rtt_ms >= 0.0)) {
    return st.placeholder;
  }
  if (thr_ms > 0.0) {
    if (rtt_ms >= thr_ms) {
      return st.bad;
    }
    if (rtt_ms >= thr_ms * 0.75) {
      return st.warn;
    }
  }
  return st.good;
}

Style loss_style(double pct, const Styles& st) {
  if (!(pct >= 0.0)) {
    return st.placeholder;
  }
  if (pct >= 10.0) {
    return st.bad;
  }
  if (pct >= 3.0) {
    return st.warn;
  }
  return pct > 0.05 ? st.value : st.good;
}

// ── 顶部栏 ──────────────────────────────────────────────────────────────────

}  // namespace ga::tui
