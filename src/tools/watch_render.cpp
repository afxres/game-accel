#include "tools/watch_render.h"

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

namespace ga::watch {

// ── 文本宽度 / 样式 / 行缓冲 ────────────────────────────────────────────────

int text_cols(std::string_view s) {
  int n = 0;
  for (const unsigned char c : s) {
    if ((c & 0xC0) != 0x80) {
      ++n;
    }
  }
  return n;
}

namespace {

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

}  // namespace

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
  }
  return g;
}

namespace {

class UiLine {
 public:
  UiLine(int width, int bg, bool color)
      : width_(std::max(0, width)), bg_(bg), color_(color) {}

  int used() const { return col_; }
  int remaining() const { return width_ - col_; }

  void add(std::string_view text, int fg, int bg, bool bold = false) {
    if (col_ >= width_ || text.empty()) {
      return;
    }
    const std::string_view t = clip_cols(text, width_ - col_);
    if (t.empty()) {
      return;
    }
    emit(fg, bg, bold);
    out_.append(t.data(), t.size());
    col_ += text_cols(t);
  }

  void addf(int fg, int bg, bool bold, const char* fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    add(buf, fg, bg, bold);
  }

  void repeat(std::string_view glyph, int n, int fg, int bg,
              bool bold = false) {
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

  // 追加已带样式的片段; vis 为该片段的可见列宽.
  void raw(const std::string& pre, int vis) {
    if (vis <= 0 || col_ + vis > width_) {
      return;
    }
    out_ += pre;
    col_ += vis;
  }

  void pad(int fg, int bg, std::string_view fill = " ") {
    if (col_ < width_) {
      repeat(fill, width_ - col_, fg, bg);
    }
  }

  std::string finish(int fg, int bg, std::string_view fill = " ") {
    pad(fg, bg, fill);
    if (color_) {
      out_ += "\x1b[0m";
    }
    return std::move(out_);
  }

 private:
  void emit(int fg, int bg, bool bold) {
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

  int width_;
  int bg_;
  bool color_;
  int col_ = 0;
  std::string out_;
};

void put(UiLine* l, std::string_view text, int width, bool right, int fg,
         int bg, bool bold = false) {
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

template <typename Fn>
void panel_body(std::vector<std::string>* out, const Theme& th,
                const Glyphs& gl, int cols, Fn&& build) {
  const int inner = std::max(0, cols - 6);
  UiLine content(inner, th.panel, th.color);
  build(&content);
  const std::string c = content.finish(th.text, th.panel);
  UiLine row(cols, th.bg, th.color);
  row.add(" ", th.text, th.bg);
  row.add(gl.v, th.border, th.panel);
  row.add(" ", th.text, th.panel);
  row.raw(c, inner);
  row.add(" ", th.text, th.panel);
  row.add(gl.v, th.border, th.panel);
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

void build_top_bar(std::vector<std::string>* out, const RenderCtx& ctx) {
  const Theme& th = ctx.th;
  const Glyphs& gl = ctx.gl;
  const int cols = ctx.cols;
  const std::vector<Conn>& conns = *ctx.conns;
  const std::size_t n = conns.size();
  const std::size_t sel = std::min(ctx.sel_inst, n - 1);

  UiLine l(cols, th.header, th.color);
  l.add(" ", th.text, th.header);
  l.add(gl.accent, th.accent, th.header, true);
  l.add(" GA WATCH ", th.bright, th.header, true);

  const bool show_clock = cols >= 76;
  const int right_w = 2 + 8 + (show_clock ? 2 + 8 : 0);
  const int tabs_avail = std::max(0, cols - l.used() - right_w - 1);

  auto truncated_name = [&](std::size_t i, int cap) {
    return clip_string(conns[i].name, cap);
  };
  auto tab_width = [&](std::size_t i) {
    const std::string label =
        std::to_string(i + 1) + " " + truncated_name(i, 14);
    return text_cols(label) + 4;
  };

  std::size_t lo = sel;
  std::size_t hi = sel;
  auto calc = [&](std::size_t a, std::size_t b) {
    int w = 0;
    for (std::size_t i = a; i <= b; ++i) {
      w += tab_width(i);
    }
    if (a > 0) {
      w += 2;
    }
    if (b + 1 < n) {
      w += 2;
    }
    return w;
  };
  while (lo > 0 || hi + 1 < n) {
    bool grew = false;
    if (hi + 1 < n && calc(lo, hi + 1) <= tabs_avail) {
      ++hi;
      grew = true;
    }
    if (lo > 0 && calc(lo - 1, hi) <= tabs_avail) {
      --lo;
      grew = true;
    }
    if (!grew) {
      break;
    }
  }

  l.add(" ", th.text, th.header);
  if (lo > 0) {
    l.add(gl.ellipsis, th.muted, th.header);
    l.add(" ", th.text, th.header);
  }
  for (std::size_t i = lo; i <= hi; ++i) {
    const Conn& c = conns[i];
    const bool sel_tab = i == sel;
    const int bg = sel_tab ? th.accent : th.panel2;
    const int fg = sel_tab ? 232 : th.text;
    int dot_color = th.good;
    if (!c.have) {
      dot_color = c.fd >= 0 ? th.warn : th.bad;
    } else if (active_slots(c) == 0) {
      dot_color = th.muted;
    }
    const std::string label =
        std::to_string(i + 1) + " " + truncated_name(i, 14);
    if (l.used() + text_cols(label) + 4 > cols - right_w) {
      l.add(gl.ellipsis, th.muted, th.header);
      l.add(" ", th.text, th.header);
      break;
    }
    l.add(" ", fg, bg, sel_tab);
    l.add(label, fg, bg, sel_tab);
    l.add(" ", fg, bg, sel_tab);
    l.add(c.have && active_slots(c) == 0 ? gl.ring : gl.dot,
          sel_tab ? 232 : dot_color, bg, sel_tab);
    l.add(" ", fg, bg, sel_tab);
    l.add(" ", th.text, th.header);
  }
  if (hi + 1 < n) {
    l.add(gl.ellipsis, th.muted, th.header);
    l.add(" ", th.text, th.header);
  }

  const int fill = cols - l.used() - right_w;
  if (fill > 0) {
    l.repeat(" ", fill, th.text, th.header);
  }
  l.add("  ", th.text, th.header);
  if (ctx.paused) {
    l.add(gl.pause, th.warn, th.header, true);
    l.add(" PAUSED", th.warn, th.header, true);
  } else {
    l.add(gl.dot, th.good, th.header, true);
    l.add(" LIVE", th.good, th.header, true);
  }
  if (show_clock) {
    l.add("  ", th.text, th.header);
    l.add(local_hms(), th.muted, th.header);
  }
  out->push_back(l.finish(th.text, th.header));
}

// ── OVERVIEW 表 ─────────────────────────────────────────────────────────────

struct OvLayout {
  bool role = true;
  bool vol = true;
  bool rtt = true;
  bool loss = true;
  bool flows = true;
  bool win = true;
  int name_w = 12;
};

int ov_fixed_width(const OvLayout& o) {
  int s = 2 + 2 + 7 + 2 + 6 + 2 + 6 + 2;  // idx + state + tx + rx
  if (o.role) {
    s += 6 + 2;
  }
  if (o.vol) {
    s += 2 * (9 + 2);  // TX VOL + RX VOL
  }
  if (o.rtt) {
    s += 6 + 2;
  }
  if (o.loss) {
    s += 5 + 2;
  }
  s += 6 + 2;  // link
  if (o.flows) {
    s += 7 + 2;
  }
  if (o.win) {
    s += 5 + 2;
  }
  return s;
}

OvLayout layout_overview(int inner) {
  OvLayout o;
  for (;;) {
    const int rem = inner - ov_fixed_width(o);
    if (rem >= 10) {
      o.name_w = rem;
      return o;
    }
    if (o.win) {
      o.win = false;
      continue;
    }
    if (o.role) {
      o.role = false;
      continue;
    }
    if (o.loss) {
      o.loss = false;
      continue;
    }
    if (o.rtt) {
      o.rtt = false;
      continue;
    }
    if (o.flows) {
      o.flows = false;
      continue;
    }
    if (o.vol) {
      o.vol = false;
      continue;
    }
    o.name_w = std::max(4, inner - ov_fixed_width(o));
    return o;
  }
}

void build_overview(std::vector<std::string>* out, const RenderCtx& ctx,
                    std::size_t disp_n, std::size_t win_start) {
  const Theme& th = ctx.th;
  const Glyphs& gl = ctx.gl;
  const int cols = ctx.cols;
  const int inner = cols - 6;
  const OvLayout ov = layout_overview(inner);
  const std::vector<Conn>& conns = *ctx.conns;
  const std::size_t n = conns.size();
  const std::size_t sel = std::min(ctx.sel_inst, n - 1);

  std::string right = "Mbps";
  if (ov.vol) {
    right += std::string(" ") + gl.bullet + " bytes";
  }
  if (ov.rtt) {
    right += std::string(" ") + gl.bullet + " RTT ms";
  }
  if (ov.loss) {
    right += std::string(" ") + gl.bullet + " loss %";
  }
  if (win_start > 0 || win_start + disp_n < n) {
    right += std::string(" ") + gl.bullet + " " +
             std::to_string(win_start + 1) + "-" +
             std::to_string(win_start + disp_n) + "/" + std::to_string(n);
  }
  panel_top(out, th, gl, cols, "OVERVIEW", right);

  panel_body(out, th, gl, cols, [&](UiLine* l) {
    put(l, "#", 2, true, th.muted, th.panel, true);
    l->repeat(" ", 2, th.text, th.panel);
    put(l, "INSTANCE", ov.name_w, false, th.muted, th.panel, true);
    l->repeat(" ", 2, th.text, th.panel);
    if (ov.role) {
      put(l, "ROLE", 6, true, th.muted, th.panel, true);
      l->repeat(" ", 2, th.text, th.panel);
    }
    put(l, "STATE", 7, true, th.muted, th.panel, true);
    l->repeat(" ", 2, th.text, th.panel);
    put(l, "TX", 6, true, th.muted, th.panel, true);
    l->repeat(" ", 2, th.text, th.panel);
    put(l, "RX", 6, true, th.muted, th.panel, true);
    l->repeat(" ", 2, th.text, th.panel);
    if (ov.vol) {
      put(l, "TX VOL", 9, true, th.muted, th.panel, true);
      l->repeat(" ", 2, th.text, th.panel);
      put(l, "RX VOL", 9, true, th.muted, th.panel, true);
      l->repeat(" ", 2, th.text, th.panel);
    }
    if (ov.rtt) {
      put(l, "RTT", 6, true, th.muted, th.panel, true);
      l->repeat(" ", 2, th.text, th.panel);
    }
    if (ov.loss) {
      put(l, "LOSS", 5, true, th.muted, th.panel, true);
      l->repeat(" ", 2, th.text, th.panel);
    }
    put(l, "LINK", 6, true, th.muted, th.panel, true);
    l->repeat(" ", 2, th.text, th.panel);
    if (ov.flows) {
      put(l, "FLOWS", 7, true, th.muted, th.panel, true);
      l->repeat(" ", 2, th.text, th.panel);
    }
    if (ov.win) {
      put(l, "WIN", 5, true, th.muted, th.panel, true);
    }
  });
  panel_rule(out, th, gl, cols);

  for (std::size_t pos = 0; pos < disp_n; ++pos) {
    const std::size_t i = win_start + pos;
    const Conn& c = conns[i];
    const bool selected = i == sel;
    const int bg = selected ? th.sel_bg : (pos % 2 == 0 ? th.panel : th.panel2);
    const int main_fg = selected ? th.bright : th.text;
    const bool bold = selected;

    const std::size_t slot = display_slot(c, selected, ctx.sel_worker);
    const bool slot_ok = c.have && slot < c.snap.slots.size();
    const monitor::SlotSnapshot* s = slot_ok ? &c.snap.slots[slot] : nullptr;
    const bool active = s != nullptr && s->active != 0;

    std::string state;
    int state_fg = th.muted;
    if (!c.have) {
      state = std::string(gl.ring) + (c.fd >= 0 ? " wait" : " down");
      state_fg = c.fd >= 0 ? th.warn : th.bad;
    } else {
      const int act = active_slots(c);
      const std::size_t total = c.snap.slots.size();
      state_fg = act > 0 ? th.good : th.muted;
      if (total <= 1) {
        state = std::string(act > 0 ? gl.dot : gl.ring) +
                (act > 0 ? " live" : " idle");
      } else {
        state = std::string(act > 0 ? gl.dot : gl.ring) + " " +
                std::to_string(act) + "/" + std::to_string(total);
      }
    }

    panel_body(out, th, gl, cols, [&](UiLine* l) {
      if (selected && i + 1 < 10) {
        l->add(gl.arrow, th.accent, bg, true);
        l->add(std::to_string(i + 1), th.bright, bg, true);
      } else {
        put(l, std::to_string(i + 1), 2, true, selected ? th.accent : th.muted,
            bg, true);
      }
      l->repeat(" ", 2, main_fg, bg);
      put(l, c.name, ov.name_w, false, main_fg, bg, bold);
      l->repeat(" ", 2, main_fg, bg);
      if (ov.role) {
        const bool is_server =
            c.have && static_cast<monitor::Role>(c.snap.header.role) ==
                          monitor::Role::kServer;
        put(l, c.have ? (is_server ? "server" : "client") : "-", 6, true,
            selected ? main_fg : (is_server ? th.purple : th.accent), bg, bold);
        l->repeat(" ", 2, main_fg, bg);
      }
      put(l, state, 7, true, state_fg, bg, bold);
      l->repeat(" ", 2, main_fg, bg);

      if (active) {
        put(l, fmt_rate_short(direction_up(c.snap.header, *s)), 6, true,
            selected ? th.bright : th.accent, bg, bold);
      } else {
        put(l, "-", 6, true, th.muted, bg, bold);
      }
      l->repeat(" ", 2, main_fg, bg);
      if (active) {
        put(l, fmt_rate_short(direction_down(c.snap.header, *s)), 6, true,
            selected ? th.bright : th.blue, bg, bold);
      } else {
        put(l, "-", 6, true, th.muted, bg, bold);
      }
      l->repeat(" ", 2, main_fg, bg);
      if (ov.vol) {
        const bool role_client =
            static_cast<monitor::Role>(c.snap.header.role) ==
            monitor::Role::kClient;
        const std::uint64_t up_bytes =
            active ? (role_client ? s->tx_ip_bytes : s->rx_ip_bytes) : 0;
        const std::uint64_t down_bytes =
            active ? (role_client ? s->rx_ip_bytes : s->tx_ip_bytes) : 0;
        put(l, active ? fmt_volume(up_bytes) : std::string("-"), 9, true,
            selected ? (active ? th.bright : th.muted)
                     : (active ? th.accent : th.muted),
            bg, bold);
        l->repeat(" ", 2, main_fg, bg);
        put(l, active ? fmt_volume(down_bytes) : std::string("-"), 9, true,
            selected ? (active ? th.bright : th.muted)
                     : (active ? th.blue : th.muted),
            bg, bold);
        l->repeat(" ", 2, main_fg, bg);
      }
      if (ov.rtt) {
        put(l, active ? fmt_rtt_short(s->rtt_ms) : std::string("-"), 6, true,
            active ? rtt_color(s->rtt_ms, s->rtt_thr_ms, th) : th.muted, bg,
            bold);
        l->repeat(" ", 2, main_fg, bg);
      }
      if (ov.loss) {
        const double loss = active ? link_window_loss(*s) : -1.0;
        put(l, active ? fmt_pct(loss) : std::string("-"), 5, true,
            active ? loss_color(loss, th) : th.muted, bg, bold);
        l->repeat(" ", 2, main_fg, bg);
      }
      put(l, active ? fmt_rate_short(s->link_rate_bps / 1e6) : std::string("-"),
          6, true, active ? th.accent : th.muted, bg, bold);
      l->repeat(" ", 2, main_fg, bg);
      if (ov.flows) {
        std::string text = "-";
        int fg = th.muted;
        if (active && s != nullptr) {
          const std::uint64_t total =
              static_cast<std::uint64_t>(s->tcp_active) + s->relay_flows;
          const bool at_cap =
              (s->tcp_max > 0 && s->tcp_active >= s->tcp_max) ||
              (s->relay_max > 0 && s->relay_flows >= s->relay_max);
          text = std::to_string(total);
          fg = at_cap ? th.warn : main_fg;
        }
        put(l, text, 7, true, fg, bg, bold);
        l->repeat(" ", 2, main_fg, bg);
      }
      if (ov.win) {
        const std::string win = active && s->tcp_win > 0
                                    ? fmt_bytes_short(s->tcp_win)
                                    : std::string("-");
        put(l, win, 5, true, active ? main_fg : th.muted, bg, bold);
      }
    });
  }
  panel_bottom(out, th, gl, cols);
}

// ── FOCUS 卡片 ──────────────────────────────────────────────────────────────

void append_bar(UiLine* l, int width, double frac, int fg, int bg,
                const Theme& th, const Glyphs& gl) {
  if (width <= 0) {
    return;
  }
  if (!std::isfinite(frac)) {
    frac = 0.0;
  }
  frac = std::clamp(frac, 0.0, 1.0);
  const int full =
      std::clamp(static_cast<int>(std::lround(frac * width)), 0, width);
  l->repeat(gl.bar_full, full, fg, bg, true);
  l->repeat(gl.bar_empty, width - full, th.grid, bg);
}

// 分协议吞吐行: 标签(6) + 数值(11) + 小条 + 占比(4). 占比基准是该方向总吞吐,
// 控制帧/FEC 开销不计入协议字节, 所以各项之和可能略低于 100%.
void proto_row(UiLine* l, const char* label, double mbps, double total_mbps,
               int fg, const Theme& th, const Glyphs& gl) {
  const double frac =
      total_mbps > 0.0 ? std::clamp(mbps / total_mbps, 0.0, 1.0) : 0.0;
  l->add(label, th.muted, th.panel);
  l->add(" ", th.text, th.panel);
  put(l, fmt_rate_long(mbps), 11, true, th.bright, th.panel, true);
  l->add(" ", th.text, th.panel);
  constexpr int kPctW = 4;
  const int bar_w = std::max(0, l->remaining() - 1 - kPctW);
  append_bar(l, bar_w, frac, fg, th.panel, th, gl);
  l->add(" ", th.text, th.panel);
  char pb[16];
  std::snprintf(pb, sizeof(pb), "%.0f%%", 100.0 * frac);
  put(l, pb, kPctW, true, th.muted, th.panel);
}

// LINK BUDGET 纯文字行: 标签 7 + 数值 11 + 百分比 4, 正好 24 列不剩尾部空白.
void budget_text(UiLine* l, const char* label, double mbps, double pct,
                 int pct_fg, const Theme& th) {
  l->add(label, th.muted, th.panel);
  l->add(" ", th.text, th.panel);
  put(l, fmt_rate_long(mbps), 11, true, th.bright, th.panel, true);
  l->add(" ", th.text, th.panel);
  char pb[16];
  std::snprintf(pb, sizeof(pb), "%.0f%%", pct);
  put(l, pb, 4, true, pct_fg, th.panel);
}

void focus_bar_row(UiLine* l, int label_w, const std::string& label,
                   const std::string& value, double frac, int fg, double pct,
                   const std::string& tail, int tail_w, const Theme& th,
                   const Glyphs& gl) {
  put(l, label, label_w, false, th.muted, th.panel);
  l->add(" ", th.text, th.panel);
  put(l, value, 11, true, th.bright, th.panel, true);
  l->add(" ", th.text, th.panel);
  const int left = std::max(0, l->remaining());
  const bool has_pct = pct >= 0.0;
  const int pct_w = has_pct ? 1 + 4 : 0;
  const int want = tail.empty() ? 0 : text_cols(tail);
  // 尾巴要么整段展示 (至少还留 1 列条形), 要么整段省略; 不能截掉单位后缀.
  const bool show_tail = want > 0 && tail_w >= want && left - pct_w >= want + 2;
  const int bar_w = std::max(0, left - pct_w - (show_tail ? want + 1 : 0));
  append_bar(l, bar_w, frac, fg, th.panel, th, gl);
  if (show_tail) {
    l->add(" ", th.text, th.panel);
    put(l, tail, want, true, th.muted, th.panel);
  }
  if (has_pct) {
    char pb[16];
    std::snprintf(pb, sizeof(pb), "%.0f%%", pct);
    l->add(" ", th.text, th.panel);
    put(l, pb, 4, true, pct > 100.0 ? th.warn : th.muted, th.panel);
  }
}

void build_focus(std::vector<std::string>* out, const RenderCtx& ctx) {
  const Theme& th = ctx.th;
  const Glyphs& gl = ctx.gl;
  const int cols = ctx.cols;
  const int inner = cols - 6;
  const std::vector<Conn>& conns = *ctx.conns;
  const std::size_t n = conns.size();
  const std::size_t sel = std::min(ctx.sel_inst, n - 1);
  const Conn& c = conns[sel];
  const std::size_t total_slots = slot_count(c);
  const std::size_t w = std::min(ctx.sel_worker, total_slots - 1);
  const bool has = c.have && w < c.snap.slots.size();
  const monitor::SlotSnapshot* s = has ? &c.snap.slots[w] : nullptr;
  const bool active = s != nullptr && s->active != 0;

  std::string title = "FOCUS " + std::string(gl.bullet) + " " + c.name;
  if (c.have) {
    const bool is_server = static_cast<monitor::Role>(c.snap.header.role) ==
                           monitor::Role::kServer;
    title +=
        std::string(" ") + gl.bullet + " " + (is_server ? "server" : "client");
    title += std::string(" ") + gl.bullet + " pid " +
             std::to_string(c.snap.header.pid);
    title += std::string(" ") + gl.bullet + " up " +
             fmt_uptime(c.snap.header.sampled_ns - c.snap.header.start_ns);
  }
  if (c.have && total_slots > 1) {
    title += std::string(" ") + gl.bullet + " worker " + std::to_string(w + 1) +
             "/" + std::to_string(total_slots);
  }
  std::string right;
  if (c.have) {
    const double age =
        std::max(0.0, static_cast<double>(ctx.now - c.last_rx_ns) / 1e9);
    char b[48];
    std::snprintf(b, sizeof(b), "sampled %.1fs ago", age);
    right = b;
  } else {
    right = c.fd >= 0 ? "waiting for snapshot" : "disconnected";
  }
  panel_top(out, th, gl, cols, title, right);

  if (!active) {
    for (int row = 0; row < 5; ++row) {
      UiLine content(inner, th.panel, th.color);
      if (row == 0) {
        content.add(c.have ? "worker " + std::to_string(w + 1) + " is idle"
                           : std::string("waiting for snapshot"),
                    th.warn, th.panel, true);
      } else if (row == 1 && c.have && total_slots > 1) {
        content.add("press j/k or 1-8 to select an active worker", th.muted,
                    th.panel);
      } else if (row == 1 && !c.have && !c.err.empty()) {
        content.add(c.err, th.bad, th.panel);
      } else if (row == 2 && !c.have) {
        content.add(c.fd >= 0 ? "receiving first snapshot..."
                              : "reconnecting automatically...",
                    th.muted, th.panel);
      }
      panel_body(out, th, gl, cols, [&](UiLine* l) {
        l->raw(content.finish(th.text, th.panel), inner);
      });
    }
    panel_bottom(out, th, gl, cols);
    return;
  }

  const bool split = inner >= 68;
  const int div_w = 3;  // " │ "
  const int link_w = split ? 24 : 0;
  const int traffic_w = split ? inner - link_w - div_w : inner;
  // 窄终端优先收起分协议列: 只有 TRAFFIC 主列还能保持 >= 38 列 (RTT 的
  // base/thr 尾巴放得下) 时才显示 TCP/UDP 行. inner < 68 时整体退化为单栏.
  const bool proto = split && inner >= 97;
  int proto_w = 0;
  int main_w = traffic_w;
  if (proto) {
    const int avail = traffic_w - 3;
    if (avail >= 76) {
      // 宽度充足时左右平分 TRAFFIC, 不把多余宽度全堆在左侧横条上.
      main_w = avail / 2;
      proto_w = avail - main_w;
    } else {
      proto_w = std::clamp(avail - 38, 29, 38);
      main_w = avail - proto_w;
    }
  }
  const bool bar_tail = main_w >= 38;
  const double rate_m = std::max(s->link_rate_bps / 1e6, 0.001);
  const double up_m = direction_up(c.snap.header, *s);
  const double down_m = direction_down(c.snap.header, *s);
  const double loss = link_window_loss(*s);
  const double thr = s->rtt_thr_ms;
  const bool is_client =
      static_cast<monitor::Role>(c.snap.header.role) == monitor::Role::kClient;
  // 快照字段是本地方向 (tx = 本端→隧道), 显示按逻辑方向映射, 与 TX/RX 行
  // 同向: TX = 上行 (客户端→服务端), RX = 下行.
  const double tcp_up = is_client ? s->tcp_tx_mbps : s->tcp_rx_mbps;
  const double tcp_down = is_client ? s->tcp_rx_mbps : s->tcp_tx_mbps;
  const double udp_up = is_client ? s->udp_tx_mbps : s->udp_rx_mbps;
  const double udp_down = is_client ? s->udp_rx_mbps : s->udp_tx_mbps;
  // 累计 IP 字节 (连接内累计), 方向映射与 TX/RX 一致.
  const std::uint64_t up_bytes = is_client ? s->tx_ip_bytes : s->rx_ip_bytes;
  const std::uint64_t down_bytes = is_client ? s->rx_ip_bytes : s->tx_ip_bytes;
  const std::string up_vol = fmt_volume(up_bytes);
  const std::string down_vol = fmt_volume(down_bytes);
  const double budget_denom = s->link_rate_bps > 0.0 ? s->link_rate_bps : 1.0;

  auto right_align = [&](UiLine* l, const std::string& text, int fg,
                         bool bold = false) {
    const int tw = text_cols(text);
    if (l->remaining() > tw) {
      l->repeat(" ", l->remaining() - tw, th.text, th.panel);
    }
    l->add(text, fg, th.panel, bold);
  };
  auto add_divider = [&](UiLine* line) {
    line->add(" ", th.text, th.panel);
    line->add(gl.v, th.border, th.panel);
    line->add(" ", th.text, th.panel);
  };

  for (int row = 0; row < 5; ++row) {
    UiLine L(main_w, th.panel, th.color);
    UiLine P(proto_w, th.panel, th.color);
    UiLine R(link_w, th.panel, th.color);

    if (row == 0) {
      // 标题行: TRAFFIC 占满自己的整块宽度 (含分协议列位置), 不做子分隔.
      UiLine T(traffic_w, th.panel, th.color);
      T.add("TRAFFIC", th.accent, th.panel, true);
      std::string tcp_v = "-";
      if (s->tcp_max > 0) {
        tcp_v =
            std::to_string(s->tcp_active) + "/" + std::to_string(s->tcp_max);
      }
      std::string udp_v = std::to_string(s->relay_flows);
      if (s->relay_max > 0) {
        udp_v += "/" + std::to_string(s->relay_max);
      }
      const std::string pin_v = s->relay_pinned_max > 0
                                    ? std::to_string(s->relay_pinned) + "/" +
                                          std::to_string(s->relay_pinned_max)
                                    : std::to_string(s->relay_pinned);
      // 固定顺序 TCP / UDP / PIN; TCP 未启用也保留占位, 后两项位置不漂.
      const std::string l_full =
          "TCP " + tcp_v + "  UDP " + udp_v + "  PIN " + pin_v;
      const std::string l_mid =
          "TCP " + tcp_v + " UDP " + udp_v + " PIN " + pin_v;
      const std::string l_short = "T" + tcp_v + " U" + udp_v + " P" + pin_v;
      std::string streams;
      std::string vol;
      const std::string vol_full = "TX VOL " + up_vol + "  RX VOL " + down_vol;
      const std::string vol_short = "TX/RX VOL " + up_vol + "/" + down_vol;
      auto fits = [&](const std::string& streams_txt,
                      const std::string& vol_txt) {
        const int need = 7 + (vol_txt.empty() ? 0 : 2 + text_cols(vol_txt)) +
                         2 + text_cols(streams_txt);
        return need <= traffic_w;
      };
      if (fits(l_full, vol_full)) {
        streams = l_full;
        vol = vol_full;
      } else if (fits(l_mid, vol_full)) {
        streams = l_mid;
        vol = vol_full;
      } else if (fits(l_short, vol_full)) {
        streams = l_short;
        vol = vol_full;
      } else if (fits(l_short, vol_short)) {
        streams = l_short;
        vol = vol_short;
      } else if (text_cols(l_full) + 8 <= traffic_w) {
        streams = l_full;
      } else if (text_cols(l_mid) + 8 <= traffic_w) {
        streams = l_mid;
      } else {
        streams = l_short;
      }
      const bool saturated =
          (s->tcp_max > 0 && s->tcp_active >= s->tcp_max) ||
          (s->relay_max > 0 && s->relay_flows >= s->relay_max) ||
          (s->relay_pinned_max > 0 && s->relay_pinned >= s->relay_pinned_max);
      if (!vol.empty()) {
        T.add("  ", th.text, th.panel);
        T.add(vol, th.text, th.panel, true);
      }
      right_align(&T, streams, saturated ? th.warn : th.text, true);

      UiLine content(inner, th.panel, th.color);
      content.raw(T.finish(th.text, th.panel), traffic_w);
      if (split) {
        add_divider(&content);
        R.add("LINK BUDGET", th.accent, th.panel, true);
        right_align(&R, "loss " + fmt_pct(loss), loss_color(loss, th), true);
        content.raw(R.finish(th.text, th.panel), link_w);
      }
      panel_body(out, th, gl, cols, [&](UiLine* l) {
        l->raw(content.finish(th.text, th.panel), inner);
      });
      continue;
    }

    switch (row) {
      case 1: {
        focus_bar_row(&L, 3, "TX", fmt_rate_long(up_m), up_m / rate_m,
                      th.accent, 100.0 * up_m / rate_m, "", 0, th, gl);
        if (proto) {
          proto_row(&P, "TCP TX", tcp_up, up_m, th.accent, th, gl);
        }
        if (split) {
          budget_text(&R, "probe R", s->link_rate_bps / 1e6, 100.0, th.muted,
                      th);
        }
        break;
      }
      case 2: {
        focus_bar_row(&L, 3, "RX", fmt_rate_long(down_m), down_m / rate_m,
                      th.blue, 100.0 * down_m / rate_m, "", 0, th, gl);
        if (proto) {
          proto_row(&P, "TCP RX", tcp_down, down_m, th.blue, th, gl);
        }
        if (split) {
          budget_text(&R, "UDP cap", s->udp_cap_bps / 1e6,
                      100.0 * s->udp_cap_bps / budget_denom, th.muted, th);
        }
        break;
      }
      case 3: {
        const double rtt = s->rtt_ms;
        const std::string tail = bar_tail && thr > 0.0
                                     ? "base " + fmt_rtt_short(s->rtt_base_ms) +
                                           " thr " + fmt_rtt_short(thr)
                                     : "";
        focus_bar_row(&L, 3, "RTT", fmt_rtt_long(rtt),
                      thr > 0.0 ? rtt / thr : 0.0, rtt_color(rtt, thr, th),
                      -1.0, tail, text_cols(tail), th, gl);
        if (proto) {
          proto_row(&P, "UDP TX", udp_up, up_m, th.accent, th, gl);
        }
        if (split) {
          const bool discounted = loss >= 3.0;
          budget_text(&R, "TCP bud", s->tcp_budget_bps / 1e6,
                      100.0 * s->tcp_budget_bps / budget_denom,
                      discounted ? th.warn : th.muted, th);
        }
        break;
      }
      default: {
        L.add("LOSS ", th.muted, th.panel);
        L.add(fmt_pct(loss), loss_color(loss, th), th.panel, true);
        L.add(main_w < 36 ? " BO " : "  BO ", th.muted, th.panel);
        L.add(std::to_string(s->link_bo), s->link_bo > 0 ? th.warn : th.text,
              th.panel, true);
        L.add(main_w < 36 ? " P " : "  paused ", th.muted, th.panel);
        L.addf(s->paused_ms > 0 ? th.warn : th.text, th.panel, false, "%lldms",
               static_cast<long long>(s->paused_ms));
        L.add(main_w < 36 ? " C " : "  cong ", th.muted, th.panel);
        L.addf(s->cong_ms > 0 ? th.warn : th.text, th.panel, false, "%lldms",
               static_cast<long long>(s->cong_ms));
        if (proto) {
          proto_row(&P, "UDP RX", udp_down, down_m, th.blue, th, gl);
        }
        // LINK BUDGET 第 4 行留空 (原 UDP tx 已移到 TRAFFIC 分协议列).
        break;
      }
    }

    UiLine content(inner, th.panel, th.color);
    content.raw(L.finish(th.text, th.panel), main_w);
    if (proto) {
      add_divider(&content);
      content.raw(P.finish(th.text, th.panel), proto_w);
    }
    if (split) {
      add_divider(&content);
      content.raw(R.finish(th.text, th.panel), link_w);
    }
    panel_body(out, th, gl, cols, [&](UiLine* l) {
      l->raw(content.finish(th.text, th.panel), inner);
    });
  }
  panel_bottom(out, th, gl, cols);
}

// ── CHART 面板 ──────────────────────────────────────────────────────────────

void build_chart_panel(std::vector<std::string>* out, const RenderCtx& ctx,
                       int plot_h, int width, int metric) {
  const Theme& th = ctx.th;
  const Glyphs& gl = ctx.gl;
  const int cols = width;
  const int inner = cols - 6;
  const std::vector<Conn>& conns = *ctx.conns;
  const std::size_t n = conns.size();
  const std::size_t sel = std::min(ctx.sel_inst, n - 1);
  const Conn& c = conns[sel];
  const std::size_t total_slots = slot_count(c);
  const std::size_t w = std::min(ctx.sel_worker, total_slots - 1);
  const int series_color = metric_color(metric, th);
  const bool rate_metric = metric <= 3;
  const int dec = rate_metric ? 2 : 1;
  // 第一个指标叠加两条序列: 黄线 = 探测速率 R, 柱 = 该采样 TX/RX 较大的方向
  // (柱色随方向变化, TX 与 FOCUS 的 TX 行同色, RX 同色). 文本图只有高度一维,
  // 三条以上就互相盖住, 所以吞吐只取较大值.
  const bool overlay = metric == 0;

  struct Pt {
    double v;     // 柱高 (overlay 时是吞吐; 其它指标是唯一序列)
    double link;  // overlay 时同采样的探测速率 R
    int bar_fg;   // overlay 时柱色 (按较大的方向选 TX/RX)
    std::int64_t t;
  };
  std::vector<Pt> vals;
  if (c.have && w < c.history.size()) {
    for (const ChartSample& sm : c.history[w]) {
      const double v = overlay ? std::max(sm.up_mbps, sm.down_mbps)
                               : metric_value(sm, metric);
      if (!std::isfinite(v)) {
        continue;
      }
      if (!rate_metric && v < 0.0) {
        continue;
      }
      const int fg = sm.up_mbps >= sm.down_mbps ? th.accent : th.blue;
      vals.push_back(Pt{v, sm.link_mbps, fg, sm.t_ns});
    }
  }

  const std::string title =
      std::string("CHART ") + gl.bullet + " " + kMetricNames[metric % 6];
  std::string right;
  double vmin = 0.0;
  double vmax = 0.0;
  double vavg = 0.0;
  char buf[128];
  if (vals.empty()) {
    right = "collecting samples...";
  } else if (overlay) {
    // 两条序列各自报数: R 用当前值 (探测上限),
    // 吞吐报峰值/当前值与当时较大的方向.
    double peak = 0.0;
    bool peak_tx = true;
    for (const Pt& p : vals) {
      if (p.v > peak) {
        peak = p.v;
        peak_tx = p.bar_fg == th.accent;
      }
    }
    const Pt& last = vals.back();
    const char* now_dir = last.bar_fg == th.accent ? "TX" : "RX";
    const char* peak_dir = peak_tx ? "TX" : "RX";
    if (cols >= 108) {
      std::snprintf(buf, sizeof(buf), "R %.*f  max %.*f %s  now %.*f %s", dec,
                    last.link, dec, peak, peak_dir, dec, last.v, now_dir);
    } else if (cols >= 84) {
      std::snprintf(buf, sizeof(buf), "R %.*f  now %.*f %s", dec, last.link,
                    dec, last.v, now_dir);
    } else {
      std::snprintf(buf, sizeof(buf), "now %.*f %s", dec, last.v, now_dir);
    }
    right = buf;
  } else {
    vmin = vmax = vals.front().v;
    double sum = 0.0;
    for (const Pt& p : vals) {
      vmin = std::min(vmin, p.v);
      vmax = std::max(vmax, p.v);
      sum += p.v;
    }
    vavg = sum / static_cast<double>(vals.size());
    if (cols >= 108) {
      std::snprintf(buf, sizeof(buf), "min %.*f  avg %.*f  max %.*f  now %.*f",
                    dec, vmin, dec, vavg, dec, vmax, dec, vals.back().v);
    } else if (cols >= 84) {
      std::snprintf(buf, sizeof(buf), "max %.*f  now %.*f", dec, vmax, dec,
                    vals.back().v);
    } else {
      std::snprintf(buf, sizeof(buf), "now %.*f", dec, vals.back().v);
    }
    right = buf;
  }
  panel_top(out, th, gl, cols, title, right);

  const int axis_w = 8;  // 6 位数值 + 空格 + 轴
  const int plot_w = std::max(4, inner - axis_w);
  const int ph = std::max(1, plot_h);
  const double ymin = 0.0;
  const double min_axis = rate_metric ? 0.01 : 1.0;
  double scale_peak = 0.0;
  for (const Pt& p : vals) {
    scale_peak = std::max(scale_peak, overlay ? std::max(p.v, p.link) : p.v);
  }
  const double ymax =
      vals.empty() ? 1.0 : nice_ceiling(std::max(scale_peak * 1.04, min_axis));
  const int mid_row = ph / 2;

  const int nvals = static_cast<int>(vals.size());
  const int shown = std::min(nvals, plot_w);
  const int start_col = plot_w - shown;

  std::vector<double> heights(static_cast<std::size_t>(plot_w), 0.0);
  std::vector<int> bar_fg(static_cast<std::size_t>(plot_w), series_color);
  // overlay 时每个采样列探测线所在的高度 (未覆盖的列 -1).
  std::vector<double> line_h(static_cast<std::size_t>(plot_w), -1.0);
  for (int col = 0; col < shown; ++col) {
    const int vi = nvals - shown + col;
    const Pt& p = vals[static_cast<std::size_t>(vi)];
    const double f = (p.v - ymin) / (ymax - ymin);
    const std::size_t at = static_cast<std::size_t>(start_col + col);
    heights[at] = std::clamp(f, 0.0, 1.0) * static_cast<double>(ph);
    if (overlay) {
      bar_fg[at] = p.bar_fg;
      const double fl = (p.link - ymin) / (ymax - ymin);
      line_h[at] = std::clamp(fl, 0.0, 1.0) * static_cast<double>(ph);
    }
  }

  for (int r = 0; r < ph; ++r) {
    UiLine row(inner, th.panel, th.color);
    std::string lab(6, ' ');
    const bool labelled = r == 0 || r == ph - 1 || (ph >= 3 && r == mid_row);
    if (labelled) {
      const double frac = ph > 1 ? static_cast<double>(r) / (ph - 1) : 1.0;
      const double yv = ymax - (ymax - ymin) * frac;
      char yb[24];
      std::snprintf(yb, sizeof(yb), rate_metric ? "%6.2f" : "%6.1f", yv);
      lab = yb;
    }
    row.add(lab, th.axis, th.panel);
    row.add(" ", th.text, th.panel);
    row.add(gl.axis_v, th.border, th.panel);

    if (vals.empty()) {
      const std::string msg = " collecting samples... ";
      const int mw = std::min(text_cols(msg), plot_w);
      if (r == mid_row || (ph == 1 && r == 0)) {
        const int before = std::max(0, (plot_w - mw) / 2);
        row.repeat(" ", before, th.text, th.panel);
        row.add(clip_cols(msg, mw), th.muted, th.panel);
        row.repeat(" ", std::max(0, plot_w - before - mw), th.text, th.panel);
      } else {
        row.repeat(" ", plot_w, th.text, th.panel);
      }
    } else {
      const int b = ph - 1 - r;
      const bool guide =
          r == 0 || r == ph - 1 ||
          (ph >= 3 && r == mid_row && mid_row > 0 && mid_row < ph - 1);
      for (int col = 0; col < plot_w; ++col) {
        const std::size_t ci = static_cast<std::size_t>(col);
        const double h = heights[ci];
        const int full = static_cast<int>(std::floor(h + 1e-9));
        const double frac = h - static_cast<double>(full);
        int line_b = -1;
        if (overlay && line_h[ci] >= 0.0) {
          line_b = std::clamp(static_cast<int>(std::floor(line_h[ci] + 1e-9)),
                              0, ph - 1);
        }
        if (b == line_b) {
          // 探测线压在柱体上面, 保证上限始终可见.
          row.add(gl.h, th.warn, th.panel, true);
        } else if (b < full) {
          row.add(gl.bar_full, bar_fg[ci], th.panel, true);
        } else if (b == full && frac > 0.12 && full < ph) {
          const int lv =
              std::clamp(static_cast<int>(std::lround(frac * 8.0)), 1, 7);
          row.add(gl.partial[lv], bar_fg[ci], th.panel, true);
        } else if (guide) {
          row.add(gl.guide, th.grid, th.panel);
        } else {
          row.add(" ", th.text, th.panel);
        }
      }
    }
    out->push_back(wrap_inner(&row, cols, th, gl, inner));
  }

  // x 轴标注行
  UiLine x(inner, th.panel, th.color);
  x.repeat(" ", axis_w, th.text, th.panel);
  std::string left_lab = "-0s";
  if (!vals.empty() && shown >= 2) {
    const std::size_t first =
        static_cast<std::size_t>(std::max(0, nvals - shown));
    const double span_s =
        static_cast<double>(vals.back().t - vals[first].t) / 1e9;
    char lb[24];
    std::snprintf(lb, sizeof(lb), "-%.0fs", std::max(0.0, span_s));
    left_lab = lb;
  } else if (vals.empty()) {
    const int nominal = std::max(
        1,
        static_cast<int>(std::lround(kMaxHistory * ctx.refresh_ms / 1000.0)));
    left_lab = "-" + std::to_string(nominal) + "s";
  }
  x.add(left_lab, th.muted, th.panel);
  const std::string right_lab = "now";
  const int fill = inner - x.used() - text_cols(right_lab);
  if (fill > 0) {
    x.repeat(" ", fill, th.text, th.panel);
  }
  x.add(right_lab, th.accent, th.panel, true);
  panel_body(out, th, gl, cols,
             [&](UiLine* l) { l->raw(x.finish(th.text, th.panel), inner); });
  panel_bottom(out, th, gl, cols);
}

void build_chart(std::vector<std::string>* out, const RenderCtx& ctx,
                 int plot_h) {
  build_chart_panel(out, ctx, plot_h, ctx.cols, ctx.metric);
}

// 去掉 ANSI 行的首/末一个可见列 (连同其前面的 SGR 序列), 用于把左右两张
// 平铺图各自外侧的 1 列页边距替换成中间的共享背景.
std::string strip_first_col(const std::string& s) {
  std::size_t i = 0;
  while (i < s.size()) {
    if (s[i] == '\x1b') {
      const std::size_t end = s.find('m', i);
      if (end == std::string::npos) {
        return {};
      }
      i = end + 1;
      continue;
    }
    std::size_t len = utf8_char_len(static_cast<unsigned char>(s[i]));
    if (i + len > s.size()) {
      len = s.size() - i;
    }
    return s.substr(i + len);
  }
  return {};
}

std::string strip_last_col(const std::string& s) {
  std::size_t i = 0;
  std::size_t last = std::string::npos;
  while (i < s.size()) {
    if (s[i] == '\x1b') {
      const std::size_t end = s.find('m', i);
      if (end == std::string::npos) {
        break;
      }
      i = end + 1;
      continue;
    }
    std::size_t len = utf8_char_len(static_cast<unsigned char>(s[i]));
    if (i + len > s.size()) {
      len = s.size() - i;
    }
    last = i;
    i += len;
  }
  if (last == std::string::npos) {
    return {};
  }
  return s.substr(0, last);
}

// 宽终端: 6 个指标按 2 列 x 3 行平铺, 省得用 c/C 逐页翻.
void build_chart_tiles(std::vector<std::string>* out, const RenderCtx& ctx,
                       int plot_h) {
  const Theme& th = ctx.th;
  const int cols = ctx.cols;
  const int left_w = cols / 2;
  const int right_w = cols - left_w;
  UiLine gap_line(2, th.panel, th.color);
  gap_line.repeat(" ", 2, th.text, th.panel);
  const std::string gap = gap_line.finish(th.text, th.panel);
  for (int row = 0; row < 3; ++row) {
    std::vector<std::string> left;
    std::vector<std::string> right;
    build_chart_panel(&left, ctx, plot_h, left_w, row * 2);
    build_chart_panel(&right, ctx, plot_h, right_w, row * 2 + 1);
    const std::size_t lines = std::min(left.size(), right.size());
    for (std::size_t i = 0; i < lines; ++i) {
      // 两张图各自的外侧页边距(2 列)换成 2 列面板底色, 中间不再出现暗带.
      out->push_back(strip_last_col(left[i]) + gap + strip_first_col(right[i]));
    }
  }
}

// 窄而高的终端: 单列继续往下排, 从当前选中指标开始循环, 最多 6 张.
void build_chart_stack(std::vector<std::string>* out, const RenderCtx& ctx,
                       int plot_h, int rows) {
  for (int r = 0; r < rows; ++r) {
    build_chart_panel(out, ctx, plot_h, ctx.cols, (ctx.metric + r) % 6);
  }
}

// ── DETAIL 三列面板 ─────────────────────────────────────────────────────────

void add_kv(UiLine* l, const char* key, const std::string& val, int val_fg,
            const Theme& th, bool bold = false) {
  l->add(key, th.muted, th.panel);
  l->add(val, val_fg, th.panel, bold);
}

void build_detail(std::vector<std::string>* out, const RenderCtx& ctx) {
  const Theme& th = ctx.th;
  const Glyphs& gl = ctx.gl;
  const int cols = ctx.cols;
  const int inner = cols - 6;
  const std::vector<Conn>& conns = *ctx.conns;
  const std::size_t n = conns.size();
  const std::size_t sel = std::min(ctx.sel_inst, n - 1);
  const Conn& c = conns[sel];
  const std::size_t total_slots = slot_count(c);
  const std::size_t w = std::min(ctx.sel_worker, total_slots - 1);
  const bool has = c.have && w < c.snap.slots.size();
  const monitor::SlotSnapshot* s = has ? &c.snap.slots[w] : nullptr;
  const bool active = s != nullptr && s->active != 0;

  std::string title = "DETAIL";
  if (c.have && total_slots > 1) {
    title += std::string(" ") + gl.bullet + " worker " + std::to_string(w + 1) +
             "/" + std::to_string(total_slots);
  }
  panel_top(out, th, gl, cols, title, "full counters");

  const int gap = 3;
  // 列宽按实际最长字段留够: RELAY 第 3 行 30 列, CARRIER 第 3 行 35 列,
  // TCP 第 2/3 行约 34-35 列; 剩余宽度都给中列.
  const int c1 = 31;
  const int c3 = 35;
  const int c2 = std::max(32, inner - c1 - c3 - 2 * gap);

  for (int row = 0; row < 4; ++row) {
    UiLine a(c1, th.panel, th.color);
    UiLine b(c2, th.panel, th.color);
    UiLine d(c3, th.panel, th.color);
    if (!active) {
      if (row == 0) {
        a.add("no active worker data", th.muted, th.panel);
      }
    } else {
      const auto cnt_fg = [&](std::uint64_t v, int normal) {
        return v > 0 ? th.warn : normal;
      };
      if (row == 0) {
        a.add("RELAY", th.accent, th.panel, true);
        std::string flow_v = std::to_string(s->relay_flows);
        if (s->relay_max > 0) {
          flow_v += "/" + std::to_string(s->relay_max);
        }
        std::string pin_v = std::to_string(s->relay_pinned);
        if (s->relay_pinned_max > 0) {
          pin_v += "/" + std::to_string(s->relay_pinned_max);
        }
        const bool flow_full =
            s->relay_max > 0 && s->relay_flows >= s->relay_max;
        const bool pin_full =
            s->relay_pinned_max > 0 && s->relay_pinned >= s->relay_pinned_max;
        add_kv(&a, "  flows ", flow_v, flow_full ? th.warn : th.bright, th,
               true);
        add_kv(&a, "  pin ", pin_v, pin_full ? th.warn : th.bright, th, true);
        b.add("TCP", th.accent, th.panel, true);
        add_kv(
            &b, "  active ",
            s->tcp_max > 0 ? std::to_string(s->tcp_active) + "/" +
                                 std::to_string(s->tcp_max)
                           : std::string("-"),
            s->tcp_max > 0 && s->tcp_active >= s->tcp_max ? th.warn : th.bright,
            th, true);
        add_kv(&b, "  win ",
               s->tcp_win > 0 ? fmt_bytes_short(s->tcp_win) : std::string("-"),
               th.text, th);
        d.add("CARRIER", th.accent, th.panel, true);
        d.add("  " + std::string(s->cable_kind == 1 ? "faketcp" : "udp"),
              th.bright, th.panel, true);
        add_kv(&d, "  FEC ", s->fec_enabled ? "on" : "off",
               s->fec_enabled ? th.good : th.muted, th);
      } else if (row == 1) {
        add_kv(&a, " up ", fmt_count(s->relay_up) + " pkts", th.text, th);
        add_kv(&a, " down ", fmt_count(s->relay_down) + " pkts", th.text, th);
        add_kv(&b, " open ", std::to_string(s->tcp_open), th.text, th);
        add_kv(&b, " fail ", std::to_string(s->tcp_fail),
               cnt_fg(s->tcp_fail, th.text), th);
        add_kv(&b, " timeout ", std::to_string(s->tcp_timeout),
               cnt_fg(s->tcp_timeout, th.text), th);
        add_kv(&b, " full ", std::to_string(s->tcp_full),
               cnt_fg(s->tcp_full, th.text), th);
        add_kv(&d, " rx ", fmt_count(s->rx_frames), th.text, th);
        add_kv(&d, " tx ", fmt_count(s->tx_frames), th.text, th);
        add_kv(&d, " txfail ", std::to_string(s->tx_failed),
               cnt_fg(s->tx_failed, th.text), th);
      } else if (row == 2) {
        add_kv(&a, " bad ", std::to_string(s->relay_bad),
               cnt_fg(s->relay_bad, th.text), th);
        add_kv(&a, " trunc ", std::to_string(s->relay_trunc),
               cnt_fg(s->relay_trunc, th.text), th);
        add_kv(&a, " expired ", std::to_string(s->relay_expired),
               s->relay_expired > 0 ? th.warn : th.text, th);
        add_kv(&b, " idle ", std::to_string(s->tcp_idle), th.text, th);
        add_kv(&b, " connfail ", std::to_string(s->tcp_connfail),
               cnt_fg(s->tcp_connfail, th.text), th);
        add_kv(&b, " retx ",
               std::to_string(s->tcp_retx_frames) + "/" +
                   fmt_bytes_short(s->tcp_retx_bytes),
               cnt_fg(s->tcp_retx_frames, th.text), th);
        add_kv(&b, " wlim ", std::to_string(s->tcp_wlim),
               cnt_fg(s->tcp_wlim, th.text), th);
        add_kv(&d, " bad ", std::to_string(s->rx_malformed),
               cnt_fg(s->rx_malformed, th.text), th);
        add_kv(&d, " trunc ", std::to_string(s->rx_truncated),
               cnt_fg(s->rx_truncated, th.text), th);
        add_kv(&d, " hbloss ", fmt_pct(s->hbloss_pct),
               loss_color(s->hbloss_pct, th), th);
      } else {
        add_kv(&a, " unres ", std::to_string(s->relay_unresolved),
               cnt_fg(s->relay_unresolved, th.text), th);
        add_kv(&a, " sendfail ", std::to_string(s->relay_sendfail),
               cnt_fg(s->relay_sendfail, th.text), th);
        add_kv(&a, " bindfail ", std::to_string(s->relay_bindfail),
               cnt_fg(s->relay_bindfail, th.text), th);
        add_kv(&b, " throttle ", std::to_string(s->tcp_thr),
               cnt_fg(s->tcp_thr, th.text), th);
        add_kv(&b, " bad ", std::to_string(s->tcp_bad),
               cnt_fg(s->tcp_bad, th.text), th);
        add_kv(&b, " txsfail ", std::to_string(s->tcp_send_fail),
               cnt_fg(s->tcp_send_fail, th.text), th);
        add_kv(&b, " fderr ", std::to_string(s->tcp_fd_err),
               cnt_fg(s->tcp_fd_err, th.text), th);
        add_kv(&d, " rtt ",
               fmt_rtt_short(s->rtt_ms) + "/" + fmt_rtt_short(s->rtt_10s_ms),
               th.text, th);
        add_kv(&d, " blk ",
               std::to_string(s->blk_tx) + "/" + std::to_string(s->blk_rx),
               th.text, th);
        add_kv(&d, " pace ", fmt_rate_short(s->pace_mbps), th.text, th);
      }
    }

    UiLine rowline(inner, th.panel, th.color);
    rowline.raw(a.finish(th.text, th.panel), c1);
    rowline.add(" ", th.text, th.panel);
    rowline.add(gl.v, th.border, th.panel);
    rowline.add(" ", th.text, th.panel);
    rowline.raw(b.finish(th.text, th.panel), c2);
    rowline.add(" ", th.text, th.panel);
    rowline.add(gl.v, th.border, th.panel);
    rowline.add(" ", th.text, th.panel);
    if (c3 > 0) {
      rowline.raw(d.finish(th.text, th.panel), c3);
    }
    panel_body(out, th, gl, cols, [&](UiLine* l) {
      l->raw(rowline.finish(th.text, th.panel), inner);
    });
  }
  panel_bottom(out, th, gl, cols);
}

// ── 页脚 ────────────────────────────────────────────────────────────────────

void build_footer(std::vector<std::string>* out, const RenderCtx& ctx) {
  const Theme& th = ctx.th;
  UiLine l(ctx.cols, th.header, th.color);
  struct Key {
    const char* key;
    const char* desc;
  };
  static const Key kKeys[] = {
      {"q", "quit"},  {"Tab", "instance"}, {"j/k", "worker"},
      {"c", "chart"}, {"p", "pause"},      {"r", "reset"},
  };
  l.add(" ", th.text, th.header);
  // 右下角: 终端尺寸 + 刷新周期; 方便确认当前布局落在哪个宽高断点.
  std::string tail = std::to_string(ctx.cols) + "x" + std::to_string(ctx.rows) +
                     "  refresh " + std::to_string(ctx.refresh_ms) + "ms";
  const int tail_w = text_cols(tail);
  for (const Key& k : kKeys) {
    if (l.remaining() < 12 + tail_w + 2) {
      break;
    }
    l.add(k.key, th.accent, th.header, true);
    l.add(" ", th.text, th.header);
    l.add(k.desc, th.muted, th.header);
    l.add("  ", th.text, th.header);
  }
  if (l.remaining() > tail_w + 1) {
    l.repeat(" ", l.remaining() - tail_w - 1, th.text, th.header);
    l.add(tail, th.muted, th.header);
  }
  out->push_back(l.finish(th.text, th.header));
}

// ── TUI 总装 ────────────────────────────────────────────────────────────────

}  // namespace

std::vector<std::string> render_tui(const RenderCtx& ctx) {
  std::vector<std::string> lines;
  const Theme& th = ctx.th;
  if (ctx.cols < 64 || ctx.rows < 18) {
    UiLine l(ctx.cols, th.bg, th.color);
    l.add(" terminal too small: need at least 64x18 (q quit)", th.warn, th.bg,
          true);
    lines.push_back(l.finish(th.text, th.bg));
    return lines;
  }
  const std::vector<Conn>& conns = *ctx.conns;
  const std::size_t n = conns.size();
  const std::size_t sel = std::min(ctx.sel_inst, n - 1);

  build_top_bar(&lines, ctx);

  // 高度预算:
  //   header 1 + overview(disp_n+4) + focus 7 + footer 1 = disp_n + 13
  //   chart = plot_h + 3, detail = 6.
  std::size_t disp_n = std::min<std::size_t>(n, 12);
  const std::size_t max_fit =
      static_cast<std::size_t>(std::max(1, ctx.rows - 18));
  if (disp_n > max_fit) {
    disp_n = max_fit;
  }
  if (disp_n < 1) {
    disp_n = 1;
  }
  std::size_t win_start = 0;
  if (disp_n < n) {
    if (sel > disp_n / 2) {
      win_start = sel - disp_n / 2;
    }
    if (win_start + disp_n > n) {
      win_start = n - disp_n;
    }
  }

  const int fixed_no_plot = static_cast<int>(disp_n) + 13;
  const int rem = ctx.rows - fixed_no_plot;
  bool show_detail = false;
  int plot_h = 1;
  int chart_stack = 0;
  const bool tile_charts = ctx.cols >= 160 && rem >= 18;
  if (tile_charts) {
    if (rem >= 24) {  // 3 行图 (每格 >=3) + detail 6
      show_detail = true;
      plot_h = std::clamp((rem - 6) / 3 - 3, 3, 10);
    } else {
      plot_h = std::clamp(rem / 3 - 3, 3, 10);
    }
  } else if (rem >= 12 && (ctx.cols < 110 || rem >= 18)) {
    // 高度足够但不够两列: 单列纵向继续堆, 每张至少 3 行图 (总高 6).
    // 宽终端 (>=110) 优先保住 6 行 DETAIL, 只有余量 >=12 时才叠第二张.
    show_detail = ctx.cols >= 110;
    const int usable = rem - (show_detail ? 6 : 0);
    chart_stack = std::clamp(usable / 6, 2, 6);
    plot_h = std::clamp(usable / chart_stack - 3, 3, 10);
  } else if (ctx.cols >= 110 && rem >= 12) {
    show_detail = true;
    plot_h = std::clamp(rem - 9, 3, 10);
  } else {
    plot_h = std::clamp(rem - 3, 1, 10);
  }

  build_overview(&lines, ctx, disp_n, win_start);
  build_focus(&lines, ctx);
  if (tile_charts) {
    build_chart_tiles(&lines, ctx, plot_h);
  } else if (chart_stack > 0) {
    build_chart_stack(&lines, ctx, plot_h, chart_stack);
  } else {
    build_chart(&lines, ctx, plot_h);
  }
  if (show_detail) {
    build_detail(&lines, ctx);
  }
  build_footer(&lines, ctx);

  if (lines.size() > static_cast<std::size_t>(ctx.rows)) {
    lines.resize(static_cast<std::size_t>(ctx.rows));
  }
  while (lines.size() < static_cast<std::size_t>(ctx.rows)) {
    UiLine l(ctx.cols, th.bg, th.color);
    lines.push_back(l.finish(th.text, th.bg));
  }
  return lines;
}

// ── --once 纯文本输出 (脚本友好, 无 ANSI) ───────────────────────────────────

namespace {

std::string plain_row(const Conn& c, std::size_t w, bool selected) {
  const monitor::SlotSnapshot& s = c.snap.slots[w];
  std::string strm = "-";
  if (s.tcp_max > 0) {
    strm = std::to_string(s.tcp_active) + "/" + std::to_string(s.tcp_max);
  }
  const double up = direction_up(c.snap.header, s);
  const double down = direction_down(c.snap.header, s);
  const double loss = link_window_loss(s);
  char line[256];
  std::snprintf(line, sizeof(line),
                "%c%2zu %-6s %-5s %-7s %-7s %-6s %-5s %-7s %-7s %-2llu %-5s",
                selected ? '>' : ' ', w, s.active != 0 ? "active" : "idle",
                strm.c_str(), fmt_rate_short(up).c_str(),
                fmt_rate_short(down).c_str(), fmt_rtt_short(s.rtt_ms).c_str(),
                fmt_pct(loss).c_str(),
                fmt_rate_short(s.link_rate_bps / 1e6).c_str(),
                fmt_rate_short(s.tcp_budget_bps / 1e6).c_str(),
                static_cast<unsigned long long>(s.link_bo),
                fmt_bytes_short(s.tcp_win).c_str());
  return line;
}

}  // namespace

std::vector<std::string> render_once_lines(const std::vector<Conn>& conns) {
  std::vector<std::string> lines;
  lines.push_back("GA WATCH once");
  lines.push_back(
      "  W STATE  STRM  UP      DOWN    RTT    LOSS  LINK    TCP     BO WIN");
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
    } else {
      head += std::string("  ") +
              (c.fd >= 0 ? "waiting for snapshot" : "disconnected");
    }
    if (!c.err.empty()) {
      head += "  (" + c.err + ")";
    }
    lines.push_back(head);
    if (!c.have) {
      continue;
    }
    for (std::size_t w = 0; w < c.snap.slots.size(); ++w) {
      lines.push_back(plain_row(c, w, false));
      const monitor::SlotSnapshot& s = c.snap.slots[w];
      if (s.active == 0) {
        continue;
      }
      char l1[320];
      std::snprintf(
          l1, sizeof(l1),
          "  relay flows %u/%u pin %u/%u up %llu down %llu bad %llu trunc %llu "
          "exp %llu | tcp open %llu fail %llu timeout %llu full %llu idle "
          "%llu retx %llu/%llu wlim %llu thr %llu",
          s.relay_flows, s.relay_max, s.relay_pinned, s.relay_pinned_max,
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
          static_cast<unsigned long long>(s.tcp_thr));
      lines.push_back(l1);
      const auto& hdr = c.snap.header;
      const bool is_client =
          static_cast<monitor::Role>(hdr.role) == monitor::Role::kClient;
      const double tcp_up = is_client ? s.tcp_tx_mbps : s.tcp_rx_mbps;
      const double tcp_down = is_client ? s.tcp_rx_mbps : s.tcp_tx_mbps;
      const double udp_up = is_client ? s.udp_tx_mbps : s.udp_rx_mbps;
      const double udp_down = is_client ? s.udp_rx_mbps : s.udp_tx_mbps;
      char l2[512];
      std::snprintf(
          l2, sizeof(l2),
          "  link rate %s  udp_cap %s  tcp_bud %s  tcp_tx %s  tcp_rx %s  "
          "udp_tx %s  udp_rx %s  rtt_base %s  thr %s  loss %s  paused "
          "%lldms  cong %lldms",
          fmt_rate_long(s.link_rate_bps / 1e6).c_str(),
          fmt_rate_long(s.udp_cap_bps / 1e6).c_str(),
          fmt_rate_long(s.tcp_budget_bps / 1e6).c_str(),
          fmt_rate_long(tcp_up).c_str(), fmt_rate_long(tcp_down).c_str(),
          fmt_rate_long(udp_up).c_str(), fmt_rate_long(udp_down).c_str(),
          fmt_rtt_long(s.rtt_base_ms).c_str(),
          fmt_rtt_long(s.rtt_thr_ms).c_str(), fmt_pct(s.loss_pct).c_str(),
          static_cast<long long>(s.paused_ms),
          static_cast<long long>(s.cong_ms));
      lines.push_back(l2);
      char l3[360];
      std::snprintf(
          l3, sizeof(l3),
          "  cable %s  rx %llu  tx %llu  txfail %llu  bad %llu  trunc %llu  "
          "rtt %s/%s  hbloss %s  blk %llu/%llu  pace %s",
          s.cable_kind == 1 ? "faketcp" : "udp",
          static_cast<unsigned long long>(s.rx_frames),
          static_cast<unsigned long long>(s.tx_frames),
          static_cast<unsigned long long>(s.tx_failed),
          static_cast<unsigned long long>(s.rx_malformed),
          static_cast<unsigned long long>(s.rx_truncated),
          fmt_rtt_short(s.rtt_ms).c_str(), fmt_rtt_short(s.rtt_10s_ms).c_str(),
          fmt_pct(s.hbloss_pct).c_str(),
          static_cast<unsigned long long>(s.blk_tx),
          static_cast<unsigned long long>(s.blk_rx),
          fmt_rate_short(s.pace_mbps).c_str());
      lines.push_back(l3);
    }
  }
  return lines;
}

}  // namespace ga::watch
