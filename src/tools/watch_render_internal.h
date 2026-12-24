#pragma once

#include <algorithm>
#include <cmath>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "tools/watch_render.h"

// watch_render 内部共享件: 行缓冲, 边框拼装, 数值格式与各面板块的入口.
// 只给 tools/watch_render_*.cpp 用, 不是公开 API.
namespace ga::watch {

std::string_view clip_cols(std::string_view s, int max_cols);
std::string clip_string(const std::string& s, int max_cols);
std::size_t utf8_char_len(unsigned char c);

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
         int bg, bool bold = false);
void panel_top(std::vector<std::string>* out, const Theme& th, const Glyphs& gl,
               int cols, const std::string& title, const std::string& right);
void panel_rule(std::vector<std::string>* out, const Theme& th,
                const Glyphs& gl, int cols);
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
                  const Glyphs& gl, int cols);
std::string wrap_inner(UiLine* content, int cols, const Theme& th,
                       const Glyphs& gl, int inner);

std::string fmt_rate_short(double mbps);
std::string fmt_rate_long(double mbps);
std::string fmt_rtt_short(double ms);
std::string fmt_rtt_long(double ms);
std::string fmt_pct(double pct);
std::string fmt_count(std::uint64_t n);
std::string fmt_bytes_short(std::uint64_t bytes);
std::string fmt_volume(std::uint64_t bytes);
std::string fmt_uptime(std::int64_t ns);
std::string local_hms();

extern const char* const kMetricNames[6];
double metric_value(const ChartSample& s, int metric);
int metric_color(int metric, const Theme& th);
double nice_ceiling(double v);
std::size_t slot_count(const Conn& c);
int active_slots(const Conn& c);
std::size_t display_slot(const Conn& c, bool selected, std::size_t sel_worker);
int rtt_color(double rtt_ms, double thr_ms, const Theme& th);
int loss_color(double pct, const Theme& th);
double link_window_loss(const monitor::SlotSnapshot& s);

void build_top_bar(std::vector<std::string>* out, const RenderCtx& ctx);
void build_overview(std::vector<std::string>* out, const RenderCtx& ctx,
                    std::size_t disp_n, std::size_t win_start);
void build_focus(std::vector<std::string>* out, const RenderCtx& ctx);
void build_chart(std::vector<std::string>* out, const RenderCtx& ctx,
                 int plot_h);
void build_chart_tiles(std::vector<std::string>* out, const RenderCtx& ctx,
                       int plot_h);
void build_chart_stack(std::vector<std::string>* out, const RenderCtx& ctx,
                       int plot_h, int rows);
void build_detail(std::vector<std::string>* out, const RenderCtx& ctx);
void build_footer(std::vector<std::string>* out, const RenderCtx& ctx);

}  // namespace ga::watch
