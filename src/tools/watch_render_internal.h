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

// 语义样式表: 把颜色和字重收在一处, 渲染函数只按角色取样式.
// 面板/分组标题 accent+粗, 字段名 muted, 强调主值 bright+粗, 普通值 text,
// 次要值/百分比 muted, 状态值按 good/warn/bad; 具体色值仍由 Theme 决定.
struct Styles {
  Style title;
  Style subtitle;
  Style header;
  Style label;
  Style primary;
  Style primary_soft;
  Style value;
  Style value_strong;
  Style secondary;
  Style placeholder;
  Style good;
  Style good_strong;
  Style warn;
  Style warn_strong;
  Style bad;
  Style bad_strong;
  Style accent;
  Style accent_strong;
  Style blue;
  Style blue_strong;
  Style purple;
  Style purple_strong;
  Style axis;
  Style grid;
  Style border;
};

Styles make_styles(const Theme& th);
// 方向配色唯一出处: RX 用 blue, TX 用 purple (accent 留给标题/高亮).
inline Style tx_style(const Styles& st) { return st.purple_strong; }
inline Style rx_style(const Styles& st) { return st.blue_strong; }
inline Style with_bold(Style s, bool bold) {
  s.bold = bold;
  return s;
}
inline Style strong_style(Style s) {
  s.bold = true;
  return s;
}

class UiLine {
 public:
  UiLine(int width, bool color) : width_(std::max(0, width)), color_(color) {}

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

  void add(std::string_view text, Style st, int bg) {
    add(text, st.fg, bg, st.bold);
  }

  void addf(int fg, int bg, bool bold, const char* fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    add(buf, fg, bg, bold);
  }

  void addf(Style st, int bg, const char* fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    add(buf, st, bg);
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

  void repeat(std::string_view glyph, int n, Style st, int bg) {
    repeat(glyph, n, st.fg, bg, st.bold);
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

  std::string finish(Style st, int bg, std::string_view fill = " ") {
    return finish(st.fg, bg, fill);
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
  bool color_;
  int col_ = 0;
  std::string out_;
};

void put(UiLine* l, std::string_view text, int width, bool right, int fg,
         int bg, bool bold = false);
void put(UiLine* l, std::string_view text, int width, bool right, Style st,
         int bg);
struct PanelSpan {
  std::string text;
  Style style;
};
void panel_top(std::vector<std::string>* out, const Theme& th, const Glyphs& gl,
               int cols, const std::string& title, const std::string& right);
void panel_top_parts(std::vector<std::string>* out, const Theme& th,
                     const Glyphs& gl, int cols, const std::string& title,
                     const std::vector<PanelSpan>& right,
                     bool all_bold = false);
void panel_rule(std::vector<std::string>* out, const Theme& th,
                const Glyphs& gl, int cols);
template <typename Fn>
void panel_body_rb(std::vector<std::string>* out, const Theme& th,
                   const Glyphs& gl, int cols, std::string_view rb_glyph,
                   Style rb_style, Fn&& build) {
  const Styles st = make_styles(th);
  const int inner = std::max(0, cols - 6);
  UiLine content(inner, th.color);
  build(&content);
  const std::string c = content.finish(st.value, th.panel);
  UiLine row(cols, th.color);
  row.add(" ", st.value, th.bg);
  row.add(gl.v, st.border, th.panel);
  row.add(" ", st.value, th.panel);
  row.raw(c, inner);
  row.add(" ", st.value, th.panel);
  row.add(rb_glyph, rb_style, th.panel);
  row.add(" ", st.value, th.bg);
  out->push_back(row.finish(st.value, th.bg));
}
template <typename Fn>
void panel_body(std::vector<std::string>* out, const Theme& th,
                const Glyphs& gl, int cols, Fn&& build) {
  const Styles st = make_styles(th);
  panel_body_rb(out, th, gl, cols, gl.v, st.border, std::forward<Fn>(build));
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
std::string fmt_cpu_pct(double pct);
std::string fmt_count(std::uint64_t n);
std::string fmt_bytes_short(std::uint64_t bytes);
std::string fmt_volume(std::uint64_t bytes);
std::string fmt_uptime(std::int64_t ns);
std::string local_hms();

extern const char* const kMetricNames[kMetricCount];
double metric_value(const ChartSample& s, int metric);
Style metric_style(int metric, const Styles& st);
double nice_ceiling(double v);
std::size_t slot_count(const Conn& c);
int active_slots(const Conn& c);
std::size_t display_slot(const Conn& c, bool selected, std::size_t sel_worker);
Style rtt_style(double rtt_ms, double thr_ms, const Styles& st);
Style loss_style(double pct, const Styles& st);

void build_top_bar(std::vector<std::string>* out, const RenderCtx& ctx);
void build_overview(std::vector<std::string>* out, const RenderCtx& ctx,
                    std::size_t disp_n, std::size_t win_start);
void build_focus(std::vector<std::string>* out, const RenderCtx& ctx);
void build_chart(std::vector<std::string>* out, const RenderCtx& ctx,
                 int plot_h);
// 平铺/堆叠按总高度分配每张图的绘图行数, 把余量均匀加到前几行, 避免底部
// 留下空行.
void build_chart_tiles(std::vector<std::string>* out, const RenderCtx& ctx,
                       int total_height);
void build_chart_stack(std::vector<std::string>* out, const RenderCtx& ctx,
                       int total_height, int rows);
// DETAIL 布局先于图表高度预算: 返回 0 表示当前尺寸下不显示 DETAIL.
struct DetailLayoutInfo {
  int height = 0;
  bool compact = false;
  bool has_hidden = false;
};
DetailLayoutInfo detail_layout_info(const RenderCtx& ctx, int rem);
void build_detail(std::vector<std::string>* out, const RenderCtx& ctx,
                  int panel_height);
void build_footer(std::vector<std::string>* out, const RenderCtx& ctx);

}  // namespace ga::watch
