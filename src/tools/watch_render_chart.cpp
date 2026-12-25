#include "tools/watch_render_internal.h"

namespace ga::watch {

void build_chart_panel(std::vector<std::string>* out, const RenderCtx& ctx,
                       int plot_h, int width, int metric) {
  const Theme& th = ctx.th;
  const Glyphs& gl = ctx.gl;
  const Styles st = make_styles(th);
  const int cols = width;
  const int inner = cols - 6;
  const std::vector<Conn>& conns = *ctx.conns;
  const std::size_t n = conns.size();
  const std::size_t sel = std::min(ctx.sel_inst, n - 1);
  const Conn& c = conns[sel];
  const std::size_t total_slots = slot_count(c);
  const std::size_t w = std::min(ctx.sel_worker, total_slots - 1);
  const Style series_style = metric_style(metric, st);
  const bool rate_metric = metric <= 3;
  const int dec = rate_metric ? 2 : 1;
  // 第一个指标叠加两条序列: 黄线 = 探测速率 R, 柱 = 该采样 TX/RX 较大的方向
  // (柱色随方向变化, TX 与 FOCUS 的 TX 行同色, RX 同色). 文本图只有高度一维,
  // 三条以上就互相盖住, 所以吞吐只取较大值.
  const bool overlay = metric == 0;

  struct Pt {
    double v;         // 柱高 (overlay 时是吞吐; 其它指标是唯一序列)
    double link;      // overlay 时同采样的探测速率 R
    Style bar_style;  // overlay 时柱色 (按较大的方向选 TX/RX)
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
      const Style bar_style =
          sm.up_mbps >= sm.down_mbps ? st.accent_strong : st.blue_strong;
      vals.push_back(Pt{v, sm.link_mbps, bar_style, sm.t_ns});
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
        peak_tx = p.bar_style.fg == st.accent.fg;
      }
    }
    const Pt& last = vals.back();
    const char* now_dir = last.bar_style.fg == st.accent.fg ? "TX" : "RX";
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
  std::vector<Style> bar_style(static_cast<std::size_t>(plot_w), series_style);
  // overlay 时每个采样列探测线所在的高度 (未覆盖的列 -1).
  std::vector<double> line_h(static_cast<std::size_t>(plot_w), -1.0);
  for (int col = 0; col < shown; ++col) {
    const int vi = nvals - shown + col;
    const Pt& p = vals[static_cast<std::size_t>(vi)];
    const double f = (p.v - ymin) / (ymax - ymin);
    const std::size_t at = static_cast<std::size_t>(start_col + col);
    heights[at] = std::clamp(f, 0.0, 1.0) * static_cast<double>(ph);
    if (overlay) {
      bar_style[at] = p.bar_style;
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
    row.add(lab, st.axis, th.panel);
    row.add(" ", st.value, th.panel);
    row.add(gl.axis_v, st.border, th.panel);

    if (vals.empty()) {
      const std::string msg = " collecting samples... ";
      const int mw = std::min(text_cols(msg), plot_w);
      if (r == mid_row || (ph == 1 && r == 0)) {
        const int before = std::max(0, (plot_w - mw) / 2);
        row.repeat(" ", before, st.value, th.panel);
        row.add(clip_cols(msg, mw), st.secondary, th.panel);
        row.repeat(" ", std::max(0, plot_w - before - mw), st.value, th.panel);
      } else {
        row.repeat(" ", plot_w, st.value, th.panel);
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
          row.add(gl.h, st.warn_strong, th.panel);
        } else if (b < full) {
          row.add(gl.bar_full, bar_style[ci], th.panel);
        } else if (b == full && frac > 0.12 && full < ph) {
          const int lv =
              std::clamp(static_cast<int>(std::lround(frac * 8.0)), 1, 7);
          row.add(gl.partial[lv], bar_style[ci], th.panel);
        } else if (guide) {
          row.add(gl.guide, st.grid, th.panel);
        } else {
          row.add(" ", st.value, th.panel);
        }
      }
    }
    out->push_back(wrap_inner(&row, cols, th, gl, inner));
  }

  // x 轴标注行
  UiLine x(inner, th.panel, th.color);
  x.repeat(" ", axis_w, st.value, th.panel);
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
  x.add(left_lab, st.secondary, th.panel);
  const std::string right_lab = "now";
  const int fill = inner - x.used() - text_cols(right_lab);
  if (fill > 0) {
    x.repeat(" ", fill, st.value, th.panel);
  }
  x.add(right_lab, st.accent_strong, th.panel);
  panel_body(out, th, gl, cols,
             [&](UiLine* l) { l->raw(x.finish(st.value, th.panel), inner); });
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
  const Styles st = make_styles(th);
  const int cols = ctx.cols;
  const int left_w = cols / 2;
  const int right_w = cols - left_w;
  UiLine gap_line(2, th.panel, th.color);
  gap_line.repeat(" ", 2, st.value, th.panel);
  const std::string gap = gap_line.finish(st.value, th.panel);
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

}  // namespace ga::watch
