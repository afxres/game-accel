#include "tools/watch_render_internal.h"

namespace ga::watch {
namespace {

// Braille 2x4 点阵: 行 0..3 自上而下, 列 0..1 自左而右.
constexpr std::uint8_t kBrailleBits[4][2] = {
    {0x01, 0x08},
    {0x02, 0x10},
    {0x04, 0x20},
    {0x40, 0x80},
};

struct BrailleLayer {
  double priority = -1.0;
  Style style;
  std::uint8_t bits = 0;
};

struct BrailleCanvas {
  int cols;
  int rows;
  std::vector<std::uint8_t> bits;
  std::vector<Style> style;
  std::vector<std::array<BrailleLayer, 4>> layers;

  BrailleCanvas(int c, int r)
      : cols(c),
        rows(r),
        bits(static_cast<std::size_t>(c * r), 0),
        style(static_cast<std::size_t>(c * r)),
        layers(static_cast<std::size_t>(c * r)) {}

  void dot(int x, int y, Style s, double priority) {
    if (x < 0 || y < 0 || x >= cols * 2 || y >= rows * 4) {
      return;
    }
    const int cy = y / 4;
    const int cx = x / 2;
    const std::size_t idx = static_cast<std::size_t>(cy * cols + cx);
    const std::uint8_t bit = kBrailleBits[y % 4][x % 2];
    BrailleLayer* free_layer = nullptr;
    for (BrailleLayer& layer : layers[idx]) {
      if (layer.priority == priority) {
        layer.bits = static_cast<std::uint8_t>(layer.bits | bit);
        return;
      }
      if (layer.priority < 0.0 && free_layer == nullptr) {
        free_layer = &layer;
      }
    }
    if (free_layer != nullptr) {
      free_layer->priority = priority;
      free_layer->style = s;
      free_layer->bits = bit;
    }
  }

  void line(int x0, int y0, int x1, int y1, Style s, double priority) {
    const int dx = x0 < x1 ? x1 - x0 : x0 - x1;
    const int sx = x0 < x1 ? 1 : -1;
    const int dy = -(y0 < y1 ? y1 - y0 : y0 - y1);
    const int sy = y0 < y1 ? 1 : -1;
    int err = dx + dy;
    for (;;) {
      dot(x0, y0, s, priority);
      if (x0 == x1 && y0 == y1) {
        break;
      }
      const int e2 = 2 * err;
      if (e2 >= dy) {
        err += dy;
        x0 += sx;
      }
      if (e2 <= dx) {
        err += dx;
        y0 += sy;
      }
    }
  }

  // 合并各序列到最终字符格: 同格内点迹不同时只保留高优先级 (避免同色双线);
  // 点迹完全重合时按每 4 个终端格轮流取色, 让重合的序列都还能看到.
  void resolve() {
    for (int cy = 0; cy < rows; ++cy) {
      for (int cx = 0; cx < cols; ++cx) {
        const std::size_t idx = static_cast<std::size_t>(cy * cols + cx);
        const BrailleLayer* active[4] = {};
        int n = 0;
        for (const BrailleLayer& layer : layers[idx]) {
          if (layer.priority >= 0.0 && layer.bits != 0) {
            active[n++] = &layer;
          }
        }
        if (n == 0) {
          bits[idx] = 0;
          continue;
        }
        for (int i = 0; i < n; ++i) {
          for (int j = i + 1; j < n; ++j) {
            if (active[j]->priority > active[i]->priority) {
              const BrailleLayer* tmp = active[i];
              active[i] = active[j];
              active[j] = tmp;
            }
          }
        }
        const BrailleLayer* top = active[0];
        int same = 0;
        for (int i = 0; i < n; ++i) {
          if (active[i]->bits == top->bits) {
            ++same;
          }
        }
        const BrailleLayer* chosen = top;
        if (same > 1) {
          const int want = (cx / 4) % same;
          int seen = 0;
          for (int i = 0; i < n; ++i) {
            const BrailleLayer* layer = active[i];
            if (layer->bits != top->bits) {
              continue;
            }
            if (seen == want) {
              chosen = layer;
              break;
            }
            ++seen;
          }
        }
        bits[idx] = chosen->bits;
        style[idx] = chosen->style;
      }
    }
  }

  // 在空单元格里画稀疏参考线, 不覆盖已有数据点.
  void guide(int row, Style s) {
    if (row < 0 || row >= rows) {
      return;
    }
    for (int cx = 0; cx < cols; ++cx) {
      const std::size_t idx = static_cast<std::size_t>(row * cols + cx);
      if (bits[idx] != 0) {
        continue;
      }
      bits[idx] = kBrailleBits[2][0];
      style[idx] = s;
    }
  }
};

struct AsciiLayer {
  double priority = -1.0;
  Style style;
  bool used = false;
};

// ASCII 1x1 字符格画布: 与 BrailleCanvas 同角色, 只是每格一个点, 多序列同格时
// 按优先级排序后每 4 个终端格轮换取色, 避免重合/交叉的线永远只看见一条.
struct AsciiCanvas {
  int cols;
  int rows;
  std::vector<std::uint8_t> bits;
  std::vector<std::uint8_t> guide_cell;
  std::vector<Style> style;
  std::vector<std::array<AsciiLayer, 4>> layers;

  AsciiCanvas(int c, int r)
      : cols(c),
        rows(r),
        bits(static_cast<std::size_t>(c * r), 0),
        guide_cell(static_cast<std::size_t>(c * r), 0),
        style(static_cast<std::size_t>(c * r)),
        layers(static_cast<std::size_t>(c * r)) {}

  void dot(int x, int y, Style s, double priority) {
    if (x < 0 || y < 0 || x >= cols || y >= rows) {
      return;
    }
    const std::size_t idx = static_cast<std::size_t>(y * cols + x);
    AsciiLayer* free_layer = nullptr;
    for (AsciiLayer& layer : layers[idx]) {
      if (layer.used && layer.priority == priority) {
        return;
      }
      if (!layer.used && free_layer == nullptr) {
        free_layer = &layer;
      }
    }
    if (free_layer != nullptr) {
      free_layer->priority = priority;
      free_layer->style = s;
      free_layer->used = true;
    }
  }

  void line(int x0, int y0, int x1, int y1, Style s, double priority) {
    const int dx = x0 < x1 ? x1 - x0 : x0 - x1;
    const int sx = x0 < x1 ? 1 : -1;
    const int dy = -(y0 < y1 ? y1 - y0 : y0 - y1);
    const int sy = y0 < y1 ? 1 : -1;
    int err = dx + dy;
    for (;;) {
      dot(x0, y0, s, priority);
      if (x0 == x1 && y0 == y1) {
        break;
      }
      const int e2 = 2 * err;
      if (e2 >= dy) {
        err += dy;
        x0 += sx;
      }
      if (e2 <= dx) {
        err += dx;
        y0 += sy;
      }
    }
  }

  void resolve() {
    for (int cy = 0; cy < rows; ++cy) {
      for (int cx = 0; cx < cols; ++cx) {
        const std::size_t idx = static_cast<std::size_t>(cy * cols + cx);
        bits[idx] = 0;
        guide_cell[idx] = 0;
        const AsciiLayer* active[4] = {};
        int n = 0;
        for (const AsciiLayer& layer : layers[idx]) {
          if (layer.used) {
            active[n++] = &layer;
          }
        }
        if (n == 0) {
          continue;
        }
        for (int i = 0; i < n; ++i) {
          for (int j = i + 1; j < n; ++j) {
            if (active[j]->priority > active[i]->priority) {
              const AsciiLayer* tmp = active[i];
              active[i] = active[j];
              active[j] = tmp;
            }
          }
        }
        const AsciiLayer* chosen = active[(cx / 4) % n];
        bits[idx] = 1;
        style[idx] = chosen->style;
      }
    }
  }

  void guide(int row, Style s) {
    if (row < 0 || row >= rows) {
      return;
    }
    for (int cx = 0; cx < cols; ++cx) {
      const std::size_t idx = static_cast<std::size_t>(row * cols + cx);
      if (bits[idx] != 0) {
        continue;
      }
      bits[idx] = 1;
      guide_cell[idx] = 1;
      style[idx] = s;
    }
  }
};

std::string braille_glyph(std::uint8_t bits) {
  if (bits == 0) {
    return " ";
  }
  const unsigned cp = 0x2800u + bits;
  char buf[3];
  buf[0] = static_cast<char>(0xE0 | (cp >> 12));
  buf[1] = static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
  buf[2] = static_cast<char>(0x80 | (cp & 0x3F));
  return std::string(buf, sizeof(buf));
}

void append_braille_row(UiLine* row, const BrailleCanvas& canvas, int cy,
                        const Styles& st, int panel_bg) {
  const std::size_t base = static_cast<std::size_t>(cy * canvas.cols);
  int cx = 0;
  while (cx < canvas.cols) {
    const std::size_t idx0 = base + static_cast<std::size_t>(cx);
    const Style run_style =
        canvas.bits[idx0] != 0 ? canvas.style[idx0] : st.value;
    std::string text;
    while (cx < canvas.cols) {
      const std::size_t idx = base + static_cast<std::size_t>(cx);
      const Style cell_style =
          canvas.bits[idx] != 0 ? canvas.style[idx] : st.value;
      if (cell_style.fg != run_style.fg || cell_style.bold != run_style.bold) {
        break;
      }
      text += braille_glyph(canvas.bits[idx]);
      ++cx;
    }
    row->add(text, run_style, panel_bg);
  }
}

void append_ascii_row(UiLine* row, const AsciiCanvas& canvas, int cy,
                      const Styles& st, const Glyphs& gl, int panel_bg) {
  const std::size_t base = static_cast<std::size_t>(cy * canvas.cols);
  auto cell_char = [&](std::size_t idx) -> char {
    if (canvas.bits[idx] == 0) {
      return ' ';
    }
    return canvas.guide_cell[idx] != 0 ? gl.guide[0] : gl.dot[0];
  };
  auto cell_style = [&](std::size_t idx) -> Style {
    return canvas.bits[idx] != 0 ? canvas.style[idx] : st.value;
  };
  int cx = 0;
  while (cx < canvas.cols) {
    const std::size_t idx0 = base + static_cast<std::size_t>(cx);
    const Style run_style = cell_style(idx0);
    const char run_char = cell_char(idx0);
    std::string text;
    while (cx < canvas.cols) {
      const std::size_t idx = base + static_cast<std::size_t>(cx);
      const Style s = cell_style(idx);
      if (s.fg != run_style.fg || s.bold != run_style.bold ||
          cell_char(idx) != run_char) {
        break;
      }
      text.push_back(run_char);
      ++cx;
    }
    row->add(text, run_style, panel_bg);
  }
}

struct ChartPt {
  double v = 0.0;        // 主序列 (单序列指标与统计用)
  double up = 0.0;       // TX 方向速率
  double down = 0.0;     // RX 方向速率
  double link = 0.0;     // 探测速率 R
  double udp_cap = 0.0;  // UDP cap (0.90R or 0.45R by active TCP)
  double tcp = 0.0;      // TCP budget
  double rtt = 0.0;      // 瞬时 RTT
  double rtt_base = -1.0;
  double rtt_thr = -1.0;
  double ploss = -1.0;
  double closs = -1.0;
  double hbloss = -1.0;
  double peer_ploss = -1.0;
  double peer_closs = -1.0;
  double peer_hbloss = -1.0;
  std::int64_t t = 0;
};

struct ChartSeries {
  double ChartPt::* member;
  Style style;
  double priority;
  const char* label;
};

struct SeriesStats {
  bool valid = false;
  double min = 0.0;
  double cur = 0.0;
  double max = 0.0;
};

SeriesStats calc_series_stats(const std::vector<ChartPt>& vals,
                              double ChartPt::* member, std::size_t begin,
                              std::size_t end) {
  SeriesStats out;
  for (std::size_t i = begin; i < end; ++i) {
    const double v = vals[i].*member;
    if (!std::isfinite(v) || v < 0.0) {
      continue;
    }
    if (!out.valid) {
      out.min = out.cur = out.max = v;
      out.valid = true;
    } else {
      out.min = std::min(out.min, v);
      out.max = std::max(out.max, v);
      out.cur = v;
    }
  }
  return out;
}

std::string format_stats(const SeriesStats& s, int dec, bool full) {
  char buf[96];
  if (!s.valid) {
    return full ? "- - -" : "-";
  }
  if (full) {
    std::snprintf(buf, sizeof(buf), "%.*f %.*f %.*f", dec, s.min, dec, s.cur,
                  dec, s.max);
  } else {
    std::snprintf(buf, sizeof(buf), "%.*f", dec, s.cur);
  }
  return buf;
}

int spans_width(const std::vector<PanelSpan>& parts) {
  int w = 0;
  for (const PanelSpan& p : parts) {
    w += text_cols(p.text);
  }
  return w;
}

int time_to_x(std::int64_t t, std::int64_t t0, std::int64_t window_ns,
              int dot_cols) {
  if (dot_cols <= 1 || window_ns <= 0) {
    return 0;
  }
  const double frac =
      static_cast<double>(t - t0) / static_cast<double>(window_ns);
  return static_cast<int>(
      std::lround(frac * static_cast<double>(dot_cols - 1)));
}

template <typename Canvas>
void draw_series(Canvas* canvas, const std::vector<ChartPt>& vals,
                 double ChartPt::* member, std::int64_t t0,
                 std::int64_t window_ns, int dot_cols, int dot_h, double ymax,
                 Style style, double priority) {
  bool have_prev = false;
  bool have_pre = false;
  std::int64_t pre_t = 0;
  int pre_y = 0;
  int prev_x = 0;
  int prev_y = 0;
  for (const ChartPt& p : vals) {
    const double v = p.*member;
    if (!std::isfinite(v) || v < 0.0) {
      have_prev = false;
      have_pre = false;
      continue;
    }
    const double f = std::clamp(v / ymax, 0.0, 1.0);
    const int y = static_cast<int>(
        std::lround((1.0 - f) * static_cast<double>(dot_h - 1)));
    const int x = time_to_x(p.t, t0, window_ns, dot_cols);
    if (x < 0) {
      have_prev = false;
      have_pre = true;
      pre_t = p.t;
      pre_y = y;
      continue;
    }
    if (x >= dot_cols) {
      continue;
    }
    if (!have_prev) {
      if (have_pre && p.t > pre_t && t0 > pre_t) {
        const double edge_frac =
            static_cast<double>(t0 - pre_t) / static_cast<double>(p.t - pre_t);
        const int edge_y = static_cast<int>(std::lround(
            static_cast<double>(pre_y) +
            (static_cast<double>(y) - static_cast<double>(pre_y)) * edge_frac));
        canvas->dot(0, edge_y, style, priority);
        if (x == 0) {
          if (edge_y != y) {
            canvas->line(0, edge_y, 0, y, style, priority);
          }
        } else {
          canvas->line(0, edge_y, x, y, style, priority);
        }
      } else {
        canvas->dot(x, y, style, priority);
      }
    } else {
      canvas->line(prev_x, prev_y, x, y, style, priority);
    }
    prev_x = x;
    prev_y = y;
    have_prev = true;
    have_pre = false;
  }
}

}  // namespace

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
  const bool rate_metric = metric <= 1;
  const int dec = rate_metric ? 2 : 1;
  // 各指标画多折线: metric 0 = R/RX/TX, metric 1 = R/TCP budget/UDP cap,
  // metric 2 = loss, metric 3 = peer loss, metric 4 = RTT/thr/base.
  // UTF-8 用 Braille 2x4 点阵, ASCII 用 1x1 字符格, 折线规则相同;
  // 同格冲突只保留优先级最高者的点, 点迹完全重合时按每 4 个终端格轮换取色,
  // 避免同色双线或重合序列消失.
  const bool overlay = metric == 0;

  std::vector<ChartPt> vals;
  if (c.have && w < c.history.size()) {
    vals.reserve(c.history[w].size());
    for (const ChartSample& sm : c.history[w]) {
      const double up = sm.up_mbps;
      const double down = sm.down_mbps;
      ChartPt pt;
      pt.v = overlay ? std::max(up, down) : metric_value(sm, metric);
      pt.up = up;
      pt.down = down;
      pt.link = sm.link_mbps;
      pt.udp_cap = sm.udp_cap_mbps;
      pt.tcp = sm.tcp_mbps;
      pt.rtt = sm.rtt_ms;
      pt.rtt_base = sm.rtt_base_ms;
      pt.rtt_thr = sm.rtt_thr_ms;
      pt.ploss = sm.ploss_pct;
      pt.closs = sm.closs_pct;
      pt.hbloss = sm.hbloss_pct;
      pt.peer_ploss = sm.peer_ploss_pct;
      pt.peer_closs = sm.peer_closs_pct;
      pt.peer_hbloss = sm.peer_hbloss_pct;
      pt.t = sm.t_ns;
      vals.push_back(pt);
    }
  }

  const bool fec_enabled =
      c.have && w < c.snap.slots.size() && c.snap.slots[w].fec_enabled != 0;
  std::vector<ChartSeries> series;
  if (overlay) {
    series = {{&ChartPt::link, st.warn_strong, 3.0, "probe R"},
              {&ChartPt::down, rx_style(st), 2.0, "RX"},
              {&ChartPt::up, tx_style(st), 1.0, "TX"}};
  } else if (metric == 1) {
    series = {{&ChartPt::link, st.warn_strong, 3.0, "probe R"},
              {&ChartPt::tcp, st.good_strong, 2.0, "TCP bud"},
              {&ChartPt::udp_cap, st.blue_strong, 1.0, "UDP cap"}};
  } else if (metric == 4) {
    series = {{&ChartPt::rtt, st.warn_strong, 3.0, "RTT"},
              {&ChartPt::rtt_thr, st.bad_strong, 2.0, "thr"},
              {&ChartPt::rtt_base, st.good_strong, 1.0, "base"}};
  } else if (metric == 2) {
    if (fec_enabled) {
      series = {{&ChartPt::ploss, st.bad_strong, 3.0, "ploss"},
                {&ChartPt::closs, st.good_strong, 2.0, "closs"},
                {&ChartPt::hbloss, st.blue_strong, 1.0, "hbloss"}};
    } else {
      series = {{&ChartPt::hbloss, st.blue_strong, 1.0, "hbloss"}};
    }
  } else if (metric == 3) {
    if (fec_enabled) {
      series = {{&ChartPt::peer_ploss, st.bad_strong, 3.0, "ploss"},
                {&ChartPt::peer_closs, st.good_strong, 2.0, "closs"},
                {&ChartPt::peer_hbloss, st.blue_strong, 1.0, "hbloss"}};
    } else {
      series = {{&ChartPt::peer_hbloss, st.blue_strong, 1.0, "hbloss"}};
    }
  } else {
    series = {{&ChartPt::v, series_style, 1.0, "loss"}};
  }

  const std::string title = std::string("CHART ") + gl.bullet + " " +
                            kMetricNames[metric % kMetricCount];
  const int axis_w = 8;  // 6 位数值 + 空格 + 轴
  const int plot_w = std::max(4, inner - axis_w);
  const int ph = std::max(1, plot_h);
  const int dot_cols = gl.utf8 ? plot_w * 2 : plot_w;
  // 所有图共用同一个时间窗: 横轴按时间戳映射到点阵, UTF-8/ASCII 和
  // 半宽/整行只差横向分辨率, 不再用绘图区点数决定显示多少秒.
  const std::int64_t window_ns =
      ctx.chart_window_ns > 0
          ? ctx.chart_window_ns
          : static_cast<std::int64_t>(kDefaultChartWindowS) * 1'000'000'000LL;
  const std::int64_t t1 = vals.empty() ? 0 : vals.back().t;
  const std::int64_t t0 = t1 - window_ns;
  std::size_t first_win = 0;
  while (first_win < vals.size() && vals[first_win].t < t0) {
    ++first_win;
  }

  std::vector<PanelSpan> right_parts;
  if (vals.empty()) {
    right_parts.push_back({"collecting samples...", st.subtitle});
  } else {
    // 右上角按覆盖顺序逐序列报可见时间窗内的 min/cur/max; 放不下时退化为
    // 每序列只报 cur, 再窄只留首序列. ASCII 模式也走同一套, 颜色标签仍有色.
    std::vector<SeriesStats> stats;
    for (const ChartSeries& s : series) {
      stats.push_back(
          calc_series_stats(vals, s.member, first_win, vals.size()));
    }
    auto make_parts = [&](int count, bool full) {
      std::vector<PanelSpan> parts;
      for (int i = 0; i < count; ++i) {
        if (i > 0) {
          parts.push_back({"  ", st.subtitle});
        }
        parts.push_back({series[static_cast<std::size_t>(i)].label,
                         series[static_cast<std::size_t>(i)].style});
        parts.push_back({" ", st.subtitle});
        parts.push_back(
            {format_stats(stats[static_cast<std::size_t>(i)], dec, full),
             st.value});
      }
      return parts;
    };
    const int count = static_cast<int>(series.size());
    std::vector<PanelSpan> full = make_parts(count, true);
    std::vector<PanelSpan> compact = make_parts(count, false);
    const int avail = std::max(0, cols - 4 - 7 - text_cols(title));
    if (spans_width(full) <= avail) {
      right_parts = std::move(full);
    } else if (spans_width(compact) <= avail) {
      right_parts = std::move(compact);
    } else {
      right_parts = make_parts(1, false);
    }
  }
  panel_top_parts(out, th, gl, cols, title, right_parts);

  const double ymin = 0.0;
  const double min_axis = rate_metric ? 0.01 : 1.0;
  double scale_peak = 0.0;
  for (std::size_t i = first_win; i < vals.size(); ++i) {
    const ChartPt& p = vals[i];
    for (const ChartSeries& s : series) {
      const double sv = p.*s.member;
      if (std::isfinite(sv) && sv >= 0.0) {
        scale_peak = std::max(scale_peak, sv);
      }
    }
  }
  const double ymax =
      vals.empty() ? 1.0 : nice_ceiling(std::max(scale_peak * 1.04, min_axis));
  const int mid_row = ph / 2;

  BrailleCanvas canvas(plot_w, ph);
  AsciiCanvas ascii_canvas(plot_w, ph);
  if (!vals.empty()) {
    const int dot_h = gl.utf8 ? ph * 4 : ph;
    if (gl.utf8) {
      for (const ChartSeries& s : series) {
        draw_series(&canvas, vals, s.member, t0, window_ns, dot_cols, dot_h,
                    ymax, s.style, s.priority);
      }
      canvas.resolve();
      canvas.guide(0, st.grid);
      canvas.guide(ph - 1, st.grid);
      if (ph >= 3 && mid_row > 0 && mid_row < ph - 1) {
        canvas.guide(mid_row, st.grid);
      }
    } else {
      for (const ChartSeries& s : series) {
        draw_series(&ascii_canvas, vals, s.member, t0, window_ns, dot_cols,
                    dot_h, ymax, s.style, s.priority);
      }
      ascii_canvas.resolve();
      ascii_canvas.guide(0, st.grid);
      ascii_canvas.guide(ph - 1, st.grid);
      if (ph >= 3 && mid_row > 0 && mid_row < ph - 1) {
        ascii_canvas.guide(mid_row, st.grid);
      }
    }
  }

  for (int r = 0; r < ph; ++r) {
    UiLine row(inner, th.color);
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
    } else if (gl.utf8) {
      append_braille_row(&row, canvas, r, st, th.panel);
    } else {
      append_ascii_row(&row, ascii_canvas, r, st, gl, th.panel);
    }
    out->push_back(wrap_inner(&row, cols, th, gl, inner));
  }

  // x 轴标注行: 左侧是可见曲线时间跨度, 右侧是 now; 中间按时间四等分补
  // 标记. 未满时间窗时曲线占右侧, 跨度标签与标记跟着曲线实际占用的时间区间
  // 走 (坐标仍由同一 t->x 映射换算); 满窗后铺满整个绘图区.
  UiLine x(inner, th.color);
  std::string left_lab = "-0s";
  double span_s = 0.0;
  bool have_span = false;
  std::int64_t t_first = t1;
  if (!vals.empty() && first_win > 0) {
    // 窗前锚点会被裁剪/插值到窗口左缘, 可见曲线实际从 t0 开始; 若只按
    // 窗内第一个采样算跨度, 采样间隔略大于 2s 时会停在 -298s 这种值.
    t_first = t0;
    span_s = static_cast<double>(t1 - t_first) / 1e9;
    have_span = span_s > 0.0;
  } else if (!vals.empty() && first_win + 1 < vals.size()) {
    t_first = vals[first_win].t;
    span_s = static_cast<double>(t1 - t_first) / 1e9;
    have_span = span_s > 0.0;
  }
  if (vals.empty()) {
    left_lab = "-";
  } else if (have_span) {
    char lb[24];
    std::snprintf(lb, sizeof(lb), "-%.0fs", std::max(0.0, span_s));
    left_lab = lb;
  }
  const std::string right_lab = "now";
  const int right_start = std::max(0, inner - text_cols(right_lab));
  const int first_x =
      have_span ? time_to_x(t_first, t0, window_ns, dot_cols) : 0;
  const int data_left = have_span ? (gl.utf8 ? first_x / 2 : first_x) : 0;
  const int lw = text_cols(left_lab);
  int left_start = axis_w + data_left;
  if (left_start + lw > right_start - 1) {
    left_start = std::max(axis_w, right_start - 1 - lw);
  }
  struct TimeMark {
    int start;
    std::string text;
    Style style;
  };
  std::vector<TimeMark> marks;
  marks.push_back({left_start, left_lab, st.secondary});
  if (have_span && plot_w > 0) {
    int prev_end = left_start + lw;
    for (int k = 1; k <= 3; ++k) {
      const double remain = span_s * static_cast<double>(4 - k) / 4.0;
      char tb[24];
      std::snprintf(tb, sizeof(tb), "-%.0fs", remain);
      const int tw = text_cols(tb);
      const double frac = static_cast<double>(k) / 4.0;
      const std::int64_t t_mark =
          t_first + static_cast<std::int64_t>(
                        std::llround(static_cast<double>(t1 - t_first) * frac));
      const int pos = time_to_x(t_mark, t0, window_ns, dot_cols);
      const int center = axis_w + (gl.utf8 ? pos / 2 : pos);
      int start = center - tw / 2;
      if (start < prev_end + 1) {
        start = prev_end + 1;
      }
      if (start + tw > right_start - 1) {
        continue;
      }
      marks.push_back({start, tb, st.secondary});
      prev_end = start + tw;
    }
  }
  marks.push_back({right_start, right_lab, st.accent_strong});
  for (const TimeMark& m : marks) {
    const int cur = x.used();
    if (m.start < cur) {
      continue;
    }
    if (m.start > cur) {
      x.repeat(" ", m.start - cur, st.value, th.panel);
    }
    x.add(m.text, m.style, th.panel);
  }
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

// 宽终端: 指标按 2 列平铺; 个数为奇数时最后一张图占满整行.
void build_chart_tiles(std::vector<std::string>* out, const RenderCtx& ctx,
                       int plot_h) {
  const Theme& th = ctx.th;
  const Styles st = make_styles(th);
  const int cols = ctx.cols;
  const int left_w = cols / 2;
  const int right_w = cols - left_w;
  UiLine gap_line(2, th.color);
  gap_line.repeat(" ", 2, st.value, th.panel);
  const std::string gap = gap_line.finish(st.value, th.panel);
  const int tile_rows = (kMetricCount + 1) / 2;
  for (int row = 0; row < tile_rows; ++row) {
    const int left_metric = row * 2;
    const int right_metric = left_metric + 1;
    if (right_metric >= kMetricCount) {
      build_chart_panel(out, ctx, plot_h, cols, left_metric);
      continue;
    }
    std::vector<std::string> left;
    std::vector<std::string> right;
    build_chart_panel(&left, ctx, plot_h, left_w, left_metric);
    build_chart_panel(&right, ctx, plot_h, right_w, right_metric);
    const std::size_t lines = std::min(left.size(), right.size());
    for (std::size_t i = 0; i < lines; ++i) {
      // 两张图各自的外侧页边距(2 列)换成 2 列面板底色, 中间不再出现暗带.
      out->push_back(strip_last_col(left[i]) + gap + strip_first_col(right[i]));
    }
  }
}

// 窄而高的终端: 单列继续往下排, 从当前选中指标开始循环, 最多 kMetricCount 张.
void build_chart_stack(std::vector<std::string>* out, const RenderCtx& ctx,
                       int plot_h, int rows) {
  for (int r = 0; r < rows; ++r) {
    build_chart_panel(out, ctx, plot_h, ctx.cols,
                      (ctx.metric + r) % kMetricCount);
  }
}

// ── DETAIL 三列面板 ─────────────────────────────────────────────────────────

}  // namespace ga::watch
