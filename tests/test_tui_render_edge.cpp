#include <cmath>
#include <cstdint>
#include <deque>
#include <limits>
#include <string>
#include <vector>

#include "doctest.h"
#include "monitor/monitor.h"
#include "observer/tui/tui_render.h"
#include "observer/tui/tui_render_internal.h"

using ga::monitor::Role;
using ga::monitor::SlotSnapshot;
using ga::tui::ChartSample;
using ga::tui::Conn;
using ga::tui::Glyphs;
using ga::tui::RenderCtx;
using ga::tui::Styles;
using ga::tui::Theme;
using ga::tui::UiLine;

namespace {

constexpr std::int64_t kNowNs = 100'000'000'000LL;

Conn make_conn(const std::string& name, bool have = true) {
  Conn c;
  c.name = name;
  c.have = have;
  c.fd = have ? 3 : 4;
  c.last_rx_ns = kNowNs - 200'000'000LL;
  c.snap.header.role = static_cast<std::uint32_t>(Role::kClient);
  c.snap.header.workers = 1;
  c.snap.header.pid = 1001;
  c.snap.header.sample_ms = 2000;
  c.snap.header.start_ns = 0;
  c.snap.header.sampled_ns = kNowNs;
  c.snap.header.cpu_pct = 12.3;
  c.snap.header.rss_bytes = 134'742'016;
  if (have) {
    c.snap.slots.resize(1);
    c.snap.slots[0].active = 1;
  }
  return c;
}

std::vector<std::string> render(const std::vector<Conn>& conns, int cols,
                                int rows, std::size_t sel = 0,
                                std::size_t worker = 0, int metric = 0,
                                bool utf8 = false, int window_s = 300) {
  RenderCtx ctx;
  ctx.conns = &conns;
  ctx.sel_inst = sel;
  ctx.sel_worker = worker;
  ctx.metric = metric;
  ctx.refresh_ms = 300;
  ctx.chart_window_ns = static_cast<std::int64_t>(window_s) * 1'000'000'000LL;
  ctx.cols = cols;
  ctx.rows = rows;
  ctx.now = kNowNs;
  ctx.th.color = false;
  ctx.gl = ga::tui::make_glyphs(utf8);
  return ga::tui::render_tui(ctx);
}

std::string joined(const std::vector<std::string>& lines) {
  std::string out;
  for (const auto& l : lines) {
    out += l;
    out += '\n';
  }
  return out;
}

}  // namespace

TEST_CASE("tui edge: utf8 and clip helpers cover invalid and 4-byte input") {
  CHECK(ga::tui::utf8_char_len(0x41) == 1);
  CHECK(ga::tui::utf8_char_len(0x80) == 1);
  CHECK(ga::tui::utf8_char_len(0xFF) == 1);
  CHECK(ga::tui::utf8_char_len(0xC3) == 2);
  CHECK(ga::tui::utf8_char_len(0xE2) == 3);
  CHECK(ga::tui::utf8_char_len(0xF0) == 4);

  CHECK(ga::tui::clip_cols("", 5).empty());
  CHECK(ga::tui::clip_cols("abc", 0).empty());
  CHECK(ga::tui::clip_cols("abc", -1).empty());
  const std::string four = "a\xF0\x9F\x98\x80" "b";
  const std::string_view cut = ga::tui::clip_cols(four, 2);
  CHECK(ga::tui::text_cols(cut) == 2);
  CHECK(cut.size() == 5);
  CHECK(ga::tui::clip_cols("\xFF\xFE", 1).size() == 1);
  CHECK(ga::tui::clip_string(four, 1) == "a");
}

TEST_CASE("tui edge: UiLine guards and panel_top_parts truncation") {
  UiLine full(3, false);
  full.add("abc", 1, 2);
  CHECK(full.used() == 3);
  full.add("x", 1, 2);
  CHECK(full.used() == 3);
  CHECK(full.finish(1, 2) == "abc");

  UiLine partial(4, false);
  partial.add("", 1, 2);
  partial.add("abc", 1, 2);
  partial.add("z", 1, 2);
  CHECK(partial.used() == 4);

  UiLine narrow(1, false);
  narrow.repeat("ab", 1, 1, 2);
  narrow.repeat("-", 0, 1, 2);
  narrow.repeat("", 3, 1, 2);
  CHECK(narrow.used() == 0);
  narrow.raw("pre", 0);
  narrow.raw("pre", 2);
  CHECK(narrow.used() == 0);
  narrow.raw("x", 1);
  CHECK(narrow.used() == 1);

  UiLine bar(32, false);
  bar.repeat("ab", 20, 1, 2);
  CHECK(bar.used() == 32);

  Theme th;
  th.color = false;
  const Styles st = ga::tui::make_styles(th);
  const Glyphs gl = ga::tui::make_glyphs(false);
  std::vector<std::string> out;
  std::vector<ga::tui::PanelSpan> parts;
  for (int i = 0; i < 10; ++i) {
    parts.push_back({"abcd", st.value});
  }
  ga::tui::panel_top_parts(&out, th, gl, 60, std::string(50, 'T'), parts);
  REQUIRE(out.size() == 1);
  CHECK(ga::tui::text_cols(out[0]) == 60);
  // 空片段让首轮直接 break, 后面的片不再拼接.
  out.clear();
  parts = {{"", st.value}, {"x", st.value}};
  ga::tui::panel_top_parts(&out, th, gl, 60, "T", parts);
  REQUIRE(out.size() == 1);
  CHECK(ga::tui::text_cols(out[0]) == 60);
}

TEST_CASE("tui edge: format helpers and metric selectors") {
  CHECK(ga::tui::fmt_rate_short(1'500'000.0) == "1.5T");
  CHECK(ga::tui::fmt_rate_short(999'950.0) == "1000G");
  CHECK(ga::tui::fmt_rate_short(0.0001) == "0");
  CHECK(ga::tui::fmt_rtt_short(-1.0) == "-");
  CHECK(ga::tui::fmt_uptime(-1'000'000'000LL) == "00:00:00");

  ChartSample s;
  s.link_mbps = 7.5;
  s.tcp_mbps = 3.25;
  CHECK(ga::tui::metric_value(s, 0) == doctest::Approx(7.5));
  CHECK(ga::tui::metric_value(s, 1) == doctest::Approx(3.25));
  CHECK(ga::tui::metric_value(s, 99) == doctest::Approx(0.0));

  std::deque<ChartSample> h;
  s.t_ns = 10;
  ga::tui::append_chart_sample(&h, s, 0);
  CHECK(h.size() == 1);
  s.t_ns = 5;
  ga::tui::append_chart_sample(&h, s, 0);
  CHECK(h.size() == 2);

  CHECK(ga::tui::nice_ceiling(0.0) == doctest::Approx(1.0));
  CHECK(ga::tui::nice_ceiling(-2.0) == doctest::Approx(1.0));
  CHECK(ga::tui::nice_ceiling(std::numeric_limits<double>::quiet_NaN()) ==
        doctest::Approx(1.0));
  CHECK(ga::tui::nice_ceiling(std::numeric_limits<double>::infinity()) ==
        doctest::Approx(1.0));
  CHECK(ga::tui::nice_ceiling(9.5) == doctest::Approx(10.0));
  CHECK(ga::tui::nice_ceiling(95.0) == doctest::Approx(100.0));

  Conn c;
  CHECK(ga::tui::active_slots(c) == 0);
  CHECK(ga::tui::display_slot(c, false, 0) == 0);
  c.have = true;
  c.snap.slots.resize(2);
  CHECK(ga::tui::display_slot(c, false, 0) == 0);

  std::vector<SlotSnapshot> slots(5);
  slots[2].active = 1;
  slots[4].active = 1;
  CHECK(ga::tui::resolve_active_worker(slots, 4) == 4);
  CHECK(ga::tui::resolve_active_worker(slots, 2) == 2);
  CHECK(ga::tui::resolve_active_worker(slots, 0) == 2);
  CHECK(ga::tui::resolve_active_worker(slots, 9) == 2);
  slots[2].active = 0;
  slots[4].active = 0;
  CHECK(ga::tui::resolve_active_worker(slots, 3) == 3);
  CHECK(ga::tui::resolve_active_worker(slots, 9) == 0);
  CHECK(ga::tui::resolve_active_worker({}, 2) == 0);
  Styles st = ga::tui::make_styles(Theme{});
  const ga::tui::Style rs = ga::tui::rtt_style(-1.0, 10.0, st);
  CHECK(rs.fg == st.placeholder.fg);
  CHECK(rs.bold == st.placeholder.bold);
  CHECK(ga::tui::loss_style(-1.0, st).fg == st.placeholder.fg);
}

TEST_CASE("tui edge: strip_first_col and strip_last_col edge inputs") {
  CHECK(ga::tui::strip_first_col("\x1b[31m" "abc") == "bc");
  CHECK(ga::tui::strip_first_col("abc") == "bc");
  CHECK(ga::tui::strip_first_col("") == "");
  CHECK(ga::tui::strip_first_col("\x1b[31") == "");
  const std::string truncated = "\xC3";
  CHECK(ga::tui::strip_first_col(truncated).empty());

  CHECK(ga::tui::strip_last_col("abc") == "ab");
  CHECK(ga::tui::strip_last_col("") == "");
  CHECK(ga::tui::strip_last_col("\x1b[31") == "");
  CHECK(ga::tui::strip_last_col("a\xC3") == "a");
}

TEST_CASE("tui edge: append_bar and focus_bar_row edge cases") {
  Theme th;
  const Styles st = ga::tui::make_styles(th);
  const Glyphs gl = ga::tui::make_glyphs(false);
  UiLine l(20, false);
  ga::tui::append_bar(&l, 0, 0.5, st.good, 0, st, gl);
  CHECK(l.used() == 0);
  ga::tui::append_bar(&l, 5, std::numeric_limits<double>::quiet_NaN(),
                        st.good, 0, st, gl);
  CHECK(l.used() == 5);

  UiLine row(40, false);
  ga::tui::focus_bar_row(&row, 6, "TX", "1.00 Mbps", 0.5, st.good, 50.0,
                           "12ms", 4, 0, st, gl);
  CHECK(row.used() == 40);
  CHECK(row.finish(st.value, 0).find("12ms") != std::string::npos);
}

TEST_CASE("tui edge: bare active slot renders placeholders safely") {
  std::vector<Conn> empty;
  Theme th;
  th.color = false;
  RenderCtx empty_ctx;
  empty_ctx.conns = &empty;
  empty_ctx.cols = 118;
  empty_ctx.rows = 40;
  empty_ctx.th = th;
  empty_ctx.gl = ga::tui::make_glyphs(false);
  const ga::tui::DetailLayoutInfo empty_info =
      ga::tui::detail_layout_info(empty_ctx, 20);
  CHECK(empty_info.height == 0);

  // 所有字段为默认值的 active 槽位: DETAIL/FOCUS 走占位符分支.
  std::vector<Conn> bare = {make_conn("bare")};
  bare[0].snap.slots[0].rtt_thr_ms = 10.0;
  const auto lines = render(bare, 118, 40);
  CHECK(lines.size() == 40);
  const std::string text = joined(lines);
  CHECK(text.find("DETAIL") != std::string::npos);
  CHECK(text.find("CHART") != std::string::npos);
  for (const auto& line : lines) {
    CHECK(ga::tui::text_cols(line) == 118);
  }
}

TEST_CASE("tui edge: narrow overview and focus degrade without crashing") {
  std::vector<Conn> conns;
  for (int i = 0; i < 8; ++i) {
    conns.push_back(make_conn("instance-with-a-long-name-" + std::to_string(i)));
  }
  const auto lines = render(conns, 64, 40, 4);
  CHECK(lines.size() == 40);
  for (const auto& line : lines) {
    CHECK(ga::tui::text_cols(line) == 64);
  }

  Theme th;
  th.color = false;
  const Glyphs gl = ga::tui::make_glyphs(false);
  RenderCtx ctx;
  ctx.conns = &conns;
  ctx.now = kNowNs;
  ctx.th = th;
  ctx.gl = gl;
  for (const int cols : {4, 6, 10, 12, 20, 30, 40, 50, 60, 64}) {
    ctx.cols = cols;
    ctx.rows = 40;
    std::vector<std::string> out;
    ga::tui::build_overview(&out, ctx, 1, 0);
    CHECK_FALSE(out.empty());
    out.clear();
    ga::tui::build_focus(&out, ctx);
    CHECK_FALSE(out.empty());
    const ga::tui::DetailLayoutInfo info =
        ga::tui::detail_layout_info(ctx, 20);
    CHECK(info.height >= 0);
    out.clear();
    ga::tui::build_detail(&out, ctx, 3);
    CHECK_FALSE(out.empty());
  }
}

TEST_CASE("tui edge: chart invalid samples, window 0 and out-of-range metric") {
  Conn c = make_conn("chart");
  ChartSample pre;
  pre.t_ns = kNowNs - 10'000'000'000LL - 30'000'000LL;
  pre.rtt_ms = 100.0;
  pre.link_mbps = 20.0;
  c.history[0].push_back(pre);
  ChartSample at_edge;
  at_edge.t_ns = kNowNs - 10'000'000'000LL + 10'000'000LL;
  at_edge.rtt_ms = 1.0;
  at_edge.link_mbps = 2.0;
  c.history[0].push_back(at_edge);
  ChartSample future;
  future.t_ns = kNowNs + 5'000'000'000LL;
  future.rtt_ms = 1.0;
  future.link_mbps = 2.0;
  c.history[0].push_back(future);
  ChartSample bad;
  bad.t_ns = kNowNs - 9'000'000'000LL;
  bad.rtt_ms = std::numeric_limits<double>::quiet_NaN();
  bad.link_mbps = -1.0;
  c.history[0].push_back(bad);
  ChartSample last;
  last.t_ns = kNowNs;
  last.rtt_ms = 1.0;
  last.link_mbps = 2.0;
  c.history[0].push_back(last);
  std::vector<Conn> conns = {c};

  for (const bool utf8 : {false, true}) {
    const auto rtt_chart = render(conns, 118, 40, 0, 0, 3, utf8, 10);
    CHECK(rtt_chart.size() == 40);
    CHECK(joined(rtt_chart).find("CHART") != std::string::npos);
  }

  // 全为默认(-1)的 loss 样本走 stats 无效占位与 series else 分支.
  Conn blank = make_conn("blank-chart");
  blank.snap.slots[0].active = 1;
  blank.history[0].push_back(ChartSample{});
  std::vector<Conn> blank_conns = {blank};
  const auto loss_chart = render(blank_conns, 118, 40, 0, 0, 2);
  CHECK(loss_chart.size() == 40);

  RenderCtx ctx;
  ctx.conns = &blank_conns;
  ctx.metric = 5;
  ctx.chart_window_ns = 0;
  ctx.cols = 118;
  ctx.rows = 40;
  ctx.now = kNowNs;
  ctx.th.color = false;
  ctx.gl = ga::tui::make_glyphs(false);
  const auto odd = ga::tui::render_tui(ctx);
  CHECK(odd.size() == 40);
  CHECK(joined(odd).find("CHART") != std::string::npos);
}
