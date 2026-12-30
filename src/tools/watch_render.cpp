#include "tools/watch_render.h"

#include <algorithm>
#include <cstdio>
#include <string>
#include <vector>

#include "tools/watch_render_internal.h"

namespace ga::watch {

std::vector<std::string> render_tui(const RenderCtx& ctx) {
  std::vector<std::string> lines;
  const Theme& th = ctx.th;
  const Styles st = make_styles(th);
  // 高度预算:
  //   top 1 + overview(disp_n+4) + focus 7 + footer 1 = disp_n + 13.
  // 最小高度 = 固定开销 + 至少 1 个 overview 实例行; 宽度仍保留 64 列门槛,
  // 低于该值面板内容明显裁切.
  constexpr int kOverviewChromeRows = 4;
  constexpr int kFocusRows = 7;
  constexpr int kTopFooterRows = 2;
  constexpr int kFixedRows = kTopFooterRows + kFocusRows + kOverviewChromeRows;
  constexpr int kMinRows = kFixedRows + 1;
  if (ctx.cols < 64 || ctx.rows < kMinRows) {
    UiLine l(ctx.cols, th.color);
    l.add(" terminal too small (q quit)", st.warn_strong, th.bg);
    lines.push_back(l.finish(st.value, th.bg));
    return lines;
  }
  const std::vector<Conn>& conns = *ctx.conns;
  const std::size_t n = conns.size();
  const std::size_t sel = std::min(ctx.sel_inst, n - 1);

  build_top_bar(&lines, ctx);

  std::size_t overview_avail =
      ctx.rows > kFixedRows ? static_cast<std::size_t>(ctx.rows - kFixedRows)
                            : 1;
  if (overview_avail < 1) {
    overview_avail = 1;
  }
  std::size_t disp_n = std::min<std::size_t>(n, 4);
  if (disp_n > overview_avail) {
    disp_n = overview_avail;
  }
  if (disp_n < 1) {
    disp_n = 1;
  }
  // 只有四个面板都显示且 DETAIL 没有任何隐藏字段时, 才允许 OVERVIEW 放宽到
  // 最多 12 个实例 (仍需给 CHART 留最小 6 行).
  std::size_t relaxed_hi = std::min<std::size_t>(n, 12);
  if (relaxed_hi > overview_avail) {
    relaxed_hi = overview_avail;
  }
  for (std::size_t d = relaxed_hi; d > disp_n; --d) {
    const int rem_c = ctx.rows - static_cast<int>(d) - kFixedRows;
    const DetailLayoutInfo di = detail_layout_info(ctx, rem_c);
    if (di.height > 0 && !di.has_hidden && rem_c - di.height >= 6) {
      disp_n = d;
      break;
    }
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

  const int fixed_no_plot = static_cast<int>(disp_n) + kFixedRows;
  const int rem = ctx.rows - fixed_no_plot;
  const DetailLayoutInfo di = detail_layout_info(ctx, rem);
  int detail_h = di.height;
  bool show_detail = detail_h > 0;
  int chart_rem = rem - detail_h;
  if (chart_rem < 6) {
    show_detail = false;
    detail_h = 0;
    chart_rem = rem;
  }
  const bool show_chart = chart_rem >= 6;
  int plot_h = 1;
  int chart_stack = 0;
  const int tile_rows = (kMetricCount + 1) / 2;
  const bool tile_charts =
      ctx.cols >= 160 && show_detail && chart_rem >= tile_rows * 6;
  if (!show_chart) {
    // OVERVIEW + FOCUS 已展示但剩余不足 CHART 最小 6 行: 留空行.
  } else if (tile_charts) {
    // tile_rows 行图 (每格 >=3) + 动态 DETAIL 高度; 余量按行均分给图高.
  } else if (show_detail) {
    if (chart_rem >= 12) {
      // 高度足够时单列纵向继续堆, 每张至少 3 行图 (总高 6).
      chart_stack = std::clamp(chart_rem / 6, 2, kMetricCount);
    } else {
      plot_h = std::max(3, chart_rem - 3);
    }
  } else if (chart_rem >= 12 && ctx.cols < 113) {
    chart_stack = std::clamp(chart_rem / 6, 2, kMetricCount);
  } else {
    plot_h = std::max(3, chart_rem - 3);
  }

  build_overview(&lines, ctx, disp_n, win_start);
  build_focus(&lines, ctx);
  if (show_chart) {
    if (tile_charts) {
      build_chart_tiles(&lines, ctx, chart_rem);
    } else if (chart_stack > 0) {
      build_chart_stack(&lines, ctx, chart_rem, chart_stack);
    } else {
      build_chart(&lines, ctx, plot_h);
    }
  }
  if (show_detail) {
    build_detail(&lines, ctx, detail_h);
  }
  // 余量补在页脚之前, 页脚始终贴底, 不把空行留在页脚下方.
  while (lines.size() + 1 < static_cast<std::size_t>(ctx.rows)) {
    UiLine l(ctx.cols, th.color);
    lines.push_back(l.finish(st.value, th.bg));
  }
  build_footer(&lines, ctx);

  if (lines.size() > static_cast<std::size_t>(ctx.rows)) {
    lines.resize(static_cast<std::size_t>(ctx.rows));
  }
  while (lines.size() < static_cast<std::size_t>(ctx.rows)) {
    UiLine l(ctx.cols, th.color);
    lines.push_back(l.finish(st.value, th.bg));
  }
  return lines;
}

// ── --once 纯文本输出 (脚本友好, 无 ANSI) ───────────────────────────────────

namespace {

std::string plain_row(const Conn& c, std::size_t w, bool selected,
                      bool recent_average) {
  const monitor::SlotSnapshot& s = c.snap.slots[w];
  std::string strm = "-";
  if (s.tcp_max > 0) {
    strm = std::to_string(s.tcp_active) + "/" + std::to_string(s.tcp_max);
  }
  const bool is_client =
      static_cast<monitor::Role>(c.snap.header.role) == monitor::Role::kClient;
  const double up = recent_average ? (is_client ? s.tx_avg_mbps : s.rx_avg_mbps)
                                   : direction_up(c.snap.header, s);
  const double down = recent_average
                          ? (is_client ? s.rx_avg_mbps : s.tx_avg_mbps)
                          : direction_down(c.snap.header, s);
  const double rtt = recent_average ? s.rtt_10s_ms : s.rtt_ms;
  char line[256];
  std::snprintf(line, sizeof(line),
                "%c%2zu %-6s %-5s %-7s %-7s %-6s %-6s %-7s %-7s %-2llu %-5s",
                selected ? '>' : ' ', w, s.active != 0 ? "active" : "idle",
                strm.c_str(), fmt_rate_short(up).c_str(),
                fmt_rate_short(down).c_str(), fmt_rtt_short(rtt).c_str(),
                fmt_pct(s.hbloss_pct).c_str(),
                fmt_rate_short(s.link_rate_bps / 1e6).c_str(),
                fmt_rate_short(s.tcp_budget_bps / 1e6).c_str(),
                static_cast<unsigned long long>(s.link_bo),
                fmt_bytes_short(s.tcp_win).c_str());
  return line;
}

}  // namespace

std::vector<std::string> render_once_lines(const std::vector<Conn>& conns,
                                           bool recent_average) {
  std::vector<std::string> lines;
  lines.push_back(recent_average ? "GA WATCH once (recent-average)"
                                 : "GA WATCH once");
  lines.push_back(
      "  W STATE  STRM  UP      DOWN    RTT    HBLOSS LINK    TCP     BO WIN");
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
      const double cpu_pct = recent_average ? h.cpu_log_avg_pct : h.cpu_pct;
      const std::uint64_t rss_bytes =
          recent_average ? h.rss_log_avg_bytes : h.rss_bytes;
      head += "  cpu " + fmt_cpu_pct(cpu_pct);
      head += "  mem " +
              (rss_bytes > 0 ? fmt_bytes_short(rss_bytes) : std::string("-"));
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
      lines.push_back(plain_row(c, w, false, recent_average));
      const monitor::SlotSnapshot& s = c.snap.slots[w];
      if (s.active == 0) {
        continue;
      }
      char l1[384];
      std::snprintf(
          l1, sizeof(l1),
          "  relay flows %u/%u up %llu down %llu bad %llu trunc %llu "
          "exp %llu | tcp open %llu fail %llu timeout %llu full %llu idle "
          "%llu retx %llu/%llu wlim %llu thr %llu ka %llu/%llu",
          s.relay_flows, s.relay_max,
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
          static_cast<unsigned long long>(s.tcp_thr),
          static_cast<unsigned long long>(s.tcp_ka_ok),
          static_cast<unsigned long long>(s.tcp_ka_fail));
      lines.push_back(l1);
      const auto& hdr = c.snap.header;
      const bool is_client =
          static_cast<monitor::Role>(hdr.role) == monitor::Role::kClient;
      const double tcp_up = is_client ? s.tcp_tx_mbps : s.tcp_rx_mbps;
      const double tcp_down = is_client ? s.tcp_rx_mbps : s.tcp_tx_mbps;
      const double udp_up = is_client ? s.udp_tx_mbps : s.udp_rx_mbps;
      const double udp_down = is_client ? s.udp_rx_mbps : s.udp_tx_mbps;
      char floss_buf[32] = "";
      if (s.tcp_max > 0) {
        std::snprintf(floss_buf, sizeof(floss_buf), "  floss %s",
                      fmt_pct(s.floss_pct).c_str());
      }
      char l2[512];
      std::snprintf(
          l2, sizeof(l2),
          "  link rate %s  udp_cap %s  tcp_bud %s  tcp_tx %s  tcp_rx %s  "
          "udp_tx %s  udp_rx %s  crit_tx %s  tcp_wire %s  udp_demand %s  "
          "rtt_base %s  thr %s  jit %s%s  paused %lldms  cong %lldms",
          fmt_rate_long(s.link_rate_bps / 1e6).c_str(),
          fmt_rate_long(s.udp_cap_bps / 1e6).c_str(),
          fmt_rate_long(s.tcp_budget_bps / 1e6).c_str(),
          fmt_rate_long(tcp_up).c_str(), fmt_rate_long(tcp_down).c_str(),
          fmt_rate_long(udp_up).c_str(), fmt_rate_long(udp_down).c_str(),
          fmt_rate_long(s.critical_recent_bps / 1e6).c_str(),
          fmt_rate_long(s.tcp_recent_bps / 1e6).c_str(),
          fmt_rate_long(s.stream_demand_bps / 1e6).c_str(),
          fmt_rtt_long(s.rtt_base_ms).c_str(),
          fmt_rtt_long(s.rtt_thr_ms).c_str(),
          fmt_rtt_long(s.rtt_jitter_ms).c_str(), floss_buf,
          static_cast<long long>(s.paused_ms),
          static_cast<long long>(s.cong_ms));
      lines.push_back(l2);
      char l3[360];
      const double rtt_val = recent_average ? s.rtt_10s_ms : s.rtt_ms;
      const double mdev_val =
          recent_average ? s.rtt_mdev_avg_ms : s.rtt_mdev_ms;
      std::snprintf(
          l3, sizeof(l3),
          "  cable %s  rx %llu  tx %llu  txfail %llu  bad %llu  trunc %llu  "
          "rtt %s  mdev %s  hbloss %s  blk %llu/%llu  pace %s",
          s.cable_kind == 1 ? "faketcp" : "udp",
          static_cast<unsigned long long>(s.rx_frames),
          static_cast<unsigned long long>(s.tx_frames),
          static_cast<unsigned long long>(s.tx_failed),
          static_cast<unsigned long long>(s.rx_malformed),
          static_cast<unsigned long long>(s.rx_truncated),
          fmt_rtt_short(rtt_val).c_str(), fmt_rtt_short(mdev_val).c_str(),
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
