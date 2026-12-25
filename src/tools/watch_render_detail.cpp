#include "tools/watch_render_internal.h"

namespace ga::watch {

void build_detail(std::vector<std::string>* out, const RenderCtx& ctx) {
  const Theme& th = ctx.th;
  const Glyphs& gl = ctx.gl;
  const Styles st = make_styles(th);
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

  auto add_kv = [&](UiLine* l, const char* key, const std::string& val,
                    Style val_style) {
    l->add(key, st.label, th.panel);
    l->add(val, val_style, th.panel);
  };

  for (int row = 0; row < 4; ++row) {
    UiLine a(c1, th.panel, th.color);
    UiLine b(c2, th.panel, th.color);
    UiLine d(c3, th.panel, th.color);
    if (!active) {
      if (row == 0) {
        a.add("no active worker data", st.secondary, th.panel);
      }
    } else {
      const auto cnt_style = [&](std::uint64_t v) {
        return v > 0 ? st.warn : st.value;
      };
      if (row == 0) {
        a.add("RELAY", st.title, th.panel);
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
        add_kv(&a, "  flows ", flow_v, flow_full ? st.warn_strong : st.primary);
        add_kv(&a, "  pin ", pin_v, pin_full ? st.warn_strong : st.primary);
        b.add("TCP", st.title, th.panel);
        add_kv(&b, "  active ",
               s->tcp_max > 0 ? std::to_string(s->tcp_active) + "/" +
                                    std::to_string(s->tcp_max)
                              : std::string("-"),
               s->tcp_max > 0 && s->tcp_active >= s->tcp_max ? st.warn_strong
                                                             : st.primary);
        add_kv(&b, "  win ",
               s->tcp_win > 0 ? fmt_bytes_short(s->tcp_win) : std::string("-"),
               st.value);
        d.add("CARRIER", st.title, th.panel);
        d.add("  " + std::string(s->cable_kind == 1 ? "faketcp" : "udp"),
              st.primary, th.panel);
        add_kv(&d, "  FEC ", s->fec_enabled ? "on" : "off",
               s->fec_enabled ? st.good : st.value);
        if (s->rtt_jitter_ms >= 0.0) {
          add_kv(&d, " jit ", fmt_rtt_short(s->rtt_jitter_ms), st.value);
        } else {
          add_kv(&d, " jit ", "-", st.placeholder);
        }
      } else if (row == 1) {
        add_kv(&a, " up ", fmt_count(s->relay_up) + " pkts", st.value);
        add_kv(&a, " down ", fmt_count(s->relay_down) + " pkts", st.value);
        add_kv(&b, " open ", std::to_string(s->tcp_open), st.value);
        add_kv(&b, " fail ", std::to_string(s->tcp_fail),
               cnt_style(s->tcp_fail));
        add_kv(&b, " timeout ", std::to_string(s->tcp_timeout),
               cnt_style(s->tcp_timeout));
        add_kv(&b, " full ", std::to_string(s->tcp_full),
               cnt_style(s->tcp_full));
        add_kv(&d, " rx ", fmt_count(s->rx_frames), st.value);
        add_kv(&d, " tx ", fmt_count(s->tx_frames), st.value);
        add_kv(&d, " txfail ", std::to_string(s->tx_failed),
               cnt_style(s->tx_failed));
      } else if (row == 2) {
        add_kv(&a, " bad ", std::to_string(s->relay_bad),
               cnt_style(s->relay_bad));
        add_kv(&a, " trunc ", std::to_string(s->relay_trunc),
               cnt_style(s->relay_trunc));
        add_kv(&a, " expired ", std::to_string(s->relay_expired),
               s->relay_expired > 0 ? st.warn : st.value);
        add_kv(&b, " idle ", std::to_string(s->tcp_idle), st.value);
        add_kv(&b, " connfail ", std::to_string(s->tcp_connfail),
               cnt_style(s->tcp_connfail));
        add_kv(&b, " retx ",
               std::to_string(s->tcp_retx_frames) + "/" +
                   fmt_bytes_short(s->tcp_retx_bytes),
               cnt_style(s->tcp_retx_frames));
        add_kv(&b, " wlim ", std::to_string(s->tcp_wlim),
               cnt_style(s->tcp_wlim));
        add_kv(&d, " bad ", std::to_string(s->rx_malformed),
               cnt_style(s->rx_malformed));
        add_kv(&d, " trunc ", std::to_string(s->rx_truncated),
               cnt_style(s->rx_truncated));
        add_kv(&d, " hbloss ", fmt_pct(s->hbloss_pct),
               loss_style(s->hbloss_pct, st));
      } else {
        add_kv(&a, " unres ", std::to_string(s->relay_unresolved),
               cnt_style(s->relay_unresolved));
        add_kv(&a, " sendfail ", std::to_string(s->relay_sendfail),
               cnt_style(s->relay_sendfail));
        add_kv(&a, " bindfail ", std::to_string(s->relay_bindfail),
               cnt_style(s->relay_bindfail));
        add_kv(&b, " throttle ", std::to_string(s->tcp_thr),
               cnt_style(s->tcp_thr));
        add_kv(&b, " bad ", std::to_string(s->tcp_bad), cnt_style(s->tcp_bad));
        add_kv(&b, " txsfail ", std::to_string(s->tcp_send_fail),
               cnt_style(s->tcp_send_fail));
        add_kv(&b, " fderr ", std::to_string(s->tcp_fd_err),
               cnt_style(s->tcp_fd_err));
        add_kv(&d, " rtt ",
               fmt_rtt_short(s->rtt_ms) + "/" + fmt_rtt_short(s->rtt_10s_ms),
               st.value);
        add_kv(&d, " blk ",
               std::to_string(s->blk_tx) + "/" + std::to_string(s->blk_rx),
               st.value);
        add_kv(&d, " pace ", fmt_rate_short(s->pace_mbps), st.value);
      }
    }

    UiLine rowline(inner, th.panel, th.color);
    rowline.raw(a.finish(st.value, th.panel), c1);
    rowline.add(" ", st.value, th.panel);
    rowline.add(gl.v, st.border, th.panel);
    rowline.add(" ", st.value, th.panel);
    rowline.raw(b.finish(st.value, th.panel), c2);
    rowline.add(" ", st.value, th.panel);
    rowline.add(gl.v, st.border, th.panel);
    rowline.add(" ", st.value, th.panel);
    if (c3 > 0) {
      rowline.raw(d.finish(st.value, th.panel), c3);
    }
    panel_body(out, th, gl, cols, [&](UiLine* l) {
      l->raw(rowline.finish(st.value, th.panel), inner);
    });
  }
  panel_bottom(out, th, gl, cols);
}

// ── 页脚 ────────────────────────────────────────────────────────────────────

void build_footer(std::vector<std::string>* out, const RenderCtx& ctx) {
  const Theme& th = ctx.th;
  const Styles st = make_styles(th);
  UiLine l(ctx.cols, th.header, th.color);
  struct Key {
    const char* key;
    const char* desc;
  };
  static const Key kKeys[] = {
      {"q", "quit"},  {"Tab", "instance"}, {"j/k", "worker"},
      {"c", "chart"}, {"p", "pause"},      {"r", "reset"},
  };
  l.add(" ", st.value, th.header);
  // 右下角: 终端尺寸 + 刷新周期; 方便确认当前布局落在哪个宽高断点.
  std::string tail = std::to_string(ctx.cols) + "x" + std::to_string(ctx.rows) +
                     "  refresh " + std::to_string(ctx.refresh_ms) + "ms";
  const int tail_w = text_cols(tail);
  for (const Key& k : kKeys) {
    if (l.remaining() < 12 + tail_w + 2) {
      break;
    }
    l.add(k.key, st.accent_strong, th.header);
    l.add(" ", st.value, th.header);
    l.add(k.desc, st.secondary, th.header);
    l.add("  ", st.value, th.header);
  }
  if (l.remaining() > tail_w + 1) {
    l.repeat(" ", l.remaining() - tail_w - 1, st.value, th.header);
    l.add(tail, st.secondary, th.header);
  }
  out->push_back(l.finish(st.value, th.header));
}

// ── TUI 总装 ────────────────────────────────────────────────────────────────

}  // namespace ga::watch
