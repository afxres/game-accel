#include "tools/watch_render_internal.h"

namespace ga::watch {

void build_top_bar(std::vector<std::string>* out, const RenderCtx& ctx) {
  const Theme& th = ctx.th;
  const Glyphs& gl = ctx.gl;
  const Styles st = make_styles(th);
  const int cols = ctx.cols;
  const std::vector<Conn>& conns = *ctx.conns;
  const std::size_t n = conns.size();
  const std::size_t sel = std::min(ctx.sel_inst, n - 1);

  UiLine l(cols, th.color);
  l.add(" ", st.value, th.header);
  l.add(gl.accent, st.accent_strong, th.header);
  l.add(" GA WATCH ", st.primary, th.header);

  const bool show_clock = cols >= 76;
  const int right_w = 1 + 8 + (show_clock ? 1 + 8 : 0);
  const int tabs_avail = std::max(0, cols - l.used() - right_w);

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

  if (lo > 0) {
    l.add(gl.ellipsis, st.secondary, th.header);
    l.add(" ", st.value, th.header);
  }
  for (std::size_t i = lo; i <= hi; ++i) {
    const Conn& c = conns[i];
    const bool sel_tab = i == sel;
    const int bg = sel_tab ? th.sel_bg : th.panel2;
    const Style tab_style = sel_tab ? st.accent_strong : st.value;
    Style dot_style = st.good;
    if (!c.have) {
      dot_style = c.fd >= 0 ? st.warn : st.bad;
    } else if (active_slots(c) == 0) {
      dot_style = st.placeholder;
    }
    const std::string label =
        std::to_string(i + 1) + " " + truncated_name(i, 14);
    if (l.used() + text_cols(label) + 4 > cols - right_w) {
      l.add(gl.ellipsis, st.secondary, th.header);
      l.add(" ", st.value, th.header);
      break;
    }
    l.add(" ", tab_style, bg);
    l.add(label, tab_style, bg);
    l.add(" ", tab_style, bg);
    l.add(c.have && active_slots(c) == 0 ? gl.ring : gl.dot,
          with_bold(dot_style, sel_tab), bg);
    l.add(" ", tab_style, bg);
  }
  if (hi + 1 < n) {
    l.add(gl.ellipsis, st.secondary, th.header);
    l.add(" ", st.value, th.header);
  }

  const int fill = cols - l.used() - right_w;
  if (fill > 0) {
    l.repeat(" ", fill, st.value, th.header);
  }
  l.add(" ", st.value, th.header);
  if (ctx.paused) {
    l.add(gl.pause, st.warn_strong, th.header);
    l.add(" PAUSED", st.warn_strong, th.header);
  } else {
    l.add(gl.dot, st.good_strong, th.header);
    l.add(" LIVE", st.good_strong, th.header);
  }
  if (show_clock) {
    l.add(" ", st.value, th.header);
    l.add(local_hms(), st.secondary, th.header);
  }
  out->push_back(l.finish(st.value, th.header));
}

// ── OVERVIEW 表 ─────────────────────────────────────────────────────────────

constexpr int kOvGap = 1;

struct OvLayout {
  bool role = true;
  bool vol = true;
  bool rtt = true;
  bool hbloss = true;
  bool res = true;  // CPU + MEM
  bool flows = true;
  bool win = true;
  int name_w = 12;
};

int ov_fixed_width(const OvLayout& o) {
  int s = 2 + kOvGap + 7 + kOvGap + 6 + kOvGap + 6 + kOvGap;  // idx/state/tx/rx
  if (o.role) {
    s += 6 + kOvGap;
  }
  if (o.vol) {
    s += 2 * (9 + kOvGap);  // TX VOL + RX VOL
  }
  if (o.rtt) {
    s += 6 + kOvGap;
  }
  if (o.hbloss) {
    s += 6 + kOvGap;
  }
  s += 6 + kOvGap;  // link
  if (o.res) {
    s += 2 * (6 + kOvGap);  // CPU + MEM
  }
  if (o.flows) {
    s += 5 + kOvGap;
  }
  if (o.win) {
    s += 5 + kOvGap;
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
    if (o.res) {
      o.res = false;
      continue;
    }
    if (o.hbloss) {
      o.hbloss = false;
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
  const Styles st = make_styles(th);
  const int cols = ctx.cols;
  const int inner = cols - 6;
  const std::vector<Conn>& conns = *ctx.conns;
  const std::size_t n = conns.size();
  const std::size_t sel = std::min(ctx.sel_inst, n - 1);
  const OvLayout ov = layout_overview(inner);
  int sb_thumb_start = -1;
  int sb_thumb_len = 0;
  if (n > disp_n) {
    const int track = static_cast<int>(disp_n);
    sb_thumb_len =
        std::max(1, static_cast<int>((static_cast<long long>(disp_n) *
                                          static_cast<long long>(disp_n) +
                                      static_cast<long long>(n) / 2) /
                                     static_cast<long long>(n)));
    if (sb_thumb_len > track) {
      sb_thumb_len = track;
    }
    const int max_start = track - sb_thumb_len;
    const std::size_t max_win = n - disp_n;
    sb_thumb_start = 0;
    if (max_win > 0 && max_start > 0) {
      sb_thumb_start =
          static_cast<int>((static_cast<long long>(win_start) * max_start +
                            static_cast<long long>(max_win) / 2) /
                           static_cast<long long>(max_win));
    }
    if (sb_thumb_start > max_start) {
      sb_thumb_start = max_start;
    }
  }

  std::string right = "Mbps";
  if (ov.vol) {
    right += std::string(" ") + gl.bullet + " bytes";
  }
  if (ov.rtt) {
    right += std::string(" ") + gl.bullet + " RTT ms";
  }
  if (ov.hbloss) {
    right += std::string(" ") + gl.bullet + " hbloss %";
  }
  if (win_start > 0 || win_start + disp_n < n) {
    right += std::string(" ") + gl.bullet + " " +
             std::to_string(win_start + 1) + "-" +
             std::to_string(win_start + disp_n) + "/" + std::to_string(n);
  }
  panel_top(out, th, gl, cols, "OVERVIEW", right);

  panel_body(out, th, gl, cols, [&](UiLine* l) {
    put(l, "#", 2, true, st.header, th.panel);
    l->repeat(" ", kOvGap, st.value, th.panel);
    put(l, "INSTANCE", ov.name_w, false, st.header, th.panel);
    l->repeat(" ", kOvGap, st.value, th.panel);
    if (ov.role) {
      put(l, "ROLE", 6, true, st.header, th.panel);
      l->repeat(" ", kOvGap, st.value, th.panel);
    }
    put(l, "STATE", 7, true, st.header, th.panel);
    l->repeat(" ", kOvGap, st.value, th.panel);
    put(l, "TX", 6, true, st.header, th.panel);
    l->repeat(" ", kOvGap, st.value, th.panel);
    put(l, "RX", 6, true, st.header, th.panel);
    l->repeat(" ", kOvGap, st.value, th.panel);
    if (ov.vol) {
      put(l, "TX VOL", 9, true, st.header, th.panel);
      l->repeat(" ", kOvGap, st.value, th.panel);
      put(l, "RX VOL", 9, true, st.header, th.panel);
      l->repeat(" ", kOvGap, st.value, th.panel);
    }
    if (ov.rtt) {
      put(l, "RTT", 6, true, st.header, th.panel);
      l->repeat(" ", kOvGap, st.value, th.panel);
    }
    if (ov.hbloss) {
      put(l, "HBLOSS", 6, true, st.header, th.panel);
      l->repeat(" ", kOvGap, st.value, th.panel);
    }
    put(l, "LINK", 6, true, st.header, th.panel);
    l->repeat(" ", kOvGap, st.value, th.panel);
    if (ov.res) {
      put(l, "CPU", 6, true, st.header, th.panel);
      l->repeat(" ", kOvGap, st.value, th.panel);
      put(l, "MEM", 6, true, st.header, th.panel);
      l->repeat(" ", kOvGap, st.value, th.panel);
    }
    if (ov.flows) {
      put(l, "FLOWS", 5, true, st.header, th.panel);
      l->repeat(" ", kOvGap, st.value, th.panel);
    }
    if (ov.win) {
      put(l, "WIN", 5, true, st.header, th.panel);
    }
  });
  panel_rule(out, th, gl, cols);

  for (std::size_t pos = 0; pos < disp_n; ++pos) {
    const std::size_t i = win_start + pos;
    const Conn& c = conns[i];
    const bool selected = i == sel;
    const int bg = selected ? th.sel_bg : (pos % 2 == 0 ? th.panel : th.panel2);
    const Style main_style = selected ? st.primary : st.value;
    const Style space_style = with_bold(main_style, false);

    const std::size_t slot = display_slot(c, selected, ctx.sel_worker);
    const bool slot_ok = c.have && slot < c.snap.slots.size();
    const monitor::SlotSnapshot* s = slot_ok ? &c.snap.slots[slot] : nullptr;
    const bool active = s != nullptr && s->active != 0;

    std::string state;
    Style state_style = st.placeholder;
    if (!c.have) {
      state = std::string(gl.ring) + (c.fd >= 0 ? " wait" : " down");
      state_style = c.fd >= 0 ? st.warn : st.bad;
    } else {
      const int act = active_slots(c);
      const std::size_t total = c.snap.slots.size();
      state_style = act > 0 ? st.good : st.placeholder;
      if (total <= 1) {
        state = std::string(act > 0 ? gl.dot : gl.ring) +
                (act > 0 ? " live" : " idle");
      } else {
        state = std::string(act > 0 ? gl.dot : gl.ring) + " " +
                std::to_string(act) + "/" + std::to_string(total);
      }
    }

    const bool thumb = sb_thumb_len > 0 &&
                       static_cast<int>(pos) >= sb_thumb_start &&
                       static_cast<int>(pos) < sb_thumb_start + sb_thumb_len;
    const auto build_row = [&](UiLine* l) {
      if (selected && i + 1 < 10) {
        l->add(gl.arrow, st.accent_strong, bg);
        l->add(std::to_string(i + 1), st.primary, bg);
      } else {
        put(l, std::to_string(i + 1), 2, true,
            selected ? st.accent_strong : st.secondary, bg);
      }
      l->repeat(" ", kOvGap, space_style, bg);
      put(l, c.name, ov.name_w, false, main_style, bg);
      l->repeat(" ", kOvGap, space_style, bg);
      if (ov.role) {
        const bool is_server =
            c.have && static_cast<monitor::Role>(c.snap.header.role) ==
                          monitor::Role::kServer;
        const Style role_style =
            selected ? main_style : (is_server ? st.purple : st.accent);
        put(l, c.have ? (is_server ? "server" : "client") : "-", 6, true,
            role_style, bg);
        l->repeat(" ", kOvGap, space_style, bg);
      }
      put(l, state, 7, true, with_bold(state_style, selected), bg);
      l->repeat(" ", kOvGap, space_style, bg);

      if (active) {
        put(l, fmt_rate_short(direction_up(c.snap.header, *s)), 6, true,
            selected ? st.primary : st.purple, bg);
      } else {
        put(l, "-", 6, true, with_bold(st.placeholder, selected), bg);
      }
      l->repeat(" ", kOvGap, space_style, bg);
      if (active) {
        put(l, fmt_rate_short(direction_down(c.snap.header, *s)), 6, true,
            selected ? st.primary : st.blue, bg);
      } else {
        put(l, "-", 6, true, with_bold(st.placeholder, selected), bg);
      }
      l->repeat(" ", kOvGap, space_style, bg);
      if (ov.vol) {
        const bool role_client =
            static_cast<monitor::Role>(c.snap.header.role) ==
            monitor::Role::kClient;
        const std::uint64_t up_bytes =
            active ? (role_client ? s->tx_ip_bytes : s->rx_ip_bytes) : 0;
        const std::uint64_t down_bytes =
            active ? (role_client ? s->rx_ip_bytes : s->tx_ip_bytes) : 0;
        const Style up_style = active ? (selected ? st.primary : st.purple)
                                      : with_bold(st.placeholder, selected);
        put(l, active ? fmt_volume(up_bytes) : std::string("-"), 9, true,
            up_style, bg);
        l->repeat(" ", kOvGap, space_style, bg);
        const Style down_style = active ? (selected ? st.primary : st.blue)
                                        : with_bold(st.placeholder, selected);
        put(l, active ? fmt_volume(down_bytes) : std::string("-"), 9, true,
            down_style, bg);
        l->repeat(" ", kOvGap, space_style, bg);
      }
      if (ov.rtt) {
        const Style rtt_s =
            active ? rtt_style(s->rtt_ms, s->rtt_thr_ms, st) : st.placeholder;
        put(l, active ? fmt_rtt_short(s->rtt_ms) : std::string("-"), 6, true,
            with_bold(rtt_s, selected), bg);
        l->repeat(" ", kOvGap, space_style, bg);
      }
      if (ov.hbloss) {
        const double hb_loss = active ? s->hbloss_pct : -1.0;
        const Style loss_s = active ? loss_style(hb_loss, st) : st.placeholder;
        put(l, active ? fmt_pct(hb_loss) : std::string("-"), 6, true,
            with_bold(loss_s, selected), bg);
        l->repeat(" ", kOvGap, space_style, bg);
      }
      put(l, active ? fmt_rate_short(s->link_rate_bps / 1e6) : std::string("-"),
          6, true, with_bold(active ? st.accent : st.placeholder, selected),
          bg);
      l->repeat(" ", kOvGap, space_style, bg);
      if (ov.res) {
        const auto& hdr = c.snap.header;
        const bool cpu_known = c.have && hdr.cpu_pct >= 0.0;
        put(l, cpu_known ? fmt_cpu_pct(hdr.cpu_pct) : std::string("-"), 6, true,
            with_bold(cpu_known ? main_style : st.placeholder, selected), bg);
        l->repeat(" ", kOvGap, space_style, bg);
        const bool mem_known = c.have && hdr.rss_bytes > 0;
        put(l, mem_known ? fmt_bytes_short(hdr.rss_bytes) : std::string("-"), 6,
            true, with_bold(mem_known ? main_style : st.placeholder, selected),
            bg);
        l->repeat(" ", kOvGap, space_style, bg);
      }
      if (ov.flows) {
        std::string text = "-";
        Style flow_style = with_bold(st.placeholder, selected);
        if (active && s != nullptr) {
          const std::uint64_t total =
              static_cast<std::uint64_t>(s->tcp_active) + s->relay_flows;
          const bool at_cap =
              (s->tcp_max > 0 && s->tcp_active >= s->tcp_max) ||
              (s->relay_max > 0 && s->relay_flows >= s->relay_max);
          text = std::to_string(total);
          flow_style = with_bold(at_cap ? st.warn : main_style, selected);
        }
        put(l, text, 5, true, flow_style, bg);
        l->repeat(" ", kOvGap, space_style, bg);
      }
      if (ov.win) {
        const std::string win = active && s->tcp_win > 0
                                    ? fmt_bytes_short(s->tcp_win)
                                    : std::string("-");
        put(l, win, 5, true,
            active ? main_style : with_bold(st.placeholder, selected), bg);
      }
    };
    if (thumb) {
      panel_body_rb(out, th, gl, cols, gl.bar_full, st.accent_strong,
                    build_row);
    } else {
      panel_body(out, th, gl, cols, build_row);
    }
  }
  panel_bottom(out, th, gl, cols);
}

// ── FOCUS 卡片 ──────────────────────────────────────────────────────────────

}  // namespace ga::watch
