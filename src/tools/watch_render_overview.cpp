#include "tools/watch_render_internal.h"

namespace ga::watch {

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

}  // namespace ga::watch
