#include "observer/tui/tui_render_internal.h"

namespace ga::tui {

void append_bar(UiLine* l, int width, double frac, Style bar_style, int bg,
                const Styles& st, const Glyphs& gl) {
  if (width <= 0) {
    return;
  }
  if (!std::isfinite(frac)) {
    frac = 0.0;
  }
  frac = std::clamp(frac, 0.0, 1.0);
  const int full =
      std::clamp(static_cast<int>(std::lround(frac * width)), 0, width);
  l->repeat(gl.bar_full, full, bar_style, bg);
  l->repeat(gl.bar_empty, width - full, st.grid, bg);
}

// 分协议吞吐行: 标签(6) + 数值(11) + 小条 + 占比(4). 占比基准是该方向总吞吐,
// 控制帧/FEC 开销不计入协议字节, 所以各项之和可能略低于 100%.
void proto_row(UiLine* l, const char* label, double mbps, double total_mbps,
               Style bar_style, int bg, const Styles& st, const Glyphs& gl) {
  const double frac =
      total_mbps > 0.0 ? std::clamp(mbps / total_mbps, 0.0, 1.0) : 0.0;
  l->add(label, st.label, bg);
  l->add(" ", st.value, bg);
  put(l, fmt_rate_long(mbps), 11, true, st.primary_soft, bg);
  l->add(" ", st.value, bg);
  constexpr int kPctW = 4;
  const int bar_w = std::max(0, l->remaining() - 1 - kPctW);
  append_bar(l, bar_w, frac, bar_style, bg, st, gl);
  l->add(" ", st.value, bg);
  char pb[16];
  std::snprintf(pb, sizeof(pb), "%.0f%%", 100.0 * frac);
  put(l, pb, kPctW, true, st.secondary, bg);
}

// LINK BUDGET 纯文字行: 标签 7 + 数值 11 + 百分比 4, 正好 24 列不剩尾部空白.
void budget_text(UiLine* l, const char* label, double mbps, double pct,
                 Style pct_style, int bg, const Styles& st) {
  l->add(label, st.label, bg);
  l->add(" ", st.value, bg);
  put(l, fmt_rate_long(mbps), 11, true, st.primary_soft, bg);
  l->add(" ", st.value, bg);
  char pb[16];
  std::snprintf(pb, sizeof(pb), "%.0f%%", pct);
  put(l, pb, 4, true, pct_style, bg);
}

void focus_bar_row(UiLine* l, int label_w, const std::string& label,
                   const std::string& value, double frac, Style bar_style,
                   double pct, const std::string& tail, int tail_w, int bg,
                   const Styles& st, const Glyphs& gl) {
  put(l, label, label_w, false, st.label, bg);
  l->add(" ", st.value, bg);
  put(l, value, 11, true, st.primary_soft, bg);
  l->add(" ", st.value, bg);
  const int left = std::max(0, l->remaining());
  const bool has_pct = pct >= 0.0;
  const int pct_w = has_pct ? 1 + 4 : 0;
  const int want = tail.empty() ? 0 : text_cols(tail);
  // 尾巴要么整段展示 (至少还留 1 列条形), 要么整段省略; 不能截掉单位后缀.
  const bool show_tail = want > 0 && tail_w >= want && left - pct_w >= want + 2;
  const int bar_w = std::max(0, left - pct_w - (show_tail ? want + 1 : 0));
  append_bar(l, bar_w, frac, bar_style, bg, st, gl);
  if (show_tail) {
    l->add(" ", st.value, bg);
    put(l, tail, want, true, st.secondary, bg);
  }
  if (has_pct) {
    char pb[16];
    std::snprintf(pb, sizeof(pb), "%.0f%%", pct);
    l->add(" ", st.value, bg);
    put(l, pb, 4, true, pct > 100.0 ? st.warn : st.secondary, bg);
  }
}

void build_focus(std::vector<std::string>* out, const RenderCtx& ctx) {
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
      UiLine content(inner, th.color);
      if (row == 0) {
        content.add(c.have ? "worker " + std::to_string(w + 1) + " is idle"
                           : std::string("waiting for snapshot"),
                    st.warn_strong, th.panel);
      } else if (row == 1 && c.have && total_slots > 1) {
        content.add("press j/k or 1-8 to select an active worker", st.secondary,
                    th.panel);
      } else if (row == 1 && !c.have && !c.err.empty()) {
        content.add(c.err, st.bad, th.panel);
      } else if (row == 2 && !c.have) {
        content.add(c.fd >= 0 ? "receiving first snapshot..."
                              : "reconnecting automatically...",
                    st.secondary, th.panel);
      }
      panel_body(out, th, gl, cols, [&](UiLine* l) {
        l->raw(content.finish(st.value, th.panel), inner);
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
  const double rate_m = std::max(s->link_rate_bps / 1e6, 0.001);
  const double up_m = direction_up(c.snap.header, *s);
  const double down_m = direction_down(c.snap.header, *s);
  const double hb_loss = s->hbloss_pct;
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
  // TRAFFIC 标题行以下四行: 普通值非粗, 重要告警 (BO>0) 与 DETAIL 一致加粗,
  // 其余告警仅语义着色; 方向条用非粗方向色.
  const Style tx_row_style = with_bold(tx_style(st), false);
  const Style rx_row_style = with_bold(rx_style(st), false);

  auto add_divider = [&](UiLine* line) {
    line->add(" ", st.value, th.panel);
    line->add(gl.v, st.border, th.panel);
    line->add(" ", st.value, th.panel);
  };

  for (int row = 0; row < 5; ++row) {
    UiLine L(main_w, th.color);
    UiLine P(proto_w, th.color);
    UiLine R(link_w, th.color);

    if (row == 0) {
      // 标题行: TRAFFIC 占满自己的整块宽度 (含分协议列位置), 不做子分隔.
      UiLine T(traffic_w, th.color);
      T.add("TRAFFIC", st.title, th.panel);
      std::string tcp_v = "-";
      if (s->tcp_max > 0) {
        tcp_v =
            std::to_string(s->tcp_active) + "/" + std::to_string(s->tcp_max);
      }
      std::string udp_v = std::to_string(s->relay_flows);
      if (s->relay_max > 0) {
        udp_v += "/" + std::to_string(s->relay_max);
      }
      // 固定顺序 TCP / UDP; TCP 未启用也保留占位, 后一项位置不漂.
      const std::string l_full = "TCP " + tcp_v + " UDP " + udp_v;
      const std::string l_short = "T" + tcp_v + " U" + udp_v;
      std::string streams;
      bool vol_full_used = false;
      std::string vol;
      const std::string vol_full = "TX VOL " + up_vol + " RX VOL " + down_vol;
      const std::string vol_short = "TX/RX VOL " + up_vol + "/" + down_vol;
      auto fits = [&](const std::string& streams_txt,
                      const std::string& vol_txt) {
        const int need = 7 + (vol_txt.empty() ? 0 : 1 + text_cols(vol_txt)) +
                         1 + text_cols(streams_txt);
        return need <= traffic_w;
      };
      if (fits(l_full, vol_full)) {
        streams = l_full;
        vol = vol_full;
        vol_full_used = true;
      } else if (fits(l_short, vol_full)) {
        streams = l_short;
        vol = vol_full;
        vol_full_used = true;
      } else if (fits(l_short, vol_short)) {
        streams = l_short;
        vol = vol_short;
      } else if (text_cols(l_full) + 8 <= traffic_w) {
        streams = l_full;
      } else {
        streams = l_short;
      }
      const bool saturated =
          (s->tcp_max > 0 && s->tcp_active >= s->tcp_max) ||
          (s->relay_max > 0 && s->relay_flows >= s->relay_max);
      // 累计字节数值与流计数同色: 正常 text_strong, 表满时 warn_strong;
      // TX VOL / RX VOL 标签仍保持方向色.
      const Style streams_style = saturated ? st.warn_strong : st.value_strong;
      // 累计量与流计数作为右侧整体右对齐: 累计量紧贴在 TCP/UDP 计数左边.
      const int vol_w = vol.empty() ? 0 : text_cols(vol) + 1;
      const int right_w = vol_w + text_cols(streams);
      const int gap = T.remaining() - right_w;
      if (gap > 0) {
        T.repeat(" ", gap, st.value, th.panel);
      }
      if (!vol.empty()) {
        if (vol_full_used) {
          T.add("TX VOL ", tx_style(st), th.panel);
          T.add(up_vol, streams_style, th.panel);
          T.add(" ", st.value, th.panel);
          T.add("RX VOL ", rx_style(st), th.panel);
          T.add(down_vol, streams_style, th.panel);
        } else {
          T.add(vol, streams_style, th.panel);
        }
        T.add(" ", st.value, th.panel);
      }
      T.add(streams, streams_style, th.panel);

      UiLine content(inner, th.color);
      content.raw(T.finish(st.value, th.panel), traffic_w);
      if (split) {
        add_divider(&content);
        R.add("LINK BUDGET", st.title, th.panel);
        content.raw(R.finish(st.value, th.panel), link_w);
      }
      panel_body(out, th, gl, cols, [&](UiLine* l) {
        l->raw(content.finish(st.value, th.panel), inner);
      });
      continue;
    }

    switch (row) {
      case 1: {
        focus_bar_row(&L, 6, "TX", fmt_rate_long(up_m), up_m / rate_m,
                      tx_row_style, 100.0 * up_m / rate_m, "", 0, th.panel, st,
                      gl);
        if (proto) {
          proto_row(&P, "TCP TX", tcp_up, up_m, tx_row_style, th.panel, st, gl);
        }
        if (split) {
          budget_text(&R, "probe R", s->link_rate_bps / 1e6, 100.0,
                      st.secondary, th.panel, st);
        }
        break;
      }
      case 2: {
        focus_bar_row(&L, 6, "RX", fmt_rate_long(down_m), down_m / rate_m,
                      rx_row_style, 100.0 * down_m / rate_m, "", 0, th.panel,
                      st, gl);
        if (proto) {
          proto_row(&P, "TCP RX", tcp_down, down_m, rx_row_style, th.panel, st,
                    gl);
        }
        if (split) {
          budget_text(&R, "UDP cap", s->udp_cap_bps / 1e6,
                      100.0 * s->udp_cap_bps / budget_denom, st.secondary,
                      th.panel, st);
        }
        break;
      }
      case 3: {
        const double rtt = s->rtt_ms;
        put(&L, "RTT", 6, false, st.label, th.panel);
        L.add(" ", st.value, th.panel);
        if (rtt >= 0.0) {
          L.add(fmt_rtt_short(rtt), rtt_style(rtt, thr, st), th.panel);
        } else {
          L.add("-", st.placeholder, th.panel);
        }
        if (thr > 0.0) {
          L.add(" base ", st.label, th.panel);
          if (s->rtt_base_ms >= 0.0) {
            L.add(fmt_rtt_short(s->rtt_base_ms), st.primary_soft, th.panel);
          } else {
            L.add("-", st.placeholder, th.panel);
          }
          const std::string thr_txt = fmt_rtt_short(thr);
          const std::string mdev_txt = fmt_rtt_short(s->rtt_mdev_ms);
          const int mdev_w = 1 + text_cols(gl.pm) + text_cols(mdev_txt);
          const int thr_w = 5 + text_cols(thr_txt);
          if (s->rtt_mdev_ms >= 0.0 && L.remaining() >= mdev_w + thr_w) {
            L.add(" ", st.value, th.panel);
            L.add(gl.pm, st.primary_soft, th.panel);
            L.add(mdev_txt, st.primary_soft, th.panel);
          }
          L.add(" thr ", st.label, th.panel);
          L.add(thr_txt, st.primary_soft, th.panel);
        }
        if (proto) {
          proto_row(&P, "UDP TX", udp_up, up_m, tx_row_style, th.panel, st, gl);
        }
        if (split) {
          const bool discounted = s->floss_scale < 0.999;
          budget_text(&R, "TCP bud", s->tcp_budget_bps / 1e6,
                      100.0 * s->tcp_budget_bps / budget_denom,
                      discounted ? st.warn : st.secondary, th.panel, st);
        }
        break;
      }
      default: {
        L.add("HBLOSS ", st.label, th.panel);
        L.add(fmt_pct(hb_loss), loss_style(hb_loss, st), th.panel);
        L.add(" BO ", st.label, th.panel);
        L.add(std::to_string(s->link_bo),
              s->link_bo > 0 ? st.warn_strong : st.value, th.panel);
        L.add(main_w < 39 ? " P " : " paused ", st.label, th.panel);
        L.addf(s->paused_ms > 0 ? st.warn : st.value, th.panel, "%lldms",
               static_cast<long long>(s->paused_ms));
        L.add(main_w < 39 ? " C " : " cong ", st.label, th.panel);
        L.addf(s->cong_ms > 0 ? st.warn : st.value, th.panel, "%lldms",
               static_cast<long long>(s->cong_ms));
        if (split) {
          R.add(std::string(gl.sigma) + "L", st.label, th.panel);
          R.add(" ", st.value, th.panel);
          if (s->rtt_long_sigma_ms >= 0.0) {
            R.add(fmt_rtt_short(s->rtt_long_sigma_ms), st.primary_soft,
                  th.panel);
          } else {
            R.add("-", st.placeholder, th.panel);
          }
          char disc[24];
          std::snprintf(disc, sizeof(disc), "%s%.2f", gl.times, s->floss_scale);
          const bool discounted = s->floss_scale < 0.999;
          R.add(" ", st.value, th.panel);
          R.add("floss", st.label, th.panel);
          R.add(" ", st.value, th.panel);
          R.add(disc, discounted ? st.warn : st.primary_soft, th.panel);
        }
        if (proto) {
          proto_row(&P, "UDP RX", udp_down, down_m, rx_row_style, th.panel, st,
                    gl);
        }
        break;
      }
    }

    UiLine content(inner, th.color);
    content.raw(L.finish(st.value, th.panel), main_w);
    if (proto) {
      add_divider(&content);
      content.raw(P.finish(st.value, th.panel), proto_w);
    }
    if (split) {
      add_divider(&content);
      content.raw(R.finish(st.value, th.panel), link_w);
    }
    panel_body(out, th, gl, cols, [&](UiLine* l) {
      l->raw(content.finish(st.value, th.panel), inner);
    });
  }
  panel_bottom(out, th, gl, cols);
}

// ── CHART 面板 ──────────────────────────────────────────────────────────────

}  // namespace ga::tui
