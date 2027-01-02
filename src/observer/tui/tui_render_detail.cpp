#include <algorithm>
#include <cstdio>
#include <string>
#include <utility>
#include <vector>

#include "observer/tui/tui_render_internal.h"

namespace ga::tui {
namespace {

struct Piece {
  std::string text;
  Style style;
};

struct Token {
  std::vector<Piece> pieces;
  int width = 0;
  bool break_before = false;
};

using Column = std::vector<Token>;

Token plain_token(const std::string& text, Style style) {
  Token t;
  t.width = text_cols(text);
  t.pieces.push_back({text, style});
  return t;
}

Token heading_token(const std::string& text, Style style) {
  Token t = plain_token(text, style);
  t.break_before = true;
  return t;
}

Token kv_token(const Styles& st, const std::string& label,
               const std::string& value, Style value_style) {
  Token t;
  t.pieces.push_back({label, st.label});
  t.pieces.push_back({" ", st.value});
  t.pieces.push_back({value, value_style});
  t.width = text_cols(label) + 1 + text_cols(value);
  return t;
}

struct PackedRow {
  std::vector<const Token*> tokens;
};

std::vector<PackedRow> pack_tokens(const Column& col, int width) {
  std::vector<PackedRow> rows;
  if (width <= 0) {
    return rows;
  }
  int used = 0;
  for (const Token& tok : col) {
    const bool force_break =
        tok.break_before && !rows.empty() && !rows.back().tokens.empty();
    if (rows.empty() || force_break || used + 1 + tok.width > width) {
      rows.push_back({});
      rows.back().tokens.push_back(&tok);
      used = tok.width;
    } else {
      rows.back().tokens.push_back(&tok);
      used += 1 + tok.width;
    }
  }
  return rows;
}

int token_content_width(const Column& col) {
  int sum = 0;
  for (const Token& tok : col) {
    sum += tok.width + 1;
  }
  return sum;
}

// 列宽由内容测量 + 贪心分配: 每次把一列宽给"当前行数最多"的列, 直到用完
// 可用宽度. 不再手写 31/35/32 这类列宽常量.
bool allocate_widths(const std::vector<Column>& cols, int total_width,
                     std::vector<int>* out_widths) {
  if (cols.empty() || total_width <= 0) {
    return false;
  }
  std::vector<int> widths(cols.size(), 1);
  for (std::size_t i = 0; i < cols.size(); ++i) {
    int min_w = 0;
    for (const Token& tok : cols[i]) {
      min_w = std::max(min_w, tok.width);
    }
    if (min_w <= 0) {
      min_w = 1;
    }
    widths[i] = min_w;
  }
  int sum = 0;
  for (const int w : widths) {
    sum += w;
  }
  if (sum > total_width) {
    return false;
  }
  while (sum < total_width) {
    std::size_t best = 0;
    int best_rows = -1;
    int best_weight = -1;
    for (std::size_t i = 0; i < cols.size(); ++i) {
      const int rows = static_cast<int>(pack_tokens(cols[i], widths[i]).size());
      const int weight = token_content_width(cols[i]);
      if (rows > best_rows || (rows == best_rows && weight > best_weight)) {
        best = i;
        best_rows = rows;
        best_weight = weight;
      }
    }
    ++widths[best];
    ++sum;
  }
  *out_widths = std::move(widths);
  return true;
}

int max_rows(const std::vector<Column>& cols, const std::vector<int>& widths) {
  int n = 0;
  for (std::size_t i = 0; i < cols.size(); ++i) {
    n = std::max(n, static_cast<int>(pack_tokens(cols[i], widths[i]).size()));
  }
  return n;
}

struct DetailModel {
  bool valid = false;
  bool active = false;
  Column compact[3];
  Column band1[3];
  std::vector<Column> band2;
};

std::string fmt_ms2(double ms) {
  char buf[32];
  std::snprintf(buf, sizeof(buf), "%.2fms", ms);
  return buf;
}

std::string fmt_amp(double amp) {
  char buf[32];
  std::snprintf(buf, sizeof(buf), "%.2fx", amp);
  return buf;
}

std::string fmt_pct2(double pct) {
  char buf[32];
  std::snprintf(buf, sizeof(buf), "%.2f%%", pct);
  return buf;
}

Token loss_token(const Styles& st, const std::string& label, double pct) {
  if (!(pct >= 0.0)) {
    return kv_token(st, label, "-", st.placeholder);
  }
  return kv_token(st, label, fmt_pct(pct), loss_style(pct, st));
}

void add_relay_tokens(Column* col, const Styles& st,
                      const monitor::SlotSnapshot& s) {
  const auto cnt_style = [&](std::uint64_t v) {
    return v > 0 ? st.warn : st.value;
  };
  col->push_back(heading_token("RELAY", st.title));
  std::string flow_v = std::to_string(s.relay_flows);
  if (s.relay_max > 0) {
    flow_v += "/" + std::to_string(s.relay_max);
  }
  const bool flow_full = s.relay_max > 0 && s.relay_flows >= s.relay_max;
  col->push_back(kv_token(st, "flows", flow_v,
                          flow_full ? st.warn_strong : st.primary_soft));
  col->push_back(kv_token(st, "up", fmt_count(s.relay_up), st.value));
  col->push_back(kv_token(st, "down", fmt_count(s.relay_down), st.value));
  col->push_back(
      kv_token(st, "bad", std::to_string(s.relay_bad), cnt_style(s.relay_bad)));
  col->push_back(kv_token(st, "trunc", std::to_string(s.relay_trunc),
                          cnt_style(s.relay_trunc)));
  col->push_back(kv_token(st, "expired", std::to_string(s.relay_expired),
                          s.relay_expired > 0 ? st.warn : st.value));
  col->push_back(kv_token(st, "evict", std::to_string(s.relay_evicted),
                          cnt_style(s.relay_evicted)));
  col->push_back(kv_token(st, "unres", std::to_string(s.relay_unresolved),
                          cnt_style(s.relay_unresolved)));
  col->push_back(kv_token(st, "dnsdrop", std::to_string(s.relay_dnsdrop),
                          cnt_style(s.relay_dnsdrop)));
  col->push_back(kv_token(st, "sendfail", std::to_string(s.relay_sendfail),
                          cnt_style(s.relay_sendfail)));
  col->push_back(kv_token(st, "bindfail", std::to_string(s.relay_bindfail),
                          cnt_style(s.relay_bindfail)));
}

void add_entry_tokens(Column* col, const Styles& st,
                      const monitor::SlotSnapshot& s) {
  const auto cnt_style = [&](std::uint64_t v) {
    return v > 0 ? st.warn : st.value;
  };
  col->push_back(heading_token("ENTRY", st.title));
  col->push_back(
      kv_token(st, "assoc", std::to_string(s.socks_assoc), st.value));
  col->push_back(
      kv_token(st, "conns", std::to_string(s.socks_conns), st.value));
  col->push_back(kv_token(st, "reject", std::to_string(s.socks_rejected),
                          cnt_style(s.socks_rejected)));
  col->push_back(kv_token(st, "ctlbad", std::to_string(s.socks_ctlbad),
                          cnt_style(s.socks_ctlbad)));
  if (s.socks_ka_ok > 0 || s.socks_ka_fail > 0) {
    col->push_back(kv_token(
        st, "ka",
        std::to_string(s.socks_ka_ok) + "/" + std::to_string(s.socks_ka_fail),
        s.socks_ka_fail > 0 ? st.warn : st.value));
  }
  col->push_back(kv_token(st, "maps", std::to_string(s.relay_maps), st.value));
  col->push_back(kv_token(st, "noflow", std::to_string(s.relay_unknown),
                          cnt_style(s.relay_unknown)));
  col->push_back(kv_token(st, "outer", std::to_string(s.rx_outer_bad),
                          cnt_style(s.rx_outer_bad)));
  col->push_back(kv_token(st, "pad", std::to_string(s.tx_outer_pad),
                          cnt_style(s.tx_outer_pad)));
  col->push_back(kv_token(st, "tcp-fwd maps",
                          std::to_string(s.tcp_forward_maps), st.value));
  col->push_back(kv_token(st, "accepted",
                          std::to_string(s.tcp_forward_accepted), st.value));
  col->push_back(kv_token(st, "acceptfail",
                          std::to_string(s.tcp_forward_acceptfail),
                          cnt_style(s.tcp_forward_acceptfail)));
  col->push_back(kv_token(st, "deliverfail",
                          std::to_string(s.relay_deliverfail),
                          cnt_style(s.relay_deliverfail)));
}

void add_rekey_tokens(Column* col, const Styles& st,
                      const monitor::SlotSnapshot& s, bool is_client) {
  col->push_back(heading_token("REKEY", st.title));
  if (is_client) {
    col->push_back(
        kv_token(st, "started", std::to_string(s.rekey_a), st.value));
    col->push_back(
        kv_token(st, "promoted", std::to_string(s.rekey_b), st.value));
    col->push_back(
        kv_token(st, "fallback", std::to_string(s.rekey_c), st.value));
  } else {
    col->push_back(kv_token(st, "init", std::to_string(s.rekey_a), st.value));
    col->push_back(
        kv_token(st, "promoted", std::to_string(s.rekey_b), st.value));
    col->push_back(kv_token(st, "failed", std::to_string(s.rekey_c), st.value));
  }
}

Column make_tcp_tokens(const Styles& st, const monitor::SlotSnapshot& s,
                       bool compact) {
  const auto cnt_style = [&](std::uint64_t v) {
    return v > 0 ? st.warn : st.value;
  };
  const auto bo_style = [&](std::uint64_t v) {
    return v > 0 ? st.warn_strong : st.value;
  };
  Column col;
  col.push_back(heading_token("TCP", st.title));
  std::string active_v = "-";
  Style active_style = st.placeholder;
  if (s.tcp_max > 0) {
    active_v = std::to_string(s.tcp_active) + "/" + std::to_string(s.tcp_max);
    active_style = s.tcp_active >= s.tcp_max ? st.warn_strong : st.primary_soft;
  }
  col.push_back(kv_token(st, "active", active_v, active_style));
  if (s.tcp_win > 0) {
    col.push_back(kv_token(st, "win", fmt_bytes_short(s.tcp_win), st.value));
  } else {
    col.push_back(kv_token(st, "win", "-", st.placeholder));
  }
  col.push_back(kv_token(st, "tx", fmt_bytes_short(s.tcp_tx), st.value));
  col.push_back(kv_token(st, "rx", fmt_bytes_short(s.tcp_rx), st.value));
  col.push_back(kv_token(st, "open", std::to_string(s.tcp_open), st.value));
  col.push_back(
      kv_token(st, "accepted", std::to_string(s.tcp_accepted), st.value));
  col.push_back(
      kv_token(st, "fail", std::to_string(s.tcp_fail), cnt_style(s.tcp_fail)));
  col.push_back(kv_token(st, "timeout", std::to_string(s.tcp_timeout),
                         cnt_style(s.tcp_timeout)));
  col.push_back(
      kv_token(st, "full", std::to_string(s.tcp_full), cnt_style(s.tcp_full)));
  col.push_back(kv_token(st, "ack", std::to_string(s.tcp_ack), st.value));
  col.push_back(kv_token(st, "idle", std::to_string(s.tcp_idle), st.value));
  col.push_back(kv_token(st, "connfail", std::to_string(s.tcp_connfail),
                         cnt_style(s.tcp_connfail)));
  col.push_back(kv_token(st, "resfail", std::to_string(s.tcp_resfail),
                         cnt_style(s.tcp_resfail)));
  col.push_back(kv_token(st, "retx",
                         std::to_string(s.tcp_retx_frames) + "/" +
                             fmt_bytes_short(s.tcp_retx_bytes),
                         cnt_style(s.tcp_retx_frames)));
  col.push_back(
      kv_token(st, "wlim", std::to_string(s.tcp_wlim), cnt_style(s.tcp_wlim)));
  col.push_back(kv_token(
      st, "rst",
      std::to_string(s.tcp_rst_sent) + "/" + std::to_string(s.tcp_rst_recv),
      st.value));
  col.push_back(kv_token(st, "throttle", std::to_string(s.tcp_thr),
                         cnt_style(s.tcp_thr)));
  col.push_back(
      kv_token(st, "bad", std::to_string(s.tcp_bad), cnt_style(s.tcp_bad)));
  col.push_back(kv_token(st, "txsfail", std::to_string(s.tcp_send_fail),
                         cnt_style(s.tcp_send_fail)));
  col.push_back(kv_token(st, "fderr", std::to_string(s.tcp_fd_err),
                         cnt_style(s.tcp_fd_err)));
  col.push_back(
      kv_token(st, "fast", std::to_string(s.tcp_fast), cnt_style(s.tcp_fast)));
  if (!compact) {
    if (s.tcp_ka_ok > 0 || s.tcp_ka_fail > 0) {
      col.push_back(kv_token(
          st, "ka",
          std::to_string(s.tcp_ka_ok) + "/" + std::to_string(s.tcp_ka_fail),
          s.tcp_ka_fail > 0 ? st.warn : st.value));
    }
    col.push_back(
        kv_token(st, "unk", std::to_string(s.tcp_unk), cnt_style(s.tcp_unk)));
    col.push_back(
        kv_token(st, "rate", fmt_rate_short(s.tcp_budget_bps / 1e6), st.value));
    col.push_back(
        kv_token(st, "bo", std::to_string(s.tcp_bo), bo_style(s.tcp_bo)));
    col.push_back(
        kv_token(st, "g", fmt_rate_short(s.link_rate_bps / 1e6), st.value));
  }
  return col;
}

Column make_carrier_tokens(const Styles& st, const monitor::SlotSnapshot& s,
                           bool is_client, bool compact) {
  const auto cnt_style = [&](std::uint64_t v) {
    return v > 0 ? st.warn : st.value;
  };
  Column col;
  col.push_back(heading_token("CARRIER", st.title));
  col.push_back(plain_token(s.cable_kind == 1 ? "faketcp" : "udp", st.primary));
  col.push_back(kv_token(st, "FEC", s.fec_enabled ? "on" : "off",
                         s.fec_enabled ? st.good : st.value));
  if (s.rtt_jitter_ms >= 0.0) {
    col.push_back(
        kv_token(st, "jit", fmt_rtt_short(s.rtt_jitter_ms), st.value));
  } else {
    col.push_back(kv_token(st, "jit", "-", st.placeholder));
  }
  col.push_back(kv_token(st, "rx", fmt_count(s.rx_packets), st.value));
  col.push_back(kv_token(st, "dlv", fmt_count(s.rx_frames), st.value));
  col.push_back(kv_token(st, "tx", fmt_count(s.tx_frames), st.value));
  col.push_back(kv_token(st, "txfail", std::to_string(s.tx_failed),
                         cnt_style(s.tx_failed)));
  col.push_back(kv_token(st, "bad", std::to_string(s.rx_malformed),
                         cnt_style(s.rx_malformed)));
  col.push_back(kv_token(st, "trunc", std::to_string(s.rx_truncated),
                         cnt_style(s.rx_truncated)));
  if (!compact) {
    col.push_back(
        kv_token(st, "gso", std::to_string(s.rx_gro_split), st.value));
    col.push_back(kv_token(st, "retx", std::to_string(s.cable_tx_retx),
                           cnt_style(s.cable_tx_retx)));
    col.push_back(kv_token(st, "retxB", fmt_bytes_short(s.cable_tx_retx_bytes),
                           cnt_style(s.cable_tx_retx_bytes)));
    col.push_back(kv_token(st, "dup", std::to_string(s.cable_rx_dups),
                           cnt_style(s.cable_rx_dups)));
    const double up_avg = is_client ? s.tx_avg_mbps : s.rx_avg_mbps;
    const double down_avg = is_client ? s.rx_avg_mbps : s.tx_avg_mbps;
    col.push_back(kv_token(st, "up", fmt_rate_short(up_avg), st.purple));
    col.push_back(kv_token(st, "down", fmt_rate_short(down_avg), st.blue));
    const std::uint64_t up_bytes = is_client ? s.tx_ip_bytes : s.rx_ip_bytes;
    const std::uint64_t down_bytes = is_client ? s.rx_ip_bytes : s.tx_ip_bytes;
    col.push_back(kv_token(st, "vol",
                           fmt_volume(up_bytes) + "/" + fmt_volume(down_bytes),
                           st.value));
  }
  if (s.rtt_ms >= 0.0 || s.rtt_10s_ms >= 0.0) {
    col.push_back(kv_token(
        st, "rtt", fmt_rtt_short(s.rtt_ms) + "/" + fmt_rtt_short(s.rtt_10s_ms),
        rtt_style(s.rtt_ms, s.rtt_thr_ms, st)));
  } else {
    col.push_back(kv_token(st, "rtt", "-", st.placeholder));
  }
  if (!compact) {
    if (s.rtt_mdev_avg_ms >= 0.0) {
      col.push_back(
          kv_token(st, "mdev", fmt_rtt_short(s.rtt_mdev_avg_ms), st.value));
    } else {
      col.push_back(kv_token(st, "mdev", "-", st.placeholder));
    }
    col.push_back(loss_token(st, "closs", s.closs_pct));
    col.push_back(loss_token(st, "rloss", s.rloss_pct));
    col.push_back(loss_token(st, "ploss", s.ploss_pct));
  }
  col.push_back(loss_token(st, "hbloss", s.hbloss_pct));
  if (compact) {
    col.push_back(kv_token(
        st, "blk",
        std::to_string(s.fec_blocks) + "/" + std::to_string(s.fec_shards),
        st.value));
    col.push_back(kv_token(st, "pace", fmt_rate_short(s.pace_mbps), st.value));
  } else {
    col.push_back(kv_token(st, "pace", fmt_rate_short(s.pace_mbps), st.value));
  }
  return col;
}

Column make_fec_tokens(const Styles& st, const monitor::SlotSnapshot& s) {
  const auto cnt_style = [&](std::uint64_t v) {
    return v > 0 ? st.warn : st.value;
  };
  const auto bo_style = [&](std::uint64_t v) {
    return v > 0 ? st.warn_strong : st.value;
  };
  Column col;
  col.push_back(heading_token("FEC", st.title));
  if (s.fec_loss_pct >= 0.0) {
    col.push_back(kv_token(st, "loss", fmt_pct2(s.fec_loss_pct),
                           loss_style(s.fec_loss_pct, st)));
  } else {
    col.push_back(kv_token(st, "loss", "n/a", st.placeholder));
  }
  col.push_back(kv_token(st, "amp", fmt_amp(s.fec_amp), st.value));
  col.push_back(kv_token(
      st, "red", std::to_string(s.fec_m) + "/" + std::to_string(s.fec_k),
      st.value));
  col.push_back(kv_token(
      st, "crit",
      std::to_string(s.fec_crit_m) + "/" + std::to_string(s.fec_crit_m_max),
      st.value));
  col.push_back(kv_token(
      st, "dlv",
      std::to_string(s.fec_dlv_ok) + "/" + std::to_string(s.fec_dlv_blocks),
      st.value));
  col.push_back(kv_token(st, "blkmiss", fmt_pct2(s.fec_blkmiss_pct), st.value));
  col.push_back(kv_token(
      st, "critdlv",
      std::to_string(s.fec_crit_ok) + "/" + std::to_string(s.fec_crit_total),
      st.value));
  col.push_back(kv_token(st, "hold", fmt_ms2(s.fec_hold_ms), st.value));
  col.push_back(kv_token(st, "gap", fmt_ms2(s.fec_gap_ms), st.value));
  col.push_back(kv_token(st, "blk", std::to_string(s.fec_blocks), st.value));
  col.push_back(kv_token(st, "shard", std::to_string(s.fec_shards), st.value));
  col.push_back(kv_token(st, "fb", std::to_string(s.fec_fb), st.value));
  col.push_back(kv_token(
      st, "mchg",
      std::to_string(s.fec_mchg_a) + "+" + std::to_string(s.fec_mchg_b),
      st.value));
  col.push_back(kv_token(st, "rxm",
                         std::to_string(s.fec_peer_m_stream) + "/" +
                             std::to_string(s.fec_peer_m_crit),
                         st.value));
  col.push_back(
      kv_token(st, "rxblk", std::to_string(s.fec_rx_blocks_ok), st.value));
  col.push_back(kv_token(st, "lost", std::to_string(s.fec_rx_blocks_lost),
                         cnt_style(s.fec_rx_blocks_lost)));
  col.push_back(kv_token(st, "auth", std::to_string(s.fec_rx_auth_fail),
                         s.fec_rx_auth_fail > 0 ? st.bad_strong : st.value));
  col.push_back(kv_token(st, "clamp", std::to_string(s.fec_config_clamped),
                         cnt_style(s.fec_config_clamped)));
  col.push_back(kv_token(st, "q", std::to_string(s.blk_queued), st.value));
  col.push_back(kv_token(
      st, "drop",
      std::to_string(s.blk_dropped) + "/" + std::to_string(s.fec_drop_critical),
      cnt_style(s.blk_dropped + s.fec_drop_critical)));
  col.push_back(kv_token(st, "bko", std::to_string(s.fec_pace_bo),
                         bo_style(s.fec_pace_bo)));
  return col;
}

Column make_link_tokens(const Styles& st, const monitor::SlotSnapshot& s) {
  const auto bo_style = [&](std::uint64_t v) {
    return v > 0 ? st.warn_strong : st.value;
  };
  Column col;
  col.push_back(heading_token("LINK", st.title));
  col.push_back(
      kv_token(st, "rate", fmt_rate_short(s.link_rate_bps / 1e6), st.value));
  col.push_back(
      kv_token(st, "bo", std::to_string(s.link_bo), bo_style(s.link_bo)));
  if (s.rtt_base_ms >= 0.0) {
    col.push_back(kv_token(st, "base", fmt_rtt_short(s.rtt_base_ms), st.value));
  } else {
    col.push_back(kv_token(st, "base", "-", st.placeholder));
  }
  if (s.rtt_thr_ms >= 0.0) {
    col.push_back(kv_token(st, "thr", fmt_rtt_short(s.rtt_thr_ms), st.value));
  } else {
    col.push_back(kv_token(st, "thr", "-", st.placeholder));
  }
  col.push_back(
      kv_token(st, "udp_cap", fmt_rate_short(s.udp_cap_bps / 1e6), st.value));
  col.push_back(
      kv_token(st, "udp_tx", fmt_rate_short(s.udp_recent_bps / 1e6), st.value));
  col.push_back(kv_token(
      st, "crit_tx", fmt_rate_short(s.critical_recent_bps / 1e6), st.value));
  col.push_back(kv_token(st, "tcp_wire", fmt_rate_short(s.tcp_recent_bps / 1e6),
                         st.value));
  col.push_back(kv_token(st, "udp_demand",
                         fmt_rate_short(s.stream_demand_bps / 1e6), st.value));
  col.push_back(
      kv_token(st, "tcp", fmt_rate_short(s.tcp_budget_bps / 1e6), st.value));
  col.push_back(loss_token(st, "floss", s.floss_pct));
  col.push_back(kv_token(st, "paused", std::to_string(s.paused_ms) + "ms",
                         s.paused_ms > 0 ? st.warn : st.value));
  col.push_back(kv_token(st, "cong", std::to_string(s.cong_ms) + "ms",
                         s.cong_ms > 0 ? st.warn : st.value));
  col.push_back(kv_token(
      st, "drop",
      std::to_string(s.relay_pace_drop_stream) + "/" +
          std::to_string(s.relay_pace_drop_critical),
      (s.relay_pace_drop_stream + s.relay_pace_drop_critical) > 0 ? st.warn
                                                                  : st.value));
  return col;
}

DetailModel build_model(const RenderCtx& ctx, const Styles& st) {
  DetailModel m;
  const std::vector<Conn>& conns = *ctx.conns;
  const std::size_t n = conns.size();
  if (n == 0) {
    return m;
  }
  const std::size_t sel = std::min(ctx.sel_inst, n - 1);
  const Conn& c = conns[sel];
  if (!c.have || c.snap.slots.empty() ||
      ctx.sel_worker >= c.snap.slots.size() ||
      c.snap.slots[ctx.sel_worker].active == 0) {
    m.valid = true;
    return m;
  }
  m.active = true;
  const monitor::SlotSnapshot& s = c.snap.slots[ctx.sel_worker];
  const bool is_client =
      static_cast<monitor::Role>(c.snap.header.role) == monitor::Role::kClient;

  // Compact 4-row view: core fields only; low-priority fields are hidden (with
  // trailing ...) until the three groups fit in 4 rows.
  add_relay_tokens(&m.compact[0], st, s);
  m.compact[1] = make_tcp_tokens(st, s, true);
  m.compact[2] = make_carrier_tokens(st, s, is_client, true);

  // Band 1 full columns: RELAY | TCP | CARRIER.
  add_relay_tokens(&m.band1[0], st, s);
  m.band1[1] = make_tcp_tokens(st, s, false);
  m.band1[2] = make_carrier_tokens(st, s, is_client, false);

  // Band 2: FEC | LINK | ENTRY/REKEY. ENTRY 与 REKEY 单独成组, 不再混在
  // RELAY 列里.
  m.band2.resize(3);
  m.band2[0] = make_fec_tokens(st, s);
  m.band2[1] = make_link_tokens(st, s);
  if (is_client) {
    add_entry_tokens(&m.band2[2], st, s);
  }
  add_rekey_tokens(&m.band2[2], st, s, is_client);
  m.valid = true;
  return m;
}

struct CompactPlan {
  bool valid = false;
  std::vector<Column> cols;
  std::vector<int> widths;
  int rows = 0;
  int hidden = 0;
  int total = 0;
};

// 各组字段被裁掉的顺序: token 下标 (0 是标题, 不参与裁剪),
// 从低优先级到高优先级.
std::vector<std::size_t> compact_removal_order(std::size_t g) {
  if (g == 0) {
    // RELAY token 顺序:
    // flows(1) up(2) down(3) bad(4) trunc(5) expired(6) evict(7) unres(8)
    // dnsdrop(9) sendfail(10) bindfail(11).
    // 新增 evict 排在 expired 之后 (不挤占既有紧凑档), dnsdrop 紧随 unres.
    return {11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1};
  }
  if (g == 1) {
    // TCP token 顺序:
    // active(1) win(2) tx(3) rx(4) open(5) accepted(6) fail(7) timeout(8)
    // full(9) ack(10) idle(11) connfail(12) resfail(13) retx(14) wlim(15)
    // rst(16) throttle(17) bad(18) txsfail(19) fderr(20) fast(21).
    // resfail 是 connfail 的细分, 排在 connfail 之后; accepted 是入口计数,
    // 都低于既有核心/告警字段.
    return {21, 20, 16, 11, 10, 6, 13, 12, 19, 18, 17,
            15, 14, 9,  8,  7,  5, 4,  3,  2,  1};
  }
  return {12, 13, 3, 9, 8, 7, 6, 5, 4, 11, 10, 2, 1};
}

CompactPlan compute_compact_plan(const RenderCtx& ctx, const DetailModel& m,
                                 const Styles& st) {
  CompactPlan cp;
  const int inner = ctx.cols - 6;
  if (!m.valid || !m.active || inner <= 0) {
    return cp;
  }
  std::array<std::vector<bool>, 3> visible;
  for (std::size_t g = 0; g < 3; ++g) {
    cp.total += static_cast<int>(m.compact[g].size()) - 1;
    visible[g].assign(m.compact[g].size(), true);
  }
  std::array<bool, 3> group_hidden{false, false, false};
  auto make_col = [&](std::size_t g) {
    Column col;
    col.push_back(m.compact[g][0]);
    for (std::size_t i = 1; i < m.compact[g].size(); ++i) {
      if (visible[g][i]) {
        col.push_back(m.compact[g][i]);
      }
    }
    if (group_hidden[g]) {
      col.push_back(plain_token("...", st.placeholder));
    }
    return col;
  };
  auto next_removable = [&](std::size_t g) -> int {
    for (const std::size_t idx : compact_removal_order(g)) {
      if (idx < visible[g].size() && visible[g][idx]) {
        return static_cast<int>(idx);
      }
    }
    return -1;
  };
  int hidden = 0;
  for (;;) {
    std::vector<Column> cols;
    cols.reserve(3);
    for (std::size_t g = 0; g < 3; ++g) {
      cols.push_back(make_col(g));
    }
    std::vector<int> widths;
    const bool alloc = allocate_widths(cols, inner - 2 * 3, &widths);
    std::array<int, 3> minw{1, 1, 1};
    std::array<int, 3> rowc{1, 1, 1};
    for (std::size_t g = 0; g < 3; ++g) {
      for (const Token& tok : cols[g]) {
        minw[g] = std::max(minw[g], tok.width);
      }
      rowc[g] = static_cast<int>(
          pack_tokens(cols[g], alloc ? widths[g] : minw[g]).size());
    }
    if (alloc && rowc[0] <= 4 && rowc[1] <= 4 && rowc[2] <= 4) {
      cp.valid = true;
      cp.cols = std::move(cols);
      cp.widths = std::move(widths);
      cp.rows = std::max({rowc[0], rowc[1], rowc[2]});
      cp.hidden = hidden;
      return cp;
    }
    int gsel = -1;
    for (std::size_t g = 0; g < 3; ++g) {
      if (rowc[g] > 4 && next_removable(g) >= 0) {
        if (gsel < 0 || rowc[g] > rowc[static_cast<std::size_t>(gsel)]) {
          gsel = static_cast<int>(g);
        }
      }
    }
    if (gsel < 0) {
      int best_w = -1;
      for (std::size_t g = 0; g < 3; ++g) {
        if (next_removable(g) >= 0 && minw[g] > best_w) {
          best_w = minw[g];
          gsel = static_cast<int>(g);
        }
      }
    }
    if (gsel < 0) {
      return cp;
    }
    const int idx = next_removable(static_cast<std::size_t>(gsel));
    visible[static_cast<std::size_t>(gsel)][static_cast<std::size_t>(idx)] =
        false;
    group_hidden[static_cast<std::size_t>(gsel)] = true;
    ++hidden;
    if (static_cast<long long>(hidden) * 5 > static_cast<long long>(cp.total)) {
      cp.hidden = hidden;
      return cp;
    }
  }
}

struct LayoutPlan {
  bool valid = false;
  int pending = 0;
  std::vector<Column> compact_cols;
  std::vector<int> compact_w;
  int compact_rows = 0;
  bool compact_fit = false;
  int compact_hidden = 0;
  std::vector<int> band1_w;
  int band1_rows = 0;
  bool band1_fit = false;
  std::vector<int> band2_w;
  int band2_rows = 0;
  bool band2_fit = false;
};

LayoutPlan plan_layout(const RenderCtx& ctx, const DetailModel& m) {
  LayoutPlan p;
  if (!m.valid) {
    return p;
  }
  p.valid = true;
  if (!m.active) {
    p.compact_rows = 4;
    p.compact_fit = true;
    p.band1_rows = 4;
    p.band1_fit = true;
    return p;
  }
  const int inner = ctx.cols - 6;
  if (inner <= 0) {
    return p;
  }
  const Styles st = make_styles(ctx.th);
  const CompactPlan cp = compute_compact_plan(ctx, m, st);
  if (cp.valid) {
    p.compact_cols = cp.cols;
    p.compact_w = cp.widths;
    p.compact_rows = 4;
    p.compact_fit = true;
    p.compact_hidden = cp.hidden;
  }
  const std::vector<Column> band1_cols(m.band1, m.band1 + 3);
  if (allocate_widths(band1_cols, inner - 2 * 3, &p.band1_w)) {
    p.band1_rows = max_rows(band1_cols, p.band1_w);
    p.band1_fit = true;
  }
  const int band2_gap = 3 * (static_cast<int>(m.band2.size()) - 1);
  if (allocate_widths(m.band2, inner - band2_gap, &p.band2_w)) {
    p.band2_rows = max_rows(m.band2, p.band2_w);
    p.band2_fit = true;
  }
  return p;
}

int band1_height(const LayoutPlan& p) {
  return p.band1_fit ? p.band1_rows + 2 : 0;
}

int compact_height(const LayoutPlan& p) {
  return p.compact_fit ? p.compact_rows + 2 : 0;
}

int full_height(const LayoutPlan& p) {
  if (!p.band1_fit || !p.band2_fit) {
    return 0;
  }
  return p.band1_rows + 1 + p.band2_rows + 2;
}

void render_row(UiLine* line, const PackedRow& row, const Styles& st, int bg) {
  bool first = true;
  for (const Token* tok : row.tokens) {
    if (!first) {
      line->add(" ", st.value, bg);
    }
    first = false;
    for (const Piece& piece : tok->pieces) {
      line->add(piece.text, piece.style, bg);
    }
  }
}

void render_band(std::vector<std::string>* out, const Theme& th,
                 const Glyphs& gl, const Styles& st, int cols,
                 const std::vector<Column>& cols_data,
                 const std::vector<int>& widths, int rows) {
  const int inner = cols - 6;
  for (int row = 0; row < rows; ++row) {
    UiLine rowline(inner, th.color);
    for (std::size_t c = 0; c < cols_data.size(); ++c) {
      if (c > 0) {
        rowline.add(" ", st.value, th.panel);
        rowline.add(gl.v, st.border, th.panel);
        rowline.add(" ", st.value, th.panel);
      }
      UiLine cell(widths[c], th.color);
      const std::vector<PackedRow> packed =
          pack_tokens(cols_data[c], widths[c]);
      if (row < static_cast<int>(packed.size())) {
        render_row(&cell, packed[static_cast<std::size_t>(row)], st, th.panel);
      }
      rowline.raw(cell.finish(st.value, th.panel), widths[c]);
    }
    panel_body(out, th, gl, cols, [&](UiLine* l) {
      l->raw(rowline.finish(st.value, th.panel), inner);
    });
  }
}

}  // namespace

DetailLayoutInfo detail_layout_info(const RenderCtx& ctx, int rem) {
  DetailLayoutInfo info;
  const Styles st = make_styles(ctx.th);
  const DetailModel m = build_model(ctx, st);
  const LayoutPlan p = plan_layout(ctx, m);
  if (!p.valid || !p.compact_fit) {
    return info;
  }
  const int compact_h = compact_height(p);
  if (rem - compact_h < 6) {
    return info;
  }
  if (!m.active) {
    info.height = compact_h;
    info.compact = true;
    return info;
  }
  if (rem >= 18) {
    const int max_h = rem - 6;
    const int full_h = full_height(p);
    if (full_h > 0 && full_h <= max_h) {
      info.height = full_h;
      return info;
    }
    const int b1_h = band1_height(p);
    if (b1_h > compact_h && b1_h <= max_h) {
      info.height = b1_h;
      return info;
    }
  }
  info.height = compact_h;
  info.compact = true;
  info.has_hidden = p.compact_hidden > 0;
  return info;
}

void build_detail(std::vector<std::string>* out, const RenderCtx& ctx,
                  int panel_height) {
  const Theme& th = ctx.th;
  const Glyphs& gl = ctx.gl;
  const Styles st = make_styles(th);
  const int cols = ctx.cols;
  const std::size_t n = ctx.conns->size();
  const std::size_t sel = std::min(ctx.sel_inst, n - 1);
  const Conn& c = (*ctx.conns)[sel];
  const std::size_t total_slots = slot_count(c);

  std::string title = "DETAIL";
  if (c.have && total_slots > 1) {
    const std::size_t w = std::min(ctx.sel_worker, total_slots - 1);
    title += std::string(" ") + gl.bullet + " worker " + std::to_string(w + 1) +
             "/" + std::to_string(total_slots);
  }

  const DetailModel m = build_model(ctx, st);
  const LayoutPlan p = plan_layout(ctx, m);
  const bool full = m.active && full_height(p) == panel_height;
  const bool band1_only = m.active && !full && band1_height(p) == panel_height;
  const char* right = full ? "full counters" : "compact";
  panel_top(out, th, gl, cols, title, right);

  if (!m.active) {
    const int inner = cols - 6;
    for (int row = 0; row < panel_height - 2; ++row) {
      UiLine line(inner, th.color);
      if (row == 0) {
        line.add("no active worker data", st.secondary, th.panel);
      }
      panel_body(out, th, gl, cols, [&](UiLine* l) {
        l->raw(line.finish(st.value, th.panel), inner);
      });
    }
    panel_bottom(out, th, gl, cols);
    return;
  }

  if (full) {
    render_band(out, th, gl, st, cols,
                std::vector<Column>(m.band1, m.band1 + 3), p.band1_w,
                p.band1_rows);
    panel_rule(out, th, gl, cols);
    render_band(out, th, gl, st, cols, m.band2, p.band2_w, p.band2_rows);
  } else if (band1_only) {
    render_band(out, th, gl, st, cols,
                std::vector<Column>(m.band1, m.band1 + 3), p.band1_w,
                p.band1_rows);
  } else {
    render_band(out, th, gl, st, cols, p.compact_cols, p.compact_w,
                p.compact_rows);
  }
  panel_bottom(out, th, gl, cols);
}

// ── 页脚 ────────────────────────────────────────────────────────────────────

void build_footer(std::vector<std::string>* out, const RenderCtx& ctx) {
  const Theme& th = ctx.th;
  const Styles st = make_styles(th);
  UiLine l(ctx.cols, th.color);
  struct Key {
    const char* key;
    const char* desc;
  };
  static const Key kKeys[] = {
      {"q", "quit"},  {"Tab", "instance"}, {"j/k", "worker"},
      {"c", "chart"}, {"p", "pause"},      {"r", "reset"},
  };
  l.add(" ", st.value, th.header);
  // 右下角: 终端尺寸 + TUI 重绘周期 + daemon 快照周期; 区分界面重绘与
  // 数据真正刷新的周期, 方便确认当前布局落在哪个宽高断点.
  std::string tail = std::to_string(ctx.cols) + "x" + std::to_string(ctx.rows) +
                     "  redraw " + std::to_string(ctx.refresh_ms) + "ms";
  int data_ms = 0;
  if (ctx.conns != nullptr && !ctx.conns->empty()) {
    const Conn& sel =
        (*ctx.conns)[std::min(ctx.sel_inst, ctx.conns->size() - 1)];
    if (sel.have) {
      data_ms = static_cast<int>(sel.snap.header.sample_ms);
    }
  }
  if (data_ms > 0) {
    tail += "  data " + std::to_string(data_ms) + "ms";
  }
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

}  // namespace ga::tui
