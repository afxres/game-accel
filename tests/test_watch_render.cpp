#include <algorithm>
#include <cmath>
#include <cstdint>
#include <deque>
#include <string>
#include <vector>

#include "doctest.h"
#include "tools/watch_render.h"

using ga::monitor::Role;
using ga::monitor::SlotSnapshot;
using ga::watch::ChartSample;
using ga::watch::Conn;
using ga::watch::RenderCtx;

namespace {

constexpr std::int64_t kNowNs = 100'000'000'000LL;

SlotSnapshot make_active_slot() {
  SlotSnapshot s;
  s.active = 1;
  s.cable_kind = 1;  // faketcp
  s.link_rate_bps = 20e6;
  s.udp_cap_bps = 14e6;
  s.tcp_budget_bps = 18e6;
  s.rtt_ms = 12.0;
  s.rtt_10s_ms = 11.0;
  s.rtt_base_ms = 2.0;
  s.rtt_thr_ms = 22.0;
  s.rtt_jitter_ms = 3.5;
  s.rtt_mdev_ms = 4.3;
  s.rtt_mdev_avg_ms = 4.6;
  s.rtt_long_sigma_ms = 4.2;
  s.floss_pct = 0.0;
  s.floss_scale = 1.0;
  s.hbloss_pct = 0.0;
  s.rx_frames = 12345;
  s.tx_frames = 23456;
  s.relay_max = 96;
  s.relay_flows = 3;
  s.relay_up = 1000;
  s.relay_down = 2000;
  s.tcp_max = 96;
  s.tcp_active = 10;
  s.tcp_win = 32768;
  s.tcp_open = 4;
  s.tcp_thr = 0;
  s.blk_tx = 0;
  s.blk_rx = 0;
  s.pace_mbps = 0.0;
  // 本地方向分协议速率: tx=本端→隧道, rx=隧道→本端.
  s.tcp_tx_mbps = 12.34;
  s.tcp_rx_mbps = 1.25;
  s.udp_tx_mbps = 30.00;
  s.udp_rx_mbps = 0.50;
  // 本地方向累计 IP 字节: tx=本端→隧道, rx=隧道→本端.
  s.tx_ip_bytes = 3ull * 1024ull * 1024ull * 1024ull;
  s.rx_ip_bytes = 5ull * 1024ull * 1024ull * 1024ull;
  return s;
}

void fill_history(Conn* c, std::size_t w, int n,
                  std::int64_t step_ns = 500'000'000LL) {
  auto& h = c->history[w];
  for (int i = 0; i < n; ++i) {
    ChartSample cs;
    cs.t_ns = kNowNs - static_cast<std::int64_t>(n - i) * step_ns;
    cs.link_mbps = 20.0;
    cs.tcp_mbps = 18.0;
    cs.udp_cap_mbps = 14.0;
    cs.up_mbps = 2.0 + 0.05 * static_cast<double>(i);
    cs.down_mbps = 8.0 + 0.25 * static_cast<double>(i);
    cs.rtt_ms = 12.0;
    cs.rtt_base_ms = 2.0;
    cs.rtt_thr_ms = 22.0;
    cs.ploss_pct = 0.0;
    cs.closs_pct = 0.0;
    cs.hbloss_pct = 0.0;
    cs.peer_ploss_pct = 0.0;
    cs.peer_closs_pct = 0.0;
    cs.peer_hbloss_pct = 0.0;
    h.push_back(cs);
  }
}

// 客户端: 单 worker, 上行 2M / 下行 8M.
Conn make_client(const std::string& name) {
  Conn c;
  c.name = name;
  c.have = true;
  c.last_rx_ns = kNowNs - 200'000'000LL;
  c.snap.header.role = static_cast<std::uint32_t>(Role::kClient);
  c.snap.header.workers = 1;
  c.snap.header.pid = 1001;
  c.snap.header.sample_ms = 2000;
  c.snap.header.start_ns = 0;
  c.snap.header.sampled_ns = kNowNs;
  c.snap.header.cpu_pct = 12.3;
  c.snap.header.cpu_log_avg_pct = 9.8;
  c.snap.header.rss_bytes = 134'742'016;       // 128.5M
  c.snap.header.rss_log_avg_bytes = 131'072'000;  // 125.0M
  c.snap.slots.resize(1);
  c.snap.slots[0] = make_active_slot();
  c.snap.slots[0].tx_mbps = 2.0;
  c.snap.slots[0].rx_mbps = 8.0;
  c.snap.slots[0].tx_avg_mbps = 1.5;
  c.snap.slots[0].rx_avg_mbps = 7.5;
  c.snap.slots[0].tcp_tx_mbps = 0.50;
  c.snap.slots[0].tcp_rx_mbps = 6.00;
  c.snap.slots[0].udp_tx_mbps = 1.50;
  c.snap.slots[0].udp_rx_mbps = 2.00;
  fill_history(&c, 0, 12);
  return c;
}

// 客户端: live 大计数, 120 列紧凑档需要按优先级隐藏少量字段并显示 ...
Conn make_live_client(const std::string& name) {
  Conn c = make_client(name);
  SlotSnapshot& s = c.snap.slots[0];
  s.cable_kind = 1;
  s.link_rate_bps = 200e6;
  s.udp_cap_bps = 140e6;
  s.tcp_budget_bps = 180e6;
  s.relay_flows = 3;
  s.relay_max = 96;
  s.relay_up = 3717;
  s.relay_down = 3690;
  s.relay_expired = 40;
  s.tcp_active = 7;
  s.tcp_max = 96;
  s.tcp_win = 4u * 1024u * 1024u;
  s.tcp_tx = 15ull * 1024ull * 1024ull;
  s.tcp_rx = 49ull * 1024ull * 1024ull;
  s.tcp_open = 2871;
  s.tcp_ack = 33641;
  s.tcp_retx_frames = 235;
  s.tcp_retx_bytes = 200760;
  s.tcp_wlim = 382;
  s.tcp_rst_sent = 77;
  s.tcp_rst_recv = 137;
  s.tcp_thr = 954;
  s.tcp_fd_err = 30;
  s.tcp_fast = 2;
  s.rx_packets = 1500000;
  s.rx_frames = 1415890;
  s.tx_frames = 1518999;
  s.rtt_ms = 135.0;
  s.rtt_10s_ms = 135.0;
  s.rtt_base_ms = 134.0;
  s.rtt_thr_ms = 159.0;
  s.rtt_jitter_ms = 0.6;
  s.rtt_mdev_ms = 1.0;
  s.rtt_mdev_avg_ms = 1.2;
  s.rtt_long_sigma_ms = 1.0;
  s.tx_mbps = 0.04;
  s.rx_mbps = 0.04;
  s.tcp_tx_mbps = 0.02;
  s.tcp_rx_mbps = 0.01;
  return c;
}

// 客户端: 超大计数, 120 列紧凑档需要隐藏超过 20% 字段.
Conn make_huge_client(const std::string& name) {
  Conn c = make_live_client(name);
  SlotSnapshot& s = c.snap.slots[0];
  const std::uint64_t big = 123456789012ULL;
  s.relay_up = big;
  s.relay_down = big;
  s.relay_bad = big;
  s.relay_trunc = big;
  s.relay_expired = big;
  s.relay_unresolved = big;
  s.relay_sendfail = big;
  s.relay_bindfail = big;
  s.tcp_open = big;
  s.tcp_fail = big;
  s.tcp_timeout = big;
  s.tcp_full = big;
  s.tcp_ack = big;
  s.tcp_idle = big;
  s.tcp_connfail = big;
  s.tcp_retx_frames = big;
  s.tcp_retx_bytes = big;
  s.tcp_wlim = big;
  s.tcp_rst_sent = big;
  s.tcp_rst_recv = big;
  s.tcp_thr = big;
  s.tcp_bad = big;
  s.tcp_send_fail = big;
  s.tcp_fd_err = big;
  s.tcp_fast = big;
  s.rtt_ms = 999999.0;
  s.rtt_10s_ms = 999999.0;
  s.rx_frames = big;
  s.tx_frames = big;
  s.tcp_tx = big;
  s.tcp_rx = big;
  s.tcp_win = 4000000000u;
  s.cable_tx_retx = big;
  s.cable_tx_retx_bytes = big;
  return c;
}

// 服务端: 4 worker 池, 0/1/3 活跃, 2 空闲; slot0 大速率用于对齐断言.
Conn make_server_multi(const std::string& name) {
  Conn c;
  c.name = name;
  c.have = true;
  c.last_rx_ns = kNowNs - 100'000'000LL;
  c.snap.header.role = static_cast<std::uint32_t>(Role::kServer);
  c.snap.header.workers = 4;
  c.snap.header.pid = 2002;
  c.snap.header.sample_ms = 2000;
  c.snap.header.start_ns = 0;
  c.snap.header.sampled_ns = kNowNs;
  c.snap.header.cpu_pct = 180.0;
  c.snap.header.cpu_log_avg_pct = 150.0;
  c.snap.header.rss_bytes = 67'108'864;        // 64.0M
  c.snap.header.rss_log_avg_bytes = 62'914'560;  // 60.0M
  c.snap.slots.resize(4);
  for (std::size_t i = 0; i < c.snap.slots.size(); ++i) {
    c.snap.slots[i] = make_active_slot();
    c.snap.slots[i].active = i == 2 ? 0 : 1;
    c.snap.slots[i].tx_mbps = 100.0 + static_cast<double>(i);
    c.snap.slots[i].rx_mbps = 3.0;
  }
  c.snap.slots[0].link_rate_bps = 135e6;
  c.snap.slots[0].udp_cap_bps = 94.5e6;
  c.snap.slots[0].tcp_budget_bps = 121.5e6;
  c.snap.slots[0].tcp_active = 10;
  c.snap.slots[0].tcp_max = 96;
  c.snap.slots[0].relay_flows = 3;
  c.snap.slots[1].tcp_active = 5;
  c.snap.slots[1].relay_flows = 2;
  c.snap.slots[3].tcp_active = 7;
  c.snap.slots[3].tcp_max = 96;
  c.snap.slots[3].relay_flows = 4;
  c.snap.slots[3].relay_max = 96;
  fill_history(&c, 0, 16);
  fill_history(&c, 3, 8);
  return c;
}

std::vector<std::string> render(const std::vector<Conn>& conns, int cols,
                                int rows, std::size_t sel_inst = 0,
                                std::size_t sel_worker = 0, int metric = 0,
                                bool paused = false, bool color = false,
                                bool utf8 = false,
                                int window_s = ga::watch::kDefaultChartWindowS) {
  RenderCtx ctx;
  ctx.conns = &conns;
  ctx.sel_inst = sel_inst;
  ctx.sel_worker = sel_worker;
  ctx.metric = metric;
  ctx.paused = paused;
  ctx.refresh_ms = 300;
  ctx.chart_window_ns =
      static_cast<std::int64_t>(window_s) * 1'000'000'000LL;
  ctx.cols = cols;
  ctx.rows = rows;
  ctx.now = kNowNs;
  ctx.th.color = color;
  ctx.gl = ga::watch::make_glyphs(utf8);
  return ga::watch::render_tui(ctx);
}

std::string join_lines(const std::vector<std::string>& lines) {
  std::string out;
  for (const auto& l : lines) {
    out += l;
    out += '\n';
  }
  return out;
}

bool line_widths_ok(const std::vector<std::string>& lines, int cols) {
  for (const auto& l : lines) {
    if (ga::watch::text_cols(l) != cols) {
      return false;
    }
  }
  return true;
}

// 读 ANSI 行里第 target 个可见字符 (ASCII 回退模式, 每列 1 字节) 及其
// 背景色, 可选取前景色与粗体状态.
bool cell_at(const std::string& line, int target, char* ch, int* bg,
             int* fg = nullptr, bool* bold = nullptr) {
  int col = 0;
  int cur_bg = -1;
  int cur_fg = -1;
  bool cur_bold = false;
  std::size_t i = 0;
  while (i < line.size()) {
    if (line[i] == '\x1b') {
      const std::size_t end = line.find('m', i);
      if (end == std::string::npos) {
        return false;
      }
      const std::string seq = line.substr(i + 2, end - i - 2);
      if (seq == "0" || seq.empty()) {
        cur_bg = -1;
        cur_fg = -1;
        cur_bold = false;
      } else if (seq == "1") {
        cur_bold = true;
      } else {
        if (seq.rfind("0;", 0) == 0) {
          cur_bold = false;
        }
        const std::size_t p = seq.rfind("48;5;");
        if (p != std::string::npos) {
          cur_bg = std::stoi(seq.substr(p + 5));
        }
        const std::size_t pf = seq.rfind("38;5;");
        if (pf != std::string::npos) {
          cur_fg = std::stoi(seq.substr(pf + 5));
        }
      }
      i = end + 1;
      continue;
    }
    if (col == target) {
      *ch = line[i];
      *bg = cur_bg;
      if (fg != nullptr) {
        *fg = cur_fg;
      }
      if (bold != nullptr) {
        *bold = cur_bold;
      }
      return true;
    }
    ++col;
    ++i;
  }
  return false;
}

// ANSI 行里某个字节偏移对应的可见列号.
int visible_col(const std::string& line, std::size_t byte_pos) {
  int col = 0;
  std::size_t i = 0;
  while (i < byte_pos && i < line.size()) {
    if (line[i] == '\x1b') {
      const std::size_t end = line.find('m', i);
      if (end == std::string::npos) {
        break;
      }
      i = end + 1;
      continue;
    }
    ++col;
    ++i;
  }
  return col;
}

struct CellStyle {
  char ch = 0;
  int fg = -1;
  int bg = -1;
  bool bold = false;
};

bool style_at(const std::string& line, const std::string& needle,
              std::size_t from, CellStyle* out) {
  const std::size_t pos = line.find(needle, from);
  if (pos == std::string::npos) {
    return false;
  }
  return cell_at(line, visible_col(line, pos), &out->ch, &out->bg, &out->fg,
                 &out->bold);
}

// 一行 ANSI 文本的可见列数 (ASCII 回退模式, 每字符 1 字节).
int visible_width(const std::string& line) {
  int n = 0;
  std::size_t i = 0;
  while (i < line.size()) {
    if (line[i] == '\x1b') {
      const std::size_t end = line.find('m', i);
      if (end == std::string::npos) {
        break;
      }
      i = end + 1;
      continue;
    }
    ++n;
    ++i;
  }
  return n;
}

// 扫一行 ANSI 里所有可见非空格字符的前景色/粗体 (ASCII 回退模式).
void scan_line_styles(const std::string& line,
                      std::vector<std::pair<int, bool>>* out) {
  int fg = -1;
  bool bold = false;
  std::size_t i = 0;
  while (i < line.size()) {
    if (line[i] == '\x1b') {
      const std::size_t end = line.find('m', i);
      if (end == std::string::npos) {
        break;
      }
      const std::string seq = line.substr(i + 2, end - i - 2);
      if (seq == "0" || seq.empty()) {
        fg = -1;
        bold = false;
      } else if (seq == "1") {
        bold = true;
      } else {
        if (seq.rfind("0;", 0) == 0) {
          bold = false;
        }
        const std::size_t pf = seq.rfind("38;5;");
        if (pf != std::string::npos) {
          fg = std::stoi(seq.substr(pf + 5));
        }
      }
      i = end + 1;
      continue;
    }
    if (line[i] != ' ') {
      out->push_back({fg, bold});
    }
    ++i;
  }
}

const std::string* find_line(const std::vector<std::string>& lines,
                             const std::string& needle) {
  for (const auto& l : lines) {
    if (l.find(needle) != std::string::npos) {
      return &l;
    }
  }
  return nullptr;
}

bool has_braille(const std::string& s) {
  for (std::size_t i = 0; i + 2 < s.size(); ++i) {
    const unsigned char b0 = static_cast<unsigned char>(s[i]);
    const unsigned char b1 = static_cast<unsigned char>(s[i + 1]);
    if (b0 == 0xE2 && b1 >= 0xA0 && b1 <= 0xA3) {
      return true;
    }
  }
  return false;
}

std::string strip_sgr(const std::string& s) {
  std::string out;
  out.reserve(s.size());
  for (std::size_t i = 0; i < s.size();) {
    if (s[i] == '\x1b') {
      const std::size_t end = s.find('m', i);
      if (end == std::string::npos) {
        break;
      }
      i = end + 1;
    } else {
      out.push_back(s[i++]);
    }
  }
  return out;
}

}  // namespace

TEST_CASE("watch render: full 118x40 dashboard has aligned sections") {
  std::vector<Conn> conns;
  conns.push_back(make_server_multi("srv-multi"));
  conns.push_back(make_client("cli-game"));
  const auto lines = render(conns, 118, 40);

  REQUIRE(lines.size() == 40);
  CHECK(line_widths_ok(lines, 118));

  const std::string all = join_lines(lines);
  CHECK(all.find("OVERVIEW") != std::string::npos);
  CHECK(all.find("FOCUS") != std::string::npos);
  CHECK(all.find("worker 1/4") != std::string::npos);
  CHECK(all.find("DETAIL") != std::string::npos);
  CHECK(all.find("CHART") != std::string::npos);
  CHECK(all.find("link + TX/RX (Mbps)") != std::string::npos);
  CHECK(all.find("* 3/4") != std::string::npos);
  CHECK(all.find("118x40  redraw 300ms  data 2000ms") != std::string::npos);
  // LIVE/PAUSED 前缀和时钟前都是单个空格.
  CHECK(lines[0].find("LIVE  ") == std::string::npos);
  // 顶栏标签只保留各自 1 格 margin: 品牌和编号, 状态点和编号之间都恰好 2 空格.
  CHECK(lines[0].find("GA WATCH  1 srv-multi *  2 cli-game *") !=
        std::string::npos);
  CHECK(lines[0].find("GA WATCH   1") == std::string::npos);
  CHECK(lines[0].find("*   2") == std::string::npos);
  const auto paused_lines = render(conns, 118, 40, 0, 0, 0, true);
  CHECK(paused_lines[0].find("LIVE  HH:") == std::string::npos);
  CHECK(paused_lines[0].find("PAUSED  ") == std::string::npos);
  // 宽屏: TRAFFIC 右列有四个分协议行, LINK BUDGET 为纯文字三行.
  for (const char* label : {"TCP TX", "TCP RX", "UDP TX", "UDP RX"}) {
    CHECK(all.find(label) != std::string::npos);
  }

  // OVERVIEW 表头: TX/RX 后跟 TX VOL/RX VOL, 统一 FLOWS 取代 TCP/UDP/PIN.
  const std::string* head = find_line(lines, "INSTANCE");
  REQUIRE(head != nullptr);
  const std::size_t p_tx = head->find("TX");
  const std::size_t p_rx = head->find("RX");
  const std::size_t p_txvol = head->find("TX VOL");
  const std::size_t p_rxvol = head->find("RX VOL");
  const std::size_t p_rtt = head->find("RTT");
  const std::size_t p_hbloss = head->find("HBLOSS");
  const std::size_t p_link = head->find("LINK");
  const std::size_t p_cpu = head->find("CPU");
  const std::size_t p_mem = head->find("MEM");
  const std::size_t p_flows = head->find("FLOWS");
  const std::size_t p_win = head->find("WIN");
  REQUIRE(p_tx != std::string::npos);
  REQUIRE(p_rx != std::string::npos);
  REQUIRE(p_txvol != std::string::npos);
  REQUIRE(p_rxvol != std::string::npos);
  REQUIRE(p_cpu != std::string::npos);
  REQUIRE(p_mem != std::string::npos);
  REQUIRE(p_flows != std::string::npos);
  CHECK(p_tx < p_rx);
  CHECK(p_rx < p_txvol);
  CHECK(p_txvol < p_rxvol);
  CHECK(p_rxvol < p_rtt);
  CHECK(p_rtt < p_hbloss);
  CHECK(p_hbloss < p_link);
  CHECK(p_link < p_cpu);
  CHECK(p_cpu < p_mem);
  CHECK(p_mem < p_flows);
  CHECK(p_flows < p_win);
  CHECK(head->find("TCP") == std::string::npos);
  CHECK(head->find("UDP") == std::string::npos);
  CHECK(head->find("PIN") == std::string::npos);

  const std::string* srv = nullptr;
  for (const auto& l : lines) {
    if (l.find("srv-multi") != std::string::npos &&
        l.find("3/4") != std::string::npos) {
      srv = &l;
      break;
    }
  }
  REQUIRE(srv != nullptr);
  // 服务端选中 worker: 10 TCP + 3 UDP relay = 13; 上行=rx 字节 5GB, 下行=tx 3GB.
  CHECK(srv->find(" 13 ") != std::string::npos);
  CHECK(srv->find("180.0%") != std::string::npos);
  CHECK(srv->find("64.0M") != std::string::npos);
  const std::size_t v_up = srv->find("5.00GB");
  const std::size_t v_down = srv->find("3.00GB");
  REQUIRE(v_up != std::string::npos);
  REQUIRE(v_down != std::string::npos);
  CHECK(v_up < v_down);

  const std::string* cli = nullptr;
  for (const auto& l : lines) {
    if (l.find("cli-game") != std::string::npos &&
        l.find("client") != std::string::npos) {
      cli = &l;
      break;
    }
  }
  REQUIRE(cli != nullptr);
  // 客户端: 10 TCP + 3 UDP relay = 13; 上行=tx 3GB, 下行=rx 5GB.
  CHECK(cli->find(" 13 ") != std::string::npos);
  CHECK(cli->find("12.3%") != std::string::npos);
  CHECK(cli->find("128.5M") != std::string::npos);
  const std::size_t c_up = cli->find("3.00GB");
  const std::size_t c_down = cli->find("5.00GB");
  REQUIRE(c_up != std::string::npos);
  REQUIRE(c_down != std::string::npos);
  CHECK(c_up < c_down);
}

TEST_CASE("watch render: overview width floors for flows/rate/mem") {
  Conn c = make_client("cli-edge");
  c.snap.header.rss_bytes = 1023ULL * 1024ULL * 1024ULL;  // 1023M, 5 chars
  c.snap.header.cpu_pct = 6400.0;                         // 6400%, 5 chars
  SlotSnapshot& s = c.snap.slots[0];
  s.tcp_active = 1024;
  s.tcp_max = 1024;
  s.relay_flows = 1024;
  s.relay_max = 1024;
  s.tx_mbps = 1500.0;          // 1.5G
  s.rx_mbps = 999.9;           // 999.9M
  s.link_rate_bps = 1500e6;    // 1.5G
  const auto lines = render({c}, 120, 40);
  CHECK(line_widths_ok(lines, 120));
  const std::string row = join_lines(lines);
  CHECK(row.find("1.5G") != std::string::npos);
  CHECK(row.find("999.9M") != std::string::npos);
  CHECK(row.find("6400%") != std::string::npos);
  CHECK(row.find("1023M") != std::string::npos);
  CHECK(row.find("2048") != std::string::npos);
  CHECK(row.find("1000.0M") == std::string::npos);
  CHECK(row.find("1023.0M") == std::string::npos);
}

TEST_CASE("watch render: rtt tail keeps unit suffix at 3-digit values") {
  std::vector<Conn> conns;
  conns.push_back(make_client("cli-udp"));
  conns[0].snap.slots[0].rtt_ms = 134.0;
  conns[0].snap.slots[0].rtt_base_ms = 134.0;
  conns[0].snap.slots[0].rtt_thr_ms = 167.0;
  for (const int cols : {118, 110}) {
    const auto lines = render(conns, cols, 40);
    CHECK(line_widths_ok(lines, cols));
    const std::string all = join_lines(lines);
    CHECK(all.find("thr 167ms") != std::string::npos);
    CHECK(all.find("thr 167m ") == std::string::npos);
    if (cols >= 118) {
      CHECK(all.find("base 134ms +-4.3ms thr 167ms") != std::string::npos);
    } else {
      CHECK(all.find("base 134ms thr 167ms") != std::string::npos);
    }
  }
}

TEST_CASE("watch render: traffic header carries total bytes and rates keep bars") {
  std::vector<Conn> conns;
  conns.push_back(make_client("cli-vol"));
  conns[0].snap.slots[0].tx_ip_bytes = 1536;  // 上行 1.5KB
  conns[0].snap.slots[0].rx_ip_bytes = 2ull * 1024ull * 1024ull * 1024ull;
  for (const int cols : {118, 79}) {
    const auto lines = render(conns, cols, 40);
    CHECK(line_widths_ok(lines, cols));
    const std::string* tx_row = find_line(lines, "10%");
    REQUIRE(tx_row != nullptr);
    CHECK(tx_row->find("vol") == std::string::npos);
    const std::string* rx_row = find_line(lines, "40%");
    REQUIRE(rx_row != nullptr);
    CHECK(rx_row->find("vol") == std::string::npos);
  }
  const auto wide = render(conns, 118, 40);
  const std::string* traffic = find_line(wide, "TRAFFIC");
  REQUIRE(traffic != nullptr);
  const std::size_t vol_pos = traffic->find("TX VOL 1.5KB RX VOL 2.00GB");
  const std::size_t tcp_pos = traffic->find("TCP 10/96 UDP 3/96");
  REQUIRE(vol_pos != std::string::npos);
  REQUIRE(tcp_pos != std::string::npos);
  CHECK(vol_pos < tcp_pos);
  // 累计量右对齐并紧贴流计数左侧 (中间仅 1 个空格), TRAFFIC 与累计量之间补空格.
  const std::string traffic_plain = strip_sgr(*traffic);
  const std::size_t p_traffic = traffic_plain.find("TRAFFIC");
  const std::size_t p_vol = traffic_plain.find("TX VOL 1.5KB RX VOL 2.00GB");
  REQUIRE(p_traffic != std::string::npos);
  REQUIRE(p_vol != std::string::npos);
  CHECK(p_vol > p_traffic + 7 + 1);
  CHECK(traffic_plain.find("TX VOL 1.5KB RX VOL 2.00GB TCP 10/96 UDP 3/96") !=
        std::string::npos);
  // 64 列没有 LINK BUDGET 分栏, 标题仍放得下累计量.
  const auto narrow = render(conns, 64, 18);
  const std::string* traffic_n = find_line(narrow, "TRAFFIC");
  REQUIRE(traffic_n != nullptr);
  CHECK(traffic_n->find("TX VOL 1.5KB RX VOL 2.00GB") != std::string::npos);

  CellStyle st;
  const auto colored = render(conns, 118, 40, 0, 0, 0, false, true, false);
  const std::string* tcol = find_line(colored, "TRAFFIC");
  REQUIRE(tcol != nullptr);
  REQUIRE(style_at(*tcol, "TX VOL ", 0, &st));
  CHECK(st.fg == 141);
  CHECK(st.bold);
  REQUIRE(style_at(*tcol, "RX VOL ", 0, &st));
  CHECK(st.fg == 75);
  CHECK(st.bold);
  // TX VOL/RX VOL 的数值与流计数同色 (text 252), 不再跟随方向色.
  REQUIRE(style_at(*tcol, "1.5KB", 0, &st));
  CHECK(st.fg == 252);
  CHECK(st.bold);
  REQUIRE(style_at(*tcol, "2.00GB", 0, &st));
  CHECK(st.fg == 252);
  CHECK(st.bold);
  REQUIRE(style_at(*tcol, "TCP 10/96 UDP 3/96", 0, &st));
  CHECK(st.fg == 252);
  CHECK(st.bold);
}

TEST_CASE("watch render: tx/rx percentage can exceed 100 percent") {
  std::vector<Conn> conns;
  conns.push_back(make_client("cli-udp"));
  // 客户端 up = tx_mbps; probe R = 20 Mbps, 上行 30 Mbps -> 150%.
  conns[0].snap.slots[0].tx_mbps = 30.0;
  const auto lines = render(conns, 118, 40);
  CHECK(line_widths_ok(lines, 118));
  const std::string* tx_row = find_line(lines, "30.00 Mbps");
  REQUIRE(tx_row != nullptr);
  CHECK(tx_row->find("150%") != std::string::npos);
  CHECK(tx_row->find("Mbp ") == std::string::npos);
}

TEST_CASE("watch render: focus rates keep 2 decimals and right-align") {
  std::vector<Conn> conns;
  conns.push_back(make_server_multi("srv-multi"));
  const auto lines = render(conns, 118, 40, 0, 0);
  const std::string all = join_lines(lines);

  REQUIRE(find_line(lines, "135.00 Mbps") != nullptr);
  REQUIRE(find_line(lines, "94.50 Mbps") != nullptr);

  // LINK BUDGET 是纯文字: 24 列恰好 标签 7 + 空格 + 数值 11 + 空格 + 百分比 4,
  // 数值与百分比之间只有一个空格, 行尾无多余空白.
  const std::string* cap = find_line(lines, "UDP cap");
  REQUIRE(cap != nullptr);
  CHECK(cap->find("94.50 Mbps  70%") != std::string::npos);
  CHECK(cap->find("LINK BUDGET") == std::string::npos);
  const std::string* cap_row = find_line(lines, "LINK BUDGET");
  REQUIRE(cap_row != nullptr);
  CHECK(cap_row->find("LINK BUDGET") != std::string::npos);
  CHECK(cap_row->find("x1.00") == std::string::npos);
  CHECK(cap_row->find("floss") == std::string::npos);
  const std::string* sig_row = find_line(lines, "sigL 4.2ms");
  REQUIRE(sig_row != nullptr);
  CHECK(sig_row->find("HBLOSS") != std::string::npos);
  CHECK(sig_row->find("sigL 4.2ms floss x1.00") != std::string::npos);
  const std::size_t cap_pos = cap->find("UDP cap");
  REQUIRE(cap_pos != std::string::npos);
  CHECK(cap->find('#', cap_pos) == std::string::npos);
  REQUIRE(find_line(lines, "121.50 Mbps") != nullptr);
  REQUIRE(find_line(lines, "500.00 Kbps") != nullptr);
  CHECK(all.find("RTT    12ms base 2.0ms +-4.3ms thr 22ms") != std::string::npos);
  CHECK(all.find("CARRIER") != std::string::npos);
  CHECK(all.find("jit 3.5ms") != std::string::npos);
  // HBLOSS 宽档单个空格分隔 BO/paused/cong.
  CHECK(all.find("HBLOSS 0.0% BO 0 paused 0ms cong 0ms") != std::string::npos);

  // TX/RX 只带相对 probe R 的占比 (真实占比可超过 100%); vol 在标题/OVERVIEW.
  const std::string* tx_row = find_line(lines, "3.00 Mbps");
  REQUIRE(tx_row != nullptr);
  CHECK(tx_row->find("vol") == std::string::npos);
  CHECK(tx_row->find(" 2%") != std::string::npos);
  const std::string* rx_row = find_line(lines, "100.00 Mbps");
  REQUIRE(rx_row != nullptr);
  CHECK(rx_row->find("vol") == std::string::npos);
  CHECK(rx_row->find(" 74%") != std::string::npos);
  CHECK(all.find("Mbp ") == std::string::npos);

  // 分协议行: 标签 + 数值 + 小条(14 列) + 占比.
  const std::string* ptx = find_line(lines, "TCP TX");
  REQUIRE(ptx != nullptr);
  CHECK(ptx->find("42%") != std::string::npos);
  const std::size_t vpos = ptx->find("1.25 Mbps");
  REQUIRE(vpos != std::string::npos);
  const std::size_t b0 = ptx->find_first_of("#.", vpos + 9);
  REQUIRE(b0 != std::string::npos);
  std::size_t b1 = b0;
  while (b1 < ptx->size() &&
         ((*ptx)[b1] == '#' || (*ptx)[b1] == '.')) {
    ++b1;
  }
  // 118 列时 TRAFFIC 左右平分: 41/41, 分协议小条 17 列.
  CHECK(b1 - b0 == 17);
  const std::string* urx = find_line(lines, "UDP RX");
  REQUIRE(urx != nullptr);
  CHECK(urx->find("30%") != std::string::npos);
  // 11 列数值字段装得下 "135.00 Mbps", 不应被截成 "Mbp".
  CHECK(all.find("Mbp ") == std::string::npos);

  // LINK BUDGET 三行数值长度不同, 但右边界与小数点仍落在同一列.
  int dot_col = -1;
  int end_col = -1;
  for (const char* needle : {"135.00 Mbps", "94.50 Mbps", "121.50 Mbps"}) {
    const std::string* line = find_line(lines, needle);
    REQUIRE(line != nullptr);
    const std::size_t tok = line->find(needle);
    const std::size_t dot = tok + std::string(needle).find('.');
    const std::size_t end = tok + std::string(needle).size();
    if (dot_col < 0) {
      dot_col = static_cast<int>(dot);
      end_col = static_cast<int>(end);
    } else {
      CHECK(static_cast<int>(dot) == dot_col);
      CHECK(static_cast<int>(end) == end_col);
    }
  }
  // 分协议列四行数值右边界也一致.
  int proto_end = -1;
  for (const char* needle :
       {"1.25 Mbps", "12.34 Mbps", "500.00 Kbps", "30.00 Mbps"}) {
    const std::string* line = find_line(lines, needle);
    REQUIRE(line != nullptr);
    const std::size_t end = line->find(needle) + std::string(needle).size();
    if (proto_end < 0) {
      proto_end = static_cast<int>(end);
    } else {
      CHECK(static_cast<int>(end) == proto_end);
    }
  }

  // DETAIL 的 CARRIER 列四行都以一个空格开头, 左对齐.
  // 图表标题统计里也可能出现 hbloss, 这里只从 DETAIL 面板里找.
  const std::string* c_hbloss = nullptr;
  const std::string* c_rtt = nullptr;
  bool in_detail = false;
  for (const std::string& line : lines) {
    if (line.find("DETAIL") != std::string::npos) {
      in_detail = true;
      continue;
    }
    if (!in_detail) {
      continue;
    }
    if (c_hbloss == nullptr && line.find("hbloss") != std::string::npos) {
      c_hbloss = &line;
    }
    if (c_rtt == nullptr && line.find("rtt ") != std::string::npos) {
      c_rtt = &line;
    }
  }
  REQUIRE(c_hbloss != nullptr);
  REQUIRE(c_rtt != nullptr);
  const auto carrier_col = [](const std::string& line) {
    std::vector<std::size_t> bars;
    for (std::size_t p = line.find('|'); p != std::string::npos;
         p = line.find('|', p + 1)) {
      bars.push_back(p);
    }
    REQUIRE(bars.size() >= 4);
    return bars[bars.size() - 2] + 1;
  };
  CHECK(c_hbloss->substr(carrier_col(*c_hbloss), 1) == " ");
  CHECK(c_rtt->substr(carrier_col(*c_rtt), 1) == " ");
  std::string detail_text;
  bool in_detail_text = false;
  for (const std::string& line : lines) {
    if (line.find("DETAIL") != std::string::npos) {
      in_detail_text = true;
      continue;
    }
    if (in_detail_text) {
      detail_text += line;
      detail_text += '\n';
    }
  }
  CHECK(detail_text.find(" blk ") != std::string::npos);
  CHECK(detail_text.find(" pace ") != std::string::npos);
}

TEST_CASE("watch render: link budget shows loss discount and long sigma") {
  std::vector<Conn> conns;
  conns.push_back(make_client("cli-udp"));
  conns[0].snap.slots[0].floss_scale = 0.90;
  conns[0].snap.slots[0].rtt_long_sigma_ms = 4.2;

  const auto uni = render(conns, 118, 40, 0, 0, 0, false, false, true);
  CHECK(line_widths_ok(uni, 118));
  const std::string uall = join_lines(uni);
  CHECK(uall.find("\xC3\x97" "0.90") != std::string::npos);
  CHECK(uall.find("\xCF\x83" "L 4.2ms floss \xC3\x97" "0.90") !=
        std::string::npos);

  const auto asc = render(conns, 118, 40);
  const std::string aall = join_lines(asc);
  CHECK(aall.find("x0.90") != std::string::npos);
  CHECK(aall.find("sigL 4.2ms floss x0.90") != std::string::npos);
  for (const unsigned char ch : aall) {
    if (ch == '\n') {
      continue;
    }
    REQUIRE(ch >= 0x20);
    REQUIRE(ch <= 0x7e);
  }

  // 长期样本不足时 sigma 显示 -, 折扣回到 1.00.
  conns[0].snap.slots[0].floss_scale = 1.0;
  conns[0].snap.slots[0].rtt_long_sigma_ms = -1.0;
  const auto missing = render(conns, 118, 40);
  const std::string* sig = find_line(missing, "sigL -");
  REQUIRE(sig != nullptr);
  CHECK(sig->find("sigL - floss x1.00") != std::string::npos);
  const std::string* title = find_line(missing, "LINK BUDGET");
  REQUIRE(title != nullptr);
  CHECK(title->find("x1.00") == std::string::npos);
}

TEST_CASE("watch render: link budget discount and long sigma colors") {
  std::vector<Conn> conns;
  conns.push_back(make_client("cli-udp"));
  conns[0].snap.slots[0].floss_scale = 1.0;
  conns[0].snap.slots[0].rtt_long_sigma_ms = 4.2;

  char ch = 0;
  int bg = -1;
  int fg = -1;
  bool bold = false;
  CellStyle st;
  const auto clean = render(conns, 118, 40, 0, 0, 0, false, true, false);
  const std::string* sig_clean = find_line(clean, "sigL");
  REQUIRE(sig_clean != nullptr);
  const std::size_t p = sig_clean->find("x1.00");
  REQUIRE(p != std::string::npos);
  REQUIRE(cell_at(*sig_clean, visible_col(*sig_clean, p), &ch, &bg, &fg,
                  &bold));
  CHECK(ch == 'x');
  CHECK(fg == 255);
  CHECK_FALSE(bold);
  REQUIRE(style_at(*sig_clean, "floss", 0, &st));
  CHECK(st.fg == 244);
  CHECK_FALSE(st.bold);

  conns[0].snap.slots[0].floss_scale = 0.90;
  const auto discounted = render(conns, 118, 40, 0, 0, 0, false, true, false);
  const std::string* dsig = find_line(discounted, "sigL");
  REQUIRE(dsig != nullptr);
  const std::size_t dp = dsig->find("x0.90");
  REQUIRE(dp != std::string::npos);
  REQUIRE(cell_at(*dsig, visible_col(*dsig, dp), &ch, &bg, &fg, &bold));
  CHECK(ch == 'x');
  CHECK(fg == 220);
  CHECK_FALSE(bold);

  // σL 标签 muted, 值 bright 但不粗; 样本不足时的 - 也用 muted.
  const std::string* sig = find_line(discounted, "sigL");
  REQUIRE(sig != nullptr);
  const std::size_t sp = sig->find("sigL");
  REQUIRE(sp != std::string::npos);
  REQUIRE(cell_at(*sig, visible_col(*sig, sp), &ch, &bg, &fg, &bold));
  CHECK(ch == 's');
  CHECK(fg == 244);
  CHECK_FALSE(bold);
  const std::size_t vp = sig->find("4.2ms", sp);
  REQUIRE(vp != std::string::npos);
  REQUIRE(cell_at(*sig, visible_col(*sig, vp), &ch, &bg, &fg, &bold));
  CHECK(ch == '4');
  CHECK(fg == 255);
  CHECK_FALSE(bold);

  conns[0].snap.slots[0].rtt_long_sigma_ms = -1.0;
  const auto missing = render(conns, 118, 40, 0, 0, 0, false, true, false);
  const std::string* msig = find_line(missing, "sigL");
  REQUIRE(msig != nullptr);
  const std::size_t mp = msig->find("sigL");
  REQUIRE(mp != std::string::npos);
  const std::size_t dash = msig->find('-', mp);
  REQUIRE(dash != std::string::npos);
  REQUIRE(cell_at(*msig, visible_col(*msig, dash), &ch, &bg, &fg));
  CHECK(ch == '-');
  CHECK(fg == 244);
}

TEST_CASE("watch render: focus rows follow detail alarm weight policy") {
  auto find_plain = [](const std::vector<std::string>& lines,
                       const std::string& needle) -> const std::string* {
    for (const std::string& line : lines) {
      if (strip_sgr(line).find(needle) != std::string::npos) {
        return &line;
      }
    }
    return nullptr;
  };
  auto check_value = [](const std::vector<std::string>& lines,
                        const std::string& needle, int value_off, int fg,
                        bool bold) {
    for (const std::string& raw : lines) {
      const std::string plain = strip_sgr(raw);
      const std::size_t pos = plain.find(needle);
      if (pos == std::string::npos) {
        continue;
      }
      CellStyle st;
      const int col =
          ga::watch::text_cols(plain.substr(0, pos)) + value_off;
      REQUIRE(cell_at(raw, col, &st.ch, &st.bg, &st.fg, &st.bold));
      CHECK(st.fg == fg);
      CHECK(st.bold == bold);
      return true;
    }
    return false;
  };

  Conn c = make_client("cli-focus-rule");
  SlotSnapshot& s = c.snap.slots[0];
  s.link_bo = 2;
  s.paused_ms = 10;
  s.cong_ms = 20;
  s.rtt_ms = 30.0;
  s.rtt_thr_ms = 22.0;
  s.hbloss_pct = 12.5;
  s.tx_mbps = 30.0;
  s.floss_scale = 0.90;
  s.rtt_long_sigma_ms = 4.2;
  const auto lines = render({c}, 118, 40, 0, 0, 0, false, true, false);
  const std::string* title = find_line(lines, "LINK BUDGET");
  REQUIRE(title != nullptr);
  CHECK(title->find("x0.90") == std::string::npos);
  CHECK(check_value(lines, "BO 2", 3, 220, true));
  CHECK(check_value(lines, "paused 10ms", 7, 220, false));
  CHECK(check_value(lines, "cong 20ms", 5, 220, false));
  CHECK(check_value(lines, "RTT    30ms", 7, 203, false));
  CHECK(check_value(lines, "HBLOSS 12.5%", 7, 203, false));
  CHECK(check_value(lines, "30.00 Mbps", 0, 255, false));
  CHECK(check_value(lines, "150%", 0, 220, false));
  const std::string* sig = find_plain(lines, "sigL 4.2ms floss x0.90");
  REQUIRE(sig != nullptr);
  CellStyle st;
  REQUIRE(style_at(*sig, "floss", 0, &st));
  CHECK(st.fg == 244);
  CHECK_FALSE(st.bold);
  const std::string sig_plain = strip_sgr(*sig);
  const std::size_t disc_pos = sig_plain.find("x0.90");
  REQUIRE(disc_pos != std::string::npos);
  REQUIRE(cell_at(*sig, ga::watch::text_cols(sig_plain.substr(0, disc_pos)),
                  &st.ch, &st.bg, &st.fg, &st.bold));
  CHECK(st.fg == 220);
  CHECK_FALSE(st.bold);

  Conn n = make_client("cli-focus-normal");
  n.snap.slots[0].link_bo = 0;
  n.snap.slots[0].floss_scale = 1.0;
  n.snap.slots[0].rtt_long_sigma_ms = 4.2;
  const auto normal = render({n}, 118, 40, 0, 0, 0, false, true, false);
  const std::string* ntitle = find_line(normal, "LINK BUDGET");
  REQUIRE(ntitle != nullptr);
  CHECK(ntitle->find("x1.00") == std::string::npos);
  CHECK(check_value(normal, "BO 0", 3, 252, false));
  const std::string* nsig = find_plain(normal, "sigL 4.2ms floss x1.00");
  REQUIRE(nsig != nullptr);
  const std::string nsig_plain = strip_sgr(*nsig);
  const std::size_t ndisc = nsig_plain.find("x1.00");
  REQUIRE(ndisc != std::string::npos);
  REQUIRE(cell_at(*nsig,
                  ga::watch::text_cols(nsig_plain.substr(0, ndisc)), &st.ch,
                  &st.bg, &st.fg, &st.bold));
  CHECK(st.fg == 255);
  CHECK_FALSE(st.bold);
}

TEST_CASE("watch render: semantic colors and weights follow TUI language") {
  std::vector<Conn> conns;
  conns.push_back(make_server_multi("srv-multi"));
  conns.push_back(make_client("cli-game"));
  const auto lines = render(conns, 118, 40, 0, 0, 0, false, true, false);

  CellStyle st;
  // 分组标题: accent 青蓝 + 粗体.
  const std::string* title = find_line(lines, "LINK BUDGET");
  REQUIRE(title != nullptr);
  REQUIRE(style_at(*title, "LINK BUDGET", 0, &st));
  CHECK(st.fg == 45);
  CHECK(st.bold);

  // TRAFFIC 标题行以下四行: 字段名灰不粗, 主值白不粗, 次值百分比灰不粗.
  const std::string* probe = find_line(lines, "135.00 Mbps");
  REQUIRE(probe != nullptr);
  REQUIRE(style_at(*probe, "probe R", 0, &st));
  CHECK(st.fg == 244);
  CHECK_FALSE(st.bold);
  REQUIRE(style_at(*probe, "135.00 Mbps", 0, &st));
  CHECK(st.fg == 255);
  CHECK_FALSE(st.bold);
  REQUIRE(style_at(*probe, "100%", 0, &st));
  CHECK(st.fg == 244);
  CHECK_FALSE(st.bold);

  // RTT 特殊值用语义色但不粗; base/thr 保持白色不加粗.
  const std::string* rtt_row = find_line(lines, "base");
  REQUIRE(rtt_row != nullptr);
  REQUIRE(style_at(*rtt_row, "RTT", 0, &st));
  CHECK(st.fg == 244);
  CHECK_FALSE(st.bold);
  REQUIRE(style_at(*rtt_row, "12ms", 0, &st));
  CHECK(st.fg == 78);
  CHECK_FALSE(st.bold);
  REQUIRE(style_at(*rtt_row, "base", 0, &st));
  CHECK(st.fg == 244);
  CHECK_FALSE(st.bold);
  REQUIRE(style_at(*rtt_row, "2.0ms", 0, &st));
  CHECK(st.fg == 255);
  CHECK_FALSE(st.bold);

  // HBLOSS 正常为绿; 0 值不触发警告.
  const std::string* loss_row = find_line(lines, "paused");
  REQUIRE(loss_row != nullptr);
  REQUIRE(style_at(*loss_row, "HBLOSS", 0, &st));
  CHECK(st.fg == 244);
  CHECK_FALSE(st.bold);
  REQUIRE(style_at(*loss_row, "0.0%", 0, &st));
  CHECK(st.fg == 78);
  CHECK_FALSE(st.bold);

  // OVERVIEW 选中行粗体白, 未选中行普通白.
  const std::string* srv_row = nullptr;
  const std::string* cli_row = nullptr;
  for (const auto& l : lines) {
    if (srv_row == nullptr &&
        l.find("srv-multi") != std::string::npos &&
        l.find("server") != std::string::npos) {
      srv_row = &l;
    }
    if (cli_row == nullptr && l.find("cli-game") != std::string::npos &&
        l.find("client") != std::string::npos) {
      cli_row = &l;
    }
  }
  REQUIRE(srv_row != nullptr);
  REQUIRE(cli_row != nullptr);
  REQUIRE(style_at(*srv_row, "srv-multi", 0, &st));
  CHECK(st.fg == 255);
  CHECK(st.bold);
  REQUIRE(style_at(*cli_row, "cli-game", 0, &st));
  CHECK(st.fg == 252);
  CHECK_FALSE(st.bold);
  // 未选中行的行号也只是 muted 非粗, 不能沿用表头的 header 粗体.
  {
    const std::string plain_cli = strip_sgr(*cli_row);
    const std::size_t name_pos = plain_cli.find("cli-game");
    REQUIRE(name_pos != std::string::npos);
    const int name_col = ga::watch::text_cols(plain_cli.substr(0, name_pos));
    REQUIRE(cell_at(*cli_row, name_col - 2, &st.ch, &st.bg, &st.fg,
                    &st.bold));
    CHECK(st.ch == '2');
    CHECK(st.fg == 244);
    CHECK_FALSE(st.bold);
  }
  // 未选中行的方向配色与 FOCUS 一致: TX/TX VOL 紫色, RX/RX VOL 蓝色.
  REQUIRE(style_at(*cli_row, "2.00M", 0, &st));
  CHECK(st.fg == 141);
  CHECK_FALSE(st.bold);
  REQUIRE(style_at(*cli_row, "3.00GB", 0, &st));
  CHECK(st.fg == 141);
  CHECK_FALSE(st.bold);
  REQUIRE(style_at(*cli_row, "8.00M", 0, &st));
  CHECK(st.fg == 75);
  CHECK_FALSE(st.bold);
  REQUIRE(style_at(*cli_row, "5.00GB", 0, &st));
  CHECK(st.fg == 75);
  CHECK_FALSE(st.bold);

  // 顶栏选中标签: sel_bg 深色底 + accent 粗体, 状态点保留语义色.
  const std::string& top = lines[0];
  REQUIRE(style_at(top, "srv-multi", 0, &st));
  CHECK(st.fg == 45);
  CHECK(st.bold);
  CHECK(st.bg == 24);
  REQUIRE(style_at(top, "cli-game", 0, &st));
  CHECK(st.fg == 252);
  CHECK_FALSE(st.bold);
  const std::size_t sel_name = top.find("srv-multi");
  REQUIRE(sel_name != std::string::npos);
  REQUIRE(style_at(top, "*", sel_name + 12, &st));
  CHECK(st.ch == '*');
  CHECK(st.fg == 78);
  CHECK(st.bold);
  CHECK(st.bg == 24);

  // CARRIER 的 FEC: on 绿, off 白 (不是故障红, 也不再是占位灰).
  const std::string* carrier = find_line(lines, "CARRIER");
  REQUIRE(carrier != nullptr);
  const std::size_t fec_off_pos = carrier->find("FEC");
  REQUIRE(fec_off_pos != std::string::npos);
  REQUIRE(style_at(*carrier, "FEC", 0, &st));
  CHECK(st.fg == 244);
  CHECK_FALSE(st.bold);
  REQUIRE(style_at(*carrier, "off", fec_off_pos, &st));
  CHECK(st.ch == 'o');
  CHECK(st.fg == 252);
  CHECK_FALSE(st.bold);

  conns[0].snap.slots[0].fec_enabled = 1;
  const auto on_lines = render(conns, 118, 40, 0, 0, 0, false, true, false);
  const std::string* carrier_on = find_line(on_lines, "CARRIER");
  REQUIRE(carrier_on != nullptr);
  const std::size_t fec_on_pos = carrier_on->find("FEC");
  REQUIRE(fec_on_pos != std::string::npos);
  REQUIRE(style_at(*carrier_on, "on", fec_on_pos, &st));
  CHECK(st.ch == 'o');
  CHECK(st.fg == 78);
  CHECK_FALSE(st.bold);
}

TEST_CASE("watch render: focus RX and TX bars use swapped colors") {
  std::vector<Conn> conns;
  conns.push_back(make_server_multi("srv-multi"));
  const auto lines = render(conns, 118, 40, 0, 0, 0, false, true, false);
  const struct {
    const char* needle;
    int fg;
  } cases[] = {
      {"100.00 Mbps", 75},   // RX: blue
      {"12.34 Mbps", 75},    // TCP RX: blue
      {"30.00 Mbps", 75},    // UDP RX: blue
      {"3.00 Mbps", 141},    // TX: purple
      {"1.25 Mbps", 141},    // TCP TX: purple
      {"500.00 Kbps", 141},  // UDP TX: purple
  };
  for (const auto& cs : cases) {
    const std::string* line = find_line(lines, cs.needle);
    REQUIRE(line != nullptr);
    const std::size_t value = line->find(cs.needle);
    REQUIRE(value != std::string::npos);
    const std::size_t bar =
        line->find('#', value + std::string(cs.needle).size());
    REQUIRE(bar != std::string::npos);
    char ch = 0;
    int bg = -1;
    int fg = -1;
    REQUIRE(cell_at(*line, visible_col(*line, bar), &ch, &bg, &fg));
    CHECK(ch == '#');
    CHECK(fg == cs.fg);
  }
}

TEST_CASE("watch render: all sizes use theme palette and non-bold structural lines") {
  std::vector<Conn> conns;
  conns.push_back(make_server_multi("srv-multi"));
  conns.push_back(make_client("cli-game"));
  const int palette[] = {45, 75, 78, 141, 203, 220, 232,
                         238, 240, 242, 244, 252, 255};
  for (const auto& dims : {std::pair{64, 18}, {74, 24}, {90, 30}, {110, 34},
                           {113, 34}, {118, 40}, {160, 40}, {220, 60}}) {
    const auto lines =
        render(conns, dims.first, dims.second, 0, 0, 0, false, true, false);
    REQUIRE(static_cast<int>(lines.size()) == dims.second);
    bool width_ok = true;
    bool palette_ok = true;
    bool structural_bold = false;
    bool chart_headers_bold = true;
    for (const auto& line : lines) {
      if (visible_width(line) != dims.first) {
        width_ok = false;
      }
      const bool chart_header =
          strip_sgr(line).find("CHART") != std::string::npos;
      std::vector<std::pair<int, bool>> styles;
      scan_line_styles(line, &styles);
      for (const auto& [fg, bold] : styles) {
        bool known = false;
        for (const int p : palette) {
          if (p == fg) {
            known = true;
            break;
          }
        }
        if (!known) {
          palette_ok = false;
        }
        if (bold && (fg == 238 || fg == 240 || fg == 242) && !chart_header) {
          structural_bold = true;
        }
        if (chart_header && !bold) {
          chart_headers_bold = false;
        }
      }
    }
    CHECK(width_ok);
    CHECK(palette_ok);
    CHECK_FALSE(structural_bold);
    CHECK(chart_headers_bold);
    // 面板/分组标题在所有出现它的尺寸上都是 accent + 粗体.
    for (const char* title :
         {"OVERVIEW", "FOCUS", "CHART", "TRAFFIC", "LINK BUDGET", "DETAIL"}) {
      const std::string* line = find_line(lines, title);
      if (line == nullptr) {
        continue;
      }
      CellStyle st;
      REQUIRE(style_at(*line, title, 0, &st));
      CHECK(st.fg == 45);
      CHECK(st.bold);
    }
  }
}

TEST_CASE("watch render: selected tab keeps warning status dot color") {
  struct Case {
    bool have;
    int fd;
    const char* glyph;
    int fg;
  };
  const Case cases[] = {
      {false, -1, "*", 203},
      {false, 7, "*", 220},
      {true, -1, "o", 244},
  };
  for (const Case& cs : cases) {
    Conn c;
    c.name = "srv";
    c.have = cs.have;
    c.fd = cs.fd;
    std::vector<Conn> conns{c};
    const auto lines = render(conns, 118, 40, 0, 0, 0, false, true, false);
    const std::string& top = lines[0];
    CellStyle st;
    REQUIRE(style_at(top, "srv", 0, &st));
    CHECK(st.fg == 45);
    CHECK(st.bold);
    CHECK(st.bg == 24);
    const std::size_t name_pos = top.find("srv");
    REQUIRE(name_pos != std::string::npos);
    REQUIRE(style_at(top, cs.glyph, name_pos + 3, &st));
    CHECK(st.fg == cs.fg);
    CHECK(st.bold);
    CHECK(st.bg == 24);
  }
}

TEST_CASE("watch render: multi-worker selection and idle hint") {
  std::vector<Conn> conns;
  conns.push_back(make_server_multi("srv-multi"));

  const auto idle = render(conns, 118, 40, 0, 2);
  const std::string idle_all = join_lines(idle);
  CHECK(idle_all.find("worker 3/4") != std::string::npos);
  CHECK(idle_all.find("worker 3 is idle") != std::string::npos);
  CHECK(idle_all.find("press j/k or 1-8 to select an active worker") !=
        std::string::npos);
  CHECK(line_widths_ok(idle, 118));

  const auto last = render(conns, 118, 40, 0, 3);
  const std::string last_all = join_lines(last);
  CHECK(last_all.find("worker 4/4") != std::string::npos);
  CHECK(last_all.find("TCP 7/96") != std::string::npos);
  CHECK(last_all.find("UDP 4/96") != std::string::npos);
  CHECK(last_all.find("PIN") == std::string::npos);
  CHECK(line_widths_ok(last, 118));
}

TEST_CASE("watch render: size breakpoints degrade deterministically") {
  std::vector<Conn> conns;
  conns.push_back(make_server_multi("srv-multi"));
  conns.push_back(make_client("cli-game"));

  for (const auto& dims : std::vector<std::pair<int, int>>{
           {63, 24}, {64, 13}, {40, 30}}) {
    const auto tiny = render(conns, dims.first, dims.second);
    REQUIRE(tiny.size() == 1);
    CHECK(ga::watch::text_cols(tiny[0]) == dims.first);
    CHECK(tiny[0].find("terminal too small") != std::string::npos);
  }

  const auto min_ok = render(conns, 64, 14);
  CHECK(join_lines(min_ok).find("terminal too small") == std::string::npos);
  CHECK(line_widths_ok(min_ok, 64));
  REQUIRE(min_ok.size() == 14);
  const std::string min_all = join_lines(min_ok);
  CHECK(min_all.find("OVERVIEW") != std::string::npos);
  CHECK(min_all.find("FOCUS") != std::string::npos);
  // 最窄时只保留核心列, DETAIL/CHART 必然不显示.
  CHECK(min_all.find("DETAIL") == std::string::npos);
  CHECK(min_all.find("CHART ") == std::string::npos);

  // 宽度断点扫一遍: 所有输出行都必须恰好是 cols 列.
  for (const int cols : {64, 73, 74, 75, 76, 80, 81, 83, 84, 85, 87, 88, 89,
                         90, 96, 101, 102, 103, 104, 107, 108, 109, 110, 111,
                         112, 113, 114, 115, 116, 117, 118, 120, 130}) {
    const auto lines = render(conns, cols, 40);
    CHECK(line_widths_ok(lines, cols));
    CHECK(lines.size() <= 40);
    // 顶栏时钟只在 >=76 列显示.
    const bool has_clock = lines[0].find(':') != std::string::npos;
    CHECK(has_clock == (cols >= 76));
    // CHART 右侧统计: 多序列统计与 UTF-8 同格式, 不再是旧的 max/now 口径.
    const std::string* chart = find_line(lines, "CHART");
    REQUIRE(chart != nullptr);
    CHECK(chart->find("probe R") != std::string::npos);
    CHECK(chart->find(" max ") == std::string::npos);
    // OVERVIEW: 1 空格间距 + B 优先级; 窄屏按 WIN -> ROLE -> CPU/MEM ->
    // HBLOSS -> RTT -> FLOWS -> TX/RX VOL 顺序收起.
    const std::string* head = find_line(lines, "INSTANCE");
    REQUIRE(head != nullptr);
    CHECK((head->find("WIN") != std::string::npos) == (cols >= 115));
    CHECK((head->find("ROLE") != std::string::npos) == (cols >= 109));
    CHECK((head->find("CPU") != std::string::npos) == (cols >= 102));
    CHECK((head->find("MEM") != std::string::npos) == (cols >= 102));
    CHECK((head->find("HBLOSS") != std::string::npos) == (cols >= 88));
    CHECK((head->find("RTT") != std::string::npos) == (cols >= 81));
    CHECK((head->find("FLOWS") != std::string::npos) == (cols >= 74));
    CHECK((head->find("TX VOL") != std::string::npos) == (cols >= 68));
    // 64 列最窄时仍保留核心 TX/RX/LINK 与 FLOWS? 按降级顺序 FLOWS 先于 VOL 收起.
    CHECK(head->find("LINK") != std::string::npos);
    CHECK(head->find("TX") != std::string::npos);
    CHECK(head->find("RX") != std::string::npos);
  }

  // FOCUS 左右分栏边界 (inner >= 68 -> cols >= 74).
  const auto split = render(conns, 74, 40);
  const auto stacked = render(conns, 73, 40);
  const std::string* s_traffic = find_line(split, "TRAFFIC");
  const std::string* t_traffic = find_line(stacked, "TRAFFIC");
  REQUIRE(s_traffic != nullptr);
  REQUIRE(t_traffic != nullptr);
  CHECK(s_traffic->find("LINK BUDGET") != std::string::npos);
  CHECK(t_traffic->find("LINK BUDGET") == std::string::npos);

  // 终端过窄时优先收起分协议列 (TCP/UDP TX/RX), 但 LINK BUDGET 还在.
  const auto narrow = render(conns, 90, 40);
  const std::string narrow_all = join_lines(narrow);
  CHECK(narrow_all.find("TCP TX") == std::string::npos);
  CHECK(narrow_all.find("LINK BUDGET") != std::string::npos);
  CHECK(narrow_all.find("probe R") != std::string::npos);

  // 宽度过窄时按优先级裁剪; 隐藏超过 20% 字段后整块 DETAIL 隐藏, 不写死宽度阈值.
  const auto detail90 = render(conns, 90, 34);
  CHECK(join_lines(detail90).find("DETAIL") == std::string::npos);
  const auto detail110 = render(conns, 110, 34);
  CHECK(line_widths_ok(detail110, 110));
  CHECK(join_lines(detail110).find("DETAIL") != std::string::npos);

  // 高度断点: 矮终端隐藏 DETAIL, 高终端恢复.
  const auto short_t = render(conns, 118, 20);
  const auto tall_t = render(conns, 118, 40);
  CHECK(join_lines(short_t).find("DETAIL") == std::string::npos);
  CHECK(join_lines(tall_t).find("DETAIL") != std::string::npos);
  CHECK(line_widths_ok(short_t, 118));
  CHECK(short_t.size() <= 20);
}

TEST_CASE("watch render: detail keeps 6 lines at 120x30 and covers log fields") {
  std::vector<Conn> two;
  two.push_back(make_server_multi("srv-multi"));
  two.push_back(make_client("cli-game"));
  const auto compact = render(two, 120, 30);
  CHECK(line_widths_ok(compact, 120));
  REQUIRE(compact.size() == 30);
  int detail_top = -1;
  int footer = -1;
  for (int i = 0; i < static_cast<int>(compact.size()); ++i) {
    if (compact[static_cast<std::size_t>(i)].find("DETAIL") !=
        std::string::npos) {
      detail_top = i;
    }
    if (compact[static_cast<std::size_t>(i)].find("120x30  redraw 300ms  data 2000ms") !=
        std::string::npos) {
      footer = i;
    }
  }
  REQUIRE(detail_top >= 0);
  REQUIRE(footer > detail_top);
  CHECK(footer - detail_top == 6);
  const std::string compact_all = join_lines(compact);
  CHECK(compact_all.find("compact") != std::string::npos);

  // 展开布局 (更高终端) 覆盖所有周期计数日志字段.
  Conn c = make_client("cli-full");
  SlotSnapshot& s = c.snap.slots[0];
  s.cable_kind = 1;
  s.rx_packets = 1234;
  s.rx_frames = 12345;
  s.tx_frames = 23456;
  s.rx_malformed = 1;
  s.rx_truncated = 2;
  s.rx_gro_split = 5;
  s.cable_tx_retx = 1;
  s.cable_tx_retx_bytes = 10;
  s.cable_rx_dups = 2;
  s.tx_avg_mbps = 1.5;
  s.rx_avg_mbps = 7.5;
  s.tx_ip_bytes = 3ull * 1024ull * 1024ull * 1024ull;
  s.rx_ip_bytes = 5ull * 1024ull * 1024ull * 1024ull;
  s.rtt_mdev_avg_ms = 4.6;
  s.closs_pct = 1.0;
  s.rloss_pct = 2.0;
  s.ploss_pct = 3.0;
  s.floss_pct = 0.0;
  s.hbloss_pct = 0.5;
  s.tcp_tx = 1250000;
  s.tcp_rx = 4500000;
  s.tcp_ack = 12;
  s.tcp_rst_sent = 1;
  s.tcp_rst_recv = 2;
  s.tcp_unk = 3;
  s.tcp_fast = 1;
  s.tcp_bo = 1;
  s.tcp_accepted = 6;
  s.tcp_resfail = 5;
  s.socks_assoc = 2;
  s.socks_conns = 3;
  s.socks_rejected = 1;
  s.socks_ctlbad = 2;
  s.relay_evicted = 6;
  s.relay_dnsdrop = 7;
  s.relay_deliverfail = 8;
  s.relay_maps = 2;
  s.relay_unknown = 3;
  s.rx_outer_bad = 4;
  s.tx_outer_pad = 5;
  s.tcp_forward_maps = 2;
  s.tcp_forward_accepted = 4;
  s.tcp_forward_acceptfail = 1;
  s.rekey_a = 1;
  s.rekey_b = 2;
  s.rekey_c = 3;
  s.fec_enabled = 1;
  s.fec_blocks = 10;
  s.fec_shards = 70;
  s.fec_fb = 20;
  s.fec_mchg_a = 1;
  s.fec_mchg_b = 2;
  s.fec_m = 1;
  s.fec_k = 6;
  s.fec_crit_m = 0;
  s.fec_crit_m_max = 3;
  s.fec_dlv_ok = 9;
  s.fec_dlv_blocks = 10;
  s.fec_blkmiss_pct = 1.5;
  s.fec_crit_ok = 5;
  s.fec_crit_total = 5;
  s.fec_hold_ms = 4.0;
  s.fec_gap_ms = 0.4;
  s.fec_loss_pct = 0.5;
  s.fec_amp = 1.25;
  s.fec_peer_m_stream = 1;
  s.fec_peer_m_crit = 0;
  s.fec_rx_blocks_ok = 9;
  s.fec_rx_blocks_lost = 1;
  s.fec_rx_auth_fail = 1;
  s.fec_drop_critical = 2;
  s.fec_config_clamped = 2;
  s.blk_queued = 128;
  s.blk_dropped = 1;
  s.fec_pace_bo = 1;
  s.udp_recent_bps = 1.5e6;
  s.critical_recent_bps = 0.75e6;
  s.tcp_recent_bps = 3.25e6;
  s.stream_demand_bps = 2.5e6;
  s.relay_pace_drop_stream = 1;
  s.relay_pace_drop_critical = 2;
  s.paused_ms = 10;
  s.cong_ms = 20;
  s.link_bo = 1;
  s.pace_mbps = 1.0;

  std::vector<Conn> one{c};
  const auto full = render(one, 120, 60);
  CHECK(line_widths_ok(full, 120));
  const std::string all = join_lines(full);
  CHECK(all.find("full counters") != std::string::npos);
  // ENTRY/REKEY 不与 RELAY 混在同一列, 两者标题各自另起行.
  for (const std::string& line : full) {
    if (line.find("RELAY") != std::string::npos) {
      CHECK(line.find("ENTRY") == std::string::npos);
      CHECK(line.find("REKEY") == std::string::npos);
    }
  }
  CHECK(all.find("ENTRY") != std::string::npos);
  CHECK(all.find("REKEY") != std::string::npos);
  for (const char* needle :
       {"rx 1.2k", "dlv 12k", "gso 5", "retxB 10", "dup 2", "up 1.50M",
        "down 7.50M", "vol 3.00GB/5.00GB", "mdev 4.6ms", "closs 1.0%",
        "rloss 2.0%", "ploss 3.0%", "tcp", "tx 1.2M", "rx 4.3M", "ack 12",
        "rst 1/2", "unk 3", "fast 1", "bo 1", "g 20.0M", "accepted 6",
        "resfail 5", "assoc 2", "conns 3", "reject 1", "ctlbad 2", "evict 6",
        "dnsdrop 7", "deliverfail 8", "maps 2", "noflow 3", "outer 4", "pad 5",
        "tcp-fwd maps 2", "accepted 4", "acceptfail 1", "started 1",
        "promoted 2", "fallback 3", "loss 0.50%",
        "amp 1.25x", "red 1/6", "crit 0/3", "dlv 9/10", "blkmiss 1.50%",
        "critdlv 5/5", "hold 4.00ms", "gap 0.40ms", "shard 70", "fb 20",
        "mchg 1+2", "rxm 1/0", "rxblk 9", "lost 1", "auth 1", "clamp 2",
        "q 128", "drop 1/2", "bko 1", "udp_cap 14.0M", "udp_tx 1.50M",
        "crit_tx 750K", "tcp_wire 3.25M", "udp_demand 2.50M", "floss 0.0%",
        "paused 10ms", "cong 20ms"}) {
    CHECK(all.find(needle) != std::string::npos);
  }
}

TEST_CASE("watch render: detail field colors follow threshold semantics") {
  std::vector<Conn> conns;
  conns.push_back(make_client("cli-color"));
  SlotSnapshot& s = conns[0].snap.slots[0];
  s.tcp_active = s.tcp_max;
  s.fec_rx_auth_fail = 1;
  s.fec_pace_bo = 1;
  s.rtt_ms = 30.0;
  s.rtt_thr_ms = 22.0;
  s.hbloss_pct = 12.5;
  const auto lines = render(conns, 120, 60, 0, 0, 0, false, true, false);
  auto check_kv_color = [&](const char* needle, std::size_t value_off, int fg,
                            bool bold) {
    bool in_detail = false;
    for (const auto& line : lines) {
      const std::string plain = strip_sgr(line);
      if (plain.find("DETAIL") != std::string::npos) {
        in_detail = true;
        continue;
      }
      if (!in_detail) {
        continue;
      }
      const std::size_t pos = plain.find(needle);
      if (pos == std::string::npos) {
        continue;
      }
      CellStyle st;
      const int col = ga::watch::text_cols(plain.substr(0, pos)) +
                      static_cast<int>(value_off);
      REQUIRE(cell_at(line, col, &st.ch, &st.bg, &st.fg, &st.bold));
      CHECK(st.fg == fg);
      CHECK(st.bold == bold);
      return;
    }
    FAIL("missing styled text: ", needle);
  };
  check_kv_color("96/96", 0, 220, true);
  check_kv_color("auth 1", 5, 203, true);
  check_kv_color("bko 1", 4, 220, true);
  check_kv_color("hbloss 12.5%", 7, 203, false);
  check_kv_color("rtt 30ms/11ms", 4, 203, false);
}

TEST_CASE("watch render: detail normal values are not bold except carrier kind") {
  std::vector<Conn> conns;
  conns.push_back(make_client("cli-weight"));
  SlotSnapshot& s = conns[0].snap.slots[0];
  s.relay_flows = 0;
  s.relay_max = 96;
  s.tcp_active = 0;
  s.tcp_max = 96;
  s.cable_kind = 1;
  const auto lines = render(conns, 120, 60, 0, 0, 0, false, true, false);
  auto check_detail_cell = [&](const char* needle, std::size_t value_off,
                               int fg, bool bold) {
    bool in_detail = false;
    for (const auto& line : lines) {
      const std::string plain = strip_sgr(line);
      if (plain.find("DETAIL") != std::string::npos) {
        in_detail = true;
        continue;
      }
      if (!in_detail) {
        continue;
      }
      const std::size_t pos = plain.find(needle);
      if (pos == std::string::npos) {
        continue;
      }
      CellStyle st;
      const int col = ga::watch::text_cols(plain.substr(0, pos)) +
                      static_cast<int>(value_off);
      REQUIRE(cell_at(line, col, &st.ch, &st.bg, &st.fg, &st.bold));
      CHECK(st.fg == fg);
      CHECK(st.bold == bold);
      return;
    }
    FAIL("missing detail text: ", needle);
  };
  check_detail_cell("flows 0/96", 6, 255, false);
  check_detail_cell("active 0/96", 7, 255, false);
  check_detail_cell("faketcp", 0, 255, true);
}

TEST_CASE("watch render: chart empty subtitle stays non-bold") {
  std::vector<Conn> conns;
  conns.push_back(make_client("cli-empty"));
  conns[0].history[0].clear();
  const auto lines = render(conns, 118, 40, 0, 0, 0, false, true, false);
  const std::string* line = find_line(lines, "collecting samples...");
  REQUIRE(line != nullptr);
  CellStyle st;
  REQUIRE(style_at(*line, "collecting samples...", 0, &st));
  CHECK(st.fg == 244);
  CHECK_FALSE(st.bold);
  REQUIRE(style_at(*line, "CHART", 0, &st));
  CHECK(st.fg == 45);
  CHECK(st.bold);
}

TEST_CASE("watch render: detail alarm fields follow bold policy") {
  struct Case {
    const char* label;
    const char* normal_value;
    int normal_fg;
    const char* alarm_value;
    int alarm_fg;
    bool alarm_bold;
  };
  // 重要告警/错误: 语义色 + 粗体. 普通告警/错误: 语义色非粗.
  // 普通计数: 中性文本非粗 (flows/active 未满用亮白 255, 其余 text 252).
  // 阈值字段正常档保留 good 绿 (78), 仍非粗.
  const Case cases[] = {
      // 重要告警/错误 (粗体).
      {"flows", "0/96", 255, "96/96", 220, true},
      {"active", "0/96", 255, "96/96", 220, true},
      {"bo", "0", 252, "11", 220, true},     // TCP bo
      {"bo", "0", 252, "22", 220, true},     // LINK bo
      {"bko", "0", 252, "33", 220, true},
      {"auth", "0", 252, "1", 203, true},
      // RELAY 普通告警.
      {"bad", "0", 252, "1", 220, false},
      {"trunc", "0", 252, "2", 220, false},
      {"expired", "0", 252, "3", 220, false},
      {"evict", "0", 252, "36", 220, false},
      {"unres", "0", 252, "4", 220, false},
      {"dnsdrop", "0", 252, "37", 220, false},
      {"sendfail", "0", 252, "5", 220, false},
      {"bindfail", "0", 252, "6", 220, false},
      // TCP 普通告警.
      {"accepted", "0", 252, "42", 252, false},
      {"fail", "0", 252, "7", 220, false},
      {"timeout", "0", 252, "8", 220, false},
      {"full", "0", 252, "9", 220, false},
      {"connfail", "0", 252, "10", 220, false},
      {"resfail", "0", 252, "38", 220, false},
      {"retx", "0/0", 252, "11/2K", 220, false},
      {"wlim", "0", 252, "12", 220, false},
      {"throttle", "0", 252, "13", 220, false},
      {"bad", "0", 252, "14", 220, false},
      {"txsfail", "0", 252, "15", 220, false},
      {"fderr", "0", 252, "16", 220, false},
      {"fast", "0", 252, "17", 220, false},
      {"ka", "1/0", 252, "3/1", 220, false},
      {"unk", "0", 252, "18", 220, false},
      // CARRIER 普通告警与阈值着色.
      {"txfail", "0", 252, "19", 220, false},
      {"bad", "0", 252, "20", 220, false},
      {"trunc", "0", 252, "21", 220, false},
      {"retx", "0", 252, "22", 220, false},
      {"retxB", "0", 252, "2K", 220, false},
      {"dup", "0", 252, "23", 220, false},
      {"rtt", "12ms/11ms", 78, "30ms/25ms", 203, false},
      {"closs", "0.0%", 78, "12.5%", 203, false},
      {"rloss", "0.0%", 78, "4.0%", 220, false},
      {"ploss", "0.0%", 78, "5.0%", 220, false},
      {"hbloss", "0.0%", 78, "12.5%", 203, false},
      // FEC 普通告警.
      {"loss", "0.00%", 78, "12.50%", 203, false},
      {"lost", "0", 252, "24", 220, false},
      {"clamp", "0", 252, "25", 220, false},
      {"drop", "0/0", 252, "26/27", 220, false},
      // LINK 普通告警.
      {"floss", "0.0%", 78, "12.5%", 203, false},
      {"paused", "0ms", 252, "28ms", 220, false},
      {"cong", "0ms", 252, "29ms", 220, false},
      {"drop", "0/0", 252, "30/31", 220, false},
      // ENTRY 普通告警.
      {"conns", "0", 252, "43", 252, false},
      {"ka", "2/0", 252, "4/1", 220, false},
      {"reject", "0", 252, "39", 220, false},
      {"ctlbad", "0", 252, "40", 220, false},
      {"noflow", "0", 252, "32", 220, false},
      {"outer", "0", 252, "33", 220, false},
      {"pad", "0", 252, "34", 220, false},
      {"acceptfail", "0", 252, "35", 220, false},
      {"deliverfail", "0", 252, "41", 220, false},
  };

  auto detail_lines = [](const std::vector<std::string>& lines) {
    std::vector<const std::string*> out;
    bool started = false;
    for (const std::string& line : lines) {
      const std::string plain = strip_sgr(line);
      if (!started) {
        if (plain.find("DETAIL") == std::string::npos) {
          continue;
        }
        started = true;
      }
      if (plain.find("redraw ") != std::string::npos) {
        break;
      }
      out.push_back(&line);
    }
    return out;
  };
  auto check_value = [&](const std::vector<const std::string*>& dl,
                         const std::string& label, const char* value, int fg,
                         bool bold) {
    const std::string needle = label + " " + value;
    const int value_off = ga::watch::text_cols(label) + 1;
    int matches = 0;
    for (const std::string* raw : dl) {
      const std::string plain = strip_sgr(*raw);
      std::size_t pos = 0;
      while ((pos = plain.find(needle, pos)) != std::string::npos) {
        const std::size_t end = pos + needle.size();
        const bool before_ok = pos == 0 || plain[pos - 1] == ' ';
        const bool after_ok = end == plain.size() || plain[end] == ' ';
        if (before_ok && after_ok) {
          CellStyle st;
          const int col =
              ga::watch::text_cols(plain.substr(0, pos)) + value_off;
          REQUIRE(cell_at(*raw, col, &st.ch, &st.bg, &st.fg, &st.bold));
          CHECK(st.fg == fg);
          CHECK(st.bold == bold);
          ++matches;
        }
        ++pos;
      }
    }
    return matches;
  };

  Conn alarm = make_client("cli-alarm");
  SlotSnapshot& s = alarm.snap.slots[0];
  s.relay_max = 96;
  s.relay_flows = 96;
  s.relay_bad = 1;
  s.relay_trunc = 2;
  s.relay_expired = 3;
  s.relay_unresolved = 4;
  s.relay_sendfail = 5;
  s.relay_bindfail = 6;
  s.relay_evicted = 36;
  s.relay_dnsdrop = 37;
  s.relay_deliverfail = 41;
  s.socks_conns = 43;
  s.socks_rejected = 39;
  s.socks_ctlbad = 40;
  s.tcp_max = 96;
  s.tcp_active = 96;
  s.tcp_accepted = 42;
  s.tcp_fail = 7;
  s.tcp_timeout = 8;
  s.tcp_full = 9;
  s.tcp_connfail = 10;
  s.tcp_resfail = 38;
  s.tcp_retx_frames = 11;
  s.tcp_retx_bytes = 2048;
  s.tcp_wlim = 12;
  s.tcp_thr = 13;
  s.tcp_bad = 14;
  s.tcp_send_fail = 15;
  s.tcp_fd_err = 16;
  s.tcp_fast = 17;
  s.tcp_ka_ok = 3;
  s.tcp_ka_fail = 1;
  s.tcp_unk = 18;
  s.tcp_bo = 11;
  s.tx_failed = 19;
  s.rx_malformed = 20;
  s.rx_truncated = 21;
  s.cable_tx_retx = 22;
  s.cable_tx_retx_bytes = 2048;
  s.cable_rx_dups = 23;
  s.rtt_ms = 30.0;
  s.rtt_10s_ms = 25.0;
  s.rtt_thr_ms = 22.0;
  s.closs_pct = 12.5;
  s.rloss_pct = 4.0;
  s.ploss_pct = 5.0;
  s.hbloss_pct = 12.5;
  s.fec_loss_pct = 12.5;
  s.fec_rx_blocks_lost = 24;
  s.fec_rx_auth_fail = 1;
  s.fec_config_clamped = 25;
  s.blk_dropped = 26;
  s.fec_drop_critical = 27;
  s.fec_pace_bo = 33;
  s.link_bo = 22;
  s.floss_pct = 12.5;
  s.paused_ms = 28;
  s.cong_ms = 29;
  s.relay_pace_drop_stream = 30;
  s.relay_pace_drop_critical = 31;
  s.socks_ka_ok = 4;
  s.socks_ka_fail = 1;
  s.relay_unknown = 32;
  s.rx_outer_bad = 33;
  s.tx_outer_pad = 34;
  s.tcp_forward_acceptfail = 35;
  const auto alarm_lines = render({alarm}, 120, 60, 0, 0, 0, false, true, false);
  CHECK(join_lines(alarm_lines).find("full counters") != std::string::npos);
  const auto adl = detail_lines(alarm_lines);
  for (const Case& tc : cases) {
    CHECK(check_value(adl, tc.label, tc.alarm_value, tc.alarm_fg,
                      tc.alarm_bold) > 0);
  }

  Conn normal = make_client("cli-normal");
  SlotSnapshot& n = normal.snap.slots[0];
  n.relay_max = 96;
  n.relay_flows = 0;
  n.relay_bad = 0;
  n.relay_trunc = 0;
  n.relay_expired = 0;
  n.relay_unresolved = 0;
  n.relay_sendfail = 0;
  n.relay_bindfail = 0;
  n.relay_evicted = 0;
  n.relay_dnsdrop = 0;
  n.relay_deliverfail = 0;
  n.socks_conns = 0;
  n.socks_rejected = 0;
  n.socks_ctlbad = 0;
  n.tcp_max = 96;
  n.tcp_active = 0;
  n.tcp_accepted = 0;
  n.tcp_fail = 0;
  n.tcp_timeout = 0;
  n.tcp_full = 0;
  n.tcp_connfail = 0;
  n.tcp_resfail = 0;
  n.tcp_retx_frames = 0;
  n.tcp_retx_bytes = 0;
  n.tcp_wlim = 0;
  n.tcp_thr = 0;
  n.tcp_bad = 0;
  n.tcp_send_fail = 0;
  n.tcp_fd_err = 0;
  n.tcp_fast = 0;
  n.tcp_ka_ok = 1;
  n.tcp_ka_fail = 0;
  n.tcp_unk = 0;
  n.tcp_bo = 0;
  n.tx_failed = 0;
  n.rx_malformed = 0;
  n.rx_truncated = 0;
  n.cable_tx_retx = 0;
  n.cable_tx_retx_bytes = 0;
  n.cable_rx_dups = 0;
  n.rtt_ms = 12.0;
  n.rtt_10s_ms = 11.0;
  n.rtt_thr_ms = 22.0;
  n.closs_pct = 0.0;
  n.rloss_pct = 0.0;
  n.ploss_pct = 0.0;
  n.hbloss_pct = 0.0;
  n.fec_loss_pct = 0.0;
  n.fec_rx_blocks_lost = 0;
  n.fec_rx_auth_fail = 0;
  n.fec_config_clamped = 0;
  n.blk_dropped = 0;
  n.fec_drop_critical = 0;
  n.fec_pace_bo = 0;
  n.link_bo = 0;
  n.floss_pct = 0.0;
  n.paused_ms = 0;
  n.cong_ms = 0;
  n.relay_pace_drop_stream = 0;
  n.relay_pace_drop_critical = 0;
  n.socks_ka_ok = 2;
  n.socks_ka_fail = 0;
  n.relay_unknown = 0;
  n.rx_outer_bad = 0;
  n.tx_outer_pad = 0;
  n.tcp_forward_acceptfail = 0;
  const auto normal_lines =
      render({normal}, 120, 60, 0, 0, 0, false, true, false);
  CHECK(join_lines(normal_lines).find("full counters") != std::string::npos);
  const auto ndl = detail_lines(normal_lines);
  for (const Case& tc : cases) {
    CHECK(check_value(ndl, tc.label, tc.normal_value, tc.normal_fg, false) >
          0);
  }

  // faketcp/udp 是唯一允许普通值加粗的例外.
  auto check_carrier_kind = [&](int cable_kind, const char* kind) {
    Conn c = make_client("cli-kind");
    c.snap.slots[0].cable_kind = cable_kind;
    const auto lines = render({c}, 120, 60, 0, 0, 0, false, true, false);
    const auto dl = detail_lines(lines);
    bool found = false;
    for (const std::string* raw : dl) {
      const std::string plain = strip_sgr(*raw);
      const std::size_t carrier = plain.find("CARRIER");
      if (carrier == std::string::npos) {
        continue;
      }
      const std::size_t pos = plain.find(kind, carrier + 8);
      if (pos == std::string::npos) {
        continue;
      }
      CellStyle st;
      const int col = ga::watch::text_cols(plain.substr(0, pos));
      REQUIRE(cell_at(*raw, col, &st.ch, &st.bg, &st.fg, &st.bold));
      CHECK(st.fg == 255);
      CHECK(st.bold);
      found = true;
    }
    CHECK(found);
  };
  check_carrier_kind(1, "faketcp");
  check_carrier_kind(0, "udp");
}

TEST_CASE("watch render: ascii and color fallbacks") {
  std::vector<Conn> conns;
  conns.push_back(make_server_multi("srv-multi"));

  const auto plain = render(conns, 118, 40, 0, 0, 0, false, false, false);
  const std::string ascii = join_lines(plain);
  for (const unsigned char ch : ascii) {
    if (ch == '\n') {
      continue;
    }
    REQUIRE(ch >= 0x20);
    REQUIRE(ch <= 0x7e);
  }
  CHECK(ascii.find('\x1b') == std::string::npos);

  const auto colored = render(conns, 118, 40, 0, 0, 0, false, true, false);
  REQUIRE(find_line(colored, "\x1b[") != nullptr);

  const auto utf8 = render(conns, 118, 40, 0, 0, 0, false, false, true);
  const std::string uni = join_lines(utf8);
  CHECK(uni.find("╭") != std::string::npos);
  CHECK(uni.find("±4.3ms") != std::string::npos);
  CHECK(uni.find('\x1b') == std::string::npos);
  CHECK(line_widths_ok(utf8, 118));
}

TEST_CASE("watch render: utf8 charts use braille glyphs") {
  std::vector<Conn> conns;
  conns.push_back(make_client("cli-game"));
  const auto plain = render(conns, 118, 60, 0, 0, 0, false, false, true);
  CHECK(line_widths_ok(plain, 118));
  const auto wide_plain = render(conns, 220, 60, 0, 0, 0, false, false, true);
  CHECK(line_widths_ok(wide_plain, 220));
  CHECK(has_braille(join_lines(wide_plain)));
  const auto lines = render(conns, 118, 60, 0, 0, 0, false, true, true);
  int chart_count = 0;
  bool all_charts_braille = true;
  bool first_chart = true;
  std::string overlay_raw;
  for (std::size_t i = 0; i < lines.size(); ++i) {
    if (lines[i].find("CHART ") == std::string::npos) {
      continue;
    }
    ++chart_count;
    bool has = false;
    for (std::size_t j = i + 1; j < lines.size(); ++j) {
      if (lines[j].find("\xE2\x95\xB0") != std::string::npos) {
        break;
      }
      if (first_chart) {
        overlay_raw += lines[j];
      }
      if (has_braille(lines[j])) {
        has = true;
      }
    }
    first_chart = false;
    if (!has) {
      all_charts_braille = false;
    }
  }
  CHECK(chart_count == 5);
  CHECK(all_charts_braille);
  CHECK(overlay_raw.find("38;5;220") != std::string::npos);
  CHECK(overlay_raw.find("38;5;75") != std::string::npos);
  CHECK(overlay_raw.find("38;5;141") != std::string::npos);
  const auto ascii = render(conns, 118, 60);
  CHECK_FALSE(has_braille(join_lines(ascii)));
  conns[0].history[0].clear();
  const auto empty = render(conns, 118, 60, 0, 0, 0, false, false, true);
  CHECK(line_widths_ok(empty, 118));
  CHECK(join_lines(empty).find("collecting samples...") != std::string::npos);
  const std::string* empty_axis = find_line(empty, "now");
  REQUIRE(empty_axis != nullptr);
  const std::string empty_plain = strip_sgr(*empty_axis);
  CHECK(empty_plain.find("-120s") == std::string::npos);
  CHECK(empty_plain.find('-') != std::string::npos);
}

TEST_CASE("watch render: utf8 budgets and rtt charts draw three series") {
  std::vector<Conn> conns;
  conns.push_back(make_client("cli-game"));
  const auto lines = render(conns, 118, 60, 0, 0, 0, false, true, true);
  auto panel = [&](const char* name) {
    std::pair<bool, std::string> out{false, {}};
    for (std::size_t i = 0; i < lines.size(); ++i) {
      if (lines[i].find("CHART ") == std::string::npos ||
          lines[i].find(name) == std::string::npos) {
        continue;
      }
      out.first = true;
      out.second = lines[i];
      for (std::size_t j = i + 1; j < lines.size(); ++j) {
        out.second += lines[j];
        if (lines[j].find("\xE2\x95\xB0") != std::string::npos) {
          break;
        }
      }
      break;
    }
    return out;
  };
  const auto budgets = panel("budgets (Mbps)");
  REQUIRE(budgets.first);
  CHECK(budgets.second.find("38;5;220") != std::string::npos);  // R
  CHECK(budgets.second.find("38;5;78") != std::string::npos);   // TCP budget
  CHECK(budgets.second.find("38;5;75") != std::string::npos);   // UDP cap
  const std::string budgets_plain = strip_sgr(budgets.second);
  CHECK(budgets_plain.find(
            "probe R 20.00 20.00 20.00 TCP bud 18.00 18.00 18.00 UDP cap "
            "14.00 14.00 14.00") != std::string::npos);
  const auto rtt = panel("RTT (ms)");
  REQUIRE(rtt.first);
  CHECK(rtt.second.find("38;5;220") != std::string::npos);  // RTT
  CHECK(rtt.second.find("38;5;203") != std::string::npos);  // thr
  CHECK(rtt.second.find("38;5;78") != std::string::npos);   // base
  const std::string rtt_plain = strip_sgr(rtt.second);
  CHECK(rtt_plain.find(
            "RTT 12.0 12.0 12.0 thr 22.0 22.0 22.0 base 2.0 2.0 2.0") !=
        std::string::npos);
}

TEST_CASE("watch render: short rtt chart keeps thr dots in shared cell") {
  std::vector<Conn> conns;
  conns.push_back(make_client("cli-game"));
  conns[0].history[0].clear();
  fill_history(&conns[0], 0, 601);
  for (auto& cs : conns[0].history[0]) {
    cs.rtt_ms = 139.3;
    cs.rtt_base_ms = 139.4;
    cs.rtt_thr_ms = 160.2;
  }
  // 118x35 的画图高为 3 行 (12 个 Braille 点行), RTT/base 与 thr 落在同一个
  // 终端格的相邻点行 (thr 优先级 2 低于 RTT 的 3); thr 的点迹仍必须保留.
  const auto lines = render(conns, 118, 35, 0, 0, 4, false, true, true);
  std::string plot;
  std::string first_row;
  bool in_rtt = false;
  for (const std::string& line : lines) {
    if (!in_rtt) {
      if (line.find("CHART ") != std::string::npos &&
          line.find("RTT (ms)") != std::string::npos) {
        in_rtt = true;
      }
      continue;
    }
    if (line.find("\xE2\x95\xB0") != std::string::npos ||
        line.find("now") != std::string::npos) {
      break;
    }
    if (first_row.empty()) {
      first_row = strip_sgr(line);
    }
    plot += line;
  }
  REQUIRE(!first_row.empty());
  // 高度不同的序列同格时也按每个终端格轮换, 三种颜色都可见;
  // 同一格只画一条线的点行, 不合并成双行.
  CHECK(plot.find("38;5;220") != std::string::npos);  // RTT
  CHECK(plot.find("38;5;203") != std::string::npos);  // thr
  CHECK(plot.find("38;5;78") != std::string::npos);   // base
  bool has_upper_row = false;
  bool has_lower_row = false;
  bool has_both_rows = false;
  for (std::size_t i = 0; i + 2 < first_row.size(); ++i) {
    const unsigned char b0 = static_cast<unsigned char>(first_row[i]);
    const unsigned char b1 = static_cast<unsigned char>(first_row[i + 1]);
    if (b0 != 0xE2 || b1 < 0xA0 || b1 > 0xA3) {
      continue;
    }
    const unsigned cp =
        (0xE2u << 12) | ((static_cast<unsigned>(b1) & 0x3Fu) << 6) |
        (static_cast<unsigned char>(first_row[i + 2]) & 0x3Fu);
    const unsigned bits = cp - 0x2800u;
    const bool upper = (bits & (0x04u | 0x20u)) != 0;  // 点行 2, thr 所在行
    const bool lower = (bits & (0x40u | 0x80u)) != 0;  // 点行 3, RTT/base 所在行
    has_upper_row = has_upper_row || upper;
    has_lower_row = has_lower_row || lower;
    has_both_rows = has_both_rows || (upper && lower);
    i += 2;
  }
  CHECK(has_upper_row);
  CHECK(has_lower_row);
  CHECK_FALSE(has_both_rows);
}

TEST_CASE("watch render: utf8 link chart reports per-series stats in order") {
  std::vector<Conn> conns;
  conns.push_back(make_client("cli-game"));
  const auto lines = render(conns, 118, 60, 0, 0, 0, false, false, true);
  const std::string* head = find_line(lines, "CHART ");
  REQUIRE(head != nullptr);
  CHECK(head->find("probe R 20.00 20.00 20.00 RX 8.00 10.75 10.75 TX 2.00 "
                   "2.55 2.55") != std::string::npos);
  const std::string* axis = find_line(lines, "now");
  REQUIRE(axis != nullptr);
  CHECK(axis->find("-6s") != std::string::npos);
  // 12 个样本未满窗时曲线只占最右几列, 放不下的中间刻度不再硬铺.
  CHECK(axis->find("-4s") == std::string::npos);
  CHECK(axis->find("-3s") == std::string::npos);
  CHECK(axis->find("-1s") == std::string::npos);
  CHECK(axis->find("\xE2\x94\x80") == std::string::npos);
  CHECK(axis->find("stats:") == std::string::npos);
  const auto narrow = render(conns, 90, 60, 0, 0, 0, false, false, true);
  const std::string* narrow_head = find_line(narrow, "CHART ");
  REQUIRE(narrow_head != nullptr);
  CHECK(narrow_head->find("probe R 20.00 RX 10.75 TX 2.55") !=
        std::string::npos);
  CHECK(narrow_head->find("probe R 20.00 20.00") == std::string::npos);
}

TEST_CASE("watch render: coincident series alternate colors") {
  std::vector<Conn> conns;
  conns.push_back(make_client("cli-game"));
  conns[0].history[0].clear();
  fill_history(&conns[0], 0, 601);
  for (auto& cs : conns[0].history[0]) {
    cs.rtt_ms = 12.0;
    cs.rtt_base_ms = 12.0;
  }
  const auto lines = render(conns, 118, 60, 0, 0, 4, false, true, true);
  std::string plot;
  bool in_rtt = false;
  for (const std::string& line : lines) {
    if (!in_rtt) {
      if (line.find("CHART ") != std::string::npos &&
          line.find("RTT (ms)") != std::string::npos) {
        in_rtt = true;
      }
      continue;
    }
    if (line.find("\xE2\x95\xB0") != std::string::npos) {
      break;
    }
    if (line.find("now") == std::string::npos) {
      plot += line;
    }
  }
  REQUIRE(!plot.empty());
  CHECK(plot.find("38;5;220") != std::string::npos);  // RTT
  CHECK(plot.find("38;5;78") != std::string::npos);   // base
}

TEST_CASE("watch render: ascii chart header stats align with utf8") {
  std::vector<Conn> conns;
  conns.push_back(make_client("cli-game"));
  const auto lines = render(conns, 118, 60, 0, 0, 0, false, false, false);
  const std::string* head = find_line(lines, "CHART ");
  REQUIRE(head != nullptr);
  CHECK(head->find("probe R 20.00 20.00 20.00 RX 8.00 10.75 10.75 TX 2.00 "
                   "2.55 2.55") != std::string::npos);
  const std::string all = join_lines(lines);
  CHECK(all.find("probe R 20.00 20.00 20.00 TCP bud 18.00 18.00 18.00 UDP "
                 "cap 14.00 14.00 14.00") != std::string::npos);
  CHECK(all.find("RTT 12.0 12.0 12.0 thr 22.0 22.0 22.0 base 2.0 2.0 2.0") !=
        std::string::npos);
  const std::string* axis = find_line(lines, "now");
  REQUIRE(axis != nullptr);
  CHECK(axis->find("-6s") != std::string::npos);
  CHECK(axis->find("-4s") == std::string::npos);
  CHECK(axis->find("-3s") == std::string::npos);
  CHECK(axis->find("-1s") == std::string::npos);
  const auto narrow = render(conns, 90, 60, 0, 0, 0, false, false, false);
  const std::string* narrow_head = find_line(narrow, "CHART ");
  REQUIRE(narrow_head != nullptr);
  CHECK(narrow_head->find("probe R 20.00 RX 10.75 TX 2.55") !=
        std::string::npos);
}

TEST_CASE("watch render: time window maps full history across wide tiled chart") {
  std::vector<Conn> conns;
  conns.push_back(make_client("cli-game"));
  conns[0].history[0].clear();
  // 601 点 x 0.5s = 300s, 正好铺满默认时间窗; 旧实现按 240 点截断,
  // UTF-8 RTT 整行图会在左侧留空而 ASCII 只有 196 格.
  fill_history(&conns[0], 0, 601);
  auto rtt_panel = [](const std::vector<std::string>& lines) {
    std::pair<std::size_t, std::string> out{lines.size(), {}};
    for (std::size_t i = 0; i < lines.size(); ++i) {
      if (lines[i].find("CHART ") == std::string::npos ||
          lines[i].find("RTT (ms)") == std::string::npos) {
        continue;
      }
      out.first = i;
      for (std::size_t j = i + 1; j < lines.size(); ++j) {
        if (lines[j].find("now") != std::string::npos) {
          out.second = strip_sgr(lines[j]);
          break;
        }
      }
      break;
    }
    return out;
  };
  const auto utf8 = render(conns, 210, 64, 0, 0, 4, false, false, true);
  CHECK(line_widths_ok(utf8, 210));
  const auto utf8_panel = rtt_panel(utf8);
  REQUIRE(utf8_panel.first + 2 < utf8.size());
  // 最左绘图列 (UTF-8 每列 2 个横向点) 应有数据点迹.
  const std::string& urow = utf8[utf8_panel.first + 2];
  REQUIRE(urow.size() >= 18);
  CHECK(urow.substr(15, 3) != "   ");
  CHECK(static_cast<unsigned char>(urow[15]) == 0xE2);
  CHECK(static_cast<unsigned char>(urow[16]) >= 0xA0);
  CHECK(static_cast<unsigned char>(urow[16]) <= 0xA3);
  CHECK(utf8_panel.second.find("-300s") != std::string::npos);
  CHECK(utf8_panel.second.find("-300s") < 20);

  const auto ascii = render(conns, 210, 64, 0, 0, 4, false, false, false);
  CHECK(line_widths_ok(ascii, 210));
  const auto ascii_panel = rtt_panel(ascii);
  REQUIRE(ascii_panel.first + 2 < ascii.size());
  const std::string& arow = ascii[ascii_panel.first + 2];
  REQUIRE(arow.size() >= 12);
  CHECK(arow[11] == '*');
  CHECK(ascii_panel.second.find("-300s") != std::string::npos);
  CHECK(ascii_panel.second.find("-300s") < 20);
}

TEST_CASE("watch render: chart window clips history and stats") {
  std::vector<Conn> conns;
  conns.push_back(make_client("cli-game"));
  auto& h = conns[0].history[0];
  h.clear();
  // 1201 点 x 0.5s = 600s; 前 300s 的 RTT 为 99, 后 300s 为 12.
  for (int i = 0; i < 1201; ++i) {
    ChartSample cs;
    cs.t_ns = kNowNs - static_cast<std::int64_t>(1201 - i) * 500'000'000LL;
    cs.link_mbps = 20.0;
    cs.tcp_mbps = 18.0;
    cs.udp_cap_mbps = 14.0;
    cs.up_mbps = 2.0;
    cs.down_mbps = 8.0;
    cs.rtt_ms = i < 600 ? 99.0 : 12.0;
    cs.rtt_base_ms = 2.0;
    cs.rtt_thr_ms = 22.0;
    cs.ploss_pct = 0.0;
    cs.closs_pct = 0.0;
    cs.hbloss_pct = 0.0;
    cs.peer_ploss_pct = 0.0;
    cs.peer_closs_pct = 0.0;
    cs.peer_hbloss_pct = 0.0;
    h.push_back(cs);
  }
  auto rtt_title_axis = [](const std::vector<std::string>& lines) {
    std::pair<std::string, std::string> out;
    for (std::size_t i = 0; i < lines.size(); ++i) {
      if (lines[i].find("CHART ") != std::string::npos &&
          lines[i].find("RTT (ms)") != std::string::npos) {
        out.first = strip_sgr(lines[i]);
        for (std::size_t j = i + 1; j < lines.size(); ++j) {
          if (lines[j].find("now") != std::string::npos) {
            out.second = strip_sgr(lines[j]);
            break;
          }
        }
        break;
      }
    }
    return out;
  };
  const auto narrow = rtt_title_axis(
      render(conns, 118, 60, 0, 0, 4, false, false, true, 300));
  CHECK(narrow.first.find("RTT 12.0 12.0 12.0") != std::string::npos);
  CHECK(narrow.second.find("-300s") != std::string::npos);
  const auto wide = rtt_title_axis(
      render(conns, 118, 60, 0, 0, 4, false, false, true, 600));
  CHECK(wide.first.find("RTT 12.0 12.0 99.0") != std::string::npos);
  CHECK(wide.second.find("-600s") != std::string::npos);
}

TEST_CASE("watch render: full window labels boundary when anchor is clipped") {
  std::vector<Conn> conns;
  conns.push_back(make_client("cli-game"));
  auto& h = conns[0].history[0];
  h.clear();
  // 采样间隔 2.02s 略大于 2s: 窗内最早样本落在 -298.96s, 窗前锚点在 -300.98s.
  // 曲线已被裁剪到左缘, 横轴起点应报窗口边界 -300s 而不是 -299s.
  for (int i = 150; i >= 0; --i) {
    ChartSample cs;
    cs.t_ns = kNowNs - static_cast<std::int64_t>(i) * 2'020'000'000LL;
    cs.link_mbps = 20.0;
    cs.tcp_mbps = 18.0;
    cs.udp_cap_mbps = 14.0;
    cs.up_mbps = 2.0;
    cs.down_mbps = 8.0;
    cs.rtt_ms = 12.0;
    cs.rtt_base_ms = 2.0;
    cs.rtt_thr_ms = 22.0;
    cs.ploss_pct = 0.0;
    cs.closs_pct = 0.0;
    cs.hbloss_pct = 0.0;
    cs.peer_ploss_pct = 0.0;
    cs.peer_closs_pct = 0.0;
    cs.peer_hbloss_pct = 0.0;
    h.push_back(cs);
  }
  const auto lines = render(conns, 210, 64, 0, 0, 4, false, false, true);
  const std::string* axis = nullptr;
  for (const std::string& line : lines) {
    if (line.find("now") != std::string::npos) {
      axis = &line;
      break;
    }
  }
  REQUIRE(axis != nullptr);
  const std::string plain = strip_sgr(*axis);
  CHECK(plain.find("-300s") != std::string::npos);
  CHECK(plain.find("-299s") == std::string::npos);
  CHECK(plain.find("-300s") < 20);
}

TEST_CASE("watch render: window clips pre-window anchor at left edge") {
  std::vector<Conn> conns;
  conns.push_back(make_client("cli-game"));
  auto& h = conns[0].history[0];
  h.clear();
  auto add = [&](std::int64_t t, double rtt) {
    ChartSample cs;
    cs.t_ns = t;
    cs.link_mbps = 20.0;
    cs.tcp_mbps = 18.0;
    cs.udp_cap_mbps = 14.0;
    cs.up_mbps = 2.0;
    cs.down_mbps = 8.0;
    cs.rtt_ms = rtt;
    cs.rtt_base_ms = 2.0;
    cs.rtt_thr_ms = 22.0;
    cs.ploss_pct = 0.0;
    cs.closs_pct = 0.0;
    cs.hbloss_pct = 0.0;
    cs.peer_ploss_pct = 0.0;
    cs.peer_closs_pct = 0.0;
    cs.peer_hbloss_pct = 0.0;
    h.push_back(cs);
  };
  // 10s 窗: 窗前锚点 -12s, 窗内 -5s 与 0s; 边界 -10s 由锚点到 -5s 线性插值.
  add(kNowNs - 12'000'000'000LL, 100.0);
  add(kNowNs - 5'000'000'000LL, 10.0);
  add(kNowNs, 10.0);
  const auto lines = render(conns, 118, 60, 0, 0, 4, false, false, true, 10);
  const std::string all = join_lines(lines);
  CHECK(all.find("RTT 10.0 10.0 10.0") != std::string::npos);
  const std::string* axis = find_line(lines, "now");
  REQUIRE(axis != nullptr);
  CHECK(strip_sgr(*axis).find("-5s") != std::string::npos);
}

TEST_CASE("watch render: history prunes by time and keeps one anchor") {
  std::deque<ChartSample> h;
  const std::int64_t window_ns = 100'000'000'000LL;
  for (int i = 0; i <= 8; ++i) {
    ChartSample cs;
    cs.t_ns = static_cast<std::int64_t>(i) * 30'000'000'000LL;
    ga::watch::append_chart_sample(&h, cs, window_ns);
  }
  // 最新 240s, 窗口 [140s, 240s]; 120s 是窗前最后一个锚点.
  REQUIRE(h.size() == 5);
  CHECK(h.front().t_ns == 120'000'000'000LL);
  CHECK(h[1].t_ns == 150'000'000'000LL);
  CHECK(h.back().t_ns == 240'000'000'000LL);
  // 间隔超过窗口的断档清掉旧锚点, 只留新样本.
  ChartSample gap;
  gap.t_ns = 1'000'000'000'000LL;
  ga::watch::append_chart_sample(&h, gap, window_ns);
  REQUIRE(h.size() == 1);
  CHECK(h.front().t_ns == gap.t_ns);
}

TEST_CASE("watch render: partial history anchors time axis to visible curve") {
  std::vector<Conn> conns;
  conns.push_back(make_client("cli-game"));
  conns[0].history[0].clear();
  fill_history(&conns[0], 0, 52);
  const auto ascii = render(conns, 118, 60, 0, 0, 0, false, false, false);
  const std::string* axis = find_line(ascii, "now");
  REQUIRE(axis != nullptr);
  const std::string plain = strip_sgr(*axis);
  const std::size_t p26 = plain.find("-26s");
  const std::size_t pnow = plain.find("now");
  REQUIRE(p26 != std::string::npos);
  REQUIRE(pnow != std::string::npos);
  CHECK(p26 > 80);  // 时间窗 300s, 26s 曲线只占右侧.
  CHECK(p26 < pnow);
  CHECK(plain.find("-19s") == std::string::npos);
  const auto utf8 = render(conns, 118, 60, 0, 0, 0, false, false, true);
  const std::string* uaxis = find_line(utf8, "now");
  REQUIRE(uaxis != nullptr);
  const std::string uplain = strip_sgr(*uaxis);
  const std::size_t up26 = uplain.find("-26s");
  REQUIRE(up26 != std::string::npos);
  CHECK(up26 > 80);
  CHECK(uplain.find("-19s") == std::string::npos);
}

TEST_CASE("watch render: ascii charts draw multi-series polylines") {
  std::vector<Conn> conns;
  conns.push_back(make_client("cli-game"));
  const auto lines = render(conns, 118, 60, 0, 0, 0, false, true, false);
  std::string body;
  bool in_chart = false;
  for (const std::string& line : lines) {
    if (line.find("CHART ") != std::string::npos) {
      in_chart = true;
      continue;
    }
    if (!in_chart) {
      continue;
    }
    if (line.find("now") != std::string::npos) {
      in_chart = false;
      continue;
    }
    body += line;
  }
  REQUIRE(!body.empty());
  CHECK(body.find('*') != std::string::npos);
  CHECK(body.find('#') == std::string::npos);
  CHECK(body.find("38;5;220") != std::string::npos);  // probe R
  CHECK(body.find("38;5;75") != std::string::npos);   // RX
  CHECK(body.find("38;5;141") != std::string::npos);  // TX
  const auto plain = render(conns, 118, 60, 0, 0, 0, false, false, false);
  REQUIRE(find_line(plain, "CHART ") != nullptr);
  CHECK(join_lines(plain).find('*') != std::string::npos);
  for (const unsigned char ch : join_lines(plain)) {
    if (ch != '\n') {
      CHECK(ch >= 0x20);
      CHECK(ch <= 0x7e);
    }
  }
}

TEST_CASE("watch render: loss and peer loss charts switch series by FEC") {
  std::vector<Conn> conns;
  conns.push_back(make_client("cli-game"));
  conns[0].snap.slots[0].fec_enabled = 1;
  for (auto& cs : conns[0].history[0]) {
    cs.ploss_pct = 10.0;
    cs.closs_pct = 1.0;
    cs.hbloss_pct = 2.0;
    cs.peer_ploss_pct = 20.0;
    cs.peer_closs_pct = 3.0;
    cs.peer_hbloss_pct = 4.0;
  }
  auto check_headers = [&](bool fec) {
    conns[0].snap.slots[0].fec_enabled = fec ? 1 : 0;
    const auto lines = render(conns, 118, 60, 0, 0, 0, false, false, true);
    const std::string* local = nullptr;
    const std::string* peer = nullptr;
    for (const auto& line : lines) {
      if (line.find("CHART ") == std::string::npos ||
          line.find("loss (%)") == std::string::npos) {
        continue;
      }
      if (line.find("peer loss") != std::string::npos) {
        peer = &line;
      } else {
        local = &line;
      }
    }
    REQUIRE(local != nullptr);
    REQUIRE(peer != nullptr);
    if (fec) {
      CHECK(local->find("ploss 10.0 10.0 10.0 closs 1.0 1.0 1.0 hbloss "
                        "2.0 2.0 2.0") != std::string::npos);
      CHECK(peer->find("ploss 20.0 20.0 20.0 closs 3.0 3.0 3.0 hbloss "
                       "4.0 4.0 4.0") != std::string::npos);
    } else {
      CHECK(local->find("hbloss 2.0 2.0 2.0") != std::string::npos);
      CHECK(local->find("ploss") == std::string::npos);
      CHECK(peer->find("hbloss 4.0 4.0 4.0") != std::string::npos);
      CHECK(peer->find("ploss") == std::string::npos);
    }
  };
  check_headers(true);
  check_headers(false);
}

TEST_CASE("watch render: wide tall terminal fills available rows") {
  std::vector<Conn> conns;
  conns.push_back(make_client("cli-game"));
  const auto lines = render(conns, 270, 72);
  CHECK(line_widths_ok(lines, 270));
  REQUIRE(lines.size() == 72);
  int last_content = -1;
  for (int i = static_cast<int>(lines.size()) - 1; i >= 0; --i) {
    const std::string plain = strip_sgr(lines[static_cast<std::size_t>(i)]);
    if (plain.find_first_not_of(" \t") != std::string::npos) {
      last_content = i;
      break;
    }
  }
  CHECK(last_content >= 70);
  CHECK(strip_sgr(lines.back()).find("270x72  redraw 300ms  data 2000ms") !=
        std::string::npos);
  // 两个实例时 rem=57, DETAIL 与页脚之间曾被图表余数留下 2 行空白; 现在余量
  // 按行分给平铺图表, DETAIL 底边紧贴页脚.
  std::vector<Conn> two;
  two.push_back(make_client("cli-a"));
  two.push_back(make_client("cli-b"));
  const auto two_lines = render(two, 270, 72);
  CHECK(line_widths_ok(two_lines, 270));
  REQUIRE(two_lines.size() == 72);
  int detail_top = -1;
  int footer = -1;
  for (int i = 0; i < static_cast<int>(two_lines.size()); ++i) {
    const std::string plain =
        strip_sgr(two_lines[static_cast<std::size_t>(i)]);
    if (plain.find("DETAIL") != std::string::npos) {
      detail_top = i;
    }
    if (plain.find("270x72  redraw 300ms  data 2000ms") != std::string::npos) {
      footer = i;
    }
  }
  REQUIRE(detail_top >= 0);
  REQUIRE(footer == 71);
  for (int i = detail_top; i < footer; ++i) {
    const std::string plain =
        strip_sgr(two_lines[static_cast<std::size_t>(i)]);
    CHECK(plain.find_first_not_of(" \t") != std::string::npos);
  }
}

TEST_CASE("watch render: budgets keeps close TCP in shared braille cell") {
  std::vector<Conn> conns;
  conns.push_back(make_client("cli-game"));
  conns[0].history[0].clear();
  fill_history(&conns[0], 0, 601);
  auto budgets_panel = [](const std::vector<std::string>& lines) {
    std::pair<std::string, std::string> out;
    for (std::size_t i = 0; i < lines.size(); ++i) {
      if (lines[i].find("CHART ") == std::string::npos ||
          lines[i].find("budgets (Mbps)") == std::string::npos) {
        continue;
      }
      out.first = lines[i];
      for (std::size_t j = i + 1; j < lines.size(); ++j) {
        out.first += lines[j];
        if (lines[j].find("\xE2\x95\xB0") != std::string::npos) {
          break;
        }
        if (lines[j].find("now") == std::string::npos) {
          out.second += lines[j];
        }
      }
      break;
    }
    return out;
  };
  // 118x41 画图高 3 行, R=20 与 TCP=18 落在同一 Braille 格的相邻点行:
  // 每个终端格在 R/TCP 间轮换, 每格只画一条线的单行点迹, 颜色都可见.
  const auto close = render(conns, 118, 41, 0, 0, 1, false, true, true);
  const auto close_panel = budgets_panel(close);
  REQUIRE(close_panel.first.find("budgets (Mbps)") != std::string::npos);
  CHECK(close_panel.first.find("38;5;78") != std::string::npos);  // 图例
  CHECK(close_panel.second.find("38;5;220") != std::string::npos);  // R
  CHECK(close_panel.second.find("38;5;78") != std::string::npos);   // TCP
  CHECK(close_panel.second.find("38;5;75") != std::string::npos);   // UDP cap
  const std::string close_plain = strip_sgr(close_panel.second);
  bool has_r_row = false;
  bool has_tcp_row = false;
  bool has_both_rows = false;
  for (std::size_t i = 0; i + 2 < close_plain.size(); ++i) {
    const unsigned char b0 = static_cast<unsigned char>(close_plain[i]);
    const unsigned char b1 = static_cast<unsigned char>(close_plain[i + 1]);
    if (b0 != 0xE2 || b1 < 0xA0 || b1 > 0xA3) {
      continue;
    }
    const unsigned cp =
        (0xE2u << 12) | ((static_cast<unsigned>(b1) & 0x3Fu) << 6) |
        (static_cast<unsigned char>(close_plain[i + 2]) & 0x3Fu);
    const unsigned bits = cp - 0x2800u;
    const bool r_row = (bits & (0x04u | 0x20u)) != 0;    // 点行 2, R 所在行
    const bool tcp_row = (bits & (0x40u | 0x80u)) != 0;  // 点行 3, TCP 所在行
    has_r_row = has_r_row || r_row;
    has_tcp_row = has_tcp_row || tcp_row;
    has_both_rows = has_both_rows || (r_row && tcp_row);
    i += 2;
  }
  CHECK(has_r_row);
  CHECK(has_tcp_row);
  CHECK_FALSE(has_both_rows);
  // 拉开到不同格后绿色 TCP budget 恢复.
  for (auto& cs : conns[0].history[0]) {
    cs.tcp_mbps = 10.0;
  }
  const auto sep = render(conns, 118, 40, 0, 0, 1, false, true, true);
  CHECK(budgets_panel(sep).second.find("38;5;78") != std::string::npos);
}

TEST_CASE("watch render: wide terminal tiles all five charts") {
  std::vector<Conn> conns;
  conns.push_back(make_client("cli-game"));
  const auto wide = render(conns, 220, 60);
  CHECK(line_widths_ok(wide, 220));
  CHECK(wide.size() == 60);
  const std::string all = join_lines(wide);
  for (const char* name : {"link + TX/RX (Mbps)", "budgets (Mbps)", "RTT (ms)",
                           "loss (%)", "peer loss (%)"}) {
    CHECK(all.find(name) != std::string::npos);
  }
  CHECK(all.find("TX throughput") == std::string::npos);
  CHECK(all.find("RX throughput") == std::string::npos);
  int chart_count = 0;
  for (const auto& l : wide) {
    const std::size_t p = l.find("CHART ");
    if (p != std::string::npos) {
      ++chart_count;
      // 每行左右各一张, 同行两次 CHART.
      if (l.find("CHART ", p + 6) != std::string::npos) {
        ++chart_count;
      }
    }
  }
  CHECK(chart_count == 5);
  // 2 列平铺配对: 第二行 loss 与 peer loss 同排便于对比, 最后一行 RTT 独占整行.
  bool loss_peer_same_row = false;
  bool rtt_alone = false;
  for (const auto& l : wide) {
    if (l.find("CHART ") == std::string::npos) {
      continue;
    }
    const bool has_loss = l.find("loss (%)") != std::string::npos;
    const bool has_peer = l.find("peer loss (%)") != std::string::npos;
    const bool has_rtt = l.find("RTT (ms)") != std::string::npos;
    if (has_loss && has_peer) {
      loss_peer_same_row = true;
    }
    if (has_rtt) {
      const std::size_t p = l.find("CHART ");
      rtt_alone = l.find("CHART ", p + 6) == std::string::npos;
    }
  }
  CHECK(loss_peer_same_row);
  CHECK(rtt_alone);
  // 宽屏 OVERVIEW 吃满宽度: 从 ROLE 起的字段簇靠右, WIN 贴近右边框.
  const std::string* ov_head = find_line(wide, "INSTANCE");
  REQUIRE(ov_head != nullptr);
  CHECK(ov_head->find("WIN") >= 220 - 10);
  // 159 列但够高: 不够两列宽, 改为单列纵向叠图, 5 个指标全部出现.
  const auto narrow = render(conns, 159, 60);
  CHECK(line_widths_ok(narrow, 159));
  int narrow_count = 0;
  for (const auto& l : narrow) {
    if (l.find("CHART ") != std::string::npos) {
      ++narrow_count;
    }
  }
  CHECK(narrow_count == 5);
}

TEST_CASE("watch render: wide tile gap is filled with panel background") {
  std::vector<Conn> conns;
  conns.push_back(make_client("cli-game"));
  const auto colored = render(conns, 220, 60, 0, 0, 0, false, true);
  const std::string* chart = find_line(colored, "CHART");
  REQUIRE(chart != nullptr);
  // 左图占 0..108, 中间 109/110 两列必须是面板底色 236, 而不是页底色 234.
  for (const int col : {109, 110}) {
    char ch = 0;
    int bg = -1;
    REQUIRE(cell_at(*chart, col, &ch, &bg));
    CHECK(ch == ' ');
    CHECK(bg == 236);
  }
  char edge_ch = 0;
  int edge_bg = -1;
  REQUIRE(cell_at(*chart, 0, &edge_ch, &edge_bg));
  CHECK(edge_bg == 234);
}

TEST_CASE("watch render: tall narrow terminal stacks charts vertically") {
  std::vector<Conn> conns;
  conns.push_back(make_client("cli-game"));
  const auto tall = render(conns, 118, 60);
  CHECK(line_widths_ok(tall, 118));
  CHECK(tall.size() == 60);
  const std::string all = join_lines(tall);
  for (const char* name : {"link + TX/RX (Mbps)", "budgets (Mbps)", "RTT (ms)",
                           "loss (%)", "peer loss (%)"}) {
    CHECK(all.find(name) != std::string::npos);
  }
  int chart_count = 0;
  for (const auto& l : tall) {
    if (l.find("CHART ") != std::string::npos) {
      ++chart_count;
    }
  }
  CHECK(chart_count == 5);
  CHECK(all.find("DETAIL") != std::string::npos);
  // 中等高度窄终端先排 2 到 3 张图, 不会只剩一张.
  const auto mid = render(conns, 90, 30);
  int mid_count = 0;
  for (const auto& l : mid) {
    if (l.find("CHART ") != std::string::npos) {
      ++mid_count;
    }
  }
  CHECK(mid_count >= 2);
  CHECK(mid_count < 5);
  CHECK(line_widths_ok(mid, 90));
  // 120x30 宽屏优先保住 DETAIL: 只留一张图, 不为了叠图挤掉明细.
  std::vector<Conn> two;
  two.push_back(make_client("cli-a"));
  two.push_back(make_client("cli-b"));
  const auto wide_short = render(two, 120, 30);
  int short_count = 0;
  for (const auto& l : wide_short) {
    if (l.find("CHART ") != std::string::npos) {
      ++short_count;
    }
  }
  CHECK(short_count == 1);
  CHECK(join_lines(wide_short).find("DETAIL") != std::string::npos);
  CHECK(line_widths_ok(wide_short, 120));
}

TEST_CASE("watch render: compact detail trims low priority fields with ellipsis") {
  std::vector<Conn> conns;
  conns.push_back(make_live_client("ga-client-a"));
  conns.push_back(make_live_client("ga-client-b"));
  const auto lines = render(conns, 120, 30, 0, 0, 0, false, false, true);
  CHECK(line_widths_ok(lines, 120));
  REQUIRE(lines.size() == 30);
  int detail_top = -1;
  int footer = -1;
  for (int i = 0; i < static_cast<int>(lines.size()); ++i) {
    if (lines[static_cast<std::size_t>(i)].find("DETAIL") !=
        std::string::npos) {
      detail_top = i;
    }
    if (lines[static_cast<std::size_t>(i)].find(
            "120x30  redraw 300ms  data 2000ms") != std::string::npos) {
      footer = i;
    }
  }
  REQUIRE(detail_top >= 0);
  REQUIRE(footer > detail_top);
  CHECK(footer - detail_top == 6);
  std::string detail_all;
  for (int i = detail_top; i < footer; ++i) {
    detail_all += lines[static_cast<std::size_t>(i)];
    detail_all += '\n';
  }
  CHECK(detail_all.find("RELAY") != std::string::npos);
  CHECK(detail_all.find("TCP") != std::string::npos);
  CHECK(detail_all.find("CARRIER") != std::string::npos);
  CHECK(detail_all.find("flows 3/96") != std::string::npos);
  CHECK(detail_all.find("expired 40") != std::string::npos);
  // RELAY 先隐藏新增的低优先级字段, 再隐藏 bindfail/sendfail; 既有核心字段
  // expired 保持可见. 被隐藏组末尾一个空格后显示字面量 ...
  CHECK(detail_all.find("evict") == std::string::npos);
  CHECK(detail_all.find("dnsdrop") == std::string::npos);
  CHECK(detail_all.find("bindfail") == std::string::npos);
  CHECK(detail_all.find("sendfail") == std::string::npos);
  CHECK(detail_all.find(" ...") != std::string::npos);
  std::size_t dots = 0;
  std::size_t pos = 0;
  while ((pos = detail_all.find("...", pos)) != std::string::npos) {
    ++dots;
    pos += 3;
  }
  CHECK(dots == 1);
}

TEST_CASE("watch render: detail hides entirely when more than 20 percent trimmed") {
  std::vector<Conn> conns;
  conns.push_back(make_huge_client("ga-huge-a"));
  conns.push_back(make_huge_client("ga-huge-b"));
  const auto lines = render(conns, 120, 30, 0, 0, 0, false, false, true);
  CHECK(line_widths_ok(lines, 120));
  REQUIRE(lines.size() == 30);
  const std::string all = join_lines(lines);
  CHECK(all.find("DETAIL") == std::string::npos);
  int chart_top = -1;
  for (int i = 0; i < static_cast<int>(lines.size()); ++i) {
    if (lines[static_cast<std::size_t>(i)].find("CHART ") !=
        std::string::npos) {
      chart_top = i;
    }
  }
  REQUIRE(chart_top >= 0);
  CHECK(lines[29].find("120x30  redraw 300ms  data 2000ms") !=
        std::string::npos);
  // DETAIL 隐藏后 CHART 吃掉全部剩余 15 行.
  CHECK(29 - chart_top == 15);
}

TEST_CASE("watch render: overview scrollbar caps at 4 and relaxes when clean") {
  std::vector<Conn> five_live;
  for (int i = 0; i < 5; ++i) {
    five_live.push_back(make_live_client("cli-" + std::to_string(i + 1)));
  }
  const auto lines =
      render(five_live, 120, 30, 2, 0, 0, false, false, true);
  CHECK(line_widths_ok(lines, 120));
  REQUIRE(lines.size() == 30);
  CHECK(lines[1].find("1-4/5") != std::string::npos);
  // 滑块替换右边框字符: 窗口 1-4 时滑块在前 3 行, 第 4 行是轨道.
  CHECK(lines[4].find("█") != std::string::npos);
  CHECK(lines[5].find("█") != std::string::npos);
  CHECK(lines[6].find("█") != std::string::npos);
  CHECK(lines[7].find("█") == std::string::npos);
  // DETAIL 有隐藏字段时不能触发 OVERVIEW 放宽.
  const std::string all = join_lines(lines);
  CHECK(all.find("DETAIL") != std::string::npos);
  CHECK(all.find(" ...") != std::string::npos);

  const auto moved =
      render(five_live, 120, 30, 4, 0, 0, false, false, true);
  CHECK(moved[1].find("2-5/5") != std::string::npos);
  CHECK(moved[4].find("█") == std::string::npos);
  CHECK(moved[5].find("█") != std::string::npos);
  CHECK(moved[7].find("█") != std::string::npos);

  // ASCII 回退: 滑块为 #, 轨道为 |, 仍只替换右边框.
  const auto ascii =
      render(five_live, 120, 30, 2, 0, 0, false, false, false);
  REQUIRE(ascii[4].size() == 120);
  CHECK(ascii[4][118] == '#');
  CHECK(ascii[7][118] == '|');

  // 5 实例且 DETAIL 无隐藏字段: 放宽到 5 行, 不显示滚动条.
  std::vector<Conn> five_small;
  for (int i = 0; i < 5; ++i) {
    five_small.push_back(make_client("cli-" + std::to_string(i + 1)));
  }
  const auto wide =
      render(five_small, 140, 30, 1, 0, 0, false, false, true);
  CHECK(line_widths_ok(wide, 140));
  REQUIRE(wide.size() == 30);
  CHECK(wide[1].find("1-4/5") == std::string::npos);
  CHECK(wide[10].find("FOCUS") != std::string::npos);
  std::string overview;
  for (int i = 4; i <= 8; ++i) {
    overview += wide[static_cast<std::size_t>(i)];
    overview += '\n';
  }
  CHECK(overview.find("cli-5") != std::string::npos);
  int detail_top = -1;
  int footer = -1;
  for (int i = 0; i < static_cast<int>(wide.size()); ++i) {
    if (wide[static_cast<std::size_t>(i)].find("DETAIL") !=
        std::string::npos) {
      detail_top = i;
    }
    if (wide[static_cast<std::size_t>(i)].find(
            "140x30  redraw 300ms  data 2000ms") != std::string::npos) {
      footer = i;
    }
  }
  REQUIRE(detail_top >= 0);
  REQUIRE(footer > detail_top);
  CHECK(footer - detail_top == 6);
  std::string detail_all;
  for (int i = detail_top; i < footer; ++i) {
    detail_all += wide[static_cast<std::size_t>(i)];
    detail_all += '\n';
  }
  CHECK(detail_all.find("...") == std::string::npos);

  // 放宽后仍封顶 12 个实例.
  std::vector<Conn> thirteen;
  for (int i = 0; i < 13; ++i) {
    thirteen.push_back(make_client("cli-" + std::to_string(i + 1)));
  }
  const auto capped =
      render(thirteen, 120, 50, 0, 0, 0, false, false, true);
  CHECK(line_widths_ok(capped, 120));
  REQUIRE(capped.size() == 50);
  CHECK(capped[1].find("1-12/13") != std::string::npos);
}

TEST_CASE("watch render: chart minimum height has priority over detail") {
  std::vector<Conn> four;
  for (int i = 0; i < 4; ++i) {
    four.push_back(make_client("cli-" + std::to_string(i + 1)));
  }
  const auto tight = render(four, 120, 18, 0, 0, 0, false, false, false);
  REQUIRE(tight.size() == 18);
  const std::string tight_all = join_lines(tight);
  CHECK(tight_all.find("DETAIL") == std::string::npos);
  CHECK(tight_all.find("CHART ") == std::string::npos);
  CHECK(tight[17].find("120x18  redraw 300ms  data 2000ms") !=
        std::string::npos);
  bool blank_row = true;
  for (const char ch : tight[16]) {
    if (ch != ' ') {
      blank_row = false;
      break;
    }
  }
  CHECK(blank_row);

  // 剩 11 行: CHART 占满 11 行, DETAIL 让位.
  const auto mid = render(four, 120, 28, 0, 0, 0, false, false, true);
  REQUIRE(mid.size() == 28);
  const std::string mid_all = join_lines(mid);
  CHECK(mid_all.find("DETAIL") == std::string::npos);
  int chart_top = -1;
  for (int i = 0; i < static_cast<int>(mid.size()); ++i) {
    if (mid[static_cast<std::size_t>(i)].find("CHART ") !=
        std::string::npos) {
      chart_top = i;
    }
  }
  REQUIRE(chart_top >= 0);
  CHECK(mid[27].find("120x28  redraw 300ms  data 2000ms") !=
        std::string::npos);
  CHECK(27 - chart_top == 11);
}

TEST_CASE("watch render: terminal too small height is dynamic") {
  std::vector<Conn> conns;
  conns.push_back(make_client("cli-a"));
  conns.push_back(make_client("cli-b"));
  const auto tiny = render(conns, 120, 13, 0, 0, 0, false, false, false);
  REQUIRE(tiny.size() == 1);
  CHECK(tiny[0].find("terminal too small") != std::string::npos);
  const auto min_ok = render(conns, 120, 14, 0, 0, 0, false, false, true);
  CHECK(line_widths_ok(min_ok, 120));
  REQUIRE(min_ok.size() == 14);
  const std::string all = join_lines(min_ok);
  CHECK(all.find("terminal too small") == std::string::npos);
  CHECK(all.find("OVERVIEW") != std::string::npos);
  CHECK(all.find("FOCUS") != std::string::npos);
  CHECK(all.find("CHART ") == std::string::npos);
  CHECK(all.find("DETAIL") == std::string::npos);
  CHECK(min_ok[1].find("1-1/2") != std::string::npos);
  CHECK(min_ok[13].find("120x14  redraw 300ms  data 2000ms") !=
        std::string::npos);
}

TEST_CASE("watch render: disconnected and waiting instances render safely") {
  std::vector<Conn> conns;
  for (int i = 0; i < 4; ++i) {
    Conn c;
    c.name = i == 0 ? "srv-multi" : "cli-" + std::to_string(i);
    c.have = false;
    c.fd = i == 1 ? 7 : -1;
    if (i == 0) {
      c.err = "connect /tmp/ga-watch-demo/srv-multi/monitor.sock: "
              "No such file or directory";
    }
    conns.push_back(std::move(c));
  }
  for (const auto& dims : std::vector<std::pair<int, int>>{
           {118, 40}, {90, 34}, {74, 24}, {64, 18}}) {
    const auto lines = render(conns, dims.first, dims.second);
    REQUIRE(static_cast<int>(lines.size()) == dims.second);
    CHECK(line_widths_ok(lines, dims.first));
    const std::string all = join_lines(lines);
    CHECK(all.find("OVERVIEW") != std::string::npos);
    CHECK(all.find("waiting for snapshot") != std::string::npos);
    CHECK(all.find("wait") != std::string::npos);
    CHECK(all.find("down") != std::string::npos);
  }
  const auto once = ga::watch::render_once_lines(conns);
  CHECK(once.size() == 6);
  const std::string text = join_lines(once);
  CHECK(text.find("disconnected") != std::string::npos);
  CHECK(text.find("waiting for snapshot") != std::string::npos);
}

TEST_CASE("watch render: TCP budget displays effective capped rate everywhere") {
  Conn c = make_client("cli-cap");
  c.snap.slots[0].link_rate_bps = 20e6;
  c.snap.slots[0].tcp_budget_bps = 5e6;
  for (auto& cs : c.history[0]) {
    cs.tcp_mbps = 5.0;
  }
  const auto lines = render({c}, 118, 60, 0, 0, 1);
  const std::string* tcp_bud = find_line(lines, "TCP bud");
  REQUIRE(tcp_bud != nullptr);
  CHECK(tcp_bud->find("5.00 Mbps") != std::string::npos);
  CHECK(tcp_bud->find("25%") != std::string::npos);
  CHECK(join_lines(lines).find("TCP bud 5.00 5.00 5.00") != std::string::npos);

  const std::string once = join_lines(ga::watch::render_once_lines({c}));
  CHECK(once.find("tcp_bud 5.00 Mbps") != std::string::npos);
  CHECK(once.find("5.00M") != std::string::npos);
}

TEST_CASE("watch render: link usage and demand fields reach once and detail") {
  Conn c = make_client("cli-budget");
  SlotSnapshot& s = c.snap.slots[0];
  s.critical_recent_bps = 750'000.0;
  s.tcp_recent_bps = 3'250'000.0;
  s.stream_demand_bps = 2'500'000.0;
  const std::string once = join_lines(ga::watch::render_once_lines({c}));
  CHECK(once.find("crit_tx 750.00 Kbps") != std::string::npos);
  CHECK(once.find("tcp_wire 3.25 Mbps") != std::string::npos);
  CHECK(once.find("udp_demand 2.50 Mbps") != std::string::npos);
  for (const int cols : {118, 130, 160, 220}) {
    const auto lines = render({c}, cols, 60);
    CHECK(line_widths_ok(lines, cols));
    const std::string all = join_lines(lines);
    CHECK(all.find("DETAIL") != std::string::npos);
    CHECK(all.find("crit_tx 750K") != std::string::npos);
    CHECK(all.find("tcp_wire 3.25M") != std::string::npos);
    CHECK(all.find("udp_demand 2.50M") != std::string::npos);
  }
}

TEST_CASE("watch render: HBLOSS uses heartbeat loss, not TCP floss") {
  std::vector<Conn> conns;
  conns.push_back(make_client("cli-game"));
  conns[0].snap.slots[0].floss_pct = 12.5;
  conns[0].snap.slots[0].hbloss_pct = 4.5;
  conns[0].snap.slots[0].floss_scale = 0.75;
  const auto lines = render(conns, 118, 40);
  const std::string all = join_lines(lines);
  CHECK(all.find("HBLOSS 4.5%") != std::string::npos);
  // floss 是 [link]/DETAIL 的独立字段, 不改变 HBLOSS 列口径.
  CHECK(all.find("floss 12.5%") != std::string::npos);
}

TEST_CASE("watch render: TCP keepalive enable counters reach once and detail") {
  Conn c = make_client("cli-ka");
  SlotSnapshot& s = c.snap.slots[0];
  s.tcp_ka_ok = 3;
  s.tcp_ka_fail = 1;
  s.socks_ka_ok = 2;
  s.socks_ka_fail = 0;
  const std::string once = join_lines(ga::watch::render_once_lines({c}));
  CHECK(once.find("ka 3/1") != std::string::npos);
  for (const int cols : {118, 130, 160, 220}) {
    const auto lines = render({c}, cols, 60);
    CHECK(line_widths_ok(lines, cols));
    const std::string all = join_lines(lines);
    CHECK(all.find("DETAIL") != std::string::npos);
    CHECK(all.find("ka 3/1") != std::string::npos);
    CHECK(all.find("ka 2/0") != std::string::npos);
  }
}

TEST_CASE("watch render: once shows floss only when TCP is enabled") {
  Conn c = make_client("cli-game");
  c.snap.slots[0].tcp_max = 96;
  c.snap.slots[0].floss_pct = 12.5;
  c.snap.slots[0].hbloss_pct = 3.5;
  const std::string all = join_lines(ga::watch::render_once_lines({c}));
  CHECK(all.find("HBLOSS") != std::string::npos);
  CHECK(all.find("hbloss 3.5%") != std::string::npos);
  CHECK(all.find("floss 12.5%") != std::string::npos);

  c.snap.slots[0].tcp_max = 0;
  c.snap.slots[0].floss_pct = -1.0;
  const std::string no_tcp = join_lines(ga::watch::render_once_lines({c}));
  CHECK(no_tcp.find("floss") == std::string::npos);
  CHECK(no_tcp.find("HBLOSS") != std::string::npos);
}

TEST_CASE("watch render: once shows cpu/mem and recent-average uses log-ms") {
  Conn c = make_client("cli-game");
  const std::string once = join_lines(ga::watch::render_once_lines({c}));
  CHECK(once.find("cpu 12.3%") != std::string::npos);
  CHECK(once.find("mem 128.5M") != std::string::npos);

  const std::string avg = join_lines(ga::watch::render_once_lines({c}, true));
  CHECK(avg.find("cpu 9.8%") != std::string::npos);
  CHECK(avg.find("mem 125.0M") != std::string::npos);

  c.snap.header.cpu_pct = -1.0;
  c.snap.header.rss_bytes = 0;
  const std::string unknown = join_lines(ga::watch::render_once_lines({c}));
  CHECK(unknown.find("cpu -") != std::string::npos);
  CHECK(unknown.find("mem -") != std::string::npos);
}

TEST_CASE("watch render: once text renderer still reports both ends") {
  std::vector<Conn> conns;
  conns.push_back(make_server_multi("srv-multi"));
  conns.push_back(make_client("cli-game"));
  const auto lines = ga::watch::render_once_lines(conns);
  const std::string all = join_lines(lines);
  CHECK(all.find("GA WATCH once") != std::string::npos);
  CHECK(all.find("GA WATCH once (recent-average)") == std::string::npos);
  CHECK(all.find("srv-multi") != std::string::npos);
  CHECK(all.find("cli-game") != std::string::npos);
  CHECK(all.find("relay flows 3/96") != std::string::npos);
  CHECK(all.find("tcp open 4") != std::string::npos);
  CHECK(all.find("jit 3.5 ms") != std::string::npos);
  CHECK(all.find("rtt 12ms  mdev 4.3ms") != std::string::npos);

  const auto avg_lines = ga::watch::render_once_lines(conns, true);
  const std::string avg = join_lines(avg_lines);
  CHECK(avg.find("GA WATCH once (recent-average)") != std::string::npos);
  CHECK(avg.find("jit 3.5 ms") != std::string::npos);
  CHECK(avg.find("rtt 11ms  mdev 4.6ms") != std::string::npos);
  CHECK(avg.find("1.50M") != std::string::npos);
  CHECK(avg.find("7.50M") != std::string::npos);
}

TEST_CASE("watch render: unknown jitter renders dash, zero renders 0.0ms") {
  std::vector<Conn> conns;
  conns.push_back(make_client("cli-game"));
  conns[0].snap.slots[0].rtt_jitter_ms = -1.0;

  const std::string detail =
      join_lines(render(conns, 118, 40, 0, 0, 0, false, false, true));
  CHECK(detail.find("jit -") != std::string::npos);
  CHECK(detail.find("jit 0.0ms") == std::string::npos);
  const std::string ascii =
      join_lines(render(conns, 118, 40, 0, 0, 0, false, false, false));
  CHECK(ascii.find("jit -") != std::string::npos);
  const std::string once =
      join_lines(ga::watch::render_once_lines(conns));
  CHECK(once.find("jit -") != std::string::npos);

  // 0.0 是合法零抖动, 不能被当成未知吞掉.
  conns[0].snap.slots[0].rtt_jitter_ms = 0.0;
  const std::string zero =
      join_lines(render(conns, 118, 40, 0, 0, 0, false, false, true));
  CHECK(zero.find("jit 0.0ms") != std::string::npos);
  const std::string once_zero =
      join_lines(ga::watch::render_once_lines(conns));
  CHECK(once_zero.find("jit 0.00 ms") != std::string::npos);
}
