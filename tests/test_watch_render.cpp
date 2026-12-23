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
  s.loss_pct = 0.0;
  s.hbloss_pct = 0.0;
  s.rx_frames = 12345;
  s.tx_frames = 23456;
  s.relay_max = 64;
  s.relay_flows = 3;
  s.relay_pinned_max = 16;
  s.relay_pinned = 1;
  s.relay_up = 1000;
  s.relay_down = 2000;
  s.tcp_max = 64;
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
  return s;
}

void fill_history(Conn* c, std::size_t w, int n) {
  auto& h = c->history[w];
  for (int i = 0; i < n; ++i) {
    ChartSample cs;
    cs.t_ns = kNowNs - static_cast<std::int64_t>(n - i) * 500'000'000LL;
    cs.link_mbps = 20.0;
    cs.tcp_mbps = 18.0;
    cs.up_mbps = 2.0 + 0.05 * static_cast<double>(i);
    cs.down_mbps = 8.0 + 0.25 * static_cast<double>(i);
    cs.rtt_ms = 12.0;
    cs.loss_pct = 0.0;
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
  c.snap.header.start_ns = 0;
  c.snap.header.sampled_ns = kNowNs;
  c.snap.slots.resize(1);
  c.snap.slots[0] = make_active_slot();
  c.snap.slots[0].tx_mbps = 2.0;
  c.snap.slots[0].rx_mbps = 8.0;
  c.snap.slots[0].tcp_tx_mbps = 0.50;
  c.snap.slots[0].tcp_rx_mbps = 6.00;
  c.snap.slots[0].udp_tx_mbps = 1.50;
  c.snap.slots[0].udp_rx_mbps = 2.00;
  fill_history(&c, 0, 12);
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
  c.snap.header.start_ns = 0;
  c.snap.header.sampled_ns = kNowNs;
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
  c.snap.slots[0].tcp_max = 64;
  c.snap.slots[0].relay_flows = 3;
  c.snap.slots[0].relay_pinned = 1;
  c.snap.slots[1].tcp_active = 5;
  c.snap.slots[1].relay_flows = 2;
  c.snap.slots[1].relay_pinned = 0;
  c.snap.slots[3].tcp_active = 7;
  c.snap.slots[3].tcp_max = 64;
  c.snap.slots[3].relay_flows = 4;
  c.snap.slots[3].relay_max = 64;
  c.snap.slots[3].relay_pinned = 2;
  c.snap.slots[3].relay_pinned_max = 16;
  fill_history(&c, 0, 16);
  fill_history(&c, 3, 8);
  return c;
}

std::vector<std::string> render(const std::vector<Conn>& conns, int cols,
                                int rows, std::size_t sel_inst = 0,
                                std::size_t sel_worker = 0, int metric = 0,
                                bool paused = false, bool color = false,
                                bool utf8 = false) {
  RenderCtx ctx;
  ctx.conns = &conns;
  ctx.sel_inst = sel_inst;
  ctx.sel_worker = sel_worker;
  ctx.metric = metric;
  ctx.paused = paused;
  ctx.refresh_ms = 300;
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

const std::string* find_line(const std::vector<std::string>& lines,
                             const std::string& needle) {
  for (const auto& l : lines) {
    if (l.find(needle) != std::string::npos) {
      return &l;
    }
  }
  return nullptr;
}

}  // namespace

TEST_CASE("watch render: full 118x40 dashboard has aligned sections") {
  std::vector<Conn> conns;
  conns.push_back(make_server_multi("eq-srv-multi"));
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
  CHECK(all.find("118x40  refresh 300ms") != std::string::npos);
  // 宽屏: TRAFFIC 右列有四个分协议行, LINK BUDGET 为纯文字三行.
  for (const char* label : {"TCP TX", "TCP RX", "UDP TX", "UDP RX"}) {
    CHECK(all.find(label) != std::string::npos);
  }

  // OVERVIEW 表头列顺序与三组流计数.
  const std::string* head = find_line(lines, "INSTANCE");
  REQUIRE(head != nullptr);
  const std::size_t p_link = head->find("LINK");
  const std::size_t p_tcp = head->find("TCP");
  const std::size_t p_udp = head->find("UDP");
  const std::size_t p_pin = head->find("PIN");
  const std::size_t p_win = head->find("WIN");
  CHECK(p_link < p_tcp);
  CHECK(p_tcp < p_udp);
  CHECK(p_udp < p_pin);
  CHECK(p_pin < p_win);

  const std::string* srv = nullptr;
  for (const auto& l : lines) {
    if (l.find("eq-srv-multi") != std::string::npos &&
        l.find("3/4") != std::string::npos) {
      srv = &l;
      break;
    }
  }
  REQUIRE(srv != nullptr);
  CHECK(srv->find("10/64") != std::string::npos);
  CHECK(srv->find("3/64") != std::string::npos);
  CHECK(srv->find("1/16") != std::string::npos);
}

TEST_CASE("watch render: focus rates keep 2 decimals and right-align") {
  std::vector<Conn> conns;
  conns.push_back(make_server_multi("eq-srv-multi"));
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
  CHECK(cap_row->find("LINK BUDGET    loss 0.0%") != std::string::npos);
  const std::size_t cap_pos = cap->find("UDP cap");
  REQUIRE(cap_pos != std::string::npos);
  CHECK(cap->find('#', cap_pos) == std::string::npos);
  REQUIRE(find_line(lines, "121.50 Mbps") != nullptr);
  REQUIRE(find_line(lines, "500.00 Kbps") != nullptr);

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
  CHECK(b1 - b0 == 14);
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
  const std::string* c_hbloss = find_line(lines, "hbloss");
  const std::string* c_rtt = find_line(lines, "rtt ");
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
  CHECK(c_rtt->find(" blk ") != std::string::npos);
  CHECK(c_rtt->find(" pace ") != std::string::npos);
}

TEST_CASE("watch render: multi-worker selection and idle hint") {
  std::vector<Conn> conns;
  conns.push_back(make_server_multi("eq-srv-multi"));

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
  CHECK(last_all.find("TCP 7/64") != std::string::npos);
  CHECK(last_all.find("UDP 4/64") != std::string::npos);
  CHECK(last_all.find("PIN 2/16") != std::string::npos);
  CHECK(line_widths_ok(last, 118));
}

TEST_CASE("watch render: size breakpoints degrade deterministically") {
  std::vector<Conn> conns;
  conns.push_back(make_server_multi("eq-srv-multi"));
  conns.push_back(make_client("cli-game"));

  for (const int cols : {63, 64}) {
    const int rows = cols == 64 ? 17 : 24;
    const auto tiny = render(conns, cols, rows);
    REQUIRE(tiny.size() == 1);
    CHECK(ga::watch::text_cols(tiny[0]) == cols);
    CHECK(tiny[0].find("terminal too small") != std::string::npos);
  }

  const auto min_ok = render(conns, 64, 18);
  CHECK(join_lines(min_ok).find("terminal too small") == std::string::npos);
  CHECK(line_widths_ok(min_ok, 64));
  CHECK(min_ok.size() <= 18);
  // 最窄时只保留核心列, DETAIL 必然不显示.
  CHECK(join_lines(min_ok).find("DETAIL") == std::string::npos);

  // 宽度断点扫一遍: 所有输出行都必须恰好是 cols 列.
  for (const int cols : {64, 73, 74, 75, 83, 84, 85, 96, 103, 104, 107, 108,
                         109, 110, 118, 130}) {
    const auto lines = render(conns, cols, 40);
    CHECK(line_widths_ok(lines, cols));
    CHECK(lines.size() <= 40);
    const std::string all = join_lines(lines);
    if (cols >= 110) {
      CHECK(all.find("DETAIL") != std::string::npos);
    } else {
      CHECK(all.find("DETAIL") == std::string::npos);
    }
    // 顶栏时钟只在 >=76 列显示.
    const bool has_clock = lines[0].find(':') != std::string::npos;
    CHECK(has_clock == (cols >= 76));
    // CHART 右侧统计: >=108 才带 max.
    const std::string* chart = find_line(lines, "CHART");
    REQUIRE(chart != nullptr);
    CHECK((chart->find(" max ") != std::string::npos) == (cols >= 108));
    // OVERVIEW: >=104 保留全部列, <104 先收 WIN.
    const std::string* head = find_line(lines, "INSTANCE");
    REQUIRE(head != nullptr);
    CHECK((head->find("WIN") != std::string::npos) == (cols >= 104));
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

  // 高度断点: 矮终端隐藏 DETAIL, 高终端恢复.
  const auto short_t = render(conns, 118, 20);
  const auto tall_t = render(conns, 118, 40);
  CHECK(join_lines(short_t).find("DETAIL") == std::string::npos);
  CHECK(join_lines(tall_t).find("DETAIL") != std::string::npos);
  CHECK(line_widths_ok(short_t, 118));
  CHECK(short_t.size() <= 20);
}

TEST_CASE("watch render: ascii and color fallbacks") {
  std::vector<Conn> conns;
  conns.push_back(make_server_multi("eq-srv-multi"));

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
  CHECK(uni.find('\x1b') == std::string::npos);
  CHECK(line_widths_ok(utf8, 118));
}

TEST_CASE("watch render: disconnected and waiting instances render safely") {
  std::vector<Conn> conns;
  for (int i = 0; i < 4; ++i) {
    Conn c;
    c.name = i == 0 ? "eq-srv-multi" : "cli-" + std::to_string(i);
    c.have = false;
    c.fd = i == 1 ? 7 : -1;
    if (i == 0) {
      c.err = "connect /tmp/ga-watch-demo/eq-srv-multi/monitor.sock: "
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

TEST_CASE("watch render: once text renderer still reports both ends") {
  std::vector<Conn> conns;
  conns.push_back(make_server_multi("eq-srv-multi"));
  conns.push_back(make_client("cli-game"));
  const auto lines = ga::watch::render_once_lines(conns);
  const std::string all = join_lines(lines);
  CHECK(all.find("GA WATCH once") != std::string::npos);
  CHECK(all.find("eq-srv-multi") != std::string::npos);
  CHECK(all.find("cli-game") != std::string::npos);
  CHECK(all.find("relay flows 3/64 pin 1/16") != std::string::npos);
  CHECK(all.find("tcp open 4") != std::string::npos);
}
