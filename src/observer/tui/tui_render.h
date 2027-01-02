#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <string>
#include <string_view>
#include <vector>

#include "monitor/monitor.h"

namespace ga::tui {

constexpr int kMetricCount = 4;
constexpr int kDefaultRefreshMs = 500;
constexpr int kMinRefreshMs = 100;
constexpr int kMaxRefreshMs = 5000;
constexpr int kDefaultChartWindowS = 300;
constexpr int kMinChartWindowS = 10;
constexpr int kMaxChartWindowS = 600;

struct ChartSample {
  std::int64_t t_ns = 0;
  double link_mbps = 0.0;
  double tcp_mbps = 0.0;
  double udp_cap_mbps = 0.0;
  double up_mbps = 0.0;
  double down_mbps = 0.0;
  double rtt_ms = -1.0;
  double rtt_base_ms = -1.0;
  double rtt_thr_ms = -1.0;
  double ploss_pct = -1.0;
  double closs_pct = -1.0;
  double hbloss_pct = -1.0;
};

struct Conn {
  std::string path;  // ga-observer instance id
  std::string name;
  bool remote = false;
  int fd = -1;
  std::vector<std::uint8_t> buf;
  monitor::Snapshot snap;
  bool have = false;
  // daemon 的 build id 与本进程不同; 交互模式据此尝试 re-exec
  // 磁盘上的新二进制.
  bool build_mismatch = false;
  std::int64_t last_rx_ns = 0;
  std::string err;
  std::int64_t next_retry_ns = 0;
  std::array<std::deque<ChartSample>, monitor::kMaxWorkers> history;
};

// 按时间窗追加历史: 保留 (latest - window_ns, latest] 内的采样, 并在
// 窗口左缘之外最多留一个前驱样本供折线裁剪/插值.
void append_chart_sample(std::deque<ChartSample>* h, const ChartSample& cs,
                         std::int64_t window_ns);

// 方向统一按客户端视角: 上行 = 客户端→服务端, 下行 = 服务端→客户端.
inline double direction_up(const monitor::SnapshotHeader& h,
                           const monitor::SlotSnapshot& s) {
  if (static_cast<monitor::Role>(h.role) == monitor::Role::kClient) {
    return s.tx_mbps;
  }
  return s.rx_mbps;
}

inline double direction_down(const monitor::SnapshotHeader& h,
                             const monitor::SlotSnapshot& s) {
  if (static_cast<monitor::Role>(h.role) == monitor::Role::kClient) {
    return s.rx_mbps;
  }
  return s.tx_mbps;
}

struct Style {
  int fg = 0;
  bool bold = false;
};

struct Theme {
  bool color = true;
  int bg = 234;
  int panel = 236;
  int panel2 = 235;
  int header = 235;
  int border = 240;
  int muted = 244;
  int text = 252;
  int bright = 255;
  int accent = 45;
  int accent2 = 141;
  int good = 78;
  int warn = 220;
  int bad = 203;
  int blue = 75;
  int purple = 141;
  int sel_bg = 24;
  int grid = 238;
  int axis = 242;
};

struct Glyphs {
  const char* tl = "\xE2\x95\xAD";         // ╭
  const char* tr = "\xE2\x95\xAE";         // ╮
  const char* bl = "\xE2\x95\xB0";         // ╰
  const char* br = "\xE2\x95\xAF";         // ╯
  const char* h = "\xE2\x94\x80";          // ─
  const char* v = "\xE2\x94\x82";          // │
  const char* lt = "\xE2\x94\x9C";         // ├
  const char* rt = "\xE2\x94\xA4";         // ┤
  const char* dot = "\xE2\x97\x8F";        // ●
  const char* ring = "\xE2\x97\x8B";       // ○
  const char* arrow = "\xE2\x96\xB8";      // ▸
  const char* accent = "\xE2\x96\x8C";     // ▌
  const char* pause = "\xE2\x96\xA0";      // ■
  const char* bar_full = "\xE2\x96\x88";   // █
  const char* bar_empty = "\xE2\x96\x91";  // ░
  const char* partial[9] = {" ",
                            "\xE2\x96\x81",
                            "\xE2\x96\x82",
                            "\xE2\x96\x83",
                            "\xE2\x96\x84",
                            "\xE2\x96\x85",
                            "\xE2\x96\x86",
                            "\xE2\x96\x87",
                            "\xE2\x96\x88"};
  const char* guide = "\xE2\x94\x84";     // ┄
  const char* axis_v = "\xE2\x94\x82";    // │
  const char* bullet = "\xC2\xB7";        // ·
  const char* ellipsis = "\xE2\x80\xA6";  // three dots
  const char* pm = "\xC2\xB1";            // ± (jitter)
  const char* times = "\xC3\x97";         // × (loss discount)
  const char* sigma = "\xCF\x83";         // σ (long sigma)
  bool utf8 = true;
};

Glyphs make_glyphs(bool utf8);

struct RenderCtx {
  const std::vector<Conn>* conns = nullptr;
  std::size_t sel_inst = 0;
  std::size_t sel_worker = 0;
  int metric = 0;
  bool paused = false;
  int refresh_ms = kDefaultRefreshMs;
  std::int64_t chart_window_ns =
      static_cast<std::int64_t>(kDefaultChartWindowS) * 1'000'000'000LL;
  int cols = 80;
  int rows = 24;
  std::int64_t now = 0;
  Theme th;
  Glyphs gl;
};

// 显示宽度: UTF-8 码点数 (本面板所有字形均为单列宽).
int text_cols(std::string_view s);

// 选择 worker: preferred 活跃则保留, 否则回落到首个活跃 worker; 全部空闲时
// 保留 preferred (越界则 0).
std::size_t resolve_active_worker(
    const std::vector<monitor::SlotSnapshot>& slots, std::size_t preferred);

std::vector<std::string> render_tui(const RenderCtx& ctx);
std::vector<std::string> render_once_lines(const std::vector<Conn>& conns,
                                           bool recent_average = false);

}  // namespace ga::tui
