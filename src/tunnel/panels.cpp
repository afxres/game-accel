#include "tunnel/panels.h"

#include <cstdio>
#include <cstring>

#include "tools/format.h"

namespace ga::tunnel {

// 面板字段缩写 (日志全英文, 靠缩写压宽度; 对照表见 web/glossary.json 与
// web/glossary.html): rx 收包 dlv 交付 tx 发帧 bad 畸形 gso GRO 拆 loss 丢包
// (pre-FEC) amp 倍率 red 冗余 blkmiss 对账失块 crit 关键 blk 出块 shard 片 fb
// 反馈 mchg 改 m rxblk 回向收到块 lost 丢块 auth 认证失败 simdrop 模拟丢片
// assoc 关联 flows 流 up/down 上行/下行 noflow 无流 unresolved 解析失败
// txfail/sendfail 发送失败 hold 流攒批 gap 流间隔 retx 被标成重传的帧 retxB
// 这些帧的载荷字节 dup 收到的不推进高水位的段
//
// 用户真正要的那块面板: 丢包率, FEC 倍率, 以及"倍率为什么是这个值".
// 全部取自累计计数器与平滑后的观测, 没有一个数是本地猜的瞬时值.
void print_block_panel(const char* who, double elapsed_s,
                       ga::wire::LayeredSender* tx, ga::wire::BlockReceiver* rx,
                       const LinkSim& sim, std::int64_t tns) {
  const auto& st = tx->stream().stats();
  const auto& cr = tx->critical().stats();
  const auto& snap = tx->stream().snapshot(tns);
  const auto& obs = tx->observed();
  const auto& rs = rx->stats();
  // 两类合计的实际发片字节 / 封块载荷字节.
  const std::uint64_t payload_bytes = st.payload + cr.payload;
  const std::uint64_t wire_bytes = tx->sent_wire_bytes();
  const double amp = payload_bytes > 0 ? static_cast<double>(wire_bytes) /
                                             static_cast<double>(payload_bytes)
                                       : 0.0;
  const std::uint8_t k = tx->stream().target_k();
  const std::uint8_t m = tx->stream().parity();
  // 关键类的档位与上限是两个数, 必须分开打: m=0/3 表示"上限够用, 现在不需要
  // 副本", 而 m=3/3 表示"已经在满档跑". 只看一个数会把这两种状态读成一样.
  const auto& ctl = tx->critical_ctl();
  const std::uint8_t cm = tx->critical().parity();

  // 优先显示连续流估计. adaptive 只有关键类观测时用关键类估计, 没有样本则写
  // n/a.
  char loss_str[32];
  if (obs.stream_expected > 0 || obs.stream_settled > 0) {
    std::snprintf(loss_str, sizeof(loss_str), "%5.2f%%",
                  snap.pre_fec_loss_slow * 100.0);
  } else if (tx->adaptive() && ctl.have_sample()) {
    std::snprintf(loss_str, sizeof(loss_str), "%5.2f%%",
                  ctl.loss_estimate() * 100.0);
  } else {
    std::snprintf(loss_str, sizeof(loss_str), "  n/a ");
  }

  // 两行面板的前缀必须等宽: 第一行带耗时, 第二行只补空格. 别手写空格数 —
  // 耗时过 999.9s 后 %5.1f 会变成 6 列, 手写的第二行立刻错位.
  char head1[64];
  char head2[64];
  std::snprintf(head1, sizeof(head1), "[%s FEC %5.1fs]", who, elapsed_s);
  std::snprintf(head2, sizeof(head2), "[%s FEC", who);
  const std::size_t head_used = std::strlen(head2);
  const std::size_t head_width = std::strlen(head1);
  if (head_width > head_used + 1 && head_width < sizeof(head2)) {
    std::memset(head2 + head_used, ' ', head_width - head_used - 1);
    head2[head_width - 1] = ']';
    head2[head_width] = '\0';
  }
  std::printf(
      "%s loss %s  amp %.2fx  red m=%u/%u (%.0f%%)  crit m=%u/%u  "
      "dlv %llu/%llu (blkmiss %5.2f%%)  crit %llu/%llu  hold %.2fms / gap "
      "%.2fms  ilv %u/%u  crit_gap %.1fms\n",
      head1, loss_str, amp, static_cast<unsigned>(m), static_cast<unsigned>(k),
      k > 0 ? 100.0 * static_cast<double>(m) / static_cast<double>(k) : 0.0,
      static_cast<unsigned>(cm), static_cast<unsigned>(ctl.max_parity()),
      static_cast<unsigned long long>(obs.stream_delivered),
      static_cast<unsigned long long>(obs.stream_settled),
      obs.stream_loss * 100.0,
      static_cast<unsigned long long>(obs.crit_delivered),
      static_cast<unsigned long long>(obs.critical_settled),
      static_cast<double>(tx->stream().hold_limit_ns()) / 1e6,
      static_cast<double>(st.gap_ns) / 1e6,
      static_cast<unsigned>(tx->active_interleave()),
      static_cast<unsigned>(tx->interleave_max()),
      static_cast<double>(tx->critical().config().parity_gap_ns) / 1e6);
  // mchg 是两类的改档次数; rxm 是最近成功解码的下行块声明的校验片数.
  const auto& ps = tx->pace_stats();
  const std::uint64_t cfg_clamped =
      st.config_clamped + cr.config_clamped + rs.config_clamped;
  char pace_buf[24];
  ga::fmt::bitrate(ps.rate_bps / 1e6, pace_buf, sizeof(pace_buf));
  std::printf(
      "%s blk %llu / %llu shard  fb %llu (mchg %llu+%llu)  rxm %u/%u  "
      "rxblk %llu (lost %llu)  auth %llu  simdrop %llu/%llu (%.1f%%)  "
      "pace %s q %llu drop %llu/%llu bko %llu  clamp %llu",
      head2, static_cast<unsigned long long>(st.blocks + cr.blocks),
      static_cast<unsigned long long>(st.shards + cr.shards),
      static_cast<unsigned long long>(obs.feedback_received),
      static_cast<unsigned long long>(st.parity_changes),
      static_cast<unsigned long long>(cr.parity_changes + ctl.changes()),
      static_cast<unsigned>(rs.peer_m_stream),
      static_cast<unsigned>(rs.peer_m_crit),
      static_cast<unsigned long long>(rs.rx_blocks_ok),
      static_cast<unsigned long long>(rs.rx_blocks_lost),
      static_cast<unsigned long long>(rs.rx_auth_fail),
      static_cast<unsigned long long>(sim.dropped),
      static_cast<unsigned long long>(sim.offered),
      sim.offered > 0 ? 100.0 * static_cast<double>(sim.dropped) /
                            static_cast<double>(sim.offered)
                      : 0.0,
      pace_buf, static_cast<unsigned long long>(ps.queued_bytes),
      static_cast<unsigned long long>(ps.dropped_stream),
      static_cast<unsigned long long>(ps.dropped_critical),
      static_cast<unsigned long long>(ps.backed_off),
      static_cast<unsigned long long>(cfg_clamped));
  if (obs.feedback_skipped > 0) {
    std::printf("  fbskip %llu",
                static_cast<unsigned long long>(obs.feedback_skipped));
  }
  if (tx->stream_fec_cap_changes() > 0) {
    std::printf("  capchg %llu",
                static_cast<unsigned long long>(tx->stream_fec_cap_changes()));
  }
  if (tx->interleave_changes() > 0) {
    std::printf("  ilvchg %llu",
                static_cast<unsigned long long>(tx->interleave_changes()));
  }
  std::putchar('\n');
  std::fflush(stdout);
}

// 线缆层单独一行. 和块面板分开打印: 块面板只在"块/片有变化"时才刷,
// 而链路卡死时恰恰是块数不再变化的时候 — 把线缆计数绑在块面板上,
// 正好会在最需要它的那一刻沉默.
void print_cable_panel(const char* who, const ga::net::Cable& cable,
                       const LinkMetrics& m, bool client_side) {
  // UDP 没有 raw socket 这一层, "收包/畸形/GRO 拆"三个数在那边恒为 0.
  // 打出来只会让人以为"一个包都没到", 所以按线缆类型分两种口径.
  if (cable.kind() == ga::net::CableKind::kFakeTcp) {
    std::printf(
        "[%s CABLE] rx %llu  dlv %llu  tx %llu  txfail %llu  bad %llu  gso "
        "%llu",
        who, static_cast<unsigned long long>(cable.rx_packets()),
        static_cast<unsigned long long>(cable.rx_frames()),
        static_cast<unsigned long long>(cable.tx_frames()),
        static_cast<unsigned long long>(cable.tx_failed()),
        static_cast<unsigned long long>(cable.rx_malformed()),
        static_cast<unsigned long long>(cable.rx_gro_split()));
  } else {
    std::printf("[%s CABLE] dlv %llu  tx %llu  txfail %llu  trunc %llu", who,
                static_cast<unsigned long long>(cable.rx_frames()),
                static_cast<unsigned long long>(cable.tx_frames()),
                static_cast<unsigned long long>(cable.tx_failed()),
                static_cast<unsigned long long>(cable.rx_truncated()));
  }
  // 上行 = 客户端→服务端, 下行 = 服务端→客户端; 服务端面板的 tx/rx 与客户端
  // 相反, 所以按角色映射, 两个面板看到的方向一致. 日志用日志窗口平均值.
  const double up_mbps = client_side ? m.tx_avg_mbps : m.rx_avg_mbps;
  const double down_mbps = client_side ? m.rx_avg_mbps : m.tx_avg_mbps;
  char up_rate[24];
  char down_rate[24];
  ga::fmt::bitrate(up_mbps, up_rate, sizeof(up_rate));
  ga::fmt::bitrate(down_mbps, down_rate, sizeof(down_rate));
  std::printf("  up %s  down %s", up_rate, down_rate);
  char up_vol[24];
  char down_vol[24];
  ga::fmt::bytes(client_side ? cable.tx_ip_bytes() : cable.rx_ip_bytes(),
                 up_vol, sizeof(up_vol));
  ga::fmt::bytes(client_side ? cable.rx_ip_bytes() : cable.tx_ip_bytes(),
                 down_vol, sizeof(down_vol));
  std::printf("  vol %s/%s", up_vol, down_vol);
  // 延迟和丢包放在同一条"链路健康"行里, log_ms 周期必打 (块面板只在计数
  // 变化时刷, 链路卡死时反而沉默). 所有平均值都按日志窗口 (--log-ms) 统计;
  // 没有样本写 -:
  //   closs 已结算块的 FEC 残损 (两类合计)
  //   rloss 对端见过的块的片级缺失
  //   ploss 实际发片丢失率 (含整块全丢)
  //   hbloss 心跳丢包 (PING/PONG 对账; 直通模式下前三个没有口径, 看这个)
  // rtt 只打日志窗口平均值; 瞬时与窗口明细在 `ga watch`.
  // mdev 是同一日志窗口内所有 PONG 样本的 RTT 标准差 (体感延迟近似).
  char rtt[32];
  ga::fmt::rtt_ms(m.rtt_ms, m.rtt_10s_ms, rtt, sizeof(rtt));
  char mdev[32];
  if (m.rtt_mdev_ms >= 0.0) {
    std::snprintf(mdev, sizeof(mdev), "%.2fms", m.rtt_mdev_ms);
  } else {
    std::snprintf(mdev, sizeof(mdev), "-");
  }
  std::printf("  rtt %s  mdev %s", rtt, mdev);
  char closs[48];
  char rloss[48];
  char ploss[48];
  char hbloss[48];
  ga::fmt::pct(m.closs_10s_known, m.closs_10s, closs, sizeof(closs));
  ga::fmt::pct(m.rloss_10s_known, m.rloss_10s, rloss, sizeof(rloss));
  ga::fmt::pct(m.ploss_10s_known, m.ploss_10s, ploss, sizeof(ploss));
  ga::fmt::pct(m.hbloss_10s_known, m.hbloss_10s, hbloss, sizeof(hbloss));
  std::printf("  closs %s  rloss %s  ploss %s  hbloss %s", closs, rloss, ploss,
              hbloss);
  // 模拟重传只在真的发生过时出现. tx_retx 与对端的 rx_dups 应当接近相等
  // (差值就是重传那一帧自己又丢了); 差得远说明标签位置或高水位逻辑有问题.
  if (cable.tx_retx() != 0 || cable.rx_dups() != 0) {
    std::printf("  retx %llu  retxB %llu  dup %llu",
                static_cast<unsigned long long>(cable.tx_retx()),
                static_cast<unsigned long long>(cable.tx_retx_bytes()),
                static_cast<unsigned long long>(cable.rx_dups()));
  }
  std::printf("\n");
  std::fflush(stdout);
}

void print_proc_panel(const char* who, double cpu_pct,
                      std::uint64_t rss_bytes) {
  char mem[32];
  if (rss_bytes == 0) {
    std::snprintf(mem, sizeof(mem), "-");
  } else {
    ga::fmt::bytes(rss_bytes, mem, sizeof(mem));
  }
  if (cpu_pct >= 0.0) {
    std::printf("[%s PROC] cpu %.1f%%  mem %s\n", who, cpu_pct, mem);
  } else {
    std::printf("[%s PROC] cpu -  mem %s\n", who, mem);
  }
  std::fflush(stdout);
}

// 共享预算自己的面板: `g` 只在 `[tcp]` 出现, `pace` 只在 `[FEC]` 出现, 且
// 两者命名与单位不同, "这条路径探测到多少, 分给谁"没有一个统一的家. 这行只
// 在确实有消费方 (FEC/直通中继整形或 --tcp) 时打印, 避免纯探测/回显的直通
// 模式每拍输出一条永远停在初始值的 4 Mbps.
void print_link_panel(const char* who, const ga::wire::LinkBudget& budget,
                      std::int64_t now_ns, const ga::wire::PaceStats* pace,
                      bool show_floss) {
  const ga::wire::LinkBudgetStats s = budget.stats(now_ns);
  char rtt_base[32] = "-";
  char thr[32] = "-";
  char jit[32] = "-";
  if (s.have_rtt) {
    std::snprintf(rtt_base, sizeof(rtt_base), "%.2fms", s.rtt_base_ms);
    std::snprintf(thr, sizeof(thr), "%.2fms", s.rtt_threshold_ms);
  }
  // jit 需要两个连续合格 RTT 样本才建立, 不跟 have_rtt 同步.
  if (s.rtt_jitter_ms >= 0.0) {
    std::snprintf(jit, sizeof(jit), "%.2fms", s.rtt_jitter_ms);
  }
  char floss_buf[32] = "";
  if (show_floss) {
    char floss[24] = "-";
    if (s.floss >= 0.0) {
      std::snprintf(floss, sizeof(floss), "%.1f%%", s.floss * 100.0);
    }
    std::snprintf(floss_buf, sizeof(floss_buf), "  floss %s", floss);
  }
  const std::int64_t paused_ms = (s.paused_remaining_ns + 999'999) / 1'000'000;
  const std::int64_t cong_ms = (s.congested_remaining_ns + 999'999) / 1'000'000;
  char rate_buf[24];
  char udp_cap_buf[24];
  char udp_tx_buf[24];
  char crit_tx_buf[24];
  char tcp_wire_buf[24];
  char udp_demand_buf[24];
  char tcp_buf[24];
  ga::fmt::bitrate(s.rate_bps / 1e6, rate_buf, sizeof(rate_buf));
  ga::fmt::bitrate(s.udp_cap_bps / 1e6, udp_cap_buf, sizeof(udp_cap_buf));
  ga::fmt::bitrate(s.udp_recent_bps / 1e6, udp_tx_buf, sizeof(udp_tx_buf));
  ga::fmt::bitrate(s.critical_recent_bps / 1e6, crit_tx_buf,
                   sizeof(crit_tx_buf));
  ga::fmt::bitrate(s.tcp_recent_bps / 1e6, tcp_wire_buf, sizeof(tcp_wire_buf));
  ga::fmt::bitrate(s.stream_demand_bps / 1e6, udp_demand_buf,
                   sizeof(udp_demand_buf));
  ga::fmt::bitrate(s.tcp_budget_bps / 1e6, tcp_buf, sizeof(tcp_buf));
  char drop_buf[64] = "";
  if (pace != nullptr) {
    std::snprintf(drop_buf, sizeof(drop_buf), "  drop %llu/%llu",
                  static_cast<unsigned long long>(pace->dropped_stream),
                  static_cast<unsigned long long>(pace->dropped_critical));
  }
  std::printf(
      "[%s][link] rate %s  bo %llu  rtt_base %s  thr %s  jit %s  "
      "udp_cap %s  udp_tx %s  crit_tx %s  tcp_wire %s  udp_demand %s  "
      "tcp %s%s  paused %lldms  cong %lldms%s\n",
      who, rate_buf, static_cast<unsigned long long>(s.backed_off), rtt_base,
      thr, jit, udp_cap_buf, udp_tx_buf, crit_tx_buf, tcp_wire_buf,
      udp_demand_buf, tcp_buf, floss_buf, static_cast<long long>(paused_ms),
      static_cast<long long>(cong_ms), drop_buf);
  std::fflush(stdout);
}

void print_tcp_panel(const char* who,
                     const ga::proxy::TcpStreamManager::Stats& s,
                     std::size_t active, int max_streams, double rate_kbps,
                     std::uint64_t backoffs, double global_kbps,
                     std::size_t window_bytes) {
  char rate_buf[24];
  char global_buf[24];
  ga::fmt::bitrate(rate_kbps / 1000.0, rate_buf, sizeof(rate_buf));
  ga::fmt::bitrate(global_kbps / 1000.0, global_buf, sizeof(global_buf));
  std::printf(
      "[%s][tcp] streams %zu/%d  tx %llu  rx %llu  open %llu  fail %llu  "
      "timeout %llu  connfail %llu  resfail %llu  full %llu  idle %llu  "
      "retx %llu/%llu  "
      "ack %llu  rst %llu/%llu  unk %llu  bad %llu  txsfail %llu  fderr %llu  "
      "thr %llu  rate %s  bo %llu  g %s  win %zu  fast %llu  "
      "wlim %llu  ka %llu/%llu\n",
      who, active, max_streams,
      static_cast<unsigned long long>(s.tx_data_bytes),
      static_cast<unsigned long long>(s.rx_data_bytes),
      static_cast<unsigned long long>(s.open_ok),
      static_cast<unsigned long long>(s.open_fail),
      static_cast<unsigned long long>(s.open_timeout),
      static_cast<unsigned long long>(s.connect_fail),
      static_cast<unsigned long long>(s.resolve_fail),
      static_cast<unsigned long long>(s.rejected_full),
      static_cast<unsigned long long>(s.idle_close),
      static_cast<unsigned long long>(s.retx_frames),
      static_cast<unsigned long long>(s.retx_bytes),
      static_cast<unsigned long long>(s.acks_sent),
      static_cast<unsigned long long>(s.reset_sent),
      static_cast<unsigned long long>(s.reset_recv),
      static_cast<unsigned long long>(s.unknown_stream),
      static_cast<unsigned long long>(s.bad_frames),
      static_cast<unsigned long long>(s.send_fail),
      static_cast<unsigned long long>(s.fd_errors),
      static_cast<unsigned long long>(s.throttle_waits), rate_buf,
      static_cast<unsigned long long>(backoffs), global_buf, window_bytes,
      static_cast<unsigned long long>(s.fast_retx),
      static_cast<unsigned long long>(s.window_limited),
      static_cast<unsigned long long>(s.keepalive_ok),
      static_cast<unsigned long long>(s.keepalive_fail));
  std::fflush(stdout);
}

}  // namespace ga::tunnel
