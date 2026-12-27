#include "tunnel/link_metrics.h"

#include <algorithm>
#include <cmath>
#include <cstdint>

#include "wire/block_link.h"

namespace ga::tunnel {

// 对账比例反推交付块数. 反馈里带的是累计交付数, LayeredSender 只把比例留在
// observed() 里, 所以这里乘回去取整 — 仅用于显示, 不参与任何决策.
std::uint64_t delivered_of(std::uint64_t total, double loss) {
  if (total == 0) {
    return 0;
  }
  return static_cast<std::uint64_t>(static_cast<double>(total) * (1.0 - loss) +
                                    0.5);
}

void RttMdev::configure(int window_ms) {
  window_ns_ =
      static_cast<std::int64_t>(window_ms > 0 ? window_ms : 10000) * 1'000'000;
  reset();
}

void RttMdev::reset() {
  head_ = 0;
  count_ = 0;
}

void RttMdev::add(std::int64_t now_ns, std::int64_t rtt_ns) {
  if (rtt_ns <= 0) {
    return;
  }
  ring_[head_] = Sample{now_ns, rtt_ns};
  head_ = (head_ + 1) % kMax;
  if (count_ < kMax) {
    ++count_;
  }
}

bool RttMdev::mdev_ms(std::int64_t now_ns, double* out_ms) const {
  if (out_ms == nullptr) {
    return false;
  }
  double sum = 0.0;
  double sum2 = 0.0;
  int n = 0;
  for (int i = 0; i < count_; ++i) {
    const Sample& s = ring_[i];
    if (s.ns > now_ns || now_ns - s.ns > window_ns_) {
      continue;
    }
    const double ms = static_cast<double>(s.rtt_ns) / 1e6;
    sum += ms;
    sum2 += ms * ms;
    ++n;
  }
  if (n < 2) {
    return false;
  }
  const double mean = sum / static_cast<double>(n);
  double var = sum2 / static_cast<double>(n) - mean * mean;
  if (var < 0.0) {
    var = 0.0;
  }
  *out_ms = std::sqrt(var);
  return true;
}

LossRatio strict_packet_loss(std::uint64_t sealed, std::uint64_t delivered,
                             std::uint64_t expected, std::uint64_t erased,
                             std::uint64_t n) {
  // 交付数超过封块数只可能是对端重启后的旧反馈, 夹住即可.
  const std::uint64_t whole = sealed > delivered ? sealed - delivered : 0;
  const std::uint64_t lost = erased + n * whole;
  const std::uint64_t total = expected + n * whole;
  LossRatio r;
  r.known = total > 0;
  if (r.known) {
    r.value = static_cast<double>(lost) / static_cast<double>(total);
  }
  return r;
}

// 方向性底层数据帧丢包. 对端在 PING/PONG 里带回它累计收到的数据帧数,
// 本端拿自己的 tx_frames 对账: p = 1 - Δpeer_rx / Δown_tx.
void PeerFrameLoss::report(std::int64_t ns, std::uint64_t peer_rx,
                           std::uint64_t own_tx) {
  ring_[head_] = Report{ns, peer_rx, own_tx};
  head_ = (head_ + 1) % kMax;
  if (count_ < kMax) {
    ++count_;
  }
}

bool PeerFrameLoss::loss(double* out) const {
  if (count_ < 2) {
    return false;
  }
  const Report& cur = ring_[(head_ + kMax - 1) % kMax];
  const Report& old = ring_[count_ == kMax ? head_ : 0];
  if (cur.ns - old.ns < 2'000'000'000LL) {
    return false;  // 至少 2 秒, 避免 1 秒窗口的量化误差
  }
  if (cur.peer_rx <= old.peer_rx || cur.own_tx <= old.own_tx) {
    return false;  // 乱序回报或没有新帧
  }
  const std::uint64_t got = cur.peer_rx - old.peer_rx;
  const std::uint64_t sent = cur.own_tx - old.own_tx;
  if (sent < 16) {
    return false;
  }
  double p = 1.0 - static_cast<double>(got) / static_cast<double>(sent);
  if (p < 0.0) {
    p = 0.0;
  }
  if (p > 0.50) {
    // 实测丢失率封顶 50%: 极端丢包/测量异常时不能让 p 顶到 100%. 真正
    // 贴标签的比例还要再乘 kRetxScale.
    p = 0.50;
  }
  *out = p;
  return true;
}

// 心跳丢包: 周期 PING 的发送数与 PONG 回收数对账. 最近发出的一发可能还在
// 路上, 从分母里扣掉 — 1Hz 纯探测直通下不扣的话, 空载链路会长期显示 1/N
// 的假丢包.
LossRatio probe_loss(std::uint64_t sent, std::uint64_t pong) {
  LossRatio r;
  if (sent == 0) {
    return r;
  }
  const std::uint64_t settled = sent - 1;
  if (settled == 0) {
    return r;
  }
  const std::uint64_t ok = pong < settled ? pong : settled;
  r.known = true;
  r.value = static_cast<double>(settled - ok) / static_cast<double>(settled);
  return r;
}

// 线速换算: bytes / dt → Mbps (8 bit/byte). 时间戳取实际采样间隔, 面板被
// 事件推迟时不会把速率算高.
double ip_mbps(std::uint64_t bytes, std::int64_t dt_ns) {
  if (dt_ns <= 0) {
    return 0.0;
  }
  return static_cast<double>(bytes) * 8.0e9 /
         (static_cast<double>(dt_ns) * 1e6);
}

// 把发送侧观测, 心跳对账和日志窗口填进 LinkMetrics. 服务端与客户端共用
// 这一份, 免得两边各写一遍后口径漂移. tx 可以为空 (直通模式): 那三个块层
// 指标没有口径, 但心跳丢包照样有 — 它不吃块层, 每发一发 PING 就能对一次账.
void update_link_metrics(ga::wire::LayeredSender* tx, LinkWindow* win,
                         std::uint64_t pings_sent, std::uint64_t pongs_seen,
                         double rtt_ms, std::uint64_t tx_ip_bytes,
                         std::uint64_t rx_ip_bytes, std::int64_t now_ns,
                         LinkMetrics* m) {
  std::uint64_t sealed = 0;
  std::uint64_t delivered = 0;
  std::uint64_t crit_exp = 0;
  std::uint64_t crit_era = 0;
  std::uint64_t n = 0;
  if (tx != nullptr) {
    const auto& cr = tx->critical().stats();
    const auto& obs = tx->observed();
    if (tx->adaptive()) {
      const auto& st = tx->stream().stats();
      sealed = cr.blocks + st.blocks;
      delivered = obs.crit_delivered + delivered_of(st.blocks, obs.stream_loss);
      crit_exp = static_cast<std::uint64_t>(obs.crit_expected) +
                 static_cast<std::uint64_t>(obs.stream_expected);
      crit_era = static_cast<std::uint64_t>(obs.crit_erased) +
                 static_cast<std::uint64_t>(obs.stream_erased);
      // adaptive 的块 n 随批次变化; 用平均片数近似"整块全丢"补回口径.
      const std::uint64_t shards = cr.crit_shards + st.shards;
      n = sealed > 0
              ? std::max<std::uint64_t>((shards + sealed / 2) / sealed, 1)
              : 1;
    } else {
      sealed = cr.blocks;
      delivered = obs.crit_delivered;
      crit_exp = obs.crit_expected;
      crit_era = obs.crit_erased;
      const auto& ccfg = tx->critical().config();
      n = static_cast<std::uint64_t>(ccfg.k) +
          static_cast<std::uint64_t>(ccfg.m);
    }
  }
  win->sample(sealed, delivered, crit_exp, crit_era, pings_sent, pongs_seen,
              rtt_ms, tx_ip_bytes, rx_ip_bytes, now_ns);
  m->rtt_10s_ms = win->rtt_avg();

  // 瞬时线速用最近两个采样点算, 供 watch 快照; 日志的 up/down 用下面
  // 窗口平均. 时间戳取实际单调时钟, 面板被事件推迟时速率不会被算高.
  if (win->has_prev()) {
    const auto& cur = win->current();
    const auto& prev = win->prev();
    const std::int64_t dt_ns = cur.t_ns - prev.t_ns;
    if (dt_ns > 0) {
      m->tx_mbps = ip_mbps(cur.tx_bytes - prev.tx_bytes, dt_ns);
      m->rx_mbps = ip_mbps(cur.rx_bytes - prev.rx_bytes, dt_ns);
    }
  }

  if (!win->has_span()) {
    return;
  }
  const auto& cur = win->current();
  const auto& base = win->base();
  const std::int64_t dt_win_ns = cur.t_ns - base.t_ns;
  if (dt_win_ns > 0) {
    m->tx_avg_mbps = ip_mbps(cur.tx_bytes - base.tx_bytes, dt_win_ns);
    m->rx_avg_mbps = ip_mbps(cur.rx_bytes - base.rx_bytes, dt_win_ns);
  }
  const std::uint64_t ds = cur.sealed - base.sealed;
  std::uint64_t dd = cur.delivered - base.delivered;
  const std::uint64_t de = cur.raw_exp - base.raw_exp;
  const std::uint64_t dr = cur.raw_era - base.raw_era;
  if (dd > ds) {
    dd = ds;
  }
  if (ds >= 5) {
    m->closs_10s_known = true;
    m->closs_10s =
        100.0 * static_cast<double>(ds - dd) / static_cast<double>(ds);
  }
  if (de >= 20) {
    m->rloss_10s_known = true;
    m->rloss_10s = 100.0 * static_cast<double>(dr) / static_cast<double>(de);
  }
  const LossRatio pw = strict_packet_loss(ds, dd, de, dr, n);
  if (ds >= 5 && pw.known) {
    m->ploss_10s_known = true;
    m->ploss_10s = pw.value * 100.0;
  }
  const std::uint64_t dpi = cur.ping_sent - base.ping_sent;
  const std::uint64_t dpo = cur.ping_pong - base.ping_pong;
  // 1Hz 纯探测直通下默认 10 秒窗口约 10 发, 少于 5 发的窗口失去统计意义 (丢 1
  // 发就是 20%); 整形/中继/TCP 的 10Hz PING 会攒到约 100 发.
  if (dpi >= 5) {
    const LossRatio hp = probe_loss(dpi, dpo);
    if (hp.known) {
      m->hbloss_10s_known = true;
      m->hbloss_10s = hp.value * 100.0;
    }
  }
}

bool rtt_is_fresh(std::int64_t now_ns, std::int64_t last_pong_ns) {
  return last_pong_ns >= 0 && now_ns - last_pong_ns <= kRttStaleNs;
}

}  // namespace ga::tunnel
