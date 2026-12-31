#include "tunnel/link_metrics.h"

#include <algorithm>
#include <cmath>
#include <cstdint>

#include "wire/block_link.h"

namespace ga::tunnel {

void LinkWindow::configure(int sample_ms, int log_ms) {
  const int per = sample_ms > 0 ? sample_ms : 2000;
  const int window = log_ms > 0 ? log_ms : 10000;
  span_ = (window + per / 2) / per;
  if (span_ < 1) {
    span_ = 1;
  }
  if (span_ > kMax - 1) {
    span_ = kMax - 1;
  }
}

void LinkWindow::sample(const Sample& sample) {
  ring_[head_] = sample;
  head_ = (head_ + 1) % kMax;
  if (count_ < kMax) {
    ++count_;
  }
}

bool LinkWindow::has_span() const { return count_ > span_; }

const LinkWindow::Sample& LinkWindow::current() const {
  return ring_[(head_ + kMax - 1) % kMax];
}

const LinkWindow::Sample& LinkWindow::prev() const {
  return ring_[(head_ + kMax - 2) % kMax];
}

bool LinkWindow::has_prev() const { return count_ >= 2; }

const LinkWindow::Sample& LinkWindow::base() const {
  return ring_[(head_ + kMax - 1 - span_) % kMax];
}

double LinkWindow::rtt_avg() const {
  double sum = 0.0;
  int n = 0;
  for (int i = 0; i < span_ && i < count_; ++i) {
    const auto& s = ring_[(head_ + kMax - 1 - i) % kMax];
    if (s.rtt_ms >= 0.0) {
      sum += s.rtt_ms;
      ++n;
    }
  }
  return n > 0 ? sum / static_cast<double>(n) : -1.0;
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

// 方向性底层数据帧丢包. 对端在 PING/PONG 里带回它累计收到的数据帧数,
// 本端拿自己的 tx_frames 对账: p = 1 - Δpeer_rx / Δown_tx.
void PeerFrameLoss::report(std::int64_t ns, std::uint64_t peer_rx,
                           std::uint64_t own_tx) {
  if (count_ != 0) {
    const Report& prev = ring_[(head_ + kMax - 1) % kMax];
    if (ns < prev.ns || peer_rx < prev.peer_rx || own_tx < prev.own_tx) {
      return;
    }
  }
  ring_[head_] = Report{ns, peer_rx, own_tx};
  head_ = (head_ + 1) % kMax;
  if (count_ < kMax) {
    ++count_;
  }
  if (last_sample_.ns >= 0 && peer_rx == last_sample_.peer_rx &&
      own_tx == last_sample_.own_tx) {
    return;
  }
  for (int i = 1; i < count_; ++i) {
    const Report& old = ring_[(head_ + kMax - 1 - i) % kMax];
    if (ns - old.ns > kMaxSampleAgeNs) {
      break;
    }
    if (ns - old.ns >= 2'000'000'000LL && own_tx - old.own_tx >= 16) {
      const auto got = static_cast<double>(peer_rx - old.peer_rx);
      const auto sent = static_cast<double>(own_tx - old.own_tx);
      sample_loss_ = std::max(0.0, 1.0 - got / sent);
      last_sample_ = {ns, peer_rx, own_tx};
      break;
    }
  }
}

bool PeerFrameLoss::loss(std::int64_t now_ns, double* out) const {
  if (out == nullptr || last_sample_.ns < 0 || now_ns < last_sample_.ns ||
      now_ns - last_sample_.ns > kMaxSampleAgeNs) {
    return false;
  }
  *out = sample_loss_;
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
  m->closs_10s_known = false;
  m->rloss_10s_known = false;
  m->ploss_10s_known = false;
  m->hbloss_10s_known = false;
  LinkWindow::Sample sample;
  if (tx != nullptr) {
    const auto& obs = tx->observed();
    sample.settled = obs.critical_settled + obs.stream_settled;
    sample.delivered = obs.crit_delivered + obs.stream_delivered;
    sample.raw_exp = obs.crit_expected + obs.stream_expected;
    sample.raw_era = obs.crit_erased + obs.stream_erased;
    sample.sent_shards = obs.sent_shards;
    sample.lost_shards = obs.lost_shards;
    sample.feedback_skipped = obs.feedback_skipped;
  }
  sample.ping_sent = pings_sent;
  sample.ping_pong = pongs_seen;
  sample.rtt_ms = rtt_ms;
  sample.tx_bytes = tx_ip_bytes;
  sample.rx_bytes = rx_ip_bytes;
  sample.t_ns = now_ns;
  win->sample(sample);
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
  const std::uint64_t ds = cur.settled - base.settled;
  const std::uint64_t dd = cur.delivered - base.delivered;
  const std::uint64_t de = cur.raw_exp - base.raw_exp;
  const std::uint64_t dr = cur.raw_era - base.raw_era;
  const bool aligned = cur.feedback_skipped == base.feedback_skipped;
  if (aligned && ds >= 5) {
    m->closs_10s_known = true;
    m->closs_10s =
        100.0 * static_cast<double>(ds - dd) / static_cast<double>(ds);
  }
  if (aligned && de >= 20) {
    m->rloss_10s_known = true;
    m->rloss_10s = 100.0 * static_cast<double>(dr) / static_cast<double>(de);
  }
  const std::uint64_t sent = cur.sent_shards - base.sent_shards;
  const std::uint64_t lost = cur.lost_shards - base.lost_shards;
  if (aligned && sent >= 20) {
    m->ploss_10s_known = true;
    m->ploss_10s =
        100.0 * static_cast<double>(lost) / static_cast<double>(sent);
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
