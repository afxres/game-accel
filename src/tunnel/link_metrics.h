#pragma once

#include <cstdint>

namespace ga::wire {
class LayeredSender;
}

namespace ga::tunnel {

// 对账比例反推交付块数. 反馈里带的是累计交付数, LayeredSender 只把比例留在
// observed() 里, 所以这里乘回去取整 — 仅用于显示, 不参与任何决策.
std::uint64_t delivered_of(std::uint64_t total, double loss);

// 链路健康指标: 瞬时值给 watch 快照, 日志只用窗口平均 (窗口长度 = log_ms).
struct LinkMetrics {
  double rtt_ms = -1.0;      // 最近一次 PING/PONG (快照用)
  double rtt_10s_ms = -1.0;  // 最近一个日志窗口的平均 (日志用)
  bool closs_10s_known =
      false;  // 块层残余丢包 (post-FEC, 日志窗口; adaptive 为两类合计)
  double closs_10s = 0.0;
  bool rloss_10s_known =
      false;  // 块层片级丢包 (pre-FEC, 日志窗口; adaptive 为两类合计)
  double rloss_10s = 0.0;
  // 严格全量外层包丢失率: 在片级擦除的基础上, 把"整块一片都没到"的块按 n 片
  // 补回分子和分母. 接收侧看不见那些块, 只有发送侧知道自己封过多少块.
  bool ploss_10s_known = false;
  double ploss_10s = 0.0;
  // 心跳丢包 (PING/PONG 对账, 日志窗口). 直通模式没有块层, 这是唯一能看见
  // 线缆丢包的观测; 纯探测/回显 1Hz 或整形/中继/TCP 10Hz 采样下窗口样本数随
  // log_ms 缩放, 分辨率有限.
  bool hbloss_10s_known = false;
  double hbloss_10s = 0.0;
  // 本端最近一个采样周期的线速 (Mbps), 按底层 IP 包字节算 (含 IP/传输层头),
  // 给 watch 快照使用. 由面板按角色映射成"上行/下行": 客户端 tx=up, 服务端
  // rx=up.
  double tx_mbps = 0.0;
  double rx_mbps = 0.0;
  // 最近一个日志窗口的平均线速 (Mbps), 日志面板的 up/down 用这一组.
  double tx_avg_mbps = 0.0;
  double rx_avg_mbps = 0.0;
  // 最近一个日志窗口 (--log-ms) 内所有 PONG 样本的 RTT 标准差 (ms),
  // 至少 2 个样本才有值; 体感延迟近似, 供 [CABLE] / --once 展示.
  double rtt_mdev_ms = -1.0;
  // 对端经 PING/PONG 报来的本端观测摘要, -1 表示尚未收到或已过期.
  double peer_ploss_pct = -1.0;
  double peer_closs_pct = -1.0;
  double peer_hbloss_pct = -1.0;
};

// 日志窗口滑动窗口: 采样按 stats_ms 节拍, 窗口按 log_ms 长度. span 是
// log_ms 折算的采样间隔数 (默认 10s / 2s = 5), 用 span 个采样前的值做差分,
// 所以平均口径跟随 --log-ms 而不是写死 10 秒.
class LinkWindow {
 private:
  struct Sample {
    std::uint64_t sealed = 0;
    std::uint64_t delivered = 0;
    std::uint64_t raw_exp = 0;
    std::uint64_t raw_era = 0;
    std::uint64_t ping_sent = 0;
    std::uint64_t ping_pong = 0;
    double rtt_ms = -1.0;
    std::uint64_t tx_bytes = 0;
    std::uint64_t rx_bytes = 0;
    std::int64_t t_ns = 0;
  };

 public:
  void configure(int sample_ms, int log_ms) {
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

  void sample(std::uint64_t sealed, std::uint64_t delivered,
              std::uint64_t raw_exp, std::uint64_t raw_era,
              std::uint64_t ping_sent, std::uint64_t ping_pong, double rtt_ms,
              std::uint64_t tx_bytes, std::uint64_t rx_bytes,
              std::int64_t now_ns) {
    ring_[head_] = Sample{sealed,    delivered, raw_exp,  raw_era,  ping_sent,
                          ping_pong, rtt_ms,    tx_bytes, rx_bytes, now_ns};
    head_ = (head_ + 1) % kMax;
    if (count_ < kMax) {
      ++count_;
    }
  }

  bool has_span() const { return count_ > span_; }
  const Sample& current() const { return ring_[(head_ + kMax - 1) % kMax]; }
  const Sample& prev() const { return ring_[(head_ + kMax - 2) % kMax]; }
  bool has_prev() const { return count_ >= 2; }
  const Sample& base() const {
    return ring_[(head_ + kMax - 1 - span_) % kMax];
  }

  double rtt_avg() const {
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

 private:
  // log_ms 上限 60000 / sample_ms 下限 100 = 600 个采样, 留一倍余量.
  static constexpr int kMax = 1024;
  Sample ring_[kMax]{};
  int head_ = 0;
  int count_ = 0;
  int span_ = 5;
};

// 最近 log_ms 窗口内 RTT 的标准差 (体感延迟近似). 按每个 PONG 样本入环,
// 只统计 [now - window, now] 内的样本; 至少 2 个样本才发布.
class RttMdev {
 public:
  void configure(int window_ms);
  void reset();
  void add(std::int64_t now_ns, std::int64_t rtt_ns);
  bool mdev_ms(std::int64_t now_ns, double* out_ms) const;

 private:
  struct Sample {
    std::int64_t ns = 0;
    std::int64_t rtt_ns = 0;
  };
  // log_ms 上限 60000 / PING 100ms = 600 个样本, 留一倍余量.
  static constexpr int kMax = 1024;
  Sample ring_[kMax]{};
  int head_ = 0;
  int count_ = 0;
  std::int64_t window_ns_ = 10'000'000'000;
};

// 严格全量外层包丢失率. 接收侧的片级计数器看不见"一片都没到"的块, 所以除了
// 它报回来的缺片, 还要用发送侧的封块数和对端的交付数对账, 把整块全丢的 n 片
// 补回分子和分母. 只有发送侧能算这个数: 它知道自己封过多少块.
struct LossRatio {
  bool known = false;
  double value = 0.0;  // 0.0 .. 1.0
};

LossRatio strict_packet_loss(std::uint64_t sealed, std::uint64_t delivered,
                             std::uint64_t expected, std::uint64_t erased,
                             std::uint64_t n);

// 方向性底层数据帧丢包. 对端在 PING/PONG 里带回它累计收到的数据帧数,
// 本端拿自己的 tx_frames 对账: p = 1 - Δpeer_rx / Δown_tx.
struct PeerFrameLoss {
  struct Report {
    std::int64_t ns = 0;
    std::uint64_t peer_rx = 0;
    std::uint64_t own_tx = 0;
  };
  static constexpr int kMax = 128;
  Report ring_[kMax]{};
  int head_ = 0;
  int count_ = 0;

  void report(std::int64_t ns, std::uint64_t peer_rx, std::uint64_t own_tx);
  bool loss(double* out) const;
};

// 心跳丢包: 周期 PING 的发送数与 PONG 回收数对账.
LossRatio probe_loss(std::uint64_t sent, std::uint64_t pong);

// 线速换算: bytes / dt → Mbps (8 bit/byte).
double ip_mbps(std::uint64_t bytes, std::int64_t dt_ns);

// 把发送侧观测, 心跳对账和日志窗口填进 LinkMetrics.
void update_link_metrics(ga::wire::LayeredSender* tx, LinkWindow* win,
                         std::uint64_t pings_sent, std::uint64_t pongs_seen,
                         double rtt_ms, std::uint64_t tx_ip_bytes,
                         std::uint64_t rx_ip_bytes, std::int64_t now_ns,
                         LinkMetrics* m);

// RTT 过期: PING 每秒一次, 连续 5 次收不到 PONG 就认为没有可用的往返样本,
// 面板写 - 而不是一直挂着最后一次的旧值.
inline constexpr std::int64_t kRttStaleNs = 5'000'000'000;

bool rtt_is_fresh(std::int64_t now_ns, std::int64_t last_pong_ns);

}  // namespace ga::tunnel
