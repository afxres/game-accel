#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <span>
#include <vector>

// TCP 流代理的线上帧与双向可靠性状态. 纯函数/纯状态, 不碰 socket 与加密.
//
// 一条 TCP 连接 = 一个 stream_id. 每条流有两条独立方向: 各自用字节偏移 seq,
// 累计 ACK 只推进"已经写进本地 socket"的连续字节, 自然形成反压. 窗口可选
// (由发送端按速率/RTT 动态设定), ACK 带 SACK 区间让重传只补缺失段.
namespace ga::proxy::tcp {

inline constexpr std::uint8_t kFrameOpen = 1;
inline constexpr std::uint8_t kFrameOpenOk = 2;
inline constexpr std::uint8_t kFrameOpenErr = 3;
inline constexpr std::uint8_t kFrameData = 4;
inline constexpr std::uint8_t kFrameAck = 5;
inline constexpr std::uint8_t kFrameFin = 6;
inline constexpr std::uint8_t kFrameRst = 7;

// 单帧上限受两层共同约束: 记录层明文上限 1400; fakeTCP 通告 MSS 1448,
// 记录层封装 (外层头 + 内层头 + tag) 47 字节, 所以明文 1400 的线上总长是
// 1447, 正好装进一个伪 TCP 段. DATA 帧头 13 字节, 故 payload 上限 1387.
inline constexpr std::size_t kMaxChunk = 1387;
// 默认/最小发送窗口. 实际窗口由 TcpStreamManager 按共享速率和 RTT 动态设定,
// 但不会小于这个值; 接收端按 kMaxWindow 验收乱序段 (窗口不在线上通告).
inline constexpr std::size_t kSendWindow = 8192;
inline constexpr std::size_t kMaxWindow = 4 * 1024 * 1024;
inline constexpr std::size_t kMaxTargetLen = 512;
// 每条 ACK 最多带多少个 SACK 区间 (16 字节/区间); 超出只发前几个. 6 个在
// 高丢包下会漏报缺口, 发送端把已收到的段也重传, 放大成重传风暴.
inline constexpr std::size_t kMaxSackRanges = 32;

inline constexpr int64_t kMs = 1'000'000;
inline constexpr int64_t kDefaultRtoNs = 200 * kMs;
inline constexpr int64_t kMaxRtoNs = 4000 * kMs;
// 与主流 TCP 的 RTO 底线下限一致: 50ms 在排队/高吞吐场景下会被延迟 ACK
// 触发成批假重传, 整窗重发又让对端队列更长.
inline constexpr std::int64_t kMinRtoNs = 200 * kMs;
inline constexpr int64_t kOpenRetryNs = 500 * kMs;
inline constexpr int64_t kOpenTimeoutNs = 10'000 * kMs;
inline constexpr int64_t kConnectTimeoutNs = 8'000 * kMs;
inline constexpr int64_t kTombstoneNs = 10'000 * kMs;
inline constexpr int64_t kDefaultIdleNs = 20 * 60 * 1000 * kMs;

// 服务端容量上限默认值. 16 太小: 浏览器/启动器很容易同时打开几十条 TCP.
inline constexpr int kDefaultMaxStreams = 64;
inline constexpr int kHardMaxStreams = 1024;

struct SackRange {
  std::uint64_t start = 0;
  std::uint64_t end = 0;
};

struct Frame {
  std::uint8_t type = 0;
  std::uint32_t stream_id = 0;
  std::uint64_t seq = 0;
  std::uint8_t rep = 0;
  std::vector<std::uint8_t> payload;
  std::vector<std::uint8_t> target;  // OPEN 的目标信封 (ATYP|ADDR|PORT)
  std::vector<SackRange> sacks;      // 仅 ACK: 累计 ACK 之后的已收区间
};

// 编码结果写到 *out 并清空旧内容. 非法字段返回 false.
bool encode_frame(const Frame& f, std::vector<std::uint8_t>* out);
// 直接从调用方缓冲编 DATA 帧, 省掉每帧一次 Frame::payload 拷贝与堆分配.
bool encode_data_frame(std::uint32_t stream_id, std::uint64_t seq,
                       std::span<const std::uint8_t> payload,
                       std::vector<std::uint8_t>* out);
// 严格解析: 长度, 类型, stream_id 都必须合法; 畸形帧返回 false.
bool decode_frame(std::span<const std::uint8_t> in, Frame* out);

// 轻量重传引用: 只记 seq 与 FIN 标记, 发送时再按 seq 找未确认段, 避免
// 每次 RTO 把所有缺口段的载荷都拷进重传队列.
struct RetxId {
  std::uint64_t seq = 0;
  bool fin = false;
};

// 单方向发送状态: 已排队未确认的段, 累计 ACK, FIN 与重传计时.
struct SendState {
  std::uint64_t next_seq = 0;
  std::uint64_t acked_seq = 0;
  struct Segment {
    std::uint64_t seq = 0;
    std::vector<std::uint8_t> data;
    bool sacked = false;         // 对端已收到, 重传时跳过
    bool retx_queued = false;    // 已在发送器的重传队列里, 不重复排队
    bool retransmitted = false;  // 至少重传过一次 (Karn: 不再采样 RTT)
    bool rtt_sampled = false;
    std::int64_t sent_ns = -1;  // 首次发出的时刻 (仅用于 ACK RTT 采样)
  };
  std::deque<Segment> unacked;
  bool fin_queued = false;
  bool fin_acked = false;
  bool fin_retx_queued = false;
  std::uint64_t fin_seq = 0;
  std::int64_t next_retx_ns = 0;
  std::int64_t rto_ns = kDefaultRtoNs;
  std::int64_t base_rto_ns = kDefaultRtoNs;
  std::size_t window = kSendWindow;
  int dup_acks = 0;
  // 本次 on_ack 采到的数据面 RTT 样本 (0 = 本次没有可用样本). 只有未被
  // 重传过的段才采样 (Karn); 与 PING/PONG 的探活 RTT 分开, 后者可能绕开
  // 数据队列, 不能拿来定窗口和 RTO.
  std::int64_t rtt_sample_ns = 0;

  std::size_t in_flight() const {
    const std::uint64_t end = fin_queued ? fin_seq + 1 : next_seq;
    return static_cast<std::size_t>(end - acked_seq);
  }
  bool can_queue(std::size_t bytes) const {
    return !fin_queued && in_flight() + bytes <= window;
  }
  // 排队一段新数据并推进 next_seq; 调用方负责立即发送它.
  bool queue_data(std::span<const std::uint8_t> data);
  // 记录某段首次发出的时刻, 供 ACK 到达时计算数据面 RTT.
  void mark_data_sent(std::uint64_t seq, std::int64_t now_ns);
  void queue_fin();
  std::uint64_t max_ack() const { return fin_queued ? fin_seq + 1 : next_seq; }
  bool has_unacked() const {
    return !unacked.empty() || (fin_queued && !fin_acked);
  }
  bool done() const { return fin_queued && fin_acked; }
  // 返回 true = 收到有效的新 ACK (推进了 acked_seq). 旧/超界 ACK 忽略.
  // SACK 区间只标记已收段, 不推进累计 ACK.
  bool on_ack(std::uint64_t ack, std::int64_t now_ns,
              std::span<const SackRange> sacks = {});
  // 到点则推进退避并返回 true; 调用方生成重传帧.
  bool retransmit_due(std::int64_t now_ns);
  // 只取未确认且未被 SACK 覆盖, 也没在队列里的段与 FIN (选择重传),
  // 并按"已排队"标记避免同一段被多个 RTO/快速重传反复入队.
  void append_retransmit(std::vector<Frame>* out, std::uint32_t stream_id);
  // 与 append_retransmit 选出同样的集合, 但只产出轻量引用. max_count 非 0
  // 时最多取前 max_count 个, RTO 用它避免一次超时把整窗都倒出去.
  void append_retransmit_ids(std::vector<RetxId>* out,
                             std::size_t max_count = 0);
  // 按 seq 找未确认段 (unacked 按 seq 有序, 二分); 找不到返回 nullptr.
  const Segment* find_segment(std::uint64_t seq) const;
  // 队列里的帧已发出/被跳过: 清掉对应标记, 下次丢包还能重新入队.
  void mark_retx_sent(std::uint64_t seq, bool fin);
  // 该段是否仍需重传 (未 SACK 且仍在队列).
  bool retx_needed(std::uint64_t seq, bool fin) const;
  // 队列里的段若已被 SACK, 清标记并返回 false 让调用方直接跳过.
  bool discard_if_sacked(std::uint64_t seq, bool fin);
  void reset_timer(std::int64_t now_ns) {
    next_retx_ns = has_unacked() ? now_ns + rto_ns : 0;
  }
  void arm_timer(std::int64_t now_ns) {
    if (has_unacked() && next_retx_ns == 0) {
      next_retx_ns = now_ns + rto_ns;
    }
  }
};

// 单方向接收状态: 乱序段缓存 + 按序交付给本地 socket + 重复丢弃.
struct RecvState {
  std::uint64_t rcv_nxt = 0;
  std::map<std::uint64_t, std::vector<std::uint8_t>> segs;
  std::optional<std::uint64_t> fin_at;
  bool fin_applied = false;

  // accepted_new=true 表示确实是窗口内的新字节 (用于刷新"最近数据"时间).
  bool on_data(std::uint64_t seq, std::span<const std::uint8_t> payload,
               bool* accepted_new);
  bool on_fin(std::uint64_t seq, bool* accepted_new);
  bool fin_ready() const {
    return !fin_applied && fin_at.has_value() && rcv_nxt == *fin_at;
  }
  void apply_fin() {
    if (!fin_applied) {
      fin_applied = true;
      rcv_nxt += 1;  // FIN 占一个序号, 让 ACK 能区分"数据齐了"和"FIN 也到了"
    }
  }
  std::span<const std::uint8_t> head() const;
  void consume(std::size_t n);
  std::uint64_t ack() const { return rcv_nxt; }
  // 已收但尚未按序交付 (> = rcv_nxt) 的区间, 合并相邻段; 最多 max 个.
  void sack_ranges(std::size_t max, std::vector<SackRange>* out) const;
};

// "连续无数据超过阈值"的判定. 0 = 关闭超时.
bool idle_expired(std::int64_t now_ns, std::uint64_t last_data_ns,
                  std::int64_t idle_ns);
// 从一段 last_data 中挑选空闲最久的; 没有满足阈值的返回 false.
template <typename Iter, typename IdOf, typename LastOf>
bool pick_idle_victim(Iter begin, Iter end, IdOf id_of, LastOf last_of,
                      std::int64_t now_ns, std::int64_t idle_ns,
                      std::uint32_t* victim) {
  if (idle_ns <= 0 || victim == nullptr) {
    return false;
  }
  bool found = false;
  std::uint64_t oldest = 0;
  for (Iter it = begin; it != end; ++it) {
    const std::uint64_t last = last_of(*it);
    if (!idle_expired(now_ns, last, idle_ns)) {
      continue;
    }
    if (!found || last < oldest) {
      found = true;
      oldest = last;
      *victim = id_of(*it);
    }
  }
  return found;
}

}  // namespace ga::proxy::tcp
