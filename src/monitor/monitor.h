#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

// Local monitor snapshots shared by tunnel processes, `ga watch --once` and
// `ga-observer`.
//
// 线上只在同机 Unix socket 上传输, 内容是一条 JSON 行 (NDJSON). 协议版本和
// build id 都做严格校验: 两端必须来自同一次构建, 不做跨版本兼容.
namespace ga::monitor {

constexpr std::uint32_t kMagic = 0x47415732u;  // "GAW2"
constexpr std::uint32_t kProtoVersion = 17;
constexpr std::size_t kMaxWorkers = 64;
constexpr std::size_t kBuildMax = 32;
constexpr std::size_t kMaxSnapshotJsonBytes = 1024 * 1024;

enum class Role : std::uint32_t {
  kClient = 0,
  kServer = 1,
};

struct SnapshotHeader {
  std::uint32_t magic = kMagic;
  std::uint32_t proto = kProtoVersion;
  std::uint32_t role = 0;     // Role
  std::uint32_t workers = 1;  // number of slots that follow
  std::uint32_t epoch = 0;    // bumps on every publish/clear
  std::int32_t pid = 0;
  std::uint32_t sample_ms = 0;  // daemon snapshot period min(stats-ms, log-ms)
  std::int64_t start_ns = 0;    // monotonic process start
  std::int64_t sampled_ns = 0;  // monotonic last publish
  // Wall clock timestamps for cross-host charts (same host uses sampled_ns).
  std::int64_t start_wall_ms = 0;
  std::int64_t sampled_wall_ms = 0;
  // Process-wide resources (100% CPU = one core); -1 / 0 means not sampled yet.
  double cpu_pct = -1.0;          // ~1s window, for live overview / --once
  double cpu_log_avg_pct = -1.0;  // --log-ms window average
  std::uint64_t rss_bytes = 0;    // current RSS, for live overview / --once
  std::uint64_t rss_log_avg_bytes = 0;  // --log-ms window average
  char build[kBuildMax] = {};  // GA_BUILD_ID: short commit @ ISO build time
  // Instance identity and local entry metadata for ga-observer.
  std::string instance;
  std::string peer;
  std::string socks5_bind;
  std::uint32_t tcp_enabled = 0;
  std::uint32_t socks5_port = 0;
  std::uint32_t listen_port = 0;
};

struct SlotSnapshot {
  std::uint64_t seq = 0;
  std::uint32_t active = 0;
  std::int64_t sampled_ns = 0;

  // Cable / link-health panel.
  std::uint32_t cable_kind = 0;  // 0 = udp, 1 = faketcp
  std::uint64_t rx_packets = 0;
  std::uint64_t rx_frames = 0;
  std::uint64_t tx_frames = 0;
  std::uint64_t tx_failed = 0;
  std::uint64_t rx_malformed = 0;
  std::uint64_t rx_gro_split = 0;
  std::uint64_t rx_truncated = 0;
  std::uint64_t tx_ip_bytes = 0;
  std::uint64_t rx_ip_bytes = 0;
  std::uint64_t cable_tx_retx = 0;
  std::uint64_t cable_tx_retx_bytes = 0;
  std::uint64_t cable_rx_dups = 0;
  double tx_mbps = 0.0;
  double rx_mbps = 0.0;
  double tx_avg_mbps = 0.0;
  double rx_avg_mbps = 0.0;
  double rtt_ms = -1.0;
  double rtt_10s_ms = -1.0;
  double closs_pct = -1.0;
  double rloss_pct = -1.0;
  double ploss_pct = -1.0;
  double hbloss_pct = -1.0;
  double peer_ploss_pct = -1.0;
  double peer_closs_pct = -1.0;
  double peer_hbloss_pct = -1.0;

  // Exit relay / local forward / socks5.
  std::uint32_t relay_flows = 0;
  std::uint32_t relay_max = 0;
  std::uint64_t relay_up = 0;
  std::uint64_t relay_down = 0;
  std::uint64_t relay_bad = 0;
  std::uint64_t relay_trunc = 0;
  std::uint64_t relay_unresolved = 0;
  std::uint64_t relay_sendfail = 0;
  std::uint64_t relay_bindfail = 0;
  std::uint64_t relay_expired = 0;
  // 流表满按 LRU 淘汰的流数; DNS 等待队列满丢弃的包数 (服务端).
  std::uint64_t relay_evicted = 0;
  std::uint64_t relay_dnsdrop = 0;
  // 回程写给本地入口 socket 失败次数 (客户端, SOCKS5 与静态映射共用).
  std::uint64_t relay_deliverfail = 0;
  std::uint64_t relay_maps = 0;
  std::uint64_t socks_assoc = 0;
  std::uint64_t socks_conns = 0;
  std::uint64_t socks_rejected = 0;
  std::uint64_t socks_ctlbad = 0;
  std::uint64_t socks_ka_ok = 0;
  std::uint64_t socks_ka_fail = 0;
  std::uint64_t relay_unknown = 0;
  std::uint64_t rx_outer_bad = 0;
  std::uint64_t tx_outer_pad = 0;
  std::uint64_t tcp_forward_maps = 0;
  std::uint64_t tcp_forward_accepted = 0;
  std::uint64_t tcp_forward_acceptfail = 0;

  // TCP stream proxy.
  std::uint32_t tcp_active = 0;
  std::uint32_t tcp_max = 0;
  std::uint32_t tcp_win = 0;
  std::uint64_t tcp_bo = 0;
  std::uint64_t tcp_accepted = 0;
  std::uint64_t tcp_open = 0;
  std::uint64_t tcp_fail = 0;
  std::uint64_t tcp_timeout = 0;
  std::uint64_t tcp_connfail = 0;
  // 出口目标域名解析失败 (含在 connfail 内).
  std::uint64_t tcp_resfail = 0;
  std::uint64_t tcp_full = 0;
  std::uint64_t tcp_idle = 0;
  std::uint64_t tcp_tx = 0;
  std::uint64_t tcp_rx = 0;
  std::uint64_t tcp_retx_frames = 0;
  std::uint64_t tcp_retx_bytes = 0;
  std::uint64_t tcp_ack = 0;
  std::uint64_t tcp_rst_sent = 0;
  std::uint64_t tcp_rst_recv = 0;
  std::uint64_t tcp_unk = 0;
  std::uint64_t tcp_bad = 0;
  std::uint64_t tcp_send_fail = 0;
  std::uint64_t tcp_fd_err = 0;
  std::uint64_t tcp_thr = 0;
  std::uint64_t tcp_fast = 0;
  std::uint64_t tcp_wlim = 0;
  // 真实 TCP 连接的内核 keepalive 开启成功/失败次数.
  std::uint64_t tcp_ka_ok = 0;
  std::uint64_t tcp_ka_fail = 0;

  // Shared LinkBudget snapshot.
  double link_rate_bps = 0.0;
  double udp_cap_bps = 0.0;
  // 三类实际出线字节 EWMA 与 stream 提供需求 EWMA.
  double udp_recent_bps = 0.0;
  double critical_recent_bps = 0.0;
  double tcp_recent_bps = 0.0;
  double stream_demand_bps = 0.0;
  // 当前 TCP 生效预算: 共享分配 * floss 折扣, 再受显式 --tcp-rate-kbps
  // 硬上限截断; 与 [tcp] rate / [link] tcp / watch 同一口径.
  double tcp_budget_bps = 0.0;
  double rtt_base_ms = -1.0;
  double rtt_thr_ms = -1.0;
  double rtt_jitter_ms = -1.0;
  double rtt_mdev_ms = -1.0;
  double rtt_mdev_avg_ms = -1.0;
  double rtt_long_sigma_ms = -1.0;
  double floss_pct = -1.0;
  double floss_scale = 1.0;
  std::uint64_t link_bo = 0;
  std::int64_t paused_ms = 0;
  std::int64_t cong_ms = 0;
  // 直通中继整形 (RecordPacer) 队列丢弃: [link] 的 drop stream/critical.
  std::uint64_t relay_pace_drop_stream = 0;
  std::uint64_t relay_pace_drop_critical = 0;

  // 分协议本地线速 (Mbps): tx = 本端→隧道 (同 tx_mbps 方向), rx = 隧道→本端
  // (同 rx_mbps 方向). 主循环按采样周期对累计字节差分得到.
  double tcp_tx_mbps = 0.0;
  double tcp_rx_mbps = 0.0;
  double udp_tx_mbps = 0.0;
  double udp_rx_mbps = 0.0;

  // Rekey / block layer (zero when disabled).
  std::uint64_t rekey_a = 0;
  std::uint64_t rekey_b = 0;
  std::uint64_t rekey_c = 0;
  std::uint32_t fec_enabled = 0;
  std::uint64_t blk_tx = 0;
  std::uint64_t blk_rx = 0;
  double pace_mbps = 0.0;
  std::uint64_t blk_queued = 0;
  std::uint64_t blk_dropped = 0;

  // [FEC] 周期日志字段.
  std::uint64_t fec_blocks = 0;      // 流+关键类总出块
  std::uint64_t fec_shards = 0;      // 流+关键类总片数
  std::uint64_t fec_fb = 0;          // 收到反馈份数
  std::uint64_t fec_mchg_a = 0;      // 连续流改档次数
  std::uint64_t fec_mchg_b = 0;      // 关键类改档次数
  std::uint32_t fec_m = 0;           // 连续流当前校验片数
  std::uint32_t fec_k = 0;           // 连续流每块数据片数
  std::uint32_t fec_crit_m = 0;      // 关键类当前副本数
  std::uint32_t fec_crit_m_max = 0;  // 关键类协商上限
  std::uint64_t fec_dlv_ok = 0;      // 连续流交付块数
  std::uint64_t fec_dlv_blocks = 0;  // 连续流已结算的可交付块数
  double fec_blkmiss_pct = 0.0;      // 连续流对账失块率
  std::uint64_t fec_crit_ok = 0;     // 关键类已交付块数
  std::uint64_t fec_crit_total = 0;  // 关键类已定论块数
  double fec_hold_ms = 0.0;          // 流攒批生效上限 (ms)
  double fec_gap_ms = 0.0;           // 流间隔 EWMA (ms)
  double fec_loss_pct = -1.0;        // 连续流 pre-FEC 估计 (n/a = -1)
  double fec_amp = 0.0;              // 实测倍率 wire/payload
  std::uint32_t fec_peer_m_stream = 0;
  std::uint32_t fec_peer_m_crit = 0;
  std::uint64_t fec_rx_blocks_ok = 0;
  std::uint64_t fec_rx_blocks_lost = 0;
  std::uint64_t fec_rx_auth_fail = 0;
  std::uint64_t fec_drop_critical = 0;
  std::uint64_t fec_pace_bo = 0;
  std::uint64_t fec_config_clamped = 0;  // 块层构造时被夹过的配置实例数
};

struct Snapshot {
  SnapshotHeader header{};
  std::vector<SlotSnapshot> slots;
};

// Instance metadata passed from the tunnel process to MonitorHub.
struct MonitorMeta {
  std::string instance;
  std::string peer;
  std::string socks5_bind;
  std::uint32_t tcp_enabled = 0;
  std::uint32_t socks5_port = 0;
  std::uint32_t listen_port = 0;
};

// 编码为一行 JSON (末尾带 '\n'); slots 为空或超过 kMaxWorkers 时返回空串.
std::string encode_snapshot(const Snapshot& snapshot);

// 解析一行 JSON. 任何结构/版本/字段类型错误都写 err 并返回 false; 不修改 out.
bool decode_snapshot(std::string_view line, Snapshot* out, std::string* err);

// 严格版本校验: magic, proto 精确相等; build 非空时也要求逐字节相等.
// 通过返回 true; 否则写 err.
bool check_snapshot_version(const SnapshotHeader& header,
                            const char* local_build, std::string* err);

}  // namespace ga::monitor
