#pragma once

#include <array>
#include <cstdint>

// 观测层. 这里刻意不依赖任何网络对象: 它只吃事件, 出统计和决策.
// 这样 FEC 层还没写就能先验收控制环 (见 ga stats-sim), 也便于单测.
namespace ga::metrics {

// 对数分桶直方图, 单位毫秒. 每倍频程 4 个桶 (约 18% 一档), 覆盖 0.05ms..52s.
struct Hist {
  static constexpr int kBuckets = 80;
  static constexpr double kBaseMs = 0.05;

  std::array<std::uint32_t, kBuckets> count{};
  std::uint32_t total = 0;

  void add(double ms);
  void reset();
  // 返回所在桶的上界 (保守取大). 空直方图返回 0.
  double quantile(double q) const;
};

// 一个块结算后的样子. 接收侧能填满, 发送侧只知道自己发了什么.
struct BlockReport {
  std::uint32_t id = 0;
  std::uint8_t k = 0;             // 数据片数
  std::uint8_t n = 0;             // 数据片 + 校验片
  std::uint8_t arrived = 0;       // 到达的片数
  std::uint8_t arrived_data = 0;  // 到达的数据片数 (index < k)
  bool recovered = false;         // 块是否解出来了
  bool deadline_met = false;      // 是否在死线内交付
  double erasure = 0.0;           // 擦除率 = (n - arrived) / n
  double fill_ms = 0.0;           // 首片 -> 攒够 k 片
  double recover_ms = 0.0;        // 攒够 -> 结算 (仅 recovered 有意义)
};

enum class FecAction : std::uint8_t { kOff = 0, kAdaptive = 1 };

// 接收侧报回来的一份观测.
//
// 这个结构存在的原因不是"分层好看", 而是一个物理事实: **发送侧测不到丢包**.
// 它只知道发了什么. 所有"实际到达了什么"的知识都长在接收侧的计数器里, 所以
// 控制环的输入端只能是这里.
//
// 关键是 shards: 它决定这份样本该被信几成. 没有它, 控制器就只能对所有样本
// 一视同仁 — 一份只有 6 片的样本和一份有 600 片的样本权重相同, 于是估计值
// 在 5% 和 50% 之间来回跳 (第一版就是这样, 周期 4 秒的极限环).
struct RemoteSample {
  double erasure = 0.0;      // pre-FEC 擦除率 (区间内的真实比例)
  double mean_run = 0.0;     // 平均丢失游程 (片)
  std::uint32_t shards = 0;  // 这份样本覆盖的片数 = 证据量
  std::uint32_t blocks = 0;  // 其中覆盖的块数 (停码护栏用)
};

struct Decision {
  FecAction action = FecAction::kOff;
  std::uint8_t k = 0;       // 当前块的数据片数
  std::uint8_t parity = 0;  // 建议的校验片数 m, n = k + m
  double overhead = 0.0;    // m / k
  double predicted_fail = 0.0;
  // 停码: 链路已经烂到 FEC 救不了 (擦除持续 >25%), 继续加冗余只是把同一条
  // 坏路径压得更满. 这个状态必须显式区分于"warmup 所以没有建议"— 两者的
  // parity 都是 0, 但一个是"照旧", 一个是"关掉".
  bool paused = false;
  const char* reason = "warmup";
};

struct Counters {
  std::uint64_t blocks = 0;
  std::uint64_t blocks_recovered = 0;
  std::uint64_t blocks_lost = 0;
  std::uint64_t shards_expected = 0;
  std::uint64_t shards_arrived = 0;
  std::uint64_t shards_erased = 0;
  std::uint64_t data_shards_total = 0;
  std::uint64_t data_shards_lost = 0;
  std::uint64_t payload_bytes = 0;
  std::uint64_t wire_bytes = 0;
  // 累计游程. 接收侧要靠它算"平均连续丢失片数", 而游程必须累计 —
  // 只报区间值会让"这段时间里一条游程都没有"(好事) 和"没有样本"(未知)
  // 混成同一个数, 而那正是聚集度判据最不能犯的错.
  std::uint64_t run_sum = 0;
  std::uint64_t run_count = 0;
};

// 一份可以直接打给人的快照. 两个丢包率不是重复项, 见 .cpp 里的说明.
struct Snapshot {
  double pre_fec_loss = 0.0;       // 快 EWMA, 喂控制器
  double pre_fec_loss_slow = 0.0;  // 慢 EWMA, 给人看
  double post_fec_loss = 0.0;      // 上一窗口内交付侧仍缺的数据片 / 数据片总数
  double predicted_fail = 0.0;     // 长窗口内按独立擦除模型算的块失效率
  double observed_fail = 0.0;      // 长窗口内实测块失效率
  double mean_loss_run = 0.0;      // 平均连续丢失片数 (片流里的游程)
  double burst_ratio = 0.0;        // mean_loss_run / 独立假设下的期望游程
  double amplification = 0.0;      // wire_bytes / payload_bytes, 实测倍率
  double fill_p50_ms = 0.0;
  double fill_p95_ms = 0.0;
  double recover_p50_ms = 0.0;
  double recover_p95_ms = 0.0;
  Counters counters{};
};

class LossMonitor {
 public:
  struct Config {
    double target_fail = 0.01;   // 目标块失效率
    double max_overhead = 0.50;  // 冗余上限 (§4.6 护栏 1)
    double pause_loss = 0.25;    // 停码阈值 (§4.6 护栏 2)
    std::int64_t pause_hold_ns = 2'000'000'000;
    double burst_ratio_limit = 1.8;  // 游程超过独立假设的 1.8 倍即认为成簇
    double burst_boost = 1.5;        // 成簇时的冗余补偿
    double deadband = 0.01;          // 冗余调整死区 (按 overhead 计)
    double decrease_margin = 0.20;   // 减冗余迟滞: p 再悲观 20% 也要够用
    double alpha_fast = 0.2;
    double alpha_slow = 0.02;
    std::int64_t adjust_period_ns = 1'000'000'000;
    std::uint8_t k = 6;  // 当前块数据片数, 由速率与死线决定
  };

  // 不能写成 Config cfg =
  // Config{}: 嵌套类的默认成员初始化器在封闭类未完成时不可用.
  LossMonitor();
  explicit LossMonitor(const Config& cfg);

  // 接收一片. index >= k 即校验片.
  void on_shard(std::uint32_t block_id, std::uint8_t index, std::uint8_t k,
                std::uint8_t n, std::int64_t now_ns);
  // 结算一个已知块.
  void resolve(std::uint32_t block_id, bool recovered, bool deadline_met,
               std::int64_t now_ns);
  // 整块一片都没到 (靠块号缺口发现).
  void resolve_missing(std::uint32_t block_id, std::uint8_t k, std::uint8_t n,
                       std::int64_t now_ns);
  // 发送侧记账: 原始载荷字节 / 上线字节.
  void on_bytes(std::uint64_t payload, std::uint64_t wire);

  // 吞下一份远端观测. 发送侧的 LossMonitor 只有这一个入口 — 它没有本地
  // 事件可算, 唯一的信息来源就是这里.
  void on_remote(const RemoteSample& s);

  // 推一拍控制环. 未到调整周期时是空操作.
  void tick(std::int64_t now_ns);

  const Snapshot& snapshot(std::int64_t now_ns);
  const Decision& decision() const { return decision_; }

  // 纯函数, 便于单测与离线算表.
  static double binom_ge(std::uint8_t n, std::uint8_t r, double p);
  static std::uint8_t required_parity(std::uint8_t k, double p, double target);

 private:
  struct Slot {
    std::uint32_t id = 0;
    std::uint64_t seen = 0;
    std::uint8_t k = 0;
    std::uint8_t n = 0;
    std::uint8_t arrived = 0;
    std::int16_t last_idx = -1;
    bool used = false;
    bool complete = false;
    std::int64_t open_ns = 0;
    std::int64_t complete_ns = 0;
    double pred_fail = 0.0;
  };

  // 槽位数必须覆盖"一个块从第一片到观测结算"的整个生命周期. 接收侧会把块
  // 留到重组超时 + 宽限期 (各 120ms), 80 块/s 下就是 19 个并发 — 最初写 16
  // 的结果是: 活过 200ms 的块正好是那些"丢了几片"的块, 它们的观测被环形覆盖
  // 静默丢掉, 于是统计里只剩下"一片没丢"的块, 擦除率显示 0%.
  // 这类 bug 不会报错, 只会让控制环以为链路是干净的.
  static constexpr int kSlots = 128;

  Slot& slot_for(std::uint32_t id, std::uint8_t k, std::uint8_t n,
                 std::int64_t now_ns);
  void observe(const BlockReport& r);
  void roll_window(std::int64_t now_ns);

  Config cfg_;
  std::array<Slot, kSlots> slots_{};
  Decision decision_{};
  Snapshot snap_{};

  Hist fill_hist_{};
  Hist recover_hist_{};

  double ema_fast_ = 0.0;
  bool ema_fast_init_ = false;
  double ema_slow_ = 0.0;
  bool ema_slow_init_ = false;

  std::uint8_t prev_parity_ = 0;
  bool have_parity_ = false;
  std::uint64_t blocks_seen_ = 0;

  std::int64_t last_adjust_ns_ = 0;
  std::int64_t pause_until_ns_ = 0;

  // 远端样本累计覆盖的块数. 它与 blocks_seen_ (本地结算的块数) 分开记,
  // 是因为停码护栏要的是"见过足够多的块", 而这个数在两侧指的是不同的事.
  std::uint64_t remote_blocks_ = 0;

  std::uint64_t win_blocks_ = 0;
  std::uint64_t win_blocks_lost_ = 0;
  std::uint64_t win_data_total_ = 0;
  std::uint64_t win_data_lost_ = 0;
  std::int64_t win_start_ns_ = 0;

  // 长窗只服务 burst 判据: 1s 内块数太少 (2.5Mbps 大约 30 块),
  // 单块失效就能让 observed/predicted 跳到 6 倍, 那样的比值不能喂给控制器.
  std::uint64_t long_blocks_ = 0;
  std::uint64_t long_blocks_lost_ = 0;
  double long_pred_sum_ = 0.0;
  std::int64_t long_start_ns_ = 0;
  std::uint64_t run_sum_ = 0;
  std::uint64_t run_count_ = 0;
};

}  // namespace ga::metrics
