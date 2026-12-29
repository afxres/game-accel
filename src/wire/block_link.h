#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <limits>
#include <map>
#include <unordered_map>
#include <vector>

#include "crypto/session.h"
#include "fec/shard.h"
#include "metrics/loss_monitor.h"
#include "wire/feedback.h"
#include "wire/flow_density.h"
#include "wire/send_pacer.h"

// 块链路: 明文流 → 块 → 加密 → 切片 → 校验片 → 线缆, 反方向再来一遍.
//
// 放在单独的模块里, 是为了让 fec/ 保持纯数学. 这一层知道密钥, 知道时钟, 知道
// 什么该丢什么该等 — 那些恰好都是"策略", 而 gf256 / block_codec 里一行策略
// 都不该有.
namespace ga::wire {

// "没有待办定时器". 绝对时刻 (steady_clock 纳秒) 取不到这个值.
inline constexpr std::int64_t kNoDeadlineNs =
    std::numeric_limits<std::int64_t>::max();

// 块号空间. 分层后多条流共用**一条**递增序列, 而不是每类一条. 三条理由,
// 少一条都会出错:
// · 块号是 nonce 的一半: 各自从 0 数起就是 nonce 复用, 两份明文一起还原;
// · 接收侧只有一套重放窗口, 编号穿插会被当成重放丢掉 (静默丢真包);
// · 编号在**封块时**分配, 不是攒块时. 稀疏类拿到的是"当下最新的号", 不会
// 掉出窗口 — 这是共用一条序列可行的唯一前提. 改成"先占号, 后封块"会
// 破坏它, 症状是"偶发整块丢失", 极难归因.
struct BlockIdSpace {
  std::uint32_t next = 0;
};

// 单片的硬上限. 片 = 外层头 (20) + 片体, 整片必须装进一个 datagram.
//
// 这个上限以前完全没有校验: `--shard-max 1500` 会产出 1511 字节的报文.
// 仿真台上它只是一个变大的 vector, 看不出任何问题; 到真 socket 上就是截断
// (接收侧判畸形) 或 IP 分片 (一发就丢一片, 而丢的恰是最想保护的大块).
// 所以上限钉在数据结构的入口, 不靠调用方自觉.
// 1448 = IP 20 + TCP 20 + timestamps 12; 片头 11 字节整体进了外层掩码,
// 线上占用是 kOuterHdrLen + 片体. 中继默认 shard_max=1427 留 1 字节余量,
// 硬上限 1448 - 20 = 1428 (中继默认值必须不超过硬上限).
inline constexpr std::size_t kMaxShardBody = 1448 - crypto::kOuterHdrLen;

// 关键包 (k=1) 的副本上限. 3 个校验片 = 4 份, 独立擦除下全丢的概率已经低到
// 不值得再加: 真到那个丢包率, 链路本身已经不叫"能用"了.
//
// 它同时是协商的硬上限 (关键类) 和 `make_critical_config` 的初值.
inline constexpr std::uint8_t kCriticalMaxParity = 3;

// 关键类校验片之间的默认发送间隔, 单位纳秒. m=3 时数据片立即发, 3 份校验片
// 分别在 +1/+2/+3ms 上线: 把同一瞬间的 m+1 片突发摊开, 降低它们一起落进
// 同一次链路突发丢包的概率. 代价是首片丢失时, 恢复要等下一份副本到达.
inline constexpr std::int64_t kCriticalParityGapNs = 1'000'000;
inline constexpr std::int64_t kPacedReassemblyNs = 1'000'000'000;

// 自适应交织与关键副本间隔联动. 默认不交织 / 1ms 间隔; 只有接收侧
// 观测到成簇丢包 (块内缺片游程明显高于独立假设) 才升档, 并保持足够长的
// 驻留期, 因为交织本身会把同一块的缺片拆散, 立刻看瞬时 ratio 会误降档.
inline constexpr std::uint8_t kAdaptiveInterleaveCap = 3;
inline constexpr double kAdaptiveInterleaveOnRatio = 1.8;
inline constexpr double kAdaptiveInterleaveOffRatio = 1.25;
inline constexpr std::int64_t kAdaptiveInterleaveDwellNs = 10'000'000'000;
inline constexpr std::int64_t kBurstEvidenceFreshNs = 5'000'000'000;
// stream 份额/队列接近上限时先停校验片; 释放后至少保持这么久再恢复 m,
// 避免队列在边界抖动时 m 0/1/2 来回跳.
inline constexpr std::int64_t kStreamFecCapHoldNs = 1'000'000'000;
// 模拟里 burst 1~4ms 时 1ms→2ms 用约 +3ms P99 恢复延迟换 3 倍左右的关键包
// 残损下降; 3ms 收益更小但恢复更晚, 所以默认联动目标停在 2ms.
inline constexpr std::int64_t kCriticalAdaptiveGapNs = 2'000'000;

struct BlockConfig {
  // 目标数据片数. 它是"块延迟"的唯一旋钮: k 越大, 一块要攒越久.
  std::uint8_t k = 6;
  // 校验片数. 稳态由控制环给 (metrics::LossMonitor), 这里只是初值.
  std::uint8_t m = 3;
  // 校验片数的**上限** (握手协商的 max_m). 控制环只能在这个范围内调:
  // 上限由"目标残损率"反解出来, 是策略; 当前 m 是实测结果, 是状态.
  // 两者混成一个数, 就没有"低丢包时把 m 降到 0"这条路了.
  std::uint8_t max_m = 3;
  // 目标残损失效率 (ppm). 关键类按 p^(m+1) 反解副本数, 连续流按它折算块失败
  // 目标; 0.8% 约等于 120/128 tick 下每秒最多丢一帧.
  std::uint16_t target_ppm = 8000;
  // 单片上限, 受路径 MTU 约束. 片头另算. 超过 kMaxShardBody 会被构造时夹住.
  std::size_t shard_max = 1200;
  // 单片下限. 它挡的是"12 字节载荷也切成 6 片, 每片 5 字节, 片头 11 字节"
  // 这种荒谬情形 — 那不是 FEC, 那是把带宽换成幻觉.
  //
  // 关键流要把它调小: k=1 时"切成几片"已经由 k 定死, 下限就只剩"补多少零".
  // 64 的下限会让 12 字节输入包变成 4×(20+64)=336 字节 (最多 4 份), 比 3
  // 副本该有的开销贵一倍.
  std::size_t shard_min = 64;
  // 一块最多等多久. 这是 FEC 加给每一个包的固定延迟, 也是它全部的代价.
  //
  // 但它只在"死线之前真能等来第 2 个包"时才是代价, 否则是纯税. 所以它是一个
  // 上限, 不是定值: 运行期用实测的入包间隔 (BlockStats::gap_ns) 复核, 间隔一旦
  // 不小于它就自动退化成 0 (见 BlockSender::effective_hold_ns). 默认 4ms,
  // 双方向最多 8ms, 也就是 120 tick 模式下的一帧; 120/128 tick 的包间隔已不小于
  // 4ms, 不会进池等待.
  //
  // 判据是闭式的: 可用的 k ≤ 延迟预算 / 包间隔. 想让 k 变大, 只能加预算,
  // 不能靠调这个数 — 它只能在"等了也没用"时把税退回来.
  std::int64_t block_delay_ns = 4'000'000;
  // 重组死线: 过了这条线还没凑够片, 就认定这块丢了.
  std::int64_t reassembly_ns = 60'000'000;
  // 整形后的流块可等到发端确认片已经发完, 但最长只从首片起等这么久.
  std::int64_t paced_reassembly_ns = 0;

  // 本流的流量类别. 它落进片头和 AAD, 不是这一侧的私有状态.
  std::uint8_t cls = fec::kClassStream;

  // 一有数据就封块, 不等 poll 死线.
  //
  // 只给关键流用. 攒批的收益是分摊片头, 而关键包的片头本来就只有十来字节;
  // 拿一次 block_delay 的等待去换那几字节, 是这笔交易里最亏的一种.
  bool eager = false;

  // 交织深度/上限: 相邻 d 块的片交替发到线上. 1 = 关闭 (默认).
  // adaptive_interleave=false 时它是固定深度; 为 true 时它是握手协商的
  // 上限, 实际深度在 1..min(上限, kAdaptiveInterleaveCap) 之间按成簇观测
  // 与队列/速率准入自适应选择. 代价是块完成时间变成 d 倍, 实测依据见
  // docs/DESIGN.md 的"交织: 一次突发不该只砸一个块"一节.
  std::uint8_t interleave = 1;
  bool adaptive_interleave = false;

  // 同块相邻校验片的发送间隔 (纳秒). 0 = 一起发. 只有关键类设置它:
  // k=1 的数据片在 sealed_ns 立即上线, 第 i 份校验片顺延 i*间隔.
  // 流编码仍保持 0 — 它的片本来就靠交织错开, 再给校验片加间隔只会拖慢整块.
  std::int64_t parity_gap_ns = 0;

  // 凑不齐 d 块时的等待上限. 低速率 (每秒出不了 d 块) 永远凑不齐, 不能无限等.
  // 负值 = 用 d × block_delay_ns. 系数必须是 d 而不是 d−1: 第 d 块的实际封出
  // 时刻比死线晚一个 poll 周期, 阀门按 d−1 算会抢在它前面打开, 交织就永远
  // 不会生效 (而计数器还在自增, 看起来一切正常).
  std::int64_t interleave_hold_ns = -1;
};

// 块几何与交织参数的统一校验. 发送侧与接收侧都必须先过这一道:
// k 夹到 1..kMaxDataShards, max_m 不超过 k+m 总片数余量, m <= max_m,
// shard_min/max 夹在 1..kMaxShardBody 且 shard_max >= shard_min, 并保证
// k * shard_max 至少装得下 tag + 1 字节明文 (否则块容量会下溢),
// interleave 夹到 1..8, parity_gap_ns 负数归零.
inline BlockConfig sanitize_block_config(BlockConfig cfg,
                                         bool* adjusted = nullptr) {
  const auto mark = [&]() {
    if (adjusted != nullptr) {
      *adjusted = true;
    }
  };
  if (cfg.k < 1) {
    cfg.k = 1;
    mark();
  } else if (cfg.k > fec::kMaxDataShards) {
    cfg.k = fec::kMaxDataShards;
    mark();
  }
  const std::uint8_t room =
      static_cast<std::uint8_t>(fec::kMaxTotalShards - cfg.k);
  if (cfg.max_m > room) {
    cfg.max_m = room;
    mark();
  }
  if (cfg.m > cfg.max_m) {
    cfg.m = cfg.max_m;
    mark();
  }
  if (cfg.shard_min == 0) {
    cfg.shard_min = 1;
    mark();
  } else if (cfg.shard_min > kMaxShardBody) {
    cfg.shard_min = kMaxShardBody;
    mark();
  }
  if (cfg.shard_max < cfg.shard_min) {
    cfg.shard_max = cfg.shard_min;
    mark();
  }
  if (cfg.shard_max > kMaxShardBody) {
    cfg.shard_max = kMaxShardBody;
    mark();
  }
  const std::size_t min_fit =
      (crypto::kTagLen + 1 + static_cast<std::size_t>(cfg.k) - 1) /
      static_cast<std::size_t>(cfg.k);
  if (cfg.shard_max < min_fit) {
    cfg.shard_max = min_fit;
    mark();
  }
  if (cfg.interleave < 1) {
    cfg.interleave = 1;
    mark();
  } else if (cfg.interleave > 8) {
    cfg.interleave = 8;
    mark();
  }
  if (cfg.parity_gap_ns < 0) {
    cfg.parity_gap_ns = 0;
    mark();
  }
  return cfg;
}

struct BlockStats {
  std::uint64_t blocks = 0;
  std::uint64_t shards = 0;
  std::uint64_t payload = 0;
  std::uint64_t wire = 0;

  // 控制环: 收到几份反馈, 其中几份带新信息, 倍率改了几次.
  // 这三者必须分开 — "收到 100 份反馈但倍率一次没变"和"一份都没收到"
  // 在链路上看起来都是"倍率不动", 成因却完全相反.
  std::uint64_t fb_received = 0;
  std::uint64_t fb_applied = 0;
  std::uint64_t fb_stale = 0;
  std::uint64_t fb_malformed = 0;
  std::uint64_t parity_changes = 0;

  // 交织: 凑不齐 d 块而提前放行的次数 (低速率下是正常行为, 不是故障),
  // 以及暂存峰值块数 (达到 d 就说明交织真的生效过, 等于 1
  // 说明它一次都没用上).
  // 两个数必须一起看: 只看峰值会把"偶尔凑齐"误读成"一直在交织".
  std::uint64_t ilv_fallbacks = 0;
  std::uint64_t ilv_peak_staged = 0;
  // 封出到上线的累计时长与最坏值. 这是交织**唯一**的代价, 而且它是加在玩家
  // 延迟上的那一份 (不是 FEC 的 block_delay, 是交织额外多出来的等待).
  // 均值除以 blocks 得到"平均多等多久", 但玩家感受到的是最坏值:
  // 一局里最慢的那个包决定手感, 平均值会把最差的那一半藏起来.
  std::uint64_t ilv_hold_ns = 0;
  std::uint64_t ilv_hold_ns_max = 0;

  std::uint64_t rx_shards = 0;
  std::uint64_t rx_shards_dup = 0;
  std::uint64_t rx_shards_malformed = 0;
  std::uint64_t rx_blocks = 0;
  std::uint64_t rx_blocks_ok = 0;
  std::uint64_t rx_blocks_lost = 0;
  std::uint64_t rx_auth_fail = 0;
  // 两种"丢"必须分开计: 超时说明"等够了也没凑齐", 槽位驱逐说明"我们根本没
  // 等够". 前者是链路问题, 后者是我们自己的预算问题 — 后者的症状与前者的
  // 唯一区别是它随负载变化, 而不随链路质量变化.
  std::uint64_t rx_timeouts = 0;
  std::uint64_t rx_evicted = 0;
  // 块已结算之后才到的片 (尾部校验片, 重放, 撞号). 它们必须被吸收掉,
  // 而不是各建一个新槽位 — 那会把同一块记成"只到了一片", 擦除率因此虚高.
  std::uint64_t rx_shards_late = 0;
  // 已结算块数 (解出 / 认证失败 / 超时放弃, 三种都算). 反馈靠它的单调性
  // 判断"这份样本有没有新信息", 所以它必须只在"块真的结束了"时自增.
  std::uint64_t rx_settled = 0;

  // 分层后的分类计数. 合并成一个总数就失去了分层的意义: 整体失块 3% 会把
  // "关键包 12%, 流 1%" 这种必须立刻处理的组合藏起来, 而那正是最该看的形状.
  std::uint64_t crit_blocks = 0;
  std::uint64_t crit_shards = 0;
  std::uint64_t rx_crit_ok = 0;
  std::uint64_t rx_crit_lost = 0;
  // 对端在**本方向**实际用的校验片数 (从每片的片头读). 面板要显示"上行 m /
  // 下行 m": 发送侧的 m 是本地状态, 接收侧的 m 只能从片头观察到 — 少了这两个
  // 数, 面板只能显示自己这一半, 而玩家要判断的恰恰是"对方到底发了几个副本".
  std::uint8_t peer_m_stream = 0;
  std::uint8_t peer_m_crit = 0;

  // 装不下一块而被丢弃的入包. 正常情况下这个数必须恒为 0;
  // 一旦非 0, 说明参数 (k ×
  // shard_max) 与入包大小不自洽, 是配置错误而不是链路问题.
  std::uint64_t dropped_oversize = 0;
  // shard_max 被夹到报文上限的次数 (构造时发生一次). 不为 0 说明有人传了一个
  // 在线缆上装不下的片长 — 夹住比丢包好, 但它必须留下痕迹.
  std::uint64_t shard_max_clamped = 0;
  // 构造时任意几何/交织参数被 sanitize_block_config 夹过的次数 (每个实例
  // 最多 1). 这是配置错误的统一留痕入口; shard_max_clamped 是其中一种细分.
  std::uint64_t config_clamped = 0;

  // 入包间隔的 EWMA (纳秒). 它是"攒批到底有没有用"的唯一实测依据, 也是面板上
  // 唯一能解释"配置写 12ms, 实际却是 0"的数字. 0 表示样本还不够 (前 2 个包).
  //
  // 用间隔而不是速率: 速率会把"一 tick 送 3 个包, 然后静默 16ms"平滑成连续流,
  // 而那种形态恰恰是攒批最没用的时候 — 死线落在静默期里, 一个包也等不到.
  std::uint64_t gap_ns = 0;
  // 因为"包间隔 ≥ block_delay"而关掉攒批的块数. 不为 0 是正常的 (稀疏流本来
  // 就攒不起来), 但它必须可见: 等于 blocks 说明这个流的 block_delay 一次也没
  // 用上, 配置该改了; 远小于 blocks 说明攒批在正常工作.
  std::uint64_t hold_disabled = 0;
  // 最近一次封块实际用的攒批时长. 它和 block_delay_ns
  // 的差就是"被自适应退掉的税".
  std::uint64_t hold_ns = 0;
};

// 发送侧. 只做三件事: 攒, 切, 算校验.
class BlockSender {
 public:
  // shared 为空时自己持有一个块号空间 (单流用法); 分层时由 LayeredSender
  // 传同一个进来 — 两条流共用一条编号序列是密码学要求, 见 BlockIdSpace.
  BlockSender(crypto::Session* session, BlockConfig cfg,
              BlockIdSpace* shared = nullptr);

  // 追加一段明文. 攒满一小块就连带发出; 没攒满就等 poll 的死线.
  // prio 是排队优先级: 它与块的实际编码类别 (cls) 无关, 只由流的需求决定.
  void add(std::span<const std::uint8_t> plain, std::int64_t now_ns,
           SendClass prio = SendClass::kCritical);
  // 追加但不触发间隔/自动封块: adaptive 池在 flush 时把一批帧合进同一块.
  // 调用方必须随后 flush/poll, 并且自行保证不超过块容量.
  void add_deferred(std::span<const std::uint8_t> plain, std::int64_t now_ns,
                    SendClass prio = SendClass::kCritical);

  // 到了死线就出块. 必须每个事件循环都调, 哪怕没有新数据 — 不调就等于把
  // 最后那几个包永久扣在自己这儿.
  int poll(std::int64_t now_ns, std::vector<std::vector<std::uint8_t>>* out);
  // 带优先级标签的出块/排空, 供 LayeredSender 的发送整形器使用.
  int poll_tagged(std::int64_t now_ns, std::vector<OutFrame>* out);
  int flush_tagged(std::int64_t now_ns, std::vector<OutFrame>* out);

  // 下一个必须再调 poll() 的时刻 (绝对纳秒); 没有待办返回 kNoDeadlineNs.
  //
  // 主循环靠它把"等死线"变成"睡到死线": 不暴露这个数, 攒批死线与交织放行
  // 就只能靠一个固定粒度反复 poll, 而那个粒度就是空闲 CPU 的全部来源.
  // 它必须和 poll() 用同一套判据 — 两边各算一遍迟早会分叉, 症状是
  // "睡过头, 块比配置的死线晚了半拍".
  std::int64_t next_deadline_ns(std::int64_t now_ns) const;

  // 立刻出块 (关闭, 切换路径, 要发控制帧之前用).
  int flush(std::int64_t now_ns, std::vector<std::vector<std::uint8_t>>* out);

  bool idle() const { return pending_ == 0 && stage_.empty(); }
  // rekey 提升后换到新代. 已封好并进入交织暂存的块不受影响: 它们持有的是
  // 写死的字节, 不是密钥引用.
  void set_session(crypto::Session* s) { session_ = s; }
  void set_parity(std::uint8_t m) { cfg_.m = std::min(m, cfg_.max_m); }
  // 运行期自适应交织改当前深度. 默认 hold 上限随 d 重算; 显式配置的
  // interleave_hold_ns 保持调用方给定的值.
  void set_interleave(std::uint8_t depth);
  // 关键类副本间隔运行期联动. 只影响之后封出的块.
  void set_parity_gap(std::int64_t gap_ns);
  // 运行期 FEC 冗余上限 (例如速率/队列余量不足时先压到 0). 只限制之后封出
  // 的块; 控制环 cfg_.m 保留, 余量恢复后重新生效.
  void set_parity_cap(std::uint8_t cap);
  // 自适应策略改档用: 与 on_feedback 改档一样计入 parity_changes, 面板可见.
  void apply_parity(std::uint8_t m) {
    m = std::min(m, cfg_.max_m);
    if (m != cfg_.m) {
      cfg_.m = m;
      stats_.parity_changes += 1;
    }
  }
  std::uint8_t parity() const { return std::min(cfg_.m, parity_cap_); }
  std::uint8_t parity_cap() const { return parity_cap_; }
  std::uint8_t target_k() const { return cfg_.k; }
  std::uint8_t interleave() const { return cfg_.interleave; }
  std::uint8_t cls() const { return cfg_.cls; }
  const BlockConfig& config() const { return cfg_; }
  // 排他边界: 之前的块都已放行到整形器.
  std::uint32_t sent_through() const {
    return stage_.empty() ? ids_->next : stage_.front().block_id;
  }

  // 当前生效的攒批上限 (0 = 不等, 立即封).
  //
  // 配置值是它的**上限**, 不是它本身: 实测入包间隔一旦不小于配置值, 攒批
  // 就攒不到第二个包, 这里会返回 0 把税退回来. 面板上必须显示这一个而不是
  // 配置值本身 — 配置只是愿望, 前者才是玩家付的延迟.
  std::int64_t hold_limit_ns() const { return effective_hold_ns(); }

  // 吞下一份对端观测, 必要时改倍率.
  //
  // 这是发送侧唯一能知道"丢了多少"的入口. stale 判定 (反馈里的块计数没前进)
  // 放在这里而不是接收侧: 只有发送侧知道上一份样本是多少, 也只有它需要
  // "没新信息就别动"这个语义.
  void on_feedback(const Feedback& fb, std::int64_t now_ns);

  // 供面板读取. pre_fec_loss 在这里是"对端测出, 再经本地平滑"的擦除率 —
  // 它就是决策的输入, 所以面板显示它比显示任何本地计数器都更有意义.
  const metrics::Snapshot& snapshot(std::int64_t now_ns) {
    return mon_.snapshot(now_ns);
  }
  const metrics::LossMonitor& monitor() const { return mon_; }

  const BlockStats& stats() const { return stats_; }
  // 当前平均每块上线字节; 未封过块时退回配置估算. 给交织准入用.
  std::size_t average_wire_block_bytes() const;

 private:
  void flush_internal(std::int64_t now_ns);
  int poll_impl(std::int64_t now_ns,
                std::vector<std::vector<std::uint8_t>>* out,
                std::vector<OutFrame>* tagged);
  int flush_impl(std::int64_t now_ns,
                 std::vector<std::vector<std::uint8_t>>* out,
                 std::vector<OutFrame>* tagged);

  // 配置值经实测包间隔复核之后的有效上限. 理由见 hold_limit_ns.
  std::int64_t effective_hold_ns() const;

  crypto::Session* session_;
  BlockConfig cfg_;
  bool interleave_hold_auto_ = true;
  std::uint8_t parity_cap_ = 0;

  std::vector<std::uint8_t> buf_;     // 待加密明文
  std::vector<std::uint8_t> sealed_;  // k*s 字节: 密文 + tag
  std::vector<std::uint8_t*> data_ptr_;

  // 已封好, 还没发完的块. 存在的唯一理由就是交织 — 一块封好之后必须先
  // 压在这儿, 等后面的块跟上来, 两侧的片才可能交替上线. `next` 是"这块
  // 已经发到第几片", 轮转发时按它推进.
  struct Staged {
    std::vector<std::vector<std::uint8_t>> shards;
    // 每片最早可上线的时刻. 无间隔时全部等于 sealed_ns; 关键类校验片按
    // parity_gap_ns 依次顺延. 与 shards 等长, 只剩下一片时也要能查.
    std::vector<std::int64_t> due_ns;
    std::size_t next = 0;
    std::int64_t sealed_ns = 0;
    SendClass prio = SendClass::kCritical;
    std::uint32_t block_id = 0;
    std::uint8_t data_shards = 0;
  };
  std::deque<Staged> stage_;
  SendClass pending_prio_ = SendClass::kCritical;
  // flush() 期间强制放行: 收尾时不能因为"凑不齐交织组"把尾巴留在手里.
  bool force_release_ = false;

  BlockIdSpace own_ids_;
  BlockIdSpace* ids_ = nullptr;  // 指向 own_ids_ 或上层共享的那个
  std::int64_t open_ns_ = 0;
  bool open_ = false;
  std::size_t pending_ = 0;
  bool stalled_ = false;  // 块号用尽, 拒绝再发

  // 入包间隔的观测状态. 只用来回答一个问题: 这个流攒得起批吗.
  std::int64_t last_add_ns_ = 0;
  bool have_last_add_ = false;
  std::uint64_t gap_ema_ = 0;
  bool have_gap_ = false;
  metrics::LossMonitor mon_;
  // 上一份反馈的累计计数器. 保存它们而不是"上一份算出的擦除率", 是因为
  // 差值才是真正的观测: 两个累计量相减, 得到的正是这段区间的真实比例,
  // 中间丢了几份反馈也不会算错.
  std::uint32_t last_fb_blocks_ = 0;
  std::uint64_t last_shards_exp_ = 0;
  std::uint64_t last_shards_era_ = 0;
  std::uint64_t last_run_sum_ = 0;
  std::uint64_t last_run_cnt_ = 0;
  bool fb_any_ = false;
  BlockStats stats_{};
};

// 关键流的固定满档配置: k=1, m 取协商上限 (默认 3, 即 4 副本), 任一片到达
// 即可交付. 复用的是已有的切片/加密/重组/观测链路. 运行期用下面的自适应
// 版本 (起始 m=0); 推导见 docs/DESIGN.md 的"关键包用 k=1 + 0..3 副本"一节.
BlockConfig make_critical_config(const BlockConfig& stream_cfg);

// 运行期真正用的关键流配置: k=1, 起始 m=0 (行为等同直通), 上限取协商的
// max_m. 起始就把副本加满会让"干净链路上的游戏包也发 4 份", 而那一档的
// 全部价值恰恰是"不丢包时不多发一个字节".
BlockConfig make_adaptive_critical_config(
    const BlockConfig& stream_cfg,
    std::int64_t parity_gap_ns = kCriticalParityGapNs);

// 发送侧已对账的累计值. 交付率只以处于共同结算边界内的可交付块为分母.
struct LayeredObservation {
  double stream_loss = 0.0;
  double critical_loss = 0.0;
  std::uint64_t crit_lost = 0;
  // 对端见过的块: 片头声明的片数 / 未到的片数, 不含一片也没到的块.
  std::uint64_t crit_expected = 0;
  std::uint64_t crit_erased = 0;
  std::uint64_t crit_delivered = 0;
  // 连续流片级对账, adaptive 模式下面板/策略共用.
  std::uint64_t stream_expected = 0;
  std::uint64_t stream_erased = 0;
  std::uint64_t stream_settled = 0;
  std::uint64_t stream_delivered = 0;
  std::uint64_t critical_settled = 0;
  std::uint64_t sent_shards = 0;
  std::uint64_t lost_shards = 0;
  std::uint64_t feedback_received = 0;
  std::uint64_t feedback_skipped = 0;
};

// 关键类的自适应副本数: k=1, m 在 0..max_m 之间.
//
// 判据直接照目标残损率: 第 m 档在 p > q*^(1/(m+1)) 时不够用. 片级擦除和块
// 残损都用实际发送与接收计数. 推导见 docs/DESIGN.md 的"关键类的控制环"一节.
class CriticalParityController {
 public:
  void configure(std::uint8_t max_m, std::uint16_t target_ppm,
                 std::uint8_t initial_m = 0);

  // settled 是发送边界内已定论的关键块数; 返回 true 表示
  // 这一拍改了 m.
  bool update(std::uint64_t settled, const Feedback& fb, std::int64_t now_ns);
  void skip_interval(std::uint64_t settled, const Feedback& fb,
                     std::int64_t now_ns);

  std::uint8_t parity() const { return m_; }
  std::uint8_t max_parity() const { return max_m_; }
  std::uint16_t target_ppm() const { return target_ppm_; }
  std::uint64_t changes() const { return changes_; }
  // 最近一个决策窗口的估计 (比例), 面板用. 没有样本时是 0 且 have_sample_
  // 为 false — "没测"与"测出来是零"必须能分开.
  bool have_sample() const { return have_sample_; }
  // 供 adaptive 策略使用的 p 估计 (含整块全丢反解后的 max 口径).
  double loss_estimate() const { return sample_p_; }
  bool bursty() const { return sample_burst_; }
  const char* reason() const { return reason_; }

 private:
  // p^(m+1) <= q* 等价于 p <= q*^(1/(m+1)); 返回这个边界.
  double threshold(std::uint8_t m) const;
  void reset(std::uint64_t settled, const Feedback& fb, std::int64_t now_ns);

  std::uint8_t max_m_ = 3;
  std::uint8_t m_ = 0;
  std::uint16_t target_ppm_ = 1000;
  std::uint64_t changes_ = 0;

  std::uint64_t base_settled_ = 0;
  std::uint32_t base_delivered_ = 0;
  std::uint64_t base_expected_ = 0;
  std::uint64_t base_erased_ = 0;
  std::uint64_t last_settled_ = 0;
  std::uint32_t last_delivered_ = 0;
  std::uint64_t last_erased_ = 0;
  std::uint64_t clean_blocks_ = 0;
  bool have_base_ = false;
  std::int64_t win_start_ns_ = 0;
  std::int64_t last_change_ns_ = 0;

  bool have_sample_ = false;
  double sample_p_ = 0.0;
  bool sample_burst_ = false;
  const char* reason_ = "idle";
};

// 分层发送: 两类流量各有一套攒块参数, 共用一条块号序列.
//
// 为什么不是一个 BlockSender 里放两个缓冲: 封块与交织都在 BlockSender 内部,
// 两个缓冲共用一个暂存队列会让 12 字节的关键包排在 1200 字节的流块后面等交织组
// — 那正好是分层要消除的耦合. 两个实例 +
// 一个编号空间, 是这个约束最直接的写法.
class LayeredSender {
 public:
  LayeredSender(crypto::Session* session, const BlockConfig& stream_cfg);
  LayeredSender(crypto::Session* session, const BlockConfig& stream_cfg,
                const BlockConfig& critical_cfg);

  void add(std::uint8_t cls, std::span<const std::uint8_t> plain,
           std::int64_t now_ns, std::uint32_t flow_hint = 0);
  int poll(std::int64_t now_ns, std::vector<std::vector<std::uint8_t>>* out);
  int flush(std::int64_t now_ns, std::vector<std::vector<std::uint8_t>>* out);
  int poll_tagged(std::int64_t now_ns, std::vector<OutFrame>* out);
  int flush_tagged(std::int64_t now_ns, std::vector<OutFrame>* out);
  // socket 接受或交给链路丢片模拟后记账. 已在本地丢弃的片不调用.
  void note_shard_sent(const OutFrame& frame);
  std::uint32_t sent_through() const;
  std::uint32_t sent_through_stream() const;
  std::uint32_t sent_through_critical() const;

  // 两条流里更早的那个死线.
  std::int64_t next_deadline_ns(std::int64_t now_ns) const;

  // 对齐本端实际发片与对端结算后, 分类别更新两个控制环.
  void on_feedback(const Feedback& fb, std::int64_t now_ns);

  BlockSender& stream() { return stream_; }
  BlockSender& critical() { return critical_; }
  const BlockSender& stream() const { return stream_; }
  const BlockSender& critical() const { return critical_; }
  const CriticalParityController& critical_ctl() const { return ctl_; }
  std::uint8_t interleave_max() const { return max_interleave_; }
  std::uint8_t desired_interleave() const { return desired_interleave_; }
  std::uint8_t active_interleave() const { return active_interleave_; }
  std::uint64_t interleave_changes() const { return interleave_changes_; }
  std::uint64_t critical_gap_changes() const { return crit_gap_changes_; }
  std::uint64_t stream_fec_cap_changes() const {
    return stream_fec_cap_changes_;
  }

  // rekey 提升后两条流一起换代. 只换一条会让关键包继续用旧密钥发, 而旧代
  // 已经进入"只收不发"状态 — 对端照样能解, 但两边的代际从此错开.
  void set_session(crypto::Session* s) {
    stream_.set_session(s);
    critical_.set_session(s);
  }

  // 装不进一个片, 被降级成块编码的"关键包"数量. 这个数必须能被看见:
  // 静默丢弃是最坏的处理方式, 静默降级至少留下了痕迹.
  std::uint64_t demoted() const { return demoted_; }
  const LayeredObservation& observed() const { return obs_; }
  std::uint64_t sent_wire_bytes() const { return sent_wire_bytes_; }
  std::uint64_t critical_settled() const { return obs_.critical_settled; }
  // 仅单测使用.
  bool idle() const;
  bool adaptive() const { return adaptive_; }
  // 每条流只存一点节奏状态和最多一个块的 pending, 但 flow ID 由对端/本地
  // 不断变化; 不设上限时, 长期换 ID 会让这张表只增不减.
  static constexpr std::size_t kMaxAdaptiveFlows = 128;
  // 这两个读数供面板前的断言与单测确认"换流 ID 不会把内存撑大, 淘汰也没丢
  // 待发包".
  std::size_t adaptive_flows() const { return aflows_.size(); }
  std::uint64_t adaptive_evicted() const { return adaptive_evicted_; }

  // 打开发送侧整形. 未调用时行为与旧版完全一致 (单测/仿真不受影响).
  // budget 非空时与 TCP 流代理共享同一份路径速率估计.
  void enable_pacing(const PaceConfig& cfg, std::int64_t now_ns,
                     std::shared_ptr<LinkBudget> budget = nullptr) {
    PaceConfig pace = cfg;
    pace.block_service_ns =
        std::max<std::int64_t>(0, stream_.config().paced_reassembly_ns -
                                      stream_.config().reassembly_ns);
    pacer_.configure(pace, now_ns, std::move(budget));
  }
  void on_rtt_sample(std::int64_t rtt_ns, std::int64_t now_ns) {
    pacer_.on_rtt_sample(rtt_ns, now_ns);
  }
  const PaceStats& pace_stats() const { return pacer_.stats(); }

 private:
  struct AdaptiveFlow {
    FlowDensity density;
    std::int64_t open_ns = 0;
    std::size_t pending_bytes = 0;
    std::vector<std::vector<std::uint8_t>> pending;
  };
  void adaptive_add(std::uint32_t flow, std::span<const std::uint8_t> plain,
                    std::int64_t now_ns);
  void adaptive_flush_flow(AdaptiveFlow& f, std::int64_t now_ns);
  void adaptive_flush_due(std::int64_t now_ns);
  void adaptive_flush_all(std::int64_t now_ns);
  double adaptive_loss_est(std::int64_t now_ns);
  bool critical_bursty(std::int64_t now_ns) const;
  void update_adaptive_controls(std::int64_t now_ns);
  void apply_effective_interleave(std::int64_t now_ns);
  void apply_stream_fec_budget(std::int64_t now_ns);
  bool congested(std::int64_t now_ns) const {
    return pacer_.enabled() &&
           (pacer_.congested(now_ns) || pacer_.paused(now_ns) ||
            pacer_.stream_delayed(now_ns));
  }
  std::uint8_t adaptive_copies_for(double p, std::int64_t now_ns) const;
  void adaptive_flush_encoding(std::vector<std::vector<std::uint8_t>>& frames,
                               double p, std::int64_t now_ns);
  std::int64_t adaptive_next_deadline() const;

  BlockIdSpace ids_;  // 必须声明在两条流之前: 它们持有它的指针
  BlockSender stream_;
  BlockSender critical_;
  CriticalParityController ctl_;
  bool adaptive_ = false;
  std::unordered_map<std::uint32_t, AdaptiveFlow> aflows_;
  ByteRateMeter critical_meter_;
  std::uint64_t adaptive_evicted_ = 0;
  // 反馈样本更新时间, 供 adaptive 在两个控制口径之间选较新的一个.
  double stream_obs_fail_ = 0.0;
  std::int64_t last_stream_sample_ns_ = -1;
  std::int64_t last_crit_sample_ns_ = -1;
  struct SentBlock {
    std::uint8_t data_shards = 0;
    std::uint8_t total_shards = 0;
    std::uint8_t sent = 0;
    std::uint8_t cls = 0;
    std::uint32_t bytes = 0;
  };
  std::map<std::uint32_t, SentBlock> sent_blocks_;
  std::uint64_t sent_wire_bytes_ = 0;
  std::uint32_t sent_history_floor_ = 0;
  Feedback last_receipt_{};
  Feedback loss_sample_{};
  std::uint64_t demoted_ = 0;
  LayeredObservation obs_{};
  SendPacer pacer_;
  // 自适应交织 / 关键副本间隔联动状态.
  bool adaptive_interleave_enabled_ = false;
  std::uint8_t max_interleave_ = 1;
  std::uint8_t desired_interleave_ = 1;
  std::uint8_t active_interleave_ = 1;
  std::uint64_t interleave_changes_ = 0;
  std::int64_t interleave_since_ns_ = 0;
  std::int64_t last_run_evidence_ns_ = -1;
  std::int64_t crit_gap_base_ns_ = 0;
  std::int64_t crit_gap_high_ns_ = 0;
  bool crit_gap_high_ = false;
  std::int64_t crit_gap_since_ns_ = 0;
  std::uint64_t crit_gap_changes_ = 0;
  bool stream_fec_capped_ = false;
  std::int64_t stream_fec_clear_since_ns_ = -1;
  std::uint64_t stream_fec_cap_changes_ = 0;
  std::int64_t rate_prev_fb_ns_ = -1;
};

// 接收侧. 乱序, 重复, 缺片, 伪造, 都当成正常输入处理 — 这条链路上它们
// 不是异常, 是常态. 真正的"异常"只有一种: 解密失败.
class BlockReceiver {
 public:
  BlockReceiver(crypto::Session* session, BlockConfig cfg);

  // 吃一个 datagram (含 20 字节外层头). 解出一块整的时返回 true 并填 out.
  bool feed(std::span<const std::uint8_t> dg, std::int64_t now_ns,
            std::vector<std::uint8_t>* out, std::uint32_t* out_block_id);
  // 已拆过外层头的片. 主循环先 unwrap 再调用它, 避免同一包解两次掩码.
  // sess 是解出这个包的那一代; 块的第一个片会把它记在槽位上, 之后整块
  // 都用它解密 (rekey 期间新旧代的片可能交错到达). out_auth_sess 若非空,
  // 在整块通过 AEAD 认证交付时返回实际完成解密的那一代, 供 SessionSet 确认
  // 提升.
  bool feed(const fec::ShardHeader& h, std::span<const std::uint8_t> body,
            crypto::Session* sess, std::int64_t now_ns,
            std::vector<std::uint8_t>* out, std::uint32_t* out_block_id,
            crypto::Session** out_auth_sess = nullptr);
  bool feed(const fec::ShardHeader& h, std::span<const std::uint8_t> body,
            std::int64_t now_ns, std::vector<std::uint8_t>* out,
            std::uint32_t* out_block_id);

  // rekey 后发送/接收层切到新代.
  void set_session(crypto::Session* s) { session_ = s; }
  // 是否还有槽位引用这一代会话. SessionSet::expire 用它决定能不能释放旧代.
  bool holds_session(const crypto::Session* s) const;

  // 释放超时的半块. 不调它, 缺片的块会永远占着槽位; 而且"丢了"这件事
  // 就永远统计不到 — 那正是 FEC 最需要知道的数字.
  void poll(std::int64_t now_ns);

  // 下一个必须再调 poll() 的时刻 (半块超时 / 宽限期结束). 没有活动槽位时
  // 返回 kNoDeadlineNs. 判据与 poll() 一一对应, 改一边必须改另一边.
  std::int64_t next_deadline_ns(std::int64_t now_ns) const;

  // 产出一份观测, 交给对端. 观测在接收侧算, 因为只有这里知道"缺了什么".
  // 调用频率由上层定 (默认 fb_ms=200ms, 可配 10..1000ms), 本层不持有时钟.
  Feedback feedback(std::int64_t now_ns);
  // 生产反馈用已到期的对端发送边界按类结算, 使本端计数与对端的发片账对齐.
  void note_peer_sent_through(std::uint32_t stream_through,
                              std::uint32_t critical_through,
                              std::int64_t now_ns);
  Feedback wire_feedback(std::int64_t now_ns, std::uint32_t sent_stream,
                         std::uint32_t sent_critical);

  const metrics::Snapshot& snapshot(std::int64_t now_ns) {
    return mon_.snapshot(now_ns);
  }
  const BlockConfig& config() const { return cfg_; }
  const BlockStats& stats() const { return stats_; }

 private:
  // 槽位数必须容得下"重组死线 + 宽限期 × 块速率". 默认各 60ms, 500 块/s 约 60
  // 个并发块, 再留余量给突发与交织暂存. 给小了的症状不是报错, 是擦除率的分母
  // 悄悄变小 (被覆盖的槽位没结算), 表现为"链路明明很烂, 估计却很干净".
  static constexpr std::size_t kSlots = 256;

  struct Slot {
    std::uint32_t id = 0;
    bool used = false;
    // 已结算 (交付完成 / 超时放弃). 槽位不立刻释放: 块"凑够 k 片"的那一刻,
    // 其余校验片很可能还在路上, 它们必须落回原块 — 既为了不重开一块,
    // 也为了把"这一块到底丢了几片"数完整.
    bool done = false;
    bool delivered = false;
    std::uint8_t cls = fec::kClassStream;
    std::uint8_t k = 0;
    std::uint8_t m = 0;
    std::uint16_t plain_len = 0;
    std::size_t s = 0;
    std::uint64_t seen = 0;
    std::uint8_t arrived = 0;
    std::int64_t open_ns = 0;
    // 非整形流的超时从最近一片算. 整形流使用有界的首片时限与发送边界.
    std::int64_t last_ns = 0;
    std::int64_t settled_ns = 0;
    std::uint64_t wire = 0;
    // 解这一块用的那一代会话 (首片到达时记下). rekey 后旧代的尾片仍然按旧代
    // 解, 否则整块会被误判成认证失败.
    crypto::Session* sess = nullptr;
    std::vector<std::vector<std::uint8_t>> shards;
  };

  Slot* find_slot(std::uint32_t id);
  Slot* slot_for(std::uint32_t id, std::int64_t now_ns);
  // 结算交付: 置 done 并清片缓冲. 观测不在这里结束 — 见 poll().
  void settle(Slot* s, bool delivered, std::int64_t now_ns);
  // 观测结算: 宽限期结束时把"这一块收到过几片"记进观测层, 然后释放槽位.
  void finalize(Slot* s, std::int64_t now_ns);
  std::int64_t incomplete_deadline(const Slot& s) const;
  void record_receipt(const Slot& s);

  // 每类一份累计计数器. 连续流驱动 LossMonitor, 关键流驱动
  // CriticalParityController, 两类分开统计避免把 k=1
  // 关键块的片级擦除率混进连续流控制环.
  struct ClassTally {
    std::uint32_t blocks = 0;
    std::uint32_t blocks_lost = 0;
    std::uint64_t shards_expected = 0;
    std::uint64_t shards_erased = 0;
  };

  crypto::Session* session_;
  BlockConfig cfg_;
  std::vector<Slot> slots_;
  std::vector<std::uint8_t> joined_;  // k*s 字节, 重组出来的密文
  std::vector<std::uint8_t> plain_;   // k*s-16 字节, 解密结果
  std::vector<std::uint8_t*> ptr_;
  metrics::LossMonitor mon_;
  struct ReceivedBlock {
    std::uint64_t seen = 0;
    std::size_t shard_size = 0;
    std::uint16_t plain_len = 0;
    std::uint8_t shards = 0;
    std::uint8_t k = 0;
    std::uint8_t cls = 0;
    bool delivered = false;
  };
  struct SendFence {
    std::uint32_t through;
    std::int64_t ready_ns;
  };
  std::map<std::uint32_t, ReceivedBlock> received_blocks_;
  std::deque<SendFence> peer_fences_stream_;
  std::deque<SendFence> peer_fences_critical_;
  std::uint32_t peer_ready_stream_ = 0;
  std::uint32_t peer_ready_critical_ = 0;
  Feedback receipt_{};
  ClassTally tally_[2];
  BlockStats stats_{};
};

}  // namespace ga::wire
