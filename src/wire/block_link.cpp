#include "wire/block_link.h"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <utility>

#include "fec/block_codec.h"

namespace ga::wire {
namespace {

// ga/3 起 record/shard 由外层头的 kind 分流, 片首字节不再可见. 这条断言
// 保留为内层校验: 0x04 不能被任何记录层类型占用, 否则解掩码后两个编号空间
// 又会重叠 — 而那种重叠只会在"某天新增一个记录类型"时以静默误判出现.
static_assert(fec::kFrameShard < 0x10,
              "shard type must stay in shard id range (first byte < 0x10)");
static_assert(fec::kFrameShard != crypto::kRecordData &&
                  fec::kFrameShard != crypto::kRecordPad &&
                  fec::kFrameShard != crypto::kRecordFeedback,
              "shard type collides with a record frame type; rx cannot demux "
              "by first byte");

std::size_t div_ceil(std::size_t a, std::size_t b) { return (a + b - 1) / b; }

}  // namespace

BlockSender::BlockSender(crypto::Session* session, BlockConfig cfg,
                         BlockIdSpace* shared)
    : session_(session),
      cfg_(cfg),
      ids_(shared != nullptr ? shared : &own_ids_) {
  if (cfg_.shard_min == 0) {
    cfg_.shard_min = 1;
  }
  if (cfg_.shard_max < cfg_.shard_min) {
    cfg_.shard_max = cfg_.shard_min;
  }
  // 片必须装进一个 datagram. 夹住而不是拒绝: 拒绝会让"参数错"表现为一条
  // 发不出去的数据, 而夹住只是少一点片长 — 但计数必须留下, 否则这个
  // 配置错误会一直隐形 (仿真台上永远看不见, 真线上一发就碎).
  if (cfg_.shard_max > kMaxShardBody) {
    cfg_.shard_max = kMaxShardBody;
    stats_.shard_max_clamped += 1;
  }
  // 交织深度夹到 [1, 8]. 上界不是数学约束, 是交互约束: d 让块完成时间变成
  // d 倍, 也让人一次 poll 吐出 d 倍的片; 再大就不是"抗突发"而是"换个方式
  // 制造突发". 下界 1 = 关闭, 语义必须保留 — 它是拿来回滚和做对照的.
  if (cfg_.interleave < 1) {
    cfg_.interleave = 1;
  }
  if (cfg_.interleave > 8) {
    cfg_.interleave = 8;
  }
  if (cfg_.interleave_hold_ns < 0) {
    // 必须**大于 (d−1) 个块周期**, 所以取 d 倍.
    //
    // 卡满这个阀门的失败极隐蔽: 第 0 块封出于 T, 第 d−1 块的死线是
    // T+(d−1)·block_delay, 但它的 open_ns 要等 T 之后第一个包才落定,
    // 实际封出晚一个 poll 周期. 阀门若按 (d−1) 倍算, 就正好早那一个周期打开 —
    // 每块都单独走, 交织一次也没生效, 而 `ilv_fallbacks` 还在自增,
    // 面板上看着像"交织开着, 只是没凑够", 实际上它永远凑不够.
    //
    // 第一版取 1 倍 (= block_delay), 结果 d=2 完全白干, d=3 反而比 d=1 更差:
    // d=3 要等 3 块, 阀门 2 倍, 第 3 块还没封出就放行了 — 每两块一组,
    // 组内只交织到 2 重, 却多付了一份暂存延迟.
    cfg_.interleave_hold_ns =
        cfg_.block_delay_ns * static_cast<std::int64_t>(cfg_.interleave);
  }
  data_ptr_.resize(fec::kMaxDataShards);

  metrics::LossMonitor::Config mc;
  mc.k = cfg_.k;
  mc.target_fail = static_cast<double>(cfg_.target_ppm) / 1e6;
  mon_ = metrics::LossMonitor(mc);
}

void BlockSender::on_feedback(const Feedback& fb, std::int64_t now_ns) {
  stats_.fb_received += 1;
  // 第一份只建立基线. 它自己不含"差值", 任何从它算出来的比例都是错的
  // (会把对端开机以来的全部历史当成这一瞬间的链路质量).
  if (!fb_any_) {
    fb_any_ = true;
    last_fb_blocks_ = fb.blocks;
    last_shards_exp_ = fb.shards_expected;
    last_shards_era_ = fb.shards_erased;
    last_run_sum_ = fb.run_sum;
    last_run_cnt_ = fb.run_count;
    mon_.tick(now_ns);
    return;
  }

  // 块计数倒退 ⇒ 这份反馈比已处理的更旧 (重排, 重放, 或对端重启后的旧包).
  // 用它算差值会得到一个巨大的负数 (按无符号就是天文数字), 进而把估计值
  // 推到 100% 并锁死停码.
  if (fb.blocks < last_fb_blocks_ &&
      last_fb_blocks_ - fb.blocks < 0x80000000u) {
    stats_.fb_stale += 1;
    mon_.tick(now_ns);
    return;
  }

  const std::uint32_t d_blocks = fb.blocks - last_fb_blocks_;
  const std::uint32_t d_exp = fb.shards_expected - last_shards_exp_;
  const std::uint32_t d_era = fb.shards_erased - last_shards_era_;
  const std::uint32_t d_run_sum = fb.run_sum - last_run_sum_;
  const std::uint32_t d_run_cnt =
      static_cast<std::uint32_t>(fb.run_count) - last_run_cnt_;

  last_fb_blocks_ = fb.blocks;
  last_shards_exp_ = fb.shards_expected;
  last_shards_era_ = fb.shards_erased;
  last_run_sum_ = fb.run_sum;
  last_run_cnt_ = fb.run_count;

  // 一份反馈里连一片都没有 ⇒ 没有新证据. 这时候"擦除率 0%"是个假命题,
  // 拿它去减冗余正是自激的起点.
  if (d_exp == 0 || d_era > d_exp) {
    stats_.fb_stale += 1;
    mon_.tick(now_ns);
    return;
  }
  stats_.fb_applied += 1;

  metrics::RemoteSample rs;
  rs.erasure = static_cast<double>(d_era) / static_cast<double>(d_exp);
  rs.shards = d_exp;
  rs.blocks = d_blocks;
  rs.mean_run = d_run_cnt > 0 ? static_cast<double>(d_run_sum) /
                                    static_cast<double>(d_run_cnt)
                              : 0.0;
  mon_.on_remote(rs);
  mon_.tick(now_ns);

  const metrics::Decision& d = mon_.decision();
  std::uint8_t next = cfg_.m;
  if (d.paused) {
    // 停码: 链路烂到 FEC 救不了, 冗余只会把同一条坏路径压得更满.
    next = 0;
  } else if (d.action == metrics::FecAction::kAdaptive) {
    next = d.parity;
  }  // warmup: 保持原值, 不用 0 去覆盖一个有意设定的初值
  if (next != cfg_.m) {
    stats_.parity_changes += 1;
    cfg_.m = next;
  }
}

void BlockSender::add(std::span<const std::uint8_t> plain, std::int64_t now_ns,
                      SendClass prio) {
  if (stalled_ || plain.empty()) {
    return;
  }
  // 包间隔要在这里量, 不是封块时量. 封块被死线延迟, 被交织暂存, 都不改变
  // 应用层真正的发包节奏 — 而只有那个节奏能回答"攒批攒得到第二个包吗".
  if (have_last_add_) {
    const std::int64_t g = now_ns - last_add_ns_;
    // 超过 1 秒当作"流停过", 整段丢掉不参与平滑. 一次停顿若被计入基线,
    // 恢复后的密集流会被误判成稀疏, 白关掉攒批好几秒.
    if (g > 0 && g < 1'000'000'000) {
      gap_ema_ = have_gap_ ? (gap_ema_ * 7 + static_cast<std::uint64_t>(g)) / 8
                           : static_cast<std::uint64_t>(g);
      have_gap_ = true;
      stats_.gap_ns = gap_ema_;
    }
  }
  last_add_ns_ = now_ns;
  have_last_add_ = true;

  if (!open_) {
    open_ = true;
    open_ns_ = now_ns;
    pending_prio_ = prio;
  }
  // 装不下就先出块, 绝不把一个 datagram 劈成两半: 劈开就意味着"一个包丢了
  // 影响两块", 而块之间本应相互独立.
  const std::size_t cap =
      static_cast<std::size_t>(cfg_.k) * cfg_.shard_max - crypto::kTagLen;
  if (pending_ + plain.size() > cap) {
    flush_internal(now_ns);
    if (stalled_) {
      return;
    }
    if (!open_) {
      open_ = true;
      open_ns_ = now_ns;
      pending_prio_ = prio;
    }
  }
  buf_.insert(buf_.end(), plain.begin(), plain.end());
  pending_ += plain.size();

  // 两种情形走同一个动作: 关键流一直不等 (eager); 稀疏流则由实测的包间隔
  // 把 wait 压到 0 — 60/64 tick 的游戏每 16ms 才一个包, 12ms 的死线永远落在
  // 下一个包之前, 等下去只是把包扣在手里.
  //
  // 这两者必须在这里合成一个分支, 而不是让 poll 去发现: poll 可能很久才被调,
  // 而"死线早于下一个包"这件事是**已知**的, 没有理由还要等一次 poll 才动.
  const bool hold_off = !cfg_.eager && effective_hold_ns() == 0;
  if (hold_off) {
    // 只记"被自适应关掉"的那一种. eager 是按设计不等, 不是退化, 不能混进
    // 这个计数器 — 否则关键流的这一列会永远是 blocks, 看不出任何信息.
    stats_.hold_disabled += 1;
  }
  if (!stalled_ && (cfg_.eager || hold_off)) {
    flush_internal(now_ns);
  }
}

void BlockSender::add_deferred(std::span<const std::uint8_t> plain,
                               std::int64_t now_ns, SendClass prio) {
  if (stalled_ || plain.empty()) {
    return;
  }
  if (!open_) {
    open_ = true;
    open_ns_ = now_ns;
    pending_prio_ = prio;
  }
  const std::size_t cap =
      static_cast<std::size_t>(cfg_.k) * cfg_.shard_max - crypto::kTagLen;
  if (pending_ + plain.size() > cap) {
    flush_internal(now_ns);
    if (stalled_) {
      return;
    }
    if (!open_) {
      open_ = true;
      open_ns_ = now_ns;
      pending_prio_ = prio;
    }
  }
  if (pending_ + plain.size() > cap) {
    stats_.dropped_oversize += 1;
    return;
  }
  buf_.insert(buf_.end(), plain.begin(), plain.end());
  pending_ += plain.size();
}

std::int64_t BlockSender::effective_hold_ns() const {
  if (cfg_.eager) {
    return 0;
  }
  if (cfg_.block_delay_ns <= 0) {
    return cfg_.block_delay_ns;
  }
  if (!have_gap_) {
    // 还没有间隔样本. 这里必须乐观 — 密集流是攒批的主场, 而流刚开始时
    // 攒批恰好是最该生效的时刻 (一批积压数据正在等). 反过来, 稀疏流会在
    // 第 3 个包之后立刻被纠正, 代价只是头两块各多等一次.
    return cfg_.block_delay_ns;
  }
  if (gap_ema_ >= static_cast<std::uint64_t>(cfg_.block_delay_ns)) {
    // 死线不晚于下一个包到达 — 等着也是等不来, 那就不等.
    return 0;
  }
  return cfg_.block_delay_ns;
}

void BlockSender::flush_internal(std::int64_t now_ns) {
  if (pending_ == 0 || stalled_) {
    return;
  }
  const SendClass prio = pending_prio_;
  pending_prio_ = SendClass::kCritical;
  // 这块从开块到封块实际等了多久 — 它就是 FEC 加在这个包上的延迟税.
  // 和 block_delay_ns 的差, 正是自适应退回去的那一份.
  stats_.hold_ns = (open_ && now_ns > open_ns_)
                       ? static_cast<std::uint64_t>(now_ns - open_ns_)
                       : 0;

  const std::size_t tag = crypto::kTagLen;
  const std::size_t need = pending_ + tag;

  // 片数先由"片长不得小于 shard_min"反推, 再被目标 k 封顶.
  // 这条顺序很关键: 小载荷会自动变成 k=1 (等价于"多副本"), 而不是被硬塞进
  // 6 个几乎全是填充的片里. 那 6 片的带宽开销会到 30 倍, 而收益是零.
  std::size_t kk = div_ceil(need, cfg_.shard_min);
  if (kk < 1) {
    kk = 1;
  }
  if (kk > cfg_.k) {
    kk = cfg_.k;
  }
  const std::uint8_t k = static_cast<std::uint8_t>(kk);
  std::size_t s = div_ceil(need, kk);
  if (s < cfg_.shard_min) {
    s = cfg_.shard_min;
  }
  if (s > cfg_.shard_max) {
    s = cfg_.shard_max;
  }
  if (s * k < need) {
    // 参数自相矛盾 (cap 算错 / k 太小装不下 shard_max 以上的一段).
    // 宁可不出块, 但必须留下痕迹: 静默丢弃是这一层最坏的失败方式.
    stats_.dropped_oversize += 1;
    buf_.clear();
    pending_ = 0;
    open_ = false;
    return;
  }

  const std::size_t padded_plain = s * kk - tag;
  sealed_.resize(s * kk);

  fec::ShardHeader h;
  h.cls = cfg_.cls;
  h.block_id = ids_->next;
  h.k = k;
  h.m = cfg_.m;
  h.plain_len = static_cast<std::uint16_t>(pending_);
  std::array<std::uint8_t, 9> aad{};
  fec::block_aad(h, &aad);

  // 补零到整块长度. 注意补的是**明文**, 不是密文: 这样 tag 恰好落在最后一
  // 片尾部, 整块密文正好等于 k*s, 可以被 k 整除, 不需要"tag 单独成片"这种
  // 既拉高 n 又拉低 MDS 余量的做法.
  buf_.resize(padded_plain, 0);
  if (!session_->seal_block(h.block_id, aad, buf_, sealed_.data())) {
    // 只有一种可能: 块号用尽. 停发比回绕安全 — 回绕是 nonce 复用.
    stalled_ = true;
    buf_.clear();
    pending_ = 0;
    open_ = false;
    return;
  }

  const std::uint8_t n = static_cast<std::uint8_t>(h.k + h.m);
  const std::size_t total = static_cast<std::size_t>(n);

  // 封好的块先进暂存队列, 不直接进 out. 交织的全部实现就在这一步的"延迟"上:
  // 一块封好后要等后面的块跟上来, 两侧的片才可能交替上线.
  stage_.emplace_back();
  Staged& st = stage_.back();
  st.sealed_ns = now_ns;
  st.prio = prio;
  st.shards.resize(total);
  st.due_ns.resize(total);
  const std::int64_t gap = cfg_.parity_gap_ns > 0 ? cfg_.parity_gap_ns : 0;
  for (std::size_t i = 0; i < total; ++i) {
    st.shards[i].resize(crypto::kOuterHdrLen + s);
    // 数据片 (0..k-1) 立即上线; 校验片 (k..n-1) 按间隔依序顺延. 只有关键类
    // (k=1) 会配置非零间隔, 所以这就是"第 i 份副本在 +i*间隔".
    st.due_ns[i] = (gap == 0 || i < kk)
                       ? now_ns
                       : now_ns + static_cast<std::int64_t>(i - kk + 1) * gap;
  }

  for (std::size_t i = 0; i < total; ++i) {
    fec::ShardHeader sh = h;
    sh.index = static_cast<std::uint8_t>(i);
    std::array<std::uint8_t, fec::kShardHeaderLen> inner{};
    fec::write_shard_header(inner.data(), sh);
    if (!session_->seal_shard_header(
            inner, std::span<std::uint8_t, crypto::kOuterHdrLen>(
                       st.shards[i].data(), crypto::kOuterHdrLen))) {
      stats_.dropped_oversize += 1;
      st.shards.clear();
      stage_.pop_back();
      buf_.clear();
      pending_ = 0;
      open_ = false;
      return;
    }
    std::uint8_t* body = st.shards[i].data() + crypto::kOuterHdrLen;
    if (i < kk) {
      std::memcpy(body, sealed_.data() + i * s, s);
      data_ptr_[i] = body;
    }
  }
  // 校验片指针单独收集: encode 要求 parity 从 0 起连续, 不能有洞.
  std::vector<std::uint8_t*> par(static_cast<std::size_t>(h.m));
  for (std::uint8_t i = 0; i < h.m; ++i) {
    par[i] = st.shards[static_cast<std::size_t>(k) + i].data() +
             crypto::kOuterHdrLen;
  }
  if (h.m > 0) {
    fec::encode(k, h.m, s, data_ptr_.data(), par.data());
  }

  stats_.blocks += 1;
  stats_.shards += n;
  stats_.payload += pending_;
  const std::uint64_t wire =
      static_cast<std::uint64_t>(total) * (crypto::kOuterHdrLen + s);
  stats_.wire += wire;
  // 观测层也要拿到这两个数, 否则 snapshot().amplification 永远是 0.
  // 仿真台的"实测倍率"是从 BlockStats 直接算的, 所以这个缺口一直没被
  // 发现 — 直到真实隧道想从面板读它. on_bytes 只记账, 不碰控制环.
  mon_.on_bytes(pending_, wire);
  if (cfg_.cls == fec::kClassCritical) {
    stats_.crit_blocks += 1;
    stats_.crit_shards += n;
  }
  if (stage_.size() > stats_.ilv_peak_staged) {
    stats_.ilv_peak_staged = stage_.size();
  }

  ++ids_->next;
  // 块号记录. 上限 4096 条: 只服务"把对端交付前沿翻译成已定论块数", 而后
  // 者最多落后几十个块 — 留两个数量级的余量是为了容忍反馈长时间丢失.
  id_ring_.push_back(h.block_id);
  while (id_ring_.size() > kIdRing) {
    id_ring_.pop_front();
    ++id_ring_first_;
  }
  buf_.clear();
  pending_ = 0;
  open_ = false;
}

bool BlockSender::sealed_id(std::uint64_t n, std::uint32_t* out) const {
  if (out == nullptr || n < id_ring_first_ ||
      n >= id_ring_first_ + id_ring_.size()) {
    return false;
  }
  *out = id_ring_[static_cast<std::size_t>(n - id_ring_first_)];
  return true;
}

int BlockSender::poll(std::int64_t now_ns,
                      std::vector<std::vector<std::uint8_t>>* out) {
  return poll_impl(now_ns, out, nullptr);
}

int BlockSender::poll_tagged(std::int64_t now_ns, std::vector<OutFrame>* out) {
  return poll_impl(now_ns, nullptr, out);
}

int BlockSender::poll_impl(std::int64_t now_ns,
                           std::vector<std::vector<std::uint8_t>>* out,
                           std::vector<OutFrame>* tagged) {
  if (out == nullptr && tagged == nullptr) {
    return 0;
  }
  const std::int64_t hold = effective_hold_ns();
  if (open_ && !stalled_ && hold >= 0 && now_ns - open_ns_ >= hold) {
    flush_internal(now_ns);
  }
  if (stage_.empty()) {
    return 0;
  }

  const std::size_t depth = cfg_.interleave > 0 ? cfg_.interleave : 1;
  // 攒批被判为无效时, 交织也不该再等: 等 d 个块要跨 d 个包间隔, 和 block_delay
  // 是同一笔税, 只是记在另一个计数器上. 两处必须一起退, 否则只退一半 —
  // 表现是"延迟没降下来, 但 block_delay 那一列已经显示 0 了".
  const std::int64_t ilv_wait = hold == 0 ? 0 : cfg_.interleave_hold_ns;
  if (!force_release_ && stage_.size() < depth) {
    // 还没凑够交织组. 慢速流可能永远凑不够, 所以必须有等待上限 —
    // 宁可没有交织, 也不能把包静默地扣在手里.
    if (now_ns - stage_.front().sealed_ns < ilv_wait) {
      return 0;
    }
    stats_.ilv_fallbacks += 1;
  }

  bool any = false;
  auto emit = [&](Staged& s) {
    std::vector<std::uint8_t> bytes = std::move(s.shards[s.next]);
    s.next += 1;
    if (tagged != nullptr) {
      OutFrame f;
      f.bytes = std::move(bytes);
      f.cls = s.prio;
      tagged->push_back(std::move(f));
    } else {
      out->push_back(std::move(bytes));
    }
    any = true;
  };
  auto pop_done_front = [&]() {
    while (!stage_.empty() &&
           stage_.front().next >= stage_.front().shards.size()) {
      const std::uint64_t held =
          static_cast<std::uint64_t>(now_ns - stage_.front().sealed_ns);
      stats_.ilv_hold_ns += held;
      if (held > stats_.ilv_hold_ns_max) {
        stats_.ilv_hold_ns_max = held;
      }
      stage_.pop_front();
    }
  };
  if (cfg_.parity_gap_ns > 0) {
    // 有发送间隔时不能按交织轮转一次性吐完: 每块各自看自己的 due_ns.
    // 关键类 interleave 固定为 1, 不需要跨块轮转; 逐个块放行到期片, 这样
    // 后封出的块的数据片不会被前面那块还在等待的校验片堵住.
    for (Staged& s : stage_) {
      while (s.next < s.shards.size()) {
        if (!force_release_ && s.due_ns[s.next] > now_ns) {
          break;
        }
        emit(s);
      }
    }
    pop_done_front();
    return any ? 1 : 0;
  }

  // 轮转发: 一次取 min (depth, 待发块数) 块, 从每块各取一片, 转一圈再转下一圈.
  // 于是线上的相邻 depth 片一定属于 depth 个不同的块 — 一次长度为 depth 的
  // 突发被打成"每块各丢 1 片", 这正是交织要买的东西.
  while (!stage_.empty()) {
    const std::size_t take = stage_.size() < depth ? stage_.size() : depth;
    for (;;) {
      bool round_any = false;
      for (std::size_t i = 0; i < take; ++i) {
        Staged& s = stage_[i];
        if (s.next >= s.shards.size()) {
          continue;
        }
        emit(s);
        round_any = true;
      }
      if (!round_any) {
        break;
      }
    }
    pop_done_front();
  }
  return any ? 1 : 0;
}

int BlockSender::flush(std::int64_t now_ns,
                       std::vector<std::vector<std::uint8_t>>* out) {
  return flush_impl(now_ns, out, nullptr);
}

int BlockSender::flush_tagged(std::int64_t now_ns, std::vector<OutFrame>* out) {
  return flush_impl(now_ns, nullptr, out);
}

int BlockSender::flush_impl(std::int64_t now_ns,
                            std::vector<std::vector<std::uint8_t>>* out,
                            std::vector<OutFrame>* tagged) {
  if (open_ && !stalled_) {
    flush_internal(now_ns);
  }
  if (out == nullptr && tagged == nullptr) {
    return 0;
  }
  // 收尾必须绕过交织的等待: 只剩一块时它可能永远凑不齐交织组,
  // 而"流结束了"正是最不能扣包的场合.
  force_release_ = true;
  const int r = poll_impl(now_ns, out, tagged);
  force_release_ = false;
  return r;
}

std::int64_t BlockSender::next_deadline_ns(std::int64_t now_ns) const {
  if (stalled_) {
    return kNoDeadlineNs;
  }
  // 判据必须与 poll() 一一对应: 多给一个"不会发生"的死线只是多醒一次,
  // 少给一个就是睡过头, 块比配置的死线晚半拍.
  const std::int64_t hold = effective_hold_ns();
  std::int64_t at = kNoDeadlineNs;
  if (open_ && hold >= 0) {
    at = open_ns_ + hold;
  }
  if (!stage_.empty()) {
    if (cfg_.parity_gap_ns > 0) {
      // 下一片到期的准确时刻. 必须与 poll() 的放行判据逐片对应 — 少算一个
      // 死线, 后面几份副本就要等下一次别的定时事件才能发出去.
      if (force_release_) {
        at = std::min(at, now_ns);
      } else {
        std::int64_t due = kNoDeadlineNs;
        for (const Staged& s : stage_) {
          if (s.next < s.shards.size() && s.due_ns[s.next] < due) {
            due = s.due_ns[s.next];
          }
        }
        at = std::min(at, due);
      }
    } else {
      const std::size_t depth = cfg_.interleave > 0 ? cfg_.interleave : 1;
      // 这三种情况下 poll() 立刻放行 (凑够了交织组, 或攒批被判无效时交织
      // 也跟着退, 见 poll() 里的 ilv_wait), 所以死线就是"现在".
      if (force_release_ || hold == 0 || stage_.size() >= depth) {
        at = std::min(at, now_ns);
      } else {
        at = std::min(at, stage_.front().sealed_ns + cfg_.interleave_hold_ns);
      }
    }
  }
  return at;
}

BlockReceiver::BlockReceiver(crypto::Session* session, BlockConfig cfg)
    : session_(session), cfg_(cfg) {
  slots_.resize(kSlots);
  ptr_.resize(fec::kMaxDataShards);
  for (Slot& s : slots_) {
    s.shards.resize(fec::kMaxTotalShards);
  }
  metrics::LossMonitor::Config mc;
  mc.k = cfg_.k;
  mon_ = metrics::LossMonitor(mc);
}

BlockReceiver::Slot* BlockReceiver::find_slot(std::uint32_t id) {
  for (Slot& s : slots_) {
    if (s.used && s.id == id) {
      return &s;
    }
  }
  return nullptr;
}

BlockReceiver::Slot* BlockReceiver::slot_for(std::uint32_t id,
                                             std::int64_t now_ns) {
  Slot* free_slot = nullptr;
  Slot* oldest_done = nullptr;
  Slot* oldest_active = nullptr;
  for (Slot& s : slots_) {
    if (!s.used) {
      if (free_slot == nullptr) {
        free_slot = &s;
      }
      continue;
    }
    // 已结算的槽位仍然要能被找到 — 那几片迟到的尾片必须落回原来那块.
    if (s.id == id) {
      return &s;
    }
    if (s.done) {
      if (oldest_done == nullptr || s.settled_ns < oldest_done->settled_ns) {
        oldest_done = &s;
      }
    } else if (oldest_active == nullptr || s.open_ns < oldest_active->open_ns) {
      oldest_active = &s;
    }
  }

  // 让位顺序: 空闲 → 已结算的里最老的 → 还在等的里最老的.
  // 这个顺序是刻意的: 抢一个已结算的槽位不损失任何进行中的重组, 抢一个还在
  // 等的槽位则会把一块本来能解出来的数据直接判死.
  Slot* t = free_slot;
  if (t == nullptr) {
    t = oldest_done;
    // 抢一个"已结算但还在宽限期里"的槽位之前, 必须先替它结算观测.
    //
    // 少了这一步, 那一块的观测就永远丢了 — 不报错, 不计数, 只是擦除率的分母
    // 悄悄少一块. 而它偏偏不是偶发: 宽限期 120ms, 500 块/s 就是 60 个并发块,
    // 槽位只要小于这个数, 被抢的永远是"刚交付, 尾片还没到"的那些 — 正好是
    // 观测层最需要的样本. 第一版这里漏了 finalize, 实测失块率算成了负数.
    if (t != nullptr) {
      finalize(t, now_ns);
    }
  }
  if (t == nullptr && oldest_active != nullptr) {
    // 槽位真用尽了: 这是唯一必须牺牲进行中块的情况, 记下来 — 它的症状是
    // "丢块数随负载变化, 与链路质量无关", 那和真的丢包完全是两回事.
    stats_.rx_evicted += 1;
    t = oldest_active;
    settle(t, false, now_ns);
    finalize(t, now_ns);
  }
  if (t == nullptr) {
    return nullptr;
  }
  t->used = true;
  t->done = false;
  t->delivered = false;
  t->id = id;
  t->k = 0;
  t->m = 0;
  t->plain_len = 0;
  t->s = 0;
  t->seen = 0;
  t->arrived = 0;
  t->open_ns = now_ns;
  t->last_ns = now_ns;
  t->settled_ns = 0;
  t->wire = 0;
  t->sess = nullptr;
  return t;
}

void BlockReceiver::settle(Slot* s, bool delivered, std::int64_t now_ns) {
  if (!s->used || s->done) {
    return;
  }
  s->done = true;
  s->delivered = delivered;
  s->settled_ns = now_ns;
  // 片缓冲立刻清掉: 宽限期只需要知道"这块已经结算过"以及它收到过哪几片,
  // 不需要那些字节. 不清的话, 每个槽位都要为一整块留缓冲.
  for (auto& v : s->shards) {
    v.clear();
  }
  // 这块再也不会解密了. 释放对会话的引用, 旧代才可能被回收.
  s->sess = nullptr;
}

void BlockReceiver::finalize(Slot* s, std::int64_t now_ns) {
  if (!s->used) {
    return;
  }
  // 观测在**宽限期结束时**才结算, 而不是在交付那一刻. 这是这一层最关键的一处
  // 顺序, 错了不会报错, 只会让擦除率虚高:
  //
  // 块一旦凑够 k 片就交付, 而它剩下的 m 片校验片通常还在路上. 若此时就结算
  // "到了 k 片, 共 n 片", 擦除率就被算成 m/n — k=6/m=3 时是 33%, 而真实
  // 擦除率可能是 0. 于是发送侧老老实实按 33% 定冗余, 越修越糟, 还查不出来.
  //
  // 等宽限期结束再数, 数的是"这一块到底到了几片", 与交付时刻无关.
  if (s->k > 0) {
    const std::uint8_t n = static_cast<std::uint8_t>(s->k + s->m);
    const bool stream = s->cls == fec::kClassStream;
    if (stream) {
      if (s->arrived == 0) {
        // 整块一片都没到: 靠块号缺口发现, 与"到了几片但不够"是两种不同的事实.
        mon_.resolve_missing(s->id, s->k, n, now_ns);
      } else {
        mon_.resolve(s->id, s->delivered, s->delivered, now_ns);
      }
    }
    // 分类累计在**这里**做, 而不是在片到达时累加: 一个块只结算一次, 所以
    // 重复片, 迟到片都不会把分母撑大. 按片累加迟早会被"同一片来了两次"骗到.
    ClassTally& t = tally_[s->cls];
    t.blocks += 1;
    t.shards_expected += n;
    t.shards_erased += static_cast<std::uint64_t>(n - s->arrived);
    if (!s->delivered) {
      t.blocks_lost += 1;
    }
    stats_.rx_settled += 1;
    if (!s->delivered) {
      stats_.rx_blocks_lost += 1;
      if (!stream) {
        stats_.rx_crit_lost += 1;
      }
    } else if (!stream) {
      stats_.rx_crit_ok += 1;
    }
  }
  s->used = false;
  s->seen = 0;
  s->arrived = 0;
  s->s = 0;
  s->wire = 0;
  s->sess = nullptr;
}

bool BlockReceiver::feed(std::span<const std::uint8_t> dg, std::int64_t now_ns,
                         std::vector<std::uint8_t>* out,
                         std::uint32_t* out_block_id) {
  crypto::OuterHeader oh;
  std::span<const std::uint8_t> body;
  if (!session_->unwrap(dg, &oh, &body)) {
    stats_.rx_shards_malformed += 1;
    return false;
  }
  if (oh.kind != crypto::kOuterKindShard) {
    // 记录帧被送进片路径: 结构上能拆开, 但 kind 不对. 计外层头错误,
    // 否则这种"路径配错"会只留下一条含糊的 malformed.
    session_->note_outer_bad();
    stats_.rx_shards_malformed += 1;
    return false;
  }
  fec::ShardHeader h;
  if (!fec::parse_shard_header(oh.shard, &h)) {
    session_->note_outer_bad();
    stats_.rx_shards_malformed += 1;
    return false;
  }
  return feed(h, body, session_, now_ns, out, out_block_id);
}

bool BlockReceiver::feed(const fec::ShardHeader& h,
                         std::span<const std::uint8_t> body,
                         crypto::Session* sess, std::int64_t now_ns,
                         std::vector<std::uint8_t>* out,
                         std::uint32_t* out_block_id,
                         crypto::Session** out_auth_sess) {
  if (out_auth_sess != nullptr) {
    *out_auth_sess = nullptr;
  }
  if (out == nullptr) {
    stats_.rx_shards_malformed += 1;
    return false;
  }
  if (h.k > fec::kMaxDataShards ||
      static_cast<unsigned>(h.k) + static_cast<unsigned>(h.m) >
          fec::kMaxTotalShards) {
    stats_.rx_shards_malformed += 1;
    return false;
  }
  const std::size_t s = body.size();
  if (s == 0 || s > cfg_.shard_max) {
    stats_.rx_shards_malformed += 1;
    return false;
  }

  Slot* slot = find_slot(h.block_id);
  if (slot == nullptr) {
    // 只有新建槽位前才查重放窗口: 宽限期内已结算的槽位仍要吸收迟到的尾片,
    // 但已交付且离开宽限期 (或掉出窗口) 的历史 block_id 绝不能再建槽, 否则
    // 重放单片会打满槽位驱逐活跃块, 并在认证前污染 LossMonitor 与 Feedback.
    crypto::Session* check_sess = sess != nullptr ? sess : session_;
    if (check_sess != nullptr && !check_sess->allows_block(h.block_id)) {
      stats_.rx_shards_late += 1;
      return false;
    }
    slot = slot_for(h.block_id, now_ns);
  }
  if (slot == nullptr) {
    stats_.rx_shards_malformed += 1;
    return false;
  }
  // 已交付的块: 尾片, 重放, 撞号都可能让它"再收到一片". 这一片仍然要计入
  // 观测 (它确实到了!), 但绝不能再触发一次交付, 也不该重新开一块.
  const bool after_delivery = slot->done;
  if (after_delivery) {
    stats_.rx_shards_late += 1;
  }
  stats_.rx_shards += 1;
  slot->wire += crypto::kOuterHdrLen + body.size();

  // 一片的片长, k, m, plain_len 必须与本块已有的一致性. 不一致只可能是两种
  // 事: 块号撞了, 或者有人在改包. 两种都按"这一片不能用"处理 — 换片长继续
  // 拼会拼出一个长度对不上, 谁都解不开的块.
  if (slot->s == 0) {
    slot->s = s;
    slot->k = h.k;
    slot->m = h.m;
    slot->plain_len = h.plain_len;
    slot->cls = h.cls;
    // 首片定代. 后续片即使来自同一块, 也可能在 rekey 边界上换了一代 —
    // 但一块只能整体用一代密钥解, 所以以首片为准, 后到的片只认片数据.
    slot->sess = sess != nullptr ? sess : session_;
  } else if (slot->s != s || slot->k != h.k || slot->m != h.m ||
             slot->plain_len != h.plain_len || slot->cls != h.cls) {
    stats_.rx_shards_malformed += 1;
    return false;
  }

  const std::uint64_t bit = std::uint64_t{1} << h.index;
  if ((slot->seen & bit) != 0) {
    stats_.rx_shards_dup += 1;
    return false;
  }
  slot->seen |= bit;
  slot->arrived = static_cast<std::uint8_t>(slot->arrived + 1);
  slot->last_ns = now_ns;
  if (!after_delivery) {
    slot->shards[h.index].assign(body.begin(), body.end());
  }
  // 观测层要吃**每一片**, 包括已交付块的尾片 — 只统计到交付为止, 会把
  // 擦除率算成 m/n (见 finalize 的注释).
  //
  // 只喂连续流. 关键流的块是 k=1, 擦除率永远落在 0 / 25 / 50 / 75 这几档上,
  // 喂进去等于往二项式方程里塞噪声: 控制器会照着它算出一个和流量的真实状态
  // 毫无关系的 m. 分层的观测意义就在这里 — 两类各有各的分母.
  if (slot->cls == fec::kClassStream) {
    mon_.on_shard(h.block_id, h.index, slot->k,
                  static_cast<std::uint8_t>(slot->k + slot->m), now_ns);
  }

  if (after_delivery || slot->arrived < slot->k) {
    return false;
  }

  // 凑够片了: 重组 → 解密. 两步都可能失败, 而且失败的处理方式相同:
  // 这块没了. 不同的是计数 — 重组失败是"片不够", 解密失败是"数据不可信".
  const std::size_t k = slot->k;
  const std::size_t total_size = k * slot->s;
  joined_.resize(total_size);
  for (std::size_t j = 0; j < k; ++j) {
    if ((slot->seen & (std::uint64_t{1} << j)) != 0) {
      std::memcpy(joined_.data() + j * slot->s, slot->shards[j].data(),
                  slot->s);
    }
    ptr_[j] = joined_.data() + j * slot->s;
  }
  bool present[fec::kMaxTotalShards] = {};
  const std::uint8_t* in_ptrs[fec::kMaxTotalShards] = {};
  const std::uint8_t n = static_cast<std::uint8_t>(slot->k + slot->m);
  for (std::size_t i = 0; i < static_cast<std::size_t>(n); ++i) {
    present[i] = (slot->seen & (std::uint64_t{1} << i)) != 0;
    in_ptrs[i] = present[i] ? slot->shards[i].data() : nullptr;
  }
  if (!fec::reconstruct(slot->k, slot->m, slot->s, present, in_ptrs,
                        ptr_.data())) {
    return false;  // 理论上不可达 (arrived >= k), 保留为断言用分支
  }

  fec::ShardHeader aad_src = h;
  aad_src.k = slot->k;
  aad_src.m = slot->m;
  aad_src.plain_len = slot->plain_len;
  std::array<std::uint8_t, 9> aad{};
  fec::block_aad(aad_src, &aad);

  if (total_size <= crypto::kTagLen) {
    stats_.rx_auth_fail += 1;
    stats_.rx_blocks += 1;
    settle(slot, false, now_ns);
    return false;
  }
  plain_.resize(total_size - crypto::kTagLen);
  crypto::Session* block_sess = slot->sess != nullptr ? slot->sess : session_;
  if (block_sess == nullptr ||
      !block_sess->open_block(slot->id, aad, joined_, plain_.data())) {
    stats_.rx_auth_fail += 1;
    stats_.rx_blocks += 1;
    settle(slot, false, now_ns);
    return false;
  }

  const std::size_t real = slot->plain_len;
  if (real > plain_.size()) {
    stats_.rx_shards_malformed += 1;
    stats_.rx_blocks += 1;
    settle(slot, false, now_ns);
    return false;
  }
  out->assign(plain_.begin(),
              plain_.begin() + static_cast<std::ptrdiff_t>(real));
  if (out_block_id != nullptr) {
    *out_block_id = slot->id;
  }
  if (out_auth_sess != nullptr) {
    *out_auth_sess = block_sess;
  }
  // 只有整块通过 AEAD 认证之后才信任片头里的 m, 避免未认证单片污染面板口径.
  if (slot->cls == fec::kClassCritical) {
    stats_.peer_m_crit = slot->m;
  } else {
    stats_.peer_m_stream = slot->m;
  }
  stats_.rx_blocks += 1;
  stats_.rx_blocks_ok += 1;
  if (!have_ok_ || slot->id > highest_ok_) {
    highest_ok_ = slot->id;
    have_ok_ = true;
  }
  settle(slot, true, now_ns);
  return true;
}

bool BlockReceiver::holds_session(const crypto::Session* s) const {
  if (s == nullptr) {
    return false;
  }
  for (const Slot& slot : slots_) {
    if (slot.used && slot.sess == s) {
      return true;
    }
  }
  return false;
}

void BlockReceiver::poll(std::int64_t now_ns) {
  for (Slot& s : slots_) {
    if (!s.used) {
      continue;
    }
    if (!s.done) {
      if (now_ns - s.last_ns >= cfg_.reassembly_ns) {
        stats_.rx_timeouts += 1;
        settle(&s, false, now_ns);
      }
      continue;
    }
    // 宽限期结束: 尾片该到的早到了. 此后同号的片只可能是重放或撞号,
    // 所以这时候才结算观测, 释放槽位.
    if (now_ns - s.settled_ns >= cfg_.reassembly_ns) {
      finalize(&s, now_ns);
    }
  }
}

std::int64_t BlockReceiver::next_deadline_ns(std::int64_t now_ns) const {
  (void)now_ns;
  std::int64_t at = kNoDeadlineNs;
  for (const Slot& s : slots_) {
    if (!s.used) {
      continue;
    }
    // 半块等重组死线 (从最近一片到达起算), 已结算的等宽限期结束 — 与
    // poll() 的两个分支一一对应.
    const std::int64_t t =
        (s.done ? s.settled_ns : s.last_ns) + cfg_.reassembly_ns;
    if (t < at) {
      at = t;
    }
  }
  return at;
}

Feedback BlockReceiver::feedback(std::int64_t now_ns) {
  const metrics::Snapshot& s = mon_.snapshot(now_ns);
  const metrics::Counters& c = s.counters;
  Feedback f;
  // 全部取自**累计计数器**, 一个瞬时值都不带. 发送侧要的是差值, 而只有
  // 累计量相减才能得到"这段区间里实际发生了什么", 并且天然对丢失的反馈免疫.
  f.blocks = static_cast<std::uint32_t>(c.blocks);
  f.blocks_lost = static_cast<std::uint32_t>(c.blocks_lost);
  f.highest_ok = highest_ok_;
  f.shards_expected = static_cast<std::uint32_t>(c.shards_expected);
  f.shards_erased = static_cast<std::uint32_t>(c.shards_erased);
  f.run_sum = static_cast<std::uint32_t>(c.run_sum);
  f.run_count =
      static_cast<std::uint16_t>(c.run_count > 0xffffu ? 0xffffu : c.run_count);
  // 关键流那份只用来显示, 但它的分母与上面那组完全独立 — 取错一份,
  // 面板上就会出现"关键包丢 0%, 实际丢了四分之一"这种没人会怀疑的错.
  const ClassTally& crit = tally_[fec::kClassCritical];
  f.crit_expected = static_cast<std::uint32_t>(
      crit.shards_expected > 0xffffffffull ? 0xffffffffull
                                           : crit.shards_expected);
  f.crit_erased = static_cast<std::uint32_t>(
      crit.shards_erased > 0xffffffffull ? 0xffffffffull : crit.shards_erased);
  // 交付数必须与 blocks 同为\"已结算\"口径, 且按类分开报.
  //
  // 这里踩过一个只有上真线才会暴露的坑: settle() 是**即时**交付,
  // finalize() 才在宽限期结束时结算. 若 delivered 取 rx_blocks_ok (即时)
  // 而 blocks 取 mon_ 的结算数, 交付数会永远领先约一个宽限期;
  // parse_feedback 里\"交付数不能超过结算数\"的校验就把每一份反馈都判成
  // 非法, 症状是两端都在发反馈, 面板却一份都收不到. 仿真台里反馈是内存里
  // 直接递过去的结构体, 绕过了 write/parse, 所以这个口径错配一直看不见.
  //
  // 连续流交付 = 总结算 − 总丢失 − 关键流交付 (三者都在 finalize 里记).
  // 关键流单独报 rx_crit_ok, 不再和即时口径的 rx_blocks_ok 相减.
  const std::uint64_t settled = stats_.rx_settled;
  const std::uint64_t lost = stats_.rx_blocks_lost;
  const std::uint64_t crit_ok = stats_.rx_crit_ok;
  const std::uint64_t st_ok =
      settled > lost + crit_ok ? settled - lost - crit_ok : 0;
  f.delivered =
      static_cast<std::uint32_t>(st_ok > 0xffffffffull ? 0xffffffffull : st_ok);
  f.crit_delivered = static_cast<std::uint32_t>(
      crit_ok > 0xffffffffull ? 0xffffffffull : crit_ok);
  return f;
}

// ---------------------------------------------------------------------------
// 分层: 关键小包走 k=1 副本, 连续流走块编码, 共用一条块号序列.

namespace {

// 类别由构造方决定, 不从传入的配置里取.
//
// 这不是洁癖: 一旦调用方漏填 cls, 两条流就会用同一个类别上线, 接收侧照样能
// 收, 照样能解, 只是两份统计从此混在一起 — 一个只在"看面板"时才暴露的错.
BlockConfig force_cls(BlockConfig c, std::uint8_t cls) {
  c.cls = cls;
  return c;
}

}  // namespace

// ---------------------------------------------------------------------------
// 关键类的自适应副本数.

void CriticalParityController::configure(std::uint8_t max_m,
                                         std::uint16_t target_ppm,
                                         std::uint8_t initial_m) {
  // 关键类的硬上限是 3: 再多的副本换不来可用的链路, 只换来 5 倍带宽.
  max_m_ = std::min<std::uint8_t>(max_m, kCriticalMaxParity);
  target_ppm_ = target_ppm == 0 ? 1 : target_ppm;
  m_ = std::min<std::uint8_t>(initial_m, max_m_);
  have_base_ = false;
  have_sample_ = false;
  sample_shard_ = 0.0;
  sample_block_ = 0.0;
  sample_p_ = 0.0;
  sample_burst_ = false;
  changes_ = 0;
  reason_ = "idle";
}

double CriticalParityController::threshold(std::uint8_t m) const {
  // 第 m 档够用的充要条件 (独立擦除): p^(m+1) <= q*, 即
  // p <= q*^(1/(m+1)). 返回右边这个边界.
  const double q = static_cast<double>(target_ppm_) / 1e6;
  return std::pow(q, 1.0 / (static_cast<double>(m) + 1.0));
}

void CriticalParityController::reset(std::uint64_t settled, const Feedback& fb,
                                     std::int64_t now_ns) {
  base_settled_ = settled;
  base_delivered_ = fb.crit_delivered;
  base_expected_ = fb.crit_expected;
  base_erased_ = fb.crit_erased;
  have_base_ = true;
  win_start_ns_ = now_ns;
}

bool CriticalParityController::update(std::uint64_t settled, const Feedback& fb,
                                      std::int64_t now_ns) {
  if (!have_base_) {
    reset(settled, fb, now_ns);
    reason_ = "idle";
    return false;
  }
  // 全部用累计量的差分: 丢几份反馈不会算错, 下一份自然覆盖那段区间.
  // uint32 回绕 (40 亿块) 不在考虑范围内 — 那时计数器本身已经失真.
  const std::uint64_t d_settled =
      settled > base_settled_ ? settled - base_settled_ : 0;
  const std::uint32_t d_delivered = fb.crit_delivered > base_delivered_
                                        ? fb.crit_delivered - base_delivered_
                                        : 0;
  const std::uint32_t d_expected =
      fb.crit_expected > base_expected_ ? fb.crit_expected - base_expected_ : 0;
  const std::uint32_t d_erased =
      fb.crit_erased > base_erased_ ? fb.crit_erased - base_erased_ : 0;
  if (d_settled == 0 && d_expected == 0) {
    reason_ = "idle";  // 没有样本就不动作: 空载时改 m 是纯噪声
    return false;
  }

  const std::uint64_t n = static_cast<std::uint64_t>(m_) + 1;
  const std::uint64_t lost =
      d_settled > d_delivered ? d_settled - d_delivered : 0;

  // 快升必须排在证据门槛前面. 它的门槛是"≤20 块里丢 ≥3", 本身已经排除了
  // 噪声; 而 100 块的主口径在低速业务 (10 pps) 上要等 10 秒 — 那段时间每个
  // 关键包都在裸奔, 正是最该保护的开局. 旧版固定 m=3 掩盖了这条路径不可达.
  // 跳到几档照常走阈值阶梯: 3/20 已经等于 15% 丢包, 本来就该到满档.
  if (d_settled <= 20 && lost >= 3 && m_ < max_m_) {
    const double q_fast =
        static_cast<double>(lost) / static_cast<double>(d_settled);
    const double p_fast =
        std::pow(q_fast, 1.0 / (static_cast<double>(m_) + 1.0));
    std::uint8_t target = std::min<std::uint8_t>(
        max_m_, static_cast<std::uint8_t>(std::max<unsigned>(2, m_ + 1u)));
    while (target < max_m_ && p_fast > threshold(target)) {
      ++target;
    }
    if (target > m_) {
      m_ = target;
      sample_p_ = p_fast;
      ++changes_;
      reason_ = "fast";
      last_change_ns_ = now_ns;
      reset(settled, fb, now_ns);
      return true;
    }
  }

  // 证据量. 100 块是主口径; 片级样本多一个量级 (每块 n 片), 但它只覆盖
  // "至少有一片到达"的块, 所以还要至少 50 块定论过的块兜底.
  if (d_settled < 100 && !(d_expected >= 4 * n && d_settled >= 50)) {
    reason_ = "wait";
    return false;
  }

  const double q_obs =
      d_settled > 0 ? static_cast<double>(lost) / static_cast<double>(d_settled)
                    : 0.0;
  const double p_shard = d_expected > 0 ? static_cast<double>(d_erased) /
                                              static_cast<double>(d_expected)
                                        : 0.0;
  // 交付对账能看见"整块全丢", 但它的分辨率很低: 100 块里丢 1 块就是 1%,
  // 而目标量级是 0.1%. 少于 3 块时不拿它做反解 — 否则一次随机丢块会把 p
  // 抬到 20%, 直接跳满档. 片级统计没有这个问题 (每块 n 片, 样本多一个量级).
  const bool deliver_evidence = lost >= 3;
  const double p_from_deliver =
      (deliver_evidence && q_obs > 0.0)
          ? std::pow(q_obs, 1.0 / (static_cast<double>(m_) + 1.0))
          : 0.0;
  const double p = std::max(p_shard, p_from_deliver);
  const double predicted = std::pow(p_shard, static_cast<double>(m_) + 1.0);
  // 突发: 实测整块失效率明显高于独立假设. 那说明副本是**一起**丢的, 阈值
  // 减半 (更早加档), 并且不许降到 0. m=0 时片级口径是空的 (整块全丢的块
  // 不建槽位, 也就没有 expected), 此时不能拿"predicted=0"当突发证据.
  const bool bursty =
      m_ > 0 && deliver_evidence && q_obs >= 0.005 && q_obs > predicted * 2.0;
  sample_shard_ = p_shard;
  sample_block_ = q_obs;
  sample_p_ = p;
  sample_burst_ = bursty;
  have_sample_ = true;

  // 最短停留 2.5s: 每份反馈都改档会让形状一直在变, 而接收侧的观测窗口
  // (100 块) 本来就跨好几秒 — 改得比样本快就是在追自己的尾巴.
  constexpr std::int64_t kDwellNs = 2'500'000'000;
  const std::int64_t dwell = now_ns - last_change_ns_;
  if (dwell < kDwellNs) {
    reason_ = "dwell";
    return false;
  }

  // 升档: 可以一次跳多级 (p 0.5 时 0→3 一步到位). 降档刻意只走一级,
  // 因为"其实没那么糟"永远比"确实很糟"更容易是估计噪声.
  const double scale = bursty ? 0.5 : 1.0;
  std::uint8_t target = m_;
  while (target < max_m_ && p > threshold(target) * scale) {
    ++target;
  }
  if (target > m_) {
    m_ = target;
    ++changes_;
    reason_ = bursty ? "burst-up" : "raise";
    last_change_ns_ = now_ns;
    reset(settled, fb, now_ns);
    return true;
  }

  // 降档: 用一半阈值做迟滞. 1→0 还要求连续 500 块**全无丢失** — 少一份
  // 副本是唯一会改变线上形状的动作, 它需要比"大概干净"强得多的证据.
  if (m_ > 0 && p < threshold(static_cast<std::uint8_t>(m_ - 1)) * 0.5) {
    if (bursty) {
      reason_ = "hold-burst";
      return false;
    }
    if (m_ == 1 && (d_settled < 500 || lost > 0 || d_erased > 0)) {
      reason_ = "hold-0";
      return false;
    }
    --m_;
    ++changes_;
    reason_ = "downgrade";
    last_change_ns_ = now_ns;
    reset(settled, fb, now_ns);
    return true;
  }

  // 证据攒到 10s 还有丢块就丢一次: 累计量做差会把"很久以前丢的那几块"一直
  // 留在窗口里, 于是 p 永远降不下来, m 就被钉在满档. 干净窗口不重置 — 1→0
  // 需要 500 块无丢失的证据, 而低速链路上 500 块可能超过 10s.
  if (lost > 0 && now_ns - win_start_ns_ >= 10'000'000'000) {
    reset(settled, fb, now_ns);
    reason_ = "expire";
    return false;
  }
  // 干净窗口也不能无限长: 跨一分钟的窗口已经不是"这段链路的形状", 而是几段
  // 不同形状的平均.
  if (now_ns - win_start_ns_ >= 60'000'000'000) {
    reset(settled, fb, now_ns);
    reason_ = "expire";
    return false;
  }
  reason_ = "hold";
  return false;
}

BlockConfig make_critical_config(const BlockConfig& stream_cfg) {
  BlockConfig c = stream_cfg;
  c.cls = fec::kClassCritical;
  // k=1: 整份密文就是一片, 任何一片 (含校验片) 都能重建整块.
  c.k = 1;
  // m 取到协商上限: 这一档"发满"就是 4 副本. 低丢包时实际用几份由
  // CriticalParityController 决定, 见 make_adaptive_critical_config.
  c.max_m = stream_cfg.max_m < kCriticalMaxParity ? stream_cfg.max_m
                                                  : kCriticalMaxParity;
  c.m = c.max_m;
  // 不攒批. 攒批省的是片头, 而这里片头只有 11 字节.
  c.eager = true;
  c.block_delay_ns = 0;
  // 交织关掉. 4 片本来就是 4 份独立可用的副本, 交织只会把它们在线上摊得更开,
  // 让"最早到达的那一份"来得更晚 — 正好与这一档的目标相反.
  c.interleave = 1;
  // 校验片之间默认隔 1ms (由协商的 crit-gap 覆盖). 一起发时它们会整组落进
  // 同一次突发丢包; 错开 1ms 把突发拆开, 代价是首片丢了最晚多等 m*1ms.
  c.parity_gap_ns = kCriticalParityGapNs;
  // 下限调小: k=1 时"切几片"已由 k 定死, 下限只剩"补多少零".
  // 留 64 会让一个 12 字节的输入包变成 4×75 字节, 比该有的开销贵一倍.
  c.shard_min = 16;
  return c;
}

BlockConfig make_adaptive_critical_config(const BlockConfig& stream_cfg,
                                          std::int64_t parity_gap_ns) {
  BlockConfig c = make_critical_config(stream_cfg);
  // 起点是 0 份校验. 干净链路上的行为必须与直通完全一致 — 一份数据, 一份
  // 载荷; 只有控制环观测到丢包之后才加副本. 这是"低丢包不加税"的唯一实现,
  // 也是和旧版固定 4 副本最大的区别.
  c.m = 0;
  c.parity_gap_ns = parity_gap_ns;
  return c;
}

LayeredSender::LayeredSender(crypto::Session* session,
                             const BlockConfig& stream_cfg)
    : LayeredSender(session, stream_cfg, make_critical_config(stream_cfg)) {}

LayeredSender::LayeredSender(crypto::Session* session,
                             const BlockConfig& stream_cfg,
                             const BlockConfig& critical_cfg)
    : stream_(session, force_cls(stream_cfg, fec::kClassStream), &ids_),
      critical_(session, force_cls(critical_cfg, fec::kClassCritical), &ids_) {
  adaptive_ = stream_cfg.cls == fec::kAdaptiveMode;
  // 控制环从配置的当前值起步. 运行期 (main) 传的是 m=0, 也就是"先按直通跑,
  // 观测到丢包再加副本"; 仿真/单测若传满档, 就从满档开始降.
  ctl_.configure(critical_.config().max_m, critical_cfg.target_ppm,
                 critical_.parity());
}

void LayeredSender::add(std::uint8_t cls, std::span<const std::uint8_t> plain,
                        std::int64_t now_ns, std::uint32_t flow_hint) {
  if (adaptive_ && cls == fec::kAdaptiveMode) {
    adaptive_add(flow_hint, plain, now_ns);
    return;
  }
  if (cls != fec::kClassCritical) {
    stream_.add(plain, now_ns, SendClass::kStream);
    return;
  }
  // 关键包装不进一个片时不能丢, 也不能硬塞进 k=1 — 那会让 BlockSender 走到
  // "s*k < need" 那条路上, 整份载荷被静默丢弃. 降级成块编码是这里唯一正确的
  // 动作, 同时把次数记下来: 降级本身说明调用方把大类流量误标成了关键.
  if (plain.size() + crypto::kTagLen > critical_.config().shard_max) {
    demoted_ += 1;
    stream_.add(plain, now_ns, SendClass::kStream);
    return;
  }
  critical_.add(plain, now_ns, SendClass::kCritical);
  sync_critical_ids();
}

namespace {

// RS(k,m) 在独立片擦除率 p 下整块不可恢复的概率 P(Bin(k+m,p) > m).
double binom_block_fail(std::uint8_t k, std::uint8_t m, double p) {
  if (p <= 0.0) {
    return 0.0;
  }
  if (p >= 1.0) {
    return 1.0;
  }
  const int n = static_cast<int>(k) + static_cast<int>(m);
  double fail = 0.0;
  double comb = 1.0;
  const double q = 1.0 - p;
  for (int i = 0; i <= n; ++i) {
    if (i > 0) {
      comb = comb * static_cast<double>(n - i + 1) / static_cast<double>(i);
    }
    if (i > static_cast<int>(m)) {
      fail += comb * std::pow(p, static_cast<double>(i)) *
              std::pow(q, static_cast<double>(n - i));
    }
  }
  return std::clamp(fail, 0.0, 1.0);
}

}  // namespace

double LayeredSender::adaptive_loss_est(std::int64_t now_ns) {
  constexpr std::int64_t kFreshNs = 10'000'000'000LL;
  const bool fresh_s = last_stream_sample_ns_ >= 0 &&
                       now_ns - last_stream_sample_ns_ <= kFreshNs;
  const bool fresh_c =
      last_crit_sample_ns_ >= 0 && now_ns - last_crit_sample_ns_ <= kFreshNs;
  double ps = 0.0;
  if (stream_.stats().blocks > 0) {
    ps = stream_.snapshot(now_ns).pre_fec_loss_slow;
  }
  const double pc = ctl_.loss_estimate();
  if (fresh_s && fresh_c) {
    if (last_stream_sample_ns_ > last_crit_sample_ns_) {
      return std::clamp(ps, 0.0, 1.0);
    }
    if (last_crit_sample_ns_ > last_stream_sample_ns_) {
      return std::clamp(pc, 0.0, 1.0);
    }
    return std::clamp(std::max(ps, pc), 0.0, 1.0);
  }
  if (fresh_s) {
    return std::clamp(ps, 0.0, 1.0);
  }
  if (fresh_c) {
    return std::clamp(pc, 0.0, 1.0);
  }
  return std::clamp(stream_.stats().blocks > 0 ? ps : pc, 0.0, 1.0);
}

std::uint8_t LayeredSender::adaptive_copies_for(double p,
                                                std::int64_t now_ns) const {
  // 排队拥塞时不再加副本: 这一刻的丢包是排队溢出, 加副本只会把同一条
  // 已经满的路径压得更满, 把"丢一点"变成"全部排队十几秒".
  if (congested(now_ns)) {
    return 0;
  }
  const double q = static_cast<double>(ctl_.target_ppm()) / 1e6;
  const std::uint8_t max_m =
      std::min<std::uint8_t>(critical_.config().max_m, kCriticalMaxParity);
  // 突发口径沿用关键控制环的判断: 阈值减半, 提前加档.
  const double scale = ctl_.bursty() ? 0.5 : 1.0;
  std::uint8_t m = 0;
  while (m < max_m &&
         p > std::pow(q, 1.0 / (static_cast<double>(m) + 1.0)) * scale) {
    ++m;
  }
  return m;
}

void LayeredSender::adaptive_flush_encoding(
    std::vector<std::vector<std::uint8_t>>& frames, double p,
    std::int64_t now_ns) {
  if (frames.empty()) {
    return;
  }
  const double q = static_cast<double>(ctl_.target_ppm()) / 1e6;
  const auto& ccfg = critical_.config();
  const auto& scfg = stream_.config();
  const std::size_t outer = crypto::kOuterHdrLen;
  const std::size_t tag = crypto::kTagLen;

  bool copies_ok = true;
  std::size_t total_bytes = 0;
  for (const auto& fr : frames) {
    total_bytes += fr.size();
    if (fr.size() + tag > ccfg.shard_max) {
      copies_ok = false;
    }
  }
  const std::uint8_t mc = adaptive_copies_for(p, now_ns);
  const double fail_c =
      copies_ok ? std::pow(p, static_cast<double>(mc) + 1.0) : 2.0;
  std::uint64_t cost_c = 0;
  if (copies_ok) {
    for (const auto& fr : frames) {
      std::size_t s = fr.size() + tag;
      if (s < ccfg.shard_min) {
        s = ccfg.shard_min;
      }
      if (s > ccfg.shard_max) {
        s = ccfg.shard_max;
      }
      cost_c += static_cast<std::uint64_t>(mc + 1) * (outer + s);
    }
  }

  const std::size_t need = total_bytes + tag;
  std::size_t kk = div_ceil(need, scfg.shard_min);
  if (kk < 1) {
    kk = 1;
  }
  if (kk > scfg.k) {
    kk = scfg.k;
  }
  const std::uint8_t k_s = static_cast<std::uint8_t>(kk);
  std::size_t s_s = div_ceil(need, kk);
  if (s_s < scfg.shard_min) {
    s_s = scfg.shard_min;
  }
  if (s_s > scfg.shard_max) {
    s_s = scfg.shard_max;
  }
  const bool stream_ok = s_s * kk >= need;
  std::uint8_t ms = 0;
  const int max_ms_room =
      static_cast<int>(fec::kMaxTotalShards) - static_cast<int>(kk);
  const std::uint8_t max_ms = static_cast<std::uint8_t>(
      std::max(0, std::min(static_cast<int>(scfg.max_m), max_ms_room)));
  bool stream_meets = false;
  while (true) {
    if (binom_block_fail(k_s, ms, p) <= q) {
      stream_meets = true;
      break;
    }
    if (ms >= max_ms) {
      break;
    }
    ++ms;
  }
  const double fail_s = stream_ok ? binom_block_fail(k_s, ms, p) : 2.0;
  const std::uint64_t cost_s =
      stream_ok ? static_cast<std::uint64_t>(k_s + ms) * (outer + s_s) : ~0ull;

  // 流块是在极短时间内连发的, 成簇丢包时 RS 的 k-of-n 往往整块一起丢;
  // 实测残损高于目标时及时退回副本, 不能继续相信独立擦除模型.
  const bool stream_failing =
      stream_obs_have_ && stream_obs_fail_ > std::max(q * 2.0, 0.003);
  const bool stream_blocked = stream_failing || ctl_.bursty();
  bool use_stream = false;
  if (!copies_ok) {
    use_stream = stream_ok;
  } else if (!stream_ok || stream_blocked) {
    use_stream = false;
  } else {
    const bool copies_meets = fail_c <= q;
    if (stream_meets && !copies_meets) {
      use_stream = true;
    } else if (!stream_meets && copies_meets) {
      use_stream = false;
    } else if (stream_meets && copies_meets) {
      // 字节差距 5% 以内偏向 k=1 副本: 对突发丢包更稳.
      use_stream = cost_s * 100u < cost_c * 95u;
    } else if (fail_s < fail_c) {
      use_stream = true;
    } else if (fail_s > fail_c) {
      use_stream = false;
    } else {
      use_stream = cost_s < cost_c;
    }
  }

  const bool cong = congested(now_ns);
  if (cong && stream_ok) {
    // 拥塞期强制走块编码且不追加校验: 块编码本身不妨碍让路,
    // 多副本放大才是正反馈的来源.
    use_stream = true;
  }
  if (use_stream) {
    stream_.apply_parity(cong ? 0 : ms);
    for (const auto& fr : frames) {
      stream_.add_deferred(fr, now_ns, SendClass::kStream);
    }
    stream_.flush(now_ns, nullptr);
    return;
  }
  if (copies_ok) {
    critical_.apply_parity(mc);
    for (const auto& fr : frames) {
      // 来自自适应池的一定是密集流, 即使退化成关键编码也不该排在
      // 稀疏关键包前面 — 优先级跟流的需求走, 不跟线上 cls 走.
      critical_.add(fr, now_ns, SendClass::kStream);
    }
    sync_critical_ids();
    return;
  }
  // 两侧都装不下(极端参数): 走 stream 自己的降级路径, 至少不静默丢.
  for (const auto& fr : frames) {
    demoted_ += 1;
    stream_.add(fr, now_ns, SendClass::kStream);
  }
}

void LayeredSender::adaptive_flush_flow(AdaptiveFlow& f, std::int64_t now_ns) {
  if (f.pending.empty()) {
    return;
  }
  auto frames = std::move(f.pending);
  f.pending.clear();
  f.pending_bytes = 0;
  f.open_ns = 0;
  const double p = adaptive_loss_est(now_ns);
  adaptive_flush_encoding(frames, p, now_ns);
}

void LayeredSender::adaptive_add(std::uint32_t flow,
                                 std::span<const std::uint8_t> plain,
                                 std::int64_t now_ns) {
  if (plain.empty()) {
    return;
  }
  auto it = aflows_.find(flow);
  if (it == aflows_.end()) {
    if (aflows_.size() >= kMaxAdaptiveFlows) {
      // 先挑没有待发包的最旧条目, 只丢它的节奏记忆; 全都在攒批时把最旧的
      // 那一批按当前死线 flush 出去再丢状态, 不能把包本身吞掉.
      auto victim = aflows_.end();
      for (auto i = aflows_.begin(); i != aflows_.end(); ++i) {
        if (!i->second.pending.empty()) {
          continue;
        }
        if (victim == aflows_.end() ||
            i->second.last_ns < victim->second.last_ns) {
          victim = i;
        }
      }
      if (victim == aflows_.end()) {
        for (auto i = aflows_.begin(); i != aflows_.end(); ++i) {
          if (victim == aflows_.end() ||
              i->second.last_ns < victim->second.last_ns) {
            victim = i;
          }
        }
        adaptive_flush_flow(victim->second, now_ns);
      }
      aflows_.erase(victim);
      ++adaptive_evicted_;
    }
    it = aflows_.emplace(flow, AdaptiveFlow{}).first;
  }
  AdaptiveFlow& f = it->second;
  const bool had_last = f.have_last;
  const std::int64_t gap =
      had_last ? now_ns - f.last_ns : static_cast<std::int64_t>(1'000'000'000);
  f.have_last = true;
  f.last_ns = now_ns;

  const double q = static_cast<double>(ctl_.target_ppm()) / 1e6;
  const double p = adaptive_loss_est(now_ns);
  const std::int64_t delay = stream_.config().block_delay_ns;
  const std::size_t tag = crypto::kTagLen;

  // 密集确认需要连续 kDenseConfirm 个短间隔包. 两种流区别对待:
  //  · 从出现起一直发快包的流 (大块流量): 保持原行为, 首个短间隔即按密集走;
  //  · 已经表现出稀疏节奏的流 (游戏 60Hz): 单次短间隔很常见 (网络排队把两个
  //    包挤到一起, 或调度补发), 必须先连续 6 个短间隔才确认成密集流. 未确认
  //    的单次快包仍按关键包直发, 否则会被丢进 stream 队列排在大块流量后面,
  //    延迟从几毫秒变成几百毫秒.
  // 确认后在 kDenseHoldNs 的抖动窗内即使偶发一次超过 block_delay 的间隔,
  // 也仍按密集流走 stream 队列.
  constexpr int kDenseConfirm = 6;
  constexpr std::int64_t kDenseHoldNs = 100'000'000;
  bool dense_flow = false;
  if (had_last && delay > 0) {
    if (gap < delay) {
      if (!f.dense_confirmed) {
        if (++f.dense_run >= kDenseConfirm) {
          f.dense_confirmed = true;
          f.dense_until_ns = now_ns + kDenseHoldNs;
        }
      } else if (now_ns + kDenseHoldNs > f.dense_until_ns) {
        f.dense_until_ns = now_ns + kDenseHoldNs;
      }
      dense_flow = f.dense_confirmed || !f.sparse_seen;
    } else if (f.dense_confirmed && now_ns <= f.dense_until_ns) {
      // 抖动窗内: 保持密集身份, 但不刷新截止时间.
      dense_flow = true;
    } else {
      f.dense_confirmed = false;
      f.dense_run = 0;
      f.sparse_seen = true;
    }
  }
  const auto flush_pending = [&]() {
    if (!f.pending.empty()) {
      adaptive_flush_flow(f, now_ns);
    }
  };

  // 低丢包: 直接 k=1 m=0, 不攒批也不加副本. m=0 的攒批没有冗余,
  // 只会把多个包绑在同一个整块里, 丢一片就整块全丢.
  if (p <= q) {
    flush_pending();
    if (plain.size() + tag <= critical_.config().shard_max) {
      critical_.apply_parity(0);
      critical_.add(plain, now_ns,
                    dense_flow ? SendClass::kStream : SendClass::kCritical);
      sync_critical_ids();
    } else {
      demoted_ += 1;
      stream_.add(plain, now_ns, SendClass::kStream);
    }
    return;
  }

  // 间隔 >= Y: 稀疏/冷却后的首包直接按 k=1 副本发出, 不进池.
  if (!had_last || delay <= 0 || !dense_flow) {
    flush_pending();
    if (plain.size() + tag <= critical_.config().shard_max) {
      critical_.apply_parity(adaptive_copies_for(p, now_ns));
      critical_.add(plain, now_ns, SendClass::kCritical);
      sync_critical_ids();
    } else {
      demoted_ += 1;
      stream_.add(plain, now_ns, SendClass::kStream);
    }
    return;
  }

  // 密集包进本 flow 的池, 最多等一个 block_delay 或到池满.
  const std::size_t cap = static_cast<std::size_t>(stream_.config().k) *
                              stream_.config().shard_max -
                          tag;
  if (!f.pending.empty() && f.pending_bytes + plain.size() > cap) {
    adaptive_flush_flow(f, now_ns);
  }
  if (f.pending.empty()) {
    f.open_ns = now_ns;
  }
  f.pending.emplace_back(plain.begin(), plain.end());
  f.pending_bytes += plain.size();
  if (f.pending_bytes >= cap || (delay > 0 && now_ns - f.open_ns >= delay)) {
    adaptive_flush_flow(f, now_ns);
  }
}

void LayeredSender::adaptive_flush_due(std::int64_t now_ns) {
  const std::int64_t delay = stream_.config().block_delay_ns;
  for (auto& kv : aflows_) {
    AdaptiveFlow& f = kv.second;
    if (!f.pending.empty() && (delay <= 0 || now_ns - f.open_ns >= delay)) {
      adaptive_flush_flow(f, now_ns);
    }
  }
}

void LayeredSender::adaptive_flush_all(std::int64_t now_ns) {
  for (auto& kv : aflows_) {
    AdaptiveFlow& f = kv.second;
    if (!f.pending.empty()) {
      adaptive_flush_flow(f, now_ns);
    }
  }
}

std::int64_t LayeredSender::adaptive_next_deadline() const {
  const std::int64_t delay = stream_.config().block_delay_ns;
  std::int64_t at = kNoDeadlineNs;
  for (const auto& kv : aflows_) {
    const AdaptiveFlow& f = kv.second;
    if (f.pending.empty()) {
      continue;
    }
    const std::int64_t d = delay > 0 ? f.open_ns + delay : f.open_ns;
    if (d < at) {
      at = d;
    }
  }
  return at;
}

bool LayeredSender::idle() const {
  if (!stream_.idle() || !critical_.idle() || !pacer_.idle()) {
    return false;
  }
  for (const auto& kv : aflows_) {
    if (!kv.second.pending.empty()) {
      return false;
    }
  }
  return true;
}

void LayeredSender::sync_critical_ids() {
  const std::uint64_t total = critical_.stats().blocks;
  while (crit_seen_ < total) {
    std::uint32_t id = 0;
    if (!critical_.sealed_id(crit_seen_, &id)) {
      // 块号记录被挤出去了 (极高速率 + 长时间没有反馈). 这一窗口的口径已经
      // 不完整, 直接从头开始, 而不是拿半截数据去猜.
      crit_seen_ = total;
      crit_ids_.clear();
      break;
    }
    crit_ids_.push_back(id);
    ++crit_seen_;
  }
}

int LayeredSender::poll(std::int64_t now_ns,
                        std::vector<std::vector<std::uint8_t>>* out) {
  if (out == nullptr) {
    return 0;
  }
  if (adaptive_) {
    adaptive_flush_due(now_ns);
  }
  if (!pacer_.enabled()) {
    // 关键流先出. 同一个事件循环里两批都有东西时, 把低延迟的那批排在前面 —
    // 排在后面不会改变它自己的延迟, 但会在一瞬间把 socket 缓冲让给大块流量.
    const int c = critical_.poll(now_ns, out);
    const int s = stream_.poll(now_ns, out);
    sync_critical_ids();
    return c + s;
  }
  std::vector<OutFrame> crit;
  std::vector<OutFrame> strm;
  critical_.poll_tagged(now_ns, &crit);
  stream_.poll_tagged(now_ns, &strm);
  sync_critical_ids();
  for (OutFrame& f : crit) {
    pacer_.enqueue(std::move(f), now_ns);
  }
  pacer_.enqueue_stream_batch(std::move(strm), now_ns);
  const std::size_t before = out->size();
  pacer_.poll(now_ns, out);
  return static_cast<int>(out->size() - before);
}

int LayeredSender::flush(std::int64_t now_ns,
                         std::vector<std::vector<std::uint8_t>>* out) {
  if (out == nullptr) {
    return 0;
  }
  if (adaptive_) {
    adaptive_flush_all(now_ns);
  }
  if (!pacer_.enabled()) {
    const int c = critical_.flush(now_ns, out);
    const int s = stream_.flush(now_ns, out);
    sync_critical_ids();
    return c + s;
  }
  std::vector<OutFrame> crit;
  std::vector<OutFrame> strm;
  critical_.flush_tagged(now_ns, &crit);
  stream_.flush_tagged(now_ns, &strm);
  sync_critical_ids();
  for (OutFrame& f : crit) {
    pacer_.enqueue(std::move(f), now_ns);
  }
  pacer_.enqueue_stream_batch(std::move(strm), now_ns);
  const std::size_t before = out->size();
  pacer_.flush(out);
  return static_cast<int>(out->size() - before);
}

std::int64_t LayeredSender::next_deadline_ns(std::int64_t now_ns) const {
  const std::int64_t a = stream_.next_deadline_ns(now_ns);
  const std::int64_t b = critical_.next_deadline_ns(now_ns);
  std::int64_t at = a < b ? a : b;
  if (adaptive_) {
    const std::int64_t c = adaptive_next_deadline();
    if (c < at) {
      at = c;
    }
  }
  if (pacer_.enabled()) {
    const std::int64_t d = pacer_.next_deadline_ns(now_ns);
    if (d < at) {
      at = d;
    }
  }
  return at;
}

void LayeredSender::on_feedback(const Feedback& fb, std::int64_t now_ns) {
  // 发送整形器的交付速率样本: 两条流各自用累计平均块长换算成字节/秒.
  // 只作面板与温和的拥塞参考, 真正的退让判据是 RTT 相对基线的抬升.
  if (pacer_.enabled()) {
    bool have_sample = false;
    double sample_bps = 0.0;
    if (rate_prev_fb_ns_ >= 0 && now_ns > rate_prev_fb_ns_) {
      const std::uint32_t d_stream = fb.delivered >= rate_prev_delivered_
                                         ? fb.delivered - rate_prev_delivered_
                                         : 0;
      const std::uint32_t d_crit =
          fb.crit_delivered >= rate_prev_crit_delivered_
              ? fb.crit_delivered - rate_prev_crit_delivered_
              : 0;
      const auto& sst = stream_.stats();
      const auto& cst = critical_.stats();
      const double avg_stream =
          sst.blocks > 0
              ? static_cast<double>(sst.wire) / static_cast<double>(sst.blocks)
              : 0.0;
      const double avg_crit =
          cst.blocks > 0
              ? static_cast<double>(cst.wire) / static_cast<double>(cst.blocks)
              : 0.0;
      const double bytes = static_cast<double>(d_stream) * avg_stream +
                           static_cast<double>(d_crit) * avg_crit;
      const double dt = static_cast<double>(now_ns - rate_prev_fb_ns_) / 1e9;
      if (dt > 0.01) {
        have_sample = true;
        sample_bps = bytes * 8.0 / dt;
      }
    }
    pacer_.on_feedback(have_sample, sample_bps, now_ns);
    rate_prev_fb_ns_ = now_ns;
    rate_prev_delivered_ = fb.delivered;
    rate_prev_crit_delivered_ = fb.crit_delivered;
  }
  if (fb.shards_expected != prev_stream_exp_) {
    prev_stream_exp_ = fb.shards_expected;
    last_stream_sample_ns_ = now_ns;
  }
  if (fb.crit_expected != prev_crit_exp_ ||
      fb.crit_delivered != prev_crit_delivered_) {
    prev_crit_exp_ = fb.crit_expected;
    prev_crit_delivered_ = fb.crit_delivered;
    last_crit_sample_ns_ = now_ns;
  }
  if (fb.blocks >= prev_fb_blocks_ && fb.blocks_lost >= prev_fb_blocks_lost_) {
    const std::uint32_t d_blocks = fb.blocks - prev_fb_blocks_;
    const std::uint32_t d_lost = fb.blocks_lost - prev_fb_blocks_lost_;
    if (d_blocks > 0) {
      const double q_obs =
          static_cast<double>(d_lost) / static_cast<double>(d_blocks);
      const double alpha =
          1.0 - std::exp(-static_cast<double>(d_blocks) / 64.0);
      if (!stream_obs_have_) {
        stream_obs_fail_ = q_obs;
        stream_obs_have_ = true;
      } else {
        stream_obs_fail_ += alpha * (q_obs - stream_obs_fail_);
      }
    }
    prev_fb_blocks_ = fb.blocks;
    prev_fb_blocks_lost_ = fb.blocks_lost;
  }
  // 连续流: 解二项式方程, 目标块失效率.
  stream_.on_feedback(fb, now_ns);

  // 交付前沿: 对端报回的最高交付块号. 块号不超过它的关键块已经定论 —
  // k=1 的块首片到达即交付, 所以"号更小却没交"就是整块全丢, 不需要等死线,
  // 也没有时间滞后 (这是最早那版"拿现在封了多少减现在交了多少"最大的坑:
  // 在途的块会被算成丢块, 干净链路上也会一路升档).
  if (fb.highest_ok > 0) {
    while (!crit_ids_.empty() && crit_ids_.front() <= fb.highest_ok) {
      crit_ids_.pop_front();
      ++crit_settled_;
    }
  }

  // 关键流: k=1, 只看"要不要多发一份", 按目标残损率定档. 两个控制环算法
  // 不同, 口径不同, 但入口同一个 — 它们看到的是同一份对端观测.
  if (ctl_.update(crit_settled_, fb, now_ns)) {
    critical_.set_parity(ctl_.parity());
  }

  // 对账. 累计量相减, 所以对"反馈自己丢了"免疫, 也天然包含整块全丢的块 —
  // 那些块在片级计数器里连痕迹都没有, 只在这里留下"封了却没交"的差额.
  //
  // 瞬时会偏高 (对端还在路上, 宽限期还没过), 但它是累计比值, 滞后自己会收敛.
  // 要看瞬时值就该看片级擦除率, 这两个数回答的是不同的问题.
  const std::uint64_t st_sealed = stream_.stats().blocks;
  if (st_sealed > 0) {
    const std::uint64_t ok =
        fb.delivered < st_sealed ? fb.delivered : st_sealed;
    obs_.stream_loss =
        1.0 - static_cast<double>(ok) / static_cast<double>(st_sealed);
  }
  if (crit_settled_ > 0) {
    const std::uint64_t ok =
        fb.crit_delivered < crit_settled_ ? fb.crit_delivered : crit_settled_;
    obs_.crit_lost = crit_settled_ - ok;
    obs_.critical_loss = static_cast<double>(obs_.crit_lost) /
                         static_cast<double>(crit_settled_);
  }
  obs_.crit_expected = fb.crit_expected;
  obs_.crit_erased = fb.crit_erased;
  obs_.crit_delivered = fb.crit_delivered;
  obs_.stream_expected = fb.shards_expected;
  obs_.stream_erased = fb.shards_erased;
}

}  // namespace ga::wire
