#include <algorithm>
#include <cmath>
#include <cstring>
#include <utility>

#include "fec/block_codec.h"
#include "wire/block_link.h"
#include "wire/block_link_internal.h"

namespace ga::wire {

using detail::div_ceil;

BlockSender::BlockSender(crypto::Session* session, BlockConfig cfg,
                         BlockIdSpace* shared)
    : session_(session),
      cfg_(cfg),
      ids_(shared != nullptr ? shared : &own_ids_) {
  parity_cap_ = cfg_.max_m;
  set_parity(cfg_.m);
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
  // 自适应上限的夹取在 LayeredSender 初始化时完成, BlockSender 只认当前深度.
  if (cfg_.interleave < 1) {
    cfg_.interleave = 1;
  }
  if (cfg_.interleave > 8) {
    cfg_.interleave = 8;
  }
  interleave_hold_auto_ = cfg_.interleave_hold_ns < 0;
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

void BlockSender::set_interleave(std::uint8_t depth) {
  depth = std::clamp<std::uint8_t>(depth, 1, 8);
  if (depth == cfg_.interleave) {
    return;
  }
  cfg_.interleave = depth;
  if (interleave_hold_auto_) {
    cfg_.interleave_hold_ns =
        cfg_.block_delay_ns * static_cast<std::int64_t>(depth);
  }
}

void BlockSender::set_parity_gap(std::int64_t gap_ns) {
  cfg_.parity_gap_ns = std::max<std::int64_t>(0, gap_ns);
}

void BlockSender::set_parity_cap(std::uint8_t cap) {
  parity_cap_ = std::min(cap, cfg_.max_m);
}

std::size_t BlockSender::average_wire_block_bytes() const {
  if (stats_.blocks > 0) {
    return static_cast<std::size_t>((stats_.wire + stats_.blocks - 1) /
                                    stats_.blocks);
  }
  const std::size_t shards =
      static_cast<std::size_t>(cfg_.k) + static_cast<std::size_t>(parity());
  return std::max<std::size_t>(
      1, shards * (crypto::kOuterHdrLen + cfg_.shard_max));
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
  const std::uint64_t d_exp = fb.shards_expected - last_shards_exp_;
  const std::uint64_t d_era = fb.shards_erased - last_shards_era_;
  const std::uint64_t d_run_sum = fb.run_sum - last_run_sum_;
  const std::uint64_t d_run_cnt = fb.run_count - last_run_cnt_;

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
  apply_parity(next);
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
  // 把 wait 压到 0 — 60/64 tick 的游戏每 16ms 才一个包, block_delay
  // 的死线永远落在 下一个包之前, 等下去只是把包扣在手里.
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
  h.m = parity();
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
  st.block_id = h.block_id;
  st.data_shards = k;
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
  buf_.clear();
  pending_ = 0;
  open_ = false;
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
      f.block_id = s.block_id;
      f.data_shards = s.data_shards;
      f.total_shards = static_cast<std::uint8_t>(s.shards.size());
      f.fec_class = cfg_.cls;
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

}  // namespace ga::wire
