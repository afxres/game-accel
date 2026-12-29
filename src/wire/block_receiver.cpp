#include <algorithm>
#include <bit>
#include <cmath>
#include <cstring>
#include <utility>

#include "fec/block_codec.h"
#include "wire/block_link.h"
#include "wire/block_link_internal.h"

namespace ga::wire {

BlockReceiver::BlockReceiver(crypto::Session* session, BlockConfig cfg)
    : session_(session), cfg_(cfg) {
  bool adjusted = false;
  cfg_ = sanitize_block_config(cfg, &adjusted);
  if (adjusted) {
    stats_.config_clamped += 1;
  }
  if (cfg.shard_max > kMaxShardBody) {
    stats_.shard_max_clamped += 1;
  }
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
    // 悄悄少一块. 而它偏偏不是偶发: 重组死线 + 宽限期各默认 60ms, 500 块/s 约
    // 60 个并发块, 槽位只要小于这个数, 被抢的永远是"刚交付, 尾片还没到"的那些 —
    // 正好是观测层最需要的样本. 第一版这里漏了 finalize, 实测失块率算成了负数.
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
      mon_.resolve(s->id, s->delivered, s->delivered, now_ns);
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
    record_receipt(*s);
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
  const auto shards = static_cast<unsigned>(h.k) + h.m;
  if (h.cls > fec::kTrafficClassMax || h.k == 0 || h.k > fec::kMaxDataShards ||
      h.k > cfg_.k || h.m > cfg_.max_m || shards > fec::kMaxTotalShards ||
      h.index >= shards) {
    stats_.rx_shards_malformed += 1;
    return false;
  }
  const std::size_t s = body.size();
  if (s == 0 || s > cfg_.shard_max) {
    stats_.rx_shards_malformed += 1;
    return false;
  }

  const std::uint64_t bit = std::uint64_t{1} << h.index;
  Slot* slot = find_slot(h.block_id);
  if (slot == nullptr) {
    const std::uint32_t ready =
        h.cls == fec::kClassStream ? peer_ready_stream_ : peer_ready_critical_;
    if (h.block_id < ready) {
      ++stats_.rx_shards_late;
      return false;
    }
    // 交付后释放大块缓冲; 结算边界到达前, 仍能在轻量记录里补记迟到的校验片.
    const auto it = received_blocks_.find(h.block_id);
    if (it != received_blocks_.end()) {
      ReceivedBlock& block = it->second;
      if (block.cls == h.cls && block.k == h.k && block.shards == shards &&
          block.shard_size == s && block.plain_len == h.plain_len) {
        ++stats_.rx_shards;
        if ((block.seen & bit) != 0) {
          ++stats_.rx_shards_dup;
        }
        block.seen |= bit;
        ++stats_.rx_shards_late;
      } else {
        ++stats_.rx_shards_malformed;
      }
      return false;
    }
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
  while (!peer_fences_stream_.empty() &&
         peer_fences_stream_.front().ready_ns <= now_ns) {
    peer_ready_stream_ = peer_fences_stream_.front().through;
    peer_fences_stream_.pop_front();
  }
  while (!peer_fences_critical_.empty() &&
         peer_fences_critical_.front().ready_ns <= now_ns) {
    peer_ready_critical_ = peer_fences_critical_.front().through;
    peer_fences_critical_.pop_front();
  }
  for (Slot& s : slots_) {
    if (!s.used) {
      continue;
    }
    const std::uint32_t ready =
        s.cls == fec::kClassStream ? peer_ready_stream_ : peer_ready_critical_;
    const bool sender_done = s.id < ready;
    if (!s.done) {
      if (sender_done || now_ns >= incomplete_deadline(s)) {
        stats_.rx_timeouts += 1;
        settle(&s, false, now_ns);
      }
    }
    if (s.done &&
        (sender_done || now_ns - s.settled_ns >= cfg_.reassembly_ns)) {
      finalize(&s, now_ns);
    }
  }
}

std::int64_t BlockReceiver::incomplete_deadline(const Slot& s) const {
  if (s.cls == fec::kClassStream && cfg_.paced_reassembly_ns > 0) {
    return s.open_ns + cfg_.paced_reassembly_ns;
  }
  return s.last_ns + cfg_.reassembly_ns;
}

std::int64_t BlockReceiver::next_deadline_ns(std::int64_t now_ns) const {
  (void)now_ns;
  std::int64_t at = kNoDeadlineNs;
  if (!peer_fences_stream_.empty()) {
    at = std::min(at, peer_fences_stream_.front().ready_ns);
  }
  if (!peer_fences_critical_.empty()) {
    at = std::min(at, peer_fences_critical_.front().ready_ns);
  }
  for (const Slot& s : slots_) {
    if (!s.used) {
      continue;
    }
    // 半块等重组死线 (从最近一片到达起算), 已结算的等宽限期结束 — 与
    // poll() 的两个分支一一对应.
    const std::int64_t t =
        s.done ? s.settled_ns + cfg_.reassembly_ns : incomplete_deadline(s);
    if (t < at) {
      at = t;
    }
  }
  return at;
}

Feedback BlockReceiver::feedback(std::int64_t now_ns) {
  const auto& counters = mon_.snapshot(now_ns).counters;
  const auto& stream = tally_[fec::kClassStream];
  const auto& critical = tally_[fec::kClassCritical];
  Feedback f;
  f.blocks = stream.blocks;
  f.blocks_lost = stream.blocks_lost;
  f.delivered = stream.blocks - stream.blocks_lost;
  f.shards_expected = stream.shards_expected;
  f.shards_erased = stream.shards_erased;
  f.crit_delivered = critical.blocks - critical.blocks_lost;
  f.crit_expected = critical.shards_expected;
  f.crit_erased = critical.shards_erased;
  f.run_sum = counters.run_sum;
  f.run_count = counters.run_count;
  return f;
}

void BlockReceiver::record_receipt(const Slot& s) {
  const std::uint32_t settled = s.cls == fec::kClassStream
                                    ? receipt_.settled_through_stream
                                    : receipt_.settled_through_critical;
  if (s.id < std::max(settled, receipt_.history_floor)) {
    return;
  }
  const auto shards = static_cast<std::uint8_t>(s.k + s.m);
  received_blocks_.emplace(s.id, ReceivedBlock{s.seen, s.s, s.plain_len, shards,
                                               s.k, s.cls, s.delivered});
  if (received_blocks_.size() > kFeedbackHistoryBlocks) {
    receipt_.history_floor = received_blocks_.begin()->first + 1;
    received_blocks_.erase(received_blocks_.begin());
  }
}

void BlockReceiver::note_peer_sent_through(std::uint32_t stream_through,
                                           std::uint32_t critical_through,
                                           std::int64_t now_ns) {
  const auto ready = now_ns + cfg_.reassembly_ns;
  const auto add_fence = [&](std::deque<SendFence>& fences,
                             std::uint32_t ready_through,
                             std::uint32_t through) {
    const auto latest = fences.empty() ? ready_through : fences.back().through;
    if (through <= latest) {
      return;
    }
    if (!fences.empty() &&
        (fences.back().ready_ns == ready || fences.size() == 64)) {
      fences.back() = {through, ready};
    } else {
      fences.push_back({through, ready});
    }
  };
  add_fence(peer_fences_stream_, peer_ready_stream_, stream_through);
  add_fence(peer_fences_critical_, peer_ready_critical_, critical_through);
}

Feedback BlockReceiver::wire_feedback(std::int64_t now_ns,
                                      std::uint32_t sent_stream,
                                      std::uint32_t sent_critical) {
  poll(now_ns);
  for (auto it = received_blocks_.begin(); it != received_blocks_.end();) {
    const ReceivedBlock& block = it->second;
    const std::uint32_t ready = block.cls == fec::kClassStream
                                    ? peer_ready_stream_
                                    : peer_ready_critical_;
    if (it->first >= ready) {
      ++it;
      continue;
    }
    const std::uint64_t missing =
        ((std::uint64_t{1} << block.shards) - 1) & ~block.seen;
    const auto erased = static_cast<std::uint64_t>(std::popcount(missing));
    if (block.cls == fec::kClassStream) {
      receipt_.blocks += 1;
      receipt_.delivered += block.delivered ? 1u : 0u;
      receipt_.blocks_lost += block.delivered ? 0u : 1u;
      receipt_.shards_expected += block.shards;
      receipt_.shards_erased += erased;
      receipt_.run_sum += erased;
      receipt_.run_count +=
          static_cast<std::uint64_t>(std::popcount(missing & ~(missing << 1)));
    } else {
      receipt_.crit_delivered += block.delivered ? 1u : 0u;
      receipt_.crit_expected += block.shards;
      receipt_.crit_erased += erased;
    }
    it = received_blocks_.erase(it);
  }
  receipt_.sent_through_stream = sent_stream;
  receipt_.sent_through_critical = sent_critical;
  receipt_.settled_through_stream = peer_ready_stream_;
  receipt_.settled_through_critical = peer_ready_critical_;
  return receipt_;
}

}  // namespace ga::wire
