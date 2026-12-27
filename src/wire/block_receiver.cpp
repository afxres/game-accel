#include <algorithm>
#include <cmath>
#include <cstring>
#include <utility>

#include "fec/block_codec.h"
#include "wire/block_link.h"
#include "wire/block_link_internal.h"

namespace ga::wire {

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
  // 关键流那份驱动 CriticalParityController 并用于显示,
  // 但它的分母与上面那组完全独立 — 取错一份, 面板上就会出现"关键包丢 0%,
  // 实际丢了四分之一"这种没人会怀疑的错.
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

}  // namespace ga::wire
