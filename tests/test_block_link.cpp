#include <array>
#include <cstdint>
#include <memory>
#include <span>
#include <vector>

#include "crypto/session.h"
#include "doctest.h"
#include "support/handshake.h"
#include "wire/block_link.h"

// 发送侧的反馈对账与配置夹取.
//
// 反馈对账是"唯一的丢包信息来源", 它算错时不会报错: 只会让控制环把倍率推到
// 一个错误的值上. 配置夹取更安静 — 夹住是对的, 但夹了不留痕迹就等于参数
// 错了一直没人知道.

using ga::test::SessionPair;
using ga::wire::BlockConfig;
using ga::wire::BlockSender;
using ga::wire::Feedback;

namespace {

BlockConfig base_cfg() {
  BlockConfig cfg;
  cfg.k = 6;
  cfg.m = 0;
  return cfg;
}

// 基线样本: 对端结算了 100 块, 600 片, 其中 60 片缺失 (10% 擦除).
Feedback baseline() {
  Feedback fb;
  fb.blocks = 100;
  fb.shards_expected = 600;
  fb.shards_erased = 60;
  return fb;
}

}  // namespace

TEST_SUITE("block_link") {
  TEST_CASE("首份反馈只建基线, 不算擦除率") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockSender snd(f.tx.get(), base_cfg());
    snd.on_feedback(baseline(), 0);
    CHECK(snd.stats().fb_received == 1);
    CHECK(snd.stats().fb_applied == 0);
    CHECK(snd.stats().fb_stale == 0);
    // 把对端开机以来的历史当成"这一瞬间"会立刻把估计值推到 10%, 所以这里必须是
    // 0.
    CHECK(snd.snapshot(0).pre_fec_loss == doctest::Approx(0.0));
    CHECK(snd.parity() == 0);
  }

  TEST_CASE("反馈块计数倒退 → fb_stale 自增且决策不动") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockSender snd(f.tx.get(), base_cfg());
    snd.on_feedback(baseline(), 0);
    Feedback older = baseline();
    older.blocks = 90;  // 重排 / 重放 / 对端重启后的旧包
    snd.on_feedback(older, 0);
    CHECK(snd.stats().fb_stale == 1);
    CHECK(snd.stats().fb_applied == 0);
    CHECK(snd.parity() == 0);
  }

  TEST_CASE("累计量做差: 跳过的反馈不影响区间擦除率") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockSender snd(f.tx.get(), base_cfg());
    snd.on_feedback(baseline(), 0);
    // 100→300 块, 600→1800 片, 60→300 缺失: 区间擦除率 = 240/1200 = 20%.
    // 中间那份反馈丢了不影响这个数, 这正是"累计计数器"的全部意义.
    Feedback later = baseline();
    later.blocks = 300;
    later.shards_expected = 1800;
    later.shards_erased = 300;
    snd.on_feedback(later, 0);
    CHECK(snd.stats().fb_applied == 1);
    CHECK(snd.snapshot(0).pre_fec_loss == doctest::Approx(0.2));
  }

  TEST_CASE("对端擦除率上升 → parity 上调且 parity_changes 自增") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockSender snd(f.tx.get(), base_cfg());
    snd.on_feedback(baseline(), 0);
    // 15% 擦除: 二项式解 m=4, 被 50% 上限压到 3; 又低于 25% 停码阈值,
    // 所以这一条走的是"加冗余", 不是"护栏".
    Feedback lossy = baseline();
    lossy.blocks = 200;
    lossy.shards_expected = 1200;
    lossy.shards_erased = 150;
    snd.on_feedback(lossy, 0);
    CHECK(snd.parity() == 3);
    CHECK(snd.stats().parity_changes == 1);
  }

  TEST_CASE("反馈里没有新片 → fb_stale, 而不是当成 0% 擦除") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockSender snd(f.tx.get(), base_cfg());
    snd.on_feedback(baseline(), 0);
    snd.on_feedback(baseline(), 0);  // 同一份样本再发一次
    CHECK(snd.stats().fb_stale == 1);
    CHECK(snd.stats().fb_applied == 0);
    CHECK(snd.parity() == 0);
  }

  TEST_CASE("反馈的游程差值进入 burst_ratio") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockSender snd(f.tx.get(), base_cfg());
    snd.on_feedback(baseline(), 0);
    Feedback bursty = baseline();
    bursty.blocks = 200;
    bursty.shards_expected = 1200;
    bursty.shards_erased = 120;
    // 区间内 10 条游程, 共 60 片: 平均游程 6 片, 远高于 10%
    // 擦除的独立假设 1.1.
    bursty.run_sum = 60;
    bursty.run_count = 10;
    snd.on_feedback(bursty, 0);
    CHECK(snd.snapshot(0).burst_ratio > 1.8);
  }

  TEST_CASE("shard_min=0 夹到 1") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockConfig cfg = base_cfg();
    cfg.shard_min = 0;
    BlockSender snd(f.tx.get(), cfg);
    CHECK(snd.config().shard_min == 1);
  }

  TEST_CASE("shard_max 小于 shard_min 时夹到 shard_min") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockConfig cfg = base_cfg();
    cfg.shard_min = 100;
    cfg.shard_max = 10;
    BlockSender snd(f.tx.get(), cfg);
    CHECK(snd.config().shard_max == 100);
  }

  TEST_CASE("shard_max 超线缆上限 → 夹到 kMaxShardBody 且计数") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockConfig cfg = base_cfg();
    cfg.shard_max = ga::wire::kMaxShardBody + 1;
    BlockSender snd(f.tx.get(), cfg);
    CHECK(snd.config().shard_max == ga::wire::kMaxShardBody);
    // 夹住比丢包好, 但必须留痕: 参数错了一直隐形才是这个仓库最贵的 bug.
    CHECK(snd.stats().shard_max_clamped == 1);
  }

  TEST_CASE("interleave=0 夹到 1, 超 8 夹到 8 (两端都夹)") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockConfig zero = base_cfg();
    zero.interleave = 0;
    BlockSender a(f.tx.get(), zero);
    CHECK(a.config().interleave == 1);

    BlockConfig big = base_cfg();
    big.interleave = 9;
    BlockSender b(f.tx.get(), big);
    CHECK(b.config().interleave == 8);
  }

  TEST_CASE("几何参数在发送与接收两侧统一夹到合法范围") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockConfig zero = base_cfg();
    zero.k = 0;
    zero.m = 3;
    zero.max_m = 3;
    BlockSender a(f.tx.get(), zero);
    CHECK(a.config().k == 1);
    CHECK(a.config().max_m == 3);
    CHECK(a.config().m == 3);
    CHECK(a.stats().config_clamped == 1);
    ga::wire::BlockReceiver ra(f.rx.get(), zero);
    CHECK(ra.config().k == 1);
    CHECK(ra.config().max_m == 3);
    CHECK(ra.stats().config_clamped == 1);

    BlockConfig big = base_cfg();
    big.k = 20;
    big.max_m = 99;
    big.m = 99;
    BlockSender b(f.tx.get(), big);
    CHECK(b.config().k == ga::fec::kMaxDataShards);
    CHECK(b.config().max_m ==
          static_cast<std::uint8_t>(ga::fec::kMaxTotalShards -
                                    ga::fec::kMaxDataShards));
    CHECK(b.config().m == b.config().max_m);
    ga::wire::BlockReceiver rb(f.rx.get(), big);
    CHECK(rb.config().k == ga::fec::kMaxDataShards);
    CHECK(rb.config().max_m == b.config().max_m);

    BlockConfig tiny = base_cfg();
    tiny.k = 1;
    tiny.shard_min = 0;
    tiny.shard_max = 1;
    tiny.interleave = 0;
    tiny.parity_gap_ns = -5;
    BlockSender c(f.tx.get(), tiny);
    CHECK(c.config().shard_min == 1);
    CHECK(c.config().shard_max >= ga::crypto::kTagLen + 1);
    CHECK(c.config().interleave == 1);
    CHECK(c.config().parity_gap_ns == 0);
    CHECK(c.stats().config_clamped == 1);

    BlockConfig valid = base_cfg();
    BlockSender clean_snd(f.tx.get(), valid);
    ga::wire::BlockReceiver clean_rcv(f.rx.get(), valid);
    CHECK(clean_snd.stats().config_clamped == 0);
    CHECK(clean_rcv.stats().config_clamped == 0);

    BlockConfig huge = base_cfg();
    huge.shard_min = 9999;
    huge.shard_max = 9999;
    BlockSender d(f.tx.get(), huge);
    CHECK(d.config().shard_min == ga::wire::kMaxShardBody);
    CHECK(d.config().shard_max == ga::wire::kMaxShardBody);
    CHECK(d.stats().shard_max_clamped == 1);
    CHECK(d.stats().config_clamped == 1);
    ga::wire::BlockReceiver rd(f.rx.get(), huge);
    CHECK(rd.config().shard_min == ga::wire::kMaxShardBody);
    CHECK(rd.config().shard_max == ga::wire::kMaxShardBody);
    CHECK(rd.stats().shard_max_clamped == 1);
    CHECK(rd.stats().config_clamped == 1);
  }

  TEST_CASE("接收侧拒绝超出协商几何的片头") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockConfig cfg = base_cfg();
    cfg.k = 4;
    cfg.m = 0;
    cfg.max_m = 1;
    ga::wire::BlockReceiver rcv(f.rx.get(), cfg);
    ga::fec::ShardHeader h;
    h.cls = ga::fec::kClassStream;
    h.block_id = 1;
    h.index = 0;
    h.k = 5;
    h.m = 0;
    h.plain_len = 8;
    std::vector<std::uint8_t> body(8, 0x5a);
    std::vector<std::uint8_t> out;
    std::uint32_t bid = 0;
    CHECK_FALSE(rcv.feed(h, body, f.rx.get(), 0, &out, &bid));
    h.k = 4;
    h.m = 2;
    CHECK_FALSE(rcv.feed(h, body, f.rx.get(), 0, &out, &bid));
    CHECK(rcv.stats().rx_shards_malformed == 2);
    CHECK(rcv.stats().rx_shards == 0);
    h.m = 1;
    CHECK_FALSE(rcv.feed(h, body, f.rx.get(), 0, &out, &bid));
    CHECK(rcv.stats().rx_shards_malformed == 2);
    CHECK(rcv.stats().rx_shards == 1);
  }

  TEST_CASE("garbage datagram bumps rx_shards_malformed") {
    SessionPair f;
    REQUIRE(f.ready);
    ga::wire::BlockReceiver rx(f.rx.get(), base_cfg());
    const std::array<std::uint8_t, 8> junk{};
    CHECK_FALSE(rx.feed(junk, 0, nullptr, nullptr));
    CHECK(rx.stats().rx_shards_malformed == 1);
  }

  TEST_CASE("a record frame on the shard path is counted as outer_bad") {
    SessionPair f;
    REQUIRE(f.ready);
    ga::wire::BlockReceiver rx(f.rx.get(), base_cfg());
    const std::array<std::uint8_t, 8> payload{'x', 0, 0, 0, 0, 0, 0, 0};
    std::vector<std::uint8_t> dg;
    REQUIRE(f.tx->seal(payload, &dg));
    // 结构上能拆开, kind 不对: 路径配错的典型形状. 只记 malformed 会让人
    // 以为是坏包, 所以外层头错误也必须涨.
    CHECK_FALSE(rx.feed(dg, 0, nullptr, nullptr));
    CHECK(f.rx->stats().rx_outer_bad == 1);
    CHECK(rx.stats().rx_shards_malformed == 1);
  }

  TEST_CASE("shard body longer than shard_max bumps malformed") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockConfig tx_cfg = base_cfg();
    tx_cfg.shard_max = 1200;
    BlockConfig rx_cfg = base_cfg();
    rx_cfg.shard_max = 10;  // 两端参数不一致: 对端片长比这里允许的大
    BlockSender snd(f.tx.get(), tx_cfg);
    ga::wire::BlockReceiver rx(f.rx.get(), rx_cfg);

    const std::vector<std::uint8_t> payload(300, 0x42);
    snd.add(payload, 0);
    std::vector<std::vector<std::uint8_t>> dgs;
    REQUIRE(snd.flush(0, &dgs) > 0);
    REQUIRE(!dgs.empty());
    CHECK_FALSE(rx.feed(dgs[0], 0, nullptr, nullptr));
    CHECK(rx.stats().rx_shards_malformed == 1);
  }

  TEST_CASE("duplicate shard bumps rx_shards_dup") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockConfig cfg = base_cfg();
    cfg.shard_max = 1200;
    BlockSender snd(f.tx.get(), cfg);
    ga::wire::BlockReceiver rx(f.rx.get(), cfg);
    const std::vector<std::uint8_t> payload(300, 0x42);
    snd.add(payload, 0);
    std::vector<std::vector<std::uint8_t>> dgs;
    REQUIRE(snd.flush(0, &dgs) > 0);
    REQUIRE(!dgs.empty());

    std::vector<std::uint8_t> out;
    std::uint32_t bid = 0;
    rx.feed(dgs[0], 0, &out, &bid);
    CHECK_FALSE(rx.feed(dgs[0], 0, &out, &bid));
    CHECK(rx.stats().rx_shards_dup == 1);
  }

  // 事件驱动主循环靠 next_deadline_ns 决定"睡多久", 而它和 poll() 是两处
  // 独立实现. 两边一旦分叉, 症状是"块比配置的死线晚半拍"— 不报错, 只是
  // 延迟悄悄变差. 所以这里钉的是契约本身: 睡到它给的时刻, poll 必须出块.
  TEST_CASE("发送侧死线 = 开块时刻 + 攒批上限, 睡到点再 poll 一定出块") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockConfig cfg = base_cfg();
    cfg.block_delay_ns = 12'000'000;
    BlockSender snd(f.tx.get(), cfg);
    const std::int64_t t0 = 1'000'000'000;
    CHECK(snd.next_deadline_ns(t0) == ga::wire::kNoDeadlineNs);

    const std::vector<std::uint8_t> payload(100, 0x42);
    snd.add(payload, t0);
    const std::int64_t due = snd.next_deadline_ns(t0);
    CHECK(due == t0 + cfg.block_delay_ns);

    std::vector<std::vector<std::uint8_t>> out;
    CHECK(snd.poll(due - 1, &out) == 0);  // 差 1ns 也不该出块
    CHECK(out.empty());
    CHECK(snd.poll(due, &out) == 1);
    CHECK_FALSE(out.empty());
    CHECK(snd.next_deadline_ns(due) == ga::wire::kNoDeadlineNs);
  }

  TEST_CASE("接收侧死线 = 半块开槽时刻 + 重组死线, 到期 poll 才记超时") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockConfig cfg = base_cfg();
    cfg.shard_max = 1200;
    cfg.reassembly_ns = 60'000'000;
    BlockSender snd(f.tx.get(), cfg);
    ga::wire::BlockReceiver rx(f.rx.get(), cfg);
    const std::int64_t t0 = 2'000'000'000;
    CHECK(rx.next_deadline_ns(t0) == ga::wire::kNoDeadlineNs);

    const std::vector<std::uint8_t> payload(600, 0x42);  // 多片, 只喂第一片
    snd.add(payload, t0);
    std::vector<std::vector<std::uint8_t>> dgs;
    REQUIRE(snd.flush(t0, &dgs) > 0);
    REQUIRE(dgs.size() > 1);
    std::vector<std::uint8_t> out;
    std::uint32_t bid = 0;
    REQUIRE_FALSE(rx.feed(dgs[0], t0, &out, &bid));

    const std::int64_t due = rx.next_deadline_ns(t0);
    CHECK(due == t0 + cfg.reassembly_ns);
    rx.poll(due - 1);
    CHECK(rx.stats().rx_timeouts == 0);  // 差 1ns 也不能判死
    rx.poll(due);
    CHECK(rx.stats().rx_timeouts == 1);
    // 结算之后还有一段宽限期 (尾片可能还在路上), 所以死线顺延, 不是清空.
    CHECK(rx.next_deadline_ns(due) == due + cfg.reassembly_ns);
  }

  TEST_CASE("重组死线从最近一片到达起算, 整形拉开的片不会把块判死") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockConfig cfg = base_cfg();
    cfg.shard_max = 1200;
    cfg.reassembly_ns = 60'000'000;
    BlockSender snd(f.tx.get(), cfg);
    ga::wire::BlockReceiver rx(f.rx.get(), cfg);
    const std::int64_t t0 = 2'000'000'000;
    const std::vector<std::uint8_t> payload(600, 0x42);
    snd.add(payload, t0);
    std::vector<std::vector<std::uint8_t>> dgs;
    REQUIRE(snd.flush(t0, &dgs) > 0);
    REQUIRE(dgs.size() > 1);
    std::vector<std::uint8_t> out;
    std::uint32_t bid = 0;
    REQUIRE_FALSE(rx.feed(dgs[0], t0, &out, &bid));
    // 第二片 40ms 后到 (整形把同块各片按速率摊开): 块还在推进, 死线必须
    // 从这一片重新起算, 不能停在首片 t0 + 60ms 把它判丢.
    const std::int64_t t1 = t0 + 40'000'000;
    REQUIRE_FALSE(rx.feed(dgs[1], t1, &out, &bid));
    const std::int64_t due = rx.next_deadline_ns(t1);
    CHECK(due == t1 + cfg.reassembly_ns);
    rx.poll(due - 1);
    CHECK(rx.stats().rx_timeouts == 0);
    rx.poll(due);
    CHECK(rx.stats().rx_timeouts == 1);
  }

  TEST_CASE("宽限期过期后的历史单片重放不建槽, 不驱逐活跃块, 不污染反馈") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockConfig cfg = base_cfg();
    cfg.k = 3;
    cfg.m = 2;
    cfg.shard_min = 64;
    cfg.shard_max = 1200;
    cfg.reassembly_ns = 60'000'000;
    BlockSender snd(f.tx.get(), cfg);
    ga::wire::BlockReceiver rx(f.rx.get(), cfg);

    std::int64_t t = 1'000'000'000;
    const std::vector<std::uint8_t> payload(300, 0x37);
    std::vector<std::vector<std::uint8_t>> captured;
    std::vector<std::uint8_t> out;
    std::uint32_t bid = 0;

    // 交付 260 个历史块 (大于 kSlots=256), 各录下一片用于后续重放.
    for (int i = 0; i < 260; ++i) {
      snd.add(payload, t);
      std::vector<std::vector<std::uint8_t>> dgs;
      REQUIRE(snd.flush(t, &dgs) > 0);
      REQUIRE(dgs.size() >= 4);
      captured.push_back(dgs[0]);
      bool delivered = false;
      for (std::size_t j = 0; j < 3; ++j) {
        delivered = rx.feed(dgs[j], t, &out, &bid) || delivered;
      }
      REQUIRE(delivered);
      t += 1'000'000;
    }

    // 推进过宽限期, 所有历史槽位都被 finalize 并释放.
    t += cfg.reassembly_ns * 2;
    rx.poll(t);
    const auto fb_before = rx.feedback(t);
    const auto timeouts_before = rx.stats().rx_timeouts;
    const auto late_before = rx.stats().rx_shards_late;

    // 先开一个活跃半块 (只送入第 0 片).
    snd.add(payload, t);
    std::vector<std::vector<std::uint8_t>> live;
    REQUIRE(snd.flush(t, &live) > 0);
    REQUIRE(live.size() >= 3);
    CHECK_FALSE(rx.feed(live[0], t, &out, &bid));

    // 重放全部 260 个历史单片: 全部必须被重放窗口拦住.
    for (const auto& old_dg : captured) {
      CHECK_FALSE(rx.feed(old_dg, t + 1'000'000, &out, &bid));
    }
    CHECK(rx.stats().rx_evicted == 0);
    CHECK(rx.stats().rx_shards_late == late_before + captured.size());

    // 活跃半块未被驱逐, 其余片到达后仍可正常交付.
    CHECK_FALSE(rx.feed(live[1], t + 2'000'000, &out, &bid));
    REQUIRE(rx.feed(live[2], t + 2'000'000, &out, &bid));
    CHECK(out == payload);

    // 推进超时: 不应产生任何由重放块引起的超时或假丢失.
    t += cfg.reassembly_ns * 3;
    rx.poll(t);
    CHECK(rx.stats().rx_timeouts == timeouts_before);
    const auto fb_after = rx.feedback(t);
    CHECK(fb_after.blocks == fb_before.blocks + 1);
    CHECK(fb_after.blocks_lost == fb_before.blocks_lost);
  }

  TEST_CASE("peer_m_stream 只在整块通过 AEAD 认证交付后才更新") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockConfig cfg = base_cfg();
    cfg.k = 2;
    cfg.m = 2;
    cfg.shard_min = 64;
    cfg.shard_max = 1200;
    BlockSender snd(f.tx.get(), cfg);
    ga::wire::BlockReceiver rx(f.rx.get(), cfg);

    const std::vector<std::uint8_t> payload(200, 0x55);
    snd.add(payload, 0);
    std::vector<std::vector<std::uint8_t>> dgs;
    REQUIRE(snd.flush(0, &dgs) > 0);
    REQUIRE(dgs.size() == 4);

    std::vector<std::uint8_t> out;
    std::uint32_t bid = 0;
    CHECK_FALSE(rx.feed(dgs[0], 0, &out, &bid));
    CHECK(rx.stats().peer_m_stream == 0);
    REQUIRE(rx.feed(dgs[1], 1, &out, &bid));
    CHECK(rx.stats().peer_m_stream == 2);
  }

  TEST_CASE("宽限期内的迟到尾片仍可落回已交付槽位") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockConfig cfg = base_cfg();
    cfg.k = 2;
    cfg.m = 2;
    cfg.shard_min = 64;
    cfg.shard_max = 1200;
    cfg.reassembly_ns = 60'000'000;
    BlockSender snd(f.tx.get(), cfg);
    ga::wire::BlockReceiver rx(f.rx.get(), cfg);

    const std::vector<std::uint8_t> payload(200, 0x77);
    snd.add(payload, 0);
    std::vector<std::vector<std::uint8_t>> dgs;
    REQUIRE(snd.flush(0, &dgs) > 0);
    REQUIRE(dgs.size() == 4);

    std::vector<std::uint8_t> out;
    std::uint32_t bid = 0;
    CHECK_FALSE(rx.feed(dgs[0], 0, &out, &bid));
    REQUIRE(rx.feed(dgs[1], 1, &out, &bid));
    // 交付后 block_window 已提交该 block_id, 但宽限期内的尾片仍须计入擦除分母.
    CHECK_FALSE(rx.feed(dgs[2], 2, &out, &bid));
    CHECK_FALSE(rx.feed(dgs[3], 3, &out, &bid));
    rx.poll(cfg.reassembly_ns + 10);
    const auto fb = rx.feedback(cfg.reassembly_ns + 10);
    CHECK(fb.blocks == 1);
    CHECK(fb.shards_expected == 4);
    CHECK(fb.shards_erased == 0);
  }
}

TEST_SUITE("critical parity gap") {
  TEST_CASE("校验片按 1ms 依次发出, 死线逐个推进") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockConfig sc;
    sc.k = 6;
    sc.max_m = 3;
    const BlockConfig cc = ga::wire::make_critical_config(sc);
    CHECK(cc.m == 3);
    CHECK(cc.parity_gap_ns == ga::wire::kCriticalParityGapNs);
    BlockSender snd(f.tx.get(), cc);
    const std::vector<std::uint8_t> pkt(12, 0x5a);
    const std::int64_t t0 = 1'000'000'000;
    const std::int64_t gap = cc.parity_gap_ns;
    snd.add(pkt, t0);
    std::vector<std::vector<std::uint8_t>> out;
    auto at = [&](std::int64_t now) {
      out.clear();
      snd.poll(now, &out);
      return out.size();
    };
    CHECK(at(t0) == 1);
    CHECK(snd.next_deadline_ns(t0) == t0 + gap);
    CHECK(at(t0 + gap - 1) == 0);
    CHECK(at(t0 + gap) == 1);
    CHECK(snd.next_deadline_ns(t0 + gap) == t0 + 2 * gap);
    CHECK(at(t0 + 2 * gap) == 1);
    CHECK(snd.next_deadline_ns(t0 + 2 * gap) == t0 + 3 * gap);
    CHECK(at(t0 + 3 * gap) == 1);
    CHECK(snd.next_deadline_ns(t0 + 3 * gap) == ga::wire::kNoDeadlineNs);
    CHECK(snd.stats().blocks == 1);
    CHECK(snd.stats().crit_shards == 4);
  }

  TEST_CASE("后封出的关键块数据片不被前一块的校验片堵住") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockConfig sc;
    sc.k = 6;
    sc.max_m = 3;
    BlockSender snd(f.tx.get(), ga::wire::make_critical_config(sc));
    const std::vector<std::uint8_t> pkt(12, 0x33);
    const std::int64_t t0 = 1'000'000'000;
    std::vector<std::vector<std::uint8_t>> out;
    snd.add(pkt, t0);
    snd.poll(t0, &out);
    CHECK(out.size() == 1);  // 第一块的数据片
    out.clear();
    snd.add(pkt, t0 + 500'000);
    snd.poll(t0 + 500'000, &out);
    CHECK(out.size() == 1);  // 第二块的数据片立即发, 不等第一块的校验片
    // 下一片是 0.5ms 后第一块的第一份校验片, 不是第二块的 1.5ms.
    CHECK(snd.next_deadline_ns(t0 + 500'000) == t0 + 1'000'000);
  }

  TEST_CASE("flush 收尾绕过间隔, 一次吐出剩余副本") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockConfig sc;
    sc.k = 6;
    sc.max_m = 3;
    BlockSender snd(f.tx.get(), ga::wire::make_critical_config(sc));
    const std::vector<std::uint8_t> pkt(12, 0x77);
    const std::int64_t t0 = 1'000'000'000;
    snd.add(pkt, t0);
    std::vector<std::vector<std::uint8_t>> out;
    REQUIRE(snd.flush(t0, &out) > 0);
    CHECK(out.size() == 4);
    CHECK(snd.next_deadline_ns(t0) == ga::wire::kNoDeadlineNs);
  }

  TEST_CASE("间隔为 0 时仍一次全吐") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockConfig sc;
    sc.k = 6;
    sc.max_m = 3;
    BlockConfig cc = ga::wire::make_critical_config(sc);
    cc.parity_gap_ns = 0;
    BlockSender snd(f.tx.get(), cc);
    const std::vector<std::uint8_t> pkt(12, 0x11);
    const std::int64_t t0 = 1'000'000'000;
    snd.add(pkt, t0);
    std::vector<std::vector<std::uint8_t>> out;
    snd.poll(t0, &out);
    CHECK(out.size() == 4);
    CHECK(snd.next_deadline_ns(t0) == ga::wire::kNoDeadlineNs);
  }
}

// ── 空输入, 畸形片头, 退化配置 ─────────────────────────────────────────────
TEST_SUITE("block link malformed") {
  TEST_CASE("空载荷和空出口不会推进发送边界") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockConfig cfg = base_cfg();
    cfg.block_delay_ns = 0;  // 走 effective_hold_ns 的 <=0 分支
    BlockSender snd(f.tx.get(), cfg);
    const std::int64_t t0 = 1'000'000'000;
    snd.add({}, t0);
    CHECK(snd.stats().blocks == 0);
    CHECK(snd.poll(t0, nullptr) == 0);
    CHECK(snd.sent_through() == 0);

    // 关掉攒批后, 正常包在 add() 里立刻封块, 计数留下痕迹.
    const std::uint8_t p[4] = {1, 2, 3, 4};
    snd.add(p, t0);
    CHECK(snd.stats().hold_disabled == 1);
    CHECK(snd.stats().blocks == 1);
    CHECK(snd.sent_through() == 0);
    std::vector<ga::wire::OutFrame> out;
    CHECK(snd.poll_tagged(t0, &out) == 1);
    REQUIRE(out.size() == 1);
    CHECK(out.front().block_id == 0);
    CHECK(snd.sent_through() == 1);
  }

  TEST_CASE("参数自相矛盾装不下时丢包并计入 dropped_oversize") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockConfig cfg = base_cfg();
    cfg.k = 1;
    cfg.shard_min = 100;
    cfg.shard_max = 100;
    cfg.block_delay_ns = 0;
    BlockSender snd(f.tx.get(), cfg);
    const std::vector<std::uint8_t> big(200, 0xaa);
    snd.add(big, 0);
    CHECK(snd.stats().dropped_oversize == 1);
    CHECK(snd.stats().blocks == 0);
    std::vector<std::vector<std::uint8_t>> out;
    CHECK(snd.poll(0, &out) == 0);
    CHECK(out.empty());
  }

  TEST_CASE("流式交织凑不够组时按 hold 上限退化放行") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockConfig cfg = base_cfg();
    cfg.block_delay_ns = 12'000'000;
    cfg.interleave = 2;
    cfg.interleave_hold_ns = -1;  // 构造时按 d * block_delay 算
    BlockSender snd(f.tx.get(), cfg);
    const std::vector<std::uint8_t> pkt(12, 0x22);
    const std::int64_t t0 = 1'000'000'000;
    snd.add(pkt, t0);
    std::vector<std::vector<std::uint8_t>> out;
    // 还没到 block_delay, 一块都还没封.
    CHECK(snd.poll(t0, &out) == 0);
    CHECK(out.empty());
    CHECK(snd.next_deadline_ns(t0) == t0 + 12'000'000);

    // 到点封出第一块, 但 depth=2 只凑到 1 块: 先等交织.
    const std::int64_t t1 = t0 + 12'000'000;
    CHECK(snd.poll(t1, &out) == 0);
    CHECK(out.empty());
    CHECK(snd.next_deadline_ns(t1) == t1 + 24'000'000);

    // 超过交织等待上限后必须退化放行, 不能把包永远扣住.
    CHECK(snd.poll(t1 + 24'000'000, &out) == 1);
    CHECK(out.size() == 1);
    CHECK(snd.stats().ilv_fallbacks == 1);
  }

  TEST_CASE("畸形片头全部计入 rx_shards_malformed 且不产出数据") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockConfig cfg = base_cfg();
    cfg.k = 2;
    ga::wire::BlockReceiver rcv(f.rx.get(), cfg);
    ga::fec::ShardHeader h;
    h.cls = ga::fec::kClassStream;
    h.block_id = 1;
    h.index = 0;
    h.k = 2;
    h.m = 1;
    h.plain_len = 8;
    std::vector<std::uint8_t> body(8, 0x5a);
    std::vector<std::uint8_t> out;
    std::uint32_t bid = 0;

    CHECK_FALSE(rcv.feed(h, body, f.rx.get(), 0, nullptr, &bid));
    h.k = 17;  // k 超上限
    CHECK_FALSE(rcv.feed(h, body, f.rx.get(), 0, &out, &bid));
    h.k = 16;
    h.m = 17;  // k+m 超上限
    CHECK_FALSE(rcv.feed(h, body, f.rx.get(), 0, &out, &bid));
    // k+m 在 uint8_t 里回绕成 1: 不能靠截断后的值过校验并占槽位.
    const std::uint64_t malformed_before = rcv.stats().rx_shards_malformed;
    const std::uint64_t shards_before = rcv.stats().rx_shards;
    h.k = 16;
    h.m = 241;  // 257 -> (uint8_t) 1
    h.index = 0;
    CHECK_FALSE(rcv.feed(h, body, f.rx.get(), 0, &out, &bid));
    CHECK(rcv.stats().rx_shards == shards_before);
    CHECK(rcv.stats().rx_shards_malformed == malformed_before + 1);
    std::array<std::uint8_t, ga::fec::kShardHeaderLen> wrap_wire{};
    ga::fec::write_shard_header(wrap_wire.data(), h);
    ga::fec::ShardHeader parsed{};
    CHECK_FALSE(ga::fec::parse_shard_header(wrap_wire, &parsed));
    h.k = 2;
    h.m = 1;

    std::vector<std::uint8_t> empty;
    CHECK_FALSE(rcv.feed(h, empty, f.rx.get(), 0, &out, &bid));  // 片体为空
    std::vector<std::uint8_t> huge(cfg.shard_max + 1, 0);
    CHECK_FALSE(rcv.feed(h, huge, f.rx.get(), 0, &out, &bid));  // 片体超长

    // 第一片立住槽位 (k=2 还差一片, 不触发解密).
    CHECK_FALSE(rcv.feed(h, body, f.rx.get(), 0, &out, &bid));
    // 同块后续片的 k/m/plain_len/片长任一不一致都拒收.
    h.k = 3;
    CHECK_FALSE(rcv.feed(h, body, f.rx.get(), 0, &out, &bid));
    h.k = 2;
    h.plain_len = 9;
    CHECK_FALSE(rcv.feed(h, body, f.rx.get(), 0, &out, &bid));
    h.plain_len = 8;
    h.m = 2;
    CHECK_FALSE(rcv.feed(h, body, f.rx.get(), 0, &out, &bid));
    h.m = 1;
    std::vector<std::uint8_t> other(9, 0x5a);
    CHECK_FALSE(rcv.feed(h, other, f.rx.get(), 0, &out, &bid));
    // 重复 index 只计 dup.
    CHECK_FALSE(rcv.feed(h, body, f.rx.get(), 0, &out, &bid));
    CHECK(rcv.stats().rx_shards_dup == 1);
    CHECK(rcv.stats().rx_shards_malformed >= 8);
    CHECK(out.empty());
  }
}

TEST_SUITE("block link edges") {
  TEST_CASE("receiver late/mismatch/replay/outer-shard rejection paths") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockConfig cfg = base_cfg();
    cfg.k = 2;
    cfg.m = 0;
    cfg.max_m = 0;
    cfg.reassembly_ns = 60'000'000;
    BlockSender snd(f.tx.get(), cfg);
    ga::wire::BlockReceiver rx(f.rx.get(), cfg);
    const std::vector<std::uint8_t> payload(100, 0x5a);
    std::vector<std::vector<std::uint8_t>> dgs;
    snd.add(payload, 0);
    REQUIRE(snd.flush(0, &dgs) > 0);
    REQUIRE(dgs.size() == 2);
    std::vector<std::uint8_t> out;
    std::uint32_t bid = 0;
    REQUIRE_FALSE(rx.feed(dgs[0], 0, &out, &bid));
    CHECK(rx.holds_session(f.rx.get()));
    CHECK_FALSE(rx.holds_session(nullptr));
    REQUIRE(rx.feed(dgs[1], 0, &out, &bid));
    REQUIRE(out == payload);
    rx.poll(120'000'000);

    ga::fec::ShardHeader h;
    h.cls = ga::fec::kClassStream;
    h.block_id = bid;
    h.index = 0;
    h.k = 2;
    h.m = 0;
    h.plain_len = 101;
    std::vector<std::uint8_t> body(8, 0x11);
    const std::uint64_t mal_before = rx.stats().rx_shards_malformed;
    CHECK_FALSE(rx.feed(h, body, f.rx.get(), 1'000'000, &out, &bid));
    CHECK(rx.stats().rx_shards_malformed == mal_before + 1);

    // 新的高块号让重放窗口前移, 再投一个窗口外的单片必须被拒.
    ga::wire::BlockIdSpace ids;
    ids.next = 10000;
    BlockSender hi(f.tx.get(), cfg, &ids);
    hi.add(payload, 2'000'000);
    std::vector<std::vector<std::uint8_t>> hi_dgs;
    REQUIRE(hi.flush(2'000'000, &hi_dgs) > 0);
    REQUIRE(hi_dgs.size() == 2);
    CHECK_FALSE(rx.feed(hi_dgs[0], 2'000'000, &out, &bid));
    REQUIRE(rx.feed(hi_dgs[1], 2'000'000, &out, &bid));
    const std::uint64_t late_before = rx.stats().rx_shards_late;
    h.block_id = 1;
    h.plain_len = 100;
    CHECK_FALSE(rx.feed(h, body, f.rx.get(), 2'000'001, &out, &bid));
    CHECK(rx.stats().rx_shards_late == late_before + 1);

    // 外层头是 shard 但内层片头解析失败: 计入 outer_bad 与 malformed.
    SessionPair f2;
    REQUIRE(f2.ready);
    ga::wire::BlockReceiver rx2(f2.rx.get(), cfg);
    std::array<std::uint8_t, ga::fec::kShardHeaderLen> bad_inner{};
    std::array<std::uint8_t, ga::crypto::kOuterHdrLen> hdr{};
    REQUIRE(f2.tx->seal_shard_header(bad_inner, hdr));
    std::vector<std::uint8_t> dg;
    dg.reserve(hdr.size() + 1);
    dg.insert(dg.end(), hdr.begin(), hdr.end());
    dg.push_back(0x01);
    CHECK_FALSE(rx2.feed(dg, 0, &out, &bid));
    CHECK(rx2.stats().rx_shards_malformed == 1);
    CHECK(f2.rx->stats().rx_outer_bad == 1);

    // 对端发送边界已推进后, 低于边界的未知块按迟到处理.
    SessionPair f3;
    REQUIRE(f3.ready);
    ga::wire::BlockReceiver rx3(f3.rx.get(), cfg);
    rx3.note_peer_sent_through(5, 0, 0);
    rx3.poll(cfg.reassembly_ns);
    h.block_id = 1;
    CHECK_FALSE(rx3.feed(h, body, f3.rx.get(), cfg.reassembly_ns, &out, &bid));
    CHECK(rx3.stats().rx_shards_late == 1);
    CHECK(rx3.stats().rx_shards_malformed == 0);
  }

  TEST_CASE("receiver tiny block and plain_len overflow auth/malformed paths") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockConfig cfg = base_cfg();
    cfg.k = 1;
    cfg.m = 0;
    cfg.max_m = 0;
    ga::wire::BlockReceiver rx(f.rx.get(), cfg);
    ga::fec::ShardHeader h;
    h.cls = ga::fec::kClassStream;
    h.block_id = 5;
    h.index = 0;
    h.k = 1;
    h.m = 0;
    h.plain_len = 8;
    std::vector<std::uint8_t> body(8, 0x5a);
    std::vector<std::uint8_t> out;
    std::uint32_t bid = 0;
    CHECK_FALSE(rx.feed(h, body, f.rx.get(), 0, &out, &bid));
    CHECK(rx.stats().rx_auth_fail == 1);
    CHECK(rx.stats().rx_blocks == 1);

    SessionPair f2;
    REQUIRE(f2.ready);
    ga::wire::BlockReceiver rx2(f2.rx.get(), cfg);
    std::array<std::uint8_t, 4> padded{};
    std::array<std::uint8_t, 20> sealed{};
    ga::fec::ShardHeader h2;
    h2.cls = ga::fec::kClassStream;
    h2.block_id = 7;
    h2.index = 0;
    h2.k = 1;
    h2.m = 0;
    h2.plain_len = 100;
    std::array<std::uint8_t, 9> aad{};
    ga::fec::block_aad(h2, &aad);
    REQUIRE(f2.tx->seal_block(h2.block_id, aad, padded, sealed.data()));
    std::vector<std::uint8_t> body2(sealed.begin(), sealed.end());
    CHECK_FALSE(rx2.feed(h2, body2, f2.rx.get(), 0, &out, &bid));
    CHECK(rx2.stats().rx_shards_malformed == 1);
    CHECK(rx2.stats().rx_blocks == 1);
  }

  TEST_CASE("receiver evicts oldest active slot when all 256 slots are busy") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockConfig cfg = base_cfg();
    cfg.k = 2;
    cfg.m = 0;
    cfg.max_m = 0;
    ga::wire::BlockReceiver rx(f.rx.get(), cfg);
    std::vector<std::uint8_t> body(8, 0x5a);
    std::vector<std::uint8_t> out;
    std::uint32_t bid = 0;
    ga::fec::ShardHeader h;
    h.cls = ga::fec::kClassStream;
    h.index = 0;
    h.k = 2;
    h.m = 0;
    h.plain_len = 8;
    for (std::uint32_t id = 0; id < 257; ++id) {
      h.block_id = id;
      CHECK_FALSE(rx.feed(h, body, f.rx.get(), 0, &out, &bid));
    }
    CHECK(rx.stats().rx_evicted == 1);
  }

  TEST_CASE("receiver record_receipt skips block below settled boundary") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockConfig cfg = base_cfg();
    cfg.k = 2;
    cfg.m = 0;
    cfg.max_m = 0;
    cfg.reassembly_ns = 60'000'000;
    BlockSender snd(f.tx.get(), cfg);
    ga::wire::BlockReceiver rx(f.rx.get(), cfg);
    const std::vector<std::uint8_t> payload(100, 0x5a);
    std::vector<std::vector<std::uint8_t>> dgs;
    snd.add(payload, 0);
    REQUIRE(snd.flush(0, &dgs) > 0);
    REQUIRE(dgs.size() == 2);
    std::vector<std::uint8_t> out;
    std::uint32_t bid = 0;
    REQUIRE_FALSE(rx.feed(dgs[0], 0, &out, &bid));
    REQUIRE(rx.feed(dgs[1], 0, &out, &bid));

    // 在把对端发送边界推进到 5 之前先开一个 id=1 的半块, 让它在 poll 时
    // 因低于边界被结算; 后续 finalize 时 record_receipt 必须跳过已结算区.
    snd.add(payload, 10'000'000);
    std::vector<std::vector<std::uint8_t>> dgs1;
    REQUIRE(snd.flush(10'000'000, &dgs1) > 0);
    REQUIRE(dgs1.size() == 2);
    CHECK_FALSE(rx.feed(dgs1[0], 10'000'000, &out, &bid));

    rx.note_peer_sent_through(5, 0, 0);
    rx.poll(cfg.reassembly_ns);
    const Feedback fb = rx.wire_feedback(cfg.reassembly_ns, 0, 0);
    CHECK(fb.settled_through_stream == 5);
    rx.poll(cfg.reassembly_ns * 2 + 1);
    CHECK(rx.stats().rx_settled == 2);
  }

  TEST_CASE("sender deferred cap flush, stalled block id and setters") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockConfig cfg = base_cfg();
    cfg.m = 0;
    cfg.max_m = 0;
    cfg.block_delay_ns = 4'000'000;
    BlockSender snd(f.tx.get(), cfg);
    std::vector<std::uint8_t> big(4000, 0x22);
    snd.add_deferred(big, 0);
    snd.add_deferred(big, 1);
    CHECK(snd.stats().blocks == 1);
    snd.add_deferred({}, 2);
    std::vector<std::vector<std::uint8_t>> out;
    REQUIRE(snd.flush(2, &out) > 0);
    CHECK(snd.stats().blocks == 2);
    snd.set_interleave(snd.interleave());
    snd.set_interleave(3);
    CHECK(snd.interleave() == 3);

    SessionPair f2;
    REQUIRE(f2.ready);
    ga::wire::BlockIdSpace ids;
    ids.next = 0xffffffffu;
    BlockSender stalled(f2.tx.get(), cfg, &ids);
    const std::vector<std::uint8_t> payload(16, 0x11);
    const std::vector<std::uint8_t> big_payload(5000, 0x22);
    stalled.add_deferred(big_payload, 0);
    stalled.add_deferred(big_payload, 1);
    std::vector<std::vector<std::uint8_t>> empty_out;
    CHECK(stalled.flush(2, &empty_out) == 0);
    CHECK(stalled.stats().blocks == 0);
    CHECK(stalled.next_deadline_ns(0) == ga::wire::kNoDeadlineNs);
    stalled.add_deferred(payload, 3);
    CHECK(stalled.stats().blocks == 0);

    BlockConfig eager_cfg = cfg;
    eager_cfg.eager = true;
    BlockSender eager(f2.tx.get(), eager_cfg);
    eager.add(payload, 10);
    CHECK(eager.next_deadline_ns(10) == 10);
    std::vector<std::vector<std::uint8_t>> eager_out;
    REQUIRE(eager.flush(10, &eager_out) > 0);
  }
}

