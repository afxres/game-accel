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

using ga::wire::BlockConfig;
using ga::wire::BlockSender;
using ga::wire::Feedback;
using ga::wire::LayeredSender;

namespace {

struct Fixture {
  std::unique_ptr<ga::crypto::Session> tx;
  std::unique_ptr<ga::crypto::Session> rx;
  bool ready = false;

  Fixture() {
    ga::crypto::Psk psk{};
    ready = ga::test::make_session_pair(psk, &tx, &rx);
  }
};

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

BlockConfig adaptive_cfg(std::uint16_t target_ppm = 8000,
                         std::size_t shard_max = 1200) {
  BlockConfig cfg;
  cfg.k = 6;
  cfg.m = 0;
  cfg.max_m = 3;
  cfg.target_ppm = target_ppm;
  cfg.shard_max = shard_max;
  cfg.cls = ga::fec::kAdaptiveMode;
  return cfg;
}

// 先发 50 个直包把关键类计数立起来, 再用两份反馈把关键控制环的 p 定到 p.
// 第一份只建基线, 第二份刚好满足主证据门槛 (≥50 块定论 + ≥4n 片样本).
void setup_adaptive_loss(LayeredSender& snd, double p, std::int64_t now_ns) {
  const std::vector<std::uint8_t> probe(8, 0x5a);
  std::vector<std::vector<std::uint8_t>> out;
  for (int i = 0; i < 50; ++i) {
    snd.add(ga::fec::kAdaptiveMode, probe, now_ns, 0xffffu);
    snd.poll(now_ns, &out);
  }
  Feedback base;
  base.blocks = 100;
  snd.on_feedback(base, now_ns);
  Feedback lossy;
  lossy.blocks = 200;
  lossy.highest_ok = 49;
  lossy.crit_delivered = 50;
  lossy.crit_expected = 400;
  lossy.crit_erased = static_cast<std::uint32_t>(p * 400.0 + 0.5);
  snd.on_feedback(lossy, now_ns);
}

}  // namespace

TEST_SUITE("block_link") {
  TEST_CASE("首份反馈只建基线, 不算擦除率") {
    Fixture f;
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
    Fixture f;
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
    Fixture f;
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
    Fixture f;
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
    Fixture f;
    REQUIRE(f.ready);
    BlockSender snd(f.tx.get(), base_cfg());
    snd.on_feedback(baseline(), 0);
    snd.on_feedback(baseline(), 0);  // 同一份样本再发一次
    CHECK(snd.stats().fb_stale == 1);
    CHECK(snd.stats().fb_applied == 0);
    CHECK(snd.parity() == 0);
  }

  TEST_CASE("反馈的游程差值进入 burst_ratio") {
    Fixture f;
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
    Fixture f;
    REQUIRE(f.ready);
    BlockConfig cfg = base_cfg();
    cfg.shard_min = 0;
    BlockSender snd(f.tx.get(), cfg);
    CHECK(snd.config().shard_min == 1);
  }

  TEST_CASE("shard_max 小于 shard_min 时夹到 shard_min") {
    Fixture f;
    REQUIRE(f.ready);
    BlockConfig cfg = base_cfg();
    cfg.shard_min = 100;
    cfg.shard_max = 10;
    BlockSender snd(f.tx.get(), cfg);
    CHECK(snd.config().shard_max == 100);
  }

  TEST_CASE("shard_max 超线缆上限 → 夹到 kMaxShardBody 且计数") {
    Fixture f;
    REQUIRE(f.ready);
    BlockConfig cfg = base_cfg();
    cfg.shard_max = ga::wire::kMaxShardBody + 1;
    BlockSender snd(f.tx.get(), cfg);
    CHECK(snd.config().shard_max == ga::wire::kMaxShardBody);
    // 夹住比丢包好, 但必须留痕: 参数错了一直隐形才是这个仓库最贵的 bug.
    CHECK(snd.stats().shard_max_clamped == 1);
  }

  TEST_CASE("interleave=0 夹到 1, 超 8 夹到 8 (两端都夹)") {
    Fixture f;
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

  TEST_CASE("garbage datagram bumps rx_shards_malformed") {
    Fixture f;
    REQUIRE(f.ready);
    ga::wire::BlockReceiver rx(f.rx.get(), base_cfg());
    const std::array<std::uint8_t, 8> junk{};
    CHECK_FALSE(rx.feed(junk, 0, nullptr, nullptr));
    CHECK(rx.stats().rx_shards_malformed == 1);
  }

  TEST_CASE("a record frame on the shard path is counted as outer_bad") {
    Fixture f;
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
    Fixture f;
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
    Fixture f;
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
    Fixture f;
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
    Fixture f;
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
    Fixture f;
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
    Fixture f;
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
    Fixture f;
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
    Fixture f;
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

// ── 关键类的自适应副本数 ────────────────────────────────────────────────────
//
// 这一段钉的是"低丢包不加税"与"丢包才加副本"两件事: 干净链路上 m 必须一直是 0
// (与直通同形), 全丢块出现后才逐级升档; 丢包消失后必须能退回 0, 且 1→0 要
// 攒够 500 块无丢失的证据.
namespace {

struct CritRig {
  Fixture f;
  std::unique_ptr<ga::wire::LayeredSender> snd;
  std::vector<std::vector<std::uint8_t>> out;
  std::array<std::uint8_t, 8> pkt{};
  std::uint64_t sealed = 0;
  std::uint64_t lost = 0;
  std::int64_t now = 0;

  CritRig() {
    ga::wire::BlockConfig sc;
    sc.k = 6;
    sc.m = 0;
    sc.max_m = 3;
    sc.target_ppm = 1000;
    snd = std::make_unique<ga::wire::LayeredSender>(
        f.tx.get(), sc, ga::wire::make_adaptive_critical_config(sc));
  }

  // 封一块; drop 表示这一块的所有副本都丢了.
  void seal(bool drop) {
    snd->add(ga::fec::kClassCritical, pkt, now);
    snd->flush(now, &out);
    sealed = snd->critical().stats().blocks;
    if (drop) {
      ++lost;
    }
  }

  // 交一份反馈: 前沿取最新块号 (最新一块总是交到了), 交付数扣掉丢块.
  void feedback() {
    Feedback fb;
    fb.highest_ok = static_cast<std::uint32_t>(sealed - 1);
    fb.crit_delivered = static_cast<std::uint32_t>(sealed - lost);
    // m=0 时全丢块不建槽位, 片级分母里没有它.
    fb.crit_expected = fb.crit_delivered;
    fb.crit_erased = 0;
    snd->on_feedback(fb, now);
  }
};

}  // namespace

TEST_SUITE("critical adaptive parity") {
  TEST_CASE("干净链路: m 停在 0, 一次都不换档") {
    CritRig r;
    REQUIRE(r.f.ready);
    // 丢块落在窗口中间, 保证窗口最后一块总是交到的 (前沿才推得动).
    for (int i = 0; i < 300; ++i) {
      r.seal(false);
      if (i % 20 == 19) {
        r.now += 1'000'000'000;
        r.feedback();
      }
    }
    CHECK(r.snd->critical_ctl().parity() == 0);
    CHECK(r.snd->critical_ctl().changes() == 0);
    CHECK(r.snd->critical_settled() > 200);
    // m=0 的合同是"线上片数 == 业务包数": 不加副本, 也不多发空片.
    // 只看 parity==0 挡不住"配置里悄悄带了 m"这类回归.
    CHECK(r.snd->critical().stats().crit_shards == 300);
    CHECK(r.out.size() == 300);
  }

  TEST_CASE("低速链路: 20 块里丢 3 块就升档, 不等 100 块") {
    CritRig r;
    REQUIRE(r.f.ready);
    // 10 pps 的业务攒 100 块要 10 秒; 这 10 秒里每个包都没有副本.
    // 第一份反馈只立基准, 所以喂两份; 第二份窗口里丢 3 块 (共 5 块).
    for (int i = 0; i < 10; ++i) {
      r.seal(i == 2 || i == 5 || i == 6 || i == 8);
      if (i == 4 || i == 9) {
        r.now += 1'000'000'000;
        r.feedback();
      }
    }
    CHECK(r.snd->critical_ctl().changes() == 1);
    CHECK(r.snd->critical_ctl().parity() >= 2);
  }

  TEST_CASE("全丢块持续出现: m 升到上限") {
    CritRig r;
    REQUIRE(r.f.ready);
    for (int i = 0; i < 400; ++i) {
      r.seal(i % 10 == 4);
      if (i % 20 == 19) {
        r.now += 500'000'000;
        r.feedback();
      }
    }
    // 每 10 块丢 1 块 = 10% 整块全丢. 副本上限 3, 控制环必须走到满档.
    CHECK(r.snd->critical_ctl().parity() == 3);
    CHECK(r.snd->critical_ctl().changes() >= 1);
    CHECK(r.snd->critical().parity() == 3);
  }

  TEST_CASE("丢包消失: m 退回 0, 但 1→0 要攒够证据") {
    CritRig r;
    REQUIRE(r.f.ready);
    for (int i = 0; i < 400; ++i) {
      r.seal(i % 10 == 4);
      if (i % 20 == 19) {
        r.now += 500'000'000;
        r.feedback();
      }
    }
    REQUIRE(r.snd->critical_ctl().parity() == 3);
    // 之后一路干净: 每 20 块一份反馈, 0.5s 一份. 3→2→1 各需 2.5s 停留,
    // 1→0 还要 500 块无丢失, 所以给足 2000 块.
    for (int i = 0; i < 2000; ++i) {
      r.seal(false);
      if (i % 20 == 19) {
        r.now += 500'000'000;
        r.feedback();
      }
    }
    CHECK(r.snd->critical_ctl().parity() == 0);
    CHECK(r.snd->critical_settled() > 2000);
  }

  TEST_CASE("前沿没动: 没有新定论就不决策") {
    CritRig r;
    REQUIRE(r.f.ready);
    for (int i = 0; i < 60; ++i) {
      r.seal(false);
    }
    Feedback fb;
    fb.highest_ok = 0;  // 一块都还没定的样子 (id 0 也可能真没到)
    fb.crit_delivered = 0;
    fb.crit_expected = 0;
    r.snd->on_feedback(fb, 1'000'000'000);
    CHECK(r.snd->critical_ctl().changes() == 0);
    CHECK(r.snd->critical_ctl().parity() == 0);
  }
}

// ── 关键类校验片延迟发出 ────────────────────────────────────────────────────
//
// m=3 时数据片立即发, 3 份校验片依次晚 1ms. 这里钉住三件事:
// 每片只在 due_ns 之后放行; 死线与实际放行一一对应; flush 收尾不被间隔拖住.
TEST_SUITE("critical parity gap") {
  TEST_CASE("校验片按 1ms 依次发出, 死线逐个推进") {
    Fixture f;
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
    Fixture f;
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
    Fixture f;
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
    Fixture f;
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
  TEST_CASE("空载荷 / 空出口 / 不存在的块号都是无害的") {
    Fixture f;
    REQUIRE(f.ready);
    BlockConfig cfg = base_cfg();
    cfg.block_delay_ns = 0;  // 走 effective_hold_ns 的 <=0 分支
    BlockSender snd(f.tx.get(), cfg);
    const std::int64_t t0 = 1'000'000'000;
    snd.add({}, t0);
    CHECK(snd.sealed_total() == 0);
    CHECK(snd.poll(t0, nullptr) == 0);
    std::uint32_t id = 0;
    CHECK_FALSE(snd.sealed_id(0, &id));

    // 关掉攒批后, 正常包在 add() 里立刻封块, 计数留下痕迹.
    const std::uint8_t p[4] = {1, 2, 3, 4};
    snd.add(p, t0);
    CHECK(snd.stats().hold_disabled == 1);
    CHECK(snd.sealed_total() == 1);
    CHECK_FALSE(snd.sealed_id(1, &id));
    CHECK(snd.sealed_id(0, &id));
    CHECK(id == 0);
    std::vector<std::vector<std::uint8_t>> out;
    CHECK(snd.poll(t0, &out) == 1);
    CHECK(out.size() == 1);
  }

  TEST_CASE("参数自相矛盾装不下时丢包并计入 dropped_oversize") {
    Fixture f;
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
    CHECK(snd.sealed_total() == 0);
    std::vector<std::vector<std::uint8_t>> out;
    CHECK(snd.poll(0, &out) == 0);
    CHECK(out.empty());
  }

  TEST_CASE("流式交织凑不够组时按 hold 上限退化放行") {
    Fixture f;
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
    Fixture f;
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

TEST_SUITE("adaptive relay sender") {
  TEST_CASE("干净稀疏 60Hz: 直通 k=1 m=0, 不攒批") {
    Fixture f;
    REQUIRE(f.ready);
    BlockConfig sc;
    sc.k = 6;
    sc.m = 0;
    sc.max_m = 3;
    sc.target_ppm = 5000;
    sc.cls = ga::fec::kAdaptiveMode;
    auto snd = std::make_unique<ga::wire::LayeredSender>(
        f.tx.get(), sc, ga::wire::make_adaptive_critical_config(sc));
    CHECK(snd->adaptive());
    const std::vector<std::uint8_t> pkt(8, 0x42);
    std::vector<std::vector<std::uint8_t>> out;
    std::int64_t now = 1'000'000'000;
    for (int i = 0; i < 30; ++i) {
      snd->add(ga::fec::kAdaptiveMode, pkt, now, 7);
      snd->poll(now, &out);
      now += 16'666'667;
    }
    CHECK(snd->critical().stats().crit_blocks == 30);
    CHECK(snd->critical().stats().crit_shards == 30);
    CHECK(snd->stream().stats().blocks == 0);
    CHECK(snd->critical().parity() == 0);
  }

  TEST_CASE("密集流在丢包反馈后加冗余, 不再裸发") {
    Fixture f;
    REQUIRE(f.ready);
    BlockConfig sc;
    sc.k = 6;
    sc.m = 0;
    sc.max_m = 3;
    sc.target_ppm = 1000;
    sc.block_delay_ns = 12'000'000;
    sc.cls = ga::fec::kAdaptiveMode;
    auto snd = std::make_unique<ga::wire::LayeredSender>(
        f.tx.get(), sc, ga::wire::make_adaptive_critical_config(sc));
    const std::vector<std::uint8_t> pkt(80, 0x42);
    std::vector<std::vector<std::uint8_t>> out;
    std::int64_t now = 2'000'000'000;
    auto send_sparse = [&]() {
      snd->add(ga::fec::kAdaptiveMode, pkt, now, 1);
      snd->poll(now, &out);
      now += 20'000'000;
    };
    for (int i = 0; i < 5; ++i) {
      send_sparse();
    }
    Feedback fb;
    fb.highest_ok = static_cast<std::uint32_t>(
        snd->critical().stats().crit_blocks - 1);
    fb.crit_delivered = fb.highest_ok + 1;
    fb.crit_expected = fb.crit_delivered;
    snd->on_feedback(fb, now);
    for (int i = 0; i < 4; ++i) {
      send_sparse();
    }
    const std::uint64_t sealed = snd->critical().stats().crit_blocks;
    fb.highest_ok = static_cast<std::uint32_t>(sealed - 1);
    fb.crit_delivered = static_cast<std::uint32_t>(sealed - 3);
    fb.crit_expected = fb.crit_delivered;
    snd->on_feedback(fb, now);

    // 5ms 间隔: 密集到可以攒批, p 已被反馈抬到 75%, 必须加冗余而不是 m=0.
    for (int i = 0; i < 20; ++i) {
      snd->add(ga::fec::kAdaptiveMode, pkt, now, 2);
      snd->poll(now, &out);
      now += 5'000'000;
    }
    snd->flush(now, &out);
    const std::uint64_t shards =
        snd->critical().stats().crit_shards + snd->stream().stats().shards;
    const std::uint64_t blocks =
        snd->critical().stats().crit_blocks + snd->stream().stats().blocks;
    CHECK(blocks >= 20);
    CHECK(shards > blocks);  // 至少有些块带了校验片, 不是 m=0 裸发
  }

  TEST_CASE("低丢包密集流同样直发: 不进池、不加副本") {
    Fixture f;
    REQUIRE(f.ready);
    BlockConfig sc = adaptive_cfg();
    auto snd = std::make_unique<LayeredSender>(
        f.tx.get(), sc, ga::wire::make_adaptive_critical_config(sc));
    const std::int64_t t0 = 1'000'000'000;
    setup_adaptive_loss(*snd, 0.0, t0);
    const std::uint64_t base_blocks = snd->critical().stats().crit_blocks;
    const std::uint64_t base_shards = snd->critical().stats().crit_shards;
    const std::vector<std::uint8_t> pkt(120, 0x33);
    std::vector<std::vector<std::uint8_t>> out;
    for (int i = 0; i < 12; ++i) {
      const std::int64_t now = t0 + static_cast<std::int64_t>(i) * 1'000'000;
      snd->add(ga::fec::kAdaptiveMode, pkt, now, 3);
      snd->poll(now, &out);
      CHECK(snd->idle());
    }
    CHECK(snd->critical().stats().crit_blocks == base_blocks + 12);
    CHECK(snd->critical().stats().crit_shards == base_shards + 12);
    CHECK(snd->stream().stats().blocks == 0);
    CHECK(snd->critical().parity() == 0);
    CHECK(snd->next_deadline_ns(t0 + 12'000'000) == ga::wire::kNoDeadlineNs);
  }

  TEST_CASE("密集池到期 flush 走块编码并暴露死线") {
    Fixture f;
    REQUIRE(f.ready);
    BlockConfig sc = adaptive_cfg();
    auto snd = std::make_unique<LayeredSender>(
        f.tx.get(), sc, ga::wire::make_adaptive_critical_config(sc));
    const std::int64_t t0 = 2'000'000'000;
    setup_adaptive_loss(*snd, 0.02, t0);
    const std::uint64_t base_blocks = snd->critical().stats().crit_blocks;
    const std::vector<std::uint8_t> pkt(120, 0x42);
    std::vector<std::vector<std::uint8_t>> out;
    for (int i = 0; i < 5; ++i) {
      const std::int64_t now = t0 + static_cast<std::int64_t>(i) * 1'000'000;
      snd->add(ga::fec::kAdaptiveMode, pkt, now, 1);
      snd->poll(now, &out);
    }
    CHECK(snd->critical().stats().crit_blocks == base_blocks + 1);
    CHECK(snd->stream().stats().blocks == 0);
    CHECK_FALSE(snd->idle());
    const std::int64_t deadline = t0 + 1'000'000 + 4'000'000;
    CHECK(snd->next_deadline_ns(t0 + 4'000'000) == deadline);
    out.clear();
    CHECK(snd->poll(deadline, &out) > 0);
    CHECK(snd->stream().stats().blocks == 1);
    CHECK(snd->stream().parity() >= 1);
    CHECK(snd->stream().stats().shards == 6 + snd->stream().parity());
    CHECK(snd->critical().stats().crit_blocks == base_blocks + 1);
    CHECK(snd->idle());
  }

  TEST_CASE("池满在死线之前触发 flush") {
    Fixture f;
    REQUIRE(f.ready);
    BlockConfig sc = adaptive_cfg(8000, 128);
    sc.k = 2;
    auto snd = std::make_unique<LayeredSender>(
        f.tx.get(), sc, ga::wire::make_adaptive_critical_config(sc));
    const std::int64_t t0 = 3'000'000'000;
    setup_adaptive_loss(*snd, 0.02, t0);
    const std::uint64_t base_blocks = snd->critical().stats().crit_blocks;
    const std::vector<std::uint8_t> pkt(80, 0x44);
    std::vector<std::vector<std::uint8_t>> out;
    snd->add(ga::fec::kAdaptiveMode, pkt, t0, 5);
    snd->poll(t0, &out);
    for (int i = 1; i <= 3; ++i) {
      const std::int64_t now = t0 + static_cast<std::int64_t>(i) * 1'000'000;
      snd->add(ga::fec::kAdaptiveMode, pkt, now, 5);
      snd->poll(now, &out);
    }
    const std::uint64_t blocks =
        snd->critical().stats().crit_blocks + snd->stream().stats().blocks;
    CHECK(blocks >= base_blocks + 2);  // 首包一份 + 池满提前 flush 出的批
    CHECK(snd->idle());
    CHECK(snd->next_deadline_ns(t0 + 3'000'000) == ga::wire::kNoDeadlineNs);
  }

  TEST_CASE("多个 flow 各自成块, 不混进同一个 FEC 块") {
    Fixture f;
    REQUIRE(f.ready);
    BlockConfig sc = adaptive_cfg();
    BlockConfig rx_cfg = sc;
    rx_cfg.cls = ga::fec::kClassStream;
    auto snd = std::make_unique<LayeredSender>(
        f.tx.get(), sc, ga::wire::make_adaptive_critical_config(sc));
    const std::int64_t t0 = 4'000'000'000;
    setup_adaptive_loss(*snd, 0.02, t0);
    const std::uint64_t base_blocks = snd->critical().stats().crit_blocks;
    const std::vector<std::uint8_t> a(120, 0xaa);
    const std::vector<std::uint8_t> b(120, 0xbb);
    std::vector<std::vector<std::uint8_t>> all;
    std::vector<std::vector<std::uint8_t>> out;
    for (int i = 0; i < 5; ++i) {
      const std::int64_t now = t0 + static_cast<std::int64_t>(i) * 1'000'000;
      snd->add(ga::fec::kAdaptiveMode, a, now, 11);
      snd->add(ga::fec::kAdaptiveMode, b, now, 22);
      out.clear();
      snd->poll(now, &out);
      for (auto& dg : out) {
        all.push_back(std::move(dg));
      }
    }
    out.clear();
    snd->poll(t0 + 5'000'000, &out);
    for (auto& dg : out) {
      all.push_back(std::move(dg));
    }
    CHECK(snd->stream().stats().blocks == 2);
    CHECK(snd->critical().stats().crit_blocks == base_blocks + 2);
    CHECK(snd->idle());

    ga::wire::BlockReceiver rx(f.rx.get(), rx_cfg);
    int stream_payloads = 0;
    int crit_payloads = 0;
    bool saw_a = false;
    bool saw_b = false;
    for (const auto& dg : all) {
      std::vector<std::uint8_t> plain;
      std::uint32_t bid = 0;
      if (!rx.feed(dg, t0 + 5'000'000, &plain, &bid)) {
        continue;
      }
      bool all_a = !plain.empty();
      bool all_b = !plain.empty();
      for (std::uint8_t v : plain) {
        all_a = all_a && v == 0xaa;
        all_b = all_b && v == 0xbb;
      }
      if (plain.size() == 480) {
        ++stream_payloads;
        CHECK((all_a || all_b));
        saw_a = saw_a || all_a;
        saw_b = saw_b || all_b;
      } else if (plain.size() == 120) {
        ++crit_payloads;
        CHECK((all_a || all_b));
      } else {
        CHECK_MESSAGE(false, "unexpected decoded size " << plain.size());
      }
    }
    CHECK(stream_payloads == 2);
    CHECK(crit_payloads == 2);
    CHECK(saw_a);
    CHECK(saw_b);
  }

  TEST_CASE("stream 实测残损超目标时退回 k=1 副本") {
    Fixture f;
    REQUIRE(f.ready);
    BlockConfig sc = adaptive_cfg();
    auto snd = std::make_unique<LayeredSender>(
        f.tx.get(), sc, ga::wire::make_adaptive_critical_config(sc));
    const std::int64_t t0 = 5'000'000'000;
    setup_adaptive_loss(*snd, 0.02, t0);
    const std::uint64_t base_blocks = snd->critical().stats().crit_blocks;
    const std::uint64_t base_shards = snd->critical().stats().crit_shards;
    Feedback fail;
    fail.blocks = 300;
    fail.blocks_lost = 5;
    snd->on_feedback(fail, t0);
    const std::vector<std::uint8_t> pkt(120, 0x42);
    std::vector<std::vector<std::uint8_t>> out;
    for (int i = 0; i < 5; ++i) {
      const std::int64_t now = t0 + static_cast<std::int64_t>(i) * 1'000'000;
      snd->add(ga::fec::kAdaptiveMode, pkt, now, 9);
      snd->poll(now, &out);
    }
    out.clear();
    snd->poll(t0 + 5'000'000, &out);
    snd->poll(t0 + 6'000'000, &out);
    CHECK(snd->stream().stats().blocks == 0);
    CHECK(snd->critical().stats().crit_blocks == base_blocks + 5);
    CHECK(snd->critical().stats().crit_shards == base_shards + 10);
    CHECK(snd->idle());
  }

  TEST_CASE("高丢包密集池直接选 k=1 副本而非块编码") {
    Fixture f;
    REQUIRE(f.ready);
    BlockConfig sc = adaptive_cfg();
    auto snd = std::make_unique<LayeredSender>(
        f.tx.get(), sc, ga::wire::make_adaptive_critical_config(sc));
    const std::int64_t t0 = 5'500'000'000;
    setup_adaptive_loss(*snd, 0.15, t0);
    const std::uint64_t base_blocks = snd->critical().stats().crit_blocks;
    const std::uint64_t base_shards = snd->critical().stats().crit_shards;
    const std::vector<std::uint8_t> pkt(120, 0x42);
    std::vector<std::vector<std::uint8_t>> out;
    for (int i = 0; i < 5; ++i) {
      const std::int64_t now = t0 + static_cast<std::int64_t>(i) * 1'000'000;
      snd->add(ga::fec::kAdaptiveMode, pkt, now, 12);
      snd->poll(now, &out);
    }
    out.clear();
    snd->poll(t0 + 5'000'000, &out);
    snd->poll(t0 + 6'000'000, &out);
    snd->poll(t0 + 7'000'000, &out);
    CHECK(snd->stream().stats().blocks == 0);
    CHECK(snd->critical().stats().crit_blocks == base_blocks + 5);
    CHECK(snd->critical().stats().crit_shards == base_shards + 15);
    CHECK(snd->idle());
  }

  TEST_CASE("低丢包直发路径的超大帧降级并计数") {
    Fixture f;
    REQUIRE(f.ready);
    BlockConfig sc = adaptive_cfg();
    auto snd = std::make_unique<LayeredSender>(
        f.tx.get(), sc, ga::wire::make_adaptive_critical_config(sc));
    const std::int64_t t0 = 6'000'000'000;
    setup_adaptive_loss(*snd, 0.0, t0);
    const std::uint64_t base_blocks = snd->critical().stats().crit_blocks;
    const std::vector<std::uint8_t> big(1300, 0x55);
    std::vector<std::vector<std::uint8_t>> out;
    snd->add(ga::fec::kAdaptiveMode, big, t0, 1);
    CHECK(snd->demoted() == 1);
    CHECK_FALSE(snd->idle());
    CHECK(snd->critical().stats().crit_blocks == base_blocks);
    snd->poll(t0 + 4'000'000, &out);
    CHECK(snd->stream().stats().blocks == 1);
  }

  TEST_CASE("稀疏丢包路径的超大帧同样降级") {
    Fixture f;
    REQUIRE(f.ready);
    BlockConfig sc = adaptive_cfg();
    auto snd = std::make_unique<LayeredSender>(
        f.tx.get(), sc, ga::wire::make_adaptive_critical_config(sc));
    const std::int64_t t0 = 7'000'000'000;
    setup_adaptive_loss(*snd, 0.02, t0);
    const std::uint64_t base_blocks = snd->critical().stats().crit_blocks;
    const std::vector<std::uint8_t> big(1300, 0x66);
    std::vector<std::vector<std::uint8_t>> out;
    snd->add(ga::fec::kAdaptiveMode, big, t0, 2);
    CHECK(snd->demoted() == 1);
    CHECK(snd->critical().stats().crit_blocks == base_blocks);
    snd->poll(t0 + 4'000'000, &out);
    CHECK(snd->stream().stats().blocks == 1);
  }

  TEST_CASE("池内超大帧无法副本编码时改走块编码") {
    Fixture f;
    REQUIRE(f.ready);
    BlockConfig sc = adaptive_cfg();
    auto snd = std::make_unique<LayeredSender>(
        f.tx.get(), sc, ga::wire::make_adaptive_critical_config(sc));
    const std::int64_t t0 = 8'000'000'000;
    setup_adaptive_loss(*snd, 0.02, t0);
    const std::uint64_t base_blocks = snd->critical().stats().crit_blocks;
    const std::vector<std::uint8_t> small(80, 0x11);
    const std::vector<std::uint8_t> big(1300, 0x22);
    std::vector<std::vector<std::uint8_t>> out;
    snd->add(ga::fec::kAdaptiveMode, small, t0, 4);
    snd->poll(t0, &out);
    snd->add(ga::fec::kAdaptiveMode, big, t0 + 1'000'000, 4);
    CHECK(snd->stream().stats().blocks == 0);
    out.clear();
    snd->poll(t0 + 5'000'000, &out);
    CHECK(snd->stream().stats().blocks == 1);
    CHECK(snd->critical().stats().crit_blocks == base_blocks + 1);
    CHECK(snd->idle());
  }

  TEST_CASE("add_deferred 单帧超过块容量时计入 dropped_oversize") {
    Fixture f;
    REQUIRE(f.ready);
    BlockConfig sc = adaptive_cfg(8000, 128);
    sc.k = 2;  // 块容量 2*128-16 = 240 字节
    auto snd = std::make_unique<LayeredSender>(
        f.tx.get(), sc, ga::wire::make_adaptive_critical_config(sc));
    const std::vector<std::uint8_t> big(300, 0x77);
    snd->stream().add_deferred(big, 0);
    CHECK(snd->stream().stats().dropped_oversize == 1);
    CHECK(snd->stream().stats().blocks == 0);
  }

  TEST_CASE("同一轮 poll 里 critical 片排在 stream 片之前") {
    Fixture f;
    REQUIRE(f.ready);
    BlockConfig sc = adaptive_cfg();
    auto snd = std::make_unique<LayeredSender>(
        f.tx.get(), sc, ga::wire::make_adaptive_critical_config(sc));
    const std::int64_t t0 = 9'000'000'000;
    setup_adaptive_loss(*snd, 0.02, t0);
    const std::vector<std::uint8_t> dense(120, 0x42);
    std::vector<std::vector<std::uint8_t>> out;
    // flow 1: 1ms 间隔的密集流, 进池等 block_delay 后编码成 stream 块.
    for (int i = 0; i < 5; ++i) {
      const std::int64_t now = t0 + static_cast<std::int64_t>(i) * 1'000'000;
      snd->add(ga::fec::kAdaptiveMode, dense, now, 1);
      snd->poll(now, &out);
    }
    CHECK(snd->stream().stats().blocks == 0);
    CHECK_FALSE(snd->idle());
    const std::int64_t deadline = t0 + 1'000'000 + sc.block_delay_ns;
    // flow 2: 新 flow 首包在大 flow 块到期的同一时刻到达, 走 critical 路径.
    const std::vector<std::uint8_t> sparse(80, 0x7a);
    snd->add(ga::fec::kAdaptiveMode, sparse, deadline, 2);
    out.clear();
    REQUIRE(snd->poll(deadline, &out) > 0);
    CHECK(snd->stream().stats().blocks == 1);
    CHECK(snd->critical().stats().crit_blocks >= 1);

    int critical_shards = 0;
    int stream_shards = 0;
    bool stream_then_critical = false;
    for (const auto& dg : out) {
      ga::crypto::OuterHeader oh;
      std::span<const std::uint8_t> body;
      REQUIRE(f.rx->unwrap(dg, &oh, &body));
      REQUIRE(oh.kind == ga::crypto::kOuterKindShard);
      ga::fec::ShardHeader h;
      REQUIRE(ga::fec::parse_shard_header(oh.shard, &h));
      if (h.cls == ga::fec::kClassCritical) {
        if (stream_shards > 0) {
          stream_then_critical = true;
        }
        ++critical_shards;
      } else if (h.cls == ga::fec::kClassStream) {
        ++stream_shards;
      }
    }
    CHECK(critical_shards > 0);
    CHECK(stream_shards > 0);
    CHECK_FALSE(stream_then_critical);
  }

  TEST_CASE("低丢包密集流按 stream 优先级排队, 关键包先出") {
    Fixture f;
    REQUIRE(f.ready);
    BlockConfig sc = adaptive_cfg();
    auto snd = std::make_unique<LayeredSender>(
        f.tx.get(), sc, ga::wire::make_adaptive_critical_config(sc));
    const std::int64_t t0 = 10'000'000'000;
    snd->enable_pacing(ga::wire::PaceConfig{}, t0);
    const std::vector<std::uint8_t> first(8, 0x11);
    const std::vector<std::uint8_t> dense(8, 0x22);
    const std::vector<std::uint8_t> sparse(8, 0x33);
    // 连续 6 个快包把这条流确认为密集流; 之后它按 stream 排队.
    snd->add(ga::fec::kAdaptiveMode, first, t0, 1);
    for (int i = 0; i < 7; ++i) {
      snd->add(ga::fec::kAdaptiveMode, dense,
               t0 + static_cast<std::int64_t>(i + 1) * 100'000, 1);
    }
    snd->add(ga::fec::kAdaptiveMode, sparse, t0 + 800'000, 2);
    std::vector<std::vector<std::uint8_t>> out;
    snd->poll(t0 + 800'000, &out);
    // critical 不等令牌: 稀疏包立即出队; stream 令牌为 0 仍留在队列里.
    REQUIRE(out.size() == 2);
    snd->poll(t0 + 20'000'000, &out);
    REQUIRE(out.size() == 9);

    ga::wire::BlockReceiver rcv(f.rx.get(), sc);
    std::vector<std::uint8_t> got;
    for (const auto& dg : out) {
      std::vector<std::uint8_t> payload;
      std::uint32_t bid = 0;
      REQUIRE(rcv.feed(dg, t0 + 20'000'000, &payload, &bid));
      REQUIRE(payload.size() >= 1);
      got.push_back(payload[0]);
    }
    REQUIRE(got.size() == 9);
    // 密集流 (0x22) 虽然更早入队, 但必须让新到的稀疏关键包 (0x33) 先走.
    CHECK(got[0] == 0x11);
    CHECK(got[1] == 0x33);
    for (std::size_t i = 2; i < got.size(); ++i) {
      CHECK(got[i] == 0x22);
    }
  }

  TEST_CASE("稀疏流单次短间隔不被降级成 stream") {
    Fixture f;
    REQUIRE(f.ready);
    BlockConfig sc = adaptive_cfg();
    auto snd = std::make_unique<LayeredSender>(
        f.tx.get(), sc, ga::wire::make_adaptive_critical_config(sc));
    const std::int64_t t0 = 10'500'000'000;
    snd->enable_pacing(ga::wire::PaceConfig{}, t0);
    const std::vector<std::uint8_t> sparse(8, 0x42);
    // 60Hz 稀疏流: 先有一个 16ms 长间隔确立稀疏节奏, 再来一个 1ms 的短间隔
    // (网络排队把两个包挤到一起). 这一包不能被当成密集流.
    snd->add(ga::fec::kAdaptiveMode, sparse, t0, 1);
    snd->add(ga::fec::kAdaptiveMode, sparse, t0 + 16'000'000, 1);
    snd->add(ga::fec::kAdaptiveMode, sparse, t0 + 17'000'000, 1);
    // 另一条新流从出现起就是快包: 首包关键, 后续按密集 stream 排队.
    const std::vector<std::uint8_t> dense(8, 0x22);
    snd->add(ga::fec::kAdaptiveMode, dense, t0 + 1'000'000, 2);
    for (int i = 0; i < 8; ++i) {
      snd->add(ga::fec::kAdaptiveMode, dense,
               t0 + 1'100'000 + static_cast<std::int64_t>(i) * 100'000, 2);
    }
    std::vector<std::vector<std::uint8_t>> out;
    snd->poll(t0 + 20'000'000, &out);
    REQUIRE(out.size() >= 4);
    ga::wire::BlockReceiver rcv(f.rx.get(), sc);
    std::vector<std::uint8_t> got;
    for (const auto& dg : out) {
      std::vector<std::uint8_t> payload;
      std::uint32_t bid = 0;
      if (rcv.feed(dg, t0 + 20'000'000, &payload, &bid) &&
          payload.size() == sparse.size()) {
        got.push_back(payload[0]);
      }
    }
    REQUIRE(got.size() >= 4);
    // 稀疏流三个包 (含那个 1ms 短间隔包) 都排在密集流首包/stream 帧之前.
    CHECK(got[0] == 0x42);
    CHECK(got[1] == 0x42);
    CHECK(got[2] == 0x42);
  }

  TEST_CASE("拥塞期密集流强制块编码且不加副本") {
    Fixture f;
    REQUIRE(f.ready);
    BlockConfig sc = adaptive_cfg();
    auto snd = std::make_unique<LayeredSender>(
        f.tx.get(), sc, ga::wire::make_adaptive_critical_config(sc));
    const std::int64_t t0 = 11'000'000'000;
    snd->enable_pacing(ga::wire::PaceConfig{}, t0);
    setup_adaptive_loss(*snd, 0.02, t0);
    const std::uint64_t base_crit = snd->critical().stats().crit_blocks;
    const std::uint64_t base_shards = snd->critical().stats().crit_shards;
    snd->on_rtt_sample(100'000'000, t0);
    snd->on_rtt_sample(400'000'000, t0 + 1'000'000);
    REQUIRE(snd->pace_stats().backed_off == 1);

    const std::vector<std::uint8_t> dense(120, 0x42);
    std::vector<std::vector<std::uint8_t>> out;
    for (int i = 0; i < 5; ++i) {
      const std::int64_t now = t0 + static_cast<std::int64_t>(i) * 1'000'000;
      snd->add(ga::fec::kAdaptiveMode, dense, now, 1);
      snd->poll(now, &out);
    }
    snd->poll(t0 + 5'000'000, &out);
    CHECK(snd->stream().stats().blocks == 1);
    CHECK(snd->stream().parity() == 0);
    // 首包走 sparse 分支: 拥塞下副本数为 0, 关键块只增加 1 块 1 片.
    CHECK(snd->critical().stats().crit_blocks == base_crit + 1);
    CHECK(snd->critical().stats().crit_shards == base_shards + 1);
  }

  TEST_CASE("密集流偶发长间隔不抢关键流优先级") {
    Fixture f;
    REQUIRE(f.ready);
    BlockConfig sc = adaptive_cfg();
    auto snd = std::make_unique<LayeredSender>(
        f.tx.get(), sc, ga::wire::make_adaptive_critical_config(sc));
    const std::int64_t t0 = 12'000'000'000;
    snd->enable_pacing(ga::wire::PaceConfig{}, t0);
    const std::vector<std::uint8_t> first(8, 0x11);
    const std::vector<std::uint8_t> dense(8, 0x22);
    const std::vector<std::uint8_t> sparse(8, 0x33);
    // 首包按稀疏关键发, 随后连续 7 个快包让密集流进入已确认状态.
    snd->add(ga::fec::kAdaptiveMode, first, t0, 1);
    for (int i = 0; i < 7; ++i) {
      snd->add(ga::fec::kAdaptiveMode, dense,
               t0 + static_cast<std::int64_t>(i + 1) * 100'000, 1);
    }
    // 抖动超过 block_delay (4ms) 但在保持窗内: 仍必须按 stream 排队.
    const std::int64_t late = t0 + 20'000'000;
    snd->add(ga::fec::kAdaptiveMode, dense, late, 1);
    // 同一时刻新来的稀疏流首包是真正的 critical.
    snd->add(ga::fec::kAdaptiveMode, sparse, late, 2);

    std::vector<std::vector<std::uint8_t>> out;
    snd->poll(late, &out);
    REQUIRE(!out.empty());
    ga::wire::BlockReceiver rcv(f.rx.get(), sc);
    std::vector<std::uint8_t> got;
    for (const auto& dg : out) {
      std::vector<std::uint8_t> payload;
      std::uint32_t bid = 0;
      if (rcv.feed(dg, late, &payload, &bid) && !payload.empty()) {
        got.push_back(payload[0]);
      }
    }
    REQUIRE(got.size() >= 2);
    // 首包与同一时刻新来的稀疏关键包先走; 抖动后的密集帧仍在后面.
    CHECK(got[0] == 0x11);
    CHECK(got[1] == 0x33);
  }

  TEST_CASE("自适应流状态表有界, 超出上限后淘汰最旧条目") {
    Fixture f;
    REQUIRE(f.ready);
    BlockConfig sc = adaptive_cfg();
    auto snd = std::make_unique<LayeredSender>(
        f.tx.get(), sc, ga::wire::make_adaptive_critical_config(sc));
    const std::int64_t t0 = 13'000'000'000;
    snd->enable_pacing(ga::wire::PaceConfig{}, t0);
    setup_adaptive_loss(*snd, 0.02, t0);
    const std::size_t before = snd->adaptive_flows();
    REQUIRE(before < LayeredSender::kMaxAdaptiveFlows);

    const std::vector<std::uint8_t> pkt(8, 0x5a);
    std::vector<std::vector<std::uint8_t>> out;
    const std::size_t added = LayeredSender::kMaxAdaptiveFlows + 50;
    for (std::size_t i = 1; i <= added; ++i) {
      snd->add(ga::fec::kAdaptiveMode, pkt,
               t0 + static_cast<std::int64_t>(i) * 1'000,
               static_cast<std::uint32_t>(i));
    }
    CHECK(snd->adaptive_flows() <= LayeredSender::kMaxAdaptiveFlows);
    CHECK(snd->adaptive_evicted() ==
          added - (LayeredSender::kMaxAdaptiveFlows - before));
    // 首批包仍能经关键流发出去, 淘汰只丢节奏状态.
    CHECK(snd->poll(t0 + 1'000'000'000, &out) > 0);
  }
}
