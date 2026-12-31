#include <array>
#include <cstdint>
#include <memory>
#include <span>
#include <vector>

#include "crypto/session.h"
#include "doctest.h"
#include "support/handshake.h"
#include "wire/block_link.h"

// 关键类自适应副本控制环与分层发送器 (LayeredSender) 的行为.

using ga::test::SessionPair;
using ga::wire::BlockConfig;
using ga::wire::Feedback;
using ga::wire::LayeredSender;

namespace {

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

// 注入一个有实际发送分母的关键类反馈, 供编码决策单测使用.
void setup_adaptive_loss(LayeredSender& snd, double p, std::int64_t now_ns) {
  const std::vector<std::uint8_t> probe(8, 0x5a);
  std::vector<std::vector<std::uint8_t>> out;
  for (int i = 0; i < 50; ++i) {
    snd.add(ga::fec::kClassCritical, probe, now_ns);
    snd.poll(now_ns, &out);
  }
  REQUIRE(out.size() == 50);
  Feedback lossy;
  lossy.settled_through_critical = snd.sent_through_critical();
  lossy.crit_delivered = 50 - static_cast<std::uint32_t>(p * 50.0 + 0.5);
  lossy.crit_expected = lossy.crit_delivered;
  snd.on_feedback(lossy, now_ns);
}

namespace {

struct CritRig {
  SessionPair f;
  std::unique_ptr<ga::wire::LayeredSender> snd;
  std::unique_ptr<ga::wire::BlockReceiver> rx;
  std::vector<std::vector<std::uint8_t>> out;
  std::array<std::uint8_t, 8> pkt{};
  std::int64_t now = 0;

  CritRig() {
    ga::wire::BlockConfig sc;
    sc.k = 6;
    sc.m = 0;
    sc.max_m = 3;
    sc.target_ppm = 1000;
    snd = std::make_unique<ga::wire::LayeredSender>(
        f.tx.get(), sc, ga::wire::make_adaptive_critical_config(sc));
    rx = std::make_unique<ga::wire::BlockReceiver>(f.rx.get(), sc);
  }

  // 封一块; drop 表示这一块的所有副本都丢了.
  void seal(bool drop) {
    snd->add(ga::fec::kClassCritical, pkt, now);
    const auto first = out.size();
    snd->flush(now, &out);
    if (!drop) {
      std::vector<std::uint8_t> plain;
      for (std::size_t i = first; i < out.size(); ++i) {
        rx->feed(out[i], now, &plain, nullptr);
      }
    }
    rx->note_peer_sent_through(snd->sent_through_stream(),
                               snd->sent_through_critical(), now);
  }

  void feedback() {
    snd->on_feedback(rx->wire_feedback(now, 0, 0), now);
  }
};

}  // namespace

}  // namespace

TEST_SUITE("critical adaptive parity") {
  TEST_CASE("干净链路: m 停在 0, 一次都不换档") {
    CritRig r;
    REQUIRE(r.f.ready);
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
    // 两份反馈合起来只有十块, 第三次丢块后就可以快升.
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

TEST_SUITE("adaptive relay sender") {
  TEST_CASE("干净稀疏 60Hz: 直通 k=1 m=0, 不攒批") {
    SessionPair f;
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
    SessionPair f;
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
    fb.settled_through_critical = snd->sent_through_critical();
    fb.crit_delivered = fb.settled_through_critical;
    fb.crit_expected = fb.crit_delivered;
    snd->on_feedback(fb, now);
    for (int i = 0; i < 4; ++i) {
      send_sparse();
    }
    fb.settled_through_critical = snd->sent_through_critical();
    fb.crit_delivered = fb.settled_through_critical - 3;
    fb.crit_expected = fb.crit_delivered;
    snd->on_feedback(fb, now);

    // 5ms 间隔: 密集到可以攒批, 反馈已确认丢失, 必须加冗余.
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
    CHECK(blocks >= 15);
    CHECK(shards > blocks);  // 至少有些块带了校验片, 不是 m=0 裸发
  }

  TEST_CASE("低丢包密集流同样直发: 不进池、不加副本") {
    SessionPair f;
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
    SessionPair f;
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
    SessionPair f;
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
    SessionPair f;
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

  TEST_CASE("高丢包密集池优先走块编码, 不退回 4 份副本") {
    SessionPair f;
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
    // 高丢包时 RS 块编码每交付字节仍比 4 份副本省出线流量, 不能被
    // 残损目标的单指标退回锁死在副本上.
    CHECK(snd->stream().stats().blocks >= 1);
    // 新 flow 首个稀疏包仍可走关键类 (1 块 + 其副本), 后续密集包必须
    // 合并进 stream 块, 而不是 5 个包各自变成 4 份副本.
    CHECK(snd->critical().stats().crit_blocks == base_blocks + 1);
    CHECK(snd->critical().stats().crit_shards == base_shards + 3);
    CHECK(snd->idle());
  }

  TEST_CASE("持续高丢包超过 RS 残损上限时仍退回副本") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockConfig sc = adaptive_cfg();
    auto snd = std::make_unique<LayeredSender>(
        f.tx.get(), sc, ga::wire::make_adaptive_critical_config(sc));
    const std::int64_t t0 = 5'700'000'000;
    setup_adaptive_loss(*snd, 0.30, t0);
    const std::uint64_t base_blocks = snd->critical().stats().crit_blocks;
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
    snd->poll(t0 + 9'000'000, &out);
    // 30% 持续擦除下 RS(6,3) 残损约 27%, 字节便宜也不能选.
    CHECK(snd->stream().stats().blocks == 0);
    CHECK(snd->critical().stats().crit_blocks == base_blocks + 5);
    CHECK(snd->idle());
  }

  TEST_CASE("小帧副本比块编码更省字节时仍走副本") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockConfig sc = adaptive_cfg();
    sc.k = 1;
    auto snd = std::make_unique<LayeredSender>(
        f.tx.get(), sc, ga::wire::make_adaptive_critical_config(sc));
    const std::int64_t t0 = 5'900'000'000;
    setup_adaptive_loss(*snd, 0.15, t0);
    const std::uint64_t base_blocks = snd->critical().stats().crit_blocks;
    const std::vector<std::uint8_t> pkt(8, 0x43);
    std::vector<std::vector<std::uint8_t>> out;
    // 首包稀疏直发, 第二个快包因流已出现按密集进入池, 到期后单帧比较:
    // 8B 小帧的 k=1 块仍需 64B shard_min 填充, 3 份副本反而更省.
    snd->add(ga::fec::kAdaptiveMode, pkt, t0, 7);
    snd->poll(t0, &out);
    snd->add(ga::fec::kAdaptiveMode, pkt, t0 + 1'000'000, 7);
    snd->poll(t0 + 1'000'000, &out);
    out.clear();
    snd->poll(t0 + 6'000'000, &out);
    CHECK(snd->stream().stats().blocks == 0);
    CHECK(snd->critical().stats().crit_blocks == base_blocks + 2);
  }

  TEST_CASE("低丢包直发路径的超大帧降级并计数") {
    SessionPair f;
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
    SessionPair f;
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
    SessionPair f;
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
    SessionPair f;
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
    SessionPair f;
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
    SessionPair f;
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
    SessionPair f;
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
    SessionPair f;
    REQUIRE(f.ready);
    BlockConfig sc = adaptive_cfg();
    auto snd = std::make_unique<LayeredSender>(
        f.tx.get(), sc, ga::wire::make_adaptive_critical_config(sc));
    const std::int64_t t0 = 11'000'000'000;
    auto budget = std::make_shared<ga::wire::LinkBudget>();
    budget->configure(ga::wire::LinkBudget::default_config(), t0);
    snd->enable_pacing(ga::wire::PaceConfig{}, t0, budget);
    setup_adaptive_loss(*snd, 0.02, t0);
    const std::uint64_t base_crit = snd->critical().stats().crit_blocks;
    const std::uint64_t base_shards = snd->critical().stats().crit_shards;
    snd->on_rtt_sample(100'000'000, t0);
    budget->note_backlog(t0);
    snd->on_rtt_sample(400'000'000, t0 + 1'000'000);
    REQUIRE(budget->congested(t0 + 1'000'000));

    const std::vector<std::uint8_t> dense(120, 0x42);
    std::vector<std::vector<std::uint8_t>> out;
    for (int i = 0; i < 5; ++i) {
      const std::int64_t now = t0 + static_cast<std::int64_t>(i + 1) * 1'000'000;
      snd->add(ga::fec::kAdaptiveMode, dense, now, 1);
      snd->poll(now, &out);
    }
    snd->poll(t0 + 6'000'000, &out);
    CHECK(snd->stream().stats().blocks == 1);
    CHECK(snd->stream().parity() == 0);
    // 首包走 sparse 分支: 拥塞下副本数为 0, 关键块只增加 1 块 1 片.
    CHECK(snd->critical().stats().crit_blocks == base_crit + 1);
    CHECK(snd->critical().stats().crit_shards == base_shards + 1);
  }

  TEST_CASE("密集流偶发长间隔不抢关键流优先级") {
    SessionPair f;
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
    SessionPair f;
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

  TEST_CASE("自适应交织按成簇证据升档, 驻留后在干净区间回退并联动关键间隔") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockConfig sc;
    sc.k = 16;
    sc.m = 0;
    sc.max_m = 0;
    sc.shard_max = 1401;
    sc.block_delay_ns = 0;
    sc.interleave = 3;
    sc.adaptive_interleave = true;
    sc.cls = ga::fec::kClassStream;
    BlockConfig cc = ga::wire::make_adaptive_critical_config(sc, 1'000'000);
    cc.max_m = 3;  // 关键类副本上限保留, 便于检查间隔联动
    auto snd = std::make_unique<LayeredSender>(f.tx.get(), sc, cc);
    CHECK(snd->interleave_max() == 3);
    CHECK(snd->desired_interleave() == 1);
    CHECK(snd->active_interleave() == 1);
    CHECK(snd->critical().config().parity_gap_ns == 1'000'000);

    const std::vector<std::uint8_t> pkt(16 * 1401 - 16, 0x6a);
    std::vector<ga::wire::OutFrame> frames;
    std::uint64_t sent_blocks = 0;
    std::uint64_t sent_shards = 0;
    auto send_block = [&](std::int64_t now) {
      frames.clear();
      snd->add(ga::fec::kClassStream, pkt, now);
      snd->flush_tagged(now, &frames);
      REQUIRE(frames.size() == 16);
      for (auto& fr : frames) {
        snd->note_shard_sent(fr);
      }
      ++sent_blocks;
      sent_shards += frames.size();
    };
    auto make_fb = [&](std::int64_t now, std::uint32_t erased,
                       std::uint64_t run_sum, std::uint64_t run_count) {
      Feedback fb;
      fb.settled_through_stream = static_cast<std::uint32_t>(sent_blocks);
      fb.blocks = static_cast<std::uint32_t>(sent_blocks);
      fb.delivered = fb.blocks;
      fb.blocks_lost = 0;
      fb.shards_expected = sent_shards;
      fb.shards_erased = erased;
      fb.run_sum = run_sum;
      fb.run_count = run_count;
      snd->on_feedback(fb, now);
    };

    const std::int64_t t0 = 1'000'000'000;
    send_block(t0);
    // p=4/16, 单块内 4 个连续缺片 -> mean_run=4 / expect~1.33 = 3.0.
    make_fb(t0, 4, 4, 1);
    CHECK(snd->desired_interleave() == 3);
    CHECK(snd->active_interleave() == 3);
    CHECK(snd->stream().interleave() == 3);
    CHECK(snd->interleave_changes() == 1);
    CHECK(snd->critical().config().parity_gap_ns == 2'000'000);
    CHECK(snd->critical_gap_changes() == 1);

    const std::int64_t t1 = t0 + 1'000'000'000;
    send_block(t1);
    CHECK(snd->active_interleave() == 3);
    const std::int64_t t2 = t0 + 16'000'000'000;
    // 无新缺片/新游程; 超过 5s 证据新鲜期和 10s 驻留期后回退.
    make_fb(t2, 4, 4, 1);
    CHECK(snd->desired_interleave() == 1);
    CHECK(snd->active_interleave() == 1);
    CHECK(snd->stream().interleave() == 1);
    CHECK(snd->interleave_changes() == 2);
    CHECK(snd->critical().config().parity_gap_ns == 1'000'000);
    CHECK(snd->critical_gap_changes() == 2);
  }

  TEST_CASE("自适应交织按当前速率与队列收缩有效深度") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockConfig sc;
    sc.k = 16;
    sc.m = 0;
    sc.max_m = 0;
    sc.shard_max = 1401;
    sc.block_delay_ns = 0;
    sc.interleave = 3;
    sc.adaptive_interleave = true;
    sc.paced_reassembly_ns = ga::wire::kPacedReassemblyNs;
    sc.cls = ga::fec::kClassStream;
    auto snd = std::make_unique<LayeredSender>(
        f.tx.get(), sc, ga::wire::make_adaptive_critical_config(sc));
    auto budget = std::make_shared<ga::wire::LinkBudget>();
    auto options = ga::wire::LinkBudget::default_config();
    options.probe.initial_bps = 12'000'000.0;
    options.probe.max_bps = 12'000'000.0;
    options.probe.min_bps = 1'000'000.0;
    const std::int64_t t0 = 2'000'000'000;
    budget->configure(options, t0);
    budget->set_tcp_active(true);  // UDP 份额 0.45R = 5.4Mbps -> 队列 54KiB
    snd->enable_pacing(ga::wire::PaceConfig{}, t0, budget);

    const std::vector<std::uint8_t> pkt(16 * 1401 - 16, 0x7b);
    std::vector<ga::wire::OutFrame> frames;
    snd->add(ga::fec::kClassStream, pkt, t0);
    snd->flush_tagged(t0, &frames);
    REQUIRE(frames.size() == 16);
    for (auto& fr : frames) {
      snd->note_shard_sent(fr);
    }
    Feedback fb;
    fb.settled_through_stream =
        static_cast<std::uint32_t>(snd->sent_through_stream());
    fb.blocks = 1;
    fb.delivered = 1;
    fb.shards_expected = 16;
    fb.shards_erased = 4;
    fb.run_sum = 4;
    fb.run_count = 1;
    snd->on_feedback(fb, t0);
    // 策略期望 d=3, 但一个块 22.7KB, 3 块 68.2KB 超过 54KiB 队列上限 -> 2.
    CHECK(snd->desired_interleave() == 3);
    CHECK(snd->active_interleave() == 2);
    CHECK(snd->stream().interleave() == 2);
  }

  TEST_CASE("强制 stream 在速率/队列压力下先压 m 到 0, 余量恢复后再抬高") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockConfig sc;
    sc.k = 6;
    sc.m = 2;
    sc.max_m = 3;
    sc.target_ppm = 8000;
    sc.shard_max = 1200;
    sc.cls = ga::fec::kClassStream;
    sc.block_delay_ns = 0;
    sc.paced_reassembly_ns = ga::wire::kPacedReassemblyNs;
    auto snd = std::make_unique<LayeredSender>(
        f.tx.get(), sc, ga::wire::make_adaptive_critical_config(sc));
    auto budget = std::make_shared<ga::wire::LinkBudget>();
    auto options = ga::wire::LinkBudget::default_config();
    options.probe.initial_bps = 4'000'000.0;
    options.probe.max_bps = 4'000'000.0;
    options.probe.min_bps = 1'000'000.0;
    const std::int64_t t0 = 2'000'000'000;
    budget->configure(options, t0);
    snd->enable_pacing(ga::wire::PaceConfig{}, t0, budget);
    snd->on_rtt_sample(100'000'000, t0);
    budget->note_backlog(t0);
    snd->on_rtt_sample(400'000'000, t0 + 1'000'000);
    REQUIRE(budget->congested(t0 + 1'000'000));

    const std::vector<std::uint8_t> pkt(600, 0x5b);
    std::vector<ga::wire::OutFrame> frames;
    snd->add(ga::fec::kClassStream, pkt, t0 + 2'000'000);
    snd->flush_tagged(t0 + 2'000'000, &frames);
    REQUIRE(frames.size() == 6);  // m=2 被压力上限压成 0
    CHECK(snd->stream().parity() == 0);
    CHECK(snd->stream().config().m == 2);  // 控制环状态保留
    CHECK(snd->stream_fec_cap_changes() == 1);

    const std::int64_t t1 = t0 + 2'000'000'000;
    std::vector<ga::wire::OutFrame> no_frames;
    snd->poll_tagged(t1, &no_frames);  // 首次无压力, 开始 1s 连续低压力计时
    CHECK(snd->stream().parity() == 0);
    const std::int64_t t2 = t1 + 1'500'000'000;
    frames.clear();
    snd->add(ga::fec::kClassStream, pkt, t2);
    snd->flush_tagged(t2, &frames);
    REQUIRE(frames.size() == 8);  // 连续无压力满 1s 后恢复 m=2
    CHECK(snd->stream().parity() == 2);
    CHECK(snd->stream().config().m == 2);
    CHECK(snd->stream_fec_cap_changes() == 2);
  }

  TEST_CASE("多路低频大包合计超关键类预算时改走 stream 整形") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockConfig sc = adaptive_cfg();
    auto snd = std::make_unique<LayeredSender>(
        f.tx.get(), sc, ga::wire::make_adaptive_critical_config(sc));
    auto budget = std::make_shared<ga::wire::LinkBudget>();
    const std::int64_t t0 = 2'500'000'000;
    budget->configure(ga::wire::LinkBudget::default_config(), t0);
    snd->enable_pacing(ga::wire::PaceConfig{}, t0, budget);
    const std::vector<std::uint8_t> big(1300, 0x7c);
    std::vector<ga::wire::OutFrame> frames;
    std::vector<std::vector<std::uint8_t>> out;
    for (std::uint32_t flow = 1; flow <= 12; ++flow) {
      snd->add(ga::fec::kAdaptiveMode, big, t0, flow);
    }
    snd->poll(t0, &out);
    // 超出关键类短窗预算的帧被推入 stream 队列; 此时令牌桶为空.
    CHECK(snd->pace_stats().queued_bytes > 0);
    CHECK(snd->pace_stats().sent_frames < 12);
  }

  TEST_CASE("pacer 开启时 flush 走 tagged 出口并吐出排队帧") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockConfig sc = adaptive_cfg();
    auto snd = std::make_unique<LayeredSender>(
        f.tx.get(), sc, ga::wire::make_adaptive_critical_config(sc));
    const std::int64_t t0 = 14'000'000'000;
    snd->enable_pacing(ga::wire::PaceConfig{}, t0);
    const std::vector<std::uint8_t> pkt(120, 0x5b);
    snd->add(ga::fec::kAdaptiveMode, pkt, t0, 1);
    std::vector<std::vector<std::uint8_t>> out;
    const int n = snd->flush(t0 + 20'000'000, &out);
    CHECK(n > 0);
    CHECK(out.size() >= static_cast<std::size_t>(n));
    bool saw_shard = false;
    for (const auto& dg : out) {
      ga::crypto::OuterHeader oh;
      std::span<const std::uint8_t> body;
      if (f.rx->unwrap(dg, &oh, &body) &&
          oh.kind == ga::crypto::kOuterKindShard) {
        saw_shard = true;
      }
    }
    CHECK(saw_shard);
    CHECK(snd->idle());
  }

  TEST_CASE("LayeredSender 空入参/空输出保护与 note_shard_sent 直通帧") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockConfig sc = adaptive_cfg();
    auto snd = std::make_unique<LayeredSender>(
        f.tx.get(), sc, ga::wire::make_adaptive_critical_config(sc));
    CHECK(snd->poll(0, nullptr) == 0);
    CHECK(snd->poll_tagged(0, nullptr) == 0);
    CHECK(snd->flush(0, nullptr) == 0);
    CHECK(snd->flush_tagged(0, nullptr) == 0);
    const std::vector<std::uint8_t> empty;
    snd->add(ga::fec::kAdaptiveMode, empty, 0, 3);
    CHECK(snd->idle());
    ga::wire::OutFrame record;
    snd->note_shard_sent(record);
    CHECK(snd->sent_wire_bytes() == 0);
  }

  TEST_CASE("LayeredSender 密集池单帧超容时走 demoted 兜底") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockConfig sc = adaptive_cfg(8000, 128);
    sc.k = 2;
    auto snd = std::make_unique<LayeredSender>(
        f.tx.get(), sc, ga::wire::make_adaptive_critical_config(sc));
    const std::int64_t t0 = 15'000'000'000;
    setup_adaptive_loss(*snd, 0.2, t0);
    const std::vector<std::uint8_t> dense(8, 0x11);
    const std::vector<std::uint8_t> huge(300, 0x22);
    std::vector<std::vector<std::uint8_t>> out;
    for (int i = 0; i < 7; ++i) {
      snd->add(ga::fec::kAdaptiveMode, dense,
               t0 + static_cast<std::int64_t>(i) * 1'000'000, 9);
      snd->poll(t0 + static_cast<std::int64_t>(i) * 1'000'000, &out);
    }
    snd->add(ga::fec::kAdaptiveMode, huge, t0 + 8'000'000, 9);
    CHECK(snd->demoted() >= 1);
    std::vector<std::vector<std::uint8_t>> drain;
    snd->flush(t0 + 20'000'000, &drain);
    CHECK(snd->stream().stats().dropped_oversize >= 1);
  }

  TEST_CASE("LayeredSender on_feedback 拒绝越过发送边界的回显") {
    SessionPair f;
    REQUIRE(f.ready);
    BlockConfig sc = adaptive_cfg();
    auto snd = std::make_unique<LayeredSender>(
        f.tx.get(), sc, ga::wire::make_adaptive_critical_config(sc));
    Feedback fb;
    fb.settled_through_stream = 10;
    snd->on_feedback(fb, 1'000'000);
    CHECK(snd->observed().feedback_received == 1);
    CHECK(snd->observed().feedback_skipped == 0);
  }
}
