#include <cstdint>
#include <limits>
#include <utility>
#include <vector>

#include "doctest.h"
#include "wire/send_pacer.h"

using ga::wire::OutFrame;
using ga::wire::PaceConfig;
using ga::wire::SendClass;
using ga::wire::SendPacer;

namespace {

OutFrame frame(std::size_t size, std::uint8_t tag, SendClass cls) {
  OutFrame f;
  f.cls = cls;
  f.bytes.assign(size, tag);
  return f;
}

PaceConfig cfg_for(double bps) {
  PaceConfig c;
  c.initial_bps = bps;
  c.min_bps = 1'000'000.0;
  c.max_bps = 200'000'000.0;
  c.min_burst_bytes = 4096;
  c.min_queue_bytes = 64 * 1024;
  c.max_queue_bytes = 1024 * 1024;
  return c;
}

}  // namespace

TEST_CASE("SendPacer critical 立即发 stream 按令牌桶限速") {
  SendPacer p;
  p.configure(cfg_for(8'000'000.0), 0);
  std::vector<std::vector<std::uint8_t>> out;
  p.enqueue(frame(1000, 0xAA, SendClass::kStream), 0);
  p.enqueue(frame(1000, 0xBB, SendClass::kCritical), 0);
  CHECK(p.queue_bytes() == 2000);

  // critical 不排令牌桶: 同一轮立即出, stream 等令牌.
  p.poll(0, &out);
  REQUIRE(out.size() == 1);
  CHECK(out[0][0] == 0xBB);
  CHECK(p.queue_bytes() == 1000);
  CHECK(p.next_deadline_ns(0) > 0);

  // 8 Mbps = 1,000,000 B/s, 2ms 后 stream 令牌够了.
  out.clear();
  p.poll(2'000'000, &out);
  REQUIRE(out.size() == 1);
  CHECK(out[0][0] == 0xAA);
  CHECK(p.idle());
}

TEST_CASE("SendPacer 队列溢出丢新到的 stream 且整批原子") {
  SendPacer p;
  PaceConfig c = cfg_for(8'000'000.0);
  c.max_queue_ns = 1'000'000;  // 1ms 速率容量, 由 min_queue_bytes 托底
  c.min_queue_bytes = 2048;
  c.max_crit_queue_bytes = 2048;
  p.configure(c, 0);
  p.enqueue(frame(600, 0x01, SendClass::kCritical), 0);
  p.enqueue(frame(600, 0x02, SendClass::kStream), 0);
  p.enqueue(frame(600, 0x03, SendClass::kStream), 0);
  CHECK(p.queue_bytes() == 1800);
  CHECK(p.stats().dropped_stream == 0);

  // 放不下就丢这一帧, 不挤掉已经入队的 02/03.
  p.enqueue(frame(600, 0x04, SendClass::kStream), 0);
  CHECK(p.queue_bytes() == 1800);
  CHECK(p.stats().dropped_stream == 1);
  CHECK(p.stats().dropped_critical == 0);

  std::vector<std::vector<std::uint8_t>> out;
  p.flush(&out);
  REQUIRE(out.size() == 3);
  CHECK(out[0][0] == 0x01);
  CHECK(out[1][0] == 0x02);
  CHECK(out[2][0] == 0x03);

  // 整批: 装得下全收, 装不下全丢.
  std::vector<OutFrame> batch;
  batch.push_back(frame(600, 0x05, SendClass::kStream));
  batch.push_back(frame(600, 0x06, SendClass::kStream));
  batch.push_back(frame(600, 0x07, SendClass::kStream));
  p.enqueue_stream_batch(std::move(batch), 0);
  CHECK(p.queue_bytes() == 1800);
  CHECK(p.stats().dropped_stream == 1);
  std::vector<OutFrame> batch2;
  batch2.push_back(frame(300, 0x08, SendClass::kStream));
  batch2.push_back(frame(300, 0x09, SendClass::kStream));
  p.enqueue_stream_batch(std::move(batch2), 0);
  CHECK(p.queue_bytes() == 1800);
  CHECK(p.stats().dropped_stream == 3);
  out.clear();
  p.flush(&out);
  REQUIRE(out.size() == 3);
  CHECK(out[0][0] == 0x05);
  CHECK(out[1][0] == 0x06);
  CHECK(out[2][0] == 0x07);

  // 连 critical 自己也超预算时才丢最旧的 critical.
  p.enqueue(frame(1000, 0x10, SendClass::kCritical), 0);
  p.enqueue(frame(1000, 0x11, SendClass::kCritical), 0);
  CHECK(p.stats().dropped_critical == 0);
  p.enqueue(frame(1000, 0x12, SendClass::kCritical), 0);
  CHECK(p.queue_bytes() == 2000);
  CHECK(p.stats().dropped_critical == 1);
  out.clear();
  p.flush(&out);
  REQUIRE(out.size() == 2);
  CHECK(out[0][0] == 0x11);
  CHECK(out[1][0] == 0x12);
}

TEST_CASE("SendPacer RTT 抬升退让且有积压才抬速") {
  SendPacer p;
  PaceConfig c = cfg_for(4'000'000.0);
  c.growth = 1.1;
  c.backoff = 0.5;
  p.configure(c, 0);
  p.on_rtt_sample(100'000'000, 0);
  CHECK(p.stats().have_rtt);

  for (int i = 0; i < 10; ++i) {
    p.enqueue(frame(1000, 0x20, SendClass::kStream), 0);
  }
  std::vector<std::vector<std::uint8_t>> out;
  p.poll(0, &out);  // 令牌为 0, 队列保持积压
  REQUIRE(p.queue_bytes() == 10'000);

  p.on_feedback(false, 0.0, 200'000'000);
  const double grown = p.stats().rate_bps;
  CHECK(grown > 4'000'000.0);
  CHECK(grown < 5'000'000.0);

  p.on_rtt_sample(300'000'000, 300'000'000);
  CHECK(p.congested(300'000'000));
  CHECK(p.stats().rate_bps < grown);
  CHECK(p.stats().backed_off == 1);

  // 保持期过后解除, 但不能在保持期内再次乘性退让.
  p.on_rtt_sample(300'000'000, 350'000'000);
  CHECK(p.stats().backed_off == 1);
  CHECK_FALSE(p.congested(1'900'000'000));
}

TEST_CASE("SendPacer 本地丢帧窗口不按交付比退让") {
  SendPacer p;
  PaceConfig c = cfg_for(1'000'000.0);
  c.min_bps = 100'000.0;
  c.growth = 1.1;
  c.backoff = 0.5;
  c.min_probe_bps = 10'000.0;
  c.max_queue_ns = 1'000'000;
  c.min_queue_bytes = 4096;
  c.min_burst_bytes = 4096;
  p.configure(c, 0);
  p.on_rtt_sample(100'000'000, 0);

  // 灌满队列并触发本地丢弃; 这一窗口里丢帧根本没上线, 不能当链路拥塞.
  for (int i = 0; i < 12; ++i) {
    p.enqueue(frame(1000, 0x30, SendClass::kStream), 0);
  }
  REQUIRE(p.stats().dropped_stream > 0);
  std::vector<std::vector<std::uint8_t>> out;
  p.poll(200'000'000, &out);
  REQUIRE(!out.empty());
  p.enqueue(frame(1000, 0x31, SendClass::kStream), 200'000'000);
  const double before = p.stats().rate_bps;
  p.on_feedback(true, 0.0, 200'000'000);
  CHECK(p.stats().backed_off == 0);
  CHECK(p.stats().rate_bps > before);
}

TEST_CASE("SendPacer 连续低交付且无本地丢帧时退让") {
  SendPacer p;
  PaceConfig c = cfg_for(1'000'000.0);
  c.min_bps = 100'000.0;
  c.growth = 1.1;
  c.backoff = 0.5;
  c.min_probe_bps = 10'000.0;
  c.min_queue_bytes = 64 * 1024;
  c.min_burst_bytes = 4096;
  p.configure(c, 0);
  p.on_rtt_sample(100'000'000, 0);

  for (int i = 0; i < 10; ++i) {
    p.enqueue(frame(1000, 0x40, SendClass::kStream), 0);
  }
  std::vector<std::vector<std::uint8_t>> out;
  p.poll(200'000'000, &out);
  REQUIRE(!out.empty());
  CHECK(p.stats().dropped_stream == 0);
  p.on_feedback(true, 0.0, 200'000'000);
  CHECK(p.stats().backed_off == 0);

  p.poll(400'000'000, &out);
  REQUIRE(!out.empty());
  p.on_feedback(true, 0.0, 400'000'000);
  CHECK(p.stats().backed_off == 1);
  CHECK(p.congested(400'000'000));
}

TEST_CASE("SendPacer 空闲时不抬速") {
  SendPacer p;
  PaceConfig c = cfg_for(4'000'000.0);
  c.growth = 1.1;
  p.configure(c, 0);
  p.on_rtt_sample(100'000'000, 0);
  p.on_feedback(false, 0.0, 200'000'000);
  CHECK(p.stats().rate_bps == doctest::Approx(4'000'000.0));
  p.on_feedback(false, 0.0, 400'000'000);
  CHECK(p.stats().rate_bps == doctest::Approx(4'000'000.0));
}

TEST_CASE("SendPacer 空载 RTT 抖动不压低速率也不压住 critical") {
  SendPacer p;
  PaceConfig c = cfg_for(4'000'000.0);
  c.growth = 1.1;
  c.backoff = 0.5;
  p.configure(c, 0);

  // 先给几发关键包: 关键流不进令牌桶, 每发都必须立即出队.
  std::vector<std::vector<std::uint8_t>> out;
  p.on_rtt_sample(100'000'000, 0);
  p.enqueue(frame(100, 0xC1, SendClass::kCritical), 1'000'000);
  p.poll(1'000'000, &out);
  REQUIRE(out.size() == 1);
  CHECK(out[0][0] == 0xC1);
  p.enqueue(frame(100, 0xC2, SendClass::kCritical), 2'000'000);
  p.poll(2'000'000, &out);
  REQUIRE(out.size() == 2);
  CHECK(out[1][0] == 0xC2);

  // 空载没有任何 stream, 但 RTT 连续因路径抖动越过阈值: 不 trim/退让/停 stream,
  // 也不能把 congested 置起来 (否则自适应会停加 FEC 副本).
  for (int i = 0; i < 6; ++i) {
    p.on_rtt_sample((120 + i * 5) * 1'000'000LL, (100 + i * 100) * 1'000'000LL);
  }
  CHECK(p.stats().rate_bps == doctest::Approx(4'000'000.0));
  CHECK(p.stats().backed_off == 0);
  CHECK_FALSE(p.congested(200'000'000));
}

TEST_CASE("SendPacer 有 stream 在跑时 RTT 越线仍会退让") {
  SendPacer p;
  PaceConfig c = cfg_for(4'000'000.0);
  c.growth = 1.1;
  c.backoff = 0.5;
  p.configure(c, 0);
  p.on_rtt_sample(100'000'000, 0);
  for (int i = 0; i < 20; ++i) {
    p.enqueue(frame(1000, 0xD0, SendClass::kStream), 0);
  }
  std::vector<std::vector<std::uint8_t>> out;
  p.poll(5'000'000, &out);
  REQUIRE(!out.empty());
  CHECK(!p.idle());
  p.on_rtt_sample(300'000'000, 300'000'000);
  CHECK(p.congested(300'000'000));
  CHECK(p.stats().rate_bps < 4'000'000.0);
}

TEST_CASE("SendPacer stream_pressure 在队列水位和最近丢块时成立") {
  SendPacer p;
  PaceConfig c = cfg_for(400'000.0);
  c.stream_share = 0.5;
  c.min_bps = 400'000.0;
  c.max_bps = 400'000.0;
  c.max_queue_ns = 80'000'000;
  c.min_queue_bytes = 16 * 1024;
  c.max_queue_bytes = 64 * 1024;
  c.block_service_ns = 940'000'000;
  p.configure(c, 0);
  CHECK_FALSE(p.stream_pressure(0));
  // 队列上限 16KiB; 13KB > 75% 阈值.
  p.enqueue(frame(13000, 0x51, SendClass::kStream), 0);
  CHECK(p.stream_pressure(0));
  p.flush(nullptr);
  CHECK_FALSE(p.stream_pressure(0));

  // 单块超过服务预算直接丢块, 之后 1s 内仍按压力处理, 避免继续带高 m 试发.
  PaceConfig slow = c;
  slow.initial_bps = 28'800.0;
  slow.min_bps = 28'800.0;
  slow.max_bps = 28'800.0;
  SendPacer s;
  s.configure(slow, 0);
  s.enqueue(frame(6000, 0x52, SendClass::kStream), 0);
  CHECK(s.stats().dropped_stream == 1);
  CHECK(s.stream_pressure(0));
  CHECK_FALSE(s.stream_pressure(2'000'000'000));
}

TEST_CASE("SendPacer 交织深度受 stream 份额, 队列上限和服务时限约束") {
  SendPacer p;
  PaceConfig c = cfg_for(400'000.0);
  c.stream_share = 0.5;  // 200 kbps
  c.min_bps = 400'000.0;
  c.max_bps = 400'000.0;
  c.max_queue_ns = 80'000'000;
  c.min_queue_bytes = 16 * 1024;
  c.max_queue_bytes = 64 * 1024;
  c.block_service_ns = 940'000'000;
  p.configure(c, 0);
  // 200kbps -> 队列上限 16KiB; 6000B 块最多整块准入 2 块 (16.8K > 16K).
  CHECK(p.interleave_depth_cap(3, 6000, 0) == 2);
  CHECK(p.interleave_depth_cap(2, 6000, 0) == 2);
  CHECK(p.interleave_depth_cap(1, 6000, 0) == 1);
  // 14.4kbps 时的服务预算连一块 6000B 都放不下: 返回 1 让 enqueue 照常计丢.
  PaceConfig slow = c;
  slow.initial_bps = 28'800.0;
  slow.min_bps = 28'800.0;
  slow.max_bps = 28'800.0;
  slow.stream_share = 0.5;  // 14.4kbps -> 服务预算 ~1.7KiB
  SendPacer s;
  s.configure(slow, 0);
  CHECK(s.interleave_depth_cap(3, 6000, 0) == 1);
  // 队列已有积压会减少还能整块准入的批次数.
  SendPacer q;
  q.configure(c, 0);
  q.enqueue(frame(1000, 0x44, SendClass::kCritical), 0);
  CHECK(q.queue_bytes() == 1000);
  CHECK(q.interleave_depth_cap(3, 5000, 0) == 3);  // 1K + 3*5K = 16K
  CHECK(q.interleave_depth_cap(3, 6000, 0) == 2);  // 1K + 3*6K = 19K > 16K
}

TEST_CASE("SendPacer 未启用与空帧/零批量入队保护") {
  SendPacer p;
  p.enqueue(frame(10, 0x11, SendClass::kStream), 0);
  std::vector<OutFrame> batch;
  batch.push_back(frame(1, 0x22, SendClass::kStream));
  p.enqueue_stream_batch(std::move(batch), 0);
  std::vector<std::vector<std::uint8_t>> out;
  p.poll(0, &out);
  p.on_feedback(false, 0.0, 0);
  p.on_rtt_sample(10, 0);
  CHECK(p.idle());
  CHECK(p.queue_bytes() == 0);
  CHECK(p.next_deadline_ns(0) == std::numeric_limits<std::int64_t>::max());
  p.flush(&out);
  p.flush(nullptr);

  // 已启用: 空帧, 空批量, 全零长度批量都被拒, poll(nullptr) 安全, 非正 RTT 忽略.
  SendPacer q;
  q.configure(cfg_for(8'000'000.0), 0);
  q.enqueue(OutFrame{}, 0);
  q.enqueue(OutFrame{}, 1);
  CHECK(q.idle());
  q.enqueue_stream_batch({}, 0);
  std::vector<OutFrame> zero_batch;
  OutFrame zero;
  zero.cls = SendClass::kStream;
  zero_batch.push_back(std::move(zero));
  q.enqueue_stream_batch(std::move(zero_batch), 0);
  CHECK(q.idle());
  q.enqueue(frame(10, 0x33, SendClass::kStream), 0);
  CHECK(q.queue_bytes() == 10);
  q.poll(0, nullptr);
  q.on_rtt_sample(0, 0);
  q.on_rtt_sample(-1, 0);
  out.clear();
  q.flush(&out);
  CHECK(out.size() == 1);

  // critical 队列非空时死线就是当前时刻.
  SendPacer r;
  r.configure(cfg_for(8'000'000.0), 0);
  r.enqueue(frame(100, 0xC0, SendClass::kCritical), 0);
  CHECK(r.next_deadline_ns(123) == 123);

  // stream 份额为 0 时无法算出等待时间, 返回最大死线.
  PaceConfig c = cfg_for(8'000'000.0);
  c.stream_share = 0.0;
  SendPacer s;
  s.configure(c, 0);
  s.enqueue(frame(100, 0xD0, SendClass::kStream), 0);
  CHECK(s.next_deadline_ns(0) == std::numeric_limits<std::int64_t>::max());
}

TEST_CASE("SendPacer 死线边界, 共享预算 flush 与刚发送 stream 的 RTT 样本") {
  // 令牌已够: 死线就是当前时刻.
  SendPacer p;
  p.configure(cfg_for(8'000'000.0), 0);
  p.enqueue(frame(100, 0xE1, SendClass::kStream), 0);
  CHECK(p.next_deadline_ns(1'000'000'000LL) == 1'000'000'000LL);

  // 极小 deficit 的等待时间不足 1ns 时按 1ns 向上取整.
  PaceConfig fast = cfg_for(1.0e12);
  fast.initial_bps = 1.0e12;
  fast.min_bps = 1.0e12;
  fast.max_bps = 1.0e12;
  fast.stream_share = 1.0;
  SendPacer f;
  f.configure(fast, 0);
  f.enqueue(frame(1, 0xE2, SendClass::kStream), 0);
  CHECK(f.next_deadline_ns(0) == 1);

  // 当前时刻已贴近 int64 上限, 算出的唤醒点溢出时退回 block 期限(这里无上限).
  // 先让令牌为空, 再把 now 推到接近上限, 使 now + wait 溢出.
  PaceConfig tiny = cfg_for(1'000.0);
  tiny.initial_bps = 1'000.0;
  tiny.min_bps = 1'000.0;
  tiny.max_bps = 1'000.0;
  tiny.min_queue_bytes = 64 * 1024;
  tiny.max_queue_bytes = 64 * 1024;
  SendPacer t;
  t.configure(tiny, 0);
  t.enqueue(frame(10000, 0xE3, SendClass::kStream), 0);
  CHECK(t.next_deadline_ns(std::numeric_limits<std::int64_t>::max() - 1000) ==
        std::numeric_limits<std::int64_t>::max());

  // 共享预算: flush 时把已发 critical 字节记进 LinkBudget.
  auto budget = std::make_shared<ga::wire::LinkBudget>();
  budget->configure(ga::wire::LinkBudget::default_config(), 0);
  SendPacer shared;
  shared.configure(cfg_for(8'000'000.0), 0, budget);
  shared.enqueue(frame(100, 0xE4, SendClass::kCritical), 0);
  std::vector<std::vector<std::uint8_t>> out;
  shared.flush(&out);
  REQUIRE(out.size() == 1);
  budget->tick(100'000'000LL);
  CHECK(budget->critical_recent_bps() > 0.0);

  // stream 刚发过(队列已空)时, RTT 样本仍被视为活跃 stream 的样本.
  SendPacer r;
  r.configure(cfg_for(8'000'000.0), 0);
  r.enqueue(frame(100, 0xE5, SendClass::kStream), 0);
  std::vector<std::vector<std::uint8_t>> sent;
  r.poll(1'000'000'000LL, &sent);
  REQUIRE(sent.size() == 1);
  r.on_rtt_sample(100'000'000LL, 1'050'000'000LL);
  CHECK(r.stats().rate_bps == doctest::Approx(8'000'000.0));
}
