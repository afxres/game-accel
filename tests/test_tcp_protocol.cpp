#include <cstdint>
#include <span>
#include <vector>

#include "doctest.h"
#include "proxy/tcp_protocol.h"

namespace {

using namespace ga::proxy::tcp;

std::vector<std::uint8_t> bytes(std::initializer_list<std::uint8_t> init) {
  return std::vector<std::uint8_t>(init);
}

}  // namespace

TEST_CASE("tcp protocol: 各类帧编解码与畸形拒绝") {
  std::vector<std::uint8_t> wire;
  Frame in;
  in.type = kFrameOpen;
  in.stream_id = 7;
  in.target = {0x01, 127, 0, 0, 1, 0x1f, 0x90};
  REQUIRE(encode_frame(in, &wire));
  Frame out;
  REQUIRE(decode_frame(wire, &out));
  CHECK(out.type == kFrameOpen);
  CHECK(out.stream_id == 7);
  CHECK(out.target == in.target);

  in = Frame{};
  in.type = kFrameData;
  in.stream_id = 9;
  in.seq = 0x1122334455667788ULL;
  in.payload = {1, 2, 3};
  REQUIRE(encode_frame(in, &wire));
  REQUIRE(decode_frame(wire, &out));
  CHECK(out.type == kFrameData);
  CHECK(out.seq == in.seq);
  CHECK(out.payload == in.payload);

  in = Frame{};
  in.type = kFrameAck;
  in.stream_id = 1;
  in.seq = 42;
  in.sacks = {SackRange{100, 200}, SackRange{300, 400}};
  REQUIRE(encode_frame(in, &wire));
  REQUIRE(decode_frame(wire, &out));
  CHECK(out.seq == 42);
  REQUIRE(out.sacks.size() == 2);
  CHECK(out.sacks[0].start == 100);
  CHECK(out.sacks[0].end == 200);
  CHECK(out.sacks[1].start == 300);
  CHECK(out.sacks[1].end == 400);

  // SACK 区间必须合法: 空区间/重叠/起点小于累计 ACK 都拒绝编码与解码.
  Frame bad_ack = in;
  bad_ack.sacks = {SackRange{200, 100}};
  CHECK_FALSE(encode_frame(bad_ack, &wire));
  bad_ack.sacks = {SackRange{10, 20}};
  CHECK_FALSE(encode_frame(bad_ack, &wire));
  bad_ack.sacks = {SackRange{100, 300}, SackRange{200, 400}};
  CHECK_FALSE(encode_frame(bad_ack, &wire));

  in = Frame{};
  in.type = kFrameRst;
  in.stream_id = 3;
  in.rep = 5;
  REQUIRE(encode_frame(in, &wire));
  REQUIRE(decode_frame(wire, &out));
  CHECK(out.rep == 5);

  // stream_id=0 与未知类型/截断都必须拒绝
  in.stream_id = 0;
  CHECK_FALSE(encode_frame(in, &wire));
  CHECK_FALSE(decode_frame(bytes({kFrameAck, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                  0}),
                           &out));
  CHECK_FALSE(decode_frame(bytes({0x7f, 0, 0, 0, 1}), &out));
  CHECK_FALSE(decode_frame(bytes({kFrameData, 0, 0, 0, 1, 0, 0}), &out));
}

TEST_CASE("tcp protocol: 发送窗口、累计 ACK 与重传") {
  SendState s;
  CHECK(s.queue_data(bytes({1, 2, 3})));
  CHECK(s.next_seq == 3);
  CHECK(s.in_flight() == 3);
  CHECK(s.on_ack(2, 1000));
  CHECK(s.acked_seq == 2);
  CHECK(s.unacked.size() == 1);
  CHECK(s.on_ack(3, 1100));
  CHECK(!s.has_unacked());

  // 窗口只能装下 kSendWindow; 未确认时拒绝继续排队
  SendState w;
  std::vector<std::uint8_t> chunk(kMaxChunk, 0x5a);
  for (std::size_t i = 0; i < kSendWindow / kMaxChunk; ++i) {
    CHECK(w.queue_data(chunk));
  }
  CHECK_FALSE(w.queue_data(chunk));
  CHECK_FALSE(w.on_ack(kSendWindow + 1, 0));  // 超界 ACK 忽略

  // RTO 到期生成重传帧, 退避加倍
  SendState r;
  CHECK(r.queue_data(bytes({1, 2})));
  r.arm_timer(100);
  CHECK(r.next_retx_ns == 100 + kDefaultRtoNs);
  CHECK_FALSE(r.retransmit_due(100 + kDefaultRtoNs - 1));
  CHECK(r.retransmit_due(100 + kDefaultRtoNs));
  CHECK(r.rto_ns == kDefaultRtoNs * 2);
  std::vector<Frame> retx;
  r.append_retransmit(&retx, 4);
  REQUIRE(retx.size() == 1);
  CHECK(retx[0].type == kFrameData);
  CHECK(retx[0].stream_id == 4);
  CHECK(retx[0].payload == std::vector<std::uint8_t>{1, 2});

  // FIN 占一个序号: ACK 到 fin_seq 还不算结束, fin_seq+1 才结束
  SendState f;
  CHECK(f.queue_data(bytes({1})));
  f.queue_fin();
  CHECK(f.max_ack() == 2);
  CHECK(f.on_ack(1, 0));
  CHECK(!f.fin_acked);
  CHECK(f.on_ack(2, 0));
  CHECK(f.fin_acked);
  CHECK(f.done());
}

TEST_CASE("tcp protocol: 接收乱序、去重、窗口与 FIN") {
  RecvState r;
  bool accepted = false;
  // 先到后续段: 缓存但不交付
  CHECK(r.on_data(3, bytes({4, 5, 6}), &accepted));
  CHECK(accepted);
  CHECK(r.head().empty());
  // 重复段再次到达不推进
  CHECK(r.on_data(3, bytes({4, 5, 6}), &accepted));
  CHECK_FALSE(accepted);
  // 前段到齐后按序吐出
  CHECK(r.on_data(0, bytes({1, 2, 3}), &accepted));
  CHECK(accepted);
  auto h = r.head();
  REQUIRE(h.size() == 3);  // 段边界保持在 map 里, flush 循环逐段消费
  CHECK(h[0] == 1);
  CHECK(h[2] == 3);
  r.consume(3);
  CHECK(r.rcv_nxt == 3);
  h = r.head();
  REQUIRE(h.size() == 3);
  CHECK(h[0] == 4);
  CHECK(h[2] == 6);
  r.consume(3);
  CHECK(r.rcv_nxt == 6);
  CHECK(r.head().empty());
  // 旧重复直接忽略
  CHECK(r.on_data(0, bytes({1, 2}), &accepted));
  CHECK_FALSE(accepted);

  // 接收端按 kMaxWindow 验收乱序段 (发送端窗口由速率/RTT 动态设定).
  RecvState w;
  CHECK_FALSE(w.on_data(kMaxWindow + 1, bytes({1}), &accepted));

  // FIN 先于最后一段到达: 要等数据连续且交付完才 ready
  RecvState f;
  CHECK(f.on_fin(3, &accepted));
  CHECK(accepted);
  CHECK_FALSE(f.fin_ready());
  CHECK(f.on_data(0, bytes({1, 2, 3}), &accepted));
  CHECK(f.head().size() == 3);
  f.consume(3);
  CHECK(f.fin_ready());
  f.apply_fin();
  CHECK(f.fin_applied);
  CHECK(f.ack() == 4);  // FIN 占一位, ACK 才明确包含 EOF
  CHECK_FALSE(f.on_data(4, bytes({9}), &accepted));
  // 重复的旧 DATA (完全在 FIN 之前) 与重复 FIN 是合法重复: 必须返回
  // true, 上层才会回累计 ACK; 否则丢 ACK 后两边各自卡死到空闲超时.
  CHECK(f.on_data(0, bytes({1, 2, 3}), &accepted));
  CHECK_FALSE(accepted);
  CHECK(f.on_data(2, bytes({3}), &accepted));
  CHECK_FALSE(accepted);
  CHECK_FALSE(f.on_data(2, bytes({3, 4}), &accepted));  // 越过 FIN 不是重复
  CHECK(f.on_fin(3, &accepted));
  CHECK_FALSE(accepted);
  CHECK_FALSE(f.on_fin(2, &accepted));  // 非原 FIN 序号仍拒绝
}

TEST_CASE("tcp protocol: SACK 标记与选择重传") {
  SendState s;
  CHECK(s.queue_data(bytes({1, 2, 3})));
  CHECK(s.queue_data(bytes({4, 5, 6})));
  CHECK(s.queue_data(bytes({7, 8, 9})));
  // 重复 ACK (seq=0) 带 SACK 覆盖第三段: 只标记, 不推进累计 ACK.
  const SackRange r3{6, 9};
  CHECK_FALSE(s.on_ack(0, 100, std::span<const SackRange>(&r3, 1)));
  CHECK(s.acked_seq == 0);
  CHECK(s.dup_acks == 1);
  CHECK(s.unacked[2].sacked);
  // 第一次重传只取未被 SACK 的前两段; 队列内标记避免重复入队.
  std::vector<Frame> retx;
  s.append_retransmit(&retx, 5);
  REQUIRE(retx.size() == 2);
  CHECK(retx[0].seq == 0);
  CHECK(retx[1].seq == 3);
  retx.clear();
  s.append_retransmit(&retx, 5);
  CHECK(retx.empty());
  // 模拟发送器已发出并清队列标记; 累计 ACK 推进到 3, 段 0 被释放.
  s.mark_retx_sent(0, false);
  s.mark_retx_sent(3, false);
  const SackRange r3b{6, 9};
  CHECK(s.on_ack(3, 200, std::span<const SackRange>(&r3b, 1)));
  retx.clear();
  s.append_retransmit(&retx, 5);
  REQUIRE(retx.size() == 1);
  CHECK(retx[0].seq == 3);
  // 最终累计 ACK 覆盖全部.
  CHECK(s.on_ack(9, 300));
  CHECK(s.unacked.empty());
}

TEST_CASE("tcp protocol: RTO 重传按上限只取最早缺口") {
  SendState s;
  CHECK(s.queue_data(bytes({1, 2, 3})));
  CHECK(s.queue_data(bytes({4, 5, 6})));
  CHECK(s.queue_data(bytes({7, 8, 9})));
  std::vector<RetxId> ids;
  s.append_retransmit_ids(&ids, 2);
  REQUIRE(ids.size() == 2);
  CHECK(ids[0].seq == 0);
  CHECK(ids[1].seq == 3);
  CHECK_FALSE(ids[0].fin);
  // 已入队的段不会再次被选中; 上限只限制本次取出的数量.
  ids.clear();
  s.append_retransmit_ids(&ids, 2);
  REQUIRE(ids.size() == 1);
  CHECK(ids[0].seq == 6);
}

TEST_CASE("tcp protocol: 接收侧生成合并后的 SACK 区间") {
  RecvState r;
  bool accepted = false;
  // 0..3 已按序交付; 6..9 与 9..12 连在一起; 15..18 另一段.
  CHECK(r.on_data(0, bytes({1, 2, 3}), &accepted));
  r.consume(3);
  CHECK(r.on_data(6, bytes({1, 2, 3}), &accepted));
  CHECK(r.on_data(9, bytes({4, 5, 6}), &accepted));
  CHECK(r.on_data(15, bytes({7, 8, 9}), &accepted));
  std::vector<SackRange> ranges;
  r.sack_ranges(kMaxSackRanges, &ranges);
  REQUIRE(ranges.size() == 2);
  CHECK(ranges[0].start == 6);
  CHECK(ranges[0].end == 12);
  CHECK(ranges[1].start == 15);
  CHECK(ranges[1].end == 18);
  ranges.clear();
  r.sack_ranges(1, &ranges);
  REQUIRE(ranges.size() == 1);
  CHECK(ranges[0].end == 12);
}

TEST_CASE("tcp protocol: 空闲超时与候选选择") {
  CHECK(idle_expired(1000, 0, 999));
  CHECK_FALSE(idle_expired(1000, 0, 1000));
  CHECK_FALSE(idle_expired(1'000'000, 1, 0));  // 0 = 关闭
  struct Item {
    std::uint32_t id;
    std::uint64_t last;
  };
  std::vector<Item> items{{1, 100}, {2, 50}, {3, 300}};
  std::uint32_t victim = 0;
  const std::int64_t idle = 1000;
  // now=1200: 只有 id=1/2 超过阈值, 选最久没数据的 id=2
  CHECK(pick_idle_victim(
      items.begin(), items.end(), [](const Item& i) { return i.id; },
      [](const Item& i) { return i.last; }, 1200, idle, &victim));
  CHECK(victim == 2);
  // 无候选时返回 false
  CHECK_FALSE(pick_idle_victim(
      items.begin(), items.end(), [](const Item& i) { return i.id; },
      [](const Item& i) { return i.last; }, 500, idle, &victim));
  (void)idle;
}

TEST_CASE("tcp protocol: ACK 采样数据面 RTT, 重传过的段不采") {
  SendState s;
  CHECK(s.queue_data(bytes({1, 2, 3})));
  s.mark_data_sent(0, 100 * kMs);
  CHECK(s.on_ack(3, 130 * kMs));
  CHECK(s.rtt_sample_ns == 30 * kMs);

  // 第二段正常确认, 采样更新.
  CHECK(s.queue_data(bytes({4, 5})));
  s.mark_data_sent(3, 200 * kMs);
  CHECK(s.on_ack(5, 245 * kMs));
  CHECK(s.rtt_sample_ns == 45 * kMs);

  // 重传过的段按 Karn 不采样; 后面没重传的段仍可采.
  CHECK(s.queue_data(bytes({6})));
  s.mark_data_sent(5, 300 * kMs);
  std::vector<Frame> retx;
  s.append_retransmit(&retx, 1);
  REQUIRE(retx.size() == 1);
  s.mark_retx_sent(5, false);
  CHECK(s.on_ack(6, 400 * kMs));
  CHECK(s.rtt_sample_ns == 0);

  // SACK 首次覆盖的未重传段也能采样.
  SendState k;
  CHECK(k.queue_data(bytes({1})));
  CHECK(k.queue_data(bytes({2})));
  k.mark_data_sent(0, 10 * kMs);
  k.mark_data_sent(1, 20 * kMs);
  const SackRange r{1, 2};
  CHECK_FALSE(k.on_ack(0, 50 * kMs, std::span<const SackRange>(&r, 1)));
  CHECK(k.rtt_sample_ns == 30 * kMs);
}
