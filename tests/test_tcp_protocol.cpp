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

  // RTO 到期推进退避; 重传队列只产出最早的未确认段.
  SendState r;
  CHECK(r.queue_data(bytes({1, 2})));
  r.arm_timer(100);
  CHECK(r.next_retx_ns == 100 + kDefaultRtoNs);
  CHECK_FALSE(r.retransmit_due(100 + kDefaultRtoNs - 1));
  CHECK(r.retransmit_due(100 + kDefaultRtoNs));
  CHECK(r.rto_ns == kDefaultRtoNs * 2);
  std::vector<RetxId> ids;
  r.append_retransmit_ids(&ids, 4);
  REQUIRE(ids.size() == 1);
  CHECK(ids[0].seq == 0);
  CHECK_FALSE(ids[0].fin);
  const SendState::Segment* seg = r.find_segment(0);
  REQUIRE(seg != nullptr);
  CHECK(seg->data == std::vector<std::uint8_t>{1, 2});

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
  std::vector<RetxId> ids;
  s.append_retransmit_ids(&ids, 5);
  REQUIRE(ids.size() == 2);
  CHECK(ids[0].seq == 0);
  CHECK(ids[1].seq == 3);
  ids.clear();
  s.append_retransmit_ids(&ids, 5);
  CHECK(ids.empty());
  // 模拟发送器已发出并清队列标记; 累计 ACK 推进到 3, 段 0 被释放.
  s.mark_retx_sent(0, false);
  s.mark_retx_sent(3, false);
  const SackRange r3b{6, 9};
  CHECK(s.on_ack(3, 200, std::span<const SackRange>(&r3b, 1)));
  ids.clear();
  s.append_retransmit_ids(&ids, 5);
  REQUIRE(ids.size() == 1);
  CHECK(ids[0].seq == 3);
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

TEST_CASE("tcp protocol: 空闲超时判定") {
  CHECK(idle_expired(1000, 0, 999));
  CHECK_FALSE(idle_expired(1000, 0, 1000));
  CHECK_FALSE(idle_expired(1'000'000, 1, 0));  // 0 = 关闭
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
  std::vector<RetxId> ids;
  s.append_retransmit_ids(&ids, 1);
  REQUIRE(ids.size() == 1);
  CHECK(ids[0].seq == 5);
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

TEST_CASE("tcp protocol: 编码器拒绝非法字段并清理输出") {
  std::vector<std::uint8_t> wire(3, 0xAA);
  Frame f;
  f.type = kFrameOpen;
  f.stream_id = 1;
  CHECK_FALSE(encode_frame(f, &wire));  // 空 target
  CHECK(wire.empty());
  f.target.assign(kMaxTargetLen + 1, 1);
  CHECK_FALSE(encode_frame(f, &wire));  // 超长 target
  CHECK(wire.empty());

  f = Frame{};
  f.type = kFrameData;
  f.stream_id = 1;
  CHECK_FALSE(encode_frame(f, &wire));  // 空 payload
  f.payload.assign(kMaxChunk + 1, 1);
  CHECK_FALSE(encode_frame(f, &wire));  // 超长 payload
  CHECK(wire.empty());

  f = Frame{};
  f.type = kFrameAck;
  f.stream_id = 1;
  f.sacks.resize(kMaxSackRanges + 1);
  for (std::size_t i = 0; i < f.sacks.size(); ++i) {
    f.sacks[i] = SackRange{i * 2, i * 2 + 1};
  }
  CHECK_FALSE(encode_frame(f, &wire));  // SACK 区间过多
  f.sacks.resize(1);
  f.sacks[0] = SackRange{0, 1};
  CHECK_FALSE(encode_frame(f, nullptr));

  f = Frame{};
  f.type = 0x7f;
  f.stream_id = 1;
  CHECK_FALSE(encode_frame(f, &wire));  // 未知类型
  CHECK(wire.empty());

  std::vector<std::uint8_t> data_wire;
  const std::uint8_t one = 1;
  const std::span<const std::uint8_t> one_span(&one, 1);
  const std::vector<std::uint8_t> huge(kMaxChunk + 1, 1);
  CHECK_FALSE(encode_data_frame(0, 0, one_span, &data_wire));
  CHECK_FALSE(encode_data_frame(1, 0, {}, &data_wire));
  CHECK_FALSE(encode_data_frame(1, 0, huge, &data_wire));
  CHECK_FALSE(encode_data_frame(1, 0, one_span, nullptr));
  REQUIRE(encode_data_frame(1, 5, one_span, &data_wire));
  Frame out;
  REQUIRE(decode_frame(data_wire, &out));
  CHECK(out.type == kFrameData);
  CHECK(out.stream_id == 1);
  CHECK(out.seq == 5);
  CHECK(out.payload == std::vector<std::uint8_t>{1});
}

TEST_CASE("tcp protocol: 解码器拒绝长度/类型/字段非法的帧") {
  Frame out;
  auto make = [](std::uint8_t type, const std::vector<std::uint8_t>& body) {
    std::vector<std::uint8_t> v{type, 0, 0, 0, 1};
    v.insert(v.end(), body.begin(), body.end());
    return v;
  };

  CHECK_FALSE(decode_frame(std::span<const std::uint8_t>{}, &out));
  CHECK_FALSE(decode_frame(bytes({kFrameOpenOk, 0, 0, 0, 1}), nullptr));
  CHECK_FALSE(decode_frame(bytes({kFrameOpenOk, 0, 0, 0, 0}), &out));

  // OPEN: body 为空或超过 kMaxTargetLen 都拒绝.
  CHECK_FALSE(decode_frame(make(kFrameOpen, {}), &out));
  CHECK_FALSE(
      decode_frame(make(kFrameOpen, std::vector<std::uint8_t>(kMaxTargetLen + 1,
                                                              0x41)),
                   &out));

  // OPEN_OK 必须无 body; OPEN_ERR 必须恰好 1 字节.
  CHECK_FALSE(decode_frame(make(kFrameOpenOk, {0}), &out));
  CHECK_FALSE(decode_frame(make(kFrameOpenErr, {}), &out));
  CHECK_FALSE(decode_frame(make(kFrameOpenErr, {1, 2}), &out));
  CHECK(decode_frame(make(kFrameOpenErr, {5}), &out));
  CHECK(out.rep == 5);

  // DATA: body 必须 > 8 (含 seq) 且 payload <= kMaxChunk.
  CHECK_FALSE(decode_frame(make(kFrameData, std::vector<std::uint8_t>(8, 0)),
                           &out));
  CHECK_FALSE(
      decode_frame(make(kFrameData, std::vector<std::uint8_t>(8 + kMaxChunk + 1,
                                                              0)),
                   &out));

  // ACK: body 至少 8 字节, 其余按 16 字节的 SACK 区间对齐且数量受限.
  CHECK_FALSE(decode_frame(make(kFrameAck, {}), &out));
  CHECK_FALSE(decode_frame(make(kFrameAck, std::vector<std::uint8_t>(9, 0)),
                           &out));
  CHECK_FALSE(
      decode_frame(make(kFrameAck, std::vector<std::uint8_t>(
                                       (kMaxSackRanges + 1) * 16, 0)),
                   &out));
  auto put64 = [](std::vector<std::uint8_t>* v, std::uint64_t x) {
    for (int i = 7; i >= 0; --i) {
      v->push_back(
          static_cast<std::uint8_t>((x >> static_cast<unsigned>(i * 8)) & 0xff));
    }
  };
  std::vector<std::uint8_t> ack_body;
  put64(&ack_body, 0);  // seq
  put64(&ack_body, 5);
  put64(&ack_body, 5);  // start >= end
  CHECK_FALSE(decode_frame(make(kFrameAck, ack_body), &out));

  ack_body.clear();
  put64(&ack_body, 0);
  put64(&ack_body, 10);
  put64(&ack_body, 20);
  put64(&ack_body, 15);  // start < 上一区间 end (重叠)
  put64(&ack_body, 25);
  CHECK_FALSE(decode_frame(make(kFrameAck, ack_body), &out));

  // FIN 必须恰好 8 字节; RST 必须恰好 1 字节.
  CHECK_FALSE(decode_frame(make(kFrameFin, {}), &out));
  CHECK_FALSE(decode_frame(make(kFrameFin, std::vector<std::uint8_t>(9, 0)),
                           &out));
  CHECK_FALSE(decode_frame(make(kFrameRst, {}), &out));
  CHECK_FALSE(decode_frame(make(kFrameRst, {1, 2}), &out));
  CHECK(decode_frame(make(kFrameRst, {0x07}), &out));
  CHECK(out.rep == 0x07);

  // 未知类型即便长度合法也拒绝.
  CHECK_FALSE(decode_frame(make(0x7f, {0}), &out));
}

TEST_CASE("tcp protocol: 发送侧重传查询与 FIN 边界") {
  SendState s;
  s.queue_fin();
  s.queue_fin();  // 重复 queue_fin 不推进 fin_seq
  CHECK(s.fin_queued);
  CHECK(s.fin_seq == 0);
  CHECK(s.max_ack() == 1);

  // append_retransmit_ids 空指针安全; max_count=0 时把 FIN 也带出.
  s.append_retransmit_ids(nullptr);
  std::vector<RetxId> ids;
  s.append_retransmit_ids(&ids);
  REQUIRE(ids.size() == 1);
  CHECK(ids[0].fin);
  CHECK(ids[0].seq == 0);
  ids.clear();
  s.append_retransmit_ids(&ids);  // 已入队, 不重复
  CHECK(ids.empty());

  CHECK(s.retx_needed(0, true));
  CHECK_FALSE(s.retx_needed(1, true));
  CHECK_FALSE(s.retx_needed(0, false));
  s.mark_retx_sent(99, true);  // 不匹配的 FIN 序号清不掉排队标记
  ids.clear();
  s.append_retransmit_ids(&ids);
  CHECK(ids.empty());
  s.mark_retx_sent(0, true);
  ids.clear();
  s.append_retransmit_ids(&ids);
  REQUIRE(ids.size() == 1);
  CHECK_FALSE(s.discard_if_sacked(0, true));
  CHECK(s.discard_if_sacked(123, false));  // 已不在表里

  SendState d;
  CHECK(d.queue_data(bytes({1, 2})));
  CHECK(d.queue_data(bytes({3, 4})));
  d.mark_data_sent(2, 50);  // 队尾快路径
  d.mark_data_sent(0, 60);  // 非队尾: 线性回退
  d.mark_data_sent(99, 70);  // 找不到: 无副作用
  CHECK(d.unacked.front().sent_ns == 60);
  CHECK(d.unacked.back().sent_ns == 50);
  CHECK(d.find_segment(0) != nullptr);
  CHECK(d.find_segment(1) == nullptr);
  CHECK(d.find_segment(99) == nullptr);

  // 非法 SACK 区间 (start >= end) 跳过; 合法区间照常标记.
  const SackRange bad{5, 5};
  const SackRange good{2, 4};
  const SackRange sacks[2] = {bad, good};
  CHECK_FALSE(d.on_ack(0, 80, std::span<const SackRange>(sacks, 2)));
  CHECK_FALSE(d.unacked.front().sacked);
  CHECK(d.unacked.back().sacked);
  CHECK_FALSE(d.retx_needed(2, false));
  CHECK(d.retx_needed(0, false));
  CHECK_FALSE(d.retx_needed(10, false));

  ids.clear();
  d.append_retransmit_ids(&ids);
  REQUIRE(ids.size() == 1);
  CHECK(ids[0].seq == 0);
  CHECK_FALSE(d.discard_if_sacked(0, false));  // 未 SACK: 保留
  CHECK(d.discard_if_sacked(99, false));       // 已被累计 ACK 移除
  // 对已 SACK 段调用 discard 会清掉重传排队标记并返回 true.
  SendState e;
  CHECK(e.queue_data(bytes({1, 2})));
  const SackRange all{0, 2};
  CHECK_FALSE(e.on_ack(0, 100, std::span<const SackRange>(&all, 1)));
  ids.clear();
  e.append_retransmit_ids(&ids);  // 已 SACK, 不应入选
  CHECK(ids.empty());
  CHECK(e.discard_if_sacked(0, false));
  e.mark_retx_sent(0, false);
  CHECK(e.unacked.front().retransmitted);
  e.mark_retx_sent(99, false);  // 不存在序号: 无副作用

  // 上限只取最早缺口时, FIN 不会挤进 max_count 之外.
  SendState m;
  CHECK(m.queue_data(bytes({1})));
  m.queue_fin();
  ids.clear();
  m.append_retransmit_ids(&ids, 1);
  REQUIRE(ids.size() == 1);
  CHECK_FALSE(ids[0].fin);
  ids.clear();
  m.append_retransmit_ids(&ids, 2);
  REQUIRE(ids.size() == 1);
  CHECK(ids[0].fin);
}

TEST_CASE("tcp protocol: 接收侧重叠裁剪、FIN 与消费边界") {
  RecvState r;
  bool accepted = true;
  CHECK_FALSE(r.on_data(0, {}, &accepted));
  CHECK_FALSE(accepted);
  CHECK_FALSE(r.on_data(0, std::vector<std::uint8_t>(kMaxChunk + 1, 1),
                        &accepted));
  CHECK(r.on_data(0, bytes({1, 2, 3, 4}), nullptr));  // accepted_new 可为空

  // 完全重复与部分重叠都算合法帧, 但不接受新数据.
  r.consume(2);  // 段 0 被切成 2..4
  CHECK(r.rcv_nxt == 2);
  CHECK(r.on_data(1, bytes({2, 3, 4}), &accepted));
  CHECK_FALSE(accepted);
  CHECK(r.head().size() == 2);

  // 落在 rcv_nxt 之前且越过 rcv_nxt 的段裁掉旧字节后作为新段接收.
  r.consume(2);
  CHECK(r.rcv_nxt == 4);
  CHECK(r.on_data(2, bytes({1, 2, 3, 4}), &accepted));
  CHECK(accepted);
  REQUIRE(r.head().size() == 2);
  CHECK(r.head()[0] == 3);
  CHECK(r.head()[1] == 4);
  CHECK(r.rcv_nxt == 4);
  r.consume(2);
  CHECK(r.head().empty());

  // 与前一段重叠 (lower_bound 指向更后面的段) 时也当重复忽略.
  RecvState ov;
  CHECK(ov.on_data(5, bytes({1, 2, 3, 4, 5}), &accepted));
  CHECK(ov.on_data(20, bytes({1, 2, 3, 4, 5}), &accepted));
  CHECK(ov.on_data(8, bytes({9}), &accepted));
  CHECK_FALSE(accepted);
  CHECK(ov.head().empty());

  // head 只在段正好从 rcv_nxt 开始时交付; consume(0)/空/越界都不动.
  RecvState c;
  c.consume(0);
  c.consume(1);
  CHECK(c.on_data(2, bytes({1, 2}), &accepted));
  CHECK(c.head().empty());
  c.consume(1);  // 首段不从 rcv_nxt 开始: 不消费
  CHECK(c.rcv_nxt == 0);
  RecvState split;
  CHECK(split.on_data(0, bytes({1, 2, 3, 4, 5, 6}), &accepted));
  split.consume(2);
  CHECK(split.rcv_nxt == 2);
  REQUIRE(split.head().size() == 4);
  CHECK(split.head()[0] == 3);
  split.consume(9);  // 超过首段长度: 不消费
  CHECK(split.rcv_nxt == 2);

  // fin_at 之后越过 FIN 的 DATA 拒绝; 完全在 FIN 之前的 DATA 仍接受.
  RecvState f;
  CHECK(f.on_fin(3, &accepted));
  CHECK(accepted);
  CHECK_FALSE(f.on_data(2, bytes({3, 4}), &accepted));
  CHECK(f.on_data(1, bytes({9, 9}), &accepted));
  CHECK(accepted);
  CHECK(f.on_data(0, bytes({1}), &accepted));
  CHECK(accepted);
  CHECK(f.head().size() == 1);
  f.consume(1);
  CHECK(f.head().size() == 2);  // 衔接进 1..3
  f.consume(2);
  CHECK(f.fin_ready());
  f.apply_fin();
  CHECK(f.fin_applied);

  // FIN 应用后的重复 DATA: 完全在 FIN 之前算合法重复, 否则拒绝.
  CHECK_FALSE(f.on_data(4, bytes({1}), &accepted));
  CHECK_FALSE(f.on_data(3, bytes({1}), &accepted));
  CHECK(f.on_data(2, bytes({3}), &accepted));
  CHECK_FALSE(accepted);

  // 已消费过的 FIN 重复到达仍返回 true, 更旧的 FIN 拒绝; 窗口外 FIN 拒绝.
  RecvState d;
  CHECK(d.on_data(0, bytes({1, 2}), &accepted));
  d.consume(2);
  CHECK(d.on_fin(1, &accepted));  // 2 正是已消费的 FIN 序号
  CHECK_FALSE(accepted);
  CHECK_FALSE(d.on_fin(0, &accepted));
  CHECK_FALSE(d.on_fin(2 + kMaxWindow + 1, &accepted));

  // fin_at 已存在: 相同序号重复接受 (不算新), 不同序号拒绝.
  RecvState same;
  CHECK(same.on_fin(5, &accepted));
  CHECK(accepted);
  CHECK(same.on_fin(5, &accepted));
  CHECK_FALSE(accepted);
  CHECK_FALSE(same.on_fin(6, &accepted));

  // sack_ranges 的空指针与 max=0 保护.
  RecvState sr;
  CHECK(sr.on_data(3, bytes({1, 2}), &accepted));
  std::vector<SackRange> ranges;
  sr.sack_ranges(1, nullptr);
  sr.sack_ranges(0, &ranges);
  CHECK(ranges.empty());
  sr.sack_ranges(1, &ranges);
  REQUIRE(ranges.size() == 1);
  CHECK(ranges[0].start == 3);
  CHECK(ranges[0].end == 5);
}

TEST_CASE("tcp protocol: copy_head / consume_contiguous 合并相邻段") {
  RecvState r;
  bool accepted = false;
  REQUIRE(r.on_data(0, bytes({1, 2, 3}), &accepted));
  REQUIRE(accepted);
  REQUIRE(r.on_data(3, bytes({4, 5, 6}), &accepted));
  REQUIRE(accepted);
  REQUIRE(r.on_data(9, bytes({10, 11}), &accepted));  // 空洞 6..9
  std::uint8_t buf[16] = {};
  CHECK(r.copy_head(buf, sizeof(buf)) == 6);
  CHECK(buf[0] == 1);
  CHECK(buf[5] == 6);
  CHECK(r.head().size() == 3);  // 旧 head 仍只暴露首段
  CHECK(r.copy_head(buf, 4) == 4);
  CHECK(buf[3] == 4);
  CHECK(r.copy_head(nullptr, 4) == 0);
  CHECK(r.copy_head(buf, 0) == 0);

  r.consume_contiguous(3);
  CHECK(r.rcv_nxt == 3);
  CHECK(r.copy_head(buf, sizeof(buf)) == 3);
  CHECK(buf[0] == 4);
  CHECK(buf[2] == 6);
  r.consume_contiguous(2);  // 部分消费会裁掉段头并推进 key
  CHECK(r.rcv_nxt == 5);
  CHECK(r.copy_head(buf, sizeof(buf)) == 1);
  CHECK(buf[0] == 6);
  r.consume_contiguous(10);  // 遇到空洞只消费连续部分
  CHECK(r.rcv_nxt == 6);
  CHECK(r.head().empty());
  r.consume_contiguous(0);
  CHECK(r.rcv_nxt == 6);

  REQUIRE(r.on_data(6, bytes({7, 8, 9}), &accepted));
  REQUIRE(accepted);
  CHECK(r.copy_head(buf, sizeof(buf)) == 5);  // 6..11 连成一片
  CHECK(buf[0] == 7);
  CHECK(buf[4] == 11);
  r.consume_contiguous(5);
  CHECK(r.rcv_nxt == 11);
  CHECK(r.head().empty());
}
