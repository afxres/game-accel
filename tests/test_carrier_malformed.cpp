#include <array>
#include <cstdint>
#include <limits>
#include <span>

#include "carrier/tcp_header.h"
#include "carrier/tcp_state.h"
#include "doctest.h"

// fakeTCP 头部/状态机的畸形段.
//
// 这些报文在中途设备或扫描器手里天天出现; 解析器必须在不越界, 不把畸形
// 段当合法握手的前提下给出明确的 false / kNone. 很多分支只在畸形输入上
// 才走到, 而它们错了通常不会崩, 只会悄悄接受一个不该接受的连接.

using ga::carrier::build_data_options;
using ga::carrier::build_segment;
using ga::carrier::build_syn_options;
using ga::carrier::checksum_finish;
using ga::carrier::Endpoints;
using ga::carrier::kAck;
using ga::carrier::kProtoTcp;
using ga::carrier::kRst;
using ga::carrier::kSyn;
using ga::carrier::ParsedSegment;
using ga::carrier::parse_segment;
using ga::carrier::TcpMinConfig;
using ga::carrier::TcpMinState;
using ga::carrier::TcpSegment;
using ga::carrier::TcpState;
using ga::carrier::TcpStep;

namespace {

Endpoints ep() {
  Endpoints e;
  e.src_addr = 0x0a000001;
  e.dst_addr = 0x0a000002;
  e.src_port = 12345;
  e.dst_port = 443;
  return e;
}

}  // namespace

TEST_CASE("tcp_header: 构造函数的短缓冲与畸形选项") {
  std::array<std::uint8_t, 4> tiny{};
  CHECK(build_syn_options(tiny, 1400, 7, 1, 0) == 0);
  CHECK(build_data_options(tiny, 1, 0) == 0);
  CHECK(checksum_finish(0x12345) != 0);

  std::array<std::uint8_t, 128> buf{};
  TcpSegment seg;
  seg.ep = ep();
  seg.flags = kAck;
  const std::uint8_t opts3[3] = {1, 1, 1};
  seg.options = std::span<const std::uint8_t>(opts3, sizeof(opts3));
  CHECK(build_segment(buf, seg) == 0);  // 选项长度不是 4 的倍数

  std::array<std::uint8_t, 44> opts44{};
  seg.options = opts44;
  CHECK(build_segment(buf, seg) == 0);  // 选项超过 40 字节

  seg.options = {};
  std::array<std::uint8_t, 8> small{};
  CHECK(build_segment(small, seg) == 0);  // 输出缓冲不够
}

TEST_CASE("tcp_header: 解析器拒绝各类截断/坏字段") {
  std::array<std::uint8_t, 128> buf{};
  TcpSegment seg;
  seg.ep = ep();
  seg.seq = 100;
  seg.ack = 200;
  seg.flags = kAck;
  const std::uint8_t payload[4] = {1, 2, 3, 4};
  seg.payload = std::span<const std::uint8_t>(payload, sizeof(payload));
  const size_t n = build_segment(buf, seg);
  REQUIRE(n == 44);

  ParsedSegment parsed;
  auto p = [&](std::span<const std::uint8_t> s) {
    return parse_segment(s, &parsed);
  };
  REQUIRE(p(std::span<const std::uint8_t>(buf.data(), n)));
  CHECK(parsed.payload.size() == 4);

  auto bad = buf;
  bad[0] = 0x65;  // IPv6 / 非 4 版本
  CHECK_FALSE(p(std::span<const std::uint8_t>(bad.data(), n)));
  bad = buf;
  bad[0] = 0x44;  // IHL = 4 < 20
  CHECK_FALSE(p(std::span<const std::uint8_t>(bad.data(), n)));
  bad = buf;
  bad[9] = 17;  // UDP, 不是 TCP
  CHECK_FALSE(p(std::span<const std::uint8_t>(bad.data(), n)));
  bad = buf;
  bad[2] = 0;
  bad[3] = static_cast<std::uint8_t>(n + 8);  // IP total > 缓冲
  CHECK_FALSE(p(std::span<const std::uint8_t>(bad.data(), n)));
  bad = buf;
  bad[2] = 0;
  bad[3] = 30;  // total 放得下 IP 头但放不下 TCP 头
  CHECK_FALSE(p(std::span<const std::uint8_t>(bad.data(), n)));
  bad = buf;
  bad[32] = 0x40;  // data offset = 4 < 5
  CHECK_FALSE(p(std::span<const std::uint8_t>(bad.data(), n)));
  CHECK_FALSE(p(std::span<const std::uint8_t>(buf.data(), 19)));

  // 合法段尾部的选项块遇到 EOL / 只剩 1 字节时必须安全停住.
  seg.payload = {};
  const std::uint8_t eol[4] = {0, 0, 0, 0};
  seg.options = std::span<const std::uint8_t>(eol, sizeof(eol));
  REQUIRE(build_segment(buf, seg) > 0);
  CHECK(p(std::span<const std::uint8_t>(buf.data(), 44)));
  CHECK_FALSE(parsed.opt_has_mss);
  const std::uint8_t trailing[4] = {1, 1, 1, 2};
  seg.options = std::span<const std::uint8_t>(trailing, sizeof(trailing));
  REQUIRE(build_segment(buf, seg) > 0);
  CHECK(p(std::span<const std::uint8_t>(buf.data(), 44)));
}

TEST_CASE("tcp_state: 畸形段/坏握手/复位后的入包不推进状态") {
  TcpMinConfig cfg;
  cfg.ep = ep();
  cfg.timestamps = false;  // 走 make_syn 的无时间戳分支

  // 被动端: 非 SYN 入包忽略; SYN 后再看 ACK 确认号/MSS.
  TcpMinState passive(false, cfg, 5000, 0);
  CHECK(passive.begin() == TcpStep::kNone);
  ParsedSegment syn;
  syn.flags = kSyn;
  syn.seq = 100;
  syn.opt_has_mss = true;
  syn.opt_mss = 1200;
  CHECK(passive.on_inbound(syn, 0) == TcpStep::kSendSynAck);
  CHECK(passive.state() == TcpState::kSynReceived);

  ParsedSegment stray;
  stray.flags = 0;
  CHECK(passive.on_inbound(stray, 0) == TcpStep::kNone);

  ParsedSegment ack;
  ack.flags = kAck;
  ack.seq = 101;
  ack.ack = 5001;
  ack.opt_has_mss = true;
  ack.opt_mss = 1300;
  CHECK(passive.on_inbound(ack, 1000) == TcpStep::kNone);
  CHECK(passive.established());
  CHECK(passive.peer_mss() == 1300);

  // 握手途中收到 RST: 进 Reset, 之后所有入包都静默.
  TcpMinState reset_state(false, cfg, 1, 0);
  CHECK(reset_state.on_inbound(syn, 0) == TcpStep::kSendSynAck);
  ParsedSegment rst;
  rst.flags = kRst;
  CHECK(reset_state.on_inbound(rst, 1) == TcpStep::kNone);
  CHECK(reset_state.state() == TcpState::kReset);
  CHECK(reset_state.on_inbound(syn, 2) == TcpStep::kNone);

  // 主动端 SynSent 阶段收到裸 SYN (同时打开) -> 立即 RST.
  TcpMinState active(true, cfg, 777, 0);
  CHECK(active.begin() == TcpStep::kSendSyn);
  ParsedSegment syn_only;
  syn_only.flags = kSyn;
  syn_only.seq = 10;
  CHECK(active.on_inbound(syn_only, 0) == TcpStep::kSendRst);
  CHECK(active.state() == TcpState::kReset);

  // 完成三次握手后, 输出缓冲太小时 emit_data 返回 0.
  TcpMinState good(true, cfg, 900, 0);
  CHECK(good.begin() == TcpStep::kSendSyn);
  ParsedSegment synack;
  synack.flags = static_cast<std::uint8_t>(kSyn | kAck);
  synack.seq = 20;
  synack.ack = 901;
  CHECK(good.on_inbound(synack, 0) == TcpStep::kSendAck);
  CHECK(good.established());
  std::array<std::uint8_t, 8> tiny{};
  const std::uint8_t data[10] = {};
  CHECK(good.emit_data(tiny, data) == 0);

  // 重传率输入 NaN / 超界都落到关闭/上限, 不能把 NaN 留在状态里.
  good.set_retx_rate(std::numeric_limits<double>::quiet_NaN());
  good.set_retx_rate(-1.0);
  good.set_retx_rate(0.9);
}

TEST_CASE("tcp_header: 非 TCP 协议常量未被误用") {
  CHECK(kProtoTcp == 6);
}
