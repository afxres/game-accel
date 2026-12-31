#include <array>
#include <cstdint>
#include <string>
#include <vector>

#include "doctest.h"
#include "wire/fec_negotiation.h"

// 会话选项的编解码与裁决. 这一层是两端唯一的"参数真源": 编错了就是片头与
// 配置对不上 (安静地丢块), 裁决错了就是"服务端认了但做不到". 所以既钉住
// 往返字节, 也钉住每一条拒绝与夹住规则.

namespace {

using ga::fec::kClassCritical;
using ga::fec::kClassStream;
using ga::wire::FecParams;
using ga::wire::kFecParamsLen;

FecParams base() {
  FecParams p;
  p.enabled = true;
  p.cls = kClassStream;
  p.k = 6;
  p.max_m = 3;
  p.shard_max = 1200;
  p.interleave = 1;
  p.fb_ms = 200;
  p.target_ppm = 1000;
  p.crit_gap_ms = 2;
  return p;
}

}  // namespace

TEST_CASE("fec opts: 编解码往返") {
  const FecParams in = base();
  std::array<std::uint8_t, kFecParamsLen> bytes{};
  ga::wire::encode_fec_params(in, &bytes);
  CHECK(bytes[11] == in.crit_gap_ms);

  FecParams out;
  CHECK(ga::wire::decode_fec_params(bytes, &out));
  CHECK(out.enabled == in.enabled);
  CHECK(out.tcp == in.tcp);
  CHECK(out.cls == in.cls);
  CHECK(out.k == in.k);
  CHECK(out.max_m == in.max_m);
  CHECK(out.shard_max == in.shard_max);
  CHECK(out.interleave == in.interleave);
  CHECK(out.fb_ms == in.fb_ms);
  CHECK(out.target_ppm == in.target_ppm);
  CHECK(out.crit_gap_ms == in.crit_gap_ms);
}

TEST_CASE("fec opts: 解码是严格的") {
  FecParams out;
  std::array<std::uint8_t, kFecParamsLen> bytes{};
  ga::wire::encode_fec_params(base(), &bytes);

  CHECK_FALSE(ga::wire::decode_fec_params(
      std::span<const std::uint8_t>(bytes.data(), kFecParamsLen - 1), &out));
  auto bad = bytes;
  bad[0] = 0x04;  // 未知标志位
  CHECK_FALSE(ga::wire::decode_fec_params(bad, &out));
  bad = bytes;
  bad[0] = 0x02;  // TCP 能力位 (FEC 关着时也合法)
  CHECK(ga::wire::decode_fec_params(bad, &out));
  CHECK(out.tcp);
  CHECK_FALSE(out.enabled);
  bad = bytes;
  bad[1] = 0x7f;  // 未知类别
  CHECK_FALSE(ga::wire::decode_fec_params(bad, &out));
}

TEST_CASE("fec opts: 关掉 FEC 时不校验其余字段") {
  FecParams p = base();
  p.enabled = false;
  p.k = 0;  // 关着时没有含义
  const auto d = ga::wire::decide_fec_params(p);
  CHECK(d.ok);
  CHECK_FALSE(d.effective.enabled);
}

TEST_CASE("fec opts: 非法参数拒绝整条会话") {
  auto reject = [](FecParams p, const char* frag) {
    const auto d = ga::wire::decide_fec_params(p);
    CHECK_FALSE(d.ok);
    CHECK(d.error.find(frag) != std::string::npos);
  };
  FecParams p = base();
  p.k = 0;
  reject(p, "k");
  p = base();
  p.k = 17;  // kMaxDataShards
  reject(p, "k");
  p = base();
  p.interleave = 0;
  reject(p, "interleave");
  p = base();
  p.fb_ms = 5;
  reject(p, "feedback");
  p = base();
  p.crit_gap_ms = 21;
  reject(p, "crit-gap-ms");
  p = base();
  p.target_ppm = 0;
  reject(p, "target");
  p = base();
  p.shard_max = 63;
  reject(p, "shard-max");
}

TEST_CASE("fec opts: 超出硬上限时夹住并回显") {
  // 关键类: max_m 独立封顶 3. 不能套用流类的 k/2 上限 — k=1 时那是 0.
  FecParams p = base();
  p.cls = kClassCritical;
  p.k = 1;
  p.max_m = 9;
  auto d = ga::wire::decide_fec_params(p);
  CHECK(d.ok);
  CHECK(d.effective.max_m == 3);
  CHECK_FALSE(d.note.empty());

  // 流类: m > k/2 时块延迟换来的冗余不如再等一个包.
  p = base();
  p.k = 6;
  p.max_m = 5;
  d = ga::wire::decide_fec_params(p);
  CHECK(d.ok);
  CHECK(d.effective.max_m == 3);

  // 片长超过线缆单包.
  p = base();
  p.shard_max = 9999;
  d = ga::wire::decide_fec_params(p);
  CHECK(d.ok);
  CHECK(d.effective.shard_max == ga::wire::kMaxShardBody);

  // k=16 时流类上限是 k/2=8; 这里 k+m=24, 仍然在总片数 32 之内.
  p = base();
  p.k = 16;
  p.max_m = 8;
  d = ga::wire::decide_fec_params(p);
  CHECK(d.ok);
  CHECK(d.effective.max_m == 8);
}

TEST_CASE("fec opts: 合法参数原样生效") {
  const auto d = ga::wire::decide_fec_params(base());
  CHECK(d.ok);
  CHECK(d.note.empty());
  CHECK(d.effective.k == 6);
  CHECK(d.effective.max_m == 3);
  CHECK(d.effective.shard_max == 1200);
  CHECK(d.effective.fb_ms == 200);
  CHECK(d.effective.target_ppm == 1000);
  CHECK(d.effective.crit_gap_ms == 2);
}

TEST_CASE("fec opts: adaptive 模式往返与夹住") {
  FecParams p = base();
  p.cls = ga::fec::kAdaptiveMode;
  std::array<std::uint8_t, kFecParamsLen> bytes{};
  ga::wire::encode_fec_params(p, &bytes);
  FecParams out;
  REQUIRE(ga::wire::decode_fec_params(bytes, &out));
  CHECK(out.cls == ga::fec::kAdaptiveMode);

  // adaptive 含块编码, max_m 仍受 k/2 夹住.
  p.max_m = 9;
  const auto d = ga::wire::decide_fec_params(p);
  CHECK(d.ok);
  CHECK(d.effective.cls == ga::fec::kAdaptiveMode);
  CHECK(d.effective.max_m == 3);

  p = base();
  p.cls = 0x7f;
  CHECK_FALSE(ga::wire::decide_fec_params(p).ok);
}

TEST_CASE("rekey opts: 只接受全零并拒绝非零回显") {
  using ga::crypto::Handshake;
  using ga::crypto::OptsDecision;
  using ga::crypto::Psk;
  using ga::crypto::Role;
  using ga::crypto::Step;
  using Opts = std::array<std::uint8_t, ga::crypto::kSessionOptLen>;

  Opts zero{};
  CHECK(ga::wire::session_opts_all_zero(zero));
  const OptsDecision ok = ga::wire::accept_zero_session_opts(zero);
  CHECK(ok.ok);
  CHECK(ga::wire::session_opts_all_zero(ok.reply));
  CHECK(ok.error.empty());

  Opts non_zero{};
  non_zero[5] = 1;
  CHECK_FALSE(ga::wire::session_opts_all_zero(non_zero));
  const OptsDecision bad = ga::wire::accept_zero_session_opts(non_zero);
  CHECK_FALSE(bad.ok);
  CHECK(bad.error == "rekey session options must be zero");

  Psk psk{};
  psk.fill(7);
  // 非零 INIT 选项: 响应方按 rekey 规则直接 kFatal, 不进入会话.
  Handshake bad_cli(Role::kInitiator, psk, 1, non_zero);
  Handshake bad_srv(Role::kResponder, psk, 2);
  bad_srv.set_negotiator(ga::wire::accept_zero_session_opts);
  std::vector<std::uint8_t> init;
  std::vector<std::uint8_t> resp;
  REQUIRE(bad_cli.begin(&init));
  CHECK(bad_srv.feed(init, &resp) == Step::kFatal);
  CHECK(bad_srv.failed());
  CHECK(std::string(bad_srv.error()) == "rekey session options must be zero");

  // 全零请求完成握手, 发起方看到的回显也是全零.
  Handshake cli(Role::kInitiator, psk, 3, zero);
  Handshake srv(Role::kResponder, psk, 4);
  srv.set_negotiator(ga::wire::accept_zero_session_opts);
  std::vector<std::uint8_t> init2;
  std::vector<std::uint8_t> resp2;
  std::vector<std::uint8_t> fin2;
  REQUIRE(cli.begin(&init2));
  REQUIRE(srv.feed(init2, &resp2) == Step::kOk);
  REQUIRE(cli.feed(resp2, &fin2) == Step::kOk);
  CHECK(ga::wire::session_opts_all_zero(cli.peer_opts()));
  REQUIRE(srv.feed(fin2, &resp) == Step::kOk);
  CHECK(srv.done());

  // 坏服务端回显非零: 握手帧本身合法, 但发起方的 rekey 规则必须能看出回显
  // 非零 (主循环据此丢弃这一代并计入 fallback).
  Handshake cli2(Role::kInitiator, psk, 5, zero);
  Handshake srv2(Role::kResponder, psk, 6);
  srv2.set_negotiator([](const Opts&) {
    OptsDecision out;
    out.ok = true;
    out.reply[0] = 1;
    return out;
  });
  std::vector<std::uint8_t> init3;
  std::vector<std::uint8_t> resp3;
  std::vector<std::uint8_t> fin3;
  REQUIRE(cli2.begin(&init3));
  REQUIRE(srv2.feed(init3, &resp3) == Step::kOk);
  REQUIRE(cli2.feed(resp3, &fin3) == Step::kOk);
  CHECK(cli2.done());
  CHECK_FALSE(ga::wire::session_opts_all_zero(cli2.peer_opts()));
}

TEST_CASE("fec opts: 空输出指针与多项夹住备注拼接") {
  // 空输出指针不写入, 也不崩.
  ga::wire::encode_fec_params(base(), nullptr);
  FecParams out;
  std::array<std::uint8_t, kFecParamsLen> bytes{};
  CHECK_FALSE(ga::wire::decode_fec_params(bytes, nullptr));

  // 同时触发 max-m 与 shard-max 夹住: 两条备注用分号拼在一起.
  FecParams p = base();
  p.k = 6;
  p.max_m = 9;
  p.shard_max = 9999;
  const auto d = ga::wire::decide_fec_params(p);
  CHECK(d.ok);
  CHECK(d.effective.max_m == 3);
  CHECK(d.effective.shard_max == ga::wire::kMaxShardBody);
  CHECK(d.note.find("max-m") != std::string::npos);
  CHECK(d.note.find("; ") != std::string::npos);
  CHECK(d.note.find("shard-max") != std::string::npos);
}

TEST_CASE("fec opts: 服务端选项裁决覆盖非法/夹住/tcp 能力") {
  using ga::wire::evaluate_server_session_opts;
  std::array<std::uint8_t, ga::crypto::kSessionOptLen> raw{};

  raw.fill(0xFF);
  const auto malformed = evaluate_server_session_opts(raw, false);
  CHECK_FALSE(malformed.ok);
  CHECK(malformed.error == "session options malformed");

  FecParams off = base();
  off.enabled = false;
  ga::wire::encode_fec_params(off, &raw);
  const auto disabled = evaluate_server_session_opts(raw, false);
  CHECK(disabled.ok);
  CHECK_FALSE(disabled.effective.enabled);
  CHECK_FALSE(disabled.tcp);

  FecParams crit = base();
  crit.cls = kClassCritical;
  crit.k = 6;
  crit.max_m = 9;
  crit.shard_max = 9999;
  crit.tcp = true;
  ga::wire::encode_fec_params(crit, &raw);
  const auto no_tcp = evaluate_server_session_opts(raw, false);
  CHECK_FALSE(no_tcp.ok);
  CHECK(no_tcp.error.find("--tcp") != std::string::npos);

  const auto clamped = evaluate_server_session_opts(raw, true);
  REQUIRE(clamped.ok);
  CHECK(clamped.tcp);
  CHECK(clamped.effective.max_m == 3);
  CHECK(clamped.effective.shard_max == ga::wire::kMaxShardBody);
  CHECK(clamped.note.find("max-m") != std::string::npos);
  CHECK(clamped.note.find("shard-max") != std::string::npos);
  FecParams echoed;
  REQUIRE(ga::wire::decode_fec_params(clamped.reply, &echoed));
  CHECK(echoed.tcp);
  CHECK(echoed.cls == kClassCritical);
  CHECK(echoed.max_m == 3);
  CHECK(echoed.shard_max == ga::wire::kMaxShardBody);

  FecParams zero_k = base();
  zero_k.k = 0;
  ga::wire::encode_fec_params(zero_k, &raw);
  const auto invalid = evaluate_server_session_opts(raw, true);
  CHECK_FALSE(invalid.ok);
  CHECK(invalid.error.find("k must") != std::string::npos);
}
