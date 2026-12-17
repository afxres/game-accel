#include <array>
#include <cstdint>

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
  bad[0] = 0x02;  // 未知标志位
  CHECK_FALSE(ga::wire::decode_fec_params(bad, &out));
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
