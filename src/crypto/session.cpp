#include "crypto/session.h"

#include <array>
#include <cstring>

#include "fec/shard.h"

namespace ga::crypto {
namespace {

// 密钥确认 = 对空明文做一次 AEAD, 只取 tag.
//
// 为什么不"加密一段固定明文然后比对密文": 那需要双方对明文内容达成一致, 而任何
// 关于内容的约定都会在将来某次改动中漂移. tag 只依赖密钥和 AAD, 没有可比对的
// 中间态, 也就没有可以漂移的约定.
bool key_confirm_tag(const Key& key, std::span<const std::uint8_t> aad,
                     std::span<std::uint8_t, kTagLen> tag) {
  std::array<std::uint8_t, kNonceLen> nonce{};
  std::array<std::uint8_t, kTagLen> buf{};
  if (!aead_seal_into(key, nonce, aad, {}, buf.data())) {
    return false;
  }
  std::memcpy(tag.data(), buf.data(), kTagLen);
  return true;
}

}  // namespace

Handshake::Handshake(Role role, const Psk& psk, std::uint32_t local_id,
                     std::array<std::uint8_t, kSessionOptLen> local_opts)
    : role_(role), psk_(psk), local_id_(local_id), local_opts_(local_opts) {}

Handshake::~Handshake() { wipe(); }

void Handshake::wipe() {
  ga::crypto::wipe(psk_.data(), psk_.size());
  wipe_key_schedule(&keys_);
  dh_.reset();
}

bool Handshake::begin(std::vector<std::uint8_t>* out,
                      std::uint64_t timestamp_ns) {
  if (out == nullptr || role_ != Role::kInitiator || state_ != State::kIdle) {
    return false;
  }
  if (!dh_.generate()) {
    error_ = "x25519 keygen failed";
    state_ = State::kFailed;
    return false;
  }
  InitMsg m;
  m.peer_id = local_id_;
  m.timestamp_ns = timestamp_ns;
  m.e_i = dh_.pub();
  m.opts = local_opts_;
  if (!random_bytes(m.salt_i.data(), m.salt_i.size())) {
    error_ = "rng failed";
    state_ = State::kFailed;
    return false;
  }
  if (!encode_init(m, &init_bytes_)) {
    error_ = "init encode failed";
    state_ = State::kFailed;
    return false;
  }
  // encode_init 已把帧补到随机总长并预留了 16 字节 mac1 位置.
  const std::size_t prefix = init_bytes_.size();
  init_bytes_.resize(prefix + kTagLen);
  if (!compute_init_mac1(
          psk_, std::span<const std::uint8_t>(init_bytes_.data(), prefix),
          std::span<std::uint8_t, kTagLen>(init_bytes_.data() + prefix,
                                           kTagLen))) {
    error_ = "init mac1 failed";
    state_ = State::kFailed;
    init_bytes_.clear();
    return false;
  }
  // salt 之后的消息体, pad, mac1 一起盖住; 线上只留 salt 这一个引导随机值.
  if (!cover_frame(psk_, init_bytes_)) {
    error_ = "init cover failed";
    state_ = State::kFailed;
    init_bytes_.clear();
    return false;
  }
  *out = init_bytes_;
  state_ = State::kWaitResp;
  return true;
}

Step Handshake::feed(std::span<const std::uint8_t> in,
                     std::vector<std::uint8_t>* reply) {
  if (reply == nullptr) {
    return Step::kIgnored;
  }
  reply->clear();
  if (state_ == State::kDone || state_ == State::kFailed) {
    return Step::kIgnored;
  }

  if (role_ == Role::kInitiator) {
    return on_resp(in, reply);
  }
  // 响应方: 等待中的 FINISH 优先, 但一个通过解掩码 + mac1 的新 INIT 会重启
  // 本次握手. 重启是安全的: 未完成的握手和已建立的会话是两份独立状态, 而
  // 重放的旧 INIT 在 on_init 里被重放门拦下 (kReplay), 既不会重启握手, 也不
  // 会替换已 staged 的新代; 伪造或没有 PSK 的 INIT 在 mac1 处静默丢弃.
  //
  // 首字节已经不再携带类型, 长度也统一落在 [kHsMinLen, kHsMaxLen], 所以分流
  // 只能靠"状态 + 试解":
  // * 空闲时只可能是 INIT;
  // * 等 FINISH 时先按 INIT 试 (解覆盖 + mac1 两次 HKDF), 失败再按 FINISH
  // 试.
  // 未持有 PSK 的垃圾包在 mac1 那一步就被静默丢弃, 不会走到曲线运算.
  if (in.size() < kHsMinLen || in.size() > kHsMaxLen) {
    return Step::kIgnored;
  }
  const Step init_step = on_init(in, reply);
  if (init_step == Step::kIgnored && state_ == State::kWaitFinish) {
    return on_finish(in);
  }
  return init_step;
}

Step Handshake::on_init(std::span<const std::uint8_t> in,
                        std::vector<std::uint8_t>* reply) {
  if (in.size() < kInitLen || in.size() > kHsMaxLen) {
    return Step::kIgnored;
  }
  const std::size_t prefix = in.size() - kTagLen;

  // 先解覆盖再验 mac1: salt 之后的 pad 与 tag 都在覆盖流里, 不先解开就
  // 看不到 mac1. 代价是空闲态垃圾包从 1 次 HKDF 变成 2 次, 入口有 nft
  // 限速兜底.
  std::vector<std::uint8_t> frame(in.begin(), in.end());
  if (!cover_frame(psk_, frame)) {
    return Step::kIgnored;
  }
  std::array<std::uint8_t, kTagLen> expected_mac1{};
  if (!compute_init_mac1(psk_,
                         std::span<const std::uint8_t>(frame.data(), prefix),
                         expected_mac1)) {
    error_ = "init mac1 failed";
    state_ = State::kFailed;
    return Step::kFatal;
  }
  if (!equal_ct(std::span<const std::uint8_t>(frame.data() + prefix, kTagLen),
                expected_mac1)) {
    return Step::kIgnored;
  }

  InitMsg m;
  if (!decode_init(frame, &m)) {
    return Step::kIgnored;
  }

  // 同一个 INIT 再来一次 — 要么它的 RESET 丢了, 要么我们的 RESP 丢了.
  // 这时唯一正确的动作是把上一轮的 RESP 原样重发: 不重新生成临时密钥, 也不
  // 重做裁决与 HKDF. 如果这里走"重新开始", 一次丢包就会让双方各算一套密钥,
  // 而症状是"握手偶尔失败", 最难查的那一类.
  //
  // 必须排在重放门之前: 完全相同的重传带的就是已接受过的那个时间戳, 门会判
  // 它不新, 但重传不是攻击而是响应丢了. 也排在裁决之前: 它的裁决结果已经在
  // 缓存的 resp_bytes_ 里, 重跑一遍只是多一次调用.
  if (state_ == State::kWaitFinish && in.size() == init_bytes_.size() &&
      std::memcmp(in.data(), init_bytes_.data(), in.size()) == 0) {
    *reply = resp_bytes_;
    return Step::kOk;
  }

  // 重放门: 旧 INIT (被路径观察者录下的历史字节) 的 mac1 同样合法, 但没有
  // 新的时间戳就不该再触发一次曲线运算, 更不能替换进行中的握手或 staged.
  // 返回 kReplay 而不是 kIgnored: 主循环不该把它算成外层头损坏.
  if (init_guard_ != nullptr && !init_guard_->accept(m.timestamp_ns)) {
    return Step::kReplay;
  }

  // 会话选项裁决. 必须在生成临时密钥与任何 HKDF 之前: 被拒绝的参数不值得
  // 一次曲线运算; 而"先握手再拒"会让服务端对每一轮错误配置都多付一次 ECDH.
  //
  // 裁决必须是纯函数 (同一个请求给同一个回显), 因为相同的重传 INIT 虽然直接
  // 回缓存 RESP 不再重跑裁决, 但同一请求若以新时间戳重发, 两次裁决不同就会
  // 让两次 RESP 给出不同选项, 发起方会按一个"服务端并不认"的选项集发包.
  std::array<std::uint8_t, kSessionOptLen> reply_opts = m.opts;
  if (negotiator_) {
    OptsDecision d = negotiator_(m.opts);
    if (!d.ok) {
      err_storage_ = d.error.empty() ? "session options rejected" : d.error;
      error_ = err_storage_.c_str();
      state_ = State::kFailed;
      return Step::kFatal;
    }
    reply_opts = d.reply;
  }
  peer_opts_ = m.opts;

  // 重新开始: 清掉上一轮的转录与密钥.
  init_bytes_.assign(in.begin(), in.end());
  resp_bytes_.clear();
  th3_ = Hash{};
  wipe_key_schedule(&keys_);
  remote_id_ = m.peer_id;

  if (!dh_.generate()) {
    error_ = "x25519 keygen failed";
    state_ = State::kFailed;
    return Step::kFatal;
  }
  RespMsg r;
  r.e_r = dh_.pub();
  r.opts = reply_opts;
  if (!random_bytes(r.salt_r.data(), r.salt_r.size())) {
    error_ = "rng failed";
    state_ = State::kFailed;
    return Step::kFatal;
  }
  if (!encode_resp(r, &resp_bytes_)) {
    error_ = "resp encode failed";
    state_ = State::kFailed;
    return Step::kFatal;
  }

  Key dh{};
  if (!dh_.agree(m.e_i, &dh)) {
    error_ = "x25519 agree failed (bad peer public key)";
    state_ = State::kFailed;
    return Step::kFatal;
  }
  Hash th{};
  if (!sha256(
          init_bytes_,
          std::span<const std::uint8_t>(resp_bytes_.data(), resp_bytes_.size()),
          &th)) {
    error_ = "sha256 failed";
    state_ = State::kFailed;
    return Step::kFatal;
  }
  const bool derived = derive_keys(psk_, dh, th, &keys_);
  ga::crypto::wipe(dh.data(), dh.size());
  if (!derived) {
    error_ = "hkdf failed";
    state_ = State::kFailed;
    return Step::kFatal;
  }
  const std::size_t resp_prefix = resp_bytes_.size();
  resp_bytes_.resize(resp_prefix + kTagLen);
  if (!key_confirm_tag(keys_.kc_resp, th,
                       std::span<std::uint8_t, kTagLen>(
                           resp_bytes_.data() + resp_prefix, kTagLen))) {
    error_ = "tag build failed";
    state_ = State::kFailed;
    return Step::kFatal;
  }
  // FINISH 的转录哈希必须基于解覆盖后的 RESP; 先算好存起来, 发送前再把
  // 消息体, pad, tag 一起盖住.
  if (!sha256(init_bytes_, resp_bytes_, &th3_)) {
    error_ = "sha256 failed";
    state_ = State::kFailed;
    return Step::kFatal;
  }
  if (!cover_frame(psk_, resp_bytes_)) {
    error_ = "resp cover failed";
    state_ = State::kFailed;
    return Step::kFatal;
  }
  // 临时私钥到此为止: 再留一秒都是白留.
  dh_.reset();

  *reply = resp_bytes_;
  state_ = State::kWaitFinish;
  return Step::kOk;
}

Step Handshake::on_resp(std::span<const std::uint8_t> in,
                        std::vector<std::uint8_t>* reply) {
  if (state_ != State::kWaitResp || in.size() < kRespLen ||
      in.size() > kHsMaxLen) {
    return Step::kIgnored;
  }
  std::vector<std::uint8_t> frame(in.begin(), in.end());
  if (!cover_frame(psk_, frame)) {
    return Step::kIgnored;
  }
  RespMsg r;
  if (!decode_resp(frame, &r)) {
    return Step::kIgnored;
  }
  const std::size_t prefix = frame.size() - kTagLen;

  Hash th{};
  if (!sha256(init_bytes_, std::span<const std::uint8_t>(frame.data(), prefix),
              &th)) {
    error_ = "sha256 failed";
    state_ = State::kFailed;
    return Step::kFatal;
  }
  Key dh{};
  if (!dh_.agree(r.e_r, &dh)) {
    error_ = "x25519 agree failed (bad peer public key)";
    state_ = State::kFailed;
    return Step::kFatal;
  }
  const bool derived = derive_keys(psk_, dh, th, &keys_);
  ga::crypto::wipe(dh.data(), dh.size());
  if (!derived) {
    error_ = "hkdf failed";
    state_ = State::kFailed;
    return Step::kFatal;
  }

  std::array<std::uint8_t, kTagLen> expect{};
  if (!key_confirm_tag(keys_.kc_resp, th, expect)) {
    error_ = "tag build failed";
    state_ = State::kFailed;
    return Step::kFatal;
  }
  if (!equal_ct(expect, std::span<const std::uint8_t>(frame.data() + prefix,
                                                      kTagLen))) {
    // 这是全协议最关键的一次比较: 它同时证明"对端持有 PSK"和"我们算出了同一
    // 把密钥". 失败可能来自中间人在改包, 也可能只是一条被重放的旧 RESP.
    // 只忽略这一帧, 不出 kFatal: 否则一个历史 RESP 就能把在等的合法握手
    // (首次或 rekey) 直接打掉. 保留 kWaitResp 与临时私钥, 等真正的 RESP 或
    // 整体超时; 已派生的候选密钥清掉, 不留半个可用状态.
    ++key_confirm_failures_;
    wipe_key_schedule(&keys_);
    error_ = "peer failed key confirmation (wrong psk?)";
    return Step::kIgnored;
  }

  // 以对端回显为准: 服务端会把自己的上限夹进去, 本端按请求值发包就等于
  // 发了一组对端并不接受的参数 — 那种错在线上只表现为"整块莫名丢失".
  // 必须等 tag 验过才写入: 重放的旧 RESP 里的选项是旧的, 不能污染本次握手.
  peer_opts_ = r.opts;
  resp_bytes_ = frame;
  Hash th3{};
  if (!sha256(init_bytes_, resp_bytes_, &th3)) {
    error_ = "sha256 failed";
    state_ = State::kFailed;
    return Step::kFatal;
  }
  std::array<std::uint8_t, kTagLen> tag{};
  if (!key_confirm_tag(keys_.kc_init, th3, tag)) {
    error_ = "tag build failed";
    state_ = State::kFailed;
    return Step::kFatal;
  }
  dh_.reset();
  if (!encode_finish(tag, keys_.kc_init,
                     std::span<const std::uint8_t>(th3.data(), th3.size()),
                     reply)) {
    error_ = "finish encode failed";
    state_ = State::kFailed;
    return Step::kFatal;
  }
  state_ = State::kDone;
  return Step::kOk;
}

Step Handshake::on_finish(std::span<const std::uint8_t> in) {
  if (in.size() < kFinishLen || in.size() > kHsMaxLen) {
    return Step::kIgnored;
  }
  Hash th3 = th3_;
  // FINISH 的掩码密钥是 kc_init, 转录哈希 th3 只作为 HKDF 的 ikm 之一.
  // 只靠 th3 不行: 它在线上可被被动观察者完整还原.
  std::array<std::uint8_t, kTagLen> got{};
  if (!decode_finish(in, keys_.kc_init,
                     std::span<const std::uint8_t>(th3.data(), th3.size()),
                     got)) {
    return Step::kIgnored;
  }
  std::array<std::uint8_t, kTagLen> expect{};
  if (!key_confirm_tag(keys_.kc_init, th3, expect)) {
    error_ = "tag build failed";
    state_ = State::kFailed;
    return Step::kFatal;
  }
  if (!equal_ct(expect, got)) {
    // FINISH 的 tag_i 对不上: 包在途中被改, 或是对不上这一轮转录的旧帧.
    // 状态留在 kWaitFinish, 合法 FINISH 重传还能完成; 一个坏包不能把正在
    // 等的握手打掉. 计数与 error_ 留给调用方记一行日志.
    ++key_confirm_failures_;
    error_ = "client failed key confirmation";
    return Step::kIgnored;
  }
  state_ = State::kDone;
  return Step::kOk;
}

Session::Session(Role local_role, const KeySchedule& keys)
    : role_(local_role), keys_(keys) {
  // 外层头的方向外键: 每个会话, 每个方向各派生一次, 热路径只跑 ChaCha20.
  std::array<std::uint8_t, kKeyLen> zero_salt{};
  std::array<std::uint8_t, 16> info{};
  constexpr char kOuterInfo[] = "ga/5 outer-hdr";
  std::memcpy(info.data(), kOuterInfo, sizeof(kOuterInfo) - 1);
  outer_ready_ = hkdf(zero_salt, tx_key(), info, outer_tx_) &&
                 hkdf(zero_salt, rx_key(), info, outer_rx_);
  ga::crypto::wipe(zero_salt.data(), zero_salt.size());
  wipe(info.data(), info.size());
}

Session::~Session() {
  wipe_key_schedule(&keys_);
  ga::crypto::wipe(outer_tx_.data(), outer_tx_.size());
  ga::crypto::wipe(outer_rx_.data(), outer_rx_.size());
  ga::crypto::wipe(rand_pool_.data(), rand_pool_.size());
}

bool Session::seal(std::span<const std::uint8_t> plain,
                   std::vector<std::uint8_t>* out) {
  return seal_with_type(plain, kRecordData, out);
}

bool Session::seal_as(std::uint8_t type, std::span<const std::uint8_t> plain,
                      std::vector<std::uint8_t>* out) {
  // 类型必须落在记录层的取值范围内. 放行任意字节等于让调用方去碰握手帧的
  // 编号空间 (首字节 >= 0x10 会被当成握手帧解析), 那是一条无谓的歧义.
  if (type == 0 || type >= 16) {
    return false;
  }
  return seal_with_type(plain, type, out);
}

bool Session::seal_pad(std::size_t plain_len, std::vector<std::uint8_t>* out) {
  if (plain_len > kMaxPlainLen) {
    return false;
  }
  // 填充帧走独立的类型, 而不是在 seal 里加一个 bool: 头是 AAD 的一部分,
  // 类型必须**在加密时**就确定, 事后改一个字节会让帧自我失配. 把它做成独立
  // 路径, 就没有"忘了区分"的可能.
  std::array<std::uint8_t, kMaxPlainLen> zeros{};
  return seal_with_type(std::span<const std::uint8_t>(zeros.data(), plain_len),
                        kRecordPad, out);
}

bool Session::mask12(const Key& key,
                     std::span<const std::uint8_t, kOuterSeedLen> seed,
                     std::array<std::uint8_t, kOuterMaskedLen>* out) const {
  // iv = 0^4(32 位计数器)| seed[8] | 0^4. chacha20_keystream 内部再补 4 字节
  // 计数器, 所以这里传 12 字节 nonce = seed | 0^4.
  std::array<std::uint8_t, kNonceLen> nonce{};
  std::memcpy(nonce.data(), seed.data(), kOuterSeedLen);
  return chacha20_keystream(
      key, std::span<const std::uint8_t, kNonceLen>(nonce.data(), kNonceLen),
      *out);
}

bool Session::take_random(std::uint8_t* dst, std::size_t len) {
  if (len == 0) {
    return true;
  }
  if (dst == nullptr) {
    return false;
  }
  if (len > rand_pool_.size()) {
    return random_bytes(dst, len);
  }
  if (rand_pool_pos_ + len > rand_pool_.size()) {
    if (!random_bytes(rand_pool_.data(), rand_pool_.size())) {
      rand_pool_pos_ = rand_pool_.size();
      return false;
    }
    rand_pool_pos_ = 0;
  }
  std::memcpy(dst, rand_pool_.data() + rand_pool_pos_, len);
  rand_pool_pos_ += len;
  return true;
}

bool Session::seal_with_type(std::span<const std::uint8_t> plain,
                             std::uint8_t type,
                             std::vector<std::uint8_t>* out) {
  if (out == nullptr || plain.size() > kMaxPlainLen || !outer_ready_) {
    return false;
  }
  const std::size_t len = plain.size() + kTagLen;
  if (len > 0xffff) {
    return false;
  }
  // 记录层 nonce 的最高字节必须恒为 0: 那是 fec::block_nonce 的块域标记占的
  // 位置. 上限钉在这里, 而不是靠"计数器涨不到那么高"— 同一个 Session 上
  // 块和记录帧并行时, nonce 撞一次的后果是两份明文一起泄露.
  if (tx_counter_ >= (std::uint64_t{1} << 56)) {
    return false;
  }

  const bool control =
      type == kRecordFeedback || type == kRecordPing || type == kRecordPong;
  const std::size_t core = kOuterHdrLen + len;
  std::size_t pad = 0;
  if (control) {
    std::uint8_t r = 0;
    if (!take_random(&r, 1)) {
      return false;
    }
    constexpr std::size_t kSpan = kControlWireMax - kControlWireMin + 1;
    const std::size_t target = kControlWireMin + (r % kSpan);
    if (target > core) {
      pad = target - core;
    }
  }
  out->resize(core + pad);
  if (!take_random(out->data(), kOuterSeedLen)) {
    out->clear();
    return false;
  }

  // 内层 12 字节明文: kind | type | len(2) | counter(8).
  std::array<std::uint8_t, kOuterMaskedLen> inner{};
  inner[0] = kOuterKindRecord;
  inner[1] = type;
  inner[2] = static_cast<std::uint8_t>((len >> 8) & 0xffu);
  inner[3] = static_cast<std::uint8_t>(len & 0xffu);
  for (int i = 0; i < 8; ++i) {
    inner[4 + static_cast<std::size_t>(i)] =
        static_cast<std::uint8_t>((tx_counter_ >> (56 - 8 * i)) & 0xffu);
  }
  std::array<std::uint8_t, kOuterMaskedLen> mask{};
  if (!mask12(outer_tx_,
              std::span<const std::uint8_t, kOuterSeedLen>(out->data(),
                                                           kOuterSeedLen),
              &mask)) {
    out->clear();
    return false;
  }
  for (std::size_t i = 0; i < kOuterMaskedLen; ++i) {
    (*out)[kOuterSeedLen + i] = static_cast<std::uint8_t>(inner[i] ^ mask[i]);
  }

  std::array<std::uint8_t, kNonceLen> nonce{};
  make_nonce(tx_counter_, &nonce);
  // 外层头整段进 AAD: seed 与 masked 任一被改, 解密即失败.
  if (!aead_seal_into(tx_key(), nonce,
                      std::span<const std::uint8_t>(out->data(), kOuterHdrLen),
                      plain, out->data() + kOuterHdrLen)) {
    out->clear();
    return false;
  }
  if (pad > 0 && !take_random(out->data() + core, pad)) {
    out->clear();
    return false;
  }
  ++tx_counter_;
  stats_.tx_records += 1;
  stats_.tx_payload += plain.size();
  stats_.tx_wire += out->size();
  stats_.tx_outer_pad += pad;
  return true;
}

bool Session::unwrap(std::span<const std::uint8_t> dg, OuterHeader* out,
                     std::span<const std::uint8_t>* body) {
  return unwrap_impl(dg, out, body, true);
}

bool Session::unwrap_silent(std::span<const std::uint8_t> dg, OuterHeader* out,
                            std::span<const std::uint8_t>* body) {
  return unwrap_impl(dg, out, body, false);
}

bool Session::unwrap_impl(std::span<const std::uint8_t> dg, OuterHeader* out,
                          std::span<const std::uint8_t>* body,
                          bool count_fail) {
  const auto bad = [this, count_fail]() {
    if (count_fail) {
      stats_.rx_outer_bad += 1;
    }
  };
  if (out == nullptr || body == nullptr || dg.size() < kOuterHdrLen ||
      !outer_ready_) {
    bad();
    return false;
  }
  std::array<std::uint8_t, kOuterMaskedLen> mask{};
  if (!mask12(outer_rx_,
              std::span<const std::uint8_t, kOuterSeedLen>(dg.data(),
                                                           kOuterSeedLen),
              &mask)) {
    bad();
    return false;
  }
  std::array<std::uint8_t, kOuterMaskedLen> inner{};
  for (std::size_t i = 0; i < kOuterMaskedLen; ++i) {
    inner[i] = static_cast<std::uint8_t>(dg[kOuterSeedLen + i] ^ mask[i]);
  }

  *out = OuterHeader{};
  out->kind = inner[0];
  if (out->kind == kOuterKindRecord) {
    out->type = inner[1];
    out->len =
        static_cast<std::uint16_t>((static_cast<std::uint16_t>(inner[2]) << 8) |
                                   static_cast<std::uint16_t>(inner[3]));
    std::uint64_t counter = 0;
    for (int i = 0; i < 8; ++i) {
      counter = (counter << 8) | inner[4 + static_cast<std::size_t>(i)];
    }
    out->counter = counter;

    if (out->type != kRecordData && out->type != kRecordPad &&
        out->type != kRecordFeedback && out->type != kRecordPing &&
        out->type != kRecordPong && out->type != kRecordStream) {
      bad();
      return false;
    }
    if (out->len < kTagLen) {
      bad();
      return false;
    }
    const std::size_t core = kOuterHdrLen + static_cast<std::size_t>(out->len);
    const bool control = out->type == kRecordFeedback ||
                         out->type == kRecordPing || out->type == kRecordPong;
    if (control) {
      // 控制帧允许 tag 之后带 pad, 但整帧必须落在伪装区间里.
      if (dg.size() < kControlWireMin || dg.size() > kControlWireMax ||
          dg.size() < core) {
        bad();
        return false;
      }
    } else if (dg.size() != core) {
      // 数据 / 填充帧不允许 pad: 总长必须精确等于 20 + len.
      bad();
      return false;
    }
    *body = dg.subspan(kOuterHdrLen, out->len);
    return true;
  }

  if (out->kind == kOuterKindShard) {
    if (dg.size() <= kOuterHdrLen) {
      bad();
      return false;
    }
    std::memcpy(out->shard.data(), inner.data() + 1, kOuterShardHdrLen);
    *body = dg.subspan(kOuterHdrLen);
    return true;
  }

  bad();
  return false;
}

bool Session::open_record(const OuterHeader& h,
                          std::span<const std::uint8_t> dg,
                          std::span<const std::uint8_t> body,
                          std::vector<std::uint8_t>* plain,
                          std::uint8_t* out_type) {
  if (plain == nullptr || h.kind != kOuterKindRecord ||
      dg.size() < kOuterHdrLen || h.len < kTagLen || body.size() != h.len) {
    stats_.rx_outer_bad += 1;
    return false;
  }
  plain->clear();
  // 先非破坏性查重放, 再解密, 最后才推进窗口. 顺序反了就是给了对方一个
  // "用伪造的高计数器把真包全挤成过旧"的拒绝服务手段.
  if (!window_.allows(h.counter)) {
    stats_.rx_replay += 1;
    return false;
  }

  plain->resize(body.size() - kTagLen);
  std::array<std::uint8_t, kNonceLen> nonce{};
  make_nonce(h.counter, &nonce);
  // 空载荷记录 (只有 tag) 是合法的: seal({}) 就会产生一条. 此时 plain->data()
  // 可能是 nullptr, 而 EVP 不接受空输出指针, 所以给一个 1 字节的哑缓冲.
  std::array<std::uint8_t, 1> dummy{};
  std::uint8_t* dst = plain->empty() ? dummy.data() : plain->data();
  if (!aead_open_into(rx_key(), nonce, dg.subspan(0, kOuterHdrLen), body,
                      dst)) {
    plain->clear();
    stats_.rx_auth_fail += 1;
    return false;
  }
  window_.commit(h.counter);
  stats_.rx_records += 1;
  stats_.rx_payload += plain->size();
  stats_.rx_wire += dg.size();
  if (out_type != nullptr) {
    *out_type = h.type;
  }
  return true;
}

bool Session::open(std::span<const std::uint8_t> record,
                   std::vector<std::uint8_t>* plain, std::uint8_t* out_type) {
  if (plain == nullptr) {
    return false;
  }
  OuterHeader h;
  std::span<const std::uint8_t> body;
  if (!unwrap(record, &h, &body)) {
    plain->clear();
    return false;
  }
  return open_record(h, record, body, plain, out_type);
}

bool Session::seal_shard_header(std::span<const std::uint8_t> inner,
                                std::span<std::uint8_t, kOuterHdrLen> out) {
  if (!outer_ready_ || inner.size() != kOuterShardHdrLen) {
    return false;
  }
  if (!take_random(out.data(), kOuterSeedLen)) {
    return false;
  }
  std::array<std::uint8_t, kOuterMaskedLen> plain{};
  plain[0] = kOuterKindShard;
  std::memcpy(plain.data() + 1, inner.data(), kOuterShardHdrLen);
  std::array<std::uint8_t, kOuterMaskedLen> mask{};
  if (!mask12(outer_tx_,
              std::span<const std::uint8_t, kOuterSeedLen>(out.data(),
                                                           kOuterSeedLen),
              &mask)) {
    return false;
  }
  for (std::size_t i = 0; i < kOuterMaskedLen; ++i) {
    out[kOuterSeedLen + i] = static_cast<std::uint8_t>(plain[i] ^ mask[i]);
  }
  return true;
}

bool Session::seal_block(std::uint32_t block_id,
                         std::span<const std::uint8_t> aad,
                         std::span<const std::uint8_t> padded_plain,
                         std::uint8_t* dst) {
  if (dst == nullptr || padded_plain.empty()) {
    return false;
  }
  // 三条拒绝条件, 一个都不能省. 它们各自的失败模式都是静默的数据损坏.
  if (block_id == 0xffffffffu) {
    return false;  // 再往前一步就是回绕, 回绕就是 nonce 复用
  }
  if (tx_block_any_ && block_id <= tx_block_last_) {
    return false;  // 编号必须严格递增: 相等即 nonce 复用, 倒退即两者都有
  }
  std::array<std::uint8_t, kNonceLen> nonce{};
  ga::fec::block_nonce(block_id, static_cast<std::uint8_t>(role_), &nonce);
  if (!aead_seal_into(tx_key(), nonce, aad, padded_plain, dst)) {
    return false;
  }
  tx_block_any_ = true;
  tx_block_last_ = block_id;
  stats_.tx_records += 1;
  stats_.tx_payload += padded_plain.size();
  stats_.tx_wire += padded_plain.size() + kTagLen;
  return true;
}

bool Session::open_block(std::uint32_t block_id,
                         std::span<const std::uint8_t> aad,
                         std::span<const std::uint8_t> sealed,
                         std::uint8_t* dst) {
  if (dst == nullptr || sealed.size() <= kTagLen) {
    stats_.rx_malformed += 1;
    return false;
  }
  if (!block_window_.allows(block_id)) {
    stats_.rx_replay += 1;
    return false;
  }
  std::array<std::uint8_t, kNonceLen> nonce{};
  ga::fec::block_nonce(
      block_id,
      static_cast<std::uint8_t>(role_ == Role::kInitiator ? Role::kResponder
                                                          : Role::kInitiator),
      &nonce);
  if (!aead_open_into(rx_key(), nonce, aad, sealed, dst)) {
    stats_.rx_auth_fail += 1;
    return false;
  }
  block_window_.commit(block_id);
  stats_.rx_records += 1;
  stats_.rx_payload += sealed.size() - kTagLen;
  stats_.rx_wire += sealed.size();
  return true;
}

bool Session::allows_block(std::uint32_t block_id) const {
  return block_window_.allows(block_id);
}

}  // namespace ga::crypto
