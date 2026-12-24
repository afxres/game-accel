#include "crypto/handshake.h"

#include <cstring>
#include <utility>

#include "util/bytes.h"

namespace ga::crypto {
namespace {

using ga::util::get_u32;
using ga::util::get_u64;
using ga::util::put_u32;
using ga::util::put_u64;

// 头四字节: type | version | flags (保留, 必须 0) | reserved (必须 0)
void put_header(std::uint8_t* p, std::uint8_t type) {
  p[0] = type;
  p[1] = kHandshakeVersion;
  p[2] = 0;
  p[3] = 0;
}

void label_info(const char* tag, std::array<std::uint8_t, 16>* out) {
  // 定长 info: 13 字节标签 + 3 字节 0, 避免长度差异成为可观测特征.
  std::memset(out->data(), 0, out->size());
  std::memcpy(out->data(), tag, std::strlen(tag));
}

// PSK/会话密钥派生出来的掩码. 它只负责把固定字段藏起来, 不承担认证:
// 篡改仍然由 mac1 / tag_r / tag_i 拒绝.
bool mask_derive(std::span<const std::uint8_t> salt,
                 std::span<const std::uint8_t> ikm, const char* tag,
                 std::span<std::uint8_t> out) {
  std::array<std::uint8_t, 16> info{};
  label_info(tag, &info);
  const bool ok = hkdf(salt, ikm, info, out);
  wipe(info.data(), info.size());
  return ok;
}

void apply_mask(std::uint8_t* dst, std::size_t len,
                std::span<const std::uint8_t> mask) {
  for (std::size_t i = 0; i < len; ++i) {
    dst[i] ^= mask[i];
  }
}

// 把帧补到 [kHsMinLen, kHsMaxLen] 内的随机总长. core 是必须保留的前缀长度,
// reserve_tail 是调用方随后要追加的 mac/tag 字节数. pad 内容同样随机: 长度
// 均匀还不够, pad 全是 0 会让"这段是填充"重新变成一个可识别特征.
bool pad_frame(std::vector<std::uint8_t>* frame, std::size_t core,
               std::size_t reserve_tail) {
  std::uint8_t r = 0;
  if (frame == nullptr || !random_bytes(&r, 1)) {
    return false;
  }
  constexpr std::size_t kSpan = kHsMaxLen - kHsMinLen + 1;
  const std::size_t total = kHsMinLen + (static_cast<std::size_t>(r) % kSpan);
  if (total < core + reserve_tail) {
    return false;
  }
  frame->resize(total - reserve_tail);
  if (frame->size() > core &&
      !random_bytes(frame->data() + core, frame->size() - core)) {
    return false;
  }
  return true;
}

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

void wipe_key_schedule(KeySchedule* keys) {
  if (keys == nullptr) {
    return;
  }
  wipe(keys->c2s.data(), keys->c2s.size());
  wipe(keys->s2c.data(), keys->s2c.size());
  wipe(keys->kc_init.data(), keys->kc_init.size());
  wipe(keys->kc_resp.data(), keys->kc_resp.size());
}

bool check_header(std::span<const std::uint8_t> in, std::uint8_t type) {
  if (in.size() < kMsgHeaderLen) {
    return false;
  }
  // 顺序刻意如此: 先比常量, 再比长度, 这样最常见的两种垃圾 (随机扫描,
  // 别的协议) 都在这里被挡掉.
  return in[0] == type && in[1] == kHandshakeVersion && in[2] == 0 &&
         in[3] == 0;
}

bool encode_init(const InitMsg& m, std::vector<std::uint8_t>* out) {
  if (out == nullptr) {
    return false;
  }
  std::array<std::uint8_t, kInitBodyLen> body{};
  put_header(body.data(), kMsgInit);
  put_u32(body.data() + kMsgHeaderLen, m.peer_id);
  put_u64(body.data() + kMsgHeaderLen + 4, m.timestamp_ns);
  std::memcpy(body.data() + kMsgHeaderLen + 4 + kInitTsLen, m.e_i.data(),
              kPubLen);
  std::memcpy(body.data() + kMsgHeaderLen + 4 + kInitTsLen + kPubLen,
              m.opts.data(), kSessionOptLen);

  // salt 在明处 (接收方要先拿到它才能派生覆盖流), 其余字节由调用方在
  // 追加 mac1 后统一覆盖.
  out->assign(kInitPrefixLen, 0);
  std::memcpy(out->data(), m.salt_i.data(), kSaltLen);
  std::memcpy(out->data() + kSaltLen, body.data(), body.size());
  return pad_frame(out, kInitPrefixLen, kTagLen);
}

bool compute_init_mac1(const Psk& psk,
                       std::span<const std::uint8_t> init_prefix,
                       std::span<std::uint8_t, kTagLen> out) {
  if (init_prefix.size() < kInitPrefixLen) {
    return false;
  }
  std::array<std::uint8_t, 16> info{};
  label_info("ga/5 init-mac", &info);
  const bool ok = hkdf(psk, init_prefix, info, out);
  wipe(info.data(), info.size());
  return ok;
}

bool cover_frame(const Psk& psk, std::span<std::uint8_t> frame) {
  if (frame.size() < kSaltLen + kTagLen) {
    return false;
  }
  const std::size_t n = frame.size() - kSaltLen;
  std::vector<std::uint8_t> cov(n, 0);
  if (!mask_derive(psk, frame.first(kSaltLen), "ga/5 frame-cover", cov)) {
    wipe(cov.data(), cov.size());
    return false;
  }
  apply_mask(frame.data() + kSaltLen, n, cov);
  wipe(cov.data(), cov.size());
  return true;
}

bool decode_init(std::span<const std::uint8_t> in, InitMsg* out) {
  if (out == nullptr || in.size() < kInitLen) {
    return false;
  }
  std::memcpy(out->salt_i.data(), in.data(), kSaltLen);

  std::array<std::uint8_t, kInitBodyLen> body{};
  std::memcpy(body.data(), in.data() + kSaltLen, body.size());

  if (!check_header(body, kMsgInit)) {
    return false;
  }
  out->peer_id = get_u32(body.data() + kMsgHeaderLen);
  out->timestamp_ns = get_u64(body.data() + kMsgHeaderLen + 4);
  std::memcpy(out->e_i.data(), body.data() + kMsgHeaderLen + 4 + kInitTsLen,
              kPubLen);
  std::memcpy(out->opts.data(),
              body.data() + kMsgHeaderLen + 4 + kInitTsLen + kPubLen,
              kSessionOptLen);
  return true;
}

bool encode_resp(const RespMsg& m, std::vector<std::uint8_t>* out) {
  if (out == nullptr) {
    return false;
  }
  std::array<std::uint8_t, kRespBodyLen> body{};
  put_header(body.data(), kMsgResp);
  std::memcpy(body.data() + kMsgHeaderLen, m.e_r.data(), kPubLen);
  std::memcpy(body.data() + kMsgHeaderLen + kPubLen, m.opts.data(),
              kSessionOptLen);

  // tag 由调用方算出转录哈希后追加, 这里只产出未覆盖的前缀.
  out->assign(kRespPrefixLen, 0);
  std::memcpy(out->data(), m.salt_r.data(), kSaltLen);
  std::memcpy(out->data() + kSaltLen, body.data(), body.size());
  return pad_frame(out, kRespPrefixLen, kTagLen);
}

bool decode_resp(std::span<const std::uint8_t> in, RespMsg* out) {
  if (out == nullptr || in.size() < kRespLen) {
    return false;
  }
  std::memcpy(out->salt_r.data(), in.data(), kSaltLen);

  std::array<std::uint8_t, kRespBodyLen> body{};
  std::memcpy(body.data(), in.data() + kSaltLen, body.size());

  if (!check_header(body, kMsgResp)) {
    return false;
  }
  std::memcpy(out->e_r.data(), body.data() + kMsgHeaderLen, kPubLen);
  std::memcpy(out->opts.data(), body.data() + kMsgHeaderLen + kPubLen,
              kSessionOptLen);
  return true;
}

bool encode_finish(std::span<const std::uint8_t> tag, const Key& mask_key,
                   std::span<const std::uint8_t> transcript,
                   std::vector<std::uint8_t>* out) {
  if (out == nullptr || tag.size() != kTagLen) {
    return false;
  }
  std::vector<std::uint8_t> body(kFinishBodyLen, 0);
  put_header(body.data(), kMsgFinish);
  std::memcpy(body.data() + kMsgHeaderLen, tag.data(), kTagLen);
  if (!pad_frame(&body, kFinishBodyLen, 0)) {
    wipe(body.data(), body.size());
    return false;
  }

  std::vector<std::uint8_t> mask(body.size(), 0);
  const std::span<const std::uint8_t> key(mask_key.data(), mask_key.size());
  if (!mask_derive(key, transcript, "ga/5 finish-mask", mask)) {
    wipe(mask.data(), mask.size());
    wipe(body.data(), body.size());
    return false;
  }
  apply_mask(body.data(), body.size(), mask);
  wipe(mask.data(), mask.size());
  *out = std::move(body);
  return true;
}

bool decode_finish(std::span<const std::uint8_t> in, const Key& mask_key,
                   std::span<const std::uint8_t> transcript,
                   std::span<std::uint8_t, kTagLen> tag) {
  if (in.size() < kFinishLen || in.size() > kHsMaxLen) {
    return false;
  }
  std::vector<std::uint8_t> mask(in.size(), 0);
  const std::span<const std::uint8_t> key(mask_key.data(), mask_key.size());
  if (!mask_derive(key, transcript, "ga/5 finish-mask", mask)) {
    wipe(mask.data(), mask.size());
    return false;
  }
  std::vector<std::uint8_t> body(in.begin(), in.end());
  apply_mask(body.data(), body.size(), mask);
  wipe(mask.data(), mask.size());

  if (!check_header(body, kMsgFinish)) {
    wipe(body.data(), body.size());
    return false;
  }
  std::memcpy(tag.data(), body.data() + kMsgHeaderLen, kTagLen);
  wipe(body.data(), body.size());
  return true;
}

bool derive_keys(const Psk& psk, std::span<const std::uint8_t> dh,
                 std::span<const std::uint8_t> th, KeySchedule* out) {
  if (out == nullptr || dh.size() != kKeyLen || th.size() != kHashLen) {
    return false;
  }
  std::array<std::uint8_t, 64> ikm{};
  std::memcpy(ikm.data(), dh.data(), kKeyLen);
  std::memcpy(ikm.data() + kKeyLen, th.data(), kHashLen);

  std::array<std::uint8_t, 16> info{};
  bool ok = true;
  label_info("ga/5 c2s", &info);
  ok = ok && hkdf(psk, ikm, info, out->c2s);
  label_info("ga/5 s2c", &info);
  ok = ok && hkdf(psk, ikm, info, out->s2c);
  label_info("ga/5 kc-i", &info);
  ok = ok && hkdf(psk, ikm, info, out->kc_init);
  label_info("ga/5 kc-r", &info);
  ok = ok && hkdf(psk, ikm, info, out->kc_resp);

  if (!ok) {
    wipe_key_schedule(out);
    *out = KeySchedule{};
  }
  wipe(ikm.data(), ikm.size());
  wipe(info.data(), info.size());
  return ok;
}

}  // namespace ga::crypto
