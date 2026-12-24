#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <span>
#include <string>
#include <vector>

#include "crypto/keys.h"

// 握手: 一把预共享密钥换来一对会话密钥.
//
// 三帧: INIT salt_i, {e_i, peer_id, timestamp}, mac1
//       RESP salt_r, {e_r}, tag_r
//       FINISH {tag_i}
// 花括号里是 PSK 派生掩码后的线上字节; 总长随机落在 [128, 255], 首字节
// 没有魔数. mac1 在碰曲线前验 PSK, tag_r / tag_i 是双向密钥确认.
//
// ga/4 起 INIT/RESP 带 12 字节不透明的会话选项 (crypto/ 只负责携带并纳入
// 转录哈希, 含义由 wire/ 定义); ga/5 起 INIT 带 8 字节单调时间戳, 响应方据此
// 在碰曲线前丢弃重放的旧 INIT (见 InitReplayGuard). 取舍与线格式细节见
// docs/DESIGN.md 的"握手帧随机定长 + 会话外层头"与"INIT 单调时间戳防重放"两节.
namespace ga::crypto {

inline constexpr std::uint8_t kHandshakeVersion = 5;

// 会话选项的长度. 它是定长的: 变长会把"这段字节是什么"重新变成一个可观测特征,
// 而选项内容本来就不该在线上露出来 (被覆盖流盖住, 且进了转录哈希).
inline constexpr std::size_t kSessionOptLen = 12;

// INIT 里的单调时间戳长度 (大端 64 位, 发起方单调时钟的纳秒读数).
inline constexpr std::size_t kInitTsLen = 8;

// 握手帧总长的随机区间 (含两端). 低于 kHsMinLen 的入包在未建会话时直接忽略,
// 高于 kHsMaxLen 的也一样: 两条边界都能在分配前判掉.
inline constexpr std::size_t kHsMinLen = 128;
inline constexpr std::size_t kHsMaxLen = 255;

// 这三个类型只出现在掩码后的明文体里, 线上首字节是随机 salt, 不再可分流.
inline constexpr std::uint8_t kMsgInit = 0x11;
inline constexpr std::uint8_t kMsgResp = 0x12;
inline constexpr std::uint8_t kMsgFinish = 0x13;

inline constexpr std::size_t kSaltLen = 16;
inline constexpr std::size_t kMsgHeaderLen = 4;

// 线上布局: salt(16) | 覆盖流 (消息体 | pad | mac/tag).
// 除 salt 外整段都被 HKDF(PSK, salt) 派生的覆盖流异或, pad 与 tag 不再是可见
// 明文; sizes 仍在 [kHsMinLen, kHsMaxLen] 内随机.
inline constexpr std::size_t kInitBodyLen =
    kMsgHeaderLen + 4 + kInitTsLen + kPubLen + kSessionOptLen;  // 60
inline constexpr std::size_t kRespBodyLen =
    kMsgHeaderLen + kPubLen + kSessionOptLen;                           // 48
inline constexpr std::size_t kFinishBodyLen = kMsgHeaderLen + kTagLen;  // 20

// salt + 消息体 (被 mac1 覆盖的最小核心前缀)
inline constexpr std::size_t kInitPrefixLen = kSaltLen + kInitBodyLen;  // 76
// 以下三个常量现在是**最小核心长度**, 线上帧还会带随机 pad.
inline constexpr std::size_t kInitLen = kInitPrefixLen + kTagLen;       // 92
inline constexpr std::size_t kRespPrefixLen = kSaltLen + kRespBodyLen;  // 64
inline constexpr std::size_t kRespLen = kRespPrefixLen + kTagLen;       // 80
inline constexpr std::size_t kFinishLen = kFinishBodyLen;               // 20

// 覆盖/解覆盖 (异或对称). 调用方保证帧至少 16 + 16 字节; [0,16) 的 salt
// 不动, 其余全部与 HKDF(PSK, salt) 派生的流异或. INIT/RESP 在算 mac/tag
// 之前必须先用它解出明文; mac/tag 本身也被同一条流盖住.
bool cover_frame(const Psk& psk, std::span<std::uint8_t> frame);

struct InitMsg {
  std::uint32_t peer_id = 0;
  // 发起方生成这一帧时的单调时钟读数 (纳秒). 响应方不做跨机或对墙钟的比较:
  // 同一对端连线期间, 只接受严格大于已见最大值的 INIT (见 InitReplayGuard).
  // 相同帧的重传由 Handshake 直接用缓存的 RESP 应答, 不走这里.
  std::uint64_t timestamp_ns = 0;
  PubKey e_i{};
  std::array<std::uint8_t, kSaltLen> salt_i{};
  // 不透明的会话选项. 握手层不解释, 只保证它进了 mac1 与转录哈希 —
  // 所以它既不可被中间人改, 也不会因为"忘了认证"变成一条旁路.
  std::array<std::uint8_t, kSessionOptLen> opts{};
};

struct RespMsg {
  PubKey e_r{};
  std::array<std::uint8_t, kSaltLen> salt_r{};
  // 响应方回显的**实际生效值**. 发起方以它为准, 而不是以自己请求的为准:
  // 服务端可能因为上限把某一项夹小, 观望的只有回显这一条路.
  std::array<std::uint8_t, kSessionOptLen> opts{};
};

// encode_init / encode_resp 产出**未覆盖的前缀** (salt + 消息体 + 随机 pad),
// 长度落在 [kHsMinLen-16, kHsMaxLen-16]; 调用方在末尾追加 16 字节 mac1/tag,
// 再用 cover_frame 把 salt 之后整段盖住. decode_* 接受**已解覆盖**的整帧.
bool encode_init(const InitMsg& m, std::vector<std::uint8_t>* out);
bool decode_init(std::span<const std::uint8_t> in, InitMsg* out);
// 用 PSK 对 INIT 前缀 (salt + 消息体 + pad) 计算 16 字节 mac1.
bool compute_init_mac1(const Psk& psk,
                       std::span<const std::uint8_t> init_prefix,
                       std::span<std::uint8_t, kTagLen> out);
bool encode_resp(const RespMsg& m, std::vector<std::uint8_t>* out);
bool decode_resp(std::span<const std::uint8_t> in, RespMsg* out);
// FINISH 的掩码密钥来自会话密钥 kc_init, 而不是公开的转录哈希 th:
// th 在线上可被被动观察者完整还原, 用它派生掩码等于没掩码.
// FINISH 整帧 (header | tag | pad) 都落在掩码里, pad 不参与认证.
bool encode_finish(std::span<const std::uint8_t> tag, const Key& mask_key,
                   std::span<const std::uint8_t> transcript,
                   std::vector<std::uint8_t>* out);
bool decode_finish(std::span<const std::uint8_t> in, const Key& mask_key,
                   std::span<const std::uint8_t> transcript,
                   std::span<std::uint8_t, kTagLen> tag);

// 报文头校验: 版本, 类型, 保留位. 任何一项不符都在碰曲线之前就返回.
bool check_header(std::span<const std::uint8_t> in, std::uint8_t type);

// 四把密钥都从同一个 (salt = PSK, ikm = dh || th) 出发, 只是 info 不同.
// HKDF 保证不同 info 的输出互相独立, 所以四把密钥不需要额外隔离.
struct KeySchedule {
  Key c2s{};      // 发起方 → 响应方
  Key s2c{};      // 响应方 → 发起方
  Key kc_init{};  // tag_i
  Key kc_resp{};  // tag_r
};

// 原地擦除整套会话密钥. 不能把成员拷贝到局部数组再擦局部: 被擦的若是副本,
// 原成员里的密钥会一直留到对象析构或内存复用.
void wipe_key_schedule(KeySchedule* keys);

// th 必须已经包含双方全部临时公钥 — 少了任何一个, 就给了"未知密钥共享"攻击
// 把对端的临时公钥换成自己的空间.
bool derive_keys(const Psk& psk, std::span<const std::uint8_t> dh,
                 std::span<const std::uint8_t> th, KeySchedule* out);

// 响应方对 INIT 重放的单向门: ga/5 起 INIT 带发起方单调时钟读数, 同一连线
// 期间只接受严格大于已见最大值的 INIT, 旧 INIT 静默丢弃 (Step::kReplay),
// 不碰曲线也不动状态; 完全相同的重传由 Handshake 用缓存 RESP 应答.
// 只比同一发起方先后两帧, 不要求时钟同步; 作用域是一条连线 (serve_one_client
// 的生命周期). 完整理由见 docs/DESIGN.md 的"INIT 单调时间戳防重放"一节.
class InitReplayGuard {
 public:
  // 首次接受任意值 (含 0, 兼容单测默认时间戳); 之后必须严格大于高水位.
  bool accept(std::uint64_t timestamp_ns) {
    if (seen_ && timestamp_ns <= high_) {
      return false;
    }
    high_ = timestamp_ns;
    seen_ = true;
    return true;
  }
  bool seen() const { return seen_; }
  std::uint64_t high_water() const { return high_; }

 private:
  std::uint64_t high_ = 0;
  bool seen_ = false;
};

}  // namespace ga::crypto
