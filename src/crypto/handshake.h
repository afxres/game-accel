#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <span>
#include <string>
#include <utility>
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

// ga/7 的块反馈带按类划分的发送与结算边界, 报文长度与 ga/6 不同.
inline constexpr std::uint8_t kHandshakeVersion = 7;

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

enum class Role : std::uint8_t { kInitiator = 0, kResponder = 1 };

// 响应方对会话选项的裁决. 选项的含义在 wire/ 层 (FEC 参数), crypto/ 只负责把
// 请求交给调用方, 再把它给出的回显搬进 RESP. 拒绝时 error 必须指出是哪一项 —
// "握手失败"这种文案在这里等于没说: 唯一的修复动作是改客户端的参数.
struct OptsDecision {
  bool ok = false;
  std::array<std::uint8_t, kSessionOptLen> reply{};
  std::string error;
};
using OptsNegotiator = std::function<OptsDecision(
    const std::array<std::uint8_t, kSessionOptLen>&)>;

// 一帧的结果. 四种状态而不是 bool, 是因为"丢弃"和"认证失败"必须分开处理:
// kIgnored — 不是给我们的 (版本不符, 长度不对, 状态不对), 或密钥确认 tag
// 校验不匹配. 静默丢弃即可: 端口扫描, 别的协议, 上一个会话的残包, 被篡改的
// RESP/FINISH 都会天天发生. 单包失败绝不能终止握手 (否则一个包就能打断
// 握手或 rekey), 合法帧重传还能继续.
// kReplay — 响应方收到一个 mac1 合法但时间戳不新于已接受值的 INIT (旧的
// 重放). 它确实来自持有 PSK 的一端, 只是过时了: 状态不变, 不回包, 不碰
// 曲线, 也不该被当成垃圾或致命错误; 主循环据此不把它计入外层头错误.
// kFatal — 协议状态已无法继续 (会话选项被拒绝, 内部密码学调用失败等).
// 必须销毁这次握手并记一笔; 单包认证失败不走这里.
// kOk — 处理完成.
enum class Step : std::uint8_t { kIgnored, kReplay, kOk, kFatal };

// 一次握手的全状态. 它不持有任何套接字, 也不知道对端地址: 地址属于"传输",
// 那是上一层的事. 这样它可以被单测直接驱动, 而不需要一个网络.
class Handshake {
 public:
  enum class State : std::uint8_t {
    kIdle,
    kWaitResp,
    kWaitFinish,
    kDone,
    kFailed,
  };

  Handshake(Role role, const Psk& psk, std::uint32_t local_id = 0,
            std::array<std::uint8_t, kSessionOptLen> local_opts = {});
  ~Handshake();
  Handshake(const Handshake&) = delete;
  Handshake& operator=(const Handshake&) = delete;

  // 响应方专用: 收到 INIT 时用它裁决选项. 必须在 feed() 之前设置; 没设置时
  // 原样回显请求 — 那只用于测试, 服务端不设它就是一处配置遗漏.
  void set_negotiator(OptsNegotiator fn) { negotiator_ = std::move(fn); }

  // 响应方专用: 共享的 INIT 重放门. 指向的对象必须活得比本次握手久 —
  // 首次握手的 pending 与之后每轮 rekey 的响应方共用同一个门, 否则重放
  // 上一轮 (甚至首次) 的 INIT 会被新对象当成新的. 没设置时不查重放
  // (单测里的裸握手), 生产响应方必须设置.
  void set_init_replay_guard(InitReplayGuard* guard) { init_guard_ = guard; }

  // 发起方专用: 产出 INIT. 响应方调用返回 false.
  // timestamp_ns 是写进 INIT 体的单调时钟读数 (纳秒): 响应方按它拒收重放
  // 的旧 INIT, 所以同一发起方每发一个不同的 INIT (重连, 新一轮 rekey) 都要
  // 比上一个更大. 相同的 INIT 重传不重新调用本函数. 默认 0 仅给单测用 —
  // 生产调用方 (tunnel/client.cpp 的首次握手与 rekey) 必须传严格递增的值.
  bool begin(std::vector<std::uint8_t>* out, std::uint64_t timestamp_ns = 0);

  // 吃进一帧. reply 会在需要回包时被填入 RESP 或 FINISH.
  Step feed(std::span<const std::uint8_t> in, std::vector<std::uint8_t>* reply);

  State state() const { return state_; }
  bool done() const { return state_ == State::kDone; }
  bool failed() const { return state_ == State::kFailed; }
  Role role() const { return role_; }
  std::uint32_t remote_id() const { return remote_id_; }
  const KeySchedule& keys() const { return keys_; }
  const char* error() const { return error_; }
  // 密钥确认 (tag_r / tag_i) 校验失败的次数. 失败现在只返回 kIgnored 并
  // 保留握手状态, 调用方据此打一行日志; 握手对象每个只报第一次, 重放/篡改
  // 洪泛不会把日志刷满, 也不会把进行中的握手或 rekey 打掉.
  std::uint64_t key_confirm_failures() const { return key_confirm_failures_; }
  // 对端携带的会话选项. 发起方在收到 RESP 后拿到的是服务端回显的生效值;
  // 响应方在成功解出 INIT 后拿到的是请求原文.
  const std::array<std::uint8_t, kSessionOptLen>& peer_opts() const {
    return peer_opts_;
  }

  // 会话密钥已经被 Session 拿走之后调用: 把 PSK, 临时私钥与已派生的会话
  // 密钥从内存里原地擦掉.
  void wipe();

 private:
  Step on_init(std::span<const std::uint8_t> in,
               std::vector<std::uint8_t>* reply);
  Step on_resp(std::span<const std::uint8_t> in,
               std::vector<std::uint8_t>* reply);
  Step on_finish(std::span<const std::uint8_t> in);

  Role role_;
  Psk psk_{};
  std::uint32_t local_id_ = 0;
  std::uint32_t remote_id_ = 0;
  State state_ = State::kIdle;
  EphemeralDh dh_{};
  KeySchedule keys_{};
  const char* error_ = "";
  std::uint64_t key_confirm_failures_ = 0;
  // 拒绝原因要动态拼 (指出是哪一项), 而 error_ 是 const char*, 所以文本存在
  // 这里, error_ 指过来. 成员的生命周期覆盖整个握手, 指针因此稳定.
  std::string err_storage_;

  // 会话选项: 本端请求 / 对端携带 (发起方拿到的是回显的生效值).
  std::array<std::uint8_t, kSessionOptLen> local_opts_{};
  std::array<std::uint8_t, kSessionOptLen> peer_opts_{};
  OptsNegotiator negotiator_;
  // 响应方的 INIT 重放门 (可为空: 未设置时不查, 只用于单测).
  InitReplayGuard* init_guard_ = nullptr;

  // 转录: INIT 线上字节 (已覆盖), RESP 全帧 (含 tag). 两段都留, 是因为
  // tag_i 要覆盖到 RESP. th3_ 是响应方在发 RESP 前算好的 FINISH 转录哈希,
  // 避免把已覆盖的 RESP 重新解开.
  std::vector<std::uint8_t> init_bytes_;
  std::vector<std::uint8_t> resp_bytes_;
  Hash th3_{};
};

}  // namespace ga::crypto
