#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "crypto/handshake.h"
#include "crypto/keys.h"
#include "crypto/record.h"

namespace ga::crypto {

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
  // 生产调用方 (main 的首次握手与 rekey) 必须传严格递增的值.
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

// 已建立的记录层. 挥手之后才开始存在, 握手中不存在.
//
// 它同时只认一个方向的重放窗口 — 我们只接收对方发出的帧, 发送方向由对方检查.
class Session {
 public:
  struct Stats {
    std::uint64_t tx_records = 0;
    std::uint64_t tx_payload = 0;
    std::uint64_t tx_wire = 0;
    std::uint64_t rx_records = 0;
    std::uint64_t rx_payload = 0;
    std::uint64_t rx_wire = 0;
    std::uint64_t rx_replay = 0;
    std::uint64_t rx_auth_fail = 0;
    std::uint64_t rx_malformed = 0;
    // 外层头解不开 / 结构不合法 (seed 被改, kind 未知, len 与总长不符, 控制帧
    // pad 越界). 它必须独立计数: 这些包根本到不了 AEAD, 混进 rx_auth_fail 会
    // 让"有人在改外层头"和"密钥不匹配"看起来一模一样.
    std::uint64_t rx_outer_bad = 0;
    // 控制帧追加的匿名 pad 字节数. >0 说明形状伪装在工作.
    std::uint64_t tx_outer_pad = 0;
  };

  // 单帧明文上限. 刻意贴着 MTU 而不是 64KiB: 允许大帧的那一刻起, 就有人会写
  // 一个 60KB 的帧, 然后在内核里被分片, 被重排, 被丢弃, 而症状看起来像丢包.
  static constexpr std::size_t kMaxPlainLen = 1400;

  Session(Role local_role, const KeySchedule& keys);
  ~Session();
  Session(const Session&) = delete;
  Session& operator=(const Session&) = delete;

  bool seal(std::span<const std::uint8_t> plain,
            std::vector<std::uint8_t>* out);
  // 指定帧类型的记录. 类型字节在 AAD 里, 所以"把控制帧冒充成数据帧"在线上
  // 是不可能的 — 接收方看到的就是发送方写进去的那个值, 改不了.
  bool seal_as(std::uint8_t type, std::span<const std::uint8_t> plain,
               std::vector<std::uint8_t>* out);
  // 定长填充帧. 长度不泄漏, 内容不交付.
  bool seal_pad(std::size_t plain_len, std::vector<std::uint8_t>* out);

  // 解密一帧. out_type 返回帧类型 (数据 / 填充), 由调用方决定要不要交付.
  bool open(std::span<const std::uint8_t> record, std::vector<uint8_t>* plain,
            std::uint8_t* out_type = nullptr);

  // 拆外层头: 只做 mask, 结构校验与 len/pad 校验, 不碰重放窗口.
  // body 指向真正要送 AEAD 的字节 (record: len 字节, shard: 20 之后的全部).
  bool unwrap(std::span<const std::uint8_t> dg, OuterHeader* out,
              std::span<const std::uint8_t>* body);
  // 静默版本: 失败不计入 rx_outer_bad. 多代会话集合要拿每个在世的会话试解
  // 同一个包 — 旧代解不开新代的包是**正常**的, 记进掩码错误会把"真有人在改
  // 外层头"淹没在每条 GOP 的噪声里. 只有全部代都失败时才由集合统一记一次.
  bool unwrap_silent(std::span<const std::uint8_t> dg, OuterHeader* out,
                     std::span<const std::uint8_t>* body);
  // 在 unwrap 之后再过重放窗口 + AEAD. dg 用于 AAD (前 20 字节).
  bool open_record(const OuterHeader& h, std::span<const std::uint8_t> dg,
                   std::span<const std::uint8_t> body,
                   std::vector<std::uint8_t>* plain, std::uint8_t* out_type);
  // 给片组外层头: inner 是 fec::write_shard_header 产出的 11 字节.
  bool seal_shard_header(std::span<const std::uint8_t> inner,
                         std::span<std::uint8_t, kOuterHdrLen> out);
  // 主循环收到 kind=shard 但本端没开 FEC 时, 把这块算作外层头失败.
  void note_outer_bad() { stats_.rx_outer_bad += 1; }

  // ── 块模式 ───────────────────────────────────────────────────────────
  // 一次 AEAD 覆盖整块, 明文由调用方补零到"k 片 × 片长 − 16"字节, 输出
  // 恰好 k 片 × 片长. tag 因此摊薄成 16/k, 头也只剩片头那 10 字节.
  //
  // nonce 直接是块号 — 所以块号是密码学参数, 不是编号习惯. 三条纪律:
  // · 同一密钥下块号绝不重复 (本次连接内单调递增);
  // · 绝不持久化 (重启 = 新 salt = 新密钥, 从根上没有"上次的块号"这回事);
  // · 逼近 2^32 时宁可停摆也不回绕 — 回绕等于 nonce 复用, ChaCha20-Poly1305
  // 的 nonce 复用不是"变弱", 是两份明文一起被还原出来.
  bool seal_block(std::uint32_t block_id, std::span<const std::uint8_t> aad,
                  std::span<const std::uint8_t> padded_plain,
                  std::uint8_t* dst);
  bool open_block(std::uint32_t block_id, std::span<const std::uint8_t> aad,
                  std::span<const std::uint8_t> sealed, std::uint8_t* dst);
  // 只读查块重放窗口, 不推进窗口. BlockReceiver 在为新 block_id 建槽之前
  // 先查它, 拦住宽限期过期后的历史单片重放 (k>1 的单片永远到不了 open_block).
  bool allows_block(std::uint32_t block_id) const;

  Role role() const { return role_; }
  std::uint64_t tx_counter() const { return tx_counter_; }
  const Stats& stats() const { return stats_; }

 private:
  const Key& tx_key() const {
    return role_ == Role::kInitiator ? keys_.c2s : keys_.s2c;
  }
  const Key& rx_key() const {
    return role_ == Role::kInitiator ? keys_.s2c : keys_.c2s;
  }

  bool seal_with_type(std::span<const std::uint8_t> plain, std::uint8_t type,
                      std::vector<std::uint8_t>* out);
  bool unwrap_impl(std::span<const std::uint8_t> dg, OuterHeader* out,
                   std::span<const std::uint8_t>* body, bool count_fail);
  // 用 seed 与方向外键生成 12 字节掩码. 外键在构造时派生一次, 绝不在热路径
  // 上调用 HKDF (keys.cpp 的 hkdf 每次都要 EVP_KDF_fetch, 3–5µs/次).
  bool mask12(const Key& key, std::span<const std::uint8_t, kOuterSeedLen> seed,
              std::array<std::uint8_t, kOuterMaskedLen>* out) const;
  // 一次取一池公开随机字节, 分给记录 seed / 控制填充 / 片头 seed. 它们会
  // 原样上线, 不是密钥; 但 seed 决定 mask12 的 ChaCha20 nonce, 每条记录
  // 必须互不相同, 所以这里只减少 RAND_bytes 的调用次数, 不退化成固定值.
  bool take_random(std::uint8_t* dst, std::size_t len);

  Role role_;
  KeySchedule keys_{};
  Key outer_tx_{};
  Key outer_rx_{};
  bool outer_ready_ = false;
  std::uint64_t tx_counter_ = 0;
  static constexpr std::size_t kRandPoolBytes = 1024;
  std::array<std::uint8_t, kRandPoolBytes> rand_pool_{};
  std::size_t rand_pool_pos_ = kRandPoolBytes;
  ReplayWindow window_{};
  // 块模式单独一套窗口: 记录模式和块模式可能在同一进程里并存 (握手期用记录,
  // 稳态用块), 共用一套 8192 位窗口会让两边的编号互相挤占 —
  // 那不是"宽松一点", 而是把真包挤成"过旧"丢掉.
  ReplayWindow block_window_{};
  std::uint32_t tx_block_last_ = 0;
  bool tx_block_any_ = false;
  Stats stats_{};
};

}  // namespace ga::crypto
