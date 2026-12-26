#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

// 记录层: 帧格式, nonce 推导, 重放窗口.
//
// 这一层不认识握手, 也不认识 FEC. 它只回答"一段不透明字节怎么变成线上的一帧"
// 和"这一帧该不该被采信". FEC 将来切的是本层输出的整块字节 — 包括头 — 所以
// 切块逻辑不需要知道任何密码学.
namespace ga::crypto {

// 帧类型. 刻意只有两种, 且都不影响密钥选择: 多一种"密钥按类型分"的设计, 就多
// 一个能把两条路径搞混的机会.
inline constexpr std::uint8_t kRecordData = 1;
// 纯填充帧: 能通过认证, 但不交付. 唯一用途是抹掉长度特征.
inline constexpr std::uint8_t kRecordPad = 2;
// 控制帧: 内容是接收侧观测 (见 wire/feedback.h). 走记录层而不是块层,
// 是因为反馈的价值全在"及时"上 — 让它先攒 12ms 的块, 等于把控制环的
// 采样周期和块延迟绑在一起, 而这两者本该无关.
inline constexpr std::uint8_t kRecordFeedback = 3;
// 探活控制帧. PING 带本地纳秒时间戳, PONG 原样回带: 一条"发出→对端认证过→
// 回来"的完整往返, 既是存活证据也是线缆级 RTT. 4 在历史上被片的明文首字节
// 占用, ga/3 起片头整体进了掩码, 但内层仍保留 0x04 作为额外校验, 所以记录层
// 编号继续避开 4.
inline constexpr std::uint8_t kRecordPing = 5;
inline constexpr std::uint8_t kRecordPong = 6;
// TCP 流代理帧. 明文是 proxy/tcp_protocol.h 的定长小帧; 直接走记录层,
// 不经过 FEC 块层 (TCP 自己有重传, 再套一层块恢复只会增加延迟与冗余).
inline constexpr std::uint8_t kRecordStream = 7;

// 外层头 (记录帧与片共用):
// seed[8] | masked[12]
// masked = (kind[1] | inner[11]) XOR ChaCha20(outer_dir_key, iv=0^4 | seed |
// 0^4)
//
// seed 每包随机, mask 因此每包不同 — 被动观察者看不到 kind, 也看不到记录层
// 的 type/len/counter 或片头的 0x04/cls/block_id/.... 它只藏形状, 不提供机密性:
// 密钥从会话密钥派生, 但 ChaCha20 是流密码, 掩码可被持有密钥者还原; 价值上限
// 就是"提高单包规则的匹配门槛", 不是抗流量分析.
inline constexpr std::size_t kOuterSeedLen = 8;
inline constexpr std::size_t kOuterMaskedLen = 12;
inline constexpr std::size_t kOuterHdrLen = kOuterSeedLen + kOuterMaskedLen;

inline constexpr std::uint8_t kOuterKindRecord = 1;
inline constexpr std::uint8_t kOuterKindShard = 2;

// 记录层内层 11 字节: type(1) | len(2, 大端, 含 tag) | counter(8, 大端).
// flags 删掉了: 它从上线起就恒为 0, 一个恒 0 的字段只是给掩码后的明文多一个
// 可预测字节. type 字节本身还有 7..15 的保留空间.
inline constexpr std::size_t kRecordInnerLen = 11;

// 片内层 11 字节与 fec::kShardHeaderLen 相同 (含首字节 0x04). 掩码之后它不再
// 是分流依据, 只是解掩码后的内层校验.
inline constexpr std::size_t kOuterShardHdrLen = 11;

// 控制帧 (FEEDBACK/PING/PONG) 的线上总长区间. pad 追加在 tag 之后, 不被认证,
// 只用来把"固定 80 / 66 字节"这个特征抹掉: FEEDBACK 是 20 B 外层头 + 44 B 载荷
// + 16 B tag = 80 B, PING/PONG 是 20 + 30 + 16 = 66 B, 填充后落在 [80,127].
// 数据帧与填充帧不允许 pad.
inline constexpr std::size_t kControlWireMin = 80;
inline constexpr std::size_t kControlWireMax = 127;

struct OuterHeader {
  std::uint8_t kind = 0;
  // kind == kOuterKindRecord 时有效.
  std::uint8_t type = 0;
  std::uint16_t len = 0;  // body 的字节数, 含 tag
  std::uint64_t counter = 0;
  // kind == kOuterKindShard 时是解掩码后的 11 字节片头原样.
  std::array<std::uint8_t, kOuterShardHdrLen> shard{};
};

// nonce = 4 字节 0 || 8 字节小端计数器.
//
// 为什么不用随机 nonce: 计数器保证零重复, 随机 nonce 只保证"大概率"不重复.
// ChaCha20-Poly1305 的 96 位 nonce 在随机模式下生日界是 2^32 帧 — 按 1000 pps
// 算是 50 天. 这个时间尺度对本项目来说是"下个月".
void make_nonce(std::uint64_t counter, std::array<std::uint8_t, 12>* out);

// 8192 位滑动窗口, WireGuard 同款尺寸.
//
// 它拒绝的是"重放", 不是"重排". 隧道里跑 UDP, 乱序是常态; 窗口太小会把正常
// 乱序当成重放丢掉, 症状表现为"偶发丢包"— 那种 bug 极难归因.
class ReplayWindow {
 public:
  // 两段式: 先 allows 再 commit. 原因是顺序不能反 — 若在解密成功之前就推进
  // 窗口, 一个伪造的高计数器包就能把窗口推到前面, 之后所有真包都算"过旧"而被
  // 丢掉. 这是拒绝服务, 不是"轻微不精确".
  bool allows(std::uint64_t counter) const;
  void commit(std::uint64_t counter);
  void reset();

  std::uint64_t highest() const { return highest_; }
  bool seen_any() const { return any_; }

 private:
  static constexpr std::size_t kBits = 8192;
  static constexpr std::size_t kWords = kBits / 64;

  std::array<std::uint64_t, kWords> bits_{};
  std::uint64_t highest_ = 0;
  bool any_ = false;
};

}  // namespace ga::crypto
