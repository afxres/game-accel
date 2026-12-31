#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>

#include "crypto/session.h"
#include "fec/block_codec.h"
#include "fec/shard.h"
#include "wire/block_link.h"

// 会话级的 FEC 参数协商.
//
// 为什么需要协商, 而不是两端各配一份: 块层的参数 (k, 片长, 类别) 每片都带,
// 两端不一致时接收侧会把整块判成"参数自相矛盾"而丢掉 — 不报错, 只是丢包.
// 而"两端配置必须一样"这件事只能靠人记, 记漏一次就是一次线上故障. 让它进
// 握手, 不一致就变成一次握手失败, 而且失败原因写着是哪一项.
//
// 谁是决策者: **客户端**. 服务端是纯跟随者 — 它没有业务形态的信息 (是游戏
// 包还是大文件), 而 k 与片长恰恰由业务形态决定. 服务端只做两件事: 校验
// (非法就拒绝整条会话) 和夹住超出硬上限的值 (回显实际生效值).
namespace ga::wire {

// 单片下限. 再小就是把 12 字节的包切成 n 片几字节的片 — 片头比载荷还贵.
inline constexpr std::size_t kFecMinShardMax = 64;
// 交织深度的上限. 每加一层就多等一个块的时间, 8 已经是"延迟换抗突发"的
// 边界, 再大就只是在拿玩家的手感补链路的洞.
inline constexpr std::uint8_t kFecMaxInterleave = 8;
// 关键类相邻校验片间隔的上限 (毫秒). m 最多 3, 20ms 已经是 60ms 额外恢复
// 延迟; 再大就不是"略微增加延迟"而是把首片丢失变成一次卡顿.
inline constexpr std::uint8_t kFecMaxCritGapMs = 20;

struct FecParams {
  bool enabled = false;
  // TCP 流代理能力位. 两端都开才会使用记录层流帧; 它不影响 FEC 参数, 只是
  // 复用同一个定长会话选项块 (flag bit1), 让能力不匹配在握手阶段显式失败.
  bool tcp = false;
  // 本会话中继/业务流量策略: critical/stream 或 adaptive (adaptive=2
  // 是会话级模式, 不上线, 片头仍只写 stream/critical 两类).
  std::uint8_t cls = fec::kClassStream;
  // 连续流的每块数据片数; 关键类固定用 k=1 (整块就是一份副本).
  std::uint8_t k = 6;
  // **最大**校验片数. 实际 m 由发送侧的控制环在 0..max_m 之间给: 低丢包时
  // m=0 就是直通, 丢包升高才逐级加副本.
  std::uint8_t max_m = kCriticalMaxParity;
  std::size_t shard_max = 1200;
  // 交织上限 1..8. >1 表示允许自适应交织 (实际深度 1..min(上限,3));
  // 1 = 关闭.
  std::uint8_t interleave = 1;
  std::uint16_t fb_ms = 200;
  // 目标残损失效率, 单位百万分之一. 1000 = 0.1%.
  std::uint16_t target_ppm = 8000;
  // 关键类相邻校验片的发送间隔 (毫秒). 0 = 一起发; 1 = 每份副本晚 1ms.
  std::uint8_t crit_gap_ms = 1;
};

inline constexpr std::size_t kFecParamsLen = 12;

// 定长编码. 解码是严格的: 长度/标志位/类别任一不符即拒.
void encode_fec_params(const FecParams& p,
                       std::array<std::uint8_t, kFecParamsLen>* out);
bool decode_fec_params(std::span<const std::uint8_t> in, FecParams* out);

struct FecDecision {
  bool ok = false;
  // 实际生效值. ok 时由服务端回显给对方, 发起方以它为准.
  FecParams effective{};
  std::string error;  // ok=false 时指到具体哪一项
  std::string note;   // 被夹住时记一句, 两端都会打
};

// 服务端的裁决. 纯函数: 同一个请求必须给同一个回显 — 重传的 INIT 会重跑一次,
// 两次结果不同会让发起方拿一个服务端并不认的选项集开始发包.
//
// 两类处理刻意不同:
// · 语法/范围错 (k=0, fb_ms=0, 未知类别) → 拒绝整条会话. 那种配置下跑起来
//   只会静默降级, 不如现在就说清楚.
// · 超出硬上限 (片长超过线缆单包, 关键类 m>3, 流类 m>k/2) → 夹住并回显.
//   这些是"请求合理但超了物理上限", 拒绝会把一条本来能用的隧道挡在门外.
FecDecision decide_fec_params(const FecParams& req);

// 服务端会话选项裁决: 解码 + decide_fec_params + tcp 能力检查, 并把结果
// 编成握手回显. 纯函数, 不碰会话状态; 调用方据此更新自己的 fec/tcp 状态.
struct ServerOptsDecision {
  bool ok = false;
  std::array<std::uint8_t, ga::crypto::kSessionOptLen> reply{};
  std::string error;
  std::string note;
  FecParams effective{};
  bool tcp = false;
};

ServerOptsDecision evaluate_server_session_opts(
    const std::array<std::uint8_t, ga::crypto::kSessionOptLen>& req,
    bool server_has_tcp);

// rekey 不重新协商 FEC: 新代沿用当前块层的全部参数, 所以 12 字节会话选项必须
// 全零. 响应方用 accept_zero_session_opts 拒绝非零 INIT, 发起方用
// session_opts_all_zero 判断服务端回显. 规则只写在 wire 这一处, 两端不会
// 一边松一边紧.
bool session_opts_all_zero(
    const std::array<std::uint8_t, ga::crypto::kSessionOptLen>& opts);
ga::crypto::OptsDecision accept_zero_session_opts(
    const std::array<std::uint8_t, ga::crypto::kSessionOptLen>& req);

}  // namespace ga::wire
