#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <span>
#include <vector>

#include "crypto/session.h"

namespace ga::crypto {

// 一条隧道上的多代会话.
//
// 为什么需要"多代"而不是"改 Session 内部的密钥": 外层掩码键, 记录层计数器,
// 重放窗口, 块窗口全部挂在 Session 上. 就地换密钥意味着计数器归零 — 而计数器
// 是 nonce 的一半, 归零就是 nonce 复用. 更麻烦的是重放窗口: 换密钥后窗口还留着
// 旧编号, 对端新代的低编号会被当成"过旧的重放"静默丢掉. 把每一代做成一个独立
// 的 Session 对象, 这三件事都不必再想: 新代从 0 数起, 旧代原样保留.
//
// 三个位置:
//   cur     当前主用 (收 + 发).
//   staged  已拿到密钥, 但还没被对端的第一帧确认. 收到它的包即提升.
//   retired 被替换下来的旧代. 只收不发, 保留 kRetireNs — 对端在切换瞬间
//           还在路上的帧必须还能解开, 否则一次 rekey 就是一小段黑洞.
//
// 提升只发生在**收到 staged 上的第一帧**时, 而不是"我们发完 FINISH 就切".
// 那一帧是唯一能证明对端也已经算出同一套密钥的证据; 提前切发送方向会把所有
// 在途帧封在新密钥下, 而对端可能根本没收到 FINISH.
class SessionSet {
 public:
  // 旧代保留多久. 它要覆盖"对端切换前的最后一帧还在途中"的窗口: 一个 RTT
  // 的量级, 再给足抖动与重排余量.
  static constexpr std::int64_t kRetireNs = 10'000'000'000;

  SessionSet() = default;
  ~SessionSet();
  SessionSet(const SessionSet&) = delete;
  SessionSet& operator=(const SessionSet&) = delete;

  // 首次握手完成: 直接成为当前代.
  void adopt(std::unique_ptr<Session> s);
  // rekey 拿到新密钥: 放进 staged, 等对端第一帧确认.
  void stage(std::unique_ptr<Session> s);
  // 确认超时 / 握手失败: 丢弃尚未确认的新代, 当前代不受影响.
  void drop_staged();

  bool has_current() const { return cur_ != nullptr; }
  bool has_staged() const { return staged_ != nullptr; }
  Session* current() const { return cur_.get(); }
  Session* staged() const { return staged_.get(); }

  // 按 cur -> staged -> retired 顺序试解外层头.
  // hit 返回命中的那一代, 调用方必须用它做 open_record / open_block.
  // 这里刻意**不**在 unwrap 里提升 staged: 外层头只是流密码掩码, 没有 AEAD
  // 认证 (任意 >20 字节垃圾包有 1/256 概率撞成合法 shard 外层头). 只有确认
  // 认证通过之后, 调用方才能显式调用 promote_if_staged(hit, now_ns).
  // count_miss: 全部失败时是否记一次外层头错误. 主循环在"可能会交给握手"
  // 的路径上传 false, 由调用方在所有候选都排除了之后再记, 否则每帧 rekey
  // 握手都会被算成掩码损坏.
  bool unwrap(std::span<const std::uint8_t> dg, OuterHeader* out,
              std::span<const std::uint8_t>* body, std::int64_t now_ns,
              Session** hit, bool count_miss = false);

  // 把一次外层头失败记到当前代上.
  void note_outer_bad();

  // 仅当 auth_sess 正是 staged 那一代 (且调用方已通过它的 AEAD 认证) 时才
  // 淘汰 cur 并提升 staged. 返回 true 表示本次确实发生了换代, 主循环应立即
  // 成对切换发送/接收层到 current().
  bool promote_if_staged(const Session* auth_sess, std::int64_t now_ns);

  // 回收过期旧代. busy 返回 true 的代仍被块层槽位引用, 顺延到下一轮.
  void expire(std::int64_t now_ns,
              const std::function<bool(const Session*)>& busy);

  // 面板口径: 跨代累计. 只看当前代的话, 每次 rekey 都会把外层头错误归零,
  // 面板会周期性地"自己变干净".
  std::uint64_t rx_outer_bad() const;
  std::uint64_t tx_outer_pad() const;

 private:
  struct Retired {
    std::unique_ptr<Session> s;
    std::int64_t expire_ns = 0;
  };

  void retire(std::unique_ptr<Session> s, std::int64_t now_ns);

  // 最多留两代旧会话. 再多也没有意义: 块的槽位只在 reassembly_ns (几十毫秒)
  // 内引用某一代, 而 rekey 最快 1s 一次 — 第三代之前的会话不可能还有在途帧.
  static constexpr std::size_t kMaxRetired = 2;

  std::unique_ptr<Session> cur_;
  std::unique_ptr<Session> staged_;
  std::vector<Retired> retired_;
};

}  // namespace ga::crypto
