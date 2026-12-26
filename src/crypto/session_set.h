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
// 就地换密钥会让计数器归零 (nonce 复用), 重放窗口也会把新代低编号当"过旧"
// 丢掉, 所以每一代是独立的 Session 对象:
//   cur     当前主用 (收 + 发).
//   staged  已拿到密钥, 等对端第一帧确认; 收到即提升.
//   retired 被替换的旧代, 只收不发, 保留 kRetireNs.
// 提升判据是"收到 staged 上的第一帧"而不是"发完 FINISH 就切". 完整理由与
// 协议流程见 docs/DESIGN.md 的"已做: 无缝 rekey"一节.
class SessionSet {
 public:
  // 旧代保留多久. 它要覆盖"对端切换前的最后一帧还在途中"的窗口: 一个 RTT
  // 的量级, 再给足抖动与重排余量.
  static constexpr std::int64_t kRetireNs = 10'000'000'000;

  SessionSet() = default;
  ~SessionSet();
  SessionSet(const SessionSet&) = delete;
  SessionSet& operator=(const SessionSet&) = delete;

  // 丢弃当前/暂存/旧代. 重连时复用对象, 等价于新建一个空集合.
  void reset();
  // 首次握手完成: 直接成为当前代.
  void adopt(std::unique_ptr<Session> s);
  // rekey 拿到新密钥: 放进 staged, 等对端第一帧确认.
  void stage(std::unique_ptr<Session> s);
  // 确认超时 / 握手失败: 丢弃尚未确认的新代, 当前代不受影响.
  void drop_staged();

  // 仅单测使用.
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
