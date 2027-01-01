#pragma once

#include <poll.h>
#include <sys/types.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <vector>

#include "util/task.h"

// 控制面最小事件循环: 单线程, 复用 poll, 支持 fd/定时等待与取消令牌.
//
// 这里只给控制面 (建链/重连/解析/空闲等待) 用, 每包热路径仍然由现有同步
// 状态机和 poll 循环驱动. 一次 run() 只驱动一个根 Task, 顺序流程写成
// 线性代码即可; 不引入并行任务调度. 边界与理由见 docs/DESIGN.md.
namespace ga::util {

enum class WaitStatus {
  kReady,      // 至少一个 fd 可读/可写 (或出错), 调用方检查 revents
  kTimeout,    // 到达绝对死线
  kCancelled,  // 取消令牌触发或事件循环已脱离
};

inline constexpr std::int64_t kNoDeadlineNs =
    std::numeric_limits<std::int64_t>::max();

class CancelSource;

class CancelToken {
 public:
  CancelToken() = default;
  CancelToken(const CancelToken&) = default;
  CancelToken& operator=(const CancelToken&) = default;
  CancelToken(CancelToken&&) noexcept = default;
  CancelToken& operator=(CancelToken&&) noexcept = default;
  bool cancelled() const {
    return flag_ != nullptr && flag_->load(std::memory_order_acquire);
  }

 private:
  explicit CancelToken(std::shared_ptr<std::atomic<bool>> flag)
      : flag_(std::move(flag)) {}

  std::shared_ptr<std::atomic<bool>> flag_;
  friend class CancelSource;
};

// 一次性取消源; copy 出来的 token 共享状态, 源销毁后 token 仍安全.
class CancelSource {
 public:
  CancelSource() : flag_(std::make_shared<std::atomic<bool>>(false)) {}
  CancelSource(const CancelSource&) = delete;
  CancelSource& operator=(const CancelSource&) = delete;

  CancelToken token() const { return CancelToken{flag_}; }
  bool cancelled() const { return flag_->load(std::memory_order_acquire); }
  void cancel() { flag_->store(true, std::memory_order_release); }

 private:
  std::shared_ptr<std::atomic<bool>> flag_;
};

class ControlLoop {
 public:
  ControlLoop() = default;
  // 未完成的等待被摘链 (不恢复协程): 之后销毁 Task/awaiter 不会回访本对象.
  ~ControlLoop();
  ControlLoop(const ControlLoop&) = delete;
  ControlLoop& operator=(const ControlLoop&) = delete;

  // 驱动一个根协程到完成并取回结果; 异常原样重抛.
  template <class T>
  T run(Task<T> task) {
    task.resume();
    while (!task.done()) {
      step();
    }
    return task.take();
  }

  // 等待 fds 中任意一个就绪, 或到 deadline_ns 超时, 或令牌取消.
  // fds 的 revents 在返回时已填好; 未就绪/取消时为 0.
  Task<WaitStatus> await_poll(std::vector<pollfd>* fds,
                              std::int64_t deadline_ns,
                              CancelToken cancel = {});
  Task<WaitStatus> await_events(int fd, short events, std::int64_t deadline_ns,
                                CancelToken cancel = {});
  Task<WaitStatus> await_readable(int fd, std::int64_t deadline_ns,
                                  CancelToken cancel = {});
  Task<WaitStatus> await_writable(int fd, std::int64_t deadline_ns,
                                  CancelToken cancel = {});
  // 到 deadline_ns 返回 true; 被取消返回 false.
  Task<bool> await_timer(std::int64_t deadline_ns, CancelToken cancel = {});
  Task<bool> sleep_ms(int ms, CancelToken cancel = {});

  // 仅单测/诊断用.
  std::size_t waiter_count() const { return waiters_.size(); }

 private:
  struct Waiter {
    std::vector<pollfd> fds;
    std::vector<pollfd>* user = nullptr;
    std::int64_t deadline_ns = kNoDeadlineNs;
    CancelToken cancel;
    std::coroutine_handle<> handle;
    WaitStatus status = WaitStatus::kTimeout;
    ControlLoop* loop = nullptr;
    bool ready = false;
  };

  class PollAwaiter {
   public:
    PollAwaiter(ControlLoop* loop, std::vector<pollfd>* fds,
                std::int64_t deadline_ns, CancelToken cancel);
    ~PollAwaiter();
    PollAwaiter(const PollAwaiter&) = delete;
    PollAwaiter& operator=(const PollAwaiter&) = delete;

    bool await_ready() const noexcept { return false; }
    bool await_suspend(std::coroutine_handle<> handle);
    WaitStatus await_resume() const noexcept { return waiter_.status; }

   private:
    Waiter waiter_;
  };

  void add_waiter(Waiter* waiter);
  void remove_waiter(Waiter* waiter);
  void step();
  int next_timeout_ms(std::int64_t now_ns) const;
  void finish_waiters(const std::vector<Waiter*>& completed);

  std::vector<Waiter*> waiters_;
};

}  // namespace ga::util
