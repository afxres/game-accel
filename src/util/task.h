#pragma once

#include <coroutine>
#include <exception>
#include <optional>
#include <utility>

// 最小无栈协程任务类型, 只用于控制面 (建链/重连/解析/等待).
// 数据面每包路径禁止使用 co_await: 协程帧分配与调度开销在热路径上是负收益,
// 且会破坏同步状态机的时序与缓冲区别名假设. 边界见 docs/DESIGN.md.
namespace ga::util {

template <class T>
class Task {
 public:
  struct promise_type;
  using handle_type = std::coroutine_handle<promise_type>;

  Task() noexcept = default;
  explicit Task(handle_type h) noexcept : handle_(h) {}

  ~Task() {
    if (handle_ != nullptr) {
      handle_.destroy();
    }
  }

  Task(const Task&) = delete;
  Task& operator=(const Task&) = delete;

  Task(Task&& other) noexcept
      : handle_(std::exchange(other.handle_, nullptr)) {}

  Task& operator=(Task&& other) noexcept {
    if (this != &other) {
      if (handle_ != nullptr) {
        handle_.destroy();
      }
      handle_ = std::exchange(other.handle_, nullptr);
    }
    return *this;
  }

  // 仅根任务由事件循环驱动; 局部子任务通过 co_await 启动 (见 awaiter).
  void resume() {
    if (handle_ != nullptr && !handle_.done()) {
      handle_.resume();
    }
  }
  bool done() const { return handle_ == nullptr || handle_.done(); }

  T take() {
    auto& p = handle_.promise();
    if (p.exception != nullptr) {
      std::rethrow_exception(p.exception);
    }
    return std::move(*p.value);
  }

  struct awaiter {
    handle_type h;
    bool await_ready() const noexcept { return false; }
    std::coroutine_handle<> await_suspend(
        std::coroutine_handle<> continuation) const noexcept {
      h.promise().continuation = continuation;
      // 对称转移直接启动子协程, 避免递归 resume 打栈.
      return h;
    }
    T await_resume() const {
      auto& p = h.promise();
      if (p.exception != nullptr) {
        std::rethrow_exception(p.exception);
      }
      return std::move(*p.value);
    }
  };

  awaiter operator co_await() && noexcept { return awaiter{handle_}; }
  awaiter operator co_await() & noexcept { return awaiter{handle_}; }

  struct promise_type {
    std::optional<T> value;
    std::exception_ptr exception;
    std::coroutine_handle<> continuation = nullptr;

    Task get_return_object() noexcept {
      return Task{handle_type::from_promise(*this)};
    }
    std::suspend_always initial_suspend() noexcept { return {}; }
    void unhandled_exception() noexcept {
      exception = std::current_exception();
    }

    struct final_awaiter {
      bool await_ready() const noexcept { return false; }
      std::coroutine_handle<> await_suspend(handle_type h) const noexcept {
        const std::coroutine_handle<> continuation = h.promise().continuation;
        return continuation != nullptr ? continuation : std::noop_coroutine();
      }
      void await_resume() const noexcept {}
    };
    final_awaiter final_suspend() noexcept { return {}; }

    template <class U>
    void return_value(U&& v) {
      value.emplace(std::forward<U>(v));
    }
  };

 private:
  handle_type handle_{};
};

template <>
class Task<void> {
 public:
  struct promise_type;
  using handle_type = std::coroutine_handle<promise_type>;

  Task() noexcept = default;
  explicit Task(handle_type h) noexcept : handle_(h) {}

  ~Task() {
    if (handle_ != nullptr) {
      handle_.destroy();
    }
  }

  Task(const Task&) = delete;
  Task& operator=(const Task&) = delete;

  Task(Task&& other) noexcept
      : handle_(std::exchange(other.handle_, nullptr)) {}

  Task& operator=(Task&& other) noexcept {
    if (this != &other) {
      if (handle_ != nullptr) {
        handle_.destroy();
      }
      handle_ = std::exchange(other.handle_, nullptr);
    }
    return *this;
  }

  void resume() {
    if (handle_ != nullptr && !handle_.done()) {
      handle_.resume();
    }
  }
  bool done() const { return handle_ == nullptr || handle_.done(); }

  void take() {
    auto& p = handle_.promise();
    if (p.exception != nullptr) {
      std::rethrow_exception(p.exception);
    }
  }

  struct awaiter {
    handle_type h;
    bool await_ready() const noexcept { return false; }
    std::coroutine_handle<> await_suspend(
        std::coroutine_handle<> continuation) const noexcept {
      h.promise().continuation = continuation;
      return h;
    }
    void await_resume() const {
      auto& p = h.promise();
      if (p.exception != nullptr) {
        std::rethrow_exception(p.exception);
      }
    }
  };

  awaiter operator co_await() && noexcept { return awaiter{handle_}; }
  awaiter operator co_await() & noexcept { return awaiter{handle_}; }

  struct promise_type {
    std::exception_ptr exception;
    std::coroutine_handle<> continuation = nullptr;

    Task get_return_object() noexcept {
      return Task{handle_type::from_promise(*this)};
    }
    std::suspend_always initial_suspend() noexcept { return {}; }
    void unhandled_exception() noexcept {
      exception = std::current_exception();
    }

    struct final_awaiter {
      bool await_ready() const noexcept { return false; }
      std::coroutine_handle<> await_suspend(handle_type h) const noexcept {
        const std::coroutine_handle<> continuation = h.promise().continuation;
        return continuation != nullptr ? continuation : std::noop_coroutine();
      }
      void await_resume() const noexcept {}
    };
    final_awaiter final_suspend() noexcept { return {}; }
    void return_void() noexcept {}
  };

 private:
  handle_type handle_{};
};

}  // namespace ga::util
