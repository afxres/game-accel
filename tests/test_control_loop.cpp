#include <poll.h>
#include <unistd.h>

#include <chrono>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <thread>
#include <utility>
#include <vector>

#include "doctest.h"
#include "util/clock.h"
#include "util/control_loop.h"
#include "util/task.h"

using ga::util::CancelSource;
using ga::util::CancelToken;
using ga::util::ControlLoop;
using ga::util::kNoDeadlineNs;
using ga::util::Task;
using ga::util::WaitStatus;

namespace {

int64_t now_ns() { return ga::util::steady_ns(); }

Task<int> immediate_value() { co_return 7; }

Task<void> bump_counter(int* counter) {
  ++*counter;
  co_return;
}

Task<int> delayed_add(ControlLoop& loop, int value, int ms) {
  const bool ok = co_await loop.sleep_ms(ms);
  if (!ok) {
    co_return -1;
  }
  co_return value + 1;
}

Task<int> nested_call(ControlLoop& loop) {
  const int value = co_await delayed_add(loop, 41, 5);
  co_return value;
}

Task<void> throw_async() {
  throw std::runtime_error("boom");
  co_return;
}

Task<bool> sleep_and_measure(ControlLoop& loop, int ms, int64_t* start_ns,
                             int64_t* end_ns) {
  *start_ns = now_ns();
  const bool ok = co_await loop.sleep_ms(ms);
  *end_ns = now_ns();
  co_return ok;
}

Task<bool> sleep_cancelable(ControlLoop& loop, int ms, CancelToken token) {
  co_return co_await loop.sleep_ms(ms, std::move(token));
}

Task<WaitStatus> wait_pipe(ControlLoop& loop, std::vector<pollfd>* fds,
                           int64_t deadline_ns, CancelToken cancel = {}) {
  co_return co_await loop.await_poll(fds, deadline_ns, std::move(cancel));
}

Task<WaitStatus> wait_fd_forever(ControlLoop& loop, int fd) {
  std::vector<pollfd> fds;
  fds.push_back(pollfd{fd, POLLIN, 0});
  co_return co_await loop.await_poll(&fds, kNoDeadlineNs);
}

Task<WaitStatus> wait_readable(ControlLoop& loop, int fd, int64_t deadline_ns) {
  co_return co_await loop.await_readable(fd, deadline_ns);
}

Task<WaitStatus> wait_writable(ControlLoop& loop, int fd, int64_t deadline_ns) {
  co_return co_await loop.await_writable(fd, deadline_ns);
}

Task<void> long_sleep(ControlLoop& loop) {
  (void)co_await loop.sleep_ms(10000);
  co_return;
}

}  // namespace

TEST_SUITE("control_loop") {
  TEST_CASE("Task 同步返回与嵌套 co_await") {
    ControlLoop loop;
    CHECK(loop.run(immediate_value()) == 7);
    int counter = 0;
    loop.run(bump_counter(&counter));
    CHECK(counter == 1);
    CHECK(loop.run(nested_call(loop)) == 42);
    CHECK(loop.waiter_count() == 0);
  }

  TEST_CASE("Task 异常沿 co_await 链传播") {
    ControlLoop loop;
    CHECK_THROWS_AS(loop.run(throw_async()), std::runtime_error);
    CHECK(loop.waiter_count() == 0);
  }

  TEST_CASE("sleep_ms 按死线唤醒, 不会提前返回") {
    ControlLoop loop;
    int64_t start = 0;
    int64_t end = 0;
    const bool ok = loop.run(sleep_and_measure(loop, 30, &start, &end));
    CHECK(ok);
    const double elapsed_ms =
        static_cast<double>(end - start) / 1'000'000.0;
    CHECK(elapsed_ms >= 28.0);
    CHECK(elapsed_ms < 500.0);
  }

  TEST_CASE("已过期的死线立即超时") {
    ControlLoop loop;
    std::vector<pollfd> fds;
    const WaitStatus status = loop.run(
        wait_pipe(loop, &fds, now_ns() - 1'000'000));
    CHECK(status == WaitStatus::kTimeout);
  }

  TEST_CASE("fd 就绪时返回 kReady 并回填 revents") {
    int pipe_fds[2] = {-1, -1};
    REQUIRE(::pipe(pipe_fds) == 0);
    const char data = 'x';
    REQUIRE(::write(pipe_fds[1], &data, 1) == 1);

    ControlLoop loop;
    std::vector<pollfd> fds;
    fds.push_back(pollfd{pipe_fds[0], POLLIN, 0});
    const WaitStatus status = loop.run(
        wait_pipe(loop, &fds, now_ns() + 1'000'000'000LL));
    CHECK(status == WaitStatus::kReady);
    REQUIRE(fds.size() == 1);
    CHECK((fds[0].revents & POLLIN) != 0);
    ::close(pipe_fds[0]);
    ::close(pipe_fds[1]);
  }

  TEST_CASE("await_readable / await_writable 包装返回就绪") {
    int pipe_fds[2] = {-1, -1};
    REQUIRE(::pipe(pipe_fds) == 0);
    const char data = 'z';
    REQUIRE(::write(pipe_fds[1], &data, 1) == 1);
    ControlLoop loop;
    const int64_t deadline = now_ns() + 1'000'000'000LL;
    CHECK(loop.run(wait_readable(loop, pipe_fds[0], deadline)) ==
          WaitStatus::kReady);
    CHECK(loop.run(wait_writable(loop, pipe_fds[1], deadline)) ==
          WaitStatus::kReady);
    ::close(pipe_fds[0]);
    ::close(pipe_fds[1]);
  }

  TEST_CASE("等待中的 fd 由另一线程写入后唤醒") {
    int pipe_fds[2] = {-1, -1};
    REQUIRE(::pipe(pipe_fds) == 0);
    std::thread writer([&pipe_fds]() {
      std::this_thread::sleep_for(std::chrono::milliseconds(20));
      const char data = 'y';
      const ssize_t n = ::write(pipe_fds[1], &data, 1);
      (void)n;
    });
    ControlLoop loop;
    std::vector<pollfd> fds;
    fds.push_back(pollfd{pipe_fds[0], POLLIN, 0});
    const int64_t start = now_ns();
    const WaitStatus status =
        loop.run(wait_pipe(loop, &fds, now_ns() + 1'000'000'000LL));
    const int64_t elapsed = now_ns() - start;
    writer.join();
    CHECK(status == WaitStatus::kReady);
    CHECK((fds[0].revents & POLLIN) != 0);
    CHECK(elapsed >= 10'000'000);
    ::close(pipe_fds[0]);
    ::close(pipe_fds[1]);
  }

  TEST_CASE("无事件时到死线返回 kTimeout") {
    int pipe_fds[2] = {-1, -1};
    REQUIRE(::pipe(pipe_fds) == 0);
    ControlLoop loop;
    std::vector<pollfd> fds;
    fds.push_back(pollfd{pipe_fds[0], POLLIN, 0});
    const int64_t start = now_ns();
    const WaitStatus status =
        loop.run(wait_pipe(loop, &fds, start + 30'000'000LL));
    const int64_t elapsed = now_ns() - start;
    CHECK(status == WaitStatus::kTimeout);
    CHECK(fds[0].revents == 0);
    CHECK(elapsed >= 28'000'000);
    ::close(pipe_fds[0]);
    ::close(pipe_fds[1]);
  }

  TEST_CASE("取消令牌: 预先取消立即返回 kCancelled") {
    CancelSource source;
    CHECK_FALSE(source.cancelled());
    CancelToken token = source.token();
    source.cancel();
    CHECK(source.cancelled());
    CHECK(token.cancelled());

    int pipe_fds[2] = {-1, -1};
    REQUIRE(::pipe(pipe_fds) == 0);
    ControlLoop loop;
    std::vector<pollfd> fds;
    fds.push_back(pollfd{pipe_fds[0], POLLIN, 0});
    const int64_t start = now_ns();
    const WaitStatus status = loop.run(wait_pipe(
        loop, &fds, kNoDeadlineNs, token));
    const int64_t elapsed = now_ns() - start;
    CHECK(status == WaitStatus::kCancelled);
    CHECK(elapsed < 20'000'000);
    ::close(pipe_fds[0]);
    ::close(pipe_fds[1]);
  }

  TEST_CASE("取消令牌: 等待中被取消, 不等到死线") {
    ControlLoop loop;
    CancelSource source;
    CancelToken token = source.token();
    std::thread canceller([&source]() {
      std::this_thread::sleep_for(std::chrono::milliseconds(20));
      source.cancel();
    });
    const int64_t start = now_ns();
    const bool ok =
        loop.run(sleep_cancelable(loop, 2000, token));
    const int64_t elapsed = now_ns() - start;
    canceller.join();
    CHECK_FALSE(ok);
    CHECK(elapsed >= 15'000'000);
    CHECK(elapsed < 1'000'000'000LL);
  }

  TEST_CASE("token 持有共享状态, CancelSource 销毁后仍有效") {
    CancelToken token;
    {
      CancelSource source;
      token = source.token();
      CHECK_FALSE(token.cancelled());
      source.cancel();
    }
    CHECK(token.cancelled());
  }

  TEST_CASE("销毁挂起的 Task 会摘掉定时等待") {
    ControlLoop loop;
    {
      Task<void> task = long_sleep(loop);
      task.resume();
      CHECK_FALSE(task.done());
      CHECK(loop.waiter_count() == 1);
    }
    CHECK(loop.waiter_count() == 0);
  }

  TEST_CASE("销毁挂起的 Task 会摘掉 fd 等待") {
    int pipe_fds[2] = {-1, -1};
    REQUIRE(::pipe(pipe_fds) == 0);
    ControlLoop loop;
    {
      Task<WaitStatus> task = wait_fd_forever(loop, pipe_fds[0]);
      task.resume();
      CHECK_FALSE(task.done());
      CHECK(loop.waiter_count() == 1);
    }
    CHECK(loop.waiter_count() == 0);
    ::close(pipe_fds[0]);
    ::close(pipe_fds[1]);
  }

  TEST_CASE("事件循环先于挂起 Task 销毁时析构安全") {
    auto loop = std::make_unique<ControlLoop>();
    Task<void> task = long_sleep(*loop);
    task.resume();
    CHECK(loop->waiter_count() == 1);
    loop.reset();
    CHECK_FALSE(task.done());
  }
}
