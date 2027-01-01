#include "util/control_loop.h"

#include <algorithm>
#include <cerrno>
#include <stdexcept>

#include "util/clock.h"

namespace ga::util {

namespace {
// 与主循环 kMaxIdleWaitMs 同口径: 没有更早死线时也周期性醒来, 让取消令牌
// 与外部停止条件在有限时间内被看到, 不把 poll 钉死在长超时上.
constexpr int kControlPollCapMs = 250;
}  // namespace

ControlLoop::~ControlLoop() {
  // 摘链而不是恢复: 循环先于挂起的 Task 销毁时, awaiter 析构只看到 loop
  // 为空, 不会回访已经释放的 this.
  for (Waiter* w : waiters_) {
    w->loop = nullptr;
  }
  waiters_.clear();
}

void ControlLoop::add_waiter(Waiter* waiter) {
  waiter->loop = this;
  waiters_.push_back(waiter);
}

void ControlLoop::remove_waiter(Waiter* waiter) {
  const auto it = std::find(waiters_.begin(), waiters_.end(), waiter);
  if (it != waiters_.end()) {
    waiters_.erase(it);
  }
  waiter->loop = nullptr;
}

ControlLoop::PollAwaiter::PollAwaiter(ControlLoop* loop,
                                      std::vector<pollfd>* fds,
                                      std::int64_t deadline_ns,
                                      CancelToken cancel) {
  waiter_.loop = loop;
  waiter_.user = fds;
  waiter_.deadline_ns = deadline_ns;
  waiter_.cancel = std::move(cancel);
  if (fds != nullptr) {
    waiter_.fds.reserve(fds->size());
    for (pollfd& p : *fds) {
      p.revents = 0;
      waiter_.fds.push_back(pollfd{p.fd, p.events, 0});
    }
  }
}

ControlLoop::PollAwaiter::~PollAwaiter() {
  if (waiter_.loop != nullptr) {
    waiter_.loop->remove_waiter(&waiter_);
  }
}

bool ControlLoop::PollAwaiter::await_suspend(std::coroutine_handle<> handle) {
  waiter_.handle = handle;
  if (waiter_.cancel.cancelled()) {
    waiter_.status = WaitStatus::kCancelled;
    return false;
  }
  if (waiter_.deadline_ns != kNoDeadlineNs &&
      steady_ns() >= waiter_.deadline_ns) {
    waiter_.status = WaitStatus::kTimeout;
    return false;
  }
  if (waiter_.loop == nullptr) {
    waiter_.status = WaitStatus::kCancelled;
    return false;
  }
  waiter_.loop->add_waiter(&waiter_);
  return true;
}

int ControlLoop::next_timeout_ms(std::int64_t now_ns) const {
  std::int64_t earliest = kNoDeadlineNs;
  for (const Waiter* w : waiters_) {
    if (w->deadline_ns < earliest) {
      earliest = w->deadline_ns;
    }
  }
  if (earliest == kNoDeadlineNs) {
    return kControlPollCapMs;
  }
  if (earliest <= now_ns) {
    return 0;
  }
  // 先夹上限再向上取整: deadline 接近 INT64_MAX 时 delta + 999999 会溢出.
  constexpr std::int64_t kCapNs =
      static_cast<std::int64_t>(kControlPollCapMs) * 1'000'000LL;
  const std::int64_t delta_ns = earliest - now_ns;
  if (delta_ns >= kCapNs) {
    return kControlPollCapMs;
  }
  return static_cast<int>((delta_ns + 999'999) / 1'000'000);
}

void ControlLoop::finish_waiters(const std::vector<Waiter*>& completed) {
  std::vector<std::coroutine_handle<>> handles;
  handles.reserve(completed.size());
  for (Waiter* w : completed) {
    remove_waiter(w);
    handles.push_back(w->handle);
  }
  for (std::coroutine_handle<> h : handles) {
    if (h != nullptr && !h.done()) {
      h.resume();
    }
  }
}

void ControlLoop::step() {
  if (waiters_.empty()) {
    throw std::logic_error("control loop has no pending waiters");
  }

  std::vector<Waiter*> completed;
  for (Waiter* w : waiters_) {
    if (w->cancel.cancelled()) {
      w->status = WaitStatus::kCancelled;
      completed.push_back(w);
    }
  }
  if (!completed.empty()) {
    finish_waiters(completed);
    return;
  }

  std::vector<pollfd> poll_fds;
  std::vector<Waiter*> owners;
  std::vector<std::size_t> slots;
  for (Waiter* w : waiters_) {
    w->ready = false;
    for (std::size_t i = 0; i < w->fds.size(); ++i) {
      w->fds[i].revents = 0;
      poll_fds.push_back(pollfd{w->fds[i].fd, w->fds[i].events, 0});
      owners.push_back(w);
      slots.push_back(i);
    }
  }

  const std::int64_t now_before = steady_ns();
  const int timeout_ms = next_timeout_ms(now_before);
  const int rc = ::poll(poll_fds.empty() ? nullptr : poll_fds.data(),
                        static_cast<nfds_t>(poll_fds.size()), timeout_ms);
  if (rc < 0 && errno == EINTR) {
    return;
  }
  if (rc < 0) {
    completed.clear();
    for (Waiter* w : waiters_) {
      w->status = WaitStatus::kCancelled;
      completed.push_back(w);
    }
    finish_waiters(completed);
    return;
  }

  for (std::size_t k = 0; k < poll_fds.size(); ++k) {
    if (poll_fds[k].revents == 0) {
      continue;
    }
    Waiter* w = owners[k];
    const std::size_t slot = slots[k];
    w->fds[slot].revents = poll_fds[k].revents;
    if (w->user != nullptr && slot < w->user->size()) {
      (*w->user)[slot].revents = poll_fds[k].revents;
    }
    w->ready = true;
  }

  const std::int64_t now_after = steady_ns();
  completed.clear();
  for (Waiter* w : waiters_) {
    if (w->ready) {
      w->status = WaitStatus::kReady;
      completed.push_back(w);
    } else if (w->cancel.cancelled()) {
      w->status = WaitStatus::kCancelled;
      completed.push_back(w);
    } else if (w->deadline_ns != kNoDeadlineNs && now_after >= w->deadline_ns) {
      w->status = WaitStatus::kTimeout;
      completed.push_back(w);
    }
  }
  if (!completed.empty()) {
    finish_waiters(completed);
  }
}

Task<WaitStatus> ControlLoop::await_poll(std::vector<pollfd>* fds,
                                         std::int64_t deadline_ns,
                                         CancelToken cancel) {
  co_return co_await PollAwaiter(this, fds, deadline_ns, std::move(cancel));
}

Task<WaitStatus> ControlLoop::await_events(int fd, short events,
                                           std::int64_t deadline_ns,
                                           CancelToken cancel) {
  std::vector<pollfd> fds;
  if (fd >= 0) {
    fds.push_back(pollfd{fd, events, 0});
  }
  co_return co_await await_poll(&fds, deadline_ns, std::move(cancel));
}

Task<WaitStatus> ControlLoop::await_readable(int fd, std::int64_t deadline_ns,
                                             CancelToken cancel) {
  co_return co_await await_events(fd, POLLIN, deadline_ns, std::move(cancel));
}

Task<WaitStatus> ControlLoop::await_writable(int fd, std::int64_t deadline_ns,
                                             CancelToken cancel) {
  co_return co_await await_events(fd, POLLOUT, deadline_ns, std::move(cancel));
}

Task<bool> ControlLoop::await_timer(std::int64_t deadline_ns,
                                    CancelToken cancel) {
  std::vector<pollfd> fds;
  const WaitStatus status =
      co_await await_poll(&fds, deadline_ns, std::move(cancel));
  co_return status == WaitStatus::kTimeout;
}

Task<bool> ControlLoop::sleep_ms(int ms, CancelToken cancel) {
  if (cancel.cancelled()) {
    co_return false;
  }
  if (ms <= 0) {
    co_return true;
  }
  const std::int64_t deadline =
      steady_ns() + static_cast<std::int64_t>(ms) * 1'000'000LL;
  co_return co_await await_timer(deadline, std::move(cancel));
}

}  // namespace ga::util
