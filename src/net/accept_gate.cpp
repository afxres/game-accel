#include "net/accept_gate.h"

namespace ga::net {

AcceptGate::AcceptGate(int num_workers)
    : slots_(static_cast<std::size_t>(num_workers)) {}

bool AcceptGate::claim(const std::string& peer, int wid, std::int64_t now_ns) {
  std::lock_guard<std::mutex> lk(mu_);
  const auto idx = static_cast<std::size_t>(wid);
  if (idx >= slots_.size()) {
    return false;
  }
  const auto it = owners_.find(peer);
  if (it != owners_.end()) {
    const int old_wid = it->second;
    if (old_wid != wid) {
      const auto old_idx = static_cast<std::size_t>(old_wid);
      if (old_idx < slots_.size() && slots_[old_idx].in_use) {
        const Slot& old = slots_[old_idx];
        const std::int64_t grace_ns =
            old.authenticated ? kPreemptAuthGraceNs : kPreemptUnauthGraceNs;
        if (now_ns - old.last_auth_ns < grace_ns) {
          return false;
        }
        slots_[old_idx].aborted = true;
      }
    }
    it->second = wid;
  } else {
    owners_.emplace(peer, wid);
  }
  slots_[idx] = Slot{true, false, now_ns, false};
  return true;
}

void AcceptGate::mark_auth(int wid, std::int64_t now_ns) {
  std::lock_guard<std::mutex> lk(mu_);
  const auto idx = static_cast<std::size_t>(wid);
  if (idx < slots_.size() && slots_[idx].in_use) {
    slots_[idx].authenticated = true;
    slots_[idx].last_auth_ns = now_ns;
  }
}

bool AcceptGate::is_aborted(int wid) const {
  std::lock_guard<std::mutex> lk(mu_);
  const auto idx = static_cast<std::size_t>(wid);
  return idx < slots_.size() && slots_[idx].aborted;
}

void AcceptGate::release(int wid) {
  std::lock_guard<std::mutex> lk(mu_);
  for (auto it = owners_.begin(); it != owners_.end();) {
    if (it->second == wid) {
      it = owners_.erase(it);
    } else {
      ++it;
    }
  }
  const auto idx = static_cast<std::size_t>(wid);
  if (idx < slots_.size()) {
    slots_[idx] = Slot{};
  }
}

}  // namespace ga::net
