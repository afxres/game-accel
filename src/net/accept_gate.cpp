#include "net/accept_gate.h"

namespace ga::net {
namespace {

std::string peer_ip_of(const std::string& peer) {
  const auto pos = peer.rfind(':');
  return pos == std::string::npos ? peer : peer.substr(0, pos);
}

}  // namespace

AcceptGate::AcceptGate(int num_workers)
    : slots_(static_cast<std::size_t>(num_workers)) {}

bool AcceptGate::claim(const std::string& peer, int wid, std::int64_t now_ns) {
  std::lock_guard<std::mutex> lk(mu_);
  const auto idx = static_cast<std::size_t>(wid);
  if (idx >= slots_.size()) {
    return false;
  }
  auto it = owners_.find(peer);
  int replacing_wid = -1;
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
        replacing_wid = old_wid;
      }
    }
  }

  // 按源 IP 的未认证并发上限. 只数未认证且未被顶掉的别的槽位: 已认证的
  // 真实会话不占额度, 同一次请求换 worker 顶掉的旧槽也不占.
  const std::string ip = peer_ip_of(peer);
  std::size_t pending_same_ip = 0;
  for (std::size_t j = 0; j < slots_.size(); ++j) {
    if (j == idx || static_cast<int>(j) == replacing_wid) {
      continue;
    }
    const Slot& s = slots_[j];
    if (s.in_use && !s.authenticated && !s.aborted && s.ip == ip) {
      ++pending_same_ip;
    }
  }
  if (pending_same_ip >= kMaxPendingPerIp) {
    return false;
  }

  if (it != owners_.end()) {
    if (replacing_wid >= 0) {
      slots_[static_cast<std::size_t>(replacing_wid)].aborted = true;
    }
    it->second = wid;
  } else {
    owners_.emplace(peer, wid);
  }
  slots_[idx] = Slot{true, false, now_ns, false, ip};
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
