#include "crypto/session_set.h"

#include <utility>

namespace ga::crypto {

SessionSet::~SessionSet() = default;

void SessionSet::retire(std::unique_ptr<Session> s, std::int64_t now_ns) {
  if (s == nullptr) {
    return;
  }
  retired_.push_back(Retired{std::move(s), now_ns + kRetireNs});
  // 超过上限时丢最老的一代. 它至少已经活过 kMaxRetired 个 rekey 周期
  // (最快 1s), 而块槽位对某一代的引用窗口只有几十毫秒 — 不会有人还在用它.
  while (retired_.size() > kMaxRetired) {
    retired_.erase(retired_.begin());
  }
}

void SessionSet::adopt(std::unique_ptr<Session> s) {
  // 首次握手只发生一次. 真有人把它当 stage 用时, 丢掉旧代比保留"半个保护
  // 窗口"更安全: 旧代不会再被 unwrap 到, 留着只是一份没人释放的密钥.
  cur_ = std::move(s);
  promoted_ = false;
}

void SessionSet::stage(std::unique_ptr<Session> s) { staged_ = std::move(s); }

void SessionSet::drop_staged() { staged_.reset(); }

bool SessionSet::unwrap(std::span<const std::uint8_t> dg, OuterHeader* out,
                        std::span<const std::uint8_t>* body,
                        std::int64_t now_ns, Session** hit, bool count_miss) {
  if (hit != nullptr) {
    *hit = nullptr;
  }
  // 顺序不能换: 当前代最可能命中, 它也是唯一可以做密钥提升的入口.
  if (cur_ != nullptr && cur_->unwrap_silent(dg, out, body)) {
    if (hit != nullptr) {
      *hit = cur_.get();
    }
    return true;
  }
  if (staged_ != nullptr && staged_->unwrap_silent(dg, out, body)) {
    // 对端已经在用新代发东西了 — 这就是 FINISH 被收到 (或至少密钥确认过)
    // 的证据. 现在才切.
    Session* now_cur = staged_.get();
    if (cur_ != nullptr) {
      retire(std::move(cur_), now_ns);
    }
    cur_ = std::move(staged_);
    promoted_ = true;
    if (hit != nullptr) {
      *hit = now_cur;
    }
    return true;
  }
  for (auto& r : retired_) {
    if (r.s->unwrap_silent(dg, out, body)) {
      if (hit != nullptr) {
        *hit = r.s.get();
      }
      return true;
    }
  }
  if (count_miss) {
    note_outer_bad();
  }
  return false;
}

void SessionSet::note_outer_bad() {
  if (cur_ != nullptr) {
    cur_->note_outer_bad();
  }
}

void SessionSet::expire(std::int64_t now_ns,
                        const std::function<bool(const Session*)>& busy) {
  for (auto it = retired_.begin(); it != retired_.end();) {
    const bool held = busy && busy(it->s.get());
    if (now_ns >= it->expire_ns && !held) {
      it = retired_.erase(it);
    } else {
      ++it;
    }
  }
}

std::uint64_t SessionSet::rx_outer_bad() const {
  std::uint64_t n = 0;
  if (cur_ != nullptr) {
    n += cur_->stats().rx_outer_bad;
  }
  if (staged_ != nullptr) {
    n += staged_->stats().rx_outer_bad;
  }
  for (const auto& r : retired_) {
    n += r.s->stats().rx_outer_bad;
  }
  return n;
}

std::uint64_t SessionSet::tx_outer_pad() const {
  std::uint64_t n = 0;
  if (cur_ != nullptr) {
    n += cur_->stats().tx_outer_pad;
  }
  if (staged_ != nullptr) {
    n += staged_->stats().tx_outer_pad;
  }
  for (const auto& r : retired_) {
    n += r.s->stats().tx_outer_pad;
  }
  return n;
}

}  // namespace ga::crypto
