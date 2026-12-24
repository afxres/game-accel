#include "crypto/session_set.h"

#include <utility>

namespace ga::crypto {

SessionSet::~SessionSet() = default;

void SessionSet::reset() {
  cur_.reset();
  staged_.reset();
  retired_.clear();
}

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
}

void SessionSet::stage(std::unique_ptr<Session> s) { staged_ = std::move(s); }

void SessionSet::drop_staged() { staged_.reset(); }

bool SessionSet::unwrap(std::span<const std::uint8_t> dg, OuterHeader* out,
                        std::span<const std::uint8_t>* body,
                        std::int64_t now_ns, Session** hit, bool count_miss) {
  (void)now_ns;
  if (hit != nullptr) {
    *hit = nullptr;
  }
  // 顺序不能换: 当前代最可能命中. staged 命中时不在这里提升, 因为外层头
  // 解掩码不做 AEAD 认证; 调用方必须先完成 open_record / open_block 再调
  // promote_if_staged().
  if (cur_ != nullptr && cur_->unwrap_silent(dg, out, body)) {
    if (hit != nullptr) {
      *hit = cur_.get();
    }
    return true;
  }
  if (staged_ != nullptr && staged_->unwrap_silent(dg, out, body)) {
    if (hit != nullptr) {
      *hit = staged_.get();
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

bool SessionSet::promote_if_staged(const Session* auth_sess,
                                   std::int64_t now_ns) {
  if (auth_sess == nullptr || staged_ == nullptr ||
      staged_.get() != auth_sess) {
    return false;
  }
  // 对端的新代帧已经通过 AEAD 认证, 现在才淘汰旧代并切换发送方向.
  if (cur_ != nullptr) {
    retire(std::move(cur_), now_ns);
  }
  cur_ = std::move(staged_);
  return true;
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
