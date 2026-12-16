#include "crypto/record.h"

namespace ga::crypto {
namespace {

constexpr std::size_t kWords = 8192 / 64;
// 位下标 0 代表 highest, 下标越大越旧. 窗口前移时整块左移.
void shift_up(std::array<std::uint64_t, kWords>& bits, std::uint64_t n) {
  if (n >= 8192) {
    bits.fill(0);
    return;
  }
  const std::size_t words = static_cast<std::size_t>(n / 64);
  const unsigned rest = static_cast<unsigned>(n % 64);
  if (words > 0) {
    for (std::size_t i = kWords; i-- > words;) {
      bits[i] = bits[i - words];
    }
    for (std::size_t i = 0; i < words; ++i) {
      bits[i] = 0;
    }
  }
  if (rest > 0) {
    for (std::size_t i = kWords; i-- > 1;) {
      bits[i] = (bits[i] << rest) | (bits[i - 1] >> (64 - rest));
    }
    bits[0] <<= rest;
  }
}

}  // namespace

void make_nonce(std::uint64_t counter, std::array<std::uint8_t, 12>* out) {
  (*out)[0] = 0;
  (*out)[1] = 0;
  (*out)[2] = 0;
  (*out)[3] = 0;
  for (int i = 0; i < 8; ++i) {
    (*out)[4 + static_cast<std::size_t>(i)] =
        static_cast<std::uint8_t>((counter >> (8 * i)) & 0xff);
  }
}

bool ReplayWindow::allows(std::uint64_t counter) const {
  if (!any_) {
    return true;
  }
  if (counter > highest_) {
    return true;
  }
  const std::uint64_t age = highest_ - counter;
  if (age >= kBits) {
    return false;  // 太旧: 无法区分"迟到"与"重放", 一律按重放处理
  }
  const std::size_t idx = static_cast<std::size_t>(age);
  return (bits_[idx / 64] & (std::uint64_t{1} << (idx % 64))) == 0;
}

void ReplayWindow::commit(std::uint64_t counter) {
  if (!any_) {
    any_ = true;
    highest_ = counter;
    bits_.fill(0);
    bits_[0] = 1;
    return;
  }
  if (counter > highest_) {
    shift_up(bits_, counter - highest_);
    highest_ = counter;
    bits_[0] |= 1;
    return;
  }
  const std::uint64_t age = highest_ - counter;
  if (age >= kBits) {
    return;
  }
  const std::size_t idx = static_cast<std::size_t>(age);
  bits_[idx / 64] |= std::uint64_t{1} << (idx % 64);
}

void ReplayWindow::reset() {
  bits_.fill(0);
  highest_ = 0;
  any_ = false;
}

}  // namespace ga::crypto
