#include "fec/block_codec.h"

#include <cstring>

#include "fec/gf256.h"

namespace ga::fec {

void encode(std::uint8_t k, std::uint8_t m, std::size_t s,
            const std::uint8_t* const* data, std::uint8_t* const* parity) {
  if (k == 0 || m == 0 || k > kMaxDataShards || (k + m) > kMaxTotalShards) {
    return;
  }
  std::uint8_t coef[kMaxDataShards];
  for (std::uint8_t i = 0; i < m; ++i) {
    gf_cauchy_row(i, k, m, coef);
    std::memset(parity[i], 0, s);
    for (std::uint8_t j = 0; j < k; ++j) {
      gf_mul_add(coef[j], data[j], parity[i], s);
    }
  }
}

bool reconstruct(std::uint8_t k, std::uint8_t m, std::size_t s,
                 const bool* present, const std::uint8_t* const* shards,
                 std::uint8_t* const* out) {
  if (k == 0 || k > kMaxDataShards || (k + m) > kMaxTotalShards) {
    return false;
  }
  if (s == 0) {
    return false;
  }

  // 取前 k 个可用片, 顺序无所谓 (MDS 保证任意 k 个都够).
  std::size_t idx[kMaxTotalShards];
  std::size_t got = 0;
  for (std::size_t i = 0; i < static_cast<std::size_t>(k) + m && got < k; ++i) {
    if (!present[i]) {
      continue;
    }
    if (shards[i] == nullptr) {
      return false;
    }
    idx[got++] = i;
  }
  if (got < k) {
    return false;
  }

  // 快路径: k 片正好全是数据片. 这一步省掉的不是几个乘法, 而是整个矩阵求逆 —
  // 而它恰好是"链路完全没丢"的情形, 也就是绝大多数时候.
  bool all_data = true;
  for (std::size_t r = 0; r < k; ++r) {
    if (idx[r] >= k) {
      all_data = false;
      break;
    }
  }
  if (all_data) {
    return true;
  }

  // A·x = y: A 的第 r 行描述"第 idx[r] 片是哪些数据片的线性组合".
  std::uint8_t mat[kMaxDataShards * kMaxDataShards];
  std::memset(mat, 0, sizeof(mat));
  std::uint8_t coef[kMaxDataShards];
  for (std::size_t r = 0; r < k; ++r) {
    const std::size_t si = idx[r];
    if (si < k) {
      mat[r * k + si] = 1;
    } else {
      gf_cauchy_row(static_cast<std::uint8_t>(si - k), k, m, coef);
      std::memcpy(mat + r * k, coef, k);
    }
  }
  if (!gf_invert(mat, k)) {
    return false;
  }

  for (std::size_t j = 0; j < k; ++j) {
    if (present[j]) {
      continue;  // 已经在 out[j] 里了
    }
    std::memset(out[j], 0, s);
    for (std::size_t r = 0; r < k; ++r) {
      gf_mul_add(mat[j * k + r], shards[idx[r]], out[j], s);
    }
  }
  return true;
}

}  // namespace ga::fec
