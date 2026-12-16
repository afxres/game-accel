#include "fec/gf256.h"

#include <cstring>

namespace ga::fec {
namespace {

GfTables build_tables() {
  GfTables t{};
  std::uint8_t v = 1;
  for (std::size_t i = 0; i < 255; ++i) {
    t.exp[i] = v;
    t.log[v] = static_cast<std::uint8_t>(i);
    // v *= 2, 模 0x11d. 写出来是三步, 因为 x^8 = x^4 + x^3 + x^2 + 1.
    const std::uint8_t hi = static_cast<std::uint8_t>(v & 0x80u);
    v = static_cast<std::uint8_t>(v << 1);
    if (hi != 0) {
      v = static_cast<std::uint8_t>(v ^ 0x1du);
    }
  }
  t.log[0] = 0;  // 无意义, 但保持确定值, 避免读到不确定的内存
  // 上半区复制, 让 log[a]+log[b] 的结果可以不过 255 取模.
  for (std::size_t i = 255; i < 512; ++i) {
    t.exp[i] = t.exp[i - 255];
  }
  return t;
}

}  // namespace

const GfTables& gf_tables() {
  static const GfTables t = build_tables();
  return t;
}

void gf_mul_add(std::uint8_t coef, const std::uint8_t* src, std::uint8_t* dst,
                std::size_t len) {
  if (coef == 0) {
    return;
  }
  if (coef == 1) {
    for (std::size_t i = 0; i < len; ++i) {
      dst[i] = static_cast<std::uint8_t>(dst[i] ^ src[i]);
    }
    return;
  }
  const GfTables& t = gf_tables();
  const std::size_t lc = t.log[coef];
  for (std::size_t i = 0; i < len; ++i) {
    const std::uint8_t s = src[i];
    if (s == 0) {
      continue;
    }
    dst[i] = static_cast<std::uint8_t>(
        dst[i] ^ t.exp[lc + static_cast<std::size_t>(t.log[s])]);
  }
}

void gf_cauchy_row(std::uint8_t row, std::uint8_t k, std::uint8_t m,
                   std::uint8_t* coef) {
  // x_row = row (校验行编号), y_j = m + j (数据列编号).
  // 两个集合 {0..m-1} 与 {m..m+k-1} 天然不相交, 所以 x ^ y 永远非零,
  // 逆元一定存在 — 这条约束是 Cauchy 构造能用的前提, 也是 k+m <= 256 的来源.
  for (std::uint8_t j = 0; j < k; ++j) {
    const std::uint8_t d = static_cast<std::uint8_t>(row ^ (m + j));
    coef[j] = gf_inv(d);
  }
}

bool gf_invert(std::uint8_t* mat, std::size_t n) {
  std::uint8_t aug[16 * 32];  // 16 列 × (16 单位 + 16 增广)
  if (n == 0 || n > 16) {
    return false;
  }
  std::memset(aug, 0, sizeof(aug));
  for (std::size_t r = 0; r < n; ++r) {
    std::memcpy(aug + r * 2 * n, mat + r * n, n);
    aug[r * 2 * n + n + r] = 1;
  }

  for (std::size_t col = 0; col < n; ++col) {
    // 主元选择: MDS 保证必然存在非零主元, 这里的搜索只是为了找到它,
    // 不涉及数值稳定性 (有限域里没有"精度"这回事).
    std::size_t piv = col;
    while (piv < n && aug[piv * 2 * n + col] == 0) {
      ++piv;
    }
    if (piv == n) {
      return false;
    }
    if (piv != col) {
      for (std::size_t c = 0; c < 2 * n; ++c) {
        std::uint8_t tmp = aug[col * 2 * n + c];
        aug[col * 2 * n + c] = aug[piv * 2 * n + c];
        aug[piv * 2 * n + c] = tmp;
      }
    }
    const std::uint8_t inv = gf_inv(aug[col * 2 * n + col]);
    for (std::size_t c = 0; c < 2 * n; ++c) {
      aug[col * 2 * n + c] = gf_mul(aug[col * 2 * n + c], inv);
    }
    for (std::size_t r = 0; r < n; ++r) {
      if (r == col) {
        continue;
      }
      const std::uint8_t f = aug[r * 2 * n + col];
      if (f == 0) {
        continue;
      }
      for (std::size_t c = 0; c < 2 * n; ++c) {
        const std::uint8_t src = aug[col * 2 * n + c];
        if (src == 0) {
          continue;
        }
        aug[r * 2 * n + c] =
            static_cast<std::uint8_t>(aug[r * 2 * n + c] ^ gf_mul(f, src));
      }
    }
  }

  for (std::size_t r = 0; r < n; ++r) {
    std::memcpy(mat + r * n, aug + r * 2 * n + n, n);
  }
  return true;
}

}  // namespace ga::fec
