#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

// GF(2^8) 与 Cauchy 矩阵.
//
// 这一层只有数学, 不认识包, 不认识密钥, 不认识时间. 它之所以单独成文件, 是因为
// 它是全项目唯一"错一个字节就全盘皆错, 而且不会报警"的地方 — 校验失败会被当成
// 丢包, 症状是"偶发卡顿". 这类代码必须能被穷举验证, 所以它必须没有别的依赖.
namespace ga::fec {

// 不可约多项式 x^8 + x^4 + x^3 + x^2 + 1 = 0x11d, 生成元取 2.
//
// 不用 0x11b (AES 用的那个): 它的本原元不是 2, 用 2 建 log/exp 表会漏掉一批
// 元素, 乘法表就不再是一个域. 而"每个非零元素都是 2 的幂"正是下面用查表做
// 乘法的全部前提.
struct GfTables {
  std::array<std::uint8_t, 512> exp{};
  std::array<std::uint8_t, 256> log{};
};

const GfTables& gf_tables();

inline std::uint8_t gf_mul(std::uint8_t a, std::uint8_t b) {
  if (a == 0 || b == 0) {
    return 0;
  }
  const GfTables& t = gf_tables();
  return t.exp[static_cast<std::size_t>(t.log[a]) +
               static_cast<std::size_t>(t.log[b])];
}

// a 必须非零. 0 没有逆元, 调用方必须先挡住.
inline std::uint8_t gf_inv(std::uint8_t a) {
  const GfTables& t = gf_tables();
  return t.exp[255u - static_cast<std::size_t>(t.log[a])];
}

// dst[i] ^= coef * src[i]. 0 和 1 单独走: 这两个值在 Cauchy
// 矩阵里出现频率不低, 而 gf_mul 的两次查表在 1200 字节的片上真的能测出差别.
void gf_mul_add(std::uint8_t coef, const std::uint8_t* src, std::uint8_t* dst,
                std::size_t len);

// Cauchy 矩阵的第 row 行: coef[j] = 1 / (x_row ^ y_j), x_row = row, y_j = m +
// j.
//
// 选 Cauchy 而不是 Vandermonde, 唯一原因是它**直接**满足
// MDS: 任意方阵子块都可逆. Vandermonde 也能做到, 但要在 GF(2^8)
// 上逐列做标度调整, 且退化时要分支处理; 而这里"丢掉任意 n-k
// 片仍可恢复"是核心正确性断言, 不能有"通常成立"这回事.
void gf_cauchy_row(std::uint8_t row, std::uint8_t k, std::uint8_t m,
                   std::uint8_t* coef);

// 就地把 n×n 矩阵求逆 (Gauss-Jordan). 返回 false 表示奇异 — 在 MDS 矩阵的
// 任何方阵子块上都不该发生, 所以 false 一定意味着索引或参数错了, 而不是运气差.
bool gf_invert(std::uint8_t* mat, std::size_t n);

}  // namespace ga::fec
