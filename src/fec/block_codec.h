#pragma once

#include <cstddef>
#include <cstdint>

// 块编码: 系统化 (k, m) 里德-所罗门, GF(256) 上的 Cauchy 构造.
//
// "系统化"的意思是前 k 片就是原文, 一个字都不变. 这条性质在这个项目里不是
// 美观问题, 而是性能问题: 链路好 (没丢片) 的时候, 整个 FEC 层的开销是**零次
// 乘法**, 只需要把块切开发出去. 丢片时才有人做运算, 而那时你本来就在等.
namespace ga::fec {

// 片数上限. k + m <= 32 远小于域的大小 256, 取小是因为矩阵在栈上, 而且
// 单片延迟随 n 增长 — 这里没有"支持更多"的理由.
inline constexpr std::uint8_t kMaxDataShards = 16;
inline constexpr std::uint8_t kMaxTotalShards = 32;

// 算校验片: parity[i] = Σ_j coef(i,j) · data[j], 长度均为 s.
void encode(std::uint8_t k, std::uint8_t m, std::size_t s,
            const std::uint8_t* const* data, std::uint8_t* const* parity);

// 从"任意 k 片"恢复出全部数据片.
//
// present[i] 表示第 i 片 (i < k 是数据片, i >= k 是校验片) 是否可用;
// shards[i] 是它的字节, 长度 s. out[j] 必须能容纳 s 字节, 且对 present[j]
// 为真的 j, out[j] 应当**就是**那一份数据 (调用方不做额外拷贝).
// 只填 present 为假的那些 out[j].
//
// 返回 false 只表示"可用片不足 k 片", 不代表数据错 — 数据对不对由上层
// 的 AEAD 判定. 这两件事必须分开: FEC 只负责凑够片, 不负责判断真伪.
bool reconstruct(std::uint8_t k, std::uint8_t m, std::size_t s,
                 const bool* present, const std::uint8_t* const* shards,
                 std::uint8_t* const* out);

}  // namespace ga::fec
