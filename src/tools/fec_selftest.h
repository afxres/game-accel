#pragma once

namespace ga::fec {

// FEC 层的自检项, 打印自己那几行, 返回失败数. 放在 tools/ 而不是 fec/,
// 因为它要用到 crypto::Session 才能验证块链路 — 而 fec/ 本身必须保持无依赖.
int selftest();

}  // namespace ga::fec
