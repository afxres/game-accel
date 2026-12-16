#pragma once

namespace ga::fec {

// FEC 层的自检项, 打印自己那几行, 返回失败数. 放在 tools/ 而不是 fec/,
// 因为它要用到 crypto::Session 才能验证块链路 — 而 fec/ 本身必须保持无依赖.
int selftest();

// 离线验证台: 喂合成丢包轨迹, 量出"块失效率 / 交付率 / 实测倍率".
// 不需要 root, 不开端口, 不发一个字节.
int cmd_sim(int argc, char** argv);

}  // namespace ga::fec
