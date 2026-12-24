#pragma once

namespace ga::fec {

// 离线验证台: 喂合成丢包轨迹, 量出"块失效率 / 交付率 / 实测倍率".
// 不需要 root, 不开端口, 不发一个字节.
int cmd_sim(int argc, char** argv);

}  // namespace ga::fec
