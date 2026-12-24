#pragma once

#include <cstdint>
#include <memory>
#include <span>
#include <vector>

#include "crypto/handshake.h"
#include "crypto/session.h"
#include "fec/shard.h"

// fec 自检与 fec-sim 共用的内存会话对和线上片解析. 不碰网络, 不依赖工具
// 自身的状态; 只在 tools/ 内部使用.
namespace ga::fec::detail {

// 内存里跑一遍握手, 拿到两端可用的会话. 不碰网络 — 自检必须能在任何机器上
// 无条件跑完, 包括没有网卡, 没有权限的构建机上.
inline bool make_session_pair(const crypto::Psk& psk,
                              std::unique_ptr<crypto::Session>* a,
                              std::unique_ptr<crypto::Session>* b) {
  crypto::Handshake hi(crypto::Role::kInitiator, psk, 1);
  crypto::Handshake hr(crypto::Role::kResponder, psk, 2);
  std::vector<std::uint8_t> init;
  std::vector<std::uint8_t> resp;
  std::vector<std::uint8_t> fin;
  std::vector<std::uint8_t> sink;
  if (!hi.begin(&init)) {
    return false;
  }
  if (hr.feed(init, &resp) != crypto::Step::kOk) {
    return false;
  }
  if (hi.feed(resp, &fin) != crypto::Step::kOk) {
    return false;
  }
  if (hr.feed(fin, &sink) != crypto::Step::kOk) {
    return false;
  }
  if (!hi.done() || !hr.done()) {
    return false;
  }
  *a = std::make_unique<crypto::Session>(crypto::Role::kInitiator, hi.keys());
  *b = std::make_unique<crypto::Session>(crypto::Role::kResponder, hr.keys());
  hi.wipe();
  hr.wipe();
  return true;
}

// 线上片现在带 20 字节外层头, 片头在掩码里. 测试用接收方向的会话把它拆开.
inline bool parse_wire_shard(crypto::Session* rx,
                             std::span<const std::uint8_t> dg, ShardHeader* h) {
  if (rx == nullptr || h == nullptr) {
    return false;
  }
  crypto::OuterHeader oh;
  std::span<const std::uint8_t> body;
  return rx->unwrap(dg, &oh, &body) && oh.kind == crypto::kOuterKindShard &&
         parse_shard_header(oh.shard, h);
}

}  // namespace ga::fec::detail
