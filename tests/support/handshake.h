#pragma once

#include <cstdint>
#include <memory>
#include <vector>

#include "crypto/handshake.h"
#include "crypto/keys.h"
#include "crypto/session.h"

// 单测专用: 在内存里跑一遍握手, 拿到两端可用的 Session.
//
// 流程与 `tools/fec_test_util.h` 的 make_session_pair 相同, 但刻意不引用它 —
// 那份在 `ga::fec::detail` 命名空间里, 属于 `ga` 的内部结构; 测试一旦依赖它, 改工具层就会
// 连带改测试, 而这两者本该无关.
namespace ga::test {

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

// 测试里常用的固定字节 PSK.
inline crypto::Psk psk_filled(std::uint8_t b) {
  crypto::Psk psk{};
  psk.fill(b);
  return psk;
}

// 一对已握手完成的 Session; 构造失败时 ready 为 false.
struct SessionPair {
  std::unique_ptr<crypto::Session> tx;  // 发起方, 发
  std::unique_ptr<crypto::Session> rx;  // 响应方, 收
  bool ready = false;

  SessionPair() {
    crypto::Psk psk{};
    ready = make_session_pair(psk, &tx, &rx);
  }
};

}  // namespace ga::test
