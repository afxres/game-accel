#pragma once

#include <algorithm>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>

// 事件日志的限频去重与字段转义.
//
// 失败类事件 (DNS 失败 / TCP 建连失败 / SOCKS5 误连) 会被重试, 压测或
// 随机目标放大成刷屏. 同一 key 在每个窗口内只放行第一条, 其余累计到
// suppressed; 窗口切换后的下一条同 key 事件带回 suppressed 数. 既保留
// 现场证据, 又不把热路径日志打爆.
namespace ga::util {

class LogLimiter {
 public:
  static constexpr std::int64_t kDefaultWindowNs = 10'000'000'000LL;
  static constexpr std::size_t kMaxKeys = 256;

  struct Result {
    bool emit = false;
    std::uint64_t suppressed = 0;
  };

  explicit LogLimiter(std::int64_t window_ns = kDefaultWindowNs)
      : window_ns_(window_ns > 0 ? window_ns : kDefaultWindowNs) {}

  Result allow(const std::string& key, std::int64_t now_ns) {
    auto it = entries_.find(key);
    if (it != entries_.end()) {
      Entry& e = it->second;
      if (now_ns >= e.window_start_ns &&
          now_ns - e.window_start_ns < window_ns_) {
        ++e.suppressed;
        return Result{};
      }
      const std::uint64_t suppressed = e.suppressed;
      e.window_start_ns = now_ns;
      e.suppressed = 0;
      return Result{true, suppressed};
    }
    if (entries_.size() >= kMaxKeys) {
      for (auto i = entries_.begin(); i != entries_.end();) {
        if (now_ns < i->second.window_start_ns ||
            now_ns - i->second.window_start_ns >= window_ns_) {
          i = entries_.erase(i);
        } else {
          ++i;
        }
      }
      if (entries_.size() >= kMaxKeys) {
        // 所有 key 都在活跃窗口内: 淘汰窗口起点最早的一条 (它的 suppressed
        // 计数随之丢弃), 保证新事件不会被静默吞掉.
        auto oldest = entries_.begin();
        for (auto i = entries_.begin(); i != entries_.end(); ++i) {
          if (i->second.window_start_ns < oldest->second.window_start_ns) {
            oldest = i;
          }
        }
        entries_.erase(oldest);
      }
    }
    entries_.emplace(key, Entry{now_ns, 0});
    return Result{true, 0};
  }

 private:
  struct Entry {
    std::int64_t window_start_ns = 0;
    std::uint64_t suppressed = 0;
  };

  std::int64_t window_ns_;
  std::unordered_map<std::string, Entry> entries_;
};

// 把外部输入 (域名, 目标地址) 变成单行安全字段: 控制字符换 '?', 过长截断.
inline std::string log_field(std::string_view in, std::size_t max_len = 200) {
  std::string out;
  out.reserve(std::min(in.size(), max_len) + 3);
  for (const unsigned char c : in) {
    if (out.size() >= max_len) {
      out += "...";
      break;
    }
    out.push_back(c < 0x20 || c == 0x7f ? '?' : static_cast<char>(c));
  }
  return out;
}

inline std::string suppressed_suffix(std::uint64_t suppressed) {
  if (suppressed == 0) {
    return {};
  }
  return " (+" + std::to_string(suppressed) + " suppressed)";
}

}  // namespace ga::util
