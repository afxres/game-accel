#pragma once

#include <array>
#include <cstdint>
#include <deque>
#include <string>
#include <vector>

#include "monitor/monitor.h"
#include "observer/tui/tui_render.h"

// ga-tui 的只读 HTTP 数据层: 从运行中的 ga-observer 拉取实例、快照和历史,
// 并维护选中远端实例时需要的 SSE 订阅 (observer 只在有订阅者时才经隧道拉取
// 远端数据).
namespace ga::tui {

struct ObserverUrl {
  std::string host;
  std::uint16_t port = 80;
  std::string base_path;  // 可空; 以 / 开头且不以 / 结尾
};

struct HttpReply {
  int status = 0;
  std::string body;
  std::string error;
};

struct ObserverMeta {
  std::uint32_t proto = 0;
  std::string build;
  int history_s = 0;
};

bool parse_observer_url(const std::string& spec, ObserverUrl* out,
                        std::string* err);
// 解析 HTTP/1.1 完整响应 (含头 + Content-Length 或到 EOF 的 body).
bool parse_http_response(const std::string& raw, HttpReply* out,
                         std::string* err);
bool parse_observer_meta(const std::string& body, ObserverMeta* out,
                         std::string* err);
bool parse_instances(const std::string& body, std::vector<Conn>* conns,
                     std::string* err);
bool parse_snapshot(const std::string& body, const char* local_build, Conn* c,
                    std::string* err);
bool parse_history(const std::string& body, Conn* c, std::string* err);
std::string url_encode_path_segment(const std::string& s);

HttpReply http_get(const ObserverUrl& url, const std::string& path,
                   const std::string& token, int timeout_ms);

class ObserverClient {
 public:
  ObserverClient(ObserverUrl url, std::string token, std::string local_build);

  bool check_meta(int* history_s, std::string* err) const;
  // 刷新实例列表, 为有快照的实例拉取 snapshot 与 history. 失败返回 false
  // (调用方保留旧 conns 并标记断连).
  bool poll(int chart_window_s, std::vector<Conn>* conns,
            std::string* err) const;

  const ObserverUrl& url() const { return url_; }
  const std::string& token() const { return token_; }

 private:
  ObserverUrl url_;
  std::string token_;
  std::string local_build_;
};

// 非阻塞 SSE 连接: 只用于保持 observer 的远端订阅和排空事件流; 数据仍由
// poll() 定期拉取.
class SseSubscription {
 public:
  SseSubscription() = default;
  ~SseSubscription();
  SseSubscription(const SseSubscription&) = delete;
  SseSubscription& operator=(const SseSubscription&) = delete;

  void set_target(const ObserverUrl& url, const std::string& token,
                  const std::string& instance_id, std::int64_t now_ms);
  void tick(std::int64_t now_ms);
  void pump();
  int fd() const { return fd_; }

 private:
  void close_fd();

  ObserverUrl url_;
  std::string token_;
  std::string target_;
  int fd_ = -1;
  std::int64_t next_retry_ms_ = 0;
};

}  // namespace ga::tui
