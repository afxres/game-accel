#pragma once

#include <cstdint>
#include <string>

namespace ga::observer {

// 通过本机 ga SOCKS5 入口建立一条 TCP 流, 向远端 observer 发一个
// `Connection: close` 的 HTTP/1.1 GET. 非阻塞状态机, 由主循环驱动.
class Socks5HttpGet {
 public:
  bool start(const std::string& socks_ip, std::uint16_t socks_port,
             std::uint16_t target_port, const std::string& target_path,
             std::int64_t now_ms, const std::string& token = "");
  void close();
  bool finished() const {
    return state_ == State::kDone || state_ == State::kFailed;
  }
  bool ok() const { return ok_; }
  const std::string& body() const { return body_; }
  const std::string& error() const { return error_; }
  int fd() const { return fd_; }
  short events() const;

  void on_event(short revents, std::int64_t now_ms);
  void tick(std::int64_t now_ms);

 private:
  enum class State {
    kIdle,
    kConnecting,
    kGreetingWrite,
    kGreetingRead,
    kConnectWrite,
    kConnectRead,
    kHttpWrite,
    kHttpRead,
    kDone,
    kFailed,
  };

  void fail(const std::string& why);
  bool flush_out();
  bool read_available();
  void pump(std::int64_t now_ms);

  State state_ = State::kIdle;
  int fd_ = -1;
  std::string target_path_;
  std::string token_;
  std::uint16_t target_port_ = 0;
  std::string out_;
  std::size_t out_off_ = 0;
  std::string in_;
  std::size_t body_start_ = 0;
  bool header_parsed_ = false;
  int status_ = 0;
  long long content_length_ = -1;
  bool eof_ = false;
  bool ok_ = false;
  std::string body_;
  std::string error_;
  std::int64_t deadline_ms_ = 0;
};

}  // namespace ga::observer
