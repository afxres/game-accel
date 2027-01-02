#include "observer/remote.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <string>

namespace ga::observer {
namespace {

constexpr std::size_t kMaxHttpBody = 8 * 1024 * 1024;

std::string lower_ascii(std::string s) {
  for (char& c : s) {
    if (c >= 'A' && c <= 'Z') {
      c = static_cast<char>(c - 'A' + 'a');
    }
  }
  return s;
}

}  // namespace

void Socks5HttpGet::close() {
  if (fd_ >= 0) {
    ::close(fd_);
    fd_ = -1;
  }
  state_ = State::kIdle;
}

void Socks5HttpGet::fail(const std::string& why) {
  error_ = why;
  ok_ = false;
  state_ = State::kFailed;
  if (fd_ >= 0) {
    ::close(fd_);
    fd_ = -1;
  }
}

bool Socks5HttpGet::start(const std::string& socks_ip, std::uint16_t socks_port,
                          std::uint16_t target_port,
                          const std::string& target_path, std::int64_t now_ms,
                          const std::string& token) {
  close();
  error_.clear();
  body_.clear();
  deadline_ms_ = now_ms + 6000;
  if (token.find_first_of("\r\n") != std::string::npos) {
    fail("bad remote token");
    return false;
  }
  target_path_ = target_path;
  token_ = token;
  target_port_ = target_port;
  std::string ip = socks_ip;
  if (ip.empty() || ip == "0.0.0.0") {
    ip = "127.0.0.1";
  }
  in_addr addr{};
  if (::inet_pton(AF_INET, ip.c_str(), &addr) != 1) {
    fail("bad socks5 bind address: " + socks_ip);
    return false;
  }
  if (socks_port == 0) {
    fail("socks5 port is not configured");
    return false;
  }
  const int fd =
      ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    fail(std::string("socket: ") + std::strerror(errno));
    return false;
  }
  sockaddr_in sa{};
  sa.sin_family = AF_INET;
  sa.sin_addr = addr;
  sa.sin_port = htons(socks_port);
  const int rc =
      ::connect(fd, reinterpret_cast<const sockaddr*>(&sa), sizeof(sa));
  if (rc != 0 && errno != EINPROGRESS) {
    ::close(fd);
    fail(std::string("connect socks5: ") + std::strerror(errno));
    return false;
  }
  fd_ = fd;
  state_ = rc == 0 ? State::kGreetingWrite : State::kConnecting;
  out_ = std::string("\x05\x01\x00", 3);
  out_off_ = 0;
  in_.clear();
  body_start_ = 0;
  header_parsed_ = false;
  status_ = 0;
  content_length_ = -1;
  eof_ = false;
  ok_ = false;
  pump(now_ms);
  return !finished();
}

short Socks5HttpGet::events() const {
  switch (state_) {
    case State::kConnecting:
    case State::kGreetingWrite:
    case State::kConnectWrite:
    case State::kHttpWrite:
      return POLLOUT;
    case State::kGreetingRead:
    case State::kConnectRead:
    case State::kHttpRead:
      return POLLIN;
    default:
      return 0;
  }
}

bool Socks5HttpGet::flush_out() {
  while (out_off_ < out_.size()) {
    const ssize_t n = ::send(fd_, out_.data() + out_off_,
                             out_.size() - out_off_, MSG_NOSIGNAL);
    if (n > 0) {
      out_off_ += static_cast<std::size_t>(n);
      continue;
    }
    if (n < 0 && errno == EINTR) {
      continue;
    }
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      return true;
    }
    fail(std::string("send: ") + std::strerror(errno));
    return false;
  }
  out_.clear();
  out_off_ = 0;
  return true;
}

bool Socks5HttpGet::read_available() {
  char buf[8192];
  for (;;) {
    if (in_.size() > kMaxHttpBody + 64 * 1024) {
      fail("remote response too large");
      return false;
    }
    const ssize_t n = ::recv(fd_, buf, sizeof(buf), 0);
    if (n > 0) {
      in_.append(buf, static_cast<std::size_t>(n));
      continue;
    }
    if (n == 0) {
      eof_ = true;
      return true;
    }
    if (errno == EINTR) {
      continue;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      return true;
    }
    fail(std::string("recv: ") + std::strerror(errno));
    return false;
  }
}

void Socks5HttpGet::pump(std::int64_t now_ms) {
  for (int guard = 0; guard < 12 && !finished(); ++guard) {
    switch (state_) {
      case State::kGreetingWrite:
        if (!flush_out()) {
          return;
        }
        state_ = State::kGreetingRead;
        break;
      case State::kGreetingRead: {
        if (!read_available()) {
          return;
        }
        if (in_.size() < 2) {
          if (eof_) {
            fail("socks5 closed during greeting");
          }
          return;
        }
        if (static_cast<unsigned char>(in_[0]) != 0x05 ||
            static_cast<unsigned char>(in_[1]) != 0x00) {
          fail("socks5 greeting rejected");
          return;
        }
        in_.erase(0, 2);
        unsigned char req[10] = {0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0, 0};
        req[8] = static_cast<unsigned char>((target_port_ >> 8) & 0xff);
        req[9] = static_cast<unsigned char>(target_port_ & 0xff);
        out_.assign(reinterpret_cast<const char*>(req), sizeof(req));
        out_off_ = 0;
        state_ = State::kConnectWrite;
        break;
      }
      case State::kConnectWrite:
        if (!flush_out()) {
          return;
        }
        state_ = State::kConnectRead;
        break;
      case State::kConnectRead: {
        if (!read_available()) {
          return;
        }
        if (in_.size() < 2) {
          if (eof_) {
            fail("socks5 closed during connect");
          }
          return;
        }
        if (in_.size() < 4) {
          if (eof_) {
            fail("socks5 truncated connect reply");
          }
          return;
        }
        if (static_cast<unsigned char>(in_[0]) != 0x05) {
          fail("bad socks5 reply version");
          return;
        }
        if (static_cast<unsigned char>(in_[1]) != 0x00) {
          fail("socks5 connect failed: " +
               std::to_string(
                   static_cast<int>(static_cast<unsigned char>(in_[1]))));
          return;
        }
        const unsigned char atyp = static_cast<unsigned char>(in_[3]);
        std::size_t need = 0;
        if (atyp == 0x01) {
          need = 4 + 4 + 2;
        } else if (atyp == 0x04) {
          need = 4 + 16 + 2;
        } else if (atyp == 0x03) {
          if (in_.size() < 5) {
            if (eof_) {
              fail("socks5 truncated connect reply");
            }
            return;
          }
          need = 4 + 1 + static_cast<unsigned char>(in_[4]) + 2;
        } else {
          fail("bad socks5 reply address type");
          return;
        }
        if (in_.size() < need) {
          if (eof_) {
            fail("socks5 truncated connect reply");
          }
          return;
        }
        in_.erase(0, need);
        out_ = "GET " + target_path_ + " HTTP/1.1\r\nHost: 127.0.0.1\r\n";
        if (!token_.empty()) {
          out_ += "X-Ga-Token: " + token_ + "\r\n";
        }
        out_ += "Connection: close\r\n\r\n";
        out_off_ = 0;
        state_ = State::kHttpWrite;
        break;
      }
      case State::kHttpWrite:
        if (!flush_out()) {
          return;
        }
        state_ = State::kHttpRead;
        break;
      case State::kHttpRead: {
        if (!read_available()) {
          return;
        }
        if (!header_parsed_) {
          const std::size_t end = in_.find("\r\n\r\n");
          if (end == std::string::npos) {
            if (eof_) {
              fail("http response closed before headers");
            }
            return;
          }
          const std::string head = in_.substr(0, end);
          const std::size_t line_end = head.find("\r\n");
          const std::string status_line =
              line_end == std::string::npos ? head : head.substr(0, line_end);
          if (status_line.rfind("HTTP/", 0) != 0) {
            fail("bad http status line");
            return;
          }
          const std::size_t sp = status_line.find(' ');
          if (sp == std::string::npos) {
            fail("bad http status line");
            return;
          }
          status_ = std::atoi(status_line.c_str() + sp + 1);
          if (status_ != 200) {
            fail("remote http status " + std::to_string(status_));
            return;
          }
          std::size_t pos =
              line_end == std::string::npos ? head.size() : line_end + 2;
          while (pos < head.size()) {
            const std::size_t le = head.find("\r\n", pos);
            const std::string line = head.substr(
                pos, le == std::string::npos ? std::string::npos : le - pos);
            const std::size_t colon = line.find(':');
            if (colon != std::string::npos) {
              const std::string key = lower_ascii(line.substr(0, colon));
              std::string val = line.substr(colon + 1);
              while (!val.empty() &&
                     (val.front() == ' ' || val.front() == '\t')) {
                val.erase(val.begin());
              }
              if (key == "content-length") {
                content_length_ = std::atoll(val.c_str());
              }
            }
            if (le == std::string::npos) {
              break;
            }
            pos = le + 2;
          }
          header_parsed_ = true;
          body_start_ = end + 4;
        }
        const std::size_t body_size = in_.size() - body_start_;
        if (content_length_ >= 0 &&
            body_size >= static_cast<std::size_t>(content_length_)) {
          body_ = in_.substr(body_start_,
                             static_cast<std::size_t>(content_length_));
          ok_ = true;
          state_ = State::kDone;
          if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
          }
          return;
        }
        if (eof_) {
          if (content_length_ >= 0 &&
              body_size < static_cast<std::size_t>(content_length_)) {
            fail("http body truncated");
            return;
          }
          body_ = in_.substr(body_start_);
          ok_ = true;
          state_ = State::kDone;
          if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
          }
          return;
        }
        return;
      }
      default:
        return;
    }
  }
  (void)now_ms;
}

void Socks5HttpGet::on_event(short revents, std::int64_t now_ms) {
  if (finished() || fd_ < 0) {
    return;
  }
  if (state_ == State::kConnecting) {
    if ((revents & (POLLOUT | POLLERR | POLLHUP)) != 0) {
      int err = 0;
      socklen_t len = sizeof(err);
      if (::getsockopt(fd_, SOL_SOCKET, SO_ERROR, &err, &len) != 0 ||
          err != 0) {
        fail(std::string("connect socks5: ") +
             std::strerror(err != 0 ? err : errno));
        return;
      }
      state_ = State::kGreetingWrite;
      pump(now_ms);
    }
    return;
  }
  if ((revents & (POLLERR | POLLNVAL)) != 0) {
    fail("socks5 connection error");
    return;
  }
  pump(now_ms);
}

void Socks5HttpGet::tick(std::int64_t now_ms) {
  if (finished()) {
    return;
  }
  if (now_ms >= deadline_ms_) {
    fail("remote fetch timeout");
    return;
  }
  pump(now_ms);
}

}  // namespace ga::observer
