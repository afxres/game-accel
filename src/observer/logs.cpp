#include "observer/logs.h"

#include <fcntl.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <nlohmann/json.hpp>
#include <string>
#include <vector>

#include "util/clock.h"

namespace ga::observer {
namespace {

std::string message_from_json(const nlohmann::json& j) {
  const auto it = j.find("MESSAGE");
  if (it == j.end()) {
    return {};
  }
  if (it->is_string()) {
    return it->get<std::string>();
  }
  if (it->is_array()) {
    std::string out;
    for (const auto& v : *it) {
      if (v.is_number_unsigned()) {
        const auto b = v.get<unsigned int>();
        if (b <= 0xffu) {
          out.push_back(static_cast<char>(b));
        }
      }
    }
    return out;
  }
  return it->dump();
}

void push_raw(LogSource* s, const std::string& raw, int max_lines,
              std::int64_t now_ms) {
  if (raw.empty()) {
    return;
  }
  if (s->kind == LogSource::Kind::kJournal) {
    std::int64_t t_ms = now_ms;
    std::string msg;
    if (parse_journal_line(raw, now_ms, &t_ms, &msg)) {
      log_source_push(s, t_ms, std::move(msg), max_lines);
    } else {
      // 保底: journalctl 万一输出非 JSON 文本行, 仍作为普通日志显示.
      log_source_push(s, now_ms, raw, max_lines);
    }
    return;
  }
  log_source_push(s, now_ms, raw, max_lines);
}

}  // namespace

bool parse_journal_line(const std::string& raw, std::int64_t now_ms,
                        std::int64_t* t_ms, std::string* message) {
  try {
    const auto j = nlohmann::json::parse(raw);
    if (!j.is_object()) {
      return false;
    }
    std::int64_t t = now_ms;
    const auto ts = j.find("__REALTIME_TIMESTAMP");
    if (ts != j.end()) {
      std::string v;
      if (ts->is_string()) {
        v = ts->get<std::string>();
      } else if (ts->is_number_unsigned()) {
        v = std::to_string(ts->get<std::uint64_t>());
      }
      if (!v.empty()) {
        char* end = nullptr;
        const long long us = std::strtoll(v.c_str(), &end, 10);
        if (end != v.c_str() && *end == '\0' && us > 0) {
          t = static_cast<std::int64_t>(us / 1000);
        }
      }
    }
    if (t_ms != nullptr) {
      *t_ms = t;
    }
    if (message != nullptr) {
      *message = message_from_json(j);
    }
    return true;
  } catch (const std::exception&) {
    return false;
  }
}

const char* log_source_kind_name(LogSource::Kind kind) {
  switch (kind) {
    case LogSource::Kind::kFile:
      return "file";
    case LogSource::Kind::kJournal:
      return "journal";
    default:
      return "none";
  }
}

void log_source_push(LogSource* s, std::int64_t t_ms, std::string line,
                     int max_lines) {
  if (max_lines < 1) {
    max_lines = 1;
  }
  while (!line.empty() && (line.back() == '\n' || line.back() == '\r')) {
    line.pop_back();
  }
  LogItem item;
  item.seq = s->next_seq++;
  item.t_ms = t_ms;
  item.line = std::move(line);
  s->ring.push_back(std::move(item));
  while (static_cast<int>(s->ring.size()) > max_lines) {
    s->ring.pop_front();
  }
}

void log_source_open_journal(LogSource* s, const std::string& unit,
                             int backlog_lines, std::int64_t now_ms) {
  if (s->fd >= 0) {
    ::close(s->fd);
    s->fd = -1;
  }
  if (s->pid > 0) {
    ::kill(s->pid, SIGTERM);
    ::waitpid(s->pid, nullptr, WNOHANG);
    s->pid = -1;
  }
  s->kind = LogSource::Kind::kJournal;
  s->target = unit;
  s->inbuf.clear();
  s->error.clear();
  int pfd[2] = {-1, -1};
  if (::pipe2(pfd, O_CLOEXEC) != 0) {
    s->error = std::string("pipe: ") + std::strerror(errno);
    s->next_retry_ms = now_ms + 5000;
    return;
  }
  const pid_t pid = ::fork();
  if (pid < 0) {
    s->error = std::string("fork: ") + std::strerror(errno);
    ::close(pfd[0]);
    ::close(pfd[1]);
    s->next_retry_ms = now_ms + 5000;
    return;
  }
  if (pid == 0) {
    ::dup2(pfd[1], STDOUT_FILENO);
    const int devnull = ::open("/dev/null", O_WRONLY);
    if (devnull >= 0) {
      ::dup2(devnull, STDERR_FILENO);
      ::close(devnull);
    }
    ::close(pfd[0]);
    ::close(pfd[1]);
    const std::string n = std::to_string(backlog_lines);
    ::execlp("journalctl", "journalctl", "-u", unit.c_str(), "-n", n.c_str(),
             "-f", "--no-pager", "-o", "json", nullptr);
    ::_exit(127);
  }
  ::close(pfd[1]);
  const int flags = ::fcntl(pfd[0], F_GETFL, 0);
  if (flags >= 0) {
    (void)::fcntl(pfd[0], F_SETFL, flags | O_NONBLOCK);
  }
  s->fd = pfd[0];
  s->pid = pid;
  s->next_retry_ms = 0;
  s->last_file_check_ms = now_ms;
}

void log_source_open_file(LogSource* s, const std::string& path,
                          std::int64_t now_ms) {
  s->kind = LogSource::Kind::kFile;
  s->target = path;
  s->inbuf.clear();
  s->last_file_check_ms = now_ms;
  const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
  if (fd < 0) {
    s->error = std::string("open ") + path + ": " + std::strerror(errno);
    s->next_retry_ms = now_ms + 2000;
    return;
  }
  s->fd = fd;
  s->error.clear();
  s->next_retry_ms = 0;
}

void log_source_close(LogSource* s) {
  if (s->fd >= 0) {
    ::close(s->fd);
    s->fd = -1;
  }
  if (s->pid > 0) {
    ::kill(s->pid, SIGTERM);
    ::waitpid(s->pid, nullptr, WNOHANG);
    s->pid = -1;
  }
}

int log_source_poll_fd(const LogSource* s) {
  if (s->kind == LogSource::Kind::kJournal && s->fd >= 0) {
    return s->fd;
  }
  return -1;
}

void log_source_on_readable(LogSource* s, int max_lines, std::int64_t now_ms) {
  if (s->fd < 0) {
    return;
  }
  char buf[8192];
  for (int round = 0; round < 16; ++round) {
    const ssize_t n = ::read(s->fd, buf, sizeof(buf));
    if (n > 0) {
      s->inbuf.append(buf, static_cast<std::size_t>(n));
      for (;;) {
        const std::size_t nl = s->inbuf.find('\n');
        if (nl == std::string::npos) {
          break;
        }
        std::string line = s->inbuf.substr(0, nl);
        s->inbuf.erase(0, nl + 1);
        push_raw(s, line, max_lines, now_ms);
      }
      if (s->inbuf.size() > 256 * 1024) {
        s->inbuf.clear();
      }
      continue;
    }
    if (n == 0) {
      ::close(s->fd);
      s->fd = -1;
      if (s->pid > 0) {
        ::waitpid(s->pid, nullptr, WNOHANG);
        s->pid = -1;
      }
      s->error = "log source exited";
      s->next_retry_ms = now_ms + 5000;
      return;
    }
    if (errno == EINTR) {
      continue;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      return;
    }
    ::close(s->fd);
    s->fd = -1;
    s->error = std::string("read log: ") + std::strerror(errno);
    s->next_retry_ms = now_ms + 5000;
    return;
  }
}

void log_source_tick(LogSource* s, int max_lines, std::int64_t now_ms,
                     int backlog_lines) {
  if (s->kind == LogSource::Kind::kNone) {
    return;
  }
  if (s->fd < 0 && s->next_retry_ms > 0 && now_ms >= s->next_retry_ms) {
    if (s->kind == LogSource::Kind::kJournal) {
      log_source_open_journal(s, s->target, backlog_lines, now_ms);
    } else if (s->kind == LogSource::Kind::kFile) {
      log_source_open_file(s, s->target, now_ms);
    }
    return;
  }
  if (s->kind != LogSource::Kind::kFile || s->fd < 0) {
    return;
  }
  if (now_ms - s->last_file_check_ms < 100) {
    return;
  }
  s->last_file_check_ms = now_ms;
  char buf[8192];
  for (int round = 0; round < 16; ++round) {
    const ssize_t n = ::read(s->fd, buf, sizeof(buf));
    if (n > 0) {
      s->inbuf.append(buf, static_cast<std::size_t>(n));
      for (;;) {
        const std::size_t nl = s->inbuf.find('\n');
        if (nl == std::string::npos) {
          break;
        }
        const std::string line = s->inbuf.substr(0, nl);
        s->inbuf.erase(0, nl + 1);
        push_raw(s, line, max_lines, now_ms);
      }
      if (s->inbuf.size() > 256 * 1024) {
        s->inbuf.clear();
      }
      continue;
    }
    if (n == 0) {
      return;
    }
    if (errno == EINTR) {
      continue;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      return;
    }
    ::close(s->fd);
    s->fd = -1;
    s->error = std::string("read log: ") + std::strerror(errno);
    s->next_retry_ms = now_ms + 2000;
    return;
  }
}

}  // namespace ga::observer
