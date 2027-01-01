#pragma once

#include <sys/types.h>

#include <cstdint>
#include <deque>
#include <string>

namespace ga::observer {

struct LogItem {
  std::uint64_t seq = 0;
  std::int64_t t_ms = 0;
  std::string line;
};

// 一个实例的日志来源: journald unit (journalctl 子进程) 或本地文件.
struct LogSource {
  enum class Kind { kNone, kFile, kJournal };
  Kind kind = Kind::kNone;
  std::string target;
  int fd = -1;
  pid_t pid = -1;
  std::string inbuf;
  std::deque<LogItem> ring;
  std::uint64_t next_seq = 1;
  std::string error;
  std::int64_t next_retry_ms = 0;
  std::int64_t last_file_check_ms = 0;
};

void log_source_open_journal(LogSource* s, const std::string& unit,
                             int backlog_lines, std::int64_t now_ms);
void log_source_open_file(LogSource* s, const std::string& path,
                          std::int64_t now_ms);
void log_source_close(LogSource* s);
// 返回参与 poll 的 fd; 文件源按定时器读, 不参与 poll.
int log_source_poll_fd(const LogSource* s);
void log_source_on_readable(LogSource* s, int max_lines, std::int64_t now_ms);
void log_source_tick(LogSource* s, int max_lines, std::int64_t now_ms,
                     int backlog_lines);
void log_source_push(LogSource* s, std::int64_t t_ms, std::string line,
                     int max_lines);
const char* log_source_kind_name(LogSource::Kind kind);
// 解析 journalctl -o json 的一行; 非 JSON 返回 false.
bool parse_journal_line(const std::string& raw, std::int64_t now_ms,
                        std::int64_t* t_ms, std::string* message);

}  // namespace ga::observer
