#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "doctest.h"
#include "observer/logs.h"

using ga::observer::LogItem;
using ga::observer::LogSource;
using ga::observer::log_source_close;
using ga::observer::log_source_open_file;
using ga::observer::log_source_push;
using ga::observer::log_source_tick;
using ga::observer::parse_journal_line;

TEST_CASE("observer logs: journal line parsing") {
  std::int64_t t_ms = 0;
  std::string msg;
  REQUIRE(parse_journal_line(
      "{\"__REALTIME_TIMESTAMP\":\"1700000000123456\",\"MESSAGE\":\"hello\"}",
      999, &t_ms, &msg));
  CHECK(t_ms == 1'700'000'000'123LL);
  CHECK(msg == "hello");

  REQUIRE(parse_journal_line(
      "{\"__REALTIME_TIMESTAMP\":1700000001000000,\"MESSAGE\":\"live\"}", 999,
      &t_ms, &msg));
  CHECK(t_ms == 1'700'000'001'000LL);
  CHECK(msg == "live");

  // MESSAGE as byte array (journald does this for non-UTF8 data).
  REQUIRE(parse_journal_line("{\"MESSAGE\":[104,105,10]}", 777, &t_ms, &msg));
  CHECK(t_ms == 777);
  CHECK(msg == "hi\n");

  REQUIRE(parse_journal_line("{\"MESSAGE\":\"no timestamp\"}", 888, &t_ms,
                             &msg));
  CHECK(t_ms == 888);
  CHECK(msg == "no timestamp");

  CHECK_FALSE(parse_journal_line("not json", 0, &t_ms, &msg));
  CHECK_FALSE(parse_journal_line("[1,2,3]", 0, &t_ms, &msg));
}

TEST_CASE("observer logs: ring sequence, stripping and capacity") {
  LogSource src;
  log_source_push(&src, 100, "line1\n", 3);
  log_source_push(&src, 200, "line2\r\n", 3);
  log_source_push(&src, 300, "line3", 3);
  REQUIRE(src.ring.size() == 3);
  CHECK(src.ring[0].seq == 1);
  CHECK(src.ring[0].t_ms == 100);
  CHECK(src.ring[0].line == "line1");
  CHECK(src.ring[1].line == "line2");
  log_source_push(&src, 400, "line4", 3);
  REQUIRE(src.ring.size() == 3);
  CHECK(src.ring.front().seq == 2);
  CHECK(src.ring.back().seq == 4);
  CHECK(src.next_seq == 5);
}

TEST_CASE("observer logs: file tail reads appended lines") {
  char tmpl[] = "/tmp/ga-observer-log-XXXXXX";
  const int fd = ::mkstemp(tmpl);
  REQUIRE(fd >= 0);
  const std::string p1 = "alpha\n";
  REQUIRE(::write(fd, p1.data(), p1.size()) ==
          static_cast<ssize_t>(p1.size()));
  ::close(fd);

  LogSource src;
  log_source_open_file(&src, tmpl, 1000);
  REQUIRE(src.fd >= 0);
  CHECK(src.error.empty());
  log_source_tick(&src, 100, 1200, 100);
  REQUIRE(src.ring.size() == 1);
  CHECK(src.ring[0].line == "alpha");
  CHECK(src.ring[0].t_ms == 1200);

  FILE* f = std::fopen(tmpl, "ab");
  REQUIRE(f != nullptr);
  const std::string p2 = "beta\ngamma\n";
  REQUIRE(std::fwrite(p2.data(), 1, p2.size(), f) == p2.size());
  std::fclose(f);
  log_source_tick(&src, 100, 1400, 100);
  REQUIRE(src.ring.size() == 3);
  CHECK(src.ring[1].line == "beta");
  CHECK(src.ring[2].line == "gamma");
  log_source_close(&src);
  ::unlink(tmpl);
}

TEST_CASE("observer logs: missing file reports error and can retry") {
  char tmpl[] = "/tmp/ga-observer-log-missing-XXXXXX";
  const int fd = ::mkstemp(tmpl);
  REQUIRE(fd >= 0);
  ::close(fd);
  ::unlink(tmpl);

  LogSource src;
  log_source_open_file(&src, tmpl, 1000);
  CHECK(src.fd < 0);
  CHECK_FALSE(src.error.empty());
  CHECK(src.next_retry_ms == 3000);

  FILE* f = std::fopen(tmpl, "wb");
  REQUIRE(f != nullptr);
  const std::string line = "recovered\n";
  REQUIRE(std::fwrite(line.data(), 1, line.size(), f) == line.size());
  std::fclose(f);
  log_source_tick(&src, 100, 3000, 100);
  REQUIRE(src.fd >= 0);
  log_source_tick(&src, 100, 3200, 100);
  REQUIRE(src.ring.size() == 1);
  CHECK(src.ring[0].line == "recovered");
  log_source_close(&src);
  ::unlink(tmpl);
}
