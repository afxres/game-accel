#include <cstdint>
#include <string>

#include "doctest.h"
#include "tools/format.h"

namespace {

std::string bytes_str(std::uint64_t n) {
  char buf[24];
  ga::fmt::bytes(n, buf, sizeof(buf));
  return buf;
}

std::string bitrate_str(double mbps) {
  char buf[24];
  ga::fmt::bitrate(mbps, buf, sizeof(buf));
  return buf;
}

std::string rtt_str(double instant, double avg) {
  char buf[24];
  ga::fmt::rtt_ms(instant, avg, buf, sizeof(buf));
  return buf;
}

std::string pct_str(bool known, double pct) {
  char buf[24];
  ga::fmt::pct(known, pct, buf, sizeof(buf));
  return buf;
}

}  // namespace

TEST_SUITE("format") {
  TEST_CASE("bytes: B/KB/MB/GB/TB/PB 六档边界与小数位") {
    CHECK(bytes_str(0) == "0B");
    CHECK(bytes_str(1023) == "1023B");
    CHECK(bytes_str(1024) == "1.0KB");
    CHECK(bytes_str(1536) == "1.5KB");
    // 档位切换按字节判断, KB/MB 1 位小数, GB/TB/PB 2 位小数.
    CHECK(bytes_str(1024ull * 1024 - 1) == "1024.0KB");
    CHECK(bytes_str(1024ull * 1024) == "1.0MB");
    CHECK(bytes_str(3ull * 1024 * 1024 * 1024) == "3.00GB");
    CHECK(bytes_str(1024ull * 1024 * 1024 * 1024) == "1.00TB");
    CHECK(bytes_str(1024ull * 1024 * 1024 * 1024 * 1024) == "1.00PB");
    CHECK(bytes_str(2ull * 1024 * 1024 * 1024 * 1024 * 1024) == "2.00PB");
  }

  TEST_CASE("rtt_ms / pct: 无样本写 -, 有样本保留固定小数") {
    CHECK(rtt_str(-1.0, -1.0) == "-");
    CHECK(rtt_str(96.8, -1.0) == "-");
    CHECK(rtt_str(96.8, 107.6) == "107.6ms");
    CHECK(pct_str(false, 0.0) == "-");
    CHECK(pct_str(true, 12.5) == "12.50%");
  }

  TEST_CASE("bitrate: Kbps/Mbps 两档与两位小数") {
    CHECK(bitrate_str(0.0) == "0.00Kbps");
    CHECK(bitrate_str(0.0123) == "12.30Kbps");
    CHECK(bitrate_str(0.999) == "999.00Kbps");
    CHECK(bitrate_str(1.0) == "1.00Mbps");
    CHECK(bitrate_str(2.5) == "2.50Mbps");
    CHECK(bitrate_str(-1.0) == "0.00Kbps");
  }
}
