#include "tools/format.h"

#include <cstdio>

namespace ga::fmt {

void bitrate(double mbps, char* out, std::size_t size) {
  if (mbps < 0.0) {
    mbps = 0.0;
  }
  if (mbps < 1.0) {
    std::snprintf(out, size, "%.2fKbps", mbps * 1000.0);
  } else {
    std::snprintf(out, size, "%.2fMbps", mbps);
  }
}

void rtt_ms(double instant, double avg, char* out, std::size_t size) {
  if (instant < 0.0 || avg < 0.0) {
    std::snprintf(out, size, "-");
    return;
  }
  std::snprintf(out, size, "%.1fms", avg);
}

void pct(bool known, double value, char* out, std::size_t size) {
  if (!known) {
    std::snprintf(out, size, "-");
    return;
  }
  std::snprintf(out, size, "%.2f%%", value);
}

void bytes(std::uint64_t n, char* out, std::size_t size) {
  constexpr double kKb = 1024.0;
  constexpr double kMb = kKb * 1024.0;
  constexpr double kGb = kMb * 1024.0;
  constexpr double kTb = kGb * 1024.0;
  constexpr double kPb = kTb * 1024.0;
  const double v = static_cast<double>(n);
  if (v < kKb) {
    std::snprintf(out, size, "%lluB", static_cast<unsigned long long>(n));
  } else if (v < kMb) {
    std::snprintf(out, size, "%.1fKB", v / kKb);
  } else if (v < kGb) {
    std::snprintf(out, size, "%.1fMB", v / kMb);
  } else if (v < kTb) {
    std::snprintf(out, size, "%.2fGB", v / kGb);
  } else if (v < kPb) {
    std::snprintf(out, size, "%.2fTB", v / kTb);
  } else {
    std::snprintf(out, size, "%.2fPB", v / kPb);
  }
}

}  // namespace ga::fmt
