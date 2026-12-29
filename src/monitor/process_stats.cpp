#include "monitor/process_stats.h"

#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <cstdio>
#include <limits>

namespace ga::monitor {
namespace {

constexpr std::int64_t kMinSampleGapNs = 50'000'000LL;  // 50ms
constexpr std::int64_t kInstantWindowNs = 1'000'000'000LL;

bool read_process_cpu_ns(std::int64_t* out) {
  timespec ts{};
  if (::clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts) != 0) {
    return false;
  }
  if (ts.tv_sec < 0 || ts.tv_nsec < 0) {
    return false;
  }
  *out = static_cast<std::int64_t>(ts.tv_sec) * 1'000'000'000LL +
         static_cast<std::int64_t>(ts.tv_nsec);
  return true;
}

std::uint64_t read_rss_bytes() {
  FILE* f = std::fopen("/proc/self/statm", "r");
  if (f == nullptr) {
    return 0;
  }
  unsigned long long total = 0;
  unsigned long long resident = 0;
  const int n = std::fscanf(f, "%llu %llu", &total, &resident);
  std::fclose(f);
  if (n != 2) {
    return 0;
  }
  const long page = ::sysconf(_SC_PAGESIZE);
  if (page <= 0) {
    return 0;
  }
  const unsigned long long bytes =
      resident * static_cast<unsigned long long>(page);
  if (bytes > std::numeric_limits<std::uint64_t>::max()) {
    return 0;
  }
  return static_cast<std::uint64_t>(bytes);
}

}  // namespace

void ProcessStats::configure(int log_ms) {
  std::lock_guard<std::mutex> lock(mu_);
  log_ms_ = log_ms > 0 ? log_ms : 10000;
}

bool ProcessStats::sample(std::int64_t wall_ns) {
  std::int64_t cpu_ns = -1;
  if (!read_process_cpu_ns(&cpu_ns)) {
    cpu_ns = -1;
  }
  const std::uint64_t rss = read_rss_bytes();
  return add_sample(wall_ns, cpu_ns, rss);
}

bool ProcessStats::add_sample(std::int64_t wall_ns, std::int64_t cpu_ns,
                              std::uint64_t rss_bytes) {
  std::lock_guard<std::mutex> lock(mu_);
  if (!samples_.empty()) {
    const ProcSample& back = samples_.back();
    if (wall_ns <= back.wall_ns || wall_ns - back.wall_ns < kMinSampleGapNs) {
      return false;
    }
  }
  samples_.push_back(ProcSample{wall_ns, cpu_ns, rss_bytes});
  const int keep_ms = std::max(log_ms_, 1000);
  const std::int64_t cutoff =
      wall_ns - static_cast<std::int64_t>(keep_ms) * 1'000'000LL;
  // 保留窗口左缘外的一个锚点, 其余过期样本丢弃.
  while (samples_.size() >= 3 && samples_[1].wall_ns < cutoff) {
    samples_.pop_front();
  }
  while (samples_.size() > 4096) {
    samples_.pop_front();
  }
  return true;
}

ProcessStats::WindowValue ProcessStats::window_value(
    std::int64_t now_ns, std::int64_t window_ns) const {
  std::lock_guard<std::mutex> lock(mu_);
  WindowValue out;
  if (samples_.empty()) {
    return out;
  }
  const std::int64_t cutoff = now_ns - window_ns;
  std::size_t begin = 0;
  while (begin < samples_.size() && samples_[begin].wall_ns < cutoff) {
    ++begin;
  }
  if (begin >= samples_.size()) {
    begin = samples_.size() - 1;
  }
  std::uint64_t sum = 0;
  std::uint64_t n = 0;
  for (std::size_t i = begin; i < samples_.size(); ++i) {
    if (samples_[i].rss_bytes > 0) {
      sum += samples_[i].rss_bytes;
      ++n;
    }
  }
  if (n > 0) {
    out.rss_bytes = sum / n;
  }
  std::size_t base = begin;
  if (base + 1 >= samples_.size()) {
    if (base == 0) {
      return out;
    }
    --base;  // 窗口内只有一个样本时借用前一个样本算差分, 避免首样本恒为 -.
  }
  const ProcSample& b = samples_[base];
  const ProcSample& l = samples_.back();
  if (b.cpu_ns >= 0 && l.cpu_ns >= 0 && l.wall_ns > b.wall_ns &&
      l.cpu_ns >= b.cpu_ns) {
    const double dcpu = static_cast<double>(l.cpu_ns - b.cpu_ns);
    const double dwall = static_cast<double>(l.wall_ns - b.wall_ns);
    if (dwall > 0.0) {
      out.cpu_pct = dcpu / dwall * 100.0;
    }
  }
  return out;
}

double ProcessStats::instant_cpu_pct(std::int64_t now_ns) const {
  return window_value(now_ns, kInstantWindowNs).cpu_pct;
}

std::uint64_t ProcessStats::current_rss_bytes() const {
  std::lock_guard<std::mutex> lock(mu_);
  return samples_.empty() ? 0 : samples_.back().rss_bytes;
}

double ProcessStats::log_avg_cpu_pct(std::int64_t now_ns) const {
  const int log_ms = [&] {
    std::lock_guard<std::mutex> lock(mu_);
    return log_ms_;
  }();
  return window_value(now_ns, static_cast<std::int64_t>(log_ms) * 1'000'000LL)
      .cpu_pct;
}

std::uint64_t ProcessStats::log_avg_rss_bytes(std::int64_t now_ns) const {
  const int log_ms = [&] {
    std::lock_guard<std::mutex> lock(mu_);
    return log_ms_;
  }();
  return window_value(now_ns, static_cast<std::int64_t>(log_ms) * 1'000'000LL)
      .rss_bytes;
}

}  // namespace ga::monitor
