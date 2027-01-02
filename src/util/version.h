#pragma once

#include <cstdio>
#include <string>

#ifndef GA_VERSION
#define GA_VERSION "unknown"
#endif
#ifndef GA_GIT_REV
#define GA_GIT_REV "unknown"
#endif
#ifndef GA_BUILD_TIME
#define GA_BUILD_TIME "unknown"
#endif
#ifndef GA_BUILD_ID
#define GA_BUILD_ID "unknown"
#endif

namespace ga::version {

inline std::string commit_hash() {
  const std::string id = GA_BUILD_ID;
  const std::size_t at = id.find('@');
  return at == std::string::npos ? id : id.substr(0, at);
}

inline bool dirty() {
  const std::string rev = GA_GIT_REV;
  constexpr const char* kSuffix = "-dirty";
  const std::size_t n = 6;
  return rev.size() >= n && rev.compare(rev.size() - n, n, kSuffix) == 0;
}

inline void print_header(const char* name) {
  std::printf("%s %s\n", name, GA_VERSION);
  std::printf("commit   %s%s\n", commit_hash().c_str(),
              dirty() ? "-dirty" : "");
  std::printf("built    %s\n", GA_BUILD_TIME);
}

}  // namespace ga::version
