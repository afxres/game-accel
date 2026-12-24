#include "tools/keygen.h"

#include <fcntl.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <string>

#include "crypto/keys.h"

namespace ga::tools {

int cmd_keygen(int argc, char** argv) {
  std::string out_path;
  for (int i = 0; i < argc; ++i) {
    const std::string arg = argv[i];
    if (arg == "--out" && i + 1 < argc) {
      out_path = argv[++i];
    } else {
      std::fprintf(stderr, "unknown argument: %s\n", arg.c_str());
      return 2;
    }
  }
  ga::crypto::Psk psk{};
  if (!ga::crypto::random_bytes(psk.data(), psk.size())) {
    std::fprintf(stderr, "rng failed\n");
    return 1;
  }
  const std::string hex = ga::crypto::psk_to_hex(psk);
  if (out_path.empty()) {
    std::printf("%s\n", hex.c_str());
    return 0;
  }
  // 0600, 且显式指定而不是事后 chmod: 事后再改权限, 中间有一个窗口期文件是
  // 全世界可读的.
  const int fd = ::open(out_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
  if (fd < 0) {
    std::fprintf(stderr, "cannot create %s: %s\n", out_path.c_str(),
                 std::strerror(errno));
    return 1;
  }
  const std::string line = hex + "\n";
  const ssize_t wrote = ::write(fd, line.data(), line.size());
  ::close(fd);
  if (wrote != static_cast<ssize_t>(line.size())) {
    std::fprintf(stderr, "short write to %s\n", out_path.c_str());
    return 1;
  }
  std::printf("wrote %s (32 bytes, hex, mode 0600)\n", out_path.c_str());
  std::printf("copy it to the peer, then delete every other copy\n");
  return 0;
}

}  // namespace ga::tools
