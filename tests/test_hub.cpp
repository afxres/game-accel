#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "doctest.h"
#include "monitor/hub.h"
#include "monitor/monitor.h"

// MonitorHub 的槽位发布/清空与 WatchServer 的 Unix socket 推送.

using ga::monitor::MonitorHub;
using ga::monitor::Role;
using ga::monitor::SlotSnapshot;
using ga::monitor::Snapshot;
using ga::monitor::WatchServer;

namespace {

bool recv_frame(int fd, std::vector<std::uint8_t>* out) {
  std::uint8_t prefix[4] = {};
  std::size_t got = 0;
  while (got < sizeof(prefix)) {
    pollfd p{fd, POLLIN, 0};
    const int rc = ::poll(&p, 1, 2000);
    if (rc <= 0) {
      return false;
    }
    const ssize_t n = ::recv(fd, prefix + got, sizeof(prefix) - got, 0);
    if (n <= 0) {
      return false;
    }
    got += static_cast<std::size_t>(n);
  }
  std::uint32_t payload = 0;
  std::memcpy(&payload, prefix, sizeof(payload));
  out->resize(4 + payload);
  std::memcpy(out->data(), prefix, sizeof(prefix));
  got = 4;
  while (got < out->size()) {
    pollfd p{fd, POLLIN, 0};
    const int rc = ::poll(&p, 1, 2000);
    if (rc <= 0) {
      return false;
    }
    const ssize_t n = ::recv(fd, out->data() + got, out->size() - got, 0);
    if (n <= 0) {
      return false;
    }
    got += static_cast<std::size_t>(n);
  }
  return true;
}

int connect_test_unix(const std::string& path) {
  const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    return -1;
  }
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  std::memcpy(addr.sun_path, path.c_str(), path.size() + 1);
  if (::connect(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) !=
      0) {
    ::close(fd);
    return -1;
  }
  return fd;
}

}  // namespace

TEST_CASE("monitor: hub publish/clear and epoch") {
  MonitorHub hub(Role::kServer, 2, "build-x", 2000, 10000);
  Snapshot s = hub.snapshot();
  CHECK(s.header.workers == 2);
  CHECK(s.header.role == static_cast<std::uint32_t>(Role::kServer));
  CHECK(s.header.sample_ms == 2000);
  CHECK(s.header.rss_bytes > 0);
  CHECK(std::string(s.header.build) == "build-x");
  // [PROC] 日志抢占: 同一周期只有一个线程成功, 满一个周期后再次放行.
  CHECK(hub.claim_proc_log(10'000'000'000LL, 10'000'000'000LL));
  CHECK_FALSE(hub.claim_proc_log(11'000'000'000LL, 10'000'000'000LL));
  CHECK(hub.claim_proc_log(20'000'000'000LL, 10'000'000'000LL));
  CHECK(s.slots.size() == 2);
  CHECK(s.slots[0].active == 0);
  const std::uint32_t e0 = s.header.epoch;

  SlotSnapshot slot;
  slot.link_rate_bps = 8'000'000.0;
  hub.publish(0, slot);
  s = hub.snapshot();
  CHECK(s.header.epoch == e0 + 1);
  CHECK(s.slots[0].active == 1);
  CHECK(s.slots[0].seq == 1);
  CHECK(s.slots[0].link_rate_bps == doctest::Approx(8'000'000.0));

  // 越界槽位被忽略, epoch 不动.
  hub.publish(9, slot);
  CHECK(hub.snapshot().header.epoch == e0 + 1);

  hub.clear(0);
  s = hub.snapshot();
  CHECK(s.header.epoch == e0 + 2);
  CHECK(s.slots[0].active == 0);
  hub.clear(0);  // already idle: no extra epoch bump
  CHECK(hub.snapshot().header.epoch == e0 + 2);
}

TEST_CASE("monitor: watch server pushes snapshots and cleans socket") {
  char dir[] = "/tmp/ga-mon-XXXXXX";
  REQUIRE(::mkdtemp(dir) != nullptr);
  const std::string path = std::string(dir) + "/monitor.sock";

  MonitorHub hub(Role::kClient, 1, "watch-build");
  WatchServer server;
  std::string err;
  REQUIRE(server.start(&hub, path, &err));

  const int fd = connect_test_unix(path);
  REQUIRE(fd >= 0);

  std::vector<std::uint8_t> wire;
  REQUIRE(recv_frame(fd, &wire));
  Snapshot s;
  REQUIRE(ga::monitor::decode_snapshot(wire, &s, &err));
  CHECK(s.header.workers == 1);
  CHECK(s.header.role == static_cast<std::uint32_t>(Role::kClient));
  CHECK(std::string(s.header.build) == "watch-build");
  CHECK(s.slots[0].active == 0);

  SlotSnapshot slot;
  slot.rx_mbps = 12.5;
  hub.publish(0, slot);
  wire.clear();
  REQUIRE(recv_frame(fd, &wire));
  REQUIRE(ga::monitor::decode_snapshot(wire, &s, &err));
  CHECK(s.slots[0].active == 1);
  CHECK(s.slots[0].rx_mbps == doctest::Approx(12.5));

  hub.clear(0);
  wire.clear();
  REQUIRE(recv_frame(fd, &wire));
  REQUIRE(ga::monitor::decode_snapshot(wire, &s, &err));
  CHECK(s.slots[0].active == 0);

  ::close(fd);
  server.stop();
  struct stat st {};
  CHECK(::stat(path.c_str(), &st) != 0);
  CHECK(errno == ENOENT);
  CHECK(::rmdir(dir) == 0);
}

TEST_CASE("monitor: hub clamps workers and watch server validates path") {
  MonitorHub zero(Role::kServer, 0, nullptr);
  CHECK(zero.snapshot().header.workers == 1);
  CHECK(zero.snapshot().slots.size() == 1);
  MonitorHub huge(Role::kServer, 1000, "x");
  CHECK(huge.snapshot().header.workers == ga::monitor::kMaxWorkers);
  CHECK(huge.snapshot().slots.size() == ga::monitor::kMaxWorkers);

  WatchServer server;
  std::string err;
  CHECK_FALSE(server.start(nullptr, "/tmp/x.sock", &err));
  CHECK(err == "monitor hub is null");

  err.clear();
  CHECK_FALSE(server.start(&zero, "", &err));
  CHECK(err.find("socket path") != std::string::npos);

  const std::string too_long(120, 'x');
  err.clear();
  CHECK_FALSE(server.start(&zero, too_long, &err));
  CHECK(err.find("socket path") != std::string::npos);

  const std::string missing_dir =
      "/tmp/ga-hub-missing-" + std::to_string(::getpid()) + "/monitor.sock";
  err.clear();
  CHECK_FALSE(server.start(&zero, missing_dir, &err));
  CHECK(err.find("bind") != std::string::npos);

  // 已存在的同名文件/旧 socket 被清掉后重新监听.
  char dir[] = "/tmp/ga-hub-XXXXXX";
  REQUIRE(::mkdtemp(dir) != nullptr);
  const std::string path = std::string(dir) + "/monitor.sock";
  const int stale = ::open(path.c_str(), O_CREAT | O_WRONLY, 0600);
  REQUIRE(stale >= 0);
  ::close(stale);
  err.clear();
  REQUIRE(server.start(&zero, path, &err));
  const int fd = connect_test_unix(path);
  REQUIRE(fd >= 0);
  std::vector<std::uint8_t> wire;
  REQUIRE(recv_frame(fd, &wire));
  Snapshot s;
  REQUIRE(ga::monitor::decode_snapshot(wire, &s, &err));
  CHECK(s.header.workers == 1);
  ::close(fd);
  server.stop();
  CHECK(::rmdir(dir) == 0);
}

TEST_CASE("monitor: watch server rejects directory path and drops bad clients") {
  char dir[] = "/tmp/ga-hub-drop-XXXXXX";
  REQUIRE(::mkdtemp(dir) != nullptr);
  MonitorHub hub(Role::kServer, 1, "hub-drop");
  WatchServer server;
  std::string err;
  CHECK_FALSE(server.start(&hub, std::string(dir), &err));
  CHECK(err.find("unlink") != std::string::npos);

  const std::string path = std::string(dir) + "/monitor.sock";
  REQUIRE(server.start(&hub, path, &err));

  const int c1 = connect_test_unix(path);
  REQUIRE(c1 >= 0);
  std::vector<std::uint8_t> wire;
  REQUIRE(recv_frame(c1, &wire));
  // 半关闭写端: 服务端读到 EOF 后把这条连接丢掉, 不能卡住后续广播.
  ::shutdown(c1, SHUT_WR);
  ::usleep(150'000);

  SlotSnapshot slot;
  slot.rx_mbps = 7.5;
  hub.publish(0, slot);
  ::usleep(150'000);

  const int c2 = connect_test_unix(path);
  REQUIRE(c2 >= 0);
  REQUIRE(recv_frame(c2, &wire));
  Snapshot s;
  REQUIRE(ga::monitor::decode_snapshot(wire, &s, &err));
  CHECK(s.slots[0].active == 1);
  CHECK(s.slots[0].rx_mbps == doctest::Approx(7.5));

  // 直接关掉对端后继续广播: 发送失败只丢这一条连接, 新连接仍能收到快照.
  ::close(c2);
  slot.rx_mbps = 8.5;
  hub.publish(0, slot);
  ::usleep(150'000);
  const int c3 = connect_test_unix(path);
  REQUIRE(c3 >= 0);
  REQUIRE(recv_frame(c3, &wire));
  REQUIRE(ga::monitor::decode_snapshot(wire, &s, &err));
  CHECK(s.slots[0].rx_mbps == doctest::Approx(8.5));

  ::close(c3);
  ::close(c1);
  server.stop();
  CHECK(::rmdir(dir) == 0);
}

TEST_CASE("monitor: watch server rejects 17th client and closes clients on stop") {
  char dir[] = "/tmp/ga-hub-limit-XXXXXX";
  REQUIRE(::mkdtemp(dir) != nullptr);
  const std::string path = std::string(dir) + "/monitor.sock";
  {
    MonitorHub hub(Role::kClient, 1, "hub-stop");
    WatchServer server;
    std::string err;
    REQUIRE(server.start(&hub, path, &err));
    const int fd = connect_test_unix(path);
    REQUIRE(fd >= 0);
    std::vector<std::uint8_t> wire;
    REQUIRE(recv_frame(fd, &wire));
    server.stop();
    pollfd p{fd, POLLIN, 0};
    REQUIRE(::poll(&p, 1, 1000) > 0);
    std::uint8_t byte = 0;
    CHECK(::recv(fd, &byte, 1, 0) == 0);
    ::close(fd);
  }
  ::unlink(path.c_str());
  const std::string path2 = std::string(dir) + "/monitor2.sock";
  {
    MonitorHub hub(Role::kClient, 1, "hub-limit");
    WatchServer server;
    std::string err;
    REQUIRE(server.start(&hub, path2, &err));
    std::vector<int> clients;
    std::vector<std::uint8_t> wire;
    for (int i = 0; i < 16; ++i) {
      const int fd = connect_test_unix(path2);
      REQUIRE(fd >= 0);
      wire.clear();
      REQUIRE(recv_frame(fd, &wire));
      clients.push_back(fd);
    }
    const int extra = connect_test_unix(path2);
    REQUIRE(extra >= 0);
    pollfd p{extra, POLLIN, 0};
    REQUIRE(::poll(&p, 1, 1000) > 0);
    std::uint8_t byte = 0;
    CHECK(::recv(extra, &byte, 1, 0) <= 0);
    ::close(extra);
    for (const int fd : clients) {
      ::close(fd);
    }
    server.stop();
  }
  CHECK(::rmdir(dir) == 0);
}
