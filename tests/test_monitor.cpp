#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "doctest.h"
#include "monitor/hub.h"
#include "monitor/monitor.h"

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

TEST_CASE("monitor: snapshot encode/decode roundtrip and validation") {
  Snapshot s;
  s.header.role = static_cast<std::uint32_t>(Role::kServer);
  s.header.pid = 1234;
  s.header.start_ns = 10;
  s.header.sampled_ns = 20;
  std::snprintf(s.header.build, sizeof(s.header.build), "abc123");
  s.slots.resize(2);
  s.slots[0].active = 1;
  s.slots[0].link_rate_bps = 42'000'000.0;
  s.slots[0].relay_flows = 3;
  s.slots[0].relay_pinned = 1;
  s.slots[0].relay_max = 64;
  s.slots[0].relay_pinned_max = 16;
  s.slots[1].active = 0;

  const std::vector<std::uint8_t> wire = ga::monitor::encode_snapshot(s);
  REQUIRE_FALSE(wire.empty());
  CHECK(ga::monitor::peek_frame_total(wire) ==
        static_cast<std::int32_t>(wire.size()));

  Snapshot out;
  std::string err;
  REQUIRE(ga::monitor::decode_snapshot(wire, &out, &err));
  CHECK(out.header.magic == ga::monitor::kMagic);
  CHECK(out.header.proto == ga::monitor::kProtoVersion);
  CHECK(out.header.workers == 2);
  CHECK(out.header.pid == 1234);
  CHECK(std::string(out.header.build) == "abc123");
  REQUIRE(out.slots.size() == 2);
  CHECK(out.slots[0].active == 1);
  CHECK(out.slots[0].link_rate_bps == doctest::Approx(42'000'000.0));
  CHECK(out.slots[0].relay_flows == 3);
  CHECK(out.slots[0].relay_pinned == 1);
  CHECK(out.slots[0].relay_max == 64);
  CHECK(out.slots[0].relay_pinned_max == 16);
  CHECK(out.slots[1].active == 0);

  // 长度, magic, 协议版本, worker 数任何一项错都必须拒绝.
  std::vector<std::uint8_t> bad = wire;
  bad.pop_back();
  err.clear();
  CHECK_FALSE(ga::monitor::decode_snapshot(bad, &out, &err));
  CHECK_FALSE(err.empty());

  bad = wire;
  bad[4] ^= 0xFFu;
  err.clear();
  CHECK_FALSE(ga::monitor::decode_snapshot(bad, &out, &err));

  bad = wire;
  std::uint32_t proto = 999;
  std::memcpy(bad.data() + 8, &proto, sizeof(proto));
  err.clear();
  CHECK_FALSE(ga::monitor::decode_snapshot(bad, &out, &err));
  CHECK(err.find("protocol") != std::string::npos);

  CHECK(ga::monitor::peek_frame_total(std::span<const std::uint8_t>(
            wire.data(), 2)) == 0);
  CHECK(ga::monitor::peek_frame_total(std::span<const std::uint8_t>(
            wire.data(), 4)) == static_cast<std::int32_t>(wire.size()));
}

TEST_CASE("monitor: hub publish/clear and epoch") {
  MonitorHub hub(Role::kServer, 2, "build-x");
  Snapshot s = hub.snapshot();
  CHECK(s.header.workers == 2);
  CHECK(s.header.role == static_cast<std::uint32_t>(Role::kServer));
  CHECK(std::string(s.header.build) == "build-x");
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
