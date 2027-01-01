#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

#include "doctest.h"
#include "monitor/monitor.h"
#include "tools/watch.h"
#include "tools/watch_conn.h"

using ga::monitor::Snapshot;
using ga::monitor::SnapshotHeader;

namespace {

void send_all_bytes(int fd, const std::string& data) {
  std::size_t off = 0;
  while (off < data.size()) {
    const ssize_t n = ::send(fd, data.data() + off, data.size() - off, MSG_NOSIGNAL);
    if (n <= 0) {
      return;
    }
    off += static_cast<std::size_t>(n);
  }
}

std::string make_json_line(const std::string& build, double rtt_ms = 12.5,
                           std::uint32_t epoch = 1) {
  Snapshot snap;
  snap.header.role = static_cast<std::uint32_t>(ga::monitor::Role::kClient);
  snap.header.workers = 1;
  snap.header.epoch = epoch;
  snap.header.instance = "ga-cli";
  snap.header.pid = 4242;
  snap.header.start_ns = 1'000'000;
  snap.header.sampled_ns = 2'000'000;
  const std::size_t n = std::min<unsigned long>(build.size(),
                                                ga::monitor::kBuildMax - 1);
  std::memcpy(snap.header.build, build.data(), n);
  snap.slots.resize(1);
  snap.slots[0].active = 1;
  snap.slots[0].rtt_ms = rtt_ms;
  return ga::monitor::encode_snapshot(snap);
}

struct Pair {
  int a = -1;
  int b = -1;
  Pair() {
    int sv[2] = {-1, -1};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0) {
      a = sv[0];
      b = sv[1];
    }
  }
  ~Pair() {
    if (a >= 0) {
      ::close(a);
    }
    if (b >= 0) {
      ::close(b);
    }
  }
};

std::atomic<int> g_unix_counter{0};

struct OneShotUnixServer {
  std::string path;
  int lfd = -1;
  int cfd = -1;
  std::thread th;

  explicit OneShotUnixServer(const std::string& payload) {
    path = "/tmp/ga-watch-conn-" + std::to_string(::getpid()) + "-" +
           std::to_string(g_unix_counter.fetch_add(1));
    ::unlink(path.c_str());
    lfd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    REQUIRE(lfd >= 0);
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, path.c_str(), path.size() + 1);
    REQUIRE(::bind(lfd, reinterpret_cast<const sockaddr*>(&addr),
                   sizeof(addr)) == 0);
    REQUIRE(::listen(lfd, 1) == 0);
    th = std::thread([this, payload] {
      const int c = ::accept(lfd, nullptr, nullptr);
      if (c >= 0) {
        cfd = c;
        send_all_bytes(c, payload);
      }
    });
  }

  void finish() {
    if (th.joinable()) {
      th.join();
    }
    if (cfd >= 0) {
      ::close(cfd);
      cfd = -1;
    }
    if (lfd >= 0) {
      ::close(lfd);
      lfd = -1;
    }
    ::unlink(path.c_str());
  }

  ~OneShotUnixServer() { finish(); }
};

}  // namespace

TEST_CASE("watch conn: base name and discovery") {
  CHECK(ga::watch::base_name("/run/ga-one/monitor.sock") == "ga-one");
  CHECK(ga::watch::base_name("monitor.sock") == "monitor.sock");
  CHECK(ga::watch::base_name("/foo/bar/") == "bar");
  CHECK(ga::watch::base_name("") == "");

  ::setenv("GA_WATCH_RUN_DIR", "/tmp/ga-watch-no-such-run-dir", 1);
  CHECK(ga::watch::discover_sockets().empty());
  ::unsetenv("GA_WATCH_RUN_DIR");
}

TEST_CASE("watch conn: read_snapshot_line framing and decode errors") {
  Snapshot snap;
  std::string raw;
  std::string err;
  {
    Pair p;
    CHECK_FALSE(ga::watch::read_snapshot_line(p.a, &snap, &raw, &err, 20));
    CHECK(err == "timeout waiting for snapshot");
  }
  {
    Pair p;
    send_all_bytes(p.b, make_json_line("watch-build"));
    CHECK(ga::watch::read_snapshot_line(p.a, &snap, &raw, &err, 100));
    CHECK(snap.slots.size() == 1);
    CHECK(snap.slots[0].rtt_ms == doctest::Approx(12.5));
    CHECK(raw.find("\"proto\"") != std::string::npos);
  }
  {
    Pair p;
    send_all_bytes(p.b, make_json_line("watch-build", 21.0, 2));
    CHECK(ga::watch::read_snapshot_line(p.a, &snap, &raw, &err, 100));
    CHECK(snap.slots[0].rtt_ms == doctest::Approx(21.0));
  }
  {
    Pair p;
    ::close(p.b);
    p.b = -1;
    CHECK_FALSE(ga::watch::read_snapshot_line(p.a, &snap, &raw, &err, 100));
    CHECK(err == "daemon closed socket");
  }
  {
    Pair p;
    send_all_bytes(p.b, "{\"magic\":1}\n");
    CHECK_FALSE(ga::watch::read_snapshot_line(p.a, &snap, &raw, &err, 100));
    CHECK_FALSE(err.empty());
  }
  {
    Pair p;
    send_all_bytes(p.b, "not json\n");
    CHECK_FALSE(ga::watch::read_snapshot_line(p.a, &snap, &raw, &err, 100));
    CHECK_FALSE(err.empty());
  }
  {
    const std::string big(ga::monitor::kMaxSnapshotJsonBytes + 10, 'x');
    Snapshot out;
    std::string e;
    CHECK_FALSE(ga::monitor::decode_snapshot(big, &out, &e));
    CHECK(e == "decode: bad line length");
  }
}

TEST_CASE("watch conn: connect_unix failures") {
  int fd = -1;
  std::string err;
  CHECK_FALSE(ga::watch::connect_unix("", &fd, &err));
  CHECK(err.find("1..107") != std::string::npos);
  CHECK_FALSE(ga::watch::connect_unix(std::string(200, 'a'), &fd, &err));
  CHECK_FALSE(ga::watch::connect_unix("/tmp/ga-watch-no-such.sock", &fd, &err));
  CHECK(err.find("connect ") == 0);
}

TEST_CASE("watch conn: cmd_watch --once paths") {
  auto run_cmd = [](OneShotUnixServer& srv, const char* build) {
    std::vector<std::string> args = {"--once", "--socket", srv.path};
    std::vector<char*> av;
    for (std::string& a : args) {
      av.push_back(a.data());
    }
    av.push_back(nullptr);
    return ga::watch::cmd_watch(static_cast<int>(args.size()), av.data(), build);
  };
  {
    OneShotUnixServer srv("not json\n");
    CHECK(run_cmd(srv, nullptr) == 1);
  }
  {
    OneShotUnixServer srv(make_json_line("other-build"));
    CHECK(run_cmd(srv, "watch-build") == 1);
  }
  {
    OneShotUnixServer srv(make_json_line("watch-build"));
    CHECK(run_cmd(srv, "watch-build") == 0);
  }
  {
    char arg0[] = "watch";
    char arg1[] = "--recent-average";
    char* args[] = {arg0, arg1, nullptr};
    CHECK(ga::watch::cmd_watch(2, args, "watch-build") == 2);
  }
  {
    char arg0[] = "--once";
    char* args[] = {arg0, nullptr};
    ::setenv("GA_WATCH_RUN_DIR", "/tmp/ga-watch-no-such-run-dir", 1);
    CHECK(ga::watch::cmd_watch(1, args, "watch-build") == 2);
    ::unsetenv("GA_WATCH_RUN_DIR");
  }
  {
    char arg0[] = "--once";
    char arg1[] = "--socket";
    char* args[] = {arg0, arg1, nullptr};
    CHECK(ga::watch::cmd_watch(2, args, "watch-build") == 2);
  }
  {
    char arg0[] = "--help";
    char* args[] = {arg0, nullptr};
    CHECK(ga::watch::cmd_watch(1, args, "watch-build") == 0);
  }
}
