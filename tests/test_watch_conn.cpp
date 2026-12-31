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
#include "util/clock.h"
#include "tools/watch.h"
#include "tools/watch_conn.h"

using ga::monitor::Snapshot;
using ga::watch::Conn;
using ga::monitor::SnapshotHeader;
using ga::monitor::SlotSnapshot;

namespace {

void set_prefix(std::vector<std::uint8_t>* buf, std::uint32_t payload) {
  std::memcpy(buf->data(), &payload, sizeof(payload));
}

void send_all_bytes(int fd, const std::vector<std::uint8_t>& data) {
  std::size_t off = 0;
  while (off < data.size()) {
    const ssize_t n =
        ::send(fd, data.data() + off, data.size() - off, MSG_NOSIGNAL);
    if (n <= 0) {
      return;
    }
    off += static_cast<std::size_t>(n);
  }
}

std::vector<std::uint8_t> make_frame(const std::string& build,
                                     double rtt_ms = 12.5,
                                     std::uint32_t epoch = 1) {
  Snapshot snap;
  snap.header.role = static_cast<std::uint32_t>(ga::monitor::Role::kClient);
  snap.header.workers = 1;
  snap.header.epoch = epoch;
  snap.header.build[0] = '\0';
  const std::size_t n = std::min<unsigned long>(build.size(),
                                                ga::monitor::kBuildMax);
  std::memcpy(snap.header.build, build.data(), n);
  snap.slots.resize(1);
  snap.slots[0].active = 1;
  snap.slots[0].rtt_ms = rtt_ms;
  return ga::monitor::encode_snapshot(snap);
}

std::vector<std::uint8_t> make_bad_length_header_frame(
    std::uint32_t proto, std::uint32_t magic = ga::monitor::kMagic,
    const std::string& build = "") {
  SnapshotHeader hdr;
  hdr.magic = magic;
  hdr.proto = proto;
  hdr.role = static_cast<std::uint32_t>(ga::monitor::Role::kClient);
  hdr.workers = 0;
  const std::size_t n = std::min<unsigned long>(build.size(),
                                                ga::monitor::kBuildMax);
  std::memcpy(hdr.build, build.data(), n);
  std::vector<std::uint8_t> buf(4 + sizeof(hdr), 0);
  set_prefix(&buf, static_cast<std::uint32_t>(sizeof(hdr)));
  std::memcpy(buf.data() + 4, &hdr, sizeof(hdr));
  return buf;
}

struct Pair {
  int a = -1;
  int b = -1;
  Pair() {
    int sv[2] = {-1, -1};
    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0) {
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

  explicit OneShotUnixServer(const std::vector<std::uint8_t>& payload) {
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

TEST_CASE("watch conn: base name, header checks and file stamps") {
  CHECK(ga::watch::base_name("/run/ga-one/monitor.sock") == "ga-one");
  CHECK(ga::watch::base_name("monitor.sock") == "monitor.sock");
  CHECK(ga::watch::base_name("/foo/bar/") == "bar");
  CHECK(ga::watch::base_name("") == "");

  SnapshotHeader h;
  h.magic = ga::monitor::kMagic;
  h.proto = ga::monitor::kProtoVersion;
  std::memcpy(h.build, "same-build", 10);
  CHECK_FALSE(ga::watch::header_needs_reexec(h, "same-build"));
  CHECK(ga::watch::header_needs_reexec(h, "other-build"));
  h.proto = ga::monitor::kProtoVersion + 1;
  CHECK(ga::watch::header_needs_reexec(h, "same-build"));
  h.magic = 0;
  CHECK_FALSE(ga::watch::header_needs_reexec(h, "other-build"));
  CHECK(ga::watch::header_build(h).find("same-build") != std::string::npos);

  h.magic = ga::monitor::kMagic;
  h.proto = ga::monitor::kProtoVersion + 1;
  CHECK(ga::watch::header_mismatch_error(h, "watch").find("protocol daemon") !=
        std::string::npos);
  h.proto = ga::monitor::kProtoVersion;
  CHECK(ga::watch::header_mismatch_error(h, nullptr).find("watch build ?") !=
        std::string::npos);

  const std::vector<std::uint8_t> frame = make_frame("same-build");
  SnapshotHeader parsed;
  CHECK(ga::watch::parse_header_bytes(frame.data(), 4, &parsed) == false);
  CHECK(ga::watch::parse_header_bytes(frame.data(), frame.size(), &parsed));
  CHECK(parsed.magic == ga::monitor::kMagic);
  auto bad_magic = frame;
  SnapshotHeader zero{};
  zero.magic = 0;
  std::memcpy(bad_magic.data() + 4, &zero, sizeof(zero));
  CHECK_FALSE(
      ga::watch::parse_header_bytes(bad_magic.data(), bad_magic.size(), &parsed));

  CHECK_FALSE(ga::watch::file_stamp("").ok);
  CHECK_FALSE(ga::watch::file_stamp("/no/such/watch-stamp-file").ok);
  char tmpl[] = "/tmp/ga-watch-stamp-XXXXXX";
  const int fd = ::mkstemp(tmpl);
  REQUIRE(fd >= 0);
  const std::array<std::uint8_t, 4> data{1, 2, 3, 4};
  REQUIRE(::write(fd, data.data(), data.size()) ==
          static_cast<ssize_t>(data.size()));
  ::close(fd);
  const ga::watch::FileStamp s1 = ga::watch::file_stamp(tmpl);
  CHECK(s1.ok);
  CHECK(ga::watch::same_file_stamp(s1, s1));
  const ga::watch::FileStamp bad_stamp = ga::watch::file_stamp("/no/such");
  CHECK_FALSE(ga::watch::same_file_stamp(s1, bad_stamp));
  FILE* f = std::fopen(tmpl, "ab");
  REQUIRE(f != nullptr);
  std::fputc(5, f);
  std::fclose(f);
  const ga::watch::FileStamp s2 = ga::watch::file_stamp(tmpl);
  CHECK_FALSE(ga::watch::same_file_stamp(s1, s2));
  ::unlink(tmpl);

  CHECK_FALSE(ga::watch::self_exe_path().empty());

  ::setenv("GA_WATCH_RUN_DIR", "/tmp/ga-watch-no-such-run-dir", 1);
  CHECK(ga::watch::discover_sockets().empty());
  ::unsetenv("GA_WATCH_RUN_DIR");
}

TEST_CASE("watch conn: read_exact_timeout and read_one_frame framing errors") {
  {
    Pair p;
    std::array<std::uint8_t, 1> b{};
    CHECK_FALSE(ga::watch::read_exact_timeout(p.a, b.data(), 1, 0));
  }
  {
    Pair p;
    const std::vector<std::uint8_t> two = {1, 2};
    send_all_bytes(p.b, two);
    std::array<std::uint8_t, 4> b{};
    CHECK_FALSE(ga::watch::read_exact_timeout(p.a, b.data(), 4, 10));
    CHECK(b[0] == 1);
    CHECK(b[1] == 2);
  }
  {
    Pair p;
    const std::vector<std::uint8_t> four = {1, 2, 3, 4};
    send_all_bytes(p.b, four);
    std::array<std::uint8_t, 4> b{};
    CHECK(ga::watch::read_exact_timeout(p.a, b.data(), 4, 100));
    CHECK(std::equal(b.begin(), b.end(), four.begin()));
  }
  {
    Pair p;
    ::close(p.b);
    p.b = -1;
    std::array<std::uint8_t, 1> b{};
    CHECK_FALSE(ga::watch::read_exact_timeout(p.a, b.data(), 1, 100));
  }

  Snapshot snap;
  SnapshotHeader hdr;
  std::string err;
  {
    Pair p;
    CHECK_FALSE(ga::watch::read_one_frame(p.a, &snap, &hdr, &err, 1));
    CHECK(err == "timeout waiting for snapshot");
  }
  {
    Pair p;
    std::vector<std::uint8_t> buf(4, 0);
    set_prefix(&buf, 4);
    send_all_bytes(p.b, buf);
    CHECK_FALSE(ga::watch::read_one_frame(p.a, &snap, &hdr, &err, 100));
    CHECK(err == "bad frame length");
  }
  {
    Pair p;
    std::vector<std::uint8_t> buf(4 + sizeof(SnapshotHeader), 0);
    set_prefix(&buf, static_cast<std::uint32_t>(sizeof(SnapshotHeader)));
    send_all_bytes(p.b, std::vector<std::uint8_t>(buf.begin(), buf.begin() + 7));
    ::shutdown(p.b, SHUT_WR);
    CHECK_FALSE(ga::watch::read_one_frame(p.a, &snap, &hdr, &err, 100));
    CHECK(err == "truncated snapshot frame");
  }
  {
    Pair p;
    std::vector<std::uint8_t> buf(4 + sizeof(SnapshotHeader), 0);
    const std::uint32_t payload =
        static_cast<std::uint32_t>(sizeof(SnapshotHeader) +
                                   ga::monitor::kMaxWorkers *
                                       sizeof(SlotSnapshot) +
                                   1);
    set_prefix(&buf, payload);
    send_all_bytes(p.b, buf);
    CHECK_FALSE(ga::watch::read_one_frame(p.a, &snap, &hdr, &err, 100));
    CHECK(err == "bad frame length");
  }
  {
    Pair p;
    std::vector<std::uint8_t> buf(4 + sizeof(SnapshotHeader), 0);
    const std::uint32_t payload = static_cast<std::uint32_t>(
        sizeof(SnapshotHeader) + sizeof(SlotSnapshot));
    set_prefix(&buf, payload);
    send_all_bytes(p.b, buf);
    const std::array<std::uint8_t, 5> partial{1, 2, 3, 4, 5};
    send_all_bytes(p.b, std::vector<std::uint8_t>(partial.begin(), partial.end()));
    ::shutdown(p.b, SHUT_WR);
    CHECK_FALSE(ga::watch::read_one_frame(p.a, &snap, &hdr, &err, 100));
    CHECK(err == "truncated snapshot frame");
  }
  {
    Pair p;
    const std::vector<std::uint8_t> wire = make_frame("watch-build");
    send_all_bytes(p.b, wire);
    CHECK(ga::watch::read_one_frame(p.a, &snap, &hdr, &err, 100));
    REQUIRE(snap.slots.size() == 1);
    CHECK(snap.slots[0].rtt_ms == doctest::Approx(12.5));
    CHECK(hdr.magic == ga::monitor::kMagic);
  }
  {
    Pair p;
    const std::vector<std::uint8_t> wire =
        make_bad_length_header_frame(ga::monitor::kProtoVersion);
    send_all_bytes(p.b, wire);
    CHECK_FALSE(ga::watch::read_one_frame(p.a, &snap, &hdr, &err, 100));
    CHECK(err.find("bad worker count") != std::string::npos);
    CHECK(hdr.magic == ga::monitor::kMagic);
  }
}

TEST_CASE("watch conn: pump_conn state machine edge paths") {
  const std::string build = "watch-build";
  {
    Conn c;
    ga::watch::pump_conn(&c, build.c_str(), false, 300'000'000'000LL);
    CHECK(c.fd == -1);
  }
  {
    Pair p;
    Conn c;
    c.fd = p.a;
    c.buf = make_frame(build, 21.0, 1);
    ga::watch::pump_conn(&c, build.c_str(), false, 300'000'000'000LL);
    CHECK(c.have);
    CHECK(c.snap.slots.size() == 1);
    CHECK(c.history[0].size() == 1);
    c.buf = make_frame(build, 22.0, 2);
    ga::watch::pump_conn(&c, build.c_str(), false, 300'000'000'000LL);
    CHECK(c.history[0].size() == 2);
    p.a = -1;
  }
  {
    Pair p;
    Conn c;
    c.fd = p.a;
    c.buf.assign(4, 0);
    set_prefix(&c.buf, 0x7fffffff);
    ga::watch::pump_conn(&c, build.c_str(), false, 300'000'000'000LL);
    CHECK(c.fd >= 0);
    CHECK(c.err.empty());

    c.buf = make_bad_length_header_frame(ga::monitor::kProtoVersion + 1,
                                         ga::monitor::kMagic, build);
    set_prefix(&c.buf, 0x7fffffff);
    ga::watch::pump_conn(&c, build.c_str(), false, 300'000'000'000LL);
    CHECK(c.fd == -1);
    CHECK(c.build_mismatch);
    CHECK(c.err.find("protocol daemon") != std::string::npos);
    p.a = -1;
  }
  {
    Pair p;
    Conn c;
    c.fd = p.a;
    c.buf = make_bad_length_header_frame(ga::monitor::kProtoVersion,
                                         ga::monitor::kMagic, build);
    set_prefix(&c.buf, 0x7fffffff);
    ga::watch::pump_conn(&c, build.c_str(), false, 300'000'000'000LL);
    CHECK(c.fd == -1);
    CHECK(c.err == "bad frame length");
    p.a = -1;
  }
  {
    Pair p;
    Conn c;
    c.fd = p.a;
    c.buf = make_bad_length_header_frame(ga::monitor::kProtoVersion, 0, build);
    set_prefix(&c.buf, 0x7fffffff);
    ga::watch::pump_conn(&c, build.c_str(), false, 300'000'000'000LL);
    CHECK(c.fd == -1);
    CHECK(c.err == "bad frame length");
    p.a = -1;
  }
  {
    Pair p;
    Conn c;
    c.fd = p.a;
    c.buf = make_bad_length_header_frame(ga::monitor::kProtoVersion,
                                         ga::monitor::kMagic, build);
    ga::watch::pump_conn(&c, build.c_str(), false, 300'000'000'000LL);
    CHECK(c.fd == -1);
    CHECK(c.err.find("bad worker count") != std::string::npos);
    p.a = -1;
  }
  {
    Pair p;
    Conn c;
    c.fd = p.a;
    c.buf = make_bad_length_header_frame(ga::monitor::kProtoVersion + 1,
                                         ga::monitor::kMagic, build);
    set_prefix(&c.buf, static_cast<std::uint32_t>(sizeof(SnapshotHeader)));
    ga::watch::pump_conn(&c, build.c_str(), false, 300'000'000'000LL);
    CHECK(c.fd == -1);
    CHECK(c.build_mismatch);
    CHECK(c.err.find("protocol daemon") != std::string::npos);
    p.a = -1;
  }
  {
    Pair p;
    Conn c;
    c.fd = p.a;
    std::vector<std::uint8_t> partial = make_frame(build);
    partial.resize(partial.size() / 2);
    c.buf = partial;
    ga::watch::pump_conn(&c, build.c_str(), false, 300'000'000'000LL);
    CHECK(c.fd >= 0);
    CHECK(c.buf.size() == partial.size());
  }
  {
    Pair p;
    Conn c;
    c.fd = p.a;
    c.buf = make_frame("other-build");
    ga::watch::pump_conn(&c, build.c_str(), false, 300'000'000'000LL);
    CHECK(c.fd == -1);
    CHECK(c.build_mismatch);
    CHECK_FALSE(c.have);
    CHECK(c.err.find("build mismatch") != std::string::npos);
    p.a = -1;
  }
  {
    Pair p;
    Conn c;
    c.fd = p.a;
    ::close(p.b);
    p.b = -1;
    ga::watch::pump_conn(&c, build.c_str(), false, 300'000'000'000LL);
    CHECK(c.fd == -1);
    CHECK(c.err == "daemon closed socket");
    p.a = -1;
  }
  {
    Pair p;
    Conn c;
    c.fd = p.a;
    c.buf.assign(1'000'001, 0);
    const std::vector<std::uint8_t> one{0x41};
    send_all_bytes(p.b, one);
    ga::watch::pump_conn(&c, build.c_str(), false, 300'000'000'000LL);
    CHECK(c.fd == -1);
    CHECK(c.err == "frame buffer overflow");
    p.a = -1;
  }
  {
    Pair p;
    Conn c;
    c.fd = p.a;
    ::close(p.a);
    ga::watch::pump_conn(&c, build.c_str(), false, 300'000'000'000LL);
    CHECK(c.fd == -1);
    CHECK(c.err.find("recv:") == 0);
    p.a = -1;
  }
}

TEST_CASE("watch conn: connect_unix and try_reconnect outcomes") {
  {
    int fd = -1;
    std::string err;
    CHECK_FALSE(ga::watch::connect_unix("", &fd, &err));
    CHECK(err.find("1..107") != std::string::npos);
    CHECK_FALSE(ga::watch::connect_unix(std::string(200, 'a'), &fd, &err));
  }
  {
    Conn c;
    c.fd = 3;
    c.next_retry_ns = 123;
    ga::watch::try_reconnect(&c, "watch-build", false, 300'000'000'000LL);
    CHECK(c.fd == 3);
    CHECK(c.next_retry_ns == 123);
    c.fd = -1;
    c.next_retry_ns = ga::util::steady_ns() + 1'000'000'000LL;
    ga::watch::try_reconnect(&c, "watch-build", false, 300'000'000'000LL);
    CHECK(c.fd == -1);
  }
  {
    Conn c;
    c.path = "/tmp/ga-watch-no-such-socket";
    ga::watch::try_reconnect(&c, "watch-build", false, 300'000'000'000LL);
    CHECK(c.fd == -1);
    CHECK(c.err.find("connect ") != std::string::npos);
    CHECK(c.next_retry_ns > 0);
  }
  {
    std::vector<std::uint8_t> payload(4, 0);
    set_prefix(&payload, 4);
    OneShotUnixServer srv(payload);
    Conn c;
    c.path = srv.path;
    ga::watch::try_reconnect(&c, nullptr, false, 300'000'000'000LL);
    CHECK(c.fd == -1);
    CHECK(c.err == "bad frame length");
    CHECK_FALSE(c.build_mismatch);
  }
  {
    const std::vector<std::uint8_t> payload = make_bad_length_header_frame(
        ga::monitor::kProtoVersion + 1, ga::monitor::kMagic);
    OneShotUnixServer srv(payload);
    Conn c;
    c.path = srv.path;
    ga::watch::try_reconnect(&c, "watch-build", false, 300'000'000'000LL);
    CHECK(c.fd == -1);
    CHECK(c.build_mismatch);
    CHECK(c.err.find("protocol daemon") != std::string::npos);
  }
  {
    const std::vector<std::uint8_t> payload = make_frame("other-build");
    OneShotUnixServer srv(payload);
    Conn c;
    c.path = srv.path;
    ga::watch::try_reconnect(&c, "watch-build", false, 300'000'000'000LL);
    CHECK(c.fd == -1);
    CHECK(c.build_mismatch);
    CHECK_FALSE(c.have);
    CHECK(c.err.find("build mismatch") != std::string::npos);
  }
  {
    const std::vector<std::uint8_t> payload = make_frame("watch-build", 33.0);
    OneShotUnixServer srv(payload);
    Conn c;
    c.path = srv.path;
    c.err = "old error";
    ga::watch::try_reconnect(&c, "watch-build", false, 300'000'000'000LL);
    CHECK(c.fd >= 0);
    CHECK(c.have);
    CHECK(c.err.empty());
    CHECK_FALSE(c.build_mismatch);
    REQUIRE(c.snap.slots.size() == 1);
    CHECK(c.snap.slots[0].rtt_ms == doctest::Approx(33.0));
    CHECK(c.history[0].size() == 1);
    if (c.fd >= 0) {
      ::close(c.fd);
    }
  }
}

TEST_CASE("watch conn: cmd_watch --once error and success paths") {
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
    std::vector<std::uint8_t> payload(4, 0);
    set_prefix(&payload, 4);
    OneShotUnixServer srv(payload);
    CHECK(run_cmd(srv, nullptr) == 1);
  }
  {
    OneShotUnixServer srv(make_frame("other-build"));
    CHECK(run_cmd(srv, "watch-build") == 1);
  }
  {
    OneShotUnixServer srv(make_frame("watch-build"));
    CHECK(run_cmd(srv, "watch-build") == 0);
  }
  {
    ::setenv("GA_WATCH_RUN_DIR", "/tmp/ga-watch-no-such-run-dir", 1);
    char arg0[] = "--once";
    char* args[] = {arg0, nullptr};
    CHECK(ga::watch::cmd_watch(1, args, "watch-build") == 2);
    ::unsetenv("GA_WATCH_RUN_DIR");
  }
}
