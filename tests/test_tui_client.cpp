#include <cstdint>
#include <cstdio>
#include <deque>
#include <string>
#include <vector>

#include "doctest.h"
#include "monitor/monitor.h"
#include "observer/tui/tui_client.h"

using ga::monitor::Role;
using ga::monitor::Snapshot;
using ga::tui::Conn;
using ga::tui::HttpReply;
using ga::tui::ObserverMeta;
using ga::tui::ObserverUrl;
using ga::tui::parse_history;
using ga::tui::parse_http_response;
using ga::tui::parse_instances;
using ga::tui::parse_observer_meta;
using ga::tui::parse_observer_url;
using ga::tui::parse_snapshot;
using ga::tui::url_encode_path_segment;

TEST_CASE("tui client: observer url parsing") {
  ObserverUrl u;
  std::string err;
  REQUIRE(parse_observer_url("http://127.0.0.1:8080", &u, &err));
  CHECK(u.host == "127.0.0.1");
  CHECK(u.port == 8080);
  CHECK(u.base_path.empty());

  REQUIRE(parse_observer_url("http://localhost:8080/", &u, &err));
  CHECK(u.host == "localhost");
  CHECK(u.port == 8080);
  CHECK(u.base_path.empty());

  REQUIRE(parse_observer_url("http://[::1]:9000/proxy/", &u, &err));
  CHECK(u.host == "::1");
  CHECK(u.port == 9000);
  CHECK(u.base_path == "/proxy");

  REQUIRE(parse_observer_url("http://192.0.2.5", &u, &err));
  CHECK(u.port == 80);

  CHECK_FALSE(parse_observer_url("https://127.0.0.1:8080", &u, &err));
  CHECK_FALSE(parse_observer_url("127.0.0.1:8080", &u, &err));
  CHECK_FALSE(parse_observer_url("http://", &u, &err));
  CHECK_FALSE(parse_observer_url("http://host:0", &u, &err));
  CHECK_FALSE(parse_observer_url("http://host:99999", &u, &err));
  CHECK_FALSE(parse_observer_url("http://user@host:8080", &u, &err));
  CHECK_FALSE(parse_observer_url("http://::1:8080", &u, &err));
}

TEST_CASE("tui client: http response parsing") {
  HttpReply r;
  std::string err;
  const std::string ok =
      "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
      "Content-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}\r\n";
  REQUIRE(parse_http_response(ok, &r, &err));
  CHECK(r.status == 200);
  CHECK(r.body == "{\"ok\":true}");

  const std::string err_body =
      "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 19\r\n\r\n"
      "{\"error\":\"no data\"}";
  REQUIRE(parse_http_response(err_body, &r, &err));
  CHECK(r.status == 503);
  CHECK(r.body == "{\"error\":\"no data\"}");

  const std::string no_len = "HTTP/1.1 200 OK\r\n\r\nabc";
  REQUIRE(parse_http_response(no_len, &r, &err));
  CHECK(r.body == "abc");

  CHECK_FALSE(parse_http_response("HTTP/1.1 200 OK\r\n", &r, &err));
  CHECK_FALSE(parse_http_response(
      "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabc", &r, &err));
  CHECK_FALSE(parse_http_response("BAD\r\n\r\n", &r, &err));
  CHECK_FALSE(parse_http_response(
      "HTTP/1.1 200 OK\r\nContent-Length: nope\r\n\r\n", &r, &err));
}

TEST_CASE("tui client: meta and instances parsing") {
  ObserverMeta meta;
  std::string err;
  REQUIRE(parse_observer_meta(
      "{\"proto\":18,\"build\":\"abc@time\",\"history_s\":600}", &meta, &err));
  CHECK(meta.proto == 18);
  CHECK(meta.build == "abc@time");
  CHECK(meta.history_s == 600);
  CHECK_FALSE(parse_observer_meta("{\"proto\":18}", &meta, &err));
  CHECK_FALSE(parse_observer_meta("not json", &meta, &err));

  std::vector<Conn> conns;
  Conn old;
  old.path = "ga-cli";
  old.name = "old";
  old.have = true;
  old.last_rx_ns = 123;
  old.snap.slots.resize(1);
  old.snap.slots[0].active = 1;
  old.history[0].push_back(ga::tui::ChartSample{});
  conns.push_back(old);

  const std::string body =
      "{\"instances\":["
      "{\"id\":\"ga-cli\",\"name\":\"ga-cli\",\"role\":\"client\","
      "\"remote\":false,\"status\":\"online\",\"error\":\"\",\"have\":true},"
      "{\"id\":\"remote-ga-cli\",\"name\":\"ga-server via ga-cli\","
      "\"role\":\"server\",\"remote\":true,\"via\":\"ga-cli\","
      "\"status\":\"connecting\",\"error\":\"wait\",\"have\":false},"
      "{\"id\":\"ga-bad\",\"status\":\"error\",\"error\":\"bad sock\","
      "\"have\":false}"
      "]}";
  REQUIRE(parse_instances(body, &conns, &err));
  REQUIRE(conns.size() == 3);
  CHECK(conns[0].path == "ga-cli");
  CHECK(conns[0].have);
  CHECK(conns[0].fd == 1);
  CHECK(conns[0].last_rx_ns == 123);
  CHECK(conns[0].snap.slots.size() == 1);
  CHECK(conns[0].history[0].size() == 1);
  CHECK(conns[1].remote);
  CHECK(conns[1].name == "ga-server via ga-cli");
  CHECK(conns[1].fd == 1);
  CHECK(conns[1].err == "wait");
  CHECK_FALSE(conns[1].have);
  CHECK(conns[2].fd == -1);
  CHECK(conns[2].err == "bad sock");

  CHECK_FALSE(parse_instances("{\"instances\":[{\"name\":\"x\"}]}", &conns,
                              &err));
  CHECK_FALSE(parse_instances("{}", &conns, &err));
}

TEST_CASE("tui client: parse_instances keeps old state on malformed response") {
  std::vector<Conn> conns;
  Conn old;
  old.path = "ga-cli";
  old.name = "old";
  old.have = true;
  old.fd = 1;
  old.last_rx_ns = 123;
  old.snap.slots.resize(1);
  old.snap.slots[0].active = 1;
  old.history[0].push_back(ga::tui::ChartSample{});
  conns.push_back(old);

  std::string err;
  CHECK_FALSE(parse_instances(
      "{\"instances\":[{\"id\":\"ga-cli\",\"status\":\"online\"},"
      "{\"name\":\"missing-id\"}]}",
      &conns, &err));
  REQUIRE(conns.size() == 1);
  CHECK(conns[0].path == "ga-cli");
  CHECK(conns[0].have);
  CHECK(conns[0].snap.slots.size() == 1);
  CHECK(conns[0].history[0].size() == 1);
  CHECK(conns[0].last_rx_ns == 123);

  CHECK_FALSE(parse_instances(
      "{\"instances\":[{\"id\":\"ga-cli\",\"name\":5}]}", &conns, &err));
  REQUIRE(conns.size() == 1);
  CHECK(conns[0].path == "ga-cli");
  CHECK(conns[0].have);
}

TEST_CASE("tui client: offline status clears stale snapshot state") {
  std::vector<Conn> conns;
  Conn old;
  old.path = "ga-cli";
  old.name = "ga-cli";
  old.have = true;
  old.fd = 1;
  old.last_rx_ns = 123;
  old.snap.header.pid = 4321;
  old.snap.slots.resize(1);
  old.snap.slots[0].active = 1;
  old.history[0].push_back(ga::tui::ChartSample{});
  conns.push_back(old);

  std::string err;
  REQUIRE(parse_instances(
      "{\"instances\":[{\"id\":\"ga-cli\",\"name\":\"ga-cli\","
      "\"status\":\"offline\",\"have\":true,"
      "\"error\":\"daemon closed monitor socket\"}]}",
      &conns, &err));
  REQUIRE(conns.size() == 1);
  CHECK(conns[0].fd == -1);
  CHECK_FALSE(conns[0].have);
  CHECK(conns[0].snap.slots.empty());
  CHECK(conns[0].history[0].empty());
  CHECK(conns[0].last_rx_ns == 0);
  CHECK(conns[0].err == "daemon closed monitor socket");

  conns[0].have = true;
  conns[0].snap.slots.resize(1);
  conns[0].snap.slots[0].active = 1;
  conns[0].history[0].push_back(ga::tui::ChartSample{});
  REQUIRE(parse_instances(
      "{\"instances\":[{\"id\":\"ga-cli\",\"name\":\"ga-cli\","
      "\"status\":\"connecting\",\"have\":true}]}",
      &conns, &err));
  CHECK(conns[0].fd == 1);
  CHECK_FALSE(conns[0].have);
  CHECK(conns[0].snap.slots.empty());
  CHECK(conns[0].history[0].empty());
}

TEST_CASE("tui client: snapshot and history parsing") {
  Snapshot snap;
  snap.header.role = static_cast<std::uint32_t>(Role::kClient);
  snap.header.workers = 1;
  snap.header.pid = 4321;
  snap.header.sample_ms = 500;
  snap.header.cpu_pct = 1.5;
  std::snprintf(snap.header.build, sizeof(snap.header.build), "%s",
                "tui-build");
  snap.slots.resize(1);
  snap.slots[0].active = 1;
  snap.slots[0].link_rate_bps = 4e6;
  snap.slots[0].tx_mbps = 1.25;
  snap.slots[0].rtt_ms = 3.5;
  snap.slots[0].hbloss_pct = 0.5;
  const std::string wire = ga::monitor::encode_snapshot(snap);
  REQUIRE_FALSE(wire.empty());

  Conn c;
  std::string err;
  REQUIRE(parse_snapshot(wire, "tui-build", &c, &err));
  CHECK(c.have);
  CHECK(c.snap.header.pid == 4321);
  REQUIRE(c.snap.slots.size() == 1);
  CHECK(c.snap.slots[0].link_rate_bps == doctest::Approx(4e6));
  CHECK(c.snap.slots[0].tx_mbps == doctest::Approx(1.25));
  CHECK(c.snap.header.build[0] == 't');

  Conn bad;
  CHECK_FALSE(parse_snapshot(wire, "other-build", &bad, &err));
  CHECK_FALSE(parse_snapshot("not json", "tui-build", &bad, &err));

  const std::string hist =
      "{\"id\":\"ga-cli\",\"window_s\":300,\"now_ms\":1000,\"workers\":["
      "{\"worker\":0,\"points\":[[1700000000000,4,1,2.8,0.5,0.6,1.2,0.1,20,"
      "2,1,0.5]]},"
      "{\"worker\":1,\"points\":[]},"
      "{\"worker\":99,\"points\":[]}"
      "]}";
  REQUIRE(parse_history(hist, &c, &err));
  REQUIRE(c.history[0].size() == 1);
  const ga::tui::ChartSample& p = c.history[0].front();
  CHECK(p.t_ns == 1700000000000LL * 1'000'000LL);
  CHECK(p.link_mbps == doctest::Approx(4.0));
  CHECK(p.tcp_mbps == doctest::Approx(1.0));
  CHECK(p.udp_cap_mbps == doctest::Approx(2.8));
  CHECK(p.up_mbps == doctest::Approx(0.5));
  CHECK(p.down_mbps == doctest::Approx(0.6));
  CHECK(p.rtt_ms == doctest::Approx(1.2));
  CHECK(p.rtt_base_ms == doctest::Approx(0.1));
  CHECK(p.rtt_thr_ms == doctest::Approx(20.0));
  CHECK(p.ploss_pct == doctest::Approx(2.0));
  CHECK(p.closs_pct == doctest::Approx(1.0));
  CHECK(p.hbloss_pct == doctest::Approx(0.5));
  CHECK(c.history[1].empty());
  CHECK(c.history[2].empty());

  CHECK_FALSE(parse_history(
      "{\"workers\":[{\"worker\":0,\"points\":[[1,2,3]]}]}", &c, &err));
  CHECK_FALSE(parse_history("{\"workers\":{}}", &c, &err));
  REQUIRE(parse_history("{\"workers\":[]}", &c, &err));
  CHECK(c.history[0].empty());
}

TEST_CASE("tui client: path segment encoding") {
  CHECK(url_encode_path_segment("ga-cli") == "ga-cli");
  CHECK(url_encode_path_segment("remote-ga-cli-2") == "remote-ga-cli-2");
  CHECK(url_encode_path_segment("a/b c%") == "a%2Fb%20c%25");
}
