#include <deque>
#include <string>
#include <vector>

#include "doctest.h"
#include "monitor/monitor.h"
#include "observer/observer_util.h"

using ga::observer::append_history;
using ga::observer::ChartPoint;
using ga::observer::history_point_json;
using ga::observer::history_response_json;
using ga::observer::HttpRequest;
using ga::observer::make_chart_point;
using ga::observer::parse_host_port;
using ga::observer::parse_http_request;
using ga::observer::query_int;
using ga::observer::url_decode;
using ga::observer::url_encode_segment;

TEST_CASE("observer util: url encode/decode and host:port") {
  CHECK(url_decode("/a%20b/%E4%B8%AD") == "/a b/中");
  CHECK(url_decode("abc%2") == "abc%2");
  CHECK(url_decode("abc%zz") == "abc%zz");
  CHECK(url_encode_segment("ga-client-lab") == "ga-client-lab");
  CHECK(url_encode_segment("a/b:c") == "a%2Fb%3Ac");
  CHECK(url_encode_segment("中") == "%E4%B8%AD");

  std::string host;
  std::uint16_t port = 0;
  CHECK(parse_host_port("127.0.0.1:8080", &host, &port));
  CHECK(host == "127.0.0.1");
  CHECK(port == 8080);
  CHECK(parse_host_port("[::1]:4043", &host, &port));
  CHECK(host == "::1");
  CHECK(port == 4043);
  CHECK_FALSE(parse_host_port("127.0.0.1", &host, &port));
  CHECK_FALSE(parse_host_port("127.0.0.1:0", &host, &port));
  CHECK_FALSE(parse_host_port("127.0.0.1:65536", &host, &port));
  CHECK_FALSE(parse_host_port("127.0.0.1:abc", &host, &port));
  CHECK_FALSE(parse_host_port("[::1:4043", &host, &port));
}

TEST_CASE("observer util: http request parsing and query ints") {
  HttpRequest req;
  const std::string head =
      "GET /api/instances/ga-cli/history?window=300&x=a%20b&broken HTTP/1.1\r\n"
      "Host: 127.0.0.1\r\n"
      "X-Ga-Token:  secret \r\n"
      "NoColon\r\n";
  REQUIRE(parse_http_request(head, &req));
  CHECK(req.method == "GET");
  CHECK(req.path == "/api/instances/ga-cli/history");
  CHECK(req.query.at("window") == "300");
  CHECK(req.query.at("x") == "a b");
  CHECK(req.query.at("broken") == "");
  CHECK(req.headers.at("host") == "127.0.0.1");
  CHECK(req.headers.at("x-ga-token") == "secret");
  CHECK(query_int(req, "window", 99) == 300);
  CHECK(query_int(req, "missing", 99) == 99);
  CHECK(query_int(req, "x", 99) == 99);
  CHECK(query_int(req, "broken", 99) == 99);

  HttpRequest bad;
  CHECK_FALSE(parse_http_request("GET", &bad));
  CHECK_FALSE(parse_http_request("GET /only", &bad));
  CHECK_FALSE(parse_http_request(" / HTTP/1.1", &bad));

  HttpRequest simple;
  REQUIRE(parse_http_request("GET / %20HTTP/1.1", &simple));
  CHECK(simple.method == "GET");
  CHECK(simple.path == "/");
}

TEST_CASE("observer util: chart points, history window and ordering") {
  ga::monitor::SnapshotHeader h;
  h.role = static_cast<std::uint32_t>(ga::monitor::Role::kClient);
  h.sampled_wall_ms = 1'700'000'000'000LL;
  ga::monitor::SlotSnapshot s;
  s.link_rate_bps = 4'000'000.0;
  s.tcp_budget_bps = 3'600'000.0;
  s.udp_cap_bps = 2'800'000.0;
  s.tx_mbps = 1.5;
  s.rx_mbps = 2.5;
  s.rtt_ms = 12.0;
  s.ploss_pct = 1.0;
  s.hbloss_pct = 2.0;
  const ChartPoint p = make_chart_point(h, s, 42);
  CHECK(p.t_ms == 1'700'000'000'000LL);
  CHECK(p.link_mbps == doctest::Approx(4.0));
  CHECK(p.tcp_mbps == doctest::Approx(3.6));
  CHECK(p.udp_cap_mbps == doctest::Approx(2.8));
  CHECK(p.up_mbps == doctest::Approx(1.5));
  CHECK(p.down_mbps == doctest::Approx(2.5));
  CHECK(p.rtt_ms == doctest::Approx(12.0));
  CHECK(p.ploss_pct == doctest::Approx(1.0));
  CHECK(p.hbloss_pct == doctest::Approx(2.0));

  h.role = static_cast<std::uint32_t>(ga::monitor::Role::kServer);
  h.sampled_wall_ms = 0;
  const ChartPoint sp = make_chart_point(h, s, 42);
  CHECK(sp.t_ms == 42);
  CHECK(sp.up_mbps == doctest::Approx(2.5));
  CHECK(sp.down_mbps == doctest::Approx(1.5));

  std::deque<ChartPoint> hist;
  auto add = [&](std::int64_t t) {
    ChartPoint cp;
    cp.t_ms = t;
    append_history(&hist, cp, 10'000);
  };
  add(1'000);
  add(5'000);
  add(20'000);
  REQUIRE(hist.size() == 1);
  CHECK(hist.front().t_ms == 20'000);
  add(10'000);  // out of order, older than latest by > 2s: ignored
  CHECK(hist.size() == 1);
  CHECK(hist.back().t_ms == 20'000);
  add(25'000);
  REQUIRE(hist.size() == 2);
  CHECK(hist.front().t_ms == 20'000);
  CHECK(hist.back().t_ms == 25'000);
  ChartPoint repeat;
  repeat.t_ms = 25'000;
  repeat.rtt_ms = 9.5;
  append_history(&hist, repeat, 10'000);
  REQUIRE(hist.size() == 2);
  CHECK(hist.back().t_ms == 25'000);
  CHECK(hist.back().rtt_ms == doctest::Approx(9.5));

  const std::vector<std::deque<ChartPoint>> workers = {hist, {}};
  const auto j = history_response_json("ga-cli", workers, 10, 30'000);
  CHECK(j.at("id") == "ga-cli");
  CHECK(j.at("window_s") == 10);
  CHECK(j.at("now_ms") == 30'000);
  REQUIRE(j.at("workers").size() == 2);
  CHECK(j.at("workers")[0].at("worker") == 0);
  CHECK(j.at("workers")[0].at("points").size() == 2);
  CHECK(j.at("workers")[0].at("points")[0].size() == 12);
  CHECK(j.at("workers")[1].at("points").empty());
  const auto pj = history_point_json(p);
  CHECK(pj.size() == 12);
  CHECK(pj[0].get<std::int64_t>() == p.t_ms);
  CHECK(pj[1].get<double>() == doctest::Approx(4.0));
}
