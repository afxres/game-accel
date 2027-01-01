#pragma once

#include <cstdint>
#include <deque>
#include <map>
#include <nlohmann/json.hpp>
#include <string>
#include <vector>

#include "monitor/monitor.h"

namespace ga::observer {

constexpr std::size_t kMaxHistoryPoints = 7200;

struct ChartPoint {
  std::int64_t t_ms = 0;
  double link_mbps = 0.0;
  double tcp_mbps = 0.0;
  double udp_cap_mbps = 0.0;
  double up_mbps = 0.0;
  double down_mbps = 0.0;
  double rtt_ms = -1.0;
  double rtt_base_ms = -1.0;
  double rtt_thr_ms = -1.0;
  double ploss_pct = -1.0;
  double closs_pct = -1.0;
  double hbloss_pct = -1.0;
  double peer_ploss_pct = -1.0;
  double peer_closs_pct = -1.0;
  double peer_hbloss_pct = -1.0;
};

ChartPoint make_chart_point(const monitor::SnapshotHeader& h,
                            const monitor::SlotSnapshot& s,
                            std::int64_t fallback_ms);
void append_history(std::deque<ChartPoint>* h, const ChartPoint& p,
                    std::int64_t keep_ms);
nlohmann::json history_point_json(const ChartPoint& p);
nlohmann::json history_response_json(
    const std::string& id, const std::vector<std::deque<ChartPoint>>& history,
    int window_s, std::int64_t now_ms);

struct HttpRequest {
  std::string method;
  std::string path;
  std::map<std::string, std::string> query;
  std::map<std::string, std::string> headers;
};

bool parse_http_request(const std::string& head, HttpRequest* req);
long long query_int(const HttpRequest& req, const std::string& key,
                    long long def);

std::string lower_ascii(std::string s);
std::string url_decode(const std::string& s);
std::string url_encode_segment(const std::string& s);
bool parse_host_port(const std::string& spec, std::string* host,
                     std::uint16_t* port);

}  // namespace ga::observer
