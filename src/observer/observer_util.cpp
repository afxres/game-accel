#include "observer/observer_util.h"

#include <cstdio>
#include <cstdlib>
#include <string>

namespace ga::observer {
namespace {

int hex_val(char c) {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return c - 'a' + 10;
  }
  if (c >= 'A' && c <= 'F') {
    return c - 'A' + 10;
  }
  return -1;
}

}  // namespace

std::string lower_ascii(std::string s) {
  for (char& c : s) {
    if (c >= 'A' && c <= 'Z') {
      c = static_cast<char>(c - 'A' + 'a');
    }
  }
  return s;
}

std::string url_decode(const std::string& s) {
  std::string out;
  out.reserve(s.size());
  for (std::size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '%' && i + 2 < s.size()) {
      const int hi = hex_val(s[i + 1]);
      const int lo = hex_val(s[i + 2]);
      if (hi >= 0 && lo >= 0) {
        out.push_back(static_cast<char>((hi << 4) | lo));
        i += 2;
        continue;
      }
    }
    out.push_back(s[i]);
  }
  return out;
}

std::string url_encode_segment(const std::string& s) {
  std::string out;
  out.reserve(s.size());
  for (unsigned char c : s) {
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
        (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' ||
        c == '~') {
      out.push_back(static_cast<char>(c));
    } else {
      char buf[8];
      std::snprintf(buf, sizeof(buf), "%%%02X", static_cast<unsigned>(c));
      out += buf;
    }
  }
  return out;
}

bool parse_host_port(const std::string& spec, std::string* host,
                     std::uint16_t* port) {
  std::string h;
  std::string p;
  if (!spec.empty() && spec.front() == '[') {
    const std::size_t close = spec.find(']');
    if (close == std::string::npos || close + 1 >= spec.size() ||
        spec[close + 1] != ':') {
      return false;
    }
    h = spec.substr(1, close - 1);
    p = spec.substr(close + 2);
  } else {
    const std::size_t colon = spec.rfind(':');
    if (colon == std::string::npos) {
      return false;
    }
    h = spec.substr(0, colon);
    p = spec.substr(colon + 1);
  }
  char* end = nullptr;
  const long v = std::strtol(p.c_str(), &end, 10);
  if (end == p.c_str() || *end != '\0' || v < 1 || v > 65535) {
    return false;
  }
  *host = h;
  *port = static_cast<std::uint16_t>(v);
  return true;
}

ChartPoint make_chart_point(const monitor::SnapshotHeader& h,
                            const monitor::SlotSnapshot& s,
                            std::int64_t fallback_ms) {
  ChartPoint p;
  p.t_ms = h.sampled_wall_ms > 0 ? h.sampled_wall_ms : fallback_ms;
  const bool is_client =
      static_cast<monitor::Role>(h.role) == monitor::Role::kClient;
  p.link_mbps = s.link_rate_bps / 1e6;
  p.tcp_mbps = s.tcp_budget_bps / 1e6;
  p.udp_cap_mbps = s.udp_cap_bps / 1e6;
  p.up_mbps = is_client ? s.tx_mbps : s.rx_mbps;
  p.down_mbps = is_client ? s.rx_mbps : s.tx_mbps;
  p.rtt_ms = s.rtt_ms;
  p.rtt_base_ms = s.rtt_base_ms;
  p.rtt_thr_ms = s.rtt_thr_ms;
  p.ploss_pct = s.ploss_pct;
  p.closs_pct = s.closs_pct;
  p.hbloss_pct = s.hbloss_pct;
  return p;
}

void append_history(std::deque<ChartPoint>* h, const ChartPoint& p,
                    std::int64_t keep_ms) {
  if (!h->empty() && p.t_ms + 2000 < h->back().t_ms) {
    return;  // out-of-order sample from another source; keep monotonic.
  }
  if (!h->empty() && p.t_ms == h->back().t_ms) {
    // 远端快照 1s 轮询一次而 daemon 默认 2s 才更新: 同一采样时间戳反复
    // 到达时用最新值覆盖队尾, 不追加重复点.
    h->back() = p;
    return;
  }
  h->push_back(p);
  const std::int64_t cutoff = p.t_ms - keep_ms;
  while (!h->empty() && h->front().t_ms < cutoff) {
    h->pop_front();
  }
  while (h->size() > kMaxHistoryPoints) {
    h->pop_front();
  }
}

nlohmann::json history_point_json(const ChartPoint& p) {
  return nlohmann::json::array({p.t_ms, p.link_mbps, p.tcp_mbps, p.udp_cap_mbps,
                                p.up_mbps, p.down_mbps, p.rtt_ms, p.rtt_base_ms,
                                p.rtt_thr_ms, p.ploss_pct, p.closs_pct,
                                p.hbloss_pct});
}

nlohmann::json history_response_json(
    const std::string& id, const std::vector<std::deque<ChartPoint>>& history,
    int window_s, std::int64_t now_ms) {
  const std::int64_t cutoff =
      now_ms - static_cast<std::int64_t>(window_s) * 1000;
  nlohmann::json workers = nlohmann::json::array();
  for (std::size_t i = 0; i < history.size(); ++i) {
    nlohmann::json points = nlohmann::json::array();
    for (const ChartPoint& p : history[i]) {
      if (p.t_ms >= cutoff) {
        points.push_back(history_point_json(p));
      }
    }
    nlohmann::json w;
    w["worker"] = static_cast<std::uint32_t>(i);
    w["points"] = std::move(points);
    workers.push_back(std::move(w));
  }
  nlohmann::json out;
  out["id"] = id;
  out["window_s"] = window_s;
  out["now_ms"] = now_ms;
  out["workers"] = std::move(workers);
  return out;
}

bool parse_http_request(const std::string& head, HttpRequest* req) {
  const std::size_t line_end = head.find("\r\n");
  const std::string request_line =
      line_end == std::string::npos ? head : head.substr(0, line_end);
  const std::size_t sp1 = request_line.find(' ');
  if (sp1 == std::string::npos) {
    return false;
  }
  const std::size_t sp2 = request_line.find(' ', sp1 + 1);
  if (sp2 == std::string::npos) {
    return false;
  }
  req->method = request_line.substr(0, sp1);
  const std::string target = request_line.substr(sp1 + 1, sp2 - sp1 - 1);
  const std::size_t q = target.find('?');
  req->path = url_decode(q == std::string::npos ? target : target.substr(0, q));
  if (q != std::string::npos) {
    const std::string query = target.substr(q + 1);
    std::size_t pos = 0;
    while (pos <= query.size()) {
      const std::size_t amp = query.find('&', pos);
      const std::string part = amp == std::string::npos
                                   ? query.substr(pos)
                                   : query.substr(pos, amp - pos);
      if (!part.empty()) {
        const std::size_t eq = part.find('=');
        const std::string k =
            url_decode(eq == std::string::npos ? part : part.substr(0, eq));
        const std::string v = eq == std::string::npos
                                  ? std::string("")
                                  : url_decode(part.substr(eq + 1));
        req->query[k] = v;
      }
      if (amp == std::string::npos) {
        break;
      }
      pos = amp + 1;
    }
  }
  if (line_end != std::string::npos) {
    std::size_t pos = line_end + 2;
    while (pos < head.size()) {
      const std::size_t le = head.find("\r\n", pos);
      const std::string line = head.substr(
          pos, le == std::string::npos ? std::string::npos : le - pos);
      const std::size_t colon = line.find(':');
      if (colon != std::string::npos) {
        std::string val = line.substr(colon + 1);
        while (!val.empty() && (val.front() == ' ' || val.front() == '\t')) {
          val.erase(val.begin());
        }
        while (!val.empty() && (val.back() == ' ' || val.back() == '\t')) {
          val.pop_back();
        }
        req->headers[lower_ascii(line.substr(0, colon))] = val;
      }
      if (le == std::string::npos) {
        break;
      }
      pos = le + 2;
    }
  }
  return !req->method.empty() && !req->path.empty();
}

long long query_int(const HttpRequest& req, const std::string& key,
                    long long def) {
  const auto it = req.query.find(key);
  if (it == req.query.end() || it->second.empty()) {
    return def;
  }
  char* end = nullptr;
  const long long v = std::strtoll(it->second.c_str(), &end, 10);
  if (end == it->second.c_str() || *end != '\0') {
    return def;
  }
  return v;
}

}  // namespace ga::observer
