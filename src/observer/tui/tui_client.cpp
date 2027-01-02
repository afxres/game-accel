#include "observer/tui/tui_client.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <nlohmann/json.hpp>
#include <string>
#include <utility>
#include <vector>

#include "util/clock.h"

namespace ga::tui {
namespace {

using json = nlohmann::json;

bool fail(std::string* err, const std::string& msg) {
  if (err != nullptr) {
    *err = msg;
  }
  return false;
}

std::string lower_ascii(std::string s) {
  for (char& c : s) {
    if (c >= 'A' && c <= 'Z') {
      c = static_cast<char>(c - 'A' + 'a');
    }
  }
  return s;
}

std::string trim_ascii(const std::string& s) {
  std::size_t a = 0;
  std::size_t b = s.size();
  while (a < b &&
         (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n')) {
    ++a;
  }
  while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' ||
                   s[b - 1] == '\n')) {
    --b;
  }
  return s.substr(a, b - a);
}

std::string host_header(const ObserverUrl& url) {
  const bool v6 = url.host.find(':') != std::string::npos;
  std::string out = v6 ? "[" + url.host + "]" : url.host;
  if (url.port != 80) {
    out += ":" + std::to_string(url.port);
  }
  return out;
}

bool parse_port(const std::string& s, std::uint16_t* out) {
  if (s.empty() || s.size() > 5) {
    return false;
  }
  for (const char c : s) {
    if (c < '0' || c > '9') {
      return false;
    }
  }
  char* end = nullptr;
  const long v = std::strtol(s.c_str(), &end, 10);
  if (end == nullptr || *end != '\0' || v < 1 || v > 65535) {
    return false;
  }
  *out = static_cast<std::uint16_t>(v);
  return true;
}

// 只解析数字 IP 字面量与 localhost; 不读取系统解析配置.
bool fill_sockaddr(const ObserverUrl& url, sockaddr_storage* ss, socklen_t* len,
                   int* family, std::string* err) {
  std::memset(ss, 0, sizeof(*ss));
  std::string host = url.host;
  if (host == "localhost") {
    host = "127.0.0.1";
  }
  in_addr v4{};
  if (inet_pton(AF_INET, host.c_str(), &v4) == 1) {
    auto* sin = reinterpret_cast<sockaddr_in*>(ss);
    sin->sin_family = AF_INET;
    sin->sin_port = htons(url.port);
    sin->sin_addr = v4;
    *len = sizeof(sockaddr_in);
    *family = AF_INET;
    return true;
  }
  in6_addr v6{};
  if (inet_pton(AF_INET6, host.c_str(), &v6) == 1) {
    auto* sin6 = reinterpret_cast<sockaddr_in6*>(ss);
    sin6->sin6_family = AF_INET6;
    sin6->sin6_port = htons(url.port);
    sin6->sin6_addr = v6;
    *len = sizeof(sockaddr_in6);
    *family = AF_INET6;
    return true;
  }
  return fail(err, "cannot resolve observer host '" + url.host +
                       "' (use an IP address or localhost)");
}

bool wait_fd(int fd, short events, std::int64_t deadline_ns) {
  for (;;) {
    const std::int64_t left = deadline_ns - ga::util::steady_ns();
    if (left <= 0) {
      return false;
    }
    pollfd p{fd, events, 0};
    const int ms = static_cast<int>(
        std::min<std::int64_t>((left + 999'999) / 1'000'000, 1000));
    const int rc = ::poll(&p, 1, ms);
    if (rc < 0 && errno == EINTR) {
      continue;
    }
    if (rc <= 0) {
      return false;
    }
    return (p.revents & (events | POLLERR | POLLHUP | POLLNVAL)) != 0;
  }
}

int connect_observer(const ObserverUrl& url, int timeout_ms, std::string* err) {
  sockaddr_storage ss{};
  socklen_t len = 0;
  int family = AF_UNSPEC;
  if (!fill_sockaddr(url, &ss, &len, &family, err)) {
    return -1;
  }
  const int fd = ::socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    fail(err, std::string("socket: ") + std::strerror(errno));
    return -1;
  }
  const int flags = ::fcntl(fd, F_GETFL, 0);
  if (flags >= 0) {
    (void)::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
  }
  const int rc = ::connect(fd, reinterpret_cast<const sockaddr*>(&ss), len);
  if (rc != 0 && errno != EINPROGRESS) {
    fail(err, std::string("connect ") + url.host + ": " + std::strerror(errno));
    ::close(fd);
    return -1;
  }
  const std::int64_t deadline =
      ga::util::steady_ns() + static_cast<std::int64_t>(timeout_ms) * 1'000'000;
  if (rc != 0) {
    if (!wait_fd(fd, POLLOUT, deadline)) {
      fail(err, "connect " + url.host + ": timeout");
      ::close(fd);
      return -1;
    }
    int so_err = 0;
    socklen_t slen = sizeof(so_err);
    if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 ||
        so_err != 0) {
      fail(err, "connect " + url.host + ": " +
                    std::strerror(so_err != 0 ? so_err : errno));
      ::close(fd);
      return -1;
    }
  }
  return fd;
}

bool send_all(int fd, const std::string& data, std::int64_t deadline_ns,
              std::string* err) {
  std::size_t off = 0;
  while (off < data.size()) {
    const ssize_t n =
        ::send(fd, data.data() + off, data.size() - off, MSG_NOSIGNAL);
    if (n > 0) {
      off += static_cast<std::size_t>(n);
      continue;
    }
    if (n < 0 && errno == EINTR) {
      continue;
    }
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      if (!wait_fd(fd, POLLOUT, deadline_ns)) {
        return fail(err, "send timeout");
      }
      continue;
    }
    return fail(err, std::string("send: ") + std::strerror(errno));
  }
  return true;
}

std::string request_head(const ObserverUrl& url, const std::string& path,
                         const std::string& token, const char* accept) {
  std::string req = "GET " + url.base_path + path +
                    " HTTP/1.1\r\nHost: " + host_header(url) +
                    "\r\nUser-Agent: ga-tui\r\nAccept: " + accept +
                    "\r\nConnection: close\r\n";
  if (!token.empty()) {
    req += "X-Ga-Token: " + token + "\r\n";
  }
  req += "\r\n";
  return req;
}

std::string reply_error_text(const HttpReply& r) {
  if (!r.error.empty()) {
    return r.error;
  }
  try {
    const json j = json::parse(r.body);
    if (j.is_object() && j.contains("error") && j["error"].is_string()) {
      return "HTTP " + std::to_string(r.status) + ": " +
             j["error"].get<std::string>();
    }
  } catch (...) {
  }
  return "HTTP " + std::to_string(r.status);
}

int open_sse_stream(const ObserverUrl& url, const std::string& token,
                    const std::string& instance_id, std::string* err) {
  const std::int64_t deadline = ga::util::steady_ns() + 1'500'000'000LL;
  const int fd = connect_observer(url, 1500, err);
  if (fd < 0) {
    return -1;
  }
  const std::string path =
      "/api/instances/" + url_encode_path_segment(instance_id) + "/stream";
  const std::string req = request_head(url, path, token, "text/event-stream");
  if (!send_all(fd, req, deadline, err)) {
    ::close(fd);
    return -1;
  }
  std::string head;
  while (head.find("\r\n\r\n") == std::string::npos) {
    if (!wait_fd(fd, POLLIN, deadline)) {
      fail(err, "sse: timeout waiting for response headers");
      ::close(fd);
      return -1;
    }
    char buf[4096];
    const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
    if (n > 0) {
      head.append(buf, static_cast<std::size_t>(n));
      if (head.size() > 16384) {
        fail(err, "sse: response headers too large");
        ::close(fd);
        return -1;
      }
      continue;
    }
    if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
      continue;
    }
    fail(err, "sse: connection closed before response headers");
    ::close(fd);
    return -1;
  }
  const std::size_t line_end = head.find("\r\n");
  const std::string status_line =
      line_end == std::string::npos ? head : head.substr(0, line_end);
  if (status_line.find(" 200 ") == std::string::npos) {
    fail(err, "sse: " + status_line);
    ::close(fd);
    return -1;
  }
  return fd;
}

}  // namespace

bool parse_observer_url(const std::string& spec, ObserverUrl* out,
                        std::string* err) {
  constexpr const char* kPrefix = "http://";
  if (spec.rfind(kPrefix, 0) != 0) {
    if (spec.rfind("https://", 0) == 0) {
      return fail(err, "https is not supported; use http://");
    }
    return fail(err, "url must start with http://");
  }
  std::string rest = spec.substr(std::strlen(kPrefix));
  std::string base_path;
  const std::size_t slash = rest.find('/');
  if (slash != std::string::npos) {
    base_path = rest.substr(slash);
    rest = rest.substr(0, slash);
    while (!base_path.empty() && base_path.back() == '/') {
      base_path.pop_back();
    }
  }
  if (rest.empty() || rest.find('@') != std::string::npos ||
      rest.find('?') != std::string::npos ||
      rest.find('#') != std::string::npos) {
    return fail(err, "invalid observer url: " + spec);
  }
  ObserverUrl u;
  u.base_path = base_path;
  u.port = 80;
  if (rest.front() == '[') {
    const std::size_t close = rest.find(']');
    if (close == std::string::npos || close == 1) {
      return fail(err, "invalid IPv6 host in url");
    }
    u.host = rest.substr(1, close - 1);
    const std::string tail = rest.substr(close + 1);
    if (!tail.empty()) {
      if (tail.front() != ':' || !parse_port(tail.substr(1), &u.port)) {
        return fail(err, "invalid port in url");
      }
    }
  } else {
    const std::size_t colon = rest.rfind(':');
    if (colon != std::string::npos) {
      if (rest.find(':') != colon) {
        return fail(err, "wrap IPv6 host in [..]");
      }
      u.host = rest.substr(0, colon);
      if (!parse_port(rest.substr(colon + 1), &u.port)) {
        return fail(err, "invalid port in url");
      }
    } else {
      u.host = rest;
    }
    if (u.host.empty()) {
      return fail(err, "missing host in url");
    }
  }
  *out = std::move(u);
  return true;
}

bool parse_http_response(const std::string& raw, HttpReply* out,
                         std::string* err) {
  const std::size_t head_end = raw.find("\r\n\r\n");
  if (head_end == std::string::npos) {
    return fail(err, "truncated http response headers");
  }
  const std::size_t line_end = raw.find("\r\n");
  const std::string status_line = raw.substr(0, line_end);
  if (status_line.rfind("HTTP/1.", 0) != 0) {
    return fail(err, "bad http status line");
  }
  const std::size_t sp = status_line.find(' ');
  if (sp == std::string::npos) {
    return fail(err, "bad http status line");
  }
  char* end = nullptr;
  const long status = std::strtol(status_line.c_str() + sp + 1, &end, 10);
  if (end == status_line.c_str() + sp + 1 || status < 100 || status > 599) {
    return fail(err, "bad http status code");
  }
  bool have_len = false;
  std::size_t content_len = 0;
  std::size_t pos = line_end + 2;
  while (pos < head_end) {
    const std::size_t next = raw.find("\r\n", pos);
    const std::string line = raw.substr(
        pos, next == std::string::npos ? std::string::npos : next - pos);
    const std::size_t colon = line.find(':');
    if (colon != std::string::npos) {
      const std::string key = lower_ascii(trim_ascii(line.substr(0, colon)));
      const std::string val = trim_ascii(line.substr(colon + 1));
      if (key == "content-length") {
        char* le = nullptr;
        const unsigned long long n = std::strtoull(val.c_str(), &le, 10);
        if (le == val.c_str() || *le != '\0') {
          return fail(err, "bad content-length header");
        }
        have_len = true;
        content_len = static_cast<std::size_t>(n);
      }
    }
    if (next == std::string::npos) {
      break;
    }
    pos = next + 2;
  }
  const std::size_t body_start = head_end + 4;
  const std::size_t body_avail = raw.size() - body_start;
  if (have_len && body_avail < content_len) {
    return fail(err, "truncated http response body");
  }
  out->status = static_cast<int>(status);
  out->body =
      raw.substr(body_start, have_len ? content_len : std::string::npos);
  out->error.clear();
  return true;
}

std::string url_encode_path_segment(const std::string& s) {
  std::string out;
  out.reserve(s.size());
  for (const unsigned char c : s) {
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

HttpReply http_get(const ObserverUrl& url, const std::string& path,
                   const std::string& token, int timeout_ms) {
  HttpReply reply;
  std::string err;
  const std::int64_t deadline =
      ga::util::steady_ns() + static_cast<std::int64_t>(timeout_ms) * 1'000'000;
  const int fd = connect_observer(url, timeout_ms, &err);
  if (fd < 0) {
    reply.error = err;
    return reply;
  }
  const std::string req = request_head(url, path, token, "application/json");
  if (!send_all(fd, req, deadline, &err)) {
    reply.error = err;
    ::close(fd);
    return reply;
  }
  std::string raw;
  bool have_len = false;
  std::size_t content_len = 0;
  std::size_t header_end = std::string::npos;
  for (;;) {
    if (wait_fd(fd, POLLIN, deadline)) {
      char buf[16384];
      const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
      if (n > 0) {
        raw.append(buf, static_cast<std::size_t>(n));
        if (raw.size() > 64 * 1024 * 1024) {
          reply.error = "http response too large";
          ::close(fd);
          return reply;
        }
        if (header_end == std::string::npos) {
          header_end = raw.find("\r\n\r\n");
          if (header_end != std::string::npos) {
            const std::string head = lower_ascii(raw.substr(0, header_end));
            const std::size_t cl = head.find("content-length:");
            if (cl != std::string::npos) {
              const std::size_t eol = head.find("\r\n", cl);
              const std::string val = trim_ascii(head.substr(
                  cl + std::strlen("content-length:"),
                  eol == std::string::npos
                      ? std::string::npos
                      : eol - (cl + std::strlen("content-length:"))));
              char* le = nullptr;
              const unsigned long long v = std::strtoull(val.c_str(), &le, 10);
              if (le != val.c_str() && *le == '\0') {
                have_len = true;
                content_len = static_cast<std::size_t>(v);
              }
            }
          }
        }
        if (header_end != std::string::npos && have_len &&
            raw.size() >= header_end + 4 + content_len) {
          break;
        }
        continue;
      }
      if (n == 0) {
        break;
      }
      if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
        continue;
      }
      reply.error = std::string("recv: ") + std::strerror(errno);
      ::close(fd);
      return reply;
    }
    // poll timeout / error before EOF: if the whole response already arrived,
    // parse it; otherwise report a timeout.
    if (header_end != std::string::npos && have_len &&
        raw.size() >= header_end + 4 + content_len) {
      break;
    }
    reply.error = "http timeout";
    ::close(fd);
    return reply;
  }
  ::close(fd);
  if (!parse_http_response(raw, &reply, &err)) {
    reply.error = err;
  }
  return reply;
}

bool parse_observer_meta(const std::string& body, ObserverMeta* out,
                         std::string* err) {
  try {
    const json j = json::parse(body);
    if (!j.is_object() || !j.contains("proto") ||
        !j["proto"].is_number_unsigned() || !j.contains("build") ||
        !j["build"].is_string()) {
      return fail(err, "observer /api/meta missing proto/build");
    }
    ObserverMeta m;
    m.proto = j["proto"].get<std::uint32_t>();
    m.build = j["build"].get<std::string>();
    m.history_s = j.value("history_s", 0);
    *out = std::move(m);
    return true;
  } catch (const std::exception& e) {
    return fail(err, std::string("observer /api/meta: ") + e.what());
  }
}

bool parse_instances(const std::string& body, std::vector<Conn>* conns,
                     std::string* err) {
  try {
    const json j = json::parse(body);
    if (!j.is_object() || !j.contains("instances") ||
        !j["instances"].is_array()) {
      return fail(err, "observer /api/instances missing instances array");
    }
    std::vector<Conn> next;
    next.reserve(j["instances"].size());
    for (const json& e : j["instances"]) {
      if (!e.is_object() || !e.contains("id") || !e["id"].is_string()) {
        return fail(err, "observer /api/instances entry missing id");
      }
      const std::string id = e["id"].get<std::string>();
      if (id.empty()) {
        return fail(err, "observer /api/instances empty id");
      }
      Conn c;
      c.path = id;
      c.name = e.value("name", id);
      c.remote = e.value("remote", false);
      const std::string status = e.value("status", std::string("unknown"));
      // observer 在实例离线/重连/出错时仍保留最后一份快照 (have=true), 但 TUI
      // 只有 online 才把快照当作有效数据; connecting 只表示等待新快照.
      const bool connecting = status == "connecting";
      const bool online = status == "online";
      c.fd = (online || connecting) ? 1 : -1;
      c.err = e.value("error", std::string(""));
      c.have = e.value("have", false) && online;
      next.push_back(std::move(c));
    }
    // 全部条目校验通过后才消费旧状态; 解析失败时调用方仍保有其原来的 conns.
    std::vector<Conn> old = std::move(*conns);
    for (Conn& c : next) {
      for (Conn& prev : old) {
        if (prev.path != c.path) {
          continue;
        }
        c.snap = std::move(prev.snap);
        c.last_rx_ns = prev.last_rx_ns;
        c.history = std::move(prev.history);
        if (c.err.empty()) {
          c.err = prev.err;
        }
        break;
      }
      if (!c.have) {
        c.snap = monitor::Snapshot{};
        for (auto& h : c.history) {
          h.clear();
        }
        c.last_rx_ns = 0;
      }
    }
    *conns = std::move(next);
    return true;
  } catch (const std::exception& e) {
    return fail(err, std::string("observer /api/instances: ") + e.what());
  }
}

bool parse_snapshot(const std::string& body, const char* local_build, Conn* c,
                    std::string* err) {
  monitor::Snapshot snap;
  std::string detail;
  if (!monitor::decode_snapshot(body, &snap, &detail)) {
    return fail(err, detail);
  }
  if (!monitor::check_snapshot_version(snap.header, local_build, &detail)) {
    return fail(err, detail);
  }
  c->snap = std::move(snap);
  c->have = true;
  c->err.clear();
  c->last_rx_ns = static_cast<std::int64_t>(ga::util::wall_ns());
  return true;
}

bool parse_history(const std::string& body, Conn* c, std::string* err) {
  try {
    const json j = json::parse(body);
    if (!j.is_object() || !j.contains("workers") || !j["workers"].is_array()) {
      return fail(err, "observer history missing workers array");
    }
    std::array<std::deque<ChartSample>, monitor::kMaxWorkers> hist;
    for (const json& w : j["workers"]) {
      if (!w.is_object() || !w.contains("worker") ||
          !w["worker"].is_number_unsigned() || !w.contains("points") ||
          !w["points"].is_array()) {
        return fail(err, "observer history worker entry malformed");
      }
      const std::uint32_t wi = w["worker"].get<std::uint32_t>();
      if (wi >= monitor::kMaxWorkers) {
        continue;
      }
      for (const json& pt : w["points"]) {
        if (!pt.is_array() || pt.size() < 12) {
          return fail(err, "observer history point malformed");
        }
        auto num = [&](std::size_t i, double* out) -> bool {
          if (!pt[i].is_number()) {
            return false;
          }
          *out = pt[i].get<double>();
          return true;
        };
        double vals[12] = {};
        for (std::size_t i = 0; i < 12; ++i) {
          if (!num(i, &vals[i])) {
            return fail(err, "observer history point non-numeric");
          }
        }
        ChartSample cs;
        cs.t_ns = static_cast<std::int64_t>(vals[0] * 1'000'000.0);
        cs.link_mbps = vals[1];
        cs.tcp_mbps = vals[2];
        cs.udp_cap_mbps = vals[3];
        cs.up_mbps = vals[4];
        cs.down_mbps = vals[5];
        cs.rtt_ms = vals[6];
        cs.rtt_base_ms = vals[7];
        cs.rtt_thr_ms = vals[8];
        cs.ploss_pct = vals[9];
        cs.closs_pct = vals[10];
        cs.hbloss_pct = vals[11];
        hist[wi].push_back(cs);
      }
    }
    c->history = std::move(hist);
    return true;
  } catch (const std::exception& e) {
    return fail(err, std::string("observer history: ") + e.what());
  }
}

ObserverClient::ObserverClient(ObserverUrl url, std::string token,
                               std::string local_build)
    : url_(std::move(url)),
      token_(std::move(token)),
      local_build_(std::move(local_build)) {}

bool ObserverClient::check_meta(int* history_s, std::string* err) const {
  const HttpReply r = http_get(url_, "/api/meta", token_, 2000);
  if (!r.error.empty() || r.status != 200) {
    return fail(err, "cannot reach observer: " + reply_error_text(r));
  }
  ObserverMeta meta;
  if (!parse_observer_meta(r.body, &meta, err)) {
    return false;
  }
  if (meta.proto != monitor::kProtoVersion || meta.build != local_build_) {
    return fail(err, "observer version mismatch: observer build " + meta.build +
                         " proto " + std::to_string(meta.proto) +
                         ", ga-tui build " + local_build_ + " proto " +
                         std::to_string(monitor::kProtoVersion));
  }
  if (history_s != nullptr) {
    *history_s = meta.history_s;
  }
  return true;
}

bool ObserverClient::poll(int chart_window_s, std::vector<Conn>* conns,
                          std::string* err) const {
  const HttpReply r = http_get(url_, "/api/instances", token_, 2000);
  if (!r.error.empty() || r.status != 200) {
    return fail(err, "cannot reach observer: " + reply_error_text(r));
  }
  std::string detail;
  if (!parse_instances(r.body, conns, &detail)) {
    return fail(err, detail);
  }
  for (Conn& c : *conns) {
    if (!c.have) {
      continue;
    }
    const std::string base =
        "/api/instances/" + url_encode_path_segment(c.path);
    const HttpReply sr = http_get(url_, base + "/snapshot", token_, 2000);
    if (sr.error.empty() && sr.status == 200) {
      if (!parse_snapshot(sr.body, local_build_.c_str(), &c, &detail)) {
        c.err = detail;
        if (c.snap.slots.empty()) {
          c.have = false;
        }
      }
    } else {
      if (c.err.empty()) {
        c.err = reply_error_text(sr);
      }
      if (c.snap.slots.empty()) {
        c.have = false;
      }
    }
    if (!c.have) {
      continue;
    }
    const HttpReply hr = http_get(
        url_, base + "/history?window=" + std::to_string(chart_window_s),
        token_, 2000);
    if (hr.error.empty() && hr.status == 200) {
      (void)parse_history(hr.body, &c, &detail);
    }
  }
  return true;
}

SseSubscription::~SseSubscription() { close_fd(); }

void SseSubscription::close_fd() {
  if (fd_ >= 0) {
    ::close(fd_);
    fd_ = -1;
  }
}

void SseSubscription::set_target(const ObserverUrl& url,
                                 const std::string& token,
                                 const std::string& instance_id,
                                 std::int64_t /*now_ms*/) {
  if (target_ == instance_id && token_ == token && url_.host == url.host &&
      url_.port == url.port && url_.base_path == url.base_path) {
    return;
  }
  close_fd();
  url_ = url;
  token_ = token;
  target_ = instance_id;
  next_retry_ms_ = 0;
}

void SseSubscription::tick(std::int64_t now_ms) {
  if (target_.empty()) {
    close_fd();
    return;
  }
  if (fd_ >= 0 || now_ms < next_retry_ms_) {
    return;
  }
  std::string err;
  fd_ = open_sse_stream(url_, token_, target_, &err);
  if (fd_ < 0) {
    next_retry_ms_ = now_ms + 1000;
  }
}

void SseSubscription::pump() {
  if (fd_ < 0) {
    return;
  }
  for (;;) {
    char buf[8192];
    const ssize_t n = ::recv(fd_, buf, sizeof(buf), 0);
    if (n > 0) {
      continue;
    }
    if (n == 0) {
      close_fd();
      next_retry_ms_ =
          static_cast<std::int64_t>(ga::util::steady_ns() / 1'000'000) + 1000;
      return;
    }
    if (errno == EINTR) {
      continue;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      return;
    }
    close_fd();
    next_retry_ms_ =
        static_cast<std::int64_t>(ga::util::steady_ns() / 1'000'000) + 1000;
    return;
  }
}

}  // namespace ga::tui
