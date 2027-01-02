#include "observer/observer.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <map>
#include <memory>
#include <nlohmann/json.hpp>
#include <string>
#include <utility>
#include <vector>

#include "monitor/monitor.h"
#include "observer/logs.h"
#include "observer/observer_util.h"
#include "observer/remote.h"
#include "util/clock.h"

namespace ga::observer {
namespace {

using json = nlohmann::json;

constexpr std::size_t kMaxHttpIn = 16 * 1024;
constexpr std::size_t kMaxSseOut = 4 * 1024 * 1024;
constexpr int kRemoteSnapIntervalMs = 1000;
constexpr int kRemoteLogsIntervalMs = 500;
constexpr int kRetryIntervalMs = 2000;
constexpr int kSseHeartbeatMs = 15000;
constexpr int kMaxHttpClients = 64;

constexpr const char* kMimeHtml = "text/html; charset=utf-8";
constexpr const char* kMimeJs = "application/javascript; charset=utf-8";
constexpr const char* kMimeCss = "text/css; charset=utf-8";
constexpr const char* kMimeJson = "application/json; charset=utf-8";
constexpr const char* kNotFound = "not found";
constexpr const char* kUnknownInstance = "unknown instance";

volatile sig_atomic_t g_stop = 0;

void on_signal(int /*sig*/) { g_stop = 1; }

std::int64_t wall_ms_now() {
  return static_cast<std::int64_t>(ga::util::wall_ns() / 1'000'000ULL);
}

int make_listen_socket(const std::string& listen, std::string* err) {
  std::string host;
  std::uint16_t port = 0;
  if (!parse_host_port(listen, &host, &port)) {
    *err = "--listen expects <ip:port>, got " + listen;
    return -1;
  }
  sockaddr_storage ss{};
  socklen_t slen = 0;
  int family = AF_INET;
  if (::inet_pton(AF_INET, host.c_str(),
                  &reinterpret_cast<sockaddr_in*>(&ss)->sin_addr) == 1) {
    family = AF_INET;
    auto* sa = reinterpret_cast<sockaddr_in*>(&ss);
    sa->sin_family = AF_INET;
    sa->sin_port = htons(port);
    slen = sizeof(sockaddr_in);
  } else if (::inet_pton(AF_INET6, host.c_str(),
                         &reinterpret_cast<sockaddr_in6*>(&ss)->sin6_addr) ==
             1) {
    family = AF_INET6;
    auto* sa6 = reinterpret_cast<sockaddr_in6*>(&ss);
    sa6->sin6_family = AF_INET6;
    sa6->sin6_port = htons(port);
    slen = sizeof(sockaddr_in6);
  } else {
    *err = "bad listen address (use a literal IPv4/IPv6): " + host;
    return -1;
  }
  const int fd =
      ::socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    *err = std::string("socket: ") + std::strerror(errno);
    return -1;
  }
  int one = 1;
  (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  if (family == AF_INET6) {
    (void)::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
  }
  if (::bind(fd, reinterpret_cast<const sockaddr*>(&ss), slen) != 0) {
    *err = "bind " + listen + ": " + std::strerror(errno);
    ::close(fd);
    return -1;
  }
  if (::listen(fd, 32) != 0) {
    *err = "listen " + listen + ": " + std::strerror(errno);
    ::close(fd);
    return -1;
  }
  return fd;
}

bool connect_unix_nonblock(const std::string& path, int* out_fd,
                           std::string* err) {
  if (path.empty() || path.size() >= sizeof(sockaddr_un::sun_path) - 1) {
    *err = "socket path must be 1..107 bytes";
    return false;
  }
  const int fd =
      ::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    *err = std::string("socket: ") + std::strerror(errno);
    return false;
  }
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  std::memcpy(addr.sun_path, path.c_str(), path.size() + 1);
  if (::connect(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) !=
      0) {
    *err = std::string("connect ") + path + ": " + std::strerror(errno);
    ::close(fd);
    return false;
  }
  *out_fd = fd;
  return true;
}

std::string instance_id_from_path(const std::string& path) {
  std::string p = path;
  while (!p.empty() && p.back() == '/') {
    p.pop_back();
  }
  const std::size_t slash = p.find_last_of('/');
  const std::string file = slash == std::string::npos ? p : p.substr(slash + 1);
  if (file == "monitor.sock" && slash != std::string::npos) {
    const std::string parent = p.substr(0, slash);
    const std::size_t ps = parent.find_last_of('/');
    const std::string name =
        ps == std::string::npos ? parent : parent.substr(ps + 1);
    if (!name.empty()) {
      return name;
    }
  }
  if (!file.empty()) {
    return file;
  }
  return "instance";
}

std::vector<std::string> scan_run_dir(const std::string& base) {
  std::vector<std::string> out;
  DIR* dir = ::opendir(base.c_str());
  if (dir == nullptr) {
    return out;
  }
  while (const dirent* ent = ::readdir(dir)) {
    const std::string name = ent->d_name;
    if (name.rfind("ga-", 0) != 0) {
      continue;
    }
    const std::string path = base + "/" + name + "/monitor.sock";
    struct stat st{};
    if (::stat(path.c_str(), &st) == 0 && S_ISSOCK(st.st_mode)) {
      out.push_back(path);
    }
  }
  ::closedir(dir);
  std::sort(out.begin(), out.end());
  return out;
}

struct HttpConn {
  int fd = -1;
  std::string in;
  std::string out;
  std::size_t out_off = 0;
  bool closing = false;
  bool dead = false;
  bool sse = false;
  bool sse_logs = false;
  std::string sse_instance;
  std::uint64_t sse_after = 0;
  std::int64_t last_emit_ms = 0;
  std::int64_t created_ms = 0;
};

struct LocalInstance {
  std::string id;
  std::string socket_path;
  bool from_discovery = false;
  bool gone = false;
  int fd = -1;
  std::string inbuf;
  std::int64_t next_connect_ms = 0;
  bool have = false;
  monitor::Snapshot snap;
  std::string snap_json;
  std::string status = "offline";
  std::string error;
  std::int64_t last_update_ms = 0;
  std::vector<std::deque<ChartPoint>> history;
  LogSource logs;
  bool log_configured = false;
  std::string log_file_path;
  std::string remote_id;
};

struct RemoteView {
  std::string id;
  std::string local_id;
  std::string server_instance_id;
  std::string display_name;
  std::string status = "idle";
  std::string error;
  bool have = false;
  monitor::Snapshot snap;
  std::string snap_json;
  std::vector<std::deque<ChartPoint>> history;
  bool history_seeded = false;
  bool snap_active = false;
  bool logs_active = false;
  std::int64_t snap_next_ms = 0;
  std::int64_t logs_next_ms = 0;
  bool logs_initialized = false;
  std::uint64_t logs_after = 0;
  std::uint64_t remote_boot = 0;
  std::deque<LogItem> log_ring;
  std::int64_t retry_ms = 0;
  std::int64_t last_update_ms = 0;
};

struct FetchTask {
  enum class Kind { kMeta, kHistory, kSnapshot, kLogs };
  std::string remote_id;
  Kind kind = Kind::kMeta;
  Socks5HttpGet http;
};

class Daemon {
 public:
  explicit Daemon(Options opts) : opts_(std::move(opts)) {}
  ~Daemon() { cleanup(); }

  int run();

 private:
  void scan_sockets(std::int64_t now_ms);
  void register_socket(const std::string& path, bool from_discovery,
                       std::int64_t now_ms);
  void try_connect(LocalInstance* inst, std::int64_t now_ms);
  void close_instance(LocalInstance* inst, const std::string& status,
                      const std::string& error);
  void on_instance_readable(LocalInstance* inst, std::int64_t now_ms);
  void on_instance_snapshot(LocalInstance* inst, const std::string& line,
                            std::int64_t now_ms);
  void ensure_remote_for(LocalInstance* inst, std::int64_t now_ms);
  void configure_log_source(LocalInstance* inst, std::int64_t now_ms);
  void service_logs(LocalInstance* inst, std::int64_t now_ms);

  void accept_http(std::int64_t now_ms);
  void on_http_event(int fd, short revents, std::int64_t now_ms);
  void handle_http_request(int fd, HttpRequest* req, std::int64_t now_ms);
  void handle_static(int fd, const std::string& path);
  void handle_api(int fd, const HttpRequest& req, std::int64_t now_ms);
  void respond(HttpConn* c, int status, const std::string& content_type,
               const std::string& body);
  void respond_json(HttpConn* c, int status, const json& j);
  void respond_error(HttpConn* c, int status, const std::string& msg);
  void begin_sse(HttpConn* c, const std::string& instance, bool logs,
                 std::uint64_t after, std::int64_t now_ms);
  void flush_http(HttpConn* c, std::int64_t now_ms);
  void close_http(int fd);
  void cleanup_http(std::int64_t now_ms);

  bool token_ok(const HttpRequest& req) const;
  std::vector<std::string> path_parts(const std::string& path) const;
  json instances_json(std::int64_t now_ms) const;
  json instance_entry_json(const LocalInstance& inst) const;
  json remote_entry_json(const RemoteView& r) const;

  void push_sse(const std::string& instance_id, bool logs,
                const std::string& event, const std::string& data);
  void push_local_status(const LocalInstance& inst);
  void push_local_snapshot(const LocalInstance& inst);
  void push_local_logs(LocalInstance* inst, std::uint64_t from_seq);
  void push_remote_status(const RemoteView& r);
  void push_remote_snapshot(const RemoteView& r);
  void push_remote_logs(const RemoteView& r, const std::vector<LogItem>& items);

  bool has_sse(const std::string& instance_id, bool logs) const;
  bool fetch_inflight(const std::string& remote_id, FetchTask::Kind kind) const;
  void maybe_start_fetches(std::int64_t now_ms);
  bool start_fetch(const RemoteView& r, FetchTask::Kind kind,
                   std::int64_t now_ms);
  void finish_fetches(std::int64_t now_ms);
  void handle_fetch_done(FetchTask* task, std::int64_t now_ms);
  void handle_meta(FetchTask* task, RemoteView* r, const json& j,
                   std::int64_t now_ms);
  void handle_history(FetchTask* task, RemoteView* r, const json& j,
                      std::int64_t now_ms);
  void handle_snapshot(FetchTask* task, RemoteView* r, std::int64_t now_ms);
  void handle_logs(FetchTask* task, RemoteView* r, const json& j,
                   std::int64_t now_ms);
  void fail_remote(RemoteView* r, FetchTask* task, const std::string& why,
                   std::int64_t now_ms);
  void housekeeping(std::int64_t now_ms);
  void cleanup();

  Options opts_;
  int listen_fd_ = -1;
  std::int64_t start_wall_ms_ = 0;
  std::map<std::string, LocalInstance> instances_;
  std::map<std::string, RemoteView> remotes_;
  std::map<int, HttpConn> http_;
  std::vector<std::unique_ptr<FetchTask>> fetches_;
  std::int64_t next_scan_ms_ = 0;
  bool scanned_once_ = false;
};

bool Daemon::token_ok(const HttpRequest& req) const {
  if (opts_.token.empty()) {
    return true;
  }
  const auto h = req.headers.find("x-ga-token");
  if (h != req.headers.end() && h->second == opts_.token) {
    return true;
  }
  const auto q = req.query.find("token");
  return q != req.query.end() && q->second == opts_.token;
}

void Daemon::register_socket(const std::string& path, bool from_discovery,
                             std::int64_t now_ms) {
  if (path.empty()) {
    return;
  }
  std::string id = instance_id_from_path(path);
  if (instances_.find(id) != instances_.end()) {
    LocalInstance& existing = instances_.at(id);
    if (existing.socket_path == path) {
      return;
    }
    int suffix = 2;
    while (instances_.find(id + "-" + std::to_string(suffix)) !=
           instances_.end()) {
      ++suffix;
    }
    id = id + "-" + std::to_string(suffix);
  }
  LocalInstance inst;
  inst.id = id;
  inst.socket_path = path;
  inst.from_discovery = from_discovery;
  inst.next_connect_ms = now_ms;
  inst.log_file_path.clear();
  const auto lf =
      std::find_if(opts_.log_files.begin(), opts_.log_files.end(),
                   [&](const std::pair<std::string, std::string>& p) {
                     return p.first == id;
                   });
  if (lf != opts_.log_files.end()) {
    inst.log_configured = true;
    inst.log_file_path = lf->second;
    inst.logs.kind = LogSource::Kind::kFile;
    inst.logs.target = lf->second;
  } else if (id.rfind("ga-client-", 0) == 0 &&
             id.size() > std::strlen("ga-client-")) {
    inst.log_configured = true;
    inst.logs.kind = LogSource::Kind::kJournal;
    inst.logs.target = "ga-client@" + id.substr(std::strlen("ga-client-"));
  } else if (id == "ga-server") {
    inst.log_configured = true;
    inst.logs.kind = LogSource::Kind::kJournal;
    inst.logs.target = "ga-server";
  }
  instances_.emplace(id, std::move(inst));
}

void Daemon::scan_sockets(std::int64_t now_ms) {
  for (const std::string& path : opts_.sockets) {
    register_socket(path, false, now_ms);
  }
  const char* env_dir = std::getenv("GA_WATCH_RUN_DIR");
  std::string base = opts_.run_dir;
  if (base.empty()) {
    base = env_dir != nullptr && env_dir[0] != '\0' ? env_dir : "/run";
  }
  std::vector<std::string> found = scan_run_dir(base);
  for (const std::string& path : found) {
    register_socket(path, true, now_ms);
  }
  for (auto& [id, inst] : instances_) {
    if (!inst.from_discovery) {
      continue;
    }
    const bool present =
        std::find(found.begin(), found.end(), inst.socket_path) != found.end();
    if (!present && !inst.gone) {
      inst.gone = true;
      close_instance(&inst, "offline", "monitor socket disappeared");
    } else if (present && inst.gone) {
      inst.gone = false;
      inst.next_connect_ms = now_ms;
    }
  }
}

void Daemon::close_instance(LocalInstance* inst, const std::string& status,
                            const std::string& error) {
  if (inst->fd >= 0) {
    ::close(inst->fd);
    inst->fd = -1;
  }
  inst->inbuf.clear();
  const bool changed = inst->status != status || inst->error != error;
  inst->status = status;
  inst->error = error;
  if (changed) {
    push_local_status(*inst);
  }
}

void Daemon::try_connect(LocalInstance* inst, std::int64_t now_ms) {
  if (inst->fd >= 0 || inst->gone) {
    return;
  }
  inst->next_connect_ms = now_ms + 1000;
  std::string err;
  int fd = -1;
  if (!connect_unix_nonblock(inst->socket_path, &fd, &err)) {
    if (inst->status != "error" || inst->error != err) {
      inst->status = "error";
      inst->error = err;
      push_local_status(*inst);
    }
    return;
  }
  inst->fd = fd;
  inst->inbuf.clear();
  inst->status = "connecting";
  inst->error.clear();
  push_local_status(*inst);
}

void Daemon::on_instance_readable(LocalInstance* inst, std::int64_t now_ms) {
  if (inst->fd < 0) {
    return;
  }
  char buf[8192];
  for (;;) {
    const ssize_t n = ::recv(inst->fd, buf, sizeof(buf), 0);
    if (n > 0) {
      inst->inbuf.append(buf, static_cast<std::size_t>(n));
      if (inst->inbuf.size() > monitor::kMaxSnapshotJsonBytes * 2) {
        close_instance(inst, "error", "monitor line too long");
        inst->next_connect_ms = now_ms + 1000;
        return;
      }
      continue;
    }
    if (n == 0) {
      close_instance(inst, "offline", "daemon closed monitor socket");
      return;
    }
    if (errno == EINTR) {
      continue;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      break;
    }
    close_instance(inst, "error",
                   std::string("monitor recv: ") + std::strerror(errno));
    return;
  }
  for (;;) {
    const std::size_t nl = inst->inbuf.find('\n');
    if (nl == std::string::npos) {
      break;
    }
    const std::string line = inst->inbuf.substr(0, nl);
    inst->inbuf.erase(0, nl + 1);
    if (line.empty()) {
      continue;
    }
    on_instance_snapshot(inst, line, now_ms);
    if (inst->fd < 0) {
      return;
    }
  }
}

void Daemon::on_instance_snapshot(LocalInstance* inst, const std::string& line,
                                  std::int64_t now_ms) {
  monitor::Snapshot snap;
  std::string err;
  if (!monitor::decode_snapshot(line, &snap, &err)) {
    close_instance(inst, "error", err);
    return;
  }
  if (!monitor::check_snapshot_version(snap.header, build_id(), &err)) {
    inst->have = false;
    inst->snap = monitor::Snapshot{};
    inst->snap_json.clear();
    inst->history.clear();
    if (inst->fd >= 0) {
      ::close(inst->fd);
      inst->fd = -1;
    }
    inst->inbuf.clear();
    inst->next_connect_ms = now_ms + 2000;
    const bool changed = inst->status != "error" || inst->error != err;
    inst->status = "error";
    inst->error = err;
    if (changed) {
      push_local_status(*inst);
    }
    return;
  }
  inst->have = true;
  inst->snap = std::move(snap);
  inst->snap_json = line;
  inst->last_update_ms = now_ms;
  const bool status_changed = inst->status != "online" || !inst->error.empty();
  inst->status = "online";
  inst->error.clear();
  inst->history.resize(inst->snap.slots.size());
  const std::int64_t keep_ms =
      static_cast<std::int64_t>(opts_.history_s) * 1000;
  for (std::size_t w = 0; w < inst->snap.slots.size(); ++w) {
    const monitor::SlotSnapshot& s = inst->snap.slots[w];
    if (s.active == 0) {
      continue;
    }
    ChartPoint p = make_chart_point(inst->snap.header, s, now_ms);
    append_history(&inst->history[w], p, keep_ms);
  }
  ensure_remote_for(inst, now_ms);
  if (status_changed) {
    push_local_status(*inst);
  }
  push_local_snapshot(*inst);
  // Any local metadata change may make the remote entry eligible.
  if (inst->remote_id.empty() ||
      inst->snap.header.role ==
          static_cast<std::uint32_t>(monitor::Role::kClient)) {
    const auto rit = remotes_.find(inst->remote_id);
    if (rit != remotes_.end()) {
      rit->second.snap_next_ms = now_ms;
      rit->second.logs_next_ms = now_ms;
    }
  }
}

void Daemon::ensure_remote_for(LocalInstance* inst, std::int64_t now_ms) {
  if (inst->snap.header.role !=
      static_cast<std::uint32_t>(monitor::Role::kClient)) {
    return;
  }
  if (inst->remote_id.empty()) {
    std::string rid = "remote-" + inst->id;
    int suffix = 2;
    while (remotes_.find(rid) != remotes_.end() ||
           instances_.find(rid) != instances_.end()) {
      rid = "remote-" + inst->id + "-" + std::to_string(suffix++);
    }
    inst->remote_id = rid;
    RemoteView r;
    r.id = rid;
    r.local_id = inst->id;
    r.display_name = "ga-server via " + inst->id;
    r.status = "connecting";
    r.retry_ms = now_ms;
    remotes_.emplace(rid, std::move(r));
  }
}

void Daemon::configure_log_source(LocalInstance* inst, std::int64_t now_ms) {
  if (!inst->log_configured) {
    return;
  }
  if (inst->logs.fd >= 0 || inst->logs.pid > 0) {
    return;
  }
  if (inst->log_file_path.empty()) {
    log_source_open_journal(&inst->logs, inst->logs.target, opts_.log_lines,
                            now_ms);
  } else {
    log_source_open_file(&inst->logs, inst->log_file_path, now_ms);
  }
}

void Daemon::service_logs(LocalInstance* inst, std::int64_t now_ms) {
  if (!inst->log_configured) {
    return;
  }
  if (inst->logs.fd < 0 && inst->logs.pid <= 0 &&
      inst->logs.next_retry_ms == 0) {
    configure_log_source(inst, now_ms);
  }
  const std::uint64_t before = inst->logs.next_seq;
  log_source_tick(&inst->logs, opts_.log_lines, now_ms, opts_.log_lines);
  push_local_logs(inst, before);
}

void Daemon::push_sse(const std::string& instance_id, bool logs,
                      const std::string& event, const std::string& data) {
  for (auto& [fd, c] : http_) {
    (void)fd;
    if (c.dead || !c.sse || c.sse_logs != logs ||
        c.sse_instance != instance_id) {
      continue;
    }
    c.out += "event: ";
    c.out += event;
    c.out += "\ndata: ";
    c.out += data;
    c.out += "\n\n";
    c.last_emit_ms = wall_ms_now();
    if (c.out.size() - c.out_off > kMaxSseOut) {
      c.dead = true;
    }
  }
}

void Daemon::push_local_status(const LocalInstance& inst) {
  json j;
  j["status"] = inst.status;
  j["error"] = inst.error;
  push_sse(inst.id, false, "status", j.dump());
}

void Daemon::push_local_snapshot(const LocalInstance& inst) {
  if (!inst.snap_json.empty()) {
    push_sse(inst.id, false, "snapshot", inst.snap_json);
  }
}

void Daemon::push_local_logs(LocalInstance* inst, std::uint64_t from_seq) {
  for (const LogItem& item : inst->logs.ring) {
    if (item.seq < from_seq) {
      continue;
    }
    json j;
    j["boot"] = start_wall_ms_;
    j["seq"] = item.seq;
    j["t_ms"] = item.t_ms;
    j["line"] = item.line;
    push_sse(inst->id, true, "log", j.dump());
  }
}

void Daemon::push_remote_status(const RemoteView& r) {
  json j;
  j["status"] = r.status;
  j["error"] = r.error;
  push_sse(r.id, false, "status", j.dump());
}

void Daemon::push_remote_snapshot(const RemoteView& r) {
  if (!r.snap_json.empty()) {
    push_sse(r.id, false, "snapshot", r.snap_json);
  }
}

void Daemon::push_remote_logs(const RemoteView& r,
                              const std::vector<LogItem>& items) {
  for (const LogItem& item : items) {
    json j;
    j["boot"] = start_wall_ms_;
    j["seq"] = item.seq;
    j["t_ms"] = item.t_ms;
    j["line"] = item.line;
    push_sse(r.id, true, "log", j.dump());
  }
}

bool Daemon::has_sse(const std::string& instance_id, bool logs) const {
  for (const auto& [fd, c] : http_) {
    (void)fd;
    if (!c.dead && c.sse && c.sse_logs == logs &&
        c.sse_instance == instance_id) {
      return true;
    }
  }
  return false;
}

bool Daemon::fetch_inflight(const std::string& remote_id,
                            FetchTask::Kind kind) const {
  for (const auto& t : fetches_) {
    if (t->remote_id == remote_id && t->kind == kind) {
      return true;
    }
  }
  return false;
}

bool Daemon::start_fetch(const RemoteView& r, FetchTask::Kind kind,
                         std::int64_t now_ms) {
  const auto it = instances_.find(r.local_id);
  if (it == instances_.end()) {
    return false;
  }
  LocalInstance& li = it->second;
  if (!li.have || li.snap.header.tcp_enabled == 0 ||
      li.snap.header.socks5_port == 0) {
    return false;
  }
  if (r.server_instance_id.empty() && kind != FetchTask::Kind::kMeta) {
    return false;
  }
  std::string path;
  switch (kind) {
    case FetchTask::Kind::kMeta:
      path = "/api/instances";
      break;
    case FetchTask::Kind::kHistory:
      path = "/api/instances/" + url_encode_segment(r.server_instance_id) +
             "/history?window=" + std::to_string(opts_.history_s);
      break;
    case FetchTask::Kind::kSnapshot:
      path = "/api/instances/" + url_encode_segment(r.server_instance_id) +
             "/snapshot";
      break;
    case FetchTask::Kind::kLogs:
      path = "/api/instances/" + url_encode_segment(r.server_instance_id) +
             "/logs?limit=" + std::to_string(opts_.log_lines);
      if (r.logs_initialized) {
        path += "&after=" + std::to_string(r.logs_after);
      }
      break;
  }
  auto task = std::make_unique<FetchTask>();
  task->remote_id = r.id;
  task->kind = kind;
  const bool started =
      task->http.start(li.snap.header.socks5_bind,
                       static_cast<std::uint16_t>(li.snap.header.socks5_port),
                       static_cast<std::uint16_t>(opts_.remote_port), path,
                       now_ms, opts_.remote_token);
  fetches_.push_back(std::move(task));
  return started;
}

void Daemon::maybe_start_fetches(std::int64_t now_ms) {
  for (auto& [rid, r] : remotes_) {
    (void)rid;
    const auto lit = instances_.find(r.local_id);
    if (lit == instances_.end()) {
      continue;
    }
    LocalInstance& li = lit->second;
    const bool eligible =
        li.have &&
        li.snap.header.role ==
            static_cast<std::uint32_t>(monitor::Role::kClient) &&
        li.snap.header.tcp_enabled != 0 && li.snap.header.socks5_port != 0;
    if (!eligible) {
      if (r.status != "disabled") {
        r.status = "disabled";
        r.error = li.have ? "enable TCP=1 and SOCKS5 on this client profile"
                          : "waiting for client snapshot";
        push_remote_status(r);
      }
      r.snap_active = false;
      r.logs_active = false;
      continue;
    }
    if (r.status == "disabled") {
      r.status = "connecting";
      r.error.clear();
      push_remote_status(r);
    }
    const bool snap_sub = has_sse(r.id, false);
    const bool log_sub = has_sse(r.id, true);
    if (snap_sub && !r.snap_active) {
      r.snap_active = true;
      // 新订阅先重新拉服务端历史, 补上无订阅期间的空洞; 只靠后续快照
      // 追加会让图表把两端旧点直接连成一条直线.
      r.history_seeded = false;
      r.snap_next_ms = now_ms;
    } else if (!snap_sub) {
      r.snap_active = false;
    }
    if (log_sub && !r.logs_active) {
      r.logs_active = true;
      r.logs_next_ms = now_ms;
    } else if (!log_sub) {
      r.logs_active = false;
    }
    if (!r.snap_active && !r.logs_active) {
      continue;  // on-demand only: no browser subscriber, no tunnel traffic.
    }
    if (r.server_instance_id.empty()) {
      if (!fetch_inflight(r.id, FetchTask::Kind::kMeta) &&
          now_ms >= r.retry_ms) {
        if (!start_fetch(r, FetchTask::Kind::kMeta, now_ms)) {
          r.status = "error";
          r.error = "cannot start network fetch through SOCKS5";
          r.retry_ms = now_ms + kRetryIntervalMs;
          push_remote_status(r);
        }
      }
      continue;
    }
    if (r.snap_active) {
      if (!r.history_seeded) {
        if (!fetch_inflight(r.id, FetchTask::Kind::kHistory) &&
            now_ms >= r.retry_ms) {
          if (!start_fetch(r, FetchTask::Kind::kHistory, now_ms)) {
            r.retry_ms = now_ms + kRetryIntervalMs;
          }
        }
      } else if (now_ms >= r.snap_next_ms &&
                 !fetch_inflight(r.id, FetchTask::Kind::kSnapshot)) {
        if (!start_fetch(r, FetchTask::Kind::kSnapshot, now_ms)) {
          r.snap_next_ms = now_ms + kRetryIntervalMs;
        }
      }
    }
    if (r.logs_active && now_ms >= r.logs_next_ms &&
        !fetch_inflight(r.id, FetchTask::Kind::kLogs)) {
      if (!start_fetch(r, FetchTask::Kind::kLogs, now_ms)) {
        r.logs_next_ms = now_ms + kRetryIntervalMs;
      }
    }
  }
}

void Daemon::fail_remote(RemoteView* r, FetchTask* task, const std::string& why,
                         std::int64_t now_ms) {
  r->status = "error";
  r->error = why;
  r->retry_ms = now_ms + kRetryIntervalMs;
  switch (task->kind) {
    case FetchTask::Kind::kMeta:
      break;
    case FetchTask::Kind::kHistory:
      r->history_seeded = false;
      r->snap_next_ms = now_ms + kRetryIntervalMs;
      break;
    case FetchTask::Kind::kSnapshot:
      r->snap_next_ms = now_ms + kRetryIntervalMs;
      break;
    case FetchTask::Kind::kLogs:
      r->logs_next_ms = now_ms + kRetryIntervalMs;
      break;
  }
  push_remote_status(*r);
}

void Daemon::handle_meta(FetchTask* task, RemoteView* r, const json& j,
                         std::int64_t now_ms) {
  if (!j.is_object()) {
    fail_remote(r, task, "remote /api/instances is not an object", now_ms);
    return;
  }
  const std::uint32_t magic = j.value("magic", std::uint32_t{0});
  const std::uint32_t proto = j.value("proto", std::uint32_t{0});
  const std::string build = j.value("build", std::string(""));
  if (magic != monitor::kMagic || proto != monitor::kProtoVersion ||
      build != build_id()) {
    fail_remote(r, task,
                "remote version mismatch: proto " + std::to_string(proto) +
                    " build " + build + ", local proto " +
                    std::to_string(monitor::kProtoVersion) + " build " +
                    std::string(build_id()),
                now_ms);
    return;
  }
  std::string picked;
  std::string picked_name;
  const auto arr = j.find("instances");
  if (arr != j.end() && arr->is_array()) {
    for (const auto& e : *arr) {
      if (!e.is_object()) {
        continue;
      }
      if (e.value("remote", false)) {
        continue;
      }
      if (e.value("role", std::string("")) != "server") {
        continue;
      }
      const std::string id = e.value("id", std::string(""));
      if (id.empty()) {
        continue;
      }
      if (picked.empty() || id == "ga-server") {
        picked = id;
        picked_name = e.value("name", id);
        if (id == "ga-server") {
          break;
        }
      }
    }
  }
  if (picked.empty()) {
    fail_remote(r, task, "remote observer has no ga-server instance", now_ms);
    return;
  }
  r->server_instance_id = picked;
  if (!picked_name.empty()) {
    r->display_name = "ga-server via " + r->local_id;
  }
  r->status = "connecting";
  r->error.clear();
  r->retry_ms = now_ms;
  r->snap_next_ms = now_ms;
  r->logs_next_ms = now_ms;
  push_remote_status(*r);
}

void Daemon::handle_history(FetchTask* task, RemoteView* r, const json& j,
                            std::int64_t now_ms) {
  if (!j.is_object()) {
    fail_remote(r, task, "remote history is not an object", now_ms);
    return;
  }
  const auto workers = j.find("workers");
  if (workers == j.end() || !workers->is_array()) {
    fail_remote(r, task, "remote history missing workers", now_ms);
    return;
  }
  std::vector<std::deque<ChartPoint>> hist;
  const std::int64_t keep_ms =
      static_cast<std::int64_t>(opts_.history_s) * 1000;
  hist.resize(workers->size());
  for (const auto& w : *workers) {
    if (!w.is_object()) {
      continue;
    }
    const long long widx = w.value("worker", -1LL);
    const auto pts = w.find("points");
    if (widx < 0 || static_cast<std::size_t>(widx) >= hist.size() ||
        pts == w.end() || !pts->is_array()) {
      continue;
    }
    for (const auto& pt : *pts) {
      if (!pt.is_array() || pt.size() < 12) {
        continue;
      }
      auto num = [&](std::size_t idx) {
        return pt[idx].is_number() ? pt[idx].get<double>() : 0.0;
      };
      ChartPoint p;
      p.t_ms = static_cast<std::int64_t>(num(0));
      p.link_mbps = num(1);
      p.tcp_mbps = num(2);
      p.udp_cap_mbps = num(3);
      p.up_mbps = num(4);
      p.down_mbps = num(5);
      p.rtt_ms = num(6);
      p.rtt_base_ms = num(7);
      p.rtt_thr_ms = num(8);
      p.ploss_pct = num(9);
      p.closs_pct = num(10);
      p.hbloss_pct = num(11);
      append_history(&hist[static_cast<std::size_t>(widx)], p, keep_ms);
    }
  }
  r->history = std::move(hist);
  r->history_seeded = true;
  r->error.clear();
  r->retry_ms = now_ms;
  r->snap_next_ms = now_ms;
  push_remote_status(*r);
}

void Daemon::handle_snapshot(FetchTask* task, RemoteView* r,
                             std::int64_t now_ms) {
  monitor::Snapshot snap;
  std::string err;
  if (!monitor::decode_snapshot(task->http.body(), &snap, &err)) {
    fail_remote(r, task, err, now_ms);
    return;
  }
  if (!monitor::check_snapshot_version(snap.header, build_id(), &err)) {
    fail_remote(r, task, err, now_ms);
    return;
  }
  r->have = true;
  r->snap = std::move(snap);
  r->snap_json = task->http.body();
  while (!r->snap_json.empty() &&
         (r->snap_json.back() == '\n' || r->snap_json.back() == '\r')) {
    r->snap_json.pop_back();
  }
  r->status = "online";
  r->error.clear();
  r->retry_ms = now_ms;
  r->snap_next_ms = now_ms + kRemoteSnapIntervalMs;
  if (r->history.size() < r->snap.slots.size()) {
    r->history.resize(r->snap.slots.size());
  }
  const std::int64_t keep_ms =
      static_cast<std::int64_t>(opts_.history_s) * 1000;
  for (std::size_t w = 0; w < r->snap.slots.size(); ++w) {
    const monitor::SlotSnapshot& s = r->snap.slots[w];
    if (s.active == 0) {
      continue;
    }
    ChartPoint p = make_chart_point(r->snap.header, s, now_ms);
    append_history(&r->history[w], p, keep_ms);
  }
  push_remote_snapshot(*r);
}

void Daemon::handle_logs(FetchTask* task, RemoteView* r, const json& j,
                         std::int64_t now_ms) {
  if (!j.is_object()) {
    fail_remote(r, task, "remote logs is not an object", now_ms);
    return;
  }
  const std::uint64_t boot = j.value("boot", std::uint64_t{0});
  if (r->logs_initialized && boot != r->remote_boot) {
    // Remote observer restarted; its log seq reset.
    r->logs_initialized = false;
    r->logs_after = 0;
    r->remote_boot = boot;
    r->log_ring.clear();
    r->logs_next_ms = now_ms;
    return;
  }
  if (!r->logs_initialized) {
    r->remote_boot = boot;
  }
  std::vector<LogItem> items;
  const auto arr = j.find("items");
  if (arr != j.end() && arr->is_array()) {
    for (const auto& e : *arr) {
      if (!e.is_object()) {
        continue;
      }
      LogItem item;
      item.seq = e.value("seq", std::uint64_t{0});
      item.t_ms = e.value("t_ms", std::int64_t{0});
      item.line = e.value("line", std::string(""));
      if (item.seq > r->logs_after) {
        r->logs_after = item.seq;
        r->log_ring.push_back(item);
        items.push_back(std::move(item));
      }
    }
  }
  while (static_cast<int>(r->log_ring.size()) > opts_.log_lines) {
    r->log_ring.pop_front();
  }
  const std::uint64_t next_seq = j.value("next", r->logs_after);
  if (next_seq > r->logs_after) {
    r->logs_after = next_seq;
  }
  r->logs_initialized = true;
  r->logs_next_ms = now_ms + kRemoteLogsIntervalMs;
  if (r->status != "online") {
    r->status = "online";
    r->error.clear();
    push_remote_status(*r);
  }
  if (!items.empty()) {
    push_remote_logs(*r, items);
  }
}

void Daemon::handle_fetch_done(FetchTask* task, std::int64_t now_ms) {
  const auto it = remotes_.find(task->remote_id);
  if (it == remotes_.end()) {
    return;
  }
  RemoteView& r = it->second;
  if (!task->http.ok()) {
    fail_remote(&r, task, task->http.error(), now_ms);
    return;
  }
  json j;
  if (task->kind != FetchTask::Kind::kSnapshot) {
    try {
      j = json::parse(task->http.body());
    } catch (const std::exception& e) {
      fail_remote(&r, task, std::string("remote json: ") + e.what(), now_ms);
      return;
    }
  }
  switch (task->kind) {
    case FetchTask::Kind::kMeta:
      handle_meta(task, &r, j, now_ms);
      break;
    case FetchTask::Kind::kHistory:
      handle_history(task, &r, j, now_ms);
      break;
    case FetchTask::Kind::kSnapshot:
      handle_snapshot(task, &r, now_ms);
      break;
    case FetchTask::Kind::kLogs:
      handle_logs(task, &r, j, now_ms);
      break;
  }
}

void Daemon::finish_fetches(std::int64_t now_ms) {
  std::vector<std::unique_ptr<FetchTask>> keep;
  keep.reserve(fetches_.size());
  for (auto& task : fetches_) {
    if (!task->http.finished()) {
      task->http.tick(now_ms);
    }
    if (!task->http.finished()) {
      keep.push_back(std::move(task));
      continue;
    }
    handle_fetch_done(task.get(), now_ms);
  }
  fetches_.swap(keep);
}

void Daemon::housekeeping(std::int64_t now_ms) {
  if (!scanned_once_ || now_ms >= next_scan_ms_) {
    scan_sockets(now_ms);
    scanned_once_ = true;
    next_scan_ms_ = now_ms + opts_.scan_interval_ms;
  }
  for (auto& [id, inst] : instances_) {
    (void)id;
    if (inst.fd < 0 && now_ms >= inst.next_connect_ms) {
      try_connect(&inst, now_ms);
    }
    service_logs(&inst, now_ms);
  }
  maybe_start_fetches(now_ms);
  finish_fetches(now_ms);
  // SSE heartbeats and idle normal connections.
  for (auto& [fd, c] : http_) {
    (void)fd;
    if (c.dead) {
      continue;
    }
    if (c.sse) {
      if (now_ms - c.last_emit_ms >= kSseHeartbeatMs) {
        c.out += ": ping\n\n";
        c.last_emit_ms = now_ms;
        if (c.out.size() - c.out_off > kMaxSseOut) {
          c.dead = true;
        }
      }
    } else if (!c.closing && now_ms - c.created_ms > 30000) {
      c.dead = true;
    }
    if (c.closing && c.out_off >= c.out.size()) {
      c.dead = true;
    }
  }
  cleanup_http(now_ms);
}

void Daemon::cleanup_http(std::int64_t now_ms) {
  (void)now_ms;
  std::vector<int> drop;
  for (const auto& [fd, c] : http_) {
    if (c.dead) {
      drop.push_back(fd);
    }
  }
  for (const int fd : drop) {
    const auto it = http_.find(fd);
    if (it != http_.end()) {
      ::close(it->first);
      http_.erase(it);
    }
  }
}

void Daemon::flush_http(HttpConn* c, std::int64_t now_ms) {
  (void)now_ms;
  if (c->dead) {
    return;
  }
  while (c->out_off < c->out.size()) {
    const ssize_t n = ::send(c->fd, c->out.data() + c->out_off,
                             c->out.size() - c->out_off, MSG_NOSIGNAL);
    if (n > 0) {
      c->out_off += static_cast<std::size_t>(n);
      continue;
    }
    if (n < 0 && errno == EINTR) {
      continue;
    }
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      return;
    }
    c->dead = true;
    return;
  }
  c->out.clear();
  c->out_off = 0;
  if (c->closing) {
    c->dead = true;
  }
}

void Daemon::respond(HttpConn* c, int status, const std::string& content_type,
                     const std::string& body) {
  const char* reason = "OK";
  if (status == 400) {
    reason = "Bad Request";
  } else if (status == 401) {
    reason = "Unauthorized";
  } else if (status == 404) {
    reason = "Not Found";
  } else if (status == 405) {
    reason = "Method Not Allowed";
  } else if (status == 500) {
    reason = "Internal Server Error";
  } else if (status == 503) {
    reason = "Service Unavailable";
  }
  std::string head = "HTTP/1.1 " + std::to_string(status) + " " + reason +
                     "\r\nContent-Type: " + content_type +
                     "\r\nContent-Length: " + std::to_string(body.size()) +
                     "\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n";
  c->out += head;
  c->out += body;
  c->closing = true;
}

void Daemon::respond_json(HttpConn* c, int status, const json& j) {
  respond(c, status, kMimeJson, j.dump());
}

void Daemon::respond_error(HttpConn* c, int status, const std::string& msg) {
  json j;
  j["error"] = msg;
  respond_json(c, status, j);
}

std::vector<std::string> Daemon::path_parts(const std::string& path) const {
  std::vector<std::string> out;
  std::size_t pos = 0;
  while (pos < path.size()) {
    while (pos < path.size() && path[pos] == '/') {
      ++pos;
    }
    if (pos >= path.size()) {
      break;
    }
    const std::size_t next = path.find('/', pos);
    out.push_back(path.substr(
        pos, next == std::string::npos ? std::string::npos : next - pos));
    if (next == std::string::npos) {
      break;
    }
    pos = next;
  }
  return out;
}

void Daemon::handle_static(int fd, const std::string& path) {
  const auto it = http_.find(fd);
  if (it == http_.end()) {
    return;
  }
  HttpConn* c = &it->second;
  struct StaticAsset {
    const char* path;
    const char* file;
    const char* mime;
  };
  static constexpr StaticAsset kStaticAssets[] = {
      {"/", "index.html", kMimeHtml},
      {"/index.html", "index.html", kMimeHtml},
      {"/glossary.html", "glossary.html", kMimeHtml},
      {"/app.js", "app.js", kMimeJs},
      {"/core.js", "core.js", kMimeJs},
      {"/glossary.js", "glossary.js", kMimeJs},
      {"/glossary-data.js", "glossary-data.js", kMimeJs},
      {"/style.css", "style.css", kMimeCss},
      {"/glossary.json", "glossary.json", kMimeJson},
      {"/i18n.json", "i18n.json", kMimeJson},
  };
  const StaticAsset* asset = nullptr;
  for (const StaticAsset& entry : kStaticAssets) {
    if (path == entry.path) {
      asset = &entry;
      break;
    }
  }
  if (asset == nullptr) {
    respond_error(c, 404, kNotFound);
    return;
  }
  const std::string full = opts_.web_root + "/" + asset->file;
  std::FILE* f = std::fopen(full.c_str(), "rb");
  if (f == nullptr) {
    respond_error(c, 500, "cannot open web asset: " + full);
    return;
  }
  std::string body;
  char buf[8192];
  for (;;) {
    const std::size_t n = std::fread(buf, 1, sizeof(buf), f);
    if (n > 0) {
      body.append(buf, n);
      continue;
    }
    break;
  }
  std::fclose(f);
  respond(c, 200, asset->mime, body);
}

json Daemon::instance_entry_json(const LocalInstance& inst) const {
  json e;
  e["id"] = inst.id;
  const std::string name =
      inst.snap.header.instance.empty() ? inst.id : inst.snap.header.instance;
  e["name"] = name;
  const char* role = "unknown";
  if (inst.have) {
    role = inst.snap.header.role ==
                   static_cast<std::uint32_t>(monitor::Role::kServer)
               ? "server"
               : "client";
  }
  e["role"] = role;
  e["remote"] = false;
  e["status"] = inst.status;
  e["online"] = inst.status == "online";
  e["error"] = inst.error;
  e["have"] = inst.have;
  e["pid"] = inst.snap.header.pid;
  e["build"] = inst.snap.header.build[0] != '\0'
                   ? std::string(inst.snap.header.build)
                   : std::string("");
  e["sample_ms"] = inst.snap.header.sample_ms;
  e["workers"] = static_cast<std::uint32_t>(inst.snap.slots.size());
  e["tcp"] = inst.snap.header.tcp_enabled != 0;
  e["socks5_bind"] = inst.snap.header.socks5_bind;
  e["socks5_port"] = inst.snap.header.socks5_port;
  e["peer"] = inst.snap.header.peer;
  e["listen_port"] = inst.snap.header.listen_port;
  e["log_source"] = log_source_kind_name(inst.logs.kind);
  e["log_error"] = inst.logs.error;
  return e;
}

json Daemon::remote_entry_json(const RemoteView& r) const {
  json e;
  e["id"] = r.id;
  e["name"] = r.display_name;
  e["role"] = r.have
                  ? (r.snap.header.role ==
                             static_cast<std::uint32_t>(monitor::Role::kServer)
                         ? "server"
                         : "client")
                  : std::string("server");
  e["remote"] = true;
  e["via"] = r.local_id;
  e["status"] = r.status;
  e["online"] = r.status == "online";
  e["error"] = r.error;
  e["have"] = r.have;
  e["pid"] = r.snap.header.pid;
  e["build"] = r.snap.header.build[0] != '\0' ? std::string(r.snap.header.build)
                                              : std::string("");
  e["sample_ms"] = r.snap.header.sample_ms;
  e["workers"] = static_cast<std::uint32_t>(r.snap.slots.size());
  return e;
}

json Daemon::instances_json(std::int64_t now_ms) const {
  (void)now_ms;
  json resp;
  resp["magic"] = monitor::kMagic;
  resp["proto"] = monitor::kProtoVersion;
  resp["build"] = build_id();
  resp["boot"] = start_wall_ms_;
  resp["history_s"] = opts_.history_s;
  resp["log_lines"] = opts_.log_lines;
  json arr = json::array();
  for (const auto& [id, inst] : instances_) {
    (void)id;
    arr.push_back(instance_entry_json(inst));
  }
  for (const auto& [id, r] : remotes_) {
    (void)id;
    arr.push_back(remote_entry_json(r));
  }
  resp["instances"] = std::move(arr);
  return resp;
}

void Daemon::begin_sse(HttpConn* c, const std::string& instance, bool logs,
                       std::uint64_t after, std::int64_t now_ms) {
  c->sse = true;
  c->sse_logs = logs;
  c->sse_instance = instance;
  c->sse_after = after;
  c->last_emit_ms = now_ms;
  c->closing = false;
  c->out +=
      "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\n"
      "Cache-Control: no-cache\r\nConnection: keep-alive\r\n"
      "X-Accel-Buffering: no\r\n\r\n";
  const auto rit = remotes_.find(instance);
  if (!logs) {
    if (rit != remotes_.end()) {
      const RemoteView& r = rit->second;
      json st;
      st["status"] = r.status;
      st["error"] = r.error;
      c->out += "event: status\ndata: " + st.dump() + "\n\n";
      if (r.have && !r.snap_json.empty()) {
        c->out += "event: snapshot\ndata: " + r.snap_json + "\n\n";
      }
      return;
    }
    const auto lit = instances_.find(instance);
    if (lit != instances_.end()) {
      const LocalInstance& inst = lit->second;
      json st;
      st["status"] = inst.status;
      st["error"] = inst.error;
      c->out += "event: status\ndata: " + st.dump() + "\n\n";
      if (inst.have && !inst.snap_json.empty()) {
        c->out += "event: snapshot\ndata: " + inst.snap_json + "\n\n";
      }
    }
    return;
  }
  if (rit != remotes_.end()) {
    const RemoteView& r = rit->second;
    for (const LogItem& item : r.log_ring) {
      if (item.seq <= after) {
        continue;
      }
      json j;
      j["boot"] = start_wall_ms_;
      j["seq"] = item.seq;
      j["t_ms"] = item.t_ms;
      j["line"] = item.line;
      c->out += "event: log\ndata: " + j.dump() + "\n\n";
    }
    return;
  }
  const auto lit = instances_.find(instance);
  if (lit != instances_.end()) {
    const LocalInstance& inst = lit->second;
    for (const LogItem& item : inst.logs.ring) {
      if (item.seq <= after) {
        continue;
      }
      json j;
      j["boot"] = start_wall_ms_;
      j["seq"] = item.seq;
      j["t_ms"] = item.t_ms;
      j["line"] = item.line;
      c->out += "event: log\ndata: " + j.dump() + "\n\n";
    }
  }
}

void Daemon::handle_api(int fd, const HttpRequest& req, std::int64_t now_ms) {
  const auto it = http_.find(fd);
  if (it == http_.end()) {
    return;
  }
  HttpConn* c = &it->second;
  if (!token_ok(req)) {
    respond_error(c, 401, "missing or bad token");
    return;
  }
  if (req.method != "GET" && req.method != "HEAD") {
    respond_error(c, 405, "read-only observer: GET only");
    return;
  }
  std::vector<std::string> parts = path_parts(req.path);
  if (!parts.empty() && parts[0] == "api") {
    parts.erase(parts.begin());
  }
  if (parts.empty()) {
    respond_error(c, 404, kNotFound);
    return;
  }
  if (parts.size() == 1 && parts[0] == "meta") {
    json j;
    j["magic"] = monitor::kMagic;
    j["proto"] = monitor::kProtoVersion;
    j["build"] = build_id();
    j["boot"] = start_wall_ms_;
    j["history_s"] = opts_.history_s;
    respond_json(c, 200, j);
    return;
  }
  if (parts.size() == 1 && parts[0] == "instances") {
    respond_json(c, 200, instances_json(now_ms));
    return;
  }
  if (parts.size() < 3 || parts[0] != "instances") {
    respond_error(c, 404, kNotFound);
    return;
  }
  const std::string id = parts[1];
  const std::string tail = parts[2];
  const bool is_remote = remotes_.find(id) != remotes_.end();
  const bool is_logs_stream =
      tail == "logs" && parts.size() >= 4 && parts[3] == "stream";
  if (tail == "stream" && parts.size() == 3) {
    if (!is_remote && instances_.find(id) == instances_.end()) {
      respond_error(c, 404, kUnknownInstance);
      return;
    }
    begin_sse(c, id, false, 0, now_ms);
    return;
  }
  if (is_logs_stream && parts.size() == 4) {
    if (!is_remote && instances_.find(id) == instances_.end()) {
      respond_error(c, 404, kUnknownInstance);
      return;
    }
    const long long after_ll = query_int(req, "after", 0);
    const std::uint64_t after =
        after_ll > 0 ? static_cast<std::uint64_t>(after_ll) : 0;
    begin_sse(c, id, true, after, now_ms);
    return;
  }
  if (is_remote) {
    const RemoteView& r = remotes_.at(id);
    if (tail == "snapshot") {
      if (!r.have || r.snap_json.empty()) {
        respond_error(c, 503,
                      r.error.empty() ? "no remote snapshot yet" : r.error);
        return;
      }
      respond(c, 200, kMimeJson, r.snap_json);
      return;
    }
    if (tail == "history") {
      const long long w = query_int(req, "window", 300);
      int window_s = static_cast<int>(
          std::clamp<long long>(w, 10, std::max(10, opts_.history_s)));
      json j = history_response_json(r.id, r.history, window_s, now_ms);
      j["seeded"] = r.history_seeded;
      respond_json(c, 200, j);
      return;
    }
    if (tail == "logs") {
      const long long after_ll = query_int(req, "after", 0);
      const long long limit_ll = query_int(req, "limit", 200);
      const std::uint64_t after =
          after_ll > 0 ? static_cast<std::uint64_t>(after_ll) : 0;
      const int limit =
          static_cast<int>(std::clamp<long long>(limit_ll, 1, 10000));
      json items = json::array();
      std::vector<LogItem> picked;
      for (const LogItem& item : r.log_ring) {
        if (item.seq > after) {
          picked.push_back(item);
        }
      }
      if (static_cast<int>(picked.size()) > limit) {
        picked.erase(picked.begin(), picked.end() - limit);
      }
      std::uint64_t next = r.logs_after;
      for (const LogItem& item : picked) {
        json e;
        e["seq"] = item.seq;
        e["t_ms"] = item.t_ms;
        e["line"] = item.line;
        items.push_back(e);
        if (item.seq > next) {
          next = item.seq;
        }
      }
      json j;
      j["id"] = r.id;
      j["boot"] = start_wall_ms_;
      j["items"] = std::move(items);
      j["next"] = next;
      j["error"] = r.error;
      respond_json(c, 200, j);
      return;
    }
    respond_error(c, 404, kNotFound);
    return;
  }
  const auto lit = instances_.find(id);
  if (lit == instances_.end()) {
    respond_error(c, 404, kUnknownInstance);
    return;
  }
  const LocalInstance& inst = lit->second;
  if (tail == "snapshot") {
    if (!inst.have || inst.snap_json.empty()) {
      respond_error(c, 503,
                    inst.error.empty() ? "no snapshot yet" : inst.error);
      return;
    }
    respond(c, 200, kMimeJson, inst.snap_json);
    return;
  }
  if (tail == "history") {
    const long long w = query_int(req, "window", 300);
    const int window_s = static_cast<int>(
        std::clamp<long long>(w, 10, std::max(10, opts_.history_s)));
    json j = history_response_json(inst.id, inst.history, window_s, now_ms);
    j["seeded"] = true;
    respond_json(c, 200, j);
    return;
  }
  if (tail == "logs") {
    const long long after_ll = query_int(req, "after", 0);
    const long long limit_ll = query_int(req, "limit", opts_.log_lines);
    const std::uint64_t after =
        after_ll > 0 ? static_cast<std::uint64_t>(after_ll) : 0;
    const int limit =
        static_cast<int>(std::clamp<long long>(limit_ll, 1, opts_.log_lines));
    std::vector<LogItem> picked;
    for (const LogItem& item : inst.logs.ring) {
      if (item.seq > after) {
        picked.push_back(item);
      }
    }
    if (static_cast<int>(picked.size()) > limit) {
      picked.erase(picked.begin(), picked.end() - limit);
    }
    json items = json::array();
    std::uint64_t next = 0;
    if (!inst.logs.ring.empty()) {
      next = inst.logs.ring.back().seq;
    }
    for (const LogItem& item : picked) {
      json e;
      e["seq"] = item.seq;
      e["t_ms"] = item.t_ms;
      e["line"] = item.line;
      items.push_back(e);
    }
    json j;
    j["id"] = inst.id;
    j["boot"] = start_wall_ms_;
    j["items"] = std::move(items);
    j["next"] = next;
    j["error"] = inst.logs.error;
    respond_json(c, 200, j);
    return;
  }
  respond_error(c, 404, kNotFound);
}

void Daemon::handle_http_request(int fd, HttpRequest* req,
                                 std::int64_t now_ms) {
  if (req->method != "GET" && req->method != "HEAD") {
    const auto it = http_.find(fd);
    if (it != http_.end()) {
      handle_api(fd, *req, now_ms);
    }
    return;
  }
  if (req->path == "/api" || req->path.rfind("/api/", 0) == 0) {
    handle_api(fd, *req, now_ms);
    return;
  }
  if (req->method == "HEAD") {
    const auto it = http_.find(fd);
    if (it != http_.end()) {
      respond_error(&it->second, 405, "GET only");
    }
    return;
  }
  handle_static(fd, req->path);
}

void Daemon::accept_http(std::int64_t now_ms) {
  for (;;) {
    const int fd =
        ::accept4(listen_fd_, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (fd < 0) {
      if (errno == EINTR) {
        continue;
      }
      break;
    }
    if (http_.size() >= kMaxHttpClients) {
      ::close(fd);
      continue;
    }
    HttpConn c;
    c.fd = fd;
    c.created_ms = now_ms;
    c.last_emit_ms = now_ms;
    http_.emplace(fd, std::move(c));
  }
}

void Daemon::on_http_event(int fd, short revents, std::int64_t now_ms) {
  auto it = http_.find(fd);
  if (it == http_.end()) {
    return;
  }
  HttpConn* c = &it->second;
  if ((revents & POLLOUT) != 0) {
    flush_http(c, now_ms);
  }
  if (c->dead) {
    return;
  }
  if ((revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
    if (c->sse) {
      char buf[64];
      const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
      if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK &&
                     errno != EINTR)) {
        c->dead = true;
      }
      return;
    }
    if (c->closing) {
      return;
    }
    char buf[4096];
    for (;;) {
      const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
      if (n > 0) {
        c->in.append(buf, static_cast<std::size_t>(n));
        if (c->in.size() > kMaxHttpIn) {
          c->dead = true;
          return;
        }
        continue;
      }
      if (n == 0) {
        if (c->in.empty()) {
          c->dead = true;
          return;
        }
        break;
      }
      if (errno == EINTR) {
        continue;
      }
      if (errno == EAGAIN || errno == EWOULDBLOCK) {
        break;
      }
      c->dead = true;
      return;
    }
    const std::size_t end = c->in.find("\r\n\r\n");
    if (end == std::string::npos) {
      return;
    }
    const std::string head = c->in.substr(0, end);
    c->in.erase(0, end + 4);
    HttpRequest req;
    if (!parse_http_request(head, &req)) {
      respond_error(c, 400, "bad request");
      return;
    }
    handle_http_request(fd, &req, now_ms);
  }
}

void Daemon::cleanup() {
  for (auto& [id, inst] : instances_) {
    (void)id;
    if (inst.fd >= 0) {
      ::close(inst.fd);
      inst.fd = -1;
    }
    log_source_close(&inst.logs);
  }
  for (auto& [fd, c] : http_) {
    (void)c;
    ::close(fd);
  }
  http_.clear();
  fetches_.clear();
  if (listen_fd_ >= 0) {
    ::close(listen_fd_);
    listen_fd_ = -1;
  }
}

int Daemon::run() {
  start_wall_ms_ = wall_ms_now();
  std::string err;
  listen_fd_ = make_listen_socket(opts_.listen, &err);
  if (listen_fd_ < 0) {
    std::fprintf(stderr, "ga-observer: %s\n", err.c_str());
    return 2;
  }
  struct sigaction sa{};
  sa.sa_handler = on_signal;
  sigemptyset(&sa.sa_mask);
  ::sigaction(SIGINT, &sa, nullptr);
  ::sigaction(SIGTERM, &sa, nullptr);
  ::sigaction(SIGHUP, &sa, nullptr);

  std::printf("[observer] listening on %s (build %s proto %u)\n",
              opts_.listen.c_str(), build_id(),
              static_cast<unsigned>(monitor::kProtoVersion));
  std::fflush(stdout);

  g_stop = 0;
  while (g_stop == 0) {
    const std::int64_t now_ms = wall_ms_now();
    housekeeping(now_ms);

    std::vector<pollfd> fds;
    struct Ref {
      enum class Kind { kListen, kInstance, kLog, kHttp, kFetch } kind;
      std::string id;
      int fetch_index = -1;
    };
    std::vector<Ref> refs;
    auto add = [&](int fd, short events, Ref ref) {
      fds.push_back(pollfd{fd, events, 0});
      refs.push_back(std::move(ref));
    };
    add(listen_fd_, POLLIN, Ref{Ref::Kind::kListen, "", -1});
    for (const auto& [id, inst] : instances_) {
      if (inst.fd >= 0) {
        add(inst.fd, POLLIN, Ref{Ref::Kind::kInstance, id, -1});
      }
      const int lfd = log_source_poll_fd(&inst.logs);
      if (lfd >= 0) {
        add(lfd, POLLIN, Ref{Ref::Kind::kLog, id, -1});
      }
    }
    for (const auto& [fd, c] : http_) {
      if (c.dead) {
        continue;
      }
      short events = POLLIN;
      if (c.out_off < c.out.size()) {
        events = static_cast<short>(events | POLLOUT);
      }
      add(fd, events, Ref{Ref::Kind::kHttp, "", -1});
    }
    for (std::size_t i = 0; i < fetches_.size(); ++i) {
      const int ffd = fetches_[i]->http.fd();
      if (ffd >= 0) {
        add(ffd, fetches_[i]->http.events(),
            Ref{Ref::Kind::kFetch, "", static_cast<int>(i)});
      }
    }

    const int rc = ::poll(fds.data(), fds.size(), 100);
    if (rc < 0 && errno != EINTR) {
      std::fprintf(stderr, "ga-observer: poll: %s\n", std::strerror(errno));
      cleanup();
      return 1;
    }
    const std::int64_t after_ms = wall_ms_now();
    if (rc > 0) {
      for (std::size_t i = 0; i < fds.size(); ++i) {
        if (fds[i].revents == 0) {
          continue;
        }
        switch (refs[i].kind) {
          case Ref::Kind::kListen:
            accept_http(after_ms);
            break;
          case Ref::Kind::kInstance: {
            const auto it = instances_.find(refs[i].id);
            if (it != instances_.end()) {
              on_instance_readable(&it->second, after_ms);
            }
            break;
          }
          case Ref::Kind::kLog: {
            const auto it = instances_.find(refs[i].id);
            if (it != instances_.end() && it->second.log_configured) {
              const std::uint64_t before = it->second.logs.next_seq;
              log_source_on_readable(&it->second.logs, opts_.log_lines,
                                     after_ms);
              push_local_logs(&it->second, before);
            }
            break;
          }
          case Ref::Kind::kHttp:
            // Poll refs do not carry fd; find by matching poll fd.
            on_http_event(fds[i].fd, fds[i].revents, after_ms);
            break;
          case Ref::Kind::kFetch: {
            const int idx = refs[i].fetch_index;
            if (idx >= 0 && static_cast<std::size_t>(idx) < fetches_.size() &&
                !fetches_[static_cast<std::size_t>(idx)]->http.finished()) {
              fetches_[static_cast<std::size_t>(idx)]->http.on_event(
                  fds[i].revents, after_ms);
            }
            break;
          }
        }
      }
    }
    // Flush queued SSE/snapshot data and process finishing fetches.
    for (auto& [fd, c] : http_) {
      (void)fd;
      if (c.out_off < c.out.size()) {
        flush_http(&c, after_ms);
      }
    }
    finish_fetches(after_ms);
    cleanup_http(after_ms);
  }
  cleanup();
  return 0;
}

}  // namespace

int run_observer(const Options& opts) {
  Daemon daemon(opts);
  return daemon.run();
}

}  // namespace ga::observer
