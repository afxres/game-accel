#include <cstdio>
#include <cstdlib>
#include <string>

#include "monitor/monitor.h"
#include "observer/observer.h"
#include "util/version.h"

namespace ga::observer {

const char* build_id() { return GA_BUILD_ID; }

bool parse_options(int argc, char** argv, Options* out, std::string* err) {
  Options o;
  for (int i = 0; i < argc; ++i) {
    const std::string a = argv[i];
    auto need = [&](const char* name) -> const char* {
      if (i + 1 >= argc) {
        *err = std::string(name) + " needs a value";
        return nullptr;
      }
      return argv[++i];
    };
    if (a == "--listen") {
      const char* v = need("--listen");
      if (v == nullptr) {
        return false;
      }
      o.listen = v;
    } else if (a == "--socket") {
      const char* v = need("--socket");
      if (v == nullptr) {
        return false;
      }
      o.sockets.emplace_back(v);
    } else if (a == "--log-file") {
      const char* v = need("--log-file");
      if (v == nullptr) {
        return false;
      }
      const std::string spec = v;
      const std::size_t eq = spec.find('=');
      if (eq == std::string::npos || eq == 0 || eq + 1 >= spec.size()) {
        *err = "--log-file expects <instance>=<path>";
        return false;
      }
      o.log_files.emplace_back(spec.substr(0, eq), spec.substr(eq + 1));
    } else if (a == "--run-dir") {
      const char* v = need("--run-dir");
      if (v == nullptr) {
        return false;
      }
      o.run_dir = v;
    } else if (a == "--history-s") {
      const char* v = need("--history-s");
      if (v == nullptr) {
        return false;
      }
      char* end = nullptr;
      const long n = std::strtol(v, &end, 10);
      if (end == v || *end != '\0' || n < 10 || n > 3600) {
        *err = "--history-s must be in 10..3600";
        return false;
      }
      o.history_s = static_cast<int>(n);
    } else if (a == "--log-lines") {
      const char* v = need("--log-lines");
      if (v == nullptr) {
        return false;
      }
      char* end = nullptr;
      const long n = std::strtol(v, &end, 10);
      if (end == v || *end != '\0' || n < 10 || n > 100000) {
        *err = "--log-lines must be in 10..100000";
        return false;
      }
      o.log_lines = static_cast<int>(n);
    } else if (a == "--remote-port") {
      const char* v = need("--remote-port");
      if (v == nullptr) {
        return false;
      }
      char* end = nullptr;
      const long n = std::strtol(v, &end, 10);
      if (end == v || *end != '\0' || n < 1 || n > 65535) {
        *err = "--remote-port must be in 1..65535";
        return false;
      }
      o.remote_port = static_cast<int>(n);
    } else if (a == "--remote-token") {
      const char* v = need("--remote-token");
      if (v == nullptr) {
        return false;
      }
      o.remote_token = v;
    } else if (a == "--web-root") {
      const char* v = need("--web-root");
      if (v == nullptr) {
        return false;
      }
      o.web_root = v;
    } else if (a == "--token") {
      const char* v = need("--token");
      if (v == nullptr) {
        return false;
      }
      o.token = v;
    } else if (a == "--scan-interval-ms") {
      const char* v = need("--scan-interval-ms");
      if (v == nullptr) {
        return false;
      }
      char* end = nullptr;
      const long n = std::strtol(v, &end, 10);
      if (end == v || *end != '\0' || n < 100 || n > 60000) {
        *err = "--scan-interval-ms must be in 100..60000";
        return false;
      }
      o.scan_interval_ms = static_cast<int>(n);
    } else {
      *err = "unknown argument: " + a;
      return false;
    }
  }
  *out = std::move(o);
  return true;
}

}  // namespace ga::observer

int main(int argc, char** argv) {
  for (int i = 1; i < argc; ++i) {
    const std::string a = argv[i];
    if (a == "--help" || a == "-h") {
      const auto row = [](const char* left, const char* right) {
        std::printf("  %-23s  %s\n", left, right);
      };
      std::printf("usage: ga-observer [options]\n");
      row("--listen <ip:port>", "HTTP listen address (default 0.0.0.0:8080)");
      row("--socket <path>",
          "monitor socket (repeatable; default auto-discover)");
      row("--run-dir <dir>",
          "root scanned for ga-*/monitor.sock (default /run)");
      row("--log-file <id>=<path>",
          "tail this file instead of journald (repeatable)");
      row("--history-s <s>", "chart cache retention seconds (default 600)");
      row("--log-lines <n>", "per-instance log ring lines (default 2000)");
      row("--remote-port <port>",
          "server observer loopback port via tunnel (default 4043)");
      row("--remote-token <token>",
          "token sent to server observer (OBSERVER_TOKEN)");
      row("--web-root <dir>",
          "static web assets directory (default /opt/ga/web)");
      row("--token <token>", "optional API token");
      row("--scan-interval-ms <ms>", "discovery scan period (default 1000)");
      row("--help, -h", "show this help");
      row("--version, -v", "print version, commit, build time");
      return 0;
    }
    if (a == "--version" || a == "-v") {
      ga::version::print_header("ga-observer");
      std::printf("protocol monitor/%u\n",
                  static_cast<unsigned>(ga::monitor::kProtoVersion));
      return 0;
    }
  }
  ga::observer::Options opts;
  std::string err;
  if (!ga::observer::parse_options(argc - 1, argv + 1, &opts, &err)) {
    std::fprintf(stderr, "ga-observer: %s\n", err.c_str());
    return 2;
  }
  return ga::observer::run_observer(opts);
}
