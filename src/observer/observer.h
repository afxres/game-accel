#pragma once

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace ga::observer {

struct Options {
  std::string listen = "0.0.0.0:8080";
  std::vector<std::string> sockets;
  std::vector<std::pair<std::string, std::string>> log_files;
  std::string run_dir;  // empty = GA_WATCH_RUN_DIR or /run
  int history_s = 600;
  int log_lines = 2000;
  int remote_port = 4043;
  std::string remote_token;
  std::string web_root = "/opt/ga/web";
  std::string token;
  int scan_interval_ms = 1000;
};

int run_observer(const Options& opts);
bool parse_options(int argc, char** argv, Options* out, std::string* err);
const char* build_id();

}  // namespace ga::observer
