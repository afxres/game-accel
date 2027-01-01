#include "tools/cli.h"

#include <arpa/inet.h>
#include <netinet/in.h>

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <system_error>

#include "crypto/record.h"
#include "fec/block_codec.h"
#include "net/cable.h"
#include "net/udp_socket.h"
#include "wire/block_link.h"
#include "wire/fec_negotiation.h"

namespace ga::cli {
namespace {

bool parse_int_value(const char* name, const char* value, int* out,
                     std::string* err) {
  int v = 0;
  const char* end = value + std::strlen(value);
  const auto rc = std::from_chars(value, end, v);
  if (rc.ec != std::errc{} || rc.ptr != end) {
    *err = std::string(name) + " expects an integer, got " + value;
    return false;
  }
  *out = v;
  return true;
}

// 端口不用 from_chars<int> 再转: 负数会被 uint16_t 静默绕回一个大端口,
// 而 `--listen 70000` 在旧代码里就是这样变成 4464 的 — 不报错, 只是监听
// 在一个你没写过的端口上.
bool parse_port_value(const char* name, const char* value, uint16_t* out,
                      std::string* err) {
  unsigned v = 0;
  const char* end = value + std::strlen(value);
  const auto rc = std::from_chars(value, end, v);
  if (rc.ec != std::errc{} || rc.ptr != end || v > 65535) {
    *err = std::string(name) + " expects a port in 0..65535, got " + value;
    return false;
  }
  *out = static_cast<uint16_t>(v);
  return true;
}

// atof 把 "abc" 读成 0, 正好等于"不模拟丢包"— 一个拼错的参数会静默关掉
// 整个 FEC 验收的前提. NaN 同理: 它让下面所有范围比较都失效.
bool parse_double_value(const char* name, const char* value, double* out,
                        std::string* err) {
  errno = 0;
  char* end = nullptr;
  const double v = std::strtod(value, &end);
  if (end == value || *end != '\0' || errno == ERANGE || !std::isfinite(v)) {
    *err = std::string(name) + " expects a number, got " + value;
    return false;
  }
  *out = v;
  return true;
}

std::string format_double(double v) {
  char buf[32];
  std::snprintf(buf, sizeof(buf), "%g", v);
  return buf;
}

// 字符串型参数. 默认值从结构体取, 所以 `--bind` 改默认值后帮助自动跟上.
bool set_string(const char* value, std::string* dst, std::string* err) {
  if (value == nullptr || *value == '\0') {
    *err = "empty value";
    return false;
  }
  *dst = value;
  return true;
}

bool apply_listen(TunnelArgs* a, const char* v, std::string* e) {
  uint16_t p = 0;
  if (!parse_port_value("--listen", v, &p, e)) {
    return false;
  }
  a->listen_port = p;
  return true;
}

bool apply_local_port(TunnelArgs* a, const char* v, std::string* e) {
  uint16_t p = 0;
  if (!parse_port_value("--local-port", v, &p, e)) {
    return false;
  }
  a->local_port = p;
  return true;
}

bool apply_bind(TunnelArgs* a, const char* v, std::string* e) {
  std::string tmp;
  if (!set_string(v, &tmp, e)) {
    *e = std::string("--bind ") + *e;
    return false;
  }
  a->bind = std::move(tmp);
  return true;
}

bool apply_peer(TunnelArgs* a, const char* v, std::string* e) {
  std::string tmp;
  if (!set_string(v, &tmp, e)) {
    *e = std::string("--peer ") + *e;
    return false;
  }
  a->peer = std::move(tmp);
  return true;
}

bool apply_cable(TunnelArgs* a, const char* v, std::string* e) {
  std::string tmp;
  if (!set_string(v, &tmp, e)) {
    *e = std::string("--cable ") + *e;
    return false;
  }
  a->cable = std::move(tmp);
  return true;
}

bool apply_psk_file(TunnelArgs* a, const char* v, std::string* e) {
  std::string tmp;
  if (!set_string(v, &tmp, e)) {
    *e = std::string("--psk-file ") + *e;
    return false;
  }
  a->psk_file = std::move(tmp);
  return true;
}

bool apply_psk_hex(TunnelArgs* a, const char* v, std::string* e) {
  std::string tmp;
  if (!set_string(v, &tmp, e)) {
    *e = std::string("--psk-hex ") + *e;
    return false;
  }
  a->psk_hex = std::move(tmp);
  return true;
}

bool apply_count(TunnelArgs* a, const char* v, std::string* e) {
  return parse_int_value("--count", v, &a->count, e);
}

bool apply_interval(TunnelArgs* a, const char* v, std::string* e) {
  return parse_int_value("--interval-ms", v, &a->interval_ms, e);
}

bool apply_timeout(TunnelArgs* a, const char* v, std::string* e) {
  return parse_int_value("--timeout-ms", v, &a->timeout_ms, e);
}

bool apply_idle(TunnelArgs* a, const char* v, std::string* e) {
  return parse_int_value("--idle-ms", v, &a->idle_ms, e);
}

bool apply_business_idle(TunnelArgs* a, const char* v, std::string* e) {
  return parse_int_value("--business-idle-ms", v, &a->business_idle_ms, e);
}

bool apply_fec(TunnelArgs* a, const char* /*v*/, std::string* /*e*/) {
  a->fec = true;
  return true;
}

bool apply_fec_k(TunnelArgs* a, const char* v, std::string* e) {
  return parse_int_value("--fec-k", v, &a->fec_k, e);
}

bool apply_fec_m(TunnelArgs* a, const char* v, std::string* e) {
  return parse_int_value("--fec-m", v, &a->fec_m, e);
}

bool apply_shard_max(TunnelArgs* a, const char* v, std::string* e) {
  if (!parse_int_value("--shard-max", v, &a->shard_max, e)) {
    return false;
  }
  // 记下"用户显式写过": 中继模式会按 datagram 尺寸抬默认值, 但显式值不动.
  a->shard_max_set = true;
  return true;
}

bool apply_interleave(TunnelArgs* a, const char* v, std::string* e) {
  return parse_int_value("--interleave", v, &a->interleave, e);
}

bool apply_critical(TunnelArgs* a, const char* /*v*/, std::string* /*e*/) {
  a->critical = true;
  return true;
}

bool apply_fb(TunnelArgs* a, const char* v, std::string* e) {
  return parse_int_value("--fb-ms", v, &a->fb_ms, e);
}

bool apply_fec_target(TunnelArgs* a, const char* v, std::string* e) {
  return parse_double_value("--fec-target", v, &a->fec_target_pct, e);
}

bool apply_crit_gap(TunnelArgs* a, const char* v, std::string* e) {
  return parse_int_value("--crit-gap-ms", v, &a->crit_gap_ms, e);
}

bool apply_stats(TunnelArgs* a, const char* v, std::string* e) {
  return parse_int_value("--stats-ms", v, &a->stats_ms, e);
}

bool apply_log(TunnelArgs* a, const char* v, std::string* e) {
  return parse_int_value("--log-ms", v, &a->log_ms, e);
}

bool apply_watch_socket(TunnelArgs* a, const char* v, std::string* e) {
  if (v == nullptr || *v == '\0') {
    *e = "--watch-socket needs a path";
    return false;
  }
  if (std::strlen(v) >= 108) {
    *e = "--watch-socket path must be at most 107 bytes";
    return false;
  }
  a->watch_socket = v;
  return true;
}

bool apply_rekey(TunnelArgs* a, const char* v, std::string* e) {
  return parse_int_value("--rekey-ms", v, &a->rekey_ms, e);
}

bool apply_udp_max_flows(TunnelArgs* a, const char* v, std::string* e) {
  return parse_int_value("--udp-max-flows", v, &a->udp_max_flows, e);
}

bool apply_flow_ttl(TunnelArgs* a, const char* v, std::string* e) {
  return parse_int_value("--flow-ttl-ms", v, &a->flow_ttl_ms, e);
}

bool apply_sim_loss(TunnelArgs* a, const char* v, std::string* e) {
  return parse_double_value("--sim-loss", v, &a->sim_loss, e);
}

bool apply_no_retx(TunnelArgs* a, const char* /*v*/, std::string* /*e*/) {
  a->retx_sim = false;
  return true;
}

bool apply_workers(TunnelArgs* a, const char* v, std::string* e) {
  return parse_int_value("--workers", v, &a->workers, e);
}

bool apply_relay(TunnelArgs* a, const char* /*v*/, std::string* /*e*/) {
  a->relay = true;
  return true;
}

bool apply_relay_bind4(TunnelArgs* a, const char* v, std::string* e) {
  std::string tmp;
  if (!set_string(v, &tmp, e)) {
    *e = std::string("--relay-bind4 ") + *e;
    return false;
  }
  a->relay_bind4 = std::move(tmp);
  return true;
}

bool apply_relay_bind6(TunnelArgs* a, const char* v, std::string* e) {
  std::string tmp;
  if (!set_string(v, &tmp, e)) {
    *e = std::string("--relay-bind6 ") + *e;
    return false;
  }
  a->relay_bind6 = std::move(tmp);
  return true;
}

bool apply_relay_dns_prefer(TunnelArgs* a, const char* v, std::string* e) {
  std::string tmp;
  if (!set_string(v, &tmp, e)) {
    *e = std::string("--relay-dns-prefer ") + *e;
    return false;
  }
  a->relay_dns_prefer = std::move(tmp);
  return true;
}

bool apply_dns_servers(TunnelArgs* a, const char* v, std::string* e) {
  std::string tmp;
  if (!set_string(v, &tmp, e)) {
    *e = std::string("--dns-servers ") + *e;
    return false;
  }
  a->dns_servers = std::move(tmp);
  return true;
}

bool apply_relay_class(TunnelArgs* a, const char* v, std::string* e) {
  std::string tmp;
  if (!set_string(v, &tmp, e)) {
    *e = std::string("--relay-class ") + *e;
    return false;
  }
  a->relay_class = std::move(tmp);
  return true;
}

bool apply_socks5(TunnelArgs* a, const char* v, std::string* e) {
  if (!parse_socks5_spec(v, &a->socks5_bind, &a->socks5_port)) {
    *e = std::string("--socks5 must be [host:]port, got ") + v;
    return false;
  }
  return true;
}

bool apply_tcp(TunnelArgs* a, const char* /*v*/, std::string* /*e*/) {
  a->tcp = true;
  return true;
}

bool apply_tcp_max_streams(TunnelArgs* a, const char* v, std::string* e) {
  return parse_int_value("--tcp-max-streams", v, &a->tcp_max_streams, e);
}

bool apply_tcp_idle(TunnelArgs* a, const char* v, std::string* e) {
  return parse_int_value("--tcp-idle-ms", v, &a->tcp_idle_ms, e);
}

bool apply_tcp_rate(TunnelArgs* a, const char* v, std::string* e) {
  return parse_int_value("--tcp-rate-kbps", v, &a->tcp_rate_kbps, e);
}

bool apply_probe_max(TunnelArgs* a, const char* v, std::string* e) {
  return parse_int_value("--probe-max-kbps", v, &a->probe_max_kbps, e);
}

bool apply_udp_forward(TunnelArgs* a, const char* v, std::string* e) {
  ga::net::UdpForwardSpec spec;
  if (!ga::net::parse_udp_forward_spec(v, &spec)) {
    *e = std::string(
             "--udp-forward must be [bind:]<local-port>=<ipv4>:<port>, got ") +
         v;
    return false;
  }
  a->udp_forwards.push_back(std::move(spec));
  return true;
}

bool apply_tcp_forward(TunnelArgs* a, const char* v, std::string* e) {
  ga::net::TcpForwardSpec spec;
  if (!ga::net::parse_tcp_forward_spec(v, &spec)) {
    *e = std::string(
             "--tcp-forward must be [bind:]<local-port>=<ipv4>:<port>, got ") +
         v;
    return false;
  }
  a->tcp_forwards.push_back(std::move(spec));
  // TCP 流帧只在两端都协商了 --tcp 时存在. 客户端给出固定 TCP 映射就等于
  // 要求这条路径, 再让用户手写一个 --tcp 只是多一处会漏的重复配置; 服务端
  // 仍需显式 --tcp --relay, 否则握手会明确拒绝.
  a->tcp = true;
  return true;
}

const OptDef kOptions[] = {
    {"--listen", "<port>",
     "listen port; required on server, local source port on client",
     [](const TunnelArgs& a) { return std::to_string(a.listen_port); },
     apply_listen, OptScope::kBoth},
    {"--local-port", "<port>",
     "client fakeTCP local source port, 0 = same as peer port",
     [](const TunnelArgs& a) { return std::to_string(a.local_port); },
     apply_local_port, OptScope::kClient},
    {"--bind", "<ipv4>", "server bind address",
     [](const TunnelArgs& a) { return a.bind; }, apply_bind, OptScope::kServer},
    {"--peer", "<host:port>",
     "peer address, required on client; re-resolved on every reconnect",
     nullptr, apply_peer, OptScope::kClient},
    {"--cable", "<kind>", "carrier: udp | faketcp",
     [](const TunnelArgs& a) { return a.cable; }, apply_cable, OptScope::kBoth},
    {"--psk-file", "<path>",
     "read PSK from file (takes priority over --psk-hex)", nullptr,
     apply_psk_file, OptScope::kBoth},
    {"--psk-hex", "<hex>", "64 hex chars of PSK directly", nullptr,
     apply_psk_hex, OptScope::kBoth},
    {"--count", "<n>",
     "probe count 1..4096; not checked in SOCKS5/static forward mode",
     [](const TunnelArgs& a) { return std::to_string(a.count); }, apply_count,
     OptScope::kBoth},
    {"--interval-ms", "<ms>", "probe interval",
     [](const TunnelArgs& a) { return std::to_string(a.interval_ms); },
     apply_interval, OptScope::kBoth},
    {"--timeout-ms", "<ms>", "handshake timeout",
     [](const TunnelArgs& a) { return std::to_string(a.timeout_ms); },
     apply_timeout, OptScope::kBoth},
    {"--idle-ms", "<ms>", "peer idle timeout without authenticated frames",
     [](const TunnelArgs& a) { return std::to_string(a.idle_ms); }, apply_idle,
     OptScope::kBoth},
    {"--business-idle-ms", "<ms>",
     "end session after this long without business frames, 0 = off; client "
     "reconnects on local traffic",
     [](const TunnelArgs& a) { return std::to_string(a.business_idle_ms); },
     apply_business_idle, OptScope::kBoth},
    {"--fec", nullptr, "enable block mode: FEC + feedback loop + live panel",
     nullptr, apply_fec, OptScope::kClient},
    {"--fec-k", "<n>", "data shards per block for stream class",
     [](const TunnelArgs& a) { return std::to_string(a.fec_k); }, apply_fec_k,
     OptScope::kClient},
    {"--fec-m", "<n>", "max parity shards (starts at 0, adapts to loss)",
     [](const TunnelArgs& a) { return std::to_string(a.fec_m); }, apply_fec_m,
     OptScope::kClient},
    {"--fec-target", "<pct>",
     "target residual block miss rate in percent (0.1 = 0.1%)",
     [](const TunnelArgs& a) { return format_double(a.fec_target_pct); },
     apply_fec_target, OptScope::kClient},
    {"--crit-gap-ms", "<ms>",
     "gap between crit-class parity shards (0 = together, 1 = +1ms each)",
     [](const TunnelArgs& a) { return std::to_string(a.crit_gap_ms); },
     apply_crit_gap, OptScope::kClient},
    {"--shard-max", "<bytes>",
     "max shard bytes; raised to 1427 in relay mode if not set",
     [](const TunnelArgs& a) { return std::to_string(a.shard_max); },
     apply_shard_max, OptScope::kClient},
    {"--interleave", "<n>",
     "max adaptive interleave depth 1..8 (1 = off; actual 1..min(n,3))",
     [](const TunnelArgs& a) { return std::to_string(a.interleave); },
     apply_interleave, OptScope::kClient},
    {"--critical", nullptr, "critical class for probe packets (k=1 + copies)",
     nullptr, apply_critical, OptScope::kClient},
    {"--fb-ms", "<ms>", "feedback period 10..1000",
     [](const TunnelArgs& a) { return std::to_string(a.fb_ms); }, apply_fb,
     OptScope::kClient},
    {"--stats-ms", "<ms>", "sampling/monitor snapshot period 100..60000",
     [](const TunnelArgs& a) { return std::to_string(a.stats_ms); },
     apply_stats, OptScope::kBoth},
    {"--log-ms", "<ms>", "periodic log/panel interval 100..60000",
     [](const TunnelArgs& a) { return std::to_string(a.log_ms); }, apply_log,
     OptScope::kBoth},
    {"--watch-socket", "<path>",
     "local monitor socket for ga-observer / ga watch --once (default off)",
     [](const TunnelArgs& a) {
       return a.watch_socket.empty() ? std::string("off") : a.watch_socket;
     },
     apply_watch_socket, OptScope::kBoth},
    {"--rekey-ms", "<ms>",
     "seamless rekey period, 0 = off; when non-zero >= 1000",
     [](const TunnelArgs& a) { return std::to_string(a.rekey_ms); },
     apply_rekey, OptScope::kBoth},
    {"--udp-max-flows", "<n>", "max UDP relay flows per session 1..1024",
     [](const TunnelArgs& a) { return std::to_string(a.udp_max_flows); },
     apply_udp_max_flows, OptScope::kBoth},
    {"--flow-ttl-ms", "<ms>", "relay idle flow reclaim window, must be > 0",
     [](const TunnelArgs& a) { return std::to_string(a.flow_ttl_ms); },
     apply_flow_ttl, OptScope::kBoth},
    {"--sim-loss", "<p>",
     "drop shards on egress with probability (loopback tests) 0..0.5",
     [](const TunnelArgs& a) { return format_double(a.sim_loss); },
     apply_sim_loss, OptScope::kBoth},
    {"--no-retx", nullptr,
     "disable fakeTCP simulated retransmit (seq cosmetic only; on by default)",
     nullptr, apply_no_retx, OptScope::kBoth},
    {"--workers", "<n>", "server concurrent clients 1..64",
     [](const TunnelArgs& a) { return std::to_string(a.workers); },
     apply_workers, OptScope::kServer},
    {"--relay", nullptr,
     "server egress relay: deliver envelopes to real targets", nullptr,
     apply_relay, OptScope::kServer},
    {"--relay-bind4", "<ipv4>", "egress IPv4 socket bind address",
     [](const TunnelArgs& a) { return a.relay_bind4; }, apply_relay_bind4,
     OptScope::kServer},
    {"--relay-bind6", "<ipv6>", "egress IPv6 socket bind address",
     [](const TunnelArgs& a) { return a.relay_bind6; }, apply_relay_bind6,
     OptScope::kServer},
    {"--dns-servers", "<ip[:port][,ip[:port]...]>",
     "upstream DNS servers on both ends; default 8.8.8.8,1.1.1.1",
     [](const TunnelArgs& a) { return a.dns_servers; }, apply_dns_servers,
     OptScope::kBoth},
    {"--relay-dns-prefer", "<v4|v6>",
     "exit DNS preference: v4 tries A then AAAA, v6 tries AAAA then A",
     [](const TunnelArgs& a) { return a.relay_dns_prefer; },
     apply_relay_dns_prefer, OptScope::kServer},
    {"--relay-class", "<kind>",
     "relay traffic policy: adaptive | critical | stream",
     [](const TunnelArgs& a) { return a.relay_class; }, apply_relay_class,
     OptScope::kClient},
    {"--socks5", "<[host:]port>",
     "client local SOCKS5 listener; UDP relay on same port, CONNECT too when "
     "--tcp",
     nullptr, apply_socks5, OptScope::kClient},
    {"--tcp", nullptr,
     "enable on both ends: TCP streams over fakeTCP tunnel (SOCKS5 CONNECT / "
     "--tcp-forward; "
     "server needs --relay)",
     nullptr, apply_tcp, OptScope::kBoth},
    {"--tcp-max-streams", "<n>",
     "max concurrent TCP streams per session 1..1024",
     [](const TunnelArgs& a) { return std::to_string(a.tcp_max_streams); },
     apply_tcp_max_streams, OptScope::kBoth},
    {"--tcp-idle-ms", "<ms>",
     "reclaim stream after this long without data, 0 = off; full table sweeps "
     "idle streams then rejects new ones",
     [](const TunnelArgs& a) { return std::to_string(a.tcp_idle_ms); },
     apply_tcp_idle, OptScope::kBoth},
    {"--tcp-rate-kbps", "<kbps>",
     "hard cap on TCP send rate, 0 = auto probe (default); backs off on "
     "loss/RTT",
     [](const TunnelArgs& a) { return std::to_string(a.tcp_rate_kbps); },
     apply_tcp_rate, OptScope::kBoth},
    {"--probe-max-kbps", "<kbps>",
     "path probe rate cap, 0 = unlimited; shared by UDP stream and TCP",
     [](const TunnelArgs& a) { return std::to_string(a.probe_max_kbps); },
     apply_probe_max, OptScope::kBoth},
    {"--udp-forward", "<spec>",
     "static UDP map [bind:]local=ipv4:port, repeatable", nullptr,
     apply_udp_forward, OptScope::kClient},
    {"--tcp-forward", "<spec>",
     "static TCP map [bind:]local=ipv4:port, repeatable, implies --tcp",
     nullptr, apply_tcp_forward, OptScope::kClient},
};

const OptDef* find_option(const char* name) {
  for (const auto& opt : kOptions) {
    if (std::strcmp(opt.name, name) == 0) {
      return &opt;
    }
  }
  return nullptr;
}

}  // namespace

std::span<const OptDef> tunnel_options() { return kOptions; }

std::string tunnel_help(OptScope role) {
  const TunnelArgs defaults{};
  // 宽度按**将要打印的那批**算, 而不是全表: 按全表算会让角色专用帮助里
  // 多出一截空白, 看起来像渲染坏了.
  const bool all = role == OptScope::kBoth;
  std::size_t width = 0;
  for (const auto& opt : kOptions) {
    if (!all && opt.scope != OptScope::kBoth && opt.scope != role) {
      continue;
    }
    std::size_t n = std::strlen(opt.name);
    if (opt.meta != nullptr) {
      n += 1 + std::strlen(opt.meta);
    }
    width = std::max(width, n);
  }
  std::string out;
  for (const auto& opt : kOptions) {
    if (!all && opt.scope != OptScope::kBoth && opt.scope != role) {
      continue;
    }
    std::string left = opt.name;
    if (opt.meta != nullptr) {
      left += ' ';
      left += opt.meta;
    }
    out += "  ";
    out += left;
    out.append(width - left.size() + 2, ' ');
    out += opt.help;
    if (opt.def != nullptr) {
      out += " (default ";
      out += opt.def(defaults);
      out += ")";
    }
    out += '\n';
  }
  return out;
}

std::string tunnel_help() { return tunnel_help(OptScope::kBoth); }

bool parse_socks5_spec(const std::string& spec, std::string* bind,
                       uint16_t* port) {
  const std::size_t colon = spec.rfind(':');
  const std::string host =
      colon == std::string::npos ? "127.0.0.1" : spec.substr(0, colon);
  const std::string port_str =
      colon == std::string::npos ? spec : spec.substr(colon + 1);
  if (host.empty() || port_str.empty() ||
      !std::all_of(port_str.begin(), port_str.end(),
                   [](unsigned char c) { return c >= '0' && c <= '9'; })) {
    return false;
  }
  const long v = std::strtol(port_str.c_str(), nullptr, 10);
  if (v < 1 || v > 65535) {
    return false;
  }
  *bind = host;
  *port = static_cast<uint16_t>(v);
  return true;
}

bool parse_tunnel_args(int argc, char** argv, OptScope role, TunnelArgs* out,
                       std::string* err) {
  for (int i = 0; i < argc; ++i) {
    const OptDef* opt = find_option(argv[i]);
    if (opt == nullptr) {
      *err = std::string("unknown argument: ") + argv[i];
      return false;
    }
    // 角色检查放在解析值之前: "服务端不接受 --fec" 不该被说成
    // "--fec needs a value".
    if (role != OptScope::kBoth && opt->scope != OptScope::kBoth &&
        opt->scope != role) {
      *err = std::string(opt->name) + " is a " +
             (opt->scope == OptScope::kClient ? "client-side" : "server-side") +
             " option";
      return false;
    }
    if (opt->meta == nullptr) {
      if (!opt->apply(out, nullptr, err)) {
        return false;
      }
      continue;
    }
    // 缺值不再落到 "unknown argument": 那句话会把"你忘了写端口"说成"这个参数
    // 不存在", 是两种完全不同的改法.
    if (i + 1 >= argc) {
      *err = std::string(opt->name) + " needs a value " + opt->meta;
      return false;
    }
    if (!opt->apply(out, argv[++i], err)) {
      return false;
    }
  }
  return true;
}

bool parse_tunnel_args(int argc, char** argv, OptScope role, TunnelArgs* out) {
  std::string err;
  if (parse_tunnel_args(argc, argv, role, out, &err)) {
    return true;
  }
  std::fprintf(stderr, "%s\n", err.c_str());
  return false;
}

// 隧道参数校验. 这里**拒绝**而不是夹住: 夹住会让人以为配好了, 而参数错
// 的代价是整条路径的保护等级跟设想的不一样 — 那种错跑起来不报任何错,
// 只是丢包率悄悄变差. 夹住留给 BlockSender (那是最后一道, 不是第一道).
bool validate_tunnel_args(const TunnelArgs& args, std::string* err) {
  char buf[192];
  // sent_at / rtt_ms / echoed 是定长 4096 的数组, 客户端靠 --count 索引它们.
  // SOCKS5 或静态映射模式不发探测包 (它们转发别人给的包), --count
  // 在那里没有意义.
  if (args.socks5_port == 0 && args.udp_forwards.empty() &&
      args.tcp_forwards.empty() && (args.count < 1 || args.count > 4096)) {
    *err = "--count must be in 1..4096";
    return false;
  }
  if (args.relay_class != "critical" && args.relay_class != "stream" &&
      args.relay_class != "adaptive") {
    *err = "--relay-class must be critical, stream or adaptive";
    return false;
  }
  if (args.relay_dns_prefer != "v4" && args.relay_dns_prefer != "v6") {
    *err = "--relay-dns-prefer must be v4 or v6";
    return false;
  }
  if (!ga::net::validate_dns_servers(args.dns_servers, err)) {
    *err = "--dns-servers " + *err;
    return false;
  }
  sockaddr_storage bind_ss{};
  if (!ga::net::parse_ip_literal(args.relay_bind4, 0, &bind_ss) ||
      bind_ss.ss_family != AF_INET) {
    *err = "--relay-bind4 must be an IPv4 literal";
    return false;
  }
  if (!ga::net::parse_ip_literal(args.relay_bind6, 0, &bind_ss) ||
      bind_ss.ss_family != AF_INET6) {
    *err = "--relay-bind6 must be an IPv6 literal";
    return false;
  }
  if (args.workers < 1 || args.workers > 64) {
    *err = "--workers must be in 1..64";
    return false;
  }
  if (args.flow_ttl_ms <= 0) {
    *err = "--flow-ttl-ms must be > 0";
    return false;
  }
  if (args.business_idle_ms < 0) {
    *err = "--business-idle-ms must be >= 0 (0 disables it)";
    return false;
  }
  // 0 = 关闭; 非零时下限 1000ms. 再小就没有稳态可言: 握手 RTT 的抖动本身
  // 就在几百毫秒量级, 结果是"一直在 rekey".
  if (args.rekey_ms < 0 || (args.rekey_ms != 0 && args.rekey_ms < 1000)) {
    *err = "--rekey-ms must be 0 or >= 1000";
    return false;
  }
  if (args.udp_forwards.size() > ga::net::kMaxUdpForwards) {
    std::snprintf(buf, sizeof(buf),
                  "--udp-forward can be repeated at most %zu times",
                  ga::net::kMaxUdpForwards);
    *err = buf;
    return false;
  }
  if (args.tcp_forwards.size() > ga::net::kMaxTcpForwards) {
    std::snprintf(buf, sizeof(buf),
                  "--tcp-forward can be repeated at most %zu times",
                  ga::net::kMaxTcpForwards);
    *err = buf;
    return false;
  }
  // 每条映射可以有自己的 bind, 所以"同端口"不再天然冲突: 127.0.0.1:27015
  // 与 198.51.100.7:27015 是两个能共存的 socket. 真正会撞的是同一地址, 或
  // 任一方绑通配地址. 提前拒绝而不是等内核报 EADDRINUSE: 那时可能已经绑了
  // 前几条, 错误信息也不会指出是哪两条映射撞了.
  for (std::size_t i = 0; i < args.udp_forwards.size(); ++i) {
    sockaddr_storage bi{};
    ga::net::parse_addr(args.udp_forwards[i].bind, 0, &bi);
    const auto* a = reinterpret_cast<const sockaddr_in*>(&bi);
    for (std::size_t j = 0; j < i; ++j) {
      if (args.udp_forwards[i].local_port != args.udp_forwards[j].local_port) {
        continue;
      }
      sockaddr_storage bj{};
      ga::net::parse_addr(args.udp_forwards[j].bind, 0, &bj);
      const auto* b = reinterpret_cast<const sockaddr_in*>(&bj);
      if (a->sin_addr.s_addr == b->sin_addr.s_addr ||
          a->sin_addr.s_addr == INADDR_ANY ||
          b->sin_addr.s_addr == INADDR_ANY) {
        std::snprintf(buf, sizeof(buf),
                      "--udp-forward %s:%u conflicts with %s:%u",
                      args.udp_forwards[i].bind.c_str(),
                      static_cast<unsigned>(args.udp_forwards[i].local_port),
                      args.udp_forwards[j].bind.c_str(),
                      static_cast<unsigned>(args.udp_forwards[j].local_port));
        *err = buf;
        return false;
      }
    }
  }
  // UDP relay 默认绑 --socks5 同端口. 与 --udp-forward 同端口时, 两个 UDP
  // socket 都带 SO_REUSEADDR, 内核可能允许重复绑定, 包会被随机的那个收走 —
  // 提前按地址重叠规则拒绝, 与上面两条映射之间的判据一致.
  if (args.socks5_port != 0) {
    sockaddr_storage bs{};
    ga::net::parse_addr(args.socks5_bind, 0, &bs);
    const auto* s = reinterpret_cast<const sockaddr_in*>(&bs);
    for (const auto& f : args.udp_forwards) {
      if (f.local_port != args.socks5_port) {
        continue;
      }
      sockaddr_storage bf{};
      ga::net::parse_addr(f.bind, 0, &bf);
      const auto* f4 = reinterpret_cast<const sockaddr_in*>(&bf);
      if (s->sin_addr.s_addr == f4->sin_addr.s_addr ||
          s->sin_addr.s_addr == INADDR_ANY ||
          f4->sin_addr.s_addr == INADDR_ANY) {
        std::snprintf(buf, sizeof(buf),
                      "--socks5 %s:%u conflicts with --udp-forward %s:%u",
                      args.socks5_bind.c_str(),
                      static_cast<unsigned>(args.socks5_port), f.bind.c_str(),
                      static_cast<unsigned>(f.local_port));
        *err = buf;
        return false;
      }
    }
  }
  // TCP 固定映射的监听 socket 与 UDP 是两套端口空间, 不与 UDP 映射/relay
  // 冲突; 会撞的是它们彼此, 以及 --socks5 的同一个 TCP 控制监听. 判据与
  // UDP 侧一致: 同端口且同一地址或任一方通配.
  for (std::size_t i = 0; i < args.tcp_forwards.size(); ++i) {
    sockaddr_storage bi{};
    ga::net::parse_addr(args.tcp_forwards[i].bind, 0, &bi);
    const auto* a = reinterpret_cast<const sockaddr_in*>(&bi);
    for (std::size_t j = 0; j < i; ++j) {
      if (args.tcp_forwards[i].local_port != args.tcp_forwards[j].local_port) {
        continue;
      }
      sockaddr_storage bj{};
      ga::net::parse_addr(args.tcp_forwards[j].bind, 0, &bj);
      const auto* b = reinterpret_cast<const sockaddr_in*>(&bj);
      if (a->sin_addr.s_addr == b->sin_addr.s_addr ||
          a->sin_addr.s_addr == INADDR_ANY ||
          b->sin_addr.s_addr == INADDR_ANY) {
        std::snprintf(buf, sizeof(buf),
                      "--tcp-forward %s:%u conflicts with %s:%u",
                      args.tcp_forwards[i].bind.c_str(),
                      static_cast<unsigned>(args.tcp_forwards[i].local_port),
                      args.tcp_forwards[j].bind.c_str(),
                      static_cast<unsigned>(args.tcp_forwards[j].local_port));
        *err = buf;
        return false;
      }
    }
  }
  if (args.socks5_port != 0) {
    sockaddr_storage bs{};
    ga::net::parse_addr(args.socks5_bind, 0, &bs);
    const auto* s = reinterpret_cast<const sockaddr_in*>(&bs);
    for (const auto& f : args.tcp_forwards) {
      if (f.local_port != args.socks5_port) {
        continue;
      }
      sockaddr_storage bf{};
      ga::net::parse_addr(f.bind, 0, &bf);
      const auto* f4 = reinterpret_cast<const sockaddr_in*>(&bf);
      if (s->sin_addr.s_addr == f4->sin_addr.s_addr ||
          s->sin_addr.s_addr == INADDR_ANY ||
          f4->sin_addr.s_addr == INADDR_ANY) {
        std::snprintf(buf, sizeof(buf),
                      "--socks5 %s:%u conflicts with --tcp-forward %s:%u",
                      args.socks5_bind.c_str(),
                      static_cast<unsigned>(args.socks5_port), f.bind.c_str(),
                      static_cast<unsigned>(f.local_port));
        *err = buf;
        return false;
      }
    }
  }
  // 面板周期与模拟丢包**与 FEC 无关**: 直通模式也要打面板, 而 --sim-loss
  // 在直通模式下正是"同一坏线"的对照组. 这两项以前被写在 `if (!args.fec)`
  // 之后, 等于直通模式完全不校验.
  if (args.stats_ms < 100 || args.stats_ms > 60000) {
    *err = "--stats-ms must be in 100..60000";
    return false;
  }
  if (args.log_ms < 100 || args.log_ms > 60000) {
    *err = "--log-ms must be in 100..60000";
    return false;
  }
  if (args.sim_loss < 0.0 || args.sim_loss > 0.5) {
    *err = "--sim-loss must be in 0..0.5";
    return false;
  }
  if (args.udp_max_flows < 1 || args.udp_max_flows > 1024) {
    *err = "--udp-max-flows must be in 1..1024";
    return false;
  }
  if (args.tcp_max_streams < 1 || args.tcp_max_streams > 1024) {
    *err = "--tcp-max-streams must be in 1..1024";
    return false;
  }
  if (args.tcp_idle_ms < 0) {
    *err = "--tcp-idle-ms must be >= 0 (0 disables it)";
    return false;
  }
  if (args.tcp_rate_kbps < 0 || args.tcp_rate_kbps > 100000) {
    *err = "--tcp-rate-kbps must be in 0..100000";
    return false;
  }
  if (args.probe_max_kbps < 0 || args.probe_max_kbps > 10000000) {
    *err = "--probe-max-kbps must be in 0..10000000";
    return false;
  }
  if (!args.fec) {
    return true;
  }
  if (args.fec_k < 1 || args.fec_k > ga::fec::kMaxDataShards) {
    std::snprintf(buf, sizeof(buf), "--fec-k must be in 1..%u",
                  static_cast<unsigned>(ga::fec::kMaxDataShards));
    *err = buf;
    return false;
  }
  if (args.fec_m < 0 ||
      args.fec_k + args.fec_m > static_cast<int>(ga::fec::kMaxTotalShards)) {
    std::snprintf(buf, sizeof(buf), "--fec-m must be >= 0 and k+m <= %u",
                  static_cast<unsigned>(ga::fec::kMaxTotalShards));
    *err = buf;
    return false;
  }
  if (args.shard_max < 64 ||
      args.shard_max > static_cast<int>(ga::wire::kMaxShardBody)) {
    std::snprintf(
        buf, sizeof(buf),
        "--shard-max must be in 64..%zu (outer header %zu B, datagram %zu)",
        ga::wire::kMaxShardBody, ga::crypto::kOuterHdrLen,
        ga::net::kMaxDatagram);
    *err = buf;
    return false;
  }
  if (args.interleave < 1 || args.interleave > 8) {
    *err = "--interleave must be in 1..8";
    return false;
  }
  if (args.fb_ms < 10 || args.fb_ms > 1000) {
    *err = "--fb-ms must be in 10..1000";
    return false;
  }
  // 协议里存的是 ppm (1..10000). 这里按百分比收, 因为"0.1%"比"1000 ppm"
  // 更贴近"我想让残损降到多少"这件事本身.
  if (!(args.fec_target_pct >= 0.0001) || args.fec_target_pct > 1.0) {
    *err = "--fec-target must be in 0.0001..1 percent (0.1 = 0.1%)";
    return false;
  }
  if (args.crit_gap_ms < 0 || args.crit_gap_ms > ga::wire::kFecMaxCritGapMs) {
    std::snprintf(buf, sizeof(buf), "--crit-gap-ms must be in 0..%u",
                  static_cast<unsigned>(ga::wire::kFecMaxCritGapMs));
    *err = buf;
    return false;
  }
  return true;
}

bool validate_tunnel_args(const TunnelArgs& args) {
  std::string err;
  if (validate_tunnel_args(args, &err)) {
    return true;
  }
  std::fprintf(stderr, "%s\n", err.c_str());
  return false;
}

}  // namespace ga::cli
