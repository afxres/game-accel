#include <string>
#include <vector>

#include "doctest.h"
#include "tools/cli.h"

// 参数解析/校验以前在 main.cpp 的匿名 namespace 里, 单测够不着 — 而它恰好是
// "错了不报错, 只是保护等级悄悄变了"的高发区. 这里既钉住解析结果, 也钉住
// 每一条错误文案: 改了文案就该有意识地改测试, 而不是让它悄悄漂走.

namespace {

using ga::cli::TunnelArgs;

bool parse(const std::vector<std::string>& args, TunnelArgs* out,
           std::string* err) {
  std::vector<char*> ptrs;
  ptrs.reserve(args.size());
  for (const auto& a : args) {
    // parse_tunnel_args 只读 argv; 这里借 c_str() 的缓冲区构造一份指针表.
    ptrs.push_back(const_cast<char*>(a.c_str()));
  }
  return ga::cli::parse_tunnel_args(static_cast<int>(ptrs.size()), ptrs.data(),
                                    ga::cli::OptScope::kBoth, out, err);
}

void rejects(const std::vector<std::string>& args, const std::string& expect) {
  TunnelArgs a;
  std::string err;
  CHECK_FALSE(parse(args, &a, &err));
  CHECK(err.find(expect) != std::string::npos);
}

const ga::cli::OptDef* find(const std::string& name) {
  for (const auto& opt : ga::cli::tunnel_options()) {
    if (name == opt.name) {
      return &opt;
    }
  }
  return nullptr;
}

}  // namespace

TEST_CASE("tunnel cli: defaults") {
  TunnelArgs a;
  std::string err;
  REQUIRE(parse({}, &a, &err));
  CHECK(a.listen_port == 0);
  CHECK(a.local_port == 0);
  CHECK(a.bind == "0.0.0.0");
  CHECK(a.peer.empty());
  CHECK(a.cable == "faketcp");
  CHECK(a.psk_file.empty());
  CHECK(a.psk_hex.empty());
  CHECK(a.count == 20);
  CHECK(a.interval_ms == 10);
  CHECK(a.timeout_ms == 10000);
  CHECK(a.idle_ms == 15000);
  CHECK(a.business_idle_ms == 1800000);
  CHECK_FALSE(a.fec);
  CHECK(a.fec_k == 6);
  CHECK(a.fec_m == 3);
  CHECK(a.fec_target_pct == 0.8);
  CHECK(a.crit_gap_ms == 1);
  CHECK(a.shard_max == 1200);
  CHECK_FALSE(a.shard_max_set);
  CHECK(a.interleave == 1);
  CHECK_FALSE(a.critical);
  CHECK(a.fb_ms == 200);
  CHECK(a.stats_ms == 2000);
  CHECK(a.rekey_ms == 600000);
  CHECK(a.udp_max_flows == 96);
  CHECK(a.flow_ttl_ms == 600000);
  CHECK(a.sim_loss == 0.0);
  CHECK_FALSE(a.relay);
  CHECK(a.relay_bind4 == "0.0.0.0");
  CHECK(a.relay_bind6 == "::");
  CHECK(a.relay_dns_prefer == "v4");
  CHECK(a.dns_servers == "8.8.8.8,1.1.1.1");
  CHECK(a.workers == 8);
  CHECK(a.relay_class == "adaptive");
  CHECK(a.socks5_port == 0);
  CHECK(a.socks5_bind == "127.0.0.1");
  CHECK_FALSE(a.tcp);
  CHECK(a.tcp_max_streams == 96);
  CHECK(a.tcp_idle_ms == 1200000);
  CHECK(a.tcp_rate_kbps == 0);
  CHECK(a.probe_max_kbps == 200000);
  CHECK(a.udp_forwards.empty());
  CHECK(a.tcp_forwards.empty());
  // 默认值本身也要能过校验 (除了两个进程各自补充的必填项).
  CHECK(ga::cli::validate_tunnel_args(a, &err));
}

TEST_CASE("tunnel cli: help is rendered from the same table") {
  const std::string help = ga::cli::tunnel_help();
  // 这张名单是"曾经存在的选项". 删掉一个就必须在这里留下痕迹, 否则 --help
  // 少一行, 脚本里的参数变成 unknown argument, 而没人会立刻发现.
  const char* expected[] = {
      "--listen",      "--local-port", "--bind",        "--peer",
      "--cable",       "--psk-file",   "--psk-hex",     "--count",
      "--interval-ms", "--timeout-ms", "--idle-ms",     "--fec",
      "--fec-k",       "--fec-m",      "--fec-target",  "--crit-gap-ms",
      "--shard-max",   "--interleave",
      "--critical",    "--fb-ms",      "--stats-ms",    "--flow-ttl-ms",
      "--udp-max-flows",
      "--sim-loss",    "--workers",    "--relay",       "--relay-bind4",
      "--relay-bind6", "--relay-dns-prefer", "--dns-servers", "--relay-class",
      "--socks5", "--udp-forward", "--tcp-forward",
      "--rekey-ms",
      "--no-retx",     "--business-idle-ms", "--tcp", "--tcp-max-streams",
      "--tcp-idle-ms", "--tcp-rate-kbps", "--probe-max-kbps",
  };
  for (const char* name : expected) {
    CHECK(find(name) != nullptr);
    CHECK(help.find(name) != std::string::npos);
  }
  // 帮助里每个默认值都必须来自结构体: 改默认值而忘了帮助, 这里就会红.
  CHECK(help.find("(default faketcp)") != std::string::npos);
  CHECK(help.find("(default 15000)") != std::string::npos);
  CHECK(help.find("(default 600000)") != std::string::npos);
  CHECK(help.find("(default adaptive)") != std::string::npos);
  CHECK(help.find("(default v4)") != std::string::npos);
  CHECK(help.find("(default 8.8.8.8,1.1.1.1)") != std::string::npos);
  CHECK(help.find("(default ::)") != std::string::npos);
  CHECK(help.find("(default 96)") != std::string::npos);
  CHECK(help.find("(default 1200000)") != std::string::npos);
  CHECK(help.find("(default 0)") != std::string::npos);
}

TEST_CASE("tunnel cli: flags turn on switches") {
  TunnelArgs a;
  std::string err;
  // 模拟重传默认开: 它只改 seq 外观, 关掉是排查/对照用的.
  CHECK(a.retx_sim);
  REQUIRE(parse({"--fec", "--critical", "--relay", "--no-retx"}, &a, &err));
  CHECK(a.fec);
  CHECK(a.critical);
  CHECK(a.relay);
  CHECK_FALSE(a.retx_sim);
  // 开关不接受值, 值会被当成未知参数 — 宁可报错也不要静默吞掉.
  TunnelArgs b;
  CHECK_FALSE(parse({"--fec", "1"}, &b, &err));
  CHECK(err.find("unknown argument: 1") != std::string::npos);
}

TEST_CASE("tunnel cli: numeric options") {
  TunnelArgs a;
  std::string err;
  REQUIRE(parse(
      {"--listen",      "4042", "--local-port", "4043", "--count",     "5",
       "--interval-ms", "2",    "--timeout-ms", "3000", "--idle-ms",   "100",
       "--fec-k",       "8",    "--fec-m",      "2",    "--shard-max", "900",
       "--interleave",  "4",    "--fb-ms",      "20",   "--stats-ms",  "500",
       "--crit-gap-ms", "2",
       "--udp-max-flows", "128", "--flow-ttl-ms", "1000", "--sim-loss", "0.05",
       "--workers", "2",
       "--rekey-ms",     "5000", "--business-idle-ms", "60000",
       "--tcp", "--tcp-max-streams", "128", "--tcp-idle-ms", "300000",
       "--tcp-rate-kbps", "256", "--probe-max-kbps", "1000000"},
      &a, &err));
  CHECK(a.listen_port == 4042);
  CHECK(a.local_port == 4043);
  CHECK(a.count == 5);
  CHECK(a.interval_ms == 2);
  CHECK(a.timeout_ms == 3000);
  CHECK(a.idle_ms == 100);
  CHECK(a.fec_k == 8);
  CHECK(a.fec_m == 2);
  CHECK(a.shard_max == 900);
  CHECK(a.shard_max_set);
  CHECK(a.interleave == 4);
  CHECK(a.fb_ms == 20);
  CHECK(a.stats_ms == 500);
  CHECK(a.crit_gap_ms == 2);
  CHECK(a.udp_max_flows == 128);
  CHECK(a.flow_ttl_ms == 1000);
  CHECK(a.sim_loss == 0.05);
  CHECK(a.workers == 2);
  CHECK(a.rekey_ms == 5000);
  CHECK(a.business_idle_ms == 60000);
  CHECK(a.tcp);
  CHECK(a.tcp_max_streams == 128);
  CHECK(a.tcp_idle_ms == 300000);
  CHECK(a.tcp_rate_kbps == 256);
  CHECK(a.probe_max_kbps == 1000000);
}

TEST_CASE("tunnel cli: udp-max-flows range") {
  TunnelArgs a;
  std::string err;
  REQUIRE(parse({"--udp-max-flows", "1"}, &a, &err));
  CHECK(ga::cli::validate_tunnel_args(a, &err));

  TunnelArgs bad;
  REQUIRE(parse({"--udp-max-flows", "0"}, &bad, &err));
  CHECK_FALSE(ga::cli::validate_tunnel_args(bad, &err));
  CHECK(err == "--udp-max-flows must be in 1..1024");
  REQUIRE(parse({"--udp-max-flows", "1025"}, &bad, &err));
  CHECK_FALSE(ga::cli::validate_tunnel_args(bad, &err));
  CHECK(err == "--udp-max-flows must be in 1..1024");
  REQUIRE(parse({"--udp-max-flows", "-1"}, &bad, &err));
  CHECK_FALSE(ga::cli::validate_tunnel_args(bad, &err));
  CHECK(err == "--udp-max-flows must be in 1..1024");
}

TEST_CASE("tunnel cli: tcp ranges and 0 closes idle / auto-probes rate") {
  TunnelArgs a;
  std::string err;
  REQUIRE(parse({"--tcp", "--tcp-max-streams", "1", "--tcp-idle-ms", "0",
                 "--tcp-rate-kbps", "0"},
                &a, &err));
  CHECK(ga::cli::validate_tunnel_args(a, &err));

  TunnelArgs bad;
  REQUIRE(parse({"--tcp-max-streams", "0"}, &bad, &err));
  CHECK_FALSE(ga::cli::validate_tunnel_args(bad, &err));
  CHECK(err == "--tcp-max-streams must be in 1..1024");
  REQUIRE(parse({"--tcp-max-streams", "1025"}, &bad, &err));
  CHECK_FALSE(ga::cli::validate_tunnel_args(bad, &err));
  {
    TunnelArgs idle_bad;
    REQUIRE(parse({"--tcp-idle-ms", "-1"}, &idle_bad, &err));
    CHECK_FALSE(ga::cli::validate_tunnel_args(idle_bad, &err));
    CHECK(err == "--tcp-idle-ms must be >= 0 (0 disables it)");
  }
  {
    TunnelArgs rate_bad;
    REQUIRE(parse({"--tcp-rate-kbps", "-1"}, &rate_bad, &err));
    CHECK_FALSE(ga::cli::validate_tunnel_args(rate_bad, &err));
    CHECK(err == "--tcp-rate-kbps must be in 0..100000");
  }
  {
    TunnelArgs probe_bad;
    REQUIRE(parse({"--probe-max-kbps", "-1"}, &probe_bad, &err));
    CHECK_FALSE(ga::cli::validate_tunnel_args(probe_bad, &err));
    CHECK(err == "--probe-max-kbps must be in 0..10000000");
    TunnelArgs probe_zero;
    REQUIRE(parse({"--probe-max-kbps", "0"}, &probe_zero, &err));
    CHECK(ga::cli::validate_tunnel_args(probe_zero, &err));
  }
}

TEST_CASE("tunnel cli: --business-idle-ms 0 disables, negative is rejected") {
  TunnelArgs a;
  std::string err;
  REQUIRE(parse({"--business-idle-ms", "0"}, &a, &err));
  CHECK(a.business_idle_ms == 0);
  CHECK(ga::cli::validate_tunnel_args(a, &err));
  TunnelArgs b;
  REQUIRE(parse({"--business-idle-ms", "-1"}, &b, &err));
  CHECK_FALSE(ga::cli::validate_tunnel_args(b, &err));
  CHECK(err.find("--business-idle-ms") != std::string::npos);
}

TEST_CASE("tunnel cli: --rekey-ms 0 disables, otherwise >= 1000") {
  TunnelArgs a;
  std::string err;
  REQUIRE(parse({"--rekey-ms", "0"}, &a, &err));
  CHECK(a.rekey_ms == 0);
  CHECK(ga::cli::validate_tunnel_args(a, &err));
  // 999ms 意味着"还没稳态就下一次 rekey", 拒绝而不是夹住.
  TunnelArgs b;
  REQUIRE(parse({"--rekey-ms", "999"}, &b, &err));
  CHECK_FALSE(ga::cli::validate_tunnel_args(b, &err));
  CHECK(err.find("--rekey-ms") != std::string::npos);
  TunnelArgs c;
  REQUIRE(parse({"--rekey-ms", "-1"}, &c, &err));
  CHECK_FALSE(ga::cli::validate_tunnel_args(c, &err));
}

TEST_CASE("tunnel cli: --shard-max records explicit use") {
  TunnelArgs a;
  std::string err;
  REQUIRE(parse({"--fec"}, &a, &err));
  CHECK_FALSE(a.shard_max_set);
  REQUIRE(parse({"--shard-max", "1200"}, &a, &err));
  CHECK(a.shard_max_set);
  CHECK(a.shard_max == 1200);
}

TEST_CASE("tunnel cli: malformed numbers are rejected, not zeroed") {
  // atoi("abc") == 0: --count 会变成一个"合法"的 0, --listen 会静默不监听.
  rejects({"--count", "abc"}, "--count expects an integer, got abc");
  rejects({"--workers", "2x"}, "--workers expects an integer, got 2x");
  rejects({"--idle-ms", ""}, "--idle-ms expects an integer");
  rejects({"--sim-loss", "abc"}, "--sim-loss expects a number, got abc");
  rejects({"--sim-loss", "nan"}, "--sim-loss expects a number, got nan");
  rejects({"--flow-ttl-ms", "1e3"}, "--flow-ttl-ms expects an integer");
}

TEST_CASE("tunnel cli: ports are range checked") {
  // 旧实现 (uint16_t) atoi("70000") == 4464: 监听在一个没写过的端口上.
  rejects({"--listen", "70000"}, "--listen expects a port in 0..65535");
  rejects({"--listen", "-1"}, "--listen expects a port in 0..65535");
  rejects({"--local-port", "65536"}, "--local-port expects a port in 0..65535");

  TunnelArgs a;
  std::string err;
  REQUIRE(parse({"--listen", "0", "--local-port", "65535"}, &a, &err));
  CHECK(a.listen_port == 0);
  CHECK(a.local_port == 65535);
}

TEST_CASE("tunnel cli: missing value and unknown argument") {
  rejects({"--peer"}, "--peer needs a value <host:port>");
  rejects({"--udp-forward"}, "--udp-forward needs a value <spec>");
  rejects({"--nope"}, "unknown argument: --nope");
  rejects({"--listen", "4042", "extra"}, "unknown argument: extra");
}

TEST_CASE("tunnel cli: strings and psk sources") {
  TunnelArgs a;
  std::string err;
  REQUIRE(parse({"--bind", "127.0.0.1", "--peer", "1.2.3.4:4042", "--cable",
                 "udp", "--psk-file", "/tmp/a.psk", "--psk-hex",
                 "00112233445566778899aabbccddeeff"
                 "00112233445566778899aabbccddeeff"},
                &a, &err));
  CHECK(a.bind == "127.0.0.1");
  CHECK(a.peer == "1.2.3.4:4042");
  CHECK(a.cable == "udp");
  CHECK(a.psk_file == "/tmp/a.psk");
  CHECK(a.psk_hex.size() == 64);
  // 空串不做"看起来像设了"的值: 否则 load_psk 会去开一个叫 "" 的文件.
  rejects({"--peer", ""}, "--peer empty value");
}

TEST_CASE("tunnel cli: socks5 spec") {
  TunnelArgs a;
  std::string err;
  REQUIRE(parse({"--socks5", "1080"}, &a, &err));
  CHECK(a.socks5_bind == "127.0.0.1");
  CHECK(a.socks5_port == 1080);

  TunnelArgs b;
  REQUIRE(parse({"--socks5", "0.0.0.0:1080"}, &b, &err));
  CHECK(b.socks5_bind == "0.0.0.0");
  CHECK(b.socks5_port == 1080);

  TunnelArgs c;
  REQUIRE(parse({"--socks5", "127.0.0.1:65535"}, &c, &err));
  CHECK(c.socks5_port == 65535);

  // 0 是"没启用 SOCKS5"的哨兵, 不能被当成合法端口.
  rejects({"--socks5", "0"}, "--socks5 must be [host:]port, got 0");
  rejects({"--socks5", "1080x"}, "--socks5 must be [host:]port, got 1080x");
  rejects({"--socks5", ":1080"}, "--socks5 must be [host:]port, got :1080");
  rejects({"--socks5", "65536"}, "--socks5 must be [host:]port, got 65536");
  rejects({"--socks5", ""}, "--socks5 must be [host:]port, got ");
}

TEST_CASE("tunnel cli: udp-forward is repeatable") {
  TunnelArgs a;
  std::string err;
  REQUIRE(parse({"--udp-forward", "27015=203.0.113.10:27015", "--udp-forward",
                 "0.0.0.0:27016=203.0.113.10:27016"},
                &a, &err));
  REQUIRE(a.udp_forwards.size() == 2);
  CHECK(a.udp_forwards[0].bind == "127.0.0.1");
  CHECK(a.udp_forwards[0].local_port == 27015);
  CHECK(a.udp_forwards[1].bind == "0.0.0.0");
  CHECK(a.udp_forwards[1].local_port == 27016);

  TunnelArgs b;
  CHECK_FALSE(parse({"--udp-forward", "27015"}, &b, &err));
  CHECK(err.find("--udp-forward must be [bind:]<local-port>=<ipv4>:<port>, "
                 "got 27015") != std::string::npos);
  // 失败的那一条不能被留下半截.
  CHECK(b.udp_forwards.empty());
}

TEST_CASE("tunnel cli: tcp-forward is repeatable and implies --tcp") {
  TunnelArgs a;
  std::string err;
  REQUIRE(parse({"--tcp-forward", "27015=203.0.113.10:27015", "--tcp-forward",
                 "0.0.0.0:27016=203.0.113.10:27016"},
                &a, &err));
  REQUIRE(a.tcp_forwards.size() == 2);
  CHECK(a.tcp);
  CHECK(a.tcp_forwards[0].bind == "127.0.0.1");
  CHECK(a.tcp_forwards[0].local_port == 27015);
  CHECK(a.tcp_forwards[0].target == "203.0.113.10:27015");
  CHECK(a.tcp_forwards[1].bind == "0.0.0.0");
  CHECK(a.tcp_forwards[1].local_port == 27016);

  TunnelArgs b;
  CHECK_FALSE(parse({"--tcp-forward", "27015"}, &b, &err));
  CHECK(err.find("--tcp-forward must be [bind:]<local-port>=<ipv4>:<port>, "
                 "got 27015") != std::string::npos);
  CHECK(b.tcp_forwards.empty());
  CHECK_FALSE(b.tcp);
}

TEST_CASE("tunnel cli: validate rejects instead of clamping") {
  TunnelArgs a;
  std::string err;

  a.count = 0;
  CHECK_FALSE(ga::cli::validate_tunnel_args(a, &err));
  CHECK(err == "--count must be in 1..4096");
  // SOCKS5 / 静态映射不发探测包, --count 在那里没有意义.
  a.socks5_port = 1080;
  CHECK(ga::cli::validate_tunnel_args(a, &err));
  a.socks5_port = 0;

  a.count = 4097;
  CHECK_FALSE(ga::cli::validate_tunnel_args(a, &err));
  a.count = 20;

  a.workers = 0;
  CHECK_FALSE(ga::cli::validate_tunnel_args(a, &err));
  CHECK(err == "--workers must be in 1..64");
  a.workers = 65;
  CHECK_FALSE(ga::cli::validate_tunnel_args(a, &err));
  a.workers = 8;

  a.flow_ttl_ms = 0;
  CHECK_FALSE(ga::cli::validate_tunnel_args(a, &err));
  CHECK(err == "--flow-ttl-ms must be > 0");
  a.flow_ttl_ms = 600000;

  a.relay_class = "fast";
  CHECK_FALSE(ga::cli::validate_tunnel_args(a, &err));
  CHECK(err == "--relay-class must be critical, stream or adaptive");
  a.relay_class = "stream";
  CHECK(ga::cli::validate_tunnel_args(a, &err));
  a.relay_class = "adaptive";
  CHECK(ga::cli::validate_tunnel_args(a, &err));
}

TEST_CASE("tunnel cli: relay IPv6 bind and DNS preference") {
  TunnelArgs a;
  std::string err;
  REQUIRE(parse({"--relay-bind4", "127.0.0.2", "--relay-bind6", "::1",
                 "--relay-dns-prefer", "v6"},
                &a, &err));
  CHECK(a.relay_bind4 == "127.0.0.2");
  CHECK(a.relay_bind6 == "::1");
  CHECK(a.relay_dns_prefer == "v6");
  CHECK(ga::cli::validate_tunnel_args(a, &err));

  TunnelArgs dns;
  REQUIRE(parse({"--dns-servers", "192.0.2.53:5353,[2001:db8::1]:53"}, &dns,
                &err));
  CHECK(dns.dns_servers == "192.0.2.53:5353,[2001:db8::1]:53");
  CHECK(ga::cli::validate_tunnel_args(dns, &err));
  dns.dns_servers = "not-an-ip";
  CHECK_FALSE(ga::cli::validate_tunnel_args(dns, &err));
  CHECK(err == "--dns-servers DNS server must be an IP literal: not-an-ip");

  // 旧参数名不做兼容: 必须明确落到 unknown argument, 不能静默忽略.
  TunnelArgs old;
  CHECK_FALSE(parse({"--relay-bind", "127.0.0.1"}, &old, &err));
  CHECK(err == "unknown argument: --relay-bind");

  a.relay_dns_prefer = "v5";
  CHECK_FALSE(ga::cli::validate_tunnel_args(a, &err));
  CHECK(err == "--relay-dns-prefer must be v4 or v6");
  a.relay_dns_prefer = "v4";

  a.relay_bind4 = "::1";
  CHECK_FALSE(ga::cli::validate_tunnel_args(a, &err));
  CHECK(err == "--relay-bind4 must be an IPv4 literal");
  a.relay_bind4 = "127.0.0.1";

  a.relay_bind6 = "127.0.0.1";
  CHECK_FALSE(ga::cli::validate_tunnel_args(a, &err));
  CHECK(err == "--relay-bind6 must be an IPv6 literal");
  a.relay_bind6 = "::1";

  CHECK(ga::cli::validate_tunnel_args(a, &err));
}

TEST_CASE("tunnel cli: validate covers block mode") {
  TunnelArgs a;
  std::string err;
  a.fec = true;
  REQUIRE(ga::cli::validate_tunnel_args(a, &err));

  a.fec_k = 0;
  CHECK_FALSE(ga::cli::validate_tunnel_args(a, &err));
  CHECK(err == "--fec-k must be in 1..16");
  a.fec_k = 6;

  a.fec_m = -1;
  CHECK_FALSE(ga::cli::validate_tunnel_args(a, &err));
  CHECK(err == "--fec-m must be >= 0 and k+m <= 32");
  a.fec_m = 3;

  a.shard_max = 63;
  CHECK_FALSE(ga::cli::validate_tunnel_args(a, &err));
  CHECK(err.find("--shard-max must be in 64..") == 0);
  a.shard_max = 1200;

  a.interleave = 9;
  CHECK_FALSE(ga::cli::validate_tunnel_args(a, &err));
  CHECK(err == "--interleave must be in 1..8");
  a.interleave = 1;

  a.fb_ms = 9;
  CHECK_FALSE(ga::cli::validate_tunnel_args(a, &err));
  CHECK(err == "--fb-ms must be in 10..1000");
  a.fb_ms = 200;

  a.stats_ms = 99;
  CHECK_FALSE(ga::cli::validate_tunnel_args(a, &err));
  CHECK(err == "--stats-ms must be in 100..60000");
  a.stats_ms = 2000;

  a.sim_loss = 0.6;
  CHECK_FALSE(ga::cli::validate_tunnel_args(a, &err));
  CHECK(err == "--sim-loss must be in 0..0.5");
  a.sim_loss = 0.0;

  a.crit_gap_ms = -1;
  CHECK_FALSE(ga::cli::validate_tunnel_args(a, &err));
  CHECK(err == "--crit-gap-ms must be in 0..20");
  a.crit_gap_ms = 21;
  CHECK_FALSE(ga::cli::validate_tunnel_args(a, &err));
  CHECK(err == "--crit-gap-ms must be in 0..20");
  a.crit_gap_ms = 1;
  CHECK(ga::cli::validate_tunnel_args(a, &err));
}

TEST_CASE("tunnel cli: validate catches conflicting forwards") {
  auto spec = [](int port, const std::string& bind) {
    return bind + ":" + std::to_string(port) +
           "=203.0.113.10:" + std::to_string(port);
  };

  TunnelArgs same;
  std::string err;
  REQUIRE(parse({"--udp-forward", spec(27015, "127.0.0.1"), "--udp-forward",
                 spec(27015, "127.0.0.1")},
                &same, &err));
  CHECK_FALSE(ga::cli::validate_tunnel_args(same, &err));
  CHECK(err.find("conflicts with") != std::string::npos);

  // 通配地址与任何具体地址同端口都会撞.
  TunnelArgs wild;
  REQUIRE(parse({"--udp-forward", spec(27015, "0.0.0.0"), "--udp-forward",
                 spec(27015, "127.0.0.1")},
                &wild, &err));
  CHECK_FALSE(ga::cli::validate_tunnel_args(wild, &err));

  // 不同 bind 的同一端口是两个能共存的 socket.
  TunnelArgs ok;
  REQUIRE(parse({"--udp-forward", spec(27015, "127.0.0.1"), "--udp-forward",
                 spec(27015, "198.51.100.7")},
                &ok, &err));
  CHECK(ga::cli::validate_tunnel_args(ok, &err));
}

TEST_CASE("tunnel cli: validate catches socks5/udp-forward port conflict") {
  auto spec = [](int port, const std::string& bind) {
    return bind + ":" + std::to_string(port) +
           "=203.0.113.10:" + std::to_string(port);
  };

  TunnelArgs same;
  std::string err;
  REQUIRE(parse({"--socks5", "127.0.0.1:27015", "--udp-forward",
                 spec(27015, "127.0.0.1")},
                &same, &err));
  CHECK_FALSE(ga::cli::validate_tunnel_args(same, &err));
  CHECK(err == "--socks5 127.0.0.1:27015 conflicts with --udp-forward "
               "127.0.0.1:27015");

  // 任一方是通配地址, 同端口就会撞.
  TunnelArgs wild_socks;
  REQUIRE(parse({"--socks5", "0.0.0.0:27015", "--udp-forward",
                 spec(27015, "127.0.0.1")},
                &wild_socks, &err));
  CHECK_FALSE(ga::cli::validate_tunnel_args(wild_socks, &err));

  TunnelArgs wild_fwd;
  REQUIRE(parse({"--socks5", "127.0.0.1:27015", "--udp-forward",
                 spec(27015, "0.0.0.0")},
                &wild_fwd, &err));
  CHECK_FALSE(ga::cli::validate_tunnel_args(wild_fwd, &err));

  // 不同具体地址的同端口, 或同地址不同端口, 是两个能共存的 UDP socket.
  TunnelArgs diff_addr;
  REQUIRE(parse({"--socks5", "127.0.0.1:27015", "--udp-forward",
                 spec(27015, "198.51.100.7")},
                &diff_addr, &err));
  CHECK(ga::cli::validate_tunnel_args(diff_addr, &err));

  TunnelArgs diff_port;
  REQUIRE(parse({"--socks5", "127.0.0.1:27015", "--udp-forward",
                 spec(27016, "127.0.0.1")},
                &diff_port, &err));
  CHECK(ga::cli::validate_tunnel_args(diff_port, &err));
}

TEST_CASE("tunnel cli: at most 16 forwards") {
  constexpr int kMax = 16;
  std::vector<std::string> args;
  for (int i = 0; i < kMax; ++i) {
    args.push_back("--udp-forward");
    args.push_back(std::to_string(10000 + i) +
                   "=203.0.113.10:" + std::to_string(10000 + i));
  }
  TunnelArgs a;
  std::string err;
  REQUIRE(parse(args, &a, &err));
  CHECK(ga::cli::validate_tunnel_args(a, &err));

  args.push_back("--udp-forward");
  args.push_back("20000=203.0.113.10:20000");
  TunnelArgs b;
  REQUIRE(parse(args, &b, &err));
  CHECK_FALSE(ga::cli::validate_tunnel_args(b, &err));
  CHECK(err == "--udp-forward can be repeated at most 16 times");
}

TEST_CASE("tunnel cli: validate catches conflicting tcp-forward mappings") {
  auto spec = [](int port, const std::string& bind) {
    return bind + ":" + std::to_string(port) +
           "=203.0.113.10:" + std::to_string(port);
  };

  TunnelArgs same;
  std::string err;
  REQUIRE(parse({"--tcp-forward", spec(27015, "127.0.0.1"), "--tcp-forward",
                 spec(27015, "127.0.0.1")},
                &same, &err));
  CHECK_FALSE(ga::cli::validate_tunnel_args(same, &err));
  CHECK(err.find("--tcp-forward 127.0.0.1:27015 conflicts with "
                 "127.0.0.1:27015") != std::string::npos);
  CHECK(same.tcp);

  TunnelArgs wild;
  REQUIRE(parse({"--tcp-forward", spec(27015, "0.0.0.0"), "--tcp-forward",
                 spec(27015, "127.0.0.1")},
                &wild, &err));
  CHECK_FALSE(ga::cli::validate_tunnel_args(wild, &err));

  // 不同 bind 的同端口可以共存; TCP 与 UDP 端口空间独立, 同号也不冲突.
  TunnelArgs ok;
  REQUIRE(parse({"--tcp-forward", spec(27015, "127.0.0.1"), "--tcp-forward",
                 spec(27015, "198.51.100.7"), "--udp-forward",
                 spec(27015, "127.0.0.1")},
                &ok, &err));
  CHECK(ga::cli::validate_tunnel_args(ok, &err));

  TunnelArgs clash;
  REQUIRE(parse({"--socks5", "127.0.0.1:27015", "--tcp-forward",
                 spec(27015, "127.0.0.1")},
                &clash, &err));
  CHECK_FALSE(ga::cli::validate_tunnel_args(clash, &err));
  CHECK(err == "--socks5 127.0.0.1:27015 conflicts with --tcp-forward "
               "127.0.0.1:27015");

  TunnelArgs diff_port;
  REQUIRE(parse({"--socks5", "127.0.0.1:27015", "--tcp-forward",
                 spec(27016, "127.0.0.1")},
                &diff_port, &err));
  CHECK(ga::cli::validate_tunnel_args(diff_port, &err));
}

TEST_CASE("tunnel cli: at most 16 tcp-forwards") {
  std::vector<std::string> args;
  for (int i = 0; i < 16; ++i) {
    args.push_back("--tcp-forward");
    args.push_back(std::to_string(10000 + i) +
                   "=203.0.113.10:" + std::to_string(10000 + i));
  }
  TunnelArgs a;
  std::string err;
  REQUIRE(parse(args, &a, &err));
  CHECK(ga::cli::validate_tunnel_args(a, &err));

  args.push_back("--tcp-forward");
  args.push_back("20000=203.0.113.10:20000");
  TunnelArgs b;
  REQUIRE(parse(args, &b, &err));
  CHECK_FALSE(ga::cli::validate_tunnel_args(b, &err));
  CHECK(err == "--tcp-forward can be repeated at most 16 times");
}

TEST_CASE("tunnel cli: server rejects client-only options") {
  // 服务端没有 FEC 配置: 块层参数由客户端在握手里给, 服务端只校验与跟随.
  // 收下再忽略会让"我明明配了 FEC"和"配了没生效"变成同一种症状.
  const char* client_only[] = {"--fec",     "--fec-k",    "--fec-m",
                               "--fec-target", "--crit-gap-ms", "--shard-max",
                               "--interleave", "--fb-ms",  "--critical",
                               "--relay-class", "--socks5", "--udp-forward",
                               "--tcp-forward", "--peer",     "--local-port"};
  for (const char* name : client_only) {
    std::vector<char*> argv;
    std::string a0 = name;
    std::string a1 = "1";
    argv.push_back(const_cast<char*>(a0.c_str()));
    argv.push_back(const_cast<char*>(a1.c_str()));
    TunnelArgs out;
    std::string err;
    CHECK_FALSE(ga::cli::parse_tunnel_args(
        static_cast<int>(argv.size()), argv.data(), ga::cli::OptScope::kServer,
        &out, &err));
    CHECK(err == std::string(name) + " is a client-side option");
  }
  // 服务端专用参数在客户端侧同样要报错.
  std::vector<char*> argv;
  std::string a0 = "--workers";
  std::string a1 = "2";
  argv.push_back(const_cast<char*>(a0.c_str()));
  argv.push_back(const_cast<char*>(a1.c_str()));
  TunnelArgs out;
  std::string err;
  CHECK_FALSE(ga::cli::parse_tunnel_args(
      static_cast<int>(argv.size()), argv.data(), ga::cli::OptScope::kClient,
      &out, &err));
  CHECK(err == "--workers is a server-side option");
}

TEST_CASE("tunnel cli: empty strings and bad numbers are rejected explicitly") {
  // 空串不能当成"设了一个看起来像值的东西": 每个字符串选项都要有明确错误.
  rejects({"--bind", ""}, "--bind empty value");
  rejects({"--peer", ""}, "--peer empty value");
  rejects({"--cable", ""}, "--cable empty value");
  rejects({"--psk-file", ""}, "--psk-file empty value");
  rejects({"--psk-hex", ""}, "--psk-hex empty value");
  rejects({"--relay-bind4", ""}, "--relay-bind4 empty value");
  rejects({"--relay-bind6", ""}, "--relay-bind6 empty value");
  rejects({"--relay-dns-prefer", ""}, "--relay-dns-prefer empty value");
  rejects({"--dns-servers", ""}, "--dns-servers empty value");
  rejects({"--relay-class", ""}, "--relay-class empty value");
  rejects({"--shard-max", "abc"}, "--shard-max expects an integer, got abc");
  rejects({"--crit-gap-ms", "x"}, "--crit-gap-ms expects an integer, got x");
  rejects({"--fec-target", "abc"}, "--fec-target expects a number, got abc");
  rejects({"--fec-target", "nan"}, "--fec-target expects a number, got nan");

  TunnelArgs a;
  std::string err;
  REQUIRE(parse({"--fec-target", "0.25"}, &a, &err));
  CHECK(a.fec_target_pct == 0.25);
}

TEST_CASE("tunnel cli: fec-target range and err-free overloads") {
  TunnelArgs a;
  std::string err;
  a.fec = true;
  a.fec_target_pct = 0.0;
  CHECK_FALSE(ga::cli::validate_tunnel_args(a, &err));
  CHECK(err == "--fec-target must be in 0.0001..1 percent (0.1 = 0.1%)");
  a.fec_target_pct = 1.1;
  CHECK_FALSE(ga::cli::validate_tunnel_args(a, &err));
  CHECK(err == "--fec-target must be in 0.0001..1 percent (0.1 = 0.1%)");
  a.fec_target_pct = 0.1;
  CHECK(ga::cli::validate_tunnel_args(a, &err));

  // 不带 err 的两个重载只负责打印; 失败也必须返回 false.
  std::vector<std::string> args = {"--count", "abc"};
  std::vector<char*> ptrs;
  for (auto& s : args) {
    ptrs.push_back(s.data());
  }
  TunnelArgs bad;
  CHECK_FALSE(ga::cli::parse_tunnel_args(static_cast<int>(ptrs.size()),
                                         ptrs.data(), ga::cli::OptScope::kBoth,
                                         &bad));
  TunnelArgs invalid;
  invalid.count = 0;
  CHECK_FALSE(ga::cli::validate_tunnel_args(invalid));
}

TEST_CASE("tunnel cli: watch-socket 路径校验与 log-ms 范围") {
  rejects({"--watch-socket", ""}, "--watch-socket needs a path");
  rejects({"--watch-socket", std::string(108, 'x')},
          "--watch-socket path must be at most 107 bytes");
  TunnelArgs ok;
  std::string err;
  const std::string longest(107, 'x');
  REQUIRE(parse({"--watch-socket", longest}, &ok, &err));
  CHECK(ok.watch_socket == longest);

  TunnelArgs a;
  a.log_ms = 99;
  CHECK_FALSE(ga::cli::validate_tunnel_args(a, &err));
  CHECK(err == "--log-ms must be in 100..60000");
  a.log_ms = 60001;
  CHECK_FALSE(ga::cli::validate_tunnel_args(a, &err));
  CHECK(err == "--log-ms must be in 100..60000");
  a.log_ms = 10000;
  CHECK(ga::cli::validate_tunnel_args(a, &err));

  // socks5 与 tcp-forward 同端口且任一方是通配地址时也要报冲突.
  auto spec = [](int port, const std::string& bind) {
    return bind + ":" + std::to_string(port) +
           "=203.0.113.10:" + std::to_string(port);
  };
  TunnelArgs wild_socks;
  REQUIRE(parse({"--socks5", "0.0.0.0:27015", "--tcp-forward",
                 spec(27015, "127.0.0.1")},
                &wild_socks, &err));
  CHECK_FALSE(ga::cli::validate_tunnel_args(wild_socks, &err));
  CHECK(err.find("conflicts with --tcp-forward") != std::string::npos);

  TunnelArgs wild_fwd;
  REQUIRE(parse({"--socks5", "127.0.0.1:27015", "--tcp-forward",
                 spec(27015, "0.0.0.0")},
                &wild_fwd, &err));
  CHECK_FALSE(ga::cli::validate_tunnel_args(wild_fwd, &err));
  CHECK(err.find("conflicts with --tcp-forward") != std::string::npos);
}

TEST_CASE("tunnel cli: help is filtered by role") {
  const std::string srv = ga::cli::tunnel_help(ga::cli::OptScope::kServer);
  const std::string cli = ga::cli::tunnel_help(ga::cli::OptScope::kClient);
  CHECK(srv.find("--fec") == std::string::npos);
  CHECK(srv.find("--crit-gap-ms") == std::string::npos);
  CHECK(srv.find("--relay-class") == std::string::npos);
  CHECK(srv.find("--workers") != std::string::npos);
  CHECK(srv.find("--relay-bind4") != std::string::npos);
  CHECK(srv.find("--relay-bind6") != std::string::npos);
  CHECK(srv.find("--relay-dns-prefer") != std::string::npos);
  CHECK(srv.find("--dns-servers") != std::string::npos);
  CHECK(cli.find("--dns-servers") != std::string::npos);
  CHECK(cli.find("--fec") != std::string::npos);
  CHECK(cli.find("--relay-class") != std::string::npos);
  CHECK(cli.find("--relay-bind4") == std::string::npos);
  CHECK(cli.find("--relay-bind6") == std::string::npos);
  CHECK(cli.find("--relay-dns-prefer") == std::string::npos);
  // --listen / --cable / --sim-loss 两端都有.
  CHECK(srv.find("--listen") != std::string::npos);
  CHECK(cli.find("--sim-loss") != std::string::npos);
}
