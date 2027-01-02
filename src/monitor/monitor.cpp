#include "monitor/monitor.h"

#include <cstring>
#include <exception>
#include <nlohmann/json.hpp>

namespace ga::monitor {
namespace {

using json = nlohmann::json;

constexpr const char* kRoleClient = "client";
constexpr const char* kRoleServer = "server";

const char* role_name(std::uint32_t role) {
  if (role == static_cast<std::uint32_t>(Role::kClient)) {
    return kRoleClient;
  }
  if (role == static_cast<std::uint32_t>(Role::kServer)) {
    return kRoleServer;
  }
  return nullptr;
}

bool fail(std::string* err, const std::string& msg) {
  if (err != nullptr) {
    *err = msg;
  }
  return false;
}

std::string header_build_str(const SnapshotHeader& h) {
  std::size_t n = 0;
  while (n < kBuildMax && h.build[n] != '\0') {
    ++n;
  }
  return std::string(h.build, n);
}

void copy_build(const std::string& src, char* dst) {
  const std::size_t n = src.size() < kBuildMax - 1 ? src.size() : kBuildMax - 1;
  std::memcpy(dst, src.data(), n);
  dst[n] = '\0';
}

// 所有 SlotSnapshot 数值字段集中列出, 编解码共用同一张表, 避免漏字段.
#define GA_SLOT_FIELDS(F)     \
  F(seq)                      \
  F(active)                   \
  F(sampled_ns)               \
  F(cable_kind)               \
  F(rx_packets)               \
  F(rx_frames)                \
  F(tx_frames)                \
  F(tx_failed)                \
  F(rx_malformed)             \
  F(rx_gro_split)             \
  F(rx_truncated)             \
  F(tx_ip_bytes)              \
  F(rx_ip_bytes)              \
  F(cable_tx_retx)            \
  F(cable_tx_retx_bytes)      \
  F(cable_rx_dups)            \
  F(tx_mbps)                  \
  F(rx_mbps)                  \
  F(tx_avg_mbps)              \
  F(rx_avg_mbps)              \
  F(rtt_ms)                   \
  F(rtt_10s_ms)               \
  F(closs_pct)                \
  F(rloss_pct)                \
  F(ploss_pct)                \
  F(hbloss_pct)               \
  F(relay_flows)              \
  F(relay_max)                \
  F(relay_up)                 \
  F(relay_down)               \
  F(relay_bad)                \
  F(relay_trunc)              \
  F(relay_unresolved)         \
  F(relay_sendfail)           \
  F(relay_bindfail)           \
  F(relay_expired)            \
  F(relay_evicted)            \
  F(relay_dnsdrop)            \
  F(relay_deliverfail)        \
  F(relay_maps)               \
  F(socks_assoc)              \
  F(socks_conns)              \
  F(socks_rejected)           \
  F(socks_ctlbad)             \
  F(socks_ka_ok)              \
  F(socks_ka_fail)            \
  F(relay_unknown)            \
  F(rx_outer_bad)             \
  F(tx_outer_pad)             \
  F(tcp_forward_maps)         \
  F(tcp_forward_accepted)     \
  F(tcp_forward_acceptfail)   \
  F(tcp_active)               \
  F(tcp_max)                  \
  F(tcp_win)                  \
  F(tcp_bo)                   \
  F(tcp_accepted)             \
  F(tcp_open)                 \
  F(tcp_fail)                 \
  F(tcp_timeout)              \
  F(tcp_connfail)             \
  F(tcp_resfail)              \
  F(tcp_full)                 \
  F(tcp_idle)                 \
  F(tcp_tx)                   \
  F(tcp_rx)                   \
  F(tcp_retx_frames)          \
  F(tcp_retx_bytes)           \
  F(tcp_ack)                  \
  F(tcp_rst_sent)             \
  F(tcp_rst_recv)             \
  F(tcp_unk)                  \
  F(tcp_bad)                  \
  F(tcp_send_fail)            \
  F(tcp_fd_err)               \
  F(tcp_thr)                  \
  F(tcp_fast)                 \
  F(tcp_wlim)                 \
  F(tcp_ka_ok)                \
  F(tcp_ka_fail)              \
  F(link_rate_bps)            \
  F(udp_cap_bps)              \
  F(udp_recent_bps)           \
  F(critical_recent_bps)      \
  F(tcp_recent_bps)           \
  F(stream_demand_bps)        \
  F(tcp_budget_bps)           \
  F(rtt_base_ms)              \
  F(rtt_thr_ms)               \
  F(rtt_jitter_ms)            \
  F(rtt_mdev_ms)              \
  F(rtt_mdev_avg_ms)          \
  F(rtt_long_sigma_ms)        \
  F(floss_pct)                \
  F(floss_scale)              \
  F(link_bo)                  \
  F(paused_ms)                \
  F(cong_ms)                  \
  F(relay_pace_drop_stream)   \
  F(relay_pace_drop_critical) \
  F(tcp_tx_mbps)              \
  F(tcp_rx_mbps)              \
  F(udp_tx_mbps)              \
  F(udp_rx_mbps)              \
  F(rekey_a)                  \
  F(rekey_b)                  \
  F(rekey_c)                  \
  F(fec_enabled)              \
  F(blk_tx)                   \
  F(blk_rx)                   \
  F(pace_mbps)                \
  F(blk_queued)               \
  F(blk_dropped)              \
  F(fec_blocks)               \
  F(fec_shards)               \
  F(fec_fb)                   \
  F(fec_mchg_a)               \
  F(fec_mchg_b)               \
  F(fec_m)                    \
  F(fec_k)                    \
  F(fec_crit_m)               \
  F(fec_crit_m_max)           \
  F(fec_dlv_ok)               \
  F(fec_dlv_blocks)           \
  F(fec_blkmiss_pct)          \
  F(fec_crit_ok)              \
  F(fec_crit_total)           \
  F(fec_hold_ms)              \
  F(fec_gap_ms)               \
  F(fec_loss_pct)             \
  F(fec_amp)                  \
  F(fec_peer_m_stream)        \
  F(fec_peer_m_crit)          \
  F(fec_rx_blocks_ok)         \
  F(fec_rx_blocks_lost)       \
  F(fec_rx_auth_fail)         \
  F(fec_drop_critical)        \
  F(fec_pace_bo)              \
  F(fec_config_clamped)

json slot_to_json(const SlotSnapshot& s) {
  json j = json::object();
#define GA_TO_JSON(name) j[#name] = s.name;
  GA_SLOT_FIELDS(GA_TO_JSON)
#undef GA_TO_JSON
  return j;
}

SlotSnapshot slot_from_json(const json& j) {
  SlotSnapshot s{};
#define GA_FROM_JSON(name) s.name = j.at(#name).get<decltype(s.name)>();
  GA_SLOT_FIELDS(GA_FROM_JSON)
#undef GA_FROM_JSON
  return s;
}

#undef GA_SLOT_FIELDS

}  // namespace

std::string encode_snapshot(const Snapshot& snapshot) {
  if (snapshot.slots.empty() || snapshot.slots.size() > kMaxWorkers) {
    return {};
  }
  const char* role = role_name(snapshot.header.role);
  if (role == nullptr) {
    return {};
  }
  json j = json::object();
  j["magic"] = kMagic;
  j["proto"] = kProtoVersion;
  j["build"] = header_build_str(snapshot.header);
  j["role"] = role;
  j["instance"] = snapshot.header.instance;
  j["pid"] = snapshot.header.pid;
  j["workers"] = static_cast<std::uint32_t>(snapshot.slots.size());
  j["epoch"] = snapshot.header.epoch;
  j["sample_ms"] = snapshot.header.sample_ms;
  j["start_ns"] = snapshot.header.start_ns;
  j["sampled_ns"] = snapshot.header.sampled_ns;
  j["start_wall_ms"] = snapshot.header.start_wall_ms;
  j["sampled_wall_ms"] = snapshot.header.sampled_wall_ms;
  j["cpu_pct"] = snapshot.header.cpu_pct;
  j["cpu_log_avg_pct"] = snapshot.header.cpu_log_avg_pct;
  j["rss_bytes"] = snapshot.header.rss_bytes;
  j["rss_log_avg_bytes"] = snapshot.header.rss_log_avg_bytes;
  j["tcp_enabled"] = snapshot.header.tcp_enabled;
  j["socks5_bind"] = snapshot.header.socks5_bind;
  j["socks5_port"] = snapshot.header.socks5_port;
  j["peer"] = snapshot.header.peer;
  j["listen_port"] = snapshot.header.listen_port;
  json slots = json::array();
  for (const SlotSnapshot& s : snapshot.slots) {
    slots.push_back(slot_to_json(s));
  }
  j["slots"] = std::move(slots);
  std::string out = j.dump();
  if (out.size() + 1 > kMaxSnapshotJsonBytes) {
    return {};
  }
  out.push_back('\n');
  return out;
}

bool decode_snapshot(std::string_view line, Snapshot* out, std::string* err) {
  if (out == nullptr) {
    return fail(err, "decode: null output");
  }
  if (line.empty() || line.size() > kMaxSnapshotJsonBytes) {
    return fail(err, "decode: bad line length");
  }
  try {
    const json j = json::parse(line.begin(), line.end());
    if (!j.is_object()) {
      return fail(err, "decode: not a JSON object");
    }
    static constexpr const char* kHeaderFields[] = {"build",
                                                    "instance",
                                                    "pid",
                                                    "epoch",
                                                    "sample_ms",
                                                    "start_ns",
                                                    "sampled_ns",
                                                    "start_wall_ms",
                                                    "sampled_wall_ms",
                                                    "cpu_pct",
                                                    "cpu_log_avg_pct",
                                                    "rss_bytes",
                                                    "rss_log_avg_bytes",
                                                    "tcp_enabled",
                                                    "socks5_bind",
                                                    "socks5_port",
                                                    "peer",
                                                    "listen_port"};
    for (const char* key : kHeaderFields) {
      if (!j.contains(key)) {
        return fail(err, std::string("decode: missing header field ") + key);
      }
    }
    const auto magic_it = j.find("magic");
    if (magic_it == j.end() || !magic_it->is_number_unsigned()) {
      return fail(err, "decode: missing magic");
    }
    if (magic_it->get<std::uint32_t>() != kMagic) {
      return fail(err, "decode: bad magic");
    }
    const auto proto_it = j.find("proto");
    if (proto_it == j.end() || !proto_it->is_number_unsigned()) {
      return fail(err, "decode: missing proto");
    }
    if (proto_it->get<std::uint32_t>() != kProtoVersion) {
      return fail(err, "decode: protocol version mismatch");
    }
    SnapshotHeader hdr{};
    hdr.magic = kMagic;
    hdr.proto = kProtoVersion;
    const auto role_it = j.find("role");
    if (role_it == j.end() || !role_it->is_string()) {
      return fail(err, "decode: bad role");
    }
    const std::string role = role_it->get<std::string>();
    if (role == kRoleClient) {
      hdr.role = static_cast<std::uint32_t>(Role::kClient);
    } else if (role == kRoleServer) {
      hdr.role = static_cast<std::uint32_t>(Role::kServer);
    } else {
      return fail(err, "decode: bad role");
    }
    const auto workers_it = j.find("workers");
    if (workers_it == j.end() || !workers_it->is_number_unsigned()) {
      return fail(err, "decode: bad worker count");
    }
    const std::uint64_t workers = workers_it->get<std::uint64_t>();
    if (workers == 0 || workers > kMaxWorkers) {
      return fail(err, "decode: bad worker count");
    }
    const auto slots_it = j.find("slots");
    if (slots_it == j.end() || !slots_it->is_array() ||
        slots_it->size() != workers) {
      return fail(err, "decode: payload size mismatch");
    }
    const std::string build = j.value("build", std::string(""));
    if (build.size() >= kBuildMax) {
      return fail(err, "decode: build id too long");
    }
    copy_build(build, hdr.build);
    hdr.instance = j.value("instance", std::string(""));
    hdr.pid = j.value("pid", std::int32_t{0});
    hdr.epoch = j.value("epoch", std::uint32_t{0});
    hdr.sample_ms = j.value("sample_ms", std::uint32_t{0});
    hdr.start_ns = j.value("start_ns", std::int64_t{0});
    hdr.sampled_ns = j.value("sampled_ns", std::int64_t{0});
    hdr.start_wall_ms = j.value("start_wall_ms", std::int64_t{0});
    hdr.sampled_wall_ms = j.value("sampled_wall_ms", std::int64_t{0});
    hdr.cpu_pct = j.value("cpu_pct", -1.0);
    hdr.cpu_log_avg_pct = j.value("cpu_log_avg_pct", -1.0);
    hdr.rss_bytes = j.value("rss_bytes", std::uint64_t{0});
    hdr.rss_log_avg_bytes = j.value("rss_log_avg_bytes", std::uint64_t{0});
    hdr.tcp_enabled = j.value("tcp_enabled", std::uint32_t{0});
    hdr.socks5_bind = j.value("socks5_bind", std::string(""));
    hdr.socks5_port = j.value("socks5_port", std::uint32_t{0});
    hdr.peer = j.value("peer", std::string(""));
    hdr.listen_port = j.value("listen_port", std::uint32_t{0});
    hdr.workers = static_cast<std::uint32_t>(workers);

    std::vector<SlotSnapshot> slots;
    slots.reserve(static_cast<std::size_t>(workers));
    for (const json& slot_json : *slots_it) {
      if (!slot_json.is_object()) {
        return fail(err, "decode: slot is not an object");
      }
      slots.push_back(slot_from_json(slot_json));
    }
    out->header = std::move(hdr);
    out->slots = std::move(slots);
    return true;
  } catch (const std::exception& e) {
    return fail(err, std::string("decode: ") + e.what());
  }
}

bool check_snapshot_version(const SnapshotHeader& header,
                            const char* local_build, std::string* err) {
  if (header.magic != kMagic) {
    return fail(err, "bad monitor magic");
  }
  const std::string daemon_build = header_build_str(header);
  const std::string local = local_build != nullptr ? local_build : "";
  const bool proto_ok = header.proto == kProtoVersion;
  const bool build_ok = local_build == nullptr || daemon_build == local;
  if (!proto_ok || !build_ok) {
    std::string msg;
    if (!proto_ok) {
      msg = "protocol mismatch: daemon proto " + std::to_string(header.proto) +
            ", local proto " + std::to_string(kProtoVersion);
    }
    if (!build_ok) {
      if (!msg.empty()) {
        msg += "; ";
      }
      msg += "build mismatch: daemon build " + daemon_build + ", local build " +
             (local_build != nullptr ? local : "?");
    }
    return fail(err, msg);
  }
  return true;
}

}  // namespace ga::monitor
