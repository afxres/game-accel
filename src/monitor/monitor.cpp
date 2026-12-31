#include "monitor/monitor.h"

#include <cstring>
#include <limits>

namespace ga::monitor {
namespace {

constexpr std::size_t kPrefix = sizeof(std::uint32_t);

std::uint32_t load_u32(const std::uint8_t* p) {
  std::uint32_t v = 0;
  std::memcpy(&v, p, sizeof(v));
  return v;
}

void store_u32(std::uint8_t* p, std::uint32_t v) {
  std::memcpy(p, &v, sizeof(v));
}

bool fail(std::string* err, const char* msg) {
  if (err != nullptr) {
    *err = msg;
  }
  return false;
}

}  // namespace

std::vector<std::uint8_t> encode_snapshot(const Snapshot& snapshot) {
  SnapshotHeader hdr = snapshot.header;
  hdr.magic = kMagic;
  hdr.proto = kProtoVersion;
  hdr.workers = static_cast<std::uint32_t>(snapshot.slots.size());
  if (snapshot.slots.empty() || snapshot.slots.size() > kMaxWorkers) {
    return {};
  }
  static_assert(sizeof(SnapshotHeader) + kMaxWorkers * sizeof(SlotSnapshot) <=
                std::numeric_limits<std::uint32_t>::max());
  const std::size_t payload =
      sizeof(SnapshotHeader) + snapshot.slots.size() * sizeof(SlotSnapshot);
  std::vector<std::uint8_t> out(kPrefix + payload);
  store_u32(out.data(), static_cast<std::uint32_t>(payload));
  std::memcpy(out.data() + kPrefix, &hdr, sizeof(hdr));
  std::memcpy(out.data() + kPrefix + sizeof(hdr), snapshot.slots.data(),
              snapshot.slots.size() * sizeof(SlotSnapshot));
  return out;
}

std::int32_t peek_frame_total(std::span<const std::uint8_t> buf) {
  if (buf.size() < kPrefix) {
    return 0;
  }
  const std::uint32_t payload = load_u32(buf.data());
  if (payload < sizeof(SnapshotHeader) ||
      payload > sizeof(SnapshotHeader) + kMaxWorkers * sizeof(SlotSnapshot)) {
    return -1;
  }
  return static_cast<std::int32_t>(kPrefix + payload);
}

bool decode_snapshot(std::span<const std::uint8_t> wire, Snapshot* out,
                     std::string* err) {
  if (out == nullptr) {
    return fail(err, "decode: null output");
  }
  if (wire.size() < kPrefix + sizeof(SnapshotHeader)) {
    return fail(err, "decode: short frame");
  }
  const std::uint32_t payload = load_u32(wire.data());
  if (wire.size() != kPrefix + payload) {
    return fail(err, "decode: frame length mismatch");
  }
  SnapshotHeader hdr{};
  std::memcpy(&hdr, wire.data() + kPrefix, sizeof(hdr));
  if (hdr.magic != kMagic) {
    return fail(err, "decode: bad magic");
  }
  if (hdr.proto != kProtoVersion) {
    return fail(err, "decode: protocol version mismatch");
  }
  if (hdr.role != static_cast<std::uint32_t>(Role::kClient) &&
      hdr.role != static_cast<std::uint32_t>(Role::kServer)) {
    return fail(err, "decode: bad role");
  }
  if (hdr.workers == 0 || hdr.workers > kMaxWorkers) {
    return fail(err, "decode: bad worker count");
  }
  const std::size_t want =
      sizeof(SnapshotHeader) +
      static_cast<std::size_t>(hdr.workers) * sizeof(SlotSnapshot);
  if (payload != want) {
    return fail(err, "decode: payload size mismatch");
  }
  out->header = hdr;
  out->slots.resize(hdr.workers);
  std::memcpy(out->slots.data(), wire.data() + kPrefix + sizeof(hdr),
              static_cast<std::size_t>(hdr.workers) * sizeof(SlotSnapshot));
  return true;
}

}  // namespace ga::monitor
