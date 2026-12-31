#include "net/forward_spec.h"

#include <charconv>
#include <system_error>

#include "net/udp_socket.h"

namespace ga::net {

bool parse_forward_spec(std::string_view spec, ForwardSpec* out) {
  if (out == nullptr) {
    return false;
  }
  const std::size_t eq = spec.find('=');
  if (eq == std::string_view::npos || eq == 0 || eq + 1 >= spec.size()) {
    return false;
  }

  const std::string_view local_text = spec.substr(0, eq);
  std::string_view bind = "127.0.0.1";
  std::string_view port_text = local_text;
  const std::size_t bind_colon = local_text.rfind(':');
  if (bind_colon != std::string_view::npos) {
    bind = local_text.substr(0, bind_colon);
    port_text = local_text.substr(bind_colon + 1);
    // 本地地址里不能再有冒号: 多出来的那个只会被当成另一个分隔符.
    if (bind.empty() || bind.find(':') != std::string_view::npos) {
      return false;
    }
    sockaddr_storage bss{};
    if (!parse_addr(std::string(bind), 0, &bss)) {
      return false;
    }
  }

  std::uint32_t local = 0;
  const auto local_rc = std::from_chars(
      port_text.data(), port_text.data() + port_text.size(), local);
  if (local_rc.ec != std::errc{} ||
      local_rc.ptr != port_text.data() + port_text.size() || local == 0 ||
      local > 65535) {
    return false;
  }

  const std::string target(spec.substr(eq + 1));
  const std::size_t colon = target.rfind(':');
  // 主机部分不能再有冒号: parse_addr 按第一个冒号切, 多出来的那个会被
  // strtol 当成端口尾巴吞掉, 于是 "1.2.3.4:5:6" 会静默发到端口 5.
  if (colon == std::string::npos || colon == 0 || colon + 1 >= target.size() ||
      target.find(':') != colon) {
    return false;
  }
  const char* port_begin = target.data() + colon + 1;
  const char* port_end = target.data() + target.size();
  std::uint32_t port = 0;
  const auto port_rc = std::from_chars(port_begin, port_end, port);
  if (port_rc.ec != std::errc{} || port_rc.ptr != port_end || port == 0 ||
      port > 65535) {
    return false;
  }

  sockaddr_storage ss{};
  if (!parse_addr(target.substr(0, colon), 0, &ss)) {
    return false;
  }
  out->bind.assign(bind);
  out->local_port = static_cast<std::uint16_t>(local);
  out->target = target;
  return true;
}

bool parse_udp_forward_spec(std::string_view spec, UdpForwardSpec* out) {
  return parse_forward_spec(spec, out);
}

bool parse_tcp_forward_spec(std::string_view spec, TcpForwardSpec* out) {
  return parse_forward_spec(spec, out);
}

}  // namespace ga::net
