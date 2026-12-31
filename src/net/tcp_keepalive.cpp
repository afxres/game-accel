#include "net/tcp_keepalive.h"

#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>

namespace ga::net {

bool enable_tcp_keepalive(int fd) {
  if (fd < 0) {
    return false;
  }
  const int idle = kTcpKeepaliveIdleSec;
  if (::setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof(idle)) != 0) {
    return false;
  }
  const int interval = kTcpKeepaliveIntervalSec;
  if (::setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &interval,
                   sizeof(interval)) != 0) {
    return false;
  }
  const int count = kTcpKeepaliveCount;
  if (::setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &count, sizeof(count)) != 0) {
    return false;
  }
  const int one = 1;
  if (::setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one)) != 0) {
    return false;
  }
  return true;
}

}  // namespace ga::net
