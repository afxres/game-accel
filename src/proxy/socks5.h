#pragma once

#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <span>
#include <string>
#include <vector>

// SOCKS5(RFC 1928) 的控制面: UDP ASSOCIATE 与 (可选的) TCP CONNECT.
//
// UDP 数据走现有信封; CONNECT 由接管回调交给独立的可靠流模块, 控制连接本身
// 在握手完成后也会移交出去. 没有回调时 CONNECT 仍明确回 0x07.
namespace ga::proxy {

inline constexpr std::uint8_t kSocksVersion = 0x05;
inline constexpr std::uint8_t kMethodNoAuth = 0x00;
inline constexpr std::uint8_t kMethodNoneAcceptable = 0xFF;

inline constexpr std::uint8_t kCmdConnect = 0x01;
inline constexpr std::uint8_t kCmdUdpAssociate = 0x03;

inline constexpr std::uint8_t kAtypIpv4 = 0x01;
inline constexpr std::uint8_t kAtypDomain = 0x03;
inline constexpr std::uint8_t kAtypIpv6 = 0x04;

inline constexpr std::uint8_t kRepSuccess = 0x00;
inline constexpr std::uint8_t kRepGeneralFailure = 0x01;
inline constexpr std::uint8_t kRepConnectionNotAllowed = 0x02;
inline constexpr std::uint8_t kRepNetworkUnreachable = 0x03;
inline constexpr std::uint8_t kRepHostUnreachable = 0x04;
inline constexpr std::uint8_t kRepConnectionRefused = 0x05;
inline constexpr std::uint8_t kRepTtlExpired = 0x06;
inline constexpr std::uint8_t kRepCmdNotSupported = 0x07;
inline constexpr std::uint8_t kRepAtypNotSupported = 0x08;

// 写一条完整 SOCKS5 应答 (BND=0.0.0.0:0). 本地控制/TCP 连接是非阻塞的,
// 10 字节写通常一次完成; 失败返回 false, 调用方负责关闭 fd.
bool send_socks5_reply(int fd, std::uint8_t rep);

// ── 隧道载荷信封 ────────────────────────────────────────────────────────────
//
// atyp(1) | addr | port(2, 大端) | data
//
// 这就是 RFC 1928 §7 的 UDP 请求头**去掉 RSV(2) 与 FRAG(1)**. 三个恒为零的
// 字节没有任何理由占这条链路的带宽: 100 字节的游戏包上那是 3%, 而 FEC 那边
// 为了省几字节片头做了一整套权衡.
//
// 复用它而不是自造一套的真正理由不是省字节, 是**只有一个格式**: 本机这一段按
// RFC 解析, 隧道里那一段只是少了前缀, 两侧共用同一个解析器. 自造格式必然会多
// 出一处"两个表示之间互相翻译"的代码, 而那种代码的错误形态是静默的 — 翻译
// 错的地址只会把包发去一个不存在的地方, 谁都不会报错.

// 解析结果一律指向输入缓冲, 不拷贝. data 是地址字段之后的全部剩余字节.
struct Envelope {
  std::uint8_t atyp = 0;
  // 不含 atyp: IPv4 为 4 字节, IPv6 为 16 字节, 域名 为 1+len 字节 (长度字节
  // 在前, 与 RFC 一致 — 这个格式是自定长的, 所以长度字节必须留在里面).
  std::span<const std::uint8_t> addr;
  std::uint16_t port = 0;  // 主机序
  std::span<const std::uint8_t> data;
};

// ── 多会话: 流 ID 前缀 ──────────────────────────────────────────────────────
//
// 线上载荷 = flow_id (4B 大端) | atyp | addr | port | data
//
// 多个本机游戏进程共用同一个 BND 端口, 同一条隧道, 同一个 SOCKS5 控制监听.
// 客户端按"本地 UDP 源地址"分配 flow id, 服务端回包原样带回. 对外部观察者
// 线上仍然只有一个五元组, 一条 fakeTCP 会话 — 多路复用全在载荷里.
// flow_id 的最高位是"静态映射"标记, 见下面的 kFlowIdPinned.
//
// 0 保留给"没有流": 收到就是畸形. 这样一张表就能用 0 表示空槽, 不必再带
// 一个额外的 bool.
inline constexpr std::size_t kFlowIdSize = 4;

// 最高位是"静态映射"标记: 客户端给 `--udp-forward` 的流打上它, 服务端据此
// 让这条流不参与 LRU 淘汰 — 淘汰等于让游戏服看到全新的源端口, 而客户端
// 那条流还钉在原位. 流 ID 从 1 递增, 流表上限 64, 最高位永远空着, 所以标记
// 不占额外字节, 线上仍是 4 字节大端.
//
// 两端必须同版本升级 (见 AGENTS.md): 标记位不是兼容层, 旧二进制不认它是
// 预期结果, 不为它写回退分支.
inline constexpr std::uint32_t kFlowIdPinned = 0x80000000u;
inline constexpr std::uint32_t kFlowIdBaseMask = 0x7fffffffu;

// 去掉标记后的流 ID 才是流表的键, 也是回程要写回的 ID.
inline constexpr std::uint32_t flow_id_base(std::uint32_t id) {
  return id & kFlowIdBaseMask;
}
inline constexpr bool flow_id_is_pinned(std::uint32_t id) {
  return (id & kFlowIdPinned) != 0;
}

// 流表上限 (64) 不属于线上格式, 放在 main.cpp 的 relay 一侧: 两端各自淘汰,
// 但格式本身对上限无感 — 把它写在这里会诱使别人以为它是协议常量.

struct FlowEnvelope {
  std::uint32_t flow_id = 0;
  Envelope env;
};

// 给一个**已经是信封形状**(atyp|addr|port|data) 的缓冲加 4 字节前缀.
// 单独暴露它是为了让客户端不必把域名重新编码成 sockaddr — 那会把"出口侧
// 解析"这条语义悄悄改掉.
void write_flow_prefix(std::uint32_t flow_id,
                       std::span<const std::uint8_t> envelope,
                       std::vector<std::uint8_t>* out);

// 完整写法: flow_id + write_envelope 的结果. 服务端从这里构造回程包.
bool write_flow_envelope(std::uint32_t flow_id, const sockaddr_storage& dst,
                         std::span<const std::uint8_t> data,
                         std::vector<std::uint8_t>* out);

// flow_id==0, 长度不足, 内层信封非法一律拒绝.
bool parse_flow_envelope(std::span<const std::uint8_t> in, FlowEnvelope* out);

// 畸形 (长度不足, ATYP 未知) 返回 false. 线上畸形包是常态, 调用方一律静默丢:
// 区别在于计数, 不在处置.
bool parse_envelope(std::span<const std::uint8_t> in, Envelope* out);

// 按 RFC 1928 §7 写一条完整的 UDP 请求:
// RSV(2)=0 | FRAG(1)=0 | atyp | addr | port | data
// 返回 false 表示地址族不受支持.
bool write_udp_request(const sockaddr_storage& dst,
                       std::span<const std::uint8_t> data,
                       std::vector<std::uint8_t>* out);

// 只写 atyp | addr | port — 隧道信封就是形状.
//
// 之所以单独暴露一个"少了三个字节"的版本, 而不是让调用方写全再擦掉:
// 那个擦除操作必须发生在最外层 (UDP 请求头是前缀), 一旦有人在内层调用,
// 前三个字节就会变成数据被发出去. 分开两个函数名, 调用点就不可能搞错.
bool write_envelope(const sockaddr_storage& dst,
                    std::span<const std::uint8_t> data,
                    std::vector<std::uint8_t>* out);

// 剥掉 RSV/FRAG/地址, 得到一个信封视图 (指向 in 内部).
// FRAG != 0 的包按不可处理拒绝: 本项目不实现分片重组, 而"假装支持"比拒绝更糟.
bool strip_udp_request(std::span<const std::uint8_t> in,
                       std::span<const std::uint8_t>* envelope);

// 信封地址 → sockaddr. 域名在这里**不解析**: 解析属于出口侧, 把域名原样带上
// 隧道正是 SOCKS5 的语义 (由代理侧做 DNS), 也是加速器必须保留语义 —
// 在用户本机解析会把 CDN 选到用户附近, 而不是出口附近, 那正好和加速相反.
bool envelope_addr_to_sockaddr(std::uint8_t atyp,
                               std::span<const std::uint8_t> addr,
                               std::uint16_t port, sockaddr_storage* out);

// ATYP=3 的原始字节 (长度字节 + 字符)→ 字符串. 非域名返回空串.
std::string domain_of(std::span<const std::uint8_t> addr);

// 出口侧解析域名. 失败返回 false.
//
// 这是本模块唯一的阻塞调用, 也是唯一的**非自包含**依赖 (NSS). 第一次见到某个
// 域名时会卡住隧道一个 DNS 往返; 缓存命中后不再发生. 把它放在这里而不是散在
// 主循环里, 是为了让这个代价只有一处, 且能被明确写进文档.
bool resolve_domain(const std::string& host, std::uint16_t port,
                    sockaddr_storage* out);

// ── SOCKS5 控制连接 ─────────────────────────────────────────────────────────
//
// 非阻塞状态机, 由隧道主循环驱动. 开线程在这里是纯亏: 主循环本来每 3ms 转一圈,
// 已经比任何人的手速快两个数量级; 多一个线程就多一处需要加锁的共享状态, 而
// 这里没有任何东西值得为它加锁.
class Socks5Server {
 public:
  // CONNECT 请求移交. target 是 RFC 1928 请求里的 ATYP|ADDR|PORT (与隧道信封
  // 同形), fd 所有权同时交给回调; 回调必须负责回 SOCKS5 应答或关闭 fd.
  struct ConnectRequest {
    int fd = -1;
    std::vector<std::uint8_t> target;
  };
  using ConnectHandler = std::function<void(ConnectRequest&&)>;

  Socks5Server() = default;
  ~Socks5Server();

  void set_connect_handler(ConnectHandler handler) {
    connect_handler_ = std::move(handler);
  }

  Socks5Server(const Socks5Server&) = delete;
  Socks5Server& operator=(const Socks5Server&) = delete;

  bool listen(std::uint16_t port, const std::string& bind_addr,
              std::string* err);

  // 回给客户端的 BND 地址/端口: 本机 UDP relay 的监听地址.
  //
  // 必须在 listen 之后, 第一个 poll 之前设置. 若客户端拿到 BND 之前就把 UDP
  // 打到了别的地址, 那些包不会被任何 socket 接住 — 症状是"隧道通, 游戏不通".
  void set_relay_endpoint(const sockaddr_storage& ep) { relay_ep_ = ep; }

  // 接受新连接, 推进在途握手, 回收已断开的. 返回本轮**新授权**的关联数.
  int poll(std::int64_t now_ns);

  // 事件驱动主循环用: 监听 fd 与在途控制连接一起追加进 poll 集合.
  // 少一个都会让控制握手多等一整个超时周期 — 这个延迟用户能直接感觉到
  // (游戏连服前的那一下).
  void append_pollfds(std::vector<pollfd>* out) const;

  std::uint16_t port() const { return port_; }
  int associations() const { return assoc_; }  // 当前活着的关联
  std::uint64_t accepted() const { return accepted_; }
  std::uint64_t rejected() const { return rejected_; }

 private:
  struct Conn {
    int fd = -1;
    int state = 0;  // 0 等 greeting / 1 等 request / 2 已授权
    std::vector<std::uint8_t> in;
  };

  // 返回 false 表示这条连接该关了 (协议错, EOF, 写失败).
  bool advance(Conn* c, int* granted);
  void drop(std::size_t idx);

  int listen_fd_ = -1;
  std::uint16_t port_ = 0;
  sockaddr_storage relay_ep_{};
  std::vector<Conn> conns_;
  ConnectHandler connect_handler_;
  int assoc_ = 0;
  std::uint64_t accepted_ = 0;
  std::uint64_t rejected_ = 0;
};

}  // namespace ga::proxy
