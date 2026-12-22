#pragma once

#include <netinet/in.h>
#include <sys/socket.h>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <memory>
#include <span>
#include <string>

namespace ga::net {

// 线缆抽象: 把"发一帧 / 收一帧"从具体 socket 里剥出来.
//
// 为什么需要它: README 里写过一句设计意图 — "线缆迁移的全部实现就是换一个
// socket 传同一块字节, 会话状态机一行都不动". 这句话只有在有一个共同的接口
// 时才成立. UDP 和 fakeTCP 的差别都在这一层之下:
//
// UDP sendto/recvfrom, 每帧自带地址, 无握手, MTU 载荷上限 ~1500.
// fakeTCP raw socket + 最小 TCP 状态机, 地址在三次握手时固定,
// payload 走 PSH|ACK, MTU 载荷上限 1448(IP 20 + TCP 20 + TS 12).
//
// 上层 (crypto 握手, 记录层, 块层, FEEDBACK) 拿到的是同一形状的一串字节,
// 既不知道自己跑在哪根线上, 也不需要为换线改一行.
//
// 两条线不是"双栈竞速": 每个客户端只有一个对端, 一个端口, 同一时刻只用一条.
// 服务端接多客户端不是把状态机拆成 map, 而是每个 worker 各持一根线缆 (见
// main.cpp 的 AcceptGate) — 这是 carrier/ 一行不用改的关键.
// UDP 保留为 loopback 调试对照 (raw socket 在单机上会被内核 RST 掉, 见
// README 的 netns 测试台), fakeTCP 是真线上跑的那条.

enum class CableKind { kUdp, kFakeTcp };

// "没有待办定时器". 绝对时刻 (steady_clock 纳秒) 取不到这个值.
inline constexpr std::int64_t kNoDeadlineNs =
    std::numeric_limits<std::int64_t>::max();

// open() 的结果分类. 为什么不是一个 bool: 调用方必须能区分"这一轮没有对端"
// 与"本地环境坏了"— 前者是空闲 worker 的常态 (回池子等下个 SYN), 后者
// 重试没有意义 (整池退出). 这个分类只能由 cable 层给: 失败原因 (收到 RST,
// 握手超时) 在它之下, 上层无从判断.
//
// 历史教训: 调用方曾用错误文案的字符串匹配来区分两者 (err.find("timed out
// waiting for SYN")), 于是另外三种**对端行为**全被判成致命错误. 文案一改
// 就静默失效, 客户端退出时内核回的 RST 恰好落进握手窗口, 一个 worker 的
// 失败把八个 worker 一起带走 (PITFALLS 第 5 节). 枚举让这种误判在编译期
// 就无处藏身.
enum class OpenStatus {
  kOk = 0,
  kNoPeer,     // 对端行为: 没等到 SYN / 握手超时 / 握手期间被 RST — 重试即可
  kEnvBroken,  // 本地环境: socket / bind / BPF / 权限 / 源地址选择 — 致命
};

// 解析 "--cable udp|faketcp". 失败时 err 写清楚合法的取值.
bool parse_cable(const std::string& text, CableKind* out, std::string* err);
const char* cable_name(CableKind kind);

struct CableConfig {
  CableKind kind = CableKind::kFakeTcp;
  bool server = false;

  // UDP: 监听端口 (client 端忽略, 用 0 让内核挑).
  // fakeTCP: 服务端监听端口 / 客户端对端端口.
  uint16_t port = 4042;
  // fakeTCP client: 本地源端口. 0 = 沿用 port (旧的"两端同端口"行为).
  // 非 0 时 4-tuple 变成 sport≠dport, 这是去掉一条最明显被动指纹的开关.
  uint16_t local_port = 0;
  std::string bind = "0.0.0.0";

  // client 的目标地址. server 从首个 SYN 里学对端地址.
  sockaddr_storage peer{};

  // 建链超时. server 端它也是"等第一个 SYN 多久"; 真机部署若对端内核没配
  // RST 抑制, SYN 会被 RST 掉, 这里就是唯一会说话的地方.
  int handshake_timeout_ms = 30000;

  // server 认领 SYN 发出 SYN|ACK 后, 等三次握手最终 ACK 的超时 (ms).
  // <= 0 时沿用 handshake_timeout_ms; 设短 (如 2000ms) 可防止半开扫描锁死
  // worker.
  int tcp_ack_timeout_ms = 0;

  // 内核按 skb truesize 记账, 1.5KB 的包占 ~3-4KB. 1 MiB 申请 (内核翻倍)
  // 实际只能排几百个包; 高吞吐时主循环一次批量收发就能把队列塞满, 表现为
  // 干净链路上也有 5-10% 帧丢失与重传风暴. 4 MiB 到内核上限, 排队余量够.
  int rcvbuf = 4 << 20;

  // 服务端多连接: 每个 worker 持一根线缆, 同时等 SYN. 收到 SYN 后先问这一关,
  // 返回 false 表示已被别的 worker 认领, 当前 SYN 必须忽略 — 否则两个 worker
  // 会和同一个客户端各建一条会话, 双方的 seq 空间互相打架.
  // 只用于 server; client 侧为空.
  std::function<bool(const sockaddr_storage&)> claim_peer;

  // 服务端在等三次握手完成期间检查是否已被新连接抢占; 返回 true 时立即退出
  // open(), 不再向旧连接重发 SYN|ACK.
  std::function<bool()> should_abort;
};

class Cable {
 public:
  Cable() = default;
  virtual ~Cable() = default;
  Cable(const Cable&) = delete;
  Cable& operator=(const Cable&) = delete;

  // 建底层 socket. UDP 只是 bind; fakeTCP 还要完成三次握手, 期间会阻塞
  // 到 handshake_timeout_ms. 失败时 err 写明原因 (含缺权/被 RST 的提示),
  // 返回值给出分类: kNoPeer 只是这一轮没对端, kEnvBroken 才是致命的.
  virtual OpenStatus open(const CableConfig& cfg, std::string* err) = 0;

  // 发一帧. peer 在 UDP 下是实际目的地址; 在 fakeTCP 下已被握手固定,
  // 传入不同地址会被拒绝 (而不是静默发去别处).
  virtual bool send(std::span<const uint8_t> data, const sockaddr_storage& peer,
                    std::string* err) = 0;

  // 收一帧. 超时返回 -1 且 errno = EAGAIN; 尚未建立时报 ECONNRESET.
  // 已建立连接上的入向 RST 不是错误: 它没有认证, 丢弃后继续等, 链路存活
  // 由上层按"最后一次认证帧"判定. payload 拷贝到 buf, peer 填来源地址.
  virtual ssize_t recv(std::span<uint8_t> buf, sockaddr_storage* peer,
                       int timeout_ms) = 0;

  virtual CableKind kind() const = 0;
  virtual bool established() const = 0;

  // 单帧 payload 上限. 块层用它夹住 shard_max: 超出这个数的片在 fakeTCP 下
  // 会被 emit_data 拒掉, 症状是"片静默消失", 比报错难查得多.
  virtual size_t max_payload() const = 0;

  // ── 事件驱动的接缝 ────────────────────────────────────────────────────────
  //
  // 主循环原先靠一个固定的 recv 超时空转: 中继模式压到 1ms, 因为中继回包在
  // 另一个 socket 上, 只有从 recv 醒来才会被看见. 代价是空闲时每秒上千次
  // 唤醒 (承载会话的 worker 稳态就有几个百分点 CPU). 现在把"会被等的
  // 东西"交给 poll: fd 告诉它什么时候有字节, next_timer_ns 告诉它什么时候
  // 必须回来推进自己的定时器.
  // recv(timeout_ms) 的语义不变; recv(0) 仍然**至少读一次**.
  virtual int fd() const = 0;

  // 线缆内部的下一个定时器到期时刻 (绝对纳秒, steady_clock).
  // 目前只有 fakeTCP 的延迟 ACK 需要它. kNoDeadlineNs = 没有待办.
  virtual std::int64_t next_timer_ns() const = 0;

  // 给人看的一行描述, 启动横幅与面板复用.
  virtual std::string describe() const = 0;

  // 诊断计数 (面板/收尾打印用).
  virtual uint64_t tx_frames() const = 0;
  virtual uint64_t rx_frames() const = 0;

  // 实际进出的 IP 包字节数, 含 IP 与传输层头 (不含链路层).
  // 面板的上行/下行比特率用它算: FEC 副本, ACK, 模拟重传都是独立 IP 包,
  // 所以看到的是真实线速, 不是应用载荷速率.
  virtual uint64_t tx_ip_bytes() const { return 0; }
  virtual uint64_t rx_ip_bytes() const { return 0; }

  // 上层交下来的帧没发出去 (fakeTCP 的 payload 上限, emit_data 返回 0,
  // sendto 失败......). 存在的理由和 rx_truncated 一样: 发送失败以前是**静默**
  // 的 — 调用方多数不看 send() 的返回值, 帧就这么没了, 而"上/下行"计数照涨.
  virtual uint64_t tx_failed() const { return 0; }

  // 线缆以下 (raw socket 层) 的观测点. UDP 侧没有意义, 保持 0.
  // 存在的理由: 面板上"交付帧数不动"可能是三种完全不同的病 — 包没到
  // 网卡, 到了但内核丢 (收包队列满), 到 socket 了但解析失败. 分开计数
  // 才能一眼定位, 否则只能在 cable 层和内核之间猜.
  virtual uint64_t rx_packets() const { return 0; }
  virtual uint64_t rx_malformed() const { return 0; }
  virtual uint64_t rx_gro_split() const { return 0; }

  // 收到的 datagram 比上层给的缓冲还大. 非零意味着"有人在这条隧道上发
  // 不该出现的巨型帧"— 上层会把整包丢掉 (截断后交给 AEAD 只会伪装成
  // 认证失败, 最难归因的那一类). UDP 线缆实现, raw socket 侧恒为 0.
  virtual uint64_t rx_truncated() const { return 0; }

  // fakeTCP: 喂入本端出方向 (本端→对端) 的实测 pre-FEC 丢包率, 用来决定
  // "多大比例的帧看起来像重传". 只改 seq 标签, 不重发字节; UDP 线缆忽略.
  virtual void set_outbound_loss(double p) { (void)p; }

  // 模拟重传的观测点. tx_retx 是被标成重传的帧数, rx_dups 是收到的不推进
  // 高水位的段数; 两者在无丢包时应当相等, 差值是重传本身也丢了的那部分.
  // 没有这两个数, "开了但没生效"只能靠抓包发现. UDP 侧恒为 0.
  virtual uint64_t tx_retx() const { return 0; }
  virtual uint64_t tx_retx_bytes() const { return 0; }
  virtual uint64_t rx_dups() const { return 0; }
};

std::unique_ptr<Cable> make_cable(CableKind kind);

}  // namespace ga::net
