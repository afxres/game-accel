#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "net/dns_resolver.h"
#include "net/forward_spec.h"

namespace ga::cli {

// 隧道两端 (tunnel-server / tunnel-client) 共享的参数集合.
struct TunnelArgs {
  uint16_t listen_port = 0;
  // 客户端 fakeTCP 的本地源端口. 0 = 沿用对端端口 (旧行为, sport==dport).
  uint16_t local_port = 0;
  std::string bind = "0.0.0.0";
  std::string peer;
  // 真线默认走 fakeTCP (部署两端都有 root). udp 只在单机 loopback 调试时
  // 用 — raw socket 在同一台机器上会被内核 RST 掉, 那是 netns 测试台存在的
  // 理由, 不是 udp 的优势. 默认选 fakeTCP 而不是 udp, 是为了不让"跑通了"
  // 的 loopback 验收给人一条真线上根本不存在的虚假安全感.
  std::string cable = "faketcp";
  std::string psk_file;
  std::string psk_hex;
  int count = 20;
  int interval_ms = 10;
  int timeout_ms = 10000;
  // idle 判的是"多久没收到认证帧", 不是"没业务": 纯探测/回显直通每秒 PING,
  // 整形/FEC/中继/TCP 模式 PING 提到 10Hz; 这是对端失联的检测窗口.
  int idle_ms = 15000;

  // 业务闲时: 多久没有任何业务帧 (数据 / 分片; PING, PONG, 反馈, rekey 不算)
  // 就结束会话. 0 = 关闭. 与 idle_ms 是两个问题: idle_ms 问"对端还活着吗"
  // (PING 一直刷新, 健康但空载的隧道永不触发), 本项问"这条隧道还有用吗".
  //
  // 默认半小时: 挂机/过场/暂离都比这短, 又比端口清理的 10 分钟长 — 收流时
  // 不会打断一条还在用的流. 客户端到点主动断开, 本地监听原地不动, 等本地
  // 入口再次有包时才重连 (重新解析 --peer, 重新握手, fakeTCP 重建 = 新 ISN);
  // 服务端到点结束会话, worker 回池子等下一个客户端.
  int business_idle_ms = 1800000;

  // 块模式. 不开就是直通: 一个应用包 = 一个记录层帧 = 一个 datagram.
  // 直通只省掉块层/FEC, 中继 UDP 仍走 RecordPacer/SendPacer 与同一份
  // LinkBudget (线缆格式不变), 不会绕过 probe R/UDP cap.
  //
  // 保留直通不是为了兼容, 是为了**对照**. 块路径多出来的那十几毫秒到底是
  // block_delay, 是交织暂存, 还是 recv 循环的粒度, 只有在同一台机器上和
  // 直通模式比才有意义 — 和仿真台比是没有意义的, 仿真台没有内核缓冲.
  bool fec = false;
  int fec_k = 6;
  // **最大**校验片数, 不是当前值. 初始 m=0 (等同直通), 由发送侧控制环按
  // 丢包逐级加副本, 上限就是这个数. 写成"固定 m"会让低丢包链路白白付冗余.
  int fec_m = 3;
  int shard_max = 1200;
  // 交织上限 1..8. 1 = 关闭; >1 时实际深度在 1..min(上限, 3) 内按成簇
  // 观测和当前速率/队列准入自适应, 干净链路保持 d=1.
  int interleave = 1;
  // 目标残损失效率, 百分比 (0.8 = 0.8%). 它决定控制环的阈值表, 而不是
  // "现在发几份": 发几份由实测丢包决定. 0.8% 约等于 120/128 tick 下每秒最多
  // 丢一帧; 两端各自按这个目标控制本方向残损.
  double fec_target_pct = 0.8;
  // 关键类相邻校验片的发送间隔 (毫秒). 0 = 一起发; 1 = m=3 时 3 份校验片
  // 依次晚 1/2/3ms 上线, 用少量恢复延迟换突发丢包下更高的交付率.
  int crit_gap_ms = 1;
  // 把探测包标成关键类 (k=1, 副本数由控制环在协商上限内自适应, 最多 4 份).
  // 默认走连续流块编码, 好让控制环有东西可调;
  // 两种形状在面板上可以直接对照开销和延迟.
  bool critical = false;
  // 反馈周期与采样周期. 反馈是控制环的采样, 但控制器本身 1s 才决策一次:
  // 40ms 是过采样, 空载时 25 次/秒的反馈加上 fakeTCP 纯 ACK 会把 pps 推到
  // 45 左右. 200ms 仍能在每次 1s 决策前攒到 5 份样本. 采样/watch 快照周期是
  // min(stats_ms, log_ms); journald 周期面板由 log_ms 控制.
  int fb_ms = 200;
  int stats_ms = 2000;
  // 周期面板日志间隔 (毫秒). 日志里的平均值 (rtt/丢包/up/down) 都按这个
  // 窗口统计; 连接建立/断开/rekey 等事件日志不受影响, 仍然实时输出.
  // 实时观察用 ga-observer Web 面板.
  int log_ms = 10000;
  // 本地监控 Unix socket; 空 = 不开启. 只读 JSON 快照供 ga-observer /
  // `ga watch --once` 连接, 不参与数据面. 部署由 run.sh 按 role/profile
  // 传入唯一路径.
  std::string watch_socket;

  // 无缝 rekey 的周期 (毫秒). 0 = 关闭.
  //
  // 密钥不该在一条长连接上活一辈子. 10 分钟是"会话寿命"与"改密钥的风险次数"
  // 之间的折中: 一天 8 小时也只有 48 次切换, 而每次切换都不中断一条流.
  // 小于 1000 没有意义 — 握手本身的 RTT 抖动就在这个量级, 会变成"一直在
  // rekey, 从没稳态过".
  int rekey_ms = 600000;

  // UDP 流表上限 (两端各自限制). 超过后所有流 (包括静态映射) 一起按 LRU
  // 淘汰; 与 TCP 的 --tcp-max-streams 各自独立.
  int udp_max_flows = 96;
  // 中继流的空闲回收 (两端各扫自己那张表). LRU 只在表满时挤掉旧流, 没有
  // 新流进来时出口 socket 会一直挂在 --relay-bind4 (默认 0.0.0.0) 上, 游戏退出
  // 后也无人回收 — 那个随机端口就一直对全网可写. 10 分钟是按"挂机/过场几分钟
  // 不出包是常态"放宽后的值; 代价是静默超过它的流会被重建, 游戏服看到的是新
  // 源端口, 所以它只能当清理, 不能当安全边界.
  int flow_ttl_ms = 600000;
  // 只在**本进程出方向**按概率丢片, 用来在 loopback 上验收 FEC 与控制闭环.
  // 不改防火墙, 不动内核, 不发一个字节到公网: 丢的是即将交给 send() 的
  // 本地 vector. 反馈帧不参与 (累计计数器本来对丢反馈免疫, 让它也丢只是
  // 给演示多塞一个变量).
  double sim_loss = 0.0;

  // fakeTCP 的模拟重传: 按实测丢包率把一部分新帧标上旧 seq, 让观察者看到
  // "重传". 只影响外观, 不重发字节; 默认开, --no-retx 关掉 (对照用).
  bool retx_sim = true;

  // ── 阶段 5: 出口中继 / 本地 SOCKS5 ────────────────────────────────────────

  // 服务端: 把隧道载荷当 SOCKS5 UDP 信封解, 发往真实目标, 把回复带回来.
  // 关掉时保持原来的 echo 行为 (那是各阶段的验收台, 不能因为加了中继就没了).
  bool relay = false;
  std::string relay_bind4 = "0.0.0.0";
  // 出口 IPv6 socket 的非回环绑定地址; 回环目标固定绑 ::1.
  std::string relay_bind6 = "::";
  // 出口侧域名解析族偏好: v4 (默认) 优先 A, 无 A 回退 AAAA; v6 反之.
  std::string relay_dns_prefer = "v4";
  // 两端共用的上游 DNS 服务器列表. 未指定时只查这两个, 不读系统配置.
  std::string dns_servers = ga::net::kDefaultDnsServers;

  // 服务端 worker 数 = 同时服务的客户端数. 每个 worker 一根线缆一条会话,
  // 服务完一个客户端后回去继续等 SYN, 不是一次性线程.
  int workers = 8;

  // 中继流量的块策略. critical = k=1 + 副本, stream = 攒块编码; adaptive 按
  // 实测包间隔/丢包率自动选 (默认). 后两者只在对照/回滚时显式指定.
  std::string relay_class = "adaptive";

  // 客户端: 本地 SOCKS5 控制监听. 返回 UDP relay 与 (开启 --tcp 时) 同一端口
  // 上的 TCP CONNECT 入口.
  uint16_t socks5_port = 0;
  std::string socks5_bind = "127.0.0.1";

  // TCP 流代理 (两端都要开; 服务端还需 --relay). 帧走记录层, 不经过 FEC.
  bool tcp = false;
  // 每会话并发 TCP 流上限. 默认 96; 16 太少, 浏览器/启动器会同时开几十条.
  int tcp_max_streams = 96;
  // 连续无数据多久后回收 (毫秒, 0 = 关闭). 超过阈值后由定时扫描回收 (双向
  // RST 并释放 fd); 表满准入前也会先清扫超时流, 仍满则显式拒绝新 CONNECT,
  // 不静默挤掉活跃连接.
  int tcp_idle_ms = 1200000;
  // 每端 TCP 数据发送速率的硬上限 (kbps, 0 = 自动探测). 默认不设静态上限:
  // 与 UDP stream 共用 LinkBudget 探测速率 (4 Mbps 起, 探测地板 256 kbps,
  // TCP 预算地板 64 kbps), 有积压且 RTT 干净才抬速, RTT 越线才退让,
  // 丢包只做温和折扣.
  int tcp_rate_kbps = 0;
  // 路径速率探测的安全上限 (kbps, 0 = 不设上限). UDP stream 与 TCP 流代理
  // 共用同一份 LinkBudget 探测速率, 这是它的封顶; 默认 200000 (200 Mbps).
  int probe_max_kbps = 200000;

  // 客户端: 静态 UDP 端口映射 (可重复). 不经过 SOCKS5, 本地裸 datagram 直接
  // 套上现有信封发到固定目标, 回程剥掉信封再回给本地源地址. 主机/掌机这类
  // 不支持 SOCKS5 的设备靠这个接入; 它和 SOCKS5 入口共用同一条隧道与会话.
  // 每条映射自带本地监听地址, 可以一条给本机, 一条给局域网.
  std::vector<ga::net::UdpForwardSpec> udp_forwards;

  // 客户端: 静态 TCP 端口映射 (可重复), 格式与 --udp-forward 相同. 每条映射
  // 一个本地 TCP 监听 socket, accept 到的连接交给 TcpStreamManager 当一条
  // 普通流 (流帧走记录层, 不经过 FEC); 服务端需 --relay --tcp, 客户端
  // 自动隐含 --tcp. 不经过 SOCKS5 握手, 因此不往应用连接写任何 SOCKS5 应答.
  std::vector<ga::net::TcpForwardSpec> tcp_forwards;

  // --shard-max 是否被显式指定. 中继模式要按 datagram 尺寸重设默认值,
  // 但不能覆盖用户自己填的那个数 — 那会让"我明明写了 900"变成一句谎话.
  bool shard_max_set = false;
};

// 一条命令行选项的声明.
//
// 解析 (parse_tunnel_args) 与 --help(tunnel_help) 读的是同一张表: 以前这两个
// 地方各写一遍, 加了参数忘记加进另一处不会报错, 只会让 `--help` 悄悄变成谎话.
// 现在名字, 取值, 默认值的展示都只有一个家.
//
// apply 收到 value == nullptr 表示这是不带值的开关 (meta == nullptr). 失败时
// 必须往 *err 写一句能直接定位问题的话, 并且不得留下半改状态.
//
// scope 是这条选项属于哪个进程. 服务端遇到客户端专用参数必须报错, 而不是
// 收下再忽略: 忽略会让"我明明配了 FEC"和"配了但没生效"变成同一种症状, 而
// 两端参数不一致正是这条链路上最难查的一类故障.
enum class OptScope : std::uint8_t {
  kBoth,    // 两端都接受
  kClient,  // 只有客户端
  kServer,  // 只有服务端
};

struct OptDef {
  const char* name;  // "--listen"
  const char* meta;  // "<port>"; nullptr = 开关
  const char* help;  // 一句话说明
  // 默认值从**结构体本身**渲染, 不再在帮助文本里手写一遍: 改了默认值却忘了
  // 改文档的漂移, 在这里是不可能的.
  std::string (*def)(const TunnelArgs&);
  bool (*apply)(TunnelArgs* args, const char* value, std::string* err);
  OptScope scope = OptScope::kBoth;
};

// 仅供单测核对选项表; 生产路径不调用.
std::span<const OptDef> tunnel_options();

// 由上面的表渲染出的选项清单, usage() 直接打印. 传 kBoth 打全量;
// 传角色则滤掉对端专用项 — 每个进程的帮助里不该出现自己用不了的参数.
std::string tunnel_help(OptScope role);
std::string tunnel_help();

// 解析隧道参数. role 决定哪些参数被拒绝 (例如服务端的 --fec).
// 带 err 的重载不打印, 供单测断言原文; 不带 err 的打印到 stderr.
bool parse_tunnel_args(int argc, char** argv, OptScope role, TunnelArgs* out,
                       std::string* err);
bool parse_tunnel_args(int argc, char** argv, OptScope role, TunnelArgs* out);

// 参数校验. 这里**拒绝**而不是夹住 (理由见 cli.cpp).
bool validate_tunnel_args(const TunnelArgs& args, std::string* err);
bool validate_tunnel_args(const TunnelArgs& args);

// --socks5 的取值有两种写法: 裸端口沿用默认的 127.0.0.1, `host:port` 显式
// 指定监听地址. 它们本来就是同一件事的两半, 拆成两个参数只会让人忘记写
// bind — 那种错不报任何错, 只是局域网设备连不上.
//
// 端口要求整串都是数字: strtol 会吞掉尾巴, 把 `1080x` 当成 1080, 监听在
// 一个你以为不是的端口上. 0 也不收, 它在本程序里兼作"没启用 SOCKS5"的哨兵.
bool parse_socks5_spec(const std::string& spec, std::string* bind,
                       uint16_t* port);

}  // namespace ga::cli
