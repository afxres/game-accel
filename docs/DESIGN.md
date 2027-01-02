# 设计说明: 为什么长成这样

每条都是"结论 → 理由 → 代价 / 被否决的方案", 关键取舍附实测数字. 想推翻任何一条, 先确认你能接受它的代价.
**想知道"怎么用/怎么部署"看根目录 `README.md`; "出问题怎么查"看 `PITFALLS.md`; "还没做什么"看 `ISSUES.md`.**

## 接手三步

1. `./build/ga selftest` — 末尾必须是 `selftest: 0 failure(s)` (构建见 `docs/OPERATIONS.md` 的"构建与测试"一节).
2. `sudo scripts/netns-lab.sh up` 起测试台, 跑一轮双端 echo — 确认环境是活的 (见 `docs/OPERATIONS.md`).
3. 读本文第 0 节的硬约束, 再动代码.

## 0. 硬约束 (这些是刻意约定, 不是遗漏)

1. **`src/carrier/` 只做 TCP 线缆必需的事, 功能类改动一律不进**. 线缆抽象之后的所有功能
   (中继, 多会话, 多客户端) 都实现在载荷层或服务端调度层; 历史上两次"想改传输层"的冲动
   (线缆迁移, 单 socket 分多路) 都被更好的载荷/调度方案替代了. 安全基线例外: 校验和准入,
   握手期 RST 的 seq/ack 校验, 接收窗口上限, ISN 的密钥 PRF 都在 TCP 头/状态机内部 — 载荷层
   看不到 TCP 头与 seq, 也管不到内核 RST, 只能改 `carrier/` 与 `net/cable.*` (见第 6 节
   `fakeTCP 载体加固`).
2. **配置文件永不 `source`** (`AGENTS.md` 的"代码纪律"一节): 给 conf 加一行不该等于给代码执行权.
3. **只在本地提交, 推送要用户明确同意** (`AGENTS.md` 的"提交纪律"一节).
4. **`ga` 的外部依赖只有 OpenSSL 的 `libcrypto`, c-ares (`libcares`) 和 `nlohmann/json`** (header-only, 只做本地监控快照 JSON 与 ga-tui 观察者数据解析; `AGENTS.md` 的"代码纪律"一节): 不要引 `libssl`, 不要引其它第三方网络/异步库.
5. **文档不写易漂移的数字** (`AGENTS.md` 的"文档纪律"一节): 引用代码用符号名, `scripts/check-docs.sh` 会拦.

## 1. 分层与边界

文件级清单见本节末尾的"文件清单"; 这一节只记每层为什么这样切.

`metrics/loss_monitor` 刻意不持有 socket, 不看包内容: 它只吃事件 (到片 / 结算块 / 记账字节),
出统计与控制决策. 所以 FEC 层还没写就能先验收控制环, 也便于单测.

`udp_socket` 刻意只持有 fd, 不做缓冲, 不做协议状态 — 上面接记录层, 将来接 raw socket 时这层不用改.

`crypto/` 只认"一块不透明的字节块", 它不知道 UDP, 不知道 fakeTCP, 不知道 FEC. 换线缆的全部实现
就是换一个 socket 传同一块字节, 会话状态机一行都不动 — `net/cable.*` 把这件事做成了两个同形实现:
`UdpCable` 只透传, `FakeTcpCable` 把三次握手封装在线缆层, 用非阻塞的
`begin_open`/`step_open` 状态机推进. `carrier/` 因此一行没改.

`tcp_state` 只做三件事: 三次握手 (含 MSS/Window Scale/SACK/Timestamps), seq/ack 双向推进,
把载荷包进 PSH|ACK 段.
**不做**重发内容, 重排, 流控, 拥塞控制 — 那些在记录层之上由 FEC 与本项目自己的策略决定, 再实现
一遍就是双层可靠传输, 正是 TCP meltdown 的形状. 丢一个伪 TCP 段就是丢了, 交付与否由上层决定.

但"不做重传"不等于"seq/ack 可以随便糊". 两种形状纯为观察者存在, 与可靠性无关:

- **ACK 取高水位, 不取连续水位.** 段丢了就是丢了, 等一个永远不会到的字节会把 ack 永久冻在洞口,
  而 seq 继续涨 — 这条链路上最反常的形状, 没有真栈会这样. 高水位 ACK 直接跳过洞, 代价是
  "确认了没看见的字节", 只有同时抓双向且按字节重组的观察者才看得出来; 载荷交付从来不看 seq
  (见 `FakeTcpCable::recv`), 乱序与去重本来就在 FEC.
- **一部分新载荷被贴上旧 seq.** `peer_ack_` 之前永远有在途字节, 把下一帧的标签贴在那里, 观察者
  就看到了一次"重传". 比例取 PING/PONG 对账出的底层数据帧丢包率的一半 (`set_outbound_loss`,
  累积成 credit, 一帧一扣); 台架 10% 双向丢包下实测 retx/tx 约 4.5%~8%, FEC 开关都一样.
  不重发任何字节, `snd_nxt_` 不回退, 交付完全不受影响.
  标签位置必须留在 `snd_nxt_` 之内: 在途量不足一帧时不贴, 否则接收侧高水位会反超 `snd_nxt_`,
  之后所有正常帧都落在 ack 后面.

代价与已知风险:
- 同一 seq 下出现不同字节, 比"不贴标签"多一条内容比对指纹; 只读 TCP 头的看不出来.
- ack 跳过洞, 只有有状态的全量观察者能识破. 这是刻意接受的取舍: ack 冻结是每个单包设备都能
  看出, 且持续几分钟的异常, ack 跳洞需要完整重组才成立.
- 丢包率 p 来自 PING/PONG 带回的对端 `rx_frames` 与本端 `tx_frames` 对账:
  `p = 1 - Δrx_peer / Δtx_self` (与 `floss` 共用样本窗口, 字段口径见 `web/glossary.json` 的 `floss_pct` 词条).
  样本不足时保持 0; 此处 p 超过 50% 按 50% 封顶. 真正贴标签的比例
  是 p 的一半 (`kRetxScale`): 目标只是让观察者看到重传形状, 不复刻真 TCP 的 1:1 重传;
  减半后 seq 前进更平滑, 中高丢包下也不会让面板看起来像在刷重传. 高水位 ACK 始终生效.
- 面板 `retx/retxB` 是本端被贴标签的帧, `dup` 是对端收到的不推进高水位的段. `dup` 里同时有
  重传标签和多副本/高抖动链路上的乱序 (4 副本互相超车), 只能看同量级, 不能当丢包计数.
  `--no-retx` 只关贴标签.

真机 2×2 交叉验证 (同机双实例, 两条路径并发; 每档 60~100 pps, 包长 180~1200 B):
高抖动链路开 FEC 时业务回程 ≥99.8%; 同链路关 FEC 后按 `(1-p)^2` 降到 ~99%;
干净链路不论 FEC 开关业务 100%. 四个格子都没有 ACK 冻结或进程退出;
`dup` 的放大全部能用多副本/路径乱序解释.
晚高峰 (ICMP 21.7%) 复测: 承载层 pre-FEC `rloss` 只有 12%~16%, 业务回程 99.2%~99.5%;
关 FEC 后 72.7%~74.8%, 与 `(1-p)^2` (p≈15%) 吻合. 10% 双向丢包台架: FEC 开/关两种配置
都出现 retx/dup, retx/tx 分别约 4.5%~5% 与 5.6%~8.1%, 约为丢包率的一半.
4 副本对突发丢包仍有相关性, 业务损失 0.5%~0.8%, 高于独立丢包假设下的 p^4. ICMP 丢包率明显高于
fakeTCP shard 丢包率, 高峰期限速/降级主要打在 ICMP 上; 判断重传比例应以 PING/PONG 对账出的
底层数据帧丢失为准, ICMP 会高估.

于是 seq 在**发送时**推进, 不像真 TCP 那样等确认. 真 TCP 要留住 snd_nxt 以便重发; 我们只借用
它的旧值当标签, 不回退它 — 回退会让后续新帧写进对端已收过的序空间.

### 文件清单

```
src/main.cpp                 子命令入口 (参数分派, usage, version 与覆盖率钩子)
src/util/bytes.h             大端编解码原语 (put/get u16/u32/u64), 握手/反馈/流帧/选项共用
src/util/clock.h             单调/墙钟时间换算 (纳秒与毫秒), 主循环/线缆/监控共用
src/util/task.h              最小无栈协程 Task<T>/Task<void> (只给控制面, 不进每包热路径)
src/util/control_loop.*      控制面单线程事件循环: poll 驱动的 fd/定时等待与取消令牌
src/util/log_limit.h         事件日志限频去重 (同类失败每窗口首条 + suppressed 汇总) 与字段转义
src/net/addr.*               IPv4 文本格式化, 路由源地址查询, 回环判定 (IPv4/IPv6)
src/net/udp_socket.*         非阻塞 UDP 封装 (喂字节/吐字节, 不带协议状态)
src/net/tcp_listener.*       非阻塞 TCP 监听/accept 封装 (只持 fd, 供 --tcp-forward 用)
src/net/forward_spec.*       静态 UDP/TCP 端口映射 spec 解析 (同一语法)
src/net/tcp_keepalive.*      真实 TCP 连接的内核 keepalive 参数封装
src/net/flow_table.h         流表的淘汰策略 (LRU 与空闲超时判定; 纯策略, 可单测)
src/net/accept_gate.*        多客户端接入闸门: 按对端认领槽位, 同源 IP 限制未认证并发, 静默槽抢占
src/net/probe_gate.h         rekey 探针的固定窗口配额门 (50ms 窗口内最多 8 次)
src/net/cable.*              线缆抽象: UdpCable (透传)/ FakeTcpCable (非阻塞握手状态机, 收侧自行交付)
src/metrics/loss_monitor.*   观测层: 四个丢包率, 游程聚集度, 倍率控制环 (不依赖网络对象)
src/crypto/keys.*            EVP 原语封装: HKDF-SHA256, ChaCha20-Poly1305, X25519, PSK 编解码
src/crypto/record.*          外层头 seed|masked, 帧格式, nonce 推导, 8192 位重放窗口 (先查后提交)
src/crypto/handshake.*       三帧随机定长握手 (128–255 B), 转录哈希, 四把密钥的派生, 握手状态机
src/crypto/session.*         记录层 (外层头 unwrap, seal/open, 填充帧, 块模式, 统计)
src/crypto/session_set.*     多代会话集 (cur/staged/retired), rekey 提升判据与按代试解
src/fec/gf256.*              GF(2^8) 表, Cauchy 行, 求逆 (纯数学, 无任何依赖)
src/fec/block_codec.*        系统化 (k,m) RS: 编码 / 从任意 k 片重组
src/fec/shard.*              片头 11 字节 (内层校验, 线上被外层掩码覆盖), 块级 AAD, 块号→nonce
src/wire/block_link.*        块层公共配置/统计/配置校验与 BlockSender/BlockReceiver/LayeredSender 接口
src/wire/block_sender.cpp    发送侧攒块 → 加密 → 切片 → 校验 → 交织 → 发, 反馈对账
src/wire/block_receiver.cpp  接收侧槽位, 重组, 交付, 观测结算与反馈
src/wire/critical_parity.cpp 关键类自适应副本控制环 (m 升档/退回判据)
src/wire/layered_sender.cpp  分层发送器 (关键流副本 / 连续流块编码, 共用一条块号序列)
src/wire/feedback.*          84 字节反馈, 按类交换发送与结算边界及分类累计计数
src/wire/send_pacer.*        发送侧整形: 有界优先级队列 + stream 令牌桶 (critical 直发) + RTT 退让
src/wire/record_pacer.*      直通模式中继 UDP 整形: 记录层帧走同一份 SendPacer/LinkBudget
src/wire/flow_density.*      稀疏/密集流节奏判定 (LayeredSender 与 RecordPacer 共用)
src/wire/link_budget.*       路径共享预算: 探测速率, UDP/TCP 分配, 丢包折扣与 TCP 硬上限, `[link]` 快照同源
src/wire/rate_probe.*        速率探测环: 积压且 RTT 干净才抬速, 越线暂停/退让/冷却
src/wire/rtt_threshold.*     RTT 长期分位数包络, 路径漂移检测与阈值计算
src/wire/block_link_internal.h  块层内部共享断言/类型
src/wire/fec_negotiation.*   会话选项: 客户端的 FEC 请求 / 服务端的校验与夹住 / 定长编解码
src/tunnel/probe.*           PING/PONG 探活载荷编解码与发送
src/tunnel/exit_relay.*      出口中继流表 / DNS 缓存 / 目标解析 (一条流一个 UDP socket)
src/net/dns_resolver.*       c-ares 异步 DNS 封装: 上游列表, 超时/重试, --peer 分步解析 (同步封装只给工具/单测)
src/tunnel/link_metrics.*    链路观测窗口: rtt / 丢包率 / 线速与对账
src/tunnel/panels.*          [FEC]/[CABLE]/[link]/[tcp] 周期面板打印
src/tunnel/monitor_slot.*    把运行时计数装进 SlotSnapshot (watch 数据源)
src/tunnel/runtime.*         隧道两端共用: 块层配置翻译, PSK 读取, 丢片模拟, 事件等待, 帧拼接
src/tunnel/server.*          `ga tunnel-server`: worker 池与 serve_one_client
src/tunnel/client.*          `ga tunnel-client`: 握手/重连/本地入口/主循环
src/tools/fec_selftest.*     FEC 层自检项 (`ga selftest` 调用)
src/tools/fec_sim.*          `ga fec-sim` 离线验证台
src/tools/fec_test_util.h    自检与 fec-sim 共用的内存会话对/线上片解析
src/tools/selftest.*         `ga selftest` 纯函数检查 (crypto/carrier/fec/relay/面板格式)
src/tools/raw_diag.*         `ga raw-*` / `ga tcp-*` fakeTCP 诊断命令
src/tools/socks_probe.*      `ga socks-probe probe/echo`
src/tools/stats_sim.*        `ga stats-sim` 离线核算
src/tools/udp_echo.*         `ga udp-echo` loopback 冒烟
src/tools/keygen.*           `ga keygen` PSK 生成
src/tools/cli.*              隧道两端的参数表: 解析、角色过滤 (client/server) 与 `--help` 同源
src/tools/format.*           速率文本自动单位 (Kbps/Mbps), 累计流量单位 (B..PB), 日志与 watch 共用
src/monitor/monitor.*        本地监控快照结构, JSON (NDJSON) 线格式、编解码与严格版本校验
src/monitor/hub.*            进程内槽位快照 hub + 只读 Unix socket 推送线程
src/tools/watch.*            `ga watch --once/--recent-average` 轻量纯文本快照客户端 (交互界面见 `src/observer/tui/*`)
src/tools/watch_conn.*       watch 的连接行读写与发现 (单测用 socketpair 覆盖 framing 错误)
src/observer/observer_main.cpp  ga-observer 入口与参数解析
src/observer/observer.*      ga-observer 主循环: 实例发现、曲线缓存、HTTP/SSE、服务端远端代理
src/observer/observer_util.* 观察者共用纯函数: HTTP 解析, URL/host 解析, 曲线点与历史窗
src/observer/logs.*          日志源: journalctl 子进程 / 本地文件 tail + 环形缓冲
src/observer/remote.*        经本机 SOCKS5 入口访问服务端 observer 的非阻塞 HTTP 状态机
src/observer/tui/*           ga-tui 独立终端前端: observer HTTP/SSE 数据层与四面板渲染
web/*                        只读 Web 前端 (原生 HTML/CSS/JS)
src/proxy/socks5.*           SOCKS5 控制状态机 (UDP ASSOCIATE + CONNECT 移交) + 隧道载荷信封
src/proxy/tcp_protocol.*     TCP 流代理帧编解码与收发窗口/乱序/FIN 纯状态机
src/proxy/tcp_stream.*       TCP 流表: SOCKS CONNECT / 静态 TCP 映射 / 出口目标桥接, 流上限/空闲回收/令牌桶
src/proxy/tcp_stream_internal.h  连接 errno 映射与 poll/getsockopt 检查内部辅助
src/carrier/tcp_header.*     fakeTCP 的 IPv4+TCP 头构造/解析, seq 回绕算术, ISN, 窗口缩放, SYN 选项
src/carrier/tcp_state.*      最小 TCP 状态机 (三次握手 + seq/ack 推进; 无重传, 无流控)
src/carrier/raw_tcp_socket.* raw socket + BPF 过滤 + GRO 拆包
scripts/netns-lab.sh         双 namespace 测试台 (用法见 docs/OPERATIONS.md)
scripts/                     其余为开发脚本: 提交前体检 (check-*.sh)、回归 (regress-*.sh, 共用 regress-lib.sh; 压力/soak 脚本; 全量三档入口 regress-all.sh) 与老发行版构建 (build-trixie.sh / Containerfile.trixie)
                             体检与回归的选跑/断言/root 要求见 AGENTS.md 的"提交前检查"一节与各脚本头部; 构建用法见 docs/OPERATIONS.md
deploy/install.sh            自包含安装: 二进制/配置/PSK/服务单元 (不覆盖已有配置与密钥; --profile 装多实例之一)
deploy/run.sh                读 ga.conf → 装 RST 抑制规则 (nft / iptables) → exec bin/ga; GA_DRY_RUN=1 只打印命令行; 带 profile 时锚到 profiles/<name>/
deploy/nftables.conf         nft 后端的 RST 抑制模板 (__TABLE__ / __PORT__ 由 run.sh 注入)
deploy/ga-server.service     systemd 单元 (ambient capabilities, 不以 root 跑)
deploy/ga-client@.service    客户端单元模板 (systemd 实例名即 profile; 同样不以 root 跑, 关掉启动限流, 多一个低端口能力)
deploy/lib.sh                配置解析与防火墙后端选择 (run.sh / teardown.sh 共用)
deploy/teardown.sh           撤掉 RST 抑制规则; 幂等且永不失败, 由 ExecStopPost 调用
deploy/ga-server.conf.example / ga-client.conf.example  两端配置模板
docs/                        见 README.md 开头的文档表, 各文件用途不在这里重复
```

## 2. 传输层

### 弃用 QUIC, 改自研 PSK 记录层
QUIC 版本 (ngtcp2 + TLS1.3 + DATAGRAM) 已跑通, 之后整段删除 (760 行). 四条理由是结构性的:
1. **FEC 没有干净的插入点**: QUIC 的 AEAD 覆盖包序号, 序号又被 header protection 加密,
   库不告诉你"这个包用了哪个 PN". 丢包时知道 PN N 缺了, 却不知道 N 里装的是什么.
2. **DATAGRAM 明确不分片**(RFC 9221), 把 FEC 埋进去就得自己再做一遍分片+重组.
3. **拥塞控制关不干净**: 隧道里跑游戏包, 重传是毒药. DATAGRAM 不重传, 但丢包仍触发 PTO 探针,
   缩 cwnd, 连续丢包判 persistent congestion.
4. **单端口双线缆撞在 QUIC 盲点上**: QUIC 的 path 里没有 IP protocol, proto 17→6 的切换它看不见.

QUIC 唯一值钱的是"与标准生态互通", 而本项目对端唯一, 客户端自己写 — 不是"用 QUIC 更方便",
而是"用 QUIC 才需要额外做这些缝合工作".

**不引入 TLS 同理**: TLS 的价值链是 X.509 → 名字 → 签发/吊销/有效期 → 生态互操作, 单对端一个都用不上.
替换成 32 字节 PSK + 临时 X25519 + ChaCha20-Poly1305 + 64 位计数器 + 重放窗口 (与 WireGuard 同形状).
**代价**: 没有标准互操作; 前向保密靠握手带临时 DH (已实现).

**帧开销与块摊薄**: 记录帧是 `20 B 外层头 (seed 8 + masked 12, 其中 masked 含 kind 与 11 B 内层) + 16 B tag`
(每帧 36 B); 块模式让一次 AEAD 覆盖整块, tag 摊成 `16/k`, 每片线上占用是 `20 B 外层头 + 片体`.
`ga fec-sim` (2540 kbps, 120 B 包, 12 ms 块) 实测上线/载荷: m=0/1/2/3 分别
1.04x/1.21x/1.38x/1.55x. 但有一个反例: 12 B 的小包自成一块会走 k=1, 流类片长下限 64,
m=3, 变成 4 x (20 + 64) = 336 B (28 倍) — 省头的前提是块里装的是聚合流量, 不是每包一块.

### fakeTCP 是默认线缆, 但没有运行时迁移
原计划是"默认 UDP, 检测到黑洞再切 fakeTCP". 这个方案有循环依赖: **UDP 被完全黑洞时握手都过不去,
拿什么触发迁移**?除非两套线缆在握手阶段并行探测 — 那已经不是迁移, 而是双线栈协商.

而且部署模型明确: 两端一定有 root/CAP_NET_RAW, 所以"权限梯度"这个唯一理由也不存在了.
于是线缆层砍掉切换, 只保留两件真值钱的事: fakeTCP 作默认线缆, 探活.
**代价**: 没有 fallback. 若某天必须走 UDP, `UdpCable` 还在, 但切换要外部驱动.

### 探活 PING 放在主循环顶部, 不放 recv 超时分支
放在超时分支意味着"只有收不到包时才发心跳", 而**断线前的静默期恰恰是数据最少的时刻**,
那时最需要证据. 所以 PING 与 FEEDBACK 并列, 每个循环都检查 `next_ping_ns`.

### 探活载荷: 心跳对账
PING/PONG 共用同一份 24 B 固定载荷 (小端), 字段依次为 `seq(8)` / `tns(8)` /
`rx_frames(8)`. `rx_frames` 是本端累计收到的数据帧数; 对端拿它与自己的 `tx_frames`
对账 (`p = 1 - Δrx_peer / Δtx_self`), 得到对端出方向的底层数据帧丢包率 (`floss`),
采样窗口和有效条件见 `web/glossary.json` 的 `floss_pct` 词条与 `log_loss` 分组说明.
**PONG 只原样回带 `seq` 与 `tns`** (`tns` 用于发起端算 RTT), `rx_frames` 必须换成应答方
自己的累计值; 原样回带会让发起端把本地值当对端值, 丢包对账恒为 0. `seq = 0` 是 rekey
确认帧, 不进心跳丢包统计. 载荷填充规则与线上总长见上文 `ga/3` 的说明.

## 3. FEC

### 块参数由客户端在握手里定, 服务端只跟随
**结论**: `--fec` 及块参数全部是客户端选项; 服务端没有任何 FEC 配置, 收到
`--fec`/`--fec-k`/`--fec-m`/`--fec-target`/`--crit-gap-ms`/`--shard-max`/
`--interleave`/`--fb-ms`/`--relay-class` 直接报错退出.

**理由**: 块层参数是**每会话**的, 不是每进程的. 一台服务端可能同时接"游戏小包"
(要 k=1 副本, 低延迟) 和"大流量中继"(要 k>1 块编码); 按进程配一份, 任何混连场景
都只能二选一. 而"这条会话该用哪种"只有客户端知道 — 它看得见业务形态, 服务端只看
得到信封.

更关键的是**参数不一致的失败形态**: k/片长/类别每片都带, 两端不一致时接收侧会把
整块判成自相矛盾而丢弃 — 不报错, 只是丢包. 把参数放进握手, 不一致就变成一次
握手失败, 并且写着是哪一项.

**契约**: ga/4 起 INIT 携带 12 字节会话选项 (启用位, 类别, k, max_m,
shard_max, interleave, fb_ms, target_ppm, crit_gap_ms), RESP 回显**实际生效值**.
当前握手版本是 ga/7, 对应按类按发片结算的块反馈. INIT 保留 ga/5 起携带的 8 字节单调时间戳.
两端都按 RESP 的生效值建块层. 选项在掩码里且进入 mac1 与转录哈希, 所以既不可
被中间人改, 也不存在"忘了认证"的旁路. 校验分两档:

- **语法/范围错** (k=0, fb_ms 越界, crit_gap_ms>20, 未知类别) → 拒绝整条会话.
  这种配置跑起来只会静默降级, 不如当场说清楚.
- **超硬上限** (片长超线缆单包, k+max_m 超总片数, 关键类 max_m>3, 流类 max_m>k/2)
  → 夹住, 记一行日志, 回显实际值. 这些是"请求合理但超过物理上限", 拒绝会把
  一条本来能用的隧道挡在门外.
- **本地构造也统一校验几何与交织**: `BlockSender` 与 `BlockReceiver` 构造时都走
  `sanitize_block_config`: k 夹到 `1..kMaxDataShards`, max_m 不超过 k+m 总片数余量,
  m <= max_m, shard_min/max 夹到 `1..kMaxShardBody` 且 shard_max >= shard_min,
  保证 `k * shard_max >= tag + 1` (避免块容量下溢), interleave 夹到 `1..8`,
  `parity_gap_ns` 负数归零. 接收侧同时拒绝 `h.k > cfg.k` 或 `h.m > cfg.max_m`
  的片头, 不再只看硬上限而放过超出本会话协商几何的片 (记为 `rx_shards_malformed`).
  发送侧与接收侧每个 BlockSender/BlockReceiver 构造时被夹过配置就累加 `config_clamped`,
  在 `[FEC]` 日志与 Web 面板 DETAIL 里显示为 `clamp` (非零黄); `shard_max_clamped`
  保留为其中"片长超线缆上限"的细分计数.

**代价**: 服务端不能单方面给入口流量加保护, 必须等客户端升级; 版本不一致时直接
握手失败 (例如 ga/6 与 ga/7 不互通). 这是刻意的取舍: 静默降级比不通更难查.

**被否决**: 服务端也配一份 FEC (混连必错, 且"谁说了算"没有答案); 用一条独立的
控制记录在会话建立后协商 (要自己再做认证/排序/重传, 而握手已经把这三件事做完了).

### 中继默认 adaptive: 类别按实测选, 不再由全局配置钉死
`--relay-class adaptive` 是默认策略. 两端各自按本方向出向流量独立决策: 空闲/稀疏
包直接 `k=1` 立即发; 密集到达的包按 flow 汇总到池里, 最多等一个 `block_delay`
(默认 4ms, 双方向最多 8ms, 即 120 tick 模式下的一帧) 或池满; flush 时按本方向
丢包估计与目标残损率比较 `k=1` 副本和 `k>1` 块编码的字节
开销与残损, 选更省且达标者; 估计丢包低于目标时直接 `k=1, m=0` 直通. 两边都不达标
或只有副本达标时, 按 `出线字节 / (1 - 估计失败率)` 比较每交付一份块的代价, 并把
新鲜的实测 stream 残损作为模型下界: 4 份副本虽然可能把残损压得更低, 但密集 bulk
在高丢包/成簇链路上会被 4x 出线字节锁死且让交织没有机会生效; 只有副本确实更省字节
时仍会退回副本, stream 装不进块时才强制走副本. 字节效率不能覆盖可靠性底线: 独立
模型预测 RS 残损超过 5% (协商了自适应交织上限时为 8%), 或新鲜实测残损超过 30%,
且副本更可靠时仍退回副本; 否则 30% 持续丢包下 RS(6,3) 残损约 27%, 会把 bulk 交付
打崩. 接收侧仍按每块 `cls` 解码, 所以会话选项里的
`cls=2` 只是模式, 片头仍只有 stream/critical 两类. `critical`/`stream` 保留为
对照与强制模式.

### 关键包用 `k=1 + 0..3` 副本, 不参与块编码
关键包 (含 SOCKS5 信封, 状态类小包) 不能等一个块的死线: 块模式有 `block_delay` 上限,
等它等于给每个关键包加一次块延迟. 第一份副本是 0ms 的, 独立擦除下全丢的概率极低.
连续流 (大流量业务包) 才走块编码.

**校验片错开发送**: `--crit-gap-ms` (协商字段, 0..20, 默认 1) 控制同一块相邻校验片
的间隔. m=3 时数据片立即上线, 3 份校验片依次晚 1/2/3ms. 四片一起发时它们是一个
连续突发, 一次 4 片以上的链路突发会把副本整组吃掉; 错开 1ms 把同一块的副本拆到
不同时刻, 代价是首片丢失时最晚多等 m*1ms 才能用校验片恢复. 运行期观测到成簇丢包
时这条间隔会自适应联动到至少 2ms (基线为 0 表示关闭联动), 首份副本仍然 0ms 发出.

**起点是 0 份校验**: 低丢包时行为与直通完全一致 — 一份数据, 一份载荷, 不多发一个
字节. 只有控制环观测到丢包才逐级加副本, 上限是协商的 max_m (默认 3, 硬上限 3).
旧版"固定 4 份"的实现已经删掉: 它在干净链路上凭空把游戏包放大 4 倍.

**代价**: 丢掉最初那几个包之前来不及升档 (反馈周期内已经丢的补不回来); 升满 3 档
需要 2~3 个决策周期. 这两个代价都是"不丢包时不加税"的必然对价.

### 关键类的控制环
第 m 档够用的条件是 `p^(m+1) <= q*`, 即 `p <= q*^(1/(m+1))`. q*=0.8% (默认) 时档位边界
是 0.8% / 8.94% / 20.0% / 29.9% — 链路每烂一档, 才多付一份带宽. 升档可一次跳多级
(30% 丢包时 0→3 一步到位), 降档只走一级且用**一半**阈值做迟滞; 1→0 还要求连续
500 块全无丢失, 因为少一份副本是唯一会改变线上形状的动作.

**观测口径**: k=1 的关键块首片到达即可重组. 每份副本的损失来自已发片数减去唯一到片数;
整块残损来自已发送并结算的块数减去已交付块数. 两者使用同一段块号区间, 一片也没到的
末尾块也能定论. 1→0 用连续干净块计数, 一次旧缺片不会一直占住降档窗口.

**突发**: 实测整块失效率明显高于 `p^(m+1)` 时, 说明副本是一起丢的. 阈值减半
(更早升档) 且禁止任何降档. 突发判定要求至少 3 块丢样本, 否则"丢 1 块"就能翻面.

**代价**: 稳态下控制环每 2.5s 才动一次 (开局 `<=20` 块丢 `>=3` 块的快升路径可提前改档),
链路形状快速变化时会晚一拍; 累计量的差分对
反馈丢失免疫, 但连续丢反馈会让窗口变长.

### 反馈回传累计计数器, 不回传瞬时丢包率
第一版反馈报文装的是当前擦除率 (Q16 定点). 单个块的擦除率只能取 0/16.7/33/50%, 在仿真里
立刻变成周期约 4 秒的极限环: 线路 9%, 发送侧估计在 5%–55% 之间跳, m 在 0 与 3 之间来回.
根因不是控制器调得不好, 是瞬时值没有证据量 — 拿"抛 6 次硬币"的输入做决策只能得到方波.

每份反馈都带本端按类划分的排他发送边界 `sent_through_stream/critical`: 此类
块号之前的片都已发送或本地处置. 收到边界后等一个重组宽限期, 再按类回报
`settled_through_stream/critical` 及两类块的累计到片与交付; 一个慢 stream 块
不会拖住后续 critical 块的结算. 发送侧把两类边界各自与同区间实际发出的片相减,
并以至少发出 k 片的块为残损分母. 对端看见的块
在结算时按片序号数连续缺片游程, 乱序补齐不会计作擦除. 区间内有连续流块未发完时,
该区间的游程不参与突发判定. 历史溢出时跳过不完整区间, 从下一份有效区间恢复, 累加 `fbskip`.

发送侧取相邻两份计数的差值, 增益按证据量给: `α = 1 - exp(-shards / W)`.
W_fast=64 片, W_slow=512 片: 等效时间常数是 W 片, 与反馈频率无关; 丢了几份反馈由下一份的
差值自动覆盖. 9% 擦除, k=6, m 从 0 起时, 平均突发 1/2/3 都收敛到 m=3 (冗余 48%/47%/45%,
实测失块 1.75%/7.52%/9.10%). 成簇时 m 被 50% 上限顶住, 7–9% 失块是"一块的 n 片连续发出"
这个形状的天花板 — 该动的是交织, 不是继续加 m.

### 二项式失块率在成簇链路上偏乐观
`ga fec-sim` (9% 擦除, k=6, 扫 m): 独立丢包 (burst=1) 下实测与理论接近 (m=3: 0.06% vs
0.57%); 平均连丢 2 片 (burst=2) 时理论 0.57%, 实测 4.99% (差近 9 倍), 且 m 越大差得越多.
同一张表里 m=0 在 burst=2 反而比理论好 (实测 28.05% vs 43.21%): 成簇意味着更少的块被击中,
但每次击得更重. 一个指标在两种冗余下给出相反结论, 正说明平均丢包率不足以描述链路.
控制环的"突发"判据 (`run_sum/run_count` 聚集度) 与游程长度就是为此存在; 游程 5 片时
k=6/m=3 仍剩约 9.8% 失块, 这种链路加 m 无益, 正确动作是副本或降速.

### 发送侧整形: 给 critical 留出瓶颈队列
分层只决定同一轮 `poll()` 里的先后, 不限制总量; fakeTCP 不重传也不减速, 直接把一大串片
交给 `send()` 会把下游队列灌满. 一旦字节交给内核, 下游瓶颈的 FIFO 队列不认优先级:
排在前面的 stream 字节会让 critical 既晚到又在队尾被 tail drop. 压测里 bulk 流量把
1 Mbit/s 瓶颈灌满后, critical 的 p95 到 100ms 以上, 开局还会整段丢包. 所以在
`LayeredSender` 与线缆之间加了 `SendPacer` (有界优先级队列 + stream 令牌桶 + RTT 退让),
核心是**牺牲一部分 stream 吞吐与整体带宽利用率, 换 critical 的低延迟和可用性**.
直通模式 (不开 `--fec`) 没有块层, 但中继 UDP 仍经 `RecordPacer` 把封好的记录层帧交给同一个
`SendPacer` 和 `LinkBudget`: 线缆上仍是一个应用包 = 一个记录帧 = 一个 datagram, 分类复用
同一份 `FlowDensity` (稀疏游戏流 critical 直发, 密集 UDP 流进 stream 桶受当前 UDP 份额限制:
名义单边 0.70R / 与活跃 TCP 平分 0.45R, 再受低需求与反向借用调整, 见下文共享预算), 否则直通 UDP 会绕过 `probe R`, 在 `--tcp`
并存时超卖带宽, 面板上的预算也成了没人消费的假数.
纯探测/回显的直通链路没有中继数据, 不建整形器:

- **critical 不排令牌桶, stream 单独限速**: critical 帧到达即出队, 不受估算速率限制
  (速率估计是给 stream 用的, 若反过来让关键包在退让后低速等令牌, 空载后的首包和
  FEC 副本反而会被自己压住); critical 队列上限 8KB, 溢出丢最旧并计 `drop critical`.
  stream 桶按 `LinkBudget` 给 UDP stream 的当前份额补给: 名义上 UDP stream 单边活跃时是
  0.70R, 与活跃 TCP 并存时两边平分各 0.45R, 实际还受同名低需求借用与 TCP 折扣/硬上限
  反向借用调整 (见下文共享预算; 独立 `SendPacer` 回退口径仍用 `stream_share=0.70`);
  突发上限 `max(1536B, rate * 2ms)`, 至少装得下一个最大片.
- **按块准入, 丢新不挤旧**: 交织批次逐个完整块准入, 保留已接纳片的交织顺序.
  队列预算按实际 UDP stream 份额乘 80ms 并夹在 16–64 KiB, 同时检查按当前份额能否在
  发送时限内发完. 降速后过期的队列片计入 `drop stream`. 整形流按发送边界与乱序宽限
  提前结算, 重组最长等 1 秒; 已交付的块可释放片缓冲, 校验尾片仍能补记到达.
- **优先级跟流的需求走, 不跟线上 `cls` 走**: 稀疏流/关键包走 critical; 密集流即使
  低丢包直发 `k=1`, 也按 stream 排队. 控制帧不进整形队列, 直接发. 已经表现出稀疏
  节奏的流 (60Hz 游戏) 遇到单个短间隔 (网络排队把两个包挤到一起) 仍按关键包直发,
  必须连续 6 个短间隔才确认成密集流; 从出现起就发快包的新流保持原行为, 首个短间隔
  即按密集走. 确认后在 100ms 抖动窗内偶发一次超过 `block_delay` 的间隔仍是 stream.
  这套判定在 `FlowDensity`, 块模式的 `LayeredSender` 与直通模式的 `RecordPacer` 共用.
- **多流合计也受关键类字节预算约束**: 单条流各自低频不等于整体稀疏; 很多条大包流
  以 100ms+ 间隔轮流发, 合起来仍会绕过 critical 的小额优先通道. `LayeredSender` 与
  `RecordPacer` 用 200ms 分桶的 `ByteRateMeter` 统计非密集流合计线上字节速率, 超过
  `max(64 kbps, 10% R)` 后把这些帧强制改走 stream 整形, 合计需求回落后再恢复.
- **起始保守, 有 stream 积压且 RTT 干净才抬速**: 线上 client/server 的 `SendPacer` 都接共享
  `LinkBudget`, 生效的是 `LinkBudget::default_config()`: 起始 4 Mbps, 下限 256 kbps, 上限
  200 Mbps (可用 `--probe-max-kbps` 封顶). 100ms tick 上每个新 PONG 样本最多抬速一次
  (乘 1.25 再加 100 kbps), 要求有积压, RTT 新鲜且不高于阈值, 并通过拥塞与冷却检查.
- **RTT 基线与阈值用长期分位数包络**: 打开整形后两端 PING 提到 10Hz. 长期窗口
  (60s) 的 P5 作低基线 `rtt_base`, P95 作正常高包络 `peak`; 判为排队拥塞的阈值是
  `peak + rtt_slack + min(frame_ser_cap, max_stream_frame * 8 / rate)`,
  `LinkBudget` 取 `rtt_slack=20ms`, `frame_ser_cap=6ms`. 不用短窗最小值和 MADσ:
  路径自身存在周期波动时 (实测约 0.8s 周期, 68..126ms 峰谷), 16 样本最小值 (1.6s)
  随相位在 68..102ms 之间摆, 双峰分布的 MAD 也随相位占比漂, 导致 `rtt_base` 与 `thr`
  一起周期性波动并误判正常波峰; P5/P95 包络不随相位移动, 对 0.8s 周期波动阈值稳定
  且不触发 high, 真正排队让整体分布越过 P95 + 固定余量才判越线. 长期窗口稳定后只收
  空载的非 high 样本 (启动 bootstrap 与 PONG 长空窗再捕获阶段全收): 活跃期即使暂时
  没越线的样本也不写入, 否则持续排队会把 P95 一点点抬上去, 阈值被自己撑大后失去退让
  (1 Mbit/s 瓶颈回归里曾把阈值从 ~34ms 推到 ~90ms). 空载样本过期时保留最后有效包络,
  直到有新的空载样本可重建, 不把持续带载的 RTT 当新基线.
  抖动 `jitter` 仍是相邻 RTT 样本差绝对值的 EWMA
  (`alpha=1/8`), 只用空载样本或活跃期基础阈值内的干净样本对更新, 至少两个连续合格样本
  才建立, 现在只作诊断不再进阈值; 未知用 -1 哨兵 (0.0 是合法零抖动), 面板显示 `-`;
  16 样本 `mdev` 也只作体感展示. 路径漂移用 32 样本 (3.2s) 短窗均值相对长期
  均值的持续偏移判断, 阈值 `max(10ms, 4 * long_sigma / sqrt(32))`. 向下漂移 (路径变快
  不可能是本机排队) 持续 1.5s 即确认; 向上漂移只在空闲样本 (无本机积压) 上持续 5s 才
  确认, 活跃期的持续抬升先按拥塞退让, 避免把本机排队学成新基线; 确认后从最近 32 个
  样本重建长期包络, 不清成单样本, 避免阈值短暂塌陷. PONG 空窗超过 2s 后的恢复阶段
  冻结判定与抬速约 20 个样本并用新鲜样本重建包络, 覆盖线路切换后丢包/断流的情形.
  不按 base 比例放大: 高基础延迟链路上按 25% 放大时, base=300ms 会给 75ms 允许排队量,
  把真实排队盖掉; 固定 20ms 余量与 P95 包络按路径实际分布走, base 再高也不会自动放宽.
  最后一项是 stream 帧在瓶颈上的串行化时间 (1 Mbit/s 下 1.2KB 帧约 10ms), 它也属于
  critical 要等的队头延迟, 不算进可容忍的排队量.
- **只在真的在发 stream 时才按 RTT 调整**: 越线 (高于上述阈值) 只有在 stream 队列非空或
  最近 400ms 内发出过 stream 帧时才算本整形器造成的排队证据; 空载或纯 critical 流量期间
  RTT 抖动只是路径基线抖动, 不暂停, 不削速, 不退让, 不更新冷却起点, 也不会进入拥塞保持期
  — 否则丢包/抖动链路上空载会把速率一路打到下限, 并让自适应停加 FEC 副本, 下次关键流
  启动时被低速令牌桶压住. 确认 stream 在跑后: 越线先暂停 stream 80ms, 阻止抬速; 单次
  越线把速率乘 0.9 轻度回削; 连续两个样本越线或单个样本超过 `peak + 3 * (thr - peak)`
  严重线才乘 0.65 退让 (保持期 1s, 最小间隔 250ms), 严重线只按固定余量与串行化算,
  不把路径自身幅度算进去. 退让期或整形队列有积压时密集流强制走块编码且 `m=0`,
  稀疏关键流也不加副本, 避免副本在同一条已经排队的路径上放大. 连续 1.5s 没有新的 RTT 样本
  且 stream 仍有积压才按失联退让 (同一段无样本期只退一次); 短于 1.5s 的 PONG 空窗只冻结抬速,
  不乘性退让 — 高丢包链路上 PONG 回收率可能只有一半, 400ms 连续丢失是常态, 把它当失联会把
  速率锁死在地板. 共享 `LinkBudget` 下交付比拥塞判据关闭 (它不喂 delivered_bps), 丢包只按
  3%/8%/15% 三档折扣 TCP 预算.
- **独立 `SendPacer` 的回退口径**: 没有共享 `LinkBudget` 时 (单测/嵌入用法) 用
  `RateProbeConfig` 默认值: 320 Kbps 起, 128 Kbps 地板, 每个 feedback 周期乘 1.10 加 40 Kbps,
  `rtt_slack=6ms`, 暂停 120ms, 退让 0.5 保持 1s, 最小间隔 100ms, 冷却 600ms, 并启用交付比
  拥塞判据 (连续 2 个无本地丢帧窗口交付 < 35%); 线上两端都传 LinkBudget, 不走这套回退口径.
- **范围**: 只约束 ga 自己从这条 cable 发出的字节. ga 本机入口之前 (例如经 Wi-Fi
  进来的 SOCKS5 流量) 的拥塞不在它控制范围内, 需要主机/路由器侧 QoS.

面板第二行的 `pace` / `q` / `drop` / `bko` 分别显示当前速率估算, 队列积压, 丢弃计数
(stream/critical) 和乘性退让次数; 单次越线的轻度回削与暂停不单独计数.

### 连续流的块编码参数
`--fec-m` 是**上限**, 实际 m 由 `metrics::LossMonitor` 在 0..max_m 之间给. 上限的
语义统一到"最多付多少冗余", 而不是"现在就发多少份". 流类的上限另受 `k/2` 约束
(m > k/2 时块延迟换来的冗余已经不如"再等一个包").

**速率/队列余量不足时先压 stream 的 m**: `SendPacer::stream_pressure()` 在 stream
份额被暂停/拥塞, 队头等待过长, 队列或服务预算占用达到 75%, 或最近 1s 内发生过
stream 本地丢块时为真. `LayeredSender` 据此给 stream 的 `parity_cap` 压到 0 (控制环
cfg_.m 保留, 余量恢复并连续低压力满 1s 后自动恢复), adaptive 与强制 stream 都生效;
本地整形丢弃不进入线上擦除账, 不会反过来抬高 m. m=0 仍超出份额时由 `SendPacer` 按
整块丢 stream 并计 `dropped_stream`, 不突破探测上限.

### 片长上限由线缆单包倒推 (硬上限 1428, 中继默认 1427)
**代价**: 带宽倍率上升, 所以流编码也有片长上限. `kMaxShardBody = 1448 - 20 字节外层头
= 1428`; 中继模式未显式指定时默认设 `shard_max=1427`, 给 1448 B 线缆单包留 1 字节余量.
1400 字节载荷加密后 1416 B 仍能装进一片, 不会触发 `LayeredSender` 的降级. 流编码的满片
从 1436 降到 1427, 块容量略降. `shard_max` 是会话级参数, 对连续流和关键类都生效. 改这两个数
之前先让 `kMaxShardBody` 不小于中继默认值 — 默认值超过硬上限时满片会被截断, 而截断只表现为
"某些块莫名丢失".

### 交织: 一次突发不该只砸一个块
一块的 n 片连续上线, 一次突发会把同一块的校验片一起耗掉; 交织把相邻 d 块的片交替发.
**代价**: 解码要多等 d-1 个块的时间 (暂存均值约 (d-1)/2 x 块周期, 最坏约 (d-1) x 块周期),
延迟换抗突发能力. 实测 (`ga fec-sim --ilv-table --k 6 --m 3 --loss 0.09 --burst N`,
固定 m 与种子): 突发 2 时失块 d=1 5.11% → d=2 1.95%; 突发 3 时 d=1 8.40% → d=3 2.74%;
突发 6 时 d=1 8.40% → d=3 5.32%. d 要对着突发长度选, 多出来的 d 只买延迟. 闭环下
(`--feedback --burst 2`) 失块 7.20% → 3.46%, 冗余 47.0% → 46.2% 几乎没动: 控制器输入里
没有"突发长度", 不会因为交织自动降 m.
关键类固定 interleave=1: 它的 4 份本来就是独立可用的副本, 交织只会让最早到达的那
份来得更晚; 它用更便宜的校验片发送间隔 (`crit_gap_ms`) 在块内拆突发.

`--interleave n` (n>1) 是**自适应上限**: 实际深度从 1 起步, 只在接收侧连续反馈的
块内缺片游程明显高于独立假设 (`burst_ratio >= 1.8`, 证据在 5s 内新鲜) 时升到
`min(n, 3)`, 保持至少 10s 驻留; 退回 `d=1` 需要驻留期满且游程低于 1.25 (成簇时
交织本身会把同一块的缺片拆散, 只看瞬时 ratio 会误降档). 每次 poll/flush 前还会按
当前 UDP stream 份额, `queue_cap_bytes` 与 940ms 块服务预算做整块准入估算, 取
`1..desired` 中能整块放下的最大深度; 装不下的块仍由 `SendPacer` 按原口径计
`dropped_stream`. 关键类在同样成簇证据下把 `crit_gap_ms` 从基线联动到至少 2ms
(驻留与回退规则相同), 首份副本仍然 0ms 立即发送, 只用丢失后的恢复延迟换突发下
更高的交付率.

## 4. SOCKS5 与中继

### UDP ASSOCIATE 为主, 信封 = RFC 1928 的 UDP 头去掉 RSV/FRAG
UDP 数据面只承载 datagram 语义. 信封复用 `ATYP|ADDR|PORT`, **不再另造格式** —
标准字段的含义已经够用, 自造一套只会让抓包的人多学一门方言.
`RSV` 与 `FRAG` 三个字节去掉: 这两处在本协议里恒为 0, 带上就是纯开销.
**代价**: 不兼容 `FRAG≠0` 的分片请求 (收到即拒).
CONNECT 不是把 TCP 塞进这个 UDP 信封, 而是 `--tcp` 打开时的独立流帧路径 (见下节).

### 域名在出口侧解析, TTL 60s
在本机解析会把 CDN 选到**用户附近**而不是出口附近, 那正好和加速相反. 所以 ATYP=3 原样带过隧道.
**代价**: IP 目标零成本. 域名解析统一走 c-ares (`net/dns_resolver.*`), `src/` 内禁止调用
系统 `getaddrinfo`; 上游由 `--dns-servers` 指定, 两端共用, 未指定时默认只查
`8.8.8.8,1.1.1.1`, 不读系统 `resolv.conf` / hosts, 不保留系统回退; 单次超时 2s, 重试 2 次.
每个事件循环一个 `ares_channel`, 其 UDP/TCP fd 接入主循环 poll 集合, 回调只收集结果, 主循环
不被 DNS 阻塞. 服务端 UDP 域名解析期间最多暂存 64 帧, 超限丢新包并计 `dnsdrop`; TCP OPEN 的
流停在 `kResolving`, 解析成功后转非阻塞 connect, 失败/超时回 `OPEN_ERR` host unreachable.
解析失败与超时写 5s 负缓存, 同一坏域名在 TTL 内不重复查询.
TTL 60s 让 DNS 能变化 (永久缓存会把所有玩家钉死在同一台服, 看起来像"分错区").
缓存有上限 (`kMaxDnsCacheEntries = 256`, 正负缓存共用), 满时先清过期项, 仍满则淘汰最早过期的
一条, 持续换域名不会把表撑大. 域名来自线上信封, 解析前拒绝空串与内嵌 NUL (c-ares 与 libc
解析器同样会在 NUL 处截断).
出口解析同时取 A/AAAA (`AF_UNSPEC`), 按 `--relay-dns-prefer` 排序候选:
默认 `v4` 先 A 再 AAAA, `v6` 先 AAAA 再 A; 偏好族缺失时自然回退到另一族. 这里的偏好只是
候选排序, 首选族有记录但目标不可达时不会自动换族重试. 缓存只存选中的第一条地址, TTL 过期后
重查可以跟随 DNS 变族. 偏好是服务端进程级配置, 不进入线上信封; 客户端 `--peer` 仍只查 A (IPv4).

### 流 ID 放在载荷里, 不放传输层, 也不复用块号
线上格式: `flow_id(4, 大端) | atyp | addr | port | data`, 由客户端按**本地 UDP 源地址**分配.
三条否决理由:
- **不能拿目标地址当键**: 两个进程完全可以打同一个服务器, 回程只看目标分不清该给谁.
- **不能放 SOCKS5 控制层**: 控制连接是本机 TCP, 只是"允许我用这条 UDP 关联"的许可, 从不进隧道.
- **不能复用块号/连接号**: 它们属于 FEC/记录层, 重传, 乱序, 重连时都会变; 流 ID 的生命周期必须更长.

### 一条流一个出口 socket
第一版是一个出口 socket 服务所有目标: `sendto(目标)`, 回包按 `recvfrom` 源地址写回信封.
单进程对, **两个进程打同一目标必然串** — 源地址一模一样, 没有任何信息能区分.
改成一条流一个 socket 后, "回包从哪个 socket 进来就属于哪条流", 什么都不用猜.
这套映射的 NAT 语义是 full-cone: 同一本地源的所有目标共用一个出口端口 (端点无关映射),
出口 socket 不按来源过滤, 任何远端发到该端口的包都原样回传 (端点无关过滤).
`scripts/regress-fullcone.sh` 钉住这两条 (IPv4 与 IPv6 出口都验), 改流键或出口路径时不要引入
按目标分端口或来源白名单.
**代价**: 每个流一个 fd, 用流表上限兜住 (`--udp-max-flows`, 默认 96, 两端各自限制).
LRU 只在表满时动手: 没有新流进来时它永远不触发, 那些出口 socket 会一直绑在
`--relay-bind4`/`--relay-bind6` (默认 `0.0.0.0`/`::`) 或回环目标的 `127.0.0.1`/`::1` 上,
游戏退出后端口也不收.
所以另加一道空闲 TTL (`--flow-ttl-ms`, 默认 600s): 两端各扫自己那张表, 判定规则必须一致 (`flow_expired`).
TTL 只负责清理, 不是安全边界 — 窗口内的包仍然可以被伪造; 把它调短的代价是挂机
复活后流被重建, 源端口变化, 游戏服看到的是新连接.

### 会话寿命分三层: 失联, 业务闲时, 流回收
三个窗口回答三个不同的问题, 不能合并:
- `--idle-ms` (15s): 对端还活着吗. 纯探测/回显直通模式下每秒 PING; 整形/FEC/中继/TCP 模式
  PING 提到 10Hz; 判定仍是 `last_rx_ns` 超过 `--idle-ms` 没有认证帧.
- `--business-idle-ms` (30min): 这条隧道还有用吗. PING/PONG/反馈/rekey 都不算业务帧;
  到点就结束会话, 对端的 worker/端口/流表随会话一起销毁.
- `--flow-ttl-ms` (10min): 单条流还要不要留着. 它比会话窗口短, 因为流级回收不打断
  隧道, 只是让那条流下次重建 (游戏服看到新源端口).
业务闲时定得比流回收长: 先收流, 不影响整条隧道; 再收会话. 断开后客户端不退出, 本地
入口 (SOCKS5 / 静态映射) 的端口原地不动, 但也不马上连回去 — 空载重连只是白占对端
一个 worker. 它停在"等本地流量"上, 等到本地入口真的来了 datagram 才建链: 重新解析
`--peer` (服务端换 IP 不必重启客户端), 重新握手, fakeTCP 拿到新的 ISN. 连接失败时
从 1s 起退避, 30s 封顶, ±20% 抖动, 成功建立会话后清零; 只有启动/配置类不可恢复错误
(PSK 文件不可读或格式错, 本地环境坏) 才退出, 交给 systemd 的 `Restart=always`. 运行期 PSK 不符
表现为握手无响应/超时, 本地入口模式按退避重试继续.
**代价**: 空闲后第一个包要等一次 DNS + 握手 (通常 1~2 个 RTT). 这个包不会被丢 —
会话建立前本地入口不读 socket, 它留在内核接收缓冲里, 握手一完成就原样送出; 缓冲
被灌满 (长时间连不上且业务持续发包) 才会丢. 本地流表在重连时清空 (服务端的新
worker 本来就没有旧流), 恢复后的第一个包会分配新的流 ID.

### 静态端口映射复用同一套信封
给不支持 SOCKS5 的主机/掌机加"本地端口 → 固定目标", 不新增线上格式: 客户端按映射
把裸 datagram 编成 `flow_id | atyp|addr|port | data`, 服务端出口中继看到的和 SOCKS5 流程
完全一样. flow_id 是普通 32 位非零值, 静态映射流与 SOCKS5 动态流不区分: 两端共用同一张
流表 (`--udp-max-flows`, 默认 96, 两端各自限制), 一视同仁按 LRU 淘汰, 同样受空闲 TTL
约束. 曾经用 flow_id 最高位标出静态流 (pinned) 使其免于 LRU, 但一个程序反复用新的本地
源端口连接同一转发端口就会在 16 条上限处被拒; 现在取消该豁免, 表满只淘汰最久没用的流.
**代价 / 取舍**:
- 回程必须按入口分流: 静态映射的应用不是 SOCKS5 客户端, 只能回 `data`, 不能补
  `RSV|FRAG`. 这处分错不会报错, 症状是应用侧全丢.
- 流键必须是"入口 + 本地源地址". 只按源地址会在两个本地端口上撞键; 每源一条流还能让
  两台设备打同一目标时各自分到出口 socket, 回包不会串.
- 静态映射流没有 LRU 豁免: 表满时也会被淘汰, 下次同一本地源再发包会重建新流, 出口源
  端口变化. 长期不用同样按 `--flow-ttl-ms` 回收. `--udp-forward` 映射条数上限 (16,
  `kMaxUdpForwards`) 只是本地监听 socket/fd 数量约束, 不进入线上协议, 也不限制静态流数量.
- 静态映射的目标只收 IPv4 字面量 (沿用 `parse_addr` 的边界); 动态 SOCKS5 信封支持
  ATYP=3 (出口侧按 `--relay-dns-prefer` 解析域名) 与 ATYP=4 IPv6 字面量直连;
  v4-mapped (`::ffff:a.b.c.d`) 在出口归一化为 IPv4 再进流表.
- 出口 socket 的绑定地址按当前包的目标选: 目标是回环 (IPv4 `127/8` 或 IPv6 `::1`,
  静态映射常见 `127.0.0.1`) 时只绑回环 (`127.0.0.1`/`::1`), 其余按族绑
  `--relay-bind4`/`--relay-bind6`. 绑 `0.0.0.0` 或 `::` 会让这个随机端口对整个网络可写:
  任何外来包都会被当成"目标的回包"塞进隧道. IPv6 socket 置 `IPV6_V6ONLY`, 不接收
  v4-mapped 对端. SOCKS5 动态流允许每包带不同目标; 同一流后续包如果在回环/非回环或
  IPv4/IPv6 之间切换, 重建该流的出口 socket (保留 flow_id, 换新随机端口) 以维持不变量.
  静态映射目标固定, 正常不会触发重建.
- 本地绑 `0.0.0.0` 等于把这条固定目标隧道借给整个局域网; 默认 `127.0.0.1`.
- 服务端必须 `--relay`, 否则回的是 echo: 客户端会把原信封送回本地入口 (应用收到自己的回包), 不会累计 `bad`.
**被否决**: 独立转发进程 (多一个 unit, 且 SOCKS5 的 UDP 会话状态与 TCP 控制连接绑定, 得
自己实现 ASSOCIATE); 服务端反向端口映射 (会话由客户端发起, 多 worker 下"公网端口归哪个客户端"
没有答案, 见 `ISSUES.md`).

### 固定 TCP 端口映射复用流帧, 不新增线上格式
`--tcp-forward [bind:]local=ipv4:port` 与 `--udp-forward` 共用 `forward_spec` 解析, 但承载路径
完全不同: 每条映射在客户端绑一个本地 TCP 监听, accept 到的**每个连接**都交给现有
`TcpStreamManager` 当一条新流 (单调 `stream_id`), 用固定目标的 `ATYP=1|addr|port` 信封作为
`OPEN` 目标; 后续 `DATA/ACK/FIN/RST` 就是 `--tcp` 已有那条记录层流帧路径, 服务端由同一份
`TcpStreamManager` 连目标. 线上没有新帧类型, 没有新信封, 没有服务端新参数: 服务端只需已有的
`--relay --tcp`, 客户端 `--tcp-forward` 隐含 `--tcp` 并在握手选项里请求 TCP 能力 (服务端没开
`--tcp` 时仍由握手显式拒绝, 不回退成静默不通). 这样 HTTP/游戏登录这类只给固定端口的 TCP
客户端不必先实现 SOCKS5 也能接入; 代价和 SOCKS5 CONNECT 一样是"能用不保证线速", 受同一份
共享预算/窗口/重传与空闲回收约束.

**为什么 TCP 映射不进入 UDP 流表**: TCP 每条连接本来就是独立 stream, 结束即销毁,
建连/断开状态机已经负责显式 `OPEN`/`FIN`/`RST` 与空闲回收, 不使用 UDP 的 `flow_id` 或
`--udp-max-flows`. TCP 流表上限是 `--tcp-max-streams` (默认 96, 1..1024), 静态 TCP 映射
的条数上限 (16, `kMaxTcpForwards`) 只是本地 listener/fd 数量约束, 不进入协议. 多条映射
共享同一流表与 `--tcp-idle-ms`: 超时流由定时扫描回收, 表满准入前也会先清扫; 仍没有空闲
候选就拒绝新连接 (应用看到连接被关闭), 不静默挤掉活跃流.

**为什么不写 SOCKS5 应答**: `TcpStreamManager` 原本只服务 SOCKS5 CONNECT, 打开成功/失败都往
本地 fd 写 10 字节应答. 静态映射的应用连接不是 SOCKS5 客户端, 成功时写应答等于把它掺进应用
协议数据流, 失败时写应答也无意义. `on_local_forward` 与 `on_local_connect` 共用 `adopt_local`
路径, 只多一个 `socks5_reply` 位: 静态映射在成功时不写应答, 失败/超时/表满/RST 时直接关闭本地
fd. 单测钉住"成功打开后 socketpair 读到 EAGAIN 而不是 10 字节, OPEN_ERR 后读到 EOF".

**监听与按需重连**: listener 端口从启动留到进程退出 (像 SOCKS5 控制端口一样原地不动), 但
只在业务空闲触发重连后的 `wait_for_local_request` 里参与 poll; 发现可读即认为有本地流量并开始
握手, 不在等待阶段 accept — 握手失败时连接仍留在内核 listen backlog 里, 等会话真的
`forwarding_ready` 后主循环再 accept 并 `OPEN`, 不会被一次失败的握手带走. `--tcp-forward` 只
有监听口时 `local_ingress` 为真, 不会退化成探针模式; 业务闲时断开后首个连接同样按需重连.
监听冲突规则与 UDP 一致但端口空间独立: TCP 映射之间, 以及与 `--socks5` 的同一个 TCP 控制
监听, 同端口且同地址或任一方通配即拒绝; 与 UDP 映射同端口不冲突 (两个协议栈互不影响).

**记账**: `[tcp-forward] maps/accepted/acceptfail` 只报监听入口的账; 连接级结果
(open/fail/full/idle) 与流量都仍在 `[tcp]` 面板, 失败时先看哪张表一目了然:
监听绑不上/accept 失败看 `[tcp-forward]`, 目标拒绝/表满/超时看 `[tcp]` 的 `fail/full/connfail`.
`scripts/regress-tcp-forward.sh` 钉住功能与按需重连 (含端口冲突启动失败),
`scripts/stress-tcp-forward.sh` 在同样 netns bridge 上跑 churn/abuse/loss10/loss20/reconnect:
每轮两端流表归零, `[tcp-forward] accepted` 与 `[tcp]` 的 open/fail/full 对账,
fd/RSS 不增长; 压测目标是静态映射入口本身, 与 SOCKS5 路径的 `stress-tcp-proxy.sh` 互补.

### 流表按 LRU 淘汰, 空闲流另有 TTL
LRU 只在表满时按最近使用时间淘汰, 上限由 `--udp-max-flows` 配置 (默认 96, 两端各自限制);
静态映射流与动态流一样参与淘汰; 空闲流由独立的 `--flow-ttl-ms` (默认 600s) 定时回收.
挂机, 过场动画几分钟不出包是正常的, 所以 TTL 按分钟级设计; 被挤掉或过期后重建的流源端口会变化,
只当清理不当安全边界. 被挤掉的流再收到回包记 `noflow` 并**丢弃** —
猜一个进程会把 A 的回显送给 B, 双方都只觉得"偶尔抽一下", 没有任何日志能追.

### 超长 datagram 一律丢弃并计数, 绝不截断转发
内核默认只拷前 1500 B 并**如实返回 1500**, 调用方无从知道后面还有; 截断包会一路走到对端 AEAD
才失败, 表现成"偶发认证失败". 所以所有不可信入口都按 `MSG_TRUNC` 收 (返回值是原始长度),
超长即丢并计入 `trunc`.

这条链路上其实有**两道不同的天花板**, 各丢各的, 都记在 `trunc` 里:
- **线缆/缓冲**: UDP 1500, fakeTCP 1448 (TCP 头带 12 字节 Timestamps, MSS 相应降 12).
  超过接收缓冲的 datagram 在这里丢.
- **记录层**: `Session::kMaxPlainLen = 1400` (含 flow_id 4 + 信封头 7), 直通记录层下应用包 ≥ 1390 B
  在 `seal()` 处就被拒 (FEC 块模式不走 `seal()`, 由 `BlockSender` 按 `k * shard_max - kTagLen` 的块容量约束,
  入口 datagram 另受 `kMaxDatagram=1500` 限制); 以前 seal 返回 false 与
  "还没握手"共用一个分支, 静默丢弃, 计数不动, 现在同样计入 `trunc`.

**代价**: 超过记录层上限的包直接丢, 不做分片 (真要支持得在应用层加一层分片/重组, 那是另一个特性).

### 可选 TCP CONNECT: fakeTCP 隧道上的最低限度可靠流

目标是"TCP 能用, 不保证速度和延迟". 两端都开 `--tcp`, 服务端还需 `--relay`; 本地仍是
同一个 SOCKS5 端口: UDP ASSOCIATE 走原信封路径, CONNECT 交给流表. 线上新增记录层帧
类型 `kRecordStream`, 直接走 `Session::seal_as`, **不经过 FEC 块层** — TCP 自己有内核
重传, 再套一层块恢复只会增加延迟和冗余. AAD 绑定帧类型, 流帧与 UDP 数据帧不能互换;
旧端不认该类型会在外层头校验处拒绝, 两端同版本升级.

协议刻意很土: 每条 TCP 流一个单调递增且不复用的 `stream_id`; 数据帧带字节偏移 `seq`,
累计 ACK 只推进"已写进本地 socket 的连续字节", 接收端缓存有界乱序段并生成最多
`kMaxSackRanges` 个合并后的 SACK 区间; 发送端据此做选择重传 (只补未 SACK 且不在队列
里的段), 3 个重复 ACK 且带非空 SACK 时触发快速重传, RTO 到期只把最早几个未确认段入重传队列 (不整窗
倒出, 否则一次假超时就能把队列打成重传风暴). FIN 占一个序号;
重传必须重新 seal 拿新记录层 counter, 不能重发旧密文 (会被 8192 位重放窗口当重放丢掉).
没有流迁移或断线续传. 打开流程是 `OPEN -> OPEN_OK/ERR`: 服务端目标 TCP 连接成功后才回
OK, 客户端才回 SOCKS 成功; 服务端在收到客户端任一帧确认前不读目标数据, 并重发 OPEN_OK.

**流表与回收**: 每会话并发默认 96 (`--tcp-max-streams`, 1..1024), 两端各自限制; 客户端
表满且无空闲候选时回 SOCKS 失败, 服务端表满回 `OPEN_ERR`, 都不静默淘汰活跃连接.
`--tcp-idle-ms` (默认 20 分钟, 0 关闭) 只按业务数据刷新: 超时流由定时扫描发 RST 并释放
fd, 表满准入前也会先清扫; 仍没有候选就拒绝新流. OPEN 失败保留短暂墓碑
(重复 OPEN 重发错误); 已结束的流收到迟到的 DATA/FIN 回 RST, 避免对端重传到空闲超时.
由于这是 TCP, 淘汰或回收的结果是应用看到连接断开 — 不像 UDP 流删掉后下个包会重建.

**真实 TCP 连接的 keepalive**: 本地应用↔客户端, 服务端↔出口目标以及本地 SOCKS5 控制连接在
accept/connect 后开启内核 `SO_KEEPALIVE` (空闲 60s, 间隔 10s, 3 次探测, 约 90s 判定死亡).
它只覆盖本机与对端之间的这一跳, 不穿过隧道; 隧道判活仍是记录层 PING/PONG 加
`--idle-ms`/`--business-idle-ms`, 两者解决不同段的静默死亡. 真实连接被内核判定死亡后,
socket 读错误走既有的 `fd_errors` + RST 回收路径, SOCKS5 控制连接则按 EOF/读错误释放
`kMaxConns` 名额. 开启结果计入 `keepalive_ok`/`keepalive_fail` 并随 `[tcp]` / `[socks5]`
日志与 monitor 快照的 `ka` 字段暴露给实时面板 (失败非零即说明没有真正生效).

**跟 UDP 共享资源但不互相挤占**: 流帧不经 FEC/块层, 但和 UDP 共用同一条线缆与会话.
速率估计与发送预算收在 `wire/link_budget.*` 的 `LinkBudget`: 一条路径只有一份探测速率,
客户端是进程级单例, 服务端每个 worker 一份, 按对端 IP 在重连时保留估计 (换对端或空闲
超过 10 分钟才重置); UDP stream 的 `SendPacer` (块模式与直通中继都走同一个) 与 TCP 流表都从它取预算. 探测由
`wire/rate_probe.*` 的 `RateProbe` 驱动, RTT 样本来自 10Hz 的 PING/PONG: 4 Mbps 起,
地板 256 kbps, 探测上限默认 200 Mbps, 由 `--probe-max-kbps` 配置 (0 为不设上限); 有积压且 RTT 新鲜/干净时每 100ms 抬速 (x1.25 +
100 kbps), 单次 RTT 越线先暂停新发 80ms 并轻削 10%, 连续两次或单个超过
`peak + 3 * (thr - peak)` 严重线乘性退让 0.65 并保持 1s, 冷却 300ms 后才再探;
阈值用 60s 窗口 P95 高包络加 20ms 固定余量与帧串行化项, 两次退让最小间隔 250ms;
连续 1.5s 没有任何 RTT 样本才按失联退让一次, 短空窗只冻结抬速. 探测速率
的 90% 是发送可用总预算. 预算按**活跃消费方**分配: 只有 TCP 活跃时用满 0.90R; 只有
UDP stream 活跃时沿用 0.70R 上限 (再留 20% R 的 critical/队列余量; 实测放到 0.90R 会让
1 Mbit 瓶颈下 game p95 和丢包越线); 两边都活跃时名义按 0.90R 平分, 各 0.45R (低需求借用与反向借用见下). 空闲流不占份额: TCP 的活跃判定与窗口均分同一口径
(有未确认段或本地待读数据), 空闲长连接只留最小窗口, 不占速率预算; UDP stream 由 `SendPacer`
按 stream 队列非空或最近 400ms 内真的发过 stream 帧判定活跃, 空闲 UDP 流没有帧自然不占预算.
**实际出线字节统一记账**: `SendPacer` 按实际发出的片上/记录帧字节(含外层头, tag 与 FEC 副本)
记入 `LinkBudget` 的 critical/stream 类, TCP 转发回调按封好的记录帧实际字节记入 TCP 类;
三类各自维护 200ms 时间常数的 EWMA (`udp_tx`/`crit_tx`/`tcp_wire` 分别展示 stream/critical/TCP
实际出线, `udp_demand` 展示 stream 提供需求); 快照, `[link]` 日志, `ga watch --once` 与 Web 面板 DETAIL
同源.
**低需求份额借用**: 需求与容量分开记账: stream 侧在入队时记提供的线上字节需求
(含随后因队列满/暂停被丢弃的帧), 实际出线字节单记 EWMA; 只有 TCP 有需求且 stream
提供需求持续低于名义份额的 25% 时, 才把 UDP 上限收窄到名义份额的 25% 作为探针余量,
其余借给 TCP (两边上限之和仍不超过 usable). 暂停或拥塞导致实际出线掉低但提供需求
仍在时不借用; TCP 被 floss 折扣或 `--tcp-rate-kbps` 压低时, 未用份额反向借给 UDP.
TCP 预算再按 `floss` (PING/PONG 对账出的本端出方向底层数据帧丢包样本) 温和折扣
(>=3% / >=8% / >=15% 分别 x0.90 / 0.75 / 0.50) 并守住
64 kbps 地板 (不超过分到的份额). 显式 `--tcp-rate-kbps N` 是 TCP 生效预算的硬上限,
由 `LinkBudget` 在共享分配, `floss` 折扣和地板之后统一截断, 所以 `[tcp] rate`, `[link] tcp`,
watch 快照与 `budgets` 图共用一个值; `--probe-max-kbps` 为本端出方向的探测速率封顶, TCP 与 UDP
stream 在这个方向共享预算, 两端独立探测. 探测与预算状态归自己的
面板行: 有整形器 (FEC 或直通中继) 或 TCP 消费方时每周期打 `[link]` (`rate`/`bo`/`rtt_base`/`thr`/`jit`/
`udp_cap`/`udp_tx`/`crit_tx`/`tcp_wire`/`udp_demand`/`tcp`/`paused`/`cong`, 启用 `--tcp` 时另含 `floss`, 直通中继行尾另有 `drop` stream/critical), 快照由 `LinkBudget::stats()` 统一产出,
不在 `CABLE` 行里混入估计值, 也不让 `[tcp]`/`[FEC]` 两处各自猜一份.

**窗口, RTT 与重传**: TCP 每流窗口 = TCP 预算速率 x 2 x (srtt + min(4*rttvar, srtt)),
夹在 `[16 KiB, 4 MiB]`, 会话内总窗口 `max_total_window_bytes` (8 MiB) 只在有未确认段或
本地还有待读数据的流之间均分, 空闲长连接只保留 16 KiB (同一活跃口径也决定 TCP 是否
参与与 UDP stream 的速率预算平分); 接收端按
4 MiB 验收乱序段. srtt/rttvar 与 RTO 取 **ACK 实测的数据面 RTT** (从首次发出到被累计
ACK/SACK 覆盖的时间, 重传过的段按 Karn 跳过), 不拿 PING/PONG 的低延迟样本代替 — 后者
可能绕开数据队列, 会把窗口和 RTO 都算小. RTO = 2 x (srtt + min(4*rttvar, srtt)), 夹在
`[200 ms, 4 s]`, 未采到样本前用 200 ms. 发送侧令牌桶突发 `rate x 2 ms` (8 KiB..256 KiB).
读本地/出口 socket 的默认路径按整帧 `min(1387, 窗口余量, 本轮剩余配额)` 等令牌并直接
`recv`, 不再每帧查 `FIONREAD`: 只有令牌不足一整帧时才查 `FIONREAD`, 看是不是只有一小段
可读数据 (够发就走小帧, 不够则计 `thr` 并返回等下一拍). 每流缓存 `FIONREAD` 的下界
`rx_pending_hint` (每次 recv 扣掉读走字节; 对端新到数据只会让它变大), 因此它 `>= 1387`
时 `append_pollfds` / `next_deadline_ns` / `read_and_send` 都不必进 ioctl; 每流每轮最多
读 128 KiB. 接收端延迟 ACK: 每 8 个按序 DATA 或 5ms 定时回一个, 乱序/重复/FIN 立即回. 这让单核上的 ACK 包数
不再吞掉吞吐 (每 2 帧回 ACK 时高吞吐下 ACK 帧数可达 DATA 的一半, 实测把吞吐卡在
~30 Mbps). 主循环一轮连续排空线缆至多 `kTunnelDrainMaxFrames` (32) 帧: 读到包后不
立刻再 `poll`, 先把队列里的入包批量交给上层; 同一批经 `TcpStreamManager` 的
`begin_local_batch`/`end_local_batch` 包住, 流帧先留在 `RecvState`, 批末
`copy_head`/`consume_contiguous` 把连续段合并成一次最多 64 KiB 的本地 socket 写.
ACK 也在批末按 8 帧/5ms 口径回: 批末 flush 后仍有空洞 (乱序) 或本批收到重复帧时
立刻回 ACK/SACK (不等 5ms 定时), FIN 收到即刷写并立刻回 ACK; 同批内紧随 DATA 的 RST
会丢弃尚未写出的暂存数据 (与 TCP RST 丢弃接收队列一致). 这消除了逐帧写
本地 socket 时每次都在发送上下文触发 loopback 软中断与唤醒的开销, 见下方 profiling 记录.
每个会话的 TCP 活跃流也让 `--business-idle-ms` 看到业务帧, 不会在长连接活着时把会话断掉.

**失效语义**: 会话中断 / 业务空闲到点时, 所有 TCP 流收 RST 并关闭本地与
出口 fd; rekey 失败/超时只丢弃 staged 新代并保留旧代, 不打断现有 TCP 流. 本地 SOCKS 监听不动,
下一个 CONNECT 触发按需重连. `--fec` 与 `--tcp` 可以同时开但互不进入对方路径. **实测** (netns fakeTCP 双向 5% 丢包 + 20ms 延迟, `--tcp-rate-kbps
8192`): 单流 4 KiB 回显与半关闭, 双子流并发, 目标拒绝映射 0x05, 满员拒绝后活跃流持续
数据续命, 无数据超时回收并释放容量后新流成功; 同条件 `scripts/regress-tcp-proxy.sh` 全部通过.
**压测** (`scripts/stress-tcp-proxy.sh`, netns fakeTCP + veth): 0 丢包 500 顺序建毁 + 160 并发
建毁 + 64 流满载 (第 65 条被客户端拒绝, 释放后重建成功), 另有 60 次中止关闭/无数据关闭/
目标拒绝/回显混合操作; 合计 774 个流成功建立, 32 次目标拒绝. 10% / 20% 双向丢包 + 20ms
延迟下 52 / 10 个流成功建立并完成大块与并发小包/半关闭/立即关闭, 另有 16 / 8 次目标拒绝.
各轮两端 `streams` 回到 0, `open/fail/full` 与压测端计数一致, timeout/bad/txsfail 为 0,
fd 与 RSS 不增长. 默认自动探测 (0 档) 下干净 churn 轮两端面板 `rate` 抬到约 11.7 Mbps
(为探测值 `g` 的 90%) 且 `bo=0`; 10% / 20% 丢包轮的生效 `rate` 分别为 `g` 的 67.5% /
45% (温和折扣), 不再要求 `bo>=1` 或压到静态档位. 10% 丢包轮抓到过"流表卡 1 条, `bad`
持续递增"的重复帧死锁, 修复见 `docs/PITFALLS.md` 的 TCP 流代理条; 速率探测/预算/窗口
由 `tests/test_rate_probe.cpp`, `tests/test_link_budget.cpp` 与 `tests/test_tcp_stream.cpp`
覆盖.

**跨主机吞吐** (WSL 所在主机经 WiFi 到有线出口节点, 两端 fakeTCP, 2 条并发 TCP 回显流,
持续 10-22 秒): 整帧化之前平均只有 ~20-30 Mbps, 面板 `thr` 每秒数万次, 平均帧长数百字节,
单核被每包主循环与 ACK 吃满; 改成按整帧 (1387 B) 等令牌, 延迟 ACK 每 8 帧, 主循环批收, ACK RTT 定窗口后, Debug 构建实测上行约 72-91 Mbps, 下行约 72-83 Mbps (该组数字是无 `-O`
的 Debug 构建, 只说明相对提升, 不用于判断绝对 CPU 开销). 同样的长流换 Release 构建后为
上行 125.9 / 下行 122.0 Mbps; 再做热路径优化 (见上节 `FIONREAD` 下界缓存, 批量随机与
EVP ctx 复用) 后为上行 157.2 / 下行 153.9 Mbps, `txsfail`/`bad` 为 0, 探测速率 162-180
Mbps, 窗口约 0.8-1.2 MiB. `perf` 采样 (cpu-clock, 9s) 同一时刻客户端约 4.5s CPU (50%
单核), 服务端约 6.2s (69%), 其中内核网络栈占 57-69%, OpenSSL 占 7-15%, `ga` 自有代码
约 10%; 同一条路径直连内核 TCP 约 385-425 Mbps (上行) / 566-649 Mbps (下行), 差距仍来自
单线程用户态每包 syscall/网络栈成本 (raw socket 每包一次 sendto/recvfrom + netfilter).
因此这是一条"能用"的尽力而为通道, 不是线速替代.

**空闲长连接摊薄窗口** (WSL 主机经客户端到出口节点, 路径 RTT ~134ms, 游戏平台常驻
16-20 条空闲长连接): 旧口径按全部活流均分 8 MiB, 每流窗口只有 410-524 KiB, 单流 TCP
下载 64 MiB 实测 3.05 MB/s, 服务端 `wlim` 每 10s 涨上千; 改为只在有未确认段或待读数据
的流之间均分, 把单流上限放到 4 MiB 后, 256 MiB 单流下载 19.5 MB/s (约 156 Mbps, 此时
`tcp_bud` 162 Mbps 已含 10% 丢包折扣), `win` 4.0 MiB, `wlim` 13, `thr` 55418, 两端
CPU 约 12%.

**单机 1 Gbps 探测上限的 profiling 与热路径优化** (本机 netns fakeTCP 无丢包, 单条
双向回显流, Release 构建, 压测端发送 1 MiB 块持续 9s): 把 `--probe-max-kbps` 设到
1000000 后探测速率能爬到 300-500 Mbps, 但最初应用侧上下行只有约 95-108 Mbps, 重传率
和帧丢率很高. `perf` 显示内核网络栈仍占约 78-82%, 用户态热点集中在重传队列/ACK 处理
以及每包固定开销. 逐项修掉:
- 主循环 timeout=0 取包路径原本每包还做一次 `poll` + 时钟读取; 改为直接非阻塞
  `recvfrom`. 同时 `FakeTcpCable::recv` 合并两处收发缓冲清零与一次多余 payload 拷贝.
- fakeTCP 数据段 1447 B 正好越过默认 1400 B ACK 阈值, 每帧都回一个纯 ACK; 会话选项
  按 8 帧回一次, 握手完成后用 BPF 在用户态之前把对端纯 ACK 滤掉 (数据段仍带 ack 字段).
- 收包缓冲从 1 MiB 提高到 4 MiB (内核对 skb 按 truesize 记账, 原缓冲只够几百个包).
- 重传队列从存整帧载荷改为只存 (stream_id, seq), 发送时按 seq 二分取段; 未确认段
  标记/SACK 覆盖/查段都从线性扫描改为二分. RTO 只重发最早 8 个缺口, RTO 下限提到
  200 ms, SACK 区间上限 32 个 (避免漏报缺口导致已收到的段被重发).
- `checksum_accum` 改为 64 位累加再折叠, `read_and_send`/`Frame` 复用编解码缓冲,
  `mark_data_sent` 命中队尾走 O(1).
同样条件修复后应用侧上下行稳定在 180-200 / 150-180 Mbps (单次峰值 199/176), 干净
链路最终 `txsfail`/`bad` 为 0, 理想运行 `retx` 为 0, 有竞争时仍会有少量丢包重传.
剩余瓶颈仍是单线程每包 raw socket/syscall 与内核网络栈, 1 Gbps 探测上限是安全顶
而不是可达吞吐承诺.

**本地写批处理 (当前)**: `perf` 采样显示 kernel 网络栈占 70-85%, 其中
`TcpStreamManager::handle_data` 写本地应用 socket 触发的 loopback 软中断/唤醒路径
占进程 CPU 约 24-48%. 主循环批排空 + `TcpStreamManager` 批末合并写/延迟 ACK 后,
本机 netns fakeTCP 0 丢包 Release 构建单流双向回显: 默认 `--probe-max-kbps 200000`
下上行/下行 179.2/179.6 Mbps (`retx` 0, `bo` 0); `--probe-max-kbps 1000000` 下稳态
409.5/413.5 Mbps (15s 平均 364/364, `retx` 0), 单向上行 683.7 Mbps / 下行 712.3 Mbps
(线缆 wire 923/943 Mbps, 发送/接收单核 94-99%); 改造前同条件全双工约 100/100 Mbps.
剩余瓶颈仍是单线程 kernel 网络栈.

## 5. 服务端多客户端

### worker 池, 而不是"一个 raw socket 分多路"
`TcpMinState` 天生绑一个四元组 (ISN, seq/ack, `rcv_nxt_` 都在里面). 要在单个 raw socket 上分多路,
就得把状态机拆成 map 并重写收发语义 — 那违反"`carrier/` 一行不改"的硬约束.
所以: 每个 worker 一根 `FakeTcpCable`, 一条会话, `serve_one_client` 复用原来那条已验证的服务端循环.
`--workers` 默认 8, 是**并发上限不是累计上限**, worker 服务完会释放认领槽回到池子.
**代价**: 认领前每个空闲 worker 都看得到同一个 SYN (认领需要它们都看到); 认领后 BPF 立刻收窄
到该对端的四元组, 数据包只进属主那一个 socket, 其余 worker 只放行 SYN. 所以按包成本不再随
`--workers` 增长, 只剩"每个新连接向 N 个空闲 worker 广播一次 SYN".
收窄为什么不会丢包: 属主的匹配集合是原集合的子集 (加了源地址与源端口), 握手剩余的 ACK, 数据, RST 与 SYN 重传都来自同一个四元组; 而空闲 worker 对非 SYN 包原本也只 `continue`.
userspace 的四元组比较保留, 兜住"包在 filter 收窄之前已经入队"的握手窗口.
**被否决**: 认领后给其它 worker 动态加排除项 (要跨 worker 共享认领表, BPF 长度随并发会话数
增长, 排除表过期的表现是 SYN 被丢); 按源端口哈希把连接固定到某个 worker (同样每包 1 份,
但两个客户端哈希到同一 worker 时后者要等前一个会话结束, 破坏共享池).
**实测** (netns fakeTCP 直通, 1ms 间隔 4000 探测, 流量窗内 `/proc/<pid>/task/*/stat` 增量):
单客户端 ~680 pps 下, 改前/改后总 CPU 在 8 worker 为 11.9% → 5.8% (属主约 5%), 64 worker
为 61.9% → 5.3%, raw 收包峰值队列 792 → 3; 双客户端 ~1300 pps, 8 worker 为 19.9% → 10.7%.
改后成本只随"有几个属主在干活"增长, 与 worker 总数无关.

### `claim_peer` 认领 + 必须比较源端口
认领前的 BPF 只放行"目的端口 + SYN", 所有空闲 worker 都会看到同一个 SYN — 认领就是要它们
都看到. 按 `ip:port` 认领, 保证一个客户端只落到一个 worker, 否则 N 个 worker 会和同一客户端
各建会话, seq 空间打架.
**只比 IP 是错的**: 同机两个客户端可能只差源端口, 那样会把 A 的 INIT 喂给 B 的会话,
报 `client failed key confirmation` — 看起来特别像 PSK 配错, 其实不是.

### 空闲 worker 等 SYN 超时不是故障
只回池子重试, 且**不打错误日志**. 否则"2 客户端 + 4 worker"的服务端会在 20 秒后把两条活会话
一起关掉; 八个 worker 每 20 秒刷一次日志还会淹掉真错误.

### 线缆建链的错误分类由 cable 层给, 不靠错误文案
**结论**: `Cable::begin_open()`/`step_open()` 返回
`OpenStatus{kOk,kInProgress,kNoPeer,kEnvBroken}`; `serve_one_client` 返回
`ServeResult{kDone,kFatal}`. 只有 `kEnvBroken` (socket/bind/BPF/权限/源地址) 让整池退出,
`kNoPeer` (没等到 SYN / 握手超时 / 握手被 RST) 静默回池. `kInProgress` 只是非阻塞握手
尚未完成: 调用方把 `fd()` 放进 poll, 在可读或 `next_open_deadline_ns()` 到期时调用
`step_open()`, 不再有阻塞到 `handshake_timeout_ms` 的同步建链.
**理由**: 失败原因只存在于 cable 层, 载荷层无从判断; 分类必须和"给人看的文案"解耦. 第一版用
`err.find("timed out waiting for SYN")` 做控制流, 改文案或加分支时不会报错, 只会把八个 worker
一起带走 (见 `PITFALLS.md` 的"致命性误判"一节). 枚举还让"新增失败点"变成编译期问题.
**被否决**: 字符串匹配 (原实现); 以及在 `serve_one_client` 里无差别重试所有失败 — 那会把真正的
权限/BPF 问题变成静默空转, 永远不报错.
**代价**: `cable.h` 接口变了; 新增失败点必须在两个实现里各选一个分类, 选错的表现是
"该重试的退出"或"该退出的重试".

## 6. 安全: 威胁模型与取舍

### 威胁模型 (一切取舍的前提)
- 合法用户: 只有本人. **可以停机部署, 但前提是当时不在用它打游戏.**
- 关心: 抗伪造 INIT (已完成). 不关心 / 暂缓: 多用户多密钥, 身份隐藏, 路由绑定.

**为什么砍掉 per-peer 密钥环**: 它的两个价值在当前前提下都不成立 — "吊销一台设备不影响其他"
在只有一台设备时没有意义; "换密钥免停机"在可以停机部署时没有意义. 安全收益为零, 不做.
WireGuard 的静态公钥身份, Noise_IK 全搬, AllowedIPs, 身份隐藏同理, 全部不搬.
"响应方私钥泄露 + 流量日志能还原谁连过"那条已知限制, 判断为不算缺陷.

**两条关键约束**:
1. **rekey 不能打断游戏**. "能停机"只适用于主动选的维护窗口; 自动 rekey 若走"断开重连"会在团战中断线.
   现在的做法是**无缝换代** (见下), 中断窗口是 0, 所以可以按墙钟触发; 有问题的从来不是"换密钥",
   而是"用断开连接来换密钥".
2. **客户端 IP 会变** (运营商几天一次, 多在凌晨). 所以抗伪造 INIT 不能用静态白名单,
   IP 一变就连不上, 凌晨变了早上才发现.

### 已做: 无缝 rekey (`--rekey-ms`, 双代会话)
WireGuard 的形状: 换密钥只换**代**, 不碰已建立的连接. `SessionSet` 同时持有:
- `cur`: 当前收发主用;
- `staged`: 已算出密钥, 但还没被对端确认;
- `retired`: 被替换下来的旧代, 只收不发, 保留 10s (覆盖对端最后一个在途帧).

**提升判据是"收到 staged 上的第一帧"**, 不是"我们发完 FINISH 就切". 那一帧才证明对端也
算出了同一套密钥; 发送方向提前切会把所有在途帧封在新密钥下, 而对端可能根本没收到 FINISH.

**为什么不直接改 `Session` 里的密钥**: 记录层 counter 与块号是 nonce 的一半, 归零就是 nonce
复用; 重放窗口还留着旧编号, 新代的低编号会被当成"过旧"静默丢掉. 每一代做成独立对象,
计数器从 0 数起, 重放窗按代隔离, 这两件事都不必再想.

**协议流程** (只有发起方/客户端驱动, 两端同时发起会让两套提升顺序无法协调):
1. 已建立 + 无进行中的 rekey + `tns >= next_rekey` 时发 INIT, 150–400ms 抖动重发;
2. 收 RESP 后发 FINISH, 把新代放进 `staged`, 并立刻用**新代**发一个 PING — 这一帧才是
   让服务端提升的触发; FINISH 与 PING 一起按 150–400ms 重发;
3. 3s 未确认: 丢弃 `staged`, 旧代继续用, 5s 后重试. **不断流, 不 RST**;
4. 提升后 `tx->set_session(cur)` 与 `rx->set_session(cur)` 成对切换, 下一个周期从当下重新计时.

**服务端**: 会话存在时, 外层头解不开的包交给独立的 rekey 握手 (与首次握手的 `pending` 分开).
INIT 一处理完就把新代放进 `staged`, 不等 FINISH — FINISH 丢了也能靠对端第一帧新一代数据提升.
握手 10s 过期 (未收到 FINISH, 或收到 FINISH 但未收到对端第一帧新代数据都算), 未确认的新代作废, 旧代不动.

**rekey 沿用当代握手格式**: 握手帧仍是随机外观的定长帧, FINISH 仍要发. 两端必须同版本.

**价值上限 (要认)**: 前向保密已经由每次连接新派生的 X25519 提供; PSK 泄露时 rekey 也救不了
(新密钥仍从同一把 PSK 派生). 它真正的价值是把"一次性拿到会话密钥"的窗口从"连接寿命"压到
一个 rekey 周期, 并让密钥老化与游戏流量解耦. 默认 10 分钟; `0` 关闭, 非 0 时下限 1000ms
(再小就没有稳态可言, 握手 RTT 抖动本身就在几百毫秒量级).

**已知的代价**: 每代带 record/block 两套 8192 位重放窗 (各约 1 KB, 加随机池约数 KB) 与最多两代旧密钥; 换代瞬间对端可能
在两代上各收到几个包, 由 `SessionSet` 按代试解. 这些都只在 rekey 窗口内发生, 稳态开销为零.

### 已做: INIT 单调时间戳防重放 (`ga/5`)
旧 INIT 被路径上的被动观察者原样录下后可以永久重放: `mac1` 只认 PSK, 不认新鲜度.
没有这道门时, 一个历史的 `INIT` 就能让响应方每次重做 X25519 keygen + 4 次 HKDF,
回一个最大 255 B 的 `RESP` (对最小 128 B 的 `INIT` 约 2 倍字节放大), 稳态 rekey 里
还会用一个旧代替换掉 `staged`; 首次握手处于 `kWaitFinish` 时, 字节不同的旧 `INIT`
会重启进行中的合法握手, 让对端的 `FINISH` 白做.

**做法**: `ga/5` 在 INIT 体里加 8 字节大端单调时间戳 (`InitMsg::timestamp_ns`),
落在覆盖流里并进入 `mac1` 与转录哈希, 中间人改不了也不可伪造 (没有 PSK 过不了
`mac1`). 响应方用 `InitReplayGuard` 按连线记住已接受的最大值, 只放行严格更大的
`INIT`; 不新的回 `Step::kReplay` — 不碰曲线, 不动状态, 不回包, 主循环也不把它计入
外层头错误. 首次握手的 `pending` 与每轮 rekey 的响应方共用同一个门, 所以重放上一轮
甚至首次握手的 `INIT` 都挡得住.

**不要求两端时钟同步**: 时间戳是发起方 `steady_clock` 的读数, 响应方不做跨机或对墙钟
的比较, 只比同一发起方先后两帧; 所以状态只是一份 8 字节高水位 (没有表可满), 也不受
NTP 回拨影响. 相同 `INIT` 的完全重传在 `Handshake::on_init` 里先被字节比较接住,
直接回缓存的 `RESP` (不重新裁决, 不重做曲线), 不算重放; 发起方每次新 `begin()`
(首次, rekey, 重连) 都从自己的单调时钟取严格递增的值.

**边界与残余风险**: 高水位属于一条连线 (worker 的一次 `serve_one_client` 生命周期),
新连接重新计数; 客户端整机重启后 `steady_clock` 归零, 但旧连接在重启期间已经断开或超时.
在 `kWaitFinish` 窗口内重放当前这轮 `INIT` 的原字节与合法重传无法区分, 必然会再回一份
相同的缓存 `RESP` — 这是丢包重传的固有行为; 每条 `INIT` 至多触发一次曲线运算, 放大仍
以 2 倍为上限, 且需要拿到当前在途的 `INIT`. 握手线格式变更, `ga/4` 与 `ga/5` 不互通,
两端必须同步升级.

### 已做: 单帧密钥确认失败只忽略, 不终止握手
`RESP` 的 `tag_r` 与 `FINISH` 的 `tag_i` 是对整段转录的密钥确认. 之前校验失败会把
`Handshake` 置 `kFailed` 并返回 `kFatal`: 路径上的观察者重放一份历史合法 `RESP`
(覆盖流与 4 字节头都合法, 只是 tag 对不上当前转录), 就能让发起方立刻中止首次握手
或整轮 rekey; 翻转一位在途 `FINISH` 也能让响应方销毁待完成的握手. 攻击者不需要
PSK 就能造成破坏, 问题不是放大而是单包干扰.

**做法**: `tag_r` / `tag_i` 不匹配返回 `Step::kIgnored`, 状态机原地不动: 发起方
留在 `kWaitResp` (保留临时私钥, 清掉已派生的候选密钥), 响应方留在 `kWaitFinish`
(保留本轮 `kc_init` 与转录哈希), 合法帧重传仍能完成握手, 最坏只是等到整体超时.
失败计数进 `Handshake::key_confirm_failures()`, 主循环每个握手对象只打一行日志:
不再一包一报刷屏, 排查时仍能看到 `key confirmation failed`. `peer_opts_` 也移到
`tag_r` 验过之后才赋值, 重放的旧 `RESP` 不会先把旧会话选项写进本轮.

**边界**: `kFatal` 仍留给真正无法继续的错误 (会话选项被拒绝, 内部密码学调用失败等).
无 PSK 的伪造包过不了 `mac1` 与覆盖流, 本来就是 `kIgnored`; 这一条只改"历史合法帧
被重放或被改动"那一层.

### 已做: rekey 探针改为固定窗口配额
服务端会话活着时, 外层头解不开的包都要按 rekey 握手试一次 (`cover_frame` + `mac1`
= 2 次 HKDF), 不设限会被垃圾洪泛按包率烧 CPU. 旧实现是"一次探测后 50ms 内不再
探", 而且**每个被挡的垃圾包还会把窗口再推后 50ms**: 垃圾流只要每秒 20 个, 卡在
每个 50ms 边界前, 合法客户端每 150-400ms 重发一次的 `INIT` 就会永远落在被推后的
窗口里 — 会话不破, 但整轮 rekey 被饿死, 密钥永不轮换.

**做法**: `RekeyProbeGate` 改成固定 50ms 窗口配额, 每个窗口最多 8 次尝试
(`kWindowAttempts`). 一个垃圾包只花掉一次配额, 不会锁死整个窗口; 要把整轮 rekey
继续饿死, 垃圾包率得从 20 个/秒抬到 8*20 = 160 个/秒以上, 并且仍要抢先占满每个
窗口的 8 个名额. 最坏探测频率仍被钳在 160 次/秒, 洪泛下 CPU 有上界 (一次探测约
2 次 HKDF), 且时钟回退按新窗口处理, 不会把门卡死在全拒状态.

**残余风险**: 配额是每 worker 一份的内存状态, 挡不住持续 160 个/秒以上的定向
垃圾流把每个窗口先填满 — 那是"路径上已经有能力持续注入垃圾包"的前提, 属于链路
洪泛层的问题; 本条修的是"20 个/秒就能稳定饿死 rekey"的放大.

### 已做: fakeTCP 载体加固 (校验和 / 盲 RST / 窗口 / ISN / SYN 占位)
TCP 段在记录层 AEAD 之外, 构造合法形状的伪造段不需要 PSK; 而 TCP 头, seq/ack, ISN 与
校验和都在 `carrier/` 内部, 载荷层看不到, 这是动这个冻结层的唯一理由.

- **校验和**: `FakeTcpCable` 打开 `RawTcpConfig::verify_checksum`. `RawTcpSocket::recv`
  丢弃 IP 或 TCP 校验和不符的段并计入 `rx_malformed` (面板 `CABLE bad` 可见), 伪造/损坏段
  不再进状态机. `raw-*` 诊断保持默认关: 同机回环上本机 TCP 栈的段可能带
  `CHECKSUM_PARTIAL` 占位符, 全拒会误杀 (文件头第 3 条); 真线上两端都由 `build_segment`
  写完整校验和.
- **握手期盲 RST**: `TcpMinState::acceptable_rst` — 主动端 SYN-SENT 只认带 `ACK` 且
  `ack == iss+1` 的 RST (RFC 793); 被动端 SYN-RECEIVED 只认 `seq == rcv_nxt_` 的 RST.
  `cable::open` 只有通过这道校验的 RST 才中止握手, `on_inbound` 也不再让盲 RST 推进
  `kReset`; 已建立连接忽略全部入向 RST 且整段丢弃 (不从中取载荷).
- **接收窗口上限**: established 下 `end - before` 超过通告接收窗口
  (`scaled_window(advertised_window, window_scale)`) 的段直接丢弃, 不推进 `rcv_nxt_`,
  不回 ACK, 计入 `rx_out_of_window`. 以前单个伪造远 seq (如 +2GB) 会把 `rcv_nxt_` 推飞,
  之后每一帧合法数据都被判成重复并逐帧回 dup ACK. 旧 seq 的重复段仍按真实 TCP 形状回
  dup ACK. SYN-SENT 的 SYN-ACK 也要求 `ack == snd_nxt_`, 防止错 ack 的伪造 SYN-ACK
  直接把连接推成 established.
- **ISN 随机源**: `random_u64` 失败时 `open()` 返回 `kEnvBroken` (不再悄悄退化到
  `mono_ns()`); 只有重传抖动允许退回时钟. `generate_isn` 从 FNV-1a 改为带密钥的
  SipHash-2-4 (四元组 + 4ms 时间桶, 64-bit secret 经 splitmix 展开成两个 key word).
- **不完整握手的占位**: 服务端等最终 ACK 的超时从 4s 压到 2s; `AcceptGate` 对同一源 IP
  最多放 `kMaxPendingPerIp` 个未认证槽位 (已认证会话与被顶掉的旧槽不占额度), 同 IP
  换源端口伪造 SYN 只能占住有限 worker. 分布式伪造源地址仍只能靠部署侧限速: 公网服务端
  入向端口加初始 SYN 的 nftables rate limit, 写法见 `docs/OPERATIONS.md` 的"防火墙"一节.

**残余风险**: 校验和与窗口上限挡的是无状态伪造与损坏; 能观察到 seq/ack 的 on-path 攻击者
仍能构造"形状完全合法"的段 (真实 TCP 同样如此), 载荷完整性仍由记录层 AEAD 保证.

### 已做: 密钥材料在原址擦除
`Handshake::wipe()` 与 `Session::~Session()` 原先把 `keys_`, `outer_tx_`, `outer_rx_`
拷进栈上 `flat` 再擦 `flat`: 被 `OPENSSL_cleanse` 擦掉的是副本, 对象成员里的 PSK 与
会话密钥原封不动, 等内存复用才被动覆盖. finish 掩码, 密钥派生失败/重试路径, 以及从
文件或十六进制读入 PSK 的临时缓冲也都只在部分路径擦除; X25519 共享秘密 `dh` 用完未擦.

**做法**:
- `wipe_key_schedule()` 逐字段原地擦 `c2s/s2c/kc_init/kc_resp`; `Handshake::wipe()` 擦
  `psk_` + 密钥表 + 释放临时私钥; `Session::~Session()` 擦密钥表与方向外键
  `outer_tx_/outer_rx_`. 重试或密钥确认失败清候选密钥时也走原地擦除, 不靠赋值覆盖.
- `on_init` / `on_resp` 的 X25519 共享秘密 `dh` 在 `derive_keys()` 后立即擦, 成功/失败
  都擦.
- `encode_finish` / `decode_finish` 的派生 mask 与明文 body 在所有返回路径擦除;
  `cover_frame` 失败分支也擦已生成的流; `derive_keys` 失败原地擦输出密钥表.
- `parse_psk` 改为单一出口, 无论成功/失败都擦栈上 32 字节 `buf`; `load_psk` 擦读文件
  的栈缓冲 `buf` 和局部 `text` (含失败路径).
- 新增单测验证 `Handshake::wipe()` 后 `keys()` 四个成员全零, 以及 `Session` 析构后
  对象存储里不再留有会话密钥字节.

**边界**: `OPENSSL_cleanse` 防的是编译器把清零优化掉, 挡不住 OS 交换/核心转储或进程内
其它副本: `--psk-hex` 本来就会进 `argv` 与 `TunnelArgs`, `psk_to_hex()` 的返回值归调用方
所有. 这里保证的是密码学对象自己保有的 PSK, 共享秘密与会话密钥在生命周期结束/交接后
不再留在原址.

### 已做: 低危项收口 (回绕 / 缓存上限 / rekey 选项 / PSK 文件权限)
- **`k+m` 回绕**: `parse_shard_header` 与 `BlockReceiver::feed` 原先把 `k+m` 截成
  `uint8_t` 再判上限, `k=16, m=241` 会绕成 1 并通过校验, 占住槽位并污染统计. 两处改为
  `unsigned` 求和并同时校验 `k <= kMaxDataShards` / `k+m <= kMaxTotalShards`.
- **无界映射**: `LayeredSender::aflows_` (按 flow ID 的节奏状态) 上限
  `kMaxAdaptiveFlows = 128`, 满时淘汰没有 pending 的最旧条目; 若全在攒批, 先把最旧那条
  按当前死线 flush 再丢状态, 不静默丢包. `ExitRelay::dns` 上限见"域名在出口侧解析"一节.
- **rekey 选项**: 响应方 rekey 握手原先没设 `negotiator_`, 会原样回显任意 12 字节; 现在
  显式要求全零 (rekey 沿用当前块层配置, 不重新协商), 非零返回 `kFatal`; 发起方收到非零
  回显也丢弃该代并计入 fallback.
- **`--psk-file` 权限**: 打开后先 `fstat`, 组/其他人有任何权限位 (即不是 0600/0400 这类
  owner-only) 就拒绝读取并退出 2; `keygen --out` 落盘本来就是 0600. 提示文案要求 `chmod 600`.
- `Handshake::feed` 里重复且不可达的 `role_ == kInitiator` 分支已删除.
- **保留的边界**: 域名解析已异步化并有 2s 超时/2 次重试/5s 负缓存/并发上限 (见"域名在出口侧
  解析"一节); 出口中继仍允许目标为回环/私网/元数据地址 — 静态映射到 `127.0.0.1` 与内网目标
  是合法用法, 且本地 SOCKS5 默认只绑回环, 客户端与出口共享 PSK 是信任边界. 如果将来把客户端
  视为不完全可信, 需要另加目标白名单/私有地址拒绝, 那会同时改掉静态映射的现有语义.

### 已做: PSK 认证的 `mac1`
先分清两种威胁:
- **伪造 INIT 试图连入**: `tag_r` / `tag_i` 双向密钥确认已挡住 — 没有 PSK 过不了 `tag_i`; 不用改.
- **伪造源的 INIT 洪泛打 CPU / 反射放大**: 原先响应方收到 INIT 就无条件做 X25519 keygen + derive
  + 4 次 HKDF, 且 `RESP` 68 B > `INIT` 56 B, 约 1.2× 放大. 这才是要防的.

**实际采用方案** (优于 cookie 往返, 且无需改帧格式之外的东西): 两端本来就有对称 PSK
(与 WireGuard 公钥公开不同), 且可停机同步升级, 所以在 `INIT` 末尾直接加 16 字节
`mac1 = HKDF-SHA256(salt = PSK, ikm = INIT 前缀, info = "ga/5 init-mac")[0..16]`,
当前最小 `kInitLen=92` 与 `kRespLen=80` (帧总长随机落在 `[128,255]`). `Handshake::on_init()` 在生成临时 X25519 密钥
与变更状态之前先解覆盖并校验 `mac1` (共 2 次 HKDF, 0 次 ECDH), 不通过直接 `Step::kIgnored` 静默丢弃:
0 反射放大, 不打断 `kWaitFinish` 中的合法握手, 0 额外 RTT.

**代价 / 注意**: `mac1` 改变握手线格式, 两端必须同步升级二进制, 不能灰度; 回滚也必须两端一起回滚.

### 已做: 握手帧去魔数 (`ga/2`)
`INIT/RESP/FINISH` 的首字节原先固定为 `0x11/0x12/0x13`, 配合两个 0 字节和恒为 0 的
`peer_id`, 是一条不需要解密的 4~8 字节规则. `ga/2` 把字段顺序改成
`salt(16) | 掩码后的消息体 | mac/tag`, 消息体用 `HKDF(PSK, salt)` 派生的掩码异或;
`FINISH` 的掩码密钥取自会话密钥 `kc_init`, 因为转录哈希 `th` 在线上可被被动还原.
`mac1` 覆盖 `salt + 掩码体`, 长度不变 (72/68/20).

分流不再看首字节, 改为"连接状态 + 定长": 空闲只接 72 B INIT, 等 FINISH 时接 20 B
FINISH. 代价是任意 72 B 垃圾都会触发 2 次 HKDF; 现有 8 个 worker 上限兜住并发,
公网部署可在 nftables 对入向端口加 `limit`. 同样是两端同步升级, 不能灰度.

### 已做: 握手帧随机定长 + 会话外层头 (`ga/3`)
`ga/2` 之后仍有几类可直接匹配的单包常量: 握手帧固定 72/68/20 B; 记录层头 12 B 明文
`type|flags|len|counter`; 片头 11 B 明文含首字节 `0x04`; FEEDBACK 固定 80 B, PING/PONG 44 B.
`ga/3` 分两层把它们一起收掉:

- **握手**: 三帧总长统一在 `[128, 255]` 内独立均匀抽取, pad 追加在末尾. `INIT/RESP` 的
  消息体, pad, `mac1/tag` 全部落在 `HKDF(PSK, salt, "<version> frame-cover")` 派生的覆盖流里
  (ga/3 时为 `"ga/3 frame-cover"`, ga/5 起为 `"ga/5 frame-cover"`),
  `FINISH` 整帧 (header|tag|pad) 都被掩码. 接收侧先解覆盖再校验 `mac1`, 空闲态每个垃圾包
  花 2 次 HKDF (原为 1 次). **线上只剩 salt (16 B) 一个明文引导随机值**.
- **会话**: record 与 shard 共用 20 B 外层头 `seed[8] | masked[12]`,
  `masked = (kind | inner[11]) XOR ChaCha20(outer_dir_key, seed)`. `kind=1` 是记录帧,
  `2` 是片; 记录层内层去掉恒 0 的 `flags`, 片的内层 11 B 保持原布局 (`0x04` 仍在,
  仅是解掩码后的校验). 外层外键在构造 `Session` 时派生一次, 热路径每包只跑
  ChaCha20 keystream, 不调用 HKDF.
- **控制帧 pad**: 从 `[80,127]` B 取目标长度, 仅在目标大于帧本身时补齐. 当前 PING/PONG 载荷
  24 B, 无填充 60 B, 线上总长 80..127 B; `ga/7` 的 FEEDBACK 载荷 84 B, 无填充 120 B,
  线上总长 120..127 B. 这两个范围都含外层头和 tag. pad 在 tag 之后, 不认证; 数据帧/填充帧不允许 pad.

**价值上限**: mask 不是机密性 (持有会话密钥者可还原), 也不抗流量形状分析 — FEC 的
片数, 等长片, 突发节奏仍然可见. 它只把"单包规则就能命中的常量"提高到"必须持有密钥
并逐包解密". 握手帧只有 `salt` 明文, 会话帧只有 `seed` 明文, 两者都是引导用的均匀
随机值, 无法再隐藏; 控制帧的尾部 pad 仍是明文随机字节 (不认证). 代价是每包多 8 B
(记录+8, 片+9) 和一次 ChaCha20 keystream; 控制帧平均多几十字节 pad. 线格式不兼容,
两端必须同步升级, 不能灰度.

**热路径两处固定开销**: 每记录取 8 B seed 与控制 pad 原来逐条调 `RAND_bytes`, 而 OpenSSL
3 每次都要走 provider/DRBG 查找; 现在 `Session` 内一次取 1024 B 公开随机池分片使用 (seed
仍逐条不同, `mask12` 的 nonce 绝不复用). `crypto/keys.*` 的 AEAD 与 ChaCha20 keystream
原来每次 `EVP_CIPHER_CTX_new/free` 并重查 cipher; 现在按线程方向缓存 ctx, cipher 与
ivlen 只配一次, 每条记录只换 key 与 nonce, 失败即 drop 下次重建 (跨会话/多代不会带着旧
状态).

### 被否决的方案: 空闲触发 + 显式 RST 断开
早期讨论过"业务空闲 5 分钟 + 会话年龄 10 分钟时, 用显式 RST 断开并重新握手". 它被无缝换代
取代, 原因有三个, 每个都足以单独否掉它:
1. **判定条件有悖论**: 打游戏时有流量 → 不触发; 停下来没数据要保护 → 才触发. 而真正想压窗口的
   恰恰是长时间在线的会话.
2. **RST 断开在已建立连接上不再有确定性**: 已建立的连接忽略入向 RST (那是防中间盒伪造的
   必要行为, 见 `PITFALLS.md` 的"环境陷阱"一节). 想靠 RST 让对端回池, 就必须先开一个
   "重连期例外", 那等于把刚刚修好的攻击面重新打开.
3. **哪怕只在空闲时断, 一次短断也可能撞上一次刚开的对局**. 无缝换代的中断窗口是 0, 没有
   理由再选一个非 0 的方案.

**什么时候需要重新评估**: 流量模型变成长时间高吞吐 (逼近 2^32 块), 或威胁模型变成
"攻击者能一次性拿到会话密钥, 但不能持续访问机器". 后者现在已经由默认 10 分钟的 rekey 覆盖.

### 明确不做 (含理由)
- **per-peer 密钥环 / 多用户多密钥**: 理由见本节开头的威胁模型.
- **静态公钥身份 / Noise_IK 全搬**: 不需要"谁能连"的密码学授权.
- **身份隐藏**: 明确说不是缺陷.
- **AllowedIPs 路由绑定**: 四层 UDP 隧道 + flow_id 在载荷里, 不是三层 VPN.
- **双密钥无缝切换**: 状态机复杂度与收益不匹配.
- **静态白名单 / 分级令牌桶 / 简化 cookie**: 前者不适应 IP 变化; 后两者在两端共享 PSK 的前提下,
  直接用 `mac1` 更省 (不多一个 RTT, 不改状态机).
- **fail2ban 防 INIT**: 它是日志驱动的**事后**封禁. 拒绝日志在 ECDH 之后才打印 (门站不到 ECDH 之前);
  伪造源会让它封掉无辜 IP, 等于把反射流量引给第三方; 客户端 IP 凌晨会变, 碰上握手失败会把
  自己的新 IP 封了. 给同机 SSH 加 fail2ban 值得, 给 fakeTCP 的 INIT 加不值.

### 附: WireGuard 的四层与本项目映射
| WireGuard | 作用 | 本项目 |
|---|---|---|
| `mac1` (无状态对称 MAC) | 未授权包静默丢弃, 不进 ECDH | **已落地 PSK 版** |
| `cookie reply` + `mac2` | 先证明"能收到回包", 限速才有意义 | 未采用: 共享 PSK 下 `mac1` 更省 |
| TAI64N 时间戳 | 防重放旧 INIT 踢掉合法连接 | **已落地等价目标** (ga/5): INIT 单调时间戳 + `InitReplayGuard` (见上), 只比同一对端自身先后, 不要求时钟同步 |

三层治的病不同, 别混: **mac1 治反射放大, cookie/mac2 治伪造源打 CPU, 时间戳治踢线**.
WireGuard 自己承认"mac2 生效前那波 INIT 照样做 ECDH". 原文: <https://wireguard.com/protocol>.

## 7. 主循环: 事件驱动, 不是轮询

游戏包在**另一个** socket 上, 只有主循环从隧道 `recv` 醒来才会被看到, 所以"轮询粒度"曾经真的
就是"每个包上的固定延迟". 现在主循环不再靠 `recv(timeout)` 空转: 线缆 fd, 每个出口/入口 socket
一起进 `poll`, 超时取最近的死线 (块层攒批/交织/重组, 反馈, 探活, 采样/日志, 判活, 全部由
`next_deadline_ns()` / `next_timer_ns()` 给出). `recv(0)` 仍然**至少读一次**, fakeTCP 的延迟 ACK
仍按时推进, 所以延迟与 ACK 语义不变. **实测**: 轮询 3ms 粒度下平均每个包固定多等 4.17ms
(max 6.06ms), 压到 1ms 粒度 avg 1.51ms (max 2.15ms); 事件驱动后同一条 loopback 中继链路
100 包从 avg 1.67ms 降到 0.38ms, 空闲 5s 的 CPU 增量为 0.

两条必须守住的不变量, **踩过两次, 症状都是"CPU 打满"而不是报错**:

1. **死线在过去 ⇒ 这一轮一定把它推走.** "到点了但这一轮什么都不做"的分支 (比如还没有会话
   时的采样/日志周期) 也必须先推进 `next_*_ns`, 否则 poll 超时恒为 0, 主循环退化成空转.
2. **毫秒换算必须是 int64.** `(args.idle_ms + 1) * 1'000'000` 是两个 int 相乘, 30s 就溢出,
   死线落到过去 — 与上一条同一个症状.

任何往主循环里塞轮询的改动都要重新量这三件事: 空闲 CPU, 中继 RTT, 丢包数.

控制面同样不再有阻塞式等待. Phase 0 把阻塞点换成非阻塞原语: fakeTCP 建链由
`begin_open`/`step_open` 分步推进, 客户端 `--peer` 解析走 `PeerResolver` 分步驱动 c-ares
(字面地址立即完成, 域名由 poll 推进). Phase 1 再在控制面加一层最小协程, 把外层重连
状态写成线性流程, 数据面状态机保持原样.

### 控制面协程: 只写线性流程, 数据面仍是同步状态机
- `src/util/task.h`: 最小无栈协程 `Task<T>` / `Task<void>` (C++20, 懒启动, 对称转移).
- `src/util/control_loop.*`: 单线程 `ControlLoop`, 复用 `poll` 统一管理 fd 等待与定时死线,
  提供 `await_poll` / `await_events` / `await_readable` / `await_writable` / `await_timer` /
  `sleep_ms` 以及 `CancelSource` / `CancelToken`. 不新增线程, 不引入三方运行时; poll 仍是
  唯一的等待来源.
- 客户端 `control_flow()` 把 等本地流量 → DNS → fakeTCP 建链 → 会话 → 闲时等待 → 重连退避
  写成一条顺序协程; 真正跑包与定时器的 `run_session()` 原样作为普通函数调用.
- 服务端每个 worker 的 `server_worker()` 用协程串起 等 SYN (`open_cable` 的 `await_poll`) →
  同步跑 `run_session()` → 50ms 冷却; 数据面主循环本身一行未改成协程.
- **硬边界: 每包路径禁止 `co_await`.** 协程帧分配/恢复与调度开销在热路径上是负收益, 还会
  破坏 `std::span` 指向临时缓冲区的生命周期假设与显式状态机的确定性时序; 这里只允许在
  秒级/分钟级的控制面边界挂起. 需要取消时由 `CancelSource` 触发等待返回 `kCancelled`,
  不在数据面每包路径做取消检查.
- 这套改动解决的是控制面可读性与可维护性, **不减少 `poll` 调用次数, 也不降低每包系统调用
  开销**; 若目标是后者, 应单独评估 `epoll`/批量收发, 不能归因于协程.

## 8. 实时面板: monitor.sock + ga-observer Web

日志面板 (`--log-ms` 默认 10 秒一行, journald) 适合事后翻看, 不适合盯着看: 没有历史曲线, 也没法把一条
路径上的 worker/流/预算放在同一屏比较. 旧的内置 TUI 和主程序强耦合 (同一二进制, 原生结构体 +
build id 校验), 改一点看板就要重启两端隧道. 现在拆成: 主程序只在本地 Unix socket 上提供稳定
JSON 快照, `ga-observer` 作为独立常驻进程采集指标/日志并提供只读 HTTP Web UI.
界面布局与 `--once` / `--once --recent-average` 文本格式见 `README.md` 的"实时面板"一节; 这里只记数据链路与取舍:

- **数据源**: 每个进程持有一个 `MonitorHub`, 服务端每个 worker 一个槽位, 客户端单槽;
  在 `min(--stats-ms, --log-ms)` 采样时刻 (默认 2s) 把面板同口径的计数装成 `SlotSnapshot` 发布;
  journald 面板按独立的 `--log-ms` (默认 10s) 打印, 两者共用同一次采样. 主循环只做一次短互斥
  拷贝, 不碰 socket; 展示与日志不会出现两套口径.
- **JSON 线格式**: `WatchServer` 独立线程监听 `AF_UNIX`, 每次 epoch 变化把整份快照编码成一行
  JSON (NDJSON, `magic=GAW2` + `proto=18` + build id) 推给所有已连接观察者; 新连接立刻收到
  当前帧. 快照还带实例元信息 (`instance`, `tcp_enabled`, `socks5_bind/port`, `peer`,
  `listen_port`) 与墙钟时间戳 (`sampled_wall_ms`), 供 observer 自动发现和跨主机曲线使用.
  编解码用 header-only 的 `nlohmann/json`, 序列化只在 WatchServer 线程做, 不进数据面主循环.
  权限 `0660`, 只读无命令面; 版本校验仍是 proto 与 build id 精确匹配, 不做跨版本兼容.
- **日志源**: monitor.sock 只传实时统计快照; 事件日志和周期文本日志仍走 stdout -> journald.
  observer 按发现的实例映射 unit 名 (`ga-client@<profile>`, `ga-server`) 拉 `journalctl -o json`
  子进程, 测试/开发可用 `--log-file <id>=<path>` 直接 tail 文件; 每个实例保留有界日志环.
- **ga-observer**: 独立 C++ 可执行 + systemd unit, 不链接数据面. 单线程 poll 事件循环:
  周期扫描 `/run/ga-*/monitor.sock` 自动发现所有本地实例, 维护每个 worker 的曲线环形缓存
  (默认 600s, 可配置), 对外提供静态前端 + `/api/instances` / `snapshot` / `history` / `logs` /
  SSE `stream`; 只读 GET, 无命令面. 客户端默认监听 `0.0.0.0:8080`, 服务端内部模式默认
  `127.0.0.1:4043`; 可选 `--token` 校验只读 API.
- **前端**: 原生 HTML/CSS/JS (无构建步骤/框架, 无外链 CDN), 静态文件安装到 `/opt/ga/web`, 直接读盘
  所以改前端无需重启 observer. 默认等宽字体, 字体族/字号, 亮暗/跟随系统主题, 宽度响应式布局
  都可配置并存 localStorage; 统一 UTF-8, 不再有 ASCII/Unicode 两套输出. 图表用 Canvas 绘制,
  日志面板支持回溯/过滤/暂停/跟随. 链路预算卡片把 UDP cap 与 TCP bud 之和超过 probe R 的重叠
  部分画成双色斜纹共用段, 图例单列共用速率; 主页面与术语表页每次刷新随机选一个 emoji 作为 favicon.
  Web 面板按实例在 localStorage 记住上次选中的 worker, 切换实例或刷新后恢复; 首次拿到快照时若该
  worker 不活跃则自动回落到另一个活跃 worker, 手动点选 worker 也会更新记忆.
  界面文案在 `web/i18n.json` (zh-CN/en), 终端日志字段, 离线工具
  字段与 Web 面板指标统一收录在 `web/glossary.json` v2: `groups` 存分组 kind/order/双语标题与面板级
  notes, `terms` 按稳定 ID 索引, 每条带 `groups` 数组与双语 name/full/help, 可选 abbr/unit, 同一
  概念可跨组共享; 默认语言跟随浏览器 `navigator.language` 并回落英文, Settings 可切换并存
  localStorage; 日志搜索支持子串与正则开关 (无效正则提示错误), 日志时间格式可选跟随浏览器/24 小时制/
  12 小时制. 指标卡片与图例用缩写, DETAIL 以本地化名称为主副显 raw key, 值连同单位保持单行不截断;
  本地化名称放不下用省略号, raw key 放不下换到下一行. 术语帮助在悬浮/聚焦/点击时
  以 tooltip 弹出. 术语表渲染抽成共享控件 `web/glossary.js` (`window.GAGlossary.mount`), 顶栏
  Glossary 弹层与独立页面 `web/glossary.html` 复用同一控件与数据; 独立页面支持搜索, 分组折叠,
  范围筛选 (全部/面板指标/日志字段/离线工具) 与语言/主题切换, 由生成物 `web/glossary-data.js` 内联
  术语和控件文案, 不依赖 fetch 或 ES module, 可直接以 `file://` 双击离线打开; `ga-observer` 也提供
  `/glossary.html`. 趋势图点击或右上角按钮打开大图, 悬浮在常规/大图画布上显示十字线, 时间与各序列
  详细值. 纯函数抽在 `web/core.js` 供浏览器与 Node 共用; 开发期在 `web/` 内用 Node >= 20 + Prettier
  格式与 `node:test` 单测, `web/tools/embed-glossary.js` 生成/校验离线数据包, 只作用于 `web/` 且不部署.
- **ga-tui**: 独立终端前端可执行, 只通过 `ga-observer` HTTP API 取 `/api/instances` /
  `snapshot` / `history`, 不直接读 monitor.sock; 恢复旧 TUI 的 OVERVIEW / FOCUS / CHART /
  DETAIL 渲染层 (放在 `src/observer/tui/`, 去掉 peer loss 图表与字段, 历史曲线按 observer
  12 列口径). 选中远端实例时打开 `/api/instances/<id>/stream` SSE 订阅保持 observer 按需
  拉取, 其余数据轮询 HTTP; 启动时校验 `/api/meta` 的 proto/build id, 不匹配直接报错.
  会话内按实例记住上次选中的 worker, 切换实例或首份快照到达时若该 worker 不活跃则回落到
  首个活跃 worker, 手动 j/k/方向键/数字键也会更新记忆.
  ga-tui 本身不读配置文件 (保持纯 HTTP 客户端); 部署层用 `deploy/run-tui.sh` 读
  `observer.conf` 的 `OBSERVER_LISTEN`/`OBSERVER_TOKEN` 并转成 `--url`/`--token`.
- **服务端日志过隧道**: 服务端 observer 只监听回环, 采集本机 `ga-server` 的 monitor.sock 与
  `ga-server` journald 日志. 客户端 observer 对每个启用了 TCP (`--tcp`, 含 tcp-forward) 且配置了
  SOCKS5 的 client profile, 仅在浏览器订阅远端实例时才经该 profile 的 ga 隧道发 SOCKS5 CONNECT
  到服务端 `127.0.0.1:<remote-port>`, 按需拉取元信息/历史/快照/日志; 没有订阅时不保持隧道流,
  避免破坏 `--business-idle-ms` 的业务空闲断连. 服务端 observer 设 `OBSERVER_TOKEN` 时,
  客户端 observer 用 `OBSERVER_REMOTE_TOKEN` (`--remote-token`) 发同值 `X-Ga-Token`.
  远端响应的 build/proto 同样做严格校验.
- **失败边界**: 监控是旁路观测, `--watch-socket` 绑定失败时打印 `[monitor] disabled: ...`
  后继续服务隧道; observer 绑定失败或崩溃不影响隧道数据面. `ga watch --once` 连不上/版本不符
  明确报错并非 0 退出; 版本不符的实例在 observer 中单独显示错误并定期重试.
- **生命周期**: 主程序与 observer 共享同一 `GA_BUILD_ID`, 接口/二进制升级时一起替换; 只改
  `/opt/ga/web` 静态资源只刷新浏览器即可. 前端历史缓存放在 observer 内存, 打开页面即可看到
  浏览器未打开期间 (最多 `--history-s`) 的曲线.

## 9. 部署脚本与防火墙

安装步骤与配置项见 `README.md` 的"部署"一节; 这里只记脚本形态与取舍.

### 配置不进二进制, 也不 source
`run.sh` 只做 `KEY=VALUE` 字面解析, 值里出现空格或 `#` 之外的意外字符就报错退出.
给 conf 加一行不该等于给代码执行权 — 这是部署脚本最常见的越权来源. 反过来, 为部署在 C++
里加一个 `--config` 解析器, 等于为了配置文件去改一个已经验证过的网络程序, 收益不抵风险
(硬约束见第 0 节第 2 条).

### dry-run 在装 nft 之前返回
`GA_DRY_RUN=1 /opt/ga/run.sh` 只打印将要执行的命令行, 不需要 root, 没有副作用. 核对命令行是
部署脚本最高频的动作, 让它因为"当前不是 root"失败是设计错误 — 这个 bug 第一版就写出来了,
`install.sh` 结尾的核对提示当场炸掉.

### 重装不覆盖 ga.conf 与 psk
换掉 psk 会一次性踢掉所有在线客户端, 而"只想升级二进制"绝不该有这个副作用. 要轮换就显式
删文件再装.

### 防火墙两种后端的形态不一样
`FW_BACKEND=auto|nft|iptables|none`, 默认 `auto`: 有 nft 就用 nft, 否则 iptables.

- **nft** 走 `nftables.conf` 模板 (`__TABLE__` / `__PORT__` 由 `run.sh` 用 `sed` 注入后
  `nft -f -`), 逻辑是"先 delete table 再建", 天然幂等.
- **iptables** 不用 `iptables-restore`: 它做的是**整表替换**, 会把宿主已有规则一起清掉 —
  在 VPS 上那等于自断 SSH. 改成独立链: `-nL` 探测 → `-N` 建链 (不存在才建) → `-F` 清空
  → `-A` 加规则 → `-C OUTPUT -j <chain>` 检查跳转 (已挂就不再挂). 重复执行多少次,
  OUTPUT 上都只有一条跳转, 宿主其它规则一条不碰. `-C` 需要 iptables ≥ 1.4.11.

**验证边界**: nft 路径在 netns 里真跑过 (30/30 回显, 上 30 下 30, RTT avg 0.94ms).
iptables 路径在开发机**没有实测** — 开发机只有 nft, 装个 iptables-nft 也只测到翻译层,
不代表纯 legacy 机器上的行为. 所以 iptables 侧只验证到"命令序列与幂等逻辑": 用记录型
shim 跑两遍, 确认第一次 `-N` 建链, 第二次不再建, OUTPUT 只挂一条跳转; `FW_ENABLE=0`
零调用; 非法 `FW_BACKEND` exit 2. 在只有 iptables 的机器上启用前先跑一遍:

```
sudo iptables -nL GA_RST  # 规则在不在
sudo iptables -C OUTPUT -j GA_RST && echo hooked
sudo iptables -V          # legacy 还是 nf_tables
```

### 停止时的清理: exec 会吞掉 trap
`run.sh` 结尾是 `exec bin/ga`, 主 PID 因此就是 ga 本身: 信号直达, 退出码真实, 中间没有
shell 层. 代价是 **exec 之后 shell 的 trap 不会被触发**. 实测三种写法 (被 SIGTERM 停掉):

| 写法 | 清理是否执行 |
|---|---|
| `trap cleanup EXIT` + `exec ga` | **不执行** (shell 已被替换) |
| `trap cleanup EXIT` + `ga &` + `wait` | 执行 (bash 收到 SIGTERM 时会跑 EXIT trap) |
| 显式 `trap 'exit 0' TERM` + `wait` | 执行 |

所以"让 systemctl 指向一个带 trap EXIT 清理的脚本"技术上可行, 前提是**去掉 exec**,
并且还要自己补上三件 systemd 已经做好, 而 shell 得手写的事:

1. **退出码透传**: `wait $PID; exit $?`. 少了这行服务永远报 0, `Restart=on-failure` 失效.
2. **清理不能出错**: `set -e` 下任何一条删规则失败都会让 stop 变成 failed. 必须像
   `teardown.sh` 那样把 die 改写成 exit 0 — 停机路径的职责是"尽量撤干净", 不是"报告问题".
3. **信号竞态**: `KillMode=control-group` 下 systemd 把 SIGTERM 同时发给 shell 和 ga,
   shell 开始清理时 ga 可能还没退完.

这三件做对之后, 你还是多了一层 shell 挡在 systemd 和 ga 之间. 而 systemd 本来就留了专门的
钩子, 所以这里用它:

```ini
ExecStart=/opt/ga/run.sh
ExecStopPost=/opt/ga/teardown.sh
```

`ExecStopPost` 在主进程**以任何方式**退出后执行 — 正常 stop, 崩溃, SIGKILL, `Restart=`
触发的重启都算 — 顺序由 systemd 保证, 不依赖父子进程的信号竞态. `teardown.sh` 读同一份
`ga.conf`, 幂等, 永不返回非 0.

临时实验要"跑完就撤", 用 `timeout` 包一层效果一样, 不必为此改部署方式:

```
sudo timeout 60 /opt/ga/run.sh ; sudo /opt/ga/teardown.sh
```

### 两端各有一个 systemd 单元
`deploy/ga-server.service` 与 `deploy/ga-client@.service` 骨架相同 (`User=ga`, ambient
capabilities, `ExecStart=run.sh` + `ExecStopPost=teardown.sh`), 差别只有两处, 都有理由:

| 项 | 服务端 | 客户端 (模板) | 为什么不同 |
|---|---|---|---|
| `StartLimitIntervalSec` | 默认 (10 秒内 5 次) | **0, 关闭** | 见下 |
| `AmbientCapabilities` | NET_RAW + NET_ADMIN | 另加 **NET_BIND_SERVICE** | 见下 |

两处差异的理由: 客户端最常见的失败是"服务端还没起来", 那是暂时的; systemd 默认 10 秒内失败
5 次就把 unit 锁成 `failed` 且不再重试, 服务端回来了客户端却永远不回来, 所以客户端关掉限流.
低端口能力是因为示例配置写 `SOCKS5=1080`, 非 root 绑不上, 报错读起来像端口被占用.
两者 `RestartSec=2` 都短: SOCKS5 没监听的那一下, 游戏就连不上.

