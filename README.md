# Game Accel

Linux 单平台游戏加速器. 自有记录层 (PSK + 临时 X25519 + ChaCha20-Poly1305), 两条线缆 (UDP / fakeTCP), 单端口, UDP 游戏流量为主; `--tcp` 可选在 fakeTCP 隧道上承载最低限度 SOCKS5 TCP CONNECT 与固定 TCP 端口映射 `--tcp-forward` (不保证吞吐/延迟).

| 文档 | 读它的时候 |
|---|---|
| 本文 | 想跑命令, 看面板, 部署 — 只有基础说明 |
| [`docs/DESIGN.md`](docs/DESIGN.md) | 想改架构之前: 硬约束, 分层边界, 每个取舍的代价, 实测数字与被否决的方案 |
| [`docs/OPERATIONS.md`](docs/OPERATIONS.md) | 想构建或测试: 本地构建, 跨机 ABI 构建, netns 台, 上真机的纪律, 升级回滚, 多实例 |
| [`docs/PITFALLS.md`](docs/PITFALLS.md) | 遇到"不通 / 没日志 / 结论反常", 按症状索引 |
| [`docs/ISSUES.md`](docs/ISSUES.md) | 想知道下一步该改什么 |
| [`AGENTS.md`](AGENTS.md) | 在本仓库动东西之前: 体检脚本, 代码与文档纪律, 脱敏, 提交 |

文中 **node-a / node-b** 是两台部署机的代号 (公网服务端 / 内网客户端), **所有地址都是文档保留段
(`192.0.2.x`, `203.0.113.x`) 或测试网段 (netns 台的 `10.99.0.x`)**, 不是真实环境. 命名与跳板
规矩见 `AGENTS.md` 的"脱敏"一节.

构建与测试 (依赖, `ctest` 三条, observer 回归) 见 `docs/OPERATIONS.md` 的"构建与测试"一节.

## 命令

| 命令 | 需要 root | 说明 |
|---|---|---|
| `ga version` | | 版本, 编译时的 git 修订与 ISO 构建时间, 协议 |
| `ga selftest` | | 纯函数检查, 不开 socket, 不碰网络 (项数现算, 末尾必须是 `selftest: 0 failure(s)`) |
| `ga keygen [--out <path>]` | | 生成 32 字节 PSK; 写文件时权限 0600 |
| `ga tunnel-server --listen <port> --psk-file <p> [--cable udp\|faketcp]` | ✅ faketcp | 握手 + 记录层 echo; 块层**按会话跟随客户端协商** (服务端没有 FEC 参数, 收 `--fec` 直接报错); 默认 fakeTCP |
| `ga tunnel-server ... --relay [--relay-bind4 0.0.0.0] [--relay-bind6 ::] [--relay-dns-prefer v4\|v6] [--dns-servers <ip[:port][,...]>] [--udp-max-flows n] [--flow-ttl-ms ms] [--workers 8] [--business-idle-ms ms] [--tcp] [--tcp-max-streams n] [--tcp-idle-ms ms] [--tcp-rate-kbps n] [--probe-max-kbps n]` | ✅ | 出口中继: 按流 ID + 地址信封投递, 每条流一个出口 socket; worker 池接多客户端; 域名解析由 c-ares 按 `--dns-servers` 指定的上游完成 (两端共用; 未指定默认 `8.8.8.8,1.1.1.1`, 不读系统 resolv.conf/hosts); 出口侧支持 IPv4/IPv6 目标 (ATYP=4 IPv6 字面量直连, v4-mapped 归一化为 IPv4; 域名出口解析按 `--relay-dns-prefer` 选族, `v4` 默认先 A 再 AAAA, `v6` 先 AAAA 再 A); 目标是回环 (IPv4 `127/8` 或 IPv6 `::1`) 时该流出口 socket 只绑回环 (`127.0.0.1`/`::1`), 其余按族绑 `--relay-bind4`/`--relay-bind6` (默认 `0.0.0.0`/`::`), 同一动态流在回环/非回环或 IPv4/IPv6 目标间切换时重建 socket; UDP 流表上限默认 96 (`--udp-max-flows`, 1..1024, 所有流含 `--udp-forward` 按 LRU 淘汰, 两端各自限制); 空闲流两端按 `--flow-ttl-ms` (默认 600000) 回收; 会话空载超过 `--business-idle-ms` (默认 1800000, 0 关闭) 后结束, worker 回池子. `--tcp` (需 `--relay`) 打开 TCP CONNECT 出口: 流帧走记录层不经过 FEC, 每会话并发默认 96 (`1..1024`), 连续无数据超过 `--tcp-idle-ms` (默认 1200000 = 20min, 0 关闭) 后由定时扫描双向 RST 回收; 表满准入前也会先清扫超时流, 仍无候选则显式拒绝新流 |
| `ga tunnel-client --peer <host:port> --psk-file <p> [--dns-servers <ip[:port][,...]>] [--fec] [--fec-k n] [--fec-m max] [--fec-target pct] [--interleave max] [--crit-gap-ms ms] [--critical] [--sim-loss p] [--rekey-ms ms] [--business-idle-ms ms] [--cable udp\|faketcp]` | ✅ faketcp | 握手 + 发探测包, 报 RTT; `--peer` 支持域名, 每次重连都由 c-ares 按 `--dns-servers` 重新解析 (默认 `8.8.8.8,1.1.1.1`, 不读系统 resolv.conf/hosts); `--fec` 走块层且**块层参数由客户端决定**, `--fec-m` 是最大校验片数 (实际 m 从 0 起随丢包自适应), `--fec-target` 是目标残损失效率 (默认 0.8%), `--interleave` 是自适应交织上限 (1 = 关闭, >1 时按成簇观测与速率/队列准入在 1..min(上限,3) 自适应), `--crit-gap-ms` 是关键类相邻校验片的发送间隔 (默认 1ms, 0 = 一起发; 成簇时自适应联动到至少 2ms), `--critical` 把探测包标成关键类; `--rekey-ms` 每 N ms 无缝换一代会话 (默认 600000, 0 关闭, 非 0 时 ≥1000); `--business-idle-ms` (默认 1800000, 0 关闭) 业务空闲到点后结束会话, 本地监听端口不动, 等本地流量到来再按需重连 |
| `ga tunnel-client ... --socks5 [<bind>:]<port> [--dns-servers <ip[:port][,...]>] [--udp-max-flows n] [--flow-ttl-ms ms] [--tcp] [--tcp-max-streams n] [--tcp-idle-ms ms] [--tcp-rate-kbps n] [--probe-max-kbps n]` | ✅ | 本地 SOCKS5 代理, 一个端口同时处理 UDP ASSOCIATE 和 (开了 `--tcp` 时的) TCP CONNECT: UDP datagram 经隧道到出口, 不开 `--fec` 的直通中继也走同一套 `LinkBudget` 自适应整形 (线缆格式仍是一个包一个记录帧, 稀疏流 critical 直发, 密集流受当前 UDP stream 份额限制); CONNECT 由客户端本地流表转成记录层流帧 (动态窗口/累计 ACK+SACK 选择重传/延迟 ACK, 不经过 FEC), 服务端连目标 TCP; relay 固定绑同端口的 UDP, 省略 bind 即 `127.0.0.1`, 写 `0.0.0.0:<port>` 时 BND 回控制连接的本端地址 (局域网设备可用). UDP 流表上限默认 96 (`--udp-max-flows`, 与 `--udp-forward` 共用, 超限时全部流按 LRU 淘汰), TCP 每会话流上限默认 96, 空闲阈值默认 20 分钟. TCP 发送速率默认自动 (`--tcp-rate-kbps 0`): 与 UDP stream 共用一份 `LinkBudget` 速率探测 (4 Mbps 起, 探测地板 256 kbps, TCP 预算地板 64 kbps, 探测上限默认 200 Mbps, 可用 `--probe-max-kbps` 调整, 0 = 不设上限, 两端需同值); 探测速率的 90% 为发送可用总预算: 只有 TCP 活跃时 TCP 可用 0.90R, UDP stream 单边活跃仍受 0.70R 上限 (给 critical/队列留余量), 两边都有活跃流 (TCP 流有未确认段或本地待读数据, UDP stream 有整形队列或最近确实发过 stream) 时名义各平分 0.45R (双方都活跃且 UDP stream 提供的线上字节需求长期低于名义份额 25% 时 TCP 借用闲置份额, TCP 被折扣/硬上限压低时反向借给 UDP, 详见 `[link]` 字段说明), 空闲 TCP 长连接与空闲 UDP 流不占份额; 丢包只对 TCP 预算按 0.9/0.75/0.5 温和折扣; 窗口随共享预算与 ACK 实测的数据面 RTT 动态缩放. 显式给 `--tcp-rate-kbps` 时作为 TCP 生效预算的硬上限, 由 `LinkBudget` 统一截断, `[tcp] rate`/`[link] tcp` 与 watch 快照同口径. |
| `ga tunnel-client ... --udp-forward [<bind>:]<port>=<ipv4>:<port>` | ✅ | 静态 UDP 端口映射 (可重复, 最多 16 条): 本地裸 datagram 经隧道到固定目标, 回程剥掉信封; 每条可绑不同本地地址, 省略 bind 即 `127.0.0.1`; 每条映射的每个本地源各占一条普通 UDP 流, 与 SOCKS5 共用 `--udp-max-flows` 流表和 LRU 淘汰; 非 SOCKS5 设备用, 服务端需 `--relay` |
| `ga tunnel-client ... --tcp-forward [<bind>:]<port>=<ipv4>:<port>` | ✅ | 静态 TCP 端口映射 (可重复, 最多 16 条, 格式同 `--udp-forward`, 隐含客户端 `--tcp`): 每条映射一个本地 TCP 监听, accept 到的每个连接复用一条 TCP 流帧 (`OPEN/DATA/ACK/FIN/RST`, 不经过 FEC) 到固定目标; 不经过 SOCKS5, 因此不向应用连接写 SOCKS 应答; 服务端需 `--relay --tcp`, 每会话并发仍受 `--tcp-max-streams` 与 `--tcp-idle-ms` 约束, 空闲后按需重连 |
| `ga udp-echo --listen/--peer` | | socket 冒烟测试 (早期命令, 仍保留) |
| `ga raw-listen --port <n> [--peer-port n]` | ✅ | 打印收到的伪 TCP 段 (BPF 只放行本端口) |
| `ga raw-probe --peer <ip:port> [--payload s] [--corrupt-checksum]` | ✅ | 发一个伪 TCP 段并打印回包 |
| `ga tcp-accept --port <n> [--count n]` | ✅ | 被动方: 三次握手 + echo |
| `ga tcp-connect --peer <ip:port> [--count n] [--payload s]` | ✅ | 主动方: 三次握手 + 发载荷等回显 |
| `ga socks-probe probe --proxy <ip:port> --target <ip:port> [--count n] [--interval s] [--payload n]` | | 真走一遍 SOCKS5 UDP ASSOCIATE, 逐个校验回程地址与载荷, 末行 `RESULT OK\|FAIL` |
| `ga socks-probe echo --port <n> [--bind 127.0.0.1] [--seconds n]` | | 对端临时回显: `udp-echo` 空闲 5 秒就退, 当不了跨机验证的对端 |
| `ga watch --once [--recent-average] [--socket <path>]...` | | 读本机 `monitor.sock` 的 JSON 快照打一次纯文本快照后退出; `--recent-average` 改打 `--log-ms` 窗口平均值 (与周期日志同口径); 交互界面用 `ga-tui` 或 `ga-observer` Web UI (见"实时面板"一节) |
| `ga-tui [--url http://127.0.0.1:8080] [--token t] [--refresh-ms n] [--chart-window s] [--ascii] [--once]` | | 独立终端前端: 只经 HTTP 读取 `ga-observer` (含远端实例与历史缓存), 恢复 OVERVIEW / FOCUS / CHART / DETAIL 四面板 (4 张图, 无 peer loss); 选中远端实例时用 SSE 保持 observer 按需拉取; `--once` 打一次纯文本快照后退出 |
| `ga stats-sim --table [--rate-kbps n] [--loss p]` | | 算 k → 冗余 → 块延迟 → 失块率的表 |
| `ga stats-sim --trace [--seconds n] [--loss p] [--burst n] [--k n]` | | 在合成丢包轨迹 (Gilbert-Elliott) 上跑倍率控制环 |
| `ga fec-sim [--k n] [--m hi] [--loss p] [--burst n] [--seconds n] [--interleave d]` | | 真编码→真丢包→真重组→真解密, 量出实测失块率与倍率 |
| `ga fec-sim --ilv-table [--k n] [--m m] [--loss p] [--burst n] [--interleave max]` | | 固定 m, 固定种子, 只改交织深度 1..max, 直接比出交织值不值 |
| `ga fec-sim --feedback [--m0 n] [--fb-ms n] [--one-way-ms n] [--line-kbps n] [--interleave d]` | | 闭环: 反馈真的走一遍线缆, 控制器自己找 m |
| `ga fec-sim --layered [--k n] [--m m] [--loss p] [--crit-hz n] [--seconds n]` | | 分层: 关键包 4 副本 + 连续流块编码, 同一条坏线上比出各自的丢失率与开销 |

上表是常用参数; 完整选项 (含 `--shard-max`, `--interleave`, `--fb-ms`, `--relay-class`, `--no-retx`,
`--idle-ms`, `--psk-hex`, `--log-ms`, `--stats-ms`) 以 `ga --help` 为准, 解析与帮助由同一张参数表生成.

`raw-*` / `tcp-*` 需要 `CAP_NET_RAW`: root, 或 `sudo setcap cap_net_raw+ep ./build/ga`.
`tunnel-*` 默认线缆是 fakeTCP, 同样需要 `CAP_NET_RAW` (并要在两端抑制内核 RST, 见
`docs/OPERATIONS.md` 的"netns 测试台"一节); `--cable udp` 则零特权, 只用于 loopback 对照与调试.

## 日志字段

所有终端输出 (运行时日志, 离线工具, `selftest`, `--help`) 全英文 + 缩写: 面板要在一行里放下,
中文双宽字符反而更难对齐. README 是这些缩写的唯一出处; 运行时面板按下面分组, 离线工具与
自检的缩写单列在最后一节.

按输出行查: `[CABLE]` → 线缆, `[PROC]` → 进程, `[FEC]` → 块层, `[link]` → 共享预算,
`[socks5]` / `[forward]` / `[tcp-forward]` → 本地入口, `[tcp]` → TCP 代理,
离线工具与 `selftest` → 最后一节. `bad` / `trunc` / `dlv` 等共享字段在各行含义相同,
在对应小节各有一行说明.

所有打印出来的速率字段统一自动选单位: 小于 1 Mbps 写 `Kbps`, 否则写 `Mbps` (1 Mbps =
1000 Kbps), 两种单位都保留两位小数, 方便终端里逐行对齐小数点. 覆盖 `up`/`down`, `[FEC]` 的
`pace`, `[link]` 的 `rate`/`udp_cap`/`udp_tx`/`crit_tx`/`tcp_wire`/`udp_demand`/`tcp`, `[tcp]` 的 `rate`/`g`, 启动日志里的 TCP
速率配置与 `stats-sim`/`fec-sim` 的链路速率; 只有两个单位, 不会在 Gbps 之间跳.

### 丢包与延迟

| 字段 | 量的是什么 | 时点 | 数据来源 | 直通模式 |
|---|---|---|---|---|
| `rloss` | 对端见过的块中, 片头声明的片有多少未到 | pre-FEC | 对端已结算反馈 (两类合计) | `-` |
| `ploss` | 实际发出的 FEC 片有多少未到, 含整块全丢 | pre-FEC | 同一结算区间的本端发片数与对端收片数 (两类合计) | `-` |
| `closs` | 可交付的已结算块有多少最终未交付 | post-FEC | 同一结算区间的本端可交付块数与对端交付数 (两类合计) | `-` |
| `hbloss` | PING/PONG 回收失败率 | 不经过块层 | 本端发 PING, 收 PONG 对账 | 有值 |
| `floss` | 本端出方向底层数据帧丢失率 (2–5s 样本窗口) | pre-FEC | 本端 `tx_frames` 与对端 `rx_frames` 经 PING/PONG 对账 | 有值 (仅 `--tcp` 时采入 `[link]`) |
| `rtt` | 隧道往返 (日志窗口平均, 默认 10s) | — | PING/PONG | 有值 |
| `mdev` | 日志窗口内 RTT 标准差 (体感延迟近似) | `--log-ms` 窗口 | 本端 PONG 样本 | 有值 |

`ploss` 统计已发片的单向损失, 在途片和本地未发出的片不入账. `rloss` 的分母来自片头,
因此也会包含见过的块中本地未发出的片. `closs` 的分母要求本端至少发出了 k 片.
`hbloss` 是**往返**口径 (PING 去程或 PONG 回程丢都算一次), 双向各丢 20% 时它接近 36%.

`rtt` 日志只输出 `--log-ms` 窗口 (默认 10s) 的平均值, 5 秒没有 PONG 视为过期写 `-`;
瞬时 rtt 与实时曲线在 Web 面板 (`ga-observer`). `[CABLE]` 的四个丢包字段同样只在 `--log-ms` 窗口内统计,
没有样本写 `-`; `floss` 是按 PING/PONG 报告滑窗算的最近样本, 不走日志窗口.
周期面板默认每 `--log-ms` (10s) 打一行, 采样与 watch 快照按 `min(--stats-ms, --log-ms)` (默认 2s) 刷新;
连接建立/断开, rekey, 抢占, 空闲退出等事件日志不聚合, 仍然实时输出.
失败类事件日志 (`dns` / `tcp` 流打开失败 / SOCKS5 控制拒绝 / UDP 流表 LRU 淘汰 / 线缆发送失败 /
`relay bind/sendto` / 本地回程写 socket 失败) 按原因或目标 10 秒限频: 同一原因/目标每窗口只打
首条, 窗口内被压掉的次数在下一窗口的首条末尾以 `(+N suppressed)` 带回; 被压掉的同类事件仍计入
周期行对应计数. 首次握手预认证阶段的无效包不逐包打印, 服务端 `pre-auth timeout` 行汇总
`(rx / badlen / drop / replay / reject)`; 客户端 `cannot resolve peer` 带 DNS 失败原因.

`closs` / `rloss` / `ploss` 都来自块层; 直通链路或反馈历史不完整的窗口写 `-`.
`hbloss` 不吃块层: PING 带序号, 按 PONG 回收率对账, 两种模式
都有值; 最近一发 PING 可能还在路上, 算的时候从分母里扣掉. 纯探测/回显直通链路 1Hz 采样下
默认 10 秒窗口只有约 10 个样本, 分辨率是 10% 量级; 整形/FEC/中继/TCP 模式 PING 提到 10Hz,
窗口约 100 个样本. 它回答"链路在不在丢", 不回答精确丢包率.

`floss` 是**出方向**的底层数据帧丢包样本, 不是 TCP 协议自己的丢包: 对端在 PING/PONG 里带回
它累计收到的帧数, 本端和自己累计发出的帧数对账, 首尾采样间隔 2–5 秒且至少发出 16 帧才出样本.
零交付计为 100%; 5 秒没有新样本则过期. 只在启用 `--tcp` 时作为 TCP 预算的折扣依据进入
`[link]` 并在日志/`--once` 输出, 无 `--tcp` 时整个字段不出现. Web 面板和 `--once` 的
`HBLOSS` 列/行始终是 `hbloss`, 不会因为开了 `--tcp` 就切到 `floss`.

### 线缆 `[CABLE]`

| 缩写 | 含义 | 缩写 | 含义 |
|---|---|---|---|
| `rx` | 收包 | `dlv` | 交付 |
| `tx` | 发帧 | `txfail` | 发送失败 |
| `bad` | 畸形 | `gso` | GRO 拆包 |
| `trunc` | 超长丢弃 (datagram 或记录 > 缓冲) | `retx` | 模拟重传帧 |
| `retxB` | 模拟重传字节 | `dup` | 对端重复帧 |
| `up` | 上行线速 (日志窗口平均, 自动 Mbps/Kbps) | `down` | 下行线速 (日志窗口平均, 自动 Mbps/Kbps) |

`up`/`down` 是最近一个 `--log-ms` 窗口 (默认 10s) 的平均线速, 按底层 IP 包计: 含 IP 与
传输层头, 含 FEC 副本, ACK 和模拟重传, 不是应用载荷速率; 低于 1 Mbps 自动换成 Kbps.
上行 = 客户端→服务端, 下行相反; 客户端与服务端面板看到的方向一致. `vol` 是当前连接内
上行/下行的累计底层 IP 包字节 (重连/重建会话清零), 按 1024 进制自动换算 `B/KB/MB/GB/TB/PB`.
UDP 线缆没有 `rx` / `bad` / `gso` 三个字段 (没有 raw socket 层); `trunc` 只在 UDP 的 `[CABLE]` 行出现,
fakeTCP 的 CABLE 行不打印 `trunc`; `retx`/`retxB`/`dup` 仅非零时出现.

### 进程 `[PROC]`

`[client PROC]` / `[server PROC]` 是进程级单独一行, 每个 `--log-ms` 周期每个进程只打一次;
服务端多个 worker 共享同一份进程级数字, 不会按 `[srvN CABLE]` 重复打印.

| 缩写 | 含义 | 时点 | 数据来源 |
|---|---|---|---|
| `cpu` | 进程 CPU 使用率, 100% = 1 个核, 多线程可超过 100% | `--log-ms` 窗口平均 | `CLOCK_PROCESS_CPUTIME_ID` 差分 |
| `mem` | 进程常驻内存 RSS (1024 进制自动换算 B/KB/MB/GB) | `--log-ms` 窗口平均 | `/proc/self/statm` |

窗口未满或样本不足时写 `-`; 进程刚启动的第一份 CPU 样本没有差分基线也写 `-`.
Web 面板 `OVERVIEW` 默认展示实时值 (CPU 约 1 秒窗口, MEM 当前 RSS),
`--once --recent-average` 展示同一份 `--log-ms` 窗口平均值, 与 `[PROC]` 同口径.

### 块层 `[FEC]`

| 缩写 | 含义 | 缩写 | 含义 |
|---|---|---|---|
| `loss` | 连续流 pre-FEC 估计 (adaptive 无连续流观测时用关键流估计, 无可用观测写 `n/a`) | `amp` | 累计发片字节 / 封块载荷字节 |
| `red` | 连续流 m/k | `blkmiss` | 连续流已结算块的残损率 |
| `crit m` | 关键类 当前副本/协商上限 | `blk` | 出块 |
| `crit A/B` | 关键类 已交付/已结算 | `shard` | 封出的片数 |
| `fb` | 反馈份数 | `mchg` | 改档次数 (流+关键) |
| `fbskip` | 无法对账的反馈区间数 (非零时显示) | `dlv` | 连续流已交付/已结算 |
| `rxm` | 最近成功解码的下行块声明的校验片数 (连续流/关键类) | `rxblk` | 回向收到块 |
| `lost` | 丢块 | `auth` | 认证失败 |
| `simdrop` | 模拟丢片 | `hold` | 流攒批 (生效上限) |
| `ilv` | 当前交织深度/协商上限 | `crit_gap` | 关键类相邻副本当前间隔 (ms) |
| `capchg` | stream m 被速率/队列压力压制的切换次数 (非零时显示) | `ilvchg` | 自适应交织深度切换次数 (非零时显示) |
| `gap` | 流间隔 | `pace` | 发送整形当前速率估算 (自动 Kbps/Mbps; stream 桶按 UDP/TCP 当前生效份额补给, 名义单边 0.70R 或与活跃 TCP 平分 0.45R, 低需求借用与反向借用见 `[link]`) |
| `q` | 整形队列积压字节 | `drop` | 整形队列丢弃 (stream/critical) |
| `bko` | 乘性退让次数 (RTT 越线或 RTT 样本过期; 共享预算关闭交付比判据) | `clamp` | 块层构造时几何/交织配置被夹取 (sanitize) 的实例数 |

`crit m=0/3` 是正常状态: 0 是当前副本数, 3 是会话协商的上限; 干净链路上就该是 0
(与直通同形), 丢包升上来才逐级加, 是否动过看 `mchg`. `rxm` 是**对端**在本方向实际发的
校验片数, 与 `red` / `crit m` (本端上行) 合起来才是"每方向 m".

### 共享预算 `[link]`

开了 FEC 整形, 直通中继 UDP 整形或 `--tcp` 时, `log-ms` 周期 (默认 10s) 额外打一行,
报告这条路径的共享 `LinkBudget` 快照. 纯探测/回显的直通链路 (没有中继整形器与 TCP 消费方) 不打.

| 字段 | 含义 | 字段 | 含义 |
|---|---|---|---|
| `rate` | 本端出方向探测速率 R (自动 Kbps/Mbps) | `bo` | 探测环乘性退让次数 |
| `rtt_base` | RTT 低基线 (60s 长期窗口 P5, ms; `-` 为尚无样本) | `thr` | 当前 RTT 越线阈值 (P95 高包络 + 固定余量与串行化项, ms) |
| `jit` | 探测抖动 (相邻合格样本差绝对值的 EWMA, ms; 样本不足时 `-`, `0.00ms` 是合法零抖动; 只作诊断) | `udp_cap` | 当前 UDP stream 上限 (TCP 无活跃流 0.70R; 有活跃流 0.45R, stream 提供需求低时收窄留探针余量, TCP 被折扣/限速压低时反向借用其未用份额) |
| `udp_tx` | 最近 UDP stream 实际出线字节速率 EWMA (自动; 含 FEC 副本与外层封装) | `tcp` | 当前 TCP 生效预算 (UDP stream 空闲 0.90R; 活跃时 0.45R 再加 UDP 低需求时借出的份额, 含丢包折扣与 `--tcp-rate-kbps` 硬上限) |
| `crit_tx` | 最近 critical 类实际出线字节速率 EWMA (自动; 含关键副本与外层封装) | `tcp_wire` | 最近 TCP 类实际出线记录帧字节速率 EWMA (自动) |
| `udp_demand` | stream 侧提供的线上字节需求 EWMA (入队即记, 含随后因队列/暂停丢弃的帧; 低需求借用用它而不是 `udp_tx`) | | |
| `floss` | 最近有效的出方向底层数据帧丢包样本 (仅启用 `--tcp` 时显示, 无样本写 `-`) | `paused` | 距解除暂停剩余 (ms) |
| `cong` | 距拥塞保持结束剩余 (ms) | `drop` | 直通中继整形队列丢弃 stream/critical (仅直通中继行) |

`[tcp]` 的 `g` 与这里 `rate` 是同一份探测速率, `[FEC]` 的 `pace` 是同一值 (同样自动选单位).
`[tcp]` 的 `rate` 与 `[link]` 的 `tcp` 同源, 都是经过共享分配, `floss` 折扣和显式 `--tcp-rate-kbps` 硬上限后的 TCP 生效预算; `udp_cap` 随 TCP 是否活跃按
0.70R / 0.45R 变化, `tcp` 随 UDP stream 是否活跃按 0.90R / 0.45R 变化, 双方都活跃且 stream 侧提供的线上字节需求 (`udp_demand`) 长期低于名义份额 25% 时 TCP 借用闲置部分 (UDP 保留 25% 名义份额作探针余量; 暂停/拥塞导致 `udp_tx` 掉低但 `udp_demand` 仍高不算低需求; TCP 被折扣/硬上限压低时反向借给 UDP), 再加上按实际出线字节统计的 `udp_tx`/`crit_tx`/`tcp_wire` 就能看出预算怎么分. RTT 原始样本只在 `[CABLE]` 的 `rtt` (日志窗口平均) 展示;
`[link]` 只保留阈值计算用的长期低基线 `rtt_base` 与探测抖动 `jit`, 不再重复最新样本.
`rtt_base` 取 60s 长期窗口 (只收空载的非越线样本, 启动与长空窗再捕获阶段全收) 的 P5,
`thr` 取同窗口 P95 正常高包络加固定余量 `rtt_slack` 与帧串行化项
`min(frame_ser_cap, max_stream_frame * 8 / rate)`, 不再按 `base` 比例放大 (高基础延迟
链路上固定比例会把允许排队量放到几十上百毫秒). 路径自身的周期摆动 (如当前实测约
0.8s 周期, 50ms 峰谷) 被 P95 包络吸收, 不会把 `rtt_base` / `thr` 一起带着摆; 稳定后
长期窗口只收空载的非越线样本, 活跃期排队 (即使暂时没越线) 与外部拥塞都不写入, 阈值
不会自己撑大. 向下路径漂移跟随更快, 向上漂移只在空闲样本上确认并从近期短窗重建包络,
避免把本机持续排队学成新基线; 单个样本超过 `peak + 3 * (thr - peak)` 严重线才直接乘性
退让, 不把路径自身幅度算进严重线. `jit` 只用空载样本或活跃期基础阈值内的干净样本对
更新, 至少两个连续合格样本才建立 (未知时显示 `-`), 只作诊断. 高丢包链路上 PONG 连续缺席
1.5s 才按失联退让一次, 短空窗只冻结抬速,
不触发乘性退让; 长空窗恢复后先冻结判定与抬速约 2s, 并用新鲜样本重建包络.
`[CABLE]` 的 `mdev` 是同一 `--log-ms` 窗口内所有 PONG 样本的 RTT 标准差 (体感延迟近似),
和 `rtt` 窗口平均并列.

### 本地入口 `[socks5]` / `[forward]` / `[tcp-forward]`

| 缩写 | 含义 | 缩写 | 含义 |
|---|---|---|---|
| `assoc` | 关联 | `conns` | 当前跟踪的 SOCKS5 控制连接数 (握手与已授权, 上限 32) |
| `reject` | 控制连接超过上限被立即关闭的次数 | `maps` | 静态映射条数 |
| `flows` | 流 | `up` / `down` | 上行 / 下行包数 |
| `noflow` | 无流 | `outer` | 外层头解不开 |
| `pad` | 控制帧填充字节 | | |
| `expired` | 空闲超时回收的流 | `accepted` | 静态 TCP 映射 accept 到的本地连接数 |
| `acceptfail` | accept 真错误次数 | `ka` | SOCKS5 控制连接内核 keepalive 开启成功/失败次数 |
| `ctlbad` | SOCKS5 控制握手被拒或应答写失败的次数 (超连接上限仍只计 `reject`) | `evict` | 流表满时按 LRU 淘汰的流数 (不含空闲 `expired` 回收) |
| `deliverfail` | 回程写给本地入口 socket 失败的次数 (SOCKS5 与静态映射共用) | | |

`bad` / `trunc` 在入口行也出现, `dlv` 在块层行出现但口径不同 (`[CABLE]` 是交付帧数, `[FEC]` 是交付块数/已结算块数). `[tcp-forward]` 只报
监听入口 (`maps` / `accepted` / `acceptfail`), 每条连接的 open/fail/full/idle 与流量都记在同一条
`[tcp]` 面板里. `[rekey]` 行的 `init` / `promoted` / `failed` (服务端) 与 `started` /
`promoted` / `fallback` (客户端) 是次数, 不是缩写.

### 出口中继 `[relay]` (服务端)

| 字段 | 含义 | 字段 | 含义 |
|---|---|---|---|
| `flows` | 当前 UDP 流/上限 (默认 96, `--udp-max-flows`) | `up` / `down` | 客户端→目标 / 目标→客户端的包数 |
| `bad` / `trunc` | 信封解不开 / 回包超长被丢 | `unresolved` | 域名解析失败 (含超时与负缓存命中) |
| `dnsdrop` | 域名解析等待队列满丢弃的包数 | `sendfail` | 出口 sendto 失败 |
| `bindfail` | 出口 socket 建不出来 | `expired` | 空闲超时回收的流 |
| `evict` | 流表满时按 LRU 淘汰的流数 (不含空闲 `expired` 回收) | `outer` | 外层头解不开 |
| `pad` | 控制帧填充字节 | | |

会话结束时服务端还会打两行摘要: `[srvN] relay:` 用同一批计数 (`flows` / `up` / `down` / `bad` /
`trunc` / `unresolved` / `dnsdrop` / `sendfail` / `bindfail` / `expired` / `evict` / `outer` / `pad`); `[srvN] server done:` 报 `frames out`/`in` (线缆发/收帧),
`ping` (PONG/PING 次数) 与 `rtt` (最近往返, 无样本写 `n/a`).

### TCP 代理 `[tcp]`

| 字段 | 含义 | 字段 | 含义 |
|---|---|---|---|
| `streams` | 活跃流/上限 (`active/max`) | `tx` / `rx` | 发出/收到的流帧载荷字节 |
| `open` | 打开成功次数 | `fail` | 打开失败总数 (含目标拒绝) |
| `timeout` | 连接/确认/打开超时 | `connfail` | 出口 connect/DNS 失败 |
| `resfail` | 出口目标域名解析失败 (含在 `connfail` 内) | `full` | 表满且无空闲候选被拒的新流 |
| `idle` | 无数据超时回收的流 | `retx` | 重传帧/字节 |
| `ack` | 发出的累计 ACK 数 | `rst` | 发出/收到的 RST 数 |
| `unk` | 未知流帧 (已结束/旧 ID) | `bad` | 畸形/非法状态流帧 |
| `txsfail` | 发送回调失败 | `fderr` | 本地/出口 socket 读写失败 |
| `thr` | 有可读数据但令牌不足的等待次数 | `rate` | 当前生效的 TCP 速率预算 (自动 Kbps/Mbps, 含共享分配, 丢包折扣与 `--tcp-rate-kbps` 硬上限) |
| `bo` | 探测环乘性退让次数 | `g` | 全局探测速率 (自动 Kbps/Mbps, 与 `[link]` 的 `rate` 同源) |
| `win` | 当前有积压流的每流发送窗口 (字节) | `fast` | 快速重传次数 |
| `wlim` | 窗口满/排队导致的限流次数 | `ka` | 真实 TCP 连接的 keepalive 开启成功/失败次数 |

`idle` 只算"连续没有业务数据"的流: 显式关闭, ACK, 控制帧不刷新计时; 超过
`--tcp-idle-ms` 后发 RST 并释放两端 fd. 超时流由定时扫描回收 (表满准入前也会先清扫一遍);
仍没有可回收的流就拒绝新 CONNECT (SOCKS 失败码 0x01), 不静默挤掉已有连接. 流帧直接走记录层帧
(`kRecordStream`), 不进入 FEC 块层; 客户端请求 TCP 而服务端未开 `--tcp` 时握手显式拒绝 (反过来服务端开着 `--tcp` 而客户端未请求时按无 TCP 会话走).
真实 TCP 连接与本地 SOCKS5 控制连接默认开启内核 keepalive (60s 空闲 / 10s 间隔 / 3 次探测),
开启成功/失败次数见 `ka` 字段.

### 离线工具与自检 `stats-sim` / `fec-sim` / `selftest`

离线核算与自检的表格和说明同样是英文 + 缩写; 面板已收录的字段 (`amp`, `blk` 等) 含义不变
(面板用 `shard`/`red ...%`, 离线工具用 `shd`/`ovh`), 这里补全离线工具特有的缩写与符号:

| 缩写 / 字段 | 含义 | 缩写 / 字段 | 含义 |
|---|---|---|---|
| `link` / `line` | 线路速率 (自动 Kbps/Mbps) | `rate` / `app` | 应用速率 (自动 Kbps/Mbps) |
| `shard` | 分片字节数 (B) | `shard_max` | 单片上限 (B) |
| `shd` | 分片 (shard); `shd/s` 片/秒 | `pkt` | 应用包长 (B) |
| `loss` | 片擦除/丢包概率 | `burst` | 平均突发长度 (片) |
| `mean burst` | 平均突发长度 (片) | `block fill` | 单块攒批/填充目标时间 (ms) |
| `k` / `n` | 每块数据片 / 总片数 | `m` | 校验片数 |
| `ovh` | 冗余开销 m/k (百分比或小数) | `blk` | 块; `blk_ms` 块填充延迟 (ms) |
| `blkmiss` | 块失效率 | `obs_blkmiss` / `pred_blkmiss` | 实测 / 二项模型预测块失效率 |
| `obs_erase` / `line_erase` | 实测 / 线路片擦除率 | `pre_FEC` / `post_FEC` | 恢复前片擦除率 / 恢复后数据片残损率 |
| `slow` | 慢 EWMA 片擦除率 | `tx_est` | 发送侧由反馈学到的擦除率估计 |
| `clump` | 聚集度 (平均游程 / 期望游程) | `clustered` | 成簇 (超过阈值, 二项模型失真) |
| `fill50` / `fill95` | 块内填充延迟 p50 / p95 (ms) | `fill_p50` / `fill p50` | 同上 p50 (ms) |
| `amp` | 实测倍率 (上线字节/载荷字节) | `dlv` | 交付率 |
| `dec` | 控制环决策原因 (见下) | `total` | 汇总 |
| `rec` / `lost` | 恢复 / 不可解块数 | `exp` / `rx` | 期望 / 到达片数 |
| `erase` | 擦除片数 | `mean loss run` | 平均丢失游程 (片) |
| `blk_tx/rx` | 发出 / 收到块数 | `blkmiss_sum` | 仿真中接收侧见过且已结算的块的累计失块率 |
| `ilv` | 交织深度 | `ilv_table` | 交织对比表模式 |
| `d` | 交织深度 (表列) | `hold_mean` / `hold_max` | 交织暂存均值 / 最坏 (ms) |
| `owd` | 单向时延 (ms) | `fb` | 反馈帧 / 反馈周期 |
| `m0` | 初始校验片数 | `fixed` | 固定参数 (不参与自适应) |
| `single` | 单份对照 (关键包只发 1 份的片级丢失率) | `crit` | 关键类 (k=1 + 副本) |
| `crit_loss` / `crit_amp` | 关键类丢失率 / 带宽倍率 | `st_blkmiss` / `st_amp` | 连续流块失效率 / 带宽倍率 |
| `gap` | 入包间隔 (ms) | `deadline` / `eff` | 配置攒批死线 / 自适应生效上限 (ms) |
| `hold` | 攒批; 后缀说明是否生效 | `q` / `lag` | 线缆队列包数 / 发送时钟滞后 (ms) |
| `settled` | 接收已结算块 / 发送封块数 | `ok` / `to` | 成功交付块 / 超时块 |
| `late` | 晚到片数 | `arr` | 每块到达片数 / 期望片数 |
| `sent_sh` / `drop_sh` | 发出 / 丢掉片数 | `note` | 表尾备注 (`ok` / `high` / `over 50% cap`) |

`dec` / 推理理由里的词根: `guard` (擦除持续 >25% 停码), `warmup` (样本不足),
`adapt` (按 p 与目标解 m), `clustered` (成簇时冗余 x1.5), `hold` (迟滞不减),
`cap` (触到 50% 冗余上限). 自检每行 `ok` / `FAIL` 是结果; 末行
`selftest: N failure(s)` 是整机验收口径.

## 实时面板: monitor.sock + ga-observer

`tunnel-server` / `tunnel-client` 只有显式给 `--watch-socket <path>` 才开启本地只读监控
socket; 部署脚本 `deploy/run.sh` 默认按实例传入 `/run/ga-<role>[-<profile>]/monitor.sock`
(systemd `RuntimeDirectory` 建目录, socket 权限 `0660`, 配置写 `WATCH_SOCKET=off` 可关).
它只接受本机 Unix socket 连接, 不监听网络端口; 内容是每次采样 (`min(--stats-ms, --log-ms)`,
默认 2s) 一行的 JSON 快照 (NDJSON, magic `GAW2` + proto 18 + build id 严格校验), 连接建立
立刻收到当前快照; 只传实时统计, 事件日志和周期文本日志仍由 journald 收集.

Web 面板由独立常驻进程 `ga-observer` 提供 (单独 systemd unit, 与隧道进程生命周期解耦),
安装脚本会装好 `bin/ga-observer`, `bin/ga-tui`, `web/`, `observer.conf`, `run-observer.sh`,
`run-tui.sh` 和 `ga-observer.service`:

```bash
sudo systemctl enable --now ga-observer   # 客户端宿主: Web 服务, 默认 0.0.0.0:8080
                                          # 服务端宿主: 内部端点, 默认 127.0.0.1:4043
```

- **自动发现**: observer 周期扫描 `/run/ga-*/monitor.sock` (支持 `--socket` / `--run-dir` /
  `GA_WATCH_RUN_DIR` 覆盖), 本机所有 `ga-client@<profile>` 实例和 `ga-server` 都自动出现;
  断线自动重连.
- **曲线缓存**: observer 常驻采集, 为每个 worker 保留最近 `--history-s` (默认 600 秒) 的
  趋势数据; 打开页面即可看到之前的曲线, 不再依赖页面一直开着.
- **日志**: 按实例映射 unit 名 (`ga-client@<profile>`, `ga-server`) 用 `journalctl -o json`
  采集, 保留最近 `--log-lines` (默认 2000) 行; `--log-file <id>=<path>` 可用于手工运行和回归.
- **Web UI**: 原生 HTML/CSS/JS, 静态文件在 `/opt/ga/web` (改前端无需重启 observer). 仪表盘
  覆盖实例概览条 / 流量 / 链路健康 / 链路预算 / 4 张趋势图 (link+TX/RX, budgets, loss, RTT) /
  DETAIL 全字段 / 日志 (回溯, 过滤, 暂停, 跟随). 默认等宽字体, 可在 Settings 配置字体族与字号,
  支持亮色/暗色/跟随系统主题, 宽度自适应布局; 统一 UTF-8, 不再有 ASCII 开关.
  界面文案在 `web/i18n.json`, 术语字典在 `web/glossary.json`: 支持中文/英文 (默认跟随浏览器,
  匹配不到回落英文, Settings 可切换); 指标卡片/图例/DETAIL 标签悬浮或聚焦弹出全称与帮助,
  DETAIL 以本地化展示名为主并副显原始字段 key; 顶栏 Glossary 打开可搜索, 分组展开的术语表.
  日志搜索支持普通子串与正则开关 (无效正则显示错误提示), Settings 可选择日志时间格式 (跟随浏览器/24 小时制/12 小时制).
  趋势图支持点击或右上角按钮打开大图, 鼠标悬浮显示时间与各序列详细值 (名称, key, 单位值).
  前端开发工具链 (Prettier + `node:test`) 只用 Node >= 20 且仅作用于 `web/`, 不参与构建与部署;
  用法见 `docs/OPERATIONS.md` 的"构建与测试"一节.
- **终端前端 (`ga-tui`)**: 独立可执行, 只读 `ga-observer` HTTP API (默认 `http://127.0.0.1:8080`,
  同一份 `--token`), 启动时严格校验 `/api/meta` 的 proto/build id. 恢复 OVERVIEW / FOCUS /
  CHART (link+TX/RX, budgets, loss, RTT 四张图) / DETAIL 面板, 无 peer loss 面板; 选中远端
  实例时维持 `/api/instances/<id>/stream` SSE 订阅让 observer 按需经隧道拉取. 键位: `q` 退出,
  `Tab`/`h`/`l` 切实例, `j`/`k`/`1-8` 切 worker, `c`/`C` 切图, `p` 暂停, `r` 重载历史.
  部署后的包装脚本 `run-tui.sh` 会读同一个 `observer.conf` 的 `OBSERVER_LISTEN` 与
  `OBSERVER_TOKEN` (通配地址映射到回环) 转成 `--url`/`--token`, 其余参数原样透传; `ga-tui`
  本身仍是纯 HTTP 客户端, 不直接读配置文件.
- **只读 HTTP API**: `GET /api/instances`, `/api/instances/<id>/snapshot`,
  `/history?window=10..600`, `/logs?after=&limit=`, SSE `/stream` 与 `/logs/stream`.
  客户端默认监听 `0.0.0.0:8080`, 只读无鉴权, 可用 `OBSERVER_TOKEN` / `--token` 开启只读
  token 校验; 服务端默认只监听 `127.0.0.1:4043`. 服务端 observer 设了 `OBSERVER_TOKEN` 时,
  客户端 observer 的 `OBSERVER_REMOTE_TOKEN` (`--remote-token`) 要填同值, 远端拉取会带上
  `X-Ga-Token`.
- **服务端日志过隧道**: 服务端 observer 只监听回环, 采集本机 `ga-server` 的统计和 `ga-server`
  journald 日志; 客户端 observer 对每个启用 `TCP=1` 且配置了 `SOCKS5` 的 client profile,
  在浏览器订阅远端实例时经该 profile 的 ga 隧道发 SOCKS5 CONNECT 到服务端
  `127.0.0.1:<OBSERVER_REMOTE_PORT>` (默认 4043, 服务端需 `RELAY=1`), 按需拉取并合并为
  `remote-<profile>` 实例; 没有订阅时不保持隧道流. 远端 build/proto 不一致会明确报错.
- **强版本校验**: 快照 JSON 带 `proto=18` 与编译期 build id, observer/`--once` 要求与 daemon
  精确一致; 主程序与 observer 必须同一次构建一起升级, 不匹配时显式报错. 只替换
  `/opt/ga/web` 静态资源不影响运行中的进程.

`ga watch` 只保留纯文本一次快照 (`--once`), 交互界面由 `ga-tui` (读 `ga-observer`) 或 Web UI 提供:

```bash
ga watch --once --socket /tmp/ga.sock                   # 一次实时纯文本快照, 适合脚本
ga watch --once --recent-average --socket /tmp/ga.sock  # --log-ms 窗口平均值, 同周期日志
ga watch --once --socket /run/ga-client-lab/monitor.sock
```

不传 `--socket` 时自动扫描 `/run/ga-*/monitor.sock`; `GA_WATCH_RUN_DIR` 非空时改扫该目录.
`--once` 连不上或版本不一致会明确报错并非 0 退出. 完整选项见 `ga watch --help`.

## 部署: 一个目录装完 (`deploy/`)

业务文件不散落到 `/usr/local/bin` 和 `/etc` (仅 systemd unit 装到 `/etc/systemd/system/`).
二进制, PSK, 配置, nft 规则, 启动脚本全在一个目录里, 默认 `/opt/ga`; 搬到另一个路径需同步 unit
里硬编码的 `/opt/ga`.

```
/opt/ga/
  bin/ga          动态链接的二进制 (ABI 由 trixie 容器钉住)
  bin/ga-observer 独立观察者/Web 服务二进制 (与 ga 同一 build id)
  bin/ga-tui      独立终端前端二进制 (只读 ga-observer HTTP API, 与 ga 同一 build id)
  ga.conf         KEY=VALUE, 值不含空格
  observer.conf   ga-observer 配置, KEY=VALUE (监听地址/端口/历史/日志行数)
  psk             32 字节, 0600 (组/其他人有权限时进程拒绝启动)
  nftables.conf   RST 抑制模板, 表名与端口由 run.sh 注入
  run.sh          读 ga.conf → 装 RST 抑制规则 (nft / iptables) → exec bin/ga
  run-observer.sh 读 observer.conf → exec bin/ga-observer
  run-tui.sh      读 observer.conf 的 OBSERVER_LISTEN/TOKEN → exec bin/ga-tui
  lib.sh          配置解析与防火墙后端选择
  teardown.sh     撤掉 RST 抑制规则 (ExecStopPost)
  web/            静态前端
  profiles/<name>/ga.conf, psk   客户端实例 (0700 目录, 0600 文件)
```

安装 (`deploy/` 里的文件随仓库走, 重装覆盖的是二进制与脚本, 不是配置):

```
sudo deploy/install.sh                                  # 服务端 → /opt/ga
sudo deploy/install.sh --profile <name> /opt/ga client  # 客户端 → /opt/ga/profiles/<name>
```

**`psk` 只在服务端生成, 客户端一律从服务端拷.** PSK 是对称的, 两端必须逐字节相同;
客户端如果在本地 `keygen`, 得到的是一把**不同的**钥匙 — 装完看起来一切正常 (配置, 二进制,
防火墙都对), 连上去只会报 `client failed key confirmation`, 很像网络问题. 所以客户端 profile
目录里没有 `psk` 时 `install.sh` **只装其余文件并 exit 1**, 提示拷入, 不替用户造一把错的:

```
scp <server>:/opt/ga/psk /tmp/ga-psk
sudo install -m600 /tmp/ga-psk /opt/ga/profiles/<name>/psk && rm -f /tmp/ga-psk
sudo deploy/install.sh --profile <name> /opt/ga client  # 再跑一次, 这次会保留拷进来的 psk
```

重装不覆盖 `ga.conf`, `observer.conf` 与 `psk` (要轮换就显式删文件再装); 核对命令行可用
`GA_DRY_RUN=1 /opt/ga/run.sh` (或 `/opt/ga/run-observer.sh`), 只打印将要执行的命令行和
`fw:` 行 (仍需读得到 `ga.conf`/`psk`, 通常是 root 或 `ga` 用户). 配置解析与脚本取舍见
`docs/DESIGN.md` 的"部署脚本与防火墙"一节.

fakeTCP 两端都要抑制本机发出的 RST; `run.sh` 按 `ga.conf` 的 `FW_BACKEND` / `FW_NAME`
安装 nft 或 iptables 规则, 细节 (含后端选择, 非 root 路径与公网 SYN 限速模板) 见
`docs/OPERATIONS.md` 的"防火墙"一节.

客户端单元只有 `ga-client@<profile>` 模板形态 (单实例即只有一个 profile); 两端单元的
差异与理由见 `docs/DESIGN.md` 的"部署脚本与防火墙"一节.

装完先用 `ga socks-probe` 跑一遍 (两端都不需要额外部署).

文件级清单与每层为什么这样切分 (`metrics` 不持有 socket, `crypto` 只认不透明字节块,
`tcp_state` 不做重传) 见 `docs/DESIGN.md` 的"分层与边界"与"传输层"两节.
