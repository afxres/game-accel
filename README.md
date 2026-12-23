# Game Accel

Linux 单平台游戏加速器. 自有记录层 (PSK + 临时 X25519 + ChaCha20-Poly1305), 两条线缆 (UDP / fakeTCP), 单端口, UDP 游戏流量为主; `--tcp` 可选在 fakeTCP 隧道上承载最低限度 SOCKS5 TCP CONNECT 与固定 TCP 端口映射 `--tcp-forward` (不保证吞吐/延迟).

| 文档 | 读它的时候 |
|---|---|
| 本文 | 想构建, 跑命令, 看面板, 部署 — 只有基础说明 |
| [`docs/DESIGN.md`](docs/DESIGN.md) | 想改架构之前: 硬约束, 分层边界, 每个取舍的代价, 实测数字与被否决的方案 |
| [`docs/OPERATIONS.md`](docs/OPERATIONS.md) | 跨机构建, netns 台, 上真机的纪律, 升级回滚, 多实例 |
| [`docs/PITFALLS.md`](docs/PITFALLS.md) | 遇到"不通 / 没日志 / 结论反常", 按症状索引 |
| [`docs/ISSUES.md`](docs/ISSUES.md) | 想知道下一步该改什么 |

文中 **node-a / node-b** 是两台部署机的代号 (公网服务端 / 内网客户端), **所有地址都是文档保留段
(`192.0.2.x`, `203.0.113.x`) 或测试网段 (netns 台的 `10.99.0.x`)**, 不是真实环境. 命名与跳板
规矩见 `AGENTS.md` §4.

## 构建

```bash
sudo apt-get install -y libssl-dev cmake ninja-build
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build build
./build/ga version
ctest --test-dir build --output-on-failure
```

唯一的外部依赖是 OpenSSL ≥ 3.5, 而且只链接 `OpenSSL::Crypto` — **不需要 libssl**,
因为整个项目里没有任何一行代码做证书验证.

`ctest` 跑三条: `selftest` 是整机冒烟 (跑的是 `ga` 本体), `unit` 是 `tests/` 下的单测
(vendored 的 doctest 单头, 只链接 `ga_core`, 不参与 `ga` 的链接), `cli_smoke` 从可执行
文件这一层点一遍子命令 (含本机 UDP 回环). 需要 root 或 netns 的检查不在这三条里, 见
`AGENTS.md` §1 与 `docs/OPERATIONS.md`.

## 命令

| 命令 | 需要 root | 说明 |
|---|---|---|
| `ga version` | | 版本, 编译时的 git 修订与协议 |
| `ga selftest` | | 纯函数检查, 不开 socket, 不碰网络 (项数现算, 末尾必须是 `selftest: 0 failure(s)`) |
| `ga keygen [--out <path>]` | | 生成 32 字节 PSK; 写文件时权限 0600 |
| `ga tunnel-server --listen <port> --psk-file <p> [--cable udp\|faketcp]` | ✅ faketcp | 握手 + 记录层 echo; 块层**按会话跟随客户端协商** (服务端没有 FEC 参数, 收 `--fec` 直接报错); 默认 fakeTCP |
| `ga tunnel-server ... --relay [--relay-bind 0.0.0.0] [--workers 8] [--business-idle-ms ms] [--tcp] [--tcp-max-streams n] [--tcp-idle-ms ms] [--tcp-rate-kbps n] [--probe-max-kbps n]` | ✅ | 出口中继: 按流 ID + 地址信封投递, 每条流一个出口 socket; worker 池接多客户端; 目标是回环时该 socket 自动绑 `127.0.0.1`; 空闲流两端按 `--flow-ttl-ms` (默认 600000) 回收; 会话空载超过 `--business-idle-ms` (默认 1800000, 0 关闭) 后结束, worker 回池子. `--tcp` (需 `--relay`) 打开 TCP CONNECT 出口: 流帧走记录层不经过 FEC, 每会话并发默认 64 (`1..1024`), 连续无数据 `--tcp-idle-ms` (默认 1200000 = 20min, 0 关闭) 后双向 RST 回收; 表满时先回收已过空闲阈值的流, 没有候选则显式拒绝新流 |
| `ga tunnel-client --peer <host:port> --psk-file <p> [--fec] [--fec-k n] [--fec-m max] [--fec-target pct] [--crit-gap-ms ms] [--critical] [--sim-loss p] [--rekey-ms ms] [--business-idle-ms ms] [--cable udp\|faketcp]` | ✅ faketcp | 握手 + 发探测包, 报 RTT; `--peer` 支持域名, 每次重连都重新解析; `--fec` 走块层且**块层参数由客户端决定**, `--fec-m` 是最大校验片数 (实际 m 从 0 起随丢包自适应), `--fec-target` 是目标残损失效率 (默认 0.8%), `--crit-gap-ms` 是关键类相邻校验片的发送间隔 (默认 1ms, 0 = 一起发), `--critical` 把探测包标成关键类; `--rekey-ms` 每 N ms 无缝换一代会话 (默认 600000, 0 关闭, 非 0 时 ≥1000); `--business-idle-ms` (默认 1800000, 0 关闭) 业务空闲到点后结束会话, 本地监听端口不动, 等本地流量到来再按需重连 |
| `ga tunnel-client ... --socks5 [<bind>:]<port> [--tcp] [--tcp-max-streams n] [--tcp-idle-ms ms] [--tcp-rate-kbps n] [--probe-max-kbps n]` | ✅ | 本地 SOCKS5 代理, 一个端口同时处理 UDP ASSOCIATE 和 (开了 `--tcp` 时的) TCP CONNECT: UDP datagram 经隧道到出口; CONNECT 由客户端本地流表转成记录层流帧 (动态窗口/累计 ACK+SACK 选择重传/延迟 ACK, 不经过 FEC), 服务端连目标 TCP; relay 固定绑同端口的 UDP, 省略 bind 即 `127.0.0.1`, 写 `0.0.0.0:<port>` 时 BND 回控制连接的本端地址 (局域网设备可用). 每会话流上限默认 64, 空闲阈值默认 20 分钟. TCP 发送速率默认自动 (`--tcp-rate-kbps 0`): 与 UDP stream 共用一份 `LinkBudget` 速率探测 (4 Mbps 起, 探测地板 256 kbps, TCP 预算地板 64 kbps, 探测上限默认 200 Mbps, 可用 `--probe-max-kbps` 调整, 0 = 不设上限, 两端需同值); 探测速率的 90% 为发送总预算, UDP stream 最多占 70%, TCP 用剩余部分, 丢包按 0.9/0.75/0.5 温和折扣; 窗口随共享预算与 ACK 实测的数据面 RTT 动态缩放. 显式给 `--tcp-rate-kbps` 时作为硬上限. |
| `ga tunnel-client ... --udp-forward [<bind>:]<port>=<ipv4>:<port>` | ✅ | 静态 UDP 端口映射 (可重复, 最多 16 条; 静态流总数也以 16 为硬上限): 本地裸 datagram 经隧道到固定目标, 回程剥掉信封; 每条可绑不同本地地址, 省略 bind 即 `127.0.0.1`; 非 SOCKS5 设备用, 服务端需 `--relay` |
| `ga tunnel-client ... --tcp-forward [<bind>:]<port>=<ipv4>:<port>` | ✅ | 静态 TCP 端口映射 (可重复, 最多 16 条, 格式同 `--udp-forward`, 隐含客户端 `--tcp`): 每条映射一个本地 TCP 监听, accept 到的每个连接复用一条 TCP 流帧 (`OPEN/DATA/ACK/FIN/RST`, 不经过 FEC) 到固定目标; 不经过 SOCKS5, 因此不向应用连接写 SOCKS 应答; 服务端需 `--relay --tcp`, 每会话并发仍受 `--tcp-max-streams` 与 `--tcp-idle-ms` 约束, 空闲后按需重连 |
| `ga udp-echo --listen/--peer` | | socket 冒烟测试 (早期命令, 仍保留) |
| `ga raw-listen --port <n> [--peer-port n]` | ✅ | 打印收到的伪 TCP 段 (BPF 只放行本端口) |
| `ga raw-probe --peer <ip:port> [--payload s] [--corrupt-checksum]` | ✅ | 发一个伪 TCP 段并打印回包 |
| `ga tcp-accept --port <n> [--count n]` | ✅ | 被动方: 三次握手 + echo |
| `ga tcp-connect --peer <ip:port> [--count n] [--payload s]` | ✅ | 主动方: 三次握手 + 发载荷等回显 |
| `ga socks-probe probe --proxy <ip:port> --target <ip:port> [--count n] [--interval s] [--payload n]` | | 真走一遍 SOCKS5 UDP ASSOCIATE, 逐个校验回程地址与载荷, 末行 `RESULT OK\|FAIL` |
| `ga socks-probe echo --port <n> [--bind 127.0.0.1] [--seconds n]` | | 对端临时回显: `udp-echo` 空闲 5 秒就退, 当不了跨机验证的对端 |
| `ga stats-sim --table [--rate-kbps n] [--loss p]` | | 算 k → 冗余 → 块延迟 → 失块率的表 |
| `ga stats-sim --trace [--seconds n] [--loss p] [--burst n] [--k n]` | | 在合成丢包轨迹 (Gilbert-Elliott) 上跑倍率控制环 |
| `ga fec-sim [--k n] [--m hi] [--loss p] [--burst n] [--seconds n] [--interleave d]` | | 真编码→真丢包→真重组→真解密, 量出实测失块率与倍率 |
| `ga fec-sim --ilv-table [--k n] [--m m] [--loss p] [--burst n] [--interleave max]` | | 固定 m, 固定种子, 只改交织深度 1..max, 直接比出交织值不值 |
| `ga fec-sim --feedback [--m0 n] [--fb-ms n] [--one-way-ms n] [--line-kbps n] [--interleave d]` | | 闭环: 反馈真的走一遍线缆, 控制器自己找 m |
| `ga fec-sim --layered [--k n] [--m m] [--loss p] [--crit-hz n] [--seconds n]` | | 分层: 关键包 4 副本 + 连续流块编码, 同一条坏线上比出各自的丢失率与开销 |

`raw-*` / `tcp-*` 需要 `CAP_NET_RAW`: root, 或 `sudo setcap cap_net_raw+ep ./build/ga`.
`tunnel-*` 默认线缆是 fakeTCP, 同样需要 `CAP_NET_RAW` (并要在两端抑制内核 RST, 见 netns 测试台);
`--cable udp` 则零特权, 只用于 loopback 对照与调试.

## 日志字段

所有终端输出 (运行时日志, 离线工具, `selftest`, `--help`) 全英文 + 缩写: 面板要在一行里放下,
中文双宽字符反而更难对齐. README 是这些缩写的唯一出处; 运行时面板按下面分组, 离线工具与
自检的缩写单列在最后一节.

所有打印出来的速率字段统一自动选单位: 小于 1 Mbps 写 `Kbps`, 否则写 `Mbps` (1 Mbps =
1000 Kbps). 覆盖 `up`/`down`, `[FEC]` 的 `pace`, `[link]` 的 `rate`/`udp_cap`/`udp_tx`/`tcp`,
`[tcp]` 的 `rate`/`g`, 启动日志里的 TCP 速率配置与 `stats-sim`/`fec-sim` 的链路速率;
只有两个单位, 不会在 Gbps 之间跳.

### 丢包与延迟

| 字段 | 量的是什么 | 时点 | 数据来源 | 直通模式 |
|---|---|---|---|---|
| `rloss` | 对端看见的块里缺了多少片 | pre-FEC | 对端反馈 `crit_erased / crit_expected` | `-` |
| `ploss` | 所有外层包的丢失率, 含整块全丢 | pre-FEC | 本端封块数 + 对端反馈对账 | `-` |
| `closs` | 4 份副本之后仍未交付的关键块 | post-FEC | 对端交付块 / 本端封块数 | `-` |
| `hbloss` | PING/PONG 回收失败率 | 不经过块层 | 本端发 PING, 收 PONG 对账 | 有值 |
| `rtt` | 隧道往返 (`瞬时/约 10 秒平均`) | — | PING/PONG | 有值 |

恒有 `ploss ≥ rloss`: `rloss` 看不见"整块一片都没到"的块, `ploss` 用发送侧封块数把它
补回分子和分母. `closs` 是 post-FEC 的残余丢包, 才是用户感知的那个数; FEC 正常时它远
小于 `rloss` / `ploss`. `hbloss` 是**往返**口径 (PING 去程或 PONG 回程丢都算一次), 单程
20% 丢包时它接近 36%, 不能和单向的 `rloss` 直接比.

`rtt` 斜杠前后是瞬时/约 10 秒平均, 5 秒没有 PONG 视为过期写 `-`. 四个丢包字段都只
显示最近 10 秒窗口; 没有样本写 `-`.

`closs` / `rloss` / `ploss` 都来自块层 (封块计数 + 对端反馈), 不开 `--fec` 的直通链路
上没有口径, 只能写 `-`. `hbloss` 不吃块层: PING 带序号, 按 PONG 回收率对账, 两种模式
都有值; 最近一发 PING 可能还在路上, 算的时候从分母里扣掉. 1Hz 采样意味着 10 秒窗口只有
约 10 个样本, 分辨率是 10% 量级, 它回答"链路在不在丢", 不回答精确丢包率.

### 线缆 `[CABLE]`

| 缩写 | 含义 | 缩写 | 含义 |
|---|---|---|---|
| `rx` | 收包 | `dlv` | 交付 |
| `tx` | 发帧 | `txfail` | 发送失败 |
| `bad` | 畸形 | `gso` | GRO 拆包 |
| `trunc` | 超长丢弃 (datagram 或记录 > 缓冲) | `retx` | 模拟重传帧 |
| `retxB` | 模拟重传字节 | `dup` | 对端重复帧 |
| `up` | 上行线速 (自动 Mbps/Kbps) | `down` | 下行线速 (自动 Mbps/Kbps) |

`up`/`down` 按底层 IP 包计: 含 IP 与传输层头, 含 FEC 副本, ACK 和模拟重传,
不是应用载荷速率; 低于 1 Mbps 自动换成 Kbps. 上行 = 客户端→服务端, 下行相反;
客户端与服务端面板看到的方向一致. `vol` 是自进程启动以来上行/下行的累计底层
IP 包字节 (重启清零).

### 块层 `[FEC]`

| 缩写 | 含义 | 缩写 | 含义 |
|---|---|---|---|
| `loss` | 连续流 pre-FEC 估计 (纯 `--critical` 时为 `n/a`) | `amp` | 实测倍率 |
| `red` | 连续流 m/k | `blkmiss` | 对账失块率 |
| `crit m` | 关键类 当前副本/协商上限 | `blk` | 出块 |
| `crit A/B` | 关键类 已交付/已定论 (差值 = 整块全丢) | `shard` | 片 |
| `fb` | 反馈份数 | `mchg` | 改档次数 (流+关键) |
| `rxm` | 对端在本方向实际发的校验片数 (下行 m) | `rxblk` | 回向收到块 |
| `lost` | 丢块 | `auth` | 认证失败 |
| `simdrop` | 模拟丢片 | `hold` | 流攒批 (生效上限) |
| `gap` | 流间隔 | `pace` | 发送整形当前速率估算 (自动 Kbps/Mbps, stream 实际只用其 70%) |
| `q` | 整形队列积压字节 | `drop` | 整形队列丢弃 (stream/critical) |
| `bko` | 乘性退让次数 (RTT 越线, 反馈交付不足或 RTT 样本过期) | | |

`crit m=0/3` 是正常状态: 0 是当前副本数, 3 是会话协商的上限; 干净链路上就该是 0
(与直通同形), 丢包升上来才逐级加, 是否动过看 `mchg`. `rxm` 是**对端**在本方向实际发的
校验片数, 与 `red` / `crit m` (本端上行) 合起来才是"每方向 m".

### 共享预算 `[link]`

开了 FEC 整形或 `--tcp` 时, `stats-ms` 周期额外打一行, 报告这条路径的共享 `LinkBudget` 快照.
直通模式 (没有整形器与 TCP 消费方) 不打.

| 字段 | 含义 | 字段 | 含义 |
|---|---|---|---|
| `rate` | 全局探测速率 R (自动 Kbps/Mbps) | `bo` | 探测环乘性退让次数 |
| `rtt_base` | RTT 基线 (最近 16 个样本最小值, ms; `-` 为尚无样本) | `thr` | 当前 RTT 越线阈值 (ms) |
| `udp_cap` | UDP stream 速率上限 0.70R (自动) | `udp_tx` | 最近 UDP stream 发送速率 EWMA (自动) |
| `tcp` | TCP 当前预算 (自动, 含共享分配与丢包折扣) | `loss` | 最近丢包样本 (无则 `-`) |
| `paused` | 距解除暂停剩余 (ms) | `cong` | 距拥塞保持结束剩余 (ms) |

`[tcp]` 的 `g` 与这里 `rate` 是同一份探测速率, `[FEC]` 的 `pace` 是同一值 (同样自动选单位).
`[tcp]` 的 `rate` 是 TCP 实际预算, `[link]` 的 `tcp` 是同一口径, 加上 `udp_cap`/`udp_tx`
就能看出预算为什么是这个数. RTT 原始样本只在 `[CABLE]` 的 `rtt` (瞬时/10 秒平均) 展示;
`[link]` 只保留阈值计算用的 16 样本最小基线 `rtt_base`, 不再重复最新样本.

### 本地入口 `[socks5]` / `[forward]` / `[tcp-forward]`

| 缩写 | 含义 | 缩写 | 含义 |
|---|---|---|---|
| `assoc` | 关联 | `maps` | 静态映射条数 |
| `flows` | 流 | `up` / `down` | 上行 / 下行 |
| `noflow` | 无流 | `nores` | 解析失败 |
| `over` | 超出静态流上限被丢的本地源 | `outer` | 外层头解不开 |
| `pad` | 控制帧填充字节 | `expired` | 空闲超时回收的流 |
| `accepted` | 静态 TCP 映射 accept 到的本地连接数 | `acceptfail` | accept 真错误次数 |

`bad` / `trunc` 在入口行也出现, `dlv` 在块层行也出现, 含义不变. `[tcp-forward]` 只报
监听入口 (`maps` / `accepted` / `acceptfail`), 每条连接的 open/fail/full/idle 与流量都记在同一条
`[tcp]` 面板里. `[rekey]` 行的 `init` / `promoted` / `failed` (服务端) 与 `started` /
`promoted` / `fallback` (客户端) 是次数, 不是缩写.

### TCP 代理 `[tcp]`

| 字段 | 含义 | 字段 | 含义 |
|---|---|---|---|
| `streams` | 活跃流/上限 (`active/max`) | `tx` / `rx` | 发出/收到的流帧载荷字节 |
| `open` | 打开成功次数 | `fail` | 打开失败总数 (含目标拒绝) |
| `timeout` | 连接/确认/打开超时 | `connfail` | 出口 connect/DNS 失败 |
| `full` | 表满且无空闲候选被拒的新流 | `idle` | 无数据超时回收的流 |
| `retx` | 重传帧/字节 | `ack` | 发出的累计 ACK 数 |
| `rst` | 发出/收到的 RST 数 | `unk` | 未知流帧 (已结束/旧 ID) |
| `bad` | 畸形/非法状态流帧 | `txsfail` | 发送回调失败 |
| `fderr` | 本地/出口 socket 读写失败 | `thr` | 有可读数据但令牌不足的等待次数 |
| `rate` | 当前生效的 TCP 速率预算 (自动 Kbps/Mbps, 含共享分配与丢包折扣) | `bo` | 探测环乘性退让次数 |
| `g` | 全局探测速率 (自动 Kbps/Mbps, 与 `[link]` 的 `rate` 同源) | `win` | 当前每流发送窗口 (字节) |
| `fast` | 快速重传次数 | `wlim` | 窗口满/排队导致的限流次数 |

`idle` 只算"连续没有业务数据"的流: 显式关闭, ACK, 控制帧不刷新计时; 超过
`--tcp-idle-ms` 后发 RST 并释放两端 fd. 表满时优先回收这些超时流; 没有可回收的
流就拒绝新 CONNECT (SOCKS 失败码 0x01), 不静默挤掉已有连接. 流帧直接走记录层帧
(`kRecordStream`), 不进入 FEC 块层; 两端 `--tcp` 不一致时握手显式拒绝.

### 离线工具与自检 `stats-sim` / `fec-sim` / `selftest`

离线核算与自检的表格和说明同样是英文 + 缩写; 面板已收录的字段 (`amp`, `blk`, `shd`,
`ovh` 等) 含义不变, 这里补全离线工具特有的缩写与符号:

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
| `obs_erase` / `line_erase` | 实测 / 线路片擦除率 | `pre_FEC` / `post_FEC` | 编码前 / 交付后失块率 |
| `slow` | 慢 EWMA 片擦除率 | `tx_est` | 发送侧由反馈学到的擦除率估计 |
| `clump` | 聚集度 (平均游程 / 期望游程) | `clustered` | 成簇 (超过阈值, 二项模型失真) |
| `fill50` / `fill95` | 块内填充延迟 p50 / p95 (ms) | `fill_p50` / `fill p50` | 同上 p50 (ms) |
| `amp` | 实测倍率 (上线字节/载荷字节) | `dlv` | 交付率 |
| `dec` | 控制环决策原因 (见下) | `total` | 汇总 |
| `rec` / `lost` | 恢复 / 不可解块数 | `exp` / `rx` | 期望 / 到达片数 |
| `erase` | 擦除片数 | `mean loss run` | 平均丢失游程 (片) |
| `blk_tx/rx` | 发出 / 收到块数 | `blkmiss_sum` | 交付领先结算时的累计失块率 |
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

## netns 测试台

单机测试伪 TCP 有个绕不开的问题: 两端共用一个内核, 本地 TCP 栈会把对方的连接 RST 掉, 而 RST 在
userspace 看到段之前就已经发出去了. `scripts/netns-lab.sh` 用两个 namespace + 一对 veth 把两端
分到各自的内核里, 形态与真实部署 (客户端机器 ↔ VPS) 一致, 并且**完全不碰宿主网络**.

```bash
sudo scripts/netns-lab.sh up                 # ga-srv 10.99.0.1 / ga-cli 10.99.0.2
sudo scripts/netns-lab.sh status
sudo scripts/netns-lab.sh rstdrop both       # 在两个 ns 的 output 链丢掉 sport=4042 的 RST
sudo scripts/netns-lab.sh exec srv -- ./build/ga tcp-accept --port 4042
sudo scripts/netns-lab.sh exec cli -- ./build/ga tcp-connect --peer 10.99.0.1:4042
sudo scripts/netns-lab.sh down               # 删 ns, veth/路由/表随之消失
```

`rstdrop` 的作用: 内核收到一个没人监听的 SYN (或一个不属于任何 socket 的 SYN-ACK) 会回 RST,
把半连接直接删掉. 规则严格限定 `sport == 端口`, 否则会把命名空间里所有真实 TCP 流一起打断.

## 部署: 一个目录装完 (`deploy/`)

不散落到 `/usr/local/bin` 和 `/etc`. 二进制, PSK, 配置, nft 规则, 启动脚本全在一个目录里,
默认 `/opt/ga`; 整目录打包搬到另一台机器不用改任何路径.

```
/opt/ga/
  bin/ga          动态链接的二进制 (ABI 由 trixie 容器钉住, 唯一可执行产物)
  ga.conf         KEY=VALUE, 值不含空格
  psk             32 字节, 0600 (组/其他人有权限时进程拒绝启动)
  nftables.conf   RST 抑制模板, 表名与端口由 run.sh 注入
  run.sh          读 ga.conf → 装 RST 抑制规则 (nft / iptables) → exec bin/ga
  profiles/<name>/ga.conf, psk   客户端实例 (0700 目录, 0600 文件)
```

安装 (`deploy/` 里的文件随仓库走, 重装覆盖的是二进制与脚本, 不是配置):

```
sudo deploy/install.sh                                 # 服务端 → /opt/ga
sudo deploy/install.sh --profile <name> /opt/ga client # 客户端 → /opt/ga/profiles/<name>
```

**`psk` 只在服务端生成, 客户端一律从服务端拷.** PSK 是对称的, 两端必须逐字节相同;
客户端如果在本地 `keygen`, 得到的是一把**不同的**钥匙 — 装完看起来一切正常 (配置, 二进制,
防火墙都对), 连上去只会报 `client failed key confirmation`, 很像网络问题. 所以客户端 profile
目录里没有 `psk` 时 `install.sh` **只装其余文件并 exit 1**, 提示拷入, 不替用户造一把错的:

```
scp <server>:/opt/ga/psk /tmp/ga-psk
sudo install -m600 /tmp/ga-psk /opt/ga/profiles/<name>/psk && rm -f /tmp/ga-psk
sudo deploy/install.sh --profile <name> /opt/ga client   # 再跑一次, 这次会保留拷进来的 psk
```

三个刻意的设计:

1. **配置不进二进制, 也不 `source`.** `run.sh` 只做 `KEY=VALUE` 字面解析, 值里出现空格或
   `#` 之外的意外字符就报错退出. 给 conf 加一行不该等于给代码执行权 — 这是部署脚本最常见的
   越权来源. 反过来, 为部署在 C++ 里加一个 `--config` 解析器, 等于为了配置文件去改一个已经
   验证过的网络程序, 收益不抵风险.
2. **dry-run 在装 nft 之前返回.** `GA_DRY_RUN=1 /opt/ga/run.sh` 只打印将要执行的命令行,
   不需要 root, 没有副作用. 核对命令行是部署脚本最高频的动作, 让它因为"当前不是 root"失败
   是设计错误 — 这个 bug 第一版就写出来了, `install.sh` 结尾的核对提示当场炸掉.
3. **重装不覆盖 `ga.conf` 与 `psk`.** 换掉 psk 会一次性踢掉所有在线客户端, 而"只想升级二进制"
   绝不该有这个副作用. 要轮换就显式删文件再装.

### 防火墙: nft 与 iptables 两种后端

同一份部署要能落到两种后端上.

`FW_BACKEND=auto|nft|iptables|none`, 默认 `auto`: **有 nft 就用 nft, 否则用 iptables**.
没有 `nft` 命令的机器退回 iptables.

两种后端的形态不一样, 这是刻意的:

- **nft** 走 `nftables.conf` 模板 (`__TABLE__` / `__PORT__` 由 `run.sh` 用 `sed` 注入后
  `nft -f -`), 逻辑是"先 delete table 再建", 天然幂等.
- **iptables** 不用 `iptables-restore`. 它做的是**整表替换**, 会把宿主已有规则一起清掉 —
  在 VPS 上那等于自断 SSH. 改成独立链: `-nL` 探测 → `-N` 建链 (不存在才建)→ `-F` 清空
  → `-A` 加规则 → `-C OUTPUT -j <chain>` 检查跳转 (已挂就不再挂). 重复执行多少次,
  OUTPUT 上都只有一条跳转, 宿主其它规则一条不碰. `-C` 需要 iptables ≥ 1.4.11.
- 规则本身两端一样: `-p tcp --sport <port> --tcp-flags RST RST -j DROP`, 丢的是**本机发出的**
  RST, 不是入包.

公网服务端还应给入向端口加一条初始 SYN 限速: 伪造 SYN 会占住一个 worker 直到三次握手
超时 (程序已按源 IP 限制未认证并发槽位, 并把等最终 ACK 的超时压到 2s; 但分布式伪造源
地址只能在包到达 worker 之前限掉). nft 示例 (端口换成实际 LISTEN):

```
table ip ga_syn_limit {
  chain input {
    type filter hook input priority 0; policy accept;
    tcp dport 4042 tcp flags & (fin | syn | rst | ack) == syn limit rate 20/second burst 40 packets accept
    tcp dport 4042 tcp flags & (fin | syn | rst | ack) == syn drop
  }
}
```

只丢超过速率的裸 SYN, 不碰已建立会话的数据段与 ACK; 客户端侧匹配不到入向裸 SYN,
装上也无害. `FW_BACKEND=nft` 时可把它并进 `deploy/nftables.conf` 的同一张表.

装规则失败一律显式退出, 不是继续跑: 继续跑的表现是"两边都在发包, 都没有日志, 就是不通",
比启动失败难查一个数量级.

`FW_NAME` 在 nft 下是表名, 在 iptables 下是链名, 默认服务端 `ga`, 客户端按 profile 生成
`ga_<name>`, 同机部署不会互相覆盖. 想收窄匹配范围可在模板里加 `ip saddr <对端>` — 无差别丢 RST 会
影响宿主其它 TCP 流的半连接清理 (细节见 `docs/OPERATIONS.md` 第 3 节).

旧的 `NFT_ENABLE` / `NFT_TABLE` 仍被读取 (`FW_*` 未设置时回退), 所以上一版 conf 不用改
就能跑.

**验证边界说清楚**: nft 路径在 netns 里真跑过 (30/30 回显, 上 30 下 30, RTT avg 0.94ms).
iptables 路径在本机**没有实测** — 开发机只有 nft, 装个 iptables-nft 也只测到翻译层,
不代表纯 legacy 机器上的行为. 所以 iptables 侧只验证到"命令序列与幂等逻辑": 用记录型
shim 跑两遍, 确认第一次 `-N` 建链, 第二次不再建, OUTPUT 只挂一条跳转; `FW_ENABLE=0`
零调用; 非法 `FW_BACKEND` exit 2. 在只有 iptables 的机器上启用前先跑一遍:

```
sudo iptables -nL GA_RST                    # 规则在不在
sudo iptables -C OUTPUT -j GA_RST && echo hooked
sudo iptables -V                            # legacy 还是 nf_tables
```

非 root 路径有两条: `FW_ENABLE=0` + 预先用 firewall 模板装好规则; 或
`setcap cap_net_raw,cap_net_admin+ep /opt/ga/bin/ga`. systemd 单元用
`AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN`, 不必以 root 跑守护进程.

### 停止时的清理: `exec` 会吞掉 trap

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
capabilities, `ExecStart=run.sh` + `ExecStopPost=teardown.sh`), 差别只有三处, 都有理由:

| 项 | 服务端 | 客户端 (模板) | 为什么不同 |
|---|---|---|---|
| `StartLimitIntervalSec` | 默认 (10 秒内 5 次) | **0, 关闭** | 见下 |
| `AmbientCapabilities` | NET_RAW + NET_ADMIN | 另加 **NET_BIND_SERVICE** | 见下 |
| 恢复节奏 | `RestartSec=2` | `RestartSec=2` | 两者都短: SOCKS5 没监听的那一下, 游戏就连不上 |

两处差异的理由: 客户端最常见的失败是"服务端还没起来", 那是暂时的; systemd 默认 10 秒内失败
5 次就把 unit 锁成 `failed` 且不再重试, 服务端回来了客户端却永远不回来, 所以客户端关掉限流.
低端口能力是因为示例配置写 `SOCKS5=1080`, 非 root 绑不上, 报错读起来像端口被占用.

客户端只有**模板单元**一种形态: `ga-client@<profile>` 通过 `%i` 决定读哪份配置, 单实例就是
"只有一个 profile" 的退化情况, 不再有第二套单元文件.

装完先用 `ga socks-probe` 跑一遍 (两端都不需要额外部署).

## 目录

```
src/main.cpp                 子命令入口 (version / selftest / keygen / tunnel-* / udp-echo / socks-probe / raw-* / tcp-* / stats-sim)
src/net/udp_socket.*         非阻塞 UDP 封装 (喂字节/吐字节, 不带协议状态)
src/net/tcp_listener.*       非阻塞 TCP 监听/accept 封装 (只持 fd, 供 --tcp-forward 用)
src/net/forward_spec.h       静态 UDP/TCP 端口映射 spec 解析 (同一语法)
src/net/cable.*              线缆抽象: UdpCable (透传)/ FakeTcpCable (握手封装在 open 内, 收侧自行交付)
src/metrics/loss_monitor.*   观测层: 四个丢包率, 游程聚集度, 倍率控制环 (不依赖网络对象)
src/crypto/keys.*            EVP 原语封装: HKDF-SHA256, ChaCha20-Poly1305, X25519, PSK 编解码
src/crypto/record.*          外层头 seed|masked, 帧格式, nonce 推导, 8192 位重放窗口 (先查后提交)
src/crypto/handshake.*       三帧随机定长握手 (128–255 B), 转录哈希, 四把密钥的派生
src/crypto/session.*         握手状态机 + 记录层 (外层头 unwrap, seal/open, 填充帧, 块模式, 统计)
src/fec/gf256.*              GF(2^8) 表, Cauchy 行, 求逆 (纯数学, 无任何依赖)
src/fec/block_codec.*        系统化 (k,m) RS: 编码 / 从任意 k 片重组
src/fec/shard.h              片头 11 字节 (内层校验, 线上被外层掩码覆盖), 块级 AAD, 块号→nonce
src/wire/block_link.*        攒块 → 加密 → 切片 → 校验 → 交织 → 发; 收侧槽位, 交付, 观测结算;
                             分层 (`LayeredSender`: 关键流副本 / 连续流块编码, 共用一条块号序列)
src/wire/feedback.*          接收侧观测回传 (44 字节累计计数器, 含分类交付数), 发送侧据差值定倍率
src/wire/send_pacer.*        发送侧整形: 有界优先级队列 + stream 令牌桶 (critical 直发) + RTT 退让
src/wire/fec_negotiation.*   会话选项: 客户端的 FEC 请求 / 服务端的校验与夹住 / 定长编解码
src/tools/fec_tools.*        FEC 自检 + `ga fec-sim` 离线验证台
src/tools/cli.*              隧道两端的参数表: 解析、角色过滤 (client/server) 与 `--help` 同源
src/tools/format.h           速率文本自动单位 (Kbps/Mbps), 日志与离线工具共用
src/proxy/socks5.*           SOCKS5 控制状态机 (UDP ASSOCIATE + CONNECT 移交) + 隧道载荷信封
src/proxy/tcp_protocol.*     TCP 流代理帧编解码与收发窗口/乱序/FIN 纯状态机
src/proxy/tcp_stream.*       TCP 流表: SOCKS CONNECT / 静态 TCP 映射 / 出口目标桥接, 流上限/空闲回收/令牌桶
src/carrier/tcp_header.*     fakeTCP 的 IPv4+TCP 头构造/解析, seq 回绕算术, ISN, 窗口缩放, SYN 选项
src/carrier/tcp_state.*      最小 TCP 状态机 (三次握手 + seq/ack 推进; 无重传, 无流控)
src/carrier/raw_tcp_socket.* raw socket + BPF 过滤 + GRO 拆包
scripts/netns-lab.sh         双 namespace 测试台 (用法见上文)
scripts/                     其余为开发脚本: 提交前体检 (check-*.sh)、回归 (regress-*.sh) 与老发行版构建 (build-trixie.sh)
                             体检与回归的选跑/断言/root 要求见 AGENTS.md §1 与各脚本头部; 构建用法见 docs/OPERATIONS.md
deploy/install.sh            自包含安装: 二进制/配置/PSK/服务单元 (不覆盖已有配置与密钥; --profile 装多实例之一)
deploy/run.sh                读 ga.conf → 装 RST 抑制规则 (nft / iptables) → exec bin/ga; GA_DRY_RUN=1 只打印命令行; 带 profile 时锚到 profiles/<name>/
deploy/nftables.conf         nft 后端的 RST 抑制模板 (__TABLE__ / __PORT__ 由 run.sh 注入)
deploy/ga-server.service     systemd 单元 (ambient capabilities, 不以 root 跑)
deploy/ga-client@.service    客户端单元模板 (systemd 实例名即 profile; 同样不以 root 跑, 关掉启动限流, 多一个低端口能力)
deploy/lib.sh                配置解析与防火墙后端选择 (run.sh / teardown.sh 共用)
deploy/teardown.sh           撤掉 RST 抑制规则; 幂等且永不失败, 由 ExecStopPost 调用
docs/                        见文首"文档"表, 各文件用途不在这里重复
```

每个目录为什么这样切分 (`metrics` 不持有 socket, `crypto` 只认不透明字节块, `tcp_state`
不做重传) 见 `docs/DESIGN.md` 第 1, 2 节.
