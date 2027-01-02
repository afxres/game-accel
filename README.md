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
| [`web/glossary.html`](web/glossary.html) | 想查日志字段, 面板指标与术语: 离线可开的独立术语表 (数据在 `web/glossary.json`) |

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

## 字段与术语

终端日志字段, 离线工具字段与 Web 观察面板指标统一收录在 `web/glossary.json` (结构化, zh-CN/en 双语, 按组维护, 含分组说明与共享词条), README 不再维护字段表.

- 独立术语表: 浏览器直接打开 `web/glossary.html` (本地 `file://` 离线可用, 无需服务), 或通过 `ga-observer` 访问 `/glossary.html`; 支持搜索, 分组折叠, 范围筛选 (全部 / 面板指标 / 日志字段 / 离线工具) 与语言/主题切换.
- Web 面板: 顶栏 Glossary 嵌入同一份数据 (同样支持范围筛选并展示全部字段), 指标卡片/图例/DETAIL 的悬浮提示复用同一份词条.
- 修改流程: 只改 `web/glossary.json` (控件文案改 `web/i18n.json`); 跑 `bash scripts/check-web.sh --fix` 重新生成 `web/glossary-data.js` 并格式化, 再跑 `bash scripts/check-web.sh` 校验 schema 与生成物漂移.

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
  界面文案在 `web/i18n.json`, 字段与术语统一收录在 `web/glossary.json`: 支持中文/英文 (默认跟随浏览器,
  匹配不到回落英文, Settings 可切换); 指标卡片/图例/DETAIL 标签悬浮或聚焦弹出全称与帮助,
  DETAIL 以本地化展示名为主并副显原始字段 key; 顶栏 Glossary 嵌入同一份术语表 (可搜索, 分组展开,
  范围筛选), 独立页面 `web/glossary.html` 可本地离线打开或经 observer 访问 `/glossary.html`.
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
