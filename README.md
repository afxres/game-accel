# Game Accel

Linux 单平台游戏加速器. 自有记录层 (PSK + 临时 X25519 + ChaCha20-Poly1305), 两条线缆 (UDP / fakeTCP), 单端口, UDP 游戏流量为主; `--tcp` 可选在 fakeTCP 隧道上承载最低限度 SOCKS5 TCP CONNECT 与固定 TCP 端口映射 `--tcp-forward` (不保证吞吐/延迟).

| 文档 | 读它的时候 |
|---|---|
| 本文 | 想跑命令, 看面板, 部署 — 只放用法与操作 |
| [`docs/DESIGN.md`](docs/DESIGN.md) | 想改架构或看实现细节之前: 硬约束, 分层边界, 每个取舍的代价, 实测数字与被否决的方案 (设计论证只放这里) |
| [`docs/OPERATIONS.md`](docs/OPERATIONS.md) | 想构建或测试: 本地构建, 跨机 ABI 构建, netns 台, 上真机的纪律, 升级回滚, 多实例 |
| [`docs/PITFALLS.md`](docs/PITFALLS.md) | 遇到"不通 / 没日志 / 结论反常", 按症状索引 |
| [`docs/ISSUES.md`](docs/ISSUES.md) | 想知道下一步该改什么 |
| [`AGENTS.md`](AGENTS.md) | 在本仓库动东西之前: 体检脚本, 代码与文档纪律, 脱敏, 提交 |
| [`web/glossary.html`](web/glossary.html) | 想查日志字段, 面板指标与术语: 离线可开的独立术语表 (数据在 `web/glossary.json`) |

除 `docs/DESIGN.md` 外, 其余文档只放功能性的内容 (用法, 清单, 步骤, 症状索引); 设计理由与实现细节归 `DESIGN.md`, 别处只留指针.

文中 **node-a / node-b** 是两台部署机的代号 (公网服务端 / 内网客户端), **所有地址都是文档保留段
(`192.0.2.x`, `203.0.113.x`) 或测试网段 (netns 台的 `10.99.0.x`)**, 不是真实环境. 命名与跳板
规矩见 `AGENTS.md` 的"脱敏"一节.

构建与测试 (依赖, `ctest` 三条, observer 回归) 见 `docs/OPERATIONS.md` 的"构建与测试"一节.

## 命令

| 命令 | 需要 root | 说明 |
|---|---|---|
| `ga --version` | | 版本, 编译时的 git 修订 (带 `-dirty` 后缀), ISO 构建时间, 协议 (`ga version` / `-v` 等价) |
| `ga selftest` | | 纯函数检查, 不开 socket, 不碰网络 (项数现算, 末尾必须是 `selftest: 0 failure(s)`) |
| `ga keygen [--out <path>]` | | 生成 32 字节 PSK; 写文件时权限 0600 |
| `ga tunnel-server --listen <port> --psk-file <p> [--cable udp\|faketcp]` | ✅ faketcp | 握手 + 记录层 echo; 默认 fakeTCP. 块层按客户端握手协商, 服务端没有 FEC 参数 (收 `--fec` 报错) |
| `ga tunnel-server ... --relay [选项]` | ✅ | 出口中继: 按流 ID + 地址信封投递, worker 池接多客户端; 支持 UDP 出口 (域名由 c-ares 在出口侧按 `--dns-servers` 解析, IPv4/IPv6 目标) 与 `--tcp` TCP CONNECT 出口; 流表 LRU 淘汰 + 空闲 TTL, 会话空载结束. 完整参数与默认值见 `--help`, 行为与取舍见 `docs/DESIGN.md` 的"域名在出口侧解析, TTL 60s"和"可选 TCP CONNECT: fakeTCP 隧道上的最低限度可靠流"等节 |
| `ga tunnel-client --peer <host:port> --psk-file <p> [选项]` | ✅ faketcp | 握手 + 发探测包报 RTT; `--peer` 支持域名并在每次重连时重新解析; `--fec` 走块层且块层参数由客户端决定; 支持 `--rekey-ms`, `--business-idle-ms`, `--interleave` 等. 完整选项见 `--help`, 块层行为见 `docs/DESIGN.md` 的"FEC"一节 |
| `ga tunnel-client ... --socks5 [<bind>:]<port> [选项]` | ✅ | 本地 SOCKS5 代理: 同一端口处理 UDP ASSOCIATE 与 (开 `--tcp` 时的) TCP CONNECT; 省略 bind 即 `127.0.0.1`, 写 `0.0.0.0:<port>` 时 BND 回控制连接本端地址. TCP 流量与 UDP 共用 `LinkBudget` 预算, `--tcp-rate-kbps` 可设硬上限, `--probe-max-kbps` 封顶探测速率; 细节见 `docs/DESIGN.md` 的"可选 TCP CONNECT: fakeTCP 隧道上的最低限度可靠流"一节 |
| `ga tunnel-client ... --udp-forward [<bind>:]<port>=<ipv4>:<port>` | ✅ | 静态 UDP 端口映射 (可重复, 最多 16 条): 本地裸 datagram 经隧道到固定目标, 省略 bind 即 `127.0.0.1`; 与 SOCKS5 共用流表和 LRU 淘汰; 非 SOCKS5 设备用, 服务端需 `--relay`; 细节见 `docs/DESIGN.md` 的"静态端口映射复用同一套信封"一节 |
| `ga tunnel-client ... --tcp-forward [<bind>:]<port>=<ipv4>:<port>` | ✅ | 静态 TCP 端口映射 (可重复, 最多 16 条, 格式同 `--udp-forward`, 隐含客户端 `--tcp`): 每个本地 TCP 连接复用一条 TCP 流帧到固定目标, 不写 SOCKS 应答; 服务端需 `--relay --tcp`; 细节见 `docs/DESIGN.md` 的"固定 TCP 端口映射复用流帧, 不新增线上格式"一节 |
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
监控只接受本机 Unix socket 连接, 传输实时统计 JSON 快照; 协议, 数据链路与字段口径见
`docs/DESIGN.md` 的"实时面板: monitor.sock + ga-observer Web"一节.

Web 面板由独立常驻进程 `ga-observer` 提供 (单独 systemd unit, 与隧道进程生命周期解耦),
安装脚本会装好 `bin/ga-observer`, `bin/ga-tui`, `web/`, `observer.conf`, `run-observer.sh`,
`run-tui.sh` 和 `ga-observer.service`:

```bash
sudo systemctl enable --now ga-observer   # 客户端宿主: Web 服务, 默认 0.0.0.0:8080
                                          # 服务端宿主: 内部端点, 默认 127.0.0.1:4043
```

- **自动发现**: 扫描 `/run/ga-*/monitor.sock` (`--socket` / `--run-dir` / `GA_WATCH_RUN_DIR`
  可覆盖), 自动接入本机全部实例; 曲线默认保留 600s, 日志从 journald 或 `--log-file` 采集.
- **Web UI**: 静态文件在 `/opt/ga/web` (改前端无需重启 observer), 提供概览, 趋势图, DETAIL 与
  日志面板, 支持中文/英文与亮暗主题; 界面文案在 `web/i18n.json`, 字段与术语在
  `web/glossary.json` (维护流程见上文"字段与术语").
- **终端前端 (`ga-tui`)**: 独立可执行, 只读 `ga-observer` HTTP API; 键位 `q` 退出,
  `Tab`/`h`/`l` 切实例, `j`/`k`/`1-8` 切 worker, `c`/`C` 切图, `p` 暂停, `r` 重载历史.
  包装脚本 `run-tui.sh` 读同一份 `observer.conf` 的 `OBSERVER_LISTEN` / `OBSERVER_TOKEN`.
- **服务端日志过隧道**: 客户端 observer 经已启用的 TCP 流 (SOCKS5 CONNECT) 按需拉取服务端
  observer, 合并为 `remote-<profile>` 实例; 服务端需 `RELAY=1`, 远端端口默认 4043.
  `OBSERVER_TOKEN` 与 `OBSERVER_REMOTE_TOKEN` (`--remote-token`) 要成对一致.
- **只读 HTTP API**: `/api/instances`, `/snapshot`, `/history`, `/logs`, SSE `/stream`,
  `/logs/stream`; 客户端默认 `0.0.0.0:8080`, 服务端默认只监听 `127.0.0.1:4043`, 可用
  `--token` / `OBSERVER_TOKEN` 开启 token 校验. 完整接口与鉴权细节见 `docs/DESIGN.md` 的
  "实时面板: monitor.sock + ga-observer Web"一节.
- **版本校验**: 主程序, `ga-observer` 与 `ga-tui` 用同一 build id, 必须同一次构建一起部署;
  只替换 `/opt/ga/web` 静态资源不影响运行中的进程.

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
