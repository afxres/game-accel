# AGENTS.md

在这个仓库里动东西之前先读这一页. **为什么**长成这样见 `docs/DESIGN.md`; 出问题按症状查
`docs/PITFALLS.md`; 下一步该做什么见 `docs/ISSUES.md`. 工具怎么用看 `README.md`.

## 1. 提交前检查

### 每次默认跑: `bash scripts/regress-all.sh quick`

提交前直接跑这一条, 全部通过才算完; 具体包含内容见"quick 档包含什么"一节. 只修某个检查时
可以单独跑对应的 `check-*.sh`, 但提交前仍以 `quick` 全绿为准.

### 构建与测试

`quick` 已包含构建与 `ctest`; 单独调试时:

- `./build/ga selftest` 末尾必须是 `selftest: 0 failure(s)`;
- `ctest` 里 `unit`, `selftest`, `cli_smoke` 都绿: `unit` 是 `tests/` 下的单测
  (vendored doctest), 它不跑 `ga` 本体; `cli_smoke` 反过来只从可执行文件这一层
  点一遍子命令 (含本机 UDP 回环), 三者谁也替代不了谁.

### quick 档包含什么

| 命令 | 查什么 | 不绿怎么办 |
|---|---|---|
| `bash scripts/check-shell.sh` | `scripts/`, `deploy/` 下每个 `.sh` 的语法, `shfmt` 风格, shebang, 755, shellcheck | `--fix` 能改掉格式, mode, shebang; 剩下的手工改 |
| `bash scripts/check-format.sh` | `src/` 下 C++ 源码是否符合 `.clang-format` | 跑 `--fix`; 没装 `clang-format` 先装 |
| `bash scripts/check-cmake-format.sh` | `CMakeLists.txt` 与 `*.cmake` 是否符合 `.cmakefmt.yaml` (`cmakefmt`) | 跑 `--fix`; 没装 `cmakefmt` 先装 |
| `bash scripts/check-docs.sh` | 文档死链, 孤儿页, `源文件:<行号>` 锚点, `selftest N 项` / `代码 N 行` / `N 个提交`, 文档与代码/脚本注释里的文档引用 (标题不存在或写成编号) | 删数字换章节标题, 见"文档纪律"一节 |
| `bash scripts/check-secrets.sh` | 真实 IP, 真实主机名, 邮箱, 家目录, 私钥 | 换代号或文档保留段, 见"脱敏"一节; `--report-only` 只在脱敏进行中临时用 |
| `bash scripts/check-text.sh` | 全角标点, `——`, 中英接缝与 `)` 后缺空格, `)(` 相邻, 同级列表项之间的空行与 marker 不一致 (散文, 注释, `ga --help` 输出; 代码块与行内代码豁免) | 换半角标点, 接缝处补一个空格, 列表收紧 |
| `bash scripts/check-dns.sh` | `src/` 内出现 glibc `getaddrinfo` | 域名解析统一走 `net/dns_resolver` 的 c-ares (`ares_getaddrinfo` 不算) |
| `bash scripts/check-web.sh` | `web/` 下 JS/HTML/CSS/JSON 的 Prettier 格式, JS 语法 (`node --check`), `glossary.json` schema, `glossary-data.js` 生成物漂移与 `node:test` 单测; Node 只服务 `web/`, 缺 Node/npm 或 `web/node_modules` 退出 2 | 跑 `bash scripts/check-web.sh --fix` (会先重新生成 `glossary-data.js` 再格式化); 首次先装 Node >= 20 并 `cd web && npm ci` |

### 按改动面追加的回归

| 碰过什么 | 跑什么 | 查什么 | 要 root |
|---|---|---|---|
| 中继, 信封, 记录层 | `bash scripts/regress-relay.sh` | 完整链路 (SOCKS5 → 隧道 → 出口 → 目标), 域名信封 (ATYP=3) 出口侧解析与缓存, 超长丢弃, 无认证失败; 约 10 秒, 不碰 netns | 否 |
| 动态 UDP 出口的 full-cone 语义 (`tunnel/exit_relay.*`, 流键) | `bash scripts/regress-fullcone.sh` | 同一本地源打两个不同目标时目标看到同一出口 IP:端口且两端流表各 1 条流 (端点无关映射); 未联系过的第三方直接打该出口端口, 本地源收到且信封源地址是第三方, 本地回包仍从同一出口端口出去 (端点无关过滤); IPv6 出口同样验证: 同一本地源切到两个 `::1` 目标看到同一出口 `[::1]:端口`, IPv6 第三方入站与回包走同一出口端口, 切族重建后两端仍各 1 条流; 两端打印 `[link]` 且无 `--tcp` 时不输出 `floss`; 约 2 秒, 不碰 netns | 否 |
| fakeTCP 承载 (`src/net/cable.cpp`, `src/carrier/`) | `sudo scripts/regress-rst.sh build/ga` + `sudo scripts/regress-open-fatal.sh build/ga` | 重建 netns lab; 伪造 RST 打不掉已建立连接; 两个客户端并发各落一个 worker; 单个 worker 的 `open()` 失败不带走整池 | 是 |
| seq/ack 形状 (高水位 ACK, 模拟重传) | `sudo scripts/regress-retx.sh build/ga` | retx/dup 随丢包率变化 | 是 |
| 部署脚本 (`deploy/`) | `bash scripts/regress-multi.sh` | profile 路径锚点, 默认防火墙名不互相覆盖, FEC 关掉时链路仍通 | 否 |
| 主循环计时, PING/PONG, 探活面板 | `sudo scripts/regress-rtt.sh` | netns 间 70ms 单程延迟下, 面板 rtt 落在真实往返区间 | 是 |
| PING/PONG 载荷或 `hbloss` | `sudo scripts/regress-hbloss.sh` | 直通模式 + 20% 双向丢包, 面板报出 hbloss 且落在真实区间 | 是 |
| FEC 控制环, 丢包率与倍率的联动 (`metrics/loss_monitor`, `wire/block_link`, `wire/fec_negotiation`) | `sudo scripts/regress-fec-loss.sh build/ga` | 干净链路上 m 停在初值 0 且 mchg 为 0 (块层与直通同形); 双向 10% 丢包下 m>0 且面板 loss 命中; 撤掉丢包后 m 退回 0; 三段自动切换, 业务回程 ≥90% | 是 |
| 握手版本/会话选项 (`crypto/handshake`, `crypto/session`, `wire/fec_negotiation`) | `ctest -R unit` + 手工 loopback | 两端都按 RESP 回显的生效值建块层; 服务端收 `--fec` 必须报错; 非法选项拒绝会话并指出是哪一项 | 否 |
| 无缝 rekey (`--rekey-ms`, 双代会话) | `bash scripts/regress-rekey.sh` | clean 与片级 20% 丢包两轮: 每轮 ≥3 次 rekey 成功提升且 fallback=0; clean 回程全到, lossy ≥90%; 面板 bad/outer 为 0, 无认证失败, 两端存活 | 否 |
| rekey 失败回退与恢复 (`tunnel/client.cpp`, `tunnel/server.cpp` 的 staged 过期路径) | `bash scripts/regress-rekey-failure.sh` | 本地 UDP 代理两轮分别丢 INIT 后全部 c→s 与放行 FINISH 后丢新代帧: 客户端 3s 确认超时 fallback 保留旧代, 服务端 10s 握手/staged 过期 failed 保留旧代; 每轮恢复转发后下一次 rekey 成功提升且业务 UDP 回显仍通; 两端存活, 无认证失败 | 否 |
| 高丢包下的无缝 rekey (握手帧与业务片一起丢) | `sudo scripts/regress-rekey-loss.sh build/ga` | netem 20% 双向丢包: 业务回程 ≥90%, ≥3 次 rekey 提升且 fallback=0, 无密钥确认/认证失败, 两端存活 | 是 |
| 中继, SOCKS5 UDP 封装, 业务路径 | `sudo scripts/regress-socks-udp.sh` | 真实 SOCKS5 UDP → relay → 目标 echo; 零丢包, 往返与面板 rtt 相差 ≤40ms | 是 |
| fakeTCP 手工诊断 (`raw-*`, `tcp-*`) | `sudo scripts/regress-raw-tcp.sh build/ga` + `sudo scripts/regress-raw-probe.sh build/ga` | 手搓的 IPv4+TCP 被真实内核接受 (RST); 坏校验和必须被静默丢掉; accept/connect 完成三次握手并原样回显 | 是 |
| SOCKS5 UDP 探针, 静态映射, 流表回收 | `sudo scripts/regress-socks-probe.sh build/ga` | UDP ASSOCIATE 后 5 发全回; 空闲超过 TTL 后两端 expired 增长且新包仍通; 单个 `--udp-forward` 映射的 20 个本地源全部回包且面板无 `over`; 第 97 条流触发 LRU 淘汰后两端的流表稳定在 96, 面板不再输出 `pinned` 字段 | 是 |
| 可选 TCP CONNECT 流代理 (`proxy/tcp_protocol.*`, `proxy/tcp_stream.*`, `socks5.*`, 主循环流帧接入) | `sudo scripts/regress-tcp-proxy.sh build/ga` | netns fakeTCP 双向 5% 丢包 + 20ms 下: 单流 4 KiB 回显与半关闭; 双子流并发; 目标拒绝回 0x05; 表满拒绝新流且活跃流持续数据续命; 无数据超 `--tcp-idle-ms` 回收并释放容量; 全程两端存活 | 是 |
| 静态 TCP 端口映射 (`net/tcp_listener.*`, `net/forward_spec.*`, `--tcp-forward`, `TcpStreamManager` 的本地 fd 应答路径) | `sudo scripts/regress-tcp-forward.sh build/ga` | netns fakeTCP 双向 5% 丢包 + 20ms 下, 客户端不写 `--tcp`: 本地裸 TCP 连接原样回显且无 SOCKS 应答字节; 半关闭; 双流并发; 目标拒绝只关闭连接; 满员拒绝新流且活跃流续命; 无数据超 `--tcp-idle-ms` 回收并释放容量后重建; 监听端口冲突时启动即失败并报出映射; 业务闲时断连后空载不重连, 首个本地连接触发重连并回显; `[tcp-forward]` 计数与 `[tcp]` 面板无 bad/txsfail, 两端存活 | 是 |
| 静态 TCP 端口映射压测 (`proxy/tcp_stream.*`, `wire/rate_probe.*`, `wire/link_budget.*`, 主循环 listener accept) | `sudo scripts/stress-tcp-forward.sh build/ga` | 默认自动探测下: 0 丢包 500 顺序 + 160 并发建毁, 混合立即关闭/无数据关闭/中止关闭与目标拒绝, 打满 64 流并拒绝第 65 条后仍能建连, 面板 rate 为探测值 g 的 90% 且 bo=0; 10% 双向丢包 + 20ms 下大块与并发小包回显, 20% 双向丢包 + 20ms 下并发小包回显, 丢包轮 rate 明显低于 0.9*g; 业务闲时断连后多轮按需重连每轮回显; 每轮两端 streams 归零, `[tcp-forward] accepted` 与 open/fail/full 对账, timeout/bad/txsfail 为 0, fd/RSS 不增长, 两端存活 | 是 |
| 本地监控 / Web 面板 (`monitor/*`, `tools/watch.*`, `observer/*`, `observer/tui/*`, `web/`, `--watch-socket`) | `ctest --test-dir build -R unit`, `bash scripts/regress-watch.sh build/ga` | 单测覆盖 JSON 快照编解码与严格 proto/build 校验, hub/NDJSON 推送, `--once`/`--recent-average` 文本快照与错误路径, observer HTTP/URL/history 解析, journald JSON 与文件日志 tail, 假 SOCKS5/HTTP 服务下的远端拉取状态机, `ga-tui` URL/HTTP/观察者 JSON 解析与渲染层 (无 peer loss); 回归跑 UDP 回环隧道两端并挂 watch socket: `--once` 输出字段, 缺 socket 非 0, `ga watch` 仅保留 `--once`, `ga-tui --once` 从 observer HTTP 拉取快照; `ga-observer` 自动发现两个 client 实例, `/api/instances` / `snapshot` / `history` (含缓存) / `logs`, 本地与远端 SSE, 以及服务端 observer 仅回环监听时客户端经 ga TCP 流 (SOCKS5 CONNECT) 拉取远端指标和历史/日志; 日志源用 `--log-file`, 不依赖 systemd; 静态前端断言在 `web/` 存在时执行 (`core.js` / `i18n.json` / `glossary.json` / `glossary.html` / `glossary.js` / `glossary-data.js`, 统一术语表 schema 与 DETAIL/日志字段覆盖) | 否 |
| 周期日志收敛 (`--log-ms`, `--stats-ms`, 日志窗口平均值) | `bash scripts/regress-log-period.sh build/ga` | `--log-ms 1000` 下周期 CABLE 面板按日志周期落行且 `rtt` 只输出窗口平均值 (无斜杠两段), `up/down` 仍自动单位; 默认 `log-ms` 10s + `stats-ms 200` 前 2.5 秒无周期日志但 watch 快照仍可用 | 否 |
| TCP 流代理频繁建毁与高丢包压测 (`proxy/tcp_protocol.*`, `proxy/tcp_stream.*`, `wire/rate_probe.*`, `wire/link_budget.*`) | `sudo scripts/stress-tcp-proxy.sh build/ga` | 默认自动探测 (0 档) 下: 0 丢包 500 顺序 + 160 并发建毁, 混合无数据/中止关闭与目标拒绝, 打满 64 流并拒绝第 65 条后仍能建连, 面板 rate 为探测值 g 的 90% 且 bo=0; 10% 双向丢包 + 20ms: 大块与并发小包回显, 半关闭, 立即关闭与目标拒绝; 20% 双向丢包 + 20ms: 并发小包回显, 半关闭, 立即关闭与目标拒绝; 丢包轮按 0.75/0.50 温和折减 (rate 明显低于 0.9*g); 每轮两端 streams 归零, open/fail/full 与压测对账, timeout/bad/txsfail 为 0, fd/RSS 不增长, 两端存活 | 是 |
| 业务闲时断连, 客户端按需重连 (`--business-idle-ms`) | `sudo scripts/regress-reconnect.sh build/ga` | 两端空载到点各自结束会话; 客户端进程不退出, 本地映射端口不动, 空载期间不主动重连; 第一个本地包触发新会话并原样走完来回, 且首包 ≤150ms, 握手 <80ms (防首个 SYN 被被动端读走, 延迟 ACK 拖后 PING) | 是 |
| 按需重连的 SOCKS5 入口 (`wait_for_local_request` 的 SOCKS5 控制连接路径) | `bash scripts/regress-reconnect-socks.sh` | 无 root 回环: 业务闲时断连后在等待状态仍可新建 UDP ASSOCIATE 且不触发重连; 关联上的首个 UDP 包触发重连并原样回显; 再次闲时断连后 SOCKS5 TCP CONNECT 触发 local TCP CONNECT 重连, 目标拒绝回失败码并关闭连接; 重连后旧 UDP 关联仍通, 两端存活无认证失败 | 否 |
| 业务闲时重连 soak | `sudo scripts/soak-reconnect.sh build/ga` | 30 轮闲时↔建链后 fd/RSS 不增长; 等待状态空载 10s 的 CPU 增量 <=5 jiffies; 空闲后 50 发 burst 全回 | 是 |
| 业务闲时重连并发压测 | `sudo scripts/stress-reconnect.sh build/ga` | 6 客户端各 10 轮"活动几发 → 静默 → 按需重连"风暴: 180/180 发都有回包; 服务端不退出, 无致命/环境错误, 无跨客户端 slot 抢占; fd 不增长 | 是 |
| DNS / c-ares 异步解析与出口域名压测 (`tunnel/exit_relay.*`, `net/dns_resolver.*`, `server.cpp` 异步解析/等待队列) | `bash scripts/stress-dns.sh build/ga` | 本地 mock DNS + `--cable udp` 直通模式: 热点域名 1000 发 100% 回显且无新增 DNS 查询; 80 个唯一域名缓存未命中 100% 回显; 重复 NXDOMAIN 负缓存查询数不随包数增长, 60 个唯一坏域名洪水; 20 个 UDP TC 响应走 TCP 回退; 200 帧不响应上游打满 64 帧等待队列计 dnsdrop, 期间 IP 字面量探测 <1s; 两端存活, fd 稳定 | 否 |
| 发送侧整形, critical 优先级, 拥塞退让 (`wire/send_pacer`, `wire/block_link`) | `sudo scripts/regress-pacing.sh build/ga` | 1 Mbit/s 瓶颈下 bulk 持续灌流: game (60Hz) 回程 ≥95%, p95 ≤100ms; stream 批次被限速丢弃且估算速率受控, 进程存活 | 是 |
| 直通模式中继 UDP 整形 (`wire/record_pacer.*`, `wire/flow_density.*`, `wire/link_budget.*`) | `ctest --test-dir build -R unit` + `bash scripts/regress-fullcone.sh build/ga` | 稀疏流 critical 直发, 密集流进 stream 桶; UDP stream 单边 0.70R, 与活跃 TCP 平分 0.90R (各 0.45R), 空闲 TCP 流不占速率份额; 直通中继两端打印 `[link]` 且无 TCP 时不输出 `floss`, full-cone 流表/端点语义不变 | 否 |
| 整形器空载处理, 低流量延迟 (`wire/send_pacer` 的 RTT 基线/退让, PING 周期) | `sudo scripts/regress-lowflow-latency.sh build/ga` | 空载 8s 后起 60Hz game: 干净链路 p95 ≤2xdelay+8ms, 5% 丢包链路 ≤2xdelay+12ms, 首秒不劣化; 干净链路叠加 260pps 轻 stream 时 game 仍达标; 全程 bko=0, 估算速率不低于下限, q 不积压且无丢弃 | 是 |

rtt 只卡上限不够: 用错时间戳也可能报出**低于物理可能**的往返, 所以上下界都要卡.
socks-udp 同时比对面板与 netem 设定, 两边都在骗人的时候才会同时偏.

`quick` 已覆盖表里的 `regress-relay`, `regress-fullcone`, `regress-multi`,
`regress-log-period`, `regress-watch`; 表里其余项按改动面追加, 已被 `quick` 覆盖的不用重复跑.
需要一次跑完不耗时 root 回归用 `bash scripts/regress-all.sh standard` (quick + 其余无 root
回归 + 全部不耗时 root 回归), 再加耗时统计/压测/soak 用 `... full`, `--rounds N` 只重复
`full` 的慢档. 标 `是` 的需要 root; 本机有 `sudo` + `nft` + `ip` + `tc` + `python3` + `openssl`
就能跑, 缺工具时 `standard`/`full` 预检直接退出 2; 单独跳过某个耗时脚本要在汇报里写明, 别默认"没跑就是过了".

### 覆盖率

想看覆盖率, 必须先确认统计没有撒谎: `gcov` 只在 `exit()` 落盘, 而
`tunnel-server` 按设计永不退出, 端到端脚本又都是 kill 收场. 所以只能用
`cmake -B /tmp/ga-cov -DGA_COVERAGE=ON` 构建 (它给 `main.cpp` 装了一个
`SIGTERM → __gcov_dump()` 的钩子), 再把 `ctest` (unit / selftest / cli_smoke),
`regress-relay.sh`, `regress-rst.sh` 全部跑一遍, 最后 `lcov --capture`.
主循环和 raw 真收发的大头在 netns 回归里, 只跑前两条不会覆盖它们: 要量这部分,
把"提交前检查"一节回归表里标 `是` 的其余脚本, 加上无 root 的 `regress-rekey.sh`,
`regress-rekey-failure.sh`, `regress-reconnect-socks.sh`, 也按那一节的方式跑一遍.
用普通构建量出来的数字会把服务端整条路径报成 0; `-DGA_COVERAGE=ON` 的产物
也**不是**发布包 (`-O0` + 信号钩子).

零警告是基线. 用 `-w` 糊过去只是把警告改成"下次再说", 而这个项目的失败绝大多数不带症状.

## 2. 代码纪律

- **两端必须同版本, 不做跨版本兼容.** 线上格式或语义一变, 客户端与服务端就一起换;
  不为"旧端还能跑"多写任何代码 (标记位兜底, 双格式解析, 回退分支都算). 留兼容层的
  代价是每次改动都变成两套行为, 而两套行为在面板上长得一样, 没人分得出来.
- `src/carrier/` 是冻结层 (理由见 `docs/DESIGN.md` 硬约束 1). 想改它, 先说明为什么载荷层或调度层做不到.
- 依赖只有 `libcrypto`, `libcares` (异步 DNS) 和 `nlohmann/json` (header-only, 只用于本地监控
  快照 JSON 与 ga-tui 观察者数据解析; 构建包 `nlohmann-json3-dev`, 运行时无新增动态库). 不引 `libssl`, 不引其它第三方
  网络/异步库. 这条**只约束 `ga` 的依赖面**: 测试目标可以用 vendored 的单头 doctest
  (`tests/third_party/`, MIT), 它只被 `ga_tests` 链接, `ga` 一行都不沾. 纯函数的轻量断言
  仍优先写 `tools/selftest.cpp` 的 `check(名称, 条件)`; 需要构造对象, 喂畸形字节的,
  写进 `tests/`, 别把 selftest 撑成第二个测试框架. `web/` 的开发期工具链可以用 Node >= 20
  (Prettier 格式与 `node:test` 单测), 但只作用于 `web/` 下的文件; 运行 `ga` / `ga-observer`
  与部署包都不需要 Node.
- **`src/` 内禁止调用 `getaddrinfo`.** 所有域名解析统一走 `net/dns_resolver` 的 c-ares
  (只读 `--dns-servers`, 不读系统 resolv.conf/hosts); `scripts/check-dns.sh` 会机械拦截.
  `tests/` 不受此限.
- **新增一条路径, 先问"它失败时哪个计数器会动".** 这个仓库最贵的 bug 全是静默失败:
  截断, `seal()` 返回 false, `send` 返回值没人看, 面板整段被 `if` 关掉. 要么计数, 要么打印,
  两个都不做的路径等于不存在.
- 配置永不 `source` (`deploy/lib.sh` 只做字面解析). 给 conf 加一行不该等于给代码执行权.
- **重复字符串扫描 (仅警告)**: 找适合提取公共常量的重复字面量, 跑 `bash scripts/scan-string-dupes.sh`
  (默认扫 `src/`, 支持 `--min-count` / `--min-len` / `--min-files` 与显式路径). 结果只输出警告, 脚本不因命中退出非 0.

## 3. 文档纪律

一个事实只有一个家, 别处只放指针. 每份文档管什么见 `README.md` 开头的文档表; 这里只记
写作纪律.

- **部署不写流水账.** `OPERATIONS.md` 只回答"怎么升, 怎么退, 哪里会踩坑": 版本, 端口,
  路径以现场配置为准, 不留两端现状快照. 换了哪个 sha, 备份叫什么, 面板打了什么数字,
  都不单独记. 部署时量的延迟, 丢包, 容量属于证据, 记进 `DESIGN.md` 的对应小节, 写成
  "条件 + 数字 + 结论", 不写操作旁白.
- **不写会漂的数字**: 项数, 代码行数, 提交数, `文件:行号`, 两端当前部署的版本与 sha. 行数要现算, 引用代码用符号名
  (`ExitRelay`, `fp->sock.recv`). 这些一写下来, 下一个提交就让它变成谎话.
- **改代码顺手改注释**. 注释里"见 README 某节""见 ISSUES 的 Pn"这类指向, 迁移一次就会失效;
  要么指章节标题 (能在目录里搜到), 要么干脆把结论写进注释.
- **代码注释不复制文档.** 头文件与函数注释只写"这是什么 / 调用方必须知道的不变量 / 一句为什么";
  设计论证, 实测数字, 事故经过留在 `DESIGN.md` / `PITFALLS.md`. 指向文档一律用章节标题
  (`docs/DESIGN.md 的"分层与边界"一节`), 不写节号或编号锚点 (如 `§` 后跟数字, 文档名后跟
  条目号) — 文档一改版编号就漂, 标题能在目录里搜到. 连续注释超过十几行, 先问一句
  "这是不是文档的副本". `scripts/check-docs.sh` 会检查标题是否存在并拦编号引用.
- **字段与术语统一进 `web/glossary.json`.** 终端日志字段, 离线工具字段与 Web 面板指标的新增, 改名或口径变更, 必须同一次提交更新 `web/glossary.json` (同时跑 `bash scripts/check-web.sh --fix` 重新生成 `web/glossary-data.js`); `README.md` 与其他文档只放指针, 不复制词条表.
- 文档和代码在同一个仓库, 同一次提交里改. 这是当初把交接目录并进来的唯一理由.

## 4. 脱敏

仓库已经公开, 所以**任何一句都要能公开**.

**代号**: `node-a` = 公网侧服务端, `node-b` = 内网侧的跳板兼客户端. 新增机器照这个模式往下排
(`node-c`...). 真实主机名, IP, 网段, SSH 别名一律不入库; 本地 `~/.ssh/config` 里给代号配
`Host` 别名, 文档里的命令就能原样跑. 不在文档里留具体机器的现状快照 (端口, 路径, 版本),
只留结论与坑.

**可以写的地址**:

| 段 | 用途 |
|---|---|
| `127.0.0.0/8`, `0.0.0.0` | 本机 |
| `10.99.0.0/24` | netns 测试台 (`scripts/netns-lab.sh` 建的) |
| `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` | RFC 5737 文档保留段, 当占位符用 |
| `1.2.3.4` | 教科书示例地址 |

**不许写**: 真实公网/内网 IP, 真实主机名, 域名, 邮箱, 家目录路径 (Linux 的家目录, Windows 的用户目录),
任何 PSK 或私钥, 以及"某台机器上还跑着 X 服务"这种能拼出拓扑的描述 (换成"本机另一个代理占着 1080").

**端口可以写** (协议默认值和部署端口不是秘密), 只要不跟真实主机名绑在一起.

`scripts/check-secrets.sh` 能机械拦住大部分, 但它拦不住"这两句拼起来就暴露了" — 那一层靠自觉.
现在是**默认严格** (有命中就 exit 1); `--report-only` 只用于脱敏进行中的临时排查, 不要拿它过提交.

**提交信息也算泄露面**: 提交信息同样会进入公开历史, 不要写真实主机名和 IP.

## 5. 提交纪律

- **提交前先征得用户确认**. 改完代码或文档后不要擅自提交; 推送同样要用户明确同意.
- 提交信息用中文, 第一行 `type(scope): 摘要` (`fix(relay):`, `docs(ops):`, `test:`, `build:`),
  正文写清**为什么错, 改了什么, 怎么验的** (带实测数字, 别写"已验证").
- 一次提交一个主题. 混在一起, 回滚时就只能在"全留"和"全丢"之间选.
- **不改写已提交的历史**(不用 `--amend`, 不 rebase 已推送的东西). 发现前一次判断错了,
  就再提交一次, 并在正文里写明"更正 `abc1234` 的哪一句" — 那比悄悄修掉诚实, 也留下了"为什么会错".
- 提交前跑 `bash scripts/regress-all.sh quick` 加"提交前检查"一节按改动面追加的回归.
