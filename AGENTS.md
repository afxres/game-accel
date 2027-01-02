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
| `bash scripts/check-deploy-templates.sh` | `deploy/` 服务端与客户端模板的公共章节顺序, 公共键顺序/章节/默认值, 角色专属键与读取点, systemd 单元公共指令顺序与取值 | 按报告调整模板; 键名以 `deploy/run.sh` / `run-observer.sh` 的读取点为准 |
| `bash scripts/check-web.sh` | `web/` 下 JS/HTML/CSS/JSON 的 Prettier 格式, JS 语法 (`node --check`), `glossary.json` schema, `glossary-data.js` 生成物漂移与 `node:test` 单测; Node 只服务 `web/`, 缺 Node/npm 或 `web/node_modules` 退出 2 | 跑 `bash scripts/check-web.sh --fix` (会先重新生成 `glossary-data.js` 再格式化); 首次先装 Node >= 20 并 `cd web && npm ci` |

### 按改动面追加的回归

各脚本的断言细节见脚本头部; 下表只列触发面, 命令与要 root 的标记.

| 碰过什么 | 跑什么 | 查什么 | 要 root |
|---|---|---|---|
| 中继, 信封, 记录层 | `bash scripts/regress-relay.sh` | 完整链路, 出口域名解析, 截断与认证 | 否 |
| 动态 UDP 出口 full-cone (`tunnel/exit_relay.*`, 流键) | `bash scripts/regress-fullcone.sh` | IPv4/IPv6 端点无关映射与过滤, 流表与 `[link]` | 否 |
| fakeTCP 承载 (`src/net/cable.cpp`, `src/carrier/`) | `sudo scripts/regress-rst.sh build/ga` + `sudo scripts/regress-open-fatal.sh build/ga` | 伪造 RST, 并发认领, worker 失败不带走整池 | 是 |
| seq/ack 形状 (高水位 ACK, 模拟重传) | `sudo scripts/regress-retx.sh build/ga` | retx/dup 随丢包率变化 | 是 |
| 部署脚本 (`deploy/`) | `bash scripts/regress-multi.sh` | profile 路径, 防火墙名隔离, 链路可用 | 否 |
| 主循环计时, PING/PONG, 探活面板 | `sudo scripts/regress-rtt.sh` | 面板 rtt 符合 netem 延迟 | 是 |
| PING/PONG 载荷或 `hbloss` | `sudo scripts/regress-hbloss.sh` | hbloss 落在真实区间 | 是 |
| FEC 控制环 (`metrics/loss_monitor`, `wire/block_link`, `wire/fec_negotiation`) | `sudo scripts/regress-fec-loss.sh build/ga` | m 随丢包升降与业务回程 | 是 |
| 握手版本/会话选项 (`crypto/handshake`, `crypto/session`, `wire/fec_negotiation`) | `ctest -R unit` + 手工 loopback | 选项生效, 非法选项拒绝 | 否 |
| 无缝 rekey (`--rekey-ms`, 双代会话) | `bash scripts/regress-rekey.sh` | 多轮 rekey 成功, 业务不中断 | 否 |
| rekey 失败回退与恢复 (`tunnel/client.cpp`, `tunnel/server.cpp`) | `bash scripts/regress-rekey-failure.sh` | 丢帧时保留旧代并在恢复后成功提升 | 否 |
| 高丢包下的无缝 rekey | `sudo scripts/regress-rekey-loss.sh build/ga` | netem 20% 丢包下 rekey 与业务保持 | 是 |
| 中继, SOCKS5 UDP 封装, 业务路径 | `sudo scripts/regress-socks-udp.sh` | 真实 UDP 回显与 rtt 对照 | 是 |
| fakeTCP 手工诊断 (`raw-*`, `tcp-*`) | `sudo scripts/regress-raw-tcp.sh build/ga` + `sudo scripts/regress-raw-probe.sh build/ga` | raw/tcp 诊断命令与校验和 | 是 |
| SOCKS5 UDP 探针, 静态映射, 流表回收 | `sudo scripts/regress-socks-probe.sh build/ga` | 回显, TTL 回收, LRU 淘汰 | 是 |
| 可选 TCP CONNECT 流代理 (`proxy/tcp_protocol.*`, `proxy/tcp_stream.*`, `socks5.*`) | `sudo scripts/regress-tcp-proxy.sh build/ga` | TCP 流帧代理功能与空闲回收 | 是 |
| 静态 TCP 端口映射 (`net/tcp_listener.*`, `net/forward_spec.*`, `--tcp-forward`) | `sudo scripts/regress-tcp-forward.sh build/ga` | 映射回显, 半关闭, 并发/拒绝, 按需重连 | 是 |
| 静态 TCP 端口映射压测 | `sudo scripts/stress-tcp-forward.sh build/ga` | churn/丢包/重连压测与计数对账 | 是 |
| 本地监控 / Web 面板 (`monitor/*`, `tools/watch.*`, `observer/*`, `web/`, `--watch-socket`) | `ctest --test-dir build -R unit`, `bash scripts/regress-watch.sh build/ga` | 快照/observer/前端单测与本地/远端回归 | 否 |
| 周期日志收敛 (`--log-ms`, `--stats-ms`, 日志窗口平均值) | `bash scripts/regress-log-period.sh build/ga` | 日志周期, rtt 均值与 watch 快照 | 否 |
| TCP 流代理频繁建毁与高丢包压测 (`proxy/tcp_protocol.*`, `proxy/tcp_stream.*`, `wire/rate_probe.*`, `wire/link_budget.*`) | `sudo scripts/stress-tcp-proxy.sh build/ga` | churn/丢包压测与计数对账 | 是 |
| 业务闲时断连, 客户端按需重连 (`--business-idle-ms`) | `sudo scripts/regress-reconnect.sh build/ga` | 空载断连与首包重连延迟 | 是 |
| 按需重连的 SOCKS5 入口 | `bash scripts/regress-reconnect-socks.sh` | 无 root 回环 SOCKS5 关联与重连 | 否 |
| 业务闲时重连 soak | `sudo scripts/soak-reconnect.sh build/ga` | 多轮 fd/RSS/CPU 与回包 | 是 |
| 业务闲时重连并发压测 | `sudo scripts/stress-reconnect.sh build/ga` | 多客户端重连风暴与 slot 隔离 | 是 |
| DNS / c-ares 异步解析与出口域名压测 (`tunnel/exit_relay.*`, `net/dns_resolver.*`) | `bash scripts/stress-dns.sh build/ga` | 缓存, 负缓存, TCP 回退与等待队列 | 否 |
| 发送侧整形, critical 优先级, 拥塞退让 (`wire/send_pacer`, `wire/block_link`) | `sudo scripts/regress-pacing.sh build/ga` | 瓶颈下 game 回程与 stream 限速 | 是 |
| 直通模式中继 UDP 整形 (`wire/record_pacer.*`, `wire/flow_density.*`, `wire/link_budget.*`) | `ctest --test-dir build -R unit` + `bash scripts/regress-fullcone.sh build/ga` | 稀疏/密集流分流与 UDP/TCP 份额 | 否 |
| 整形器空载处理, 低流量延迟 (`wire/send_pacer`) | `sudo scripts/regress-lowflow-latency.sh build/ga` | 空载后低延迟与 q/bko 稳定 | 是 |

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
