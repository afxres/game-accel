# 运维: 构建, 测试台, 升级与回滚

**安装**在根 `README.md` (`## 部署`); 防火墙, 构建, 测试台, 上真机的纪律, 升级回滚与多实例在本文.
机器名与地址一律用代号 (定义见 `AGENTS.md` 的"脱敏"一节), 真实主机名与 IP 不入库; **不留两端现状快照**,
端口, 路径, 版本以现场配置为准.
出问题时先看 `PITFALLS.md`, 那里按症状索引.

## 1. 构建与测试

### 1.1 本地开发构建

```bash
sudo apt-get install -y libssl-dev libc-ares-dev nlohmann-json3-dev cmake ninja-build
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build build
./build/ga version
./build/ga-observer --version
ctest --test-dir build --output-on-failure
```

外部依赖: OpenSSL ≥ 3.5 (只链接 `OpenSSL::Crypto` — **不需要 libssl**, 因为整个
项目里没有任何一行代码做证书验证), c-ares (`libcares`, 异步 DNS; Debian 构建需要
`libc-ares-dev`, 运行需要 `libc-ares2`) 和 `nlohmann/json` (header-only, 构建需要
`nlohmann-json3-dev`, 运行时不增加动态库). `ga-observer` 与 `ga-tui` 只链接 libc/libstdc++
与 nlohmann/json, 不链接数据面库.

`ctest` 跑三条: `selftest` 是整机冒烟 (跑的是 `ga` 本体), `unit` 是 `tests/` 下的单测
(vendored 的 doctest 单头, 只链接 `ga_core`, 不参与 `ga` 的链接), `cli_smoke` 从可执行
文件这一层点一遍子命令 (含本机 UDP 回环). 需要 root 或 netns 的检查不在这三条里, 见
`AGENTS.md` 的"提交前检查"一节.

监控协议与面板的测试: `tests/test_monitor.cpp` 覆盖 JSON 快照编解码与严格 proto/build
校验, `tests/test_hub.cpp` / `tests/test_watch_conn.cpp` 用 socketpair 覆盖 NDJSON 推送,
行读取与 `ga watch --once` 路径; `tests/test_observer_util.cpp` 覆盖 HTTP 请求解析, URL
编解码, host:port 解析与曲线历史窗口/裁剪, `tests/test_observer_logs.cpp` 覆盖 journald
JSON 解析, 日志环与文件 tail, `tests/test_observer_remote.cpp` 用本地假 SOCKS5/HTTP
服务覆盖远端拉取状态机的成功与错误路径. `scripts/regress-watch.sh` 起 loopback UDP
隧道两端, 跑 `ga watch --once` / `--recent-average`, 再起 `ga-observer` 验证两个 client
实例自动发现, 曲线/日志缓存, HTTP/SSE API, 以及客户 observer 经 ga TCP 流 (SOCKS5
CONNECT) 取服务端 observer 的指标和日志. 前端为 `web/` 下的原生静态文件 (缺失时回归
跳过静态页面断言, 仍覆盖全部后端接口), 提供后回归覆盖 `/core.js` / `/app.js` / `/style.css`
可访问, `i18n.json` / `glossary.json` 的 JSON MIME 与结构 (双语文案 key/占位符对齐, 统一术语表
groups/terms schema, DETAIL 与日志/离线字段全部有术语条目), `glossary.html` / `glossary.js` /
`glossary-data.js` 的静态访问与 MIME, `glossary-data.js` 与 `glossary.json`/`i18n.json` 同步, 以及
页面关键配置/主题/字体标记.

`tests/test_tui_render*.cpp` 覆盖从旧 TUI 恢复并移除 peer loss 后的渲染层,
`tests/test_tui_client.cpp` 覆盖 `ga-tui` 的 URL/HTTP/观察者 JSON 解析; `regress-watch`
额外用 `ga-tui --once --url http://127.0.0.1:<port>` 从 observer HTTP 拉一次快照并断言
关键字段.

`web/` 的格式化与 JS 单测用 Node >= 20 (不参与 `ga`/`ga-observer` 构建, 运行和部署也不需要
Node, 且 Node 只作用于 `web/` 目录): 首次或 `web/package-lock.json` 变化后执行
`cd web && npm ci`, 然后 `cd web && npm run check` (含 `glossary:check` 生成物漂移校验); 只格式化
执行 `cd web && npm run format`, 重新生成离线术语表数据执行 `cd web && npm run glossary:generate`,
或根目录 `bash scripts/check-web.sh --fix` (先生成再格式化). `scripts/check-web.sh` 已加入
`scripts/regress-all.sh quick`, 缺 Node/npm 或 `web/node_modules` 会直接失败.

### 1.2 跨机构建 (钉 ABI)

部署机与开发机的发行版, glibc, GCC, OpenSSL 版本各不相同.
直接拿开发机编的二进制能跑是"恰好没用到新符号", 不是保证; 就地编译慢且环境不可控. 所以用容器钉 ABI:

```bash
scripts/build-trixie.sh  # podman + debian:trixie, 产物 build-trixie/ga (容器内跑过 selftest)
# 部署: 两端用同一个二进制
scp build-trixie/ga node-b:/tmp/ga
ssh node-b 'sudo install -m755 /tmp/ga /opt/ga/bin/ga'
# node-a 经 node-b 中转 (跳板见本地 ssh config); 装完 systemctl restart 对应服务
```

两端不存源码副本: 构建只在 `scripts/build-trixie.sh` 里做, 只把二进制 scp 过去.

首次 `podman build` 约 1 分钟 (拉 `debian:trixie` + 装 cmake/g++/libssl-dev/libc-ares-dev),
之后一次构建约 30 秒. 产物需要的符号版本由容器镜像决定; 升级镜像或目标机发行版前先核对
两端的 glibc/libstdc++/OpenSSL/c-ares. 运行机还必须安装 `libc-ares2` (发布包新增动态依赖),
升级和回滚都要查 `ldd /opt/ga/bin/ga`.

发布是**动态链接** (在上面的 trixie 容器里构建, ABI 由容器钉住), 不是 `-static`. 二进制参数
解析走 `inet_pton`, `--peer` 和出口中继的 SOCKS5 ATYP=3 都接受域名, 统一由 c-ares 按
`--dns-servers` 指定的上游解析 (两端都支持该参数; 未指定时只查 `8.8.8.8,1.1.1.1`,
不读系统 `resolv.conf` / hosts, 也不保留系统回退; 单次超时 2s, 重试 2 次). 出口侧取
A/AAAA 候选并按 `--relay-dns-prefer` 排序; 细节见 `docs/DESIGN.md` 的"域名在出口侧解析"一节.

客户端的 `PEER` 可以写域名: `deploy/run.sh` 原样传给 `--peer`, 每次建链前都由 c-ares
异步解析 (不阻塞主线程), **每次重连都重新解析** — 服务端换 IP 后不用重启客户端, 开机时
DNS 未就绪的失败由程序的退避重试吸收, 不再依赖 systemd 的 `Restart=` 拉起.

日常开发构建与 `selftest` 基线见本文"本地开发构建"一节与 `AGENTS.md` 的"提交前检查"一节.

## 2. 本地验证的唯一手段: netns 测试台

单机测试伪 TCP 有个绕不开的问题: 两端共用一个内核, 本地 TCP 栈会把对方的连接 RST 掉, 而 RST 在
userspace 看到段之前就已经发出去了. `scripts/netns-lab.sh` 用两个 namespace + 一对 veth 把两端
分到各自的内核里, 形态与真实部署 (客户端机器 ↔ VPS) 一致, 并且**完全不碰宿主网络**.

```bash
sudo scripts/netns-lab.sh up            # ga-srv 10.99.0.1 / ga-cli 10.99.0.2
sudo scripts/netns-lab.sh status
sudo scripts/netns-lab.sh rstdrop both  # 在两个 ns 的 output 链丢掉 sport=4042 的 RST
sudo scripts/netns-lab.sh exec srv -- ./build/ga tcp-accept --port 4042
sudo scripts/netns-lab.sh exec cli -- ./build/ga tcp-connect --peer 10.99.0.1:4042
sudo scripts/netns-lab.sh down          # 删 ns, veth/路由/表随之消失
```

`rstdrop` 的作用: 内核收到一个没人监听的 SYN (或一个不属于任何 socket 的 SYN-ACK) 会回 RST,
把半连接直接删掉. 规则严格限定 `sport == 端口`, 否则会把命名空间里所有真实 TCP 流一起打断.

上机纪律:

- 每次 `up` 之后都要确认 `rstdrop` 两端都挂; 漏一端, 内核会删掉对方半连接.
- netns 里没有 `tcpdump`, Python 探针直接在 namespace 里起 socket.

**不用 root 的那一半**: `scripts/regress-fec-pressure.sh` 用 `--cable udp` 和 `--sim-loss` 验证 stream 速率/队列压力下有效 m 被压到 0, 压力解除后恢复; `scripts/regress-relay.sh` 在 `127.0.0.1` 上用 `--cable udp` 和本地 mock DNS 跑完整链路
(SOCKS5 → 隧道 → 出口中继 → 目标), 验 in-MTU 载荷双向通, 超长载荷丢弃并计 `trunc`,
出口侧域名解析与 60s 缓存命中, TCP CONNECT 域名解析与失败码, 待解析队列满 `dnsdrop`,
两端无认证失败. 约 10 秒, 不碰 netns, 不需要权限 — 改中继/信封/记录层之后先跑它, 再上 netns
(脚本清单与断言见 `AGENTS.md` 的"提交前检查"一节).

## 3. 在共享 IP 的 VPS 上的纪律

这套东西的两个组成部分 — raw socket 和防火墙规则 — 本身就"看起来像攻击". 在共享 IP 的 VPS 上,
一次配错可能直接换来滥用工单; 而没有物理接触, 出事只能走服务商控制台救援.

1. **不扫端口.** fakeTCP 只发往配置里写死的端口. 让 raw socket 向未知端口发 SYN, 在 IDS 看来就是端口扫描.
2. **不压测.** 单条连接, 速率 ≤2 Mbps, 包率 ≤1000pps. 要测吞吐就在 loopback 上测.
3. **防火墙规则精确到源 / 目的 / 端口.** 无差别 `-j DROP` 会把自己的 SSH 一起断掉. 抑制内核 RST 是
   **出向**规则 (写成 INPUT 就自断隧道, 症状见 `PITFALLS.md` 的"环境陷阱"一节); 规则语法见本文的
   "防火墙"一节. 手工加的规则要配 `trap ... EXIT` 清理, 别指望下次登录还记得.
4. **先在 loopback 跑通, 再上公网.** 任何新功能的第一轮测试都在 `127.0.0.1`.
5. **不对第三方目标做任何测试.** 只连自己那两台机器.

`iptables` / `nft` 通常在 `/usr/sbin`, 而普通用户的 PATH 不含 (这个假阴性见 `PITFALLS.md` 的"工具给出的错结论"一节).
上真机后同一条规则**两端都要配**, 缺一边就会被自己的内核删掉半连接; 两种后端的写法见
本文的"防火墙"一节.

真机上还应收窄源地址 (nft 模板里加 `ip saddr <对端地址>`, iptables 规则里加 `-s <对端地址>`,
写法见本文的"防火墙"一节); 无差别丢 RST 会影响宿主其它 TCP 流.

### 防火墙: nft 与 iptables 两种后端

`FW_BACKEND=auto|nft|iptables|none`, 默认 `auto`: **有 nft 就用 nft, 否则用 iptables**.
没有 `nft` 命令的机器退回 iptables; `FW_BACKEND=none` 需配合 `FW_ENABLE=0`, 否则 `run.sh`
在 `FW_ENABLE=1` 时报错. 两种后端的形态与取舍见 `docs/DESIGN.md` 的
"部署脚本与防火墙"一节.

- **nft** 走 `nftables.conf` 模板 (`__TABLE__` / `__PORT__` 由 `run.sh` 用 `sed` 注入后
  `nft -f -`).
- **iptables** 走独立链 (不用 `iptables-restore`, 不会清掉宿主已有规则); 只在记录型 shim
  上验过命令序列与幂等逻辑, 真机启用前按 `docs/DESIGN.md` 的"部署脚本与防火墙"一节核对.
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
`ga_<name>` (profile 里的 `-` 会换成 `_`), 同机部署不会互相覆盖. 想收窄匹配范围可在模板里加 `ip saddr <对端>` — 无差别丢 RST 会
影响宿主其它 TCP 流的半连接清理 (见上文"在共享 IP 的 VPS 上的纪律"). 多实例的命名冲突见
"多实例: 一台客户端挂多个服务端"一节.

旧的 `NFT_ENABLE` / `NFT_TABLE` 仍被读取: `NFT_ENABLE=1` 会与 `FW_ENABLE` 做 OR (即使显式写
`FW_ENABLE=0` 也会启用防火墙), `NFT_TABLE` 仅在 `FW_NAME` 为空时作为表名/链名回退, 所以上一版 conf 不用改
就能跑.

非 root 路径: 设 `FW_ENABLE=0` + 预先用 firewall 模板装好规则 (或由 systemd 的 ambient caps 之类有权限
的方式装好), 再给 `ga` 能力 (如 `setcap cap_net_raw,cap_net_admin+ep /opt/ga/bin/ga`, 客户端绑低端口还需
`cap_net_bind_service+ep`). `run.sh` 自己装规则的 `nft`/`iptables` 仍需相应权限. systemd 服务端单元用
`AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN`, 客户端模板另加 `CAP_NET_BIND_SERVICE`, 不必以 root 跑守护进程.

## 4. 升级与回滚

升级必须**两端一起**(见 `AGENTS.md` 代码纪律): 不做跨版本兼容, 单端升级等于留下两套行为;
握手线格式 (`mac1`) 也改过一次, 单端升级 = 握手必然失败.

首次升级到带 c-ares 的版本前, 先在两端安装运行库 (缺库时新二进制会在动态链接阶段失败):

```bash
sudo apt-get install -y libc-ares2
```

```bash
scripts/build-trixie.sh
scp build-trixie/ga build-trixie/ga-observer build-trixie/ga-tui node-b:/tmp/
ssh node-b 'sudo install -m755 /tmp/ga /opt/ga/bin/ga && sudo install -m755 /tmp/ga-observer /opt/ga/bin/ga-observer && sudo install -m755 /tmp/ga-tui /opt/ga/bin/ga-tui && sudo systemctl restart ga-client@<profile> ga-observer'
# 再从 node-b 把同一批二进制送到 node-a, 装好后 restart ga-server ga-observer
sha256sum /opt/ga/bin/ga /opt/ga/bin/ga-observer /opt/ga/bin/ga-tui  # 各宿主必须一致
/opt/ga/bin/ga version    # commit 与 built (ISO 构建时间) 各宿主应一致
/opt/ga/bin/ga-observer --version
/opt/ga/bin/ga-tui --version
```

`ga version` 会输出编译进二进制的 git 提交 hash 与 ISO 构建时间: 提交之后线上二进制报的仍是旧提交 (工作区有改动时带 `-dirty` 后缀). 监控 JSON 协议同样用 proto + build id 做严格校验 (observer, `ga-tui` 与 `ga` 共享同一次构建的 `GA_BUILD_ID`), 不一致时显式报错; 每次重编后 `ga`, `ga-observer` 与 `ga-tui` 要一起部署, 别让线上停在旧构建上.

客户端有几个 profile 就重启几个 (`ga-client@<profile-a>`, `ga-client@<profile-b>`, ...); 二进制是共享的,
所以升级必须让所有实例都重启, 否则一半新一半旧. `ga-observer` 每台宿主只有一个, 但同样必须跟
`ga` 同一 build id 一起更新并重启 (`systemctl restart ga-observer`); 只替换 `/opt/ga/web` 静态
前端资源不用重启任何进程; `ga-tui` 是交互工具, 替换二进制后重新运行即可.

装之前先把旧二进制留一份, 后缀用时间而不是原因 — 原因名每换一次就得改文档里的示例,
时间后缀用占位符就够了:

```bash
sudo cp /opt/ga/bin/ga "/opt/ga/bin/ga.pre-$(date +%Y%m%d-%H%M)"
```

客户端的 conf 也一起留: `sudo cp /opt/ga/profiles/<profile>/ga.conf "/opt/ga/profiles/<profile>/ga.conf.pre-$(date +%Y%m%d-%H%M)"`.

回滚同样是两端一起: `sudo cp /opt/ga/bin/ga.pre-<YYYYMMDD-HHMM> /opt/ga/bin/ga && sudo systemctl restart <unit>`.
跨握手线格式变更的回滚需注意 (例如加 `mac1` 的那次): **不能只回滚一端**.

验收 (两端 `NRestarts=0` 且下列探针通过才算完):

```bash
# 先在出口侧起临时回显
/opt/ga/bin/ga socks-probe echo --port 9999
# 再从客户端打: 本机路径
/opt/ga/bin/ga socks-probe probe --proxy 127.0.0.1:<SOCKS5端口> --target 127.0.0.1:9999 --count 30 --interval 0.02
# 局域网路径 (从同网段的另一台机器跑; BND 应回客户端的局域网地址, 而不是 0.0.0.0)
/opt/ga/bin/ga socks-probe probe --proxy 192.0.2.20:<SOCKS5端口> --target 127.0.0.1:9999 --count 30 --interval 0.02
```

## 5. 常用命令

```bash
# node-a (服务端)
sudo systemctl status ga-server
sudo journalctl -u ga-server -f                                             # 面板默认 10 秒一行 (--log-ms), 标签带 worker 号 [srvN]
sudo systemctl restart ga-server                                            # 也是"清认领槽"的手段, 见 PITFALLS 的"环境陷阱"一节

# node-b (客户端)
sudo systemctl status ga-client@<profile>
sudo journalctl -u ga-client@<profile> -f                                   # 默认 10 秒一行
sudo systemctl status ga-observer                                           # Web 面板/观察者进程
sudo systemctl restart ga-observer                                          # 只重启 observer, 不断隧道
sudo ga watch --once --socket /run/ga-server/monitor.sock                   # 一次实时纯文本快照
sudo ga watch --once --recent-average --socket /run/ga-server/monitor.sock  # --log-ms 窗口平均
```

监控 socket 由 systemd `RuntimeDirectory` 建在 `/run/ga-server/` 与
`/run/ga-client-<profile>/`, 每个实例一个 `monitor.sock`; 不监听网络端口, 需要 root 或
`ga` 组权限读取. 配置里写 `WATCH_SOCKET=off` 可关闭; 绑定失败只打
`[monitor] disabled: ...` 并继续跑隧道. Web 面板见 `README.md` 的"实时面板"一节:
客户端 observer 默认 `0.0.0.0:8080`, 服务端 observer 默认只监听 `127.0.0.1:4043`,
日志从 journald (`ga-client@<profile>` / `ga-server`) 读取; 观察者以 `ga` 用户运行并加入
`systemd-journal` 组, 失败不影响隧道数据面.

字段口径统一见 `web/glossary.json` (独立页面 `web/glossary.html`); `[socks5]` / `[forward]` / `[relay]` 行的 `trunc` 非 0
说明有超长包被丢弃 (入口/回包超过 1500 B, 或直通记录层 `seal()` 拒绝明文 >1400 B 即应用载荷 >=1390 B);
`[CABLE]` 行的 `trunc` 只在 UDP 分支出现, 统计线缆接收超长, 不是链路坏了.

## 6. 部署前检查

1. **端口被占**: 先 `ss -lntup` 再定端口, 否则表现为"连上了但没流量" (见 `PITFALLS.md` 的"环境陷阱"一节).
2. **RST 抑制 / PSK / 启动限流**: 按本文的"防火墙"一节与 `README.md` 的"部署"一节逐项核对.

## 7. 多实例: 一台客户端挂多个服务端

同时连多个出口时, **一个 profile 一个进程**, 不把多个 peer 塞进一个进程: 外层会话断了,
游戏那条连接照样断, 进程内多 peer 救不回来, 只会把会话表, `peer_id`, 出口选择和 rekey
全搅在一起. 服务端不参与这件事, 仍然一台一个.

```
/opt/ga/bin/ga                   # 共享
/opt/ga/{run.sh,teardown.sh,lib.sh,nftables.conf}
/opt/ga/profiles/<name>/ga.conf  # 0700 目录, 0600 配置
/opt/ga/profiles/<name>/psk      # 每个 profile 一把, 不共享
```

```bash
sudo deploy/install.sh --profile lab /opt/ga client  # 建目录, 拷模板; 没有 psk 会 exit 1 (预期)
sudo $EDITOR /opt/ga/profiles/lab/ga.conf
# 把服务端 psk 拷到 /opt/ga/profiles/lab/psk (scp + install 两步见 README 的"部署"一节)
sudo deploy/install.sh --profile lab /opt/ga client  # 有 psk 后再跑一次, 注册 ga-client@.service
sudo systemctl enable --now ga-client@lab
journalctl -u ga-client@lab -f
```

三条容易踩的:

- **端口必须各用一套**: `LOCAL_PORT`, `SOCKS5`, 每条 `UDP_FORWARD_n` 的本地端口都不能和别的
  profile 相同. 建议按 profile 分号段 (例如一个用 12xx, 另一个用 22xx), 比临时找空闲端口好记.
  `SOCKS5` 端口同时被 TCP 控制监听与 UDP relay 占用, 放行防火墙时 TCP 与 UDP 都要开;
  同一条 `SOCKS5` 与 `UDP_FORWARD_n` 也不能同端口 (地址重叠时启动校验直接报冲突).
- **`FW_NAME` 默认已经按 profile 生成 `ga_<name>` (profile 里的 `-` 换成 `_`)**, 不要显式写成同一个名字. 两个实例都叫
  `ga` 时, 后启动的会先 `nft delete table ip ga` / `iptables -F ga`, 把前一个的 RST 抑制规则
  一起删掉 — 症状是"另一个 profile 突然不通", 两边日志都干净.
- **FEC 是客户端的策略, 服务端跟随握手**: 服务端没有 FEC 参数 (配置里留着 `FEC`/`FEC_K`/
  `FEC_M`/`FEC_TARGET`/`INTERLEAVE`/`FB_MS`/`CRIT_GAP_MS`/`RELAY_CLASS` 会直接拒启), 块层是否建立, k 与 m 的上限,
  片长与校验片间隔全部来自客户端 (理由见 `docs/DESIGN.md` 的"块参数由客户端在握手里定, 服务端只跟随"一节).
  所以同一台服务端可以同时服务开与关 FEC 的客户端. 但**二进制版本仍要两端一致**: 握手是
  ga/7, 旧端连不上新端.

客户端只有模板单元一种形态 (`run.sh` 不带参数时读 `/opt/ga/ga.conf`, 那条路径留给服务端和
手工排查, 客户端单元始终带 `%i`). `ga-observer` 每台宿主只有一个 `ga-observer.service`, 自动
发现本机所有 profile, 不需要为每个 profile 单独起观察者. 回归: `bash scripts/regress-multi.sh`
(不需要 root).
