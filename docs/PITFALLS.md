# 踩坑与诊断手册

这个项目**最贵的 bug 都是不报错的**. 下面按"你以为的问题"分类, 每条给: 症状 → 原因 → 处置.
已修的条目保留原文 + 标注修复提交: 它们记录了"为什么会错成这样", 比结论本身有用.

## 1. 静默失败 (进程活着, 没有错误, 就是不通)

先记住这张判别表, 它是分层观测得出的:

| 面板现象 | 含义 |
|---|---|
| `rx` 在涨, `dlv` **冻结**, `tx` 在涨 | **应用层没在读**, 不是链路死了 |
| `rx` 在涨, `dlv` 不涨, `tx` 不涨 | 对端没回, 或本地发不出去 |
| `rx` 完全不涨 | 包根本没到 (防火墙 / 路由 / BPF / 端口错) |
| `bad` 在涨 | 头和预期不符 (四元组, seq, GSO 拆包) |
| `crit` 少一两个但业务正常 | 单包记账滞后, 不是丢包 |
| `trunc` 在涨 | 收到 >1500 B 的 datagram, 或直通记录层明文 >1400 B (应用载荷 >=1390 B) 被丢弃 (发送方问题, 不是链路) |

字段是英文缩写 (`rx` 收包 / `dlv` 交付 / `tx` 发帧 / `bad` 畸形), 完整对照表见 `README.md` 的"日志字段"一节.

### 1.1 `TcpMinState::on_inbound` 会吞掉乱序段的 payload
**症状**: 链路整体卡住 ~1.5 秒, 零错误零日志, 面板上看不出异常.
**原因**: 状态机在 `seg.seq != rcv_nxt_` 时只回 ACK, 不交付 (对真 TCP 是对的, 它要重排).
本项目明确不做重排 — 丢一个段就是丢了, 由 FEC 决定. 块模式每秒几百片, veth 上乱序是常态:
一片迟到就让 `rcv_nxt_` 卡住, 后续所有片都被判 gap 一起吞掉.
**处置**: 在 `Cable` 层**先复制 payload 再喂状态机**, 状态机只负责推进 ACK.

### 1.2 `recv(timeout_ms=0)` 一个字节都不读
**症状**: 客户端不发包了, 面板 `rx` 冻结, `tx` 还在涨; `/proc/net/raw` 里 `rx_queue` 涨到 42KB,
`drops=0` (报文排队了, 但没人取).
**原因**: 超时算成 0 后直接走 `EAGAIN` 分支返回, 没真正 `recv`; 调用方的 `next_send` 又停在过去,
于是每轮都是 0 等待.
**处置**: 保证**至少读一次**, 剩余毫秒向上取整 (`ceil`), 发送完成后不再用 `next_send` 当基准.

### 1.3 复制了数组容量, 而不是实际长度
**症状**: 握手超时. 指纹是"seq 前进了 +56, 但 len 是 1460".
**原因**: `payload_copy.size()` 是 `std::array` 的容量 (1460), 不是 `payload_len`.
自己引入的 bug, 代价是一次握手全超时.
**处置**: 单独跟踪 `payload_len`, 永远别拿容器容量当长度.

### 1.4 探针包污染业务统计
**症状**: 代理模式下块统计里的发片数对不上真实业务量.
**原因**: 探活/反馈包也进了 FEC 块统计; 第一版只 gate 了"退出条件", 没 gate"发送条件".
**处置**: `args.socks5 != nullptr` 时不发合成探针. **只 gate 一半等于没 gate.**

### 1.5 BND 回了 0.0.0.0: 关联成功, 包出不去
**症状**: 客户端 `--socks5 0.0.0.0:1080`, 本机探针正常, 局域网里的手机/主机关联成功却一个
包都回不来.
**原因**: SOCKS5 应答的 BND 直接用了监听地址. 不少实现把 `0.0.0.0` 当成"本机", UDP 打到自己
那边的回环 — 客户端侧永远看不到流量, 服务端也没有任何报错.
**处置**: 绑通配时用 `getsockname` 取控制连接的本端地址回填 BND (只换地址, 端口仍是 UDP relay
的 BND 端口, 固定与 `--socks5` 同号). netns 验证: 经 `10.99.0.2` 关联 → BND `10.99.0.2`; 经 `127.0.0.1` 关联 →
BND `127.0.0.1`, 两条路径都 20/20.

### 1.6 `recv(1ms)` 被截断成 0: 两端各烧满一个核
**症状**: `ga tunnel-client --socks5 ...` / `ga tunnel-server --relay` 空闲也占满 CPU;
`ps` 里进程 ~100%, 但 `/proc/<pid>/status` 的 `voluntary_ctxt_switches` 只有几十次
(根本没有阻塞).
**原因**: 中继模式把 recv 粒度压到 1ms (为了每包少付一次固定延迟), 但
`RawTcpSocket::recv` 用 `duration_cast<milliseconds>` **截断**算 poll 超时 — 1ms 变 0,
poll 立即返回, 主循环空转. 单核 VPS 会被打满, 连 SSH/编译都变慢.
**处置**: 计时用微秒, 超时向上取整到毫秒 (`(remain_us + 999) / 1000`). 1ms 真的睡 1ms,
`timeout_ms=0` 仍是"只探测一次". 实测 netns: CPU 从 ~100% 降到 1%~2%, RTT 不变.

### 1.7 客户端说握手完成, 服务端永远没有 session: 流量双向黑洞
**症状**: 客户端 `handshake complete`, `[socks5] up N down 0`, `CABLE dlv 1`; 服务端
`session up` 一直不打印, `relay up 0 down 0`, `1 frames out / N in`, 15s 后 `link idle`.
两端零报错. 现场判据: **客户端有 `handshake complete`, 服务端没有 `session up`**.
**原因**: ga/1 握手第三帧 FINISH 是"发出即算完成"的. 客户端发完就置 established 并开始
发数据; 服务端只有收到 FINISH 并验过 tag_i 才建会话, 在那之前所有非握手帧都被静默丢弃.
FINISH 一丢 (fakeTCP 会吞乱序 payload, 重连风暴时更常见), 就永久不对称, 直到客户端
`--idle-ms` (默认 15s) 超时.
**处置**: 客户端在收到第一帧认证过的对端帧之前不置 established, FINISH 每 150-400ms 重发,
3 秒无认证帧就退出重连; 服务端在会话已建立时忽略迟到的 FINISH/RESP (放行新的 INIT).
注意"置 established"与"能不能发业务包"是两件事: 会话密钥在收到 RESP 时就齐了, 线缆保序,
服务端收到 FINISH 就装会话, 所以本地业务包从 FINISH 发出那一刻起就可以发 (见 `forwarding_ready`),
不必再等一个确认往返; FINISH 真丢了, 那一小段包会被丢弃, 由 FINISH 重发恢复.

### 1.8 超长 datagram 被静默截断 (已修 `63c100b`)
**症状**: 偶发认证失败 / 游戏偶尔抽一下, `bad 0`, `auth` 偶尔冒几个, 没有任何一处报错.
**原因**: 两处, 症状一样, 修法一样.
1. **线缆缓冲**: 内核 `recvfrom` 默认只拷前 1500 B 并**如实返回 1500**, 调用方看不出原包更大;
   截断包照常封信封, 进 FEC, 送对端, 只在 AEAD 处因片长与 tag 不匹配而失败. 两处入口都要查:
   客户端 BND 口, 服务端每流出口.
2. **记录层上限**: `Session::kMaxPlainLen = 1400` (含 flow_id 4 + 信封头 7), 所以直通记录层下游戏包
   ≥ 1390 B 在 `seal()` 处就被拒 (FEC 块模式不走 `seal()`, 受块容量 `k * shard_max - kTagLen` 约束).
   以前失败与"还没握手"共用一个 `else if`, 静默丢弃 —
   现场形态是"flows 1, up 0, down 0, 什么计数都不动".
**处置**: 不可信入口一律按 `MSG_TRUNC` 收, 超长即丢并计 `trunc`; seal 被拒同样计 `trunc`.
接收缓冲保持 1500 就够: 块模式下装的是片 (≤ `shard_max`), 直通模式下装的是记录
(20 + 1400 + 16 = 1436), 两种都装得下 — 别为了"记录更大"去放大它 (放大反而会让
块的片被当成超长).
实测判据: ①向 BND 口打 1600 B, 修复前后目标端收到 1490 B (残包), 修复后收不到且面板
`trunc 1`; ②fakeTCP 直通模式打 1450 B 载荷 (记录会超上限), 修复前面板 `up 0` 且无任何计数,
修复后 `trunc 1`.

### 1.9 `ga/3` 外层头解不开: 整条隧道静默, 像"没握手"
**症状**: 两端都显示握手完成, 但 `up`/`down` 不动, `CABLE` 有进无出, 日志里没有
`handshake failed` 或 `auth`; 旧版客户端连新版服务端则卡在握手.
**原因**: `ga/3` 的 record/shard 都先过 20 字节外层头. 半升级 (一端 ga/2, 一端 ga/3) 时
握手 HKDF info 已变, 握手阶段直接失败; 两端都是 ga/3 但外层键不一致时, 每个包在
`Session::unwrap` 就被丢弃, AEAD 根本不会执行, 所以 `rx_auth_fail` 是 0.
**处置**: 面板看 `outer` 与 `pad` 两个计数. `outer` 持续增长 = 外层头拆不开 (版本/密钥
不一致或链路在改包); `pad` 恒为 0 且两端都是 ga/3 说明控制帧没在发. 排查顺序:
先核对两端二进制版本 (`ga version`), 再确认 `--psk` 一致, 最后才怀疑链路.
外层头也把 DoS 面扩大了一次: 任意入包都要先跑一次 ChaCha20; 公网部署仍建议在
nftables 入向端口加 `limit`. `ga/3` 的握手 INIT/RESP 现在先解覆盖再验 `mac1`,
空闲态每个长度合法的垃圾包会花 2 次 HKDF (原 1 次), 限速更必要.

### 1.10 事件驱动主循环空转: 把 1ms 轮询换掉之后 CPU 反而更高
**症状**: 改成 `poll(fd…)` 之后空闲 CPU 比改造前还高 (8 个 worker 合计 6 个核);
`/proc/<pid>/stat` 每个 worker 都在涨, `poll` 的返回值是 0 (没有 fd 就绪).
**原因**: 两条, 都是"死线在过去 ⇒ poll 超时恒为 0":
1. 定时器被冻结. 面板/PING 原来写在 `if (session != nullptr && tns >= next_stats_ns)` 里,
   没有会话时 `next_stats_ns` 永不推进; 事件循环拿它当死线, 于是每轮都是 0 超时.
2. 毫秒换算溢出. `(args.idle_ms + 1) * 1'000'000` 是两个 int 相乘, 30s 就溢出成负数,
   死线落到过去.
**处置**: 定时器在循环顶部**无条件**兑现 (`*_due` 先算, `next_*_ns` 先推进, 动作再按状态
gate); 所有 ms→ns 显式 `static_cast<std::int64_t>`. 判据很简单: 只要有"到点了但这一轮什么
都没做"的路径, 就必须仍然推进死线, 否则它就变成新的空转源. 实测 (5s 空闲): 中继模式每个
worker 从 1ms 轮询的 ~1% 降到 0%(jiffies 零增量).

### 1.11 UDP 服务端多 worker: 谁最新 bind, 谁通吃
**症状**: `--cable udp` 起服务端 (默认 8 个 worker), 会话建好, 空闲约 5 秒之后**上行**
彻底静默, 而下行 (反馈/PONG) 和控制帧照旧. 面板上服务端 `dlv` 不再增长, `tx` 还在涨,
客户端 `up` 照涨, `down` 停住 — 看起来像对端死了.
**原因**: `UdpSocket::bind` 只开 `SO_REUSEADDR` (见该函数上方的注释), 8 个 worker 都能绑
同一个端口, 而内核做 unicast 查找时只投给**一个** socket (实测是最后 bind 的那个).
`serve_one_client` 每轮重新建线缆, 没有会话的 worker 在 5s 预认证超时后回池子, 重新 bind,
新 bind 顶到查找链最前面, 把活会话的入向报文整个抢走 — 它自己还在 `sendto`, 所以只有
一个方向断. fakeTCP 不受影响: 它的前提是 worker 能看到全部报文再按四元组过滤, BPF 目的
端口 + `src_port` 比较满足这一点.
**处置**: UDP 服务端把 worker 压成 1 (`cmd_tunnel_server` 启动时打印 `workers: N -> 1`).
UDP 的 N 个 worker 从来只有一个在收包, 压成 1 只是把这件事说清楚. 真要多客户端请走
fakeTCP; 要让 UDP 也支持多客户端, 得 `SO_REUSEPORT` **并且**把 socket 生命周期与会话
生命周期拆开 (常驻绑定, 回池子只重置密钥), 否则每次 rebind 都会让哈希集合变化, 把活着
的流重映射到别的 socket.

### 1.12 rekey 偶发卡死: 握手帧被当成数据帧 (已修)
**症状**: 开启 `--rekey-ms` 后, 大多数周期都正常, 但某一轮之后客户端 `started` 不再增长,
`promoted` 停在上一轮; 客户端面板 `outer` 以 INIT 重发频率稳定增长, 两端业务数据**仍然正常**.
服务端面板是 `init N promoted N-1 failed 0`. 没有认证失败, 没有 fallback, 也没有超时 —
因为客户端一直在等 RESP, 那个 3s 超时只覆盖"已 staged"阶段.
**原因**: 握手帧和会话帧在线上不可区分, 分流只能靠 `SessionSet::unwrap` 的**结构校验**:
外层头只判 `kind ∈ {record, shard}` (2/256), shard 还只要求总长 > 20. 一个 RESP 有约 1/128
的概率被解成"合法外层头"; 一旦被解成 shard, `parse_shard_header` 失败, 包被当畸形片丢掉,
**根本走不到握手状态机**. 更糟的是对端重发的是**完全相同的字节串**, 当前代的密钥也不变,
所以这个误判是确定性的: 它不会"下次碰运气成功", 而是永远失败. 单个 PSK 下复现率约三成.
**处置**: 凡是"unwrap 成功但结构/认证不对"的分支 (shard 头解析失败, `open_record` 认证失败),
都必须再把原始 datagram 交给 rekey 握手试一次 (`feed_rekey`), 命中则按握手处理. 只在
"解不开"的分支里试握手是不够的 — 那正是这个 bug 绕过去的地方. 反过来, rekey 窗口里的
重复 FINISH / 迟到 INIT 解不开是正常的, 用 `was_running` + 提升后 3s 宽限抑制 `outer` 计数,
否则每次换代都会凭空多出一笔"掩码损坏".

### 1.13 被动端把认领到的 SYN 读走却没用上: 每次冷启动白等 300-700ms
**症状**: 客户端每次新建 fakeTCP 连接, TCP 握手固定多花 300-700ms; 客户端日志的
`handshake complete` 与用户感知的"重连首包"相差约 0.5s, 而热态同一路径的往返只有
130ms 左右. 把 `--workers` 压成 1 也一样, 所以不是 worker 认领竞争.
**原因**: 被动端在等 SYN 的循环里用 `sock_.recv(&syn)` 把第一个 SYN 读走并认领, 之后
才构造 `TcpMinState`. 状态机没看见那个 SYN, 就不会发 SYN|ACK; 客户端只能按
`syn_retry_delay_ms(0)` (300-700ms) 重传, 重传的 SYN 在公共收包循环里被喂进状态机,
握手才继续. 面板和日志都没有任何异常, 只表现为"连接慢半秒".
**处置**: 认领后立刻把同一个 `ParsedSegment` 喂给状态机并发出 SYN|ACK (见
`FakeTcpCable::open` 的被动分支), 握手回到 1 个 RTT. 回归: `regress-reconnect.sh` 卡
"重连首包 ≤ 150ms" (修前约 600ms, 修后 netns 里 1-2ms).

### 1.14 延迟 ACK 定时器把"立刻 PING"拖后 100ms
**症状**: netns 里 RTT 不到 1ms, 客户端的 `handshake complete` 却稳定在 ~101ms;
真实链路上每个新会话的首包都因此多 100ms.
**原因**: 会话刚建好时客户端把 `next_ping_ns` 设成"立刻" (握手确认靠这一发 PING 的
PONG), 但同一轮算出的 `wait_until` 还包含线缆的延迟 ACK 定时器 (最长 100ms), 而 PING
的发送在 `poll` 之后. poll 先睡到 ACK 到点, PING 才发出去, PONG 与 `established`
顺延 100ms.
**处置**: `wait_until` 算完后, 若有已到期动作 (`ping_due` 且会话已在), 把它夹到当前
时刻, 这一轮 `poll(0)` 后立即发 PING. 回归同样在 `regress-reconnect.sh` 里卡
"重连握手 < 80ms" (修前 ~101ms, 修后 netns 里 < 2ms).

## 2. 工具给出的错结论 (假阴性/假阳性)

| 症状 | 真正原因 | 处置 |
|---|---|---|
| 脚本说"这台机器没有防火墙工具" | `iptables`/`nft` 在 `/usr/sbin`, 普通用户 PATH 不含; `sudo bash run.sh` 继承调用者 PATH | `lib.sh` 开头补 `/usr/sbin:/sbin` |
| `cmp` 说两个 psk 不同 | 非 root 打不开 `/opt/ga/psk`, **读失败也算非 0** | 必须 `sudo cmp`, 否则会把"读不到"报成"内容不同" |
| 退出码永远是 0 | `wsl bash -lc '...; echo $?'` 这条通道会吞掉内层 `$?`, 连 `bash -c "exit 3"` 都报 0 | 测退出码用 `cat script \| wsl bash -s`, 别在 `-lc` 里拼引号 |
| `pkill -f xxx` 之后命令没执行 | 它匹配到**执行它的那条 ssh 命令**, 把包装 shell 自己杀了 | 用 `pkill -x` (按进程名), 或把 pkill 放进脚本文件里执行 |
| nft 规则明明在, 却查不到 | 表名记错 (lab 里是 `ip ga_lab`, 生产是 `ip ga`) | 先 `nft list tables` 再查 |
| `ss -tan` 看不到服务端监听 | fakeTCP 没走内核 TCP, `ss` 天生看不见 | 看启动横幅和 `[CABLE]` 面板 |

## 3. 环境陷阱 (部署前先查)

1. **端口被占**: 默认端口很容易早就被别的服务占着 (另一个 fakeTCP 服务, 本机代理).
   **先 `ss -lntup` 再定端口**, 否则表现为"连上了但没流量".
2. **`ga udp-echo` 的 server 模式 5 秒没包就退出**(`server: idle timeout, exiting`). 它是自检用的
   短命回显, **不能当常驻服务**. 跨机验证改用 `ga socks-probe echo --port <n> --seconds <n>`
   (同一个子命令还带 `probe`, 能真走一遍 SOCKS5 并校验回程地址).
3. **镜像里没有 `tcpdump`**. netns 内抓包用 Python 起 `AF_PACKET` socket.
4. **node-a 的 `--peer` 解析结果必须是 IPv4**: fakeTCP 是 `AF_INET` raw socket, 而同一台机器上还挂着别的
   地址族 (IPv6 隧道, WireGuard). `--peer` 支持域名 (按 `AF_INET` 解析, 每次重连重新解析),
   IPv6 字面量会在解析阶段直接失败. 这条只约束隧道两端; 服务端出口侧的目标访问支持
   IPv6 (ATYP=4 与 AAAA 回退, 见 `docs/DESIGN.md` 的"域名在出口侧解析, TTL 60s"一节).
5. **`User=ga` 但没建用户** → `217/USER`; **psk 是 `0600 root`** → 进程起来但 `cannot open psk file`.
   `install.sh` 现在会建用户并 `chown ga:ga`.
6. **防火墙规则写成 INPUT 就自断隧道**: 必须拦**出向**的 RST (`-A OUTPUT ... --tcp-flags RST RST -j DROP`).
   入向那条丢的是对端发来的隧道数据本身, 症状正是"两边都在发, 都没日志, 就是不通".
7. **客户端被 SIGTERM 杀掉** → 服务端认领槽要等 `--idle-ms` (默认 15s) 才释放, 这期间同源端口重连
   卡在 `opening faketcp`. 当时的处置只能 `systemctl restart ga-server`.
   **已修 (`4dd848a`):** `AcceptGate` 对已静默 ≥3s 的已认证槽 (未认证槽为 2s) 允许同 `ip:port` 新 SYN
   安全抢占, SIGKILL 后 3.3s 同四元组重连可立即接管 (20/20). 保留本条作历史记录.
   注意这条和下面的**第 5 节**是同一个场景的两个表现: 卡住的是认领槽, 炸掉的是致命性误判.
8. **systemd 启动限流**: 默认 10 秒 5 次失败就锁 `failed` 且不再重试. 客户端单元已 `StartLimitIntervalSec=0`;
   服务端保留默认值是刻意的.
9. **中间盒伪造 / 误发 RST 曾能打掉已建立连接 (已修)**: RST 在记录层 AEAD 之外, 不校验 seq,
   防火墙 idle 清理, NAT 超时, IDS 误判都可能发. 现在**建立之后**的入向 RST 直接丢弃, 判活只看
   `last_rx_ns` (PING 1s, `--idle-ms` 默认 15s); **握手期仍然是致命的**, 因为那对应端口被真
   socket 占着 / RST 抑制规则没装. 代价是真断线晚一个 idle 周期才发现, 对端进程死后的认领槽也
   多占同样时间. 回归: `scripts/regress-rst.sh` (netns 内伪造 RST 后转发仍通; 握手期伪造 RST
   客户端仍退出).

## 4. 测试方法本身的坑

1. **探针 `echo` 模式不是客户端**: 它在本机起回显服务, 不发 SOCKS5 请求. 等 40 秒什么都不动就是
   用错了. 真正发请求的是 `socks-probe probe --proxy <ip:port> --target <ip:port> --count <n> --interval <s>`.
2. **测配置校验必须改配置文件**: `FW_BACKEND=pf ./run.sh` 显示"通过"是假象 — 配置只从 `ga.conf` 读,
   不看环境变量. 那次测到的是 shell 环境, 不是脚本逻辑.
3. **直通模式没有 `[FEC]` 块面板**: 客户端只有 `[CABLE]` 周期行 (开了 `--tcp` 或中继整形器时
   多一行 `[link]`, 直通中继行尾带 `drop`), `--fec` 关掉时 `blk`/`shard`/`fb` 这些块层字段不会出现.
   想用块面板验证就得开 FEC, 否则会把"没打这行"误判成"没在跑"; 判断隧道本身活着看
   `[CABLE]` 的 `rx`/`dlv`/`tx`.
4. **别信"命令跑过了"**: 涉及权限, 路径, 退出码的验证, 一律先打印实际值再下结论.

## 5. 致命性误判: 一个 worker 的错误把整个进程带走 (已修 `7bdca83`)

**症状**: 客户端退出 (或 `systemctl stop` / 重启) 之后, **服务端进程直接消失** — 不是某条会话断了,
是所有在线会话一起断. systemd 下 `Restart=always` 会在 2 秒后拉起, 所以肉眼看像"服务端闪断";
前台手动跑的话就是整个进程没了.

**原因**: `serve_one_client` 把 `cable->open()` 的失败分成两类, 但分法是**字符串匹配**:

```cpp
const bool idle_no_peer =
    err.find("timed out waiting for SYN") != std::string::npos;
return idle_no_peer ? 0 : -1;
```

`open()` 实际能返回四种失败文本, 只有这一种被当成"这一轮没客户端, 回池继续". 另外三种
(`peer sent RST during handshake`, `TCP handshake timed out`, `cannot determine a source address`)
**全是对端行为**, 却被判成致命的 `-1`. worker 循环一见 `-1` 就 `fatal.store(true)`, 其余 worker 因为
`while (!fatal)` 退出, `join()` 完成 → 进程退出.

**为什么只在真机上炸**: 单 worker 前台测时撞上的窗口很小. 真机是 8 worker, 大多数 worker 长期停在
`open()` 里等 SYN (认领槽要 `--idle-ms` 15 秒才释放, 见 3.7), 客户端进程一死, 它内核回的 RST 正好
落进这个窗口.

**实测复现**(开发机, root, 8 worker, 9099, `--idle-ms 4000`):

```
[srv6] cable open failed: peer sent RST during handshake -- a real socket owns that port,
        or the RST-suppression rule is missing on the peer
```

八行 `opening faketcp` 只出现了一轮 (正常情况下每 4 秒刷一轮), 进程 8 秒内消失, `pgrep` 为空.
"日志只刷了一轮"是最快的现场判据: **说明不是某个 worker 超时, 是整池被带走.**

**处置**: `Cable::open()` 返回 `OpenStatus{kOk,kNoPeer,kEnvBroken}`, 调用方按**类型**分流: 没等到 SYN /
握手超时 / 握手期被 RST 都是 `kNoPeer`, 回池子继续等; 只有 socket/bind/BPF/权限/源地址这类
`kEnvBroken` 才致命. `serve_one_client` 的 `int(-1)` 约定同时换成 `ServeResult{kDone,kFatal}`,
"空闲 worker 不打日志"也改成按类型判, 不再依赖文案.
回归脚本 `scripts/regress-open-fatal.sh` (root, 约 10 秒): 手工发 SYN 让本机内核回 RST —
同一脚本修复前 `FAIL[B]: 服务端进程已退出`, 修复后 `PASS: 进程存活; 启动期 8 行 opening(worker=8); 无环境错误`.

**教训**: 这里错的方向不是"漏了一个判断", 是"用了一个会静默失效的判断". 字符串匹配的判据在日后
改文案, 加错误分支时不会报错, 只会把八个 worker 一起带走 — 和本文件开头那句"最贵的 bug 都是
不报错的"是同一类, 只不过这次它报了错, 指向了错的方向. 现在分类是 `OpenStatus` 枚举: 新增一个
失败点必须显式选 `kNoPeer` 还是 `kEnvBroken`, 编译器逼你面对这个问题.

## 6. 一次典型排查的完整路径 (可以照着走)

现象: 真机端到端"上行有, 下行 0".

1. 看客户端面板 `[socks5] assoc 1 conns 1 reject 0 ... flows 1 up 30 down 0` → 关联成功, 包发出去了.
2. 看服务端面板 `[relay] flows 1/96 up 30 down 0` → **服务端收到上行, 出口没回包**.
3. 结论不该是"隧道坏了", 而是"最远端没人接". 去查出口目标: `udp-echo` 只绑 `127.0.0.1`,
   而探针打的是 `10.99.0.1:9999` → 无人监听.
4. 处置: 把目标改到出口侧 loopback. **顺带证明了"目标地址是出口侧解析的"** — 这是设计意图,
   被 bug 顺手验证了.

教训: 分层面板的价值就在于能一步定位"断在哪一段", 而不是从两头猜.

## 7. 客户端驱动的 FEC: 五个只看日志会读错的地方

1. **服务端报 `--fec is a client-side option`**. 不是二进制坏了, 是配置里还给服务端留了
   `FEC=1` / `FEC_K` / `FEC_M` / `FEC_TARGET` / `INTERLEAVE` / `FB_MS` / `CRIT_GAP_MS` / `RELAY_CLASS`. 块参数是每会话的, 由客户端在握手里
   给, 服务端没有自己的 FEC 配置. `deploy/run.sh` 在服务端配置里发现这些键时也会直接拒启,
   所以两个入口报的是同一件事.
2. **握手一直不完成, 两端都没有认证失败**. 先在两端运行 `ga version`, 核对 `protocol` 行.
   反馈布局升级到了 `ga/7`, 不同协议版本的两端无法完成握手. 升级和回滚都要两端一起做.
3. **关键类 `crit m=0/3` 是正常状态**, 不是 FEC 没生效: 干净链路上当前副本数就该是 0 (与直通同形),
   丢包升上来才逐级加. 判断块层在不在跑看 `blk` / `shard` / `fb` 是否在涨, 以及 `crit A/B` 的 B
   是否在涨; 字段含义见 `README.md` 的"日志字段"一节.
4. **`rloss` 很低, `ploss` 或 `closs` 却很高**. `rloss` 只看对端见过的块, 整块全丢要看 `ploss`.
   FEC 后的残损看 `closs`, 要分流量类别则看 `crit A/B` 和 `dlv A/B`. `fbskip` 上涨表示有反馈区间
   无法对账, 跨过该区间的日志窗口把这三个块层丢包率显示为 `-`.
5. **丢包是突然压上来时, 开局的几个包会真的丢**. 副本数从 0 起步, 要观测到窗口内 3 个丢块
   才升档; 10 pps 的业务上这需要 1~2 秒, 那一段没有任何副本. 面板上表现为 `mchg` 在开局
   几秒内 +1, `crit m` 随后到满档. 这不是 FEC 没生效, 稳态的交付率才是判断依据.

## 8. TCP 流代理: 交付 FIN 后的重复帧不回 ACK, 流表卡死到空闲超时

**症状**: 压测里应用侧全部连接都正常关闭, `[tcp]` 面板两端却各剩 `streams 1/96`,
`retx` 缓慢增长, `bad` 每几秒 +1, 其余计数正常. 链路是 10% 双向丢包; 0 丢包不出现.
单看每条连接的应用结果都会以为全过了, 只有盯住流表是否归零才能发现 — 消失的那条流
会一直占着并发名额, 累积多了就开始 `full`/拒绝新连接.

**原因**: 累计 ACK 丢失后, 对端会重传最后的 `FIN` (或 `DATA`), 但接收端 `RecvState::on_fin`
在 `fin_applied` 后直接返回 false, `on_data` 也在 `fin_applied` 后先返回 false; 上层
`handle_fin`/`handle_data` 把它当坏帧 (`bad_frames++`) 丢弃, **不再回 ACK**. 于是两边各自
停在 `recv.fin_applied == true`, 都等对方给自己的 FIN 回 ACK, 互相重传到 `--tcp-idle-ms`.
`on_fin` 的 `fin_at.has_value()` 分支本来已经处理了"FIN 已到但未交付"的重复, 漏的是
交付之后的状态.

**修复**: `fin_applied` 后, 与已交付 FIN 序号相同的重复 `FIN` 仍算合法重复; 完全落在 FIN
之前的重复 `DATA` 也算合法重复 (越过 FIN 的仍拒绝). 两者都返回 true 且 `accepted_new=false`,
让上层照常发累计 ACK 并检查 `stream_done` 释放流表. 单测在 `tests/test_tcp_protocol.cpp`
覆盖重复 FIN 与重复旧 DATA; 端到端由 `scripts/stress-tcp-proxy.sh` 的 10%/20% 丢包轮覆盖
(修复前 10% 轮必现, 修复后两端归零且 `bad=0`).

**教训**: 可靠传输里"重复帧"和"坏帧"的处理必须分开: 重复帧要**回 ACK** 而不是静默丢弃,
否则丢的恰好是最后一个 ACK 时, 状态机没有后续数据可触发重发, 只能等超时. 面板上
"应用都成功了但 streams 不归零, bad 在涨"就是这一类.

**同一个控制环接到 TCP 上还有两处坑**:
- RTT 样本频率: `RateProbe` 的 `rtt_stale_ns` (抬速新鲜度) 是 400ms, 而纯探测/回显直通默认
  1s 一次 PING; 不把 `--tcp` 会话与直通中继整形器的 PING 提到 100ms (与 FEC 整形同频),
  抬速条件永远不满足, 速率锁在起始值 (旧版把 400ms 判成 RTT 失联并乘性退让, 面板 rate
  一直 64 kbps, bo 在涨).
  高丢包链路上 PONG 连续缺席由 `rtt_lost_ns` (1.5s, 同一段只退一次) 兜底, 不再用 400ms.
- 抬速前提必须是"速率本身在卡": 有可读数据 (`FIONREAD` 看到) 但令牌不足才算积压; 窗口满
  等 ACK 时抬速没有意义 (会越探越高), 空闲或只有 ACK/重传时更不能抬. 丢包样本现在只按
  0.90/0.75/0.50 温和折减 TCP 预算, 不再冻结抬速或触发乘性退让 — 否则丢包一消失又得
  从地板慢慢爬.

## 9. TCP 长流吞吐: 小帧, 错 RTT, ACK 洪水三种伪装

**症状**: 跨主机长流只有 20-30 Mbps, `thr` 每秒数万次, 平均帧长只有数百字节, `retx`/`fast`
很高, 但同一路径直连内核 TCP 能跑 400+ Mbps.

**原因与修复**:
- **令牌桶按小切片放行**: 旧逻辑"够 256 B 就发", 主循环又每收到一个入站包就醒来一次,
  每次只攒到两三百字节令牌并读同样多的数据, 把数据切成小帧; 包率, ACK 数, 每包主循环
  成本一起涨. 现在默认按整帧 `min(1387, 窗口余量, 本轮剩余配额)` 等令牌并直接 `recv`;
  只有令牌不足一整帧时才查 `FIONREAD` 看有没有一小段可读数据, 不够发时不监听 `POLLIN`
  (否则可读 fd 让 poll 原地打转). 每流还把 `FIONREAD` 值缓存为下界 `rx_pending_hint`
  (每次 recv 扣减; 新到数据只会让它变大), `>= 1387` 时 poll/deadline/发送路径都不进
  ioctl — 否则一帧一次 ioctl, `perf` 下客户端约 8%, 服务端约 4% CPU 耗在 FIONREAD 上.
  延迟 ACK 也从每 2 帧放到每 8 帧 (5ms 定时兜底), 主循环在读完一包后先再取队列里的下一包.
- **总窗口按全部活流均分**: 游戏平台常驻十几条空闲长连接时, 8 MiB 总窗口被摊成每流
  410-524 KiB, 134ms RTT 下单流被窗口卡在 ~3 MB/s (面板 `win` 只有几百 KiB 而 `wlim`
  持续上涨). 现在只在有未确认段或本地待读数据的流之间均分, 空闲流保留 16 KiB, 单流
  上限放到 4 MiB.
- **RTT 样本取自错误平面**: PING/PONG 的往返常绕过数据队列 (面板瞬时 1.7-2ms, 10s 均值
  却 20ms), 拿它算窗口和 RTO 会把窗口算小到只够 20-30 Mbps, RTO 也偏小导致重传. 现在
  `SendState` 记录每段首次发出时间, 累计 ACK/SACK 覆盖时采数据面 RTT (重传段按 Karn
  跳过), 窗口/RTO 用它; PING/PONG 只驱动全局探测. 单流发送窗口上限也从 512 KiB 放到
  4 MiB (与验收上限一致).

**排除的假方向**: fakeTCP 的"模拟重传"标签会被接收端高水位丢当重复段, 但关掉 `--no-retx`
后吞吐几乎不变 (28.9 vs 29.0 Mbps), 所以它不是主因. 每包固定开销的两类修复
(`RAND_bytes`/`EVP_CIPHER_CTX` 复用与 `FIONREAD` 下界缓存) 及全部实测数字见
`DESIGN.md` 的"可选 TCP CONNECT"一节.

**1 Gbps 探测上限下的三个新坑**: 把 `--probe-max-kbps` 放开后单机 netns 无丢包链路
应用侧只有约 95-108 Mbps, 最终帧计数看似对得上但 `retx`/`fast` 很高; 逐个插桩才看到
是 `FakeTcpCable` 收到的帧比发出少几十个 (真实丢包), 而单个缺口就能触发整窗重传:
- RTO 50ms 在排队 50ms 的链路上会假超时, 且 `append_retransmit` 把整窗未确认段一次
  全入队; 一次假 RTO 就倒出上千个重复帧, 对端为每个重复帧回 ACK, 反馈放大. RTO 下限
  改 200ms, 单次 RTO 最多 8 个最早缺口, SACK 区间从 6 提到 32 防止漏报缺口后被当未确认.
- 默认 1400 B 的 fakeTCP ACK 阈值让每个满载数据段都带回一个纯 ACK, 加上主循环在
  timeout=0 时仍每包 `poll` + 一次多余 payload 拷贝/1.4 KiB 清零, 单核很快被包率吃掉;
  改为会话层按 8 帧回 ACK, 握手完成后 BPF 丢弃纯 ACK, timeout=0 直接 `recvfrom`.
- 1 MiB 的 SO_RCVBUF 按 skb truesize 只够排几百个包, 短暂抖动就丢帧; 提高到 4 MiB
  (内核上限内) 后掉包显著减少. 结论: 1 Gbps 只是探测安全顶, 不是单线程用户态可达线速;
  CPU 或缓冲任何一处跟不上都会先表现为零星丢帧, 再经整窗重传放大.

## 10. 高丢包抖动链路的带宽探测: 把路径抖动和 PONG 丢失当拥塞

**症状**: 跨主机高丢包抖动链路 (实测往返丢包 20%~40%, RTT 105~150ms, 10s 窗口 hbloss
15%~40%) 上, 一跑业务 `pace` 就被压到地板, `bko` 持续增长; 历史日志里半小时涨到 2446 次,
`rate` 停在 0.1Mbps, 而链路本身还有余量.

**原因**: 探测阈值只有 `base + max(slack, ratio*base)`, `base` 是 16 样本最小值. 高抖动
链路上某个偏低样本把 base 拉低后, 正常 RTT 摆动全部越线; 同时 `ratio*base` 在高基础延迟
链路上会把允许排队量放大到几十毫秒, 把真实排队盖掉. 另外 PONG 不走 FEC, 高丢包下连续 4 发
丢失很常见, 400ms 无样本就判失联并乘性退让; 空载越线也会更新冷却起点并暂停 stream, 和
"空载不暂停"的设计不符.

**处置**: `RttThresholdModel` 改用 60s 长期窗口的 P5 低基线与 P95 高包络, 阈值 = 高包络 +
`rtt_slack` 固定余量 + 帧串行化项, 稳定后长期窗口只收空载的非越线样本; 抖动 `jit` 只用空载
或基础阈值内的干净样本对更新且只作诊断, 不再进阈值. 路径漂移按方向重基线; 失联退让改成
`rtt_lost_ns` 1.5s 且同一段无样本期只退一次, 短空窗只冻结抬速; 空载越线不再暂停/更新冷却.
`[link]` 面板保留 `jit` 字段, `[CABLE]` 增加 `mdev` (日志窗口 RTT 标准差). 单测在
`tests/test_rate_probe.cpp`, `tests/test_rtt_threshold.cpp` 与
`tests/test_link_budget.cpp`, 端到端由 `regress-pacing.sh` 与 `regress-lowflow-latency.sh`
覆盖.

## 11. 宽终端/ASCII 图表时间尺度错乱: RTT 左侧永久空白, ASCII 只看半段

**症状**: Windows Terminal 最大化 (宽 >=160 列进入 2 列平铺) 并运行一段时间后, `CHART · RTT (ms)`
的折线只出现在绘图区右侧, 左侧一大片只有网格; 运行更久也不向左扩展. 同一屏 UTF-8 与
`--ascii` 的横轴跨度也不一致 (如 210x64 下 UTF-8 RTT -478s / 半宽 -362s, ASCII RTT -390s /
半宽 -180s); ASCII 的 RTT 反而从左边铺满, 因为它一格只有 1 个横向点, 196 格装不下 240 个
采样, 只截了最近 196 点.

**原因**: 历史按固定 240 点截断, 记录的是 watch 到达时间 `last_rx_ns`; chart 又用
`shown = min(nvals, dot_cols)` 和 `x_start = dot_cols - shown` 决定窗口, 于是显示时间跨度
`=(shown-1)*采样间隔` 同时受 240 点上限, 终端列宽, 2 列平铺和 Braille(2 点/格)/ASCII(1 点/格)
影响; 宽而空的绘图区永远处于 "未满窗" 右对齐.

**处置**: 删掉固定点数上限, 历史按时间窗追加 (`append_chart_sample`, 用 `sampled_ns` 采样
时刻, 窗前保留一个锚点, 断档超过窗长清旧点); 所有指标/布局/字符模式共用同一个
`--chart-window` 时间窗 (10..600 秒, 默认 300), 曲线和刻度统一按时间戳映射到点阵, 终端宽度与
Braille/ASCII 只决定横向分辨率; 未满窗仍按时间比例右对齐, 满窗铺满. 单测在
`tests/test_watch_render.cpp` 的 "time window maps full history across wide tiled chart" 与
"chart window clips history and stats" 覆盖 UTF-8/ASCII 同窗, 宽屏 RTT 左缘点迹, 窗口裁剪与
统计口径.

## 12. 窄/矮终端图表: 同 Braille 格只留高优先级导致顶部 thr 折线消失

**症状**: 120x30 (两个实例时画图高 6 行) 等小窗口下 `CHART · RTT (ms)` 图例统计里 `thr`
仍有 `min cur max`, 图上却只剩 RTT/base 的折线, 红色 thr 在大部分列不渲染; 放大到
270x72 (画图高 14 行) 后三条线都正常.

**原因**: Braille 每个终端格是 2x4 点阵, 矮图里 139ms 与 160ms 只差 2 个点行, 落进同一个
终端格. `BrailleCanvas::resolve` 在同格点迹不完全相同时只保留优先级最高层的 bits, 而 RTT
图里 `thr` 优先级 (2) 低于 `RTT` (3), 于是 thr 的点被整格丢弃; 标题统计直接取样本值,
所以数字还在. 终端格只能有一种前景色, 但点迹本身不需要因此丢弃.

**处置**: `resolve` 同格内多序列按优先级顺序每个终端格轮换, 每格只保留被选中序列的 bits
和颜色 (点迹高度相同或不同都轮换, 与 ASCII 一致): 不丢低优先级折线, 也不把不同高度的点迹
合并成同格双行. 单测在 `tests/test_watch_render.cpp` 的 "short rtt chart keeps thr dots
in shared cell" 与 "budgets keeps close TCP in shared braille cell" 覆盖同格双线不丢点,
每格单行且颜色轮换.

## 13. 单样本 jitter 显示 0.00ms: 未知值被三套可用性口径吞掉

**症状**: 链路建立后的第一个 RTT 样本回来, `ga watch` 的 DETAIL `CARRIER` 列, `--once`
的 `jit`, 以及 `[link]` 日志都显示 `jit 0.00ms`; 实际 jitter 需要两个连续合格样本才建立,
此前本应显示 `-`. `--ascii` 只换字形, 数值同样错.

**原因**: `RttThresholdModel::jitter_ms()` 在 `!have_jitter_` 时返回 `0.0` 而不是哨兵,
`RateProbeStats` 与 `LinkBudgetStats` 的 `rtt_jitter_ms` 默认也是 `0.0`; `make_monitor_slot`
只按 `lb.have_rtt` 决定是否填 `-1`, `print_link_panel` 也只在 `have_rtt` 内格式化 jit.
`have_rtt` 只表示有一个 RTT 样本, 跟 jitter 是否建立 (两个连续合格样本, 活跃期越线样本
不算) 不是同一个条件; 同时 `0.0` 本身是合法零抖动 (两个相同 RTT), 不能用 0 当未知.

**处置**: 统一以 `-1.0` 表示未知: `RttThresholdModel::jitter_ms()` 未知返回 `-1.0`,
`RateProbeStats` / `LinkBudgetStats` 的字段默认 `-1.0`; `LinkBudget::stats()` 集中把
`have_rtt` 为假时的 RTT 派生字段落成 `-1.0`, `make_monitor_slot` 直接拷贝,
`print_link_panel` 的 jit 单独按 `>= 0.0` 判断. 渲染层沿用 `fmt_rtt_short` / `fmt_rtt_long`
的负数显示 `-`, DETAIL, `--once`, `--ascii` 一致修正. 单测覆盖模型/探针/预算/快照/渲染
五层的单样本 `-1`, 连续合格样本才建立, 合法零抖动 `0.0ms`, 以及 DETAIL/ASCII/`--once`
对未知显示 `-`.
