# custhub

远程维护一批机器用的小网络。Windows（7 起）、macOS、Linux、OpenWrt 都能装，机器都在 NAT 后面也能互相找到；管理员凭主钥匙签的**通行证**，直接进任何一台的 shell、传文件、接它本机的端口。

它和别的东西的区别：

- **像 SSH 一样用，但不用开端口、不用跳板机。** `custhub sh A-2` 就进去了，不管 A-2 在哪个内网后面。
- **像 Tailscale 一样组网，但没有协调服务器。** 身份是每台机器的公钥，成员名单由主钥匙签名、在机器之间互传；找人、中转、打洞都由网里的机器互相帮忙，没有中心。
- **默认什么都不让做。** 名单里的成员之间，没有有效通行证也开不了 shell、传不了文件。通行证写明能进哪几台、能做什么、到什么时候。
- **一个静态程序**，C99，几百 KB，没有运行时依赖；密码学只用 [Monocypher](https://monocypher.org)。自己从 GitHub Release 升级，连不上网就自动回滚。

## 三分钟上手

**1. 机器接入**（在要被管的机器上跑一行）

```sh
curl -fsSL https://github.com/<owner>/<repo>/releases/latest/download/custhub3-join.sh | sh          # Linux / OpenWrt / macOS
```

```powershell
irm https://github.com/<owner>/<repo>/releases/latest/download/custhub3-join.ps1 | iex                # Windows 10 / 11, 管理员 PowerShell
```

装好后屏幕上显示**接入码**（形如 `R44-CQP`），告诉管理员。

**2. 管理员批准、签通行证**

```sh
custhub key unlock                                   # 输入 12 个词, 主钥匙进 ssh-agent(默认永久, 直到上锁或重启; unlock 8 = 限 8 小时)
custhub key approve R44-CQP                          # 批准, 自动编号 A-1、A-2 …
custhub key pass --to A-2 --hours 2                  # 给别人签 / 给自己签范围更小的(可选)
```

主钥匙解锁着的时候，本机连别的机器如果没有合适的通行证（过期、不含这台、不含这项服务），守护会当场给本机签一张（进全部机器、全部服务、2 小时）再连，过期了下次连接再签。所以对管理员自己来说，**解锁 = 能用**；上锁后不再自动签。

**3. 用起来**

```sh
custhub                                              # 终端界面: 机器列表, 选中回车开 shell
custhub sh A-2                                       # 进 A-2 的终端
custhub send ./a.zip A-2 /tmp/                       # 传文件过去
```

## 日常用法

### 看全局

```sh
custhub                                              # 终端界面(见下)
custhub ls                                           # 网里有谁、通不通
custhub inventory [--json]                           # 所有机器: 系统、机型、版本、能力、本机到它怎么连(读位置记录, 不连机器)
```

### 外号（公司电脑、盒子、日本机……）

```sh
custhub alias A-8 公司电脑 办公室                    # 给 A-8 起外号(一台最多 8 个)
custhub alias                                        # 列出: 哪台叫什么、谁加的(人 / AI)、哪天
custhub alias del 办公室                             # 删(del A-8 办公室 = 只删这台的)
custhub sh 公司电脑                                  # 填机器名的地方都认外号: sh / exec / send / forward / ping / wait / key …
```

外号只存在本机（节点目录下的 `aliases`），不签名、不广播：它只是称呼，认机器靠的还是公钥，别的机器也没法给自己起个"公司电脑"骗过来。名字优先于外号；一个外号挂在几台上时不猜，报出是哪几台、让写机器名；用外号动手前先打出 `(公司电脑 = A-8)`。AI 起的记成 AI 加的（环境变量 `CUSTHUB_BY=ai`，Claude Code 里自动），界面里按 `e` 改，人和 AI 看到的是同一份。

### 进机器、跑命令

```sh
custhub sh A-2                                       # 交互终端
custhub sh A-2 -- ipconfig                           # 跑一条命令, 退出码原样带回
custhub exec @online -- uptime                       # 多台并行跑; 目标: A-2 / A-2,A-7 / @all @online @win @win7 @linux @android @mac
custhub connect A-2 3389                             # 标准输入输出接到对方本机端口
ssh -o ProxyCommand="custhub connect %h 22" A-2      # 对方有 sshd 时, 22 当普通端口用
```

`exec` 走 shell 服务（要 sh 通行证），可加 `--json`、`--timeout 秒`。输出去掉终端控制码；输出和退出码都一样的机器合成一组显示。全部退出码为 0 才返回 0。Windows 上命令交给 `cmd.exe /c`，代码页已切成 UTF-8。

### 服务转发（把别的机器上的端口搬到本机）

```sh
custhub expose 8080                                  # 在服务端: 开放本机 8080
custhub expose 192.168.1.10:80                       # 或开放本机局域网里的一台设备(路由器后面的 NAS 之类, 只认 IPv4 地址)
custhub forward 18080 A-15 8080                      # 在访客端: 连 A-15 的地址:18080 = 连 A-15 的 8080(常驻, 重启照旧)
custhub forward ip                                   # 各台机器的地址(127.a.b.1 + fd…::1, 每台机器上都一样)
custhub forward 127.0.0.1:18080 A-15 8080            # 本地写 IP:端口 = 听指定地址
custhub forward 18081 A-15 192.168.1.10:80           # A-15 局域网里的设备: 听 A-15 给它的号 127.a.b.N + fd…::N
custhub forward 18082 A-15 8080 --lan                # --lan: 听所有地址(0.0.0.0 和 ::), 本机局域网里的别的设备也能用
custhub forward                                      # 列出: 监听状态、连过几次、最近一次的结果(拒绝会写原因)
custhub forward del 18080 / del A-15 / custhub expose del 8080  # 收回(TCP 已经连着的不断)
custhub forward 5000 A-15 5000 --udp                 # UDP(--both: TCP、UDP 都转); 端口可写列表 / 区间: 47998-48000,48010
custhub expose sunshine && custhub forward sunshine A-8 --lan   # 串流整套(Moonlight 连 A-8 的 Sunshine): TCP 47984,47989,48010 + UDP 47998-48000,48002,48010
```

**每台机器一组地址（双栈，不分主次）**：`forward` 默认同时听两个地址，IPv4 `127.a.b.1` 和 IPv6 `fdXX:XXXX:XXXX:XXXX::1`，都是那台机器专属的，每台客户端算出来都一样（`custhub forward ip` 查）。所以同一个端口可以同时转给好几台（A-8 和 A-10 都开 Sunshine 的 47989 也不冲突），串流软件这类只认 IP 的填这个地址就行。
- 号段：每台机器一段，IPv4 `127.a.b.0/24`（起点由公钥算，被名单里排在前面的机器占了就往后挪）、IPv6 一个 `/64`（直接由公钥算）。`.1` / `::1` 是机器自己。
- 局域网设备：那台机器 `expose` 一个局域网设备时给它发号（2、3…，记在它 conf 的 `lanid` 行，发了不变、删了不回收），访客开转发时问它要（凭这个设备的 port 通行证，对方要在线），听 `127.a.b.N` 和 `…::N`（两边写成同样的数字）。
- 回环网卡：不装虚拟网卡，只在系统自带的回环网卡上加地址。Linux、Windows 的 `127.x` 本来就能用，IPv6 地址由守护自己加（root / 系统账号；每次开机重加）；macOS 两样都要加别名：开转发时在终端问一次本机密码，之后开机自动加（`/Library/LaunchDaemons/com.custhub.lo.<地址>.plist`）。哪个地址开不了，列表里写原因（`custhub forward ip` 补）。
- 本地写 `IP:端口` 只听指定的那个地址（如 `127.0.0.1:8080`、`[::1]:8080`）；`--lan` 听所有地址（`0.0.0.0` 和 `::`），给手机等别的设备用，这时同一端口只能转给一台。

流量自动走最好的路：IPv6 直连、打洞、UDP，都不行就经可达节点中转（端到端加密，中转看不到内容）。每条连接都带访客的通行证，服务是 `port:<端口>` 或 `port:<局域网IP:端口>`（`port:*` 都行；同一个端口 TCP、UDP 用同一张证、同一条 expose），没有就被拒。开放和转发都写进 conf（`allow`、`forward` 行）。

UDP：本地每个客户端（源 IP:端口）一个会话，一个数据报原样送到对方（不拆不合；隧道自己分段重组，大包不受路径 MTU 限制，最大 65400 字节，更大的丢掉）。不排队：隧道跟不上就丢包并计数（实时流宁丢不迟），`custhub forward` 列表里看会话数和丢包数。每条转发最多 16 个客户端，空闲 60 秒两头回收。隧道本身是可靠传输（TCP / KCP），线路丢包时表现为延迟抖动而不是丢包。对方要 0.3.68 以上（功能 `udpfwd`），旧版本列表里会写明“对方版本不支持 UDP 转发”。

### 传文件

```sh
custhub send 本机文件 A-2 对方路径                   # 对方路径是已有目录或以 / \ 结尾, 就放进去、用原文件名
custhub pull 本机路径 A-2 对方文件                   # 本机路径是目录就放进去
```

本机路径永远在前，对方在后。通行证里有 `file` 或 `sh` 都行。支持中文和空格路径。传完按 BLAKE2b 核对整个文件，对不上就丢弃。传到一半断了会在同一次调用里自动重连、按对方已收到的部分接着传（连续 6 次一点进度都没有才放弃，`--json` 里 `reconnects` 是重连次数）；放弃后再执行同一条命令也会接着传（没收完的部分存为 `目标.<哈希前 8 位>.custhub-part`）。一次传一个文件。

### 看状况、测速、排查

```sh
custhub ping A-2                                     # 到它的各条直连(TCP IPv4 / IPv6、UDP)和延迟, 标出正在走的那条
custhub netcheck [A-2] [--json]                      # 网络状况: 地址、TCP / UDP 入站、UPnP、IPv6、打洞、NAT 类型、各直连延迟
custhub bench A-2 [秒] [--via-relay]                 # 上传、下载速度(走平常的加密流; 要 sh 通行证; 没有直连默认不测)
custhub log [A-2] [--grep 关键字] [--lines N]        # 日志; 不给名字是本机
```

看别的机器的 `netcheck`、`log` 是只读的，通行证里有 `info` 或 `sh` 都行。`bench` 只在有直连时测：经别的机器中转测出来的是中转那台的带宽，还会占它的上行（它可能是客户的机器），一定要测加 `--via-relay`。

**访问日志**：每台机器的日志里，每条放进来的连接记一行 `访问 开始`（谁、开什么、直连还是经谁中转）、一行 `访问 结束`（多少秒、收发多少字节），被拒的记 `访问 拒绝`（原因）。`custhub log A-2 --grep 访问` 就是谁什么时候用了 A-2 的什么。日志超过 1MB 换到 `.1`（只留一份旧的），守护不重启也照换。

`ping`、`netcheck`、`bench`、`send`、`pull`、`inventory`、`exec` 都能加 `--json`。

### 等待、事件、告警

```sh
custhub wait A-2 version 0.3.49 [--timeout 秒]       # 等到条件成立: online offline reachable direct version; 超时返回 4
custhub watch [--json] [--notify]                    # 持续看事件: 上线、离线、版本、能力、直连
custhub alerts on | off | status                     # 这台电脑、当前用户: 登录时自动在后台 watch --notify
```

告警只提醒三件事：离线满 10 分钟、版本落后网里最新的满 30 分钟、能力变差。谁管机器谁开。登录自启动用系统自带的方式（Mac 登录项、Windows 登录时的计划任务、Linux 桌面自启动），通知也是（Mac 通知中心、Windows 10/11 系统通知、Linux notify-send；Win7 没有系统通知）。终端界面的提示行也显示告警。

### 终端界面

直接敲 `custhub`：机器列表（在线没有、版本、能力、直连还是经哪台转、TCP / UDP），选中按 Enter 开 shell，`v` 看本机通行证，`i` 装别人发来的通行证，`e` 改选中这台的外号，`f` 看本机的转发、开放和各台的转发地址（选中一台时详情里也有它的外号和地址）。按 `u` 解锁主钥匙后多出管理功能：`a` 批准待接入的机器、`s` 签通行证、`n` 新机器的一行接入命令、`d` 移出名单、`l` 上锁。

### 给 AI 用

说明书在 `skills/custhub/SKILL.md`（Claude Code 的 skill 格式，其他 AI 也能当说明书读）：先 `inventory --json` 看全局，用 `exec` 而不是往终端里灌按键，被拒时请人签通行证。

## 接入的细节

**从网里的机器装（Win7 也行）**：管理员跑 `custhub line`（或界面里按 `n`）得到一行命令，地址是网里一台**局域网内外都连得到**的机器。每台可达机器定期用自己的对外地址给自己下一次接入脚本（回环自测，`custhub netcheck` 里看结果）：外面连得进来是别的机器测的，局域网里连得到靠这一下——路由器没开回流（hairpin）时，和它同一局域网的新机器连它的公网地址不通，它就不进接入命令。一台都没通过才退回只从外面测通的，第一行写明同一局域网的用不了：

```
powershell -c "start powershell -verb runas -args '-NoExit -c iex(New-Object Net.WebClient).DownloadString(''http://IP:8444/ps1'')'"; curl -fsSL http://IP:8444/sh|sh
```

Windows 在 Win+R / cmd / PowerShell 里粘贴（弹 UAC），Mac / Linux 在终端里粘贴。每台机器都缓存最新版的全部发布物（各平台程序、接入脚本、源码，清单由主钥匙签名），在监听端口上用只读 HTTP 照 GitHub Release 的路径发出去，所以连不了 GitHub HTTPS 的机器也能装。注意普通 HTTP 不防半路调包：接入脚本会按清单核对程序的 sha512，但脚本本身没有校验。

**装了什么**：接入脚本下载本平台程序（GitHub 连不上时走镜像），按发布清单核对 sha512，装进系统目录、注册成系统服务，向网里报到。`custhub` 命令加进 PATH（Linux / macOS `/usr/local/bin`，OpenWrt `/usr/bin`，用户模式 `~/.local/bin`，Windows 把安装目录加进系统 PATH）。

**本机谁能用**：跑接入的账号（用 sudo 时是 sudo 之前的账号）加进本机的 `custhub` 用户组，重新登录后不用 sudo 就能 `sh / connect / ls / pass`。别的账号用 `sudo custhub user add <账号>` 加（`user del` 移出，`user ls` 列出）。组里的账号碰不到节点钥匙，但能用本机的通行证进别的机器，只加可信的人。`join`、`remove`、`user`、`key` 要 root，不是 root 时自动换成 sudo（Windows 上提示用管理员终端）。

**安卓**：在 `adb shell` 里跑接入命令（不要 root，装在 `/data/local/tmp/custhub`，以 adb 身份运行，默认 `relay off`、`upnp off`）。拿得到 root 且有 `/data/adb/service.d`（Magisk 等）就自动放一个开机脚本，开机起、挂了拉起；没有 root 的会说明重启后不会自己回来。老版本装的，升级后守护自己补上。

**卸载**：`custhub remove`（服务、PATH、安装目录一起撤）。

## 管理员

管理员自己的电脑用**用户模式**装（装在 `~/.custhub`，用自己账号的登录项跑，不要 root）：

```sh
custhub join --user --github <owner>/<repo>
```

```sh
custhub key unlock | lock | status
custhub key pending                                  # 待批准的机器, 带接入码
custhub key approve R44-CQP [名字]                   # 批准; 不给名字就自动编号(对方机器名记进备注)
custhub key rename A-3 office-pc                     # 改名(编号不会再分给别人)
custhub key remove office-pc                         # 移出名单
custhub key pass --to A-2,A-7 [--for 人] [--svc "sh file port:3389 info"] [--hours 2]
custhub key pass --to A-2 --for li --cmd "systemctl restart cups"     # 限定命令: 进 shell 只能跑这一条
custhub key pass --to A-2 --for li --svc drop --path /srv/inbox      # 投递箱: 只能往这个目录放新文件
custhub line                                         # 新机器的一行接入命令
```

**给工程师开权限**：

1. 工程师电脑照常接入（自己的 Mac 建议用户模式：`curl … | CUSTHUB_JOIN_ARGS=--user sh`），把接入码给管理员。
2. 管理员：`custhub key approve <接入码> zhang`，再 `custhub key pass --for zhang --to web1,web2 --hours 8`，把得到的 `zhang.pass` 发给工程师。
3. 工程师：`custhub pass zhang.pass`，然后 `custhub sh web1`。`custhub pass` 不带参数列出本机的通行证和剩余时间。

通行证里的服务：`sh`（终端、跑命令、测速）、`file`（传文件）、`info`（只读看网络状况和日志）、`port:N`（接本机端口）。`sh` 包含 `file` 和 `info`。默认 2 小时，时长不设上限（`--hours 0` = 永久）。

**收窄**（给不需要全权的人）：

- `cmd`（`--cmd "命令"`）：进 shell 只能跑通行证里这一条，对方要什么命令、要交互都一样，像 OpenSSH 的 ForceCommand。不含传文件、看日志、测速。
- `file` + `--path 目录`：传文件只能在这个目录里（符号链接、`..` 解开后还要在里面）；相对路径按这个目录算，拿证的人不用知道它在对方机器上的绝对位置。
- `drop` + `--path 目录`：投递箱，只能往目录里放新文件，不能取、不能覆盖。客户要把文件交给你，就给客户的机器签一张 `drop`。

收窄的通行证里多了 `cmd` / `dir` 行，老版本不认、整张拒，所以不会在老机器上变成全权。签的时候 svc 里同时有 `sh` 会提示：能进 shell 就能碰全盘，限定目录只是摆设。

### 第一次建网

1. `custhub key unlock`：还没有节点时会打印由口令推出的主公钥。
2. 每台准备当种子的机器（有公网地址的服务器）上 `custhub keygen /opt/custhub/node`，管理电脑上 `custhub keygen ~/.custhub/node`，记下公钥。
3. 写第一份名单正文，签名，出种子：
   ```
   custhub-mesh-trust 1
   node  seed1 <公钥> <公网地址>:8444
   node  admin <公钥>
   --end--
   ```
   ```sh
   custhub key sign-trust 正文 --master "ssh-ed25519 AAAA…" --out trust
   custhub key seed --trust trust --master "ssh-ed25519 AAAA…" --github <owner>/<repo> --out custhub3.seed
   ```
4. 发版（见「开发」），然后种子机器、管理电脑照常接入。种子机器要在防火墙 / 安全组放行 TCP 和 UDP 8444。

名单里的地址只在第一次建网时用（老写法 `relay <名字> <公钥> <地址>` 照样认）。之后名单只管谁是成员，每次改名单都会顺手去掉这些地址。

## 原理

### 找人：可达、地址簿、种子

- **可达**由各台机器自己判断：回连自检通过，再过观察期（默认 5 分钟，期间每分钟回连测一次，中途不通就从头算），就在**位置记录**里声明。能用 UPnP 时自动在路由器上开端口；同一局域网里多台都要用 8444 时自动顺延，不会撞。
- **地址簿**（节点目录下的 `peers`）：每台把见过的可达地址记下来，重启后靠它找人。上次就可达的机器重启后免观察期；观察期中重启（比如升级），已观察的时长接着算（`obs`）。
- **种子**：发出去的种子附上地址簿里的可达地址（`hint` 行），新机器接入后记进自己的地址簿。地址错了不要紧，握手时核对公钥。一台机器谁都连不上超过 1 分钟时，自己去发布源取最新的 `custhub3.seed`。
- 「可达」只用在一件事上：新机器第一次接触网时找得到它。别的协助（中转、查映射、接待报到、接待访客）每个节点都能做。

### 直连：局域网、打洞、UDP、双栈

能直连就直连，连不上才经别的机器中转。规则对所有机器一样，没有特例。

- **局域网直连**：监听所有地址的机器把自己各个局域网 IPv4 地址写进位置记录（`端点=`），别的机器把它和公网地址一起轮流试，通了就留下。同一局域网的机器自然走局域网。只有局域网端点、对方又不可达时，重试间隔放长到 1 分钟。
- **TCP 打洞**：两台都连不进来时，各自用固定的打洞端口（监听端口 + 10）去问两台不同的成员「我在公网上是什么地址」（STUN，`/whoami`），两次一样才写进位置记录（`打洞=`），不一样就是对称型 NAT，不报。双方都有打洞端点时，在同一个时间窗里（每 15 秒的前 6 秒）每秒互拨，握手包交错时两边 NAT 都开了口，合成一条 TCP。公钥小的一方当 Noise 发起方。
- **NAT 类型**：开着监听的用固定端口「监听端口 + 2」（本机防火墙自动放行，否则会被自己的防火墙挡成「端口受限」），不监听的另开一个临时端口（都和 UDP 链路那个分开，那个跟所有成员都打过招呼），问两台公网 IP 不同的可达节点自己的映射，不一样就是对称型；一样再请人往这个映射发带暗号的包测「谁发的进得来」：一台从没联系过的机器发进来了 = 全锥，只有问过的可达节点换个端口发进得来 = 地址受限锥，都进不来 = 端口受限锥。对称型再测端口分配规律：一口气开 5 个临时端口按顺序问同一台可达节点，看 NAT 依次分的公网端口是保留本地端口、顺序（步长固定，能预测）、大致顺序（有别的连接插队）还是随机（报样本落在的端口段）；两台可达节点看到的出口 IP 都不一样时提示「疑似走了代理或多条线路分流」。只在真收到包时往「更开放」判，没测到全锥 10 分钟后再测，测到了 30 分钟复查，网络变了马上重测。结果写进位置记录（`|n=`），`netcheck` 说人话，`inventory` 的能力栏跟在后面，比如 `IPv6(全锥)`。
- **映射公网（全锥自动当公网）**：判为全锥、又没有固定公网 IPv4 的节点（比如电信 CGNAT 后面的路由器），从打洞端口（监听端口 + 10）挂一条到可达节点的长连接，让运营商 NAT 一直记着这个映射；同一端口同时监听（端口复用，本机防火墙自动放行）。每分钟经这条链路问一次「你看我是什么地址」= 当前入口；入口新出现或变了，马上请一台直连着的成员按这个地址拨回来（Noise 握手证明连到的是本机），通了就在位置记录里报成可达地址，带 `|m=1`（映射，会变），沿链路几秒传遍全网，别人照常拨它直连，它也能替别人中转。重拨 / 换 IP：保映射的链路断了马上换一台重拨，问到新入口、验证、重发；入口超过 150 秒没确认、验证不通、不再是全锥，就马上不报。能力栏区分固定和映射：`公网` / `公网(映射)`、`双栈` / `双栈(映射)`；`netcheck` 有「映射入口」一行（当前入口、几秒前确认、几分钟前回连验证过）。替代 NATMap。
- **DHT 兜底（赋能不依赖）**：有入口（固定公网 / 映射公网 / IPv6 可达）的节点把入口签名后放进 BitTorrent 主线 DHT（BEP44 可变记录：键就是节点的 ed25519 公钥，salt `custhub`，值 `custhub1 v4=… m=… v6=… t=…`）。入口变了马上发（seq = 当前秒），没变 45 分钟续一次（DHT 里约 2 小时过期），入口没了发一条空的盖掉旧的。本机孤立（一分钟没有任何链路）时轮流从 DHT 查名单里成员的入口，签名用名单里的公钥验、超过 3 小时的不用，查到就记进地址簿去拨。只做客户端（查询带 `ro=1`），引导节点是 BT 社区的公共路由节点（域名被污染时用内置 IP），回过话的节点存进 `<目录>/dht.nodes` 下次直接用；SHA1 / bencode 自己写，不引库。custhub 只是搬运和缓存，网络里的位置记录照旧是主路。`custhub dht` 看发布状态，`custhub dht get <名字>` 直接从 DHT 查，`custhub dht selftest` 用临时钥匙放一条再取回来看通不通。
- **DNS TXT 兜底（赋能不依赖）**：孤立时去 GitHub 取种子、查 DHT 之外，再查一个自己域名的 TXT。管理员把几台**固定公网 IP** 的节点放进去，每台一条 `custhub1 <节点公钥> <IPv4:端口>`（`custhub dns` 打印建议的记录；映射入口会变，不放）。记录不签名：它只是候选地址，拨过去握手时核对公钥，假的连不上。域名由种子的 `dns` 行带下去（`custhub key seed --dns <域名>`，或在可达节点的 conf 里加 `dnsseed <域名>`，网内发的种子就带上），接入时写进 conf 的 `dnsseed`。DNS 报文自己拼、走 UDP，不引库；解析器用系统的（`/etc/resolv.conf`、Windows 网卡设置），conf `dns_server IP[:端口]` 可指定。孤立时每 2 分钟查一次，连上了就不查。
- **UDP 链路（热备）**：每台在 TCP 监听的同一个端口号上开 UDP，和每个在线成员都挂一条 UDP 链路，里面跑 KCP（`vendor/ikcp.c`，流模式，MTU 1200）上的同一套 Noise 握手和帧。地址轮流试局域网端点、可达地址、UDP 打洞端点。平时流量走 TCP，TCP 断了新流量马上落到 UDP，不用重新拨号。UPnP 同时映射 UDP，并请一台不在同一局域网的成员发带暗号的包验证，收到了才报「UDP 入站开着」，每 10 分钟复查。
- **双栈热备**：本机有公网 IPv6 时同时监听 IPv4 和 IPv6，两种地址分开做自检、分开算可达。对方两种都通时两条链路都挂着，新流量优先走 IPv6，断了马上落到 IPv4。声明的是网卡上的固定 IPv6 地址，不用临时地址。Windows 启动时在防火墙里放行自己。conf 可用 `listen6` / `announce6` 指定。
- **经 HTTP 代理外连**：有的机器只能经代理上网（公司网、只放行代理的防火墙）。conf 里有 `proxy 主机:端口` 时，到某台成员的直拨连续失败 2 次，就改经代理拨（HTTP `CONNECT`），之后直拨和代理轮流试，网络好了会回到直拨。代理只是一条管道，里面照样是端到端的 Noise，代理看不到内容。经代理的链路看不出本机真实出口，不拿来查映射、判 NAT、打洞。只支持不解开 TLS 的普通 HTTP 代理（Clash / mihomo 的 HTTP 入口、Squid、大多数公司代理）；会解开 TLS 检查内容的代理不支持（那要自带 TLS，违背"密码学只用 Monocypher"）。`custhub join` 时自动探测装的人在用的代理（`HTTPS_PROXY` / `HTTP_PROXY`；Windows 再看当前用户的系统代理）写进 conf 并提示；`--proxy 主机:端口` 指定，`--proxy off` 不用。注意 `sudo` 默认会清掉代理环境变量，这时用 `--proxy`。
- **中转**：没有直连时，对方直连着的成员里本机也直连着谁，就挑延迟最低的那台经它转，它可不可达都行。转发的流里再套一层端到端加密，转发的机器只看得到谁连谁。

### 选路、速度、自修

- **按延迟选路**：每条直连都用带时间戳的心跳测来回延迟（有流量时每 5 秒测一次）。新连接挑最近 30 秒里最低延迟的那条，偏好 IPv6 > IPv4 > UDP：IPv4 要比 IPv6 快 20ms 以上才换，UDP 要比 TCP 快 5ms 以上才换。
- **窗口自动调整**：每条流起步给对方 256KB 在途额度，收方消费得过来就翻倍，最多 8MB，所有流合计最多多给 64MB。来回 50ms 的线路从约 5 MB/s 提到约 50 MB/s。
- **网络变化马上重连**：每 2 秒看一次本机地址，一变就重查映射、UPnP、回连测试，重新拨号、重新挂 UDP；各条链路立刻发心跳，3 秒内没回音的关掉。
- **UPnP 自修**：路由器说映射着、回连却不通时（比如路由器防火墙重载清掉了转发规则），删掉映射重新申请，最多 5 分钟一次。

### 升级与兼容

- **自升级**：每台机器自己从 GitHub Release 拉签名的发布清单；网里已有新版的机器就先从网里取，取不到再去 GitHub。每台缓存最新发布物，并留一份本机上次运行的程序。换上后试用，连不上网络就自动回滚。
- **版本号**：从 37 起是一个数（`v37`、`v38`……，每次发版 +1）；之前是三段式（0.3.70）。旧版按三段比，把 37 当 37.0.0，所以照样认得它新、会升上来。
- **功能协商**：每台在位置记录里报自己支持哪些功能（`|f=`，`inventory --json` 的 `features`）。用某个功能前先看对方有没有，没有就当场说「对方还不支持」，不按版本号猜，新旧版本混跑也不会误判。

## 安全模型

- **链路**：TCP / KCP 上跑 Noise IK（X25519 / ChaCha20-Poly1305 / BLAKE2b），只收名单里的公钥。经别的机器转发的流再套一层端到端 Noise。
- **签名**：名单、发布清单、通行证、种子都用主钥匙签，格式同 `ssh-keygen -Y sign`（ssh-keygen 也能验）。
- **通行证**：绑定持有人的节点公钥，写明能进哪些机器、能用哪些服务、有效期，对方自己验，不问任何中心。名单外的机器持证也能挂进网里当访客，只能连通行证里写的机器。
- **主钥匙**：12 个词 → scrypt(N=2^17, r=8, p=1) → ed25519；私钥不落盘，只在 ssh-agent 里。没有特权机器：批准、签证、发版都只认主钥匙。
- **本机**：节点钥匙、通行证、日志只给 root / 管理员。`custhub` 组只能读 conf 和控制口令牌（POSIX：节点目录 0710、这两个文件 0640 root:custhub；Windows：本地组 custhub 只对这两个文件可读）。本机控制口要出示每次启动随机生成的令牌。

## 平台

| | 服务 | shell |
|---|---|---|
| Linux（x86_64 / arm64 / armv5 / mips / mipsel，静态 musl） | systemd | 伪终端 |
| OpenWrt | procd | 伪终端 |
| macOS（arm64 / x86_64） | launchd | 伪终端 |
| Windows 10 1809 及以上（x64 / x86） | 计划任务（SYSTEM） | 交互用 ConPTY，跑命令用管道 |
| Windows 7 / 8 / 8.1（x64 / x86，补丁模块 `plat_win7.c`，链 msvcrt） | 计划任务（SYSTEM） | 管道 + 守护这边做行编辑回显（没有 ConPTY）；没有终端界面 |

## 开发

```sh
./build.sh                                           # 本机编一份 ./mesh(就是 custhub, 测试用)
./build.sh release                                   # 交叉编译全部发布目标(要 zig) → dist/out/
./linux-test.sh [套名 …]                             # Debian 容器里并行跑全部 POSIX 验收(约 2.5 分钟; JOBS=并行数)
dist/ship.sh "说明"                                  # 发版: 提交干净、全套验收全过 → 同步公开仓库 → release.sh
dist/release.sh <owner>/<repo> [--dry]               # 只发版: 编、签发布清单和种子(主钥匙要已解锁)、gh release create
```

### AXIS UDP 试验

用 AXIS 源码工作树构建试验版：

```sh
AXIS_ROOT=/path/to/axis OUT=mesh-axis ./build.sh
```

两端使用试验版，保持原有成员名单和端口通行证。服务端用 `custhub expose 49000` 开放端口，客户端用 `custhub forward 127.0.0.1:49000 对方机器 49000 --axis-udp` 开转发。转发列表会显示 `UDP (AXIS)`、连接结果和丢包数。

显式试验模式每个 UDP 数据报最多 1199 字节，超出时计入丢包。

启用了 AXIS 的双方会在新建普通 UDP 转发会话时自动协商 AXIS。原有转发配置、地址、端口和 UDP 报文大小上限继续使用。旧端和未能完成 AXIS 握手的普通转发走兼容 UDP。直连和中转沿用 CustHub 的链路，旧版中转也可转发。成员身份和端口通行证仍由 CustHub 核验。

本机回归可执行 `python3 axis-udp-test.py ./mesh-axis /path/to/stock-custhub`。脚本启动隔离节点、用临时密钥和回环 UDP 服务验证转发。

### ARM64 灰度包

在 ARM64 Mac 上用 Zig 打包，命令只在指定目录写两个程序和签名清单。SSH agent 需要加载该灰度网主公钥对应的签名钥匙。

```sh
dist/axis-pilot.sh /path/to/axis /path/to/new-pilot-directory 39 "pilot-a pilot-b" pilot-master.pub
```

用隔离灰度网和独立发布地址分发。灰度清单限定允许安装的节点，名单外成员仍可能缓存它。升级会重启守护进程，应在空闲时逐台升级。先检查普通转发，再另开端口试 AXIS。

本机签名升级回归可用 `python3 axis-release-test.py prepare <临时目录> <旧版程序>` 生成测试主钥匙和节点。用这把临时钥匙签发只给 `x y` 的包，再执行 `python3 axis-release-test.py run <临时目录> <签名包目录> <旧版程序>`。执行环境需要 CustHub 支持的下载工具。

需要手动退回时，在节点目录的 `upgrade.bad` 中记录试验版本及次数 `2`，然后在停止服务的状态下换回程序旁的 `.old` 并启动。这个记录能拦住缓存清单再次触发安装。再次升级前另存一份需要长期保留的旧程序。

### AXIS 切换版

`AXIS_ROOT=/path/to/axis ./build.sh release` 生成全部发布平台的程序。使用发布包附的源码重建时，可在解压目录执行 `AXIS_ROOT="$PWD/axis" ./build.sh release`。签发已经验收的包可执行 `AXIS_ROOT=/path/to/axis dist/release.sh <owner>/<repo> --built <产物目录> --dry`。放量期间沿用同一批程序和摘要，按已连接设备的验收结果更新签名清单，扩到全网时去掉 `only` 限制。

### 测试

| 测试 | 内容 |
|---|---|
| `purity.sh` | 核心文件里没有条件编译、只用 C99 标准头文件（系统差异只在平台模块） |
| `pass-test.sh` | 通行证：验与签 |
| `test.sh` | 两台可达节点 + NAT 后节点 + 访客：连通、大流量、转发方读不到内容、换节点、换地址、兜底、拒绝 |
| `role-test.sh` | 可达自检、观察期、报到 / 批准 |
| `lan-test.sh` | 局域网直连：不可达的两台靠各自报的局域网端点连上 |
| `punch-test.sh` | TCP 打洞：查映射、端点随位置记录传开、两台不可达的同时拨直连（iptables 丢 RST 模拟 NAT） |
| `udp-test.sh` | UDP 链路：查映射、打洞、KCP 上跑握手和帧；丢 20% 的包 1MB 原样到达 |
| `v6-test.sh` | 双栈：IPv4、IPv6 分开算可达；两条链路热备，优先 IPv6，断了马上走 IPv4 |
| `map-test.sh` | 网络命名空间模拟全锥路由器：判全锥 → 保映射 → 回连验证 → 公布（公网(映射)）→ 别人直连；模拟重拨换公网 IP 后跟上新入口、别人拿到新地址重新直连；不再是全锥就撤 |
| `dht-test.sh` | Python 假 DHT 节点：可达节点发布入口、名单里只有旧地址的孤立节点从 DHT 查到新入口并连上、`dht get` 直接查、篡改过（签名对不上）的不认 |
| `dns-test.sh` | Python 假 DNS：名单里只有错地址的孤立节点查 TXT 找到对方并连上；乱写的、名单外的、本机自己的记录不要；连上后不再查 |
| `proxy-test.sh` | Python 假 HTTP 代理：直拨必被拒时经代理（CONNECT）挂上、能传文件；代理 403 说清楚；直拨通时代理一次不用 |
| `fwd-test.sh` | 服务转发：开放端口 / 局域网设备、本机端口转过去（含 1MB）、没开放 / 收回 / 没通行证被拒并写原因、重启后转发还在 |
| `nat-test.sh` | 网络命名空间搭模拟路由器：全锥 / 地址受限 / 端口受限 / 对称 / 没有 NAT 各判一遍，别的机器 `inventory` 看到的一样 |
| `net-test.sh` | 心跳测延迟、`ping` / `netcheck`、网络变化马上重连、高延迟下窗口自动调整 |
| `decentral-test.sh` | 去中心化：唯一的可达节点关掉后经不可达节点中转；新机器向不可达节点报到 |
| `file-test.sh` | 传文件：send / pull、放进目录、中文和空格路径、断了续传、中途掐断链路自动重连（一次调用传完、不两边一起写、有上限、旧对端不重连）、内容核对、权限 |
| `exec-test.sh` | inventory、exec 多台并行、合并相同输出、退出码、`--json`、超时、不在线、没权限 |
| `alerts-test.sh` | 告警：on 写好自启动并马上起来、status、off 去掉并停掉 |
| `sh-test.sh` | shell：命令、退出码、大输出、交互、窗口大小、Ctrl-C、收尾 |
| `upnp-test.sh` | UPnP 自动映射（假路由器） |
| `rel-test.sh` | 发布物：GitHub、网内取包、缓存、只读 HTTP、只留最新版、灰度、坏 sha512、回滚 |
| `join-test.sh` | 接入（演练模式，不碰系统）、用户模式、权限、控制口令牌、卸载 |
| `admin-test.sh` | 管理端：解锁（和参考实现对照）、批准、移除、种子、发布清单、第一次建网 |
| `group-test.sh` | 本机谁能用：custhub 组、`user add / del`（要 root，只在容器里跑） |
| `alias-test.sh` | 外号：起 / 列 / 删、人和 AI 分开记、填机器名的地方都认、挂在几台上不猜、不合法的拒绝、只存本机、重启还在 |
| `tui-test.sh` | 终端界面：伪终端里按键，列表、批准、签证、外号、转发地址 |
| `dist-test.sh [win主机 本机地址]` | 一行命令的引导脚本 |
| `win-test.sh` / `win-cross-test.sh` / `win-install-test.sh` / `posix-install-test.sh` | 实机：Windows 平台模块、跨机器、真装 → 升级 → 卸载 |

### 代码分层

| 层 | 文件 |
|---|---|
| 命令行、界面、控制口 | `main.c` `tui.c` `app.c` |
| 给人和 AI 的工具 | `alias.c`（外号）`exec.c`（多台跑命令）`file.c`（传文件）`bench.c`（测速）`info.c`（只读查看）`events.c`（事件、告警） |
| 服务（shell / 端口 / 取包） | `svc.c` `sh.c` `rel.c` |
| 通行证 | `pass.c` |
| 连通（链路、转发、找人、自检、打洞、NAT 类型、UDP、UPnP） | `link.c` `hop.c` `disc.c` `qual.c` `punch.c` `nat.c` `map.c` `dht.c` `dnsseed.c` `udp.c` `fwd.c` `upnp.c` |
| 身份（握手、签名、口令派生） | `noise.c` `sig.c` `sshsig.c` `kdf.c` `b64.c` |
| 部署 / 管理端 | `join.c` `key.c` |
| 公用 | `util.c` |
| 平台模块（编译时选一个） | `plat_posix.c` / `plat_win.c` + 版本模块 `plat_win10.c` 或 `plat_win7.c`，接口 `plat.h` |

## 许可证

GPL-3.0。`vendor/` 里的 Monocypher 是 CC0-1.0 / BSD-2-Clause 双许可（见 `vendor/LICENCE.md`）；KCP（`vendor/ikcp.c`，1.7 版）是 MIT 许可（见 `vendor/LICENSE-kcp`）。
