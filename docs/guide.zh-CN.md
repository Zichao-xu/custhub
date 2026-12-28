# custhub 使用手册

[返回首页](../README.zh-CN.md) · [English](guide.md)

## 日常用法

### 看全局

```sh
custhub                                              # 终端界面(见下)
custhub ls                                           # 网里有谁、通不通
custhub inventory [--json]                           # 所有机器: 系统、机型、版本、能力、本机到它怎么连(读位置记录, 不连机器)
```

`inventory --json` 的 `features` 来自设备签名的位置记录。看 `file.read`、`file.write`、`file.list`、`info.read`、`photos.read`、`photos.write`、`device.status`、`compute.hash` 可以知道设备支持哪些操作。支持不代表已经授权。用[限时通行证](#限时通行证)还要对方支持 `grants`。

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
custhub exec A-5,A-11 --script 检查.sh                 # 跑本机的脚本: 不用管引号, 对方不留文件; Windows 用 .ps1
custhub connect A-2 3389                             # 标准输入输出接到对方本机端口
ssh -o ProxyCommand="custhub connect %h 22" A-2      # 对方有 sshd 时, 22 当普通端口用
```

`exec` 走 shell 服务（要 sh 通行证），可加 `--json`、`--timeout 秒`。输出去掉终端控制码；输出和退出码都一样的机器合成一组显示。全部退出码为 0 才返回 0。超时或中途断开时，已经收到的输出照样显示。`--script` 最长 15000 字节，按脚本第一行的 `#!` 选解释器（没写就用 sh）；脚本和对方系统对不上时一台都不跑。Windows 上命令交给 `cmd.exe /c`，代码页已切成 UTF-8。

<a id="port-forwarding"></a>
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

### 限时通行证

让管理电脑在一小时内读写 `nas` 上已有的目录，先执行前两行。把后面的 `GRANT_ID` 换成签发时显示的授权号。`capabilities` 会向对方确认这张证能做什么、何时到期。

```sh
custhub key unlock
custhub key pass --to nas --path /srv/inbox --grant rw --hours 1
custhub capabilities nas GRANT_ID
custhub send note.txt nas note.txt --grant GRANT_ID --wait 60
custhub receipt nas GRANT_ID
custhub pull copy.txt nas note.txt --grant GRANT_ID
```

- 可选 `read`（只读）、`write`（只写）、`rw`（读写）、`once`（只能新增一个文件，不能下载或覆盖）。一张证只给一个调用方、只到一台设备，默认两小时，不能签永久证。给别的电脑签时加 `--for alex`，对方执行 `custhub pass alex.pass`。指定 `--grant` 后只用这一张证。
- `--wait` 填正整数秒，等待时保持命令运行。只有带 `--grant` 的 `send` 和 `pull` 在首次连接时遇到对方离线才会等。没权限会立即返回。传到一半断线仍按原规则续传。
- 写入时默认用授权号当任务号。`receipt` 返回 `DONE` 表示已送达，附字节数和 BLAKE2b-256 校验值。返回 `PENDING` 时按原任务号、内容和目标路径重试，已完成的任务会直接返回原回执。结果不明时，先到目标设备核实。
- 同一张可重复写入的证再传一份，给 `send` 加 `--task TASK_ID`，换一个新的 32 位小写十六进制任务号。用 `custhub receipt nas GRANT_ID TASK_ID` 查这次的回执。
- 管理员用 `custhub key revoke nas GRANT_ID` 撤销，等目标设备确认才算生效。对方离线就等它上线后重试。已送达的文件会保留。

### iPhone

[iPhone 应用](../ios/README.md)能独立入网。导入可信的 `custhub3.seed`，把接入码交给管理员核对，再由管理员执行 `custhub key approve CODE phone`。使用时保持应用在前台，切到后台会暂停。手机不提供终端和端口转发。

**先在手机上打开需要的开关，再签证。** 关闭共享就停止访问，重新开启或重启应用后要重新签证。传文件时把上例的目标和目录换成 `--to phone --path inbox`，对应“文件 → 我的 iPhone → CustHub → Transfers”。读和写各有一个开关。

```sh
custhub key pass --to phone --svc status --grant read
custhub device phone STATUS_ID
custhub key pass --to phone --svc compute --grant hash
custhub hash phone HASH_ID note.txt
```

每项服务用各自签出的授权号。`device` 查电量和存储空间。`hash` 要同时开启计算和文件读取，只接受 `inbox` 下的单个文件名。手机每轮最多读 64 KiB，只返回字节数和 BLAKE2b-256 校验值。计算和传文件合计最多同时处理 8 项，断开连接就取消计算。

相册用 `--svc photos --grant read` 只分享手机上选中的一张照片的副本，`--svc photos --grant write` 只能添加照片。导入结果不明时，先查相册再决定是否另开任务。

### 从浏览器投递一个文件

先[为访客搭好可信的 HTTPS 入口](../web/README.md)。访客通过可信渠道把页面显示的临时公钥发给管理员。管理员核对后把 `$BROWSER_PUBLIC` 换成这把公钥，选好目标设备和目录后签证。投到 iPhone 时先在手机上开启写入，签证时用 `--to phone --path inbox`。

```sh
custhub key pass --for "$BROWSER_PUBLIC" --to nas --svc drop --path /srv/inbox --grant once --hours 1 --out delivery.pass
```

把 `delivery.pass` 发给访客。访客导入后核对设备、目录和有效期，选一个文件发送。进度到 100% 后还要等目标设备回执。中断时在原页面重试同一个文件，刷新或关闭页面后需要重新签证。

### 网页设备控制台

管理员在[网页入口](../web/README.md#device-console)启动时加 `--console`。原来的首页仍用于一次投递。手机或电脑用浏览器打开同一站点的 `/console`，把此页的临时公钥交给管理员。每一项操作单独签发，按需选择下面的命令。

```sh
custhub key pass --for "$BROWSER_PUBLIC" --to nas --svc file --path /srv/shared --grant read --hours 1 --out files.pass
custhub key pass --for "$BROWSER_PUBLIC" --to nas --svc info --grant read --hours 1 --out info.pass
custhub key pass --for "$BROWSER_PUBLIC" --to phone --svc status --grant read --hours 1 --out phone.pass
```

在同一页导入多份通行证，按设备切换。每次打开一项权限，网页都会向那台设备核实。文件列表只列授权目录这一层的普通文件。选中文件后点“取回文件”，校验通过后再保存到本机。旧设备不支持列表时，可以直接输入文件名。需要双向传输时，管理员可将文件权限改为 `rw`，写入时会替换同名文件。诊断显示所选设备的网络信息、事件时间和类型。

iPhone 作为目标时要保持 App 在前台并开启相应权限。文件目录用 `inbox`，相册和校验按上节分别授权。移除通行证只会清除当前页面的记录。管理员执行 `custhub key revoke 设备名 授权号`，等目标确认后才算撤权。刷新、关页或结束会话都要重新申请。

命令行和 AI 可以用本机自己的授权执行以下操作。列表返回的 `data.next` 是下一页的游标，为 `null` 时已读完。目录变化后从第一页重新读取。

```sh
custhub files nas FILE_ID --json
custhub netcheck nas --grant INFO_ID --json
custhub log nas --grant INFO_ID --json
```

### 看状况、测速、排查

```sh
custhub ping A-2                                     # 到它的各条直连(TCP IPv4 / IPv6、UDP)和延迟, 标出正在走的那条
custhub netcheck [A-2] [--json]                      # 网络状况: 地址、TCP / UDP 入站、UPnP、IPv6、打洞、NAT 类型、各直连延迟
custhub bench A-2 [秒] [--via-relay]                 # 上传、下载速度(走平常的加密流; 要 sh 通行证; 没有直连默认不测)
custhub log [A-2] [--grep 关键字] [--lines N]        # 日志; 不给名字是本机
```

看别的机器的 `netcheck`、`log` 是只读的，通行证里有 `info` 或 `sh` 都行。`bench` 只在有直连时测：经别的机器中转测出来的是中转那台的带宽，还会占它的上行（它可能是客户的机器），一定要测加 `--via-relay`。

**访问日志**：每台机器的日志里，每条放进来的连接记一行 `access start`（谁、开什么、直连还是经谁中转）、一行 `access end`（多少秒、收发多少字节），被拒的记 `access denied`（原因）。`custhub log A-2 --grep access` 就是谁什么时候用了 A-2 的什么。日志超过 1MB 换到 `.1`（只留一份旧的），守护不重启也照换。

`ping`、`netcheck`、`bench`、`send`、`pull`、`inventory`、`exec` 都能加 `--json`。

### 等待、事件、告警

```sh
custhub wait A-2 version 0.3.49 [--timeout 秒]       # 等到条件成立: online offline reachable direct version; 超时返回 4
custhub watch [--json] [--notify]                    # 持续看事件: 上线、离线、版本、能力、直连
custhub alerts on | off | status                     # 这台电脑、当前用户: 登录时自动在后台 watch --notify
```

告警只提醒三件事：离线满 10 分钟、版本落后网里最新的满 30 分钟、能力变差。谁管机器谁开。登录自启动用系统自带的方式（Mac 登录项、Windows 登录时的计划任务、Linux 桌面自启动），通知也是（Mac 通知中心、Windows 10/11 系统通知、Linux notify-send；Win7 没有系统通知）。终端界面的提示行也显示告警。

### 终端界面

选中设备后，列表下方显示设备、连接和转发地址。按 `Tab` 展开接入码、公钥摘要和打洞地址，再按一次收起。窄窗口自动分行。

直接敲 `custhub`：机器列表（在线没有、版本、能力、直连还是经哪台转、TCP / UDP），选中按 Enter 开 shell，`v` 看本机通行证，`i` 装别人发来的通行证，`e` 改选中这台的外号，`f` 看本机的转发、开放和各台的转发地址（选中一台时详情里也有它的外号和地址）。按 `u` 解锁主钥匙后多出管理功能：`a` 批准待接入的机器、`s` 签通行证、`n` 新机器的一行接入命令、`d` 移出名单、`l` 上锁。

### 给 AI 用

**能在助手所在的环境运行 CustHub 时，优先用标准输入输出（stdio）。** 本机和自管云主机用同一种接法。先把运行工具的主机[作为普通成员入网](#接入的细节)，保持本机节点运行。用 `custhub pass --json` 找到分给这个助手的[限时通行证](#限时通行证)，将下面的程序路径和 `GRANT_ID` 换成实际值。每多开放一张证，追加一组 `--grant ID`。默认不开放任何设备。节点目录有变时加 `--dir DIR`。

```json
{"mcpServers":{"custhub":{"command":"/absolute/path/to/custhub","args":["mcp","--grant","GRANT_ID"]}}}
```

不需要网页、公网 MCP 端口或固定域名。助手指定设备名，现有节点负责验证成员身份、找地址、直连和选中继。换路沿用原调用节点、授权和任务号。目标设备逐次检查权限。MCP 不能执行任意命令、签发通行证或管理成员。一个 MCP 进程按顺序处理任务，慢设备会让同一进程的其他调用等待。

**同一主机上的 HTTP 客户端**如果能访问本机回环地址，可以使用 `http://127.0.0.1:8081/mcp`。仅供本机使用，容器或云平台里的 `127.0.0.1` 指向它自己。示例生成临时令牌，长期使用时应把它保存在只有运行者能读的目录中。

```sh
umask 077
token_file=$(mktemp)
openssl rand -hex 32 >"$token_file"
custhub mcp --grant GRANT_ID --http 8081 --token-file "$token_file"
```

在客户端的安全设置里填入文件中的令牌作为 `Authorization: Bearer …`，不要写进网址、对话或日志。每个助手单独配置授权和令牌，更新令牌后重启对应的 MCP 进程。只接受公网网址的平台见[可选的 HTTPS 接入](#云端自动切换入口)。

**已知目标时直接调用**。例如用 `list_files` 传入 `{"device":"nas"}`。不清楚范围才用 `list_devices` 查本机的授权和文件大小上限。多张证匹配或涉及相册时，明确传入 `grant`。需要单独向设备确认权限时再用 `check_access`。最终结果以操作返回的 `ok`、`code` 和回执为准。

- `get_file` 和 `send_file` 只接受单个文件名，内容用 `content_base64`。默认单文件 65,535 字节，等于一个协议消息的容量。按原始字节数用 `--max-bytes N` 调整，最大 32 MiB，沿用现有发送缓冲预算。相册读取要指定 `selected.jpg`。大文件可用命令行原有的流式传输。
- 上传前保存新的 32 位小写十六进制 `task`，一次投递可省略。用 `get_receipt` 查原任务，重试时保留任务号、文件名和内容。回执未确认时不要另开任务。
- `device_status`、`file_checksum`、`network_status`、`recent_events` 各按已有授权工作。[助手操作指南](../skills/custhub/SKILL.md)列出了结果判断和命令行用法。

#### 云端自动切换入口

**仅在助手只能访问远程网址时使用。** 客户端需要支持 Streamable HTTP 和自定义 Bearer 令牌。给上面的 HTTP 启动命令追加 `--origin https://tools.example.org`。这个助手的首次连接依赖该域名和证书，域名失效时同域名下的备用入口也可能无法访问。此配置只影响使用该网址的助手，其他成员可以独立运行。

在持有授权的节点上，让可信的 HTTPS 反向代理把 `https://tools.example.org/mcp` 转给 `http://127.0.0.1:8081/mcp`。保留 Host、Authorization 和请求中已有的 Origin。上游用 HTTP/1.1，附 Content-Length。终止 TLS 的代理和执行节点都能看到内容。没有内置 OAuth 登录。

助手只填一次 `https://tools.example.org/mcp`。示例中 `east` 和 `west` 是两台能接收公网连接的成员，`caller` 是该助手原本就有授权的节点。三个名字、域名、地址和端口都按实际部署替换。

1. 在 `caller` 运行上面的 MCP 命令。参考 [HAProxy 2.6 配置](mcp-origin.cfg)，在本机 `127.0.0.1:8443` 终止 TLS，转给 `127.0.0.1:8081`。把有效证书链和私钥保存在只有代理能读的 PEM 文件里。再执行 `custhub expose 8443`。不要开放明文 MCP 端口或控制端口。
2. 管理员在已解锁的管理电脑上分别签发端口通行证。示例两小时到期，按需要选择有效期并提前续签。把两份证分别交给对应入口。

   ```sh
   custhub key pass --for east --to caller --svc port:8443 --hours 2 --out east.pass
   custhub key pass --for west --to caller --svc port:8443 --hours 2 --out west.pass
   ```

3. 在每个入口分别安装自己的证，绑定该机器实际拥有的监听地址。确保防火墙及必要的公网端口映射允许到达该端口。下面使用文档示例地址。

   ```sh
   # east
   custhub pass east.pass
   custhub forward 192.0.2.11:443 caller 8443
   # west
   custhub pass west.pass
   custhub forward 192.0.2.12:443 caller 8443
   ```

**按云端能力选一种接入方式**

- **支持按地址检查的 DNS**。将同一域名的 A 或 AAAA 记录指向两个入口。在现有 DNS 服务里分别对每个地址做 HTTPS 健康检查，带上该域名的 SNI 和 Host，校验证书，要求 `GET /ready` 返回 200。失败时摘除对应记录，恢复时加回。检查不需要令牌。仅设置多条静态记录时，切换取决于客户端是否尝试下一个地址。缓存、TTL 和连接超时都会影响恢复时间。
- **已有高可用负载均衡**。如果云端只会连一个 IP，把[主备检查配置](mcp-ingress.cfg)放到已有的高可用四层负载均衡上，域名指向它的服务地址，后端直接填写两个入口的地址。它检查整条 HTTPS 路径，只透传 TCP。单独加一台必经代理会引入新单点。

**切换范围**。入口只转发 TLS 密文，不保存设备授权、TLS 私钥或助手令牌。进入 CustHub 后，原有签名位置记录、直连和中继选路负责找到 `caller` 和目标，普通中继不会自动变成公网入口。暂停一台入口后，用原网址查 `network_status` 或 `list_files` 验收。示例每秒检查一次，连续两次失败后摘除。实际 DNS 检查周期由服务商配置。

**故障处理**。`/ready` 反映 HTTPS 代理最近是否收到本机 MCP 的 401 认证要求。它不保证目标在线或授权有效。`caller` 离线时，该身份对应的两条路径都会中断，其他节点及助手可独立运行。切换只影响新连接。写入断线后先用同一授权和任务号查 `get_receipt`，核对大小与校验值。禁止切换到其他授权重放写入，拒绝或撤权也不能换入口绕过。

## 接入的细节

**通过可信文件入网。** 在已有成员上使用第一条命令导出 `custhub3.seed`。通过可信渠道把文件和对应平台的程序交给新设备，在新设备上执行第二条命令。首次建网见[第一次建网](#第一次建网)。

```sh
custhub key seed --github - --dns - --out custhub3.seed
custhub join --seed custhub3.seed
```

这份文件包含主公钥、签名名单和已知入口地址。首次使用请向管理员核对主公钥。新设备至少要有一条能到达现有成员的地址线索。管理员核对接入码后按原流程批准。没有合适的下载节点和已配置的发布仓库时，`custhub line` 和终端里的 `n` 会提示使用这个方法。

省略 `--github` 和 `--dns` 时沿用本机已有的配置。参数值 `-` 可在导出时分别省略这两项。重新入网会保留原来手动配置的 DNS 备用地址。公共 DHT 是另外的可选发现途径，需要完全禁用时给节点进程设置 `CUSTHUB_DHT_OFF=1`。

**也可以从 GitHub 安装**。请向管理员确认发布仓库，将下方的 `<owner>/<repo>` 换成该仓库的所有者和名称。

```sh
curl -fsSL https://github.com/<owner>/<repo>/releases/latest/download/custhub3-join.sh | sh          # Linux / OpenWrt / macOS
```

```powershell
irm https://github.com/<owner>/<repo>/releases/latest/download/custhub3-join.ps1 | iex                # Windows 10 / 11, 管理员 PowerShell
```

装好后屏幕上显示**接入码**（形如 `R44-CQP`），告诉管理员。

**从网里的机器装（Win7 也行）**：管理员跑 `custhub line`（或界面里按 `n`）得到一行命令，地址是网里一台**局域网内外都连得到**的机器。已知缺少安装脚本的节点会被跳过。每台可达机器定期用自己的对外地址给自己下一次接入脚本（回环自测，`custhub netcheck` 里看结果）：外面连得进来是别的机器测的，局域网里连得到靠这一下——路由器没开回流（hairpin）时，和它同一局域网的新机器连它的公网地址不通，它就不进接入命令。一台都没通过才退回只从外面测通的，第一行写明同一局域网的用不了：

```
powershell -c "start powershell -verb runas -args '-NoExit -c iex(New-Object Net.WebClient).DownloadString(''http://IP:8444/ps1'')'"; curl -fsSL http://IP:8444/sh|sh
```

Windows 在 Win+R / cmd / PowerShell 里粘贴（弹 UAC），Mac / Linux 在终端里粘贴。每台机器都能提供最新版的全部发布物（各平台程序、接入脚本、源码，清单由主钥匙签名；手上没有的，就边从网里取边转给对方，网里也没有时只使用已配置的发布源），在监听端口上用只读 HTTP 照 GitHub Release 的路径发出去，所以连不了 GitHub HTTPS 的机器也能装。注意普通 HTTP 不防半路调包：接入脚本会按清单核对程序的 sha512，但脚本本身没有校验。

**装了什么**：接入脚本下载本平台程序（GitHub 连不上时走镜像），按发布清单核对 sha512，装进系统目录、注册成系统服务，向网里报到。`custhub` 命令加进 PATH（Linux / macOS `/usr/local/bin`，OpenWrt `/usr/bin`，用户模式 `~/.local/bin`，Windows 把安装目录加进系统 PATH）。

**本机谁能用**：跑接入的账号（用 sudo 时是 sudo 之前的账号）加进本机的 `custhub` 用户组，重新登录后不用 sudo 就能 `sh / connect / ls / pass`。别的账号用 `sudo custhub user add <账号>` 加（`user del` 移出，`user ls` 列出）。组里的账号碰不到节点钥匙，但能用本机的通行证进别的机器，只加可信的人。`join`、`remove`、`user`、`key` 要 root，不是 root 时自动换成 sudo（Windows 上提示用管理员终端）。

**安卓**：在 `adb shell` 里跑接入命令（不要 root，装在 `/data/local/tmp/custhub`，以 adb 身份运行，默认 `relay off`、`upnp off`）。拿得到 root 且有 `/data/adb/service.d`（Magisk 等）就自动放一个开机脚本，开机起、挂了拉起；没有 root 的会说明重启后不会自己回来。老版本装的，升级后守护自己补上。

**卸载**：`custhub remove`（服务、PATH、安装目录一起撤）。

## 管理员

管理员自己的电脑用**用户模式**装（装在 `~/.custhub`，用自己账号的登录项跑，不要 root）：

```sh
custhub join --user --seed custhub3.seed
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

普通通行证支持 `sh`（终端、跑命令、测速）、`file`（传文件）、`info`（只读看网络状况和日志）、`port:N`（接本机端口）。`sh` 包含 `file` 和 `info`。默认 2 小时，`--hours 0` 为永久。需要能撤销的授权，用[限时通行证](#限时通行证)。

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
   custhub key seed --trust trust --master "ssh-ed25519 AAAA…" --out custhub3.seed
   ```
4. 把种子交给上面生成密钥的机器。种子机器执行 `custhub join --seed custhub3.seed`，管理电脑执行 `custhub join --user --seed custhub3.seed`。用原来的节点目录，防火墙放行入口的 TCP 和 UDP 8444。需要通过 GitHub 分发更新时才在生成种子的命令中加 `--github <owner>/<repo>`。

名单里的地址只在第一次建网时用（老写法 `relay <名字> <公钥> <地址>` 照样认）。之后名单只管谁是成员，每次改名单都会顺手去掉这些地址。

## 原理

### 找人：可达、地址簿、种子

- **可达**由各台机器自己判断：回连自检通过，再过观察期（默认 5 分钟，期间每分钟回连测一次，中途不通就从头算），就在**位置记录**里声明。能用 UPnP 时自动在路由器上开端口；同一局域网里多台都要用 8444 时自动顺延，不会撞。
- **地址簿**（节点目录下的 `peers`）：重启后按当前签名名单读取地址。同一公钥的重复记录合并，IPv4 和 IPv6 各保留最后一条格式有效的地址。退网成员不占用拨号位置。上次就可达的机器重启后免观察期；观察期中重启（比如升级），已观察的时长接着算（`obs`）。
- **种子**附带地址簿里的可达地址（`hint` 行）。新成员把这些地址记进本机地址簿，拨通后核对对方公钥。可达入口帮助机器首次加入或重新找回同伴。中转、查映射、接待报到和访客仍由各节点协助。

### 网络分裂后怎样重聚

默认失联满 1 分钟后开始查找，可用 `CUSTHUB_MESH_LONELY_S` 调整。完全失联时，节点逐个查找名单里的同伴。还能连接本组成员时，普通节点也会主动找回另一组。

- **运行中断开**。曾相连的两个成员都停止更新，其中一台曾是入口，就会尝试找回它。任一方的签名位置列过对方即可，两份更新不必同时中断。间接收到的位置至少等两个发布周期（40 秒），避免在正常更新间隙误判。
- **重启后只有旧地址**。如果至少两名成员一直没有新消息，节点会复查地址簿或旧版签名名单里已知的入口。邻居转来一份旧位置也能继续查。仅一台设备休眠不会触发整组查询，两台关机则可能触发。
- **刚找回的入口再次重启**。观察期内，本机保留已经拨通并验证过的地址继续重试。对方撤回声明后，这个临时地址不会随种子发给其他人。

各台按签名名单顺序错峰，不必等前一台查完。首轮错峰最多 20 秒。每台轮查失联入口，起初间隔 20 秒，实际尝试完一轮再加倍，最长 45 分钟。不同节点可能重复查询。DHT、DNS TXT 和发布源上的 `custhub3.seed` 各自按配置和限频工作，不需要固定域名或协调者。已连通成员和新鲜签名位置受保护。IPv4 和 IPv6 分开采纳线索，同一轮同一地址族优先用验签通过的 DHT 结果。

一条连接恢复后，双方照常交换位置，恢复更新的成员退出查找。请求优先直连，否则沿签名邻接关系选择中转次数少的路径，同等条件下优先低延迟。已连上的入站邻居也能中转，叶节点只收发自己的请求。现有协议最多中转三次。如果始终没有新地址、两边仍物理隔绝或路径超出跳数，看到设备在线也不能保证请求送达。

### 直连：局域网、打洞、UDP、双栈

能直连就直连，连不上才经别的机器中转。所有有地址的成员都能进入拨号列表。连接表按每个名单位置两条链路计算，允许 IPv4 和 IPv6 同时尝试。访客、探测和其他连接也共用这张表。

- **局域网直连**：监听所有地址的机器把自己各个局域网 IPv4 地址写进位置记录（`端点=`），别的机器把它和公网地址一起轮流试，通了就留下。同一局域网的机器自然走局域网。只有局域网端点、对方又不可达时，重试间隔放长到 1 分钟。
- **TCP 打洞**：两台都连不进来时，各自用固定的打洞端口（监听端口 + 10）去问两台不同的成员「我在公网上是什么地址」（STUN，`/whoami`），两次一样才写进位置记录（`打洞=`），不一样就是对称型 NAT，不报。双方都有打洞端点时，在同一个时间窗里（每 15 秒的前 6 秒）每秒互拨，握手包交错时两边 NAT 都开了口，合成一条 TCP。公钥小的一方当 Noise 发起方。
- **NAT 类型**：开着监听的用固定端口「监听端口 + 2」（本机防火墙自动放行，否则会被自己的防火墙挡成「端口受限」），不监听的另开一个临时端口（都和 UDP 链路那个分开，那个跟所有成员都打过招呼），问两台公网 IP 不同的可达节点自己的映射，不一样就是对称型；一样再请人往这个映射发带暗号的包测「谁发的进得来」：一台从没联系过的机器发进来了 = 全锥，只有问过的可达节点换个端口发进得来 = 地址受限锥，都进不来 = 端口受限锥。对称型再测端口分配规律：一口气开 5 个临时端口按顺序问同一台可达节点，看 NAT 依次分的公网端口是保留本地端口、顺序（步长固定，能预测）、大致顺序（有别的连接插队）还是随机（报样本落在的端口段）；两台可达节点看到的出口 IP 都不一样时提示「疑似走了代理或多条线路分流」。只在真收到包时往「更开放」判，没测到全锥 10 分钟后再测，测到了 30 分钟复查，网络变了马上重测。结果写进位置记录（`|n=`），`netcheck` 说人话，`inventory` 的能力栏跟在后面，比如 `IPv6(全锥)`。
- **映射公网（全锥自动当公网）**：判为全锥、又没有固定公网 IPv4 的节点（比如电信 CGNAT 后面的路由器），从打洞端口（监听端口 + 10）挂一条到可达节点的长连接，让运营商 NAT 一直记着这个映射；同一端口同时监听（端口复用，本机防火墙自动放行）。每分钟经这条链路问一次「你看我是什么地址」= 当前入口；入口新出现或变了，马上请一台直连着的成员按这个地址拨回来（Noise 握手证明连到的是本机），通了就在位置记录里报成可达地址，带 `|m=1`（映射，会变），沿链路几秒传遍全网，别人照常拨它直连，它也能替别人中转。重拨 / 换 IP：保映射的链路断了马上换一台重拨，问到新入口、验证、重发；入口超过 150 秒没确认、验证不通、不再是全锥，就马上不报。能力栏区分固定和映射：`公网` / `公网(映射)`、`双栈` / `双栈(映射)`；`netcheck` 有「映射入口」一行（当前入口、几秒前确认、几分钟前回连验证过）。替代 NATMap。
- **DHT 兜底（赋能不依赖）**：有入口（固定公网 / 映射公网 / IPv6 可达）的节点把入口签名后放进 BitTorrent 主线 DHT（BEP44 可变记录：键就是节点的 ed25519 公钥，salt `custhub`，值 `custhub1 v4=… m=… v6=… t=…`）。入口变了马上发（seq = 当前秒），没变 45 分钟续一次（DHT 里约 2 小时过期），入口没了发一条空的盖掉旧的。完全失联时轮查成员，怀疑分裂时定向查询失联入口。用名单中的公钥验签，忽略超过 3 小时或早于已知位置的记录。只做客户端（查询带 `ro=1`），引导节点来自 BT 社区。已有活跃连接时只用缓存和数字 IP，避免等待域名解析，回过话的节点存进 `<目录>/dht.nodes` 下次直接用；SHA1 / bencode 自己写，不引库。custhub 只是搬运和缓存，网络里的位置记录照旧是主路。`custhub dht` 看发布状态，`custhub dht get <名字>` 直接从 DHT 查，`custhub dht selftest` 用临时钥匙放一条再取回来看通不通。
- **DNS TXT 兜底（赋能不依赖）**：恢复连接时也能查自己域名的 TXT 记录。管理员把几台**固定公网 IP** 的节点放进去，每台一条 `custhub1 <节点公钥> <IPv4:端口>`（`custhub dns` 打印建议的记录；映射入口会变，不放）。记录不签名：它只是候选地址，拨过去握手时核对公钥，假的连不上。域名由种子的 `dns` 行带下去（`custhub key seed --dns <域名>`，或在可达节点的 conf 里加 `dnsseed <域名>`，网内发的种子就带上），接入时写进 conf 的 `dnsseed`。DNS 报文自己拼、走 UDP，不引库；解析器用系统的（`/etc/resolv.conf`、Windows 网卡设置），conf `dns_server IP[:端口]` 可指定。每台机器最多每 2 分钟查一次。
- **UDP 链路（热备）**：每台在 TCP 监听的同一个端口号上开 UDP，和每个在线成员都挂一条 UDP 链路，里面跑 KCP（`src/vendor/ikcp.c`，流模式，MTU 1200）上的同一套 Noise 握手和帧。地址轮流试局域网端点、可达地址、UDP 打洞端点。平时流量走 TCP，TCP 断了新流量马上落到 UDP，不用重新拨号。UPnP 同时映射 UDP，并请一台不在同一局域网的成员发带暗号的包验证，收到了才报「UDP 入站开着」，每 10 分钟复查。
- **双栈热备**：本机有公网 IPv6 时同时监听 IPv4 和 IPv6，两种地址分开做自检、分开算可达。对方两种都通时两条链路都挂着，新流量优先走 IPv6，断了马上落到 IPv4。声明的是网卡上的固定 IPv6 地址，不用临时地址。Windows 启动时在防火墙里放行自己。conf 可用 `listen6` / `announce6` 指定。
- **经 HTTP 代理外连**：有的机器只能经代理上网（公司网、只放行代理的防火墙）。conf 里有 `proxy 主机:端口` 时，到某台成员的直拨连续失败 2 次，就改经代理拨（HTTP `CONNECT`），接着按整轮切换，每个候选地址都能试到代理和直拨。地址或本地网络变化后从直拨重新开始。代理只是一条管道，里面照样是端到端的 Noise，代理看不到内容。经代理的链路看不出本机真实出口，不拿来查映射、判 NAT、打洞。只支持不解开 TLS 的普通 HTTP 代理（Clash / mihomo 的 HTTP 入口、Squid、大多数公司代理）；会解开 TLS 检查内容的代理不支持（那要自带 TLS，违背"密码学只用 Monocypher"）。`custhub join` 时自动探测装的人在用的代理（`HTTPS_PROXY` / `HTTP_PROXY`；Windows 再看当前用户的系统代理）写进 conf 并提示；`--proxy 主机:端口` 指定，`--proxy off` 不用。注意 `sudo` 默认会清掉代理环境变量，这时用 `--proxy`。
- **中转**：没有直连时，对方直连着的成员里本机也直连着谁，就挑延迟最低的那台经它转，它可不可达都行。转发的流里再套一层端到端加密，转发的机器只看得到谁连谁。

### 选路、速度、自修

- **按延迟选路**：每条直连都用带时间戳的心跳测来回延迟（有流量时每 5 秒测一次）。新连接挑最近 30 秒里最低延迟的那条，偏好 IPv6 > IPv4 > UDP：IPv4 要比 IPv6 快 20ms 以上才换，UDP 要比 TCP 快 5ms 以上才换。
- **窗口自动调整**：每条流起步给对方 256KB 在途额度，收方消费得过来就翻倍，最多 8MB，所有流合计最多多给 64MB。来回 50ms 的线路从约 5 MB/s 提到约 50 MB/s。
- **网络变化马上重连**：每 2 秒看一次本机地址，一变就重查映射、UPnP、回连测试，重新拨号、重新挂 UDP；各条链路立刻发心跳，3 秒内没回音的关掉。
- **UPnP 自修**：路由器说映射着、回连却不通时（比如路由器防火墙重载清掉了转发规则），删掉映射重新申请，最多 5 分钟一次。

### 升级与兼容

- **自升级**：成员之间交换签名的发布清单和程序包。网内取不到时，节点才会尝试已配置的发布源。每个包全网留 3 份：正在运行它的机器就算一份，不够的由各台按同一个公式（公钥 + 包的 sha512）算出该谁存，没有谁来分配；离线超过 10 分钟由后面的顺位补上，空间不够的机器不参加（先留够自己升级要用的）。网里一有新版就停下手上的旧包，先升级自己。另外留一份本机上次运行的程序。换上后试用，连不上网络就自动回滚。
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
| iPhone（iOS 16 及以上） | 前台应用 | 无 |
| Windows 10 1809 及以上（x64 / x86；ARM64 上 Windows 11 用 x64 版，Windows 10 用 x86 版） | 计划任务（SYSTEM） | 交互用 ConPTY，跑命令用管道 |
| Windows 7 / 8 / 8.1（x64 / x86，补丁模块 `plat_win7.c`，链 msvcrt） | 计划任务（SYSTEM） | 管道 + 守护这边做行编辑回显（没有 ConPTY）；没有终端界面 |

## 开发

```sh
./build.sh                                           # 本机编一份 ./mesh(就是 custhub, 测试用)
./build.sh release                                   # 交叉编译全部发布目标(要 zig) → dist/out/
tests/run-all.sh [套名 …]                            # 在多个 Debian 容器并行跑全部 POSIX 验收，JOBS 控制共享容器的并行数
tools/l10n.py sync                                   # 收集新界面文字并补译(发版时自动跑)
dist/ship.sh "说明"                                  # Actions 测试和构建，管理电脑本地签名，Actions 验签并发布
```

把 SSH 公钥（类型和公钥两列）填入 Actions 变量 `CUSTHUB_MASTER_PUBLIC`，私钥留在管理电脑。公开入口名用逗号分隔，写入不入库的 `dist/seed-entry`。首次发版用 `CUSTHUB_SEED_FILE` 指定初始签名种子。推送只生成候选包，运行 `dist/ship.sh` 完成签名和发布。

### 目录

| 目录 | 内容 |
|---|---|
| `src/` | C 源码、翻译表 `l10n.inc`、第三方库 `vendor/` |
| `tests/` | 验收脚本 |
| `dist/` | 一行接入脚本、发版脚本 |
| `tools/` | 多语言工具 |
| `skills/` | 给 AI 助手的使用说明 |

### 多语言

源码、日志、`--json` 输出、机器之间传的内容都是英文；给人看的文字有英语、简体中文、西班牙语、葡萄牙语、法语、俄语、日语。

运行 `custhub lang` 查看已保存和实际生效的语言。`custhub lang zh` 为当前用户保存简体中文，`custhub lang auto` 恢复跟随系统。在终端界面按 `g`，用 ↑↓ 选择，回车保存，Esc 取消。锁定时也能操作。启动时 `CUSTHUB_LANG=en` 优先，取消该变量后使用保存的设置。

新功能照常写英文，给人看的文字标上：

- `T("…")`：马上显示的，按当前语言查表。
- `N_("…")`：先存着、或要传给别的机器的，保持英文；显示时用 `Tx(值)` 翻译。
- 日志（`logf_`）不用标。

每次本机构建自动把新文字收进 `src/l10n.inc` 并报出问题；发版时自动补译（用本机的 codex 或 claude 命令行），有缺译、格式符对不上、有文字没标记、源码里混进别的语言，就停下不发。译文可以直接在 `src/l10n.inc` 里改，不会被覆盖。加一种语言：在 `tools/l10n.py` 的 `LANGS` 和 `src/l10n.c` 的 `names`、`CODE` 中按相同顺序各加一项。

### 测试

都在 `tests/` 下。


| 测试 | 内容 |
|---|---|
| `purity.sh` | 核心文件里没有条件编译、只用 C99 标准头文件（系统差异只在平台模块） |
| `pass-test.sh` | 通行证：验与签 |
| `grant-test.sh` | 限定权限、目录分页、诊断、过期、撤销、一次投递和重启后查回执 |
| `mcp-test.sh` | 标准输入输出与本机 HTTP、授权隔离、回执、独立调用节点和无外部服务时的中继切换 |
| `mcp-entry-test.sh` | 两个入口、两个中继、HTTPS 透传和健康摘除、断线后核对原回执、撤权和恢复。Debian 测试镜像提供 HAProxy 和 OpenSSL |
| `core-test.sh` | 两台可达节点 + NAT 后节点 + 访客：连通、大流量、转发方读不到内容、换节点、换地址、兜底、拒绝 |
| `role-test.sh` | 可达自检、观察期、报到 / 批准 |
| `lan-test.sh` | 局域网直连：不可达的两台靠各自报的局域网端点连上 |
| `punch-test.sh` | TCP 打洞：查映射、端点随位置记录传开、两台不可达的同时拨直连（iptables 丢 RST 模拟 NAT） |
| `udp-test.sh` | UDP 链路：查映射、打洞、KCP 上跑握手和帧；丢 20% 的包 1MB 原样到达 |
| `v6-test.sh` | 双栈：IPv4、IPv6 分开算可达；两条链路热备，优先 IPv6，断了马上走 IPv4 |
| `map-test.sh` | 网络命名空间模拟全锥路由器：判全锥 → 保映射 → 回连验证 → 公布（公网(映射)）→ 别人直连；模拟重拨换公网 IP 后跟上新入口、别人拿到新地址重新直连；不再是全锥就撤 |
| `dht-test.sh` | 本地模拟 DHT 验证发布、完全失联重连、直接查询和验签。两组换址后恢复授权传输，再次分裂且首个入口查不到时换人查另一个入口。单台离线不启动查询。还覆盖同时重启、迟到的位置、退避和双栈地址优先级 |
| `dns-test.sh` | 关闭 DHT，用本地 TXT 恢复完全失联和两组互通，保护在线成员地址。唯一有 TXT 的成员排第三时，经找回的入口读取网络报告，入口观察期内再次重启也能继续读取 |
| `proxy-test.sh` | 代理传文件、拒绝原因和直拨优先。两个候选地址遇到代理拒绝后，已恢复的地址能重新直连并传文件 |
| `fwd-test.sh` | 服务转发：开放端口 / 局域网设备、本机端口转过去（含 1MB）、没开放 / 收回 / 没通行证被拒并写原因、重启后转发还在 |
| `nat-test.sh` | 网络命名空间搭模拟路由器：全锥 / 地址受限 / 端口受限 / 对称 / 没有 NAT 各判一遍，别的机器 `inventory` 看到的一样 |
| `net-test.sh` | 心跳测延迟、`ping` / `netcheck`、网络变化马上重连、高延迟下窗口自动调整 |
| `decentral-test.sh` | 普通成员中转和接待入网。名单满员时拨通末尾入口，地址簿含退网、重复和无效记录时重启后仍能传文件。核对经两台、三台普通成员的授权读取和跳数限制 |
| `file-test.sh` | 传文件：send / pull、放进目录、中文和空格路径、断了续传、中途掐断链路自动重连（一次调用传完、不两边一起写、有上限、旧对端不重连）、内容核对、权限 |
| `exec-test.sh` | inventory、exec 多台并行、合并相同输出、退出码、`--json`、超时、不在线、没权限 |
| `alerts-test.sh` | 告警：on 写好自启动并马上起来、status、off 去掉并停掉 |
| `sh-test.sh` | shell：命令、退出码、大输出、交互、窗口大小、Ctrl-C、收尾 |
| `upnp-test.sh` | UPnP 自动映射（假路由器） |
| `spread-test.sh` | 发布物分散存：每包 3 份、任何一台都能供全部包、掉线补份、旧版混跑（要设 `OLD`） |
| `rel-test.sh` | 发布物：GitHub、网内取包、缓存、只读 HTTP、只留最新版、灰度、坏 sha512、回滚、小磁盘 |
| `join-test.sh` | 接入（演练模式，不碰系统）、用户模式、权限、控制口令牌、卸载 |
| `admin-test.sh` | 管理端：解锁（和参考实现对照）、批准、移除、种子、发布清单、第一次建网 |
| `group-test.sh` | 本机谁能用：custhub 组、`user add / del`（要 root，只在容器里跑） |
| `alias-test.sh` | 外号：起 / 列 / 删、人和 AI 分开记、填机器名的地方都认、挂在几台上不猜、不合法的拒绝、只存本机、重启还在 |
| `tui-test.sh` | 终端界面：伪终端里按键，列表、批准、签证、外号、转发地址 |
| `dist-test.sh [win主机 本机地址]` | 一行命令的引导脚本 |
| `win-test.sh` / `win-cross-test.sh` / `win-install-test.sh` / `posix-install-test.sh` | 实机：Windows 平台模块、跨机器、真装 → 升级 → 卸载 |

### 代码分层

都在 `src/` 下。

| 层 | 文件 |
|---|---|
| 命令行、界面、控制口 | `main.c` `tui.c` `app.c` |
| 给人和 AI 的工具 | `alias.c`（外号）`exec.c`（多台跑命令）`file.c`（传文件）`bench.c`（测速）`info.c`（只读查看）`events.c`（事件、告警） |
| 服务（shell / 端口 / 取包） | `svc.c` `sh.c` `rel.c` |
| 通行证 | `pass.c`（验签）`grant.c`（限定访问和撤销） |
| 连通（链路、转发、找人、自检、打洞、NAT 类型、UDP、UPnP） | `link.c` `hop.c` `disc.c` `qual.c` `punch.c` `nat.c` `map.c` `dht.c` `dnsseed.c` `udp.c` `fwd.c` `upnp.c` |
| 身份（握手、签名、口令派生） | `noise.c` `sig.c` `sshsig.c` `kdf.c` `b64.c` |
| 部署 / 管理端 | `join.c` `key.c` |
| 公用 | `util.c` `l10n.c`（多语言） |
| 平台模块（编译时选一个） | `plat_posix.c` / `plat_win.c` + 版本模块 `plat_win10.c` 或 `plat_win7.c`，接口 `plat.h` |
