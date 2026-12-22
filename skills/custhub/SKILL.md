---
name: custhub
description: 用 custhub 操作远程机器(查机器信息、多台跑命令、传文件、查网络、测速)。触发: custhub / 远程机器 / 客户机 / 在 A-2 上跑 / 传文件到某台 / 看看哪些机器在线 / 批量执行。
---
# custhub 给 AI 的用法

custhub 是一张去中心化的远程维护网络。每台机器有个名字(如 `A-2`), 本机跑着守护进程, 命令都问本机守护, 不用 SSH。

## 规矩(先看)
- **在别人的机器上执行、传文件、测速之前, 先问人同意**(说清楚哪几台、做什么)。只读本机守护的命令(`inventory` `ls` `netcheck` `ping`)不用问。
- 权限靠通行证。主钥匙解锁着时本机会自动给自己签(0.3.51 起), 所以被拒(`没有通行证` / `通行证…`)一般 = 主钥匙锁着。**不要自己解锁主钥匙或签证**, 告诉人「解锁一下」或缺哪台、什么服务, 由人签:
  `custhub key pass --to A-2,A-7 --svc sh --hours 1`(人执行; 要先 `custhub key unlock`)。给只需要做一件事的人签窄的: `--cmd "命令"`(shell 只能跑这一条)、`--svc file --path 目录`(文件只能在目录里)、`--svc drop --path 目录`(只能往里投新文件)。时长不设上限, `--hours 0` = 永久; 解锁时自动给本机签的是永久的。
- 不要往 `custhub sh` 里灌按键再抠终端输出: 用 `exec`。

## 第一步: 看全局(一次调用)
```
custhub inventory --json
```
每台一条: `name self online version platform host os model capability addr addr6 last_seen_s link`。
- `capability`: `dualstack` / `public`(能被连进来) / `ipv6` / `p2p`(能打洞) / `relay`(只能中转)
- `link`: 本机到它现在怎么连 `{kind: tcp4|tcp6|udp, addr, rtt_ms}`, 或 `{kind: relay, via}`, 或 `null`(不通)
- `platform` 以 `win7-` 开头的是 Win7, `win-` 是 Win10/11, `linux-`、`mac-`
- `features`: 它支持的功能(`file` 传文件、`bench` 测速、`info` 远程查看…); 没有的就别对它用, 会直接报「对方还不支持」
- `aliases`: 人或 AI 给它起的外号(公司电脑、盒子、日本机…)

## 人说的是哪台(外号)
人常说「公司电脑」「盒子」「日本机」「鸿泰服务器」而不是 `A-8`。按这个顺序对上:
1. 先看 `inventory --json` 的 `aliases`(或 `custhub alias`): 对上一台就是它。填机器名的地方都直接认外号(`custhub sh 公司电脑`), 动手前 custhub 会打 `(公司电脑 = A-8)`, 把这行转述给人
2. 没有这个外号: 按特征猜 — 地区看 `addr` / `addr6` 的公网 IP 归属地, 「盒子 / 路由器」看 `platform` / `os` / `model`(OpenWrt), 「Mac / Windows 那台」看 `platform`, 机器名看 `host`。猜出来**先问人**「日本机是 A-5(host xxx, 东京 IP)吗?」, 别直接动手
3. 人说了(「鸿泰服务器就是 A-12」)或确认了你的猜测, 当场记下: `custhub alias A-12 鸿泰服务器`(在 Claude Code 里自动记成 AI 加的; 别的 AI 环境前面加 `CUSTHUB_BY=ai`)。**只凭猜测不记**
4. 外号挂在几台上时 custhub 会报「外号 X 挂在 A-5、A-7 上」: 问人是哪台, 别自己挑
- 地区、系统、机型这类能现算的特征不要存成外号(会过时); 外号只存本机, 换台管理机要重新起
- 删: `custhub alias del <外号>` / `custhub alias del <机器> <外号>`; 起错了就删掉重起

## 跑命令(一台或多台, 并行)
```
custhub exec <目标> [--json] [--timeout 秒] -- 命令…
custhub exec <目标> [--json] [--timeout 秒] --script <本机脚本>
```
- 目标: `A-2` / `A-2,A-7` / 分组 `@all` `@online` `@win` `@win7` `@linux` `@android` `@mac`(都不含本机, 能混用: `@win7,A-3`)
- **命令里有引号、循环、多行就用 `--script`**: 脚本写在本机文件里原样跑, 不用转义、base64 或先 `send`; 对方不留文件。`--` 后面分成几段的参数会用空格拼起来, 引号会丢
  - sh / bash / python 按第一行 `#!` 选解释器, 没写就是 sh; Windows 用 `.ps1`(UTF-8); 最长 15000 字节; 不能带参数; 需要 root 的安卓机在脚本里写 `su <<'EOF'`
- `--json`: 每台 `{name, ok, code, ms, truncated, output, error}`; `error` 非空 = 没跑成(不在线、没权限、超时); 超时或中途断开时 `output` 里是已经收到的部分, 不加 `--json` 也会显示
- 不加 `--json` 时输出一样的机器合成一组显示, 一眼看出哪台不一样
- 全部退出码 0 才返回 0; 用法错返回 2
- **Windows 上命令交给 `cmd.exe /c`(代码页已切 UTF-8, 中文正常)**: 用 cmd 语法; 要 PowerShell 就写 `powershell -NoProfile -Command "…"`
- 输出是伪终端里的: 标准输出和错误输出合在一起, 已去掉颜色和控制码; 每台最多收 1MB
- 默认超时 60 秒; 长任务加 `--timeout`

## 长任务(几分钟以上: 装软件、打包、下载)
```
custhub sh <名字> -- "$(cat 本机脚本.sh)" </dev/null
```
- 没有时间上限, 边跑边出输出, 退出码原样带回; 整段脚本放在一对双引号的 `$(cat …)` 里, 里面的引号和换行都不会丢(对方是 sh; Windows 写一行 cmd 命令)
- **在 Claude Code 里用 Bash 的 `run_in_background` 跑这条**: 跑完会自动通知, 中途读它的输出文件看进度。不要自己写 `sleep` 轮询, 也不要用 `exec` 猜一个很大的 `--timeout`(它跑完才一次显示)
- 连接断了对方的命令会一起停。只有命令本身会断网、重启 custhub 或重启机器时, 才在对方用 `setsid … >日志 2>&1 </dev/null &` 脱离出去, 再回来看日志

## 传文件
```
custhub send <本机文件> <名字> <对方路径>     # 对方路径是目录(或以 / \ 结尾)就放进去、同名
custhub pull <本机路径> <名字> <对方文件>     # 本机路径是目录就放进去
```
一次一个文件; 传到一半断了会在同一次调用里自动重连续传(换路照选, 连续 6 次没进度才放弃; send 要对方 ≥0.3.64, pull 对方哪个版本都行), 放弃了再执行同一条命令也会续传; 传完核对哈希, 对不上不留文件; 中文和空格路径都行。要 `file` 或 `sh` 通行证。
加 `--json`: 只在最后打一行 `{op, ok, name, path, bytes, resumed_from, reconnects, resumes, ms, error}`(resumed_from = 开始时接着以前留下的位置, reconnects = 这次中途自动重连几次, resumes = 每次重连接着传的位置), 不刷进度。

## 端口转发(常驻, 改的是本机和对方的配置, **先问人**)
- 服务端开放: `custhub expose <端口 | 列表 47998-48000,48010 | sunshine | 局域网IP:端口>`(TCP、UDP 都算); `expose del …` 收回
- 访客端: `custhub forward <本地端口> <名字> <端口 | 局域网IP:端口> [--udp | --both] [--lan]`; 端口可写列表 / 区间(两边个数一样)
- 默认同时听那台机器的两个地址 127.a.b.1 和 fd…::1(双栈平级; 每台机器上都一样; 同一端口可同时转给好几台), 连的时候用这个地址不是 127.0.0.1; `custhub forward ip [名字]` 查
- 转到局域网设备(`<名字> 192.168.1.10:80`): 听那台机器给这个设备发的号 127.a.b.N + fd…::N(开转发时问它要, 它要在线)
- 本地写 `IP:端口` / `[IPv6]:端口` 只听指定地址; `--lan` 听 0.0.0.0 和 ::; macOS 第一次用某个地址要输一次本机密码
- 收回: `custhub forward del <本地端口 | 名字 | IP:端口 | sunshine>`
- 串流整套: `custhub forward sunshine <名字> [--lan]`(Moonlight 连那台的 Sunshine: TCP 47984,47989,48010 + UDP 47998-48000,48002,48010)
- `custhub forward` 列出: 每条 TCP / UDP、连过几次、最近一次结果(拒绝原因); UDP 加会话数和丢包数。UDP 要对方报了 `udpfwd`
- 要对方的 `port:<端口>` 通行证(TCP、UDP 同一张)

## 网络和诊断(只读本机, 不用问)
- `custhub ping <名字> [--json]`: 到它的每条直连(TCP IPv4/IPv6、UDP)和延迟, 走哪条
- `custhub netcheck [--json]`: 本机能不能被连进来、UPnP、IPv6、打洞、到各台的延迟
- `custhub log [--grep 关键字] [--lines N]`: 本机日志
- `custhub ls`: 守护的原始状态(人看的)
- `custhub bench <名字> [秒] [--json] [--via-relay]`: 测上传 / 下载速度(会占对方带宽, **先问人**; 要 `sh` 通行证; 没有直连默认拒测, 经中转测的是中转那台的带宽、还占它上行, 别轻易加 --via-relay)

## 看别的机器(只读, 要 info 或 sh 通行证; 也算连别人的机器, 先问人)
- `custhub netcheck <名字> [--json]`: 它的网络状况
- `custhub log <名字> [--grep 关键字] [--lines N]`: 它的日志(只要含关键字的最后几行)
  - `--grep 访问`: 谁什么时候用了它的什么(`访问 开始` / `访问 结束` 带时长和字节 / `访问 拒绝` 带原因)

## 等待和事件(不用自己写轮询)
- `custhub wait <名字> online|offline|reachable|direct|version <版本> [--timeout 秒]`: 条件成立返回 0, 超时返回 4
  例: 发版后 `custhub wait A-2 version 0.3.48 --timeout 600`
- `custhub watch --json`: 持续输出事件, 每行 `{id, time, name, type, from, to}`;
  type: `online` `offline` `offline_long`(离线满 10 分钟) `version` `capability` `link`(direct/relay/none) `behind`(版本落后满 30 分钟)
- `custhub alerts on|off|status`: 这台电脑、当前用户登录时自动后台看着, 有问题弹系统通知(改的是人的电脑配置, **先问人**)

## 常见情况
- `exec` 某台 `✘ 名单里没有…` / 分组不认识: 用 `inventory` 看名字
- 某台 `online:false`: 不在线, 别重试; 告诉人
- 刚发版后有的机器版本落后: 正常, 它们会自己升级; `inventory` 看 `version`
