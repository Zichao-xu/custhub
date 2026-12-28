<p align="center">
  <img src="custhub.svg" width="112" height="112" alt="custhub">
</p>

<h1 align="center">custhub</h1>

<p align="center" dir="ltr"><a href="README.md">English</a> · <strong>简体中文</strong></p>

用机器名远程管理电脑和服务器。即使办公电脑换了 IP，连接命令也不变。

[**下载与更新说明**](https://github.com/Zichao-xu/custhub/releases/latest)

单文件部署，支持 Windows 7 及以上、macOS、Linux、OpenWrt 和 Android。

## 快速开始

连接已加入网络的办公电脑。

```sh
custhub sh office
```

两台机器优先直连。遇到网络限制，其他成员可以帮忙中转。整个网络无需中央协调服务器。

也可以[让 iPhone 独立入网](ios/README.md)、[从浏览器投递文件](docs/guide.zh-CN.md#从浏览器投递一个文件)，或[用网页控制台操作多台设备](docs/guide.zh-CN.md#网页设备控制台)。用[限时通行证](docs/guide.zh-CN.md#限时通行证)指定谁能做什么。

[接入 AI 助手](docs/guide.zh-CN.md#给-ai-用)时，本机或自管云主机都能直接运行 `custhub mcp`，无需公网域名。只接受远程网址的助手可选用 [HTTPS 接入](docs/guide.zh-CN.md#云端自动切换入口)。

## 接入一台机器

第一次建网？先看[如何搭建自己的网络](docs/guide.zh-CN.md#第一次建网)。已有网络，按下面两步操作。

1. **在新电脑上**运行管理员提供的[接入命令](docs/guide.zh-CN.md#接入的细节)，把屏幕上显示的接入码发给管理员。
2. **在管理电脑上**核对接入码，批准加入并给新电脑起名。把下面的 `R44-CQP` 换成实际接入码，`office` 可以换成你喜欢的名字。

```sh
custhub key unlock
custhub key approve R44-CQP office
custhub inventory
```

看到 `office` 在线后，运行 `custhub sh office` 就能打开它的终端。

**加入网络后，访问其他机器还需要通行证。** 通行证可以限定机器、操作和有效期。主钥匙解锁时，管理电脑能自动给自己签发永久、全权限的通行证。用 `custhub key lock` 上锁可停止自动签发，已签发的通行证仍然有效。

## 常用操作

| 想做什么 | 命令 |
|---|---|
| 打开交互界面，选择机器 | `custhub` |
| 查看办公电脑的连接和延迟 | `custhub ping office` |
| 批量查看Linux 机器的运行时间 | `custhub exec @linux -- uptime` |
| 把文件发到 Linux 机器的临时目录 | `custhub send ./report.pdf office /tmp/` |
| 查看最近 20 行日志 | `custhub log office --lines 20` |

## 文档

[端口转发](docs/guide.zh-CN.md#port-forwarding) · [权限管理](docs/guide.zh-CN.md#管理员) · [编译与测试](docs/guide.zh-CN.md#开发) · [完整手册](docs/guide.zh-CN.md) · [AI 助手指南](skills/custhub/SKILL.md)

[GPL-3.0](LICENSE) · [Monocypher](src/vendor/LICENCE.md) · [KCP](src/vendor/LICENSE-kcp)
