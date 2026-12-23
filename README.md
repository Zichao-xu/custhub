# <img src="./custhub.svg" width="48" height="48" alt="" align="absmiddle"> custhub

English · [简体中文](README.zh-CN.md) <!-- l10n-ok -->

Manage computers and servers by name. The same command opens a shell on your office computer even after its IP address changes.

```sh
custhub sh office
```

custhub connects machines directly when it can. When two networks block a direct connection, another member can relay the traffic. The network needs no central coordinator.

Available as a single executable for Windows 7 and later, macOS, Linux, OpenWrt and Android.

## Add a machine

Starting a network? [Set up the first nodes](docs/guide.md#setting-up-the-network-for-the-first-time). For an existing network, follow these steps.

1. **On the new machine**, run the [join command](docs/guide.md#joining-the-network-in-detail) from your administrator. Send them the code that appears.
2. **On the admin computer**, verify the code and approve the machine. Replace `R44-CQP` with the actual code and choose a name such as `office`.

```sh
custhub key unlock
custhub key approve R44-CQP office
custhub inventory
```

Once `office` is online, run `custhub sh office` to connect.

**Access requires a pass.** A pass can limit machines, services and time. With the master key unlocked, the admin computer can automatically issue itself a permanent, unrestricted pass. `custhub key lock` stops automatic signing. Existing passes remain valid.

## Everyday tasks

| Task | Command |
|---|---|
| Browse machines interactively | `custhub` |
| Check the connection to the office computer | `custhub ping office` |
| Run a command across Linux machines | `custhub exec @linux -- uptime` |
| Copy a file to a Linux machine | `custhub send ./report.pdf office /tmp/` |
| Read recent logs | `custhub log office --lines 20` |

[Port forwarding](docs/guide.md#port-forwarding) · [Administration](docs/guide.md#administrators) · [Build and test](docs/guide.md#development) · [Full reference](docs/guide.md) · [AI agents](skills/custhub/SKILL.md)

[GPL-3.0](LICENSE) · [Monocypher](src/vendor/LICENCE.md) · [KCP](src/vendor/LICENSE-kcp)
