# custhub

English | [简体中文](README.zh-CN.md) <!-- l10n-ok -->

A small network for remotely maintaining a fleet of machines. It runs on Windows (7 and later), macOS, Linux, and OpenWrt. Machines can find each other even when they're all behind NAT. With a **pass** signed by the master key, administrators can open a shell on any machine, transfer files, and connect to its local ports directly.

What sets it apart:

- **Works like SSH, without opening ports or setting up a jump host.** Just run `custhub sh A-2` to get in, regardless of which private network A-2 is on.
- **Builds a network like Tailscale, without a coordination server.** Each machine's public key serves as its identity. The member list is signed by the master key and shared between machines. Machines help each other with peer discovery, relaying, and hole punching, with no central server.
- **Denies all access by default.** Even members on the member list can't open a shell or transfer files without a valid pass. Each pass specifies which machines you can access, what you can do, and when access expires.
- **A single statically linked executable**, written in C99, just a few hundred KB in size, with no runtime dependencies. All cryptography uses [Monocypher](https://monocypher.org). It updates itself from GitHub Releases and automatically rolls back if it can't reconnect to the network.

## Get started in three minutes

**1. Join a machine to the network** (run one command on the machine you want to manage)

```sh
curl -fsSL https://github.com/<owner>/<repo>/releases/latest/download/custhub3-join.sh | sh          # Linux / OpenWrt / macOS
```

```powershell
irm https://github.com/<owner>/<repo>/releases/latest/download/custhub3-join.ps1 | iex                # Windows 10 / 11, PowerShell as administrator
```

After installation, a **join code** (such as `R44-CQP`) appears on the screen. Give it to the administrator.

**2. Approve the machine and sign passes as the administrator**

```sh
custhub key unlock                                   # Enter the 12 words to load the master key into ssh-agent (permanent by default, until locked or rebooted; unlock 8 = 8 hours only)
custhub key approve R44-CQP                          # Approve the machine and assign a name automatically: A-1, A-2, ...
custhub key pass --to A-2 --hours 2                  # Sign a pass for someone else or a more limited pass for yourself (optional)
```

While the master key is unlocked, if this machine tries to connect to another machine without a suitable pass (the pass has expired or does not cover the target machine or service), the daemon immediately signs a pass for this machine (all machines, all services, permanent) and then connects. So for the administrator, **unlocking the master key is all it takes**. Locking it disables automatic signing.

**3. Start using custhub**

```sh
custhub                                              # Terminal interface: select a machine from the list and press Enter to open a shell
custhub sh A-2                                       # Open a shell on A-2
custhub send ./a.zip A-2 /tmp/                       # Send a file to A-2
```

## Everyday Usage

### Network overview

```sh
custhub                                              # Terminal interface (see below)
custhub ls                                           # Who's on the network and whether they're reachable
custhub inventory [--json]                           # all machines: OS, model, version, capabilities, and link from here (reads position records without connecting to the machines)
```

### Aliases (office-pc, box, remote-host, ...)

```sh
custhub alias A-8 office-pc office                   # Add aliases for A-8 (up to 8 per machine)
custhub alias                                        # List aliases, which machine they refer to, who added them (human / AI), and when
custhub alias del office                             # Delete an alias (del A-8 office = delete it from A-8 only)
custhub sh office-pc                                 # Aliases work anywhere a machine name is accepted: sh / exec / send / forward / ping / wait / key ...
```

Aliases are stored only on this machine (in `aliases` under the node directory). They are never signed or broadcast. An alias is just a label. Machines are still identified by their public keys, so another machine cannot impersonate your office PC by calling itself "office-pc". Machine names take precedence over aliases. If an alias refers to multiple machines, custhub lists them and asks you to enter a machine name instead of guessing. Before acting on an alias, custhub prints `(office-pc = A-8)`. Aliases added by AI are marked as such (via the `CUSTHUB_BY=ai` environment variable, set automatically in Claude Code). Press `e` in the interface to edit aliases. Humans and AI see the same list.

### Access machines and run commands

```sh
custhub sh A-2                                       # Interactive terminal
custhub sh A-2 -- ipconfig                           # Run one command and return its exit code unchanged
custhub exec @online -- uptime                       # Run in parallel on multiple machines; targets: A-2 / A-2,A-7 / @all @online @win @win7 @linux @android @mac
custhub exec A-5,A-11 --script check.sh              # Run a script from this machine: no quoting hassles, no files left on the remote machine; use .ps1 for Windows
custhub connect A-2 3389                             # Connect stdin and stdout to a local port on the remote machine
ssh -o ProxyCommand="custhub connect %h 22" A-2      # If the remote machine runs sshd, use port 22 like any other port
```

`exec` uses the shell service (requires an sh pass) and accepts `--json` and `--timeout seconds`. Terminal control codes are stripped from the output. Machines with identical output and exit codes are displayed as a group. The command returns 0 only if every exit code is 0. If the command times out or the connection drops, any output already received is still displayed. `--script` accepts scripts up to 15000 bytes long and selects the interpreter based on the `#!` line at the start of the script (defaults to sh if omitted). If the script is incompatible with any target operating system, it runs on none of the machines. On Windows, commands run through `cmd.exe /c` with the code page set to UTF-8.

### Service forwarding (bring ports on other machines to this machine)

```sh
custhub expose 8080                                  # On the server: expose port 8080 on this machine
custhub expose 192.168.1.10:80                       # Or expose a device on this machine's LAN (e.g. a NAS behind a router; IPv4 addresses only)
custhub forward 18080 A-15 8080                      # On the guest: connecting to A-15's address:18080 reaches port 8080 on A-15 (persistent across restarts)
custhub forward ip                                   # Addresses of each machine (127.a.b.1 + fd…::1, the same on every machine)
custhub forward 127.0.0.1:18080 A-15 8080            # Specify a local IP:port to listen on that address only
custhub forward 18081 A-15 192.168.1.10:80           # Device on A-15's LAN: listen on 127.a.b.N + fd…::N using the number A-15 assigned it
custhub forward 18082 A-15 8080 --lan                # --lan: listen on all addresses (0.0.0.0 and ::) so other devices on this machine's LAN can use it
custhub forward                                      # List listener status, connection attempts and the last result (including the reason for any refusal)
custhub forward del 18080 / del A-15 / custhub expose del 8080  # Remove a forward or withdraw an exposed service (existing TCP connections stay up)
custhub forward 5000 A-15 5000 --udp                 # UDP (--both forwards both TCP and UDP); ports can be lists / ranges: 47998-48000,48010
custhub expose sunshine && custhub forward sunshine A-8 --lan   # Full game streaming set (Moonlight to Sunshine on A-8): TCP 47984,47989,48010 + UDP 47998-48000,48002,48010
```

**One set of addresses per machine (dual stack, neither takes priority)**: By default, `forward` listens on both an IPv4 address, `127.a.b.1`, and an IPv6 address, `fdXX:XXXX:XXXX:XXXX::1`. Both are unique to that machine, and every client calculates the same addresses (check with `custhub forward ip`). This lets you forward the same port to several machines at once (A-8 and A-10 can both expose Sunshine port 47989 without a conflict). For software that only accepts an IP address, such as game streaming clients, just enter the machine's address.
- Address ranges: Each machine gets an IPv4 `127.a.b.0/24` subnet (the starting point is calculated from its public key and moves forward if a machine earlier in the member list already occupies it) and an IPv6 `/64` subnet (calculated directly from its public key). `.1` / `::1` belongs to the machine itself.
- LAN devices: When a machine uses `expose` to expose a LAN device, it assigns the device a number (2, 3… recorded on the `lanid` line in its conf file; the number never changes and is never reused after deletion). When setting up a forward, the guest requests the number from that machine (which must be online, and the guest must have a port pass for the device) and listens on `127.a.b.N` and `…::N` (write the same digits in both addresses).
- Loopback interface: No virtual network adapter is installed. Addresses are added to the system's built-in loopback interface. On Linux and Windows, `127.x` addresses already work, and the daemon adds the IPv6 addresses itself (running as root / SYSTEM, re-adding them at every boot). On macOS, both address types require aliases. When you set up a forward, the terminal prompts you once for your password on this machine. The aliases are then added automatically at boot (`/Library/LaunchDaemons/com.custhub.lo.<address>.plist`). If an address cannot be used, the list shows why (run `custhub forward ip` to add missing addresses).
- Specifying a local `IP:port` makes the forward listen only on that address (e.g. `127.0.0.1:8080` or `[::1]:8080`). `--lan` listens on all addresses (`0.0.0.0` and `::`) so other devices such as phones can use the forward. In this mode, each port can be forwarded to only one machine.

Traffic automatically takes the best available path: a direct IPv6 link, punching, or UDP. If all fail, a reachable node relays the traffic (end-to-end encryption prevents the relay from reading the contents). Every connection carries the guest's pass for the service `port:<port>` or `port:<LAN-IP:port>` (`port:*` covers both; TCP and UDP on the same port share one pass and one `expose` entry). Connections without a valid pass are refused. Both exposed services and forwards are saved in the conf file (`allow` and `forward` lines).

UDP: Each local client (source IP:port) gets one session. Each datagram reaches the other end intact (no splitting or merging at the datagram level; the tunnel handles fragmentation and reassembly internally, so large datagrams are independent of the path MTU, up to 65400 bytes; larger datagrams are dropped). There is no queue. If the tunnel cannot keep up, packets are dropped and counted (for real-time streams, dropping packets is preferable to delaying them). The `custhub forward` list shows session and packet drop counts. Each forward supports up to 16 clients, and both ends release idle sessions after 60 seconds. The tunnel itself uses reliable transport (TCP / KCP), so packet loss on the network appears as latency jitter rather than packet loss. The remote machine must run version 0.3.68 or later (feature `udpfwd`). For older versions, the list shows “the remote version does not support UDP forwarding (udpfwd), waiting for its upgrade”.

### File transfers

```sh
custhub send local-file A-2 remote-path              # If the remote path is an existing directory or ends in / or \, save the file there under its original name
custhub pull local-path A-2 remote-file              # If the local path is a directory, save the file there
```

The local path always comes first, followed by the remote machine and path. A pass with either `file` or `sh` works. Paths containing Chinese characters and spaces are supported. Once the transfer completes, custhub verifies the entire file using BLAKE2b and discards it if the hashes don't match. If the connection drops mid-transfer, custhub automatically reconnects within the same invocation and resumes from the point the receiver reached (it gives up only after 6 consecutive attempts with no progress; `reconnects` in the `--json` output is the number of reconnection attempts). Even after custhub gives up, running the same command again resumes the transfer (the partial file is saved as `destination.<first 8 characters of the hash>.custhub-part`). Transfers are limited to one file at a time.

### Check status, test speed, and troubleshoot

```sh
custhub ping A-2                                     # All direct links to A-2 (TCP over IPv4 / IPv6, UDP) and their latencies, with the active link marked
custhub netcheck [A-2] [--json]                      # Network status: addresses, inbound TCP / UDP, UPnP, IPv6, punching, NAT type, latency of each direct link
custhub bench A-2 [seconds] [--via-relay]            # Upload and download speeds (uses the usual encrypted stream; requires an sh pass; skips the test by default if there is no direct link)
custhub log [A-2] [--grep keyword] [--lines N]       # Logs; omit the name for this machine
```

Running `netcheck` or `log` on another machine is read-only. A pass with either `info` or `sh` is sufficient. By default, `bench` only runs when there is a direct link. Testing through a relay measures the relay's bandwidth and uses its uplink (the relay could be a customer's machine). To run the test anyway, add `--via-relay`.

**Access logs**: Each machine logs two lines for every accepted connection: `access start` (who connected, what they opened, and whether the link was direct or which machine relayed it) and `access end` (duration in seconds and bytes sent and received). Rejected connections are logged as `access denied` with the reason. Run `custhub log A-2 --grep access` to see who used what on A-2 and when. When the log exceeds 1 MB, it rotates to `.1` (only one previous log is kept). Rotation works without restarting the daemon.

`ping`, `netcheck`, `bench`, `send`, `pull`, `inventory`, and `exec` all support `--json`.

### Waiting, Events, and Alerts

```sh
custhub wait A-2 version 0.3.49 [--timeout seconds]  # Wait for a condition: online offline reachable direct version; return 4 on timeout
custhub watch [--json] [--notify]                    # Continuously monitor events: machines coming online or going offline, version changes, capability changes, and direct connections
custhub alerts on | off | status                     # For the current user on this machine: automatically run watch --notify in the background at login
```

Alerts cover only three conditions: a machine has been offline for 10 minutes, its version has been behind the latest on the network for 30 minutes, or its capability has dropped. Whoever manages the machines should enable alerts. Automatic startup at login uses native OS mechanisms (Mac Login Items, Windows scheduled tasks triggered at login, Linux desktop autostart), as do notifications (Mac Notification Center, Windows 10/11 system notifications, Linux notify-send; Windows 7 has no system notifications). Alerts also appear on the message line in the terminal interface.

### Terminal interface

Run `custhub` to see the machine list (online status, version, capabilities, direct connection or which machine acts as the relay, TCP / UDP). Select a machine and press Enter to open a shell, `v` to view passes on this machine, `i` to install a pass someone sent you, `e` to edit the selected machine's aliases, or `f` to view forwards and open ports on this machine and the forwarding addresses of all machines (the selected machine's details also show its aliases and addresses). Press `u` to unlock the master key and enable admin functions: `a` to approve a machine waiting to join, `s` to sign a pass, `n` to get a one-line join command for a new machine, `d` to remove a machine from the member list, or `l` to lock the master key.

### For AI agents

The instructions are in `skills/custhub/SKILL.md` (in Claude Code skill format, but other AI agents can read them too). Start with `inventory --json` to get an overview, use `exec` instead of sending keystrokes to the terminal, and ask a human to sign a pass if access is denied.

## Joining the network in detail

**Installing from a machine on the network (works on Win7 too)**: The administrator runs `custhub line` (or presses `n` in the interface) to get a one-line command that uses the address of a machine on the network **reachable from both inside and outside the LAN**. Each reachable machine periodically fetches the join script from its own public address (a loopback self-test; see `custhub netcheck` for the results). Other machines test whether they can connect from outside the LAN. The self-test checks whether the address also works from inside the LAN. If the router does not support NAT loopback (hairpinning) or has it disabled, new machines on the same LAN cannot reach the machine at its public address, so custhub leaves it out of the join command. Only if no machine passes the self-test does custhub fall back to one that works from outside only. The first line warns that machines on the same LAN cannot use this command:

```
powershell -c "start powershell -verb runas -args '-NoExit -c iex(New-Object Net.WebClient).DownloadString(''http://IP:8444/ps1'')'"; curl -fsSL http://IP:8444/sh|sh
```

On Windows, paste the command into Win+R / cmd / PowerShell (a UAC prompt appears). On Mac / Linux, paste it into a terminal. Every machine caches all artifacts from the latest release (binaries for all platforms, join scripts, and source code, with a manifest signed by the master key) and serves them over read-only HTTP on its listening port using the same paths as the GitHub Release. This lets machines install custhub even if they cannot reach GitHub over HTTPS. Note that plain HTTP does not protect against tampering in transit. The join script checks the binary's sha512 hash against the manifest, but the script itself is not verified.

**What gets installed**: The join script downloads the binary for this platform (using a mirror if GitHub is unreachable), checks its sha512 hash against the release manifest, installs it in a system directory, registers it as a system service, and checks in with the network. The `custhub` command is added to PATH (Linux / macOS `/usr/local/bin`, OpenWrt `/usr/bin`, user mode `~/.local/bin`; on Windows, the installation directory is added to the system PATH).

**Who can use custhub on this machine**: The account that runs the join command (the original account when using sudo) is added to the local `custhub` group. After logging in again, that account can run `sh / connect / ls / pass` without sudo. Add other accounts with `sudo custhub user add <account>` (use `user del` to remove them and `user ls` to list them). Accounts in the group cannot access the node key, but they can use this machine's passes to access other machines. Add trusted people only. `join`, `remove`, `user`, and `key` require root. If you are not root, custhub automatically uses sudo (on Windows, it prompts you to use a terminal opened with "Run as administrator").

**Android**: Run the join command in `adb shell` (no root required; custhub installs in `/data/local/tmp/custhub`, runs as the adb user, and defaults to `relay off` and `upnp off`). If root access is available and `/data/adb/service.d` exists (Magisk or similar), custhub automatically installs a startup script that starts custhub at boot and restarts it if it crashes. Without root, custhub warns that it will not come back after the phone restarts. For installations made with an older version, the daemon adds the startup script automatically after an upgrade.

**Uninstalling**: `custhub remove` (removes the service, PATH entry, and installation directory together).

## Administrators

On your own computer, install custhub in **user mode** (installs in `~/.custhub`, runs from your own login items, no root required):

```sh
custhub join --user --github <owner>/<repo>
```

```sh
custhub key unlock | lock | status
custhub key pending                                  # Machines waiting for approval, with join codes
custhub key approve R44-CQP [name]                   # Approve; omit the name for automatic numbering (the remote host name is saved in the notes)
custhub key rename A-3 office-pc                     # Rename (the number will never be reassigned)
custhub key remove office-pc                         # Remove from the member list
custhub key pass --to A-2,A-7 [--for name] [--svc "sh file port:3389 info"] [--hours 2]
custhub key pass --to A-2 --for sam --cmd "systemctl restart cups"    # Restricted command: the shell may only run this command
custhub key pass --to A-2 --for sam --svc drop --path /srv/inbox     # Drop box: only new files may be uploaded to this directory
custhub line                                         # One-line join command for a new machine
```

**Granting access to an engineer**:

1. The engineer joins the network as usual (user mode is recommended on a personal Mac: `curl … | CUSTHUB_JOIN_ARGS=--user sh`) and gives the join code to the administrator.
2. The administrator runs `custhub key approve <join code> alex`, then `custhub key pass --for alex --to web1,web2 --hours 8`, and sends the resulting `alex.pass` file to the engineer.
3. The engineer runs `custhub pass alex.pass`, then `custhub sh web1`. Running `custhub pass` without arguments lists the passes on this machine and the time remaining on each.

Services available in a pass: `sh` (terminal access, command execution, speed tests), `file` (file transfers), `info` (read-only access to network status and logs), and `port:N` (access to a port on this machine). `sh` includes `file` and `info`. Passes default to 2 hours, with no upper limit on duration (`--hours 0` = permanent).

**Restricting access** (for people who don't need full access):

- `cmd` (`--cmd "command"`): The shell runs only the command specified in the pass, regardless of which command the user requests or whether they request an interactive session. This works like OpenSSH's ForceCommand. It does not include file transfers, log access, or speed tests.
- `file` + `--path dir`: File transfers are restricted to this directory (paths must still be inside it after resolving symbolic links and `..`). Relative paths are resolved from this directory, so the pass holder doesn't need to know its absolute path on the remote machine.
- `drop` + `--path dir`: A drop box that only allows new files to be uploaded to the directory. Files cannot be downloaded or overwritten. If a customer needs to send you files, sign a `drop` pass for the customer's machine.

Restricted passes contain additional `cmd` / `dir` lines. Older versions don't recognize these lines and reject the entire pass, so a restricted pass cannot grant full access on an older machine. If `svc` also contains `sh`, you'll see a warning when signing the pass: a shell reaches the whole disk, so `--path` restricts nothing.

### Setting up the network for the first time

1. Run `custhub key unlock`. If there are no nodes yet, it prints the master public key derived from the passphrase.
2. Run `custhub keygen /opt/custhub/node` on each machine that will serve as a seed (a server with a public address) and `custhub keygen ~/.custhub/node` on the admin computer. Record the public keys.
3. Write the initial member list, sign it, and generate the seed:
   ```
   custhub-mesh-trust 1
   node  seed1 <public-key> <public-address>:8444
   node  admin <public-key>
   --end--
   ```
   ```sh
   custhub key sign-trust content --master "ssh-ed25519 AAAA…" --out trust
   custhub key seed --trust trust --master "ssh-ed25519 AAAA…" --github <owner>/<repo> --out custhub3.seed
   ```
4. Publish a release (see “Development”), then join the seed machines and the admin computer to the network as usual. Allow both TCP and UDP on port 8444 in the firewall / security group for each seed machine.

Addresses in the member list are used only during initial network setup (the legacy syntax `relay <name> <public-key> <address>` is still supported). After that, the member list determines membership only. Each update to the member list automatically removes these addresses.

## How It Works

### Finding peers: reachability, the address book, and seeds

- **Reachability** is determined by each machine independently. Once it passes a connect-back test and completes the observation period (5 minutes by default, with a connect-back test every minute and the timer resetting on any failure), it declares itself reachable in its **position record**. When UPnP is available, it automatically opens a port on the router. If multiple machines on the same LAN need port 8444, they automatically try successive ports to avoid conflicts.
- **Address book** (`peers` in the node directory): Each machine records the reachable addresses it has seen and uses them to find peers after a restart. Machines that were reachable before a restart skip the observation period. If a machine restarts during the observation period (for example, during an upgrade), it resumes where it left off (`obs`).
- **Seed**: Seeds distributed to new machines include reachable addresses from the address book (`hint` lines). Once a new machine joins, it saves these addresses in its own address book. Incorrect addresses are harmless because public keys are verified during the handshake. If a machine cannot connect to any peer for more than 1 minute, it automatically fetches the latest `custhub3.seed` from the publication source.
- Being reachable serves just one purpose: allowing new machines to find a node when they first contact the network. Every node can provide other forms of assistance (relaying traffic, checking mappings, handling check-ins, and accepting guests).

### Direct connections: LAN, punching, UDP, and dual stack

Machines connect directly whenever possible and use another machine as a relay only when a direct connection fails. The same rules apply to every machine, without exception.

- **Direct LAN connections**: A machine listening on all addresses writes all its LAN IPv4 addresses to its position record (`endpoint=`). Other machines try these addresses in rotation with its public addresses and keep whichever ones work. Machines on the same LAN naturally communicate over the LAN. If only LAN endpoints are available and the other machine is unreachable, the retry interval increases to 1 minute.
- **TCP punching**: When neither machine accepts inbound connections, each uses its fixed punch port (listening port + 10) to ask two different members what its public address is (STUN, `/whoami`). It writes the address to its position record (`punch=`) only if both answers match. Different answers indicate symmetric NAT, so it advertises nothing. When both machines have punch endpoints, they dial each other once per second during the same time window (the first 6 seconds of every 15-second interval). As the handshake packets cross, both NATs open up, establishing a single TCP connection. The machine with the smaller public key acts as the Noise initiator.
- **NAT type**: Machines with a listener use a fixed port (listening port + 2). The local firewall automatically allows traffic on this port to prevent the firewall itself from causing a false `port-restricted` result. Machines without a listener open a temporary port. Both use a port separate from the UDP link port, which has already communicated with every member. Each machine asks two reachable nodes with different public IPs what mapping they see. Different mappings indicate symmetric NAT. If the mappings match, the machine asks others to send packets containing a secret token to the mapping to determine whose packets get through. If a machine it has never contacted gets through, the NAT is full cone. If only a reachable node it queried can get through from a different port, the NAT is address-restricted cone. If neither gets through, the NAT is port-restricted cone. For symmetric NAT, the machine also tests the port allocation pattern. It opens 5 temporary ports in quick succession and queries the same reachable node from each in turn to determine whether the NAT preserves local ports, assigns public ports sequentially (a fixed, predictable increment), roughly sequentially (other connections intervene), or randomly (reports the port range containing the samples). If the two reachable nodes see different public IPs, it reports "probably a proxy or several uplinks". A machine classifies its NAT as more open only when it actually receives a packet. It retests after 10 minutes if it does not detect full cone NAT, after 30 minutes if it does, and immediately whenever the network changes. The result goes into the position record (`|n=`). `netcheck` explains it in plain English, and `inventory` appends it to the capabilities column, for example `IPv6(full cone)`.
- **Mapped public addresses (full cone NAT automatically counts as public)**: A node classified as full cone that has no fixed public IPv4 address (for example, a router behind an ISP's CGNAT) maintains a persistent connection from its punch port (listening port + 10) to a reachable node so the ISP's NAT keeps the mapping. It also listens on the same port using port reuse, and the local firewall automatically allows traffic on that port. Once a minute, it asks the reachable node over this link what address it sees. That address is the current entry. Whenever an entry first appears or changes, the node immediately asks a directly connected member to dial back at that address. A Noise handshake proves that the connection reaches this machine. If the connect-back test succeeds, the node advertises the entry as a reachable address in its position record, marked `|m=1` (mapped, subject to change). The record propagates across the entire network over existing links within seconds. Other machines dial it directly as usual, and it can also relay traffic for others. Redialing / IP changes: If the link used to keep the mapping goes down, the node immediately dials another reachable node, queries the new entry, verifies it, and republishes it. It immediately stops advertising the entry if it goes unconfirmed for more than 150 seconds, verification fails, or the NAT is no longer full cone. The capabilities column distinguishes fixed and mapped addresses: `Public` / `Public (mapped)`, `Dual stack` / `Dual stack (mapped)`. `netcheck` includes a "Mapped entry" line showing the current entry, how many seconds ago it was confirmed, and how many minutes ago it passed a connect-back test. This replaces NATMap.
- **DHT fallback (optional, no dependency)**: Nodes with an entry (fixed public IPv4, mapped public IPv4, or reachable IPv6) sign it and publish it to the BitTorrent Mainline DHT as a BEP44 mutable record. The key is the node's ed25519 public key, the salt is `custhub`, and the value is `custhub1 v4=… m=… v6=… t=…`. Nodes publish immediately when an entry changes (seq = current time in seconds), refresh unchanged entries every 45 minutes (DHT records expire after about 2 hours), and overwrite the old record with an empty one when the entry disappears. When this machine is isolated (no links for 1 minute), it looks up the entries of members on the member list in the DHT in rotation. It verifies signatures using the public keys on the member list, rejects records older than 3 hours, and adds any entries it finds to the address book for dialing. It operates only as a client (queries include `ro=1`). It bootstraps from public routing nodes run by the BitTorrent community, using built-in IPs if DNS responses are poisoned. It saves nodes that responded to `<directory>/dht.nodes` for direct use next time. SHA1 and bencode are implemented in-house with no external libraries. custhub only transports and caches these records. Position records distributed within the network remain the primary mechanism. `custhub dht` shows publication status, `custhub dht get <name>` queries the DHT directly, and `custhub dht selftest` publishes a record with a temporary key and reads it back to test connectivity.
- **DNS TXT fallback (optional, no dependency)**: When isolated, this machine also queries TXT records on a domain you control, in addition to fetching the seed from GitHub and querying the DHT. The administrator adds several nodes with **fixed public IPs**, one record per node in the format `custhub1 <node public key> <IPv4:port>` (`custhub dns` prints suggested records. Mapped entries can change, so leave them out). The records are unsigned. They provide only candidate addresses, and the public key is checked during the handshake when dialing, so a bogus entry cannot establish a connection. The seed distributes the domain in its `dns` line (use `custhub key seed --dns <domain>`, or add `dnsseed <domain>` to a reachable node's conf so seeds issued within the network include it). When a machine joins, it saves the domain as `dnsseed` in its conf. custhub constructs DNS messages itself and sends them over UDP without external libraries. It uses the system resolvers (`/etc/resolv.conf` or Windows network adapter settings). You can specify a resolver with `dns_server IP[:port]` in the conf. It queries every 2 minutes while isolated and stops once connected.
- **UDP links (hot standby)**: Each machine opens UDP on the same port number as its TCP listener and maintains a UDP link to every online member. Each link carries the same Noise handshake and frames over KCP (`src/vendor/ikcp.c`, stream mode, MTU 1200). Machines try LAN endpoints, reachable addresses, and UDP punch endpoints in rotation. Traffic normally goes over TCP. If TCP goes down, new traffic immediately switches to UDP without redialing. UPnP also maps UDP, and the machine asks a member outside its LAN to send a packet containing a secret token for verification. It reports "inbound UDP is open" only after receiving the packet and rechecks every 10 minutes.
- **Dual-stack hot standby**: When this machine has a public IPv6 address, it listens on both IPv4 and IPv6, runs separate self-tests for each address family, and determines reachability independently for each. When the other machine is reachable over both, it keeps both links up. New traffic prefers IPv6 and immediately switches to IPv4 if the IPv6 link goes down. The machine advertises the network interface's stable IPv6 address and excludes temporary addresses. On Windows, custhub adds a firewall rule to allow its own traffic at startup. You can specify `listen6` / `announce6` in the conf.
- **Outbound connections through an HTTP proxy**: Some machines can access the internet only through a proxy (corporate networks or firewalls that allow only proxy traffic). With `proxy host:port` in the conf, after 2 consecutive failed attempts to dial a member directly, the machine dials through the proxy (HTTP `CONNECT`). It then alternates between direct and proxy attempts, returning to direct connections when the network recovers. The proxy simply carries the end-to-end Noise connection and cannot see its contents. Links through a proxy do not reveal this machine's actual public address, so they are excluded from mapping queries, NAT classification, and punching. Only ordinary HTTP proxies that do not decrypt TLS are supported (Clash / mihomo HTTP listeners, Squid, and most corporate proxies). Proxies that decrypt TLS to inspect traffic are unsupported because they would require a bundled TLS implementation, violating the rule that "all cryptography must use Monocypher exclusively". During `custhub join`, custhub automatically detects the installing user's proxy (`HTTPS_PROXY` / `HTTP_PROXY`, plus the current user's system proxy settings on Windows), writes it to the conf, and notifies the user. Use `--proxy host:port` to specify a proxy or `--proxy off` to disable proxy use. Note that `sudo` clears proxy environment variables by default. Use `--proxy` in that case.
- **Relay**: When there is no direct link, this machine selects the lowest-latency member among those directly connected to both machines and relays traffic through it. The relay itself need not be a reachable node. Each relayed stream has an additional layer of end-to-end encryption, so the relay can see only which machines are communicating.

### Route selection, speed, and self-repair

- **Latency-based route selection**: Each direct link uses timestamped heartbeats to measure round-trip latency (every 5 seconds when there is traffic). New connections use the link with the lowest latency measured in the last 30 seconds, with a preference for IPv6 > IPv4 > UDP. Switching to IPv4 requires it to be at least 20 ms faster than IPv6, and switching to UDP requires it to be at least 5 ms faster than TCP.
- **Automatic window adjustment**: Each stream initially allows the peer to have 256 KB of data in flight. The window doubles as long as the receiver can keep up, up to 8 MB per stream, with a total of up to 64 MB of additional window space across all streams. On a link with a 50 ms round-trip time, throughput increases from about 5 MB/s to about 50 MB/s.
- **Immediate reconnection on network changes**: The addresses of this machine are checked every 2 seconds. Any change triggers fresh mapping and UPnP checks, new connect-back tests, new connection attempts, and UDP rebinding. All links immediately send a heartbeat, and any link that receives no reply within 3 seconds is closed.
- **UPnP self-repair**: If the router reports an active mapping but the connect-back test fails (for example, because a router firewall reload cleared the forwarding rules), the mapping is deleted and requested again, at most once every 5 minutes.

### Upgrades and Compatibility

- **Self-upgrade**: Each machine fetches the signed release manifest from GitHub Releases. If a machine on the network already has the new version, other machines try to fetch it from the network first and fall back to GitHub if that fails. Each machine caches the latest release artifacts and keeps a copy of the last executable it ran. After switching to the new version, it runs it on a trial basis and automatically rolls back if it cannot connect to the network.
- **Version numbers**: Starting with 37, versions use a single number (`v37`, `v38`, etc., incremented by 1 with each release). Earlier versions used three components (0.3.70). Older versions compare all three components and treat 37 as 37.0.0, so they still recognize it as newer and upgrade to it.
- **Feature negotiation**: Each machine advertises the features it supports in its position record (`|f=`, the `features` field in `inventory --json`). Before using a feature, custhub checks whether the remote machine supports it. If it does not, custhub immediately reports that “the remote version (%s) does not support %s yet, try again after it upgrades itself”. It never infers support from version numbers, so it identifies supported features correctly even when different versions run on the same network.

## Security model

- **Links**: Noise IK (X25519 / ChaCha20-Poly1305 / BLAKE2b) runs over TCP / KCP. Only public keys on the member list are accepted. Streams relayed through another machine get an additional layer of end-to-end Noise encryption.
- **Signatures**: The master key signs the member list, release manifests, passes, and seeds using the same format as `ssh-keygen -Y sign` (ssh-keygen can also verify the signatures).
- **Passes**: Each pass is bound to the holder's node public key and specifies which machines the holder can access, which services they can use, and how long the pass is valid. The receiving machine verifies the pass independently, without consulting any central authority. A machine outside the member list can also join the network as a guest with a pass, but can only connect to the machines listed in that pass.
- **Master key**: 12 words → scrypt(N=2^17, r=8, p=1) → ed25519. The private key is never written to disk and is held only in ssh-agent. No machine has special privileges. Only the master key authorizes approvals, pass issuance, and releases.
- **This machine**: Only root / administrators can access the node key, passes, and logs. The `custhub` group can read only conf and the control token (POSIX: node directory 0710, both files 0640 root:custhub; Windows: the local custhub group has read access only to these two files). Access to the local control port requires a token generated randomly at each startup.

## Platforms

| | Service | shell |
|---|---|---|
| Linux (x86_64 / arm64 / armv5 / mips / mipsel, statically linked with musl) | systemd | Pseudoterminal |
| OpenWrt | procd | Pseudoterminal |
| macOS (arm64 / x86_64) | launchd | Pseudoterminal |
| Windows 10 1809 and later (x64 / x86) | Scheduled task (SYSTEM) | ConPTY for interactive sessions, pipes for command execution |
| Windows 7 / 8 / 8.1 (x64 / x86, compatibility module `plat_win7.c`, linked with msvcrt) | Scheduled task (SYSTEM) | Pipes with line editing and echo handled by the daemon (no ConPTY); no terminal UI |

## Development

```sh
./build.sh                                           # Build ./mesh on this machine (custhub itself, for testing)
./build.sh release                                   # Cross-compile all release targets (requires zig) → dist/out/
tests/run-all.sh [suite …]                           # Run all POSIX acceptance tests in parallel in a Debian container (about 8 minutes; JOBS=number of parallel jobs)
tools/l10n.py sync                                   # Collect new UI strings and add missing translations (runs automatically at release time)
dist/ship.sh "notes"                                 # Release: clean working tree, all acceptance tests passed → sync public repository → release.sh
dist/release.sh <owner>/<repo> [--dry]               # Release only: build, sign the release manifest and seeds (master key must be unlocked), run gh release create
```

### Directories

| Directory | Contents |
|---|---|
| `src/` | C source code, translation table `l10n.inc`, third-party libraries in `vendor/` |
| `tests/` | Acceptance test scripts |
| `dist/` | One-line join script, release scripts |
| `tools/` | Localization tools |
| `skills/` | Usage instructions for AI assistants |

### Language Support

Source code, logs, `--json` output, and data exchanged between machines are all in English. User-facing text is available in English, Simplified Chinese, Spanish, Portuguese, French, Russian, and Japanese. By default, custhub uses the system language. Set `CUSTHUB_LANG=en` to specify a language explicitly. Unsupported languages fall back to English.

Write new features in English as usual and mark user-facing text as follows:

- `T("…")`: For text displayed immediately. Looks up the translation for the current language.
- `N_("…")`: For text stored for later use or sent to another machine. Keeps the text in English. Use `Tx(value)` to translate it when displayed.
- Log messages (`logf_`) do not need to be marked.

Each local build automatically collects new strings in `src/l10n.inc` and reports any issues. The release process automatically fills in missing translations (using the local codex or claude CLI). It stops the release if any translations are missing, format specifiers do not match, any strings are unmarked, or the source code contains text in a language other than English. You can edit translations directly in `src/l10n.inc` without having your changes overwritten. To add a language, add an entry to both `LANGS` in `tools/l10n.py` and `CODE` in `src/l10n.c`.

### Tests

All tests are in `tests/`.


| Test | Coverage |
|---|---|
| `purity.sh` | Core files contain no conditional compilation and use only C99 standard headers (all system-specific code is confined to platform modules) |
| `pass-test.sh` | Pass verification and signing |
| `core-test.sh` | Two reachable nodes + a node behind NAT + a guest: connectivity, high traffic volumes, forwarding nodes cannot read the content, switching nodes, address changes, fallback, and access denial |
| `role-test.sh` | Reachability self-check, observation period, registration / approval |
| `lan-test.sh` | Direct LAN connections: two unreachable nodes connect using the LAN endpoints they each advertise |
| `punch-test.sh` | TCP punching: mapping discovery, endpoint propagation via position records, and simultaneous dialing by two unreachable nodes to establish a direct link (iptables drops RST packets to simulate NAT) |
| `udp-test.sh` | UDP links: mapping discovery, punching, handshake and frames over KCP; 1 MB arrives intact despite 20% packet loss |
| `v6-test.sh` | Dual stack: IPv4 and IPv6 reachability is assessed separately; both links stay active for immediate failover, with IPv6 preferred and IPv4 taking over as soon as IPv6 fails |
| `map-test.sh` | Network namespaces simulate a full-cone NAT router: detect full-cone NAT → keep the mapping → run a connect-back test → publish the entry (public IP (mapped)) → other nodes connect directly; after a simulated redial changes the public IP, the node tracks the new entry and other nodes obtain the new address and reconnect directly; the entry is withdrawn when the NAT is no longer full-cone |
| `dht-test.sh` | Mock DHT node in Python: a reachable node publishes its entry, an isolated node with only an old address in its member list discovers the new entry via the DHT and connects, `dht get` queries the DHT directly, and tampered records (signature mismatch) are rejected |
| `dns-test.sh` | Mock DNS server in Python: an isolated node with only an incorrect address in its member list finds the peer via a TXT lookup and connects; malformed records, records for nonmembers, and this machine's own records are ignored; lookups stop once connected |
| `proxy-test.sh` | Mock HTTP proxy in Python: when direct connections are always refused, the node connects through the proxy (CONNECT) and can transfer files; proxy 403 errors are clearly explained; the proxy is never used when direct connections work |
| `fwd-test.sh` | Service forwarding: expose ports / LAN devices, forward local ports to them (including a 1 MB transfer), reject requests with an explanation when the service was never exposed, exposure was withdrawn, or the pass is missing, and preserve forwards across restarts |
| `nat-test.sh` | Network namespaces simulate a router: detect full-cone, address-restricted, port-restricted, and symmetric NAT, as well as no NAT; `inventory` on another machine reports the same result |
| `net-test.sh` | Heartbeat-based latency measurement, `ping` / `netcheck`, immediate reconnection on network changes, automatic window adjustment under high latency |
| `decentral-test.sh` | Decentralization: an unreachable node acts as a relay after the only reachable node shuts down; a new machine registers with an unreachable node |
| `file-test.sh` | File transfers: send / pull, transfer into a directory, paths containing Chinese characters and spaces, resuming interrupted transfers, automatic reconnection when the link is cut mid-transfer (completion in a single invocation, no simultaneous writes from both ends, bounded retries, no reconnection with older peers), content verification, and permissions |
| `exec-test.sh` | inventory, parallel exec across multiple machines, grouping identical output, exit codes, `--json`, timeouts, offline machines, and insufficient permissions |
| `alerts-test.sh` | Alerts: on configures automatic startup and starts alerts immediately, status reports their state, off removes automatic startup and stops alerts |
| `sh-test.sh` | Shell: commands, exit codes, large output, interactive use, window size, Ctrl-C, and cleanup |
| `upnp-test.sh` | Automatic UPnP mapping (mock router) |
| `rel-test.sh` | Release artifacts: GitHub, package retrieval from within the network, caching, read-only HTTP, retaining only the latest version, staged rollout, invalid sha512, and rollback |
| `join-test.sh` | Joining (dry run, no system changes), user mode, permissions, control token, and uninstallation |
| `admin-test.sh` | Administration: unlocking (compared against the reference implementation), approval, removal, seeds, release manifests, and initial network creation |
| `group-test.sh` | Who can use custhub on this machine: the custhub group, `user add / del` (requires root, runs only in a container) |
| `alias-test.sh` | Aliases: add / list / delete, separate storage for human and AI aliases, acceptance wherever a machine name is allowed, no guessing when an alias refers to multiple machines, rejection of invalid aliases, storage only on this machine, and persistence across restarts |
| `tui-test.sh` | Terminal UI: simulated keystrokes in a pseudoterminal, lists, approval, pass signing, aliases, and forwarding addresses |
| `dist-test.sh [win-host local-address]` | One-line bootstrap script |
| `win-test.sh` / `win-cross-test.sh` / `win-install-test.sh` / `posix-install-test.sh` | Tests on real machines: Windows platform module, cross-machine operation, actual installation → upgrade → uninstallation |

### Code Layers

All files are under `src/`.

| Layer | Files |
|---|---|
| Command line, user interface, control port | `main.c` `tui.c` `app.c` |
| Tools for humans and AI | `alias.c` (aliases) `exec.c` (run commands on multiple machines) `file.c` (file transfers) `bench.c` (speed tests) `info.c` (read-only inspection) `events.c` (events and alerts) |
| Services (shell / ports / package retrieval) | `svc.c` `sh.c` `rel.c` |
| Passes | `pass.c` |
| Connectivity (links, forwarding, peer discovery, self-checks, punching, NAT types, UDP, UPnP) | `link.c` `hop.c` `disc.c` `qual.c` `punch.c` `nat.c` `map.c` `dht.c` `dnsseed.c` `udp.c` `fwd.c` `upnp.c` |
| Identity (handshakes, signatures, password-based key derivation) | `noise.c` `sig.c` `sshsig.c` `kdf.c` `b64.c` |
| Deployment / administration | `join.c` `key.c` |
| Shared utilities | `util.c` `l10n.c` (multilingual support) |
| Platform modules (select one at compile time) | `plat_posix.c` / `plat_win.c` + version-specific module `plat_win10.c` or `plat_win7.c`, interface `plat.h` |

## License

GPL-3.0. Monocypher in `src/vendor/` is dual-licensed under CC0-1.0 / BSD-2-Clause (see `src/vendor/LICENCE.md`). KCP (`src/vendor/ikcp.c`, version 1.7) is licensed under the MIT License (see `src/vendor/LICENSE-kcp`).
