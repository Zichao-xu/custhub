# custhub reference

[Home](../README.md) · [简体中文](guide.zh-CN.md) <!-- l10n-ok -->

## Everyday Usage

### Network overview

```sh
custhub                                              # Terminal interface (see below)
custhub ls                                           # Who's on the network and whether they're reachable
custhub inventory [--json]                           # all machines: OS, model, version, capabilities, and link from here (reads position records without connecting to the machines)
```

`inventory --json` lists each machine's supported operations in the signed `features` field. Look for `file.read`, `file.write`, `file.list`, `info.read`, `photos.read`, `photos.write`, `device.status` and `compute.hash`. These labels grant no access. [Scoped passes](#scoped-passes) require the target to advertise `grants`.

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

<a id="port-forwarding"></a>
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

### Scoped passes

To share an existing folder on `nas` with the admin computer for one hour, run the first two commands. Use the printed grant ID in place of `GRANT_ID`. `capabilities` asks the target which operation the pass allows and when it expires.

```sh
custhub key unlock
custhub key pass --to nas --path /srv/inbox --grant rw --hours 1
custhub capabilities nas GRANT_ID
custhub send note.txt nas note.txt --grant GRANT_ID --wait 60
custhub receipt nas GRANT_ID
custhub pull copy.txt nas note.txt --grant GRANT_ID
```

- Choose `read`, `write`, `rw` (both) or `once` (one new file, no downloads or overwrites). Each grant covers one caller and one target. It expires after two hours by default. Permanent grants are disabled. To authorize another machine, add `--for alex` and have Alex run `custhub pass alex.pass`. A request with `--grant` uses only that pass.
- `--wait` takes a positive whole number of seconds. Keep the command open. Only `send` and `pull` with `--grant` wait when the target is offline at the first connection. Access denials return immediately. Later interruptions follow the usual resume rules.
- An upload uses the grant ID as its task ID by default. With `receipt`, `DONE` confirms delivery and gives the byte count and BLAKE2b-256 checksum. For `PENDING`, retry with the same task, contents and destination. A completed retry returns the saved receipt. If the result is unknown, check the destination before starting another task.
- For a new upload on a reusable grant, add `--task TASK_ID` to `send` with a fresh ID of 32 lowercase hexadecimal digits. Check it with `custhub receipt nas GRANT_ID TASK_ID`.
- To stop access, run `custhub key revoke nas GRANT_ID` on the admin computer. Wait for confirmation from the target. If it is offline, retry when it returns. Delivered files stay in place.

### iPhone

The [iPhone app](../ios/README.md) joins as its own node. Import a trusted `custhub3.seed`, then have the administrator verify the code and run `custhub key approve CODE phone`. Keep the app open. Going into the background pauses work. The phone offers no shell or port forwarding.

Enable only the operations you need **before** signing passes. Turning sharing off stops access. Turning it back on or restarting the app requires fresh grants. For files, use `--to phone --path inbox` in the example above. The folder is **Files → On My iPhone → CustHub → Transfers**. Reading and writing have separate switches.

```sh
custhub key pass --to phone --svc status --grant read
custhub device phone STATUS_ID
custhub key pass --to phone --svc compute --grant hash
custhub hash phone HASH_ID note.txt
```

Use the ID printed for each service. `device` reports battery and storage. `hash` needs both computation and file reading enabled. Give it one filename directly in `inbox`. The phone reads up to 64 KiB per turn and returns only the byte count and BLAKE2b-256 checksum. Hashing and file transfers share eight slots on the target. Disconnecting cancels the calculation.

For Photos, `--svc photos --grant read` shares a copy of one image chosen on the phone. `--svc photos --grant write` only adds images. If an import is uncertain, check Photos before starting a new task.

### Send one file from a browser

Set up a [trusted HTTPS entry for visitors](../web/README.md). The visitor sends the page's temporary public key to the administrator over a trusted channel. Verify the key, replace `$BROWSER_PUBLIC` with it and choose the target and folder. For an iPhone, enable writing and use `--to phone --path inbox`.

```sh
custhub key pass --for "$BROWSER_PUBLIC" --to nas --svc drop --path /srv/inbox --grant once --hours 1 --out delivery.pass
```

Send `delivery.pass` to the visitor. They import it, check the target, folder and expiration, then send one file. Wait for the target's receipt even after the progress bar reaches 100%. Retry with the same file on the same page. Refreshing or closing the page requires a new pass.

### Web device console

Start the [web entry](../web/README.md#device-console) with `--console`. The home page still handles one delivery. Open `/console` on a phone or computer and send that tab's temporary public key to the owner. The owner chooses which of these passes to issue.

```sh
custhub key pass --for "$BROWSER_PUBLIC" --to nas --svc file --path /srv/shared --grant read --hours 1 --out files.pass
custhub key pass --for "$BROWSER_PUBLIC" --to nas --svc info --grant read --hours 1 --out info.pass
custhub key pass --for "$BROWSER_PUBLIC" --to phone --svc status --grant read --hours 1 --out phone.pass
```

Import multiple passes in one tab and switch devices. Opening a service checks access with the destination. Browse regular files directly inside the shared folder, choose a name, fetch it and save the verified copy locally. On older targets enter the file name manually. Use `rw` for transfers in both directions. Writes replace a file of the same name. Diagnostics show that device's network details, event times and event types.

For an iPhone destination keep the app open and enable the relevant actions. Use `inbox` for files. Grant photos and checksums separately as above. Removing a pass clears it from this tab. To revoke access, run `custhub key revoke NAME GRANT_ID` and wait for the destination's confirmation. A reload, tab close or session end requires fresh passes.

The CLI and assistants can use their own local grants as follows. Pass the returned `data.next` after the file grant ID for the next page. Stop at `null`. Restart from the first page if the folder changes.

```sh
custhub files nas FILE_ID --json
custhub netcheck nas --grant INFO_ID --json
custhub log nas --grant INFO_ID --json
```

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

Select a machine to see its connection and forwarding addresses below the list. Press `Tab` to reveal its join code, public key prefix and punch endpoints. Press `Tab` again to collapse. Narrow terminals use fewer columns.

Run `custhub` to see the machine list (online status, version, capabilities, direct connection or which machine acts as the relay, TCP / UDP). Select a machine and press Enter to open a shell, `v` to view passes on this machine, `i` to install a pass someone sent you, `e` to edit the selected machine's aliases, or `f` to view forwards and open ports on this machine and the forwarding addresses of all machines (the selected machine's details also show its aliases and addresses). Press `u` to unlock the master key and enable admin functions: `a` to approve a machine waiting to join, `s` to sign a pass, `n` to get a one-line join command for a new machine, `d` to remove a machine from the member list, or `l` to lock the master key.

### For AI agents

**Prefer stdio wherever the agent can run CustHub.** The same setup works on a local computer or a cloud host you control. [Join the host](#joining-the-network-in-detail) as a regular member and keep its node running. Use `custhub pass --json` to find the agent's installed [scoped passes](#scoped-passes). Replace the executable path and `GRANT_ID` below. Repeat `--grant ID` for each additional pass. No device is exposed by default. Add `--dir DIR` for a custom node directory.

```json
{"mcpServers":{"custhub":{"command":"/absolute/path/to/custhub","args":["mcp","--grant","GRANT_ID"]}}}
```

No browser, public MCP port or fixed domain is needed. The agent names the device. The local node verifies membership, discovers addresses and selects direct links or relays. A path change preserves the caller, grant and task. Targets check each operation. MCP cannot execute arbitrary commands, sign passes or manage membership. One process handles calls in order, so a slow device can delay other calls to that process.

**HTTP clients on the same host** can connect to `http://127.0.0.1:8081/mcp` if they share the node's loopback interface. A container or hosted platform has its own loopback. This example creates a temporary token. For long-term use, store it in a private directory.

```sh
umask 077
token_file=$(mktemp)
openssl rand -hex 32 >"$token_file"
custhub mcp --grant GRANT_ID --http 8081 --token-file "$token_file"
```

Set `Authorization: Bearer …` using the file contents in the client's secret settings. Keep tokens out of URLs, chat and logs. Give each agent its own grants and token. Restart the MCP process after rotating its token. For clients that require a public URL, see [optional HTTPS access](#cloud-entry-failover).

**Call the requested tool directly** when you know the target. For example, call `list_files` with `{"device":"nas"}`. Use `list_devices` to discover local scopes and transfer limits. Specify `grant` when more than one grant matches or when accessing photos. Use `check_access` only for a separate live check. Verify the operation's `ok`, `code` and receipt.

- `get_file` and `send_file` take a single filename and use `content_base64`. The default raw byte limit is one protocol message (65,535 bytes). Set `--max-bytes N` up to 32 MiB, the existing outbound buffer budget. Request `selected.jpg` for the selected photo. The CLI can stream larger files.
- Save a fresh 32-character lowercase hex `task` before uploading. A single-use drop may omit it. Use `get_receipt` with the original task. Retry with identical task, name and bytes. Never create a replacement task for an uncertain delivery.
- `device_status`, `file_checksum`, `network_status` and `recent_events` use their respective grants. See the [agent guide](../skills/custhub/SKILL.md) for results and CLI usage.

#### Cloud entry failover

**Optional for clients that require a remote URL.** The client needs Streamable HTTP and a custom Bearer token. Append `--origin https://tools.example.org` to the HTTP command above. This client depends on the hostname and certificate. Losing the domain can disable both entries. Other members operate independently.

On the node holding the grants, configure a trusted HTTPS reverse proxy to forward `https://tools.example.org/mcp` to `http://127.0.0.1:8081/mcp` over HTTP/1.1 with Content-Length. Preserve Host, Authorization and any Origin header. Both the TLS terminator and the executing node can see the content. There is no built-in OAuth flow.

Configure the client once with `https://tools.example.org/mcp`. In this example, `east` and `west` are publicly reachable members. The agent already has grants on `caller`. Substitute your own names, domain, addresses and ports.

1. On `caller`, run the MCP command above. Use the [HAProxy 2.6 example](mcp-origin.cfg) to terminate TLS on `127.0.0.1:8443` and forward to `127.0.0.1:8081`. Store a valid certificate chain and key in a PEM file readable only by the proxy. Run `custhub expose 8443`. Keep the plaintext MCP listener and control port private.
2. On an unlocked admin computer, issue a separate port pass for each entry. These examples expire after two hours. Choose an appropriate duration and renew before expiry. Deliver each pass only to its intended entry.

   ```sh
   custhub key pass --for east --to caller --svc port:8443 --hours 2 --out east.pass
   custhub key pass --for west --to caller --svc port:8443 --hours 2 --out west.pass
   ```

3. On each entry install its own pass and bind an address assigned to that machine. Allow incoming traffic through the firewall and set up any necessary public port mapping. The addresses below are documentation examples.

   ```sh
   # east
   custhub pass east.pass
   custhub forward 192.0.2.11:443 caller 8443
   # west
   custhub pass west.pass
   custhub forward 192.0.2.12:443 caller 8443
   ```

**Choose one way to reach the entries**

- **DNS with per-address health checks.** Point A or AAAA records for one hostname at both entries. Configure your DNS provider to probe each address over HTTPS, supplying the hostname in SNI and Host, validating the certificate and requiring HTTP 200 for `GET /ready`. Withdraw unhealthy addresses and restore them when ready. Probes need no bearer token. With static records alone, failover depends on the client trying another address. DNS cache, TTL and connect timeouts affect recovery.
- **Existing highly available load balancer.** For clients that pin a single IP, use the [primary and backup configuration](mcp-ingress.cfg) on your existing highly available TCP load balancer. Point DNS at its service address and configure the two entry addresses directly as backends. It checks the full HTTPS path and passes TCP through. Adding a single required proxy would introduce a failure point.

**What switches.** Entries carry encrypted TLS traffic. They need no device grants, TLS private key or client token. CustHub uses existing signed position records, direct links and relays to reach `caller` and the target. Ordinary relays never become public entries automatically. To verify failover, stop an entry and call `network_status` or `list_files` through the unchanged URL. The samples check every second and mark a backend down after two consecutive failures. DNS probe schedules depend on your provider.

**Recovery.** `/ready` reflects the proxy's latest check for the local MCP authentication challenge (401). It cannot confirm target availability or authorization. Both routes for this identity depend on `caller` being online. Other nodes and agents operate independently. Only new connections switch. If an upload loses its reply, call `get_receipt` with the original grant and task and verify size and digest. Never retry a write with a different grant or switch entries to bypass a denial or revocation.

## Joining the network in detail

**Join from a trusted file.** Run the first command on an existing member. Deliver `custhub3.seed` and the binary for the new machine through a trusted channel. Run the second command on the new machine. If you have no members yet, see [initial setup](#setting-up-the-network-for-the-first-time).

```sh
custhub key seed --github - --dns - --out custhub3.seed
custhub join --seed custhub3.seed
```

The file contains the master public key, signed membership list and known address hints. Verify the master public key with the administrator on first use. A new device needs at least one working way to contact a member. The administrator verifies and approves its join code as usual. When no suitable download peer or configured release repository is available, `custhub line` and the terminal's `n` action suggest this method.

Omitting `--github` and `--dns` inherits the current node's settings. Use `-` to omit either field on export. A rejoin preserves manually configured DNS fallback settings. The public DHT is a separate, optional discovery path. Set `CUSTHUB_DHT_OFF=1` on the node process to disable it.

**Optional install from GitHub.** Ask the administrator for the release repository and replace `<owner>/<repo>` with its owner and name.

```sh
curl -fsSL https://github.com/<owner>/<repo>/releases/latest/download/custhub3-join.sh | sh          # Linux / OpenWrt / macOS
```

```powershell
irm https://github.com/<owner>/<repo>/releases/latest/download/custhub3-join.ps1 | iex                # Windows 10 / 11, PowerShell as administrator
```

After installation, a **join code** (such as `R44-CQP`) appears on the screen. Give it to the administrator.

**Installing from a machine on the network (works on Win7 too)**: The administrator runs `custhub line` (or presses `n` in the interface) to get a one-line command that uses the address of a machine on the network **reachable from both inside and outside the LAN**. Nodes that report missing installer files are skipped. Each reachable machine periodically fetches the join script from its own public address (a loopback self-test; see `custhub netcheck` for the results). Other machines test whether they can connect from outside the LAN. The self-test checks whether the address also works from inside the LAN. If the router does not support NAT loopback (hairpinning) or has it disabled, new machines on the same LAN cannot reach the machine at its public address, so custhub leaves it out of the join command. Only if no machine passes the self-test does custhub fall back to one that works from outside only. The first line warns that machines on the same LAN cannot use this command:

```
powershell -c "start powershell -verb runas -args '-NoExit -c iex(New-Object Net.WebClient).DownloadString(''http://IP:8444/ps1'')'"; curl -fsSL http://IP:8444/sh|sh
```

On Windows, paste the command into Win+R / cmd / PowerShell (a UAC prompt appears). On Mac / Linux, paste it into a terminal. Every machine can provide all artifacts from the latest release (binaries for all platforms, join scripts, and source code, with a manifest signed by the master key; anything it does not have, it passes on from another member, or uses a configured release source if no member has it). It serves them over read-only HTTP on its listening port using the same paths as the GitHub Release. This lets machines install custhub even if they cannot reach GitHub over HTTPS. Note that plain HTTP does not protect against tampering in transit. The join script checks the binary's sha512 hash against the manifest, but the script itself is not verified.

**What gets installed**: The join script downloads the binary for this platform (using a mirror if GitHub is unreachable), checks its sha512 hash against the release manifest, installs it in a system directory, registers it as a system service, and checks in with the network. The `custhub` command is added to PATH (Linux / macOS `/usr/local/bin`, OpenWrt `/usr/bin`, user mode `~/.local/bin`; on Windows, the installation directory is added to the system PATH).

**Who can use custhub on this machine**: The account that runs the join command (the original account when using sudo) is added to the local `custhub` group. After logging in again, that account can run `sh / connect / ls / pass` without sudo. Add other accounts with `sudo custhub user add <account>` (use `user del` to remove them and `user ls` to list them). Accounts in the group cannot access the node key, but they can use this machine's passes to access other machines. Add trusted people only. `join`, `remove`, `user`, and `key` require root. If you are not root, custhub automatically uses sudo (on Windows, it prompts you to use a terminal opened with "Run as administrator").

**Android**: Run the join command in `adb shell` (no root required; custhub installs in `/data/local/tmp/custhub`, runs as the adb user, and defaults to `relay off` and `upnp off`). If root access is available and `/data/adb/service.d` exists (Magisk or similar), custhub automatically installs a startup script that starts custhub at boot and restarts it if it crashes. Without root, custhub warns that it will not come back after the phone restarts. For installations made with an older version, the daemon adds the startup script automatically after an upgrade.

**Uninstalling**: `custhub remove` (removes the service, PATH entry, and installation directory together).

## Administrators

On your own computer, install custhub in **user mode** (installs in `~/.custhub`, runs from your own login items, no root required):

```sh
custhub join --user --seed custhub3.seed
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

Standard passes support `sh` (terminal access, command execution, speed tests), `file` (file transfers), `info` (read-only access to network status and logs), and `port:N` (access to a port on this machine). `sh` includes `file` and `info`. They default to 2 hours. Use `--hours 0` for permanent access or [issue a scoped pass](#scoped-passes) for access you can revoke.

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
   custhub key seed --trust trust --master "ssh-ed25519 AAAA…" --out custhub3.seed
   ```
4. Deliver the seed to the machines that generated the keys. Run `custhub join --seed custhub3.seed` on seed machines and `custhub join --user --seed custhub3.seed` on the admin computer. Keep the original node directories. Allow TCP and UDP port 8444 on the seed machines. Add `--github <owner>/<repo>` to the seed generation command only if you want to use that repository for releases.

Addresses in the member list are used only during initial network setup (the legacy syntax `relay <name> <public-key> <address>` is still supported). After that, the member list determines membership only. Each update to the member list automatically removes these addresses.

## How It Works

### Finding peers: reachability, the address book, and seeds

- **Reachability** is determined by each machine independently. Once it passes a connect-back test and completes the observation period (5 minutes by default, with a connect-back test every minute and the timer resetting on any failure), it declares itself reachable in its **position record**. When UPnP is available, it automatically opens a port on the router. If multiple machines on the same LAN need port 8444, they automatically try successive ports to avoid conflicts.
- **Address book** (`peers` in the node directory): On restart, the node loads addresses for current members. It keeps the last well-formed address for each public key and address family. Removed members no longer occupy dial slots. Machines that were reachable before a restart skip the observation period. If a machine restarts during the observation period (for example, during an upgrade), it resumes where it left off (`obs`).
- **Seeds** include reachable addresses from the address book (`hint` lines). Joining machines save these addresses locally and verify each peer's public key during the handshake. Reachable entries help new and returning machines find the network. Other nodes can also relay traffic, check mappings, handle check-ins and accept guests.

### Reconnecting after a network split

Recovery starts after one minute by default. Set `CUSTHUB_MESH_LONELY_S` to change the delay. An isolated node looks up members in rotation. A regular node with local links can also look for a missing group.

- **A group stops responding.** If two previously connected members go quiet and one was an entry, either signed neighbor list can confirm the link. Their last updates can arrive at different times. Indirect positions get at least two publication periods (40 seconds) to avoid probing between normal updates.
- **Nodes restart with outdated addresses.** When at least two members remain unaccounted for, the node rechecks entries known from the address book or legacy signed list, even if a neighbor replays a cached position. A single sleeping peer does not trigger a group lookup. Multiple shutdowns can.
- **A recovered entry restarts during observation.** The caller retries an authenticated outbound address locally. Once the entry withdraws its announcement, that temporary candidate stays out of exported seeds.

Each node staggers its first attempt by up to 20 seconds in signed list order. It can proceed independently even if earlier members cannot query. Each node rotates through missing entries, starting 20 seconds apart and doubling the interval after each pass up to 45 minutes. Lookups can overlap across nodes. The DHT, DNS TXT and `custhub3.seed` from a release source retain their own configuration and rate limits. No coordinator or fixed domain is required. Fallbacks cannot override live peers or fresh signed positions. Verified DHT results take priority within the same lookup round separately for IPv4 and IPv6.

Once one link succeeds, the groups exchange signed positions and stop looking for members that resume updating. Requests prefer direct connections, then fewer relays and lower latency. Existing inbound links can carry requests too. Leaf devices never relay. The protocol allows up to three forwarding members. Without a usable address or a physical path, or when the only path exceeds this limit, an online indication alone does not guarantee delivery.

### Direct connections: LAN, punching, UDP, and dual stack

Machines connect directly whenever possible and use another machine as a relay only when a direct connection fails. Every member with a candidate address can enter the dial list. The connection table allows two links per member for concurrent IPv4 and IPv6 attempts. Guests, probes and other connections share the same slots.

- **Direct LAN connections**: A machine listening on all addresses writes all its LAN IPv4 addresses to its position record (`endpoint=`). Other machines try these addresses in rotation with its public addresses and keep whichever ones work. Machines on the same LAN naturally communicate over the LAN. If only LAN endpoints are available and the other machine is unreachable, the retry interval increases to 1 minute.
- **TCP punching**: When neither machine accepts inbound connections, each uses its fixed punch port (listening port + 10) to ask two different members what its public address is (STUN, `/whoami`). It writes the address to its position record (`punch=`) only if both answers match. Different answers indicate symmetric NAT, so it advertises nothing. When both machines have punch endpoints, they dial each other once per second during the same time window (the first 6 seconds of every 15-second interval). As the handshake packets cross, both NATs open up, establishing a single TCP connection. The machine with the smaller public key acts as the Noise initiator.
- **NAT type**: Machines with a listener use a fixed port (listening port + 2). The local firewall automatically allows traffic on this port to prevent the firewall itself from causing a false `port-restricted` result. Machines without a listener open a temporary port. Both use a port separate from the UDP link port, which has already communicated with every member. Each machine asks two reachable nodes with different public IPs what mapping they see. Different mappings indicate symmetric NAT. If the mappings match, the machine asks others to send packets containing a secret token to the mapping to determine whose packets get through. If a machine it has never contacted gets through, the NAT is full cone. If only a reachable node it queried can get through from a different port, the NAT is address-restricted cone. If neither gets through, the NAT is port-restricted cone. For symmetric NAT, the machine also tests the port allocation pattern. It opens 5 temporary ports in quick succession and queries the same reachable node from each in turn to determine whether the NAT preserves local ports, assigns public ports sequentially (a fixed, predictable increment), roughly sequentially (other connections intervene), or randomly (reports the port range containing the samples). If the two reachable nodes see different public IPs, it reports "probably a proxy or several uplinks". A machine classifies its NAT as more open only when it actually receives a packet. It retests after 10 minutes if it does not detect full cone NAT, after 30 minutes if it does, and immediately whenever the network changes. The result goes into the position record (`|n=`). `netcheck` explains it in plain English, and `inventory` appends it to the capabilities column, for example `IPv6(full cone)`.
- **Mapped public addresses (full cone NAT automatically counts as public)**: A node classified as full cone that has no fixed public IPv4 address (for example, a router behind an ISP's CGNAT) maintains a persistent connection from its punch port (listening port + 10) to a reachable node so the ISP's NAT keeps the mapping. It also listens on the same port using port reuse, and the local firewall automatically allows traffic on that port. Once a minute, it asks the reachable node over this link what address it sees. That address is the current entry. Whenever an entry first appears or changes, the node immediately asks a directly connected member to dial back at that address. A Noise handshake proves that the connection reaches this machine. If the connect-back test succeeds, the node advertises the entry as a reachable address in its position record, marked `|m=1` (mapped, subject to change). The record propagates across the entire network over existing links within seconds. Other machines dial it directly as usual, and it can also relay traffic for others. Redialing / IP changes: If the link used to keep the mapping goes down, the node immediately dials another reachable node, queries the new entry, verifies it, and republishes it. It immediately stops advertising the entry if it goes unconfirmed for more than 150 seconds, verification fails, or the NAT is no longer full cone. The capabilities column distinguishes fixed and mapped addresses: `Public` / `Public (mapped)`, `Dual stack` / `Dual stack (mapped)`. `netcheck` includes a "Mapped entry" line showing the current entry, how many seconds ago it was confirmed, and how many minutes ago it passed a connect-back test. This replaces NATMap.
- **DHT fallback (optional, no dependency)**: Nodes with an entry (fixed public IPv4, mapped public IPv4, or reachable IPv6) sign it and publish it to the BitTorrent Mainline DHT as a BEP44 mutable record. The key is the node's ed25519 public key, the salt is `custhub`, and the value is `custhub1 v4=… m=… v6=… t=…`. Nodes publish immediately when an entry changes (seq = current time in seconds), refresh unchanged entries every 45 minutes (DHT records expire after about 2 hours), and overwrite the old record with an empty one when the entry disappears. An isolated node looks up members in rotation. A suspected split triggers targeted lookups of missing entries. The node verifies signatures against the member list and ignores answers older than 3 hours or older than the last known position. It operates only as a client (queries include `ro=1`). It bootstraps from public routing nodes run by the BitTorrent community. While links are active it uses cached routers and numeric IPs to avoid blocking on name resolution. It saves nodes that responded to `<directory>/dht.nodes` for direct use next time. SHA1 and bencode are implemented in-house with no external libraries. custhub only transports and caches these records. Position records distributed within the network remain the primary mechanism. `custhub dht` shows publication status, `custhub dht get <name>` queries the DHT directly, and `custhub dht selftest` publishes a record with a temporary key and reads it back to test connectivity.
- **DNS TXT fallback (optional, no dependency)**: During recovery the node can also query TXT records on a domain you control. The administrator adds several nodes with **fixed public IPs**, one record per node in the format `custhub1 <node public key> <IPv4:port>` (`custhub dns` prints suggested records. Mapped entries can change, so leave them out). The records are unsigned. They provide only candidate addresses, and the public key is checked during the handshake when dialing, so a bogus entry cannot establish a connection. The seed distributes the domain in its `dns` line (use `custhub key seed --dns <domain>`, or add `dnsseed <domain>` to a reachable node's conf so seeds issued within the network include it). When a machine joins, it saves the domain as `dnsseed` in its conf. custhub constructs DNS messages itself and sends them over UDP without external libraries. It uses the system resolvers (`/etc/resolv.conf` or Windows network adapter settings). You can specify a resolver with `dns_server IP[:port]` in the conf. Each node queries at most once every 2 minutes.
- **UDP links (hot standby)**: Each machine opens UDP on the same port number as its TCP listener and maintains a UDP link to every online member. Each link carries the same Noise handshake and frames over KCP (`src/vendor/ikcp.c`, stream mode, MTU 1200). Machines try LAN endpoints, reachable addresses, and UDP punch endpoints in rotation. Traffic normally goes over TCP. If TCP goes down, new traffic immediately switches to UDP without redialing. UPnP also maps UDP, and the machine asks a member outside its LAN to send a packet containing a secret token for verification. It reports "inbound UDP is open" only after receiving the packet and rechecks every 10 minutes.
- **Dual-stack hot standby**: When this machine has a public IPv6 address, it listens on both IPv4 and IPv6, runs separate self-tests for each address family, and determines reachability independently for each. When the other machine is reachable over both, it keeps both links up. New traffic prefers IPv6 and immediately switches to IPv4 if the IPv6 link goes down. The machine advertises the network interface's stable IPv6 address and excludes temporary addresses. On Windows, custhub adds a firewall rule to allow its own traffic at startup. You can specify `listen6` / `announce6` in the conf.
- **Outbound connections through an HTTP proxy**: Some machines can access the internet only through a proxy (corporate networks or firewalls that allow only proxy traffic). With `proxy host:port` in the conf, after 2 consecutive failed attempts to dial a member directly, the machine dials through the proxy (HTTP `CONNECT`). It then switches paths after each full pass over the candidate addresses. Each address gets both a proxied and a direct attempt. A change of IPv4 candidates or local network restarts direct dialing. The proxy simply carries the end-to-end Noise connection and cannot see its contents. Links through a proxy do not reveal this machine's actual public address, so they are excluded from mapping queries, NAT classification, and punching. Only ordinary HTTP proxies that do not decrypt TLS are supported (Clash / mihomo HTTP listeners, Squid, and most corporate proxies). Proxies that decrypt TLS to inspect traffic are unsupported because they would require a bundled TLS implementation, violating the rule that "all cryptography must use Monocypher exclusively". During `custhub join`, custhub automatically detects the installing user's proxy (`HTTPS_PROXY` / `HTTP_PROXY`, plus the current user's system proxy settings on Windows), writes it to the conf, and notifies the user. Use `--proxy host:port` to specify a proxy or `--proxy off` to disable proxy use. Note that `sudo` clears proxy environment variables by default. Use `--proxy` in that case.
- **Relay**: When there is no direct link, this machine selects the lowest-latency member among those directly connected to both machines and relays traffic through it. The relay itself need not be a reachable node. Each relayed stream has an additional layer of end-to-end encryption, so the relay can see only which machines are communicating.

### Route selection, speed, and self-repair

- **Latency-based route selection**: Each direct link uses timestamped heartbeats to measure round-trip latency (every 5 seconds when there is traffic). New connections use the link with the lowest latency measured in the last 30 seconds, with a preference for IPv6 > IPv4 > UDP. Switching to IPv4 requires it to be at least 20 ms faster than IPv6, and switching to UDP requires it to be at least 5 ms faster than TCP.
- **Automatic window adjustment**: Each stream initially allows the peer to have 256 KB of data in flight. The window doubles as long as the receiver can keep up, up to 8 MB per stream, with a total of up to 64 MB of additional window space across all streams. On a link with a 50 ms round-trip time, throughput increases from about 5 MB/s to about 50 MB/s.
- **Immediate reconnection on network changes**: The addresses of this machine are checked every 2 seconds. Any change triggers fresh mapping and UPnP checks, new connect-back tests, new connection attempts, and UDP rebinding. All links immediately send a heartbeat, and any link that receives no reply within 3 seconds is closed.
- **UPnP self-repair**: If the router reports an active mapping but the connect-back test fails (for example, because a router firewall reload cleared the forwarding rules), the mapping is deleted and requested again, at most once every 5 minutes.

### Upgrades and Compatibility

- **Self-upgrade**: Members exchange signed release manifests and packages. If no member can supply an update, the node checks its configured release source, if any. The network keeps 3 copies of every package. A machine running it counts as one; for the rest, every machine computes from the same formula (public key + sha512 of the package) who keeps it, so nobody assigns anything. When a machine has been offline for 10 minutes, the next in line takes over. Machines short of storage do not take part: the space for their own upgrade comes first. As soon as the network has a newer version, a machine stops fetching the old one and upgrades itself first. Each machine also keeps a copy of the last executable it ran. After switching to the new version, it runs it on a trial basis and automatically rolls back if it cannot connect to the network.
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
| iPhone (iOS 16 or later) | Foreground app | None |
| Windows 10 1809 and later (x64 / x86; on ARM64, Windows 11 uses the x64 build and Windows 10 the x86 build) | Scheduled task (SYSTEM) | ConPTY for interactive sessions, pipes for command execution |
| Windows 7 / 8 / 8.1 (x64 / x86, compatibility module `plat_win7.c`, linked with msvcrt) | Scheduled task (SYSTEM) | Pipes with line editing and echo handled by the daemon (no ConPTY); no terminal UI |

## Development

```sh
./build.sh                                           # Build ./mesh on this machine (custhub itself, for testing)
./build.sh release                                   # Cross-compile all release targets (requires zig) → dist/out/
tests/run-all.sh [suite …]                           # Run all POSIX acceptance tests in parallel in Debian containers (JOBS controls the shared group)
tools/l10n.py sync                                   # Collect new UI strings and add missing translations (runs automatically at release time)
dist/ship.sh "notes"                                 # Actions tests and builds, the admin signs locally, Actions verifies and publishes
```

Set the Actions variable `CUSTHUB_MASTER_PUBLIC` to the SSH public key (type and key only). List public entry names in the untracked `dist/seed-entry`, separated by commas. For the first release, set `CUSTHUB_SEED_FILE` to the initial signed seed. Keep the private key on the admin machine. A push builds a candidate. Only `dist/ship.sh` completes the signed release.

### Directories

| Directory | Contents |
|---|---|
| `src/` | C source code, translation table `l10n.inc`, third-party libraries in `vendor/` |
| `tests/` | Acceptance test scripts |
| `dist/` | One-line join script, release scripts |
| `tools/` | Localization tools |
| `skills/` | Usage instructions for AI assistants |

### Language Support

Source code, logs, `--json` output, and data exchanged between machines are all in English. User-facing text is available in English, Simplified Chinese, Spanish, Portuguese, French, Russian, and Japanese.

Run `custhub lang` to see the saved and effective languages. Use `custhub lang zh` to save Simplified Chinese for your account, or `custhub lang auto` to follow the system. In the terminal UI press `g` even when locked, select with ↑↓, then press Enter to save or Esc to cancel. `CUSTHUB_LANG=en` overrides the preference at startup. Unset it to use the saved choice.

Write new features in English as usual and mark user-facing text as follows:

- `T("…")`: For text displayed immediately. Looks up the translation for the current language.
- `N_("…")`: For text stored for later use or sent to another machine. Keeps the text in English. Use `Tx(value)` to translate it when displayed.
- Log messages (`logf_`) do not need to be marked.

Each local build automatically collects new strings in `src/l10n.inc` and reports any issues. The release process automatically fills in missing translations (using the local codex or claude CLI). It stops the release if any translations are missing, format specifiers do not match, any strings are unmarked, or the source code contains text in a language other than English. You can edit translations directly in `src/l10n.inc` without having your changes overwritten. To add a language, update `LANGS` in `tools/l10n.py` and the matching `names` and `CODE` entries in `src/l10n.c`.

### Tests

All tests are in `tests/`.


| Test | Coverage |
|---|---|
| `purity.sh` | Core files contain no conditional compilation and use only C99 standard headers (all system-specific code is confined to platform modules) |
| `pass-test.sh` | Pass verification and signing |
| `grant-test.sh` | Scoped access, file list pagination, diagnostics, expiration, revocation, single-use delivery and receipts across restarts |
| `mcp-test.sh` | Stdio and loopback HTTP, grant isolation, receipts, independent callers and relay failover without external services |
| `mcp-entry-test.sh` | Two entries, two relays, TLS pass-through, health-based failover, receipt recovery, revocation and restart. The Debian test image includes HAProxy and OpenSSL |
| `core-test.sh` | Two reachable nodes + a node behind NAT + a guest: connectivity, high traffic volumes, forwarding nodes cannot read the content, switching nodes, address changes, fallback, and access denial |
| `role-test.sh` | Reachability self-check, observation period, registration / approval |
| `lan-test.sh` | Direct LAN connections: two unreachable nodes connect using the LAN endpoints they each advertise |
| `punch-test.sh` | TCP punching: mapping discovery, endpoint propagation via position records, and simultaneous dialing by two unreachable nodes to establish a direct link (iptables drops RST packets to simulate NAT) |
| `udp-test.sh` | UDP links: mapping discovery, punching, handshake and frames over KCP; 1 MB arrives intact despite 20% packet loss |
| `v6-test.sh` | Dual stack: IPv4 and IPv6 reachability is assessed separately; both links stay active for immediate failover, with IPv6 preferred and IPv4 taking over as soon as IPv6 fails |
| `map-test.sh` | Network namespaces simulate a full-cone NAT router: detect full-cone NAT → keep the mapping → run a connect-back test → publish the entry (public IP (mapped)) → other nodes connect directly; after a simulated redial changes the public IP, the node tracks the new entry and other nodes obtain the new address and reconnect directly; the entry is withdrawn when the NAT is no longer full-cone |
| `dht-test.sh` | A local mock covers publication, isolated recovery, direct lookup and signature checks. Two groups reconnect and transfer an authorized file after an address change. A second split tests rotation past an unavailable entry. A single missing peer does not trigger a lookup. Also covers simultaneous restarts, delayed records, backoff and dual-stack precedence. |
| `dns-test.sh` | Local TXT recovery with DHT off, protection for live addresses and a third-ranked caller reading a report across a one-sided link announcement, including another restart during observation. |
| `proxy-test.sh` | Proxy transfers, refusal messages and direct preference. With two candidates and a refusing proxy, a recovered direct address carries a verified file transfer. |
| `fwd-test.sh` | Service forwarding: expose ports / LAN devices, forward local ports to them (including a 1 MB transfer), reject requests with an explanation when the service was never exposed, exposure was withdrawn, or the pass is missing, and preserve forwards across restarts |
| `nat-test.sh` | Network namespaces simulate a router: detect full-cone, address-restricted, port-restricted, and symmetric NAT, as well as no NAT; `inventory` on another machine reports the same result |
| `net-test.sh` | Heartbeat-based latency measurement, `ping` / `netcheck`, immediate reconnection on network changes, automatic window adjustment under high latency |
| `decentral-test.sh` | Ordinary peers can relay and accept check-ins. The last candidate in a full list can transfer files, including after a restart with obsolete, duplicate and malformed entries. Authorized reads cover two and three relays and the forwarding limit. |
| `file-test.sh` | File transfers: send / pull, transfer into a directory, paths containing Chinese characters and spaces, resuming interrupted transfers, automatic reconnection when the link is cut mid-transfer (completion in a single invocation, no simultaneous writes from both ends, bounded retries, no reconnection with older peers), content verification, and permissions |
| `exec-test.sh` | inventory, parallel exec across multiple machines, grouping identical output, exit codes, `--json`, timeouts, offline machines, and insufficient permissions |
| `alerts-test.sh` | Alerts: on configures automatic startup and starts alerts immediately, status reports their state, off removes automatic startup and stops alerts |
| `sh-test.sh` | Shell: commands, exit codes, large output, interactive use, window size, Ctrl-C, and cleanup |
| `upnp-test.sh` | Automatic UPnP mapping (mock router) |
| `spread-test.sh` | Packages spread over the network: 3 copies each, any machine provides everything, replacement of offline machines, old versions in the mix (set `OLD`) |
| `rel-test.sh` | Release artifacts: GitHub, package retrieval from within the network, caching, read-only HTTP, retaining only the latest version, staged rollout, invalid sha512, rollback, and small disks |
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
| Passes | `pass.c` (verification) `grant.c` (scoped access and revocation) |
| Connectivity (links, forwarding, peer discovery, self-checks, punching, NAT types, UDP, UPnP) | `link.c` `hop.c` `disc.c` `qual.c` `punch.c` `nat.c` `map.c` `dht.c` `dnsseed.c` `udp.c` `fwd.c` `upnp.c` |
| Identity (handshakes, signatures, password-based key derivation) | `noise.c` `sig.c` `sshsig.c` `kdf.c` `b64.c` |
| Deployment / administration | `join.c` `key.c` |
| Shared utilities | `util.c` `l10n.c` (multilingual support) |
| Platform modules (select one at compile time) | `plat_posix.c` / `plat_win.c` + version-specific module `plat_win10.c` or `plat_win7.c`, interface `plat.h` |
