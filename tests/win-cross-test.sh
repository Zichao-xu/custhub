#!/usr/bin/env bash
# Cross-machine acceptance test: this machine (engineer e + reachable node r) ─LAN─ Windows target b
#   tests/win-cross-test.sh <Windows ssh host> <LAN address of this machine>
#   b only connects outbound to the reachable node on this machine (no inbound ports open on Windows), e accesses the shell and ports on b via r
#   ssh is only used to copy files to b, start its daemon, check results and clean up
set -u                                                  # no pipefail: "x | grep -q" would fail at random when grep leaves first
cd "$(dirname "$0")/.."
H=${1:?usage: tests/win-cross-test.sh <Windows ssh host> <LAN address of this machine>}
ME=${2:?usage: tests/win-cross-test.sh <Windows ssh host> <LAN address of this machine>}
./build.sh >/dev/null || exit 1
M=$PWD/mesh
T=$(mktemp -d)
cleanup(){ kill $(jobs -p) 2>/dev/null; wait 2>/dev/null; ssh "$H" 'powershell -NoProfile -Command "Get-Process mesh -ErrorAction SilentlyContinue | Stop-Process -Force; Remove-Item -Recurse -Force $env:TEMP\meshx -ErrorAction SilentlyContinue"' >/dev/null 2>&1; [ -n "${KEEP:-}" ] && echo "Test files: $T" || rm -rf "$T"; }
trap cleanup EXIT
pass=0; fail=0
ok(){ echo "  ✔ $*"; pass=$((pass+1)); }
ng(){ echo "  ✘ $*"; fail=$((fail+1)); }
t60(){ perl -e 'alarm shift; exec @ARGV' 60 "$@"; }
OUTDIR=$T VER=0.0.0 ONLY=win-x64 ./build.sh release >/dev/null && mv "$T"/custhub3-0.0.0-win-x64.exe "$T/mesh.exe" || exit 1
rm -f "$T"/*.pdb
base=${PORT_BASE:-$((20000 + RANDOM % 20000))}
ssh-keygen -q -t ed25519 -N '' -C master -f "$T/master"
for n in r e b; do mkdir -p "$T/$n"; $M keygen "$T/$n" >"$T/$n.pub"; done
{ echo "custhub-mesh-trust 1"; echo "relay r $(cat "$T/r.pub") $ME:$base"; echo "node e $(cat "$T/e.pub")"; echo "node b $(cat "$T/b.pub")"; echo "--end--"; } >"$T/data"
ssh-keygen -q -Y sign -f "$T/master" -n custhub-mesh-trust "$T/data" 2>/dev/null; cat "$T/data" "$T/data.sig" >"$T/trust"
i=0; for n in r e b; do i=$((i+1))
  printf 'master %s\nctl 127.0.0.1:%s\nlog %s\nhello host-%s\n' "$(cat "$T/master.pub")" $((base+10+i)) "$( [ $n = b ] && echo b.log || echo "$T/$n.log")" "$n" >"$T/$n/conf"
  cp "$T/trust" "$T/$n/trust"
done
echo "allow 22" >>"$T/b/conf"
echo "relay off" >>"$T/e/conf"; echo "relay off" >>"$T/b/conf"
for n in r e b; do echo "upnp off" >>"$T/$n/conf"; done   # Leave the real router untouched                              # Test port 22 of the built-in Windows OpenSSH Server as a regular port
. tests/testlib.sh
mkpass "$T/master" "$T/e/pass" "$(cat "$T/e.pub")" "$(cat "$T/b.pub")" "sh port:22"
rm -f "$T/master"

echo "== Start nodes (r and e on this machine; b on $H)"
mkdir -p "$T/wb"; cp -r "$T/b" "$T/mesh.exe" "$T/wb/"
ssh "$H" 'powershell -NoProfile -Command "Remove-Item -Recurse -Force $env:TEMP\meshx -ErrorAction SilentlyContinue"' >/dev/null 2>&1
scp -q -r "$T/wb" "$H":'%TEMP%/meshx' 2>/dev/null || scp -q -r "$T/wb" "$H":'C:/Users/Administrator/AppData/Local/Temp/meshx' || { ng "Copy failed"; exit 1; }
$M run "$T/r" 2>/dev/null & $M run "$T/e" 2>/dev/null &
ssh "$H" 'cmd /c "cd /d %TEMP%\meshx && mesh.exe run b"' >/dev/null 2>&1 &     # Stops when the ssh session ends
b_up(){ $M ls "$T/r" | grep -qE "^  b .*(inbound|connected)"; }
for _ in $(seq 80); do b_up && break; sleep 0.25; done
b_up && ok "Windows node b connected over the LAN to reachable node r on this machine" || { ng "b failed to connect to r"; $M ls "$T/r"; }
S(){ t60 $M sh "$T/e" b "$@"; }

echo "== 1 Run commands (via reachable node)"
o=$(set -o pipefail; S -- echo hello </dev/null | od -An -tx1 | tr -d ' \n'); c=$?
[ "$o" = 68656c6c6f0d0a ] && [ $c = 0 ] && ok "Output unchanged (cmd CRLF), exit code 0" || ng "echo: $o $c"
S -- exit 4 </dev/null >/dev/null; c=$?
[ $c = 4 ] && ok "Exit code preserved (4)" || ng "exit code $c"
o=$(S -- echo 中文测试 </dev/null | od -An -tx1 | tr -d ' \n')
[ "$o" = e4b8ade69687e6b58be8af950d0a ] && ok "Chinese command and output both use UTF-8" || ng "Chinese: $o"
o=$(S -- whoami </dev/null | tr -d '\r')
[ -n "$o" ] && ok "Runs as the daemon user on b ($o)" || ng "whoami returned no output"
o=$(printf 'abc\r\n' | S -- 'findstr x*' | tr -d '\r')
[ "$o" = abc ] && ok "stdin reaches the remote machine, command exits at EOF" || ng "stdin: [$o]"
t0=$(perl -MTime::HiRes=time -e 'print time')
n=$(S -- powershell -NoProfile -Command "'x'*3000000" </dev/null | tr -cd x | wc -c | tr -d ' ')
t1=$(perl -MTime::HiRes=time -e 'print time')
[ "$n" = 3000000 ] && ok "All 3MB of output received ($(perl -e "printf '%.1f', 3/($t1-$t0)") MB/s, including PowerShell startup)" || ng "Large output: only received $n"

echo "== 2 Interactive session (ConPTY)"
o=$(set -o pipefail; printf 'echo hi-zz\r\nexit 6\r\n' | S | tr -d '\r'); c=$?
echo "$o" | grep -v echo | grep -q "hi-zz" && [ $c = 6 ] && ok "Piped input to PowerShell: correct output, exit code 6" || ng "Interactive session: $c [$(echo "$o" | head -c 300)]"
python3 - "$M" "$T/e" >"$T/tty.out" 2>&1 <<'PY'
import os, pty, sys, time, struct, fcntl, termios, signal, select
m, d = sys.argv[1], sys.argv[2]
pid, fd = pty.fork()
if pid != 0:
    signal.signal(signal.SIGALRM, lambda *a: (print("timeout"), os.kill(pid, signal.SIGKILL)))
    signal.alarm(120)                       # Limit the whole block to 2 minutes to prevent hangs
if pid == 0:
    os.environ["TERM"] = "xterm-256color"
    os.execv(m, [m, "sh", d, "b"])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 100, 0, 0))
buf = b""
def until(pat, t=15):
    global buf
    end = time.time() + t
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], 0.2)
        if r:
            try: buf += os.read(fd, 65536)
            except OSError: break
        if pat in buf: return True
    return False
def say(x): os.write(fd, x)
until(b"PS ", 15)
say(b"'W='+[Console]::WindowWidth+'x'+[Console]::WindowHeight\r"); print("size1", until(b"W=100x30"))
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 120, 0, 0)); os.kill(pid, signal.SIGWINCH); time.sleep(1.0)
say(b"'W='+[Console]::WindowWidth+'x'+[Console]::WindowHeight\r"); print("size2", until(b"W=120x40"))
say(b"ping -t 127.0.0.1\r"); until(b"127.0.0.1", 8); time.sleep(1.5); buf = b""
t0 = time.time(); say(b"\x03")
print("ctrlc", until(b"PS ", 8) and time.time() - t0 < 8)
say(b"'still-'+(40+2)\r"); print("alive", until(b"still-42"))
say(b"exit 5\r")
_, st = os.waitpid(pid, 0)
print("exit", os.WEXITSTATUS(st))
PY
grep -q "size1 True" "$T/tty.out" && ok "Real terminal: window size matches the engineer terminal (100x30)" || ng "Window size: $(tr '\n' ' ' <"$T/tty.out")"
grep -q "size2 True" "$T/tty.out" && ok "Windows follows the engineer's window resize (120x40)" || ng "Window resize did not propagate"
grep -q "ctrlc True" "$T/tty.out" && grep -q "alive True" "$T/tty.out" && ok "Ctrl-C interrupts remote ping -t, session stays alive" || ng "Ctrl-C: $(tr '\n' ' ' <"$T/tty.out")"
grep -q "exit 5" "$T/tty.out" && ok "Interactive exit code preserved (5)" || ng "Interactive exit code: $(tr '\n' ' ' <"$T/tty.out")"

echo "== 3 Ports"
o=$(printf '' | t60 $M connect "$T/e" b 22 2>&1 | head -1 | tr -d '\r')
echo "$o" | grep -q "^SSH-2.0-" && ok "Connected to port 22 on b via reachable node, received banner ($o)" || ng "Port 22: [$o]"

echo "== 4 Engineer disconnected"
( sleep 60 | $M sh "$T/e" b -- 'ping -n 300 127.0.0.1' >/dev/null 2>&1 ) &
rps(){ ssh "$H" "powershell -NoProfile -EncodedCommand $(printf '%s' "$1" | iconv -f UTF-8 -t UTF-16LE | base64)" 2>/dev/null | tr -d '\r'; }   # Run PowerShell remotely (avoid nested quotes)
cnt(){ rps '@(Get-CimInstance Win32_Process | Where-Object { $_.Name -eq "PING.EXE" -and $_.CommandLine -match "-n 300" }).Count' | tail -1; }
for _ in $(seq 20); do [ "$(cnt)" -ge 1 ] 2>/dev/null && break; sleep 0.5; done
n=$(cnt); [ "$n" -ge 1 ] 2>/dev/null && ok "Long-running command running on b" || { ng "Long-running command failed to start: [$n]"; rps 'Get-CimInstance Win32_Process | Where-Object { $_.Name -match "PING|cmd|mesh" } | ForEach-Object { "$($_.ProcessId) $($_.Name) $($_.CommandLine)" }'; }
pkill -f "mesh sh $T/e b"; sleep 4
n=$(cnt); [ "$n" = 0 ] && ok "Engineer disconnected, process tree on b cleaned up" || ng "ping still running on b: [$n]"

echo "== result: passed $pass, failed $fail"
[ $fail = 0 ]
