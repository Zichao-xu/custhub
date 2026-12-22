#!/usr/bin/env bash
# sh service acceptance test (design-v3 §0 item 2): reachable node r + engineer machine e + target machine b (all on the member list) + guest g with a pass outside the member list
#   1 Run commands: output, exit code, window size, large output, stdin
#   2 Interactive: pipe commands to a login shell
#   3 Rejection: no pass / no sh in pass / guest pass excludes b
#   4 When the engineer disconnects, the remote shell is terminated
#   5 Real terminal: raw mode, window resizing, Ctrl-C interrupts only the remote command
set -u                                                  # no pipefail: "x | grep -q" would fail at random when grep leaves first
cd "$(dirname "$0")/.."
./build.sh >/dev/null || exit 1
M=$PWD/mesh
T=$(mktemp -d); trap 'kill $(jobs -p) ${SSH_AGENT_PID:-} 2>/dev/null; wait 2>/dev/null; [ -n "${KEEP:-}" ] && echo "Test directory: $T" || rm -rf "$T"' EXIT
pass=0; fail=0
ok(){ echo "  ✔ $*"; pass=$((pass+1)); }
ng(){ echo "  ✘ $*"; fail=$((fail+1)); }
t30(){ perl -e 'alarm shift; exec @ARGV' 30 "$@"; }
base=${PORT_BASE:-$((20000 + RANDOM % 20000))}; PR=$base

ssh-keygen -q -t ed25519 -N '' -C master -f "$T/master"
eval "$(ssh-agent -s)" >/dev/null; ssh-add -q "$T/master" 2>/dev/null
for n in r e b g; do mkdir -p "$T/$n"; $M keygen "$T/$n" >"$T/$n.pub"; done
{ echo "custhub-mesh-trust 1"; echo "relay r $(cat "$T/r.pub") 127.0.0.1:$PR"; echo "node e $(cat "$T/e.pub")"; echo "node b $(cat "$T/b.pub")"; echo "--end--"; } >"$T/data"
ssh-keygen -q -Y sign -f "$T/master" -n custhub-mesh-trust "$T/data" 2>/dev/null; cat "$T/data" "$T/data.sig" >"$T/trust"
i=0; for n in r e b g; do i=$((i+1))
  printf 'master %s\nctl 127.0.0.1:%s\nlog %s\nhello host-%s\n' "$(cat "$T/master.pub")" $((base+10+i)) "$T/$n.log" "$n" >"$T/$n/conf"
  [ $n = r ] || echo "relay off" >>"$T/$n/conf"
  echo "upnp off" >>"$T/$n/conf"                        # Keep tests off the real router
  cp "$T/trust" "$T/$n/trust"
done
$M key --dir "$T/e" pass --to b --svc sh 2>/dev/null || ng "failed to sign pass for e"
$M key --dir "$T/e" pass --for "$(cat "$T/g.pub")" --to e --svc sh --out "$T/g/pass" 2>/dev/null || ng "failed to sign pass for guest g"
for n in r e b g; do $M run "$T/$n" 2>/dev/null & done
up(){ $M ls "$T/$1" | awk '/^Attached/{f=1;next} /^Links/{f=0} f' | grep -q ' ok$'; }
for _ in $(seq 60); do up e && up b && up g && break; sleep 0.25; done
up e && up b && ok "e and b attached to the reachable node, guest g attached too" || ng "attachment timed out"
S(){ t30 $M sh "$T/e" b "$@"; }

echo "== 1 Run commands"
o=$(set -o pipefail; S -- echo hello </dev/null | od -An -c | tr -s ' ' | sed 's/ *$//'); c=$?
[ "$o" = " h e l l o \n" ] && [ $c = 0 ] && ok "command output byte-for-byte intact (no \\r, no echo), exit code 0" || ng "echo: [$o] $c"
S -- 'exit 3' </dev/null >/dev/null; c=$?
[ $c = 3 ] && ok "exit code preserved (3)" || ng "exit code: $c"
$M sh "$T/e" b -- 'echo first; sleep 4; echo last' </dev/null >"$T/live" 2>/dev/null & lp=$!; sleep 2
o=$(cat "$T/live"); wait $lp
[ "$o" = first ] && grep -qx last "$T/live" && ok "long task streams output before completion" || ng "live output: [$o] at 2 seconds"
S -- 'kill -9 $$' </dev/null >/dev/null; c=$?
[ $c = 137 ] && ok "killed by signal: 128+9" || ng "exit code after kill: $c"
o=$(S -- stty size </dev/null | tr -d '\r')
[ "$o" = "24 80" ] && ok "window defaults to 24x80 without a terminal" || ng "window size: [$o]"
o=$(TERM=screen-256color S -- 'echo $TERM' </dev/null)
[ "$o" = screen-256color ] && ok "engineer TERM forwarded ($o)" || ng "TERM: [$o]"
o=$(env -u TERM perl -e 'alarm 30; exec @ARGV' $M sh "$T/e" b -- 'echo $TERM' </dev/null)
[ "$o" = xterm-256color ] && ok "use xterm-256color when engineer TERM is unset" || ng "default TERM: [$o]"
n=$(S -- 'head -c 3000000 /dev/zero | tr "\0" x' </dev/null | tr -cd x | wc -c | tr -d ' ')
[ "$n" = 3000000 ] && ok "all 3MB of output received" || ng "large output: only $n bytes received"
o=$(printf 'abc\n' | S -- 'read x; echo got-$x' | tr -d '\r')
echo "$o" | grep -qx "got-abc" && ok "stdin delivered to remote machine" || ng "stdin: [$o]"
o=$(S -- 'id -un' </dev/null | tr -d '\r')
[ "$o" = "$(id -un)" ] && ok "runs as the daemon user ($o)" || ng "identity: [$o]"

echo "== 2 Interactive"
o=$(set -o pipefail; printf 'echo hi-$((1+2))\nexit 7\n' | S | tr -d '\r' | sed $'s/\x1b\\[[?0-9;]*[a-zA-Z]//g'); c=$?   # Strip terminal control codes (bash 5.2 bracketed paste mode)
echo "$o" | grep -q "^hi-3$" && [ $c = 7 ] && ok "piped to login shell: correct output, exit code 7" || ng "interactive: $c [$o]"

echo "== 3 Rejection"
cp "$T/e/pass" "$T/e.pass"; rm -f "$T/e/pass"; ssh-add -q -D 2>/dev/null   # Lock: signs automatically when unlocked (covered by exec-test)
o=$(S -- true 2>&1 </dev/null); c=$?
echo "$o" | grep -q "no pass" && [ $c = 255 ] && ok "rejected without a pass: $o" || ng "no pass: $c $o"
ssh-add -q "$T/master" 2>/dev/null; $M key --dir "$T/e" pass --to b --svc "port:*" 2>/dev/null; ssh-add -q -D 2>/dev/null
o=$(S -- true 2>&1 </dev/null)
echo "$o" | grep -q "does not cover this service" && ok "rejected because pass lacks sh: $o" || ng "no sh in pass: $o"
cp "$T/e.pass" "$T/e/pass"; ssh-add -q "$T/master" 2>/dev/null
o=$(t30 $M sh "$T/g" b -- true 2>&1 </dev/null)
echo "$o" | grep -q "does not cover this machine" && ok "reachable node blocked guest access to b outside the pass: $o" || ng "guest access to b: $o"
o=$(t30 $M sh "$T/g" e -- echo from-guest 2>&1 </dev/null | tr -d '\r')
echo "$o" | grep -q "no pass\|does not cover this service" && ng "guest denied access to e (should be allowed): $o" || { [ "$o" = from-guest ] && ok "guest opened a shell on e with a pass" || ng "guest access to e: [$o]"; }

echo "== 4 Engineer disconnected"
( sleep 30 | $M sh "$T/e" b -- 'echo started; sleep 300' >"$T/long.out" 2>&1 ) &
LP=$!
for _ in $(seq 40); do grep -q started "$T/long.out" 2>/dev/null && break; sleep 0.25; done
pgrep -f "sleep 300" >/dev/null && ok "long command running" || ng "long command failed to start"
pkill -f "mesh sh $T/e b" ; kill $LP 2>/dev/null
for _ in $(seq 40); do pgrep -f "sleep 300" >/dev/null || break; sleep 0.25; done
pgrep -f "sleep 300" >/dev/null && { ng "client is gone, remote shell still running"; pkill -f "sleep 300"; } || ok "client is gone, remote shell closed"
grep -q "client is gone" "$T/b.log" && ok "b logged the session end" || ng "session end missing from b log"

echo "== 5 Real terminal (python pty simulates the engineer's terminal)"
python3 - "$M" "$T/e" >"$T/tty.out" 2>&1 <<'PY'
import os, pty, sys, time, struct, fcntl, termios, signal, select
m, d = sys.argv[1], sys.argv[2]
pid, fd = pty.fork()
if pid != 0:
    signal.signal(signal.SIGALRM, lambda *a: (print("timeout"), os.kill(pid, signal.SIGKILL)))
    signal.alarm(120)                       # Limit the whole test to 2 minutes to prevent hangs
if pid == 0:
    os.environ["TERM"] = "xterm-256color"
    os.execv(m, [m, "sh", d, "b"])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 100, 0, 0))
buf = b""
def until(pat, t=10):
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
time.sleep(0.5)
say(b"PS1='P> '\n"); until(b"P> ")
say(b"stty size\n"); print("size1", until(b"30 100"))
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 120, 0, 0)); os.kill(pid, signal.SIGWINCH); time.sleep(0.8)
say(b"stty size\n"); print("size2", until(b"40 120"))
say(b"sleep 30; echo NOT-INTERRUPTED\n"); until(b"no-such-thing", 1.0); buf = b""   # Drain output (including the remotely echoed command line)
t0 = time.time(); say(b"\x03")
print("ctrlc", until(b"P> ", 5) and b"NOT-INTERRUPTED" not in buf and time.time() - t0 < 5)
say(b"echo still-$((40+2))\n"); print("alive", until(b"still-42"))
say(b"exit 5\n")
_, st = os.waitpid(pid, 0)
print("exit", os.WEXITSTATUS(st))
PY
grep -q "size1 True" "$T/tty.out" && ok "interactive: window matches the engineer's terminal (30x100)" || ng "interactive window size: $(cat "$T/tty.out")"
grep -q "size2 True" "$T/tty.out" && ok "remote window follows the engineer's resize (40x120)" || ng "window resize not propagated"
grep -q "ctrlc True" "$T/tty.out" && grep -q "alive True" "$T/tty.out" && ok "Ctrl-C interrupts only the remote command, session stays open" || ng "Ctrl-C: $(cat "$T/tty.out")"
grep -q "exit 5" "$T/tty.out" && ok "interactive exit code returned (5)" || ng "interactive exit code: $(cat "$T/tty.out")"

echo "== 6 Forced command (pass cmd), no relay for speed tests, access log"
o=$(t30 $M bench "$T/e" b 1 2>&1); c=$?
[ $c != 0 ] && echo "$o" | grep -q "no direct link" && ok "no direct link (relayed by r): bench refuses by default and explains why" || ng "bench did not refuse relay: $c $o"
o=$(t30 $M bench "$T/e" b 1 --via-relay 2>&1); c=$?
[ $c = 0 ] && echo "$o" | grep -q "Upload" && ok "--via-relay: test runs anyway" || ng "--via-relay: $c $o"
grep -q "access start: e opened sh here with a pass (relayed by r)" "$T/b.log" && grep -qE "access end: e used sh, [0-9]+ s, [0-9]+ bytes in / [0-9]+ bytes out" "$T/b.log" && ok "b access log: who, service, path, duration, bytes" || ng "access log: $(grep access "$T/b.log" | tail -3)"
mv "$T/e/pass" "$T/e/pass.full"; mv "$T/e/pass.1" "$T/e/pass1.full" 2>/dev/null
$M key --dir "$T/e" pass --to b --cmd 'echo forced-$((40+2))' 2>/dev/null || ng "failed to sign command-limited pass"
ssh-add -q -D 2>/dev/null                               # Lock: when unlocked, a full-access pass is signed automatically if none matches
o=$(S -- echo wanted </dev/null | tr -d '\r')
[ "$o" = "forced-42" ] && ok "forced command: only the command in the pass runs regardless of the request" || ng "forced command output: [$o]"
o=$(S </dev/null 2>&1 | tr -d '\r')
echo "$o" | grep -q "forced-42" && ok "only that command runs even when an interactive shell is requested" || ng "interactive: [$o]"
grep -q "command-limited pass: ignoring the requested command" "$T/b.log" && ok "b logged that the requested command was ignored" || ng "not logged"
o=$(t30 $M bench "$T/e" b 1 --via-relay 2>&1); c=$?
[ $c != 0 ] && ok "command-limited pass cannot run speed tests" || ng "speed test ran with command-limited pass: $o"
rm -f "$T/e/pass"; mv "$T/e/pass.full" "$T/e/pass"; mv "$T/e/pass1.full" "$T/e/pass.1" 2>/dev/null; ssh-add -q "$T/master" 2>/dev/null

echo "== result: passed $pass, failed $fail"
[ $fail = 0 ]
