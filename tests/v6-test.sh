#!/usr/bin/env bash
# Dual-stack hot standby (multiple processes on this machine, using ::1 for IPv6): test and track IPv4 and IPv6 reachability separately; keep both links to the same peer up, prefer IPv6 for new traffic, switch immediately to IPv4 if IPv6 drops, and switch back when IPv6 recovers
#   r: IPv4 127.0.0.1 + IPv6 [::1] (announce6 points to a forwarder, killing the forwarder = IPv6 outage)
#   a: regular node (relay off), has outbound IPv6 (tests IPv6 for r), connects to r and uses its echo service
set -u                                                  # no pipefail: "x | grep -q" would fail at random when grep leaves first
unset SSH_AUTH_SOCK CUSTHUB_REL_URL
export CUSTHUB_DHT_OFF=1 CUSTHUB_LANG=en
cd "$(dirname "$0")/.."
./build.sh >/dev/null || exit 1
M=$PWD/mesh
T=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; pkill -f "$T/fwd.py" 2>/dev/null; wait 2>/dev/null; [ -n "${KEEP:-}" ] && echo "test directory: $T" || rm -rf "$T"' EXIT
pass=0; fail=0
ok(){ if eval "$2"; then pass=$((pass+1)); echo "  ✔ $1"; else fail=$((fail+1)); echo "  ✘ $1"; fi; }
wait_for(){ local s=$1; shift; for _ in $(seq $((s*4))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done; return 1; }
base=${PORT_BASE:-$((20000 + RANDOM % 20000))}; PR=$base PR6=$((base+1)) PX=$((base+2)) ECHO=$((base+3)) PZ=$((base+4))
export CUSTHUB_IP6=::1 CUSTHUB_MESH_OBS_S=3 CUSTHUB_MESH_PROBE_S=600 CUSTHUB_MESH_PROBE_RETRY_S=3

ssh-keygen -q -t ed25519 -N '' -C master -f "$T/master"
i=0
nodes(){
  local n d="$T/$1.trust"
  echo "custhub-mesh-trust 1" >"$d"
  for n in "$@"; do
    i=$((i+1))
    mkdir -p "$T/$n"; $M keygen "$T/$n" >"$T/$n.pub"
    printf 'master %s\nctl 127.0.0.1:%s\nallow %s\nlog %s\nupnp off\ngithub -\n' "$(cat "$T/master.pub")" $((base+10+i)) "$ECHO" "$T/$n.log" >"$T/$n/conf"
    if [ "$n" = r ]; then echo "node r $(cat "$T/r.pub") 127.0.0.1:$PR"; else echo "node $n $(cat "$T/$n.pub")"; fi >>"$d"
  done
  echo "--end--" >>"$d"
  ssh-keygen -q -Y sign -f "$T/master" -n custhub-mesh-trust "$d"
  for n in "$@"; do cat "$d" "$d.sig" >"$T/$n/trust"; done
}
nodes r a
nodes z
printf 'listen 127.0.0.1:%s\nlisten6 [::1]:%s\nannounce6 [::1]:%s\n' $PR $PR6 $PX >>"$T/r/conf"
echo "relay off" >>"$T/a/conf"
echo "listen 0.0.0.0:$PZ" >>"$T/z/conf"
cat >"$T/fwd.py" <<'EOF'
import socket, sys, threading
s = socket.socket(socket.AF_INET6); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("::1", int(sys.argv[1]))); s.listen(8)
def pipe(x, y):
    try:
        while True:
            d = x.recv(65536)
            if not d: break
            y.sendall(d)
    except OSError: pass
    for z in (x, y):
        try: z.shutdown(socket.SHUT_RDWR)
        except OSError: pass
while True:
    c, _ = s.accept(); u = socket.create_connection(("::1", int(sys.argv[2])))
    for z in (c, u): z.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)   # Otherwise small packets are buffered for 40ms, making IPv6 test slower than IPv4 and routing switch to IPv4
    threading.Thread(target=pipe, args=(c, u), daemon=True).start(); threading.Thread(target=pipe, args=(u, c), daemon=True).start()
EOF
fwd(){ python3 "$T/fwd.py" $PX $PR6 >/dev/null 2>&1 & }
python3 - "$ECHO" <<'EOF' >/dev/null 2>&1 &
import socket, sys, threading
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", int(sys.argv[1]))); s.listen(8)
def h(c):
    while True:
        d = c.recv(65536)
        if not d: break
        c.sendall(d)
    c.close()
while True:
    c, _ = s.accept(); threading.Thread(target=h, args=(c,), daemon=True).start()
EOF
. tests/testlib.sh
mkpass "$T/master" "$T/a/pass" "$(cat "$T/a.pub")" all "port:*"
fwd
for n in r a; do $M run "$T/$n" & done
v6up(){ $M ls "$T/a" | grep -qE "^  r +\[::1\]:$PX +ok$"; }
v4up(){ $M ls "$T/a" | grep -qE "^  r +127.0.0.1:$PR +ok$"; }
echo_ok(){ [ "$(printf "$1" | $M connect "$T/a" r $ECHO 2>/dev/null)" = "$1" ]; }

echo "== 1 Test and track IPv4 and IPv6 reachability separately"
# Observe the CLI itself within the original deadline. The log and CLI are separate observations.
v6_visible(){ $M ls "$T/r" | grep -q "^IPv6: open: \[::1\]:$PX accepts outside connections, reachable"; }
ok "ls on r includes an IPv6 line" 'wait_for 20 v6_visible'
ok "r is reachable over IPv4 (existing member list seed skips observation)" 'grep -q "reachable: public address 127.0.0.1:$PR" "$T/r.log"'
ok "r is reachable over IPv6 only after a passes the connect-back test for r and the observation period ends" 'grep -q "IPv6 port: open: \[::1\]:$PX accepts outside connections, under observation" "$T/r.log" && grep -q "reachable: public address \[::1\]:$PX (observation period passed)" "$T/r.log"'
v6_record(){ $M ls "$T/a" | grep -q "^  r .*IPv6=\[::1\]:$PX"; }
ok "a receives a position record for r with an IPv6 address" 'wait_for 15 v6_record'
ok "a reports outbound IPv6 but is unreachable (6=-)" '$M ls "$T/r" | grep -q "^  a .*IPv6=-"'

echo "== 2 Both links stay up, new traffic prefers IPv6"
wait_for 20 v6up
ok "a to r: both IPv4 and IPv6 links are up" 'v4up && v6up'
ok "a reaches the service on r over IPv6" 'echo_ok hi6 && grep -q "connected to r port:$ECHO (via r, IPv6)" "$T/a.log"'

echo "== 3 Switch immediately to IPv4 when IPv6 drops (no redial needed)"
pkill -f "$T/fwd.py"; : >"$T/a.log.mark"; n0=$(grep -c "connected to r port:$ECHO (via r)$" "$T/a.log")
wait_for 12 grep -q "link down r" "$T/a.log"
ok "IPv6 link drops, IPv4 link stays up" 'grep -q "link down r" "$T/a.log" && v4up'
ok "Connect to the service on r immediately: IPv4 still works" 'echo_ok hi4 && [ "$(grep -c "connected to r port:$ECHO (via r)$" "$T/a.log")" -gt "$n0" ]'

echo "== 4 New traffic returns to IPv6 when IPv6 recovers"
fwd; sleep 0.5
wait_for 20 v6up
n6=$(grep -c "(via r, IPv6)" "$T/a.log")
back6(){ echo_ok hi66 && [ "$(grep -c "(via r, IPv6)" "$T/a.log")" -gt "$n6" ]; }   # On a busy machine the first latency sample can favor IPv4; the next heartbeats correct it
ok "IPv6 link is back up, new traffic uses IPv6 again" 'v6up && wait_for 15 back6'

echo "== 5 Address book and seed include IPv6"
B64R=$(cat "$T/r.pub")
ok "The address book on a stores both IPv4 and IPv6 addresses for r" 'grep -q "^$B64R 127.0.0.1:$PR \[::1\]:$PX$" "$T/a/peers"'
$M key --dir "$T/r" seed --github o/r --out "$T/seed" 2>/dev/null
ok "The seed generated by r includes IPv6 in the hint line" 'grep -q "^hint $B64R 127.0.0.1:$PR \[::1\]:$PX$" "$T/seed"'

echo "== 6 Listen on all IPv6 addresses even if this machine currently has no public IPv6 (addresses acquired after dialing also accept connections)"
CUSTHUB_IP6= $M run "$T/z" &
wait_for 10 grep -q "listening on \[::\]:$PZ" "$T/z.log"
ok "z (no IPv6 egress) also listens on [::] when listening on 0.0.0.0" 'grep -q "listening on \[::\]:$PZ" "$T/z.log"'
ok "can connect to z's listening port over IPv6" 'python3 -c "import socket,sys; socket.create_connection((\"::1\", int(sys.argv[1])), 3)" $PZ'

echo "== 7 IPv6-only neighbors qualify without an IPv4 helper or listener"
nodes x y w
P4=$((base+5)) P6=$((base+6))
printf 'listen 127.0.0.1:%s\nlisten6 [::1]:%s\n' "$P4" "$P4" >>"$T/x/conf"
# The echo server already owns this IPv4 port. Only the IPv6 listener can start on y.
printf 'listen 127.0.0.1:%s\nlisten6 [::1]:%s\n' "$ECHO" "$P6" >>"$T/y/conf"
echo "$(cat "$T/x.pub") - [::1]:$P4" >"$T/y/peers"
# x restarts with IPv6 previously qualified and only one second of IPv4 observation.
echo "$(cat "$T/x.pub") - [::1]:$P4" >"$T/x/peers"
echo 1000 >"$T/x/obs"
export CUSTHUB_NO_TCP_PUNCH=1 CUSTHUB_NO_UDP=1 CUSTHUB_NATF_OFF=1
$M run "$T/x" &
$M run "$T/y" &
v6_only(){ $M ls "$T/$1" | grep -qE "^  $2 +reachable addr=\[::1\]:$3 .*IPv6=\[::1\]:$3"; }
ok "x advertises IPv6 to y with no IPv4 peer" 'wait_for 10 v6_only y x "$P4"'
ok "y advertises IPv6 to x despite its unavailable IPv4 listener" 'wait_for 10 v6_only x y "$P6" && $M ls "$T/y" | grep -q "^Port: not listening"'

echo "== 8 IPv4 qualifies independently after IPv6"
echo "relay off" >>"$T/w/conf"
echo "$(cat "$T/x.pub") 127.0.0.1:$P4" >"$T/w/peers"
CUSTHUB_IP6= $M run "$T/w" &
dual_record(){ $M ls "$T/y" | grep -qE "^  x +reachable addr=127\.0\.0\.1:$P4 .*IPv6=\[::1\]:$P4"; }
ok "IPv4 passes its own observation period and y receives both addresses" 'wait_for 10 dual_record && grep -qF "reachable: public address 127.0.0.1:$P4 (observation period passed)" "$T/x.log"'
ok "IPv4 resumes saved observation after IPv6 qualifies and clears it on success" 'grep -qF "observation period continues: 1 s so far" "$T/x.log" && grep -qF "port: open: 127.0.0.1:$P4 accepts outside connections, under observation" "$T/x.log" && [ ! -e "$T/x/obs" ]'
ok "x shows a reachable IPv4 port and dual-stack capability" '$M ls "$T/x" | grep -qF "Port: open: 127.0.0.1:$P4 accepts outside connections, reachable" && $M ls "$T/x" | grep -q "^Capability: dual-stack$"'

echo "== result: passed $pass, failed $fail"
[ $fail -eq 0 ] || { KEEP=1; tail -n 25 "$T"/*.log; }
[ $fail -eq 0 ]
