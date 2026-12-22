#!/usr/bin/env bash
# Service forwarding(fwd.c): multiple processes on this machine, reachable node r + nodes x(guest, has a port:* pass), y(server, no pass)
#   y: custhub expose exposes a local port / "LAN-IP:port"(using 127.0.0.1 as a LAN device here); x: custhub forward opens a local port and routes incoming connections to y via custhub
#   Check: exact echo(including 1MB), connection counts and results in the list, unexposed / withdrawn services refused, access without a pass refused, forwards survive restarts
#   Per-machine addresses(dual stack): listen on both 127.a.b.1 and fd…::1 by default, forward the same local port to two machines independently; LAN device numbers assigned by that machine(.2 / ::2); --lan listens on 0.0.0.0 and ::
#   UDP(--udp / --both / sunshine): bidirectional, separate replies per client, packets larger than the path MTU arrive intact, oversized packets dropped and counted, idle cleanup, clear notice if unsupported by peer, survives restarts
set -u                                                  # no pipefail: "x | grep -q" would fail at random when grep leaves first
cd "$(dirname "$0")/.."
./build.sh >/dev/null || exit 1
M=$PWD/mesh
T=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; wait 2>/dev/null; [ -n "${KEEP:-}" ] && echo "Test directory: $T" || rm -rf "$T"' EXIT
pass=0; fail=0
ok(){ if eval "$2"; then pass=$((pass+1)); echo "  ✔ $1"; else fail=$((fail+1)); echo "  ✘ $1"; fi; }
wait_for(){ local s=$1; shift; for _ in $(seq $((s*4))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done; return 1; }
base=${PORT_BASE:-$((20000 + RANDOM % 20000))}; PR=$base ECHO=$((base+3)) ECHO2=$((base+4)) L1=$((base+30)) L2=$((base+31)) L3=$((base+32)) L4=$((base+33))
export CUSTHUB_MESH_OBS_S=3600 CUSTHUB_IP6= CUSTHUB_NATF_OFF=1 CUSTHUB_UDP_IDLE_MS=3000 CUSTHUB_TEST_DGMAX=8000
U1=$((base+40)) U2=$((base+41)) UR=$((base+45)) L5=$((base+50))

ssh-keygen -q -t ed25519 -N '' -C master -f "$T/master"
for n in r x y; do mkdir -p "$T/$n"; $M keygen "$T/$n" >"$T/$n.pub"; done
{ echo "custhub-mesh-trust 1"; echo "node r $(cat "$T/r.pub") 127.0.0.1:$PR"; echo "node x $(cat "$T/x.pub")"; echo "node y $(cat "$T/y.pub")"; echo "--end--"; } >"$T/d"
ssh-keygen -q -Y sign -f "$T/master" -n custhub-mesh-trust "$T/d"; cat "$T/d" "$T/d.sig" >"$T/t1"
i=0; for n in r x y; do i=$((i+1))
  printf 'master %s\nctl 127.0.0.1:%s\nlog %s\nupnp off\n' "$(cat "$T/master.pub")" $((base+20+i)) "$T/$n.log" >"$T/$n/conf"
  cp "$T/t1" "$T/$n/trust"
done
echo "listen 127.0.0.1:$PR" >>"$T/r/conf"; echo "relay off" >>"$T/x/conf"; echo "relay off" >>"$T/y/conf"
for p in $ECHO $ECHO2; do python3 - "$p" <<'EOF' >/dev/null 2>&1 &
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
done
python3 - "$ECHO" <<'PYEOF' >/dev/null 2>&1 &
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", int(sys.argv[1])))
while True:
    d, a = s.recvfrom(65535); s.sendto(d, a)
PYEOF
. tests/testlib.sh
mkpass "$T/master" "$T/x/pass" "$(cat "$T/x.pub")" all "port:*"
$M run "$T/r" & $M run "$T/x" & $M run "$T/y" &
# echo_via <port> <text>: connect to the local port, send text and read it back
echo_via(){ python3 -c "
import socket,sys
s=socket.create_connection(('127.0.0.1',int(sys.argv[1])),5); s.settimeout(8); s.sendall(sys.argv[2].encode()); s.shutdown(socket.SHUT_WR)
b=b''
while True:
    d=s.recv(65536)
    if not d: break
    b+=d
print(b.decode())" "$1" "$2" 2>/dev/null; }
big_via(){ python3 -c "
import socket,sys,os,hashlib,threading
d=os.urandom(1<<20); s=socket.create_connection(('127.0.0.1',int(sys.argv[1])),5); s.settimeout(15)
threading.Thread(target=lambda:(s.sendall(d),s.shutdown(socket.SHUT_WR))).start()
b=b''
while len(b)<len(d):
    x=s.recv(65536)
    if not x: break
    b+=x
print('same' if b==d else 'diff %d'%len(b))" "$1" 2>/dev/null; }
note_has(){ $M forward "$T/$1" | grep "TCP 127.0.0.1:$2 " | grep -q "$3"; }
note_has2(){ $M forward "$T/$1" | grep "UDP 127.0.0.1:$2 " | grep -q "$3"; }
online(){ $M ls "$T/x" | grep -qE "^  y .*version="; }
wait_for 30 online

echo "== 1 Server exposure"
ok "y expose port" '$M expose "$T/y" $ECHO | grep -q "Exposed $ECHO"'
ok "y expose LAN device(IP:port)" '$M expose "$T/y" 127.0.0.1:$ECHO2 | grep -q "Exposed 127.0.0.1:$ECHO2"'
ok "saved to y conf(allow)" 'grep -qx "allow $ECHO 127.0.0.1:$ECHO2" "$T/y/conf"'
ok "y expose lists two entries" '[ "$($M expose "$T/y" | grep -cE "^  ")" = 2 ]'
ok "invalid input rejected" '! $M expose "$T/y" abc 2>/dev/null'

echo "== 2 Guest forwarding"
ok "x forward local port → y port" '$M forward "$T/x" 127.0.0.1:$L1 y $ECHO | grep -q "Forwarding"'
ok "local port reaches the service on y" '[ "$(echo_via $L1 hello-fwd)" = hello-fwd ]'
ok "1MB echoed intact" '[ "$(big_via $L1)" = same ]'
ok "list: 2 attempts, last attempt connected" '$M forward "$T/x" | grep -E "127.0.0.1:$L1 .*y $ECHO" | grep -q "2 connections; last attempt: connected"'
ok "forward to LAN device on y(IP:port)" '$M forward "$T/x" 127.0.0.1:$L2 y 127.0.0.1:$ECHO2 >/dev/null && [ "$(echo_via $L2 lan-dev)" = lan-dev ]'
ok "saved to x conf(forward)" 'grep -qx "forward 127.0.0.1:$L1 y $ECHO" "$T/x/conf"'
ok "unexposed port: peer refuses, list shows why" '$M forward "$T/x" 127.0.0.1:$L3 y $((ECHO+50)) >/dev/null; echo_via $L3 x >/dev/null; wait_for 5 note_has x $L3 "failed: port not exposed"'
ok "forward to a machine outside the member list rejected" '! $M forward "$T/x" 127.0.0.1:$L4 nobody 80 2>/dev/null'

echo "== 3 Withdrawal / no pass"
ok "new connections refused after y withdraws the port" '$M expose "$T/y" del $ECHO | grep -q "Withdrew" && [ -z "$(echo_via $L1 again)" ] && wait_for 5 note_has x $L1 "port not exposed"'
$M expose "$T/y" $ECHO >/dev/null
$M expose "$T/x" $ECHO >/dev/null
ok "y has no pass, forwarding to x refused" '$M forward "$T/y" 127.0.0.1:$L4 x $ECHO >/dev/null && [ -z "$(echo_via $L4 nopass)" ] && wait_for 5 note_has y $L4 "failed: no pass"'
ok "local port closed after forward removal" '$M forward "$T/y" del $L4 | grep -q "Removed" && ! python3 -c "import socket; socket.create_connection((\"127.0.0.1\",$L4),2)" 2>/dev/null'

echo "== 4 UDP"
# udp_via <port> <bytes per packet> <client count>: each client sends 3 packets tagged with its ID(retry up to 4 times if no reply), replies must match exactly(each client gets only its own)
udp_via(){ python3 -c "
import socket,sys,os
p,size,nc=int(sys.argv[1]),int(sys.argv[2]),int(sys.argv[3]); ok=True
cs=[socket.socket(socket.AF_INET,socket.SOCK_DGRAM) for _ in range(nc)]
for c in cs: c.settimeout(1.5)
for r in range(3):
    for i,c in enumerate(cs):
        d=(b'%d-%d-'%(i,r))+os.urandom(max(0,size-8)); c.sendto(d,('127.0.0.1',p))
        for t in range(4):
            try: b,_=c.recvfrom(65535)
            except Exception: b=None
            if b==d: break
            c.sendto(d,('127.0.0.1',p))
        ok=ok and b==d
print('same' if ok else 'diff')" "$@" 2>/dev/null; }
udp_back(){ [ "$(udp_via $U1 100 1)" = same ]; }
ok "x forward --udp → y" '$M forward "$T/x" 127.0.0.1:$U1 y $ECHO --udp | grep -q "Forwarding UDP 127.0.0.1:$U1 -> y $ECHO"'
ok "saved to x conf(udp:)" 'grep -qx "forward 127.0.0.1:$U1 y udp:$ECHO" "$T/x/conf"'
ok "UDP round trip unchanged" '[ "$(udp_via $U1 100 1)" = same ]'
ok "3 clients each get their own reply" '[ "$(udp_via $U1 500 3)" = same ]'
ok "list: at least 3 sessions (old ones still active)" '$M forward "$T/x" | grep "UDP 127.0.0.1:$U1 " | grep -qE "; [3-9] sessions"'
ok "6000 bytes (over path MTU) arrive intact" '[ "$(udp_via $U1 6000 1)" = same ]'
ok "over limit (8000 in test) dropped without reply" '[ "$(udp_via $U1 8100 1)" = diff ]'
ok "drop count visible" '$M forward "$T/x" | grep "UDP 127.0.0.1:$U1 " | grep -qE "[1-9][0-9]* packets dropped"'
gone(){ $M forward "$T/x" | grep "UDP 127.0.0.1:$U1 " | grep -q "; 0 sessions"; }
ok "idle timeout cleanup (both ends)" 'wait_for 10 gone && grep -q "access end: x used udp:$ECHO" "$T/y.log"'
ok "works again after cleanup" 'udp_back'
ok "--both range: 2 ports TCP+UDP, 4 forwards total" '[ "$($M forward "$T/x" 127.0.0.1:$U2-$((U2+1)) y $ECHO-$((ECHO+1)) --both | grep -c "^Forwarding ")" = 4 ]'
ok "--both works for TCP and UDP" '[ "$(echo_via $U2 both-tcp)" = both-tcp ] && [ "$(udp_via $U2 64 1)" = same ]'
ok "mismatched port counts rejected" '! o=$($M forward "$T/x" 127.0.0.1:$U2-$((U2+2)) y $ECHO --udp 2>&1) && grep -q "counts must match" <<<"$o"'
ok "del range removes 4 forwards" '$M forward "$T/x" del $U2-$((U2+1)) | grep -q "Removed 4 forwards"'
ok "sunshine preset: 3 TCP + 5 UDP forwards" 'o=$($M forward "$T/x" sunshine y); [ "$(echo "$o" | grep -c "^Forwarding TCP")" = 3 ] && [ "$(echo "$o" | grep -c "^Forwarding UDP")" = 5 ]'
ok "del sunshine removes 8 forwards" '$M forward "$T/x" del sunshine | grep -q "Removed 8 forwards"'
ok "expose sunshine / withdraw" '$M expose "$T/y" sunshine | grep -q "Exposed sunshine" && grep -q "^allow.* 47984 .*48010" "$T/y/conf" && $M expose "$T/y" del sunshine | grep -q "Withdrew" && ! grep -q 47984 "$T/y/conf"'
ok "y has no pass, UDP forwarding to x rejected" '$M forward "$T/y" 127.0.0.1:$UR x $ECHO --udp >/dev/null; udp_via $UR 10 1 >/dev/null; wait_for 5 note_has2 y $UR "failed: no pass"'
kill $(pgrep -f "$M run $T/y") 2>/dev/null; sleep 4
CUSTHUB_TEST_NOFEAT=udpfwd $M run "$T/y" &
nofeat(){ udp_via $U1 10 1 >/dev/null; note_has2 x $U1 "does not support UDP forwarding"; }
ok "peer lacks support (no udpfwd advertised): list explains why" 'wait_for 30 nofeat'
kill $(pgrep -f "$M run $T/y") 2>/dev/null; sleep 1
$M run "$T/y" &
ok "recovers automatically after peer upgrade" 'wait_for 30 udp_back'

echo "== 5 One address per machine (dual stack)"
if [ "$(uname)" = Darwin ] && [ "$(id -u)" != 0 ]; then echo "  (macOS non-root: cannot add lo0 alias, skipping)"; else
L6=$((base+51)) L7=$((base+52)) L8=$((base+53))
ipof(){ $M forward "$T/$1" ip "$2" | awk -v c="$3" 'NR==1{print $c}'; }   # ipof <viewing machine> <machine> <2=IPv4 3=IPv6>
IPY=$(ipof x y 2); IPY6=$(ipof x y 3); IPR=$(ipof x r 2); IPR6=$(ipof x r 3)
# echo_at <IP> <port> <text>
echo_at(){ python3 -c "
import socket,sys
s=socket.create_connection((sys.argv[1],int(sys.argv[2])),5); s.settimeout(8); s.sendall(sys.argv[3].encode()); s.shutdown(socket.SHUT_WR)
b=b''
while True:
    d=s.recv(65536)
    if not d: break
    b+=d
print(b.decode())" "$@" 2>/dev/null; }
# udp_at <IP> <port>: send one packet, return same if unchanged
udp_at(){ python3 -c "
import socket,sys,os
h,p=sys.argv[1],int(sys.argv[2]); c=socket.socket(socket.AF_INET6 if ':' in h else socket.AF_INET,socket.SOCK_DGRAM); c.settimeout(1.5); d=os.urandom(200); ok=False
for t in range(5):
    c.sendto(d,(h,p))
    try: ok=c.recvfrom(65535)[0]==d
    except Exception: pass
    if ok: break
print('same' if ok else 'diff')" "$@" 2>/dev/null; }
ok "forward ip: each other machine gets an address pair 127.a.b.1 + fd…::1, excludes self, no errors" 'o=$($M forward "$T/x" ip 2>&1); grep -qE "^  y +127\.[0-9]+\.[0-9]+\.1 +fd[0-9a-f]{2}:[0-9a-f:]+::1( |$)" <<<"$o" && grep -qE "^  r +127\." <<<"$o" && ! grep -q "^  x " <<<"$o" && ! grep -q cannot <<<"$o"'
ok "the two machines have different addresses" '[ -n "$IPY" ] && [ "$IPY" != "$IPR" ] && [ "$IPY6" != "$IPR6" ]'
ok "all machines compute identical addresses (r from y = r from x)" '[ "$(ipof y r 2)" = "$IPR" ] && [ "$(ipof y r 3)" = "$IPR6" ]'
$M expose "$T/y" $ECHO >/dev/null; $M expose "$T/r" $ECHO >/dev/null
ok "listens on both addresses of y by default" '$M forward "$T/x" $L5 y $ECHO | grep -qF "Forwarding TCP $IPY:$L5 [$IPY6]:$L5 -> y $ECHO"'
ok "also forward the same local port to r (keep y intact)" '$M forward "$T/x" $L5 r $ECHO | grep -qF "Forwarding TCP $IPR:$L5 [$IPR6]:$L5 -> r $ECHO" && [ "$($M forward "$T/x" | grep -c ":$L5 ")" = 2 ]'
ok "IPv4 and IPv6 both work, each reaches the right machine" '[ "$(echo_at $IPY $L5 y4)" = y4 ] && [ "$(echo_at $IPY6 $L5 y6)" = y6 ] && [ "$(echo_at $IPR $L5 r4)" = r4 ] && [ "$(echo_at $IPR6 $L5 r6)" = r6 ] && wait_for 5 grep -q "access end: x used port:$ECHO" "$T/r.log"'
ok "UDP works on both addresses too" '$M forward "$T/x" $L8 y $ECHO --udp >/dev/null && [ "$(udp_at $IPY $L8)" = same ] && [ "$(udp_at $IPY6 $L8)" = same ]'
ok "This port is closed on 127.0.0.1" '! python3 -c "import socket; socket.create_connection((\"127.0.0.1\",$L5),2)" 2>/dev/null'
ok "conf stores the machine (@), not the calculated address" 'grep -qx "forward @:$L5 y $ECHO" "$T/x/conf" && grep -qx "forward @:$L5 r $ECHO" "$T/x/conf"'
ok "y exposes a LAN device: assigns number 2 and shows the addresses" 'o=$($M expose "$T/y" 127.0.0.1:$ECHO2); grep -q "number 2 on this machine" <<<"$o" && grep -qx "lanid 127.0.0.1 2" "$T/y/conf"'
ok "Forward to the LAN device on y: get its number and listen on .2 and ::2" 'o=$($M forward "$T/x" $L6 y 127.0.0.1:$ECHO2); grep -qF "Forwarding TCP ${IPY%.1}.2:$L6 [${IPY6%::1}::2]:$L6 -> y 127.0.0.1:$ECHO2" <<<"$o"'
ok "Both device addresses work" '[ "$(echo_at ${IPY%.1}.2 $L6 d4)" = d4 ] && [ "$(echo_at ${IPY6%::1}::2 $L6 d6)" = d6 ]'
ok "forward ip lists device addresses in use (no errors for existing addresses)" 'o=$($M forward "$T/x" ip y 2>&1); grep -qE "^  y/127.0.0.1 .*::2 .*has forwards" <<<"$o" && ! grep -q cannot <<<"$o"'
ok "Clearly reports when an unexposed device number is unavailable" '! o=$($M forward "$T/x" $L7 y 127.0.0.1:$((ECHO2+7)) 2>&1) && grep -q "cannot get the number y assigns to LAN device" <<<"$o"'
ok "y exposes the device again: same number" '$M expose "$T/y" del 127.0.0.1:$ECHO2 >/dev/null && $M expose "$T/y" 127.0.0.1:$ECHO2 | grep -q "number 2 on this machine"'
ok "--lan: listens on both 0.0.0.0 and ::" '$M forward "$T/x" $L7 y $ECHO --lan | grep -qF "Forwarding TCP 0.0.0.0:$L7 [::]:$L7" && [ "$(echo_at ::1 $L7 lan6)" = lan6 ] && [ "$(echo_at 127.0.0.1 $L7 lan4)" = lan4 ]'
ok "del r: removes only forwards to r, y still works" '$M forward "$T/x" del r | grep -q "Removed 1 forwards" && [ "$(echo_at $IPY $L5 still-y)" = still-y ] && ! grep -q " r $ECHO" "$T/x/conf"'
ok "del IPv6 address:port" '$M forward "$T/x" del "[$IPY6]:$L5" | grep -q "Removed 1 forwards"'
ok "Invalid local addresses are rejected" '! $M forward "$T/x" abc:$L5 y $ECHO 2>/dev/null && ! $M forward "$T/x" 999.1.1.1:$L5 y $ECHO 2>/dev/null'
$M forward "$T/x" del $L6 >/dev/null; $M forward "$T/x" del $L7 >/dev/null; $M forward "$T/x" del $L8 >/dev/null
$M expose "$T/r" del $ECHO >/dev/null
fi

echo "== 6 Unchanged after restart"
kill $(pgrep -f "$M run $T/x") 2>/dev/null; sleep 1
$M run "$T/x" &
wait_for 30 online
back(){ [ "$(echo_via $L1 back)" = back ]; }
ok "Forwards persist and still work after restart" 'wait_for 15 back'
ok "UDP forwards persist and still work after restart" 'wait_for 15 udp_back'

echo "== result: passed $pass, failed $fail"
[ $fail = 0 ]
