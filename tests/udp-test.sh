#!/usr/bin/env bash
# UDP link (multiple processes on this machine): x and y both reject inbound connections (long observation period), no LAN endpoints, TCP punching disabled, previously only reachable via relay r
#   UDP mapping lookup: send 'W' to the UDP port of reachable node r, get 'w' + mapping, write to the position record (udppunch=)
#   UDP punching: without a direct TCP link, the peer with the smaller public key opens a KCP session using the same Noise handshake + frames
#   Drop 20% of outgoing UDP packets (CUSTHUB_UDP_LOSS), verify 1MB arrives intact after KCP retransmission
set -u                                                  # no pipefail: "x | grep -q" would fail at random when grep leaves first
cd "$(dirname "$0")/.."
./build.sh >/dev/null || exit 1
M=$PWD/mesh
T=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; wait 2>/dev/null; [ -n "${KEEP:-}" ] && echo "Test files: $T" || rm -rf "$T"' EXIT
pass=0; fail=0
ok(){ if eval "$2"; then pass=$((pass+1)); echo "  ✔ $1"; else fail=$((fail+1)); echo "  ✘ $1"; fi; }
wait_for(){ local s=$1; shift; for _ in $(seq $((s*4))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done; return 1; }
base=${PORT_BASE:-$((20000 + RANDOM % 20000))}; PR=$base PX=$((base+1)) PY=$((base+2)) ECHO=$((base+3))
export CUSTHUB_MESH_OBS_S=3600 CUSTHUB_IP6= CUSTHUB_NO_TCP_PUNCH=1

ssh-keygen -q -t ed25519 -N '' -C master -f "$T/master"
for n in r x y; do mkdir -p "$T/$n"; $M keygen "$T/$n" >"$T/$n.pub"; done
{ echo "custhub-mesh-trust 1"; echo "node r $(cat "$T/r.pub") 127.0.0.1:$PR"; echo "node x $(cat "$T/x.pub")"; echo "node y $(cat "$T/y.pub")"; echo "--end--"; } >"$T/d"
ssh-keygen -q -Y sign -f "$T/master" -n custhub-mesh-trust "$T/d"; cat "$T/d" "$T/d.sig" >"$T/t1"
i=0; for n in r x y; do i=$((i+1))
  printf 'master %s\nctl 127.0.0.1:%s\nallow %s\nlog %s\nupnp off\n' "$(cat "$T/master.pub")" $((base+20+i)) "$ECHO" "$T/$n.log" >"$T/$n/conf"
  cp "$T/t1" "$T/$n/trust"
done
echo "listen 127.0.0.1:$PR" >>"$T/r/conf"; echo "listen 127.0.0.1:$PX" >>"$T/x/conf"; echo "listen 127.0.0.1:$PY" >>"$T/y/conf"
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
mkpass "$T/master" "$T/x/pass" "$(cat "$T/x.pub")" all "port:*"
$M run "$T/r" &
for n in x y; do CUSTHUB_UDP_LOSS=20 $M run "$T/$n" & done
udp_link(){ $M ls "$T/x" | sed -n '/^Links/,/^Positions/p' | grep -qE "^  y +UDP 127.0.0.1:$PY$"; }

echo "== 1 UDP mapping lookup"
wait_for 10 grep -q "UDP listening on 0.0.0.0:$PR" "$T/r.log"
ok "Reachable node UDP port returns 'w' + requester address" '[ "$(python3 -c "
import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2); s.bind((\"127.0.0.1\", $((base+40)))); s.sendto(b\"W\", (\"127.0.0.1\", $PR)); print(s.recv(100).decode())")" = "w127.0.0.1:$((base+40))" ]'
wait_for 30 eval '$M ls "$T/x" | grep -q "udppunch=127.0.0.1:$PY"'
ok "x receives the UDP punch endpoint of y" '$M ls "$T/x" | grep -q "^  y .*udppunch=127.0.0.1:$PY"'
ok "ls on x shows a UDP punching line" '$M ls "$T/x" | grep -q "^UDP punch: 127.0.0.1:$PX$"'

echo "== 2 Direct connection via UDP punching (20% packet loss)"
wait_for 40 udp_link
ok "x and y have a UDP link" 'udp_link'
ok "No direct TCP link (TCP punching disabled)" '! $M ls "$T/x" | sed -n "/^Links/,/^Positions/p" | grep -qE "^  y +(outbound|inbound|punched) "'
head -c 1048576 /dev/urandom >"$T/big"
f0=$fail; ok "x connects to the service on y over UDP and gets 1MB back intact" '[ "$($M connect "$T/x" y $ECHO <"$T/big" 2>/dev/null | head -c 1048576 | sha256sum | cut -c1-64)" = "$(sha256sum <"$T/big" | cut -c1-64)" ] && grep -q "connected to y port:$ECHO (via y)" "$T/x.log"'
[ "$fail" = "$f0" ] || grep -v "event:" "$T/x.log" | tail -25

echo "== 3 y goes offline: UDP link drops, back to relay r"
kill $(pgrep -f "$M run $T/y") 2>/dev/null
wait_for 15 grep -q "link down y" "$T/x.log"
ok "x detects the UDP link drop" 'grep -q "link down y" "$T/x.log"'
CUSTHUB_UDP_LOSS=20 $M run "$T/y" &
wait_for 15 grep -c "link up r" "$T/y.log"
ok "x can still connect to the service on y when y returns" 'wait_for 20 sh -c "[ \"\$(printf hi | $M connect $T/x y $ECHO 2>/dev/null)\" = hi ]"'

echo "== result: passed $pass, failed $fail"
[ $fail -eq 0 ] || { KEEP=1; tail -n 20 "$T"/*.log; }
[ $fail -eq 0 ]
