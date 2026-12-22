#!/usr/bin/env bash
# Multi-endpoint direct connections (multiple processes on this machine, LAN address is the container's own IPv4): each machine reports its LAN addresses (all local LAN IPv4 addresses + listening port) in its position record; peers try all reported endpoints and keep those that work
#   r: reachable node (127.0.0.1), x, y: listen on all addresses with a long observation period (not considered reachable), previously needed r as a relay; now connect directly via their reported LAN endpoints
set -u                                                  # no pipefail: "x | grep -q" would fail at random when grep leaves first
cd "$(dirname "$0")/.."
./build.sh >/dev/null || exit 1
M=$PWD/mesh
T=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; wait 2>/dev/null; [ -n "${KEEP:-}" ] && echo "Test directory: $T" || rm -rf "$T"' EXIT
pass=0; fail=0
ok(){ if eval "$2"; then pass=$((pass+1)); echo "  ✔ $1"; else fail=$((fail+1)); echo "  ✘ $1"; fi; }
wait_for(){ local s=$1; shift; for _ in $(seq $((s*4))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done; return 1; }
base=${PORT_BASE:-$((20000 + RANDOM % 20000))}; PR=$base PX=$((base+1)) PY=$((base+2)) ECHO=$((base+3))
export CUSTHUB_MESH_OBS_S=3600 CUSTHUB_IP6=
LAN=$(ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | grep -E '^(10|172\.(1[6-9]|2[0-9]|3[01])|192\.168)\.' | head -1)
[ -n "$LAN" ] || { echo "  (no LAN IPv4 on this machine, skipping)"; echo "== result: passed 0, failed 0"; exit 0; }

ssh-keygen -q -t ed25519 -N '' -C master -f "$T/master"
for n in r x y; do mkdir -p "$T/$n"; $M keygen "$T/$n" >"$T/$n.pub"; done
{ echo "custhub-mesh-trust 1"; echo "node r $(cat "$T/r.pub") 127.0.0.1:$PR"; echo "node x $(cat "$T/x.pub")"; echo "node y $(cat "$T/y.pub")"; echo "--end--"; } >"$T/d"
ssh-keygen -q -Y sign -f "$T/master" -n custhub-mesh-trust "$T/d"; cat "$T/d" "$T/d.sig" >"$T/t1"
i=0; for n in r x y; do i=$((i+1))
  printf 'master %s\nctl 127.0.0.1:%s\nallow %s\nlog %s\nupnp off\n' "$(cat "$T/master.pub")" $((base+10+i)) "$ECHO" "$T/$n.log" >"$T/$n/conf"
  cp "$T/t1" "$T/$n/trust"
done
echo "listen 127.0.0.1:$PR" >>"$T/r/conf"; echo "listen 0.0.0.0:$PX" >>"$T/x/conf"; echo "listen 0.0.0.0:$PY" >>"$T/y/conf"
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
for n in r x y; do $M run "$T/$n" & done
lan_link(){ $M ls "$T/x" | sed -n '/^Links/,/^Positions/p' | grep -qE "^  y +(outbound|inbound) $LAN:"; }

echo "== 1 Report endpoints"
wait_for 30 eval '$M ls "$T/r" | grep -q "eps=$LAN:$PY"'
ok "y's position record includes LAN endpoint $LAN:$PY" '$M ls "$T/r" | grep -q "^  y .*eps=$LAN:$PY"'
ok "r listens only on 127.0.0.1 and reports no endpoints" '! $M ls "$T/x" | grep -q "^  r .*endpoint="'
ok "neither x nor y is considered reachable (long observation period)" '$M ls "$T/x" | grep -q "^  y *node" && ! grep -q "reachable: external" "$T/x.log"'

echo "== 2 Two unreachable machines connect directly via endpoints"
wait_for 20 lan_link
ok "x and y have a direct link (LAN address)" 'lan_link'
ok "x connects directly to the service on y without going through r" '[ "$(printf hi | $M connect "$T/x" y $ECHO 2>/dev/null)" = hi ] && grep -q "connected to y port:$ECHO (via y)" "$T/x.log"'
ok "a UDP link is also up (hot standby via LAN endpoint)" 'wait_for 30 sh -c "$M ls $T/x | sed -n \"/^Links/,/^Positions/p\" | grep -q \"^  y  *UDP $LAN:\""'
ok "LAN peers skip connect-back tests for each other (would return a LAN address)" '! grep -q "port: open: $LAN" "$T/x.log" "$T/y.log"'

echo "== 3 One side reporting endpoints is enough: y stops reporting and connects to the endpoint reported by x"
kill $(pgrep -f "$M run $T/y") 2>/dev/null; sleep 1
sed -i "s/^listen 0.0.0.0:$PY/listen 127.0.0.1:$PY/" "$T/y/conf"; : >"$T/y.log"
$M run "$T/y" &
wait_for 20 grep -q "link up r" "$T/y.log"
ok "y stops reporting endpoints after switching to listen only on 127.0.0.1" 'wait_for 30 sh -c "! $M ls $T/x | grep -q \"^  y .*endpoint=\""'
wait_for 20 grep -q "link up x (outbound, $LAN:$PX)" "$T/y.log"
ok "y initiates a connection to the LAN endpoint of x, and x still connects directly to the service on y" '[ "$(printf hi2 | $M connect "$T/x" y $ECHO 2>/dev/null)" = hi2 ] && [ "$(grep -c "connected to y port:$ECHO (via y)" "$T/x.log")" -ge 2 ]'

echo "== result: passed $pass, failed $fail"
[ $fail -eq 0 ] || { KEEP=1; tail -n 20 "$T"/*.log; }
[ $fail -eq 0 ]
