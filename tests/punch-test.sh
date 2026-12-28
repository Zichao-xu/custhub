#!/usr/bin/env bash
# Punching (multiple processes on this machine): x and y are unreachable (long observation period), have no LAN endpoints (listen only on 127.0.0.1), and previously had to relay through r
#   STUN: query r's /whoami from the punch port (listening port + 10) for the mapping and write it to the position record (punch=)
#   Simultaneous dialing: both peers dial each other from their punch ports in the same time window, forming one TCP connection; the smaller public key initiates Noise
#   Unused loopback ports immediately return RST, while real NAT silently drops packets; simulate this by dropping RSTs from both punch ports during the test (requires iptables + NET_ADMIN, otherwise skip)
set -u                                                  # no pipefail: "x | grep -q" would fail at random when grep leaves first
cd "$(dirname "$0")/.."
./build.sh >/dev/null || exit 1
M=$PWD/mesh
base=${PORT_BASE:-$((20000 + RANDOM % 20000))}; PR=$base PX=$((base+1)) PY=$((base+2)) ECHO=$((base+3)) QX=$((base+11)) QY=$((base+12))
rules(){ for p in $QX $QY; do iptables "$1" OUTPUT -o lo -p tcp --sport $p --tcp-flags RST RST -j DROP 2>/dev/null || return 1; done; }
command -v iptables >/dev/null && rules -I || { echo "  (no iptables or no permission, skipping)"; echo "== result: passed 0, failed 0"; exit 0; }
T=$(mktemp -d); trap 'rules -D; kill $(jobs -p) 2>/dev/null; wait 2>/dev/null; [ -n "${KEEP:-}" ] && echo "Test directory: $T" || rm -rf "$T"' EXIT
pass=0; fail=0
ok(){ if eval "$2"; then pass=$((pass+1)); echo "  ✔ $1"; else fail=$((fail+1)); echo "  ✘ $1"; fi; }
wait_for(){ local s=$1; shift; for _ in $(seq $((s*4))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done; return 1; }
export CUSTHUB_MESH_OBS_S=3600 CUSTHUB_IP6=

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
for n in r x y; do $M run "$T/$n" & done
punched(){ $M ls "$T/x" | sed -n '/^Links/,/^Positions/p' | grep -qE "^  y +punched 127.0.0.1:$QY"; }

echo "== 1 STUN: query the reachable node via /whoami and write the punch endpoint to the position record"
# Wait for the relay's control loop before making the single fixed-port request.
wait_for 20 "$M" ls "$T/r"
ok "/whoami returns the caller's address:port" '[ "$(curl -s --local-port $((base+30)) http://127.0.0.1:$PR/whoami)" = "127.0.0.1:$((base+30))" ]'
wait_for 20 eval '$M ls "$T/x" | grep -q "punch=127.0.0.1:$QY"'
ok "x receives y's punch endpoint 127.0.0.1:$QY" '$M ls "$T/x" | grep -q "^  y .*punch=127.0.0.1:$QY"'
ok "x's ls includes a punch line" '$M ls "$T/x" | grep -q "^Punch: 127.0.0.1:$QX$"'
ok "reachable r reports no TCP punch endpoint (all machines report UDP mappings)" '! $M ls "$T/x" | grep -q "^  r .* punch="'

echo "== 2 Simultaneous dialing: two unreachable machines connect directly via punching"
wait_for 40 punched
ok "x and y have a punched link" 'punched'
ok "x connects directly to y's service without going through r" '[ "$(printf hi | $M connect "$T/x" y $ECHO 2>/dev/null)" = hi ] && grep -q "connected to y port:$ECHO (via y)" "$T/x.log"'
ok "both peers keep just one punched TCP link (smaller public key initiates, no duplicates)" '[ "$($M ls "$T/x" | sed -n "/^Links/,/^Positions/p" | grep "^  y " | grep -vc " UDP ")" = 1 ] && [ "$($M ls "$T/y" | sed -n "/^Links/,/^Positions/p" | grep "^  x " | grep -vc " UDP ")" = 1 ]'
ok "a UDP link also stays up (hot standby)" 'wait_for 30 sh -c "$M ls $T/x | sed -n \"/^Links/,/^Positions/p\" | grep -q \"^  y  *UDP \""'

echo "== result: passed $pass, failed $fail"
[ $fail -eq 0 ] || { KEEP=1; tail -n 20 "$T"/*.log; }
[ $fail -eq 0 ]
