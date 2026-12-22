#!/usr/bin/env bash
# Decentralization (multiple processes on this machine): every node can help, no longer just reachable nodes
#   r: reachable node (used to bootstrap, then shut down); x, y, z are all unreachable (very long observation period)
#   y listens on all addresses (reports its LAN endpoint), x, z listen only on 127.0.0.1, no punching (TCP / UDP both off) → no direct link between x and z, both link directly to y
#   1 After r shuts down, x connects to the service on z via relay y (unreachable)
#   2 New machine n knows only the LAN address of y and checks in directly with y (accepted even though y is unreachable)
set -u                                                  # no pipefail: "x | grep -q" would fail at random when grep leaves first
cd "$(dirname "$0")/.."
./build.sh >/dev/null || exit 1
M=$PWD/mesh
T=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; wait 2>/dev/null; [ -n "${KEEP:-}" ] && echo "Test directory: $T" || rm -rf "$T"' EXIT
pass=0; fail=0
ok(){ if eval "$2"; then pass=$((pass+1)); echo "  ✔ $1"; else fail=$((fail+1)); echo "  ✘ $1"; fi; }
wait_for(){ local s=$1; shift; for _ in $(seq $((s*4))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done; return 1; }
base=${PORT_BASE:-$((20000 + RANDOM % 20000))}; PR=$base PX=$((base+1)) PY=$((base+2)) PZ=$((base+3)) PN=$((base+4)) ECHO=$((base+5))
export CUSTHUB_MESH_OBS_S=3600 CUSTHUB_IP6=
LAN=$(ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | grep -E '^(10|172\.(1[6-9]|2[0-9]|3[01])|192\.168)\.' | head -1)
[ -n "$LAN" ] || { echo "  (no LAN IPv4 on this machine, skipping)"; echo "== result: passed 0, failed 0"; exit 0; }

ssh-keygen -q -t ed25519 -N '' -C master -f "$T/master"
for n in r x y z n; do mkdir -p "$T/$n"; $M keygen "$T/$n" >"$T/$n.pub"; done
{ echo "custhub-mesh-trust 1"; echo "node r $(cat "$T/r.pub") 127.0.0.1:$PR"; for n in x y z; do echo "node $n $(cat "$T/$n.pub")"; done; echo "--end--"; } >"$T/d"
ssh-keygen -q -Y sign -f "$T/master" -n custhub-mesh-trust "$T/d"; cat "$T/d" "$T/d.sig" >"$T/t1"
i=0; for n in r x y z n; do i=$((i+1))
  printf 'master %s\nctl 127.0.0.1:%s\nallow %s\nlog %s\nupnp off\nhello host-%s\n' "$(cat "$T/master.pub")" $((base+20+i)) "$ECHO" "$T/$n.log" "$n" >"$T/$n/conf"
  cp "$T/t1" "$T/$n/trust"
done
echo "listen 127.0.0.1:$PR" >>"$T/r/conf"; echo "listen 0.0.0.0:$PY" >>"$T/y/conf"
for n in x z; do echo "listen 127.0.0.1:$(eval echo \$P$(echo $n | tr a-z A-Z))" >>"$T/$n/conf"; done
echo "listen 127.0.0.1:$PN" >>"$T/n/conf"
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
$M run "$T/y" &
for n in x z; do CUSTHUB_NO_TCP_PUNCH=1 CUSTHUB_NO_UDP=1 $M run "$T/$n" & done
direct(){ $M ls "$T/$1" | sed -n '/^Links/,/^Positions/p' | grep -qE "^  $2 +(outbound|inbound) "; }

echo "== 1 Shut down the only reachable node, relay via unreachable y"
wait_for 30 sh -c "$M ls $T/x | sed -n '/^Links/,/^Positions/p' | grep -qE '^  y +outbound $LAN:$PY' && $M ls $T/z | sed -n '/^Links/,/^Positions/p' | grep -qE '^  y +outbound $LAN:$PY'"
ok "x and z both connect directly to y via its LAN endpoint" 'direct x y && direct z y'
ok "No direct link between x and z" '! direct x z'
wait_for 20 eval '$M ls "$T/x" | grep "^  y " | grep -q "via=[^ ]*z"'
ok "The attached field in the position record for y lists all direct peers (including inbound peers x and z)" '$M ls "$T/x" | grep "^  y " | grep -qE "via=[^ ]*x" && $M ls "$T/x" | grep "^  y " | grep -qE "via=[^ ]*z"'
kill $(pgrep -f "$M run $T/r") 2>/dev/null; sleep 2
ok "After r shuts down, x connects to the service on z via relay y" '[ "$(printf hi | $M connect "$T/x" z $ECHO 2>/dev/null)" = hi ] && grep -q "connected to z port:$ECHO (via y)" "$T/x.log" && grep -q "relay x -> z" "$T/y.log"'

echo "== 2 New machine checks in with unreachable y"
printf '%s %s:%s\n' "$(cat "$T/y.pub")" "$LAN" "$PY" >"$T/n/peers"   # n knows only the LAN address of y
$M run "$T/n" &
wait_for 20 grep -qF "$(cat "$T/n.pub")" "$T/y/pending"
ok "y (unreachable) accepts the check-in from n and adds it to the pending list" 'grep -qF "$(cat "$T/n.pub")" "$T/y/pending"'

echo "== result: passed $pass, failed $fail"
[ $fail -eq 0 ] || { KEEP=1; tail -n 20 "$T"/*.log; }
[ $fail -eq 0 ]
