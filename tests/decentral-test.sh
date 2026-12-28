#!/usr/bin/env bash
# Decentralization (multiple processes on this machine): every node can help, no longer just reachable nodes
#   r: reachable node (used to bootstrap, then shut down); x, y, z are all unreachable (very long observation period)
#   y listens on all addresses (reports its LAN endpoint), x, z listen only on 127.0.0.1, no punching (TCP / UDP both off) → no direct link between x and z, both link directly to y
#   1 After r shuts down, x connects to the service on z via relay y (unreachable)
#   2 New machine n knows only the LAN address of y and checks in directly with y (accepted even though y is unreachable)
#   3 The only reachable address is the last peer of a full member list (loopback only)
#   4 Restart with a removed member and an obsolete address ahead of the valid entries
#   5 Read B's report over a chain of ordinary members, up to the OPEN forwarding limit
set -u                                                  # no pipefail: "x | grep -q" would fail at random when grep leaves first
cd "$(dirname "$0")/.."
./build.sh >/dev/null || exit 1
M=$PWD/mesh
T=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; wait 2>/dev/null; [ -n "${KEEP:-}" ] && echo "Test directory: $T" || rm -rf "$T"' EXIT
pass=0; fail=0
ok(){ if eval "$2"; then pass=$((pass+1)); echo "  ✔ $1"; else fail=$((fail+1)); echo "  ✘ $1"; fi; }
wait_for(){ local s=$1; shift; for _ in $(seq $((s*4))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done; return 1; }
base=${PORT_BASE:-$((20000 + RANDOM % 20000))}; PR=$base PX=$((base+1)) PY=$((base+2)) PZ=$((base+3)) PN=$((base+4)) ECHO=$((base+5))
export CUSTHUB_MESH_OBS_S=3600 CUSTHUB_IP6= CUSTHUB_DHT_OFF=1
unset SSH_AUTH_SOCK CUSTHUB_REL_URL
. tests/testlib.sh
ssh-keygen -q -t ed25519 -N '' -C master -f "$T/master"
LAN=$(ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | grep -E '^(10|172\.(1[6-9]|2[0-9]|3[01])|192\.168)\.' | head -1)
if [ -n "$LAN" ]; then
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
else
  echo "  (no LAN IPv4 on this machine, skipping LAN cases only)"
fi

echo "== 3 Only the last peer in a full member list is reachable"
export CUSTHUB_NO_TCP_PUNCH=1 CUSTHUB_NO_UDP=1 CUSTHUB_NATF_OFF=1
members=$(awk '$2 == "MAXM" {print $3}' src/mesh.h)
[ "$members" -gt 65 ] || { echo "Need more than 64 peers to exercise the former dial limit"; exit 1; }
caller=$("$M" keygen "$T/caller")
last=$("$M" keygen "$T/last")
port=$((base+30))
# Only caller has hints. The last peer cannot connect back to rescue a skipped dial.
{
  echo "custhub-mesh-trust 1"
  echo "node caller $caller"
  for ((i=1; i<=members-2; i++)); do
    key=$("$M" keygen "$T/offline$i") || exit 1
    echo "node offline$i $key"
    echo "$key 127.0.0.1:$((base+100+i)) [::1]:$((base+100+i))" >>"$T/full.peers"
  done
  echo "node last $last"
  echo "--end--"
} >"$T/full"
echo "$last 127.0.0.1:$port" >>"$T/full.peers"
cp "$T/full.peers" "$T/caller/peers"
ssh-keygen -q -Y sign -f "$T/master" -n custhub-mesh-trust "$T/full" || exit 1
mkpass "$T/master" "$T/caller/pass" "$caller" "$last" file
echo "last of $((members-1)) peers" >"$T/send.txt"
echo "listen 127.0.0.1:$port" >"$T/last/conf"
echo "listen 127.0.0.1:$((base+33))" >"$T/caller/conf"
for n in last caller; do
  cat "$T/full" "$T/full.sig" >"$T/$n/trust"
  port=$((port+1))
  printf 'master %s\nctl 127.0.0.1:%s\nlog %s\nupnp off\n' "$(cat "$T/master.pub")" "$port" "$T/$n.log" >>"$T/$n/conf"
done
"$M" run "$T/last" &
CUSTHUB_IP6=::1 "$M" run "$T/caller" & caller_pid=$!
last_up(){ "$M" ctl "$T/caller" "CHECK last direct" | grep -qx yes; }
transfer_last(){ wait_for 10 last_up && "$M" send "$T/caller" "$T/send.txt" last "$T/$1" && cmp -s "$T/send.txt" "$T/$1"; }
ok "Caller reaches candidate $((members-1)) after dual-stack failures and transfers an authorized file intact" 'transfer_last received.txt'

echo "== 4 Obsolete, removed and malformed entries cannot displace the last peer"
kill "$caller_pid" || exit 1
wait "$caller_pid" 2>/dev/null
retired=$("$M" keygen "$T/retired") || exit 1
{
  echo "$retired 127.0.0.1:$((base+34))"
  echo "$last 127.0.0.1:$((base+35))"
  cat "$T/full.peers"
  echo "$last 127.0.0.1:0"   # A malformed final row must not erase a usable address.
} >"$T/caller/peers"
"$M" run "$T/caller" &
ok "Restarted caller finds the updated address and transfers a second file intact" 'transfer_last restarted.txt'

echo "== 5 Signed paths across multiple ordinary members, loopback only"
# v <- w -> x <- y -> a <- b. Arrows are dials. X has two inbound links,
# no dial targets, and only one of those neighbors leads to B.
C="$T/chain"
mkdir "$C"
export CUSTHUB_LANG=en
echo "custhub-mesh-trust 1" >"$C/list"
i=0
for n in v w x y a b; do
  key=$("$M" keygen "$C/$n") || exit 1
  echo "node $n $key" >>"$C/list"
  echo "$key 127.0.0.1:$((base+50+i))" >"$C/$n.addr"
  printf 'master %s\nctl 127.0.0.1:%s\nlisten 127.0.0.1:%s\nlog %s\nupnp off\ngithub -\n' \
    "$(cat "$T/master.pub")" "$((base+40+i))" "$((base+50+i))" "$T/chain-$n.log" >"$C/$n/conf"
  i=$((i+1))
done
echo "--end--" >>"$C/list"
ssh-keygen -q -Y sign -f "$T/master" -n custhub-mesh-trust "$C/list" || exit 1
cat "$C/v.addr" "$C/x.addr" >"$C/w/peers"
cat "$C/x.addr" "$C/a.addr" >"$C/y/peers"
cp "$C/a.addr" "$C/b/peers"
targets="$(cut -d' ' -f1 "$C/a.addr") $(cut -d' ' -f1 "$C/b.addr")"
for n in v w x y; do
  mkpass "$T/master" "$C/$n/pass" "$(cut -d' ' -f1 "$C/$n.addr")" "$targets" info
done
for n in v x a w y b; do
  cat "$C/list" "$C/list.sig" >"$C/$n/trust"
  "$M" run "$C/$n" &
done
chain_ready(){
  local links
  links=$("$M" ls "$C/x")
  grep -qE "^  w +inbound " <<<"$links" && grep -qE "^  y +inbound " <<<"$links" &&
    grep -qE "^  a +node addr=- via=y,b " <<<"$links" && grep -qE "^  b +node addr=- via=a " <<<"$links" &&
    "$M" ls "$C/v" | grep -qE "^  y +node addr=- via=x,a " && "$M" ctl "$C/v" "CHECK b online" | grep -qx yes
}
report(){ "$M" netcheck "$C/$1" "$2" --json | grep -q "^{\"name\":\"$2\","; }
ok "X reaches A through inbound Y and Y reaches B through unadvertised A" 'wait_for 10 chain_ready && report x a && report y b'
ok "X reads B with a pass via Y and A, without retrying through W" 'report x b && grep -qF "relay x -> b (x -> a)" "$T/chain-y.log" && grep -qF "relay x -> b (y -> b)" "$T/chain-a.log" && ! grep -q "path failed" "$T/chain-x.log"'
ok "W reads B and V reads A through three forwarding members" 'report w b && grep -qF "relay w -> b (w -> y)" "$T/chain-x.log" && report v a'
ok "V sees B but cannot cross four forwarding members" '"$M" ping "$C/v" b --json | grep -q "\"route\":null" && ! report v b 2>/dev/null'

echo "== result: passed $pass, failed $fail"
[ $fail -eq 0 ] || { KEEP=1; tail -n 20 "$T"/*.log; }
[ $fail -eq 0 ]
