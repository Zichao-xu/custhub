#!/usr/bin/env bash
# Reachable node qualification + approval flow (design-v3 §0 item 14: reachable node functionality toggles automatically via self-check; no dedicated relay software), multiple local processes
#   r: address in member list (seed hint), no listen in conf → listen on the listed port, reachable once the connect-back test passes (no observation period)
#   adm: regular administrator node (relay off); b: regular node, listening; c: outside the member list, registers and waits for approval (relay off)
#   1 seed hint + self-check  2 register, get the member list, await approval, test the port immediately  3 pending entries only answer queries freshly signed with the master key
#   4 administrator node submits a new member list → spreads over the links, c gets it and joins on next registration  5 b is not marked reachable in the member list: becomes reachable after a successful connect-back test + observation period, others connect to it
set -u                                                  # no pipefail: "x | grep -q" would fail at random when grep leaves first
cd "$(dirname "$0")/.."
./build.sh >/dev/null || exit 1
M=$PWD/mesh
T=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; wait 2>/dev/null; [ -n "${KEEP:-}" ] && echo "test directory: $T" || rm -rf "$T"' EXIT
pass=0; fail=0
ok(){ if eval "$2"; then pass=$((pass+1)); echo "  ✔ $1"; else fail=$((fail+1)); echo "  ✘ $1"; fi; }
base=${PORT_BASE:-$((20000 + RANDOM % 20000))}; PR=$base PB=$((base+1)) ECHO=$((base+2)) PC=$((base+3)) PD=$((base+4))
export CUSTHUB_MESH_PENDING_S=3 CUSTHUB_MESH_OBS_S=6      # shorten observation period to 6 seconds

ssh-keygen -q -t ed25519 -N '' -C master -f "$T/master"; ssh-keygen -q -t ed25519 -N '' -C evil -f "$T/evil"
for n in r adm b c d; do mkdir -p "$T/$n"; $M keygen "$T/$n" >"$T/$n.pub"; done
sign(){  # sign version content… (KEY selects another key)
  local v=$1; shift
  { echo "custhub-mesh-trust $v"; printf '%s\n' "$@"; echo "--end--"; } >"$T/data"
  ssh-keygen -q -Y sign -f "${KEY:-$T/master}" -n custhub-mesh-trust "$T/data"; cat "$T/data" "$T/data.sig"; rm -f "$T/data.sig"
}
L1=("relay r $(cat "$T/r.pub") 127.0.0.1:$PR" "node adm $(cat "$T/adm.pub")" "node b $(cat "$T/b.pub")" "node d $(cat "$T/d.pub")")
sign 1 "${L1[@]}" >"$T/t1"
i=0; for n in r adm b c d; do i=$((i+1))
  printf 'master %s\nctl 127.0.0.1:%s\nallow %s\nfallback %s\nhello host-%s linux 0.2.0 port=2200%s\nlog %s\n' \
    "$(cat "$T/master.pub")" $((base+10+i)) "$ECHO" "$T/$n/trust.pull" "$n" "$i" "$T/$n.log" >"$T/$n/conf"
  echo "upnp off" >>"$T/$n/conf"                        # leave the real router untouched during tests
  case $n in adm) echo "relay off" >>"$T/$n/conf" ;; b) echo "listen 127.0.0.1:$PB" >>"$T/$n/conf" ;; c) echo "listen 127.0.0.1:$PC" >>"$T/$n/conf" ;;
    d) printf 'listen 127.0.0.1:%s\nannounce 127.0.0.1:1\n' $PD >>"$T/$n/conf" ;; esac   # no listener at the address d announces: connect-back fails
  cp "$T/t1" "$T/$n/trust"
done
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
mkpass "$T/master" "$T/adm/pass" "$(cat "$T/adm.pub")" all "port:*"   # adm uses a pass to connect to others; issue one to c only after approval
for n in r adm b c d; do $M run "$T/$n" & done
ctl(){ $M ctl "$T/$1" "$2"; }
up(){ $M ls "$T/$1" | grep -qE "^  $2 .* ok$"; }
wait_for(){ local s=$1; shift; for _ in $(seq $((s*4))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done; return 1; }

echo "== 1 seed hint + self-check"
wait_for 10 up adm r; wait_for 10 up b r
wait_for 10 grep -q "reachable: public address" "$T/r.log"
ok "r listens on the port in the member list (absent from conf)" 'grep -q "listening on 0.0.0.0:$PR" "$T/r.log"'
ok "r becomes reachable once the connect-back test passes (existing listed seeds skip the observation period)" 'grep -q "reachable: public address 127.0.0.1:$PR (reachable last time, no observation period)" "$T/r.log"'
ok "adm does not listen with relay off" '! grep -q "listening" "$T/adm.log"'
wait_for 10 sh -c "$M ls $T/d | grep -q Port:.closed"
ok "the address d announces is inaccessible: port shows closed, d is not reachable" '$M ls "$T/d" | grep -q "Port: closed" && ! grep -q "reachable: public address" "$T/d.log"'
ok "adm and b connect to r" 'up adm r && up b r'
ok "adm connects to b via r" '[ "$(printf hi | $M connect "$T/adm" b $ECHO)" = hi ]'

echo "== 2 node outside the member list registers"
wait_for 10 grep -q "waiting for approval" "$T/c.log"
ok "c waits for approval after registering and has not joined" 'grep -q "waiting for approval" "$T/c.log" && $M ls "$T/c" | head -1 | grep -q "not approved yet"'
ok "c cannot connect to b" '! printf x | $M connect "$T/c" b $ECHO >/dev/null 2>&1'
wait_for 10 sh -c "$M ls $T/c | grep -q Port:.open"
ok "c tests the port before approval: immediately shows open" '$M ls "$T/c" | grep -q "Port: open: 127.0.0.1:$PC"'
ok "r recorded c (including the connect-back port)" 'grep -qF "$(cat "$T/c.pub")" "$T/r/pending" && grep -q "port=22004" "$T/r/pending"'

echo "== 3 pending entries only answer queries freshly signed with the master key"
q(){  # q key timestamp → query result
  echo "custhub-mesh-pending $2" >"$T/q"; rm -f "$T/q.sig"
  ssh-keygen -q -Y sign -f "$1" -n custhub-mesh-pending "$T/q"
  ctl adm "PENDQ $(cat "$T/q" "$T/q.sig" | base64 | tr -d '\n')"
}
o=$(q "$T/master" "$(date +%s)")
ok "Query signed by the master key returns c" 'printf "%s" "$o" | grep -qF "$(cat "$T/c.pub")"'
o=$(q "$T/evil" "$(date +%s)")
ok "No reply to a query signed by an unknown key" '! printf "%s" "$o" | grep -qF "$(cat "$T/c.pub")" && printf "%s" "$o" | grep -q "did not answer"'
o=$(q "$T/master" "$(( $(date +%s) - 3600 ))")
ok "No reply to a query signed an hour ago (replay protection)" '! printf "%s" "$o" | grep -qF "$(cat "$T/c.pub")"'

echo "== 4 Administrator node submits a new member list"
KEY=$T/evil sign 2 "${L1[@]}" "node c $(cat "$T/c.pub")" >"$T/t-evil"
o=$(ctl adm "TRUSTPUT $(base64 <"$T/t-evil" | tr -d "\n")"); echo "    Reply: $o"
ok "Reject a member list signed by an unknown key" 'printf "%s" "$o" | grep -q "^ERR"'
sign 2 "${L1[@]}" "node c $(cat "$T/c.pub")" >"$T/t2"
ok "Accept v2 signed by the master key" 'ctl adm "TRUSTPUT $(base64 <"$T/t2" | tr -d "\n")" | grep -q "v1 -> v2"'
wait_for 10 grep -q "member list v1 -> v2" "$T/b.log"
ok "Spreads over the links to b (via r)" 'grep -q "member list v1 -> v2" "$T/b.log" && grep -q "member list v1 -> v2" "$T/r.log"'
wait_for 20 up c r
ok "c joins after receiving v2 at its next check-in" 'up c r'
mkpass "$T/master" "$T/c/pass" "$(cat "$T/c.pub")" all "port:*"
ok "c can now connect to b" '[ "$(printf hi-c | $M connect "$T/c" b $ECHO)" = hi-c ]'

echo "== 5 b is not marked as a reachable node in the member list, becomes reachable after self-check + observation period"
ok "b is not a seed hint, enters the observation period after passing the connect-back test" 'grep -q "port: open: 127.0.0.1:$PB accepts outside connections, under observation\|reachable: public" <($M ls "$T/b"; cat "$T/b.log")'
wait_for 20 grep -q "reachable: public address 127.0.0.1:$PB (observation period passed)" "$T/b.log"
ok "b becomes reachable after the observation period, using the address from the connect-back test" 'grep -q "reachable: public address 127.0.0.1:$PB (observation period passed)" "$T/b.log"'
wait_for 15 up adm b; wait_for 15 up c b
ok "adm and c learn from the position record that b is a reachable node and connect automatically" 'up adm b && up c b'
kill -9 $(pgrep -f "$M run $T/r") 2>/dev/null; sleep 1
ok "After seed r shuts down, c can still reach the service on b via b" '[ "$(printf hi-b | $M connect "$T/c" b $ECHO)" = hi-b ]'
ok "adm with relay off was never considered reachable" '! grep -q "reachable: public address" "$T/adm.log"'

echo "== 6 Address book: reachability depends on observed behavior, no addresses needed in the member list; nodes rediscover each other via the address book after a full restart"
B64B=$(cat "$T/b.pub")
ok "Both b and adm recorded the address of b in their address books" 'grep -q "^$B64B 127.0.0.1:$PB$" "$T/b/peers" && grep -q "^$B64B 127.0.0.1:$PB$" "$T/adm/peers"'
ok "d failed the connect-back test and was not added to the address book" '! grep -q "$(cat "$T/d.pub")" "$T/adm/peers"'
kill -9 $(pgrep -f "$M run $T/b") $(pgrep -f "$M run $T/adm") 2>/dev/null; sleep 1
$M run "$T/b" & $M run "$T/adm" &
wait_for 15 grep -q "reachable: public address 127.0.0.1:$PB (reachable last time, no observation period)" "$T/b.log"
ok "b restarts: reachable last time, immediately reachable after a successful connect-back test (no observation period)" 'grep -q "reachable: public address 127.0.0.1:$PB (reachable last time, no observation period)" "$T/b.log"'
wait_for 15 up adm b
ok "adm restarts (only the offline r has an address in the member list): reconnects to b via the address book" 'up adm b'
kill -9 $(pgrep -f "$M run $T/adm") 2>/dev/null; sleep 1; rm -f "$T/adm/peers"
mkdir -p "$T/web"; $M key --dir "$T/b" seed --github o/r --out "$T/web/custhub3.seed" 2>/dev/null
ok "The seed published by b includes its own reachable address" 'grep -q "^hint $B64B 127.0.0.1:$PB$" "$T/web/custhub3.seed"'
PW=$((base+30)); (cd "$T/web" && exec python3 -m http.server $PW --bind 127.0.0.1) >/dev/null 2>&1 &
sleep 0.5
CUSTHUB_MESH_LONELY_S=2 CUSTHUB_REL_URL="http://127.0.0.1:$PW/" $M run "$T/adm" &
wait_for 20 up adm b
ok "Address book gone and member list address unreachable: automatically fetches the published seed and reconnects to b" 'up adm b && grep -q "isolated: [1-9][0-9]* new reachable addresses from the published seed" "$T/adm.log"'

echo "== 7 Restart during the observation period: resume without starting over"
kill -9 $(pgrep -f "$M run $T/b") 2>/dev/null; sleep 1
rm -f "$T/b/peers"; echo 15000 >"$T/b/obs"; : >"$T/b.log"   # Simulate never having been reachable, with 15 seconds already observed
CUSTHUB_MESH_OBS_S=20 $M run "$T/b" &
wait_for 20 grep -q "reachable: public address 127.0.0.1:$PB (observation period passed)" "$T/b.log"
ok "Resume after restart: 15 seconds already observed, reachable after 5 more seconds" 'grep -q "observation period continues: 15 s so far" "$T/b.log" && grep -q "reachable: public address 127.0.0.1:$PB (observation period passed)" "$T/b.log"'
ok "observation period progress removed once deemed reachable" '[ ! -e "$T/b/obs" ]'

echo "== result: passed $pass, failed $fail"
[ $fail -eq 0 ] || { KEEP=1; tail -n 12 "$T"/*.log; }
[ $fail -eq 0 ]
