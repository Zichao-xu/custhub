#!/usr/bin/env bash
# Network layer POC acceptance tests (design-v3 §7 paragraph 1), multiple processes on this machine: two reachable nodes r1 r2 + two "behind NAT" nodes a b (no listeners, outbound only)
#   1 a connects to a local service on b via a reachable node: exact small message echo + 8MB transfer check (quota/backpressure)
#   2 Reachable nodes cannot read content: reachable nodes save forwarded DATA unchanged to disk, no plaintext marker found
#   3 Shut down one reachable node, connect via the other within 10 seconds
#   4 Reachable node changes address (member list unchanged), nodes rediscover it by exchanging position records
#   5 All reachable nodes change addresses, nodes rediscover them using a new member list from the fallback source
#   6 Disallowed ports rejected; nodes outside the member list rejected; missing / invalid passes rejected (deny by default)
#   7 A pass grants entry: non-member g connects to a reachable node as a guest with a pass, can only connect to machines in the pass to field
set -u                                                  # no pipefail: "x | grep -q" would fail at random when grep leaves first
cd "$(dirname "$0")/.."
./build.sh >/dev/null || exit 1
M=$PWD/mesh
T=$(mktemp -d); trap 'kill $(jobs -p) ${SSH_AGENT_PID:-} 2>/dev/null; wait 2>/dev/null; [ -n "${KEEP:-}" ] && echo "Test artifacts: $T" || rm -rf "$T"' EXIT
pass=0; fail=0
ok(){ echo "  ✔ $*"; pass=$((pass+1)); }
ng(){ echo "  ✘ $*"; fail=$((fail+1)); }
base=${PORT_BASE:-$((20000 + RANDOM % 20000))}
P1=$base P2=$((base+1)) P1B=$((base+2)) P1C=$((base+3)) P2C=$((base+4)) ECHO=$((base+5))

ssh-keygen -q -t ed25519 -N '' -C master -f "$T/master"
for n in r1 r2 a b x; do mkdir -p "$T/$n"; $M keygen "$T/$n" >"$T/$n.pub"; done
mktrust(){  # mktrust version r1-address r2-address → stdout
  { echo "custhub-mesh-trust $1"
    echo "relay r1 $(cat "$T/r1.pub") $2"
    echo "relay r2 $(cat "$T/r2.pub") $3"
    echo "node a $(cat "$T/a.pub")"
    echo "node b $(cat "$T/b.pub")"
    echo "--end--"; } >"$T/data"
  ssh-keygen -q -Y sign -f "$T/master" -n custhub-mesh-trust "$T/data" 2>/dev/null
  cat "$T/data" "$T/data.sig"; rm -f "$T/data.sig"
}
mktrust 1 127.0.0.1:$P1 127.0.0.1:$P2 >"$T/trust1"
MASTER=$(cat "$T/master.pub")
. tests/testlib.sh
eval "$(ssh-agent -s)" >/dev/null; ssh-add -q "$T/master" 2>/dev/null   # Master key only in the agent, mesh pass requests signatures from it
conf(){  # conf name ctl-port [listen/announce port]
  { echo "master $MASTER"; echo "ctl 127.0.0.1:$2"
    [ -n "${3:-}" ] && { echo "listen 127.0.0.1:$3"; echo "announce 127.0.0.1:$3"; echo "dump 1"; }
    [ -z "${3:-}" ] && echo "relay off"                 # Multiple nodes on the same machine: only r1 / r2 listen
    echo "upnp off"                                     # Leave the real router untouched during tests
    [ "$1" = b ] && echo "allow 22 $ECHO"
    [ "$1" = a ] || [ "$1" = b ] && echo "fallback $T/fallback"
  } >"$T/$1/conf"
}
conf r1 $((base+11)) $P1; conf r2 $((base+12)) $P2; conf a $((base+13)); conf b $((base+14))
for n in r1 r2 a b; do cp "$T/trust1" "$T/$n/trust"; done
start(){ $M run "$T/$1" >>"$T/$1.log" 2>&1 & eval "PID_$1=$!"; }
$M key --dir "$T/a" pass --to all --svc "port:*" 2>/dev/null || echo "  ✘ mesh pass failed to issue a pass for a"   # a connects to b with a pass
for n in r1 r2 a b; do start $n; done

# Target service on b: echo
python3 - "$ECHO" <<'EOF' >"$T/echo.log" 2>&1 &
import socket, sys, threading
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1]))); s.listen(16)
def h(c):
    while True:
        d = c.recv(65536)
        if not d: break
        c.sendall(d)
    c.close()
while True:
    c, _ = s.accept(); threading.Thread(target=h, args=(c,), daemon=True).start()
EOF

waitfor(){  # waitfor seconds command… → print elapsed seconds, return 1 on timeout
  local lim=$1; shift; local t0=$(perl -MTime::HiRes=time -e 'printf "%.0f", time*1000')
  while :; do
    "$@" >/dev/null 2>&1 && { perl -MTime::HiRes=time -e "printf '%.1f', (time*1000-$t0)/1000"; return 0; }
    [ $(( $(perl -MTime::HiRes=time -e 'printf "%.0f", time*1000') - t0 )) -gt $((lim*1000)) ] && return 1
    sleep 0.2
  done
}
both_up(){ $M ls "$T/$1" | awk '/^Attached/{f=1;next} /^Links/{f=0} f' | grep -c ' ok$' | grep -qx 2; }
echo_ok(){ local o; o=$(printf 'ping-%s' "$1" | $M connect "$T/a" b $ECHO 2>&1); echo "$(date +%T) [$1] [$o]" >>"$T/echo_ok.log"; [ "$o" = "ping-$1" ]; }

echo "== Startup"
s=$(waitfor 15 both_up a) && s2=$(waitfor 15 both_up b) && ok "a and b connected to both reachable nodes (${s}s / ${s2}s)" || ng "Connection timed out"

echo "== 1 Connect via a reachable node"
MARK="MARK-$RANDOM-plaintext-should-never-appear"
out=$(printf '%s' "$MARK" | $M connect "$T/a" b $ECHO)
[ "$out" = "$MARK" ] && ok "Small message echoed unchanged" || ng "Incorrect echo: [$out]"
head -c 8000000 /dev/urandom >"$T/big"
t0=$(perl -MTime::HiRes=time -e 'print time')
$M connect "$T/a" b $ECHO <"$T/big" >"$T/big.back"
t1=$(perl -MTime::HiRes=time -e 'print time')
if cmp -s "$T/big" "$T/big.back"; then ok "8MB round trip matched ($(perl -e "printf '%.1f', 16/($t1-$t0)") MB/s both directions combined)"; else ng "8MB round trip mismatch ($(wc -c <"$T/big.back") bytes)"; fi

echo "== 2 Reachable nodes cannot read content"
cat "$T/r1/dump" "$T/r2/dump" 2>/dev/null >"$T/dumps"
dsz=$(wc -c <"$T/dumps" | tr -d ' ')
if [ "$dsz" -gt 1000000 ] && ! grep -qa "$MARK" "$T/dumps"; then ok "Reachable nodes forwarded $dsz bytes, no plaintext marker found"; else ng "dump ${dsz} bytes / or contains plaintext"; fi

echo "== 3 Shut down one reachable node"
kill -9 $PID_r1; wait $PID_r1 2>/dev/null
s=$(waitfor 10 echo_ok k3) && ok "Connected via r2 ${s}s after shutting down r1" || ng "Could not connect within 10 seconds of shutting down r1"

echo "== 4 Reachable node changes address (member list unchanged, position records exchanged)"
sed -i.bak "s/:$P1\$/:$P1B/" "$T/r1/conf"; rm -f "$T/r1/conf.bak"
start r1
r1_new(){ $M ls "$T/a" | grep -E "^  r1 .*127.0.0.1:$P1B .*ok$"; }
s=$(waitfor 20 r1_new) && ok "a rediscovered and connected to r1 ${s}s after it moved to :$P1B" || ng "a could not rediscover r1"
kill -9 $PID_r2; wait $PID_r2 2>/dev/null
s=$(waitfor 10 echo_ok k4) && ok "r2 also down, connected via r1 at its new address in ${s}s" || ng "cannot connect with only r1 at its new address"

echo "== 5 All reachable nodes change addresses (fallback source)"
kill -9 $PID_r1; wait $PID_r1 2>/dev/null
mktrust 2 127.0.0.1:$P1C 127.0.0.1:$P2C >"$T/trust2"
sed -i.bak "s/:$P1B\$/:$P1C/" "$T/r1/conf"; sed -i.bak "s/:$P2\$/:$P2C/" "$T/r2/conf"; rm -f "$T"/r?/conf.bak
cp "$T/trust2" "$T/r1/trust"; cp "$T/trust2" "$T/r2/trust"
start r1; start r2
sleep 1; cp "$T/trust2" "$T/fallback"
s=$(waitfor 30 echo_ok k5) && ok "connected ${s}s after the fallback source supplied the new member list" || ng "no recovery within 30 seconds after all addresses changed"
grep -q "member list v1 -> v2 (from fallback source)" "$T/a.log" && ok "a updated its member list to v2 via fallback" || ng "a failed to get the member list from fallback"

echo "== 6 Rejection"
o=$(printf x | $M connect "$T/a" b 9 2>&1); echo "$o" | grep -q "port not exposed" && ok "unexposed port rejected: $o" || ng "port 9 not rejected: $o"
cp "$T/a/pass" "$T/a.pass.good"; ssh-add -q -D 2>/dev/null   # Lock: when unlocked, a missing suitable pass is signed automatically (verified by exec-test)
rej(){  # rej description expected_reason; connect to the echo port on b with the current pass on a
  local o; o=$(printf x | $M connect "$T/a" b $ECHO 2>&1)
  echo "$o" | grep -q "$2" && ok "$1 rejected: $o" || ng "$1 not rejected: $o"
}
rm -f "$T/a/pass";                                                                rej "no pass (even for members)" "no pass"
mkpass "$T/master" "$T/a/pass" "$(cat "$T/a.pub")" "$(cat "$T/r1.pub")" "port:*";  rej "pass to excludes b" "does not cover this machine"
mkpass "$T/master" "$T/a/pass" "$(cat "$T/a.pub")" all "port:22";                  rej "pass svc excludes this port" "does not cover this service"
mkpass "$T/master" "$T/a/pass" "$(cat "$T/a.pub")" all "port:*" -7200 -3600;       rej "expired pass" "expired"
mkpass "$T/master" "$T/a/pass" "$(cat "$T/b.pub")" all "port:*";                   rej "pass issued to someone else" "issued to another machine"
ssh-keygen -q -t ed25519 -N '' -C evil -f "$T/evil"
mkpass "$T/evil" "$T/a/pass" "$(cat "$T/a.pub")" all "port:*";                     rej "pass not signed by the master key" "bad pass signature"
cp "$T/a.pass.good" "$T/a/pass"; ssh-add -q "$T/master" 2>/dev/null
cp "$T/trust2" "$T/x/trust"; conf x $((base+15)); printf "fallback /nonexistent\nhello host-x tunkey-abc\n" >>"$T/x/conf"
start x; sleep 3
xp=$(cat "$T/x.pub")
cat "$T"/r?/pending 2>/dev/null | awk -v k="$xp" '$1==k{f=1} END{exit !f}' && ok "non-member node x rejected, reachable node recorded it as pending approval (with self-reported info)" || ng "non-member node missing from pending approvals"
grep -q "registered with .*, waiting for approval" "$T/x.log" && ok "x knows it awaits approval and will register again in 10 minutes" || ng "x did not enter the waiting for approval state"
o=$(printf x | $M connect "$T/x" b $ECHO 2>&1); [ "$o" != x ] && ok "x cannot connect to b ($o)" || ng "x unexpectedly connected"

echo "== 7 Guests (a pass grants entry)"
mkdir -p "$T/g"; $M keygen "$T/g" >"$T/g.pub"; cp "$T/trust2" "$T/g/trust"; conf g $((base+16)); printf "fallback /nonexistent\nhello host-g\n" >>"$T/g/conf"
$M key --dir "$T/a" pass --for "$(cat "$T/g.pub")" --to b --svc "port:*" --out "$T/g/pass" 2>/dev/null   # Non-member g joins as a guest
start g
g_up(){ $M ls "$T/g" | awk '/^Attached/{f=1;next} /^Links/{f=0} f' | grep -q ' ok$'; }
s=$(waitfor 15 g_up) && ok "non-member g connected to a reachable node with a pass in ${s}s (no pending approval)" || ng "g failed to connect as a guest"
grep -q "link up .*guest" "$T/g.log" && ok "g knows it is a guest" || ng "no guest link in the log for g"
g_echo(){ [ "$(printf 'hi-g' | $M connect "$T/g" b $ECHO)" = hi-g ]; }
s=$(waitfor 10 g_echo) && ok "guest g connected to b via a reachable node (${s}s)" || ng "guest g cannot connect to b"
o=$(printf x | $M connect "$T/g" a 22 2>&1); echo "$o" | grep -q "does not cover this machine" && ok "reachable node blocked guest access to a outside the pass: $o" || ng "guest access to a not blocked: $o"
grep -qF "$(cat "$T/g.pub")" "$T"/r?/pending 2>/dev/null && ng "g with a pass was recorded as pending approval" || ok "g with a pass was not treated as a registration"
rm -f "$T/g/pass"; kill $PID_g 2>/dev/null; wait $PID_g 2>/dev/null; : >"$T/g.log"; start g; sleep 3
grep -q "registered with .*, waiting for approval" "$T/g.log" && ok "g reverted to registration and waiting for approval after pass removal" || ng "g without a pass did not revert to registration"

echo "== result: passed $pass, failed $fail"
[ $fail -eq 0 ] || { KEEP=1; tail -n 15 "$T"/a.log "$T"/b.log "$T"/r1.log; }
[ $fail -eq 0 ]
