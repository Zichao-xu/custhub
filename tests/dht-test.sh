#!/usr/bin/env bash
# DHT fallback (dht.c): multiple local processes + a Python mock DHT node (find_node / get / put, BEP44 storage and retrieval; custhub verifies signatures on read)
#   r1 r2 are reachable nodes, but the member list has their old addresses (no listeners); they find each other via new addresses in their address books, pass the reachability self-test, then publish their entries to the DHT
#   x has only the member list (old addresses), no address book → isolated → finds new entries for r1 / r2 in the DHT → saves them to the address book → connects
#   Also test: custhub dht shows publication status, custhub dht get <name> looks up directly, tampered records (bad signatures) are rejected
set -u                                                  # no pipefail: "x | grep -q" would fail at random when grep leaves first
cd "$(dirname "$0")/.."
./build.sh >/dev/null || exit 1
M=$PWD/mesh
T=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; wait 2>/dev/null; [ -n "${KEEP:-}" ] && echo "Test directory: $T" || rm -rf "$T"' EXIT
pass=0; fail=0
ok(){ if eval "$2"; then pass=$((pass+1)); echo "  ✔ $1"; else fail=$((fail+1)); echo "  ✘ $1"; fi; }
wait_for(){ local s=$1; shift; for _ in $(seq $((s*4))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done; return 1; }
base=${PORT_BASE:-$((20000 + RANDOM % 20000))}; OLD1=$base OLD2=$((base+1)) P1=$((base+2)) P2=$((base+3)) DP=$((base+9))

# Mock DHT node: stores put values (by target = sha1(k+salt)), returns them unchanged on get; alters the value if the TAMPER file exists (invalidating the signature)
python3 - "$DP" "$T/tamper" <<'EOF' >"$T/dht.log" 2>&1 &
import socket, sys, os, hashlib
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", int(sys.argv[1])))
me = os.urandom(20); store = {}
def bdec(b, i=0):
    c = b[i:i+1]
    if c == b"i": j = b.index(b"e", i); return int(b[i+1:j]), j+1
    if c in (b"l", b"d"):
        i += 1; out = [] if c == b"l" else {}
        while b[i:i+1] != b"e":
            if c == b"l": v, i = bdec(b, i); out.append(v)
            else: k, i = bdec(b, i); v, i = bdec(b, i); out[k] = v
        return out, i+1
    j = b.index(b":", i); n = int(b[i:j]); return b[j+1:j+1+n], j+1+n
def benc(x):
    if isinstance(x, int): return b"i%de" % x
    if isinstance(x, bytes): return b"%d:%s" % (len(x), x)
    if isinstance(x, dict): return b"d" + b"".join(benc(k) + benc(x[k]) for k in sorted(x)) + b"e"
while True:
    d, a = s.recvfrom(4096)
    try: m, _ = bdec(d)
    except Exception: continue
    q = m.get(b"q"); ar = m.get(b"a", {}); r = {b"id": me}
    if q in (b"find_node", b"ping"): r[b"nodes"] = b""
    elif q == b"get":
        r[b"token"] = b"tok"; r[b"nodes"] = b""
        it = store.get(ar.get(b"target"))
        if it:
            r.update(it)
            if os.path.exists(sys.argv[2]): r[b"v"] = it[b"v"].replace(b"v4=", b"v4=6.6.6.6:1#")
    elif q == b"put":
        if ar.get(b"token") != b"tok": s.sendto(benc({b"t": m[b"t"], b"y": b"e"}), a); continue
        t = hashlib.sha1(ar[b"k"] + ar.get(b"salt", b"")).digest()
        old = store.get(t)
        if not old or ar[b"seq"] > old[b"seq"]:
            store[t] = {b"k": ar[b"k"], b"seq": ar[b"seq"], b"sig": ar[b"sig"], b"v": ar[b"v"]}
        print("put", ar[b"v"].decode(errors="replace"), flush=True)
    else: continue
    s.sendto(benc({b"t": m[b"t"], b"y": b"r", b"r": r}), a)
EOF

ssh-keygen -q -t ed25519 -N '' -C master -f "$T/master"
for n in r1 r2 x; do mkdir -p "$T/$n"; $M keygen "$T/$n" >"$T/$n.pub"; done
{ echo "custhub-mesh-trust 1"; echo "relay r1 $(cat "$T/r1.pub") 127.0.0.1:$OLD1"; echo "relay r2 $(cat "$T/r2.pub") 127.0.0.1:$OLD2"; echo "node x $(cat "$T/x.pub")"; echo "--end--"; } >"$T/d"
ssh-keygen -q -Y sign -f "$T/master" -n custhub-mesh-trust "$T/d"; cat "$T/d" "$T/d.sig" >"$T/t1"
i=0; for n in r1 r2 x; do i=$((i+1))
  printf 'master %s\nctl 127.0.0.1:%s\nlog %s\nupnp off\n' "$(cat "$T/master.pub")" $((base+20+i)) "$T/$n.log" >"$T/$n/conf"
  cp "$T/t1" "$T/$n/trust"
done
echo "listen 127.0.0.1:$P1" >>"$T/r1/conf"; echo "listen 127.0.0.1:$P2" >>"$T/r2/conf"; echo "relay off" >>"$T/x/conf"
echo "$(cat "$T/r2.pub") 127.0.0.1:$P2" >"$T/r1/peers"; echo "$(cat "$T/r1.pub") 127.0.0.1:$P1" >"$T/r2/peers"   # Reachable nodes use new addresses in their address books
export CUSTHUB_MESH_OBS_S=1 CUSTHUB_IP6= CUSTHUB_NATF_OFF=1 CUSTHUB_DHT_BOOT=127.0.0.1:$DP CUSTHUB_MESH_LONELY_S=3
$M run "$T/r1" & $M run "$T/r2" &

echo "== 1 Reachable nodes publish entries"
ok "r1 r2 both passed the reachability self-test" 'wait_for 40 sh -c "$M ls $T/r1 | grep -q \"^This node r1.* reachable\" && $M ls $T/r2 | grep -q \"^This node r2.* reachable\""'
ok "Mock DHT received the entry of r1 (new address)" 'wait_for 30 grep -q "custhub1 v4=127.0.0.1:$P1 m=0 v6=- t=" "$T/dht.log"'
ok "custhub dht: published" 'wait_for 10 sh -c "$M dht $T/r1 | grep -q \"^DHT: published (custhub1 v4=127.0.0.1:$P1\""'

echo "== 2 Isolated x rejoins the network via the DHT"
$M run "$T/x" &
ok "custhub dht get r1 (direct lookup from x)" 'wait_for 10 sh -c "$M dht $T/x get r1 | grep -q \"^r1: custhub1 v4=127.0.0.1:$P1 .*signature verified\""'
ok "x log: found entry in the DHT" 'wait_for 40 grep -qE "DHT: found entry of r[12] v4=127.0.0.1:($P1|$P2)" "$T/x.log"'
ok "x connected to a reachable node (new address)" 'wait_for 20 sh -c "$M ls $T/x | sed -n \"/^Links/,/^Positions/p\" | grep -qE \"^  r[12] +outbound 127.0.0.1:($P1|$P2)\$\""'

echo "== 3 Reject tampered records"
touch "$T/tamper"
tout=$($M dht "$T/x" get r2 2>&1)
ok "Altered value (signature mismatch): dht get finds nothing" 'echo "$tout" | grep -q "not in the DHT" || { echo "     Output: $tout"; false; }'
rm -f "$T/tamper"

echo "== result: passed $pass, failed $fail"
[ $fail = 0 ]
