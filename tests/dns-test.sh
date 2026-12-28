#!/usr/bin/env bash
# DNS TXT fallback(dnsseed.c): x knows only one wrong address for r, looks up TXT for the conf dnsseed domain when isolated, gets the real address of r and connects
#   Python mock DNS(UDP): seed.test returns several TXT records(valid, unknown public key, garbage, this machine itself), other domains return NXDOMAIN
#   Later r and x keep their link while a and b move. DNS reports only a's new address, plus a stale address for active x.
#   The only TXT client ranks third. It must find a under observation and reconnect after a restarts.
set -u                                                  # no pipefail: "x | grep -q" would fail at random when grep leaves first
cd "$(dirname "$0")/.."
./build.sh >/dev/null || exit 1
M=$PWD/mesh
T=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; wait 2>/dev/null; [ -n "${KEEP:-}" ] && echo "test directory: $T" || rm -rf "$T"' EXIT
pass=0; fail=0
ok(){ if eval "$2"; then pass=$((pass+1)); echo "  ✔ $1"; else fail=$((fail+1)); echo "  ✘ $1"; fi; }
wait_for(){ local s=$1; shift; for _ in $(seq $((s*4))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done; return 1; }
base=${PORT_BASE:-$((20000 + RANDOM % 20000))}; PR=$base BAD=$((base+1)) PD=$((base+2))
PX=$((base+3)) PA=$((base+4)) PB=$((base+5)) NEWA=$((base+6)) NEWB=$((base+7)) PD2=$((base+8))
unset CUSTHUB_REL_URL
export CUSTHUB_MESH_OBS_S=1 CUSTHUB_IP6= CUSTHUB_MESH_LONELY_S=5 CUSTHUB_DHT_OFF=1 CUSTHUB_NO_TCP_PUNCH=1 CUSTHUB_NO_UDP=1 CUSTHUB_NATF_OFF=1

ssh-keygen -q -t ed25519 -N '' -C master -f "$T/master"
for n in r x z a b; do mkdir -p "$T/$n"; $M keygen "$T/$n" >"$T/$n.pub"; done
{ echo "custhub-mesh-trust 1"; echo "node r $(cat "$T/r.pub") 127.0.0.1:$BAD"; for n in x a b; do echo "node $n $(cat "$T/$n.pub")"; done; echo "--end--"; } >"$T/d"
ssh-keygen -q -Y sign -f "$T/master" -n custhub-mesh-trust "$T/d"; cat "$T/d" "$T/d.sig" >"$T/t1"
node_conf(){
  local n=$1
  printf 'master %s\nctl 127.0.0.1:%s\nlog %s\nupnp off\n' "$(cat "$T/master.pub")" "$2" "$T/$n.log" >"$T/$n/conf"
}
i=0; for n in r x a b; do i=$((i+1))
  node_conf "$n" $((base+20+i))
  cp "$T/t1" "$T/$n/trust"
done
printf 'listen 127.0.0.1:%s\ndnsseed seed.test\ndns_server 127.0.0.1:%s\n' "$PR" "$PD2" >>"$T/r/conf"
printf 'listen 127.0.0.1:%s\ndnsseed seed.test\ndns_server 127.0.0.1:%s\n' "$PX" "$PD" >>"$T/x/conf"

cat >"$T/dns.py" <<'PY'
import socket, struct, sys
port, recs, log = int(sys.argv[1]), sys.argv[2].split("|"), open(sys.argv[3], "a", buffering=1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", port))
while True:
    q, a = s.recvfrom(2048)
    qid = q[:2]; o = 12; name = []
    while q[o]: name.append(q[o+1:o+1+q[o]].decode()); o += 1 + q[o]
    name = ".".join(name); qtype = struct.unpack(">H", q[o+1:o+3])[0]; question = q[12:o+5]
    log.write("%s %d\n" % (name, qtype))
    if name != "seed.test" or qtype != 16:
        s.sendto(qid + b"\x81\x83" + b"\x00\x01\x00\x00\x00\x00\x00\x00" + question, a); continue
    ans = b""
    for r in recs:
        t = r.encode(); parts = [t[i:i+40] for i in range(0, len(t), 40)]   # split one TXT record into several parts(test concatenation)
        rd = b"".join(bytes([len(p)]) + p for p in parts)
        ans += b"\xc0\x0c" + struct.pack(">HHIH", 16, 1, 60, len(rd)) + rd
    s.sendto(qid + b"\x81\x80" + struct.pack(">HHHH", 1, len(recs), 0, 0) + question + ans, a)
PY
R=$(cat "$T/r.pub") X=$(cat "$T/x.pub") Z=$(cat "$T/z.pub")
python3 -I "$T/dns.py" $PD "hello world|custhub1 $Z 127.0.0.1:9|custhub1 $R hostname.invalid:9|custhub1 $X 127.0.0.1:9|custhub1 $R 127.0.0.1:$PR" "$T/q.log" &
linked(){ $M ls "$T/x" | sed -n '/^Links/,/^Positions/p' | grep -q '^  r '; }

echo "== 1 find r via TXT when isolated"
$M run "$T/r" &
CUSTHUB_MESH_LONELY_S=2 $M run "$T/x" &
wait_for 30 linked
ok "x connects to r(only a wrong address in the member list)" 'linked'
ok "queried TXT for seed.test" 'grep -q "^seed.test 16$" "$T/q.log"'
ok "log: got 1 new address from DNS TXT(ignore garbage, hostnames, non-members and this machine itself)" 'grep -q "DNS TXT (seed.test) gave 1 new reachable addresses (5 records)" "$T/x.log"'
o=$($M dns "$T/x")
ok "custhub dns: domain, last result, resolvers" 'echo "$o" | grep -q "DNS fallback: seed.test" && echo "$o" | grep -q "last lookup: 5 TXT records, 1 new addresses" && echo "$o" | grep -q "resolvers: 127.0.0.1:$PD"'

echo "== 2 skip lookups once connected"
n1=$(wc -l <"$T/q.log"); sleep 5; n2=$(wc -l <"$T/q.log")
ok "no further DNS lookups when not isolated" '[ "$n1" = "$n2" ]'

echo "== 3 One TXT hint reunites two groups while r and x remain connected"
A=$(cat "$T/a.pub") B=$(cat "$T/b.pub")
python3 -I "$T/dns.py" "$PD2" "custhub1 $X 127.0.0.1:$BAD|custhub1 $A 127.0.0.1:$NEWA" "$T/partition.log" &
for n in a b; do cp "$T/$n/conf" "$T/$n.base"; done
start_pair(){
  { cat "$T/a.base"; echo "listen 127.0.0.1:$1"; } >"$T/a/conf"
  { cat "$T/b.base"; echo "listen 127.0.0.1:$2"; } >"$T/b/conf"
  echo "$B 127.0.0.1:$2" >"$T/a/peers"
  echo "$A 127.0.0.1:$1" >"$T/b/peers"
  if [ "$1" = "$PA" ]; then echo "$R 127.0.0.1:$PR" >>"$T/a/peers"; fi
  $M run "$T/a" & one=$!
  $M run "$T/b" & two=$!
}
direct(){ "$M" ctl "$T/$1" "CHECK $2 direct" | grep -qx yes; }
known(){ grep -Fxq "$1 127.0.0.1:$2" "$T/r/peers"; }
before_move(){ direct a b && direct r a && direct r b && known "$A" "$PA" && known "$B" "$PB" && known "$X" "$PX"; }
start_pair "$PA" "$PB"
ok "r learns both original entries from signed positions, with no TXT query" 'wait_for 20 before_move && [ ! -s "$T/partition.log" ]'
cuts=$(grep -c 'link down x:' "$T/r.log")
kill "$one" "$two"; wait "$one" "$two" 2>/dev/null
start_pair "$NEWA" "$NEWB"
ok "Each side keeps its own connection after both entries move" 'wait_for 8 direct a b && linked && ! direct r a && ! direct r b'
ok "r looks up the missing group and reconnects through a" 'wait_for 20 grep -q "^seed.test 16$" "$T/partition.log" && wait_for 10 direct r a && known "$A" "$NEWA"'
ok "The TXT hint for active x cannot replace its signed address" 'grep -q "DNS TXT (seed.test) gave 1 new reachable addresses (2 records)" "$T/r.log" && known "$X" "$PX"'
ok "The second address spreads without a TXT hint or interrupting x" 'wait_for 10 direct r b && known "$B" "$NEWB" && linked && [ "$(grep -c "link down x:" "$T/r.log")" = "$cuts" ]'

echo "== 4 Only the ordinary peer's signed position names the missing entry"
kill $(jobs -p); wait 2>/dev/null
# Four long names fill a's advertised neighbor list before b. These peers
# stay connected to r, so only the two missing members can trigger recovery.
near=()
for i in 1 2 3 4; do
  n=$(printf 'local%026d' "$i"); near+=("$n")
  $M keygen "$T/$n" >"$T/$n.pub"
  node_conf "$n" $((base+30+i))
done
peer=$(printf 'b%030d' 1)
# Only r has DNS configured. Two connected members precede it in signed order.
neighbors=("${near[@]:0:2}" r "${near[@]:2}")
{ echo "custhub-mesh-trust 2"
  for n in "${neighbors[@]}" a; do echo "node $n $(cat "$T/$n.pub")"; done
  echo "node $peer $B"; echo "--end--"
} >"$T/list"
ssh-keygen -q -Y sign -f "$T/master" -n custhub-mesh-trust "$T/list"
for n in r a "${near[@]}" b; do cat "$T/list" "$T/list.sig" >"$T/$n/trust"; done
printf 'custhub-pass v1\nkey %s\nto %s\nsvc info\nfrom %s\nuntil never\n--end--\n' "$R" "$B" "$(date -u +%FT%TZ)" >"$T/read"
ssh-keygen -q -Y sign -f "$T/master" -n custhub-pass "$T/read"
cat "$T/read" "$T/read.sig" >"$T/r/pass"

python3 -I "$T/dns.py" "$PD2" "custhub1 $A 127.0.0.1:$NEWA" "$T/oneway.log" &
: >"$T/r/peers"
CUSTHUB_MESH_OBS_S=3600 $M run "$T/r" &
start_entry(){ { cat "$T/a.base"; echo "listen 127.0.0.1:$1"; } >"$T/a/conf"; $M run "$T/a" & one=$!; }
echo "$R 127.0.0.1:$PR" >"$T/a/peers"
start_entry "$PA"
cp "$T/b.base" "$T/b/conf"
for n in "${near[@]}" b; do
  echo "relay off" >>"$T/$n/conf"
  echo "$R 127.0.0.1:$PR" >"$T/$n/peers"
  $M run "$T/$n" &
done
two=$!
one_way(){
  $M ls "$T/r" >"$T/positions"
  grep -q "^  a .*reachable addr=127.0.0.1:$PA via=$(IFS=,; echo "${neighbors[*]}") " "$T/positions" &&
    grep -q "^  $peer .*node addr=- via=r,a " "$T/positions" && direct r "$peer"
}
read_peer(){ $M netcheck "$T/r" "$peer" --json | grep -q "^{\"name\":\"$peer\","; }
ok "Only b advertises the link to a, and r can read b directly" 'wait_for 12 one_way && read_peer && [ ! -s "$T/oneway.log" ]'
kill -KILL "$one" "$two"; wait "$one" "$two" 2>/dev/null
: >"$T/a/peers"; echo "$A 127.0.0.1:$NEWA" >"$T/b/peers"
# Like r, keep a under observation until the next restart.
CUSTHUB_MESH_OBS_S=3600 start_entry "$NEWA"
$M run "$T/b" &
local_links(){ direct r "${near[0]}" && direct r "${near[1]}" && ! grep -q 'link down local' "$T/r.log"; }
ok "Both groups remain connected without a path between them" 'wait_for 5 direct b a && local_links && ! direct r a && ! direct r "$peer"'
ok "Third-ranked r queries TXT before the first 20 s backoff ends" 'wait_for 15 grep -qx "seed.test 16" "$T/oneway.log" && local_links'
ok "One TXT lookup restores access to b through a" 'wait_for 15 direct r a && ! direct r "$peer" && wait_for 5 read_peer && [ "$(cat "$T/oneway.log")" = "seed.test 16" ]'

echo "== 5 Restart a on the same port while its address is still unpublished"
unpublished(){
  "$M" ls "$T/r" >"$T/positions"
  grep -Eq "^  a +outbound 127.0.0.1:$NEWA$" "$T/positions" &&
    grep -q "^  a .*node addr=- via=" "$T/positions" && ! grep -Fq "$A " "$T/r/peers" 2>/dev/null
}
ok "r dialed a but did not keep its unpublished address in the shared book" 'wait_for 5 unpublished'
kill -KILL "$one"; wait "$one" 2>/dev/null
start_entry "$NEWA"
ok "r reads b again without another TXT lookup or losing either local link" 'wait_for 10 direct r a && wait_for 5 direct b a && ! direct r "$peer" && wait_for 5 read_peer && local_links && [ "$(cat "$T/oneway.log")" = "seed.test 16" ]'
ok "r saves the new address once a advertises it" 'wait_for 5 known "$A" "$NEWA" && "$M" ls "$T/r" | grep -q "^  a .*reachable addr=127.0.0.1:$NEWA "'

echo "== result: passed $pass, failed $fail"
[ "$fail" = 0 ]
