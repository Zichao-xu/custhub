#!/usr/bin/env bash
# DNS TXT fallback(dnsseed.c): x knows only one wrong address for r, looks up TXT for the conf dnsseed domain when isolated, gets the real address of r and connects
#   Python mock DNS(UDP): seed.test returns several TXT records(valid, unknown public key, garbage, this machine itself), other domains return NXDOMAIN
set -u                                                  # no pipefail: "x | grep -q" would fail at random when grep leaves first
cd "$(dirname "$0")/.."
./build.sh >/dev/null || exit 1
M=$PWD/mesh
T=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; wait 2>/dev/null; [ -n "${KEEP:-}" ] && echo "test directory: $T" || rm -rf "$T"' EXIT
pass=0; fail=0
ok(){ if eval "$2"; then pass=$((pass+1)); echo "  ✔ $1"; else fail=$((fail+1)); echo "  ✘ $1"; fi; }
wait_for(){ local s=$1; shift; for _ in $(seq $((s*4))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done; return 1; }
base=${PORT_BASE:-$((20000 + RANDOM % 20000))}; PR=$base BAD=$((base+1)) PD=$((base+2))
export CUSTHUB_MESH_OBS_S=3600 CUSTHUB_IP6= CUSTHUB_MESH_LONELY_S=2

ssh-keygen -q -t ed25519 -N '' -C master -f "$T/master"
for n in r x z; do mkdir -p "$T/$n"; $M keygen "$T/$n" >"$T/$n.pub"; done
{ echo "custhub-mesh-trust 1"; echo "node r $(cat "$T/r.pub") 127.0.0.1:$BAD"; echo "node x $(cat "$T/x.pub")"; echo "--end--"; } >"$T/d"
ssh-keygen -q -Y sign -f "$T/master" -n custhub-mesh-trust "$T/d"; cat "$T/d" "$T/d.sig" >"$T/t1"
i=0; for n in r x; do i=$((i+1))
  printf 'master %s\nctl 127.0.0.1:%s\nlog %s\nupnp off\n' "$(cat "$T/master.pub")" $((base+20+i)) "$T/$n.log" >"$T/$n/conf"
  cp "$T/t1" "$T/$n/trust"
done
echo "listen 127.0.0.1:$PR" >>"$T/r/conf"
printf 'relay off\ndnsseed seed.test\ndns_server 127.0.0.1:%s\n' $PD >>"$T/x/conf"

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
python3 -I "$T/dns.py" $PD "hello world|custhub1 $Z 127.0.0.1:9|custhub1 $X 127.0.0.1:9|custhub1 $R 127.0.0.1:$PR" "$T/q.log" &
linked(){ $M ls "$T/x" | sed -n '/^Links/,/^Positions/p' | grep -q '^  r '; }

echo "== 1 find r via TXT when isolated"
$M run "$T/r" &
$M run "$T/x" &
wait_for 30 linked
ok "x connects to r(only a wrong address in the member list)" 'linked'
ok "queried TXT for seed.test" 'grep -q "^seed.test 16$" "$T/q.log"'
ok "log: got 1 new address from DNS TXT(ignore garbage, non-members and this machine itself)" 'grep -q "DNS TXT (seed.test) gave 1 new reachable addresses (4 records)" "$T/x.log"'
o=$($M dns "$T/x")
ok "custhub dns: domain, last result, resolvers" 'echo "$o" | grep -q "DNS fallback: seed.test" && echo "$o" | grep -q "last lookup: 4 TXT records, 1 new addresses" && echo "$o" | grep -q "resolvers: 127.0.0.1:$PD"'

echo "== 2 skip lookups once connected"
n1=$(wc -l <"$T/q.log"); sleep 5; n2=$(wc -l <"$T/q.log")
ok "no further DNS lookups when not isolated" '[ "$n1" = "$n2" ]'

echo "== result: passed $pass, failed $fail"
