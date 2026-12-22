#!/usr/bin/env bash
# Mapped public IP (map.c): a "public network" (198.51.100.0/24) in network namespaces + simulated full-cone router rt (public IP 198.51.100.10), x listens behind rt
#   rt: MASQUERADE (preserve source ports) + forward the NAT detection port (UDP listen + 2) and punch port (TCP listen + 10) to x = full cone on both ports
#   x: NAT detection finds full cone → keep a persistent connection from the punch port to a reachable node to keep the mapping → get the entry → request connect-back verification → publish (capability "public(mapped)")
#   y is directly on the public network, not listening: dial the entry of x directly as usual
#   Simulate redial: rt changes public IP (198.51.100.11), all old connections drop → x renews the mapping, immediately verifies and republishes the changed entry, y gets the new address and reconnects directly
#   Requires ip netns + iptables + NET_ADMIN (available in the tests/run-all.sh container), skip if unavailable
set -u                                                  # no pipefail: "x | grep -q" would fail at random when grep leaves first
cd "$(dirname "$0")/.."
./build.sh >/dev/null || exit 1
M=$PWD/mesh
command -v ip >/dev/null && command -v iptables >/dev/null && ip netns add mapt-probe 2>/dev/null && ip netns del mapt-probe || { echo "  (missing ip netns / iptables or insufficient permissions, skipping)"; echo "== result: passed 0, failed 0"; exit 0; }
NS="r1 r2 r3 rt x y"
T=$(mktemp -d)
cleanup(){ kill $(jobs -p) 2>/dev/null; for n in $NS; do ip netns pids mapt-$n 2>/dev/null | xargs -r kill 2>/dev/null; done; wait 2>/dev/null
  for n in $NS; do ip netns del mapt-$n 2>/dev/null; done; ip link del mapbr 2>/dev/null; [ -n "${KEEP:-}" ] && echo "Test files: $T" || rm -rf "$T"; }
trap cleanup EXIT
pass=0; fail=0
ok(){ if eval "$2"; then pass=$((pass+1)); echo "  ✔ $1"; else fail=$((fail+1)); echo "  ✘ $1"; fi; }
wait_for(){ local s=$1; shift; for _ in $(seq $((s*4))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done; return 1; }
base=${PORT_BASE:-$((20000 + RANDOM % 20000))}; P=$base PX=$((base+50))
X(){ local n=$1; shift; ip netns exec mapt-$n "$@"; }

ip link add mapbr type bridge; ip link set mapbr up
for n in $NS; do ip netns add mapt-$n; X $n ip link set lo up; done
pub(){ ip link add m-$1 type veth peer name e0 netns mapt-$1; ip link set m-$1 master mapbr up; X $1 ip addr add $2/24 dev e0; X $1 ip link set e0 up; }
pub r1 198.51.100.2; pub r2 198.51.100.3; pub r3 198.51.100.4; pub y 198.51.100.6; pub rt 198.51.100.10
X rt ip link add lan type veth peer name e0 netns mapt-x
X rt ip addr add 192.168.9.1/24 dev lan; X rt ip link set lan up
X x ip addr add 192.168.9.2/24 dev e0; X x ip link set e0 up; X x ip route add default via 192.168.9.1
X rt sysctl -qw net.ipv4.ip_forward=1 2>/dev/null   # The container may forbid changes, enabled by default in new namespaces
X rt iptables -t nat -A POSTROUTING -o e0 -j MASQUERADE
X rt iptables -t nat -A PREROUTING -i e0 -p udp --dport $((PX+2)) -j DNAT --to-destination 192.168.9.2:$((PX+2))
X rt iptables -t nat -A PREROUTING -i e0 -p tcp --dport $((PX+10)) -j DNAT --to-destination 192.168.9.2:$((PX+10))

ssh-keygen -q -t ed25519 -N '' -C master -f "$T/master"
for n in r1 r2 r3 x y; do mkdir -p "$T/$n"; $M keygen "$T/$n" >"$T/$n.pub"; done
{ echo "custhub-mesh-trust 1"
  echo "relay r1 $(cat "$T/r1.pub") 198.51.100.2:$P"; echo "relay r2 $(cat "$T/r2.pub") 198.51.100.3:$P"; echo "relay r3 $(cat "$T/r3.pub") 198.51.100.4:$P"
  echo "node x $(cat "$T/x.pub")"; echo "node y $(cat "$T/y.pub")"; echo "--end--"; } >"$T/d"
ssh-keygen -q -Y sign -f "$T/master" -n custhub-mesh-trust "$T/d"; cat "$T/d" "$T/d.sig" >"$T/trust"
for n in r1 r2 r3 x y; do
  { echo "master $(cat "$T/master.pub")"; echo "ctl 127.0.0.1:$((P+5))"; echo "log $T/$n.log"; echo "upnp off"
    case $n in r*) echo "listen 0.0.0.0:$P" ;; x) echo "listen 0.0.0.0:$PX" ;; *) echo "relay off" ;; esac; } >"$T/$n/conf"
  cp "$T/trust" "$T/$n/trust"
done
export CUSTHUB_MESH_OBS_S=1 CUSTHUB_IP6=
for n in r1 r2 r3; do X $n $M run "$T/$n" >>"$T/$n.log" 2>&1 & done
relays_up(){ [ "$(X r1 $M inventory "$T/r1" --json | grep -o '"capability":"public"' | wc -l)" -ge 3 ]; }
wait_for 40 relays_up
X x $M run "$T/x" >>"$T/x.log" 2>&1 &
X y $M run "$T/y" >>"$T/y.log" 2>&1 &

cap_of(){ X $1 $M inventory "$T/$1" --json 2>/dev/null | python3 -c "import json,sys; m=[m for m in json.load(sys.stdin) if m['name']=='$2'][0]; print(m['capability'], m['addr'])" 2>/dev/null; }
is_cap(){ [ "$(cap_of $1 $2)" = "$3" ]; }
y_direct(){ X y $M ls "$T/y" | sed -n '/^Links/,/^Position/p' | grep -qE "^  x +outbound $1$"; }

echo "== 1 Full cone → mapped public IP"
ok "x detects full cone" 'wait_for 40 sh -c "ip netns exec mapt-x $M netcheck $T/x | grep -q \"^NAT type: full cone\""'
ok "x has a link keeping the mapping (outbound from the punch port)" 'wait_for 20 sh -c "ip netns exec mapt-x $M ls $T/x | grep -qE \"^  r[123] +mapping \""'
if [ "$fail" -gt 0 ]; then
  X x $M ls "$T/x"
  X x $M netcheck "$T/x"
  tail -30 "$T/x.log"
fi
ok "x has verified and is publishing its mapped entry" 'wait_for 40 sh -c "ip netns exec mapt-x $M netcheck $T/x | grep -q \"^Mapped entry: publishing 198.51.100.10:$((PX+10))\""'
ok "y sees x as public (mapped), with the entry as its address" 'wait_for 20 is_cap y x "public_mapped 198.51.100.10:$((PX+10))"'
ok "x also reports its own capability as public (mapped)" 'X x $M netcheck "$T/x" | grep -q "^This node x, capability: public(mapped)"'
ok "inventory text: public (mapped)" 'X y $M inventory "$T/y" | grep -E "^x " | grep -q "public(mapped)"'
ok "y connects directly to the entry of x" 'wait_for 30 y_direct "198.51.100.10:$((PX+10))"'
ok "netcheck --json has a map section (published, recently confirmed)" 'X x $M netcheck "$T/x" --json | python3 -c "import json,sys; m=json.load(sys.stdin)[\"map\"]; sys.exit(0 if m[\"published\"] and 0 <= m[\"confirmed_s_ago\"] < 90 else 1)"'
sleep 6; ok "y gets no flood of capability events for x (public (mapped) fits, no change reported every 2 seconds)" '[ $(grep -c "event: x capability" "$T/y.log") -le 3 ]'

echo "== 2 Simulate redial: rt changes public IP"
X rt ip addr del 198.51.100.10/24 dev e0; X rt ip addr add 198.51.100.11/24 dev e0
# Invalidate the old IP completely (the ISP drops the old address on a real redial): the router stops forwarding all connections for the old address
X rt iptables -I FORWARD -m conntrack --ctorigdst 198.51.100.10 -j DROP; X rt iptables -I FORWARD -m conntrack --ctrepldst 198.51.100.10 -j DROP
t0=$(date +%s)
ok "x picks up the new entry and republishes it" 'wait_for 60 sh -c "ip netns exec mapt-x $M netcheck $T/x | grep -q \"^Mapped entry: publishing 198.51.100.11:$((PX+10))\""'
echo "     ($(( $(date +%s) - t0 )) seconds after the IP change)"
ok "y gets the new address" 'wait_for 20 is_cap y x "public_mapped 198.51.100.11:$((PX+10))"'
ok "y reconnects directly to the new entry of x" 'wait_for 30 y_direct "198.51.100.11:$((PX+10))"'
ok "x log: entry changed" 'grep -q "entry changed\|Mapped entry: publishing 198.51.100.11" "$T/x.log"'

if [ -n "${DBG:-}" ]; then echo "---- x ls"; X x $M ls "$T/x" | sed -n '1,/^Position/p'; echo "---- x netcheck"; X x $M netcheck "$T/x" | head -14; echo "---- rt conntrack"; X rt conntrack -L 2>/dev/null | head -30; echo "---- rt addr"; X rt ip -4 addr; X x ss -tanp 2>/dev/null | head -20; fi
echo "== 3 Withdraw when NAT is no longer full cone"
X rt iptables -t nat -D PREROUTING -i e0 -p tcp --dport $((PX+10)) -j DNAT --to-destination 192.168.9.2:$((PX+10))
X rt iptables -t nat -D PREROUTING -i e0 -p udp --dport $((PX+2)) -j DNAT --to-destination 192.168.9.2:$((PX+2))
ok "Restart x: NAT redetected as port-restricted" 'kill $(ip netns pids mapt-x) 2>/dev/null; sleep 1; (ip netns exec mapt-x $M run $T/x >>$T/x.log 2>&1 &); wait_for 60 sh -c "ip netns exec mapt-x $M netcheck $T/x | grep -q \"^NAT type: port-restricted\""'
ok "y no longer sees x as public (mapped)" 'wait_for 30 sh -c "! ip netns exec mapt-y $M inventory $T/y --json | grep -q public_mapped"'

echo "== result: passed $pass, failed $fail"
[ $fail = 0 ]
