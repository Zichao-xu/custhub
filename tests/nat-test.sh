#!/usr/bin/env bash
# NAT type detection(nat.c): set up a "public network"(198.51.100.0/24) + a simulated router rt(public 198.51.100.10, LAN 192.168.9.1) in network namespaces
#   Three reachable nodes r1 r2 r3 each have their own public IP(198.51.100.2~4); x is behind rt(192.168.9.2), p is directly on the public network(198.51.100.5)
#   rt changes rules by mode: full cone(DNAT mapped port) / address-restricted(DNAT + only allow previously contacted IPs) / port-restricted(conntrack only) / symmetric(MASQUERADE --random)
#   For symmetric NAT, also test port allocation(open several ephemeral ports at once and query in order to see which public ports NAT assigns); for cone NAT, check whether the public port matches the local port
#   Start x once per mode(use a new ephemeral port to avoid stale conntrack entries), check that the type detected by netcheck matches what other machines see in inventory
#   Requires ip netns + iptables + NET_ADMIN(available in the tests/run-all.sh container), skip if unavailable
set -u                                                  # no pipefail: "x | grep -q" would fail at random when grep leaves first
cd "$(dirname "$0")/.."
./build.sh >/dev/null || exit 1
M=$PWD/mesh
command -v ip >/dev/null && command -v iptables >/dev/null && ip netns add natt-probe 2>/dev/null && ip netns del natt-probe || { echo "  (missing ip netns / iptables or insufficient permissions, skipping)"; echo "== result: passed 0, failed 0"; exit 0; }
NS="r1 r2 r3 rt x p"
T=$(mktemp -d)
cleanup(){ kill $(jobs -p) 2>/dev/null; for n in $NS; do ip netns pids natt-$n 2>/dev/null | xargs -r kill 2>/dev/null; done; wait 2>/dev/null
  for n in $NS; do ip netns del natt-$n 2>/dev/null; done; ip link del natbr 2>/dev/null; [ -n "${KEEP:-}" ] && echo "Test files: $T" || rm -rf "$T"; }
trap cleanup EXIT
pass=0; fail=0
ok(){ if eval "$2"; then pass=$((pass+1)); echo "  ✔ $1"; else fail=$((fail+1)); echo "  ✘ $1"; fi; }
wait_for(){ local s=$1; shift; for _ in $(seq $((s*4))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done; return 1; }
base=${PORT_BASE:-$((20000 + RANDOM % 20000))}; P=$base
X(){ local n=$1; shift; ip netns exec natt-$n "$@"; }

# ---- Network: natbr as the "public network" switch ----
ip link add natbr type bridge; ip link set natbr up
k=0
for n in $NS; do ip netns add natt-$n; X $n ip link set lo up; done
pub(){ # pub namespace public-IP
  ip link add v-$1 type veth peer name e0 netns natt-$1; ip link set v-$1 master natbr up
  X $1 ip addr add $2/24 dev e0; X $1 ip link set e0 up; }
pub r1 198.51.100.2; pub r2 198.51.100.3; pub r3 198.51.100.4; pub p 198.51.100.5; pub rt 198.51.100.10
X rt ip link add lan type veth peer name e0 netns natt-x
X rt ip addr add 192.168.9.1/24 dev lan; X rt ip link set lan up
X x ip addr add 192.168.9.2/24 dev e0; X x ip link set e0 up; X x ip route add default via 192.168.9.1
X rt sysctl -qw net.ipv4.ip_forward=1

# ---- Nodes ----
ssh-keygen -q -t ed25519 -N '' -C master -f "$T/master"
for n in r1 r2 r3 x p; do mkdir -p "$T/$n"; $M keygen "$T/$n" >"$T/$n.pub"; done
{ echo "custhub-mesh-trust 1"
  echo "relay r1 $(cat "$T/r1.pub") 198.51.100.2:$P"; echo "relay r2 $(cat "$T/r2.pub") 198.51.100.3:$P"; echo "relay r3 $(cat "$T/r3.pub") 198.51.100.4:$P"
  echo "node x $(cat "$T/x.pub")"; echo "node p $(cat "$T/p.pub")"; echo "--end--"; } >"$T/d"
ssh-keygen -q -Y sign -f "$T/master" -n custhub-mesh-trust "$T/d"; cat "$T/d" "$T/d.sig" >"$T/trust"
for n in r1 r2 r3 x p; do
  { echo "master $(cat "$T/master.pub")"; echo "ctl 127.0.0.1:$((P+5))"; echo "log $T/$n.log"; echo "upnp off"
    case $n in r*) echo "listen 0.0.0.0:$P" ;; *) echo "relay off" ;; esac; } >"$T/$n/conf"
  cp "$T/trust" "$T/$n/trust"
done
export CUSTHUB_MESH_OBS_S=1 CUSTHUB_IP6=
for n in r1 r2 r3; do X $n $M run "$T/$n" >>"$T/$n.log" 2>&1 & done

nat_of(){ X $1 $M netcheck "$T/$1" 2>/dev/null | grep "^NAT type"; }
inv_of(){ X r1 $M inventory "$T/r1" --json 2>/dev/null | python3 -c "import json,sys; print([m['nat'] for m in json.load(sys.stdin) if m['name']=='$1'][0])" 2>/dev/null; }

judged(){ nat_of $1 | grep -qvE "checking|not tested yet"; }
inv_is(){ [ "$(inv_of $1)" = "$2" ]; }
rules(){ # rules mode port
  X rt iptables -t nat -F; X rt iptables -F FORWARD
  case $1 in
    sym) X rt iptables -t nat -A POSTROUTING -o e0 -j MASQUERADE --random ;;
    *)   X rt iptables -t nat -A POSTROUTING -o e0 -j MASQUERADE ;;
  esac
  case $1 in full|addr) X rt iptables -t nat -A PREROUTING -i e0 -p udp --dport $2 -j DNAT --to-destination 192.168.9.2:$2 ;; esac
  if [ $1 = addr ]; then
    X rt iptables -A FORWARD -i lan -p udp --sport $2 -m recent --name seen --rdest --set
    X rt iptables -A FORWARD -i e0 -p udp --dport $2 -m conntrack --ctstate NEW -m recent --name seen --rsource ! --rcheck -j DROP
  fi; }

run_x(){ # run_x mode port: change rules, restart x
  ip netns pids natt-x | xargs -r kill 2>/dev/null; sleep 0.5
  rules $1 $2
  CUSTHUB_NATF_PORT=$2 X x $M run "$T/x" >>"$T/x.log" 2>&1 & }

echo "== 0 Start network"
relays_up(){ [ "$(X r1 $M inventory "$T/r1" --json | grep -o '"capability":"public"' | wc -l)" -ge 3 ]; }
ok "r1 r2 r3 all became reachable nodes" 'wait_for 40 relays_up'

k=0
for mode in full addr port sym; do
  k=$((k+1)); NP=$((P+100+k))
  case $mode in full) want="full cone"; code=full ;; addr) want="address-restricted cone"; code=addr ;; port) want="port-restricted cone"; code=port ;; sym) want="symmetric"; code=sym ;; esac
  echo "== $k $mode"
  run_x $mode $NP
  wait_for 40 judged x
  ok "x detected as $want($(nat_of x | cut -c1-60)…)" 'nat_of x | grep -q "^NAT type: $want"'
  ok "x nat = $code in r1 inventory" 'wait_for 30 inv_is x $code'
done
ok "inventory text capabilities column includes NAT type" 'X r1 $M inventory "$T/r1" | grep -E "^x " | grep -q "(symmetric)"'
ok "Symmetric NAT port allocation detected: random(MASQUERADE --random)" 'nat_of x | grep -q "port allocation: random" && X x $M netcheck "$T/x" --json | grep -q "\"alloc\":\"rand:"'
ok "Full cone evidence: a packet got in from an unknown address" 'grep -q "NAT type: full cone.*got in from an address never contacted" "$T/x.log"'

ok "Reachable node uses a fixed test port(listen port + 2), detected as no NAT" 'wait_for 30 sh -c "ip netns exec natt-r1 $M netcheck $T/r1 --json | grep -q \"\\\"map\\\":\\\"198.51.100.2:$((P+2))\\\"\""'
echo "== 5 No NAT(p directly on the public network)"
CUSTHUB_NATF_PORT=$((P+200)) X p $M run "$T/p" >>"$T/p.log" 2>&1 &
wait_for 40 judged p
ok "p detected as no NAT($(nat_of p | cut -c1-50)…)" 'nat_of p | grep -q "^NAT type: no NAT.*anyone outside can send in"'
ok "p port allocation: preserved" 'X p $M netcheck "$T/p" --json | grep -q "\"alloc\":\"keep\""'
ok "netcheck --json includes nat.type" 'X p $M netcheck "$T/p" --json | grep -q "\"nat\":{\"type\":\"none\""'

echo "== result: passed $pass, failed $fail"
[ $fail = 0 ]
