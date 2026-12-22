#!/usr/bin/env bash
# Diagnostics and network changes (multiple local processes): custhub ping / netcheck / bench; measure latency via heartbeats, select routes by latency; immediately recheck and reconnect when the local network changes (simulated with CUSTHUB_NET_SIG_FILE)
set -u                                                  # no pipefail: "x | grep -q" would fail at random when grep leaves first
cd "$(dirname "$0")/.."
./build.sh >/dev/null || exit 1
M=$PWD/mesh
T=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; wait 2>/dev/null; [ -n "${KEEP:-}" ] && echo "Test directory: $T" || rm -rf "$T"' EXIT
pass=0; fail=0
ok(){ if eval "$2"; then pass=$((pass+1)); echo "  ✔ $1"; else fail=$((fail+1)); echo "  ✘ $1"; fi; }
wait_for(){ local s=$1; shift; for _ in $(seq $((s*4))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done; return 1; }
base=${PORT_BASE:-$((20000 + RANDOM % 20000))}; PR=$base PX=$((base+1))
export CUSTHUB_MESH_OBS_S=3600 CUSTHUB_IP6=

ssh-keygen -q -t ed25519 -N '' -C master -f "$T/master"
for n in r x; do mkdir -p "$T/$n"; $M keygen "$T/$n" >"$T/$n.pub"; done
{ echo "custhub-mesh-trust 1"; echo "node r $(cat "$T/r.pub") 127.0.0.1:$PR"; echo "node x $(cat "$T/x.pub")"; echo "--end--"; } >"$T/d"
ssh-keygen -q -Y sign -f "$T/master" -n custhub-mesh-trust "$T/d"; cat "$T/d" "$T/d.sig" >"$T/t1"
i=0; for n in r x; do i=$((i+1))
  printf 'master %s\nctl 127.0.0.1:%s\nlog %s\nupnp off\n' "$(cat "$T/master.pub")" $((base+20+i)) "$T/$n.log" >"$T/$n/conf"
  cp "$T/t1" "$T/$n/trust"
done
echo "listen 127.0.0.1:$PR" >>"$T/r/conf"; echo "listen 127.0.0.1:$PX" >>"$T/x/conf"
echo a >"$T/sig"
. tests/testlib.sh
mkpass "$T/master" "$T/x/pass" "$(cat "$T/x.pub")" all "sh"
$M run "$T/r" &
CUSTHUB_NET_SIG_FILE="$T/sig" $M run "$T/x" &

echo "== 1 Heartbeat latency measurement, custhub ping"
wait_for 15 sh -c "$M ping $T/x r | grep -q 'latency [0-9]*ms'"
ok "ping lists direct links to r and their latency, marking the active one" '$M ping "$T/x" r | grep -qE "^  → TCP IPv4 +127.0.0.1:$PR .*latency [0-9]+ms" && $M ping "$T/x" r | grep -q "^Direct: TCP IPv4 127.0.0.1:$PR"'
wait_for 30 sh -c "$M ping $T/x r | grep -q '^  .*UDP .*latency [0-9]*ms'"
ok "Latency measured for the hot standby UDP link too" '$M ping "$T/x" r | grep -qE "^  . UDP .*latency [0-9]+ms"'
ok "Names absent from the member list produce an error" '! $M ping "$T/x" nobody 2>&1 | grep -q Direct'

echo "== 2 custhub netcheck"
ok "netcheck includes inbound, UPnP, IPv6, punching and direct links" 'o=$($M netcheck "$T/x"); (for k in "capability:" "TCP inbound:" "UDP inbound:" "UPnP:" "IPv6:" "TCP punch:" "UDP punch:" "Direct links:"; do echo "$o" | grep -q "$k" || exit 1; done)'
ok "netcheck lists direct links to r and their latency" '$M netcheck "$T/x" | grep -qE "^  r +TCP IPv4 [0-9]+ms"'

echo "== 3 custhub bench speed test"
o=$($M bench "$T/x" r 2 2>&1); echo "$o" | sed 's/^/     /'
ok "bench measures upload and download speeds (both above 0)" 'echo "$o" | grep -qE "^Upload [0-9]*[1-9][0-9]*\.[0-9]+ MB/s|^Upload 0\.[0-9]*[1-9]" && echo "$o" | grep -qE "^Download [0-9]*[1-9][0-9]*\.[0-9]+ MB/s|^Download 0\.[0-9]*[1-9]"'
ok "bench requires the same permissions as shell: access denied without a shell pass" 'mv "$T/x/pass" "$T/x/pass.off"; ! $M bench "$T/x" r 1 >/dev/null 2>&1; r=$?; mv "$T/x/pass.off" "$T/x/pass"; [ $r = 0 ]'

echo "== 3b High-latency link: window grows automatically (25ms one-way delay on loopback = 50ms round trip; fixed 256KB window caps speed at about 5 MB/s)"
if command -v tc >/dev/null && tc qdisc add dev lo root netem delay 25ms 2>/dev/null; then
  sleep 6; o=$($M bench "$T/x" r 4 2>&1); tc qdisc del dev lo root 2>/dev/null; echo "$o" | grep -E "Upload|Download" | sed 's/^/     /'
  dn=$(echo "$o" | sed -n 's/^Download \([0-9.]*\) MB.*/\1/p')
  ok "Download exceeds the fixed-window limit at 50ms round trip (fixed 256KB about 5 MB/s; need > 6.5, measured $dn)" 'awk -v d="$dn" "BEGIN{exit !(d > 6.5)}"'
else echo "  (no tc / netem, skipped)"; fi

echo "== 4 Immediately recheck and reconnect on network changes"
echo b >"$T/sig"
wait_for 10 grep -q "local network changed" "$T/x.log"
ok "Network change detected" 'grep -q "local network changed" "$T/x.log"'
sleep 5
ok "Active link stays up (heartbeat reply within 3 seconds, link kept open)" '! grep -q "local network changed, no reply on this link" "$T/x.log" && $M ping "$T/x" r | grep -q "^Direct"'

echo "== result: passed $pass, failed $fail"
[ $fail -eq 0 ] || { KEEP=1; tail -n 20 "$T"/*.log; }
[ $fail -eq 0 ]
