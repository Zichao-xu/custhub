#!/usr/bin/env bash
# Alerts (multiple processes on this machine, Linux): custhub alerts on / status / off —— autostart watch --notify at current user login (desktop autostart file), and start immediately this time too
set -u                                                  # no pipefail: "x | grep -q" would fail at random when grep leaves first
cd "$(dirname "$0")/.."
./build.sh >/dev/null || exit 1
M=$PWD/mesh
T=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; pkill -f "$M watch --notify" 2>/dev/null; wait 2>/dev/null; [ -n "${KEEP:-}" ] && echo "Test directory: $T" || rm -rf "$T"' EXIT
pass=0; fail=0
ok(){ if eval "$2"; then pass=$((pass+1)); echo "  ✔ $1"; else fail=$((fail+1)); echo "  ✘ $1"; fi; }
wait_for(){ local s=$1; shift; for _ in $(seq $((s*4))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done; return 1; }
base=${PORT_BASE:-$((20000 + RANDOM % 20000))}
export HOME="$T/home"; mkdir -p "$HOME"
ssh-keygen -q -t ed25519 -N '' -C master -f "$T/master"
mkdir -p "$T/x"; $M keygen "$T/x" >"$T/x.pub"
{ echo "custhub-mesh-trust 1"; echo "node x $(cat "$T/x.pub")"; echo "--end--"; } >"$T/d"
ssh-keygen -q -Y sign -f "$T/master" -n custhub-mesh-trust "$T/d"; cat "$T/d" "$T/d.sig" >"$T/x/trust"
printf 'master %s\nctl 127.0.0.1:%s\nlog %s\nupnp off\nlisten 127.0.0.1:%s\n' "$(cat "$T/master.pub")" $((base+20)) "$T/x.log" $base >"$T/x/conf"
$M run "$T/x" &
wait_for 10 $M ls "$T/x"

echo "== alerts"
ok "status reports off when not enabled" '$M alerts "$T/x" status | grep -q "Alerts: off"'
o=$($M alerts "$T/x" on 2>&1)
ok "on: sets up autostart and starts in the background immediately" 'echo "$o" | grep -q "Alerts on" && [ -f "$HOME/.config/autostart/custhub-alerts.desktop" ] && grep -q "watch $T/x --notify" "$HOME/.config/autostart/custhub-alerts.desktop" && wait_for 5 pgrep -f "$M watch $T/x --notify"'
ok "status reports on" '$M alerts "$T/x" status | grep -q "Alerts: on"'
$M alerts "$T/x" off >/dev/null 2>&1
ok "off: removes autostart and stops the background process" '[ ! -f "$HOME/.config/autostart/custhub-alerts.desktop" ] && wait_for 5 sh -c "! pgrep -f \"$M watch $T/x --notif[y]\""'

echo "== result: passed $pass, failed $fail"
[ $fail -eq 0 ] || { KEEP=1; tail -n 12 "$T"/*.log; }
[ $fail -eq 0 ]
