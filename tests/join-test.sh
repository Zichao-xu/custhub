#!/usr/bin/env bash
# Join acceptance test (design-v3 §0 item 17): dry run (CUSTHUB_SVC_DRY=1: write service files to install directory/node/dry/, leave the system untouched, start the daemon directly in the background)
#   1 join: verify seed signature → install program → node key → conf → service file → register, display join code, wait for approval
#   2 Administrator adds it to the member list (here we sign the list directly and give it to the reachable node) → join shows Joined
#   3 Contents of all three service files (systemd / procd / launchd)
#   4 Repeat: key unchanged, existing members need no further approval
#   5 remove: stop service, delete install directory
set -u                                                  # no pipefail: "x | grep -q" would fail at random when grep leaves first
cd "$(dirname "$0")/.."
./build.sh >/dev/null || exit 1
M=$PWD/mesh
T=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; [ -f "$T/home/node/dry/pid" ] && kill $(cat "$T/home/node/dry/pid") 2>/dev/null; wait 2>/dev/null; [ -n "${KEEP:-}" ] && echo "Test directory: $T" || rm -rf "$T"' EXIT
pass=0; fail=0
ok(){ echo "  ✔ $*"; pass=$((pass+1)); }
ng(){ echo "  ✘ $*"; fail=$((fail+1)); }
wait_for(){ local s=$1; shift; for _ in $(seq $((s*4))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done; return 1; }
base=${PORT_BASE:-$((20000 + RANDOM % 20000))}; PR=$base
CP=$((base+20)); export CUSTHUB_HOME=$T/home CUSTHUB_SVC_DRY=1 CUSTHUB_MESH_PENDING_S=2 CUSTHUB_CTL=127.0.0.1:$CP CP   # Avoid control port 7481 already in use on this machine
ssh-keygen -q -t ed25519 -N '' -C master -f "$T/master"
mkdir -p "$T/r"; $M keygen "$T/r" >"$T/r.pub"
sign(){ local v=$1; shift; { echo "custhub-mesh-trust $v"; printf '%s\n' "$@"; echo "--end--"; } >"$T/data"; rm -f "$T/data.sig"
  ssh-keygen -q -Y sign -f "$T/master" -n custhub-mesh-trust "$T/data" 2>/dev/null; cat "$T/data" "$T/data.sig"; }
sign 1 "relay r $(cat "$T/r.pub") 127.0.0.1:$PR" >"$T/t1"
{ echo "custhub-seed v1"; echo "master $(cat "$T/master.pub")"; echo "github example/custhub"; echo "--trust--"; cat "$T/t1"; } >"$T/seed"
printf 'master %s\nctl 127.0.0.1:%s\nlog %s/r.log\nupnp off\n' "$(cat "$T/master.pub")" $((base+11)) "$T" >"$T/r/conf"; cp "$T/t1" "$T/r/trust"
$M run "$T/r" 2>/dev/null &
mkdir -p "$T/home/node"; printf 'upnp off\nrelay off\n' >"$T/home/node/conf"     # Manually added on this machine: join must preserve these

echo "== 1 join"
CUSTHUB_SVC_KIND=systemd $M join --seed "$T/seed" --wait 40 >"$T/join.out" 2>&1 &
JP=$!
wait_for 15 grep -q "Join code" "$T/join.out"
code=$(sed -n 's/^  Join code: \([0-9A-Z]\{3\}-[0-9A-Z]\{3\}\)$/\1/p' "$T/join.out")
[ -n "$code" ] && [ "$code" = "$($M code "$T/home/node")" ] && ok "Displayed join code $code (matches the code derived from the node public key)" || ng "Join code: [$code] $(cat "$T/join.out")"
[ -x "$T/home/custhub" ] && cmp -s "$M" "$T/home/custhub" && ok "Program installed in install directory" || ng "Program missing from install directory"
grep -q "^github example/custhub$" "$T/home/node/conf" && grep -q "^ctl 127.0.0.1:$CP$" "$T/home/node/conf" && grep -q "^upnp off$" "$T/home/node/conf" && grep -q "^relay off$" "$T/home/node/conf" && ok "conf: repository from seed, control port, manually added upnp / relay settings preserved" || ng "conf: $(cat "$T/home/node/conf")"
grep -qF "ExecStart=\"$T/home/custhub\" run \"$T/home/node\"" "$T/home/node/dry/custhub.service" && grep -q "^Restart=always" "$T/home/node/dry/custhub.service" && ok "systemd service file: runs custhub run, restarts automatically on failure" || ng "systemd: $(cat "$T/home/node/dry/custhub.service" 2>&1)"
NP=$($M pub "$T/home/node")
wait_for 15 grep -qF "$NP" "$T/r/pending"
grep -qF "$NP" "$T/r/pending" && ok "Node registered with the reachable node and is waiting for approval" || ng "Node missing from the reachable node's pending list"

echo "== 2 Approval"
sign 2 "relay r $(cat "$T/r.pub") 127.0.0.1:$PR" "node n1 $NP" >"$T/t2"
$M ctl "$T/r" "TRUSTPUT $(base64 <"$T/t2" | tr -d '\n')" >/dev/null
wait $JP; c=$?
grep -q "^Joined as n1$" "$T/join.out" && [ $c = 0 ] && ok "join shows Joined as n1" || ng "join output: $(tail -3 "$T/join.out") exit code $c"

echo "== 3 Other service managers"
for k in procd launchd; do CUSTHUB_SVC_KIND=$k $M join --seed "$T/seed" --wait 1 >/dev/null 2>&1; done
grep -qF "procd_set_param command \"$T/home/custhub\" run \"$T/home/node\"" "$T/home/node/dry/custhub" && grep -q "procd_set_param respawn" "$T/home/node/dry/custhub" && ok "procd(OpenWrt): includes respawn" || ng "procd: $(cat "$T/home/node/dry/custhub" 2>&1)"
grep -qF "<string>$T/home/custhub</string><string>run</string><string>$T/home/node</string>" "$T/home/node/dry/com.custhub.run.plist" && grep -q "<key>KeepAlive</key><true/>" "$T/home/node/dry/com.custhub.run.plist" && ok "launchd(Mac): KeepAlive" || ng "launchd: $(cat "$T/home/node/dry/com.custhub.run.plist" 2>&1)"

echo "== 3b User mode (admin computers)"
CUSTHUB_SVC_KIND=launchd-user $M join --user --seed "$T/seed" --wait 1 >/dev/null 2>&1
grep -qF "<string>$T/home/custhub</string><string>run</string><string>$T/home/node</string>" "$T/home/node/dry/com.custhub.run.plist" && ok "join --user: uses your own LaunchAgent (no root)" || ng "User mode: $(ls "$T/home/node/dry")"
mode(){ stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }   # GNU / BSD
[ "$(mode "$T/home/node")" = 700 ] && [ "$(mode "$T/home/node/node.key")" = 600 ] && ok "Node directory 0700, key 0600" || ng "Permissions: $(ls -ld "$T/home/node" "$T/home/node/node.key")"
[ "$(mode "$T/home/node/ctl.token")" = 600 ] && ok "Control token 0600" || ng "Token permissions: $(ls -l "$T/home/node/ctl.token" 2>&1)"
o=$(python3 -c 'import socket; s=socket.create_connection(("127.0.0.1",int(__import__("os").environ["CP"])),3); s.sendall(b"LS\n"); print(s.recv(200).decode().strip())' 2>&1); echo "$o" | grep -q "bad token" && ok "Control port rejected connection without token: $o" || ng "Control port without token: [$o]"

echo "== 4 Repeat run"
CUSTHUB_SVC_KIND=systemd $M join --seed "$T/seed" --wait 15 >"$T/join2.out" 2>&1
[ "$($M pub "$T/home/node")" = "$NP" ] && ok "Node key unchanged" || ng "Key changed"
grep -q "This machine is already a member (n1)" "$T/join2.out" && grep -q "^Joined as n1$" "$T/join2.out" && ok "Already a member: joined immediately without further approval" || ng "Repeat join: $(cat "$T/join2.out")"

o=$($M run "$T/home/node" 2>&1); c=$?
[ $c = 0 ] && grep -q "another instance is running here" "$T/home/node/mesh.log" && kill -0 "$(cat "$T/home/node/dry/pid")" 2>/dev/null && ok "Service manager started another instance: control port busy, new instance exited (exit code 0), original still running" || ng "Second instance: exit code $c $(tail -2 "$T/home/node/mesh.log")"

echo "== 4b Add command to PATH (link in CUSTHUB_PATH_DIR, leave the system untouched)"
CUSTHUB_PATH_DIR=$T/bin CUSTHUB_SVC_KIND=systemd $M join --seed "$T/seed" --wait 5 >"$T/join3.out" 2>&1
[ "$(readlink "$T/bin/custhub")" = "$T/home/custhub" ] && "$T/bin/custhub" version | grep -q "^custhub " && grep -q "Command: custhub -> $T/bin/custhub" "$T/join3.out" && ok "after join, custhub is in PATH (linked to the installed copy) and runs directly" || ng "PATH: $(ls -l "$T/bin" 2>&1); $(grep command "$T/join3.out")"
o=$("$T/bin/custhub" help); echo "$o" | grep -q "custhub sh <machine>" && ! echo "$o" | grep -q "<directory>" && ok "help: no directory required" || ng "help: $o"

echo "== 4b proxy: detect the installing user's proxy, --proxy override, --proxy off, preserve on reinstall"
HTTPS_PROXY=http://u:p@10.9.8.7:3128/ CUSTHUB_SVC_KIND=systemd $M join --seed "$T/seed" --wait 1 >"$T/jp.out" 2>&1
grep -q "^proxy 10.9.8.7:3128$" "$T/home/node/conf" && grep -q "Detected proxy 10.9.8.7:3128" "$T/jp.out" && ok "HTTPS_PROXY (with credentials, http://, /): normalize, write to conf, notify the installing user" || ng "detection: $(grep proxy "$T/home/node/conf"; tail -3 "$T/jp.out")"
CUSTHUB_SVC_KIND=systemd $M join --seed "$T/seed" --wait 1 >/dev/null 2>&1
grep -q "^proxy 10.9.8.7:3128$" "$T/home/node/conf" && ok "rejoin (no proxy environment variables): preserve proxy in conf" || ng "reinstall lost proxy"
CUSTHUB_SVC_KIND=systemd $M join --seed "$T/seed" --wait 1 --proxy 127.0.0.1:8118 >/dev/null 2>&1
[ "$(grep -c "^proxy " "$T/home/node/conf")" = 1 ] && grep -q "^proxy 127.0.0.1:8118$" "$T/home/node/conf" && ok "--proxy override: replace proxy, keep only one line" || ng "--proxy: $(grep proxy "$T/home/node/conf")"
HTTPS_PROXY=socks5://127.0.0.1:1080 CUSTHUB_SVC_KIND=systemd $M join --seed "$T/seed" --wait 1 --proxy off >/dev/null 2>&1
! grep -q "^proxy" "$T/home/node/conf" && ok "--proxy off: removed" || ng "off failed to remove proxy"
HTTPS_PROXY=socks5://127.0.0.1:1080 CUSTHUB_SVC_KIND=systemd $M join --seed "$T/seed" --wait 1 >/dev/null 2>&1
! grep -q "^proxy" "$T/home/node/conf" && ok "socks5 is not an HTTP proxy: skip it" || ng "socks5 was written too"

echo "== 4c seed with a dns line: write to dnsseed in conf"
awk 'NR==1{print; print "dns seed.example"; next} {print}' "$T/seed" >"$T/seed.dns"
CUSTHUB_SVC_KIND=systemd $M join --seed "$T/seed.dns" --wait 1 >/dev/null 2>&1
grep -q "^dnsseed seed.example$" "$T/home/node/conf" && ok "seed dns line → conf dnsseed" || ng "dnsseed: $(grep dns "$T/home/node/conf")"
CUSTHUB_SVC_KIND=systemd $M join --seed "$T/seed" --wait 1 >/dev/null 2>&1
grep -q "^dnsseed seed.example$" "$T/home/node/conf" && ok "seed without a dns line: preserve existing entry in conf" || ng "reinstall lost dnsseed"

echo "== 5 remove"
pid=$(cat "$T/home/node/dry/pid")
CUSTHUB_PATH_DIR=$T/bin $M remove >"$T/rm.out" 2>&1
[ ! -e "$T/bin/custhub" ] && ok "remove deleted the link from PATH" || ng "link still exists"
sleep 1
! kill -0 "$pid" 2>/dev/null && ok "service stopped" || ng "daemon still running"
[ ! -e "$T/home" ] && ok "install directory deleted" || ng "install directory still exists: $(ls "$T/home" 2>&1)"

echo "== 6 Fresh join with a local seed and no repository"
mkdir -p "$T/home/node"
printf 'upnp off\nrelay off\n' >"$T/home/node/conf"
NP=$($M keygen "$T/home/node")
sign 3 "relay r $(cat "$T/r.pub") 127.0.0.1:$PR" "node n2 $NP" >"$T/t3"
$M ctl "$T/r" "TRUSTPUT $(base64 <"$T/t3" | tr -d '\n')" >/dev/null
$M key --dir "$T/r" seed --out "$T/local.seed" &&
  ! grep -Eq '^(github|dns) ' "$T/local.seed" &&
  CUSTHUB_SVC_KIND=systemd $M join --seed "$T/local.seed" --wait 5 >"$T/local.out" 2>&1 &&
  grep -qx 'Joined as n2' "$T/local.out" && ! grep -Eq '^(github|dnsseed) ' "$T/home/node/conf" &&
  $M wait "$T/home/node" r direct --timeout 5 >/dev/null &&
  ok "Local seed joins n2 and reaches r directly without a repository or domain" || ng "Local join: $(cat "$T/local.out" 2>/dev/null)"
awk '/^--trust--$/ {print "github -"} {print}' "$T/local.seed" >"$T/legacy.seed"
CUSTHUB_SVC_KIND=systemd $M join --seed "$T/legacy.seed" --wait 5 >"$T/legacy.out" 2>&1 &&
  grep -qx 'Joined as n2' "$T/legacy.out" && ! grep -q '^github ' "$T/home/node/conf" &&
  ok "Legacy github - line leaves the repository unset" || ng "Legacy seed: $(cat "$T/legacy.out")"

echo "== result: passed $pass, failed $fail"
[ $fail = 0 ]
