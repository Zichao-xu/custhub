#!/usr/bin/env bash
# For humans and AI: inventory / exec (multiple machines in parallel) / netcheck and log for other machines / --json for each command / watch events / wait for conditions
set -u                                                  # no pipefail: "x | grep -q" would fail at random when grep leaves first
cd "$(dirname "$0")/.."
./build.sh >/dev/null || exit 1
M=$PWD/mesh
T=$(mktemp -d); eval "$(ssh-agent -s)" >/dev/null   # Own empty agent: the daemon inherits it, leaving the real master key untouched
trap 'kill $SSH_AGENT_PID $(jobs -p) 2>/dev/null; wait 2>/dev/null; [ -n "${KEEP:-}" ] && echo "Test directory: $T" || rm -rf "$T"' EXIT
pass=0; fail=0
ok(){ if eval "$2"; then pass=$((pass+1)); echo "  ✔ $1"; else fail=$((fail+1)); echo "  ✘ $1"; fi; }
wait_for(){ local s=$1; shift; for _ in $(seq $((s*4))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done; return 1; }
base=${PORT_BASE:-$((20000 + RANDOM % 20000))}; PR=$base PX=$((base+1)) PY=$((base+2))
export CUSTHUB_MESH_OBS_S=3600 CUSTHUB_IP6= CUSTHUB_ONLINE_S=25

ssh-keygen -q -t ed25519 -N '' -C master -f "$T/master"
for n in r x y z; do mkdir -p "$T/$n"; $M keygen "$T/$n" >"$T/$n.pub"; done
{ echo "custhub-mesh-trust 1"; echo "node r $(cat "$T/r.pub") 127.0.0.1:$PR"; for n in x y z; do echo "node $n $(cat "$T/$n.pub")"; done; echo "--end--"; } >"$T/d"
ssh-keygen -q -Y sign -f "$T/master" -n custhub-mesh-trust "$T/d"; cat "$T/d" "$T/d.sig" >"$T/t1"
i=0; for n in r x y; do i=$((i+1))
  printf 'master %s\nctl 127.0.0.1:%s\nlog %s\nupnp off\n' "$(cat "$T/master.pub")" $((base+20+i)) "$T/$n.log" >"$T/$n/conf"
  cp "$T/t1" "$T/$n/trust"
done
echo "listen 127.0.0.1:$PR" >>"$T/r/conf"; echo "listen 127.0.0.1:$PX" >>"$T/x/conf"; echo "listen 127.0.0.1:$PY" >>"$T/y/conf"
. tests/testlib.sh
mkpass "$T/master" "$T/x/pass" "$(cat "$T/x.pub")" all "sh"
for n in r x y; do $M run "$T/$n" & done
wait_for 20 sh -c "$M inventory $T/x --json | grep -q '\"name\":\"y\",\"self\":false,\"online\":true'"

echo "== 1 inventory"; $M inventory "$T/x" | sed "s/^/     /"
ok "List all members: this machine, online, never seen (z)" '$M inventory "$T/x" | grep -qE "^x +self" && $M inventory "$T/x" | grep -qE "^r +online" && $M inventory "$T/x" | grep -qE "^z +offline .*never seen"'
ok "--json is valid JSON with all fields (OS, version, capabilities, link from here)" '$M inventory "$T/x" --json | python3 -c "
import json,sys; a=json.load(sys.stdin); r=[m for m in a if m[\"name\"]==\"r\"][0]
assert r[\"online\"] and r[\"platform\"] and r[\"version\"] and r[\"capability\"]==\"public\" and r[\"link\"][\"kind\"] in (\"tcp4\",\"udp\") and r[\"link\"][\"rtt_ms\"]>=0"'

echo "== 2 exec: multiple machines in parallel, group identical output"
o=$($M exec "$T/x" r,y -- echo hello 2>&1)
ok "Two machines with identical output: one group showing both names" 'echo "$o" | grep -qE "^── r y  ✔ exit code 0" && echo "$o" | grep -qx "hello" && echo "$o" | grep -q "(2 machines, 2"'
o=$($M exec "$T/x" @online -- 'echo $(hostname)-$$' 2>&1)
ok "@online group: excludes this machine, separate groups for different output" '[ "$(echo "$o" | grep -c "^── ")" = 2 ] && ! echo "$o" | grep -q "^── x"'
o=$($M exec "$T/x" r -- 'echo bad; exit 3' 2>&1); rc=$?
ok "Exit code returned, custhub also returns nonzero on failure" 'echo "$o" | grep -q "✘ exit code 3" && [ $rc != 0 ]'

echo "== 3 --json / timeout / errors"
ok "--json: one entry per machine with ok / code / output / error" '$M exec "$T/x" r,y --json -- echo hi | python3 -c "
import json,sys; a=json.load(sys.stdin); assert len(a)==2 and all(x[\"ok\"] and x[\"code\"]==0 and x[\"output\"]==\"hi\" and x[\"error\"] is None for x in a)"'
o=$($M exec "$T/x" r --timeout 2 -- sleep 30 2>&1)
ok "Timeout: reported without hanging" 'echo "$o" | grep -q "✘ timed out"'
o=$($M exec "$T/x" r --timeout 2 -- 'echo 走到第一步; sleep 30' 2>&1); rc=$?
ok "Timeout: still shows output already received, returns nonzero" 'echo "$o" | grep -q "✘ timed out" && echo "$o" | grep -qx "走到第一步" && [ $rc != 0 ]'

echo "== 3b --script: run the local script as is"
cat >"$T/a.sh" <<'EOF'
for i in 1 2; do echo "第 $i 个 '单' \"双\" \$x"; done
exit 5
EOF
o=$($M exec "$T/x" r,y --script "$T/a.sh" 2>&1)
ok "Loop, single and double quotes, Chinese preserved, exit code returned, machines grouped" 'echo "$o" | grep -q "^── r y  ✘ exit code 5" && echo "$o" | grep -qxF "第 2 个 '"'单'"' \"双\" \$x"'
printf '#!/usr/bin/env bash\r\na=(x "y z")\r\necho "${a[1]}" '"'q'"'\r\n' >"$T/b.sh"
o=$($M exec "$T/x" r --script "$T/b.sh" 2>&1)
ok "Use bash when specified by #!; Windows line endings also work" 'echo "$o" | grep -qx "y z q"'
printf '#!/usr/bin/env python3\nprint("it'"'"'s", 1+1)\n' >"$T/c.py"
o=$($M exec "$T/x" r --script "$T/c.py" 2>&1)
ok "python script" 'echo "$o" | grep -qx "it'"'"'s 2"'
echo 'echo 不该跑' >"$T/d.ps1"
o=$($M exec "$T/x" r --script "$T/d.ps1" 2>&1); rc=$?
ok ".ps1 sent to a non-Windows machine: refuse to run and explain why" 'echo "$o" | grep -q "r is not Windows" && [ $rc = 2 ]'
{ head -c 15001 /dev/zero | tr '\0' '#'; } >"$T/e.sh"
o=$($M exec "$T/x" r --script "$T/e.sh" 2>&1); rc=$?
ok "Too long: refuse to run and explain why" 'echo "$o" | grep -q "script too long" && [ $rc = 2 ]'
o=$($M exec "$T/x" r --script "$T/none.sh" 2>&1); rc=$?
ok "Missing script: give a clear error" 'echo "$o" | grep -q "cannot open script" && [ $rc = 2 ]'
o=$($M exec "$T/x" r --script "$T/a.sh" -- echo hi 2>&1); rc=$?
ok "--script and -- command cannot be used together" 'echo "$o" | grep -q "^usage" && [ $rc = 2 ]'

o=$($M exec "$T/x" nobody -- echo 2>&1); rc=$?
ok "Name missing from member list: give a clear error and return a usage error" 'echo "$o" | grep -q "nobody is not a member" && [ $rc = 2 ]'
o=$($M exec "$T/x" z -- echo hi 2>&1)
ok "Offline machine: show why the connection failed" 'echo "$o" | grep -q "^── z  ✘ "'
mv "$T/x/pass" "$T/x/pass.off"; o=$($M exec "$T/x" r -- echo hi 2>&1); mv "$T/x/pass.off" "$T/x/pass"
ok "No sh pass: access denied" 'echo "$o" | grep -q "^── r  ✘ " && ! echo "$o" | grep -qx "hi"'
mkdir -p "$T/px"; mv "$T"/x/pass* "$T/px/"; ssh-add -q "$T/master" 2>/dev/null
o=$($M exec "$T/x" r -- echo hi 2>&1)
ok "Master key unlocked, no pass: automatically sign one for this machine and run successfully" 'echo "$o" | grep -qx "hi" && grep -q "signed one for this machine" "$T/x.log" && grep -q "^to all$" "$T/x/pass" && grep -q "^until never$" "$T/x/pass"'
ssh-add -q -D 2>/dev/null; rm -f "$T"/x/pass*
o=$($M exec "$T/x" r -- echo hi 2>&1)
ok "Locked, no pass: no automatic signing, access denied" 'echo "$o" | grep -q "^── r  ✘ " && [ ! -e "$T/x/pass" ]'
mv "$T"/px/pass* "$T/x/"

echo "== 4 Remote read-only inspection / feature negotiation / --json for each command"
ok "netcheck r: check another machine's network status" '$M netcheck "$T/x" r | grep -q "^TCP inbound: "'
ok "netcheck r --json is valid, includes inbound and direct links" '$M netcheck "$T/x" r --json | python3 -c "import json,sys; d=json.load(sys.stdin); assert d[\"name\"]==\"r\" and \"tcp_in\" in d and isinstance(d[\"links\"],list)"'
o=$($M log "$T/x" r --grep link\ up --lines 2)
ok "log r --grep --lines: only the last lines containing the keyword" '[ "$(echo "$o" | grep -c .)" -le 2 ] && [ "$(echo "$o" | grep -c link\ up)" = "$(echo "$o" | grep -c .)" ] && [ -n "$o" ]'
ok "log(this machine)" '$M log "$T/x" --lines 3 | grep -q "\[x\]"'
ok "ping --json is valid, marks the chosen link" '$M ping "$T/x" r --json | python3 -c "import json,sys; d=json.load(sys.stdin); assert d[\"route\"]==\"direct\" and any(l[\"chosen\"] for l in d[\"links\"])"'
ok "inventory includes features reported by each machine (including file, info)" '$M inventory "$T/x" --json | python3 -c "import json,sys; a=json.load(sys.stdin); r=[m for m in a if m[\"name\"]==\"r\"][0]; assert \"file\" in r[\"features\"] and \"info\" in r[\"features\"]"'
head -c 100000 /dev/urandom >"$T/s.bin"
ok "send --json: one-line result, ok / bytes" '$M send "$T/x" "$T/s.bin" r "$T/s2.bin" --json | python3 -c "import json,sys; d=json.load(sys.stdin); assert d[\"ok\"] and d[\"bytes\"]==100000 and d[\"error\"] is None"'
ok "send --json on failure: ok=false, error gives the reason" '{ $M send "$T/x" "$T/nope.bin" r "$T/s3.bin" --json; true; } | python3 -X utf8 -c "import json,sys; d=json.load(sys.stdin); assert not d[\"ok\"] and \"no such local file\" in d[\"error\"]"'

echo "== 5 events / wait"
$M watch "$T/x" --json >"$T/ev" 2>&1 & wp=$!
ok "wait r online: succeeds immediately" '$M wait "$T/x" r online --timeout 5'
ok "wait r version 99.0 --timeout 2: returns 4 on timeout" '$M wait "$T/x" r version 99.0 --timeout 2 2>/dev/null; [ $? = 4 ]'
kill $(pgrep -f "$M run $T/y") 2>/dev/null
ok "wait y offline succeeds after y shuts down" '$M wait "$T/x" y offline --timeout 60'
wait_for 10 grep -q '"name":"y","type":"offline"' "$T/ev"
ok "watch --json receives the offline event for y" 'grep -q "\"name\":\"y\",\"type\":\"offline\"" "$T/ev"'
kill $wp 2>/dev/null

echo "== result: passed $pass, failed $fail"
[ $fail -eq 0 ] || { KEEP=1; tail -n 12 "$T"/*.log; }
[ $fail -eq 0 ]
