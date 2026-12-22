#!/usr/bin/env bash
# File transfer (multiple processes on this machine): custhub send / pull; directory targets, paths with Chinese characters and spaces, resume after interruption, automatic reconnection within one call, content checks, permissions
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
sum(){ sha256sum "$1" | cut -c1-64; }

ssh-keygen -q -t ed25519 -N '' -C master -f "$T/master"
for n in r x; do mkdir -p "$T/$n"; $M keygen "$T/$n" >"$T/$n.pub"; done
{ echo "custhub-mesh-trust 1"; echo "node r $(cat "$T/r.pub") 127.0.0.1:$PR"; echo "node x $(cat "$T/x.pub")"; echo "--end--"; } >"$T/d"
ssh-keygen -q -Y sign -f "$T/master" -n custhub-mesh-trust "$T/d"; cat "$T/d" "$T/d.sig" >"$T/t1"
i=0; for n in r x; do i=$((i+1))
  printf 'master %s\nctl 127.0.0.1:%s\nlog %s\nupnp off\n' "$(cat "$T/master.pub")" $((base+20+i)) "$T/$n.log" >"$T/$n/conf"
  cp "$T/t1" "$T/$n/trust"
done
echo "listen 127.0.0.1:$PR" >>"$T/r/conf"; echo "listen 127.0.0.1:$PX" >>"$T/x/conf"
. tests/testlib.sh
mkpass "$T/master" "$T/x/pass" "$(cat "$T/x.pub")" all "file"
$M run "$T/r" & rp=$!
$M run "$T/x" &
wait_for 15 sh -c "$M ls $T/x | sed -n '/^Links/,/^Positions/p' | grep -q '^  r '"
mkdir -p "$T/far" "$T/near"

echo "== 1 Send / pull"
head -c 5000000 /dev/urandom >"$T/a.bin"
$M send "$T/x" "$T/a.bin" r "$T/far/" >/dev/null 2>&1
ok "send to a remote directory (ending in /): same name, identical content" '[ "$(sum "$T/far/a.bin")" = "$(sum "$T/a.bin")" ]'
$M send "$T/x" "$T/a.bin" r "$T/far/b.bin" >/dev/null 2>&1
ok "send to a specified remote filename" '[ "$(sum "$T/far/b.bin")" = "$(sum "$T/a.bin")" ]'
$M pull "$T/x" "$T/near" r "$T/far/b.bin" >/dev/null 2>&1
ok "pull to a local directory: same name, identical content" '[ "$(sum "$T/near/b.bin")" = "$(sum "$T/a.bin")" ]'
o=$($M send "$T/x" "$T/a.bin" r "$T/没有这个目录/" 2>&1)
ok "Missing remote directory: clear explanation" 'echo "$o" | grep -q "cannot write this path (directory missing or no permission)"'
o=$($M pull "$T/x" "$T/near" r "$T/far/nope.bin" 2>&1)
ok "Missing remote file: clear explanation" 'echo "$o" | grep -q "no such file on the remote machine"'

echo "== 2 Paths with Chinese characters and spaces"
cp "$T/a.bin" "$T/测试 文件.bin"; mkdir -p "$T/far/收 件"
$M send "$T/x" "$T/测试 文件.bin" r "$T/far/收 件/" >/dev/null 2>&1
ok "File and directory names with Chinese characters and spaces work" '[ "$(sum "$T/far/收 件/测试 文件.bin")" = "$(sum "$T/a.bin")" ]'

echo "== 3 Resume after interruption"
head -c 60000000 /dev/urandom >"$T/big.bin"
CUSTHUB_SEND_DELAY_MS=20 $M send "$T/x" "$T/big.bin" r "$T/far/" >/dev/null 2>&1 & sp=$!
wait_for 20 sh -c "[ \$(stat -c %s $T/far/big.bin.*.custhub-part 2>/dev/null || echo 0) -gt 3000000 ]"
kill -9 $sp 2>/dev/null; wait $sp 2>/dev/null; sleep 1
part=$(ls "$T"/far/big.bin.*.custhub-part 2>/dev/null | head -1); psz=$(stat -c %s "$part" 2>/dev/null || echo 0)
ok "Interrupted midway: remote machine keeps the partial file (${psz} bytes), target file does not exist yet" '[ -n "$part" ] && [ "$psz" -gt 0 ] && [ "$psz" -lt 60000000 ] && [ ! -e "$T/far/big.bin" ]'
o=$($M send "$T/x" "$T/big.bin" r "$T/far/" 2>&1)
ok "Run the same command again: transfer resumes, content matches, temporary file removed" 'echo "$o" | grep -q "resuming the earlier transfer at" && [ "$(sum "$T/far/big.bin")" = "$(sum "$T/big.bin")" ] && ! ls "$T"/far/big.bin.*.custhub-part >/dev/null 2>&1'

echo "== 4 Automatic reconnection after interruption (transfer completes in one call)"
restart_r(){ kill $rp 2>/dev/null; wait $rp 2>/dev/null; env "$@" $M run "$T/r" & rp=$!; wait_for 15 sh -c "$M ls $T/x | sed -n '/^Links/,/^Positions/p' | grep -q '^  r '"; }
cuts(){ grep -c "link down x: test: link cut" "$T/r.log"; }
head -c 40000000 /dev/urandom >"$T/c4.bin"
restart_r CUSTHUB_TEST_CUT_BYTES=6000000 CUSTHUB_TEST_CUTS=3
c0=$(cuts)
o=$(CUSTHUB_SEND_DELAY_MS=5 $M send --json "$T/x" "$T/c4.bin" r "$T/far/" 2>/dev/null)
ok "Link cut $(( $(cuts) - c0 )) times during send: completes in one call, identical content, no partial file left" '[ $(( $(cuts) - c0 )) -ge 2 ] && echo "$o" | grep -q "\"ok\":true" && [ "$(sum "$T/far/c4.bin")" = "$(sum "$T/c4.bin")" ] && ! ls "$T"/far/c4.bin.*.custhub-part >/dev/null 2>&1'
ok "--json reports reconnect count and each resume offset (all between 0 and file size)" 'echo "$o" | python3 -c "import json,sys; j=json.loads(sys.stdin.read()); r=j[\"resumes\"]; sys.exit(0 if j[\"reconnects\"]>=2 and j[\"resumed_from\"]==0 and len(r)>=2 and all(0<x<40000000 for x in r) else 1)"'
ok "Remote machine resumes from the on-disk size after each reconnection, no concurrent writes (no content mismatch)" '[ $(grep -c "receiving .*c4.bin (40000000 bytes, resumed)" "$T/r.log") -ge 2 ] && ! grep -q "mismatch" "$T/r.log"'
cp "$T/c4.bin" "$T/far/c5.bin"
restart_r CUSTHUB_TEST_CUT_BYTES=6000000 CUSTHUB_TEST_CUTS=3
c0=$(cuts)
o=$(CUSTHUB_PULL_DELAY_MS=5 $M pull --json "$T/x" "$T/near/" r "$T/far/c5.bin" 2>/dev/null)
ok "Link cut $(( $(cuts) - c0 )) times during pull: completes in one call, identical content, no partial file left" '[ $(( $(cuts) - c0 )) -ge 2 ] && echo "$o" | grep -q "\"ok\":true" && echo "$o" | grep -qE "\"reconnects\":[2-9]" && [ "$(sum "$T/near/c5.bin")" = "$(sum "$T/c4.bin")" ] && ! ls "$T"/near/c5.bin.*.custhub-part >/dev/null 2>&1'
restart_r CUSTHUB_TEST_CUT_BYTES=6000000 CUSTHUB_TEST_CUTS=2
o=$(CUSTHUB_SEND_DELAY_MS=5 $M send "$T/x" "$T/c4.bin" r "$T/far/c6.bin" 2>&1)
ok "Human-readable output: reports reconnection and the final interruption count" 'echo "$o" | grep -q "reconnecting in" && echo "$o" | grep -q "all resumed automatically" && [ "$(sum "$T/far/c6.bin")" = "$(sum "$T/c4.bin")" ]'

echo "== 5 Give up after repeated connection failures (bounded retries), suggest running again"
restart_r
CUSTHUB_FILE_RETRIES=2 CUSTHUB_SEND_DELAY_MS=20 $M send "$T/x" "$T/c4.bin" r "$T/far/c7.bin" >"$T/o5" 2>&1 & sp=$!
wait_for 20 sh -c "[ \$(stat -c %s $T/far/c7.bin.*.custhub-part 2>/dev/null || echo 0) -gt 3000000 ]"
kill $rp 2>/dev/null; wait $rp 2>/dev/null; t5=$(date +%s)
wait $sp; rc5=$?; t5=$(( $(date +%s) - t5 ))
ok "Remote machine gone: exits after 2 reconnect attempts (${t5} seconds, failure code), suggests running again to resume" '[ $rc5 -ne 0 ] && [ $t5 -le 30 ] && grep -q "reconnected 2 times without success; run the same command again to resume" "$T/o5"'
restart_r
o=$($M send "$T/x" "$T/c4.bin" r "$T/far/c7.bin" 2>&1)
ok "Run again after the remote machine returns: transfer resumes, identical content" 'echo "$o" | grep -q "resuming the earlier transfer at" && [ "$(sum "$T/far/c7.bin")" = "$(sum "$T/c4.bin")" ]'

echo "== 6 Older peer (no fresume advertised): send still does not reconnect automatically"
restart_r CUSTHUB_TEST_NOFEAT=fresume CUSTHUB_TEST_CUT_BYTES=6000000 CUSTHUB_TEST_CUTS=1
wait_for 15 sh -c "$M ctl $T/x 'FEAT r fresume' | grep -qx no"
o=$(CUSTHUB_SEND_DELAY_MS=5 $M send --json "$T/x" "$T/c4.bin" r "$T/far/c8.bin" 2>/dev/null)
ok "Exits immediately on interruption, suggests running again, reconnects=0" 'echo "$o" | grep -q "\"ok\":false" && echo "$o" | grep -q "\"reconnects\":0" && echo "$o" | grep -q "run the same command again"'
restart_r CUSTHUB_TEST_NOFEAT=fresume
o=$($M send "$T/x" "$T/c4.bin" r "$T/far/c8.bin" 2>&1)
ok "Run again: resume and finish as before" 'echo "$o" | grep -q "resuming the earlier transfer at" && [ "$(sum "$T/far/c8.bin")" = "$(sum "$T/c4.bin")" ]'
restart_r

echo "== 7 Permissions"
mv "$T/x/pass" "$T/x/pass.off"
o=$($M send "$T/x" "$T/a.bin" r "$T/far/c.bin" 2>&1); mv "$T/x/pass.off" "$T/x/pass"
ok "Denied without a file / sh pass, no remote file left" '[ ! -e "$T/far/c.bin" ] && echo "$o" | grep -qE "denied|pass"'

echo "== 8 Restricted directory (pass dir line)"
mkdir -p "$T/box/sub" "$T/outside"; ln -s "$T/outside" "$T/box/link"; echo secret >"$T/outside/o.txt"
mv "$T/x/pass" "$T/x/pass.full"
mkpass "$T/master" "$T/x/pass" "$(cat "$T/x.pub")" all "file" -60 3600 "dir $T/box"
$M send "$T/x" "$T/a.bin" r "sub/" >/dev/null 2>&1
ok "Relative paths resolve under the restricted directory: sub/ → box/sub/a.bin" '[ "$(sum "$T/box/sub/a.bin")" = "$(sum "$T/a.bin")" ]'
$M send "$T/x" "$T/a.bin" r "$T/box/abs.bin" >/dev/null 2>&1
ok "Absolute paths inside the restricted directory also work" '[ -e "$T/box/abs.bin" ]'
o=$($M send "$T/x" "$T/a.bin" r "$T/far/out.bin" 2>&1)
ok "Absolute path outside the directory denied, no file left" '[ ! -e "$T/far/out.bin" ] && echo "$o" | grep -q "the pass only allows its own directory"'
o=$($M send "$T/x" "$T/a.bin" r "../far/up.bin" 2>&1)
ok "Escape via ../ denied" '[ ! -e "$T/far/up.bin" ] && echo "$o" | grep -q "the pass only allows its own directory"'
o=$($M send "$T/x" "$T/a.bin" r "link/in.bin" 2>&1)
ok "Escape via symlink denied" '[ ! -e "$T/outside/in.bin" ] && echo "$o" | grep -q "the pass only allows its own directory"'
$M pull "$T/x" "$T/near/p8.bin" r "sub/a.bin" >/dev/null 2>&1
ok "pull a file inside the restricted directory" '[ "$(sum "$T/near/p8.bin")" = "$(sum "$T/a.bin")" ]'
o=$($M pull "$T/x" "$T/near/" r "link/o.txt" 2>&1)
ok "pull outside the directory via symlink denied" '[ ! -e "$T/near/o.txt" ] && echo "$o" | grep -q "the pass only allows its own directory"'
o=$($M pull "$T/x" "$T/near/" r "$T/far/b.bin" 2>&1)
ok "pull using an absolute path outside the directory denied" 'echo "$o" | grep -q "the pass only allows its own directory"'

echo "== 9 Drop box (svc drop)"
mkpass "$T/master" "$T/x/pass" "$(cat "$T/x.pub")" all "drop" -60 3600 "dir $T/box"
$M send "$T/x" "$T/a.bin" r "./" >/dev/null 2>&1
ok "Drop file: box/a.bin" '[ "$(sum "$T/box/a.bin")" = "$(sum "$T/a.bin")" ]'
echo changed >"$T/a2.txt"; cp "$T/a2.txt" "$T/abs-new.txt"
o=$($M send "$T/x" "$T/a2.txt" r "abs.bin" 2>&1)
ok "Do not overwrite an existing file" '[ "$(sum "$T/box/abs.bin")" = "$(sum "$T/a.bin")" ] && echo "$o" | grep -q "not overwrite"'
o=$($M pull "$T/x" "$T/near/" r "a.bin" 2>&1)
ok "Cannot fetch" 'echo "$o" | grep -q "may only drop files"'
o=$($M send "$T/x" "$T/a2.txt" r "$T/far/d.txt" 2>&1)
ok "Drop box also restricts the directory" '[ ! -e "$T/far/d.txt" ] && echo "$o" | grep -q "the pass only allows its own directory"'
mv "$T/x/pass.full" "$T/x/pass"

echo "== 10 Access logs and log rotation"
ok "r logs access start / end (with seconds and bytes) / denial" 'grep -q "access start: x opened file here with a pass" "$T/r.log" && grep -qE "access end: x used file, [0-9]+ s, [0-9]+ bytes in / [0-9]+ bytes out" "$T/r.log" && grep -q "access denied: x asked for file" "$T/r.log"'
restart_r CUSTHUB_TEST_LOGMAX=20000
for k in 1 2 3 4 5 6 7 8; do $M send "$T/x" "$T/a2.txt" r "$T/far/rot$k.txt" >/dev/null 2>&1; done
ok "Size-based rotation without restarting the daemon: .1 exists, current log stays near the limit" '[ -s "$T/r.log.1" ] && [ $(stat -c %s "$T/r.log") -lt 22000 ]'
restart_r

echo "== result: passed $pass, failed $fail"
[ $fail -eq 0 ] || { KEEP=1; tail -n 15 "$T"/*.log; }
[ $fail -eq 0 ]
