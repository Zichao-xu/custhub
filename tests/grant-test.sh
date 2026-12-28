#!/usr/bin/env bash
# Three isolated nodes. The signing key is in a throwaway agent throughout,
# so an accidental fallback to an automatically signed pass would be visible.
set -eu
cd "$(dirname "$0")/.."
./build.sh >/dev/null
M=$PWD/mesh
T=$(mktemp -d)
eval "$(ssh-agent -s)" >/dev/null
cleanup() {
    kill "$SSH_AGENT_PID" $(jobs -p) 2>/dev/null || true
    wait 2>/dev/null || true
    if [ -n "${KEEP:-}" ]; then echo "Test directory: $T"; else rm -rf "$T"; fi
}
trap cleanup EXIT
pass=0 fail=0
check() {
    local desc=$1
    shift
    if "$@" >"$T/out" 2>&1; then
        pass=$((pass+1)); echo "  ✔ $desc"
    else
        fail=$((fail+1)); echo "  ✘ $desc"; cat "$T/out"
    fi
}
denied() {
    local rc=0
    "$@" || rc=$?
    [ "$rc" = 1 ]
}
rejected() {
    local file=$1
    shift
    denied "$@" && [ ! -e "$file" ]
}
wait_for() {
    for _ in $(seq 1 80); do
        if "$@" >/dev/null 2>&1; then return 0; fi
        sleep 0.25
    done
    return 1
}
export CUSTHUB_MESH_OBS_S=3600 CUSTHUB_IP6= CUSTHUB_LANG=en CUSTHUB_DHT_OFF=1
base=${PORT_BASE:-$((20000 + RANDOM % 20000))}
ssh-keygen -q -t ed25519 -N '' -C master -f "$T/master"
ssh-add "$T/master" 2>/dev/null
i=0
for n in r x y; do
    "$M" keygen "$T/$n" >"$T/$n.pub"
    printf 'master %s\nctl 127.0.0.1:%s\nlog %s\nupnp off\nlisten 127.0.0.1:%s\n' \
        "$(cat "$T/master.pub")" "$((base+20+i))" "$T/$n.log" "$((base+i))" >"$T/$n/conf"
    i=$((i+1))
done
{
    echo "custhub-mesh-trust 1"
    echo "node r $(cat "$T/r.pub") 127.0.0.1:$base"
    for n in x y; do echo "node $n $(cat "$T/$n.pub")"; done
    echo "--end--"
} >"$T/trust"
ssh-keygen -q -Y sign -f "$T/master" -n custhub-mesh-trust "$T/trust"
for n in r x y; do cat "$T/trust" "$T/trust.sig" >"$T/$n/trust"; done
box="$T/inbox"
mkdir "$box" "$T/outside"
ln -s "$T/outside" "$box/link"
printf abc >"$T/data"
printf xyz >"$T/other"
task=0123456789abcdef0123456789abcdef
digest=bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319 # BLAKE2b-256("abc")
issue() {
    local dst="$T/$1/pass.$2"
    "$M" key --dir "$T/x" pass --to "${5:-r}" --for "$1" --grant "$3" --path "$box" --hours "${4:-1}" --out "$dst" 2>"$T/sign" ||
        { cat "$T/sign" >&2; return 1; }
    awk '$1=="grant"{print $2}' "$dst"
}
rd=$(issue x 1 read)
rw=$(issue y 1 rw)
wo=$(issue x 2 write)
one=$(issue y 2 once)
old=$(issue y 4 read 1 x)
"$M" key --dir "$T/x" pass --to r --for x --svc file --out "$T/x/pass" 2>"$T/sign"
"$M" key --dir "$T/x" pass --to x --for y --svc file --out "$T/y/pass" 2>"$T/sign"
online() { "$M" ctl "$T/$1" 'FEAT r fresume' | grep -qx yes && "$M" wait "$T/$1" r direct --timeout 1; }
start_receiver() { "$M" run "$T/r" & rp=$!; }
start_receiver
start_caller() { CUSTHUB_REL_FIRST_S=$1 CUSTHUB_REL_CHECK_S=3 CUSTHUB_TEST_NOFEAT=grants "$M" run "$T/x" & xp=$!; }
start_caller 3600   # Hold the first package check until the pass slots are full.
"$M" run "$T/y" &
wait_for online x && wait_for online y || { cat "$T"/*.log; exit 1; }

echo "== Restricted grants"
discover() { "$M" capabilities "$T/x" r "$rd" | grep -q '"action":"read"'; }
check "Caller can discover its scope" discover
# Check stdout and exit status, including with a different display language.
machine() {
    local rc=0 response
    local want=$1 code=$2 field=$3
    shift 3
    response=$(CUSTHUB_LANG=zh "$M" "$@" --json) || rc=$?
    echo "$response"
    [ "$rc" = "$want" ] && [[ $response == '{"'* && $response == *'"code":"'"$code"'"'* && $response == *"$field"* && $response == *'}' ]]
}
local_grants() {
    local response
    response=$("$M" pass --dir "$T/x" --json) || return 1
    echo "$response"
    [[ $response == '[{'* && $response == *'"grant":"'"$rd"'","action":"read"'* &&
       $response == *'"path":"'"$box"'"'* && $response == *'"valid_local":true'* && $response != *"SIGNATURE"* ]]
}
check "Agent sees local scope metadata without the pass" local_grants
check "Agent verifies availability on the target" machine 0 ok '"available":true' capabilities "$T/x" r "$rd"
check "Agent distinguishes unsupported peers" machine 1 unsupported '"retryable":false' capabilities "$T/y" x "$old"
check "Agent distinguishes missing authority" machine 1 denied '"retryable":false' capabilities "$T/x" r "$task"
echo "== Read-only file selection"
file_list_feature() { "$M" ctl "$T/x" 'FEAT r file.list' | grep -qx yes; }
check "File service advertises listing" file_list_feature
check "An empty directory has no continuation" machine 0 ok '"data":{"files":[],"next":null}' files "$T/x" r "$rd"
check "Write-only access cannot list files" machine 1 denied '"ok":false' files "$T/x" r "$wo"
check "One-shot access cannot list files" machine 1 denied '"ok":false' files "$T/y" r "$one"
check "Another caller cannot borrow a listing grant" machine 1 denied '"ok":false' files "$T/y" r "$rd"
check "An existing broad pass cannot replace an unknown grant" machine 1 denied '"ok":false' files "$T/x" r "$task"
check "Listing requires a peer with scoped services" machine 1 unsupported '"ok":false' files "$T/y" x "$old"
# Exercise the actual file stream without the CLI's client-side cursor validation.
refuse_list() (
    exec 9<>"/dev/tcp/127.0.0.1/$((base+21))" || exit 1
    printf 'AUTH %s en\nCONNECT r %s\n' "$(cat "$T/x/ctl.token")" "$1" >&9
    IFS= read -r -t 5 answer <&9 && [ "$answer" = OK ] || exit 1
    printf '%s\n' "$2" >&9
    IFS= read -r -t 5 answer <&9 && [[ $answer == 'ERR '* ]]
)
check "Legacy file access cannot enumerate" refuse_list file LIST
check "A listing never accepts a path" refuse_list "file:$rd" 'LIST subdir'
check "Negative cursors are rejected" refuse_list "file:$rd" 'LIST -1'
check "Overflow cursors are rejected" refuse_list "file:$rd" 'LIST 18446744073709551616'
mkdir "$box/pages"
ln -s "$T/data" "$box/external"
mkfifo "$box/pipe"
printf abc >"$box/.hidden"
printf abc >"$box/path.custhub-part"
printf abc >"$box/"$'bad\nname'
printf abc >"$box/"'bad\name'
printf abc >"$box/a:drive"
# Some filesystems, including APFS, do not permit invalid UTF-8 names.
(printf abc >"$box/"$'bad\xff') 2>/dev/null || true
shown=$'report "A" \xe4\xb8\xad.txt'
printf abc >"$box/$shown"
ln -s "$box/$shown" "$box/internal"
check "Only safe regular files in this directory appear" machine 0 ok $'"files":[{"name":"report \\"A\\" \xe4\xb8\xad.txt","bytes":3}],"next":null' files "$T/y" r "$rw"
check "Selected file works with GET" "$M" pull --grant "$rd" "$T/x" "$T/selected" r "$shown"
check "Selected file contents match" cmp "$T/data" "$T/selected"
page_grant=$(box="$box/pages" issue x 7 read)
all_pages() {
    local j name page cursor=0 next count=0
    for j in $(seq 1 700); do
        printf -v name 'row-%0190d' "$j"
        : >"$box/pages/$name"
        echo "$name"
    done >"$T/expected"
    : >"$T/listed"
    while :; do
        page=$("$M" files "$T/x" r "$page_grant" "$cursor") || return 1
        [[ $page == '{"files":['* && $page == *'],"next":'*'}' ]] || return 1
        [ "$page" = "$("$M" files "$T/x" r "$page_grant" "$cursor")" ] || return 1
        count=$((count+1))
        echo "$page" | grep -o 'row-[0-9]*' >>"$T/listed" || return 1
        next=${page##*'"next":'}; next=${next%'}'}
        if [ "$next" = null ]; then break; fi
        [ "$next" -gt "$cursor" ] && [ "$next" -eq "$(wc -l <"$T/listed")" ] && [ "$next" -le 700 ] || return 1
        cursor=$next
    done
    [ "$count" -gt 1 ] && sort "$T/listed" | cmp "$T/expected" -
}
check "Paginated replies are repeatable and cover all 700 files exactly once" all_pages
check "Listing stops at the authorized root" machine 0 ok $'"files":[{"name":"report \\"A\\" \xe4\xb8\xad.txt","bytes":3}],"next":null' files "$T/x" r "$rd"
check "Read/write caller uploads to its directory" "$M" send --grant "$rw" "$T/y" "$T/data" r a
check "Committed bytes match source" cmp "$T/data" "$box/a"
check "Another caller can read that file" "$M" pull --grant "$rd" "$T/x" "$T/copy" r a
check "Retrieved bytes match source" cmp "$T/data" "$T/copy"
check "Explicit read grant cannot use a broader file pass" rejected "$box/b" "$M" send --grant "$rd" "$T/x" "$T/other" r "$box/b"
check "Wrong caller cannot use the other grant" rejected "$box/c" "$M" send --grant "$rw" "$T/x" "$T/data" r "$box/c"
check "Unknown grant cannot fall back to an unlocked key" rejected "$box/d" "$M" send --grant "$task" "$T/y" "$T/data" r "$box/d"
check "Write-only grant cannot read" rejected "$T/denied" "$M" pull --grant "$wo" "$T/x" "$T/denied" r a
check "Write-only grant can write" "$M" send --grant "$wo" "$T/x" "$T/data" r e
check "Write-only grant cannot escape via link" rejected "$T/outside/f" "$M" send --grant "$wo" --task "$task" "$T/x" "$T/data" r link/f
check "Write-only grant cannot escape via relative path" rejected "$T/outside/g" "$M" send --grant "$wo" --task "$task" "$T/x" "$T/data" r ../outside/g
check "Legacy file service still available on a peer without grants" "$M" pull "$T/y" "$T/compat" x "$box/a"
check "Scoped operation on that peer fails closed" rejected "$T/downgraded" "$M" pull --grant "$old" "$T/y" "$T/downgraded" x "$box/a"

echo "== Scoped desktop diagnostics"
issue_info() {
    "$M" key --dir "$T/x" pass --for x --to r --svc info --grant read --hours "$2" --out "$T/x/pass.$1" 2>"$T/sign" ||
        { cat "$T/sign" >&2; return 1; }
    awk '$1=="grant"{print $2}' "$T/x/pass.$1"
}
invalid_info() {
    if "$M" key --dir "$T/x" pass --for x --svc info --out "$T/invalid" "$@"; then return 1; fi
    [ ! -e "$T/invalid" ]
}
scope_denies() {
    denied "$M" passcheck "$T/x/pass.4" "$T/master.pub" "$(cat "$T/x.pub")" "$(cat "$T/r.pub")" "grant:$1" "$(date +%s)"
}
diag_feature() { "$M" ctl "$T/x" 'FEAT r info.read' | grep -qx yes; }
diag=$(issue_info 4 1)
"$M" key --dir "$T/x" pass --to r --for x --svc info --out "$T/x/pass.5" 2>"$T/sign"
check "Read-only diagnostics require a single target" invalid_info --grant read --to all
check "Read-only diagnostics cannot be permanent" invalid_info --grant read --to r --hours 0
check "Diagnostics reject write permissions" invalid_info --grant write --to r
check "Diagnostics reject a directory" invalid_info --grant read --to r --path "$box"
check "Signed grant names its target" grep -qx 'target r' "$T/x/pass.4"
check "Desktop advertises scoped diagnostics" diag_feature
check "Diagnostic scope describes only the info service" machine 0 ok '"service":"info","action":"read"' capabilities "$T/x" r "$diag"
for service in info:ls info:log:5000: info:netcheck:json sh port:22 "file:$diag" "status:$diag" "revoke:$diag" "net:$task" "logs:$diag:extra"; do
    check "Diagnostic grant cannot request ${service%%:*} outside its scope" scope_denies "$service"
done
check "A file grant cannot request logs" denied "$M" ctl "$T/x" "CONNECT r logs:$rd"
check "A file grant cannot request diagnostics" denied "$M" ctl "$T/x" "CONNECT r net:$rd"
check "A different caller cannot query this node's diagnostics" denied "$M" ctl "$T/y" "CONNECT r net:$diag"
check "A wrong target cannot be substituted" denied "$M" ctl "$T/x" "CONNECT y logs:$diag"
check "A diagnostics grant cannot list files" machine 1 denied '"ok":false' files "$T/x" r "$diag"
scoped_net() {
    local response
    response=$("$M" ctl "$T/x" "CONNECT r net:$diag") || return 1
    echo "$response"
    [[ $response == $'OK\n{"name":"r",'* && $response == *'"tcp_in":'* && $response == *'"nat":'* &&
       $response != *'"links":'* && $response != *'"state":'* && $response == *'}' ]]
}
scoped_logs() {
    local response
    # Exercise log --json with more than one kilobyte of distinct records.
    for j in $(seq 1 30); do printf '01-02 03:04:%02d.123 [r] link up hidden-peer\n' "$j"; done >>"$T/r.log"
    printf '01-02 03:04:05.678 [r] access denied: hidden-peer asked for logs:%s: AUTH sample-secret\n' "$diag" >>"$T/r.log"
    printf '01-02 03:04:06.789 [r] unclassified: custhub-pass sample-secret\n' >>"$T/r.log"
    response=$("$M" ctl "$T/x" "CONNECT r logs:$diag") || return 1
    echo "$response"
    [[ $response == $'OK\n{"events":['* && $response == *'{"time":"01-02 03:04:05.678","type":"access.denied"}'* &&
       $response != *sample-secret* && $response != *hidden-peer* && $response != *"$diag"* && $response != *"$box"* && $response == *']}' ]]
}
legacy_info() {
    "$M" netcheck "$T/x" r --json | grep -q '"links":' &&
        "$M" log "$T/x" r --grep sample-secret | grep -q 'hidden-peer'
}
check "Network report contains only the selected node" scoped_net
check "Recent events expose types and timestamps only" scoped_logs
check "Agent retrieves a scoped network report" machine 0 ok '"op":"netcheck","ok":true' netcheck "$T/x" r --grant "$diag"
check "Agent retrieves the complete scoped event list" machine 0 ok '"op":"log","ok":true' log "$T/x" r --grant "$diag"
check "Legacy info requests still work with their own pass" legacy_info
check "Owner revokes diagnostics" "$M" key --dir "$T/x" revoke r "$diag"
for op in caps net logs; do
    check "Revoked $op request cannot use a legacy info pass" denied "$M" ctl "$T/x" "CONNECT r $op:$diag"
done

echo "== One upload, retries and receipts"
check "Drop cannot overwrite existing file" denied "$M" send --grant "$one" "$T/y" "$T/other" r a
check "Original file unchanged" cmp "$T/data" "$box/a"
check "Drop cannot fetch files" rejected "$T/no-read" "$M" pull --grant "$one" "$T/y" "$T/no-read" r a
deliver() {
    local response
    response=$("$M" send --json --grant "$one" "$T/y" "$T/data" r ./) || return 1
    echo "$response"
    [[ $response == *'"ok":true'* && $response == *'"task":"'"$one"'"'* &&
       $response == *'"bytes":3'* && $response == *'"blake2b":"'"$digest"'"'* ]]
}
receipt() {
    local response
    response=$("$M" receipt "$T/y" r "$one") || return 1
    echo "$response"
    [[ $response == *"$digest"* && $response == *"$one"* ]]
}
check "DONE covers task, size and digest" deliver
check "Drop file contents match" cmp "$box/data" "$T/data"
check "Receipt can be queried after disconnect" receipt
check "Agent reads verified task size and digest" machine 0 ok '"bytes":3,"blake2b":"'"$digest"'"' receipt "$T/y" r "$one"
check "Agent cannot reuse an occupied task" machine 1 conflict '"ok":false' send --grant "$one" "$T/y" "$T/data" r third
check "Different task cannot reuse a one-shot grant" rejected "$box/second" "$M" send --grant "$one" --task "$task" "$T/y" "$T/data" r second
check "Task cannot change its destination" rejected "$box/third" "$M" send --grant "$one" "$T/y" "$T/data" r third
check "Task cannot change content" denied "$M" send --grant "$one" "$T/y" "$T/other" r ./data
check "Read/write grant accepts a different task" "$M" send --grant "$rw" --task "$task" "$T/y" "$T/data" r fourth
check "Wrong caller cannot query another task" denied "$M" receipt "$T/x" r "$one"

echo "== Expiry, revocation and restart"
short=$(issue x 3 read 0.001)
brief=$(issue_info 6 0.001)
deadline=$(($(date +%s) + 4))
check "Short-lived grant works before its deadline" "$M" pull --grant "$short" "$T/x" "$T/timed" r a
slow=$(issue y 3 rw)
head -c 6000000 /dev/zero >"$T/big"
CUSTHUB_FILE_RETRIES=0 CUSTHUB_SEND_DELAY_MS=40 "$M" send --grant "$slow" "$T/y" "$T/big" r slow >"$T/upload" 2>&1 & sending=$!
started() { [ -s "$box"/slow.*.custhub-part ]; }
check "Slow upload is in progress" wait_for started
check "Owner revokes an active grant" "$M" key --dir "$T/x" revoke r "$slow"
if wait "$sending"; then interrupted=no; else interrupted=yes; fi
check "Interrupted upload reports failure" test "$interrupted" = yes
check "No final file left after revocation" test ! -e "$box/slow"
check "Revoked upload cannot resume" rejected "$box/slow" "$M" send --grant "$slow" "$T/y" "$T/big" r slow
check "Owner revokes the reader" "$M" key --dir "$T/x" revoke r "$rd"
check "Revoked grant cannot list files" machine 1 revoked '"retryable":false' files "$T/x" r "$rd"
check "Reader cannot use a revoked grant" rejected "$T/denied" "$M" pull --grant "$rd" "$T/x" "$T/denied" r a
check "Agent sees confirmed revocation" machine 1 revoked '"retryable":false' pull --grant "$rd" "$T/x" "$T/denied" r a
check "Writer remains authorized" "$M" pull --grant "$rw" "$T/y" "$T/still" r a
resumable=$(issue y 5 once)
CUSTHUB_FILE_RETRIES=0 CUSTHUB_SEND_DELAY_MS=40 "$M" send --grant "$resumable" "$T/y" "$T/big" r resumed >"$T/resume" 2>&1 & sending=$!
unfinished() { [ -s "$box"/resumed.*.custhub-part ]; }
pending() {
    local response rc=0
    response=$("$M" receipt "$T/y" r "$resumable") || rc=$?
    [ "$rc" = 4 ] && [ "$response" = "PENDING $resumable" ]
}
check "Second upload started" wait_for unfinished
check "Incomplete task has no success receipt" pending
check "Agent can poll a pending task" machine 4 pending '"retryable":true' receipt "$T/y" r "$resumable"
check "Concurrent task cannot take its reservation" rejected "$box/concurrent" "$M" send --grant "$resumable" --task "$task" "$T/y" "$T/data" r concurrent
kill "$rp"
wait "$rp" || true
if wait "$sending"; then interrupted=no; else interrupted=yes; fi
check "Unconfirmed write does not report success" test "$interrupted" = yes
while [ "$(date +%s)" -lt "$deadline" ]; do sleep 1; done
check "An expired grant cannot sit in the offline queue" machine 1 expired '"retryable":false' pull --wait 5 --grant "$short" "$T/x" "$T/late" r a
check "Agent can retry an offline node" machine 1 offline '"retryable":true' capabilities "$T/x" r "$wo"
check "Offline wait expires without writing" rejected "$box/timeout" "$M" send --wait 1 --grant "$wo" --task "$task" "$T/x" "$T/data" r timeout
"$M" pull --grant "$rw" --wait 30 "$T/y" "$T/wake" r a >"$T/wait" 2>&1 & waiting=$!
sleep 1
check "Offline caller waits before reading" kill -0 "$waiting"
start_receiver
wait_for online x && wait_for online y || { cat "$T"/*.log; exit 1; }
check "Waiting caller resumes after reconnection" wait "$waiting"
check "Reconnected caller receives the requested file" cmp "$T/data" "$T/wake"
resume() {
    local response
    response=$("$M" send --json --grant "$resumable" "$T/y" "$T/big" r resumed) || return 1
    echo "$response"
    echo "$response" | grep -q '"resumed_from":[1-9]' && cmp "$T/big" "$box/resumed"
}
check "Receiver restart resumes the same grant and task" resume
check "Revocation survives receiver restart" rejected "$T/denied" "$M" pull --grant "$rd" "$T/x" "$T/denied" r a
check "Receipt survives receiver restart" receipt
mv "$box/data" "$T/moved"
check "Retry after losing DONE returns the original receipt" deliver
check "No second delivery, even if the first was moved" test ! -e "$box/data"
check "Expired grant has no legacy clock allowance" rejected "$T/late" "$M" pull --grant "$short" "$T/x" "$T/late" r a
# Poll for public packages while all pass slots are occupied, including an
# expired grant. The poll must not create a pass or evict the grant.
kill "$xp"
wait "$xp" || true
start_caller 1
wait_for online x || exit 1
package_poll() { grep -q 'x asked for pkg:custhub3.release:' "$T/r.log" "$T/y.log"; }
kept_grant() { wait_for package_poll && grep -q "^grant $short " "$T/x/pass.3"; }
check "Update check leaves the expired grant in place" kept_grant
check "Agent distinguishes expiry" machine 1 expired '"retryable":false' capabilities "$T/x" r "$short"
check "Expired grant cannot list files" machine 1 expired '"retryable":false' files "$T/x" r "$short"
check "Expired diagnostics cannot fall back to legacy info" denied "$M" ctl "$T/x" "CONNECT r net:$brief"
check "Expired log access cannot fall back to legacy info" denied "$M" ctl "$T/x" "CONNECT r logs:$brief"
check "Agent never mistakes missing proof of delivery for success" machine 1 unknown '"ok":false' receipt "$T/y" r "$rw" 22222222222222222222222222222222
check "Additional grants do not change the existing legacy command" "$M" pull "$T/x" "$T/legacy" r "$box/a"
echo "== result: passed $pass, failed $fail"
if [ "$fail" -gt 0 ]; then tail -n 12 "$T"/*.log; exit 1; fi
