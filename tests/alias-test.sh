#!/usr/bin/env bash
# Aliases(alias.c): local only, accepted wherever machine names are used, no guessing for shared aliases, added by whom(human / AI), survive restarts
#   Member list: r(reachable, all aliases set on r) x(online) y(listed, not running)
set -u                                                  # no pipefail: "x | grep -q" would fail at random when grep leaves first
cd "$(dirname "$0")/.."
./build.sh >/dev/null || exit 1
M=$PWD/mesh
T=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; wait 2>/dev/null; [ -n "${KEEP:-}" ] && echo "Test directory: $T" || rm -rf "$T"' EXIT
pass=0; fail=0
ok(){ if eval "$2"; then pass=$((pass+1)); echo "  ✔ $1"; else fail=$((fail+1)); echo "  ✘ $1"; fi; }
wait_for(){ local s=$1; shift; for _ in $(seq $((s*4))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done; return 1; }
base=${PORT_BASE:-$((20000 + RANDOM % 20000))}; PR=$base
export CUSTHUB_MESH_OBS_S=3600 CUSTHUB_IP6=
unset CUSTHUB_BY CLAUDECODE

ssh-keygen -q -t ed25519 -N '' -C master -f "$T/master"
for n in r x y; do mkdir -p "$T/$n"; $M keygen "$T/$n" >"$T/$n.pub"; done
{ echo "custhub-mesh-trust 1"; echo "relay r $(cat "$T/r.pub") 127.0.0.1:$PR"; echo "node x $(cat "$T/x.pub")"; echo "node y $(cat "$T/y.pub")"; echo "--end--"; } >"$T/d"
ssh-keygen -q -Y sign -f "$T/master" -n custhub-mesh-trust "$T/d"; cat "$T/d" "$T/d.sig" >"$T/t1"
i=0; for n in r x; do i=$((i+1))
  printf 'master %s\nctl 127.0.0.1:%s\nlog %s\nupnp off\n' "$(cat "$T/master.pub")" $((base+20+i)) "$T/$n.log" >"$T/$n/conf"
  cp "$T/t1" "$T/$n/trust"
done
echo "listen 127.0.0.1:$PR" >>"$T/r/conf"; echo "relay off" >>"$T/x/conf"
$M run "$T/r" & RP=$!
$M run "$T/x" &
wait_for 20 sh -c "$M ls $T/r | sed -n '/^Link/,/^Position/p' | grep -q '^  x '"
R="$T/r"

echo "== 1 Add aliases, list them, show who added them"
ok "Show how to add aliases when none exist" 'grep -q "No aliases yet" <<<"$($M alias $R)"'
o=$($M alias $R x 公司电脑 盒子 2>&1)
ok "Human-added aliases(two at once)" 'grep -q "x aliases: 公司电脑, 盒子" <<<"$o"'
o=$(CUSTHUB_BY=ai $M alias $R r 日本机 2>&1)
ok "CUSTHUB_BY=ai: record as added by AI" 'grep -q "\"alias\":\"日本机\",\"by\":\"ai\"" <<<"$($M alias $R --json)"'
o=$(CLAUDECODE=1 $M alias $R x 办公室 2>&1)
ok "AI agent environment(CLAUDECODE) also counts as AI" 'grep -q "\"alias\":\"办公室\",\"by\":\"ai\"" <<<"$($M alias $R --json)"'
ok "Record human-added aliases as human" 'grep -q "\"alias\":\"公司电脑\",\"by\":\"human\"" <<<"$($M alias $R --json)"'
ok "Human-readable list: name + aliases + who added them" 'grep -E "^  x .*公司电脑 \(added by human [0-9-]+\).*办公室 \(added by AI" <<<"$($M alias $R)" >/dev/null'
o=$($M alias $R x 公司电脑 2>&1)
ok "Duplicate alias reports no change without error" 'grep -q "aliases unchanged" <<<"$o"'

echo "== 2 Accept aliases wherever machine names are used"
ok "wait(CHECK)" '$M wait $R 公司电脑 online --timeout 3'
ok "ping" 'grep -q "\"links\"" <<<"$($M ping $R 公司电脑 --json)"'
o=$($M forward $R ip 公司电脑 2>&1)
ok "forward ip lists only that machine" 'grep -q "^  x " <<<"$o" && ! grep -q "^  r " <<<"$o"'
o=$($M forward $R 18080 公司电脑 8080 2>&1)
ok "forward uses an alias, conf stores the name" 'grep -q "^forward @:18080 x " $R/conf'
o=$($M forward $R del 公司电脑 2>&1)
ok "forward del by alias" 'grep -q "Removed" <<<"$o" && ! grep -q "^forward " $R/conf'
o=$($M connect $R 公司电脑 1 2>&1 </dev/null)
ok "Identify the machine before acting(公司电脑 = x)" 'grep -q "(公司电脑 = x)" <<<"$o"'
ok "exec targets accept aliases" 'grep -qx "x r" <<<"$($M ctl $R "TARGETS 公司电脑,日本机")"'
ok "inventory --json includes aliases" 'grep -q "\"aliases\":\[\"公司电脑\",\"盒子\",\"办公室\"\]" <<<"$($M inventory $R --json)"'
ok "inventory text output includes aliases" 'grep -E "^x .*alias 公司电脑, 盒子, 办公室" <<<"$($M inventory $R)" >/dev/null'
o=$($M ls $R); ok "ls has an aliases section" 'grep -A3 "^Aliases (local only)" <<<"$o" | grep -q "^  x .*公司电脑"'
ok "x has no aliases on its side (local only)" '! grep -q "Aliases" <<<"$($M ls $T/x)"'

echo "== 3 Do not guess when multiple machines share an alias"
o=$($M alias $R y 盒子 2>&1)
ok "warn on duplicate alias" 'grep -q "Note: 盒子 is also an alias of x" <<<"$o"'
o=$($M wait $R 盒子 online --timeout 1 2>&1)
ok "list matching machines when used" 'grep -q "alias 盒子 .*x.*y.*machine name" <<<"$o"'
o=$($M ctl $R "TARGETS 盒子" 2>&1)
ok "exec does not guess either" 'grep -q "x.*y" <<<"$o"'
o=$($M ping $R 没这个 2>&1)
ok "unknown: neither a member nor an alias" 'grep -q "没这个 is not a member (nor an alias" <<<"$o"'

echo "== 4 Invalid aliases"
ok "digits only" '! $M alias $R x 8080 2>/dev/null'
ok "looks like an IP" '! $M alias $R x 10.0.0.1 2>/dev/null'
o=$($M alias $R x r 2>&1); ok "conflicts with a member name" 'grep -q "the name of a member" <<<"$o"'
ok "contains a colon" '! $M alias $R x a:b 2>/dev/null'
ok "reserved word" '! $M alias $R x ls 2>/dev/null'
o=$($M alias $R 没这台 外号 2>&1); ok "machine does not exist" 'grep -q "没这台 is not a member" <<<"$o"'
$M alias $R x 好的 8080 2>/dev/null; ok "one invalid alias prevents all changes" '! grep -q "好的" <<<"$($M alias $R)"'
o=$($M alias $R x a1 a2 a3 a4 a5 a6 2>&1); ok "at most 8 aliases per machine" 'grep -q "at most 8 aliases" <<<"$o" && ! grep -q a1 <<<"$($M alias $R)"'
ok "errors go to stderr, exit code 1" '! $M alias $R x 8080 2>/dev/null >"$T/so" && [ ! -s "$T/so" ]'

echo "== 5 UI set, deletion, persistence across restarts"
o=$($M ctl $R "ALIAS set human x 甲 公司电脑" 2>&1)
ok "set: replace all aliases with these" 'grep -q "x aliases: 公司电脑, 甲" <<<"$o" && ! grep -q "办公室" <<<"$($M alias $R)"'
ok "set preserves who added retained aliases" 'grep -q "\"alias\":\"公司电脑\",\"by\":\"human\"" <<<"$($M alias $R --json)"'
o=$($M alias $R del 盒子 2>&1)
ok "del alias: remove from all machines (only y remains, delete 1)" 'grep -q "removed 1" <<<"$o"'
o=$($M alias $R del x 甲 2>&1)
ok "del machine alias" 'grep -q "removed 1" <<<"$o" && ! grep -q "甲" <<<"$($M alias $R)"'
ok "del reports an error for a nonexistent alias" '! $M alias $R del 没有的 2>/dev/null'
ok "stored in the node directory aliases file, not in conf" 'grep -q " 公司电脑 human " $R/aliases && ! grep -q 公司电脑 $R/conf'
kill $RP; wait $RP 2>/dev/null
$M run "$T/r" & RP=$!
wait_for 10 $M alias $R
ok "alias persists and is recognized after restart" 'wait_for 10 $M wait $R 公司电脑 online --timeout 3'
ok "alias change logged" 'grep -q "alias: x is now" $T/r.log'

echo "== result: passed $pass, failed $fail"
[ $fail = 0 ]
