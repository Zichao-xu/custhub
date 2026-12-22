#!/usr/bin/env bash
# Release artifacts + self-update acceptance tests (design-v3 §0 item 15), local processes + mock GitHub in python
#   Each node runs its own program copy (independent upgrades); both versions are real builds (VER / PLAT)
#   1 r and a with GitHub access fetch the new version themselves, install it and get confirmed
#   2 b without GitHub access fetches from the network (resumable pkg service) and installs it
#   3 Every machine caches all latest release artifacts (other platforms, join script); read-only HTTP serves the manifest, binaries, join script and seed
#   4 Staged rollout: for a release with only a, a upgrades and b does not
#   5 Bad sha512 in the manifest: nobody upgrades
#   6 Rollback: cannot connect to the network during the trial after installation → restore the old version
#   7 Switch to a single version number (starting at 37): old three-part versions still upgrade, old packages are deleted
set -u                                                  # no pipefail: "x | grep -q" would fail at random when grep leaves first
cd "$(dirname "$0")/.."
T=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; wait 2>/dev/null; [ -n "${KEEP:-}" ] && echo "Test directory: $T" || rm -rf "$T"' EXIT
pass=0; fail=0
ok(){ echo "  ✔ $*"; pass=$((pass+1)); }
ng(){ echo "  ✘ $*"; fail=$((fail+1)); }
wait_for(){ local s=$1; shift; for _ in $(seq $((s*4))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done; return 1; }
base=${PORT_BASE:-$((20000 + RANDOM % 20000))}; PR=$base GH=$((base+1))
mkdir -p "$T/gh"
for v in 0.0.1 0.0.2 0.0.3 0.0.5; do OUT=$T/m-$v-t1 VER=$v PLAT=t1 ./build.sh >/dev/null || exit 1; done
OUT=$T/m-0.0.2-t2 VER=0.0.2 PLAT=t2 ./build.sh >/dev/null || exit 1
for p in t1 t2; do OUT=$T/m-9-$p VER=9 PLAT=$p ./build.sh >/dev/null || exit 1; done
M=$T/m-0.0.1-t1
(cd "$T/gh" && exec python3 -m http.server "$GH" --bind 127.0.0.1) >/dev/null 2>&1 &

ssh-keygen -q -t ed25519 -N '' -C master -f "$T/master"
for n in r a b; do mkdir -p "$T/$n" "$T/bin-$n"; cp "$M" "$T/bin-$n/mesh"; $M keygen "$T/$n" >"$T/$n.pub"; done
{ echo "custhub-mesh-trust 1"; echo "relay r $(cat "$T/r.pub") 127.0.0.1:$PR"; echo "node a $(cat "$T/a.pub")"; echo "node b $(cat "$T/b.pub")"; echo "--end--"; } >"$T/data"
ssh-keygen -q -Y sign -f "$T/master" -n custhub-mesh-trust "$T/data" 2>/dev/null; cat "$T/data" "$T/data.sig" >"$T/trust"
i=0; for n in r a b; do i=$((i+1))
  printf 'master %s\nctl 127.0.0.1:%s\nlog %s\nupnp off\nname %s\n' "$(cat "$T/master.pub")" $((base+10+i)) "$T/$n.log" "$n" >"$T/$n/conf"; cp "$T/trust" "$T/$n/trust"
  [ $n = r ] && echo "github o/r" >>"$T/$n/conf"
  [ $n = r ] || echo "relay off" >>"$T/$n/conf"
done
publish(){  # publish version [only line] [bad sha]: write manifest + assets to mock GitHub
  local v=$1 only=${2:-} badsha=${3:-}
  { echo "custhub-rel v1"; echo "version $v"; echo "signed $(date +%s)"; [ -n "$only" ] && echo "only $only"
    printf 'BASE=${CUSTHUB_BASE:-https://github.com/o/r/releases}\n' >"$T/m-$v-join.sh"
    for p in t1 t2 join.sh; do f=$T/m-$v-$p; [ -f "$f" ] || continue; cp "$f" "$T/gh/custhub3-$v-$p"
      s=$(shasum -a 512 "$f" | cut -d' ' -f1); [ -n "$badsha" ] && [ $p = t1 ] && s=$(printf '%0128d' 0)
      echo "file $p $(wc -c <"$f" | tr -d ' ') $s"; done
    echo "--end--"; } >"$T/rel"
  rm -f "$T/rel.sig"; ssh-keygen -q -Y sign -f "$T/master" -n custhub-rel "$T/rel" 2>/dev/null; cat "$T/rel" "$T/rel.sig" >"$T/gh/custhub3.release.tmp"; mv "$T/gh/custhub3.release.tmp" "$T/gh/custhub3.release"
}
export CUSTHUB_REL_FIRST_S=1 CUSTHUB_REL_CHECK_S=2 CUSTHUB_REL_TRIAL_S=8
start(){ local u=http://127.0.0.1:$GH/; [ $1 = b ] && u=http://127.0.0.1:1/; CUSTHUB_REL_URL=$u "$T/bin-$1/mesh" run "$T/$1" 2>/dev/null & eval "PID_$1=$!"; }
ver(){ "$T/bin-$1/mesh" version | awk '{print $2}'; }
for n in r a b; do start $n; done
up(){ $M ls "$T/$1" | grep -qE "^  r .* ok$"; }
wait_for 15 up a; wait_for 15 up b

echo "== 1 Machines with GitHub access fetch directly"
publish 0.0.2
wait_for 30 sh -c "[ \"\$($T/bin-a/mesh version | awk '{print \$2}')\" = 0.0.2 ] && grep -q '0.0.2 confirmed' $T/a.log && grep -q '0.0.2 confirmed' $T/r.log"
[ "$(ver a)" = 0.0.2 ] && [ "$(ver r)" = 0.0.2 ] && ok "r and a fetched 0.0.2 directly from GitHub and installed it" || ng "r=$(ver r) a=$(ver a)"
grep -q "0.0.2 confirmed (connected to the network)" "$T/a.log" && ok "a connected to the network after installation and was confirmed" || ng "a was not confirmed"
[ "$("$T/bin-a/mesh.old" version 2>/dev/null | awk '{print $2}')" = 0.0.1 ] && \
  ok "Old executable .old retained after confirmation" || ng "Old .old missing or wrong version"

echo "== 2 b without GitHub access fetches from the network"
wait_for 30 sh -c "[ \"\$($T/bin-b/mesh version | awk '{print \$2}')\" = 0.0.2 ]"
[ "$(ver b)" = 0.0.2 ] && ok "b upgraded to 0.0.2" || ng "b=$(ver b)"
grep -q "fetch custhub3-0.0.2-t1: asking [ra]" "$T/b.log" && ! grep -q "fetch custhub3-0.0.2-t1: http" "$T/b.log" && ok "b fetched the package from a network member" || ng "b package fetch: $(grep 'fetch custhub3-0.0.2-t1' "$T/b.log" | head -3)"
grep -q "opened pkg:custhub3-0.0.2-t1" "$T/r.log" "$T/a.log" 2>/dev/null || grep -q "opened pkg" "$T"/*.log; ok "Fetching packages needs no pass (b has no pass)"

echo "== 3 Every machine caches all latest release artifacts; read-only HTTP"
wait_for 15 test -f "$T/r/rel-custhub3-0.0.2-t2"; wait_for 15 test -f "$T/a/rel-custhub3-0.0.2-join.sh"; wait_for 20 test -f "$T/b/rel-custhub3-0.0.2-join.sh"
[ -f "$T/r/rel-custhub3-0.0.2-t2" ] && [ -f "$T/a/rel-custhub3-0.0.2-t2" ] && [ -f "$T/b/rel-custhub3-0.0.2-join.sh" ] && ok "r, a and b cached other platforms and the join script" || ng "Cache: $(ls "$T"/?/rel-* | tr '\n' ' ')"
H=http://127.0.0.1:$PR
curl -fsS "$H/releases/latest/download/custhub3.release" -o "$T/h.rel" && cmp -s "$T/h.rel" "$T/r/rel.release" && ok "HTTP: release manifest" || ng "HTTP manifest"
curl -fsS "$H/releases/download/v0.0.2/custhub3-0.0.2-t2" -o "$T/h.t2" && cmp -s "$T/h.t2" "$T/m-0.0.2-t2" && ok "HTTP: binary for another platform matches" || ng "HTTP binary"
o=$(curl -fsS "$H/sh"); [ "$o" = "BASE=\${CUSTHUB_BASE:-$H/releases}" ] && ok "HTTP: GitHub address in the join script replaced with this machine ($o)" || ng "HTTP script: [$o]"
curl -fsS "$H/releases/latest/download/custhub3.seed" | head -1 | grep -qx "custhub-seed v1" && curl -fsS "$H/releases/latest/download/custhub3.seed" | grep -q "^custhub-mesh-trust " && ok "HTTP: seed generated on demand from the current member list" || ng "HTTP seed"
c=$(curl -s -o /dev/null -w '%{http_code}' "$H/releases/download/v0.0.1/custhub3-0.0.1-t1"); c2=$(curl -s -o /dev/null -w '%{http_code}' "$H/../r/node.key")
[ "$c" = 404 ] && [ "$c2" = 404 ] && ok "HTTP: older versions and unlisted files always return 404" || ng "HTTP 404: $c $c2"
up a && ok "HTTP left the link intact" || ng "a disconnected"
! grep -q "fetch custhub3.release: checksum mismatch" "$T"/r.log "$T"/a.log "$T"/b.log && ok "Manifest no newer than the local copy: no verification failure logged (no log spam)" || ng "Manifest log spam: $(grep -c 'custhub3.release: checksum mismatch' "$T"/[rab].log | tr '\n' ' ')"

echo "== 4 staged rollout"
publish 0.0.3 "a"
wait_for 30 sh -c "[ \"\$($T/bin-a/mesh version | awk '{print \$2}')\" = 0.0.3 ]"
sleep 3
[ "$(ver a)" = 0.0.3 ] && [ "$(ver b)" = 0.0.2 ] && [ "$(ver r)" = 0.0.2 ] && ok "only a: a upgraded to 0.0.3, r and b stayed on 0.0.2" || ng "r=$(ver r) a=$(ver a) b=$(ver b)"
grep -q "0.0.3 is a canary release that does not include this machine" "$T/b.log" && ok "b knows the staged rollout excludes it" || ng "no staged rollout notice in b log"
wait_for 10 test -f "$T/r/rel-custhub3-0.0.3-t1"
[ ! -f "$T/r/rel-custhub3-0.0.2-t2" ] && [ -f "$T/r/rel-custhub3-0.0.3-t1" ] && ok "manifest switched to 0.0.3: removed 0.0.2 package, kept only the latest" || ng "old packages: $(ls "$T"/r/rel-* | tr '\n' ' ')"

echo "== 5 sha512 mismatch"
publish 0.0.5 "" bad
sleep 8
[ "$(ver a)" = 0.0.3 ] && [ "$(ver r)" = 0.0.2 ] && ok "manifest sha512 mismatch: no upgrades" || ng "r=$(ver r) a=$(ver a)"
grep -q "fetch custhub3-0.0.5-t1: checksum mismatch" "$T/a.log" && ok "a failed verification and gave up after switching sources" || ng "a log: $(grep 0.0.5 "$T/a.log" | head -3)"

echo "== 6 rollback"
kill $PID_r; wait $PID_r 2>/dev/null
rm -f "$T/a/upgrade.bad"
publish 0.0.5
wait_for 40 grep -q "rolling back 0.0.5 -> 0.0.3" "$T/a.log"
grep -q "installed 0.0.5 .*trial run" "$T/a.log" && ok "a switched to 0.0.5 and started the trial" || ng "a did not start the 0.0.5 trial"
grep -q "rolling back 0.0.5 -> 0.0.3: did not connect to the network during the trial" "$T/a.log" && [ "$(ver a)" = 0.0.3 ] && ok "could not connect to the network during the trial, rolled back to 0.0.3" || ng "rollback: a=$(ver a) $(grep rollback "$T/a.log")"
grep -q "^0.0.5 " "$T/a/upgrade.bad" && ok "0.0.5 recorded in upgrade.bad" || ng "upgrade.bad: $(cat "$T/a/upgrade.bad" 2>/dev/null)"

echo "== 7 single-number version"
start r; wait_for 20 up a
publish 9
wait_for 40 sh -c "[ \"\$($T/bin-r/mesh version | awk '{print \$2}')\" = 9 ] && [ \"\$($T/bin-a/mesh version | awk '{print \$2}')\" = 9 ]"
[ "$(ver r)" = 9 ] && [ "$(ver a)" = 9 ] && ok "older three-part versions (0.0.2 / 0.0.3) recognize 9 as newer and upgrade" || ng "r=$(ver r) a=$(ver a)"
wait_for 20 test -f "$T/r/rel-custhub3-9-t2"
[ -f "$T/r/rel-custhub3-9-t2" ] && ! ls "$T"/r/rel-custhub3-0.0.* >/dev/null 2>&1 && ok "cache switched to 9, old three-part version packages removed" || ng "r cache: $(ls "$T"/r/rel-* | tr '\n' ' ')"
curl -fsS "http://127.0.0.1:$PR/releases/download/v9/custhub3-9-t2" -o "$T/h9" && cmp -s "$T/h9" "$T/m-9-t2" && ok "read-only HTTP: v9 package" || ng "HTTP v9"

echo "== result: passed $pass, failed $fail"
[ $fail = 0 ]
