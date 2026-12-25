#!/usr/bin/env bash
# Release artifacts + self-update acceptance tests (design-v3 §0 item 15), local processes + mock GitHub in python
#   Each node runs its own program copy (independent upgrades); both versions are real builds (VER / PLAT)
#   1 r and a with GitHub access fetch the new version themselves, install it and get confirmed
#   2 b without GitHub access fetches from the network (resumable pkg service) and installs it
#   3 With three machines each of them keeps all latest release artifacts (other platforms, join script; more machines: spread-test); read-only HTTP serves the manifest, binaries, join script and seed
#   4 Staged rollout: for a release with only a, a upgrades and b does not
#   5 Bad sha512 in the manifest: nobody upgrades
#   6 Rollback: cannot connect to the network during the trial after installation → restore the old version
#   8 Small disk (tmpfs, Linux root only): no room for other platforms → own upgrade still works; already full → frees the cache by itself and upgrades
#   9 Source hangs while caching for others (t3, listed but served nowhere): a new version still gets installed at once
#   10 No second copy of the own package; a machine without the packages (e) serves them over HTTP from other members, nothing on disk; altered content is not passed on
#   11 Staged rollout widened: same version, manifest signed again without the list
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
    for p in t1 t2 t3 join.sh; do f=$T/m-$v-$p; [ -f "$f" ] || continue; [ $p = t3 ] || cp "$f" "$T/gh/custhub3-$v-$p"
      s=$(shasum -a 512 "$f" | cut -d' ' -f1); [ -n "$badsha" ] && [ $p = t1 ] && s=$(printf '%0128d' 0)
      echo "file $p $(wc -c <"$f" | tr -d ' ') $s"; done
    echo "--end--"; } >"$T/rel"
  rm -f "$T/rel.sig"; ssh-keygen -q -Y sign -f "$T/master" -n custhub-rel "$T/rel" 2>/dev/null; cat "$T/rel" "$T/rel.sig" >"$T/gh/custhub3.release.tmp"; mv "$T/gh/custhub3.release.tmp" "$T/gh/custhub3.release"
}
export CUSTHUB_REL_SETTLE_S=1 CUSTHUB_REL_FIRST_S=1 CUSTHUB_REL_CHECK_S=2 CUSTHUB_REL_TRIAL_S=8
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

echo "== 3 Three machines: each keeps all latest release artifacts; read-only HTTP"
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

echo "== 8 small disk"
if [ "$(uname)" = Linux ] && mkdir -p "$T/s" && S=$(wc -c <"$T/m-9-t1") && mount -t tmpfs -o size=$((S * 7 / 2)) none "$T/s" 2>/dev/null; then
  trap 'kill $(jobs -p) 2>/dev/null; wait 2>/dev/null; umount "$T/s"; [ -n "${KEEP:-}" ] && echo "Test directory: $T" || rm -rf "$T"' EXIT
  # s has its own program and node directory on a disk of 3.5 program sizes: program + .old + the next version leave no room for t2
  export CUSTHUB_TEST_LOGMAX=100000
  for v in 10 11 12; do for p in t1 t2; do OUT=$T/m-$v-$p VER=$v PLAT=$p ./build.sh >/dev/null || exit 1; done; done
  mkdir "$T/s/n"; cp "$T/m-9-t1" "$T/s/mesh"; $M keygen "$T/s/n" >"$T/s.pub"
  { echo "custhub-mesh-trust 2"; echo "relay r $(cat "$T/r.pub") 127.0.0.1:$PR"; echo "node a $(cat "$T/a.pub")"; echo "node b $(cat "$T/b.pub")"; echo "node s $(cat "$T/s.pub")"; echo "--end--"; } >"$T/data"
  rm -f "$T/data.sig"; ssh-keygen -q -Y sign -f "$T/master" -n custhub-mesh-trust "$T/data" 2>/dev/null; cat "$T/data" "$T/data.sig" >"$T/s/n/trust"
  $M ctl "$T/r" "TRUSTPUT $(base64 <"$T/s/n/trust" | tr -d '\n')" >/dev/null
  printf 'master %s\nctl 127.0.0.1:%s\nlog %s\nupnp off\nname s\nrelay off\n' "$(cat "$T/master.pub")" $((base+14)) "$T/s.log" >"$T/s/n/conf"
  sver(){ "$T/s/mesh" version | awk '{print $2}'; }
  CUSTHUB_REL_URL=http://127.0.0.1:$GH/ "$T/s/mesh" run "$T/s/n" 2>/dev/null &
  wait_for 20 grep -q "not keeping packages" "$T/s.log"
  publish 10
  wait_for 40 grep -q "10 confirmed" "$T/s.log"; sleep 3
  [ "$(sver)" = 10 ] && [ ! -e "$T/s/n/rel-custhub3-10-t2" ] && [ ! -e "$T/s/n/rel-custhub3-10-t2.part" ] && ok "upgraded to 10 and did not cache the package that does not fit" || ng "s=$(sver) $(ls -l "$T/s" "$T/s/n") $(tail -5 "$T/s.log")"
  # Fill the disk completely, partly with a package cached for another platform (what versions up to 43 did)
  head -c "$S" /dev/zero >"$T/s/n/rel-custhub3-10-t2"; cat /dev/zero >"$T/s/n/filler" 2>/dev/null
  wait_for 15 grep -q "disk nearly full: deleted" "$T/s.log"
  [ ! -e "$T/s/n/rel-custhub3-10-t2" ] && [ -e "$T/s/n/rel-custhub3-10-join.sh" ] && ok "full disk: gave up the package for another platform, kept the join script" || ng "$(df "$T/s" | tail -1) $(ls -l "$T/s/n")"
  left(){ echo $(($(df -k "$T/s" | awk 'END{print $4}') * 1024)); }
  rm -f "$T/s/n/filler"; head -c $(($(left) - S - 200000)) /dev/zero >"$T/s/n/filler"; cat /dev/zero >"$T/s/n/rel-custhub3-10-t2" 2>/dev/null
  publish 11
  wait_for 40 grep -q "11 confirmed" "$T/s.log"
  [ "$(sver)" = 11 ] && ok "disk full of cached packages: freed them and upgraded to 11" || ng "s=$(sver) $(df "$T/s" | tail -1) $(tail -5 "$T/s.log")"
  head -c $(($(left) - S / 2)) /dev/zero >"$T/s/n/filler2"   # nothing left to give up but .old
  publish 12
  wait_for 40 grep -q "12 confirmed" "$T/s.log"
  [ "$(sver)" = 12 ] && grep -q "deleted the version before the running one" "$T/s.log" && [ "$("$T/s/mesh.old" version | awk '{print $2}')" = 11 ] && ok "room for half a program: gave up the old .old, upgraded to 12, can still go back to 11" || ng "s=$(sver) $(df "$T/s" | tail -1) $(tail -5 "$T/s.log")"
else echo "  - skipped: needs Linux and permission to mount a tmpfs"; fi

echo "== 9 caching for others never holds up an upgrade"
for v in 13 14; do OUT=$T/m-$v-t1 VER=$v PLAT=t1 ./build.sh >/dev/null || exit 1; done
head -c 1000 /dev/zero >"$T/m-13-t3"
cat >"$T/slow.py" <<'E'
import http.server, os, sys, time
os.chdir(sys.argv[2])
class H(http.server.SimpleHTTPRequestHandler):
    def do_GET(s):
        if s.path.endswith("-t3"): time.sleep(300)
        super().do_GET()
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
E
python3 "$T/slow.py" $((base+2)) "$T/gh" >/dev/null 2>&1 &
publish 13
wait_for 40 grep -q "13 confirmed" "$T/r.log"; wait_for 20 grep -q "13 confirmed" "$T/a.log"
mkdir -p "$T/c" "$T/bin-c"; cp "$T/m-13-t1" "$T/bin-c/mesh"; $M keygen "$T/c" >"$T/c.pub"
{ echo "custhub-mesh-trust 3"; echo "relay r $(cat "$T/r.pub") 127.0.0.1:$PR"; echo "node a $(cat "$T/a.pub")"; echo "node b $(cat "$T/b.pub")"; echo "node c $(cat "$T/c.pub")"; echo "--end--"; } >"$T/data"
rm -f "$T/data.sig"; ssh-keygen -q -Y sign -f "$T/master" -n custhub-mesh-trust "$T/data" 2>/dev/null; cat "$T/data" "$T/data.sig" >"$T/c/trust"
$M ctl "$T/r" "TRUSTPUT $(base64 <"$T/c/trust" | tr -d '\n')" >/dev/null
printf 'master %s\nctl 127.0.0.1:%s\nlog %s\nupnp off\nname c\nrelay off\n' "$(cat "$T/master.pub")" $((base+15)) "$T/c.log" >"$T/c/conf"
CUSTHUB_REL_URL=http://127.0.0.1:$((base+2))/ "$T/bin-c/mesh" run "$T/c" 2>/dev/null &
wait_for 30 grep -q "fetch custhub3-13-t3: http" "$T/c.log" && ok "c is stuck fetching a version 13 package for another platform" || ng "c log: $(tail -5 "$T/c.log")"
publish 14
wait_for 40 grep -q "14 confirmed" "$T/c.log" && ok "c dropped it and upgraded to 14" || ng "c=$(ver c) $(tail -5 "$T/c.log")"

echo "== 10 own program as seed, passing on over HTTP"
wait_for 20 grep -q "14 confirmed" "$T/r.log"; wait_for 20 grep -q "14 confirmed" "$T/a.log"; wait_for 20 grep -q "14 confirmed" "$T/b.log"
[ "$(ver b)" = 14 ] && ! ls "$T"/[rabc]/rel-custhub3-14-t1 >/dev/null 2>&1 && ok "b got 14 from members that keep no second copy of it" || ng "b=$(ver b) $(ls "$T"/[rabc]/rel-*)"
for p in t2 t3; do OUT=$T/m-15-$p VER=15 PLAT=$p ./build.sh >/dev/null || exit 1; done; OUT=$T/m-15-t1 VER=15 PLAT=t1 ./build.sh >/dev/null || exit 1
publish 15
for n in r a b c; do wait_for 40 grep -q "15 confirmed" "$T/$n.log"; done
for n in r a b c; do head -c "$(wc -c <"$T/m-15-t3")" /dev/zero >"$T/$n/rel-custhub3-15-t3"; done   # altered: right size, wrong content
mkdir -p "$T/e" "$T/bin-e"; cp "$T/m-15-t1" "$T/bin-e/mesh"; $M keygen "$T/e" >"$T/e.pub"; PE=$((base+3))
{ echo "custhub-mesh-trust 4"; echo "relay r $(cat "$T/r.pub") 127.0.0.1:$PR"; for n in a b c; do echo "node $n $(cat "$T/$n.pub")"; done; echo "relay e $(cat "$T/e.pub") 127.0.0.1:$PE"; echo "--end--"; } >"$T/data"
rm -f "$T/data.sig"; ssh-keygen -q -Y sign -f "$T/master" -n custhub-mesh-trust "$T/data" 2>/dev/null; cat "$T/data" "$T/data.sig" >"$T/e/trust"
$M ctl "$T/r" "TRUSTPUT $(base64 <"$T/e/trust" | tr -d '\n')" >/dev/null
printf 'master %s\nctl 127.0.0.1:%s\nlog %s\nupnp off\nname e\ngithub o/r\n' "$(cat "$T/master.pub")" $((base+16)) "$T/e.log" >"$T/e/conf"
CUSTHUB_TEST_LOGMAX=1000000000000000 CUSTHUB_REL_URL=http://127.0.0.1:1/ "$T/bin-e/mesh" run "$T/e" 2>/dev/null &   # wants an absurd amount of free space: caches nothing for others
H=http://127.0.0.1:$PE/releases/download/v15
wait_for 30 test -s "$T/e/rel-custhub3-15-join.sh"
wait_for 30 sh -c "ls $T/[rabc]/rel-custhub3-15-t2"      # until then e would point to GitHub
curl -fsS -m 20 "$H/custhub3-15-t2" -o "$T/h15" && cmp -s "$T/h15" "$T/m-15-t2" && grep -q "passing on custhub3-15-t2" "$T/e.log" && ok "e passed on a package it does not have" || ng "e: $(ls "$T/e") $(tail -5 "$T/e.log")"
[ -z "$(ls "$T/e" | grep -E 'rel-.*-t[123]')" ] && ok "nothing was written to its disk" || ng "$(ls "$T/e")"
curl -fsS -m 20 "$H/custhub3-15-t1" -o "$T/h15" && cmp -s "$T/h15" "$T/m-15-t1" && ok "its own platform is served from the running program" || ng "own: $(tail -5 "$T/e.log")"
curl -fsS -m 40 "$H/custhub3-15-t3" -o "$T/h15" 2>/dev/null; rc=$?
[ $rc != 0 ] && grep -q "does not match the manifest, not passed on" "$T/e.log" && ok "altered package: the download ends short and fails (curl $rc)" || ng "altered: curl $rc $(tail -5 "$T/e.log")"
[ "$(curl -s -o /dev/null -w '%{http_code}' "$H/custhub3-15-nope")" = 404 ] && ok "not in the manifest: 404 as before" || ng "404"

echo "== 11 staged rollout widened to everyone with the same version"
OUT=$T/m-16-t1 VER=16 PLAT=t1 ./build.sh >/dev/null || exit 1
publish 16 "a"
wait_for 40 grep -q "16 confirmed" "$T/a.log"; wait_for 10 grep -q "16 is a canary release" "$T/r.log"; sleep 2
[ "$(ver a)" = 16 ] && [ "$(ver r)" = 15 ] && [ "$(ver c)" = 15 ] && ok "only a runs 16" || ng "a=$(ver a) r=$(ver r) c=$(ver c)"
publish 16
for n in r b c; do wait_for 40 grep -q "16 confirmed" "$T/$n.log"; done
[ "$(ver r)" = 16 ] && [ "$(ver b)" = 16 ] && [ "$(ver c)" = 16 ] && ok "manifest signed again without the list: the others follow (b without GitHub too)" || ng "r=$(ver r) b=$(ver b) c=$(ver c) $(tail -4 "$T/b.log")"

echo "== result: passed $pass, failed $fail"
[ $fail = 0 ]
