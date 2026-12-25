#!/usr/bin/env bash
# Packages spread over the network (docs/design-release.md 3.2 - 3.4), local processes + mock GitHub in python
#   Six machines n1..n6 run version 2 on platform t1; o joins later. Packages: t1 (they run it), p1..p6 (nobody runs them), src
#   1 Every package nobody runs is kept exactly 3 times, the one they run not at all; join scripts everywhere
#   2 Every machine serves every package over HTTP, whether it has it or not; without any copy left it points to GitHub
#   3 A machine that keeps something disappears: the next in line takes over
#   4 A new version: everybody upgrades without GitHub except one, old packages gone, again 3 copies
#   5 OLD=<directory with t1 p1 p2 p3: programs of version 44 or older, built with VER=1 PLAT=name>: a machine that asks at random and expects everybody to have everything still upgrades
set -u
cd "$(dirname "$0")/.."
T=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; wait 2>/dev/null; [ -n "${KEEP:-}" ] && echo "Test directory: $T" || rm -rf "$T"' EXIT
pass=0; fail=0
ok(){ echo "  ✔ $*"; pass=$((pass+1)); }
ng(){ echo "  ✘ $*"; fail=$((fail+1)); }
wait_for(){ local s=$1; shift; for _ in $(seq $((s*4))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done; return 1; }
base=${PORT_BASE:-$((20000 + RANDOM % 20000))}; GH=$base; N="1 2 3 4 5 6"; COLD="p1 p2 p3 p4 p5 p6 src.tar.gz"
mkdir -p "$T/gh"
for v in 2 3; do OUT=$T/m-$v VER=$v PLAT=t1 ./build.sh >/dev/null || exit 1; done
(cd "$T/gh" && exec python3 -m http.server "$GH" --bind 127.0.0.1) >/dev/null 2>&1 &
ssh-keygen -q -t ed25519 -N '' -C master -f "$T/master"
sign(){ rm -f "$1.sig"; ssh-keygen -q -Y sign -f "$T/master" -n "$2" "$1" 2>/dev/null; cat "$1" "$1.sig"; }
publish(){ local v=$1 p f
  cp "$T/m-$v" "$T/gh/custhub3-$v-t1"; printf 'BASE=${CUSTHUB_BASE:-https://github.com/o/r/releases}\n' >"$T/gh/custhub3-$v-join.sh"
  for p in $COLD; do head -c 200000 /dev/urandom >"$T/gh/custhub3-$v-$p"; done
  { echo "custhub-rel v1"; echo "version $v"; echo "signed $(date +%s)"
    for p in t1 join.sh $COLD; do f=$T/gh/custhub3-$v-$p; echo "file $p $(wc -c <"$f" | tr -d ' ') $(shasum -a 512 "$f" | cut -d' ' -f1)"; done; echo "--end--"; } >"$T/rel"
  sign "$T/rel" custhub-rel >"$T/gh/r.tmp"; mv "$T/gh/r.tmp" "$T/gh/custhub3.release"; }
for n in $N o; do mkdir -p "$T/$n/n"; "$T/m-2" keygen "$T/$n/n" >"$T/$n/pub"; cp "$T/m-2" "$T/$n/mesh"; done
{ echo "custhub-mesh-trust 1"; for n in $N; do echo "relay n$n $(cat "$T/$n/pub") 127.0.0.1:$((base+n))"; done; echo "node o $(cat "$T/o/pub")"; echo "--end--"; } >"$T/data"
sign "$T/data" custhub-mesh-trust >"$T/trust"
i=0; for n in $N o; do i=$((i+1)); cp "$T/trust" "$T/$n/n/trust"
  printf 'master %s\nctl 127.0.0.1:%s\nlog %s\nupnp off\nname %s\n' "$(cat "$T/master.pub")" $((base+10+i)) "$T/$n/log" "$([ $n = o ] && echo o || echo n$n)" >"$T/$n/n/conf"; done
echo "github o/r" | tee -a "$T"/[1-6]/n/conf >/dev/null; echo "relay off" >>"$T/o/n/conf"
export CUSTHUB_REL_FIRST_S=2 CUSTHUB_REL_CHECK_S=2 CUSTHUB_REL_TRIAL_S=20 CUSTHUB_REL_SETTLE_S=6 CUSTHUB_REL_GONE_S=26
start(){ CUSTHUB_REL_URL=${2:-http://127.0.0.1:$GH/} "$T/$1/mesh" run "$T/$1/n" 2>/dev/null & eval "P$1=$!"; }
copies(){ ls "$T"/[1-6]/n/"rel-custhub3-$1-$2" 2>/dev/null | wc -l | tr -d ' '; }
all3(){ local p; for p in $COLD; do [ "$(copies $1 $p)" -ge 3 ] || return 1; done; }
table(){ local p; for p in $COLD t1 join.sh; do printf '%s=%s ' $p "$(copies $1 $p)"; done; }

echo "== 1 three copies"
publish 2; for n in $N; do start $n; done
wait_for 60 all3 2; sleep 5
bad=0; for p in $COLD; do [ "$(copies 2 $p)" = 3 ] || bad=1; done
[ $bad = 0 ] && ok "7 packages nobody runs: exactly 3 copies each" || ng "$(table 2)"
[ "$(copies 2 t1)" = 0 ] && [ "$(copies 2 join.sh)" = 6 ] && ok "the package they run: no second copy; join script: everywhere" || ng "$(table 2)"
echo "    per machine: $(for n in $N; do ls "$T/$n/n" | grep -c 'rel-.*-[ps][1-6r]' | tr '\n' ' '; done)"

[ $fail = 0 ] || { ls -l "$T/gh" "$T/1/n"; tail -n 8 "$T/1/log"; curl -sS -m 5 -o /dev/null -w "gh %{http_code}\n" "http://127.0.0.1:$GH/custhub3.release"; ps ax | grep -E "http.server|mesh run" | head -20; exit 1; }
echo "== 2 any machine serves everything"
bad=; for n in $N; do for p in t1 $COLD; do curl -fsS -m 20 "http://127.0.0.1:$((base+n))/releases/download/v2/custhub3-2-$p" -o "$T/h" 2>/dev/null && cmp -s "$T/h" "$T/gh/custhub3-2-$p" || bad="$bad n$n:$p"; done; done
[ -z "$bad" ] && ok "6 machines x 8 packages over HTTP, all identical" || ng "$bad"
[ "$(copies 2 p1)" = 3 ] && ok "serving left no copies behind" || ng "$(table 2)"

echo "== 3 a keeper disappears"
for n in 6 5 4 3 2 1; do [ -e "$T/$n/n/rel-custhub3-2-p1" ] && gone=$n; done
eval "kill \$P$gone"; had=$(ls "$T/$gone/n" | grep -c 'rel-.*-[ps]'); rm -f "$T/$gone"/n/rel-custhub3-*
sleep 8; [ "$(copies 2 p1)" = 2 ] && ok "n$gone (kept $had) off for 8 s: nothing moves yet" || ng "$(table 2)"
wait_for 50 all3 2; [ "$(copies 2 p1)" = 3 ] && all3 2 && ok "off for longer: back to 3 copies each" || ng "$(table 2)"

echo "== 4 new version, one machine with GitHub access"
start $gone; sleep 3
for n in $N; do eval "kill \$P$n"; done; sleep 1; for n in $N; do [ $n = 1 ] && start 1 || start $n http://127.0.0.1:1/; done
up3(){ local n; for n in $N; do grep -q "3 confirmed" "$T/$n/log" || return 1; done; }
wait_for 20 grep -q "link up" "$T/6/log"; publish 3
wait_for 60 up3 && ok "all six upgraded" || ng "$(for n in $N; do echo "$n: $(tail -2 "$T/$n/log")"; done)"
wait_for 90 all3 3; sleep 3; [ "$(copies 2 p1)" = 0 ] && all3 3 && ok "version 2 gone, version 3 kept: $(table 3)" || ng "2: $(table 2) 3: $(table 3)"

! grep -h "checksum mismatch" "$T"/[1-6]/log | grep -q . && ok "a member that has nothing to send is not taken for a bad package" || ng "$(grep -h "checksum mismatch" "$T"/[1-6]/log | head -3)"

echo "== 5 a machine that knows nothing of this"
if [ -n "${OLD:-}" ]; then
  cp "$OLD/t1" "$T/o/mesh"; start o http://127.0.0.1:1/
  wait_for 40 grep -q "3 confirmed" "$T/o/log" && ok "old program upgraded to 3 from the network" || ng "$(tail -5 "$T/o/log")"
  kill $Po; sleep 1
  for p in p1 p2 p3; do                                  # Platforms kept by three machines only (random content: it arrives intact, then does not run)
    rm -f "$T/o/n"/rel* "$T/o"/mesh* "$T/o/log"; cp "$OLD/$p" "$T/o/mesh"; start o http://127.0.0.1:1/
    wait_for 40 grep -q "fetched custhub3-3-$p, checksum ok" "$T/o/log" && [ "$(grep -c "fetch custhub3-3-$p: asking" "$T/o/log")" = 1 ] && ok "$p: the first machine it asked delivered" || ng "$p: $(grep custhub3-3-$p "$T/o/log" | head -5)"
    kill $Po; sleep 1
  done
  grep -q "passing on custhub3-3-p[123]" "$T"/[1-6]/log && ok "passed on by a machine without it: $(cat "$T"/[1-6]/log | grep -c "passing on custhub3-3-p[123]") times" || ng "nobody had to pass on"
else echo "  - skipped: set OLD"; fi

echo "== 6 no copy left: GitHub"
for n in $N; do rm -f "$T/$n/n/rel-custhub3-3-p2"; done
l=$(curl -s -m 20 -o /dev/null -w '%{http_code} %{redirect_url}' "http://127.0.0.1:$((base+1))/releases/download/v3/custhub3-3-p2")
[ "$l" = "302 http://127.0.0.1:$GH/custhub3-3-p2" ] || [ "${l%% *}" = 200 ] && ok "pointed to GitHub ($l)" || ng "$l"

echo "== result: passed $pass, failed $fail"
[ $fail = 0 ]
