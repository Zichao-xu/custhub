#!/usr/bin/env bash
# Admin acceptance tests(design-v3 §0 item 18): custhub key, test passphrase + temporary ssh-agent
#   1 Unlock: reject wrong passphrase(derived master public key mismatch); load correct key into agent with expiry, matching passkey.py
#   2 Pending(with join code) → approve by join code → node joins; ls; remove → node kicked
#   3 Sign seed, release manifest and pass with the master key in the agent, verified by ssh-keygen
#   4 Cannot sign after locking
set -u                                                  # no pipefail: "x | grep -q" would fail at random when grep leaves first
cd "$(dirname "$0")/.."
./build.sh >/dev/null || exit 1
M=$PWD/mesh
T=$(mktemp -d); trap 'kill $(jobs -p) ${SSH_AGENT_PID:-} 2>/dev/null; wait 2>/dev/null; [ -n "${KEEP:-}" ] && echo "Test directory: $T" || rm -rf "$T"' EXIT
pass=0; fail=0
ok(){ echo "  ✔ $*"; pass=$((pass+1)); }
ng(){ echo "  ✘ $*"; fail=$((fail+1)); }
wait_for(){ local s=$1; shift; for _ in $(seq $((s*4))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done; return 1; }
base=${PORT_BASE:-$((20000 + RANDOM % 20000))}; PR=$base
PH="umbra quill tundra jasper mosaic ripple falcon ember cobalt meadow lantern pivot"
eval "$(ssh-agent -s)" >/dev/null
CUSTHUB_PASSPHRASE="$PH" $M masterpub >"$T/master.pub"
K(){ $M key --dir "$T/adm" "$@"; }

for n in r adm x y z; do mkdir -p "$T/$n"; $M keygen "$T/$n" >"$T/$n.pub"; done
i=0; for n in r adm x y z; do i=$((i+1))
  printf 'master %s\nctl 127.0.0.1:%s\nlog %s/%s.log\nupnp off\nhello host-%s\n' "$(cut -d' ' -f1,2 "$T/master.pub")" $((base+10+i)) "$T" "$n" "$n" >"$T/$n/conf"
  [ $n = r ] || echo "relay off" >>"$T/$n/conf"
done

echo "== 1 Unlock"
K status >/dev/null 2>&1 && ng "Reports unlocked before unlocking" || ok "status reports locked before unlocking"
o=$(CUSTHUB_PASSPHRASE="wrong words here alpha beta gamma delta epsilon zeta" K unlock 2>&1); echo "$o" | grep -q "a different master key than the local member list uses" && ok "Wrong passphrase: derived master public key mismatch, not loaded" || ng "Wrong passphrase: $o"
CUSTHUB_PASSPHRASE="$PH" K unlock 1 >/dev/null 2>&1 && K status | grep -q "^Unlocked" && ok "Correct passphrase: loaded into ssh-agent, status unlocked" || ng "Unlock failed"
K lock >/dev/null 2>&1; o=$(CUSTHUB_PASSPHRASE="$PH" K unlock 2>&1)
echo "$o" | grep -q "Unlocked (permanent" && K status | grep -q "^Unlocked" && ok "No duration: permanent unlock(loaded into ssh-agent without expiry)" || ng "Permanent unlock: $o"
# Reference: run passkey.py if available in the private repo, otherwise use its precomputed value(same test passphrase)
REF=AAAAC3NzaC1lZDI1NTE5AAAAIGaN8mo46ha4VuLUZZB0GnCbI8wIk/98acXuXNQlBHCI
[ -f ../../passkey.py ] && REF=$(CUSTHUB_PASSPHRASE="$PH" python3 ../../passkey.py pub | cut -d' ' -f2)
ssh-add -L | grep -q "custhub-master$" && [ "$(ssh-add -L | grep custhub-master$ | cut -d' ' -f2)" = "$REF" ] && ok "Master key in agent matches the reference implementation(comment custhub-master)" || ng "agent: $(ssh-add -L)"
# Sign initial member list v1 with the master key in the agent(ssh-keygen recognizes the agent key)
{ echo "custhub-mesh-trust 1"; echo "node r $(cat "$T/r.pub") 127.0.0.1:$PR"; echo "node adm $(cat "$T/adm.pub")"; echo "--end--"; } >"$T/d1"
ssh-keygen -q -Y sign -f "$T/master.pub" -n custhub-mesh-trust "$T/d1" 2>/dev/null && cat "$T/d1" "$T/d1.sig" >"$T/t1" || ng "ssh-keygen cannot sign using the agent"
for n in r adm x y z; do cp "$T/t1" "$T/$n/trust"; done
for n in r adm x y z; do CUSTHUB_MESH_PENDING_S=2 $M run "$T/$n" 2>/dev/null & done
wait_for 15 sh -c "$M ls $T/adm | grep -qE '^  r .* reachable$'"

echo "== 2 Approve / remove"
code=$($M code "$T/x")
wait_for 15 grep -qF "$(cat "$T/x.pub")" "$T/r/pending"
o=$(K pending)
echo "$o" | grep -q "^  $code  $(cat "$T/x.pub")" && ok "pending lists x with join code $code" || ng "pending: $o"
o=$(K approve "$(echo "$code" | tr 'A-Z' 'a-z' | tr -d -)" x1 2>&1); echo "$o" | grep -q "Approved x1" && ok "Approve by join code(lowercase without hyphens accepted): $(echo "$o" | tail -1)" || ng "approve: $o"
wait_for 20 grep -q "approved" "$T/x.log"
grep -q "approved (list v2 has this machine as x1)" "$T/x.log" && ok "x received v2 and knows its name is x1" || ng "x log: $(grep 'member list' "$T/x.log" | tail -2)"
K ls | grep -q "^  x1 .*$code" && ok "ls includes x1" || ng "ls: $(K ls)"
o=$(K approve "$code" x2 2>&1); echo "$o" | grep -q "no machine with join code" && ok "Approved machines no longer appear in pending" || ng "Duplicate approval: $o"
K remove x1 >/dev/null 2>&1
wait_for 15 grep -q "member list v2 -> v3" "$T/x.log"
! K ls | grep -q "^  x1 " && ok "Remove x1: absent from member list v3" || ng "ls after removal: $(K ls)"

echo "== 2b Auto-numbering / rename"
cy=$($M code "$T/y"); cz=$($M code "$T/z")
wait_for 15 sh -c "$M key --dir $T/adm pending | grep -q $cz"
o=$(K approve "$cy" 2>&1); echo "$o" | grep -q "Approved A-1 (join code $cy, host host-y)" && ok "No name: auto-assigned A-1, host shown on approval" || ng "Auto-numbering: $o"
K ls | grep -qE "^  A-1 +$cy  - " && ok "key ls lists A-1" || ng "ls: $(K ls)"
grep -q "^node A-1 $(cat "$T/y.pub")$" <(K ls >/dev/null; $M ctl "$T/adm" TRUST) && ok "Member list line contains only name and public key, no host" || ng "Member list: $($M ctl "$T/adm" TRUST | grep A-1)"
o=$(K rename A-1 yy 2>&1); echo "$o" | grep -q "A-1 renamed to yy" && K ls | grep -qE "^  yy +$cy " && ok "rename: name changed, public key unchanged" || ng "rename: $o / $(K ls)"
wait_for 15 grep -qE "renamed: A-1 -> yy|machine as yy" "$T/y.log"
grep -qE "renamed: A-1 -> yy|machine as yy" "$T/y.log" && ok "y knows its new name is yy without restarting" || ng "y log: $(grep member\ list "$T/y.log" | tail -2)"
o=$(K approve "$cz" 2>&1); echo "$o" | grep -q "Approved A-2" && ok "A-1 is not reused after renaming: next is A-2" || ng "number reused: $o"

echo "== 3 seed / release manifest / pass"
K seed --github example/repo --out "$T/seed" 2>/dev/null
K seed --github example/repo --entry nobody --out "$T/seed.none" 2>/dev/null; [ $? = 1 ] && [ ! -e "$T/seed.none" ] && ok "--entry machine has no reachable address: no seed generated" || ng "--entry nobody"
head -3 "$T/seed" | grep -q "^master $(cut -d' ' -f1,2 "$T/master.pub") custhub-master$" && grep -q "^github example/repo$" "$T/seed" && grep -qE "^custhub-mesh-trust (6|7)$" "$T/seed" && ok "seed: master public key + repository + current member list" || ng "seed: $(head -5 "$T/seed")"
K seed --entry r --dns seed.example --out "$T/local.seed" &&
  ! grep -q '^github ' "$T/local.seed" && grep -qx 'dns seed.example' "$T/local.seed" &&
  awk '/^hint / {print $2, $3}' "$T/local.seed" | grep -Fqx "$(cat "$T/r.pub") 127.0.0.1:$PR" &&
  sed '1,/^--trust--$/d' "$T/local.seed" | cmp -s - "$T/adm/trust" &&
  ok "Local seed keeps the selected address, optional DNS and signed list without a repository" || ng "Local seed export"
cp "$M" "$T/custhub3-0.0.9-t1"
K release 0.0.9 "$T/custhub3-0.0.9-t1" --only "adm" --out "$T/custhub3.release" 2>/dev/null
sed '/^--end--$/q' "$T/custhub3.release" >"$T/rb"; sed -n '/BEGIN SSH SIGNATURE/,$p' "$T/custhub3.release" >"$T/rb.sig"
echo "master $(cut -d' ' -f1,2 "$T/master.pub")" >"$T/allowed"
ssh-keygen -Y verify -f "$T/allowed" -I master -n custhub-rel -s "$T/rb.sig" <"$T/rb" >/dev/null 2>&1 && grep -q "^file t1 $(wc -c <"$M" | tr -d ' ') $(shasum -a 512 "$M" | cut -d' ' -f1)$" "$T/rb" && grep -q "^only adm$" "$T/rb" && ok "release manifest: size + sha512 + staged rollout, ssh-keygen verifies signature" || ng "manifest: $(cat "$T/rb")"
K pass --for "$(cat "$T/x.pub")" --to adm --svc sh --out "$T/px" 2>/dev/null && $M passcheck "$T/px" "$T/master.pub" "$(cat "$T/x.pub")" "$(cat "$T/adm.pub")" sh "$(date +%s)" | grep -q ok && ok "key pass signs a pass" || ng "key pass failed"

echo "== 4 lock"
K lock | grep -q "Locked" && ! ssh-add -L 2>/dev/null | grep -q custhub-master && ok "lock: master key removed from agent" || ng "lock: $(ssh-add -L 2>&1)"
o=$(K remove adm 2>&1); echo "$o" | grep -q "no master key in ssh-agent" && ok "cannot change the member list while locked" || ng "after locking: $o"

echo "== 5 initial network setup (no nodes yet)"
ssh-add -D >/dev/null 2>&1
mkdir -p "$T/fresh"
o=$(CUSTHUB_PASSPHRASE="$PH" $M key --dir "$T/fresh" unlock 1 2>&1)
echo "$o" | grep -qF "Master public key (no node yet, not compared): $(cut -d' ' -f1,2 "$T/master.pub") custhub-master" && ok "unlock works without nodes and prints the derived master public key" || ng "unlock: $o"
mkdir -p "$T/g1"; $M keygen "$T/g1" >"$T/g1.pub"
printf 'custhub-mesh-trust 1\nrelay seed1 %s 127.0.0.1:%s\nnode boss %s\n--end--\n' "$(cat "$T/r.pub")" $PR "$(cat "$T/g1.pub")" >"$T/body"
$M key --dir "$T/fresh" sign-trust "$T/body" --master "$(cut -d' ' -f1,2 "$T/master.pub")" --out "$T/gtrust" 2>/dev/null && head -1 "$T/gtrust" | grep -q "custhub-mesh-trust 1" && ok "sign-trust: signs the first member list" || ng "sign-trust failed"
$M key --dir "$T/fresh" seed --trust "$T/gtrust" --master "$(cut -d' ' -f1,2 "$T/master.pub")" --github o/r --out "$T/gseed" 2>/dev/null && grep -q "^relay seed1 " "$T/gseed" && ok "seed --trust: generates a seed from the member list" || ng "seed failed"
$M key --dir "$T/fresh" seed --trust "$T/gtrust" --master "$(cut -d' ' -f1,2 "$T/master.pub")" --out "$T/first.seed" &&
  ! grep -Eq '^(github|dns) ' "$T/first.seed" &&
  sed '1,/^--trust--$/d' "$T/first.seed" | cmp -s - "$T/gtrust" &&
  ok "First seed preserves the signed list without a repository or domain" || ng "First seed without --github"
o=$(CUSTHUB_CTL=127.0.0.1:$((base+30)) CUSTHUB_HOME=$T/ghome CUSTHUB_SVC_DRY=1 CUSTHUB_SVC_KIND=systemd $M join --seed "$T/gseed" --wait 1 2>&1)
echo "$o" | grep -q "Join code" && ok "can join using this seed" || ng "join: $o"
[ -f "$T/ghome/node/dry/pid" ] && kill "$(cat "$T/ghome/node/dry/pid")" 2>/dev/null

echo "== result: passed $pass, failed $fail"
[ $fail = 0 ]
