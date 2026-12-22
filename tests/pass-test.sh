#!/usr/bin/env bash
# Standalone pass module tests (design-v3 §0 item 11): no network
#   Verify: feed mesh passcheck valid, fake and expired passes
#   Sign: mesh pass asks a temporary ssh-agent for a master key signature; both ssh-keygen and the pass module must accept it
set -u                                                  # no pipefail: "x | grep -q" would fail at random when grep leaves first
cd "$(dirname "$0")/.."
./build.sh >/dev/null || exit 1
M=$PWD/mesh
T=$(mktemp -d); DP=; trap 'kill $DP 2>/dev/null; rm -rf "$T"' EXIT
pass=0; fail=0
ok(){ echo "  ✔ $*"; pass=$((pass+1)); }
ng(){ echo "  ✘ $*"; fail=$((fail+1)); }

ssh-keygen -q -t ed25519 -N '' -C master -f "$T/master"
ssh-keygen -q -t ed25519 -N '' -C other  -f "$T/other"
for n in eng a b; do mkdir -p "$T/$n"; $M keygen "$T/$n" >"$T/$n.pub"; done
ENG=$(cat "$T/eng.pub") A=$(cat "$T/a.pub") B=$(cat "$T/b.pub")
epoch(){ python3 -c "import calendar,time,sys; print(calendar.timegm(time.strptime(sys.argv[1],'%Y-%m-%dT%H:%M:%SZ')))" "$1"; }
F=2026-11-19T18:00:00Z U=2026-11-19T20:00:00Z
NOW=$(( $(epoch $F) + 600 ))

# mkpass file [signing key] < body (through --end--)
mkpass(){ cat >"$T/body"; ssh-keygen -q -Y sign -f "${2:-$T/master}" -n custhub-pass "$T/body" 2>/dev/null; cat "$T/body" "$T/body.sig" >"$1"; rm -f "$T/body.sig"; }
body(){  # body key to svc from until [extra lines]
  printf 'custhub-pass v1\nkey %s\nto %s\nsvc %s\nfrom %s\nuntil %s\n%s--end--\n' "$1" "$2" "$3" "$4" "$5" "${6:-}"; }
chk(){  # chk expected(ok|reason fragment) description file who node svc [now]
  local want=$1 what=$2; shift 2
  local got; got=$($M passcheck "$1" "$T/master.pub" "$2" "$3" "$4" "${5:-$NOW}" 2>&1)
  case $got in *"$want"*) ok "$what: $got" ;; *) ng "$what: expected $want, got $got" ;; esac
}

body "$ENG" "$A" "sh port:22,3389" $F $U | mkpass "$T/p1"
chk ok              "valid: sh"                          "$T/p1" "$ENG" "$A" sh
chk ok              "valid: port in list"                "$T/p1" "$ENG" "$A" port:3389
chk ok              "check network access only (no machine or service)"    "$T/p1" "$ENG" - -
chk service        "port not in list"                    "$T/p1" "$ENG" "$A" port:80
chk machine        "machine not in to"                    "$T/p1" "$ENG" "$B" sh
chk another        "used by someone else"                        "$T/p1" "$A" "$A" sh
chk yet        "before from (beyond 5-minute tolerance)"      "$T/p1" "$ENG" "$A" sh $(( $(epoch $F) - 301 ))
chk ok              "up to 5 minutes early is tolerated"               "$T/p1" "$ENG" "$A" sh $(( $(epoch $F) - 299 ))
chk expired          "past until (beyond 5-minute tolerance)"       "$T/p1" "$ENG" "$A" sh $(( $(epoch $U) + 300 ))

body "$ENG" all "port:*" $F $U | mkpass "$T/p2"
chk ok              "to all + port:*"                    "$T/p2" "$ENG" "$B" port:8080
chk service        "port:* does not cover sh"                     "$T/p2" "$ENG" "$B" sh

body "$ENG" "$A" "port:192,10.0.0.5:80" $F $U | mkpass "$T/p4"
chk service        "port:192 does not allow LAN device 192.x"    "$T/p4" "$ENG" "$A" port:192.168.1.10:80
chk ok              "full LAN device string in list"             "$T/p4" "$ENG" "$A" port:10.0.0.5:80
chk service        "LAN device 10.x is not treated as port 10"       "$T/p4" "$ENG" "$A" port:10
chk ok              "UDP uses the same port check"               "$T/p4" "$ENG" "$A" udp:192
chk service        "UDP also matches the full LAN device string"           "$T/p4" "$ENG" "$A" udp:192.168.1.10:80

body "$ENG" "$A" sh $F $U | mkpass "$T/p3" "$T/other"
chk signature        "not signed by the master key"                    "$T/p3" "$ENG" "$A" sh

sed 's/^svc sh$/svc sh port:*/' "$T/p3" >/dev/null
body "$ENG" "$A" sh $F $U | mkpass "$T/p4"
sed 's/^to .*/to all/' "$T/p4" >"$T/p4x"
chk signature        "modify to after signing"                       "$T/p4x" "$ENG" "$B" sh

body "$ENG" "$A" sh 2026-11-19T00:00:00Z 2027-11-19T00:00:00Z | mkpass "$T/p5"
chk ok              "valid for one year (no duration limit)"          "$T/p5" "$ENG" "$A" sh $(epoch 2027-06-01T00:00:00Z)
chk expired          "one-year pass also expires"                "$T/p5" "$ENG" "$A" sh $(epoch 2027-11-19T00:05:01Z)
body "$ENG" "$A" sh $F never | mkpass "$T/p5n"
chk ok              "until never: permanent"                  "$T/p5n" "$ENG" "$A" sh $(epoch 2099-01-01T00:00:00Z)
chk yet        "permanent passes must also reach from"               "$T/p5n" "$ENG" "$A" sh $(( $(epoch $F) - 301 ))

body "$ENG" "$A" sh $U $F | mkpass "$T/p6"
chk validity      "until earlier than from"                    "$T/p6" "$ENG" "$A" sh

body "$ENG" "$A" sh 2026-11-19 $U | mkpass "$T/p7"
chk validity      "bad time format"                      "$T/p7" "$ENG" "$A" sh

body "$ENG" "$A" sh $F $U "via something
" | mkpass "$T/p8"
chk delegation            "via (delegation) is not supported yet"              "$T/p8" "$ENG" "$A" sh

body "$ENG" "$A" sh $F $U "role admin
" | mkpass "$T/p9"
chk unknown\ line      "contains an unknown line"                      "$T/p9" "$ENG" "$A" sh

printf 'custhub-pass v1\nkey %s\nto %s\nfrom %s\nuntil %s\n--end--\n' "$ENG" "$A" $F $U | mkpass "$T/p10"
chk has\ no\ svc       "missing svc"                          "$T/p10" "$ENG" "$A" sh

head -c 100 "$T/p1" >"$T/p11"
chk incomplete          "truncated"                              "$T/p11" "$ENG" "$A" sh

echo "== Restrictions: fixed command (cmd), restricted directory (dir), drop box (drop)"
body "$ENG" "$A" cmd $F $U "cmd systemctl restart cups
" | mkpass "$T/q1"
chk "ok cmd"        "svc cmd + cmd line: shell allowed but command restricted" "$T/q1" "$ENG" "$A" grant:sh
chk this\ service        "command-restricted pass cannot run benchmarks"                 "$T/q1" "$ENG" "$A" grant:bench:up
chk this\ service        "command-restricted pass cannot transfer files"               "$T/q1" "$ENG" "$A" grant:file
chk this\ service        "command-restricted pass cannot view logs"               "$T/q1" "$ENG" "$A" grant:info:log
body "$ENG" "$A" cmd $F $U | mkpass "$T/q2"
chk needs\ both        "svc has cmd but no cmd line"           "$T/q2" "$ENG" "$A" grant:sh
body "$ENG" "$A" sh $F $U "cmd ls
" | mkpass "$T/q3"
chk needs\ both        "cmd line but no cmd in svc (must not silently restrict sh)" "$T/q3" "$ENG" "$A" grant:sh
body "$ENG" "$A" "file" $F $U "dir /srv/share
" | mkpass "$T/q4"
chk "ok dir"        "file + dir: files restricted to directory"           "$T/q4" "$ENG" "$A" grant:file
chk this\ service        "file + dir excludes sh"                 "$T/q4" "$ENG" "$A" grant:sh
body "$ENG" "$A" "drop" $F $U "dir /srv/inbox
" | mkpass "$T/q5"
chk "ok drop"       "drop + dir: drop box"                 "$T/q5" "$ENG" "$A" grant:file
body "$ENG" "$A" "drop" $F $U | mkpass "$T/q6"
chk needs\ a\ dir       "drop without a dir line"                   "$T/q6" "$ENG" "$A" grant:file
body "$ENG" "$A" "sh" $F $U | mkpass "$T/q7"
chk ok              "sh still includes file / info / benchmarks"     "$T/q7" "$ENG" "$A" grant:file
chk ok              "sh includes benchmarks"                        "$T/q7" "$ENG" "$A" grant:bench:up

echo "== Signing (mesh pass)"
eval "$(ssh-agent -s)" >/dev/null; trap 'kill $SSH_AGENT_PID $DP 2>/dev/null; rm -rf "$T"' EXIT
D=$T/eng
{ echo "custhub-mesh-trust 1"; echo "node a $A"; echo "node b $B"; echo "node eng $ENG"; echo "--end--"; } >"$T/tdata"
ssh-keygen -q -Y sign -f "$T/master" -n custhub-mesh-trust "$T/tdata" 2>/dev/null; cat "$T/tdata" "$T/tdata.sig" >"$D/trust"
printf 'master %s\nctl 127.0.0.1:1\n' "$(cat "$T/master.pub")" >"$D/conf"
NOWR=$(date +%s)
o=$($M key --dir "$D" pass --to a --svc sh 2>&1); echo "$o" | grep -q "no master key" && ok "no master key in agent: cannot sign ($o)" || ng "signed without a master key: $o"
ssh-add -q "$T/other" 2>/dev/null
o=$($M key --dir "$D" pass --to a --svc sh 2>&1); echo "$o" | grep -q "no master key" && ok "only other keys in agent: cannot sign" || ng "signed with another key: $o"
ssh-add -q "$T/master" 2>/dev/null
$M key --dir "$D" pass --to a,b --svc "sh port:22" 2>"$T/err" && [ -s "$D/pass" ] && ok "without --for: issued to this machine, written to dir/pass ($(cat "$T/err"))" || ng "signing failed: $(cat "$T/err")"
chk ok   "module accepts signed pass: access b with sh"   "$D/pass" "$ENG" "$B" sh $NOWR
chk this\ service "signed pass: svc as specified (excludes 3389)" "$D/pass" "$ENG" "$A" port:3389 $NOWR
chk expired "signed pass: default 2 hours"            "$D/pass" "$ENG" "$A" sh $((NOWR + 7200 + 301))
sed '/^--end--$/q' "$D/pass" >"$T/pbody"; sed -n '/BEGIN SSH SIGNATURE/,$p' "$D/pass" >"$T/pbody.sig"
echo "master $(cut -d' ' -f1,2 "$T/master.pub")" >"$T/allowed"
ssh-keygen -Y verify -f "$T/allowed" -I master -n custhub-pass -s "$T/pbody.sig" <"$T/pbody" >/dev/null 2>&1 && ok "ssh-keygen -Y verify also accepts it (compatible format)" || ng "ssh-keygen rejects the signed pass"
$M key --dir "$D" pass --for "$A" --to b --svc "port:*" --hours 0.5 --out - >"$T/pa" 2>/dev/null && chk ok "--for someone else (public key): print to stdout" "$T/pa" "$A" "$B" port:80 $NOWR || ng "--for signing failed"
chk expired "--hours 0.5 takes effect"                 "$T/pa" "$A" "$B" port:80 $((NOWR + 1800 + 301))
$M key --dir "$D" pass --for "$A" --to b --svc "file info" --out "$T/pf" 2>/dev/null && chk ok "--svc file info: file transfer and read-only access only" "$T/pf" "$A" "$B" file $NOWR || ng "cannot sign with --svc file info"
chk this\ service "file info excludes sh"                "$T/pf" "$A" "$B" sh $NOWR
mkdir -p "$T/g0"; G=$($M keygen "$T/g0")
$M key --dir "$D" pass --for "$G" --to a --svc sh --out "$T/pg" 2>/dev/null && chk ok "--for public key outside the member list (guest)" "$T/pg" "$G" "$A" sh $NOWR || ng "failed to sign a guest pass"
$M key --dir "$D" pass --for "$A" --to b --svc sh --hours 24 --out "$T/p24" 2>/dev/null && chk ok "--hours 24 signs successfully (previously failed self-check)" "$T/p24" "$A" "$B" sh $NOWR || ng "--hours 24 signing failed"
$M key --dir "$D" pass --for "$A" --to b --svc sh --hours 720 --out "$T/p720" 2>/dev/null && chk ok "--hours 720 (30 days)" "$T/p720" "$A" "$B" sh $((NOWR + 29*86400)) || ng "--hours 720 signing failed"
o=$($M key --dir "$D" pass --for "$A" --to b --svc sh --hours 0 --out "$T/p0" 2>&1) && grep -q "^until never$" "$T/p0" && echo "$o" | grep -q "permanent" && chk ok "--hours 0 = permanent" "$T/p0" "$A" "$B" sh $((NOWR + 3650*86400)) || ng "--hours 0: $o"
o=$($M key --dir "$D" pass --to a --svc sh --hours -1 2>&1);  echo "$o" | grep -q "0 (permanent) or a positive number" && ok "--hours -1 rejected" || ng "--hours -1 not rejected: $o"
o=$($M key --dir "$D" pass --to nobody --svc sh 2>&1);       echo "$o" | grep -q "no such member" && ok "--to non-member rejected" || ng "--to non-member not rejected: $o"
o=$($M key --dir "$D" pass --to a --svc "ssh" 2>&1);         echo "$o" | grep -q "bad --svc" && ok "invalid --svc rejected" || ng "invalid --svc not rejected: $o"

$M key --dir "$D" pass --for "$A" --to b --cmd "uptime" --out "$T/pc" 2>/dev/null && grep -q "^svc cmd$" "$T/pc" && grep -q "^cmd uptime$" "$T/pc" && chk "ok cmd" "--cmd: svc defaults to cmd, command written to cmd line" "$T/pc" "$A" "$B" grant:sh $NOWR || ng "--cmd signing: $(cat "$T/pc" 2>&1 | head -5)"
$M key --dir "$D" pass --for "$A" --to b --svc drop --path /srv/inbox --out "$T/pd" 2>/dev/null && grep -q "^dir /srv/inbox$" "$T/pd" && chk "ok drop" "--svc drop --path: drop box" "$T/pd" "$A" "$B" grant:file $NOWR || ng "--path signing failed"
o=$($M key --dir "$D" pass --to a --svc drop 2>&1);           echo "$o" | grep -q "needs --path" && ok "drop without --path rejected" || ng "drop without --path not rejected: $o"
o=$($M key --dir "$D" pass --to a --svc sh --cmd ls 2>&1);   echo "$o" | grep -q "go together" && ok "--cmd with svc sh rejected (no silent restriction)" || ng "--cmd + sh not rejected: $o"
o=$($M key --dir "$D" pass --to a --svc "info" --path /x 2>&1); echo "$o" | grep -q "file or drop" && ok "--path without a file service in svc rejected" || ng "--path + info not rejected: $o"

echo "== Store multiple passes on this machine, install / list with custhub pass"
CB=$(( ${PORT_BASE:-$((20000 + RANDOM % 20000))} + 500 ))   # custhub pass uses the local daemon: start daemons for eng and a (no listeners, no reachable nodes, control port only)
printf 'master %s\nctl 127.0.0.1:%s\nrelay off\nupnp off\nlog %s/eng.log\n' "$(cat "$T/master.pub")" $CB "$T" >"$D/conf"
$M run "$D" >/dev/null 2>&1 & DP="$DP $!"
$M key --dir "$D" pass --to b --svc "port:22" 2>/dev/null
[ -s "$D/pass" ] && [ -s "$D/pass.1" ] && ok "Sign another pass with a different scope: both coexist (pass, pass.1), first pass preserved" || ng "storage: $(ls "$D")"
$M key --dir "$D" pass --to b --svc "port:22" --hours 3 2>/dev/null
[ ! -e "$D/pass.2" ] && ok "Sign again with the same scope: replace the original pass, no extra slot" || ng "extra slot used: $(ls "$D")"
o=$($M pass --dir "$D"); echo "$o" | grep -q "access to a,b, services sh port:22, [12] hours [0-9]* min left" && echo "$o" | grep -q "access to b, services port:22, [23] hours [0-9]* min left" && ok "custhub pass lists both passes and time remaining" || ng "listing: $(echo "$o" | tr "\n" "|")"
(cd "$T" && $M key --dir "$D" pass --for a --to b 2>"$T/err") && [ -s "$T/a.pass" ] && grep -q "custhub pass a.pass" "$T/err" && ok "--for name: save as a.pass (default sh), show installation instructions for the recipient" || ng "--for a: $(cat "$T/err"); $(ls "$T")"
cp "$D/trust" "$T/a/trust"; printf 'master %s\nctl 127.0.0.1:%s\nrelay off\nupnp off\nlog %s/a.log\n' "$(cat "$T/master.pub")" $((CB+1)) "$T" >"$T/a/conf"
$M run "$T/a" >/dev/null 2>&1 & DP="$DP $!"
for _ in $(seq 20); do [ -s "$T/a/ctl.token" ] && [ -s "$D/ctl.token" ] && break; sleep 0.25; done
o=$($M pass --dir "$T/a" "$T/a.pass"); echo "$o" | grep -q "Installed: access to b, services sh" && echo "$o" | grep -q "You can now run: custhub sh b" && [ -s "$T/a/pass" ] && ok "custhub pass a.pass: install and show the next step" || ng "install: $o"
o=$($M pass --dir "$T/a" "$D/pass" 2>&1); echo "$o" | grep -q "issued to another machine" && ok "Cannot install a pass issued to another machine" || ng "install another machine's pass: $o"

echo "== result: passed $pass, failed $fail"
[ $fail = 0 ]
