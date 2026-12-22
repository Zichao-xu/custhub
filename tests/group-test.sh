#!/usr/bin/env bash
# Who can use this machine (design-v3 §0 item 19): requires root + account creation, runs only in a Linux container (included in tests/run-all.sh)
#   Simulate a system install (/opt/custhub/custhub run /opt/custhub/node), set up the custhub group, permissions and PATH on daemon startup
#   1 Account outside the group: show how to join; cannot read the key
#   2 root adds the account with custhub user add → new login sessions can run ls / pass / code without sudo; still cannot read the key
#   3 user del removes the account → access denied again
#   4 Account with sudo runs a command requiring root (user add): automatically switch to sudo
set -u                                                  # no pipefail: "x | grep -q" would fail at random when grep leaves first
cd "$(dirname "$0")/.."
[ "$(id -u)" = 0 ] && [ "$(uname)" = Linux ] || { echo "group-test requires root on Linux (tests/run-all.sh group-test)"; exit 0; }
./build.sh >/dev/null || exit 1
pass=0; fail=0
ok(){ echo "  ✔ $*"; pass=$((pass+1)); }
ng(){ echo "  ✘ $*"; fail=$((fail+1)); }
T=$(mktemp -d); DP=
trap 'kill $DP $SSH_AGENT_PID 2>/dev/null; rm -rf "$T" /opt/custhub /usr/local/bin/custhub' EXIT
for u in eng1 eng2 eng3; do id $u >/dev/null 2>&1 || useradd -m -s /bin/bash $u; done
command -v sudo >/dev/null && echo "eng2 ALL=(root) NOPASSWD: ALL" >/etc/sudoers.d/eng2
as(){ local u=$1; shift; su - "$u" -c "$*" 2>&1; }

eval "$(ssh-agent -s)" >/dev/null
ssh-keygen -q -t ed25519 -N '' -C master -f "$T/master"; ssh-add -q "$T/master" 2>/dev/null
mkdir -p /opt/custhub/node; cp mesh /opt/custhub/custhub; chmod 700 /opt/custhub
NP=$(/opt/custhub/custhub keygen /opt/custhub/node)
{ echo "custhub-mesh-trust 1"; echo "node box $NP"; echo "--end--"; } >"$T/d"
ssh-keygen -q -Y sign -f "$T/master" -n custhub-mesh-trust "$T/d" 2>/dev/null; cat "$T/d" "$T/d.sig" >/opt/custhub/node/trust
printf 'master %s\nctl 127.0.0.1:7481\nrelay off\nupnp off\nlog /opt/custhub/node/mesh.log\n' "$(cut -d' ' -f1,2 "$T/master.pub")" >/opt/custhub/node/conf
/opt/custhub/custhub run /opt/custhub/node >/dev/null 2>&1 & DP=$!
for _ in $(seq 40); do [ -s /opt/custhub/node/ctl.token ] && break; sleep 0.25; done
/opt/custhub/custhub key --dir /opt/custhub/node pass --to box >/dev/null 2>&1

echo "== 0 Set up group, permissions and PATH on daemon startup"
getent group custhub >/dev/null && ok "custhub group created" || ng "no custhub group"
m(){ stat -c '%a %G' "$1"; }
[ "$(m /opt/custhub)" = "755 root" ] && [ "$(m /opt/custhub/node)" = "710 custhub" ] && [ "$(m /opt/custhub/node/conf)" = "640 custhub" ] && [ "$(m /opt/custhub/node/ctl.token)" = "640 custhub" ] && [ "$(stat -c %a /opt/custhub/node/node.key)" = 600 ] \
  && ok "install directory 755; node directory 710, conf / token 640 for the custhub group; key 600 for root only" || ng "permissions: $(m /opt/custhub) / $(m /opt/custhub/node) / $(m /opt/custhub/node/conf) / $(m /opt/custhub/node/ctl.token) / $(stat -c %a /opt/custhub/node/node.key)"
[ "$(readlink /usr/local/bin/custhub)" = /opt/custhub/custhub ] && ok "custhub is in PATH" || ng "PATH link: $(ls -l /usr/local/bin/custhub 2>&1)"

echo "== 1 Outside the group"
o=$(as eng1 custhub version); echo "$o" | grep -q "^custhub " && ok "anyone can run custhub version" || ng "version: $o"
o=$(as eng1 custhub ls); echo "$o" | grep -q "account eng1 is not in the custhub group" && echo "$o" | grep -q "sudo custhub user add eng1" && ok "outside the group: clear instructions on how to join" || ng "hint: $o"

echo "== 2 Add to the group"
o=$(custhub user add eng1); echo "$o" | grep -q "eng1 added to the custhub group" && ok "root: custhub user add eng1" || ng "user add: $o"
o=$(custhub user ls); echo "$o" | grep -q "eng1" && ok "user ls lists eng1" || ng "user ls: $o"
o=$(as eng1 custhub ls); echo "$o" | grep -q "^This node box" && ok "eng1 without sudo: custhub ls" || ng "eng1 ls: $o"
o=$(as eng1 custhub pass); echo "$o" | grep -q "access to box, services sh" && ok "eng1 without sudo: custhub pass lists passes on this machine" || ng "eng1 pass: $o"
o=$(as eng1 custhub code); echo "$o" | grep -qE '^[0-9A-Z]{3}-[0-9A-Z]{3}$' && ok "eng1 without sudo: custhub code (queries the daemon)" || ng "eng1 code: $o"
o=$(as eng1 cat /opt/custhub/node/node.key); echo "$o" | grep -qi "permission denied" && ok "eng1 still cannot read the node key" || ng "key: $o"
o=$(as eng1 ls /opt/custhub/node); echo "$o" | grep -qi "permission denied" && ok "eng1 cannot list the node directory (access by name only)" || ng "directory listing: $o"
/opt/custhub/custhub key --dir /opt/custhub/node pass --for box --to box --out "$T/p2" >/dev/null 2>&1; cp "$T/p2" /tmp/p2; chmod 644 /tmp/p2
o=$(as eng1 custhub pass /tmp/p2); echo "$o" | grep -q "Installed: access to box" && ok "eng1 without sudo: custhub pass <file> installs the pass (daemon saves it)" || ng "eng1 pass install: $o"

echo "== 3 Remove from the group"
custhub user del eng1 >/dev/null
o=$(as eng1 custhub ls); echo "$o" | grep -q "not in the custhub group" && ok "access denied again after user del" || ng "after removal: $o"

echo "== 4 Account with sudo: automatically use sudo for commands requiring root"
if command -v sudo >/dev/null; then
  o=$(as eng2 custhub user add eng3); echo "$o" | grep -q "eng3 added to the custhub group" && ok "eng2 runs custhub user add: automatically switches to sudo" || ng "automatic sudo: $o"
else ng "no sudo in the container"; fi
o=$(as eng1 custhub user add eng1 </dev/null); echo "$o" | grep -qE "needs root|sudo: .*password" && ! id -nG eng1 | grep -qw custhub && ok "account without passwordless sudo: let sudo prompt for a password (no terminal here, so no prompt and no account added)" || ng "cannot use sudo: $o"

echo "== result: passed $pass, failed $fail"
[ $fail = 0 ]
