#!/usr/bin/env bash
# Android info (Linux containers only: requires fake getprop / date in /system/bin): the same Linux binary detects Android at runtime, reports the correct platform, OS, model and log time zone, and behaves as before without the fake files
set -u                                                  # no pipefail: "x | grep -q" would fail at random when grep leaves first
cd "$(dirname "$0")/.."
[ "$(uname -s)" = Linux ] && [ "$(id -u)" = 0 ] && [ ! -e /system ] || { echo "== result: passed 0, failed 0(skipped: Linux containers only)"; exit 0; }
./build.sh >/dev/null || exit 1
M=$PWD/mesh; T=$(mktemp -d); D=
trap 'kill $D 2>/dev/null; rm -rf "$T" /system' EXIT
pass=0; fail=0
ok(){ if eval "$2"; then pass=$((pass+1)); echo "  ✔ $1"; else fail=$((fail+1)); echo "  ✘ $1"; fi; }
OUT=$T/mesh VER=0.0.0 PLAT=linux-arm64 CC=${CC:-cc} ./build.sh >/dev/null 2>&1 || exit 1
M=$T/mesh; P=${PORT_BASE:-27000}
ssh-keygen -q -t ed25519 -N '' -C master -f "$T/master"; mkdir -p "$T/x"; "$M" keygen "$T/x" >"$T/x.pub"
{ echo "custhub-mesh-trust 1"; echo "node x $(cat "$T/x.pub")"; echo "--end--"; } >"$T/d"
ssh-keygen -q -Y sign -f "$T/master" -n custhub-mesh-trust "$T/d" 2>/dev/null; cat "$T/d" "$T/d.sig" >"$T/x/trust"
printf 'master %s\nctl 127.0.0.1:%s\nlog %s/x.log\nupnp off\nrelay off\n' "$(cat "$T/master.pub")" "$P" "$T" >"$T/x/conf"
info(){ rm -f "$T/x.log"; "$M" run "$T/x" >/dev/null 2>&1 & D=$!; for _ in $(seq 40); do J=$("$M" inventory "$T/x" --json 2>/dev/null) && [ -n "$J" ] && break; sleep 0.25; done; kill $D; wait $D 2>/dev/null; D=; }
info; ok "Non-Android: platform remains linux-arm64" 'echo "$J" | grep -q "\"platform\":\"linux-arm64\""'
mkdir -p /system/bin
cat >/system/bin/getprop <<'G'
#!/bin/sh
printf '[ro.product.manufacturer]: [Acme]\n[ro.product.model]: [M-1]\n[ro.product.marketname]: [Phone One]\n[ro.build.version.release]: [12]\n[ro.build.version.incremental]: [V1.2]\n[empty]: []\n'
G
printf '#!/bin/sh\necho +0530\n' >/system/bin/date; chmod +x /system/bin/getprop /system/bin/date
info
ok "Platform android-arm64" 'echo "$J" | grep -q "\"platform\":\"android-arm64\""'
ok "OS Android 12 (V1.2)" 'echo "$J" | grep -q "\"os\":\"Android 12 (V1.2)\""'
ok "Model Acme M-1" 'echo "$J" | grep -q "\"model\":\"Acme M-1\""'
ok "Logs use the phone time zone" 'H=$(TZ="<+0530>-05:30" date +%H:%M); head -1 "$T/x.log" | grep -qE " ($H|$(TZ="<+0530>-05:30" date -d "-1 min" +%H:%M)):"'

echo "== Start at boot (fake root: setuid su)"
H=/data/local/tmp/custhub; N=$H/node; B=/data/adb/service.d/custhub.sh
cat >/system/bin/getprop <<'G'
#!/bin/sh
[ "$1" = sys.boot_completed ] && { echo 1; exit; }
printf '[ro.product.model]: [M-1]\n[ro.build.version.release]: [12]\n'
G
cat >"$T/su.c" <<'G'
#include <unistd.h>
#include <stdio.h>
int main(int c, char **v) { FILE *f = fopen("/data/su.log", "a"); if (f) { fputs("su\n", f); fclose(f); } if (c < 3 || setgid(0) || setuid(0)) return 1; execl("/bin/sh", "sh", "-c", v[2], (char *)0); return 1; }
G
mksu(){ ${CC:-cc} -o /usr/local/bin/su "$T/su.c" && chmod 4755 /usr/local/bin/su; }
node(){ rm -rf "$H"; mkdir -p "$N" /data/adb/service.d; cp "$M" "$H/custhub"; cp "$T/x/trust" "$T/x/node.key" "$N/"; sed "s#$T/x.log#$N/x.log#" "$T/x/conf" >"$N/conf"; chown -R 2000:2000 "$H"; }
dpid(){ pgrep -f "custhub run $N" | while read -r q; do [ "$(cat /proc/$q/comm 2>/dev/null)" = custhub ] && echo "$q" && break; done; }
duid(){ awk '/^Uid:/{print $2}' "/proc/$(dpid)/status" 2>/dev/null; }
wt(){ local n=$1; shift; for _ in $(seq $((n*2))); do eval "$*" && return 0; sleep 0.5; done; return 1; }
killall9(){ for q in $(pgrep -f "custhub.sh loop"; pgrep -f "custhub run $N"); do kill -9 "$q" 2>/dev/null; done; sleep 1; }
rm -f /data/su.log; mkdir -p /data; touch /data/su.log; chmod 666 /data/su.log; mksu; node
setsid "$H/custhub" run "$N" >/dev/null 2>&1 </dev/null &
ok "Daemon started by root drops to uid 2000" 'wt 10 "[ \"\$(duid)\" = 2000 ]"'
ok "Daemon installs the boot script automatically" 'wt 10 "[ -x $B ]" && wt 5 "head -1 $N/boot | grep -q ok"'
ok "Killed daemon restarts automatically after just over 5 seconds (uid 2000)" 'o=$(dpid); kill -9 $o; wt 15 "q=\$(dpid); [ -n \"\$q\" ] && [ \"\$q\" != $o ] && [ \"\$(duid)\" = 2000 ]"'
c1=$(wc -l </data/su.log)
ok "Script unchanged: restart no longer requires root" 'killall9; sh $B; wt 15 "[ \"\$(duid)\" = 2000 ]" && sleep 2 && [ "$(wc -l </data/su.log)" = "$c1" ]'
ok "Repeated boot script runs leave only one loop" 'sh $B; sh $B; sleep 2; [ "$(pgrep -fc "custhub.sh loop")" = 1 ]'
setpriv --reuid 2000 --regid 2000 --clear-groups "$H/custhub" remove >/dev/null 2>&1; sleep 7
ok "remove(as adb): script, processes and directory gone, no respawn" '[ ! -e $B ] && [ -z "$(dpid)" ] && [ -z "$(pgrep -f "custhub.sh loop")" ] && [ ! -e $H/custhub ]'
rm -f /usr/local/bin/su; rm -rf /data/adb; node
setsid setpriv --reuid 2000 --regid 2000 --clear-groups "$H/custhub" run "$N" >/dev/null 2>&1 </dev/null &
ok "No root: runs normally, records failure to obtain root" 'wt 10 "head -1 $N/boot 2>/dev/null | grep -q no" && [ "$(duid)" = 2000 ] && [ ! -e $B ]'
killall9; rm -rf /data
echo "== result: passed $pass, failed $fail"
[ $fail -eq 0 ] || { echo "$J"; head -3 "$T/x.log"; exit 1; }
