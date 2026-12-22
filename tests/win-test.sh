#!/usr/bin/env bash
# Windows platform module real-machine acceptance test: tests/win-test.sh <ssh host>
#   Cross-compile mesh.exe on this machine (Win10 1809+), prepare keys, member lists and passes for nodes r / e / b (delete the master key immediately after use)
#   Copy to remote %TEMP%\meshtest, run win-test.ps1 (commands / Chinese / stdin / large output / ConPTY interaction / rejection / process tree cleanup), then delete it
#   Remote host needs OpenSSH Server (administrator account) and scp support
set -u                                                  # no pipefail: "x | grep -q" would fail at random when grep leaves first
cd "$(dirname "$0")/.."
H=${1:?usage: tests/win-test.sh <ssh host>}
./build.sh >/dev/null || exit 1
M=$PWD/mesh
B=$(mktemp -d); trap 'rm -rf "$B"' EXIT
OUTDIR=$B VER=0.0.0 ONLY=win-x64 ./build.sh release >/dev/null && mv "$B"/custhub3-0.0.0-win-x64.exe "$B/mesh.exe" || exit 1
rm -f "$B"/*.pdb
ssh-keygen -q -t ed25519 -N '' -C master -f "$B/master"
for n in r e b; do mkdir -p "$B/$n"; $M keygen "$B/$n" >"$B/$n.pub"; done
base=${PORT_BASE:-$((20000 + RANDOM % 20000))}
{ echo "custhub-mesh-trust 1"; echo "relay r $(cat "$B/r.pub") 127.0.0.1:$base"; echo "node e $(cat "$B/e.pub")"; echo "node b $(cat "$B/b.pub")"; echo "--end--"; } >"$B/data"
ssh-keygen -q -Y sign -f "$B/master" -n custhub-mesh-trust "$B/data" 2>/dev/null; cat "$B/data" "$B/data.sig" >"$B/trust"
i=0; for n in r e b; do i=$((i+1))
  printf 'master %s\nctl 127.0.0.1:%s\nlog %s.log\nhello host-%s\n' "$(cat "$B/master.pub")" $((base+10+i)) "$n" "$n" >"$B/$n/conf"
  [ $n = r ] || echo "relay off" >>"$B/$n/conf"
  echo "upnp off" >>"$B/$n/conf"                        # Leave the real router untouched during tests
  cp "$B/trust" "$B/$n/trust"
done
. tests/testlib.sh
mkpass "$B/master" "$B/e/pass" "$(cat "$B/e.pub")" "$(cat "$B/b.pub")" sh
mkpass "$B/master" "$B/e.pass.noshell" "$(cat "$B/e.pub")" "$(cat "$B/b.pub")" "port:*"
rm -f "$B/master" "$B/data" "$B/data.sig"
printf '\xef\xbb\xbf' | cat - tests/win-test.ps1 >"$B/t.ps1"     # Windows PowerShell 5.1 needs a BOM to read UTF-8
ssh "$H" 'cmd /c if exist %TEMP%\meshtest rmdir /s /q %TEMP%\meshtest' >/dev/null 2>&1
scp -q -r "$B" "$H":'%TEMP%/meshtest' 2>/dev/null || scp -q -r "$B" "$H":'C:/Users/Administrator/AppData/Local/Temp/meshtest' || { echo "copy failed"; exit 1; }
ssh "$H" 'powershell -NoProfile -ExecutionPolicy Bypass -File %TEMP%\meshtest\t.ps1' 2>&1 | tee "$B/out" | grep -v '^[0-9][0-9]-[0-9][0-9] '
ssh "$H" 'cmd /c rmdir /s /q %TEMP%\meshtest' >/dev/null 2>&1
grep -q 'failed 0' "$B/out"
