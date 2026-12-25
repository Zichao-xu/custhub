#!/usr/bin/env bash
# Bootstrap script acceptance test (one command): tests/dist-test.sh [Windows SSH host LAN address of this machine]
#   sh version: start a mock Release download site in a Debian container, detect platform → download → verify sha512 → join (dry run) shows the join code; refuse to install a modified binary
#   If a Windows host is provided, also test the PowerShell version (download site on this machine, CUSTHUB_HOME + dry run, no system changes)
set -u                                                  # no pipefail: "x | grep -q" would fail at random when grep leaves first
cd "$(dirname "$0")/.."
WH=${1:-} ME=${2:-}
mk_site(){  # mk_site directory platform binary master key: mock releases/ directory structure
  local S=$1 P=$2 B=$3 MK=$4 E=; case $P in win*) E=.exe ;; esac
  mkdir -p "$S/latest/download" "$S/download/v0.3.0"
  cp "$B" "$S/download/v0.3.0/custhub3-0.3.0-$P$E"
  { echo "custhub-rel v1"; echo "version 0.3.0"; echo "signed $(date +%s)"
    echo "file $P $(wc -c <"$B" | tr -d ' ') $(shasum -a 512 "$B" 2>/dev/null | cut -d' ' -f1 || sha512sum "$B" | cut -d' ' -f1)"; echo "--end--"; } >"$S/rel"
  rm -f "$S/rel.sig"; ssh-keygen -q -Y sign -f "$MK" -n custhub-rel "$S/rel" 2>/dev/null; cat "$S/rel" "$S/rel.sig" >"$S/latest/download/custhub3.release"
  { echo "custhub-mesh-trust 1"; echo "--end--"; } >"$S/t"; rm -f "$S/t.sig"; ssh-keygen -q -Y sign -f "$MK" -n custhub-mesh-trust "$S/t" 2>/dev/null
  { echo "custhub-seed v1"; echo "master $(cut -d' ' -f1,2 "$MK.pub") custhub-master"; echo "github none/none"; echo "--trust--"; cat "$S/t" "$S/t.sig"; } >"$S/latest/download/custhub3.seed"
  for f in custhub3-join.sh custhub3-join.ps1; do sed "s#__REPO__#none/none#g" "dist/$f" >"$S/latest/download/$f"; done
}
rc=0
echo "== sh version (Debian container)"
docker run --rm -i -v "$PWD":/src:ro debian:bookworm-slim bash -s <<'IN' || rc=1
set -u                                                  # no pipefail: "x | grep -q" would fail at random when grep leaves first
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null && apt-get install -y -qq gcc libc6-dev python3 openssh-client curl >/dev/null 2>&1
mkdir -p /w && cp -r /src /w/mesh; cd /w/mesh; T=$(mktemp -d)
P=$(uname -m | sed "s/^x86_64$/linux-amd64/; s/^aarch64$/linux-arm64/")   # actual container architecture
CC=gcc OUT=$T/custhub VER=0.3.0 PLAT=$P ./build.sh >/dev/null
ssh-keygen -q -t ed25519 -N '' -C master -f "$T/mk"
eval "$(sed -n '/^mk_site(){/,/^}/p' tests/dist-test.sh)"
shasum(){ sha512sum "$3"; }                            # called as: shasum -a 512 FILE
mk_site "$T/site" $P "$T/custhub" "$T/mk"
(cd "$T" && exec python3 -m http.server 18080 --bind 127.0.0.1) >/dev/null 2>&1 & sleep 1
pass=0; fail=0; ok(){ echo "  ✔ $*"; pass=$((pass+1)); }; ng(){ echo "  ✘ $*"; fail=$((fail+1)); }
export CUSTHUB_BASE=http://127.0.0.1:18080/site CUSTHUB_HOME=$T/home CUSTHUB_SVC_DRY=1 CUSTHUB_SVC_KIND=systemd CUSTHUB_JOIN_ARGS="--wait 3"
o=$(curl -fsSL $CUSTHUB_BASE/latest/download/custhub3-join.sh | sh 2>&1)
echo "$o" | grep -q "platform $P" && echo "$o" | grep -q "Join code: [0-9A-Z]\{3\}-[0-9A-Z]\{3\}" && ok "curl … | sh: detected $P, downloaded, verified, join showed the join code" || ng "output: $o"
cmp -s "$T/custhub" "$T/home/custhub" && grep -q "^github none/none$" "$T/home/node/conf" && ok "binary installed in the install directory, conf contains the repository from the seed" || ng "incorrect installation result"
[ -f "$T/home/node/dry/pid" ] && kill $(cat "$T/home/node/dry/pid") 2>/dev/null; rm -rf "$T/home"
printf 'x' >>"$T/site/download/v0.3.0/custhub3-0.3.0-$P"
o=$(curl -fsSL $CUSTHUB_BASE/latest/download/custhub3-join.sh | sh 2>&1); c=$?
echo "$o" | grep -q "sha512 does not match the release manifest, aborting" && [ $c != 0 ] && [ ! -e "$T/home/custhub" ] && ok "modified binary: not installed" || ng "modified binary: $c $o"
echo "== result: passed $pass, failed $fail"; [ $fail = 0 ]
IN
if [ -n "$WH" ]; then
  echo "== PowerShell version ($WH)"
  T=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$T"' EXIT
  OUTDIR=$T/b VER=0.3.0 ONLY=win-x64 ./build.sh release >/dev/null || exit 1
  ssh-keygen -q -t ed25519 -N '' -C master -f "$T/mk"
  mk_site "$T/site" win-x64 "$T/b/custhub3-0.3.0-win-x64.exe" "$T/mk"
  PT=$((20000 + RANDOM % 20000))
  (cd "$T" && exec python3 -m http.server "$PT" --bind 0.0.0.0) >/dev/null 2>&1 & sleep 1
  PS='$env:CUSTHUB_BASE="http://'$ME:$PT'/site"; $env:CUSTHUB_HOME="$env:TEMP\chj"; $env:CUSTHUB_SVC_DRY="1"; $env:CUSTHUB_JOIN_ARGS="--wait 3"; [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); irm "$env:CUSTHUB_BASE/latest/download/custhub3-join.ps1" | iex; $p = Get-Content "$env:TEMP\chj\node\dry\pid" -ErrorAction SilentlyContinue; if ($p) { Stop-Process -Id $p -Force -ErrorAction SilentlyContinue }; Start-Sleep 1; "installed: " + (Test-Path "$env:TEMP\chj\custhub.exe"); Remove-Item -Recurse -Force "$env:TEMP\chj" -ErrorAction SilentlyContinue'
  o=$(ssh "$WH" "powershell -NoProfile -ExecutionPolicy Bypass -EncodedCommand $(printf '%s' "$PS" | iconv -f UTF-8 -t UTF-16LE | base64)" 2>&1 | tr -d '\r')
  if echo "$o" | grep -q "platform win-x64" && echo "$o" | grep -q "Join code: [0-9A-Z]\{3\}-[0-9A-Z]\{3\}" && echo "$o" | grep -q "installed: True"; then echo "  ✔ irm … | iex: detected win-x64, downloaded, verified SHA512, join showed the join code"; else echo "  ✘ output: $o"; rc=1; fi
fi
exit $rc
