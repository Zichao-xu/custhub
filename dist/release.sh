#!/usr/bin/env bash
# Release (0.3 series): dist/release.sh <owner/repository> [--node admin node directory] [--seed seed file | --no-seed] [--only "names …"] [--dry]
#   First network setup: release with --no-seed first (relays need to download the program to generate keys), then sign the member list, generate the seed and add it with gh release upload v<version> custhub3.seed
#   1 Build all release targets (build.sh release, version from VERSION)
#   2 Use the master key in ssh-agent (run custhub key unlock first) to sign the release manifest custhub3.release and generate custhub3.seed (current member list; use --seed for an existing seed on first setup)
#   3 Fill in the repository name in the bootstrap scripts custhub3-join.sh / .ps1
#   4 gh release create v<version> (--dry runs only 1~3, artifacts in dist/out)
set -euo pipefail
cd "$(dirname "$0")/.."
REPO=${1:?usage: dist/release.sh <owner/repository> [--node node directory] [--only "names …"] [--dry]}; shift
NODE=; ONLY=; DRY=0; SEED=; MA=()
while [ $# -gt 0 ]; do case $1 in
  --node) NODE=$2; shift 2 ;; --only) ONLY=$2; shift 2 ;; --dry) DRY=1; shift ;; --seed) SEED=$2; shift 2 ;; --no-seed) SEED=-; shift ;;
  *) echo "unknown argument $1" >&2; exit 2 ;; esac; done
[[ $REPO =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || { echo "invalid repository name: $REPO" >&2; exit 2; }
V=$(tr -d ' \n' <VERSION)
# The seed is public and includes only designated entry machines (servers with fixed public addresses): set CUSTHUB_SEED_ENTRY or use dist/seed-entry (untracked)
ENTRY=${CUSTHUB_SEED_ENTRY:-$(cat dist/seed-entry 2>/dev/null || true)}
[ -n "$ENTRY$SEED" ] || { echo "no public seed entries specified: list them in dist/seed-entry (e.g. A-1,A-2)" >&2; exit 1; }
O=dist/out; rm -rf "$O"; mkdir -p "$O"
echo "== building $V"
OUTDIR=$O ./build.sh release
./build.sh >/dev/null                                    # Local build for signing
K=(./mesh key); [ -n "$NODE" ] && K+=(--dir "$NODE")
ssh-add -L 2>/dev/null | grep -q " custhub-master$" || { echo "master key locked: run ./mesh key unlock (or custhub key unlock) first" >&2; exit 1; }
[ -n "$SEED" ] && [ "$SEED" != - ] && { head -1 "$SEED" | grep -q "^custhub-seed v1$" || { echo "$SEED is not a seed" >&2; exit 1; }; M=$(sed -n "s/^master //p" "$SEED" | cut -d" " -f1,2); MA=(--master "$M"); }
# No seed or node (first network setup): use the master public key unlocked in the agent
[ ${#MA[@]} -eq 0 ] && [ -z "$NODE" ] && MA=(--master "$(ssh-add -L | grep " custhub-master$" | head -1 | cut -d" " -f1,2)")
# Include join scripts and source in the manifest too: each machine caches all latest release artifacts and can serve them via http://IP:port to machines without custhub
for f in custhub3-join.sh custhub3-join.ps1; do sed "s#__REPO__#$REPO#g" "dist/$f" >"$O/$f"; done
# Keep the Windows script ASCII-only: PowerShell 2.0 on Win7 decodes downloaded scripts as GBK (ignores the response charset), so Chinese comments can swallow a newline and drop the next line of code
#   Strip full-line comments and trailing comments containing Chinese (prompts are already base64), then check again
perl -ne 'next if /^\s*#/; s/[ \t]+#[^\x27"\n]*// if /[^\x00-\x7f]/; print' "$O/custhub3-join.ps1" >"$O/j.tmp" && mv "$O/j.tmp" "$O/custhub3-join.ps1"
LC_ALL=C grep -n '[^ -~	]' "$O/custhub3-join.ps1" && { echo "custhub3-join.ps1 still contains non-ASCII characters (lines above), aborting release" >&2; exit 1; }
for f in custhub3-join.sh custhub3-join.ps1; do cp "$O/$f" "$O/custhub3-$V-${f#custhub3-}"; done
( cd .. && git ls-files -z mesh | tar --null -T - -czf "mesh/$O/custhub3-$V-src.tar.gz" -s "#^mesh#custhub-$V#" )
echo "== signing release manifest and generating seed"
"${K[@]}" release "$V" "$O"/custhub3-"$V"-* ${ONLY:+--only "$ONLY"} --out "$O/custhub3.release" ${MA[@]+"${MA[@]}"}
if [ "$SEED" = - ]; then echo "(--no-seed: no seed this time)"; elif [ -n "$SEED" ]; then cp "$SEED" "$O/custhub3.seed"; else "${K[@]}" seed --github "$REPO" --entry "$ENTRY" --out "$O/custhub3.seed"; fi
! grep -q " host=" "$O"/custhub3.seed 2>/dev/null || { echo "seed member list still contains hostnames (host=), refusing to publish: update the member list once to remove them" >&2; exit 1; }
ls -l "$O"
[ $DRY = 1 ] && { echo "(--dry: not published)"; exit 0; }
gh release view "v$V" --repo "$REPO" >/dev/null 2>&1 && { echo "Release v$V already exists: update VERSION first" >&2; exit 1; }
gh release create "v$V" --repo "$REPO" --title "custhub v$V" --latest --notes "custhub v$V" "$O"/*
echo "published v$V ($REPO). Generate the join command (Windows 7 and later / Mac / Linux) with n in the UI or custhub line: the address is http://IP:port of a reachable machine on the network"
