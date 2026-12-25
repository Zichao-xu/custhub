#!/usr/bin/env bash
# Build and publish only through Actions. The admin machine only signs.
set -euo pipefail
cd "$(dirname "$0")/.."
REPO=${GITHUB_REPOSITORY:-${REPO:?}}
V=$(cat VERSION)
O=dist/out
case ${1:-} in
package)
for f in custhub3-join.sh custhub3-join.ps1; do sed "s#__REPO__#$REPO#g" "dist/$f" >"$O/$f"; done
# Keep the Windows script ASCII-only: PowerShell 2.0 on Win7 decodes downloaded scripts as GBK (ignores the response charset), so Chinese comments can swallow a newline and drop the next line of code
#   Strip full-line comments and trailing comments containing Chinese (prompts are already base64), then check again
perl -ne 'next if /^\s*#/; s/[ \t]+#[^\x27"\n]*// if /[^\x00-\x7f]/; print' "$O/custhub3-join.ps1" >"$O/j.tmp" && mv "$O/j.tmp" "$O/custhub3-join.ps1"
LC_ALL=C grep -n '[^ -~	]' "$O/custhub3-join.ps1" && { echo "custhub3-join.ps1 still contains non-ASCII characters (lines above), aborting release" >&2; exit 1; }
for f in custhub3-join.sh custhub3-join.ps1; do cp "$O/$f" "$O/custhub3-$V-${f#custhub3-}"; done
git archive --prefix="custhub-$V/" --format=tar.gz HEAD >"$O/custhub3-$V-src.tar.gz"
;;
sign)
  ./build.sh >/dev/null
  # CANARY="A-1 A-10": only these machines upgrade. See ship.sh
  ./mesh key release "$V" "$O"/custhub3-"$V"-* ${CANARY:+--only "$CANARY"} --out "$O/custhub3.release" --master "$MASTER"
  if [ -n "${CUSTHUB_SEED_FILE:-}" ]; then
    cp "$CUSTHUB_SEED_FILE" "$O/custhub3.seed"
  else
    entry=${CUSTHUB_SEED_ENTRY:-$(cat dist/seed-entry)}
    : "${entry:?Missing public entry names}"
    ./mesh key seed --github "$REPO" --entry "$entry" --out "$O/custhub3.seed"
  fi
;;
verify) ;;
*) echo "Usage: dist/release.sh package|sign|verify" >&2; exit 2 ;;
esac
cd "$O"
files=(custhub3-"$V"-*)
test "${#files[@]}" = 14
for name in win{7,}-x{64,86}.exe mac-{arm64,x64} linux-{amd64,arm64,armv5,mips,mipsel} src.tar.gz; do
  test -s "custhub3-$V-$name"
done
for ext in sh ps1; do cmp "custhub3-$V-join.$ext" "custhub3-join.$ext"; done
[ "$1" != package ] || exit 0
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
printf 'master %s\n' "${MASTER:?Missing master public key}" >"$tmp/allowed"
verify(){
  sed '1,/^--end--$/d' "$1" >"$tmp/sig"
  sed '/^--end--$/q' "$1" | ssh-keygen -Y verify -f "$tmp/allowed" -I master -n "$2" -s "$tmp/sig"
}
grep -Fxq "github $REPO" custhub3.seed
grep -Fxq "version $V" custhub3.release
awk '/^master /{print $1,$2,$3}' custhub3.seed | diff - "$tmp/allowed"
if grep -q 'host=' custhub3.seed; then echo "Seed contains host names" >&2; exit 1; fi
sed '1,/^--trust--$/d' custhub3.seed >"$tmp/trust"
verify "$tmp/trust" custhub-mesh-trust
verify custhub3.release custhub-rel
if [ "$1" = sign ] && [ -z "${CUSTHUB_SEED_FILE:-}" ]; then
  awk '/^hint /{a[$2]=1;n++} /^node / && ($3 in a){print $2;c++} END{if(!n || n!=c)exit 1}' custhub3.seed | sort >"$tmp/names"
  printf '%s\n' "$entry" | tr ', ' '\n' | grep -v '^$' | sort | diff - "$tmp/names"
fi
for f in "${files[@]}"; do
  p=${f#custhub3-$V-}
  echo "file ${p%.exe} $(wc -c <"$f" | tr -d ' ') $(shasum -a 512 "$f" | cut -d' ' -f1)"
done | sort >"$tmp/files"
grep '^file ' custhub3.release | sort | diff - "$tmp/files"
