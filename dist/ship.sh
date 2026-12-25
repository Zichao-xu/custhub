#!/usr/bin/env bash
# End-to-end release: dist/ship.sh "<public repo commit message>"
#   Staged rollout: CANARY="A-1 A-10" dist/ship.sh "..." upgrades only these machines
#   Then release to everyone under the next version number: machines up to v43 without GitHub access do not notice a manifest signed again for the same version
set -euo pipefail
cd "$(dirname "$0")/.."
MSG=${1:?Usage: dist/ship.sh "<public repo commit message>"}
REPO=${REPO:-Zichao-xu/custhub}
PUB=${PUB:-$HOME/.custhub-pub}
V=$(tr -d ' \n' <VERSION)
[ "$(git branch --show-current)" = main ] || { echo "Release only from main (currently on $(git branch --show-current)): merge into main first" >&2; exit 1; }
[ -z "$(git status --porcelain -- .)" ] || { echo "Uncommitted changes, commit first" >&2; git status --short -- . >&2; exit 1; }
ssh-add -L 2>/dev/null | grep -q " custhub-master$" || { echo "Master key not unlocked: run custhub key unlock first" >&2; exit 1; }
gh release view "v$V" -R "$REPO" >/dev/null 2>&1 && { echo "v$V already released, update VERSION first" >&2; exit 1; }
echo "== Languages"
tools/l10n.py sync || { echo "Some texts could not be translated, release aborted" >&2; exit 1; }
tools/l10n.py check || exit 1
git diff --quiet -- src/l10n.inc || git commit -q -m "Update translations" -- src/l10n.inc
export REPO
MASTER=$(ssh-add -L | awk '$NF=="custhub-master"{print $1,$2}')
export MASTER
[ "$(gh variable get CUSTHUB_MASTER_PUBLIC -R "$REPO")" = "$MASTER" ] || { echo "Check the public signing key configured in Actions" >&2; exit 1; }
echo "== Public repo $PUB"
[ -d "$PUB/.git" ] || git clone -q "https://github.com/$REPO.git" "$PUB"
test -z "$(git -C "$PUB" status --porcelain)"
test "$(git -C "$PUB" branch --show-current)" = main
git -C "$PUB" pull -q --ff-only
git ls-files -z . | rsync -a --from0 --files-from=- ./ "$PUB/"
# Also delete locally removed files from the public repo
( cd "$PUB" && git ls-files -z | while IFS= read -r -d '' f; do [ -e "$OLDPWD/$f" ] || git rm -q -- "$f"; done )
git -C "$PUB" add -A
test "$(git -C "$PUB" write-tree)" = "$(git rev-parse HEAD:src/mesh)"
pushed=no
if git -C "$PUB" diff --cached --quiet; then echo "   No changes"; else
  git -C "$PUB" -c user.name=Zichao-xu -c user.email=86253726+Zichao-xu@users.noreply.github.com commit -q -m "$V: $MSG"
  git -C "$PUB" push -q; pushed=yes; echo "   Pushed"; fi
sha=$(git -C "$PUB" rev-parse HEAD)
test "$(git -C "$PUB" rev-parse HEAD^{tree})" = "$(git rev-parse HEAD:src/mesh)"
find_build(){
  gh run list -R "$REPO" -w release.yml --commit "$sha" --branch main --json displayTitle,databaseId --jq '[.[]|select(.displayTitle=="Build and test")][0].databaseId // empty'
}
# A push can take a while to appear in the run list. Never dispatch a second build for it.
run=$(find_build)
if [ -z "$run" ] && [ "$pushed" = no ]; then
  gh workflow run release.yml --ref main -R "$REPO" -f run=
fi
for delay in 1 2 4 8 16 32; do
  [ -z "$run" ] || break
  sleep "$delay"
  run=$(find_build)
done
: "${run:?Build not visible yet. Check Actions and retry ship.}"
gh run watch "$run" -R "$REPO" --exit-status --interval 20 --compact
rm -rf dist/out
gh run download "$run" -R "$REPO" -n candidate -D dist/out
dist/release.sh sign
encode(){ base64 <"$1" | tr -d '\n'; }
url=$(gh workflow run release.yml --ref main -R "$REPO" -f run="$run" -f manifest="$(encode dist/out/custhub3.release)" -f seed="$(encode dist/out/custhub3.seed)")
echo "$url"
gh run watch "${url##*/}" -R "$REPO" --exit-status --compact
gh release view "v$V" -R "$REPO" --json url -q .url
