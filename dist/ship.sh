#!/usr/bin/env bash
# End-to-end release: dist/ship.sh "<public repo commit message>"
#   1 On main, with a clean working tree in this directory (only committed content ships)
#   2 All acceptance tests (tests/run-all.sh) must pass, stop on any failure, no release
#   3 Sync to the local public repo copy (PUB, default ~/.custhub-pub, clone if missing), commit and push
#   4 dist/release.sh publishes the GitHub Release (master key must be unlocked in ssh-agent, colima must be running)
set -euo pipefail
cd "$(dirname "$0")/.."
MSG=${1:?Usage: dist/ship.sh "<public repo commit message>"}
REPO=${REPO:-Zichao-xu/custhub}
PUB=${PUB:-$HOME/.custhub-pub}
LOG=${TMPDIR:-/tmp}/custhub-ship; mkdir -p "$LOG"
V=$(tr -d ' \n' <VERSION)
[ "$(git branch --show-current)" = main ] || { echo "Release only from main (currently on $(git branch --show-current)): merge into main first" >&2; exit 1; }
[ -z "$(git status --porcelain -- .)" ] || { echo "Uncommitted changes, commit first" >&2; git status --short -- . >&2; exit 1; }
ssh-add -L 2>/dev/null | grep -q " custhub-master$" || { echo "Master key not unlocked: run custhub key unlock first" >&2; exit 1; }
gh release view "v$V" -R "$REPO" >/dev/null 2>&1 && { echo "v$V already released, update VERSION first" >&2; exit 1; }
echo "== Languages"
tools/l10n.py sync || { echo "Some texts could not be translated, release aborted" >&2; exit 1; }
tools/l10n.py check || exit 1
git diff --quiet -- src/l10n.inc || git commit -q -m "Update translations" -- src/l10n.inc
echo "== Acceptance tests $V (log $LOG/suite.log)"
s=$(date +%s)
if ! tests/run-all.sh >"$LOG/suite.log" 2>&1 || grep -qE "failed [1-9]|incomplete" "$LOG/suite.log"; then
  echo "Not all acceptance tests passed, release aborted:" >&2; grep -E "failed [1-9]|incomplete|✘" "$LOG/suite.log" >&2; exit 1; fi
echo "   All passed ($(( $(date +%s) - s )) seconds)"
echo "== Public repo $PUB"
[ -d "$PUB/.git" ] || git clone -q "https://github.com/$REPO.git" "$PUB"
git -C "$PUB" pull -q --ff-only
git ls-files -z . | rsync -a --from0 --files-from=- ./ "$PUB/"
# Also delete locally removed files from the public repo
( cd "$PUB" && git ls-files -z | while IFS= read -r -d '' f; do [ -e "$OLDPWD/$f" ] || git rm -q -- "$f"; done )
git -C "$PUB" add -A
if git -C "$PUB" diff --cached --quiet; then echo "   No changes"; else
  git -C "$PUB" -c user.name=Zichao-xu -c user.email=86253726+Zichao-xu@users.noreply.github.com commit -q -m "$V: $MSG"
  git -C "$PUB" push -q; echo "   Pushed"; fi
echo "== Release"
dist/release.sh "$REPO" >"$LOG/release.log" 2>&1 || { echo "Release failed:" >&2; tail -8 "$LOG/release.log" >&2; exit 1; }
grep -m1 "releases/tag" "$LOG/release.log"
