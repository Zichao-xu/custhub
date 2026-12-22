#!/usr/bin/env bash
# Core purity check(design-v3 §0 rule 3): no #if in core files, only C99 standard headers and project headers allowed
#   Skip platform modules plat_*.c(platform differences belong there)
set -u                                                  # no pipefail: "x | grep -q" would fail at random when grep leaves first
cd "$(dirname "$0")/.."
std='assert|ctype|errno|limits|stdarg|stddef|stdint|stdio|stdlib|string|time'
bad=0
for f in src/*.c src/*.h; do
  case $f in src/plat_*.c) continue ;; esac
  if grep -nE '^\s*#\s*(if|ifdef|ifndef|elif)' "$f" | grep -vE '#ifndef (MESH|PLAT)_H$|#ifndef [A-Z_]+_H$' ; then echo "  ✘ $f contains conditional compilation"; bad=1; fi
  if grep -nE '^\s*#\s*include\s*<' "$f" | grep -vE "<($std)\.h>"; then echo "  ✘ $f includes system headers"; bad=1; fi
done
[ $bad = 0 ] && echo "  ✔ Core purity: no conditional compilation, only C99 standard headers" || exit 1
