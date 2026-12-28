#!/usr/bin/env bash
# Build custhub(v3, 0.3 series)
#   ./build.sh            Build ./mesh on this machine(for development / testing); environment variables: OUT output path, VER version(default 0.0.0), PLAT platform name(default dev), CC compiler
#   ./build.sh release    Cross-compile all release targets → ${OUTDIR:-dist/out}/custhub3-<version>-<platform>[.exe], version from VERSION(VER overrides), ONLY=platform-name-prefix builds a subset
#     Cross-compile in one place: zig cc(POSIX targets statically link musl; Windows uses zig's bundled mingw, links Win10's built-in UCRT, minimum Win10 1809)
# Core uses only C99 + platform modules(design-v3 §0): POSIX targets link plat_posix.c, Windows links plat_win.c; cryptography uses only Monocypher 4.0.2 in vendor/
set -euo pipefail
cd "$(dirname "$0")"
[ -n "${CUSTHUB_PREBUILT:-}" ] && [ "${1:-}" != release ] && [ -z "${OUT:-}${VER:-}${PLAT:-}" ] && [ -x mesh ] && exit 0   # Parallel tests: already built in the container, skip rebuilding per suite(concurrent writes to the same file cause corruption)
CORE=(src/main.c src/util.c src/b64.c src/noise.c src/link.c src/hop.c src/disc.c src/qual.c src/punch.c src/nat.c src/map.c src/fwd.c src/dht.c src/dnsseed.c src/udp.c src/bench.c src/file.c src/exec.c src/info.c src/events.c src/upnp.c src/app.c src/pass.c src/grant.c src/mcp.c src/mcp_json.c src/mcp_http.c src/svc.c src/rel.c src/join.c src/kdf.c src/sh.c src/sig.c src/key.c src/sshsig.c src/tui.c src/alias.c src/l10n.c src/vendor/monocypher.c src/vendor/monocypher-ed25519.c src/vendor/ikcp.c)
[ "${1:-}" != sources ] || { printf '%s\n' "${CORE[@]}"; exit 0; }
CF=(-std=c99 -Wall -Wextra -Wno-unused-parameter)

if [ "${1:-}" != release ]; then
  # new interface texts go into the catalog; problems are only reported here, dist/ship.sh refuses to release with them
  if [ -z "${OUT:-}" ] && [ -w src/l10n.inc ] && command -v python3 >/dev/null; then python3 tools/l10n.py collect; python3 tools/l10n.py check | tail -n 5 || true; fi
  W=; ${CC:-cc} --version 2>/dev/null | grep -qi "gcc\|free software" && W=-Wno-format-truncation   # gcc: snprintf truncation is intentional(truncate if it does not fit), suppress warning
  ${CC:-cc} "${CF[@]}" -O2 $W -D_DEFAULT_SOURCE -D_DARWIN_C_SOURCE -D_POSIX_C_SOURCE=200809L \
    -DCH_VERSION="\"${VER:-0.0.0}\"" -DCH_PLAT="\"${PLAT:-dev}\"" -o "${OUT:-mesh}" src/mesh_main.c "${CORE[@]}" src/plat_posix.c
  echo "${OUT:-mesh} ($(wc -c <"${OUT:-mesh}" | tr -d ' ') bytes)"
  exit 0
fi

V=${VER:-$(tr -d ' \n' <VERSION)}
[[ $V =~ ^[0-9]{1,4}$ || $V =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]] || { echo "invalid version: $V(enter a number, e.g. 37; legacy three-part format also accepted)" >&2; exit 1; }
OUT=${OUTDIR:-dist/out}; mkdir -p "$OUT"
RF=("${CF[@]}" -Os -ffunction-sections -fdata-sections -DNDEBUG -DCH_VERSION="\"$V\"")
b(){  # b zig-target platform-name [extra arguments…]
  local t=$1 n=$2; shift 2
  case $n in ${ONLY:-}*) ;; *) return 0 ;; esac
  local ext= plat=(src/plat_posix.c) libs=(); case $n in win*) ext=.exe; plat=(src/plat_win.c src/plat_win10.c); libs=(-lws2_32 -ladvapi32 -lshell32 -luser32 -liphlpapi) ;; esac
  local f="$OUT/custhub3-$V-$n$ext"
  zig cc -target "$t" "${RF[@]}" -DCH_PLAT="\"$n\"" "$@" -o "$f" src/mesh_main.c "${CORE[@]}" "${plat[@]}" ${libs[@]+"${libs[@]}"}
  rm -f "$f".pdb "${f%.exe}.pdb"
  if [ -n "$ext" ]; then   # Allow only DLLs bundled with Win10(check PE import table; WinHTTP is loaded on demand at runtime and absent from the table)
    local bad; bad=$(objdump -p "$f" | awk '/DLL Name:/{print $3}' | grep -viE '^(kernel32|ws2_32|advapi32|shell32|user32|iphlpapi|ucrtbase|api-ms-win-crt-[a-z0-9-]+)\.dll$' || true)
    [ -z "$bad" ] || { echo "$n depends on DLLs that may not ship with Win10: $bad" >&2; exit 1; }
  fi
  printf '%-14s %8s  %s\n' "$n" "$(wc -c <"$f" | tr -d ' ')" "$(shasum -a 256 "$f" | cut -d' ' -f1)"
}
# Win7 / 8 / 8.1(patch module plat_win7.c): mingw-w64 links msvcrt(bundled with Win7; zig's mingw only supports UCRT, which requires a patch on Win7), build in the container
b7(){  # b7 compiler-prefix platform-name
  local cc=$1 n=$2
  case $n in ${ONLY:-}*) ;; *) return 0 ;; esac
  local f="$OUT/custhub3-$V-$n.exe"
  docker image inspect custhub-mingw >/dev/null 2>&1 || printf 'FROM debian:bookworm-slim\nRUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq gcc-mingw-w64-x86-64 gcc-mingw-w64-i686 binutils-mingw-w64 >/dev/null && rm -rf /var/lib/apt/lists/*\n' | docker build -q -t custhub-mingw - >/dev/null
  docker run --rm -v "$PWD":/src:ro -v "$(cd "$OUT" && pwd)":/out -w /src custhub-mingw \
    "$cc-gcc" "${CF[@]}" -Os -fno-strict-aliasing -ffunction-sections -DNDEBUG -D__USE_MINGW_ANSI_STDIO=1 -D_WIN32_WINNT=0x0A00 \
    -DCH_VERSION="\"$V\"" -DCH_PLAT="\"$n\"" -Wl,--gc-sections -s -static -o "/out/${f##*/}" src/mesh_main.c "${CORE[@]}" src/plat_win.c src/plat_win7.c -lws2_32 -ladvapi32 -lshell32 -luser32 -liphlpapi
  local bad; bad=$(objdump -p "$f" | awk '/DLL Name:/{print $3}' | grep -viE '^(kernel32|ws2_32|advapi32|shell32|user32|iphlpapi|msvcrt)\.dll$' || true)
  [ -z "$bad" ] || { echo "$n depends on DLLs that may not ship with Win7: $bad" >&2; exit 1; }
  [ -s "$f" ] || { echo "$n was not built" >&2; exit 1; }
  printf '%-14s %8s  %s\n' "$n" "$(wc -c <"$f" | tr -d ' ')" "$(shasum -a 256 "$f" | cut -d' ' -f1)"
}
P=(-D_DEFAULT_SOURCE -Wl,--gc-sections -s -static)
b7 x86_64-w64-mingw32    win7-x64
b7 i686-w64-mingw32      win7-x86
b x86_64-windows-gnu      win-x64
b x86-windows-gnu         win-x86
b aarch64-macos           mac-arm64    -D_DEFAULT_SOURCE -D_DARWIN_C_SOURCE
b x86_64-macos            mac-x64      -D_DEFAULT_SOURCE -D_DARWIN_C_SOURCE
b x86_64-linux-musl       linux-amd64  "${P[@]}"
b aarch64-linux-musl      linux-arm64  "${P[@]}"
b arm-linux-musleabi      linux-armv5  "${P[@]}" -mcpu=arm926ej_s
b mips-linux-musleabi     linux-mips   "${P[@]}" -mcpu=mips32 -msoft-float
b mipsel-linux-musleabi   linux-mipsel "${P[@]}" -mcpu=mips32 -msoft-float
