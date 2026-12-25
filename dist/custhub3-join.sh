#!/bin/sh
# custhub join (Linux / OpenWrt / macOS): curl -fsSL https://github.com/__REPO__/releases/latest/download/custhub3-join.sh | sh
#   Detect platform → fetch release manifest, platform binary, seed (direct GitHub → ghfast → gh-proxy; use whichever is available: curl / wget / uclient-fetch)
#   → verify the binary against the sha512 in the manifest → custhub join --seed (install in the install directory, register the system service, check in, show the join code)
#   Environment variables: CUSTHUB_BASE download URL (default https://github.com/__REPO__/releases), CUSTHUB_JOIN_ARGS extra arguments for join
#   Admin computers (user mode, no root): curl -fsSL …/custhub3-join.sh | CUSTHUB_JOIN_ARGS=--user sh
set -e
REPO=__REPO__
BASE=${CUSTHUB_BASE:-https://github.com/__REPO__/releases}   # When fetched from a machine at http://IP:port, this line already points to that machine
say(){ printf '%s\n' "$*" >&2; }
die(){ say "✘ $*"; exit 1; }
case "$(uname -s)/$(uname -m)" in
  Linux/x86_64|Linux/amd64)        PLAT=linux-amd64 ;;
  Linux/aarch64|Linux/arm64)       PLAT=linux-arm64 ;;
  Linux/armv5*|Linux/armv6*|Linux/armv7*|Linux/armv8l) PLAT=linux-armv5 ;;
  Linux/mips)                      PLAT=linux-mips ;;
  Linux/mips*)  # big-endian / little-endian
    if [ "$(printf I | od -An -tx2 | tr -d ' ')" = 4900 ]; then PLAT=linux-mips; else PLAT=linux-mipsel; fi ;;
  Darwin/arm64)                    PLAT=mac-arm64 ;;
  Darwin/x86_64)                   PLAT=mac-x64 ;;
  *) die "unsupported machine: $(uname -s) $(uname -m)" ;;
esac
ANDROID=; [ -f /system/bin/getprop ] && { ANDROID=1; export TMPDIR=/data/local/tmp; }   # Android: run in adb shell, no sudo
T=$(mktemp -d 2>/dev/null || mktemp -d -t custhub); trap 'rm -rf "$T"' EXIT
fetch(){  # fetch URL output_file: try direct access, then two mirrors accessible from China
  for p in "" https://ghfast.top/ https://gh-proxy.com/; do
    case $1 in https://github.com/*) ;; *) [ -n "$p" ] && continue ;; esac
    if command -v curl >/dev/null 2>&1; then curl -fsSL --connect-timeout 15 --max-time 300 -o "$2" "$p$1" 2>/dev/null && return 0; fi
    if command -v wget >/dev/null 2>&1; then wget -q -T 30 -O "$2" "$p$1" 2>/dev/null && return 0; fi
    if command -v uclient-fetch >/dev/null 2>&1; then uclient-fetch -q -T 30 -O "$2" "$p$1" 2>/dev/null && return 0; fi
  done
  return 1
}
sha512(){ if command -v sha512sum >/dev/null 2>&1; then sha512sum "$1"; elif command -v shasum >/dev/null 2>&1; then shasum -a 512 "$1"; elif command -v openssl >/dev/null 2>&1; then openssl dgst -sha512 -r "$1"; else return 1; fi | cut -d' ' -f1; }
say "custhub join: platform $PLAT"
fetch "$BASE/latest/download/custhub3.release" "$T/rel" || die "cannot fetch release manifest (network down?)"
V=$(sed -n 's/^version //p' "$T/rel"); L=$(grep "^file $PLAT " "$T/rel" || true)
[ -n "$V" ] && [ -n "$L" ] || die "no binary for $PLAT in the release manifest"
EXT=; case $PLAT in win*) EXT=.exe ;; esac
say "  version $V, downloading binary…"
fetch "$BASE/download/v$V/custhub3-$V-$PLAT$EXT" "$T/custhub" || die "cannot download binary"
fetch "$BASE/latest/download/custhub3.seed" "$T/seed" || die "cannot download seed"
WANT=$(echo "$L" | cut -d' ' -f4); GOT=$(sha512 "$T/custhub" || true)
if [ -z "$GOT" ]; then
  [ "$(wc -c <"$T/custhub" | tr -d ' ')" = "$(echo "$L" | cut -d' ' -f3)" ] || die "download incomplete, aborting installation"
  say "  (no sha512 tool on this machine, only the size was checked)"
elif [ "$GOT" != "$WANT" ]; then die "binary sha512 does not match the release manifest, aborting installation"
fi
chmod +x "$T/custhub"
case " ${CUSTHUB_JOIN_ARGS:-} " in *" --user "*) USERMODE=1 ;; *) USERMODE= ;; esac   # user mode (admin computers): no sudo
if [ "$(id -u)" = 0 ] || [ -n "$USERMODE$ANDROID" ]; then "$T/custhub" join --seed "$T/seed" ${CUSTHUB_JOIN_ARGS:-}
elif command -v sudo >/dev/null 2>&1; then say "  administrator rights needed (asks for your login password once)"; sudo "$T/custhub" join --seed "$T/seed" ${CUSTHUB_JOIN_ARGS:-}
else die "root rights needed"
fi
