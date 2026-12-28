#!/bin/bash
# Build a simulator app or an unsigned device app using only Xcode.
set -euo pipefail
cd "$(dirname "$0")/.."
sdk=${1:-iphonesimulator}
case "$sdk" in
    iphonesimulator) target="$(uname -m)-apple-ios16.0-simulator" ;;
    iphoneos) target=arm64-apple-ios16.0 ;;
    *) echo "usage: $0 [iphonesimulator|iphoneos]" >&2; exit 2 ;;
esac
out="${OUTDIR:-${TMPDIR:-/tmp}/custhub-ios-$sdk}/CustHub.app"
mkdir -p "$out"
version=$(tr -d '[:space:]' <VERSION)
core=()
while IFS= read -r source; do core+=("$source"); done < <(./build.sh sources)
xcrun --sdk "$sdk" clang -target "$target" -isysroot "$(xcrun --sdk "$sdk" --show-sdk-path)" \
    -std=c99 -D_DARWIN_C_SOURCE -DCH_VERSION="\"$version\"" -DCH_PLAT='"ios-arm64"' \
    -Os -Wall -Wextra -Wno-unused-parameter -fobjc-arc -fblocks -Wl,-dead_strip -Isrc \
    "${core[@]}" src/plat_posix.c ios/Node.c ios/MobileApp.m -o "$out/CustHub" \
    -framework UIKit -framework Foundation -framework PhotosUI -framework Photos \
    -framework UniformTypeIdentifiers -framework ImageIO
cp ios/Info.plist "$out/"
cp -R ios/zh-Hans.lproj "$out/"
plutil -insert CFBundleVersion -string "$version" "$out/Info.plist"
plutil -insert CFBundleShortVersionString -string "$version.0" "$out/Info.plist"
plutil -insert CFBundleSupportedPlatforms -json "$([ "$sdk" = iphoneos ] && echo '["iPhoneOS"]' || echo '["iPhoneSimulator"]')" "$out/Info.plist"
if [ "$sdk" = iphonesimulator ]; then codesign -fs - "$out"; fi
echo "$out"
