#!/usr/bin/env bash
# Build and sign an ARM64 AXIS pilot into a new directory.
set -euo pipefail

if [ "$#" -ne 5 ]; then
  echo 'Usage: axis-pilot.sh AXIS_CHECKOUT OUTPUT_DIRECTORY VERSION "NODE NODE" MASTER_PUBLIC_KEY_FILE' >&2
  exit 2
fi
mesh_dir=$(cd "$(dirname "$0")/.." && pwd)
axis_root=$(cd "$1" && pwd)
output=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
version=$3
master=$(cat "$5")
read -r -a nodes <<< "$4"
[[ $version =~ ^[1-9][0-9]{0,3}$ ]] || { echo "Invalid CustHub release version: $version" >&2; exit 2; }
[[ $4 != *$'\n'* && $4 != *$'\r'* && -n ${nodes[0]:-} ]] || { echo "Specify at least one pilot node" >&2; exit 2; }
for node in "${nodes[@]}"; do
  [[ $node =~ ^[A-Za-z0-9_-]{1,31}$ ]] || { echo "Invalid pilot node name: $node" >&2; exit 2; }
done
[ "$(uname -s):$(uname -m)" = Darwin:arm64 ] || { echo "Build the two ARM64 packages on an ARM64 Mac" >&2; exit 2; }
[ ! -e "$output" ] && [ ! -L "$output" ] || { echo "Output already exists: $output" >&2; exit 2; }

stage=$(mktemp -d "$output.stage.XXXXXX")
trap 'rm -rf -- "$stage"' EXIT
mac="$stage/custhub3-$version-mac-arm64"
linux="$stage/custhub3-$version-linux-arm64"
AXIS_ROOT="$axis_root" AXIS_TARGET=native CC=cc OUT="$mac" VER="$version" PLAT=mac-arm64 "$mesh_dir/build.sh"
AXIS_ROOT="$axis_root" AXIS_TARGET=linux-arm64 OUT="$linux" VER="$version" PLAT=linux-arm64 "$mesh_dir/build.sh"
[ "$("$mac" version)" = "custhub $version mac-arm64" ]
"$mac" key release "$version" "$mac" "$linux" --only "${nodes[*]}" --master "$master" --out "$stage/custhub3.release"

for checkout in "$mesh_dir" "$axis_root"; do
  label=CustHub
  [ "$checkout" != "$axis_root" ] || label=AXIS
  revision=$(git -C "$checkout" rev-parse HEAD)
  [ -z "$(git -C "$checkout" status --porcelain --untracked-files=no)" ] || revision="$revision (tracked changes)"
  printf '%s %s\n' "$label" "$revision"
done > "$stage/source-revisions.txt"

mv "$stage" "$output"
echo "Signed ARM64 pilot package: $output"
