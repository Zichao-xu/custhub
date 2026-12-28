#!/usr/bin/env bash
# Optional browser transport. Only the build machine needs zig.
set -euo pipefail
cd "$(dirname "$0")/.."
out=${OUTDIR:-web/out}
mkdir -p "$out"
flags=(-std=c99 -Wall -Wextra -Wno-unused-parameter -Isrc -ffunction-sections -fdata-sections)
if [[ $(uname) == Darwin ]]; then gc=-Wl,-dead_strip; else gc=-Wl,--gc-sections; fi
"${CC:-cc}" -Os "${flags[@]}" "$gc" web/bridge.c src/dht.c src/util.c src/b64.c -o "$out/custhub-web"
zig cc -target wasm32-wasi -mexec-model=reactor -Oz "${flags[@]}" -Wl,--gc-sections -Wl,--strip-all \
    web/guest.c src/noise.c src/pass.c src/sshsig.c src/util.c src/b64.c \
    src/vendor/monocypher.c src/vendor/monocypher-ed25519.c -o "$out/guest.wasm"
cp web/index.html web/drop.css web/drop.js web/client.js web/console.html web/console.css web/console.js web/zh-CN.json custhub.svg "$out/"
