#!/usr/bin/env bash
# Build with gcc and run all POSIX acceptance tests in a Debian container (requires docker on this machine): tests/run-all.sh [suite …]
#   No suite names = all; mount only this directory (runs anywhere); run suites in parallel (JOBS=parallelism), run those changing global network settings separately
#   SYS_ADMIN: nat-test needs network namespaces (to simulate routers)
set -e
ALL="purity pass-test core-test proxy-test role-test v6-test lan-test punch-test nat-test map-test fwd-test alias-test dht-test dns-test udp-test net-test decentral-test file-test exec-test alerts-test sh-test upnp-test rel-test hp-test join-test admin-test group-test tui-test android-test spread-test grant-test mcp-test mcp-entry-test"
# Reserve 1000 ports per suite. Keep the kernel's ephemeral ports above all suites.
suite_base() { echo $((20000 + $1 * 1000)); }
if [ "${1:-}" != inside ]; then
  suites=($ALL)
  ephemeral=$(suite_base $((${#suites[@]} + 1)))
  cd "$(dirname "$0")/.."
  [ $# -gt 0 ] || set -- $ALL
  image=$(docker build -q -t custhub-tests - <tests/deps.Dockerfile)
  volume=$(docker volume create)
  trap 'docker volume rm "$volume" >/dev/null' EXIT
  # Compile once, then give each container its own writable copy of the same build.
  docker run --rm -v "$PWD":/src:ro -v "$volume":/built "$image" bash -ec '
    cp -r /src /built/mesh
    cd /built/mesh
    rm -f mesh
    CC=gcc ./build.sh
  '
  launch(){
    docker run --rm --cap-add=NET_ADMIN --cap-add=SYS_ADMIN --security-opt apparmor=unconfined \
      --sysctl net.ipv4.ip_local_port_range="$ephemeral 65000" -e JOBS="${JOBS:-}" \
      -v "$volume":/built:ro "$image" bash /built/mesh/tests/run-all.sh inside "$@" &
    pids+=("$!")
  }
  # Firewall, routing, users and services must not leak between suites.
  shared=()
  pids=()
  for t in "$@"; do
    case "$t" in
      net-test|punch-test|nat-test|map-test|group-test|android-test) launch "$t" ;;
      *) shared+=("$t") ;;
    esac
  done
  if [ "${#shared[@]}" -gt 0 ]; then launch "${shared[@]}"; fi
  rc=0
  for pid in "${pids[@]}"; do wait "$pid" || rc=1; done
  exit "$rc"
fi
shift
mkdir -p /w
cp -r /built/mesh /w/
cd /w/mesh
J=${JOBS:-$(( $(nproc) + 2 ))}
run1(){
  # Never publish a test node's addresses. The DHT suite has its own loopback bootstrap.
  if [ "$1" = dht-test ]; then unset CUSTHUB_DHT_OFF; else export CUSTHUB_DHT_OFF=1; fi
  CC=gcc CUSTHUB_PREBUILT=1 PORT_BASE=$2 tests/"$1".sh >"/tmp/$1.out" 2>&1 && echo 0 >"/tmp/$1.rc" || echo 1 >"/tmp/$1.rc"; }   # Non-overlapping port range per suite (1000 ports starting at PORT_BASE)
for t in "$@"; do
  # Keep each suite on the same port range across full, isolated and targeted runs.
  i=0
  for name in $ALL; do
    i=$((i + 1))
    [ "$t" != "$name" ] || break
  done
  [ "$t" = purity ] && continue
  while [ "$(jobs -rp | wc -l)" -ge "$J" ]; do sleep 0.2; done
  run1 "$t" "$(suite_base "$i")" &
done
wait
rc=0
for t in "$@"; do                                      # Report in original order
  printf '%-11s ' "$t"
  if [ "$t" = purity ]; then tests/purity.sh || rc=1; continue; fi
  grep -E "^== result: " "/tmp/$t.out" || { echo "(incomplete)"; rc=1; }
  grep -qE "failed [1-9]" "/tmp/$t.out" && rc=1
  [ "$(cat "/tmp/$t.rc" 2>/dev/null)" = 0 ] || rc=1
  grep -E "✘" "/tmp/$t.out" | head -5
  if [ "$(cat "/tmp/$t.rc")" != 0 ]; then tail -60 "/tmp/$t.out"; fi
done
exit $rc
