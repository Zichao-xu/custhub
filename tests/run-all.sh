#!/usr/bin/env bash
# Build with gcc and run all POSIX acceptance tests in a Debian container (requires docker on this machine): tests/run-all.sh [suite …]
#   No suite names = all; mount only this directory (runs anywhere); run suites in parallel (JOBS=parallelism), run those changing global network settings separately
#   SYS_ADMIN: nat-test needs network namespaces (to simulate routers)
set -e
ALL="purity pass-test core-test proxy-test role-test v6-test lan-test punch-test nat-test map-test fwd-test alias-test dht-test dns-test udp-test net-test decentral-test file-test exec-test alerts-test sh-test upnp-test rel-test hp-test join-test admin-test group-test tui-test android-test"
if [ "${1:-}" != inside ]; then
  cd "$(dirname "$0")/.."
  [ $# -gt 0 ] || set -- $ALL
  exec docker run --rm --cap-add=NET_ADMIN --cap-add=SYS_ADMIN --security-opt apparmor=unconfined --sysctl net.ipv4.ip_local_port_range="50000 65000" -v "$PWD":/src:ro debian:bookworm-slim bash /src/tests/run-all.sh inside "$@"
fi
shift
export DEBIAN_FRONTEND=noninteractive
for k in 1 2 3; do                                     # Install dependencies: retry on network glitches; report failure clearly before exiting
  apt-get update -qq >/tmp/apt.log 2>&1 && apt-get install -y -qq gcc libc6-dev python3 openssh-client perl procps curl sudo iproute2 iptables >>/tmp/apt.log 2>&1 && break
  [ $k = 3 ] && { echo "Failed to install dependencies in container (network?):"; tail -5 /tmp/apt.log; exit 1; }; sleep 5
done
mkdir -p /w && cp -r /src /w/mesh && cd /w/mesh && rm -f mesh
CC=gcc ./build.sh 2>/tmp/build.err || { echo "Build failed:"; grep -A3 "error" /tmp/build.err | head -20; exit 1; }; grep -c "warning:" /tmp/build.err | sed "s/^/gcc warnings: /"; grep "warning:" /tmp/build.err | sed "s/^/  /"
# Run in parallel (random ports and separate temporary directories per suite to avoid interference); run suites changing global settings separately: net-test (add loopback latency) punch-test (firewall drops RST) group-test (install to /opt, create user group)
# Move system-assigned ephemeral ports to 50000 and above (docker --sysctl above) so other connections cannot claim suite listening ports 20000~41000 first
SERIAL=" net-test punch-test nat-test map-test group-test android-test "
J=${JOBS:-$(( $(nproc) + 2 ))}
run1(){ CC=gcc CUSTHUB_PREBUILT=1 PORT_BASE=$2 tests/"$1".sh >"/tmp/$1.out" 2>&1 && echo 0 >"/tmp/$1.rc" || echo 1 >"/tmp/$1.rc"; }   # Non-overlapping port range per suite (1000 ports starting at PORT_BASE)
i=0
for t in "$@"; do
  i=$((i + 1))
  [ "$t" = purity ] && continue
  case "$SERIAL" in *" $t "*) continue ;; esac
  while [ "$(jobs -rp | wc -l)" -ge "$J" ]; do sleep 0.2; done
  run1 "$t" $((20000 + i * 1000)) &
done
wait
i=0; for t in "$@"; do i=$((i + 1)); case "$SERIAL" in *" $t "*) run1 "$t" $((20000 + i * 1000)) ;; esac; done
rc=0
for t in "$@"; do                                      # Report in original order
  printf '%-11s ' "$t"
  if [ "$t" = purity ]; then tests/purity.sh || rc=1; continue; fi
  grep -E "^== result: " "/tmp/$t.out" || { echo "(incomplete)"; rc=1; }
  grep -qE "failed [1-9]" "/tmp/$t.out" && rc=1
  [ "$(cat "/tmp/$t.rc" 2>/dev/null)" = 0 ] || rc=1
  grep -E "✘" "/tmp/$t.out" | head -5
done
exit $rc
