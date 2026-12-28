#!/usr/bin/env bash
# Outbound via HTTP proxy(conf proxy): switch to proxy(CONNECT) after repeated direct failures, link handshakes and works normally; explain proxy refusals; dial directly as usual if no proxy is configured
#   Mock proxy(python): CONNECT 127.0.0.1:<fake port> → forward to the real listening port of r; direct dialing the fake port always fails(simulates proxy-only internet access)
set -u                                                  # no pipefail: "x | grep -q" would fail at random when grep leaves first
cd "$(dirname "$0")/.."
./build.sh >/dev/null || exit 1
M=$PWD/mesh
T=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; wait 2>/dev/null; [ -n "${KEEP:-}" ] && echo "Test directory: $T" || rm -rf "$T"' EXIT
pass=0; fail=0
ok(){ if eval "$2"; then pass=$((pass+1)); echo "  ✔ $1"; else fail=$((fail+1)); echo "  ✘ $1"; fi; }
wait_for(){ local s=$1; shift; for _ in $(seq $((s*4))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done; return 1; }
base=${PORT_BASE:-$((20000 + RANDOM % 20000))}; PR=$base FAKE=$((base+1)) PP=$((base+2)) PX=$((base+3))
export CUSTHUB_MESH_OBS_S=3600 CUSTHUB_IP6= CUSTHUB_DHT_OFF=1 CUSTHUB_NATF_OFF=1

cat >"$T/proxy.py" <<'PY'
import socket, sys, threading
lport, fake, real, mode = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
log = open(sys.argv[5], "a", buffering=1)
def pipe(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d: break
            b.sendall(d)
    except OSError: pass
    for s in (a, b):
        try: s.shutdown(socket.SHUT_RDWR)
        except OSError: pass
def one(c):
    h = b""
    while b"\r\n\r\n" not in h:
        d = c.recv(4096)
        if not d: c.close(); return
        h += d
    line = h.split(b"\r\n")[0].decode()
    log.write(line + "\n")
    if mode == "deny": c.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n"); c.close(); return
    meth, target, _ = line.split(" ")
    host, port = target.rsplit(":", 1)
    port = real if int(port) == fake else int(port)
    try: u = socket.create_connection((host, port), 3)
    except OSError: c.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n"); c.close(); return
    c.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
    threading.Thread(target=pipe, args=(c, u), daemon=True).start(); pipe(u, c)
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", lport)); s.listen(16)
while True:
    c, _ = s.accept(); threading.Thread(target=one, args=(c,), daemon=True).start()
PY

ssh-keygen -q -t ed25519 -N '' -C master -f "$T/master"
for n in r x; do mkdir -p "$T/$n"; $M keygen "$T/$n" >"$T/$n.pub"; done
{ echo "custhub-mesh-trust 1"; echo "node r $(cat "$T/r.pub") 127.0.0.1:$FAKE"; echo "node x $(cat "$T/x.pub")"; echo "--end--"; } >"$T/d"
ssh-keygen -q -Y sign -f "$T/master" -n custhub-mesh-trust "$T/d"; cat "$T/d" "$T/d.sig" >"$T/t1"
i=0; for n in r x; do i=$((i+1))
  printf 'master %s\nctl 127.0.0.1:%s\nlog %s\nupnp off\n' "$(cat "$T/master.pub")" $((base+20+i)) "$T/$n.log" >"$T/$n/conf"
  cp "$T/t1" "$T/$n/trust"
done
echo "listen 127.0.0.1:$PR" >>"$T/r/conf"; echo "relay off" >>"$T/x/conf"
linked(){ $M ls "$T/x" | sed -n '/^Links/,/^Positions/p' | grep -q '^  r '; }

echo "== 1 Proxy only: connect via proxy after two direct failures"
python3 -I "$T/proxy.py" $PP $FAKE $PR ok "$T/p.log" & pyp=$!
echo "proxy http://127.0.0.1:$PP/" >>"$T/x/conf"
$M run "$T/r" & rp=$!
$M run "$T/x" & xp=$!
wait_for 30 linked
ok "x connects to r via proxy" 'linked'
ok "Proxy received CONNECT 127.0.0.1:$FAKE" 'grep -q "^CONNECT 127.0.0.1:$FAKE HTTP/1.1" "$T/p.log"'
ok "x log shows proxy use" 'grep -q "link up r (outbound, 127.0.0.1:$FAKE, via proxy)" "$T/x.log"'
ok "Tried direct dialing first(proxy is a fallback only)" 'grep -q "^CONNECT" "$T/p.log" && ! grep -q "link up r (outbound, 127.0.0.1:$FAKE)" "$T/x.log"'
mkdir -p "$T/far"; . tests/testlib.sh; mkpass "$T/master" "$T/x/pass" "$(cat "$T/x.pub")" all "file"
echo hi >"$T/h.txt"; $M send "$T/x" "$T/h.txt" r "$T/far/" >/dev/null 2>&1
ok "Proxied link works normally: file transfer" '[ "$(cat "$T/far/h.txt" 2>/dev/null)" = hi ]'
kill $xp $pyp 2>/dev/null; wait $xp $pyp 2>/dev/null

echo "== 2 Proxy refused: explain why, stay disconnected"
rm -f "$T/x/peers"                                     # Section 1 learned the real address from the position record of r: clear it to keep only the fake address
python3 -I "$T/proxy.py" $PP $FAKE $PR deny "$T/p2.log" & pyp=$!
$M run "$T/x" & xp=$!
wait_for 20 grep -q "^CONNECT" "$T/p2.log"; sleep 1
ok "Proxy 403: clear reason" '$M ls "$T/x" | grep -q "proxy refused: HTTP/1.1 403" || grep -q "proxy refused" "$T/x.log"'
ok "Not connected" '! linked'
kill $xp $rp 2>/dev/null; wait $xp $rp 2>/dev/null

echo "== 2b Two addresses: retry the recovered address directly after the proxy refuses"
# The address book points at the new port; the signed member list still has the old one.
# Keep both down through the first proxy attempt, then restore only the new port.
echo "$(cat "$T/r.pub") 127.0.0.1:$PR" >"$T/x/peers"
: >"$T/p2.log"
$M run "$T/x" & xp=$!
ok "Both addresses unavailable, proxy fallback reached" 'wait_for 15 grep -q "^CONNECT " "$T/p2.log" && ! linked'
$M run "$T/r" & rp=$!
ok "New address gets a direct retry despite proxy 403" 'wait_for 24 linked && grep -q "link up r (outbound, 127.0.0.1:$PR)" "$T/x.log"'
echo recovered >"$T/retry.txt"
ok "Recovered direct link transfers a file" 'linked && $M send "$T/x" "$T/retry.txt" r "$T/far/" >/dev/null 2>&1 && cmp -s "$T/retry.txt" "$T/far/retry.txt"'
kill $xp $pyp 2>/dev/null; wait $xp $pyp 2>/dev/null

echo "== 3 Skip proxy when direct dialing works"
sed "s/127.0.0.1:$FAKE/127.0.0.1:$PR/" "$T/d" >"$T/direct"
ssh-keygen -q -Y sign -f "$T/master" -n custhub-mesh-trust "$T/direct"; cat "$T/direct" "$T/direct.sig" >"$T/x/trust"
mv "$T/x.log" "$T/x-proxy.log"
rm -rf "$T/x/peers"; : >"$T/p3.log"
python3 -I "$T/proxy.py" $PP $FAKE $PR ok "$T/p3.log" & pyp=$!
$M run "$T/x" & xp=$!
wait_for 20 linked
ok "Connected directly" 'linked && grep -q "link up r (outbound, 127.0.0.1:$PR)" "$T/x.log"'
ok "Proxy never used" '[ ! -s "$T/p3.log" ]'

echo "== result: passed $pass, failed $fail"
[ "$fail" = 0 ]
