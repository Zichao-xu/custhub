#!/usr/bin/env bash
# UPnP automatic mapping acceptance test (design-v3 §0 item 14), multiple local processes + python mock router (leaves the real router untouched)
#   Mock router: replies to SSDP, serves the description, handles AddPortMapping, actually forwards the external port to the node on success
#   Deliberately: 8444 in use (718) → 8445 requires a permanent mapping (725) → permanent mapping on 8445 succeeds
#   1 Mapping succeeds: connect-back uses the mapped port, port shows "open (UPnP mapping)"; renew on schedule
#   2 Router forwarding rule lost (lease still registered): delete and remap if connect-back fails
#   3 No router: show blocked and tell the user how to open the port manually
set -u                                                  # no pipefail: "x | grep -q" would fail at random when grep leaves first
cd "$(dirname "$0")/.."
./build.sh >/dev/null || exit 1
M=$PWD/mesh
T=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; wait 2>/dev/null; [ -n "${KEEP:-}" ] && echo "Test directory: $T" || rm -rf "$T"' EXIT
pass=0; fail=0
ok(){ echo "  ✔ $*"; pass=$((pass+1)); }
ng(){ echo "  ✘ $*"; fail=$((fail+1)); }
wait_for(){ local s=$1; shift; for _ in $(seq $((s*4))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done; return 1; }
base=${PORT_BASE:-$((20000 + RANDOM % 20000))}; PR=$base PD=$((base+1)) PN=$((base+2)) SSDP=$((base+3)) HTTP=$((base+4))

python3 - "$SSDP" "$HTTP" >"$T/router.log" 2>&1 <<'PY' &
import socket, sys, threading, re, http.server
ssdp, hp = int(sys.argv[1]), int(sys.argv[2])
def say(*a): print(*a, flush=True)
def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", ssdp))
    while True:
        d, a = s.recvfrom(2048)
        if b"M-SEARCH" in d:
            s.sendto(("HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nLOCATION: http://127.0.0.1:%d/desc.xml\r\n\r\n" % hp).encode(), a)
threading.Thread(target=udp, daemon=True).start()
fwd = {}; leases = set()                            # Like miniupnpd: separate registrations (leases) from forwarding rules (fwd); renewals only update registrations
def unforward(ext):
    l = fwd.pop(ext, None)
    if l:
        try: l.shutdown(socket.SHUT_RDWR)                # Wake the thread blocked in accept first so the port can be released
        except OSError: pass
        l.close()
ufwd = {}
def uforward(ext, inner):                           # UDP: forward packets from the external port to the UDP port on the node (one way suffices for inbound UDP testing)
    if ext in ufwd: return
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); u.bind(("127.0.0.1", ext)); ufwd[ext] = u
    o = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    def run():
        while True:
            try: d, _ = u.recvfrom(4096)
            except OSError: return
            o.sendto(d, ("127.0.0.1", inner))
    threading.Thread(target=run, daemon=True).start()
def uunforward(ext):
    u = ufwd.pop(ext, None)
    if u:
        try: u.shutdown(socket.SHUT_RDWR)
        except OSError: pass
        u.close()
def forward(ext, inner):
    if ext in fwd: return
    l = socket.socket(); l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); l.bind(("127.0.0.1", ext)); l.listen(8); fwd[ext] = l
    def pipe(a, b):
        try:
            while True:
                x = a.recv(65536)
                if not x: break
                b.sendall(x)
        except OSError: pass
        for z in (a, b):
            try: z.shutdown(socket.SHUT_WR)
            except OSError: pass
    def acc():
        while True:
            try: c, _ = l.accept()
            except OSError: return
            u = socket.create_connection(("127.0.0.1", inner))
            threading.Thread(target=pipe, args=(c, u), daemon=True).start()
            threading.Thread(target=pipe, args=(u, c), daemon=True).start()
    threading.Thread(target=acc, daemon=True).start()
DESC = """<?xml version="1.0"?><root><device><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
<controlURL>/ctl/IPConn</controlURL></service></serviceList></device></root>"""
def fault(code): return """<s:Envelope><s:Body><s:Fault><detail><UPnPError><errorCode>%d</errorCode></UPnPError></detail></s:Fault></s:Body></s:Envelope>""" % code
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def out(self, code, body):
        b = body.encode(); self.send_response(code); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        if self.path == "/drop":                       # Simulate a router firewall reload: forwarding rules lost, registrations retained
            for e in list(fwd): unforward(e)
            for e in list(ufwd): uunforward(e)
            say("drop"); return self.out(200, "ok")
        self.out(200, DESC)
    def do_POST(self):
        x = self.rfile.read(int(self.headers["Content-Length"])).decode()
        g = lambda t: re.search("<%s>(.*?)</%s>" % (t, t), x).group(1)
        if "DeletePortMapping" in x:
            e = int(g("NewExternalPort")); leases.discard((e, g("NewProtocol")))
            if g("NewProtocol") == "TCP": unforward(e)
            else: uunforward(e)
            say("del", e, g("NewProtocol")); return self.out(200, "<ok/>")
        ext, inner, lease, cli = int(g("NewExternalPort")), int(g("NewInternalPort")), int(g("NewLeaseDuration")), g("NewInternalClient")
        if ext == 8444: say("map", ext, inner, lease, cli, "-> 718"); return self.out(500, fault(718))
        if lease != 0: say("map", ext, inner, lease, cli, "-> 725"); return self.out(500, fault(725))
        proto = g("NewProtocol")
        say("map", ext, inner, lease, cli, "-> ok")
        if (ext, proto) not in leases: (forward if proto == "TCP" else uforward)(ext, inner)   # Install forwarding only for new registrations; leave it unchanged on renewal
        leases.add((ext, proto)); self.out(200, "<ok/>")
http.server.ThreadingHTTPServer(("127.0.0.1", hp), H).serve_forever()
PY
sleep 0.5

ssh-keygen -q -t ed25519 -N '' -C master -f "$T/master"
for n in r d n; do mkdir -p "$T/$n"; $M keygen "$T/$n" >"$T/$n.pub"; done
{ echo "custhub-mesh-trust 1"; echo "relay r $(cat "$T/r.pub") 127.0.0.1:$PR"; echo "node d $(cat "$T/d.pub")"; echo "node n $(cat "$T/n.pub")"; echo "--end--"; } >"$T/data"
ssh-keygen -q -Y sign -f "$T/master" -n custhub-mesh-trust "$T/data" 2>/dev/null; cat "$T/data" "$T/data.sig" >"$T/trust"
i=0; for n in r d n; do i=$((i+1))
  printf 'master %s\nctl 127.0.0.1:%s\nlog %s\n' "$(cat "$T/master.pub")" $((base+10+i)) "$T/$n.log" >"$T/$n/conf"; cp "$T/trust" "$T/$n/trust"
done
echo "upnp off" >>"$T/r/conf"; echo "listen 127.0.0.1:$PD" >>"$T/d/conf"; printf 'listen 127.0.0.1:%s\nannounce 127.0.0.1:1\n' $PN >>"$T/n/conf"   # Already reachable on the same machine: announce an unreachable address to test "blocked"
$M run "$T/r" 2>/dev/null &
CUSTHUB_UPNP_SSDP=127.0.0.1:$SSDP CUSTHUB_UPNP_RENEW_S=3 CUSTHUB_MESH_PROBE_S=2 CUSTHUB_MESH_PROBE_RETRY_S=2 $M run "$T/d" 2>/dev/null &
CUSTHUB_UPNP_SSDP=127.0.0.1:1 CUSTHUB_MESH_PROBE_RETRY_S=2 $M run "$T/n" 2>/dev/null &      # No router

echo "== 1 Router with UPnP"
wait_for 15 sh -c "$M ls $T/d | grep -q 'UPnP mapping'"
grep -q "map 8444 $PD 3600 127.0.0.1 -> 718" "$T/router.log" && ok "requested external port 8444 first, in use (718)" || ng "did not try 8444 first: $(cat "$T/router.log")"
grep -q "map 8445 $PD 3600 .* -> 725" "$T/router.log" && grep -q "map 8445 $PD 0 .* -> ok" "$T/router.log" && ok "switched to 8445; permanent mapping required (725), retried with permanent mapping successfully" || ng "incorrect 718/725 handling: $(cat "$T/router.log")"
grep -q "UPnP: .*TCP 8445.*127.0.0.1:$PD" "$T/d.log" && ok "log specifies the mapping" || ng "no mapping record in d log"
o=$($M ls "$T/d" | grep "Port")
echo "$o" | grep -q "open (UPnP mapping): 127.0.0.1:8445" && ok "connect-back uses the mapped port, port shows open: ${o#Port: }" || ng "Port: [$o]"
sleep 4
[ "$(grep -c "map 8445 $PD 0 .* -> ok" "$T/router.log")" -ge 2 ] && ok "mapping renewed on schedule" || ng "lease not renewed: $(grep -c ok "$T/router.log")"

wait_for 15 sh -c "$M netcheck $T/d | grep -q '^UDP inbound: open (UPnP mapping): 127.0.0.1:8445'"
$M netcheck "$T/d" | grep -q "^UDP inbound: open (UPnP mapping): 127.0.0.1:8445" && ok "UDP also mapped, inbound UDP marked open only after connect-back verification" || ng "UDP inbound: $($M netcheck "$T/d" | grep -E 'UDP|UPnP')"
$M netcheck "$T/d" | grep -q "^UPnP: mapped TCP 8445 and UDP 8445" && ok "netcheck specifies both mapped ports" || ng "UPnP: $($M netcheck "$T/d" | grep UPnP)"

echo "== 2 Router forwarding rule lost (firewall reload): delete and remap"
n0=$(grep -c "map 8445 $PD 0 .* -> ok" "$T/router.log")
curl -s "http://127.0.0.1:$HTTP/drop" >/dev/null
wait_for 20 grep -q "UPnP: .*TCP 8445.*connect-back.*" "$T/d.log"
grep -q "UPnP: .*TCP 8445.*connect-back.*" "$T/d.log" && grep -q "^del 8445 TCP" "$T/router.log" && ok "connect-back failed: deleted the mapping first" || ng "not deleted: $(tail -3 "$T/router.log"; grep UPnP "$T/d.log" | tail -2)"
wait_for 20 sh -c "[ \$(grep -c 'map 8445 $PD 0 .* -> ok' $T/router.log) -gt $n0 ] && $M ls $T/d | grep -q 'open (UPnP mapping)'"
$M ls "$T/d" | grep -q "open (UPnP mapping): 127.0.0.1:8445" && ok "remapping restored the forwarding rule and outside connections" || ng "not restored: $($M ls "$T/d" | grep Port)"
wait_for 20 sh -c "$M netcheck $T/d | grep -q '^UDP inbound: open'"
$M netcheck "$T/d" | grep -q "^UDP inbound: open" && ok "UDP inbound also recovered" || ng "UDP inbound: $($M netcheck "$T/d" | grep 'UDP inbound')"

echo "== 3 No router"
wait_for 15 sh -c "$M ls $T/n | grep -q 'closed'"
grep -q "UPnP: not mapped (no UPnP router found on the LAN)" "$T/n.log" && ok "No router found: log explains why" || ng "n log: $(grep UPnP "$T/n.log")"
o=$($M ls "$T/n" | grep "^Port:")
echo "$o" | grep -q "map TCP $PN to .*:$PN on the router (optional, joining works without it)" && ok "Shows the user how to open the port manually" || ng "Hint: [$o]"

echo "== result: passed $pass, failed $fail"
[ $fail = 0 ]
