#!/usr/bin/env bash
# Real TLS and CustHub TCP forwards on Linux loopback. Never modify system DNS.
set -euo pipefail
cd "$(dirname "$0")/.."
export CUSTHUB_NO_TCP_PUNCH=1 CUSTHUB_NO_UDP=1
outbound_only="caller alpha east west"
. tests/mcp-fixture.sh caller alpha east west r1 r2
passed=0
ok() { echo "  ✔ $1"; passed=$((passed+1)); }
failed() {
    echo "  ✘ ingress test failed at line $1"
    tail -n 10 origin.log pool.log 2>/dev/null || :
    echo "== result: passed $passed, failed 1"
}
trap 'failed "$LINENO"' ERR

tls=$((base+40)); http=$((base+41)); port=$((base+42))
host=tools.example.org
origin="https://$host:$port"
a=127.0.0.2; b=127.0.0.3; pool=127.0.0.1
mkdir shared
issue pass.1 alpha --grant rw --path "$T/shared"
issue pass.2 alpha --svc info --grant read
rw=$(awk '$1=="grant"{print $2}' caller/pass.1)
info=$(awk '$1=="grant"{print $2}' caller/pass.2)
for entry in east west; do holder=$entry issue pass caller --svc "port:$tls"; done
until_ok() {
    for i in {1..100}; do if "$@"; then return 0; fi; sleep .1; done
    return 1
}
start_member r1; r1=$member_pid
start_member r2; r2=$member_pid
start_member caller
start_member alpha
start_member east; primary=$member_pid
start_member west; standby=$member_pid
connected() { "$M" wait "$T/$1" "$2" direct --timeout 1 >/dev/null 2>&1; }
for n in $outbound_only; do
    for relay in r1 r2; do until_ok connected "$n" "$relay"; done
done
"$M" expose "$T/caller" "$tls" >/dev/null
"$M" forward "$T/east" "$a:$port" caller "$tls" >/dev/null
"$M" forward "$T/west" "$b:$port" caller "$tls" >/dev/null
openssl rand -hex 32 >token
printf 'Authorization: Bearer %s\n' "$(cat token)" >auth
start_mcp() {
    SSH_AUTH_SOCK= "$M" mcp --dir "$T/caller" --origin "$origin" --http "$http" \
        --token-file "$T/token" --grant "$rw" --grant "$info" &
    mcp_pid=$!
}
start_mcp
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=$host" \
    -addext "subjectAltName=DNS:$host" -keyout key -out cert 2>/dev/null
cat key cert >tools.pem
sed -e "s|/etc/haproxy/tools.pem|$T/tools.pem|" -e "s/:8443/:$tls/" \
    -e "s/:8081/:$http/" -e "s/hdr Host $host/hdr Host $host:$port/" \
    "$ROOT/docs/mcp-origin.cfg" >origin.cfg
# Correlate the client TCP port with its actual backend, without logging requests.
sed -e "s|/etc/ssl/certs/ca-certificates.crt|$T/cert|" -e "s/bind :443/bind $pool:$port/" \
    -e "s/192.0.2.11:443/$a:$port/" -e "s/192.0.2.12:443/$b:$port/" \
    -e "s/hdr Host $host/hdr Host $host:$port/" \
    -e '/^listen custhub_entries/a\    log stdout format raw local0\n    log-format "%cp via %s"' \
    "$ROOT/docs/mcp-ingress.cfg" >pool.cfg
haproxy -db -f origin.cfg >origin.log 2>&1 &

# --resolve seeds a fixed DNS answer. curl itself chooses the address on every call.
https() {
    local addresses=$1; shift
    curl -qsS --noproxy '*' --cacert cert --connect-timeout 2 --max-time 6 \
        --resolve "$host:$port:$addresses" "$@"
}
ready() { [ "$(https "$1" -o /dev/null -w '%{http_code}' "$origin/ready" 2>/dev/null)" = "$2" ]; }
until_ok ready "$a" 200
until_ok ready "$b" 200
ok "Two port-only entries reach one verified HTTPS origin"

tool() {
    local args
    args=$(printf '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"%s","arguments":{"device":"alpha"%s}}}' "$1" "$2")
    local trace
    trace=$(https "$3" -f -H @auth -H "Content-Type: application/json" -d "$args" \
        -w '%{remote_ip} %{local_port} %{time_total}' -o response "$origin/mcp") || return 1
    read -r remote source_port elapsed <<<"$trace"
    python3 -I - "$4" "$5" "$1" <<'PY'
import sys, json
reply = json.load(open("response"))
r = reply["result"]
data = r["structuredContent"]
code, grant, tool = sys.argv[1:]
assert data['op'] == {'network_status':'netcheck', 'send_file':'send', 'get_file':'pull', 'get_receipt':'receipt'}[tool]
assert reply["id"] == 1 and data["code"] == code and data["grant"] == grant
assert r["isError"] == (code != "ok") and data == json.loads(r["content"][0]["text"])
if code == "ok" and data["op"] in ("send", "receipt", "pull"):
    import hashlib
    assert data["bytes"] == 3 and data["blake2b"] == hashlib.blake2b(b"abc",digest_size=32).hexdigest()
    if data["op"] == "pull":
        assert data["content_base64"] == "YWJj"
    else:
        assert data["task"] == "7"*32
PY
}
via() { grep -qx "$source_port via $1" pool.log; }
# No static addresses for the two entries, the caller or the target inside CustHub.
# Read the actual chosen hop, remove that relay and require a different one.
last_hop() { sed -n "s/.*connected to caller port:$tls (via \\(r[12]\\)).*/\\1/p" east.log | tail -1; }
tool network_status '' "$a" ok "$info"
hop=$(last_hop)
case "$hop" in
    r1) cut=$r1; other=r2 ;;
    r2) cut=$r2; other=r1 ;;
    *) echo "No relayed path"; exit 1 ;;
esac
kill "$cut"; wait "$cut" || :
until_ok ready "$a" 200
tool network_status '' "$a" ok "$info"
test "$(last_hop)" = "$other"
ok "The same entry reaches the caller via $other after the active relay $hop stops"
haproxy -db -f pool.cfg >pool.log 2>&1 &
selected() {
    source_port=$(https "$pool" -f -o /dev/null -w '%{local_port}' "$origin/ready" 2>/dev/null) && via "$1"
}
until_ok selected edge_a
tool network_status '' "$pool" ok "$info"
until_ok via edge_a
ok "The optional TCP balancer first sends the authenticated call to A"
# The public TCP socket still accepts connections, but cannot reach the TLS origin.
mv east/pass withdrawn
began=$(date +%s%3N)
until_ok selected edge_b
echo "TCP balancer noticed the broken forwarding path in $(( $(date +%s%3N) - began )) ms"
ok "A listening entry without its port pass is removed by TLS checks"
tool network_status '' "$pool" ok "$info"
until_ok via edge_b
ok "A single-address client still reaches the same grant through B"
mv withdrawn east/pass
until_ok ready "$a" 200
until_ok selected edge_a
ok "A recovered entry can receive traffic again without a configuration reload"

task=',"task":"77777777777777777777777777777777"'
file=',"filename":"note.txt"'
body="$task$file"',"content_base64":"YWJj"'
tool send_file "$body" "$a,$b" ok "$rw"
test "$remote" = "$a"
printf abc | cmp - shared/note.txt
rm response
kill "$primary"; wait "$primary" || :
tool get_receipt "$task" "$a,$b" ok "$rw"
test "$remote" = "$b"
echo "First HTTPS call after shutdown, including TLS and receipt: $elapsed s"
ok "After A stops, one client call with the same URL, token and DNS answer gets the original receipt through B"
tool send_file "$body" "$a,$b" ok "$rw"
tool send_file "$task$file"',"content_base64":"ZGVm"' "$a,$b" conflict "$rw"
test "$(grep -c 'file: received .*note.txt' alpha.log)" = 1
tool get_file "$file" "$a,$b" ok "$rw"
ok "Retry publishes one file only, conflicting data is refused and the downloaded bytes match"
test "$(https "$a,$b" -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d '{}' "$origin/mcp")" = 401
ok "The standby cannot skip authentication"
"$M" key --dir "$T/caller" revoke alpha "$rw" >/dev/null
tool get_file "$file" "$a,$b" revoked "$rw"
tool network_status '' "$a,$b" ok "$info"
ok "Revocation holds after failover and independent access still works"
kill "$mcp_pid"; wait "$mcp_pid" || :
until_ok ready "$b" 503
ok "A running TLS proxy with no MCP backend reports unavailable"
start_mcp
until_ok ready "$b" 200
tool get_file "$file" "$a,$b" revoked "$rw"
ok "Restarting the original MCP process restores service without resetting revocation"
kill "$standby"; wait "$standby" || :
if https "$a,$b" -o /dev/null "$origin/ready" 2>/dev/null; then echo "Unexpected response"; exit 1; fi
start_member east
until_ok ready "$a" 200
tool network_status '' "$a,$b" ok "$info"
test "$remote" = "$a"
tool get_file "$file" "$a,$b" revoked "$rw"
ok "All entries offline fails closed, then A resumes using its persisted forward and the same authorization"
echo "== result: passed $passed, failed 0"
