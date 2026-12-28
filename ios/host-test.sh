#!/bin/bash
# No enrolled machines or real master key. Only loopback listeners and a temporary node.
set -euo pipefail
cd "$(dirname "$0")/.."
t=$(mktemp -d)
trap 'kill ${sender:-} ${phone:-} ${relay:-} 2>/dev/null || true; wait 2>/dev/null || true; rm -rf "$t"' EXIT
m=$t/mesh
OUT="$m" ./build.sh
core=()
while IFS= read -r source; do core+=("$source"); done < <(./build.sh sources)
"${CC:-cc}" -std=c99 -pthread -D_DEFAULT_SOURCE -D_DARWIN_C_SOURCE -D_POSIX_C_SOURCE=200809L \
    -DCH_VERSION='"dev"' -DCH_PLAT='"ios-test"' -Isrc "${core[@]}" src/plat_posix.c ios/Node.c ios/host-test.c -o "$t/host"

mkdir "$t/relay" "$t/phone" "$t/inbox"
port=${PORT_BASE:-$((20000 + RANDOM % 20000))}
export CUSTHUB_DHT_OFF=1 CUSTHUB_IP6= CUSTHUB_MESH_OBS_S=3600
unset SSH_AUTH_SOCK
ssh-keygen -qt ed25519 -N '' -C isolated -f "$t/master"
rkey=$("$m" keygen "$t/relay")
pkey=$("$m" keygen "$t/phone")
printf 'custhub-mesh-trust 1\nnode relay %s 127.0.0.1:%d\nnode phone %s\n--end--\n' "$rkey" "$port" "$pkey" >"$t/list"
ssh-keygen -qY sign -f "$t/master" -n custhub-mesh-trust "$t/list"
cat "$t/list" "$t/list.sig" >"$t/relay/trust"
printf 'master %s\nlisten 127.0.0.1:%d\nctl 127.0.0.1:%d\nupnp off\n' "$(cat "$t/master.pub")" "$port" "$((port + 1))" >"$t/relay/conf"
"$m" key seed --master "$(cat "$t/master.pub")" --trust "$t/relay/trust" --out "$t/seed"
sed 's/node phone/node altered/' "$t/seed" >"$t/invalid"
if "$t/host" "$t/phone" "$t/inbox" "$t/invalid" </dev/null; then echo "invalid seed accepted"; exit 1; fi
test ! -e "$t/phone/conf"
"$m" run "$t/relay" >"$t/relay.log" 2>&1 & relay=$!
mkfifo "$t/input"
exec 3<>"$t/input"
"$t/host" "$t/phone" "$t/inbox" "$t/seed" <"$t/input" 3>&- >"$t/state" 2>"$t/phone.log" & phone=$!
until_ok() {
  for _ in {1..80}; do "$@" && return 0; sleep .25; done
  cat "$t/relay.log" "$t/phone.log"; return 1
}
online() { "$m" inventory "$t/relay" --json 2>/dev/null | grep -Eq '"name":"phone".*"online":true.*"features":"[^"]*grants'; }
event() { echo "$1" >&3; until_ok grep -qx "$1" "$t/state"; }
until_ok online
for feature in file.read file.write file.list photos.read photos.write device.status compute.hash; do
  "$m" ctl "$t/relay" "FEAT phone $feature" | grep -qx yes
done
"$m" ctl "$t/relay" 'FEAT phone sh' | grep -qx no
echo 'OK  signed features advertise scoped services and omit shell access'
. tests/testlib.sh
id=0123456789abcdef0123456789abcdef
mkpass "$t/master" "$t/relay/pass" "$rkey" "$pkey" file 0 300 "dir inbox
grant $id rw
target phone"
printf 'Sample file\n' >"$t/sample"
pull() { "$m" pull "$t/relay" "$t/copy" phone sample --grant "$id" >/dev/null 2>&1; }
deny() {
  if "$@" >"$t/denied" 2>&1; then
    echo "expected rejection from $1"; cat "$t/denied"; exit 1
  fi
}
"$m" send "$t/relay" "$t/sample" phone sample --grant "$id"
pull
cmp "$t/sample" "$t/copy"
cmp "$t/sample" "$t/inbox/sample"
echo 'OK  signed enrollment and bidirectional transfer'
files() { "$m" files "$t/relay" phone "$1" --json; }
files "$id" | grep -Fq '"files":[{"name":"sample","bytes":12}],"next":null'

status=11111111111111111111111111111111
compute=22222222222222222222222222222222
photo=33333333333333333333333333333333
digest=695e007626c0856973a9406ad7fb95f58c9bd1fe59f8feb86c246d91bcf22402
issue_services() {
  mkpass "$t/master" "$t/relay/pass.1" "$rkey" "$pkey" status 0 300 "grant $status read
target phone"
  mkpass "$t/master" "$t/relay/pass.2" "$rkey" "$pkey" compute 0 300 "dir inbox
grant $compute hash
target phone"
  mkpass "$t/master" "$t/relay/pass.3" "$rkey" "$pkey" photos 0 300 "dir photos
grant $photo write
target phone"
}
device() { "$m" device "$t/relay" phone "$1"; }
checksum() { "$m" hash "$t/relay" phone "$1" sample; }
upload() { "$m" send --json --grant "$photo" --task "$1" "$t/relay" "$t/sample" phone .; }
issue_services
deny device "$status"
deny checksum "$compute"
deny upload "$photo"
if grep -qx imported "$t/state"; then echo 'unauthorized import'; exit 1; fi
event s
event h
event p
issue_services
deny device "$compute"
deny checksum "$id"
deny files "$compute"
deny files "$photo"
deny files "$status"
echo 'OK  only the readable inbox grant can list files'
device "$status" | grep -Eq '^\{"battery_pct":73,"free_bytes":[0-9]+\}$'
test "$(checksum "$compute")" = "HASH 12 $digest"
"$m" device --json "$t/relay" phone "$status" | grep -Eq '"ok":true.*"battery_pct":73,"free_bytes":[0-9]+.*"code":"ok"'
"$m" hash --json "$t/relay" phone "$compute" sample | grep -q '"bytes":12,"blake2b":"'"$digest"'".*"code":"ok"'
echo 'OK  battery, free space and file digest require local consent and the matching grant'

# Let the album accept the image. Stop only this caller before the receiver
# can send DONE. The retry must recover the same result without another add.
event a
"$m" send --json --grant "$photo" "$t/relay" "$t/sample" phone . >"$t/first" & sender=$!
until_ok grep -qx imported "$t/state"
kill "$sender"
if wait "$sender" 2>/dev/null; then echo 'first upload unexpectedly confirmed'; exit 1; fi
unset sender
test ! -s "$t/first"
event c
confirmed() { test "$("$m" receipt "$t/relay" phone "$photo" "$1")" = "DONE $1 12 $digest"; }
until_ok confirmed "$photo"
test "$(cat "$t/phone/photo-$photo$photo")" = done
upload "$photo" | grep -q '"ok":true'
confirmed "$photo"
test "$(grep -cx imported "$t/state")" = 1
echo 'OK  lost photo receipt and retry produce one album insertion'

# Model a crash between the two durable records. An unresolved album
# operation must neither run again nor report success. If the album did
# record completion, the transport may finish its receipt without adding.
other=44444444444444444444444444444444
record=$t/phone/photo-$photo$other
printf pending >"$record"
for offset in 0 12; do
  deny upload "$other"
  grep -q '"ok":false' "$t/denied"
  grep -q '"error":"remote: result unknown"' "$t/denied"
  grep -q "\"resumed_from\":$offset," "$t/denied"
done
deny "$m" receipt "$t/relay" phone "$photo" "$other"
test "$(cat "$record")" = pending
printf done >"$record"
upload "$other" | grep -q '"ok":true'
confirmed "$other"
test "$(grep -cx imported "$t/state")" = 1
echo 'OK  unresolved and completed album records never replay a photo insertion'

# Keep a single stdio session open while the phone receives signed revocations.
# Only the fixture signs. Neither the relay nor the MCP process needs an agent.
event g
selected=55555555555555555555555555555555
mkpass "$t/master" "$t/relay/pass.4" "$rkey" "$pkey" photos 0 300 "dir photos
grant $selected read
target phone"
for grant in "$selected" "$photo"; do
  mkpass "$t/master" "$t/revoke-$grant" "$rkey" "$pkey" revoke 0 300 "grant $grant revoke
target phone"
done
python3 -I -u - "$m" "$t" "$id" "$status" "$compute" "$selected" "$photo" <<'PY'
import base64, hashlib, json, signal, subprocess, sys
from itertools import count
from pathlib import Path

mesh, root, inbox, status, compute, selected, photo = sys.argv[1:]
root = Path(root)
relay = str(root / "relay")
cmd = [mesh, "mcp", "--dir", relay]
for grant in (inbox, status, compute, selected, photo):
    cmd += ["--grant", grant]

def revoke(grant):
    ticket = base64.b64encode((root / ("revoke-" + grant)).read_bytes()).decode()
    reply = subprocess.check_output([mesh, "ctl", relay, "REVOKE phone " + grant + " " + ticket], timeout=10)
    assert reply == ("OK\nREVOKED " + grant + "\n").encode(), reply

def rpc(method, params, notify=False):
    request = {"jsonrpc":"2.0", "method":method, "params":params}
    if not notify:
        request["id"] = next(sequence)
    client.stdin.write(json.dumps(request) + "\n")
    client.stdin.flush()
    if notify:
        return
    signal.alarm(10)
    reply = json.loads(client.stdout.readline())
    signal.alarm(0)
    assert reply["jsonrpc"] == "2.0" and reply["id"] == request["id"] and "result" in reply, reply
    return reply["result"]

def call(tool, grant, code="ok", **args):
    result = rpc("tools/call", {"name":tool, "arguments":dict(args, device="phone", grant=grant)})
    data = result["structuredContent"]
    assert bool(result.get("isError")) == (code != "ok") and data["ok"] is (code == "ok"), (tool, data)
    assert data["code"] == code and data["grant"] == grant, (tool, data)
    return data

def verify(data, op, payload):
    assert data["op"] == op
    assert data["bytes"] == len(payload)
    assert data["blake2b"] == hashlib.blake2b(payload, digest_size=32).hexdigest()
    if op == "pull":
        assert base64.b64decode(data["content_base64"], validate=True) == payload

def imports():
    return (root / "state").read_text().splitlines().count("imported")

def timeout(*_):
    raise TimeoutError("The iOS MCP host did not reply")

sequence = count(1)
sample = (root / "sample").read_bytes()
upload = dict(filename="sample.jpg", task="6"*32, content_base64=base64.b64encode(sample).decode())
signal.signal(signal.SIGALRM, timeout)
with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as client:
    try:
        rpc("initialize", {"protocolVersion":"2025-11-25", "capabilities":{},
                           "clientInfo":{"name":"ios-test", "version":"1"}})
        rpc("notifications/initialized", {}, notify=True)
        info = call("device_status", status)["data"]
        assert info["battery_pct"] == 73 and type(info["free_bytes"]) is int and info["free_bytes"] > 0
        verify(call("file_checksum", compute, filename="sample"), "hash", sample)
        verify(call("get_file", inbox, filename="sample"), "pull", sample)
        print("OK  MCP reports phone status, computes the inbox digest and returns the original bytes")

        before = imports()
        verify(call("get_file", selected, filename="selected.jpg"), "pull", b"\xff\xd8\0selected\xff\xd9")
        assert imports() == before
        for _ in range(2):
            sent = call("send_file", photo, **upload)
            assert sent["task"] == upload["task"]
            verify(sent, "send", sample)
            assert imports() == before + 1
        print("OK  explicit MCP photo grants export the selection and import a retried task exactly once")

        revoke(selected)
        denied = call("get_file", selected, "revoked", filename="selected.jpg")
        assert not denied["retryable"] and "content_base64" not in denied
        verify(call("get_receipt", photo, task=upload["task"]), "receipt", sample)
        revoke(photo)
        call("send_file", photo, "revoked", **upload)
        call("send_file", photo, "revoked", **dict(upload, task="7"*32))
        assert imports() == before + 1
        verify(call("get_file", inbox, filename="sample"), "pull", sample)
        print("OK  live MCP photo revocation stops reads, retries and new writes without affecting the inbox")
        client.stdin.close()
        assert client.wait(timeout=5) == 0
    finally:
        signal.alarm(0)
        if client.poll() is None:
            client.kill()
PY

event b
sleep 1
deny pull
event f
until_ok pull
echo 'OK  background pause and foreground reconnection'
event x
deny pull
deny files "$id"
event w
deny pull
deny files "$id"
echo 'OK  withdrawal and re-enabling do not restore old grants'
event r
deny checksum "$compute"
echo 'OK  removing file read access blocks hashing with an otherwise valid grant'
