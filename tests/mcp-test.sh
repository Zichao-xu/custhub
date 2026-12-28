#!/usr/bin/env bash
# Real MCP clients against isolated loopback nodes. Python is only the JSON-RPC test driver.
set -euo pipefail
cd "$(dirname "$0")/.."
unset CUSTHUB_REL_URL
outbound_only="agent nas"
. tests/mcp-fixture.sh alpha beta caller agent nas
mkdir shared reference incoming private
printf 'read-only' >reference/read.txt
printf 'unlisted' >private/private.txt
issue pass.1 alpha --grant rw --path "$T/shared"
issue pass.2 alpha --grant read --path "$T/reference"
issue pass.3 alpha --svc info --grant read
issue pass.4 beta --grant once --path "$T/incoming"
# Installed but never exposed by MCP.
issue pass.5 caller --grant read --path "$T/private"
issue pass alpha --svc file
# Beta also has its own independent identity and read grant to alpha.
holder=beta issue pass.1 alpha --grant read --path "$T/shared"
holder=agent issue pass.1 nas --grant read --path "$T/reference"
start_member alpha; alpha_pid=$member_pid
start_member beta; beta_pid=$member_pid
start_member caller; caller_pid=$member_pid
for n in $outbound_only; do
    CUSTHUB_NO_TCP_PUNCH=1 CUSTHUB_NO_UDP=1 start_member "$n"
done
for n in alpha beta; do
    for i in {1..60}; do
        if "$M" ctl "$T/caller" "FEAT $n grants" 2>/dev/null | grep -qx yes &&
           "$M" wait "$T/caller" "$n" direct --timeout 1 >/dev/null 2>&1; then break; fi
        sleep .1
    done
    "$M" ctl "$T/caller" "FEAT $n grants" | grep -qx yes || { tail -12 ./*.log; exit 1; }
done

python3 -I -u - "$M" "$T" "$((base+30))" "$caller_pid" "$alpha_pid" "$beta_pid" <<'PY'
import base64, hashlib, http.client, json, math, os, re, secrets, signal, subprocess, sys, time
from contextlib import contextmanager
from pathlib import Path

mesh, root, port, caller_pid, alpha_pid, beta_pid = sys.argv[1:]
caller = str(Path(root) / "caller")
beta = str(Path(root) / "beta")
version = "2025-11-25"
origin = "https://console.example"
token = secrets.token_hex(32)
Path("token").write_text(token)
def grant(path):
    return next(line.split()[1] for line in Path(path).read_text().splitlines() if line.startswith("grant "))

rw, ro, info, once, hidden = [grant("caller/pass.%d" % k) for k in range(1, 6)]
independent = grant("beta/pass.1")
passed = sequence = 0

def ok(name):
    global passed
    passed += 1
    print("  ✔", name)

def timeout(*_):
    raise TimeoutError("MCP stdio did not reply")

signal.signal(signal.SIGALRM, timeout)

@contextmanager
def serve(grants, http_server=False, node=caller, proxy=True):
    cmd = [mesh, "mcp", "--dir", node]
    for g in grants:
        cmd += ["--grant", g]
    if http_server:
        cmd += ["--http", port, "--token-file", str(Path("token").resolve()), "--max-bytes", "1024"]
        if proxy:
            cmd += ["--origin", origin]
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=dict(os.environ, SSH_AUTH_SOCK=""))
    try:
        yield proc
    finally:
        proc.stdin.close()
        if http_server:
            proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise
        proc.stdout.close()
        if not http_server:
            assert proc.returncode == 0, proc.returncode

def post(body, auth=token, site=origin, host="console.example", expected=200):
    # Both a co-located client and a reverse proxy connect over loopback.
    headers = {"Content-Type":"application/json", "Accept":"application/json, text/event-stream",
               "MCP-Protocol-Version":version, "Origin":site, "Host":host}
    if auth:
        headers["Authorization"] = "Bearer " + auth
    conn = http.client.HTTPConnection("127.0.0.1", int(port), timeout=10)
    try:
        conn.request("POST", "/mcp", body, headers)
        response = conn.getresponse()
        data = response.read()
        assert response.status == expected, (expected, response.status)
        if expected == 200:
            assert response.getheader("Content-Type", "").startswith("application/json")
            return data
        if expected == 401:
            assert response.getheader("WWW-Authenticate") == "Bearer"
        if expected == 202:
            assert not data
        assert b'"structuredContent"' not in data
    finally:
        conn.close()

local = {"site":"http://127.0.0.1:" + port, "host":"127.0.0.1:" + port}
ping = b'{"jsonrpc":"2.0","id":1,"method":"ping"}'

def wait_http(server, **headers):
    for _ in range(100):
        assert server.poll() is None, "HTTP endpoint exited"
        try:
            post(ping, auth=None, expected=401, **headers)
            return
        except ConnectionRefusedError:
            time.sleep(.05)
    raise TimeoutError("HTTP endpoint did not start")

def exchange(client, body, notify=False):
    if client in ("http", "local"):
        raw = post(body, expected=202 if notify else 200, **(local if client == "local" else {}))
    else:
        signal.alarm(10)
        try:
            client.stdin.write(body + b"\n")
            client.stdin.flush()
            if not notify:
                raw = client.stdout.readline()
        finally:
            signal.alarm(0)
    if notify:
        return
    assert raw and b"BEGIN SSH SIGNATURE" not in raw and token.encode() not in raw
    return json.loads(raw)

def rpc(client, method, params=None, notify=False, protocol_error=None):
    global sequence
    sequence += 1
    request = {"jsonrpc":"2.0", "method":method}
    if params is not None:
        request["params"] = params
    if not notify:
        request["id"] = sequence if sequence % 2 else "req-%d" % sequence
    # Exercise JSON Unicode escapes on stdio and literal UTF-8 on HTTP.
    body = json.dumps(request, ensure_ascii=client != "http", separators=(",",":")).encode()
    reply = exchange(client, body, notify)
    if notify:
        return
    assert reply["jsonrpc"] == "2.0" and reply["id"] == request["id"], method
    if protocol_error is not None:
        assert reply["error"]["code"] == protocol_error and "result" not in reply
        return
    assert "error" not in reply, (method, reply.get("error"))
    return reply["result"]

def start(client, expected):
    init = rpc(client, "initialize", {"protocolVersion":version, "capabilities":{},
                                      "clientInfo":{"name":"loopback", "version":"1"}})
    assert init["protocolVersion"] == version and "tools" in init["capabilities"]
    rpc(client, "notifications/initialized", notify=True)
    assert rpc(client, "ping") == {}
    tools = rpc(client, "tools/list")["tools"]
    assert len(tools) == len(expected) and {t["name"] for t in tools} == expected, [t["name"] for t in tools]
    assert all(t["inputSchema"]["type"] == "object" for t in tools)

def call(client, tool, args, error=None):
    result = rpc(client, "tools/call", {"name":tool, "arguments":args})
    data = result["structuredContent"]
    assert result["content"][0]["type"] == "text" and json.loads(result["content"][0]["text"]) == data
    assert bool(result.get("isError")) == bool(error) and data["ok"] is (error is None), (tool, data.get("code"), error)
    assert data["code"] == (error or "ok"), (tool, data["code"], error)
    return data

def files(client, args):
    return call(client, "list_files", args)["data"]["files"]

def benchmark(client, actions):
    # Warm each action once. Interleave operations on a single process per transport.
    count = int(os.environ.get("MCP_SAMPLES", "20"))
    assert count > 0, "MCP_SAMPLES must be positive"
    times = {name:[] for name, _, _ in actions}
    for sample in range(count+1):
        for name, args, op in actions:
            t0 = time.perf_counter_ns()
            response = call(client, name, args)
            elapsed = (time.perf_counter_ns()-t0)/1e6
            assert response["op"] == op, (name, response["op"])
            if sample:
                times[name].append(round(elapsed, 3))
    for name, values in times.items():
        ordered = sorted(values)
        print("MCP", "http" if client == "http" else "stdio", name, "ms",
              "p50=%.3f p95=%.3f" % (ordered[math.ceil(.50*count)-1], ordered[math.ceil(.95*count)-1]), "raw=", values)

def stop_node(pid):
    os.kill(int(pid), signal.SIGTERM)
    for _ in range(100):
        try:
            os.kill(int(pid), 0)
        except ProcessLookupError:
            return
        time.sleep(.05)
    raise TimeoutError("Node did not stop")

def test(other):
    common = {"list_devices", "check_access", "list_files", "get_file"}
    full = common | {"network_status", "recent_events", "send_file", "get_receipt"}
    target = {"device":"alpha", "grant":rw}
    restricted = {"device":"alpha", "grant":ro}
    data = bytes(range(256))*3 + b"\0abc"
    digest = hashlib.blake2b(data, digest_size=32).hexdigest()
    task = "0123456789abcdef"*2
    get = dict(target, filename="sample.bin")
    send = dict(get, task=task, content_base64=base64.b64encode(data).decode())
    receipt = dict(target, task=task)
    assert subprocess.run([mesh, "mcp", "--dir", caller], input=b"", capture_output=True, timeout=5).returncode != 0
    ok("No grants are exposed by default")
    with serve([ro]) as narrow:
        start(narrow, common)
        call(narrow, "send_file", send, "denied")
        assert not Path("shared/sample.bin").exists()
        assert files(narrow, {"device":"alpha"}) == [{"name":"read.txt", "bytes":9}]
        ok("Read-only tools cannot use a broader installed pass")

    with serve([ro], True, proxy=False) as server:
        wait_http(server, **local)
        post(ping, expected=403)
        start("local", common)
        assert files("local", {"device":"alpha"}) == [{"name":"read.txt", "bytes":9}]
        ok("Same-host HTTP reads through loopback with a token and no public origin")

    with serve([rw, ro, info, once]) as stdio, serve([rw, info], True) as server:
        wait_http(server)
        post(ping, auth="0"*64, expected=401)
        post(ping, site="https://other.example", expected=403)
        post(ping, host="other.example", expected=403)
        ok("HTTP requires its own token and accepts only the configured origin")
        start(stdio, full)
        start("http", full)
        start(other, common)
        ok("Both transports initialize, accept notifications, ping and advertise only granted tools")
        scopes = {rw:("alpha","file","rw","shared"), ro:("alpha","file","read","reference"),
                  once:("beta","drop","once","incoming"), info:("alpha","info","read",None)}
        for client, ids in [(stdio, {rw, ro, info, once}), ("http", {rw, info})]:
            listing = call(client, "list_devices", {})
            assert listing["max_bytes"] == (1024 if client == "http" else 65535)
            entries = listing["grants"]
            assert {g["grant"] for g in entries} == ids and len(entries) == len(ids)
            for g in entries:
                device, service, action, folder = scopes[g["grant"]]
                assert (g["device"],g["service"],g["action"]) == (device,service,action)
                assert type(g["until"]) is int and g["until"] > time.time()
                assert not folder or g["path"] == str(Path(root) / folder)
            assert hidden not in str(entries) and str(Path(root) / "private") not in str(entries)
            call(client, "check_access", {"device":"caller", "grant":hidden}, "denied")
        call("http", "list_files", restricted, "denied")
        call(stdio, "device_status", {"device":"alpha"}, "denied")
        call(stdio, "file_checksum", get, "denied")
        ok("Each endpoint exposes only its allowlist, even when the other endpoint has more access")
        call(stdio, "list_files", {"device":"alpha"}, "ambiguous")
        call(stdio, "check_access", {"device":"beta", "grant":rw}, "denied")
        call(stdio, "send_file", dict(send, grant=ro), "denied")
        assert files(stdio, dict(restricted, cursor=0)) == [{"name":"read.txt", "bytes":9}]
        assert files(stdio, target) == [] and not Path("reference/sample.bin").exists()
        ok("Ambiguity, wrong targets and read-only grants cannot select a writable folder")
        for client in (stdio, "http"):
            rpc(client, "unknown", protocol_error=-32601)
            rpc(client, "tools/call", {"name":"unknown"}, protocol_error=-32602)
            rpc(client, "tools/call", {"name":"send_file", "arguments":send}, notify=True)
            assert rpc(client, "ping") == {}
            assert not Path("shared/sample.bin").exists()
        ok("Protocol errors preserve request IDs and notifications never upload files")
        for args in (dict(get, content_base64="YWJj"), dict(send, task="bad"),
                     dict(send, content_base64="bad"), dict(send, filename="folder/data")):
            call(stdio, "send_file", args, "invalid_arguments")
        for cursor in (-1, 0.5, "1", 2**63, 10**20):
            call("http", "list_files", dict(target, cursor=cursor), "invalid_arguments")
        call("http", "get_receipt", target, "invalid_arguments")
        call(stdio, "check_access", dict(target, filename="unused"), "invalid_arguments")
        assert files(stdio, target) == []
        ok("Invalid task IDs, payloads, names, cursors and unrelated fields have no side effects")
        duplicate = json.dumps({"jsonrpc":"2.0", "id":0, "method":"tools/call",
                                "params":{"name":"send_file","arguments":send}}, separators=(",",":")).encode()
        for client in (stdio, "http"):
            for key in (b'"device"', br'"d\u0065vice"'):
                reply = exchange(client, duplicate.replace(b'"device":', key + b':"alpha","device":'))
                assert reply["id"] == 0 and reply["result"]["isError"] is True
                assert reply["result"]["structuredContent"]["code"] == "invalid_arguments"
        assert files(stdio, target) == []
        for client in (stdio, "http"):
            reply = exchange(client, duplicate.replace(b'"arguments":', b'"arguments":{},"arguments":'))
            assert reply["result"]["structuredContent"]["code"] == "invalid_arguments"
            reply = exchange(client, duplicate.replace(b'"params":', b'"params":{},"params":'))
            assert reply["error"]["code"] == -32602
        assert files(stdio, target) == []
        ok("Repeated argument and container keys are rejected even with equivalent JSON escapes")
        filename = 'report "Q2" \u4e2d\u6587 \U0001f4c4.txt'
        call(stdio, "send_file", dict(send, filename=filename, task="4"*32))
        assert (Path("shared") / filename).read_bytes() == data
        assert files("http", target) == [{"name":filename, "bytes":len(data)}]
        assert call("http", "get_file", dict(get, filename=filename))["content_base64"] == send["content_base64"]
        ok("Escaped quotes, UTF-8 and surrogate pairs round-trip through both transports")
        sent = call(stdio, "send_file", send)
        assert sent["task"] == task and sent["blake2b"] == digest and sent["bytes"] == len(data)
        assert Path("shared/sample.bin").read_bytes() == data
        saved = call("http", "get_receipt", receipt)
        assert saved["task"] == task and saved["blake2b"] == digest and saved["bytes"] == len(data)
        result = call("http", "get_file", get)
        assert base64.b64decode(result["content_base64"], validate=True) == data and result["blake2b"] == digest
        ok("Binary upload, on-disk contents, HTTP download and receipt agree")
        assert call("http", "send_file", send)["task"] == task
        call(stdio, "send_file", dict(send, content_base64="YWJj"), "conflict")
        assert Path("shared/sample.bin").read_bytes() == data
        ok("The same task retries across transports and refuses changed contents")
        empty = dict(target, filename="empty.bin")
        call("http", "send_file", dict(empty, task="1"*32, content_base64=""))
        assert Path("shared/empty.bin").read_bytes() == b""
        assert call(stdio, "get_file", empty)["content_base64"] == ""
        ok("Consecutive tasks keep no bytes or flags from the previous transfer")
        large = dict(target, filename="large.bin")
        larger = dict(large, task="2"*32, content_base64=base64.b64encode(b"x"*1025).decode())
        call("http", "send_file", larger, "too_large")
        assert not Path("shared/large.bin").exists()
        call(stdio, "send_file", larger)
        denied = call("http", "get_file", large, "too_large")
        assert "content_base64" not in denied and Path("shared/large.bin").stat().st_size == 1025
        ok("The HTTP transfer limit covers both directions without changing the stdio limit")
        boundary = dict(target, filename="edge.bin")
        block = bytes(range(256))*256
        call(stdio, "send_file", dict(boundary, task="3"*32, content_base64=base64.b64encode(block).decode()), "too_large")
        call(stdio, "send_file", dict(boundary, task="3"*32, content_base64=base64.b64encode(block[:-1]).decode()))
        assert Path("shared/edge.bin").read_bytes() == block[:-1]
        assert base64.b64decode(call(stdio, "get_file", boundary)["content_base64"], validate=True) == block[:-1]
        ok("The default transfer limit accepts exactly 65535 bytes and rejects one extra byte")
        drop = {"device":"beta", "filename":"one.txt", "content_base64":"YWJj"}
        assert call(stdio, "send_file", drop)["task"] == once
        assert Path("incoming/one.txt").read_bytes() == b"abc"
        call(stdio, "send_file", dict(drop, filename="two.txt"), "conflict")
        call(stdio, "list_files", {"device":"beta"}, "denied")
        assert not Path("incoming/two.txt").exists()
        ok("One-shot delivery defaults to its grant, disallows reading and refuses a second file")
        diag = {"device":"alpha"}
        network = call(stdio, "network_status", diag)["data"]
        assert network["name"] == "alpha" and "links" not in network
        events = call("http", "recent_events", diag)["data"]["events"]
        assert events and all(set(e) == {"type", "time"} for e in events)
        ok("Diagnostics return only the selected node and redacted events")
        actions = [("list_devices", {}, "list_devices"), ("check_access", target, "capabilities"),
                   ("list_files", target, "files"), ("network_status", diag, "netcheck"),
                   ("recent_events", diag, "log"), ("get_file", get, "pull"), ("get_receipt", receipt, "receipt")]
        for client in (stdio, "http"):
            benchmark(client, actions)
        ok("Alternating read operations keep the expected response type on both transports")
        slot = Path(caller) / "pass.3"
        saved = slot.rename(Path(caller) / "withdrawn")
        try:
            for client in (stdio, "http"):
                assert "network_status" not in {t["name"] for t in rpc(client, "tools/list")["tools"]}
                assert info not in {g["grant"] for g in call(client, "list_devices", {})["grants"]}
                call(client, "network_status", diag, "denied")
                assert files(client, target)
        finally:
            saved.rename(slot)
        for client in (stdio, "http"):
            assert info in {g["grant"] for g in call(client, "list_devices", {})["grants"]}
            assert call(client, "network_status", diag)["data"]["name"] == "alpha"
        ok("Live discovery follows pass removal and restoration without altering other grants")
        call(other, "get_file", get, "denied")
        assert call(other, "check_access", {"device":"alpha"})["grant"] == independent
        subprocess.run([mesh, "key", "--dir", caller, "revoke", "alpha", rw], check=True)
        for client in (stdio, "http"):
            revoked = call(client, "get_file", get, "revoked")
            assert not revoked["retryable"] and "content_base64" not in revoked
            assert call(client, "network_status", diag)["data"]["name"] == "alpha"
        ok("Revocation applies to running endpoints and leaves unrelated grants intact")

    # Both original endpoints have exited. Disconnect only the first test node.
    stop_node(caller_pid)
    subprocess.run([mesh, "wait", beta, "alpha", "direct", "--timeout", "5"], check=True)
    result = call(other, "get_file", {"device":"alpha","filename":get["filename"]})
    assert result["grant"] == independent and result["content_base64"] == send["content_base64"]
    ok("A second node still reads directly after the first MCP servers and caller stop")

def test_relays():
    # Only alpha and beta listen now. Neither endpoint has a published address.
    relays = {"alpha":alpha_pid, "beta":beta_pid}
    for node in ("agent", "nas"):
        for relay in relays:
            subprocess.run([mesh, "wait", str(Path(root)/node), relay, "direct", "--timeout", "5"], check=True)
    scope = grant("agent/pass.1")
    args = {"device":"nas", "grant":scope, "filename":"read.txt"}
    with serve([scope], node=str(Path(root)/"agent")) as client, Path("agent.log").open() as log:
        start(client, {"list_devices", "check_access", "list_files", "get_file"})
        def read_via(expected):
            log.seek(0, os.SEEK_END)
            reply = call(client, "get_file", args)
            assert reply["grant"] == scope and base64.b64decode(reply["content_base64"], validate=True) == expected
            hops = re.findall(r"connected to nas file:" + scope + r" \(via (\w+)\)", log.read())
            assert len(hops) == 1 and hops[0] in relays, hops
            return hops[0]
        first = read_via(b"read-only")
        stop_node(relays[first])
        Path("reference/read.txt").write_bytes(b"after relay loss")
        second = read_via(b"after relay loss")
        assert first != second
        ok(f"One stdio client and grant read fresh data via {first}, then {second} without HTTP, DNS or DHT")

try:
    with serve([independent], node=beta) as other:
        test(other)
    test_relays()
except Exception:
    print("  ✘ MCP acceptance failed")
    print("== result: passed %d, failed 1" % passed)
    raise
print("== result: passed %d, failed 0" % passed)
PY
