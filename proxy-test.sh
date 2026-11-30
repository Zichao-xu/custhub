#!/usr/bin/env bash
# 经 HTTP 代理外连(conf proxy): 直拨连续失败后改经代理(CONNECT), 链路照常握手、能用; 代理拒绝说清楚原因; 不配代理照旧直拨
#   假代理(python): CONNECT 127.0.0.1:<假端口> → 接到 r 真正的监听口; 直拨假端口必然被拒(模拟只能走代理上网)
set -uo pipefail
cd "$(dirname "$0")"
./build.sh >/dev/null || exit 1
M=$PWD/mesh
T=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; wait 2>/dev/null; [ -n "${KEEP:-}" ] && echo "现场: $T" || rm -rf "$T"' EXIT
pass=0; fail=0
ok(){ if eval "$2"; then pass=$((pass+1)); echo "  ✔ $1"; else fail=$((fail+1)); echo "  ✘ $1"; fi; }
wait_for(){ local s=$1; shift; for _ in $(seq $((s*4))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done; return 1; }
base=${PORT_BASE:-$((20000 + RANDOM % 20000))}; PR=$base FAKE=$((base+1)) PP=$((base+2)) PX=$((base+3))
export CUSTHUB_MESH_OBS_S=3600 CUSTHUB_IP6=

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
linked(){ $M ls "$T/x" | sed -n '/^链路/,/^位置/p' | grep -q '^  r '; }

echo "== 1 只能走代理: 直拨失败两次后经代理接上"
python3 -I "$T/proxy.py" $PP $FAKE $PR ok "$T/p.log" & pyp=$!
echo "proxy http://127.0.0.1:$PP/" >>"$T/x/conf"
$M run "$T/r" & rp=$!
$M run "$T/x" & xp=$!
wait_for 30 linked
ok "x 经代理挂上 r" 'linked'
ok "代理收到 CONNECT 127.0.0.1:$FAKE" 'grep -q "^CONNECT 127.0.0.1:$FAKE HTTP/1.1" "$T/p.log"'
ok "x 的日志标明经代理" 'grep -q "链路建立 r(出站, 127.0.0.1:$FAKE, 经代理)" "$T/x.log"'
ok "先直拨过(代理只是直拨不通时的退路)" 'grep -q "^CONNECT" "$T/p.log" && ! grep -q "链路建立 r(出站, 127.0.0.1:$FAKE)" "$T/x.log"'
mkdir -p "$T/far"; . ./testlib.sh; mkpass "$T/master" "$T/x/pass" "$(cat "$T/x.pub")" all "file"
echo hi >"$T/h.txt"; $M send "$T/x" "$T/h.txt" r "$T/far/" >/dev/null 2>&1
ok "经代理的链路照常用: 传文件" '[ "$(cat "$T/far/h.txt" 2>/dev/null)" = hi ]'
kill $xp $pyp 2>/dev/null; wait $xp $pyp 2>/dev/null

echo "== 2 代理不给接: 说清楚, 不挂上"
rm -f "$T/x/peers"                                     # 第 1 段从 r 的位置记录学到了它的真地址: 清掉, 回到只认得假地址
python3 -I "$T/proxy.py" $PP $FAKE $PR deny "$T/p2.log" & pyp=$!
$M run "$T/x" & xp=$!
wait_for 20 grep -q "^CONNECT" "$T/p2.log"; sleep 1
ok "代理 403: 原因写清楚" '$M ls "$T/x" | grep -q "代理不给接: HTTP/1.1 403" || grep -q "代理不给接" "$T/x.log"'
ok "没挂上" '! linked'
kill $xp $pyp 2>/dev/null; wait $xp $pyp 2>/dev/null

echo "== 3 直拨通时不走代理"
sed -i "s/127.0.0.1:$FAKE/127.0.0.1:$PR/" "$T/d"; ssh-keygen -q -Y sign -f "$T/master" -n custhub-mesh-trust "$T/d" 2>/dev/null <<<y; cat "$T/d" "$T/d.sig" >"$T/x/trust"
rm -rf "$T/x/peers"; : >"$T/p3.log"
python3 -I "$T/proxy.py" $PP $FAKE $PR ok "$T/p3.log" & pyp=$!
$M run "$T/x" & xp=$!
wait_for 20 linked
ok "直拨挂上" 'linked && grep -q "链路建立 r(出站, 127.0.0.1:$PR)" "$T/x.log"'
ok "代理一次都没用" '[ ! -s "$T/p3.log" ]'

echo "== 结果: 通过 $pass, 失败 $fail"
