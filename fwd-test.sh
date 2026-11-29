#!/usr/bin/env bash
# 服务转发(fwd.c): 本机多进程, 可达节点 r + 节点 x(访客, 有 port:* 通行证)、y(服务端, 没有通行证)
#   y: custhub expose 开放本机端口 / "局域网IP:端口"(这里用 127.0.0.1 当局域网设备); x: custhub forward 在本机开端口, 连进来的经 custhub 送到 y
#   验: 回显原样回来(含 1MB)、列表里看到连过几次和结果、没开放 / 收回的被拒、没有通行证的被拒、重启后转发还在
set -uo pipefail
cd "$(dirname "$0")"
./build.sh >/dev/null || exit 1
M=$PWD/mesh
T=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; wait 2>/dev/null; [ -n "${KEEP:-}" ] && echo "现场: $T" || rm -rf "$T"' EXIT
pass=0; fail=0
ok(){ if eval "$2"; then pass=$((pass+1)); echo "  ✔ $1"; else fail=$((fail+1)); echo "  ✘ $1"; fi; }
wait_for(){ local s=$1; shift; for _ in $(seq $((s*4))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done; return 1; }
base=${PORT_BASE:-$((20000 + RANDOM % 20000))}; PR=$base ECHO=$((base+3)) ECHO2=$((base+4)) L1=$((base+30)) L2=$((base+31)) L3=$((base+32)) L4=$((base+33))
export CUSTHUB_MESH_OBS_S=3600 CUSTHUB_IP6= CUSTHUB_NATF_OFF=1

ssh-keygen -q -t ed25519 -N '' -C master -f "$T/master"
for n in r x y; do mkdir -p "$T/$n"; $M keygen "$T/$n" >"$T/$n.pub"; done
{ echo "custhub-mesh-trust 1"; echo "node r $(cat "$T/r.pub") 127.0.0.1:$PR"; echo "node x $(cat "$T/x.pub")"; echo "node y $(cat "$T/y.pub")"; echo "--end--"; } >"$T/d"
ssh-keygen -q -Y sign -f "$T/master" -n custhub-mesh-trust "$T/d"; cat "$T/d" "$T/d.sig" >"$T/t1"
i=0; for n in r x y; do i=$((i+1))
  printf 'master %s\nctl 127.0.0.1:%s\nlog %s\nupnp off\n' "$(cat "$T/master.pub")" $((base+20+i)) "$T/$n.log" >"$T/$n/conf"
  cp "$T/t1" "$T/$n/trust"
done
echo "listen 127.0.0.1:$PR" >>"$T/r/conf"; echo "relay off" >>"$T/x/conf"; echo "relay off" >>"$T/y/conf"
for p in $ECHO $ECHO2; do python3 - "$p" <<'EOF' >/dev/null 2>&1 &
import socket, sys, threading
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", int(sys.argv[1]))); s.listen(8)
def h(c):
    while True:
        d = c.recv(65536)
        if not d: break
        c.sendall(d)
    c.close()
while True:
    c, _ = s.accept(); threading.Thread(target=h, args=(c,), daemon=True).start()
EOF
done
. ./testlib.sh
mkpass "$T/master" "$T/x/pass" "$(cat "$T/x.pub")" all "port:*"
$M run "$T/r" & $M run "$T/x" & $M run "$T/y" &
# echo_via <端口> <文本>: 连本机端口发一段, 读回来
echo_via(){ python3 -c "
import socket,sys
s=socket.create_connection(('127.0.0.1',int(sys.argv[1])),5); s.settimeout(8); s.sendall(sys.argv[2].encode()); s.shutdown(socket.SHUT_WR)
b=b''
while True:
    d=s.recv(65536)
    if not d: break
    b+=d
print(b.decode())" "$1" "$2" 2>/dev/null; }
big_via(){ python3 -c "
import socket,sys,os,hashlib,threading
d=os.urandom(1<<20); s=socket.create_connection(('127.0.0.1',int(sys.argv[1])),5); s.settimeout(15)
threading.Thread(target=lambda:(s.sendall(d),s.shutdown(socket.SHUT_WR))).start()
b=b''
while len(b)<len(d):
    x=s.recv(65536)
    if not x: break
    b+=x
print('same' if b==d else 'diff %d'%len(b))" "$1" 2>/dev/null; }
note_has(){ $M forward "$T/$1" | grep "127.0.0.1:$2 " | grep -q "$3"; }
online(){ $M ls "$T/x" | grep -qE "^  y .*版本="; }
wait_for 30 online

echo "== 1 服务端开放"
ok "y expose 端口" '$M expose "$T/y" $ECHO | grep -q "已开放 $ECHO"'
ok "y expose 局域网设备(IP:端口)" '$M expose "$T/y" 127.0.0.1:$ECHO2 | grep -q "已开放 127.0.0.1:$ECHO2"'
ok "写进了 y 的 conf(allow)" 'grep -qx "allow $ECHO 127.0.0.1:$ECHO2" "$T/y/conf"'
ok "y expose 列出两项" '[ "$($M expose "$T/y" | grep -cE "^  ")" = 2 ]'
ok "写错的被拒" '! $M expose "$T/y" abc 2>/dev/null'

echo "== 2 访客转发"
ok "x forward 本地端口 → y 端口" '$M forward "$T/x" $L1 y $ECHO | grep -q "已开"'
ok "连本机端口就是连 y 的服务" '[ "$(echo_via $L1 hello-fwd)" = hello-fwd ]'
ok "1MB 原样回来" '[ "$(big_via $L1)" = same ]'
ok "列表: 连过 2 次, 最近一次连上了" '$M forward "$T/x" | grep -E "127.0.0.1:$L1 .*y $ECHO" | grep -q "连过 2 次; 最近一次: 连上了"'
ok "转到 y 局域网设备(IP:端口)" '$M forward "$T/x" $L2 y 127.0.0.1:$ECHO2 >/dev/null && [ "$(echo_via $L2 lan-dev)" = lan-dev ]'
ok "写进了 x 的 conf(forward)" 'grep -qx "forward 127.0.0.1:$L1 y $ECHO" "$T/x/conf"'
ok "没开放的端口: 对方拒绝, 列表里写原因" '$M forward "$T/x" $L3 y $((ECHO+50)) >/dev/null; echo_via $L3 x >/dev/null; wait_for 5 note_has x $L3 "失败: 端口不开放"'
ok "转到不在名单的机器被拒" '! $M forward "$T/x" $L4 nobody 80 2>/dev/null'

echo "== 3 收回 / 没通行证"
ok "y 收回端口后新连接被拒" '$M expose "$T/y" del $ECHO | grep -q "已收回" && [ -z "$(echo_via $L1 again)" ] && wait_for 5 note_has x $L1 "端口不开放"'
$M expose "$T/y" $ECHO >/dev/null
$M expose "$T/x" $ECHO >/dev/null
ok "y 没有通行证, 转到 x 被拒" '$M forward "$T/y" $L4 x $ECHO >/dev/null && [ -z "$(echo_via $L4 nopass)" ] && wait_for 5 note_has y $L4 "失败: 没有通行证"'
ok "收回转发后本机端口关了" '$M forward "$T/y" del $L4 | grep -q "已收回" && ! python3 -c "import socket; socket.create_connection((\"127.0.0.1\",$L4),2)" 2>/dev/null'

echo "== 4 重启后照旧"
kill $(pgrep -f "$M run $T/x") 2>/dev/null; sleep 1
$M run "$T/x" &
wait_for 30 online
back(){ [ "$(echo_via $L1 back)" = back ]; }
ok "重启后转发还在, 照样通" 'wait_for 15 back'

echo "== 结果: 通过 $pass, 失败 $fail"
[ $fail = 0 ]
