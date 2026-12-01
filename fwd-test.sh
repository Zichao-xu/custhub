#!/usr/bin/env bash
# 服务转发(fwd.c): 本机多进程, 可达节点 r + 节点 x(访客, 有 port:* 通行证)、y(服务端, 没有通行证)
#   y: custhub expose 开放本机端口 / "局域网IP:端口"(这里用 127.0.0.1 当局域网设备); x: custhub forward 在本机开端口, 连进来的经 custhub 送到 y
#   验: 回显原样回来(含 1MB)、列表里看到连过几次和结果、没开放 / 收回的被拒、没有通行证的被拒、重启后转发还在
#   每台一个地址(双栈): 默认同时听那台的 127.a.b.1 和 fd…::1, 同一个本地端口同时转给两台、各通各的; 局域网设备由那台发号(.2 / ::2); --lan 听 0.0.0.0 和 ::
#   UDP(--udp / --both / sunshine): 双向、多客户端各回各的、超过路径 MTU 的大包整个到、超上限的丢并计数、空闲回收、对方不支持说清楚、重启照旧
set -uo pipefail
cd "$(dirname "$0")"
./build.sh >/dev/null || exit 1
M=$PWD/mesh
T=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; wait 2>/dev/null; [ -n "${KEEP:-}" ] && echo "现场: $T" || rm -rf "$T"' EXIT
pass=0; fail=0
ok(){ if eval "$2"; then pass=$((pass+1)); echo "  ✔ $1"; else fail=$((fail+1)); echo "  ✘ $1"; fi; }
wait_for(){ local s=$1; shift; for _ in $(seq $((s*4))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done; return 1; }
base=${PORT_BASE:-$((20000 + RANDOM % 20000))}; PR=$base ECHO=$((base+3)) ECHO2=$((base+4)) L1=$((base+30)) L2=$((base+31)) L3=$((base+32)) L4=$((base+33))
export CUSTHUB_MESH_OBS_S=3600 CUSTHUB_IP6= CUSTHUB_NATF_OFF=1 CUSTHUB_UDP_IDLE_MS=3000 CUSTHUB_TEST_DGMAX=8000
U1=$((base+40)) U2=$((base+41)) UR=$((base+45)) L5=$((base+50))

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
python3 - "$ECHO" <<'PYEOF' >/dev/null 2>&1 &
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", int(sys.argv[1])))
while True:
    d, a = s.recvfrom(65535); s.sendto(d, a)
PYEOF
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
note_has(){ $M forward "$T/$1" | grep "TCP 127.0.0.1:$2 " | grep -q "$3"; }
note_has2(){ $M forward "$T/$1" | grep "UDP 127.0.0.1:$2 " | grep -q "$3"; }
online(){ $M ls "$T/x" | grep -qE "^  y .*版本="; }
wait_for 30 online

echo "== 1 服务端开放"
ok "y expose 端口" '$M expose "$T/y" $ECHO | grep -q "已开放 $ECHO"'
ok "y expose 局域网设备(IP:端口)" '$M expose "$T/y" 127.0.0.1:$ECHO2 | grep -q "已开放 127.0.0.1:$ECHO2"'
ok "写进了 y 的 conf(allow)" 'grep -qx "allow $ECHO 127.0.0.1:$ECHO2" "$T/y/conf"'
ok "y expose 列出两项" '[ "$($M expose "$T/y" | grep -cE "^  ")" = 2 ]'
ok "写错的被拒" '! $M expose "$T/y" abc 2>/dev/null'

echo "== 2 访客转发"
ok "x forward 本地端口 → y 端口" '$M forward "$T/x" 127.0.0.1:$L1 y $ECHO | grep -q "已开"'
ok "连本机端口就是连 y 的服务" '[ "$(echo_via $L1 hello-fwd)" = hello-fwd ]'
ok "1MB 原样回来" '[ "$(big_via $L1)" = same ]'
ok "列表: 连过 2 次, 最近一次连上了" '$M forward "$T/x" | grep -E "127.0.0.1:$L1 .*y $ECHO" | grep -q "连过 2 次; 最近一次: 连上了"'
ok "转到 y 局域网设备(IP:端口)" '$M forward "$T/x" 127.0.0.1:$L2 y 127.0.0.1:$ECHO2 >/dev/null && [ "$(echo_via $L2 lan-dev)" = lan-dev ]'
ok "写进了 x 的 conf(forward)" 'grep -qx "forward 127.0.0.1:$L1 y $ECHO" "$T/x/conf"'
ok "没开放的端口: 对方拒绝, 列表里写原因" '$M forward "$T/x" 127.0.0.1:$L3 y $((ECHO+50)) >/dev/null; echo_via $L3 x >/dev/null; wait_for 5 note_has x $L3 "失败: 端口不开放"'
ok "转到不在名单的机器被拒" '! $M forward "$T/x" 127.0.0.1:$L4 nobody 80 2>/dev/null'

echo "== 3 收回 / 没通行证"
ok "y 收回端口后新连接被拒" '$M expose "$T/y" del $ECHO | grep -q "已收回" && [ -z "$(echo_via $L1 again)" ] && wait_for 5 note_has x $L1 "端口不开放"'
$M expose "$T/y" $ECHO >/dev/null
$M expose "$T/x" $ECHO >/dev/null
ok "y 没有通行证, 转到 x 被拒" '$M forward "$T/y" 127.0.0.1:$L4 x $ECHO >/dev/null && [ -z "$(echo_via $L4 nopass)" ] && wait_for 5 note_has y $L4 "失败: 没有通行证"'
ok "收回转发后本机端口关了" '$M forward "$T/y" del $L4 | grep -q "已收回" && ! python3 -c "import socket; socket.create_connection((\"127.0.0.1\",$L4),2)" 2>/dev/null'

echo "== 4 UDP"
# udp_via <端口> <每包字节> <客户端数>: 每个客户端发 3 个带自己编号的包(没回就重发, 最多 4 次), 收回来的要原样(每个客户端只收到自己的)
udp_via(){ python3 -c "
import socket,sys,os
p,size,nc=int(sys.argv[1]),int(sys.argv[2]),int(sys.argv[3]); ok=True
cs=[socket.socket(socket.AF_INET,socket.SOCK_DGRAM) for _ in range(nc)]
for c in cs: c.settimeout(1.5)
for r in range(3):
    for i,c in enumerate(cs):
        d=(b'%d-%d-'%(i,r))+os.urandom(max(0,size-8)); c.sendto(d,('127.0.0.1',p))
        for t in range(4):
            try: b,_=c.recvfrom(65535)
            except Exception: b=None
            if b==d: break
            c.sendto(d,('127.0.0.1',p))
        ok=ok and b==d
print('same' if ok else 'diff')" "$@" 2>/dev/null; }
udp_back(){ [ "$(udp_via $U1 100 1)" = same ]; }
ok "x forward --udp → y" '$M forward "$T/x" 127.0.0.1:$U1 y $ECHO --udp | grep -q "已开 UDP 127.0.0.1:$U1 → y $ECHO"'
ok "写进了 x 的 conf(udp:)" 'grep -qx "forward 127.0.0.1:$U1 y udp:$ECHO" "$T/x/conf"'
ok "UDP 双向原样回来" '[ "$(udp_via $U1 100 1)" = same ]'
ok "3 个客户端各回各的" '[ "$(udp_via $U1 500 3)" = same ]'
ok "列表: 会话 3 个以上(老的还没回收)" '$M forward "$T/x" | grep "UDP 127.0.0.1:$U1 " | grep -qE "会话 [3-9]"'
ok "6000 字节(超过路径 MTU)整个到" '[ "$(udp_via $U1 6000 1)" = same ]'
ok "超上限(测试设 8000)的丢掉, 不回" '[ "$(udp_via $U1 8100 1)" = diff ]'
ok "丢的计数看得到" '$M forward "$T/x" | grep "UDP 127.0.0.1:$U1 " | grep -qE "丢包 [1-9]"'
gone(){ $M forward "$T/x" | grep "UDP 127.0.0.1:$U1 " | grep -q "会话 0 个"; }
ok "空闲超时回收(两头)" 'wait_for 10 gone && grep -q "访问 结束: x 开 udp:$ECHO" "$T/y.log"'
ok "回收后再来照样通" 'udp_back'
ok "--both 区间: 两个端口 TCP+UDP 共 4 条" '[ "$($M forward "$T/x" 127.0.0.1:$U2-$((U2+1)) y $ECHO-$((ECHO+1)) --both | grep -c "^已开 ")" = 4 ]'
ok "--both 的 TCP、UDP 都通" '[ "$(echo_via $U2 both-tcp)" = both-tcp ] && [ "$(udp_via $U2 64 1)" = same ]'
ok "两边个数不一样被拒" '! o=$($M forward "$T/x" 127.0.0.1:$U2-$((U2+2)) y $ECHO --udp 2>&1) && grep -q "个数要一样" <<<"$o"'
ok "del 区间收回 4 条" '$M forward "$T/x" del $U2-$((U2+1)) | grep -q "已收回 4 条"'
ok "sunshine 预设: TCP 3 条 + UDP 5 条" 'o=$($M forward "$T/x" sunshine y); [ "$(echo "$o" | grep -c "^已开 TCP")" = 3 ] && [ "$(echo "$o" | grep -c "^已开 UDP")" = 5 ]'
ok "del sunshine 收回 8 条" '$M forward "$T/x" del sunshine | grep -q "已收回 8 条"'
ok "expose sunshine / 收回" '$M expose "$T/y" sunshine | grep -q "已开放 sunshine" && grep -q "^allow.* 47984 .*48010" "$T/y/conf" && $M expose "$T/y" del sunshine | grep -q "已收回" && ! grep -q 47984 "$T/y/conf"'
ok "y 没有通行证, UDP 转到 x 被拒" '$M forward "$T/y" 127.0.0.1:$UR x $ECHO --udp >/dev/null; udp_via $UR 10 1 >/dev/null; wait_for 5 note_has2 y $UR "失败: 没有通行证"'
kill $(pgrep -f "$M run $T/y") 2>/dev/null; sleep 4
CUSTHUB_TEST_NOFEAT=udpfwd $M run "$T/y" &
nofeat(){ udp_via $U1 10 1 >/dev/null; note_has2 x $U1 "不支持 UDP 转发"; }
ok "对方不支持(没报 udpfwd): 列表说清楚" 'wait_for 30 nofeat'
kill $(pgrep -f "$M run $T/y") 2>/dev/null; sleep 1
$M run "$T/y" &
ok "对方升级后自己恢复" 'wait_for 30 udp_back'

echo "== 5 每台机器一个地址(双栈)"
if [ "$(uname)" = Darwin ] && [ "$(id -u)" != 0 ]; then echo "  (macOS 非 root: 加不了 lo0 别名, 跳过)"; else
L6=$((base+51)) L7=$((base+52)) L8=$((base+53))
ipof(){ $M forward "$T/$1" ip "$2" | awk -v c="$3" 'NR==1{print $c}'; }   # ipof <从哪台看> <机器> <2=IPv4 3=IPv6>
IPY=$(ipof x y 2); IPY6=$(ipof x y 3); IPR=$(ipof x r 2); IPR6=$(ipof x r 3)
# echo_at <IP> <端口> <文本>
echo_at(){ python3 -c "
import socket,sys
s=socket.create_connection((sys.argv[1],int(sys.argv[2])),5); s.settimeout(8); s.sendall(sys.argv[3].encode()); s.shutdown(socket.SHUT_WR)
b=b''
while True:
    d=s.recv(65536)
    if not d: break
    b+=d
print(b.decode())" "$@" 2>/dev/null; }
# udp_at <IP> <端口>: 发一个包, 原样回来 same
udp_at(){ python3 -c "
import socket,sys,os
h,p=sys.argv[1],int(sys.argv[2]); c=socket.socket(socket.AF_INET6 if ':' in h else socket.AF_INET,socket.SOCK_DGRAM); c.settimeout(1.5); d=os.urandom(200); ok=False
for t in range(5):
    c.sendto(d,(h,p))
    try: ok=c.recvfrom(65535)[0]==d
    except Exception: pass
    if ok: break
print('same' if ok else 'diff')" "$@" 2>/dev/null; }
ok "forward ip: 别的机器各一对地址 127.a.b.1 + fd…::1, 不列自己, 不报错" 'o=$($M forward "$T/x" ip 2>&1); grep -qE "^  y +127\.[0-9]+\.[0-9]+\.1 +fd[0-9a-f]{2}:[0-9a-f:]+::1( |$)" <<<"$o" && grep -qE "^  r +127\." <<<"$o" && ! grep -q "^  x " <<<"$o" && ! grep -q 没成功 <<<"$o"'
ok "两台地址不一样" '[ -n "$IPY" ] && [ "$IPY" != "$IPR" ] && [ "$IPY6" != "$IPR6" ]'
ok "每台算出来都一样(y 看 r = x 看 r)" '[ "$(ipof y r 2)" = "$IPR" ] && [ "$(ipof y r 3)" = "$IPR6" ]'
$M expose "$T/y" $ECHO >/dev/null; $M expose "$T/r" $ECHO >/dev/null
ok "默认同时听 y 的两个地址" '$M forward "$T/x" $L5 y $ECHO | grep -qF "已开 TCP $IPY:$L5 [$IPY6]:$L5 → y $ECHO"'
ok "同一个本地端口再转给 r(不顶掉 y 的)" '$M forward "$T/x" $L5 r $ECHO | grep -qF "已开 TCP $IPR:$L5 [$IPR6]:$L5 → r $ECHO" && [ "$($M forward "$T/x" | grep -c ":$L5 ")" = 2 ]'
ok "IPv4、IPv6 两个地址都通, 各到各的机器" '[ "$(echo_at $IPY $L5 y4)" = y4 ] && [ "$(echo_at $IPY6 $L5 y6)" = y6 ] && [ "$(echo_at $IPR $L5 r4)" = r4 ] && [ "$(echo_at $IPR6 $L5 r6)" = r6 ] && wait_for 5 grep -q "访问 结束: x 开 port:$ECHO" "$T/r.log"'
ok "UDP 也是两个地址都通" '$M forward "$T/x" $L8 y $ECHO --udp >/dev/null && [ "$(udp_at $IPY $L8)" = same ] && [ "$(udp_at $IPY6 $L8)" = same ]'
ok "127.0.0.1 上这个端口没开" '! python3 -c "import socket; socket.create_connection((\"127.0.0.1\",$L5),2)" 2>/dev/null'
ok "conf 里记的是机器(@), 不是算出来的地址" 'grep -qx "forward @:$L5 y $ECHO" "$T/x/conf" && grep -qx "forward @:$L5 r $ECHO" "$T/x/conf"'
ok "y 开放局域网设备: 发 2 号, 说出地址" 'o=$($M expose "$T/y" 127.0.0.1:$ECHO2); grep -q "本机的 2 号" <<<"$o" && grep -qx "lanid 127.0.0.1 2" "$T/y/conf"'
ok "转到 y 的局域网设备: 问到号, 听 .2 和 ::2" 'o=$($M forward "$T/x" $L6 y 127.0.0.1:$ECHO2); grep -qF "已开 TCP ${IPY%.1}.2:$L6 [${IPY6%::1}::2]:$L6 → y 127.0.0.1:$ECHO2" <<<"$o"'
ok "设备的两个地址都通" '[ "$(echo_at ${IPY%.1}.2 $L6 d4)" = d4 ] && [ "$(echo_at ${IPY6%::1}::2 $L6 d6)" = d6 ]'
ok "forward ip 列出用到的设备地址(加过的不再报错)" 'o=$($M forward "$T/x" ip y 2>&1); grep -qE "^  y/127.0.0.1 .*::2 .*本机有转发" <<<"$o" && ! grep -q 没成功 <<<"$o"'
ok "没开放的设备问不到号, 说清楚" '! o=$($M forward "$T/x" $L7 y 127.0.0.1:$((ECHO2+7)) 2>&1) && grep -q "拿不到 y 给局域网设备" <<<"$o"'
ok "y 重新开放: 号不变" '$M expose "$T/y" del 127.0.0.1:$ECHO2 >/dev/null && $M expose "$T/y" 127.0.0.1:$ECHO2 | grep -q "本机的 2 号"'
ok "--lan: 0.0.0.0 和 :: 都听" '$M forward "$T/x" $L7 y $ECHO --lan | grep -qF "已开 TCP 0.0.0.0:$L7 [::]:$L7" && [ "$(echo_at ::1 $L7 lan6)" = lan6 ] && [ "$(echo_at 127.0.0.1 $L7 lan4)" = lan4 ]'
ok "del r: 只收 r 的, y 的照样通" '$M forward "$T/x" del r | grep -q "已收回 1 条" && [ "$(echo_at $IPY $L5 still-y)" = still-y ] && ! grep -q " r $ECHO" "$T/x/conf"'
ok "del IPv6 地址:端口" '$M forward "$T/x" del "[$IPY6]:$L5" | grep -q "已收回 1 条"'
ok "本地写错地址被拒" '! $M forward "$T/x" abc:$L5 y $ECHO 2>/dev/null && ! $M forward "$T/x" 999.1.1.1:$L5 y $ECHO 2>/dev/null'
$M forward "$T/x" del $L6 >/dev/null; $M forward "$T/x" del $L7 >/dev/null; $M forward "$T/x" del $L8 >/dev/null
$M expose "$T/r" del $ECHO >/dev/null
fi

echo "== 6 重启后照旧"
kill $(pgrep -f "$M run $T/x") 2>/dev/null; sleep 1
$M run "$T/x" &
wait_for 30 online
back(){ [ "$(echo_via $L1 back)" = back ]; }
ok "重启后转发还在, 照样通" 'wait_for 15 back'
ok "重启后 UDP 转发还在, 照样通" 'wait_for 15 udp_back'

echo "== 结果: 通过 $pass, 失败 $fail"
[ $fail = 0 ]
