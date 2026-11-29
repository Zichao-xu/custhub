#!/usr/bin/env bash
# 映射公网(map.c): 网络命名空间里一个"公网"(198.51.100.0/24) + 模拟全锥路由器 rt(公网 198.51.100.10), x 在 rt 后面开着监听
#   rt: MASQUERADE(保留源端口) + 把 NAT 检测端口(UDP 监听 + 2)、打洞端口(TCP 监听 + 10)转给 x = 这两个端口全锥
#   x: NAT 检测判全锥 → 从打洞端口挂一条到可达节点的长连接保映射 → 问到入口 → 请人回连验证 → 公布(能力 "公网(映射)")
#   y 直接在公网、不监听: 照常拨 x 的入口直连
#   模拟重拨: rt 换公网 IP(198.51.100.11), 旧连接全断 → x 重新保映射、入口变了马上验证重发, y 拿到新地址、重新直连
#   要 ip netns + iptables + NET_ADMIN(linux-test.sh 的容器里有), 没有就跳过
set -uo pipefail
cd "$(dirname "$0")"
./build.sh >/dev/null || exit 1
M=$PWD/mesh
command -v ip >/dev/null && command -v iptables >/dev/null && ip netns add mapt-probe 2>/dev/null && ip netns del mapt-probe || { echo "  (没有 ip netns / iptables 或没权限, 跳过)"; echo "== 结果: 通过 0, 失败 0"; exit 0; }
NS="r1 r2 r3 rt x y"
T=$(mktemp -d)
cleanup(){ kill $(jobs -p) 2>/dev/null; for n in $NS; do ip netns pids mapt-$n 2>/dev/null | xargs -r kill 2>/dev/null; done; wait 2>/dev/null
  for n in $NS; do ip netns del mapt-$n 2>/dev/null; done; ip link del mapbr 2>/dev/null; [ -n "${KEEP:-}" ] && echo "现场: $T" || rm -rf "$T"; }
trap cleanup EXIT
pass=0; fail=0
ok(){ if eval "$2"; then pass=$((pass+1)); echo "  ✔ $1"; else fail=$((fail+1)); echo "  ✘ $1"; fi; }
wait_for(){ local s=$1; shift; for _ in $(seq $((s*4))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done; return 1; }
base=${PORT_BASE:-$((20000 + RANDOM % 20000))}; P=$base PX=$((base+50))
X(){ local n=$1; shift; ip netns exec mapt-$n "$@"; }

ip link add mapbr type bridge; ip link set mapbr up
for n in $NS; do ip netns add mapt-$n; X $n ip link set lo up; done
pub(){ ip link add m-$1 type veth peer name e0 netns mapt-$1; ip link set m-$1 master mapbr up; X $1 ip addr add $2/24 dev e0; X $1 ip link set e0 up; }
pub r1 198.51.100.2; pub r2 198.51.100.3; pub r3 198.51.100.4; pub y 198.51.100.6; pub rt 198.51.100.10
X rt ip link add lan type veth peer name e0 netns mapt-x
X rt ip addr add 192.168.9.1/24 dev lan; X rt ip link set lan up
X x ip addr add 192.168.9.2/24 dev e0; X x ip link set e0 up; X x ip route add default via 192.168.9.1
X rt sysctl -qw net.ipv4.ip_forward=1 2>/dev/null   # 容器里可能不让改, 新命名空间默认已开
X rt iptables -t nat -A POSTROUTING -o e0 -j MASQUERADE
X rt iptables -t nat -A PREROUTING -i e0 -p udp --dport $((PX+2)) -j DNAT --to-destination 192.168.9.2:$((PX+2))
X rt iptables -t nat -A PREROUTING -i e0 -p tcp --dport $((PX+10)) -j DNAT --to-destination 192.168.9.2:$((PX+10))

ssh-keygen -q -t ed25519 -N '' -C master -f "$T/master"
for n in r1 r2 r3 x y; do mkdir -p "$T/$n"; $M keygen "$T/$n" >"$T/$n.pub"; done
{ echo "custhub-mesh-trust 1"
  echo "relay r1 $(cat "$T/r1.pub") 198.51.100.2:$P"; echo "relay r2 $(cat "$T/r2.pub") 198.51.100.3:$P"; echo "relay r3 $(cat "$T/r3.pub") 198.51.100.4:$P"
  echo "node x $(cat "$T/x.pub")"; echo "node y $(cat "$T/y.pub")"; echo "--end--"; } >"$T/d"
ssh-keygen -q -Y sign -f "$T/master" -n custhub-mesh-trust "$T/d"; cat "$T/d" "$T/d.sig" >"$T/trust"
for n in r1 r2 r3 x y; do
  { echo "master $(cat "$T/master.pub")"; echo "ctl 127.0.0.1:$((P+5))"; echo "log $T/$n.log"; echo "upnp off"
    case $n in r*) echo "listen 0.0.0.0:$P" ;; x) echo "listen 0.0.0.0:$PX" ;; *) echo "relay off" ;; esac; } >"$T/$n/conf"
  cp "$T/trust" "$T/$n/trust"
done
export CUSTHUB_MESH_OBS_S=1 CUSTHUB_IP6=
for n in r1 r2 r3; do X $n $M run "$T/$n" >>"$T/$n.log" 2>&1 & done
relays_up(){ [ "$(X r1 $M inventory "$T/r1" --json | grep -o '"capability":"public"' | wc -l)" -ge 3 ]; }
wait_for 40 relays_up
X x $M run "$T/x" >>"$T/x.log" 2>&1 &
X y $M run "$T/y" >>"$T/y.log" 2>&1 &

cap_of(){ X $1 $M inventory "$T/$1" --json 2>/dev/null | python3 -c "import json,sys; m=[m for m in json.load(sys.stdin) if m['name']=='$2'][0]; print(m['capability'], m['addr'])" 2>/dev/null; }
is_cap(){ [ "$(cap_of $1 $2)" = "$3" ]; }
y_direct(){ X y $M ls "$T/y" | sed -n '/^链路/,/^位置/p' | grep -qE "^  x +出站 $1$"; }

echo "== 1 全锥 → 映射公网"
ok "x 判为全锥" 'wait_for 40 sh -c "ip netns exec mapt-x $M netcheck $T/x | grep -q \"^NAT 类型: 全锥\""'
ok "x 有一条保映射的链路(从打洞端口出去)" 'wait_for 20 sh -c "ip netns exec mapt-x $M ls $T/x | grep -qE \"^  r[123] +保映射 \""'
ok "x 的映射入口验证过、在公布" 'wait_for 40 sh -c "ip netns exec mapt-x $M netcheck $T/x | grep -q \"^映射入口: 198.51.100.10:$((PX+10)) 在公布\""'
ok "y 看 x: 公网(映射), 地址是入口" 'wait_for 20 is_cap y x "public_mapped 198.51.100.10:$((PX+10))"'
ok "x 自己的能力也是公网(映射)" 'X x $M netcheck "$T/x" | grep -q "^本机 x, 能力: 公网(映射)"'
ok "inventory 文字: 公网(映射)" 'X y $M inventory "$T/y" | grep -E "^x " | grep -q "公网(映射)"'
ok "y 拨 x 的入口直连上了" 'wait_for 30 y_direct "198.51.100.10:$((PX+10))"'
ok "netcheck --json 有 map 段(在公布、刚确认)" 'X x $M netcheck "$T/x" --json | python3 -c "import json,sys; m=json.load(sys.stdin)[\"map\"]; sys.exit(0 if m[\"published\"] and 0 <= m[\"confirmed_s_ago\"] < 90 else 1)"'
sleep 6; ok "y 那边 x 的能力事件不刷屏(公网(映射)存得下, 不会每 2 秒报一次变了)" '[ $(grep -c "事件: x capability" "$T/y.log") -le 3 ]'

echo "== 2 模拟重拨: rt 换公网 IP"
X rt ip addr del 198.51.100.10/24 dev e0; X rt ip addr add 198.51.100.11/24 dev e0
# 旧 IP 彻底作废(真重拨时运营商那边旧地址就没了): 路由器不再替旧地址转任何连接
X rt iptables -I FORWARD -m conntrack --ctorigdst 198.51.100.10 -j DROP; X rt iptables -I FORWARD -m conntrack --ctrepldst 198.51.100.10 -j DROP
t0=$(date +%s)
ok "x 跟上新入口、重新公布" 'wait_for 60 sh -c "ip netns exec mapt-x $M netcheck $T/x | grep -q \"^映射入口: 198.51.100.11:$((PX+10)) 在公布\""'
echo "     (换 IP 后 $(( $(date +%s) - t0 )) 秒)"
ok "y 拿到新地址" 'wait_for 20 is_cap y x "public_mapped 198.51.100.11:$((PX+10))"'
ok "y 重新直连上 x 的新入口" 'wait_for 30 y_direct "198.51.100.11:$((PX+10))"'
ok "x 日志: 入口变了" 'grep -q "映射入口变了\|映射入口: 198.51.100.11" "$T/x.log"'

if [ -n "${DBG:-}" ]; then echo "---- x ls"; X x $M ls "$T/x" | sed -n '1,/^位置/p'; echo "---- x netcheck"; X x $M netcheck "$T/x" | head -14; echo "---- rt conntrack"; X rt conntrack -L 2>/dev/null | head -30; echo "---- rt addr"; X rt ip -4 addr; X x ss -tanp 2>/dev/null | head -20; fi
echo "== 3 不是全锥了就撤"
X rt iptables -t nat -D PREROUTING -i e0 -p tcp --dport $((PX+10)) -j DNAT --to-destination 192.168.9.2:$((PX+10))
X rt iptables -t nat -D PREROUTING -i e0 -p udp --dport $((PX+2)) -j DNAT --to-destination 192.168.9.2:$((PX+2))
ok "重启 x: 重新判 NAT 为端口受限" 'kill $(ip netns pids mapt-x) 2>/dev/null; sleep 1; (ip netns exec mapt-x $M run $T/x >>$T/x.log 2>&1 &); wait_for 60 sh -c "ip netns exec mapt-x $M netcheck $T/x | grep -q \"^NAT 类型: 端口受限\""'
ok "y 看 x 不再是公网(映射)" 'wait_for 30 sh -c "! ip netns exec mapt-y $M inventory $T/y --json | grep -q public_mapped"'

echo "== 结果: 通过 $pass, 失败 $fail"
[ $fail = 0 ]
