#!/usr/bin/env bash
# NAT 类型检测(nat.c): 网络命名空间里搭一个"公网"(198.51.100.0/24) + 一台模拟路由器 rt(公网 198.51.100.10, 局域网 192.168.9.1)
#   三台可达节点 r1 r2 r3 各有自己的公网 IP(198.51.100.2~4); x 在 rt 后面(192.168.9.2), p 直接在公网(198.51.100.5)
#   rt 按模式改规则: 全锥(DNAT 映射端口) / 地址受限(DNAT + 只放联系过的 IP) / 端口受限(只有 conntrack) / 对称(MASQUERADE --random)
#   对称型再测端口分配规律(一口气开几个临时端口按顺序问, 看 NAT 分的公网端口); 锥型看公网端口是不是本机端口
#   每种模式起一次 x(换一个临时端口, 旧的 conntrack 不干扰), 看 netcheck 判出来的类型、别的机器 inventory 看到的一样
#   要 ip netns + iptables + NET_ADMIN(linux-test.sh 的容器里有), 没有就跳过
set -uo pipefail
cd "$(dirname "$0")"
./build.sh >/dev/null || exit 1
M=$PWD/mesh
command -v ip >/dev/null && command -v iptables >/dev/null && ip netns add natt-probe 2>/dev/null && ip netns del natt-probe || { echo "  (没有 ip netns / iptables 或没权限, 跳过)"; echo "== 结果: 通过 0, 失败 0"; exit 0; }
NS="r1 r2 r3 rt x p"
T=$(mktemp -d)
cleanup(){ kill $(jobs -p) 2>/dev/null; for n in $NS; do ip netns pids natt-$n 2>/dev/null | xargs -r kill 2>/dev/null; done; wait 2>/dev/null
  for n in $NS; do ip netns del natt-$n 2>/dev/null; done; ip link del natbr 2>/dev/null; [ -n "${KEEP:-}" ] && echo "现场: $T" || rm -rf "$T"; }
trap cleanup EXIT
pass=0; fail=0
ok(){ if eval "$2"; then pass=$((pass+1)); echo "  ✔ $1"; else fail=$((fail+1)); echo "  ✘ $1"; fi; }
wait_for(){ local s=$1; shift; for _ in $(seq $((s*4))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done; return 1; }
base=${PORT_BASE:-$((20000 + RANDOM % 20000))}; P=$base
X(){ local n=$1; shift; ip netns exec natt-$n "$@"; }

# ---- 网: natbr 当"公网"交换机 ----
ip link add natbr type bridge; ip link set natbr up
k=0
for n in $NS; do ip netns add natt-$n; X $n ip link set lo up; done
pub(){ # pub 命名空间 公网IP
  ip link add v-$1 type veth peer name e0 netns natt-$1; ip link set v-$1 master natbr up
  X $1 ip addr add $2/24 dev e0; X $1 ip link set e0 up; }
pub r1 198.51.100.2; pub r2 198.51.100.3; pub r3 198.51.100.4; pub p 198.51.100.5; pub rt 198.51.100.10
X rt ip link add lan type veth peer name e0 netns natt-x
X rt ip addr add 192.168.9.1/24 dev lan; X rt ip link set lan up
X x ip addr add 192.168.9.2/24 dev e0; X x ip link set e0 up; X x ip route add default via 192.168.9.1
X rt sysctl -qw net.ipv4.ip_forward=1

# ---- 节点 ----
ssh-keygen -q -t ed25519 -N '' -C master -f "$T/master"
for n in r1 r2 r3 x p; do mkdir -p "$T/$n"; $M keygen "$T/$n" >"$T/$n.pub"; done
{ echo "custhub-mesh-trust 1"
  echo "relay r1 $(cat "$T/r1.pub") 198.51.100.2:$P"; echo "relay r2 $(cat "$T/r2.pub") 198.51.100.3:$P"; echo "relay r3 $(cat "$T/r3.pub") 198.51.100.4:$P"
  echo "node x $(cat "$T/x.pub")"; echo "node p $(cat "$T/p.pub")"; echo "--end--"; } >"$T/d"
ssh-keygen -q -Y sign -f "$T/master" -n custhub-mesh-trust "$T/d"; cat "$T/d" "$T/d.sig" >"$T/trust"
for n in r1 r2 r3 x p; do
  { echo "master $(cat "$T/master.pub")"; echo "ctl 127.0.0.1:$((P+5))"; echo "log $T/$n.log"; echo "upnp off"
    case $n in r*) echo "listen 0.0.0.0:$P" ;; *) echo "relay off" ;; esac; } >"$T/$n/conf"
  cp "$T/trust" "$T/$n/trust"
done
export CUSTHUB_MESH_OBS_S=1 CUSTHUB_IP6=
for n in r1 r2 r3; do X $n $M run "$T/$n" >>"$T/$n.log" 2>&1 & done

nat_of(){ X $1 $M netcheck "$T/$1" 2>/dev/null | grep "^NAT 类型"; }
inv_of(){ X r1 $M inventory "$T/r1" --json 2>/dev/null | python3 -c "import json,sys; print([m['nat'] for m in json.load(sys.stdin) if m['name']=='$1'][0])" 2>/dev/null; }

judged(){ nat_of $1 | grep -qvE "检测中|还没测"; }
inv_is(){ [ "$(inv_of $1)" = "$2" ]; }
rules(){ # rules 模式 端口
  X rt iptables -t nat -F; X rt iptables -F FORWARD
  case $1 in
    sym) X rt iptables -t nat -A POSTROUTING -o e0 -j MASQUERADE --random ;;
    *)   X rt iptables -t nat -A POSTROUTING -o e0 -j MASQUERADE ;;
  esac
  case $1 in full|addr) X rt iptables -t nat -A PREROUTING -i e0 -p udp --dport $2 -j DNAT --to-destination 192.168.9.2:$2 ;; esac
  if [ $1 = addr ]; then
    X rt iptables -A FORWARD -i lan -p udp --sport $2 -m recent --name seen --rdest --set
    X rt iptables -A FORWARD -i e0 -p udp --dport $2 -m conntrack --ctstate NEW -m recent --name seen --rsource ! --rcheck -j DROP
  fi; }

run_x(){ # run_x 模式 端口: 换规则, 重起 x
  ip netns pids natt-x | xargs -r kill 2>/dev/null; sleep 0.5
  rules $1 $2
  CUSTHUB_NATF_PORT=$2 X x $M run "$T/x" >>"$T/x.log" 2>&1 & }

echo "== 0 起网"
relays_up(){ [ "$(X r1 $M inventory "$T/r1" --json | grep -o '"capability":"public"' | wc -l)" -ge 3 ]; }
ok "r1 r2 r3 都成了可达节点" 'wait_for 40 relays_up'

k=0
for mode in full addr port sym; do
  k=$((k+1)); NP=$((P+100+k))
  case $mode in full) want="全锥"; code=full ;; addr) want="地址受限锥"; code=addr ;; port) want="端口受限锥"; code=port ;; sym) want="对称型"; code=sym ;; esac
  echo "== $k $mode"
  run_x $mode $NP
  wait_for 40 judged x
  ok "x 判为 $want($(nat_of x | cut -c1-60)…)" 'nat_of x | grep -q "^NAT 类型: $want"'
  ok "r1 的 inventory 里 x 的 nat = $code" 'wait_for 30 inv_is x $code'
done
ok "inventory 文字能力栏带 NAT 类型" 'X r1 $M inventory "$T/r1" | grep -E "^x " | grep -q "(对称)"'
ok "对称型测出端口分配规律: 随机(MASQUERADE --random)" 'nat_of x | grep -q "端口分配: 随机" && X x $M netcheck "$T/x" --json | grep -q "\"alloc\":\"rand:"'
ok "全锥那次的依据: 陌生地址发进来了" 'grep -q "NAT 类型: 全锥.*从没联系过的地址发进来了" "$T/x.log"'

ok "可达节点用固定检测端口(监听 + 2)、判为没有 NAT" 'wait_for 30 sh -c "ip netns exec natt-r1 $M netcheck $T/r1 --json | grep -q \"\\\"map\\\":\\\"198.51.100.2:$((P+2))\\\"\""'
echo "== 5 没有 NAT(p 直接在公网)"
CUSTHUB_NATF_PORT=$((P+200)) X p $M run "$T/p" >>"$T/p.log" 2>&1 &
wait_for 40 judged p
ok "p 判为没有 NAT($(nat_of p | cut -c1-50)…)" 'nat_of p | grep -q "^NAT 类型: 没有 NAT.*外面谁发都收得到"'
ok "p 端口分配: 保留本地端口" 'X p $M netcheck "$T/p" --json | grep -q "\"alloc\":\"keep\""'
ok "netcheck --json 有 nat.type" 'X p $M netcheck "$T/p" --json | grep -q "\"nat\":{\"type\":\"none\""'

echo "== 结果: 通过 $pass, 失败 $fail"
[ $fail = 0 ]
