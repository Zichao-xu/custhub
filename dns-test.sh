#!/usr/bin/env bash
# DNS TXT 兜底(dnsseed.c): x 只认得 r 的一个错地址, 孤立后查 conf dnsseed 域名的 TXT, 拿到 r 的真地址连上
#   Python 假 DNS(UDP): seed.test 回几条 TXT(对的、不认识的公钥、乱写的、本机自己的), 别的域名回 NXDOMAIN
set -uo pipefail
cd "$(dirname "$0")"
./build.sh >/dev/null || exit 1
M=$PWD/mesh
T=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; wait 2>/dev/null; [ -n "${KEEP:-}" ] && echo "现场: $T" || rm -rf "$T"' EXIT
pass=0; fail=0
ok(){ if eval "$2"; then pass=$((pass+1)); echo "  ✔ $1"; else fail=$((fail+1)); echo "  ✘ $1"; fi; }
wait_for(){ local s=$1; shift; for _ in $(seq $((s*4))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done; return 1; }
base=${PORT_BASE:-$((20000 + RANDOM % 20000))}; PR=$base BAD=$((base+1)) PD=$((base+2))
export CUSTHUB_MESH_OBS_S=3600 CUSTHUB_IP6= CUSTHUB_MESH_LONELY_S=2

ssh-keygen -q -t ed25519 -N '' -C master -f "$T/master"
for n in r x z; do mkdir -p "$T/$n"; $M keygen "$T/$n" >"$T/$n.pub"; done
{ echo "custhub-mesh-trust 1"; echo "node r $(cat "$T/r.pub") 127.0.0.1:$BAD"; echo "node x $(cat "$T/x.pub")"; echo "--end--"; } >"$T/d"
ssh-keygen -q -Y sign -f "$T/master" -n custhub-mesh-trust "$T/d"; cat "$T/d" "$T/d.sig" >"$T/t1"
i=0; for n in r x; do i=$((i+1))
  printf 'master %s\nctl 127.0.0.1:%s\nlog %s\nupnp off\n' "$(cat "$T/master.pub")" $((base+20+i)) "$T/$n.log" >"$T/$n/conf"
  cp "$T/t1" "$T/$n/trust"
done
echo "listen 127.0.0.1:$PR" >>"$T/r/conf"
printf 'relay off\ndnsseed seed.test\ndns_server 127.0.0.1:%s\n' $PD >>"$T/x/conf"

cat >"$T/dns.py" <<'PY'
import socket, struct, sys
port, recs, log = int(sys.argv[1]), sys.argv[2].split("|"), open(sys.argv[3], "a", buffering=1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", port))
while True:
    q, a = s.recvfrom(2048)
    qid = q[:2]; o = 12; name = []
    while q[o]: name.append(q[o+1:o+1+q[o]].decode()); o += 1 + q[o]
    name = ".".join(name); qtype = struct.unpack(">H", q[o+1:o+3])[0]; question = q[12:o+5]
    log.write("%s %d\n" % (name, qtype))
    if name != "seed.test" or qtype != 16:
        s.sendto(qid + b"\x81\x83" + b"\x00\x01\x00\x00\x00\x00\x00\x00" + question, a); continue
    ans = b""
    for r in recs:
        t = r.encode(); parts = [t[i:i+40] for i in range(0, len(t), 40)]   # 一条 TXT 拆成几段(验拼接)
        rd = b"".join(bytes([len(p)]) + p for p in parts)
        ans += b"\xc0\x0c" + struct.pack(">HHIH", 16, 1, 60, len(rd)) + rd
    s.sendto(qid + b"\x81\x80" + struct.pack(">HHHH", 1, len(recs), 0, 0) + question + ans, a)
PY
R=$(cat "$T/r.pub") X=$(cat "$T/x.pub") Z=$(cat "$T/z.pub")
python3 -I "$T/dns.py" $PD "hello world|custhub1 $Z 127.0.0.1:9|custhub1 $X 127.0.0.1:9|custhub1 $R 127.0.0.1:$PR" "$T/q.log" &
linked(){ $M ls "$T/x" | sed -n '/^链路/,/^位置/p' | grep -q '^  r '; }

echo "== 1 孤立后查 TXT 找到 r"
$M run "$T/r" &
$M run "$T/x" &
wait_for 30 linked
ok "x 连上 r(名单里只有错地址)" 'linked'
ok "问的是 seed.test 的 TXT" 'grep -q "^seed.test 16$" "$T/q.log"'
ok "日志: 从 DNS TXT 拿到 1 个新地址(乱写的、名单外的、本机自己的都不要)" 'grep -q "从 DNS TXT(seed.test)拿到 1 个新的可达地址(共 4 条)" "$T/x.log"'
o=$($M dns "$T/x")
ok "custhub dns: 域名、上次结果、解析器" 'echo "$o" | grep -q "DNS 兜底: seed.test" && echo "$o" | grep -q "上次查: 4 条 TXT, 1 个新地址" && echo "$o" | grep -q "解析器: 127.0.0.1:$PD"'

echo "== 2 连上了就不查"
n1=$(wc -l <"$T/q.log"); sleep 5; n2=$(wc -l <"$T/q.log")
ok "不孤立时不再查 DNS" '[ "$n1" = "$n2" ]'

echo "== 结果: 通过 $pass, 失败 $fail"
