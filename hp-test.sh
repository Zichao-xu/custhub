#!/usr/bin/env bash
# 回环自测验收(qual.c): 接入命令只写"局域网内外都连得到"的机器, 本机多进程 + python 假 GitHub
#   r1 r2 都是可达节点, 都缓存了接入脚本; r2 用 CUSTHUB_HP_ADDR 拨一个不通的地址, 模拟路由器不回流(家里的公网地址从家里连不上)
#   1 r1 用对外地址给自己下到接入脚本 → 通过; r2 → 不通(日志 / netcheck 写明)
#   2 位置记录带上结果: 别的机器(n)生成的接入命令用 r1, 第一行写明"局域网内外都测通"
#   3 命令里的地址真能下到接入脚本
#   4 一台都没通过: 退回只从外面测通的, 第一行写明同一局域网的用不了
set -uo pipefail
cd "$(dirname "$0")"
T=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; wait 2>/dev/null; [ -n "${KEEP:-}" ] && echo "现场: $T" || rm -rf "$T"' EXIT
V=99; OUT=$T/mesh VER=$V ./build.sh >/dev/null || exit 1   # 接入命令只挑 0.3.11 以上的机器: 用正经版本号编
M=$T/mesh
pass=0; fail=0
ok(){ echo "  ✔ $*"; pass=$((pass+1)); }
ng(){ echo "  ✘ $*"; fail=$((fail+1)); }
wait_for(){ local s=$1; shift; for _ in $(seq $((s*4))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done; return 1; }
base=${PORT_BASE:-$((20000 + RANDOM % 20000))}; P1=$base P2=$((base+1)) GH=$((base+2))

mkdir -p "$T/gh"
(cd "$T/gh" && exec python3 -m http.server "$GH" --bind 127.0.0.1) >/dev/null 2>&1 &
ssh-keygen -q -t ed25519 -N '' -C master -f "$T/master"
for n in r1 r2 n; do mkdir -p "$T/$n"; $M keygen "$T/$n" >"$T/$n.pub"; done
{ echo "custhub-mesh-trust 1"; echo "relay r1 $(cat "$T/r1.pub") 127.0.0.1:$P1"; echo "relay r2 $(cat "$T/r2.pub") 127.0.0.1:$P2"; echo "node n $(cat "$T/n.pub")"; echo "--end--"; } >"$T/data"
ssh-keygen -q -Y sign -f "$T/master" -n custhub-mesh-trust "$T/data" 2>/dev/null; cat "$T/data" "$T/data.sig" >"$T/trust"
i=0; for n in r1 r2 n; do i=$((i+1))
  printf 'master %s\nctl 127.0.0.1:%s\nlog %s\nupnp off\nname %s\ngithub o/r\n' "$(cat "$T/master.pub")" $((base+10+i)) "$T/$n.log" "$n" >"$T/$n/conf"; cp "$T/trust" "$T/$n/trust"
  [ $n = n ] && echo "relay off" >>"$T/$n/conf"
done
# 发布物: 和运行的同一版本(只缓存、不升级), 只带接入脚本
printf '#!/bin/sh\necho join from ${CUSTHUB_BASE:-https://github.com/o/r/releases}\n' >"$T/join.sh"
{ echo "custhub-rel v1"; echo "version $V"; echo "signed $(date +%s)"
  cp "$T/join.sh" "$T/gh/custhub3-$V-join.sh"; echo "file join.sh $(wc -c <"$T/join.sh" | tr -d ' ') $(shasum -a 512 "$T/join.sh" | cut -d' ' -f1)"
  echo "--end--"; } >"$T/rel"
ssh-keygen -q -Y sign -f "$T/master" -n custhub-rel "$T/rel" 2>/dev/null; cat "$T/rel" "$T/rel.sig" >"$T/gh/custhub3.release"

export CUSTHUB_REL_FIRST_S=1 CUSTHUB_REL_CHECK_S=2 CUSTHUB_MESH_OBS_S=1 CUSTHUB_HP_S=2 CUSTHUB_HP_RETRY_S=2
start(){ local n=$1; shift; env "$@" CUSTHUB_REL_URL=http://127.0.0.1:$GH/ "$M" run "$T/$n" 2>/dev/null & eval "PID_$n=$!"; }
start r1; start r2 CUSTHUB_HP_ADDR=127.0.0.1:1; start n
line(){ "$M" line "$T/n" 2>"$T/line.1" >"$T/line.2"; }

echo "== 1 回环自测"
wait_for 40 grep -q "回环自测: 通过" "$T/r1.log" && ok "r1 用对外地址给自己下到接入脚本: 通过" || ng "r1 没通过: $(grep 回环 "$T/r1.log" | tail -2)"
wait_for 40 grep -q "回环自测: 不通" "$T/r2.log" && ok "r2 拨不通(模拟不回流): 不通, 日志写明: $(grep -m1 '回环自测: 不通' "$T/r2.log" | sed 's/.*回环自测: //')" || ng "r2 没报不通: $(grep 回环 "$T/r2.log" | tail -2)"
"$M" netcheck "$T/r2" 2>/dev/null | grep -q "回环自测: 不通" && ok "netcheck 显示回环自测结果" || ng "netcheck 没显示: $("$M" netcheck "$T/r2" 2>&1 | grep -E '回环|TCP' )"

echo "== 2 接入命令只用通过的"
wait_for 40 sh -c "\"$M\" line \"$T/n\" 2>&1 | grep -q '127.0.0.1:$P1(r1, 局域网内外都测通)'"
line
grep -q "127.0.0.1:$P1(r1, 局域网内外都测通)" "$T/line.1" && ok "n 生成的接入命令用 r1, 第一行写明: $(cat "$T/line.1")" || ng "第一行: $(cat "$T/line.1")"
grep -q "http://127.0.0.1:$P1/sh" "$T/line.2" && ! grep -q ":$P2" "$T/line.2" && ok "命令里只有 r1 的地址" || ng "命令: $(cat "$T/line.2")"

echo "== 3 命令里的地址真能下到"
curl --noproxy "*" -fsS -m5 "http://127.0.0.1:$P1/sh" | grep -q "http://127.0.0.1:$P1/releases" && ok "从 r1 下到接入脚本(地址换成 r1 的)" || ng "下不到"

echo "== 4 一台都没通过: 退回只从外面测通的"
kill $PID_r1; wait $PID_r1 2>/dev/null
start r1 CUSTHUB_HP_ADDR=127.0.0.1:1
wait_for 40 sh -c "\"$M\" line \"$T/n\" 2>&1 | grep -q '只从外面测通'"
line
grep -q "只从外面测通: 和它同一局域网的机器用不了这条命令" "$T/line.1" && ok "第一行写明: $(cat "$T/line.1")" || ng "第一行: $(cat "$T/line.1")"
grep -qE "http://127.0.0.1:($P1|$P2)/sh" "$T/line.2" && ok "照样给出命令(不是 GitHub)" || ng "命令: $(cat "$T/line.2")"

echo "结果: 通过 $pass, 失败 $fail"
[ $fail = 0 ]
