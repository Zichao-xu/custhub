#!/usr/bin/env bash
# 外号(alias.c): 只存本机、填机器名的地方都认、挂在几台上不猜、谁加的(人 / AI)、重启还在
#   名单: r(可达, 外号都起在 r 上) x(在线) y(名单里有, 不跑)
set -uo pipefail
cd "$(dirname "$0")"
./build.sh >/dev/null || exit 1
M=$PWD/mesh
T=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; wait 2>/dev/null; [ -n "${KEEP:-}" ] && echo "现场: $T" || rm -rf "$T"' EXIT
pass=0; fail=0
ok(){ if eval "$2"; then pass=$((pass+1)); echo "  ✔ $1"; else fail=$((fail+1)); echo "  ✘ $1"; fi; }
wait_for(){ local s=$1; shift; for _ in $(seq $((s*4))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done; return 1; }
base=${PORT_BASE:-$((20000 + RANDOM % 20000))}; PR=$base
export CUSTHUB_MESH_OBS_S=3600 CUSTHUB_IP6=
unset CUSTHUB_BY CLAUDECODE

ssh-keygen -q -t ed25519 -N '' -C master -f "$T/master"
for n in r x y; do mkdir -p "$T/$n"; $M keygen "$T/$n" >"$T/$n.pub"; done
{ echo "custhub-mesh-trust 1"; echo "relay r $(cat "$T/r.pub") 127.0.0.1:$PR"; echo "node x $(cat "$T/x.pub")"; echo "node y $(cat "$T/y.pub")"; echo "--end--"; } >"$T/d"
ssh-keygen -q -Y sign -f "$T/master" -n custhub-mesh-trust "$T/d"; cat "$T/d" "$T/d.sig" >"$T/t1"
i=0; for n in r x; do i=$((i+1))
  printf 'master %s\nctl 127.0.0.1:%s\nlog %s\nupnp off\n' "$(cat "$T/master.pub")" $((base+20+i)) "$T/$n.log" >"$T/$n/conf"
  cp "$T/t1" "$T/$n/trust"
done
echo "listen 127.0.0.1:$PR" >>"$T/r/conf"; echo "relay off" >>"$T/x/conf"
$M run "$T/r" & RP=$!
$M run "$T/x" &
wait_for 20 sh -c "$M ls $T/r | sed -n '/^链路/,/^位置/p' | grep -q '^  x '"
R="$T/r"

echo "== 1 起外号、列出、谁加的"
ok "没有外号时告诉怎么起" 'grep -q "还没有外号" <<<"$($M alias $R)"'
o=$($M alias $R x 公司电脑 盒子 2>&1)
ok "人起的外号(一次两个)" 'grep -q "x 的外号: 公司电脑、盒子" <<<"$o"'
o=$(CUSTHUB_BY=ai $M alias $R r 日本机 2>&1)
ok "CUSTHUB_BY=ai: 记成 AI 加的" 'grep -q "\"alias\":\"日本机\",\"by\":\"ai\"" <<<"$($M alias $R --json)"'
o=$(CLAUDECODE=1 $M alias $R x 办公室 2>&1)
ok "AI 代理环境(CLAUDECODE)也算 AI" 'grep -q "\"alias\":\"办公室\",\"by\":\"ai\"" <<<"$($M alias $R --json)"'
ok "人起的记成 human" 'grep -q "\"alias\":\"公司电脑\",\"by\":\"human\"" <<<"$($M alias $R --json)"'
ok "列表给人看: 名字 + 外号 + 谁加的" 'grep -E "^  x .*公司电脑\(人加的 [0-9-]+\).*办公室\(AI加的" <<<"$($M alias $R)" >/dev/null'
o=$($M alias $R x 公司电脑 2>&1)
ok "重复起不报错, 说没变" 'grep -q "外号没变" <<<"$o"'

echo "== 2 填机器名的地方都认"
ok "wait(CHECK)" '$M wait $R 公司电脑 online --timeout 3'
ok "ping" 'grep -q "\"links\"" <<<"$($M ping $R 公司电脑 --json)"'
o=$($M forward $R ip 公司电脑 2>&1)
ok "forward ip 只列那一台" 'grep -q "^  x " <<<"$o" && ! grep -q "^  r " <<<"$o"'
o=$($M forward $R 18080 公司电脑 8080 2>&1)
ok "forward 用外号开, conf 里记的是名字" 'grep -q "^forward @:18080 x " $R/conf'
o=$($M forward $R del 公司电脑 2>&1)
ok "forward del 外号" 'grep -q "已收回" <<<"$o" && ! grep -q "^forward " $R/conf'
o=$($M connect $R 公司电脑 1 2>&1 </dev/null)
ok "动手前说清是哪台(公司电脑 = x)" 'grep -q "(公司电脑 = x)" <<<"$o"'
ok "exec 目标认外号" 'grep -qx "x r" <<<"$($M ctl $R "TARGETS 公司电脑,日本机")"'
ok "inventory --json 带外号" 'grep -q "\"aliases\":\[\"公司电脑\",\"盒子\",\"办公室\"\]" <<<"$($M inventory $R --json)"'
ok "inventory 文字版带外号" 'grep -E "^x .*外号 公司电脑、盒子、办公室" <<<"$($M inventory $R)" >/dev/null'
o=$($M ls $R); ok "ls 有外号一节" 'grep -A3 "^外号(只在本机)" <<<"$o" | grep -q "^  x .*公司电脑"'
ok "x 自己那边没有(只存本机)" '! grep -q "外号" <<<"$($M ls $T/x)"'

echo "== 3 挂在几台上不猜"
o=$($M alias $R y 盒子 2>&1)
ok "起重复外号时提醒" 'grep -q "注意: 盒子 也是 x 的外号" <<<"$o"'
o=$($M wait $R 盒子 online --timeout 1 2>&1)
ok "用它时报出是哪几台" 'grep -q "外号 盒子 挂在 x、y 上, 写机器名" <<<"$o"'
o=$($M ctl $R "TARGETS 盒子" 2>&1)
ok "exec 也不猜" 'grep -q "挂在 x、y" <<<"$o"'
o=$($M ping $R 没这个 2>&1)
ok "不认识: 名单里没有, 也不是外号" 'grep -q "名单里没有 没这个(也不是外号" <<<"$o"'

echo "== 4 不合法的外号"
ok "纯数字" '! $M alias $R x 8080 2>/dev/null'
ok "像 IP" '! $M alias $R x 10.0.0.1 2>/dev/null'
o=$($M alias $R x r 2>&1); ok "撞名单里的名字" 'grep -q "名单里一台机器的名字" <<<"$o"'
ok "带冒号" '! $M alias $R x a:b 2>/dev/null'
ok "保留字" '! $M alias $R x ls 2>/dev/null'
o=$($M alias $R 没这台 外号 2>&1); ok "机器不存在" 'grep -q "名单里没有 没这台" <<<"$o"'
$M alias $R x 好的 8080 2>/dev/null; ok "有一个不行就都不改" '! grep -q "好的" <<<"$($M alias $R)"'
o=$($M alias $R x a1 a2 a3 a4 a5 a6 2>&1); ok "一台最多 8 个" 'grep -q "最多 8 个" <<<"$o" && ! grep -q a1 <<<"$($M alias $R)"'
ok "错误进 stderr、退出码 1" '! $M alias $R x 8080 2>/dev/null >"$T/so" && [ ! -s "$T/so" ]'

echo "== 5 界面用的 set、删、重启还在"
o=$($M ctl $R "ALIAS set human x 甲 公司电脑" 2>&1)
ok "set: 整个换成这些" 'grep -q "x 的外号: 公司电脑、甲" <<<"$o" && ! grep -q "办公室" <<<"$($M alias $R)"'
ok "set 留下的保持原来是谁加的" 'grep -q "\"alias\":\"公司电脑\",\"by\":\"human\"" <<<"$($M alias $R --json)"'
o=$($M alias $R del 盒子 2>&1)
ok "del 外号: 挂着的都删(只剩 y 有, 删 1 个)" 'grep -q "删了 1 个" <<<"$o"'
o=$($M alias $R del x 甲 2>&1)
ok "del 机器 外号" 'grep -q "删了 1 个" <<<"$o" && ! grep -q "甲" <<<"$($M alias $R)"'
ok "del 不存在的报错" '! $M alias $R del 没有的 2>/dev/null'
ok "存在节点目录 aliases 文件, 不进 conf" 'grep -q " 公司电脑 human " $R/aliases && ! grep -q 公司电脑 $R/conf'
kill $RP; wait $RP 2>/dev/null
$M run "$T/r" & RP=$!
wait_for 10 $M alias $R
ok "重启后外号还在、还认" 'wait_for 10 $M wait $R 公司电脑 online --timeout 3'
ok "日志里记了改外号" 'grep -q "外号: x 现在叫" $T/r.log'

echo "== 结果: 通过 $pass, 失败 $fail"
[ $fail = 0 ]
