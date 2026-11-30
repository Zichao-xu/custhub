#!/usr/bin/env bash
# 传文件(本机多进程): custhub send / pull; 放进目录、中文和空格路径、断了续传、同一次调用里断了自动重连、内容核对、权限
set -uo pipefail
cd "$(dirname "$0")"
./build.sh >/dev/null || exit 1
M=$PWD/mesh
T=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; wait 2>/dev/null; [ -n "${KEEP:-}" ] && echo "现场: $T" || rm -rf "$T"' EXIT
pass=0; fail=0
ok(){ if eval "$2"; then pass=$((pass+1)); echo "  ✔ $1"; else fail=$((fail+1)); echo "  ✘ $1"; fi; }
wait_for(){ local s=$1; shift; for _ in $(seq $((s*4))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done; return 1; }
base=${PORT_BASE:-$((20000 + RANDOM % 20000))}; PR=$base PX=$((base+1))
export CUSTHUB_MESH_OBS_S=3600 CUSTHUB_IP6=
sum(){ sha256sum "$1" | cut -c1-64; }

ssh-keygen -q -t ed25519 -N '' -C master -f "$T/master"
for n in r x; do mkdir -p "$T/$n"; $M keygen "$T/$n" >"$T/$n.pub"; done
{ echo "custhub-mesh-trust 1"; echo "node r $(cat "$T/r.pub") 127.0.0.1:$PR"; echo "node x $(cat "$T/x.pub")"; echo "--end--"; } >"$T/d"
ssh-keygen -q -Y sign -f "$T/master" -n custhub-mesh-trust "$T/d"; cat "$T/d" "$T/d.sig" >"$T/t1"
i=0; for n in r x; do i=$((i+1))
  printf 'master %s\nctl 127.0.0.1:%s\nlog %s\nupnp off\n' "$(cat "$T/master.pub")" $((base+20+i)) "$T/$n.log" >"$T/$n/conf"
  cp "$T/t1" "$T/$n/trust"
done
echo "listen 127.0.0.1:$PR" >>"$T/r/conf"; echo "listen 127.0.0.1:$PX" >>"$T/x/conf"
. ./testlib.sh
mkpass "$T/master" "$T/x/pass" "$(cat "$T/x.pub")" all "file"
$M run "$T/r" & rp=$!
$M run "$T/x" &
wait_for 15 sh -c "$M ls $T/x | sed -n '/^链路/,/^位置/p' | grep -q '^  r '"
mkdir -p "$T/far" "$T/near"

echo "== 1 发送 / 拉取"
head -c 5000000 /dev/urandom >"$T/a.bin"
$M send "$T/x" "$T/a.bin" r "$T/far/" >/dev/null 2>&1
ok "send 到对方目录(以 / 结尾): 同名放进去, 内容一样" '[ "$(sum "$T/far/a.bin")" = "$(sum "$T/a.bin")" ]'
$M send "$T/x" "$T/a.bin" r "$T/far/b.bin" >/dev/null 2>&1
ok "send 到对方指定文件名" '[ "$(sum "$T/far/b.bin")" = "$(sum "$T/a.bin")" ]'
$M pull "$T/x" "$T/near" r "$T/far/b.bin" >/dev/null 2>&1
ok "pull 到本机目录: 同名放进去, 内容一样" '[ "$(sum "$T/near/b.bin")" = "$(sum "$T/a.bin")" ]'
o=$($M send "$T/x" "$T/a.bin" r "$T/没有这个目录/" 2>&1)
ok "对方目录不存在: 说清楚原因" 'echo "$o" | grep -q "对方写不了这个路径(目录不存在或没权限)"'
o=$($M pull "$T/x" "$T/near" r "$T/far/nope.bin" 2>&1)
ok "对方没有这个文件: 说清楚原因" 'echo "$o" | grep -q "对方没有这个文件"'

echo "== 2 中文、空格路径"
cp "$T/a.bin" "$T/测试 文件.bin"; mkdir -p "$T/far/收 件"
$M send "$T/x" "$T/测试 文件.bin" r "$T/far/收 件/" >/dev/null 2>&1
ok "中文和空格的文件名、目录名都行" '[ "$(sum "$T/far/收 件/测试 文件.bin")" = "$(sum "$T/a.bin")" ]'

echo "== 3 断了续传"
head -c 60000000 /dev/urandom >"$T/big.bin"
CUSTHUB_SEND_DELAY_MS=20 $M send "$T/x" "$T/big.bin" r "$T/far/" >/dev/null 2>&1 & sp=$!
wait_for 20 sh -c "[ \$(stat -c %s $T/far/big.bin.*.custhub-part 2>/dev/null || echo 0) -gt 3000000 ]"
kill -9 $sp 2>/dev/null; wait $sp 2>/dev/null; sleep 1
part=$(ls "$T"/far/big.bin.*.custhub-part 2>/dev/null | head -1); psz=$(stat -c %s "$part" 2>/dev/null || echo 0)
ok "断在半截: 对方留着没收完的部分(${psz} 字节), 目标文件还不存在" '[ -n "$part" ] && [ "$psz" -gt 0 ] && [ "$psz" -lt 60000000 ] && [ ! -e "$T/far/big.bin" ]'
o=$($M send "$T/x" "$T/big.bin" r "$T/far/" 2>&1)
ok "再执行同一条命令: 接着续传, 收完内容一样, 临时文件清掉" 'echo "$o" | grep -q "接着上次的" && [ "$(sum "$T/far/big.bin")" = "$(sum "$T/big.bin")" ] && ! ls "$T"/far/big.bin.*.custhub-part >/dev/null 2>&1'

echo "== 4 断了自动重连(同一次调用里传完)"
restart_r(){ kill $rp 2>/dev/null; wait $rp 2>/dev/null; env "$@" $M run "$T/r" & rp=$!; wait_for 15 sh -c "$M ls $T/x | sed -n '/^链路/,/^位置/p' | grep -q '^  r '"; }
cuts(){ grep -c "链路断开 x: 测试: 掐断链路" "$T/r.log"; }
head -c 40000000 /dev/urandom >"$T/c4.bin"
restart_r CUSTHUB_TEST_CUT_BYTES=6000000 CUSTHUB_TEST_CUTS=3
c0=$(cuts)
o=$(CUSTHUB_SEND_DELAY_MS=5 $M send --json "$T/x" "$T/c4.bin" r "$T/far/" 2>/dev/null)
ok "send 中途链路被掐断 $(( $(cuts) - c0 )) 次: 一次调用就传完, 内容一样, 不留半截" '[ $(( $(cuts) - c0 )) -ge 2 ] && echo "$o" | grep -q "\"ok\":true" && [ "$(sum "$T/far/c4.bin")" = "$(sum "$T/c4.bin")" ] && ! ls "$T"/far/c4.bin.*.custhub-part >/dev/null 2>&1'
ok "--json 报重连次数和每次接着传的位置(都在 0 和文件大小之间)" 'echo "$o" | python3 -c "import json,sys; j=json.loads(sys.stdin.read()); r=j[\"resumes\"]; sys.exit(0 if j[\"reconnects\"]>=2 and j[\"resumed_from\"]==0 and len(r)>=2 and all(0<x<40000000 for x in r) else 1)"'
ok "对方每次重连都是按落盘大小续传, 没有两边一起写(没有内容对不上)" '[ $(grep -c "收 .*c4.bin(40000000 字节, 续传)" "$T/r.log") -ge 2 ] && ! grep -q "对不上" "$T/r.log"'
cp "$T/c4.bin" "$T/far/c5.bin"
restart_r CUSTHUB_TEST_CUT_BYTES=6000000 CUSTHUB_TEST_CUTS=3
c0=$(cuts)
o=$(CUSTHUB_PULL_DELAY_MS=5 $M pull --json "$T/x" "$T/near/" r "$T/far/c5.bin" 2>/dev/null)
ok "pull 中途链路被掐断 $(( $(cuts) - c0 )) 次: 一次调用就拉完, 内容一样, 不留半截" '[ $(( $(cuts) - c0 )) -ge 2 ] && echo "$o" | grep -q "\"ok\":true" && echo "$o" | grep -qE "\"reconnects\":[2-9]" && [ "$(sum "$T/near/c5.bin")" = "$(sum "$T/c4.bin")" ] && ! ls "$T"/near/c5.bin.*.custhub-part >/dev/null 2>&1'
restart_r CUSTHUB_TEST_CUT_BYTES=6000000 CUSTHUB_TEST_CUTS=2
o=$(CUSTHUB_SEND_DELAY_MS=5 $M send "$T/x" "$T/c4.bin" r "$T/far/c6.bin" 2>&1)
ok "人看的输出: 说了断了在重连、最后说清楚中途断了几次" 'echo "$o" | grep -q "次重连" && echo "$o" | grep -q "都自动接上了" && [ "$(sum "$T/far/c6.bin")" = "$(sum "$T/c4.bin")" ]'

echo "== 5 一直连不上就放弃(有上限), 提示再执行一次"
restart_r
CUSTHUB_FILE_RETRIES=2 CUSTHUB_SEND_DELAY_MS=20 $M send "$T/x" "$T/c4.bin" r "$T/far/c7.bin" >"$T/o5" 2>&1 & sp=$!
wait_for 20 sh -c "[ \$(stat -c %s $T/far/c7.bin.*.custhub-part 2>/dev/null || echo 0) -gt 3000000 ]"
kill $rp 2>/dev/null; wait $rp 2>/dev/null; t5=$(date +%s)
wait $sp; rc5=$?; t5=$(( $(date +%s) - t5 ))
ok "对方没了: 重连 2 次后退出(${t5} 秒, 失败码), 提示再执行一次会接着传" '[ $rc5 -ne 0 ] && [ $t5 -le 30 ] && grep -q "自动重连了 2 次还是不通; 再执行一次同样的命令会接着传" "$T/o5"'
restart_r
o=$($M send "$T/x" "$T/c4.bin" r "$T/far/c7.bin" 2>&1)
ok "对方回来后再执行一次: 接着续传, 内容一样" 'echo "$o" | grep -q "接着上次的" && [ "$(sum "$T/far/c7.bin")" = "$(sum "$T/c4.bin")" ]'

echo "== 6 旧版本对端(没报 fresume): send 和以前一样不自动重连"
restart_r CUSTHUB_TEST_NOFEAT=fresume CUSTHUB_TEST_CUT_BYTES=6000000 CUSTHUB_TEST_CUTS=1
wait_for 15 sh -c "$M ctl $T/x 'FEAT r fresume' | grep -qx no"
o=$(CUSTHUB_SEND_DELAY_MS=5 $M send --json "$T/x" "$T/c4.bin" r "$T/far/c8.bin" 2>/dev/null)
ok "断了直接退出, 提示再执行一次, reconnects=0" 'echo "$o" | grep -q "\"ok\":false" && echo "$o" | grep -q "\"reconnects\":0" && echo "$o" | grep -q "再执行一次"'
restart_r CUSTHUB_TEST_NOFEAT=fresume
o=$($M send "$T/x" "$T/c4.bin" r "$T/far/c8.bin" 2>&1)
ok "再执行一次: 照旧续传完" 'echo "$o" | grep -q "接着上次的" && [ "$(sum "$T/far/c8.bin")" = "$(sum "$T/c4.bin")" ]'
restart_r

echo "== 7 权限"
mv "$T/x/pass" "$T/x/pass.off"
o=$($M send "$T/x" "$T/a.bin" r "$T/far/c.bin" 2>&1); mv "$T/x/pass.off" "$T/x/pass"
ok "没有 file / sh 通行证的被拒, 对方不留文件" '[ ! -e "$T/far/c.bin" ] && echo "$o" | grep -qE "拒绝|通行证"'

echo "== 8 限定目录(通行证 dir 行)"
mkdir -p "$T/box/sub" "$T/outside"; ln -s "$T/outside" "$T/box/link"; echo secret >"$T/outside/o.txt"
mv "$T/x/pass" "$T/x/pass.full"
mkpass "$T/master" "$T/x/pass" "$(cat "$T/x.pub")" all "file" -60 3600 "dir $T/box"
$M send "$T/x" "$T/a.bin" r "sub/" >/dev/null 2>&1
ok "相对路径按限定目录算: sub/ → box/sub/a.bin" '[ "$(sum "$T/box/sub/a.bin")" = "$(sum "$T/a.bin")" ]'
$M send "$T/x" "$T/a.bin" r "$T/box/abs.bin" >/dev/null 2>&1
ok "限定目录里的绝对路径也行" '[ -e "$T/box/abs.bin" ]'
o=$($M send "$T/x" "$T/a.bin" r "$T/far/out.bin" 2>&1)
ok "目录外的绝对路径被拒, 不留文件" '[ ! -e "$T/far/out.bin" ] && echo "$o" | grep -q "限定的目录"'
o=$($M send "$T/x" "$T/a.bin" r "../far/up.bin" 2>&1)
ok "../ 往上逃被拒" '[ ! -e "$T/far/up.bin" ] && echo "$o" | grep -q "限定的目录"'
o=$($M send "$T/x" "$T/a.bin" r "link/in.bin" 2>&1)
ok "经符号链接逃出去被拒" '[ ! -e "$T/outside/in.bin" ] && echo "$o" | grep -q "限定的目录"'
$M pull "$T/x" "$T/near/p8.bin" r "sub/a.bin" >/dev/null 2>&1
ok "pull 限定目录里的文件" '[ "$(sum "$T/near/p8.bin")" = "$(sum "$T/a.bin")" ]'
o=$($M pull "$T/x" "$T/near/" r "link/o.txt" 2>&1)
ok "pull 经符号链接读目录外被拒" '[ ! -e "$T/near/o.txt" ] && echo "$o" | grep -q "限定的目录"'
o=$($M pull "$T/x" "$T/near/" r "$T/far/b.bin" 2>&1)
ok "pull 目录外的绝对路径被拒" 'echo "$o" | grep -q "限定的目录"'

echo "== 9 投递箱(svc drop)"
mkpass "$T/master" "$T/x/pass" "$(cat "$T/x.pub")" all "drop" -60 3600 "dir $T/box"
$M send "$T/x" "$T/a.bin" r "./" >/dev/null 2>&1
ok "投进去: box/a.bin" '[ "$(sum "$T/box/a.bin")" = "$(sum "$T/a.bin")" ]'
echo changed >"$T/a2.txt"; cp "$T/a2.txt" "$T/abs-new.txt"
o=$($M send "$T/x" "$T/a2.txt" r "abs.bin" 2>&1)
ok "同名不覆盖" '[ "$(sum "$T/box/abs.bin")" = "$(sum "$T/a.bin")" ] && echo "$o" | grep -q "不覆盖"'
o=$($M pull "$T/x" "$T/near/" r "a.bin" 2>&1)
ok "不能取" 'echo "$o" | grep -q "只能往对方投"'
o=$($M send "$T/x" "$T/a2.txt" r "$T/far/d.txt" 2>&1)
ok "投递箱也限目录" '[ ! -e "$T/far/d.txt" ] && echo "$o" | grep -q "限定的目录"'
mv "$T/x/pass.full" "$T/x/pass"

echo "== 10 访问日志、日志轮转"
ok "r 的日志里有 访问 开始 / 结束(带秒数、字节) / 拒绝" 'grep -q "访问 开始: x 凭通行证开本机 file" "$T/r.log" && grep -qE "访问 结束: x 开 file, [0-9]+ 秒, 收 [0-9]+ 字节 / 发 [0-9]+ 字节" "$T/r.log" && grep -q "访问 拒绝: x 开 file" "$T/r.log"'
restart_r CUSTHUB_TEST_LOGMAX=20000
for k in 1 2 3 4 5 6 7 8; do $M send "$T/x" "$T/a2.txt" r "$T/far/rot$k.txt" >/dev/null 2>&1; done
ok "守护不重启也按大小换文件: 有 .1, 当前的不超上限多少" '[ -s "$T/r.log.1" ] && [ $(stat -c %s "$T/r.log") -lt 22000 ]'
restart_r

echo "== 结果: 通过 $pass, 失败 $fail"
[ $fail -eq 0 ] || { KEEP=1; tail -n 15 "$T"/*.log; }
[ $fail -eq 0 ]
