#!/usr/bin/env bash
# 终端界面验收(design-v3 §0 第 20 条): 临时网络(可达节点 r + 管理员 adm + 新机器 x) + 临时 ssh-agent, 伪终端里按键
#   1 列表: r、adm 在, 主钥匙已解锁
#   2 x 报到 → 待批准里出现 → a + 回车(默认名) → 批准
#   3 s 签通行证给本机进 x → Enter 开 shell → 跑命令 → exit 回到列表
#   4 d + y 移出 x
#   5 上锁后只剩本机卡片 + 按钮(别的机器不显示)
#   6 界面里弹窗解锁: 错口令弹窗里报错、还是锁着; 对口令解锁回到全网列表
set -uo pipefail
cd "$(dirname "$0")"
./build.sh >/dev/null || exit 1
M=$PWD/mesh
T=$(mktemp -d); DP=
trap 'kill $DP ${SSH_AGENT_PID:-} 2>/dev/null; [ -n "${KEEP:-}" ] && echo "现场: $T" || rm -rf "$T"' EXIT
pass=0; fail=0
ok(){ echo "  ✔ $*"; pass=$((pass+1)); }
ng(){ echo "  ✘ $*"; fail=$((fail+1)); }
wait_for(){ local s=$1; shift; for _ in $(seq $((s*4))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done; return 1; }
base=${PORT_BASE:-$((20000 + RANDOM % 20000))}; PR=$base
eval "$(ssh-agent -s)" >/dev/null
PH="umbra quill tundra jasper mosaic ripple falcon ember cobalt meadow lantern pivot"   # 主钥匙由测试口令推出(弹窗解锁要用)
CUSTHUB_PASSPHRASE="$PH" $M masterpub >"$T/master.pub" || { echo "推不出测试主钥匙"; exit 1; }
for n in r adm x; do mkdir -p "$T/$n"; $M keygen "$T/$n" >"$T/$n.pub"; done
i=0; for n in r adm x; do i=$((i+1))
  printf 'master %s\nctl 127.0.0.1:%s\nlog %s/%s.log\nupnp off\nhello host-%s mac-test 0.0.0\n' "$(cut -d' ' -f1,2 "$T/master.pub")" $((base+10+i)) "$T" "$n" "$n" >"$T/$n/conf"
  [ $n = r ] || echo "relay off" >>"$T/$n/conf"
done
{ echo "custhub-mesh-trust 1"; echo "relay r $(cat "$T/r.pub") 127.0.0.1:$PR"; echo "node adm $(cat "$T/adm.pub")"; echo "--end--"; } >"$T/d1"
CUSTHUB_PASSPHRASE="$PH" $M key --dir "$T/adm" unlock 1 >/dev/null 2>&1 || { echo "测试主钥匙放不进 ssh-agent"; exit 1; }
ssh-keygen -q -Y sign -f "$T/master.pub" -n custhub-mesh-trust "$T/d1" 2>/dev/null; cat "$T/d1" "$T/d1.sig" >"$T/t1"
for n in r adm x; do cp "$T/t1" "$T/$n/trust"; done
printf 'listen 127.0.0.1:%s\n' $PR >>"$T/r/conf"
for n in r adm x; do CUSTHUB_MESH_PENDING_S=2 $M run "$T/$n" >/dev/null 2>&1 & DP="$DP $!"; done
wait_for 20 sh -c "$M ls $T/adm | grep -qE '^  r .* 通$'"
wait_for 20 grep -qF "$(cat "$T/x.pub")" "$T/r/pending"

cat >"$T/drive.py" <<'PY'
import os, pty, sys, time, select, re, struct, fcntl, termios, json
argv = sys.argv[1:]
pid, fd = pty.fork()
if pid == 0: os.execv(argv[0], argv)
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack('HHHH', 30, 120, 0, 0))
buf = b''
def pump(t):
    global buf
    end = time.time() + t
    while time.time() < end:
        r,_,_ = select.select([fd],[],[],0.05)
        if r:
            try: buf += os.read(fd, 65536)
            except OSError: return
def screen():
    s = buf.decode('utf-8','replace'); i = s.rfind('\x1b[H\x1b[2J'); s = s[i:] if i >= 0 else s
    s = re.sub(r'\x1b\[[0-9;?]*[A-Za-z]', '', s); s = re.sub(r'\x1b\][^\x07]*\x07', '', s)
    return s.replace('\r', '')
def until(pat, t=20):
    end = time.time() + t
    while time.time() < end:
        pump(0.3)
        if re.search(pat, screen()): return True
    return False
out = {}
pump(3)
out['list'] = screen()
# 选中待批准(在最后): 一直按 j
until(r'待批准', 15)
for _ in range(6): os.write(fd, b'j'); pump(0.2)
out['pend'] = screen()
os.write(fd, b'a'); pump(1); os.write(fd, b'\r')
out['approved'] = until(r'已批准 A-1', 20); out['after_approve'] = screen()
until(r'A-1 .*在线', 20)
# 选中 host-x: 回到顶再往下找
for _ in range(6): os.write(fd, b'k'); pump(0.1)
for _ in range(6):
    if re.search(r'> A-1', screen()): break
    os.write(fd, b'j'); pump(0.3)
os.write(fd, b's'); pump(0.5); os.write(fd, b'\r'); pump(0.3); os.write(fd, b'\r'); pump(0.3); os.write(fd, b'\r')
out['signed'] = until(r'通行证签好了', 15); out['after_sign'] = screen()
os.write(fd, b'\r'); pump(3)
os.write(fd, b'echo tui-$((40+2))\r'); pump(2)
s = buf.decode('utf-8','replace'); out['shell'] = 'tui-42' in s
os.write(fd, b'exit\r')
out['back'] = until(r'shell 结束了', 15)
# 外号: e 改选中的 A-1, 列表和详情里显示; f 看转发
os.write(fd, b'e'); pump(0.5); os.write(fd, '测试机 盒子'.encode()); pump(0.3); os.write(fd, b'\r')
out['aliased'] = until(r'A-1 的外号: 测试机、盒子', 10); pump(2.5); out['after_alias'] = screen()
os.write(fd, b'f'); out['fwd'] = until(r'各台机器的地址', 10); out['fwd_s'] = screen()
os.write(fd, b' '); pump(1)
os.write(fd, b'd'); pump(0.5); os.write(fd, b'y\r')
out['removed'] = until(r'移出', 15); out['after_remove'] = screen()
pump(3); out['after_remove2'] = screen()
os.write(fd, b'l'); out['locked'] = until(r'主钥匙: 未解锁', 10); pump(1); out['after_lock'] = screen()
# 6 弹窗解锁: 先错口令, 再对口令
os.write(fd, b'\r')                                       # 锁定页默认选中 [解锁主钥匙]
out['modal'] = until(r'口令', 5); out['modal_s'] = screen()
os.write(fd, b'wrong words here alpha beta gamma delta epsilon zeta'); pump(0.3)
out['dots'] = '•' * 10 in buf.decode('utf-8','replace')[-4000:] and 'alpha' not in buf.decode('utf-8','replace')[-4000:]
os.write(fd, b'\r'); out['wrong'] = until(r'不一样', 30); out['wrong_s'] = screen()
os.write(fd, os.environ['PH'].encode()); pump(0.3); os.write(fd, b'\r')
out['unlocked'] = until(r'主钥匙: 已解锁', 30); pump(2); out['after_unlock'] = screen()
os.write(fd, b'q'); pump(1)
print(json.dumps(out, ensure_ascii=False))
PY
R=$(PH="$PH" python3 "$T/drive.py" "$M" tui "$T/adm"); [ -n "${DEBUG:-}" ] && echo "$R" >"$T/r.json"
j(){ python3 -c 'import json,sys; v=json.loads(sys.argv[1])[sys.argv[2]]; print(v if isinstance(v,str) else ("1" if v else ""))' "$R" "$1"; }

echo "== 1 列表"
s=$(j list); echo "$s" | grep -q "主钥匙: 已解锁" && echo "$s" | grep -qE "^[ >] r +在线" && echo "$s" | grep -q "adm .*本机" && ok "列表: r 在线、adm 本机、主钥匙已解锁" || ng "列表: $s"
echo "== 2 批准"
s=$(j pend); echo "$s" | grep -q "> .*host-x" && ok "待批准里有 host-x(带接入码、机器名)" || ng "待批准: $s"
[ -n "$(j approved)" ] && ok "a + 回车: 自动编号 A-1 批准(机器名 host-x 记进备注)" || ng "批准: $(j after_approve)"
echo "== 3 签证 + shell"
[ -n "$(j signed)" ] && ok "s + 三次回车: 给本机签进 A-1 的通行证(默认 sh、2 小时)" || ng "签证: $(j after_sign)"
[ -n "$(j shell)" ] && ok "Enter 开 shell, 命令在 A-1 上跑了" || ng "shell 没跑"
[ -n "$(j back)" ] && ok "exit 回到列表" || ng "没回到列表"
s=$(j after_sign); echo "$s" | grep -qE "A-1 +在线 +[^ -][^ ]* +(macOS|Debian|Ubuntu|Linux|Alpine)" && ok "列表里有机器名、系统、机型(对方自己报的)" || ng "机器名列: $s"
echo "== 3b 外号、地址、转发"
[ -n "$(j aliased)" ] && ok "e: 起外号(界面里输, 空格分开)" || ng "外号: $(j after_alias)"
s=$(j after_alias); echo "$s" | grep -qE "^> A-1 +测试机、盒子 +在线" && ok "列表里名字后面跟着外号" || ng "列表外号: $s"
echo "$s" | grep -qE "外号 测试机、盒子  地址 127\.[0-9]+\.[0-9]+\.1  fd[0-9a-f:]+::1" && ok "详情: 外号 + 它的双栈转发地址" || ng "详情: $s"
grep -q "测试机 human " "$T/adm/aliases" 2>/dev/null && ok "界面起的记成人加的, 和命令行同一份" || ng "aliases 文件: $(cat "$T/adm/aliases" 2>&1)"
s=$(j fwd_s); [ -n "$(j fwd)" ] && echo "$s" | grep -q "本机没有转发" && echo "$s" | grep -qE "^  A-1 +127\." && ok "f: 本机转发 / 开放 / 各台地址" || ng "f: $s"
echo "== 4 移出"
[ -n "$(j removed)" ] && ! echo "$(j after_remove2)" | grep -q "A-1  " && ok "d + y: 移出 A-1" || ng "移出: $(j after_remove2)"
echo "== 5 上锁"
s=$(j after_lock); [ -n "$(j locked)" ] && echo "$s" | grep -q "\[ 解锁主钥匙 \]" && echo "$s" | grep -q "接入码 " && ! echo "$s" | grep -q "a 批准" && ok "l 上锁: 只剩本机卡片 + [解锁主钥匙] 按钮" || ng "上锁: $s"
echo "$s" | grep -qE "^[ >] r +|host-r|127\.0\.0\.1:$PR" && ng "锁着还看得到别的机器: $s" || ok "锁着看不到别的机器(r 的名字、地址都不在屏上)"
echo "== 6 弹窗解锁"
[ -n "$(j modal)" ] && echo "$(j modal_s)" | grep -q "时长" && ok "Enter 打开解锁弹窗(口令 / 时长 / 按钮)" || ng "弹窗: $(j modal_s)"
[ -n "$(j dots)" ] && ok "口令只显示圆点, 不回显原文" || ng "口令回显了"
[ -n "$(j wrong)" ] && ok "错口令: 弹窗里报\"主公钥不一样\", 留在弹窗" || ng "错口令: $(j wrong_s)"
s=$(j after_unlock); [ -n "$(j unlocked)" ] && echo "$s" | grep -qE "^[ >] r +在线" && echo "$s" | grep -q "a 批准" && ok "对口令: 解锁, 回到全网列表 + 管理功能" || ng "解锁: $s"
ssh-add -D >/dev/null 2>&1

echo "== 结果: 通过 $pass, 失败 $fail"
[ $fail = 0 ]
