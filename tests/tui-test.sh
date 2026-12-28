#!/usr/bin/env bash
# Terminal UI acceptance test (design-v3 §0 item 20): temporary network (reachable node r + admin adm + new machine x) + temporary ssh-agent, keystrokes in a pseudo-terminal
#   1 List: r and adm present, master key unlocked
#   2 x checks in → appears under Waiting for approval → a + Enter (default name) → approved
#   3 s signs a pass for this machine to access x → Enter opens a shell → run a command → exit returns to the list
#   4 d + y removes x
#   5 Once locked, only this machine's card + buttons remain (other machines hidden)
#   6 Unlock dialog: wrong passphrase shows an error and stays locked; correct passphrase unlocks and restores the full network list
set -u                                                  # no pipefail: "x | grep -q" would fail at random when grep leaves first
cd "$(dirname "$0")/.."
./build.sh >/dev/null || exit 1
M=$PWD/mesh
T=$(mktemp -d); DP=
trap 'kill $DP ${SSH_AGENT_PID:-} 2>/dev/null; [ -n "${KEEP:-}" ] && echo "Test directory: $T" || rm -rf "$T"' EXIT
pass=0; fail=0
ok(){ echo "  ✔ $*"; pass=$((pass+1)); }
ng(){ echo "  ✘ $*"; fail=$((fail+1)); }
wait_for(){ local s=$1; shift; for _ in $(seq $((s*4))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done; return 1; }
lang_test() (
  export HOME="$T" LC_ALL=C CUSTHUB_LANG=
  for lang in en zh es pt fr ru ja; do
    "$M" lang "$lang" >/dev/null || exit 1
    [ "$("$M" lang --json)" = "{\"language\":\"$lang\",\"effective\":\"$lang\"}" ] || exit 1
    "$M" help | grep -q 'custhub lang' || exit 1
  done
  if "$M" lang bad >/dev/null 2>&1; then exit 1; fi
  [ "$(CUSTHUB_LANG=fr "$M" lang --json)" = '{"language":"ja","effective":"fr"}' ] || exit 1
  "$M" lang auto >/dev/null || exit 1
  [ "$(LC_ALL=zh_CN.UTF-8 "$M" lang --json)" = '{"language":"auto","effective":"zh"}' ]
)
lang_test && ok "language persistence, override and reset" || ng "language preferences"
base=${PORT_BASE:-$((20000 + RANDOM % 20000))}; PR=$base
eval "$(ssh-agent -s)" >/dev/null
PH="umbra quill tundra jasper mosaic ripple falcon ember cobalt meadow lantern pivot"   # Master key derived from the test passphrase (needed for the unlock dialog)
CUSTHUB_PASSPHRASE="$PH" $M masterpub >"$T/master.pub" || { echo "Cannot derive test master key"; exit 1; }
for n in r adm x; do mkdir -p "$T/$n"; $M keygen "$T/$n" >"$T/$n.pub"; done
i=0; for n in r adm x; do i=$((i+1))
  printf 'master %s\nctl 127.0.0.1:%s\nlog %s/%s.log\nupnp off\nhello host-%s mac-test 0.0.0\n' "$(cut -d' ' -f1,2 "$T/master.pub")" $((base+10+i)) "$T" "$n" "$n" >"$T/$n/conf"
  [ $n = r ] || echo "relay off" >>"$T/$n/conf"
done
{ echo "custhub-mesh-trust 1"; echo "relay r $(cat "$T/r.pub") 127.0.0.1:$PR"; echo "node adm $(cat "$T/adm.pub")"; echo "--end--"; } >"$T/d1"
CUSTHUB_PASSPHRASE="$PH" $M key --dir "$T/adm" unlock 1 >/dev/null 2>&1 || { echo "Cannot load test master key into ssh-agent"; exit 1; }
ssh-keygen -q -Y sign -f "$T/master.pub" -n custhub-mesh-trust "$T/d1" 2>/dev/null; cat "$T/d1" "$T/d1.sig" >"$T/t1"
for n in r adm x; do cp "$T/t1" "$T/$n/trust"; done
printf 'listen 127.0.0.1:%s\n' $PR >>"$T/r/conf"
for n in r adm x; do CUSTHUB_MESH_PENDING_S=2 $M run "$T/$n" >/dev/null 2>&1 & DP="$DP $!"; done
wait_for 20 sh -c "$M ls $T/adm | grep -qE '^  r .* ok$'"
wait_for 20 grep -qF "$(cat "$T/x.pub")" "$T/r/pending"

cat >"$T/drive.py" <<'PY'
import os, pty, sys, time, select, re, struct, fcntl, termios, json
argv = sys.argv[1:]
pid, fd = pty.fork()
if pid == 0: os.execve(argv[0], argv, dict(os.environ, TERM='xterm-256color'))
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
    s = re.sub(r'\x1b\[\d+;1H', '\n', s)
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
def seed_hint(text):
    # Check the raw PTY stream as screen() strips clipboard escape sequences.
    begin = len(buf)
    os.write(fd, b'n')
    shown = until(re.escape(text), 3)
    copied = b'\x1b]52;' in buf[begin:]
    if copied:  # Leave the download pager on older builds.
        os.write(fd, b' '); pump(0.3)
    return shown and not copied
out['seed_en'] = seed_hint('Use custhub join --seed custhub3.seed with a trusted file')
def language(unlocked=False):
    os.write(fd, b'g')
    if not until('System default', 3): return False
    os.write(fd, b'j'); pump(0.2); os.write(fd, b'\x1b')
    if not until('g Language', 3): return False
    os.write(fd, b'g')
    if not until('> System default', 3): return False
    for key in (b'j', b'j', b'\r'):
        os.write(fd, key); pump(0.2)
    changed = until('g \u8bed\u8a00', 3)
    if unlocked:
        out['seed_zh'] = seed_hint('请使用可信的入网文件运行 custhub join --seed custhub3.seed')
    os.write(fd, b'g'); pump(0.3)
    for key in (b'k', b'k', b'\r'):
        os.write(fd, key); pump(0.2)
    return changed and until('g Language', 3)
out['lang_open'] = language(unlocked=True)
# Select Waiting for approval (last): keep pressing j
until(r'Waiting for approval', 15)
for _ in range(6): os.write(fd, b'j'); pump(0.2)
out['pend'] = screen()
os.write(fd, b'a'); pump(1); os.write(fd, b'\r')
out['approved'] = until(r'Approved A-1', 20); out['after_approve'] = screen()
until(r'A-1 .*Online', 20)
# Select host-x: return to the top and search downward
for _ in range(6): os.write(fd, b'k'); pump(0.1)
for _ in range(6):
    if re.search(r'> A-1', screen()): break
    os.write(fd, b'j'); pump(0.3)
os.write(fd, b's'); pump(0.5); os.write(fd, b'\r'); pump(0.3); os.write(fd, b'\r'); pump(0.3); os.write(fd, b'\r')
out['signed'] = until(r'Pass signed', 15); out['after_sign'] = screen()
os.write(fd, b'\r'); pump(3)
os.write(fd, b'echo tui-$((40+2))\r'); pump(2)
s = buf.decode('utf-8','replace'); out['shell'] = 'tui-42' in s
os.write(fd, b'exit\r')
out['back'] = until(r'shell on A-1 ended', 15)
# Aliases: e edits the selected A-1, shown in the list and details; f shows forwards
os.write(fd, b'e'); pump(0.5); os.write(fd, '测试机 盒子'.encode()); pump(0.3); os.write(fd, b'\r')
out['aliased'] = until(r'A-1 aliases: 测试机, 盒子', 10); pump(2.5); out['after_alias'] = screen()
import unicodedata
def column(row, token):
    return sum(2 if unicodedata.east_asian_width(c) in 'WF' else 1 for c in row[:row.index(token)])
def footer_positions():
    raw = buf.rsplit(b'\x1b[H\x1b[2J', 1)[-1]
    return [int(n) for n in re.findall(rb'\x1b\[(\d+);1H', raw)]
def detail_grid():
    before = screen()
    closed_at = footer_positions()
    if 'Tab Details' not in before or 'Join code' in before: return False
    os.write(fd, b'\t')
    if not until('Tab Collapse', 4): return False
    expanded = screen()
    open_at = footer_positions()
    os.write(fd, b'\t')
    if not until('Tab Details', 4): return False
    if 'Join code' in screen() or '> A-1' not in screen(): return False
    # At 30 rows, Tab adds three lines above the fixed feedback and shortcut rows.
    out['anchored'] = closed_at == footer_positions() == [23, 27, 28] and open_at == [20, 27, 28]
    panel = expanded.split('─'*120)
    if len(panel) < 4: return False
    rows = [l for section in panel[1:3] for l in section.splitlines() if l.strip()]
    if len(rows) < 5: return False
    try:
        return (column(rows[0], '测试机') == column(rows[2], '127.') and
                column(rows[0], 'Tab') == column(rows[1], rows[1].split()[-1]) and
                column(rows[1], 'Model') == column(rows[2], 'Fwd IPv6') ==
                column(rows[3], 'Public key') == column(rows[4], 'Punch UDP') and
                column(rows[1], 'Platform') == column(rows[2], 'Capability') == column(rows[3], 'Role') and
                'Join code' in rows[3] and 'Punch TCP' in rows[4])
    except ValueError: return False
out['grid'] = detail_grid()
def fits(width, height):
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack('HHHH', height, width, 0, 0))
    os.write(fd, b'r'); pump(0.7)
    frame = screen()
    out['frame'+str(width)] = frame
    if footer_positions() != [max(4, height - (7 if width >= 112 else 10)), height-3, height-2]: return False
    if width == 40:
        raw = buf.rsplit(b'\x1b[H\x1b[2J', 1)[-1]
        selected = next((line for line in raw.splitlines() if b'> A-1' in line), b'')
        shades = [int(x) for x in re.findall(rb'\x1b\[38;5;(\d+)m', selected.split(b'\x1b[39m')[0])]
        out['fade'] = len(shades) >= 2 and all(a > b for a,b in zip(shades,shades[1:])) and '\ufffd' not in frame
    return ('> A-1' in frame and 'Online' in frame and 'Connection' in frame and
            all(sum(2 if unicodedata.east_asian_width(c) in 'WF' else 1 for c in line) <= width
                for line in frame.splitlines()))
out['fit'] = all([fits(40,12), fits(80,24), fits(160,40), fits(120,30)])
os.write(fd, b'f'); out['fwd'] = until(r'Machine addresses', 10); out['fwd_s'] = screen()
os.write(fd, b' '); pump(1)
os.write(fd, b'd'); pump(0.5); os.write(fd, b'y\r')
out['removed'] = until(r'member list v2 -> v3', 15); out['after_remove'] = screen()
pump(3); out['after_remove2'] = screen()
os.write(fd, b'l'); out['locked'] = until(r'master key: locked', 10); pump(1); out['after_lock'] = screen()
out['lang_locked'] = language()
# 6 Unlock dialog: wrong passphrase first, then correct passphrase
os.write(fd, b'\r')                                       # Lock screen defaults to [Unlock master key]
out['modal'] = until(r'(?s)Phrase.*Time ', 10); out['modal_s'] = screen()
os.write(fd, b'wrong words here alpha beta gamma delta epsilon zeta'); pump(0.3)
out['dots'] = '•' * 10 in buf.decode('utf-8','replace')[-4000:] and 'alpha' not in buf.decode('utf-8','replace')[-4000:]
os.write(fd, b'\r'); out['wrong'] = until(r'different', 30); out['wrong_s'] = screen()
os.write(fd, os.environ['PH'].encode()); pump(0.3); os.write(fd, b'\r')
out['unlocked'] = until(r'master key: unlocked', 30); pump(2); out['after_unlock'] = screen()
os.write(fd, b'q'); pump(1)
print(json.dumps(out, ensure_ascii=False))
PY
R=$(HOME="$T" LC_ALL=C CUSTHUB_LANG= PH="$PH" python3 "$T/drive.py" "$M" tui "$T/adm"); [ -n "${DEBUG:-}" ] && echo "$R" >"$T/r.json"
j(){ python3 -c 'import json,sys; v=json.loads(sys.argv[1])[sys.argv[2]]; print(v if isinstance(v,str) else ("1" if v else ""))' "$R" "$1"; }

for mode in lang_open lang_locked; do
  [ -n "$(j "$mode")" ] && ok "$mode" || ng "$mode"
done
for lang in en zh; do
  [ -n "$(j "seed_$lang")" ] && ok "n: local seed hint without a clipboard write ($lang)" || ng "n: seed hint or clipboard ($lang)"
done
[ -n "$(j anchored)" ] && ok "details expand upward above fixed shortcuts" || ng "footer position"
[ -n "$(j grid)" ] && ok "Tab expands and closes the aligned details without changing selection" || ng "Tab detail grid"
[ -n "$(j fade)" ] && ok "long CJK alias fades without splitting characters" || ng "alias fade"
[ -n "$(j fit)" ] && ok "selection and columns fit 40/80/120/160 cells" || ng "window resize: $(j frame40)"
echo "== 1 list"
s=$(j list); echo "$s" | grep -q "master key: unlocked" && echo "$s" | grep -qE "^[ >] r +● Online" && echo "$s" | grep -q "adm .*self" && ok "list: r online, adm this machine, master key unlocked" || ng "list: $s"
echo "== 2 approval"
s=$(j pend); echo "$s" | grep -q "> .*host-x" && ok "host-x waiting for approval (with join code and host name)" || ng "waiting for approval: $s"
[ -n "$(j approved)" ] && ok "a + Enter: approved as A-1 automatically (host name host-x saved in notes)" || ng "approval: $(j after_approve)"
echo "== 3 sign pass + shell"
[ -n "$(j signed)" ] && ok "s + Enter three times: signed a pass for this machine to access A-1 (default sh, 2 hours)" || ng "sign pass: $(j after_sign)"
[ -n "$(j shell)" ] && ok "Enter opened a shell, command ran on A-1" || ng "shell did not run"
[ -n "$(j back)" ] && ok "exit returned to the list" || ng "did not return to the list"
s=$(j after_sign); echo "$s" | grep -qE "A-1 +[^ ]+ +● Online" && echo "$s" | grep -qE "System +(macOS|Debian|Ubuntu|Linux|Alpine).*Model +" && ok "details show host name, OS and model" || ng "machine details: $s"
echo "== 3b aliases, addresses, forwards"
[ -n "$(j aliased)" ] && ok "e: add aliases (space-separated in the UI)" || ng "aliases: $(j after_alias)"
s=$(j after_alias); echo "$s" | grep -qE "^> A-1 +测试机, 盒子 +● Online" && ok "aliases follow the name in the list" || ng "list aliases: $s"
echo "$s" | grep -qE "Fwd IPv4 +127\.[0-9]+\.[0-9]+\.1 +Fwd IPv6 +fd[0-9a-f:]+::1" && ok "details: aliases + dual-stack forwarding addresses" || ng "details: $s"
grep -q "测试机 human " "$T/adm/aliases" 2>/dev/null && ok "UI aliases marked as human-added, shared with the CLI" || ng "aliases file: $(cat "$T/adm/aliases" 2>&1)"
s=$(j fwd_s); [ -n "$(j fwd)" ] && echo "$s" | grep -q "No forwards on this machine" && echo "$s" | grep -qE "^  A-1 +127\." && ok "f: forwards on this machine / open ports / machine addresses" || ng "f: $s"
echo "== 4 removal"
[ -n "$(j removed)" ] && ! echo "$(j after_remove2)" | grep -q "A-1  " && ok "d + y: removed A-1" || ng "removal: $(j after_remove2)"
echo "== 5 lock"
s=$(j after_lock); [ -n "$(j locked)" ] && echo "$s" | grep -q "\[ Unlock master key \]" && echo "$s" | grep -qE "Join code  +" && ! echo "$s" | grep -q "press a" && ok "l locks: only this machine's card + [Unlock master key] button remain" || ng "lock: $s"
echo "$s" | grep -qE "^[ >] r +|host-r|127\.0\.0\.1:$PR" && ng "other machines still visible while locked: $s" || ok "other machines hidden while locked (neither name nor address of r on screen)"
echo "== 6 unlock dialog"
[ -n "$(j modal)" ] && echo "$(j modal_s)" | grep -q "Time " && ok "Enter opens the unlock dialog (passphrase / duration / buttons)" || ng "dialog: $(j modal_s)"
[ -n "$(j dots)" ] && ok "passphrase shown as dots only, no plaintext echoed" || ng "passphrase echoed"
[ -n "$(j wrong)" ] && ok "wrong passphrase: dialog reports \"different master key\" and stays open" || ng "wrong passphrase: $(j wrong_s)"
s=$(j after_unlock); [ -n "$(j unlocked)" ] && echo "$s" | grep -qE "^[ >] r +● Online" && echo "$s" | grep -q "press a" && ok "correct passphrase: unlocked, full network list + admin functions restored" || ng "unlock: $s"
ssh-add -D >/dev/null 2>&1

echo "== result: passed $pass, failed $fail"
[ $fail = 0 ]
