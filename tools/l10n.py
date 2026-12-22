#!/usr/bin/env python3
"""Interface languages. Source code is written in English; translations live in src/l10n.inc, which is compiled in.

  tools/l10n.py sync     collect new texts from src/ into the catalog, then translate what is missing
                         (backend: the codex CLI, else the claude CLI; L10N_CODEX=path overrides)
  tools/l10n.py collect  only collect (runs in every development build)
  tools/l10n.py check    fail on: missing, off-glossary or malformed translations, text that bypasses the catalog,
                         non-English text outside the allowed files, READMEs that drifted apart

In the source every text a person can read is marked:
  T("...")       shown directly, looked up in the current language
  T_LINES("..")  long help text, looked up line by line
  N_("...")      stored or sent to another machine in English, translated where it is shown with Tx(value)
Log lines (logf_), --json output and the wire protocol stay English and need no mark.
Everything else that looks like a sentence is reported by check; exceptions go to tools/l10n-allow.txt.
"""
import concurrent.futures as cf, glob, json, os, re, shutil, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CATALOG = os.path.join(ROOT, 'src/l10n.inc')
ALLOW = os.path.join(ROOT, 'tools/l10n-allow.txt')
LANGS = [('zh', 'Simplified Chinese'), ('es', 'Spanish'), ('pt', 'Brazilian Portuguese'),
         ('fr', 'French'), ('ru', 'Russian'), ('ja', 'Japanese')]      # same order as LANG[] in src/l10n.c
STR = r'"(?:\\.|[^"\\\n])*"'
RUN = STR + r'(?:\s*' + STR + ')*'
TOKEN = re.compile(r'/\*.*?\*/|//[^\n]*|\'(?:\\.|[^\'\\\n])\'|' + RUN, re.S)
SPEC = re.compile(r'%[-+ #0]*[\d*]*(?:\.(?:\d+|\*))?(?:ll|l|z|h)?[a-zA-Z%]')
CJK = re.compile(r'[\u3040-\u30ff\u3400-\u9fff\u3000-\u303f\uff00-\uffef]')
# Terms that must read the same everywhere: English pattern, then per language the term, with | before an inflected ending
GLOSSARY = [
    (r'join codes?', ['接入码', 'código| de acceso', 'código| de entrada', 'code| d’accès', 'код| подключения', '参加コード']),
    (r'master key', ['主钥匙', 'clave maestra', 'chave mestra', 'clé maîtresse', 'мастер-ключ|', 'マスターキー']),
    (r'pass(?:es)?', ['通行证', 'pase', 'passe', 'laissez-passer', 'пропуск|', '通行証']),
    (r'member list', ['名单', 'lista de miembros', 'lista de membros', 'liste des membres', 'спис|ок участников', 'メンバー一覧']),
    (r'reachable nodes?', ['可达节点', 'nodo| accesible', 'nó| acessível', 'nœud| joignable', 'доступн|ый узел', '到達可能なノード']),
    (r'alias(?:es)?', ['外号', 'alias', 'alias', 'alias', 'псевдоним|', '別名']),
]
COMMAND = re.compile(r'^usage:.*|\.pass|ALIAS|pass --|/ pass\b|custhub [a-z ]*|key pass|--\w+|<[^>]*>')          # command words are not terms
PROSE = re.compile(r'[A-Za-z]{2,}[,;:]? [a-z(]{2,}')                 # two words in a row = something a person reads


def join(run):
    return ''.join(s[1:-1] for s in re.findall(STR, run))


def sources():
    return sorted(p for p in glob.glob(ROOT + '/src/*.[ch]'))


def tokens(text):
    """(position, literal, enclosing calls innermost first) for each string literal."""
    stack, pos = [], 0
    for m in TOKEN.finditer(text):
        for c in re.finditer(r'(\w*)\s*\(|\)|[;{}]', text[pos:m.start()]):
            if c[0] == ')':
                if stack: stack.pop()
            elif c[0] in ';{}':
                stack = []
            else:
                stack.append(c[1])
        pos = m.end()
        if m[0][0] == '"':
            yield m.start(), join(m[0]), stack[::-1]


def marked():
    """All catalog keys, in source order."""
    keys = {}
    for p in sources():
        if p.endswith(('l10n.c', 'mesh.h')): continue
        for _, s, calls in tokens(open(p, encoding='utf-8').read()):
            fn = calls[0] if calls else ''
            if fn in ('T', 'N_') and re.search('[A-Za-z]{2}', SPEC.sub('', s.replace('\\n', ' '))): keys[s] = 1
            elif fn == 'T_LINES': keys.update((l, 1) for l in s.split('\\n') if PROSE.search(l) or re.search('[a-z]{4}', l))
    return list(keys)


def load():
    cat = {}
    for m in re.finditer(r'^M\((' + STR + r'),\n(.*?)\)$', open(CATALOG, encoding='utf-8').read() if os.path.exists(CATALOG) else '', re.S | re.M):
        cat[m[1][1:-1]] = [None if v.strip() == '0' else v.strip()[1:-1] for v in re.split(r',\n', m[2])]
    return cat


def save(cat, keys):
    text = '/* Translations, maintained by tools/l10n.py: English, then ' + ' '.join(c for c, _ in LANGS) + '. Edit freely; 0 = missing. */\n'
    for k in keys:
        v = cat.get(k) or [None] * len(LANGS)
        text += 'M("%s",\n%s)\n' % (k, ',\n'.join('  0' if t is None else '  "%s"' % t for t in v))
    if os.path.exists(CATALOG) and open(CATALOG, encoding='utf-8').read() == text: return
    with open(CATALOG + '.tmp', 'w', encoding='utf-8') as f: f.write(text)
    os.replace(CATALOG + '.tmp', CATALOG)                               # never leave half a file for a compiler running next to us


def edges(s):
    """What must be identical in a translation: protocol prefix, leading / trailing blanks and newlines."""
    body = s.replace('\\n', '\n').replace('\\r', '\r')
    return (re.match(r'(ERR |OK )?', body)[0], re.match(r'\s*', body)[0], re.search(r'\s*$', body)[0])


def wrong(key, val, code=None):
    if val is None: return 'missing'
    if SPEC.findall(key) != SPEC.findall(val): return 'format specifiers differ (same ones, same order)'
    if edges(key) != edges(val): return 'leading / trailing blanks or ERR / OK prefix differ'
    if re.search(r'(?<!\\)(?:\\\\)*"', val) or '\n' in val or re.search(r'\\x[0-9a-f]{2}', re.sub(r'\\x1b', '', val)): return 'not a valid C string body'
    if key.count('\\x1b') != val.count('\\x1b'): return 'terminal escapes differ'
    for en, terms in GLOSSARY if code else ():
        t = terms[[c for c, _ in LANGS].index(code)]
        if re.search(r'\b(?:%s)\b' % en, COMMAND.sub('', key), re.I) and t.split('|')[0].lower() not in val.lower().replace("'", '’'): return 'glossary: use "%s"' % t.replace('|', '')
    return None


def broken(key, vals):
    return [c for (c, _), v in zip(LANGS, vals or [None] * len(LANGS)) if wrong(key, v, c)]


def backend():
    env = {k: v for k, v in os.environ.items() if not k.startswith(('CLAUDE', 'ANTHROPIC', 'CODEX_'))}
    codex = os.environ.get('L10N_CODEX') or shutil.which('codex')
    if codex:
        def run(prompt):
            with tempfile.TemporaryDirectory() as d:
                o = os.path.join(d, 'out')
                subprocess.run([codex, 'exec', '--skip-git-repo-check', '--sandbox', 'read-only', '--ephemeral', '-C', d,
                                '-c', 'model_reasoning_effort="low"', '-o', o, '-'], input=prompt, capture_output=True, text=True, timeout=600, env=env)
                return open(o, encoding='utf-8').read() if os.path.exists(o) else ''
        return 'codex', run
    claude = shutil.which('claude')
    if claude:
        return 'claude', lambda p: subprocess.run([claude, '-p'], input=p, capture_output=True, text=True, timeout=600, env=env).stdout
    return None


def translate(cat, keys, size=50, workers=6):
    todo = [k for k in keys if broken(k, cat.get(k))]
    if not todo: return 0
    be = backend()
    if not be:
        print('l10n: %d texts to translate, but neither codex nor claude is installed' % len(todo)); return len(todo)
    print('l10n: translating %d texts with %s' % (len(todo), be[0]), flush=True)

    def one(chunk):
        # existing Chinese (written by the author) helps the other languages get the meaning right
        items = [{'id': i, 'en': k, **({'zh': cat[k][0]} if cat.get(k) and cat[k][0] else {})} for i, k in enumerate(chunk)]
        out = be[1]('You localize custhub, a command-line tool for a decentralized remote-maintenance network. Translate each "en" text into: '
                    + ', '.join('%s (%s)' % l for l in LANGS) + '. Where "zh" is given it is the author\'s wording: use it to understand the meaning.\n'
                    'Rules: plain, short, natural terminal wording. The texts are bodies of C string literals: keep escapes such as \\n \\" \\x1b[1m exactly as written, '
                    'and never add an unescaped double quote. Keep every printf specifier unchanged and IN THE SAME ORDER. Keep leading and trailing spaces and \\n. '
                    'Keep an initial "ERR " or "OK ". Do not translate commands, option names, @groups, file names, or: custhub, UPnP, NAT, DHT, DNS, TCP, UDP, IPv4, IPv6, LAN, PATH, shell, root, sudo, ssh-agent, conf. '
                    'Placeholders in <...> and [...] of usage lines may be translated, literal option values (online, offline, status, on, off, del, ls) may not. '
                    'Always use these terms: ' + '; '.join(re.sub(r'\(.*?\)|\?', '', en) + ' = ' + ', '.join('%s %s' % (c, t.replace('|', '')) for (c, _), t in zip(LANGS, ts)) for en, ts in GLOSSARY) + '. '
                    'Column headings and states of one or two words must stay very short. Do not run tools or read files.\n'
                    'Return ONLY JSON: {"<id>": {"zh": "...", "es": "...", ...}, ...}\n\n' + json.dumps(items, ensure_ascii=False))
        m = re.search(r'\{.*\}', out, re.S)
        try: return chunk, json.loads(m[0]) if m else {}
        except ValueError: return chunk, {}

    with cf.ThreadPoolExecutor(workers) as pool:
        for f in cf.as_completed([pool.submit(one, todo[i:i + size]) for i in range(0, len(todo), size)]):
            chunk, res = f.result(); n = 0
            for i, k in enumerate(chunk):
                row = cat.setdefault(k, [None] * len(LANGS)); r = res.get(str(i)) or {}
                for j, (code, _) in enumerate(LANGS):
                    v = r.get(code)
                    if wrong(k, row[j], code) and isinstance(v, str):
                        v = v.replace('\n', '\\n').replace('\x1b', '\\x1b').replace('\r', '\\r')
                        v = re.sub(r'(?<!\\)"', r'\\"', v)
                        a, b = re.match(r'(?: |\\n|\\r)*', k)[0], re.search(r'(?: |\\n|\\r)*$', k)[0]      # models drop outer blanks
                        v = a + re.sub(r'^(?: |\\n|\\r)+|(?: |\\n|\\r)+$', '', v) + b
                        if not wrong(k, v, code): row[j] = v; n += 1
            save(cat, keys); print('l10n: +%d' % n, flush=True)
    return sum(bool(broken(k, cat.get(k))) for k in keys)


def allowed():
    files, texts = [], set()
    for l in open(ALLOW, encoding='utf-8'):
        l = l.rstrip('\n')
        if l.startswith('file '): files.append(l[5:].split('  #')[0].strip())
        elif l.startswith('text '): texts.add(l[5:])      # a prefix
    return files, texts


def check():
    bad = []; keys = marked(); cat = load(); files, texts = allowed()
    for k in keys:
        for (code, _), v in zip(LANGS, cat.get(k) or [None] * len(LANGS)):
            if wrong(k, v, code): bad.append('src/l10n.inc: %s: %s: "%s"' % (code, wrong(k, v, code), k[:80]))
    bad += ['src/l10n.inc: no longer used: "%s"' % k[:80] for k in set(cat) - set(keys)]
    for p in sources():
        if p.endswith('l10n.c'): continue
        text = open(p, encoding='utf-8').read()
        for at, s, calls in tokens(text):
            if set(calls) & {'T', 'N_', 'T_LINES', 'logf_', 'strstr', 'strcmp', 'strncmp', 'strlen', 'sscanf', 'getenv'} or not PROSE.search(s) or s.startswith(tuple(texts)): continue
            bad.append('%s:%d: not marked with T() / N_(): "%s"' % (os.path.relpath(p, ROOT), text.count('\n', 0, at) + 1, s[:80]))
    for r, ds, fs in os.walk(ROOT):
        ds[:] = [d for d in ds if d not in ('vendor', 'out', '__pycache__', '.git')]
        for f in fs:
            p = os.path.relpath(os.path.join(r, f), ROOT)
            if p in files or p == 'mesh': continue
            try: lines = open(os.path.join(ROOT, p), encoding='utf-8').read().split('\n')
            except (UnicodeDecodeError, OSError): continue
            bad += ['%s:%d: not English: %s' % (p, i, l.strip()[:80]) for i, l in enumerate(lines, 1) if CJK.search(l) and 'l10n-ok' not in l]
    shape = lambda p: re.findall(r'^(#+) |^(```)', open(os.path.join(ROOT, p), encoding='utf-8').read(), re.M)
    for base in ('README', 'docs/guide'):
        if shape(base + '.md') != shape(base + '.zh-CN.md'):
            bad.append(base + '.zh-CN.md: headings / code blocks differ from ' + base + '.md')
    print('\n'.join(bad)); print('l10n check: %s' % ('%d problems' % len(bad) if bad else 'ok, %d texts in %d languages' % (len(keys), len(LANGS) + 1)))
    return 1 if bad else 0


if __name__ == '__main__':
    cmd = sys.argv[1] if len(sys.argv) > 1 else ''
    if cmd == 'check': sys.exit(check())
    if cmd not in ('sync', 'collect'): sys.exit(__doc__)
    keys = marked(); cat = load(); new = sum(k not in cat for k in keys)
    save(cat, keys)
    if new: print('l10n: %d new texts' % new)
    sys.exit(1 if cmd == 'sync' and translate(cat, keys) else 0)
