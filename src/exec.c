/* custhub exec <target> [--json] [--timeout seconds] <-- command... | --script local_script>
 *   Run a command on one or more machines in parallel, collect each machine's output and exit code, and group identical output to make differences easy to spot
 *   Targets: a name, comma-separated names, groups (@all @online @win @win7 @linux @android @mac), or a mix ("@win7,A-3")
 *   Uses the existing sh service (exits when the supplied command finishes and returns its exit code): no new features or permissions needed on the remote end (requires an sh pass); all logic is on the initiating end
 *   --script: send the script verbatim without building a quoted command or writing a remote file; run regular scripts with the remote sh (use the interpreter specified by #! if present) and .ps1 scripts with PowerShell
 *   Output: strip terminal control codes (colors, cursor, title) and carriage returns, leaving only text; the pseudoterminal merges stdout and stderr */
#include "mesh.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAXX 64
#define XCAP (1024 * 1024)       /* Maximum output to collect per machine */
#define CMDCAP 15000             /* Maximum command/script length: must fit in one sh service frame (16000) */
typedef struct { char name[32]; int fd, st, code, trunc; buf_t in, out; char err[200]; int64_t t0, ms; } xt_t;   /* st: 0 waiting for OK, 1 running, 2 done */

static int frame(int fd, int type, const void *p, size_t n)
{
    uint8_t h[3] = { (uint8_t)type, (uint8_t)(n >> 8), (uint8_t)n };
    p_block(fd);
    int bad = p_send(fd, h, 3) != 3 || (n && p_send(fd, p, n) != (long)n);
    p_nb(fd);
    return bad ? -1 : 0;
}

/* Strip terminal control codes, carriage returns, trailing whitespace on each line, and trailing blank lines */
static void clean(buf_t *b)
{
    size_t o = 0, n = b->len; uint8_t *p = b->p;
    for (size_t i = 0; i < n; i++) {
        if (p[i] == 0x1b && i + 1 < n) {
            if (p[i + 1] == '[') { i += 2; while (i < n && !(p[i] >= 0x40 && p[i] <= 0x7e)) i++; continue; }        /* CSI ... final byte */
            if (p[i + 1] == ']') { i += 2; while (i < n && p[i] != 7 && !(p[i] == 0x1b && i + 1 < n && p[i + 1] == '\\')) i++; if (i < n && p[i] == 0x1b) i++; continue; }   /* OSC … BEL / ST */
            i += 1; continue;                                                                                     /* Other two-byte sequences */
        }
        if (p[i] == '\r' || p[i] == 7) continue;
        p[o++] = p[i];
    }
    size_t w = 0, ls = 0;                               /* Trailing whitespace on each line */
    for (size_t i = 0; i < o; i++) {
        if (p[i] == '\n') { while (w > ls && (p[w - 1] == ' ' || p[w - 1] == '\t')) w--; p[w++] = '\n'; ls = w; }
        else p[w++] = p[i];
    }
    while (w && (p[w - 1] == '\n' || p[w - 1] == ' ')) w--;
    b->len = w;
}

static void finish(xt_t *x, const char *err)
{
    if (x->st == 2) return;
    if (err) snprintf(x->err, sizeof x->err, "%s", err);
    x->st = 2; x->ms = now_ms() - x->t0;
    if (x->fd >= 0) { p_close(x->fd); x->fd = -1; }
    clean(&x->out);
}

/* Target -> space-separated names (the daemon has position records and knows each machine's platform and online status). 0 success; 1 cannot query the daemon; 2 daemon rejected the request (out contains the reason) */
static int ask_names(const char *dir, const char *expr, char *out, size_t cap)
{
    char rq[1100]; int rl = snprintf(rq, sizeof rq, "TARGETS %s\n", expr);
    if (rl >= (int)sizeof rq) { snprintf(out, cap, T("target expression too long")); return 2; }
    int fd = ctl_open_raw(dir);
    if (fd < 0) return 1;
    if (p_send(fd, rq, (size_t)rl) != rl) { p_close(fd); return 1; }
    size_t n = 0; long r;
    while (n < cap - 1 && (r = p_recv(fd, out + n, cap - 1 - n)) > 0) n += (size_t)r;
    p_close(fd); out[n] = 0;
    char *nl = strchr(out, '\n'); if (nl) *nl = 0;
    if (!out[0]) { snprintf(out, cap, T("no answer from the daemon (old version?)")); return 2; }
    if (!strncmp(out, "ERR ", 4)) { memmove(out, out + 4, strlen(out + 4) + 1); return 2; }
    return 0;
}

static int has_name(const char *list, const char *name)
{
    size_t l = strlen(name);
    for (const char *p = list; (p = strstr(p, name)); p += l)
        if ((p == list || p[-1] == ' ') && (!p[l] || p[l] == ' ')) return 1;
    return 0;
}

/* Read the script on this machine -> command to run (cmd) and data to send via stdin (in, .ps1 only). 0 on success, reason already reported on failure */
static int load_script(const char *path, int ps, char *cmd, size_t cap, buf_t *in)
{
    static char s[CMDCAP + 2];
    void *f = p_fopen(path, "rb");
    if (!f) { fprintf(stderr, T("cannot open script %s\n"), path); return -1; }
    size_t n = fread(s, 1, sizeof s - 1, f); int bad = ferror((FILE *)f); fclose(f);
    if (bad) { fprintf(stderr, T("cannot read script %s\n"), path); return -1; }
    if (n > CMDCAP) { fprintf(stderr, T("script too long (max %d bytes): copy it with custhub send, then run it with exec\n"), CMDCAP); return -1; }
    s[n] = 0;
    if (memchr(s, 0, n)) { fprintf(stderr, T("%s is not a UTF-8 text script\n"), path); return -1; }
    char *p = s;
    if (n >= 3 && !memcmp(p, "\xef\xbb\xbf", 3)) { p += 3; n -= 3; }      /* BOM */
    if (!p[strspn(p, " \t\r\n")]) { fprintf(stderr, T("script is empty: %s\n"), path); return -1; }
    if (ps) {     /* Command line limited to 8191 characters, so send the script via stdin; use base64 to avoid code page issues; read via $input because PowerShell 2.0 (Win7) consumes stdin first, leaving [Console]::In empty */
        static char b[CMDCAP / 3 * 4 + 8]; b64_encode((const uint8_t *)p, n, b); buf_add(in, b, strlen(b));
        snprintf(cmd, cap, "powershell -NoProfile -Command \"iex ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([string]::Join('',@($input)))))\"");
        return 0;
    }
    size_t w = 0;                                        /* Windows line endings -> \n */
    for (size_t i = 0; i < n; i++) if (p[i] != '\r' || p[i + 1] != '\n') p[w++] = p[i];
    p[w] = 0;
    if (strncmp(p, "#!", 2)) { snprintf(cmd, cap, "%s", p); return 0; }
    /* With #!: exec interpreter -c 'script' (escape single quotes as '\''); only interpreters supporting -c (sh variants, python) are recognized */
    size_t ll = strcspn(p, "\n"), o; char line[200], t[200], *sv = NULL; int known = 0;
    if (ll - 2 >= sizeof line) { fprintf(stderr, T("the first line of the script is too long\n")); return -1; }
    memcpy(line, p + 2, ll - 2); line[ll - 2] = 0; snprintf(t, sizeof t, "%s", line);
    for (char *k = m_tok(t, " \t", &sv); k; k = m_tok(NULL, " \t", &sv)) {
        const char *b = strrchr(k, '/'); b = b ? b + 1 : k; size_t bl = strlen(b);
        if (!strncmp(b, "python", 6) || (bl >= 2 && !strcmp(b + bl - 2, "sh"))) known = 1;
    }
    if (!known) { fprintf(stderr, T("--script supports sh / bash and the like, python and .ps1; this script says #!%s\n"), line); return -1; }
    o = (size_t)snprintf(cmd, cap, "exec %s -c '", line);
    for (char *c = p; *c; c++) {
        if (o + 6 >= cap) { fprintf(stderr, T("script too long (over %d bytes once quotes are escaped): copy it with custhub send, then run it with exec\n"), CMDCAP); return -1; }
        if (*c == '\'') { memcpy(cmd + o, "'\\''", 4); o += 4; } else cmd[o++] = *c;
    }
    cmd[o++] = '\''; cmd[o] = 0;
    return 0;
}

int cmd_exec(int argc, char **argv)
{
    /* argv: directory target [--json] [--timeout seconds] <-- command... | --script file> */
    const char *dir = argv[0], *tg = argc > 1 ? argv[1] : "", *script = NULL;
    int json = 0, tmo = 60, i = 2;
    for (; i < argc && strcmp(argv[i], "--"); i++) {
        if (!strcmp(argv[i], "--json")) json = 1;
        else if (!strcmp(argv[i], "--timeout") && i + 1 < argc) tmo = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--script") && i + 1 < argc) script = argv[++i];
        else { i = argc + 1; break; }
    }
    if ((script ? i != argc : i >= argc - 1) || tmo <= 0) {
        fprintf(stderr, T("usage: custhub exec <targets> [--json] [--timeout seconds] -- command...\n"
                 "       custhub exec <targets> [--json] [--timeout seconds] --script <local script>   (sh / bash / python, or .ps1 for Windows)\n"
                 "  targets: names / comma-separated names / groups @all @online @win @win7 @linux @android @mac (can be mixed: @win7,A-3)\n"
                 "  needs an sh pass for each machine; identical output is grouped; returns 0 only if every exit code is 0\n"));
        return 2;
    }
    static char cmd[CMDCAP + 1]; size_t cl = 0; buf_t in = { 0 };
    size_t sl = script ? strlen(script) : 0;
    int ps = sl > 4 && script[sl - 4] == '.' && (script[sl - 3] | 32) == 'p' && (script[sl - 2] | 32) == 's' && script[sl - 1] == '1';
    if (script) { if (load_script(script, ps, cmd, sizeof cmd, &in)) return 2; }
    else for (int k = i + 1; k < argc; k++) {
        size_t l = strlen(argv[k]);
        if (cl + l + 2 >= sizeof cmd) { fprintf(stderr, T("command too long\n")); return 2; }
        if (cl) cmd[cl++] = ' ';
        memcpy(cmd + cl, argv[k], l); cl += l;
    }
    if (!script) cmd[cl] = 0;
    char names[2048]; int rc = ask_names(dir, tg, names, sizeof names);
    if (rc) { if (rc == 2) fprintf(stderr, "%s\n", names); return rc; }
    if (script) {                                        /* Script incompatible with the OS: explain why before running anything on any machine, then abort */
        char win[2048], t[2048], *sv = NULL; int wr = ask_names(dir, "@win", win, sizeof win), bad = 0;
        if (wr == 1) return 1;
        if (wr) win[0] = 0;                              /* No Windows machines */
        snprintf(t, sizeof t, "%s", names);
        for (char *k = m_tok(t, " ", &sv); k; k = m_tok(NULL, " ", &sv))
            if (has_name(win, k) != ps) { fprintf(stderr, ps ? T("%s is not Windows, cannot run a .ps1\n") : T("%s is Windows, the script must be a .ps1\n"), k); bad = 1; }
        if (bad) return 2;
    }
    static xt_t X[MAXX]; int nx = 0;
    char *sv = NULL;
    for (char *t = m_tok(names, " ", &sv); t && nx < MAXX; t = m_tok(NULL, " ", &sv)) {
        xt_t *x = &X[nx++]; memset(x, 0, sizeof *x);
        snprintf(x->name, sizeof x->name, "%s", t); x->fd = -1; x->t0 = now_ms();
        x->fd = ctl_open_raw(dir);
        if (x->fd < 0) { finish(x, N_("cannot reach the local daemon")); continue; }
        char l[120]; int ln = snprintf(l, sizeof l, "CONNECT %s sh\n", t);
        if (p_send(x->fd, l, (size_t)ln) != ln) { finish(x, N_("cannot reach the local daemon")); continue; }
        p_nb(x->fd);
    }
    static uint8_t b[65536];
    int64_t end = now_ms() + (int64_t)tmo * 1000;
    for (;;) {
        pfd_t q[MAXX]; int map[MAXX], nq = 0;
        for (int k = 0; k < nx; k++) if (X[k].st < 2) { q[nq].fd = X[k].fd; q[nq].ev = P_IN; q[nq].rev = 0; map[nq++] = k; }
        if (!nq) break;
        if (now_ms() > end) { for (int k = 0; k < nq; k++) finish(&X[map[k]], N_("timed out")); break; }
        if (p_poll(q, nq, 200) < 0) break;
        for (int j = 0; j < nq; j++) {
            if (!q[j].rev) continue;
            xt_t *x = &X[map[j]];
            long r = p_recv(x->fd, b, sizeof b);
            if (r == P_AGAIN) continue;
            if (r <= 0) { finish(x, x->st == 0 ? N_("daemon disconnected") : N_("connection lost (command still running)")); continue; }
            buf_add(&x->in, b, (size_t)r);
            if (x->st == 0) {                            /* First line: OK / ERR */
                uint8_t *e = memchr(x->in.p, '\n', x->in.len);
                if (!e) continue;
                size_t ll = (size_t)(e - x->in.p);
                if (ll < 2 || memcmp(x->in.p, "OK", 2)) {
                    char m[200]; size_t k = ll < sizeof m - 1 ? ll : sizeof m - 1; memcpy(m, x->in.p, k); m[k] = 0;
                    finish(x, !strncmp(m, "ERR ", 4) ? m + 4 : m); continue;
                }
                buf_eat(&x->in, ll + 1); x->st = 1;
                char o[15200]; int ol = snprintf(o, sizeof o, "50 400 dumb\n%s", cmd);   /* Make it a bit wider to prevent pseudoterminal line wrapping */
                int bad = frame(x->fd, 'O', o, (size_t)ol);
                for (size_t d = 0; !bad && d < in.len; d += 16000) bad = frame(x->fd, 'D', in.p + d, in.len - d < 16000 ? in.len - d : 16000);
                if (bad || frame(x->fd, 'E', NULL, 0)) { finish(x, N_("send failed")); continue; }
            }
            size_t off = 0;                              /* Frames: 'D' output, 'X' exit code */
            while (x->st == 1 && x->in.len - off >= 3) {
                size_t n = (size_t)x->in.p[off + 1] << 8 | x->in.p[off + 2];
                if (x->in.len - off - 3 < n) break;
                const uint8_t *p = x->in.p + off + 3;
                if (x->in.p[off] == 'D') { if (x->out.len + n <= XCAP) buf_add(&x->out, p, n); else x->trunc = 1; }
                else if (x->in.p[off] == 'X' && n == 4) { x->code = (int)((uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]); finish(x, NULL); }
                off += 3 + n;
            }
            if (x->st == 1) buf_eat(&x->in, off);
        }
    }
    int bad = 0;
    for (int k = 0; k < nx; k++) if (X[k].err[0] || X[k].code) bad = 1;
    if (json) {                                          /* One entry per machine: machine, success flag, exit code, output, error, elapsed time */
        buf_t o = { 0 };
        buf_add(&o, "[", 1);
        for (int k = 0; k < nx; k++) {
            xt_t *x = &X[k]; char h[160];
            buf_add(&x->out, "", 1); x->out.len--;
            int hl = snprintf(h, sizeof h, "%s{\"name\":", k ? "," : ""); buf_add(&o, h, (size_t)hl); json_str(&o, x->name);
            hl = snprintf(h, sizeof h, ",\"ok\":%s,\"code\":%d,\"ms\":%lld,\"truncated\":%s,\"output\":", !x->err[0] && !x->code ? "true" : "false", x->err[0] ? -1 : x->code, (long long)x->ms, x->trunc ? "true" : "false");
            buf_add(&o, h, (size_t)hl); json_str(&o, x->out.len ? (char *)x->out.p : "");
            buf_add(&o, ",\"error\":", 9);
            if (x->err[0]) json_str(&o, x->err); else buf_add(&o, "null", 4);
            buf_add(&o, "}", 1);
        }
        buf_add(&o, "]\n", 2);
        fwrite(o.p, 1, o.len, stdout); buf_free(&o);
    } else {                                             /* Group machines with identical output and exit codes */
        int done[MAXX] = { 0 }; int64_t tmax = 0;
        for (int k = 0; k < nx; k++) if (X[k].ms > tmax) tmax = X[k].ms;
        for (int k = 0; k < nx; k++) {
            if (done[k]) continue;
            xt_t *x = &X[k]; char who[2048]; size_t wl = 0;
            for (int j = k; j < nx; j++) {
                xt_t *y = &X[j];
                if (done[j] || strcmp(y->err, x->err) || y->code != x->code || y->out.len != x->out.len || (x->out.len && memcmp(y->out.p, x->out.p, x->out.len))) continue;
                done[j] = 1;
                wl += (size_t)snprintf(who + wl, sizeof who - wl, "%s%s", wl ? " " : "", y->name);
            }
            if (x->err[0]) printf("── %s  ✘ %s%s%s\n", who, Tx(x->err), x->out.len ? T(" (output received before the cut follows)") : "", x->trunc ? T(" (output too long, truncated)") : "");
            else printf(T("── %s  %s exit code %d%s\n"), who, x->code ? "✘" : "✔", x->code, x->trunc ? T(" (output too long, truncated)") : "");
            if (x->out.len) { fwrite(x->out.p, 1, x->out.len, stdout); printf("\n"); }
        }
        int ok = 0; for (int k = 0; k < nx; k++) if (!X[k].err[0] && !X[k].code) ok++;
        printf(T("(%d machines, %d ok, %.1f s)\n"), nx, ok, tmax / 1000.0);
    }
    for (int k = 0; k < nx; k++) { buf_free(&X[k].in); buf_free(&X[k].out); }
    return bad ? 1 : 0;
}
