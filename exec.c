/* custhub exec <目标> [--json] [--timeout 秒] <-- 命令… | --script 本机脚本>
 *   在一台或多台机器上跑一条命令, 并行, 拿每台的输出和退出码; 输出一样的合并显示, 一眼看出哪台不一样
 *   目标: 名字、逗号分开的几个、分组(@all @online @win @win7 @linux @android @mac), 能混用("@win7,A-3")
 *   走的是现成的 sh 服务(带命令跑完就退, 回退出码): 对方不用新功能、不用新权限(要有 sh 通行证); 全在发起这头做
 *   --script: 脚本内容原样送过去, 不经过引号拼接, 对方不落文件; 普通脚本交给对方 sh(有 #! 就用它写的解释器), .ps1 交给 PowerShell
 *   输出: 去掉终端控制码(颜色、光标、标题)和回车, 只留文字; 伪终端里标准输出和错误输出是合在一起的 */
#include "mesh.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAXX 64
#define XCAP (1024 * 1024)       /* 每台最多收这么多输出 */
#define CMDCAP 15000             /* 命令 / 脚本最长: 要装进 sh 服务的一帧(16000) */
typedef struct { char name[32]; int fd, st, code, trunc; buf_t in, out; char err[200]; int64_t t0, ms; } xt_t;   /* st: 0 等 OK, 1 在跑, 2 完 */

static int frame(int fd, int type, const void *p, size_t n)
{
    uint8_t h[3] = { (uint8_t)type, (uint8_t)(n >> 8), (uint8_t)n };
    p_block(fd);
    int bad = p_send(fd, h, 3) != 3 || (n && p_send(fd, p, n) != (long)n);
    p_nb(fd);
    return bad ? -1 : 0;
}

/* 去掉终端控制码和回车, 行尾空白和末尾空行 */
static void clean(buf_t *b)
{
    size_t o = 0, n = b->len; uint8_t *p = b->p;
    for (size_t i = 0; i < n; i++) {
        if (p[i] == 0x1b && i + 1 < n) {
            if (p[i + 1] == '[') { i += 2; while (i < n && !(p[i] >= 0x40 && p[i] <= 0x7e)) i++; continue; }        /* CSI … 终止字节 */
            if (p[i + 1] == ']') { i += 2; while (i < n && p[i] != 7 && !(p[i] == 0x1b && i + 1 < n && p[i + 1] == '\\')) i++; if (i < n && p[i] == 0x1b) i++; continue; }   /* OSC … BEL / ST */
            i += 1; continue;                                                                                     /* 其余两字节的 */
        }
        if (p[i] == '\r' || p[i] == 7) continue;
        p[o++] = p[i];
    }
    size_t w = 0, ls = 0;                               /* 行尾空白 */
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

/* 目标 → 名字(空格分开; 守护有位置记录, 知道谁是什么平台、在不在线)。0 成功; 1 问不到守护; 2 守护说不行(out 是原因) */
static int ask_names(const char *dir, const char *expr, char *out, size_t cap)
{
    char rq[1100]; int rl = snprintf(rq, sizeof rq, "TARGETS %s\n", expr);
    if (rl >= (int)sizeof rq) { snprintf(out, cap, "目标太长"); return 2; }
    int fd = ctl_open_raw(dir);
    if (fd < 0) return 1;
    if (p_send(fd, rq, (size_t)rl) != rl) { p_close(fd); return 1; }
    size_t n = 0; long r;
    while (n < cap - 1 && (r = p_recv(fd, out + n, cap - 1 - n)) > 0) n += (size_t)r;
    p_close(fd); out[n] = 0;
    char *nl = strchr(out, '\n'); if (nl) *nl = 0;
    if (!out[0]) { snprintf(out, cap, "守护没回话(旧版本?)"); return 2; }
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

/* 读本机脚本 → 要跑的命令 cmd, 和要从标准输入送的内容 in(只有 .ps1 用)。0 成功, 失败时已说明原因 */
static int load_script(const char *path, int ps, char *cmd, size_t cap, buf_t *in)
{
    static char s[CMDCAP + 2];
    void *f = p_fopen(path, "rb");
    if (!f) { fprintf(stderr, "打不开脚本 %s\n", path); return -1; }
    size_t n = fread(s, 1, sizeof s - 1, f); int bad = ferror((FILE *)f); fclose(f);
    if (bad) { fprintf(stderr, "读不了脚本 %s\n", path); return -1; }
    if (n > CMDCAP) { fprintf(stderr, "脚本太长(最多 %d 字节): 先用 custhub send 传过去, 再 exec 执行\n", CMDCAP); return -1; }
    s[n] = 0;
    if (memchr(s, 0, n)) { fprintf(stderr, "%s 不是 UTF-8 文本脚本\n", path); return -1; }
    char *p = s;
    if (n >= 3 && !memcmp(p, "\xef\xbb\xbf", 3)) { p += 3; n -= 3; }      /* BOM */
    if (!p[strspn(p, " \t\r\n")]) { fprintf(stderr, "脚本是空的: %s\n", path); return -1; }
    if (ps) {     /* 命令行只有 8191 字符, 脚本走标准输入; base64 免得受代码页影响; 用 $input 读: PowerShell 2.0(Win7)会先把标准输入收走, [Console]::In 读到的是空 */
        static char b[CMDCAP / 3 * 4 + 8]; b64_encode((const uint8_t *)p, n, b); buf_add(in, b, strlen(b));
        snprintf(cmd, cap, "powershell -NoProfile -Command \"iex ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([string]::Join('',@($input)))))\"");
        return 0;
    }
    size_t w = 0;                                        /* Windows 换行 → \n */
    for (size_t i = 0; i < n; i++) if (p[i] != '\r' || p[i + 1] != '\n') p[w++] = p[i];
    p[w] = 0;
    if (strncmp(p, "#!", 2)) { snprintf(cmd, cap, "%s", p); return 0; }
    /* 有 #!: exec 解释器 -c '脚本'(单引号写成 '\''); 只认能用 -c 的(各种 sh、python) */
    size_t ll = strcspn(p, "\n"), o; char line[200], t[200], *sv = NULL; int known = 0;
    if (ll - 2 >= sizeof line) { fprintf(stderr, "脚本第一行太长\n"); return -1; }
    memcpy(line, p + 2, ll - 2); line[ll - 2] = 0; snprintf(t, sizeof t, "%s", line);
    for (char *k = m_tok(t, " \t", &sv); k; k = m_tok(NULL, " \t", &sv)) {
        const char *b = strrchr(k, '/'); b = b ? b + 1 : k; size_t bl = strlen(b);
        if (!strncmp(b, "python", 6) || (bl >= 2 && !strcmp(b + bl - 2, "sh"))) known = 1;
    }
    if (!known) { fprintf(stderr, "--script 只支持 sh / bash 一类、python 和 .ps1; 这个脚本写的是 #!%s\n", line); return -1; }
    o = (size_t)snprintf(cmd, cap, "exec %s -c '", line);
    for (char *c = p; *c; c++) {
        if (o + 6 >= cap) { fprintf(stderr, "脚本太长(单引号转义后超过 %d 字节): 先用 custhub send 传过去, 再 exec 执行\n", CMDCAP); return -1; }
        if (*c == '\'') { memcpy(cmd + o, "'\\''", 4); o += 4; } else cmd[o++] = *c;
    }
    cmd[o++] = '\''; cmd[o] = 0;
    return 0;
}

int cmd_exec(int argc, char **argv)
{
    /* argv: 目录 目标 [--json] [--timeout 秒] <-- 命令… | --script 文件> */
    const char *dir = argv[0], *tg = argc > 1 ? argv[1] : "", *script = NULL;
    int json = 0, tmo = 60, i = 2;
    for (; i < argc && strcmp(argv[i], "--"); i++) {
        if (!strcmp(argv[i], "--json")) json = 1;
        else if (!strcmp(argv[i], "--timeout") && i + 1 < argc) tmo = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--script") && i + 1 < argc) script = argv[++i];
        else { i = argc + 1; break; }
    }
    if ((script ? i != argc : i >= argc - 1) || tmo <= 0) {
        fprintf(stderr, "用法: custhub exec <目标> [--json] [--timeout 秒] -- 命令…\n"
                        "      custhub exec <目标> [--json] [--timeout 秒] --script <本机脚本>   (sh / bash / python 脚本, 或给 Windows 的 .ps1)\n"
                        "  目标: 名字 / 逗号分开的几个 / 分组 @all @online @win @win7 @linux @android @mac(能混用, 如 @win7,A-3)\n"
                        "  要有对方的 sh 通行证; 输出一样的机器合并显示; 全部退出码 0 才返回 0\n");
        return 2;
    }
    static char cmd[CMDCAP + 1]; size_t cl = 0; buf_t in = { 0 };
    size_t sl = script ? strlen(script) : 0;
    int ps = sl > 4 && script[sl - 4] == '.' && (script[sl - 3] | 32) == 'p' && (script[sl - 2] | 32) == 's' && script[sl - 1] == '1';
    if (script) { if (load_script(script, ps, cmd, sizeof cmd, &in)) return 2; }
    else for (int k = i + 1; k < argc; k++) {
        size_t l = strlen(argv[k]);
        if (cl + l + 2 >= sizeof cmd) { fprintf(stderr, "命令太长\n"); return 2; }
        if (cl) cmd[cl++] = ' ';
        memcpy(cmd + cl, argv[k], l); cl += l;
    }
    if (!script) cmd[cl] = 0;
    char names[2048]; int rc = ask_names(dir, tg, names, sizeof names);
    if (rc) { if (rc == 2) fprintf(stderr, "%s\n", names); return rc; }
    if (script) {                                        /* 脚本和系统对不上: 一台都不跑, 先说清楚 */
        char win[2048], t[2048], *sv = NULL; int wr = ask_names(dir, "@win", win, sizeof win), bad = 0;
        if (wr == 1) return 1;
        if (wr) win[0] = 0;                              /* 一台 Windows 都没有 */
        snprintf(t, sizeof t, "%s", names);
        for (char *k = m_tok(t, " ", &sv); k; k = m_tok(NULL, " ", &sv))
            if (has_name(win, k) != ps) { fprintf(stderr, ps ? "%s 不是 Windows, 跑不了 .ps1\n" : "%s 是 Windows, 脚本要写成 .ps1\n", k); bad = 1; }
        if (bad) return 2;
    }
    static xt_t X[MAXX]; int nx = 0;
    char *sv = NULL;
    for (char *t = m_tok(names, " ", &sv); t && nx < MAXX; t = m_tok(NULL, " ", &sv)) {
        xt_t *x = &X[nx++]; memset(x, 0, sizeof *x);
        snprintf(x->name, sizeof x->name, "%s", t); x->fd = -1; x->t0 = now_ms();
        x->fd = ctl_open_raw(dir);
        if (x->fd < 0) { finish(x, "连不上本机守护"); continue; }
        char l[120]; int ln = snprintf(l, sizeof l, "CONNECT %s sh\n", t);
        if (p_send(x->fd, l, (size_t)ln) != ln) { finish(x, "连不上本机守护"); continue; }
        p_nb(x->fd);
    }
    static uint8_t b[65536];
    int64_t end = now_ms() + (int64_t)tmo * 1000;
    for (;;) {
        pfd_t q[MAXX]; int map[MAXX], nq = 0;
        for (int k = 0; k < nx; k++) if (X[k].st < 2) { q[nq].fd = X[k].fd; q[nq].ev = P_IN; q[nq].rev = 0; map[nq++] = k; }
        if (!nq) break;
        if (now_ms() > end) { for (int k = 0; k < nq; k++) finish(&X[map[k]], "超时"); break; }
        if (p_poll(q, nq, 200) < 0) break;
        for (int j = 0; j < nq; j++) {
            if (!q[j].rev) continue;
            xt_t *x = &X[map[j]];
            long r = p_recv(x->fd, b, sizeof b);
            if (r == P_AGAIN) continue;
            if (r <= 0) { finish(x, x->st == 0 ? "守护断开了" : "连接断了(命令还没跑完)"); continue; }
            buf_add(&x->in, b, (size_t)r);
            if (x->st == 0) {                            /* 第一行: OK / ERR */
                uint8_t *e = memchr(x->in.p, '\n', x->in.len);
                if (!e) continue;
                size_t ll = (size_t)(e - x->in.p);
                if (ll < 2 || memcmp(x->in.p, "OK", 2)) {
                    char m[200]; size_t k = ll < sizeof m - 1 ? ll : sizeof m - 1; memcpy(m, x->in.p, k); m[k] = 0;
                    finish(x, !strncmp(m, "ERR ", 4) ? m + 4 : m); continue;
                }
                buf_eat(&x->in, ll + 1); x->st = 1;
                char o[15200]; int ol = snprintf(o, sizeof o, "50 400 dumb\n%s", cmd);   /* 宽一点, 免得伪终端折行 */
                int bad = frame(x->fd, 'O', o, (size_t)ol);
                for (size_t d = 0; !bad && d < in.len; d += 16000) bad = frame(x->fd, 'D', in.p + d, in.len - d < 16000 ? in.len - d : 16000);
                if (bad || frame(x->fd, 'E', NULL, 0)) { finish(x, "发不出去"); continue; }
            }
            size_t off = 0;                              /* 帧: 'D' 输出, 'X' 退出码 */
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
    if (json) {                                          /* 每台一条: 机器、成没成、退出码、输出、错误、耗时 */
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
    } else {                                             /* 输出和退出码一样的合并成一组 */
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
            if (x->err[0]) printf("── %s  ✘ %s%s%s\n", who, x->err, x->out.len ? "(下面是断开前收到的输出)" : "", x->trunc ? "(输出太长, 截掉了)" : "");
            else printf("── %s  %s 退出码 %d%s\n", who, x->code ? "✘" : "✔", x->code, x->trunc ? "(输出太长, 截掉了)" : "");
            if (x->out.len) { fwrite(x->out.p, 1, x->out.len, stdout); printf("\n"); }
        }
        int ok = 0; for (int k = 0; k < nx; k++) if (!X[k].err[0] && !X[k].code) ok++;
        printf("(%d 台, 成功 %d, %.1f 秒)\n", nx, ok, tmax / 1000.0);
    }
    for (int k = 0; k < nx; k++) { buf_free(&X[k].in); buf_free(&X[k].out); }
    return bad ? 1 : 0;
}
