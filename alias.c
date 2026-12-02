/* 外号: 人和 AI 都能给机器起的叫法("公司电脑"、"盒子"、"日本机"), 填机器名的地方都认
 *   只存本机(节点目录下的 aliases 文件, 不签名、不广播): 外号只是称呼, 认机器还是靠公钥; 别的机器给自己起外号骗不了本机
 *   一行一条: 公钥 外号 谁加的(human / ai) 加的时间(unix 秒); 跟着公钥走, 机器改名外号不丢; 移出名单的不显示也不解析
 *   解析: 名单里的名字优先, 其次外号; 一个外号可以挂在几台上, 这时不猜, 报出是哪几台
 *   本机守护是唯一写的人(命令行 / 界面都经控制口 ALIAS) */
#include "mesh.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define MAXA 256
#define PERM 8                                            /* 一台最多几个外号 */
typedef struct { uint8_t ed[32]; char a[48]; char by[8]; long long at; } alias_t;
static alias_t A[MAXA]; static int na;

static void say(buf_t *o, const char *s) { buf_add(o, s, strlen(s)); }

void alias_load(void)
{
    static char t[MAXA * 160]; char p[300];
    na = 0;
    snprintf(p, sizeof p, "%s/aliases", G.dir);
    if (m_read(p, t, sizeof t) < 0) return;
    char *sv = NULL;
    for (char *ln = m_tok(t, "\n", &sv); ln && na < MAXA; ln = m_tok(NULL, "\n", &sv)) {
        char kb[64], a[64], by[16]; long long at = 0;
        if (ln[0] == '#' || sscanf(ln, "%63s %63s %15s %lld", kb, a, by, &at) < 2 || strlen(a) >= sizeof A[0].a) continue;
        alias_t *x = &A[na];
        if (b64_decode(kb, strlen(kb), x->ed, 32) != 32) continue;
        snprintf(x->a, sizeof x->a, "%s", a); snprintf(x->by, sizeof x->by, "%s", strcmp(by, "ai") ? "human" : "ai"); x->at = at;
        na++;
    }
}

static int save(void)
{
    static char o[MAXA * 160]; size_t ol = 0; char p[300], kb[48];
    ol += (size_t)snprintf(o, sizeof o, "# custhub 外号(只在本机): 公钥 外号 谁加的 时间; 改用 custhub alias\n");
    for (int i = 0; i < na; i++) {
        b64_encode(A[i].ed, 32, kb);
        ol += (size_t)snprintf(o + ol, sizeof o - ol, "%s %s %s %lld\n", kb, A[i].a, A[i].by, A[i].at);
    }
    snprintf(p, sizeof p, "%s/aliases", G.dir);
    return m_write(p, o, ol);
}

/* 用户写的机器 → 名单成员: 名字优先, 其次只挂在一台上的外号 */
member_t *member_find(const char *s)
{
    member_t *m = member_by_name(s);
    if (m) return m;
    for (int i = 0; i < na; i++) {
        if (strcmp(A[i].a, s)) continue;
        member_t *x = member_by_ed(A[i].ed);
        if (!x) continue;
        if (m && m != x) return NULL;                   /* 挂在几台上: 不猜 */
        m = x;
    }
    return m;
}

/* 找不到时的原因(给人看): 外号挂在几台上 → 列出; 否则名单里没有 */
const char *member_miss(const char *s)
{
    static char w[400]; size_t l = 0; int n = 0;
    for (int i = 0; i < na; i++) {
        member_t *x = strcmp(A[i].a, s) ? NULL : member_by_ed(A[i].ed);
        if (!x) continue;
        if (n) l += (size_t)snprintf(w + l, sizeof w - l, "、%s", x->name);
        else l += (size_t)snprintf(w + l, sizeof w - l, "外号 %s 挂在 %s", s, x->name);
        n++;
        if (l >= sizeof w - 60) break;
    }
    if (n > 1) { snprintf(w + l, sizeof w - l, " 上, 写机器名"); return w; }
    snprintf(w, sizeof w, "名单里没有 %s(也不是外号; 看外号: custhub alias)", s);
    return w;
}

/* 这台的外号, 用 sep 连起来; 没有 = "" */
const char *alias_of(const uint8_t ed[32], const char *sep)
{
    static char w[PERM * 52]; size_t l = 0; w[0] = 0;
    for (int i = 0; i < na; i++) if (!memcmp(A[i].ed, ed, 32)) l += (size_t)snprintf(w + l, sizeof w - l, "%s%s", l ? sep : "", A[i].a);
    return w;
}

static int reserved(const char *s) { return !strcmp(s, "ls") || !strcmp(s, "del") || !strcmp(s, "set") || !strcmp(s, "json") || !strcmp(s, "tsv"); }

/* 外号能不能用: 1..47 字节, 不带空白和 , : @ / [ ] # " ' \, 不是纯数字 / 点(像端口、IP), 不撞名单里的名字 */
static const char *bad_alias(const char *s)
{
    size_t n = strlen(s);
    if (!n || n >= sizeof A[0].a) return "外号 1 到 47 个字节(中文一个字 3 字节)";
    int digits = 1;
    for (const unsigned char *c = (const unsigned char *)s; *c; c++) {
        if (*c <= 0x20 || *c == 0x7f || strchr(",:@/[]#\"'\\", *c)) return "外号里不能有空格和 , : @ / [ ] # \" ' \\";
        if (!((*c >= '0' && *c <= '9') || *c == '.')) digits = 0;
    }
    if (digits) return "外号不能是纯数字(会和端口、IP 混)";
    if (s[0] == '-' || reserved(s)) return "外号不能以 - 开头, 也不能是 ls / del / set / json / tsv";
    if (member_by_name(s)) return "这是名单里一台机器的名字, 不能当外号";
    return NULL;
}

static int find(const uint8_t ed[32], const char *a)
{
    for (int i = 0; i < na; i++) if (!memcmp(A[i].ed, ed, 32) && !strcmp(A[i].a, a)) return i;
    return -1;
}

static int count(const uint8_t ed[32]) { int n = 0; for (int i = 0; i < na; i++) n += !memcmp(A[i].ed, ed, 32); return n; }

static const char *by_name(const char *by) { return strcmp(by, "ai") ? "人" : "AI"; }

static void list(buf_t *o, int how)                       /* how: 0 给人看, 1 json, 2 tsv(界面用) */
{
    char m[400]; int first = 1, any = 0;
    if (how == 1) say(o, "[");
    for (int t = 0; t < G.trust.n; t++) {
        member_t *mm = &G.trust.m[t]; size_t l = 0;
        for (int i = 0; i < na; i++) {
            if (memcmp(A[i].ed, mm->ed, 32)) continue;
            if (how == 1) {
                say(o, first ? "{\"name\":" : ",{\"name\":"); json_str(o, mm->name); say(o, ",\"alias\":"); json_str(o, A[i].a);
                snprintf(m, sizeof m, ",\"by\":\"%s\",\"at\":%lld}", A[i].by, A[i].at); say(o, m); first = 0;
            } else if (how == 2) { snprintf(m, sizeof m, "%s\t%s\t%s\t%lld\n", mm->name, A[i].a, A[i].by, A[i].at); say(o, m); }
            else {
                char d[16] = "?"; time_t tt = (time_t)A[i].at; struct tm *tm = A[i].at ? localtime(&tt) : NULL;
                if (tm) strftime(d, sizeof d, "%Y-%m-%d", tm);
                if (!l) { snprintf(m, sizeof m, "  %-8s", mm->name); say(o, m); l = 1; }
                snprintf(m, sizeof m, "  %s(%s加的 %s)", A[i].a, by_name(A[i].by), d); say(o, m);
            }
            any = 1;
        }
        if (l) say(o, "\n");
    }
    if (how == 1) say(o, "]\n");
    if (!how && !any) say(o, "还没有外号。起一个: custhub alias <机器> <外号>…(如 custhub alias A-8 公司电脑)\n");
}

/* 控制口 ALIAS <参数>:
 *   ALIAS [ls | json | tsv]                         列出
 *   ALIAS add <human|ai> <机器> <外号>…             加
 *   ALIAS set <human|ai> <机器> [外号…]             这台的外号整个换成这些(界面用; 一个不给 = 删光)
 *   ALIAS del <外号> | del <机器> <外号>…           删(只给外号 = 所有挂着它的都删)
 *   ALIAS resolve <名字或外号>                       → 名字 / ERR 原因 */
void alias_ctl(buf_t *o, const char *args)
{
    char t[2048], *av[24]; int n = 0; char *sv = NULL, m[600];
    snprintf(t, sizeof t, "%s", args ? args : "");
    for (char *x = m_tok(t, " ", &sv); x && n < 24; x = m_tok(NULL, " ", &sv)) av[n++] = x;
    if (!n || !strcmp(av[0], "ls")) { list(o, 0); return; }
    if (!strcmp(av[0], "json")) { list(o, 1); return; }
    if (!strcmp(av[0], "tsv")) { list(o, 2); return; }
    if (!strcmp(av[0], "resolve") && n == 2) {
        member_t *mm = member_find(av[1]);
        snprintf(m, sizeof m, mm ? "%s\n" : "ERR %s\n", mm ? mm->name : member_miss(av[1])); say(o, m); return;
    }
    if ((!strcmp(av[0], "add") && n >= 4) || (!strcmp(av[0], "set") && n >= 3)) {
        const char *by = strcmp(av[1], "ai") ? "human" : "ai";
        member_t *mm = member_find(av[2]);
        if (!mm) { snprintf(m, sizeof m, "ERR %s\n", member_miss(av[2])); say(o, m); return; }
        int set = !strcmp(av[0], "set");
        for (int i = 3; i < n; i++) {                   /* 先全查一遍: 有一个不行就都不改 */
            const char *why = bad_alias(av[i]);
            if (why) { snprintf(m, sizeof m, "ERR %s: %s\n", av[i], why); say(o, m); return; }
        }
        int had = count(mm->ed), keep = 0, add = 0;
        for (int i = 3; i < n; i++) { int dup = 0; for (int j = 3; j < i; j++) dup |= !strcmp(av[i], av[j]); if (!dup) { if (find(mm->ed, av[i]) >= 0) keep++; else add++; } }
        if ((set ? keep : had) + add > PERM) { snprintf(m, sizeof m, "ERR 一台最多 %d 个外号(%s 已有 %d 个)\n", PERM, mm->name, had); say(o, m); return; }
        if (na - (set ? had - keep : 0) + add > MAXA) { say(o, "ERR 外号太多了(全部最多 256 个)\n"); return; }
        int del = 0;
        if (set) for (int i = 0; i < na; i++) {
            if (memcmp(A[i].ed, mm->ed, 32)) continue;
            int still = 0; for (int j = 3; j < n; j++) still |= !strcmp(A[i].a, av[j]);
            if (!still) { A[i--] = A[--na]; del++; }
        }
        for (int i = 3; i < n; i++) {
            if (find(mm->ed, av[i]) >= 0) continue;
            alias_t *x = &A[na++]; memcpy(x->ed, mm->ed, 32);
            snprintf(x->a, sizeof x->a, "%s", av[i]); snprintf(x->by, sizeof x->by, "%s", by); x->at = (long long)time(NULL);
        }
        if ((add || del) && save()) { alias_load(); say(o, "ERR 写不了外号文件\n"); return; }
        if (add || del) logf_("外号: %s 现在叫 %s(%s改的)", mm->name, count(mm->ed) ? alias_of(mm->ed, "、") : "(没有外号)", by_name(by));
        const char *now = alias_of(mm->ed, "、");
        if (!add && !del) snprintf(m, sizeof m, "%s 的外号没变: %s\n", mm->name, now[0] ? now : "(没有)");
        else snprintf(m, sizeof m, "%s 的外号: %s\n", mm->name, now[0] ? now : "(没有了)");
        say(o, m);
        for (int i = 3; i < n; i++) {                   /* 同一个外号还挂在别的机器上: 提醒(用它时会让写机器名) */
            for (int j = 0; j < na; j++) if (!strcmp(A[j].a, av[i]) && memcmp(A[j].ed, mm->ed, 32) && member_by_ed(A[j].ed)) {
                snprintf(m, sizeof m, "注意: %s 也是 %s 的外号, 用它时会让你写机器名\n", av[i], member_by_ed(A[j].ed)->name); say(o, m); break;
            }
        }
        return;
    }
    if (!strcmp(av[0], "del") && n >= 2) {
        int hit = 0;
        if (n == 2) { for (int i = 0; i < na; i++) if (!strcmp(A[i].a, av[1])) { A[i--] = A[--na]; hit++; } }
        else {
            member_t *mm = member_find(av[1]);
            if (!mm) { snprintf(m, sizeof m, "ERR %s\n", member_miss(av[1])); say(o, m); return; }
            for (int j = 2; j < n; j++) { int k = find(mm->ed, av[j]); if (k >= 0) { A[k] = A[--na]; hit++; } }
        }
        if (!hit) { say(o, "ERR 没有这个外号(看外号: custhub alias)\n"); return; }
        if (save()) { alias_load(); say(o, "ERR 写不了外号文件\n"); return; }
        logf_("外号: 删了 %d 个", hit);
        snprintf(m, sizeof m, "删了 %d 个外号\n", hit); say(o, m); return;
    }
    say(o, "ERR 用法: custhub alias [<机器> <外号>… | del <外号> | del <机器> <外号>…]\n");
}
