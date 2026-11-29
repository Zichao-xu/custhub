/* 服务转发: 访客在本机开一个端口, 连进来的 TCP 经 custhub(直连 / 打洞 / IPv6 / 中转, 自动选)送到另一台机器的服务
 *   服务端: custhub expose <端口 | 局域网IP:端口>  声明开放(写进 conf 的 allow, 马上生效); expose del …  收回; expose  列出
 *           局域网IP:端口 = 服务端替访客连它局域网里的设备(比如路由器后面的 NAS); 只认 IPv4 字面地址(不做域名解析, 不卡守护)
 *   访客:   custhub forward <本地端口> <机器> <端口 | 局域网IP:端口> [--lan]   常驻(写进 conf 的 forward, 重启照旧)
 *           --lan = 监听所有地址(本机局域网里的别的设备也能用这个转发); 默认只听 127.0.0.1
 *           custhub forward del <本地端口>  /  custhub forward  列出(监听状态、连过几次、最近一次的结果)
 *   权限: 每条连接照常带通行证(服务 port:<端口> 或 port:<局域网IP:端口>, port:* 都行), 对方服务层验; 没有合适的通行证对方拒绝
 *   只做 TCP(UDP 没有"连接", 要另做会话表, 以后看需要) */
#include "mesh.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAXF 16
typedef struct { char lspec[64], who[32], req[96]; int fd, n; char last[120]; int64_t retry; } fwd_t;
static fwd_t F[MAXF];
static int nf;
static char lan[16][64]; static int nlan;               /* 开放的局域网设备 "IP:端口" */

/* ---------- conf 读写 ---------- */
void fwd_conf_line(const char *k, const char *v)       /* disc.c 读 conf 时: allow 里带冒号的 / forward 行 */
{
    if (!strcmp(k, "allow") && nlan < 16) { snprintf(lan[nlan++], sizeof lan[0], "%s", v); return; }
    if (!strcmp(k, "forward") && nf < MAXF) {
        char a[64], b[32], c[96];
        if (sscanf(v, "%63s %31s %95s", a, b, c) != 3) return;
        memset(&F[nf], 0, sizeof F[nf]); F[nf].fd = -1;
        snprintf(F[nf].lspec, sizeof F[nf].lspec, "%s", a); snprintf(F[nf].who, sizeof F[nf].who, "%s", b); snprintf(F[nf].req, sizeof F[nf].req, "port:%s", c);
        nf++;
    }
}

static int conf_rewrite(void)                            /* 把 allow / forward 两种行按当前状态重写, 其余原样 */
{
    static char t[8192], o[8192]; char p[300]; size_t ol = 0;
    snprintf(p, sizeof p, "%s/conf", G.dir);
    long n = m_read(p, t, sizeof t - 1);
    if (n < 0) return -1;
    t[n] = 0;
    char *sv = NULL;
    for (char *ln = m_tok(t, "\n", &sv); ln; ln = m_tok(NULL, "\n", &sv)) {
        if (!strncmp(ln, "allow ", 6) || !strncmp(ln, "forward ", 8)) continue;
        ol += (size_t)snprintf(o + ol, sizeof o - ol, "%s\n", ln);
        if (ol >= sizeof o - 1) return -1;
    }
    if (G.nallow || nlan) {
        ol += (size_t)snprintf(o + ol, sizeof o - ol, "allow");
        for (int k = 0; k < G.nallow; k++) ol += (size_t)snprintf(o + ol, sizeof o - ol, " %d", G.allow[k]);
        for (int k = 0; k < nlan; k++) ol += (size_t)snprintf(o + ol, sizeof o - ol, " %s", lan[k]);
        ol += (size_t)snprintf(o + ol, sizeof o - ol, "\n");
    }
    for (int k = 0; k < nf; k++) ol += (size_t)snprintf(o + ol, sizeof o - ol, "forward %s %s %s\n", F[k].lspec, F[k].who, F[k].req + 5);
    if (ol >= sizeof o - 1) return -1;
    return m_write(p, o, ol);
}

/* "80" / "192.168.1.10:80" → 0 合法; 局域网形式只认 IPv4 字面地址 */
static int svc_spec(const char *s, char *host, size_t hcap, int *port)
{
    char *e; long v = strtol(s, &e, 10);
    if (e != s && !*e) { if (v <= 0 || v > 65535) return -1; host[0] = 0; *port = (int)v; return 0; }
    unsigned a, b, c, d; char tail;
    if (hostport(s, host, hcap, port) || *port <= 0 || *port > 65535) return -1;
    if (sscanf(host, "%u.%u.%u.%u%c", &a, &b, &c, &d, &tail) != 4 || a > 255 || b > 255 || c > 255 || d > 255) return -1;
    return 0;
}

/* 服务层: 请求 "port:IP:端口" 开不开; 开的话非阻塞去连, 返回 fd */
int fwd_lan_open(const char *spec, char *why, size_t wcap)
{
    char h[64]; int p, ok = 0;
    if (svc_spec(spec, h, sizeof h, &p) || !h[0]) { snprintf(why, wcap, "不认识的服务"); return -1; }
    for (int k = 0; k < nlan; k++) if (!strcmp(lan[k], spec)) ok = 1;
    if (!ok) { snprintf(why, wcap, "这个局域网设备没开放"); return -1; }
    int fd = p_dial(h, p, 1, why, wcap);
    if (fd < 0) return -1;
    return fd;
}

/* ---------- 控制口命令 ---------- */
static void say(buf_t *o, const char *s) { buf_add(o, s, strlen(s)); }

void fwd_expose(buf_t *o, const char *op, const char *arg)
{
    char m[300], h[64]; int p;
    if (op && !strcmp(op, "add")) {
        if (svc_spec(arg, h, sizeof h, &p)) { say(o, "ERR 写 端口(如 8080) 或 局域网IP:端口(如 192.168.1.10:80)\n"); return; }
        int dup = 0;
        if (!h[0]) { for (int k = 0; k < G.nallow; k++) if (G.allow[k] == p) dup = 1; if (!dup) { if (G.nallow >= 16) { say(o, "ERR 最多 16 个端口\n"); return; } G.allow[G.nallow++] = p; } }
        else { for (int k = 0; k < nlan; k++) if (!strcmp(lan[k], arg)) dup = 1; if (!dup) { if (nlan >= 16) { say(o, "ERR 最多 16 个局域网设备\n"); return; } snprintf(lan[nlan++], sizeof lan[0], "%s", arg); } }
        if (!dup && conf_rewrite()) { say(o, "ERR 写不了 conf\n"); return; }
        if (!dup) logf_("开放服务: %s", arg);
        snprintf(m, sizeof m, "%s开放 %s; 别人要用: custhub forward <本地端口> %s %s(要有本机的 port:%s 通行证)\n", dup ? "早就" : "已", arg, G.name, arg, arg);
        say(o, m); return;
    }
    if (op && !strcmp(op, "del")) {
        int hit = 0;
        for (int k = 0; k < G.nallow; k++) if (!svc_spec(arg, h, sizeof h, &p) && !h[0] && G.allow[k] == p) { G.allow[k--] = G.allow[--G.nallow]; hit = 1; }
        for (int k = 0; k < nlan; k++) if (!strcmp(lan[k], arg)) { if (k != --nlan) memcpy(lan[k], lan[nlan], sizeof lan[0]); k--; hit = 1; }
        if (!hit) { say(o, "ERR 本来就没开放\n"); return; }
        if (conf_rewrite()) { say(o, "ERR 写不了 conf\n"); return; }
        logf_("收回服务: %s", arg);
        snprintf(m, sizeof m, "已收回 %s(新连接一律拒绝; 已经连着的不断)\n", arg); say(o, m); return;
    }
    if (!G.nallow && !nlan) { say(o, "本机没开放任何服务。开放: custhub expose <端口 | 局域网IP:端口>\n"); return; }
    say(o, "本机开放的服务(别人凭通行证经 custhub forward 用):\n");
    for (int k = 0; k < G.nallow; k++) { snprintf(m, sizeof m, "  %d\n", G.allow[k]); say(o, m); }
    for (int k = 0; k < nlan; k++) { snprintf(m, sizeof m, "  %s(局域网设备)\n", lan[k]); say(o, m); }
}

static int f_listen(int k)
{
    char h[64]; int p; if (hostport(F[k].lspec, h, sizeof h, &p)) return -1;
    F[k].fd = p_listen(h, p);
    fwd_t *f = &F[k];
    if (f->fd < 0) { char ls[64]; memcpy(ls, f->lspec, sizeof ls); snprintf(f->last, sizeof f->last, "本机端口 %s 开不了(被占了?), 半分钟后再试", ls); f->retry = now_ms() + 30000; }
    else snprintf(F[k].last, sizeof F[k].last, "监听中, 还没人连");
    return F[k].fd;
}

void fwd_cmd(buf_t *o, const char *op, const char *a, const char *b, const char *c)
{
    char m[400], h[64]; int p;
    if (op && !strcmp(op, "add")) {                     /* a = 本地 "IP:端口"; b = 机器; c = 端口 / IP:端口 */
        if (hostport(a, h, sizeof h, &p) || p <= 0 || p > 65535) { say(o, "ERR 本地端口不对\n"); return; }
        member_t *mm = member_by_name(b);
        if (!mm) { say(o, "ERR 名单里没有这台机器\n"); return; }
        if (!memcmp(mm->ed, G.id.ed, 32)) { say(o, "ERR 不用转发到本机自己\n"); return; }
        char th[64]; int tp; if (svc_spec(c, th, sizeof th, &tp)) { say(o, "ERR 对方服务写 端口 或 局域网IP:端口\n"); return; }
        int k = 0; for (; k < nf; k++) { char kh[64]; int kp; if (!hostport(F[k].lspec, kh, sizeof kh, &kp) && kp == p) break; }
        if (k == nf) { if (nf >= MAXF) { say(o, "ERR 最多 16 条转发\n"); return; } memset(&F[nf], 0, sizeof F[nf]); F[nf].fd = -1; nf++; }
        else if (F[k].fd >= 0) { p_close(F[k].fd); F[k].fd = -1; }
        snprintf(F[k].lspec, sizeof F[k].lspec, "%s", a); snprintf(F[k].who, sizeof F[k].who, "%s", mm->name); snprintf(F[k].req, sizeof F[k].req, "port:%s", c);
        F[k].n = 0;
        if (conf_rewrite()) { say(o, "ERR 写不了 conf\n"); return; }
        f_listen(k);
        logf_("转发: 本机 %s → %s 的 %s", a, mm->name, c);
        const char *warn = th[0] && !has_feat(mm->ed, "lanport") ? "\n注意: 对方版本还不认局域网设备转发, 等它自动升级" : "";
        if (F[k].fd < 0) snprintf(m, sizeof m, "已记下, 但%s%s\n", F[k].last, warn);
        else snprintf(m, sizeof m, "已开: 连本机 %s 就是连 %s 的 %s(重启照旧; 收回: custhub forward del %d)%s\n", a, mm->name, c, p, warn);
        say(o, m); return;
    }
    if (op && !strcmp(op, "del")) {
        int want = atoi(a), hit = 0;
        for (int k = 0; k < nf; k++) { char kh[64]; int kp; if (!hostport(F[k].lspec, kh, sizeof kh, &kp) && kp == want) { if (F[k].fd >= 0) p_close(F[k].fd); F[k--] = F[--nf]; hit = 1; } }
        if (!hit) { say(o, "ERR 没有这条转发\n"); return; }
        if (conf_rewrite()) { say(o, "ERR 写不了 conf\n"); return; }
        logf_("转发收回: 本机端口 %d", want);
        say(o, "已收回(已经连着的不断)\n"); return;
    }
    if (!nf) { say(o, "本机没有转发。开: custhub forward <本地端口> <机器> <端口 | 局域网IP:端口> [--lan]\n"); return; }
    say(o, "本机的转发:\n");
    for (int k = 0; k < nf; k++) {
        snprintf(m, sizeof m, "  %-21s → %s %s  连过 %d 次; %s\n", F[k].lspec, F[k].who, F[k].req + 5, F[k].n, F[k].last); say(o, m);
    }
}

/* ---------- 事件循环 ---------- */
void fwd_poll_add(pfd_t *p, int *np, int *map)
{
    int64_t now = now_ms();
    for (int k = 0; k < nf; k++) {
        if (F[k].fd < 0 && now >= F[k].retry) f_listen(k);
        if (F[k].fd >= 0) { p[*np].fd = F[k].fd; p[*np].ev = P_IN; map[(*np)++] = 6000 + k; }
    }
}

void fwd_io(int k, short rev)
{
    (void)rev;
    if (k < 0 || k >= nf || F[k].fd < 0) return;
    int fd = p_accept(F[k].fd, NULL, 0);
    if (fd < 0) return;
    member_t *mm = member_by_name(F[k].who);
    if (!mm) { char w[32]; memcpy(w, F[k].who, sizeof w); snprintf(F[k].last, sizeof F[k].last, "名单里没有 %s 了", w); p_close(fd); return; }
    p_nb(fd);
    F[k].n++;
    if (hop_open_fwd(fd, mm->ed, F[k].req, k)) { snprintf(F[k].last, sizeof F[k].last, "流满了, 这次没连"); p_close(fd); return; }
    snprintf(F[k].last, sizeof F[k].last, "最近一次: 正在连");
}

void fwd_note(int k, const char *why)
{
    if (k < 0 || k >= nf) return;
    if (why) snprintf(F[k].last, sizeof F[k].last, "最近一次失败: %s", why);
    else snprintf(F[k].last, sizeof F[k].last, "最近一次: 连上了");
}
