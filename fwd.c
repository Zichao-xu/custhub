/* 服务转发: 访客在本机开一个端口, 连进来的 TCP 经 custhub(直连 / 打洞 / IPv6 / 中转, 自动选)送到另一台机器的服务
 *   服务端: custhub expose <端口 | 局域网IP:端口>  声明开放(写进 conf 的 allow, 马上生效); expose del …  收回; expose  列出
 *           局域网IP:端口 = 服务端替访客连它局域网里的设备(比如路由器后面的 NAS); 只认 IPv4 字面地址(不做域名解析, 不卡守护)
 *   访客:   custhub forward <本地端口> <机器> <端口 | 局域网IP:端口> [--udp | --both] [--lan]   常驻(写进 conf 的 forward, 重启照旧)
 *           端口可写列表 / 区间(47998-48000,48010), 两边个数一样, 一条命令开多条; sunshine = 串流整套(TCP 47984,47989,48010 + UDP 47998-48000,48002,48010)
 *           --lan = 监听所有地址(本机局域网里的别的设备也能用这个转发); 默认只听 127.0.0.1
 *           custhub forward del <本地端口[列表] | sunshine>  /  custhub forward  列出(监听状态、连过几次、最近一次的结果、UDP 会话 / 丢包)
 *   权限: 每条连接照常带通行证(服务 port:<端口> 或 port:<局域网IP:端口>, port:* 都行; TCP、UDP 同一个端口同一张证), 对方服务层验
 *   UDP: 一个客户端源地址一个会话(一条端到端流, hop.c 的 dg), 一个数据报 = 一个帧; 每条转发最多 16 个会话, 空闲 60 秒回收; 对方要报 udpfwd */
#include "mesh.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAXF 64
#define DGSESS 16                                      /* 每条 UDP 转发最多几个客户端会话 */
#define SUNSHINE_TCP "47984,47989,48010"               /* Sunshine / Moonlight 串流要的端口 */
#define SUNSHINE_UDP "47998-48000,48002,48010"
typedef struct { char lspec[64], who[32], req[96]; int fd, n, udp; char last[120]; int64_t retry, fail_at; long drop; } fwd_t;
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
        snprintf(F[nf].lspec, sizeof F[nf].lspec, "%s", a); snprintf(F[nf].who, sizeof F[nf].who, "%s", b);
        F[nf].udp = !strncmp(c, "udp:", 4);
        snprintf(F[nf].req, sizeof F[nf].req, "%s%s", F[nf].udp ? "" : "port:", c);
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
    for (int k = 0; k < nf; k++) ol += (size_t)snprintf(o + ol, sizeof o - ol, "forward %s %s %s\n", F[k].lspec, F[k].who, F[k].udp ? F[k].req : F[k].req + 5);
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

/* 端口列表 "47998-48000,48010" → 逐个端口; 返回个数, 写错 -1 */
static int plist(const char *s, int *out, int max)
{
    int n = 0; char b[160], *sv = NULL;
    snprintf(b, sizeof b, "%s", s);
    for (char *t = m_tok(b, ",", &sv); t; t = m_tok(NULL, ",", &sv)) {
        char *e; long lo = strtol(t, &e, 10), hi = lo;
        if (e == t) return -1;
        if (*e == '-') { char *e2; hi = strtol(e + 1, &e2, 10); if (e2 == e + 1) return -1; e = e2; }
        if (*e || lo <= 0 || hi > 65535 || hi < lo) return -1;
        for (long p = lo; p <= hi; p++) { if (n >= max) return -1; out[n++] = (int)p; }
    }
    return n ? n : -1;
}

/* 服务端: udp:后面的 "端口" / "局域网IP:端口" 开放了没有 → 目标 "IP:端口" */
int fwd_udp_target(const char *spec, char *out, size_t cap)
{
    char h[64]; int p, ok = 0;
    if (svc_spec(spec, h, sizeof h, &p)) return -1;
    if (!h[0]) { for (int k = 0; k < G.nallow; k++) ok |= G.allow[k] == p; snprintf(out, cap, "127.0.0.1:%d", p); }
    else { for (int k = 0; k < nlan; k++) ok |= !strcmp(lan[k], spec); snprintf(out, cap, "%s", spec); }
    return ok ? 0 : -1;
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
    int pl[64], np = !strcmp(arg, "sunshine") ? plist(SUNSHINE_TCP "," SUNSHINE_UDP, pl, 64) : !strchr(arg, ':') && strpbrk(arg, ",-") ? plist(arg, pl, 64) : 0;
    if (op && np) {                                     /* 端口列表 / 区间 / sunshine: 逐个端口加 / 收回 */
        int add = !strcmp(op, "add"), hit = 0;
        if (np < 0) { say(o, "ERR 端口列表写错了(如 47998-48000,48010)\n"); return; }
        for (int i = 0; i < np; i++) {
            int at = -1; for (int k = 0; k < G.nallow; k++) if (G.allow[k] == pl[i]) at = k;
            if (add && at < 0) { if (G.nallow >= 32) { say(o, "ERR 最多 32 个端口\n"); return; } G.allow[G.nallow++] = pl[i]; hit++; }
            if (!add && at >= 0) { G.allow[at] = G.allow[--G.nallow]; hit++; }
        }
        if (hit && conf_rewrite()) { say(o, "ERR 写不了 conf\n"); return; }
        if (hit) logf_("%s服务: %s", add ? "开放" : "收回", arg);
        if (add) snprintf(m, sizeof m, "已开放 %s(TCP、UDP 都算); 别人要用: custhub forward %s %s%s\n", arg, strcmp(arg, "sunshine") ? arg : "sunshine", G.name, strcmp(arg, "sunshine") ? " <端口> [--udp | --both]" : "");
        else snprintf(m, sizeof m, hit ? "已收回 %s\n" : "ERR 本来就没开放\n", arg);
        say(o, m); return;
    }
    if (op && !strcmp(op, "add")) {
        if (svc_spec(arg, h, sizeof h, &p)) { say(o, "ERR 写 端口(如 8080)、端口列表(47998-48000,48010)、sunshine 或 局域网IP:端口(如 192.168.1.10:80)\n"); return; }
        int dup = 0;
        if (!h[0]) { for (int k = 0; k < G.nallow; k++) if (G.allow[k] == p) dup = 1; if (!dup) { if (G.nallow >= 32) { say(o, "ERR 最多 32 个端口\n"); return; } G.allow[G.nallow++] = p; } }
        else { for (int k = 0; k < nlan; k++) if (!strcmp(lan[k], arg)) dup = 1; if (!dup) { if (nlan >= 16) { say(o, "ERR 最多 16 个局域网设备\n"); return; } snprintf(lan[nlan++], sizeof lan[0], "%s", arg); } }
        if (!dup && conf_rewrite()) { say(o, "ERR 写不了 conf\n"); return; }
        if (!dup) logf_("开放服务: %s", arg);
        snprintf(m, sizeof m, "%s开放 %s(TCP、UDP 都算); 别人要用: custhub forward <本地端口> %s %s [--udp | --both](要有本机的 port:%s 通行证)\n", dup ? "早就" : "已", arg, G.name, arg, arg);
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
    fwd_t *f = &F[k];
    char h[64]; int p; if (hostport(f->lspec, h, sizeof h, &p)) return -1;
    f->fd = f->udp ? p_udp_bind_on(h, p) : p_listen(h, p);
    if (f->fd < 0) { char ls[64]; memcpy(ls, f->lspec, sizeof ls); snprintf(f->last, sizeof f->last, "本机 %s 端口 %s 开不了(被占了?), 半分钟后再试", f->udp ? "UDP" : "TCP", ls); f->retry = now_ms() + 30000; }
    else snprintf(f->last, sizeof f->last, "监听中, 还没人连");
    return f->fd;
}

static int f_port(int k) { char h[64]; int p; return hostport(F[k].lspec, h, sizeof h, &p) ? -1 : p; }

static void f_detach(int k)                             /* 这条转发的 UDP 会话不再归它(马上空闲回收); TCP 的流照旧(只用 fwd 报结果) */
{
    for (int si = 0; si < MAXS; si++) if (G.s[si].kind == S_INIT && G.s[si].dg && G.s[si].fwd == k + 1) { G.s[si].fwd = 0; G.s[si].idle = 0; }
}

/* 加一条(本地 host:lp, UDP 或 TCP, 对方服务 svc = 端口 / 局域网IP:端口); 同端口同协议的覆盖 */
static int f_add(const char *host, int lp, member_t *mm, int udp, const char *svc)
{
    int k = 0; for (; k < nf; k++) if (f_port(k) == lp && F[k].udp == udp) break;
    if (k == nf) { if (nf >= MAXF) return -1; memset(&F[nf], 0, sizeof F[nf]); F[nf].fd = -1; nf++; }
    else { if (F[k].fd >= 0) p_close(F[k].fd); F[k].fd = -1; f_detach(k); }
    snprintf(F[k].lspec, sizeof F[k].lspec, "%s:%d", host, lp); snprintf(F[k].who, sizeof F[k].who, "%s", mm->name);
    F[k].udp = udp; snprintf(F[k].req, sizeof F[k].req, "%s:%s", udp ? "udp" : "port", svc);
    F[k].n = 0; F[k].drop = 0; F[k].fail_at = 0;
    f_listen(k);
    logf_("转发: 本机 %s %s → %s 的 %s", udp ? "UDP" : "TCP", F[k].lspec, mm->name, svc);
    return k;
}

static int ks[64], nks;                                 /* 这次加的是哪几条(回给命令行) */

/* 本地端口列表 lps 对对方端口列表 rps(个数一样; 对方是局域网设备时 rhost 非空) 各加一条; 返回加了几条, 出错写进 o 返回 -1 */
static int f_add_list(buf_t *o, const char *host, const char *lps, member_t *mm, int tcp, int udp, const char *rhost, const char *rps)
{
    int l[64], r[64], nl = plist(lps, l, 64), nr = plist(rps, r, 64), n = 0;
    if (nl < 0 || nr < 0) { say(o, "ERR 端口写错了(端口、列表或区间, 如 47998-48000,48010)\n"); return -1; }
    if (nl != nr) { say(o, "ERR 本地端口和对方端口个数要一样\n"); return -1; }
    for (int i = 0; i < nl; i++) for (int u = 0; u < 2; u++) {
        if (!(u ? udp : tcp)) continue;
        char sv[96]; if (rhost[0]) snprintf(sv, sizeof sv, "%s:%d", rhost, r[i]); else snprintf(sv, sizeof sv, "%d", r[i]);
        int k = f_add(host, l[i], mm, u, sv);
        if (k < 0) { say(o, "ERR 最多 64 条转发\n"); return -1; }
        int dup = 0; for (int j = 0; j < nks; j++) dup |= ks[j] == k;
        if (!dup && nks < 64) ks[nks++] = k;
        n++;
    }
    return n;
}

void fwd_cmd(buf_t *o, const char *op, const char *a, const char *b, const char *c)
{
    char m[400];
    if (op && !strcmp(op, "add")) {                     /* a = 本地 "IP:端口列表" 或 "IP:sunshine"; b = 机器; c = [udp: | both:]端口列表 / 局域网IP:端口列表, 或 sunshine */
        char host[64], lps[160]; const char *col = strrchr(a, ':');
        if (!col || (size_t)(col - a) >= sizeof host) { say(o, "ERR 本地端口不对\n"); return; }
        snprintf(host, sizeof host, "%.*s", (int)(col - a), a); snprintf(lps, sizeof lps, "%s", col + 1);
        member_t *mm = member_by_name(b);
        if (!mm) { say(o, "ERR 名单里没有这台机器\n"); return; }
        if (!memcmp(mm->ed, G.id.ed, 32)) { say(o, "ERR 不用转发到本机自己\n"); return; }
        int n, udp = 0, lanp = 0; nks = 0;
        if (!strcmp(lps, "sunshine") || !strcmp(c, "sunshine")) {
            n = f_add_list(o, host, SUNSHINE_TCP, mm, 1, 0, "", SUNSHINE_TCP);
            if (n >= 0) { int n2 = f_add_list(o, host, SUNSHINE_UDP, mm, 0, 1, "", SUNSHINE_UDP); n = n2 < 0 ? -1 : n + n2; }
            udp = 1;
        } else {
            int tcp = 1; const char *sv = c;
            if (!strncmp(sv, "udp:", 4)) { tcp = 0; udp = 1; sv += 4; } else if (!strncmp(sv, "both:", 5)) { udp = 1; sv += 5; }
            char rh[64] = "", rps[160]; const char *rc = strrchr(sv, ':');
            if (rc) {                                   /* 局域网IP:端口列表 */
                int pp; char t[96]; snprintf(rh, sizeof rh, "%.*s", (int)(rc - sv) < 63 ? (int)(rc - sv) : 63, sv);
                snprintf(t, sizeof t, "%s:1", rh);
                if (svc_spec(t, rh, sizeof rh, &pp) || !rh[0]) { say(o, "ERR 对方服务写 端口 或 局域网IP:端口\n"); return; }
                lanp = 1;
            }
            snprintf(rps, sizeof rps, "%s", rc ? rc + 1 : sv);
            n = f_add_list(o, host, lps, mm, tcp, udp, rh, rps);
        }
        conf_rewrite();                                 /* 中途出错时已加的也照样记下 */
        if (n < 0) return;
        for (int i = 0; i < nks; i++) {
            fwd_t *f = &F[ks[i]];
            snprintf(m, sizeof m, "已开 %s %s → %s %s%s\n", f->udp ? "UDP" : "TCP", f->lspec, f->who, f->req + (f->udp ? 4 : 5), f->fd < 0 ? "(但本机端口开不了, 半分钟后再试)" : "");
            say(o, m);
        }
        snprintf(m, sizeof m, "连本机这些端口就是连 %s 的(重启照旧; 列出: custhub forward; 收回: custhub forward del <本地端口>)\n", mm->name);
        say(o, m);
        if (lanp && !has_feat(mm->ed, "lanport")) say(o, "注意: 对方版本还不认局域网设备转发, 等它自动升级\n");
        if (udp && !has_feat(mm->ed, "udpfwd")) say(o, "注意: 对方版本还不支持 UDP 转发(udpfwd), 等它自动升级; 之前 UDP 包会丢掉, 列表里写原因\n");
        return;
    }
    if (op && !strcmp(op, "del")) {
        int pl[64], np = plist(!strcmp(a, "sunshine") ? SUNSHINE_TCP "," SUNSHINE_UDP : a, pl, 64), hit = 0;
        if (np < 0) { say(o, "ERR 写本地端口(可以是列表 / 区间 / sunshine)\n"); return; }
        for (int k = 0; k < nf; k++) {
            int in = 0; for (int i = 0; i < np; i++) in |= f_port(k) == pl[i];
            if (!in) continue;
            if (F[k].fd >= 0) p_close(F[k].fd);
            f_detach(k);
            for (int si = 0; si < MAXS; si++) if (G.s[si].kind == S_INIT && G.s[si].fwd == nf) G.s[si].fwd = k + 1;   /* 最后一条挪到 k: 它的流跟着改 */
            F[k--] = F[--nf]; hit++;
        }
        if (!hit) { say(o, "ERR 没有这条转发\n"); return; }
        if (conf_rewrite()) { say(o, "ERR 写不了 conf\n"); return; }
        logf_("转发收回: 本机端口 %s", a);
        snprintf(m, sizeof m, "已收回 %d 条(TCP 已经连着的不断)\n", hit); say(o, m); return;
    }
    if (!nf) { say(o, "本机没有转发。开: custhub forward <本地端口> <机器> <端口 | 局域网IP:端口> [--udp | --both] [--lan]; 串流整套: custhub forward sunshine <机器>\n"); return; }
    say(o, "本机的转发:\n");
    for (int k = 0; k < nf; k++) {
        char ex[80] = "";
        if (F[k].udp) snprintf(ex, sizeof ex, "; 会话 %d 个, 丢包 %ld", hop_dg_count(k), F[k].drop);
        snprintf(m, sizeof m, "  %s %-21s → %s %s  连过 %d 次; %s%s\n", F[k].udp ? "UDP" : "TCP", F[k].lspec, F[k].who, F[k].req + (F[k].udp ? 4 : 5), F[k].n, F[k].last, ex); say(o, m);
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

static void udp_in(int k)                               /* 本地客户端发来的数据报: 按源地址找 / 开会话, 送出去 */
{
    static uint8_t b[65536]; char from[48];
    for (int i = 0; i < 64; i++) {
        long r = p_udp_recvfrom(F[k].fd, b, sizeof b, from, sizeof from);
        if (r == P_AGAIN) return;
        if (r < 0) continue;
        int si = hop_dg_find(k, from);
        if (si < 0) {
            member_t *mm = member_by_name(F[k].who);
            if (!mm || now_ms() - F[k].fail_at < 5000 || hop_dg_count(k) >= DGSESS) { F[k].drop++; continue; }   /* 刚失败过: 5 秒内不重开, 免得每个包都开一次 */
            if (rec_by_ed(mm->ed) && !has_feat(mm->ed, "udpfwd")) { fwd_note(k, "对方版本不支持 UDP 转发(udpfwd), 等它自动升级"); F[k].drop++; continue; }
            if ((si = hop_dg_open(mm->ed, F[k].req, k, from)) < 0) { F[k].drop++; continue; }
            F[k].n++;
            if (strncmp(F[k].last, "最近一次失败", 18)) snprintf(F[k].last, sizeof F[k].last, "最近一次: 正在连");
        }
        hop_dg_send(si, b, (size_t)r);
    }
}

void fwd_io(int k, short rev)
{
    (void)rev;
    if (k < 0 || k >= nf || F[k].fd < 0) return;
    if (F[k].udp) { udp_in(k); return; }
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
    if (why) { snprintf(F[k].last, sizeof F[k].last, "最近一次失败: %s", why); F[k].fail_at = now_ms(); }
    else snprintf(F[k].last, sizeof F[k].last, "最近一次: 连上了");
}

void fwd_udp_out(int k, const char *peer, const uint8_t *b, size_t n)
{
    char h[48]; int p;
    if (k < 0 || k >= nf || F[k].fd < 0 || hostport(peer, h, sizeof h, &p) || p_udp_sendto(F[k].fd, h, p, b, n)) { if (k >= 0 && k < nf) F[k].drop++; }
}

void fwd_drop(int k, long n) { if (k >= 0 && k < nf) F[k].drop += n; }
