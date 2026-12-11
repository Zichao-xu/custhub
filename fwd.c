/* 服务转发: 访客在本机开一个端口, 连进来的 TCP 经 custhub(直连 / 打洞 / IPv6 / 中转, 自动选)送到另一台机器的服务
 *   服务端: custhub expose <端口 | 局域网IP:端口>  声明开放(写进 conf 的 allow, 马上生效); expose del …  收回; expose  列出
 *           局域网IP:端口 = 服务端替访客连它局域网里的设备(比如路由器后面的 NAS); 只认 IPv4 字面地址(不做域名解析, 不卡守护)
 *   访客:   custhub forward <本地端口> <机器> <端口 | 局域网IP:端口> [--udp | --both] [--lan]   常驻(写进 conf 的 forward, 重启照旧)
 *           端口可写列表 / 区间(47998-48000,48010), 两边个数一样, 一条命令开多条; sunshine = 串流整套(TCP 47984,47989,48010 + UDP 47998-48000,48002,48010)
 *           地址(双栈, 不分主次): 每台机器一段, IPv4 127.a.b.0/24 + IPv6 fdXX:XXXX:XXXX:XXXX::/64, .1 / ::1 是机器自己;
 *             IPv4 段的起点由公钥算, 被名单里排在前面的占了就往后挪(每台客户端名单一样, 算出来一样); IPv6 段直接由公钥算
 *             它局域网里开放的设备由它自己发号(2、3…, 记进 conf 的 lanid 行, 发了不变、删了不回收), 访客开转发时问它要(请求 lanid:IP:端口)
 *             号 N → 127.a.b.N 和 …::N(两边写成同样的数字)
 *           转发默认同时听这两个地址: 同一端口可以同时转给好几台 / 好几个设备, 串流软件这类只认 IP 的填这个地址; custhub forward ip 列出
 *           (回环网卡上没有的地址由平台层加: Linux / Windows 的 IPv6、macOS 的两样)
 *           本地写 IP:端口 = 只听指定地址(如 127.0.0.1:8080); --lan = 听所有地址(0.0.0.0 和 ::, 本机局域网里的别的设备也能用)
 *           custhub forward del <本地端口[列表] | IP:端口 | 机器 | sunshine>  /  custhub forward  列出(监听状态、连过几次、最近一次的结果、UDP 会话 / 丢包)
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
enum { FWD_TCP, FWD_UDP, FWD_AXIS_UDP };
typedef struct {
    char lspec[64], who[32], req[96];   /* lspec: conf 里的写法 "@:端口"(机器地址) / "@N:端口"(N 号设备) / "0.0.0.0:端口"(--lan) / 指定 "IP:端口" */
    int fd, fd6, n, udp; char h4[20], h6[48], lerr[160], last[120]; int64_t retry, fail_at; long drop;
} fwd_t;
static fwd_t F[MAXF];
static int nf;
static char lan[16][64]; static int nlan;               /* 开放的局域网设备 "IP:端口" */
static struct { char ip[16]; int n; } lid[64]; static int nlid;   /* 本机给局域网设备发的号(发了不变, 删了不回收) */

/* ---------- conf 读写 ---------- */
void fwd_conf_line(const char *k, const char *v)       /* disc.c 读 conf 时: allow 里带冒号的 / forward 行 */
{
    if (!strcmp(k, "allow") && nlan < 16) { snprintf(lan[nlan++], sizeof lan[0], "%s", v); return; }
    if (!strcmp(k, "lanid") && nlid < 64) { if (sscanf(v, "%15s %d", lid[nlid].ip, &lid[nlid].n) == 2 && lid[nlid].n >= 2 && lid[nlid].n <= 254) nlid++; return; }
    if ((!strcmp(k, "forward") || !strcmp(k, "forward-axis")) && nf < MAXF) {
        char a[64], b[32], c[96];
        if (sscanf(v, "%63s %31s %95s", a, b, c) != 3) return;
        memset(&F[nf], 0, sizeof F[nf]); F[nf].fd = F[nf].fd6 = -1;
        snprintf(F[nf].lspec, sizeof F[nf].lspec, "%s", a); snprintf(F[nf].who, sizeof F[nf].who, "%s", b);
        F[nf].udp = !strcmp(k, "forward-axis") ? FWD_AXIS_UDP : !strncmp(c, "udp:", 4) ? FWD_UDP : FWD_TCP;
        const char *prefix = F[nf].udp == FWD_AXIS_UDP ? AXIS_UDP_REQ : F[nf].udp == FWD_TCP ? "port:" : "";
        if (strlen(prefix) + strlen(c) >= sizeof F[nf].req) return;
        snprintf(F[nf].req, sizeof F[nf].req, "%s%s", prefix, c);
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
        if (!strncmp(ln, "allow ", 6) || !strncmp(ln, "forward ", 8) ||
            !strncmp(ln, "forward-axis ", 13) || !strncmp(ln, "lanid ", 6)) continue;
        ol += (size_t)snprintf(o + ol, sizeof o - ol, "%s\n", ln);
        if (ol >= sizeof o - 1) return -1;
    }
    if (G.nallow || nlan) {
        ol += (size_t)snprintf(o + ol, sizeof o - ol, "allow");
        for (int k = 0; k < G.nallow; k++) ol += (size_t)snprintf(o + ol, sizeof o - ol, " %d", G.allow[k]);
        for (int k = 0; k < nlan; k++) ol += (size_t)snprintf(o + ol, sizeof o - ol, " %s", lan[k]);
        ol += (size_t)snprintf(o + ol, sizeof o - ol, "\n");
    }
    for (int k = 0; k < nlid; k++) ol += (size_t)snprintf(o + ol, sizeof o - ol, "lanid %s %d\n", lid[k].ip, lid[k].n);
    for (int k = 0; k < nf; k++) {
        fwd_t *f = &F[k];
        const char *key = f->udp == FWD_AXIS_UDP ? "forward-axis" : "forward";
        const char *target = f->udp == FWD_UDP ? f->req : strchr(f->req, ':') + 1;
        ol += (size_t)snprintf(o + ol, sizeof o - ol, "%s %s %s %s\n", key, f->lspec, f->who, target);
        if (ol >= sizeof o - 1) return -1;
    }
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

/* ---------- 地址 ---------- */
#define NBLK (254 * 256)                                /* IPv4 号段 127.a.b.0/24: a = 1..254(避开 127.0.x.x), b = 0..255 */

static int blk_of(const uint8_t ed[32])                 /* 名单顺序挨个分: 起点由公钥算, 被前面的占了往后挪; 不在名单 -1 */
{
    static uint8_t used[NBLK / 8];
    memset(used, 0, sizeof used);
    for (int i = 0; i < G.trust.n; i++) {
        const uint8_t *e = G.trust.m[i].ed;
        int b = ((int)e[0] << 8 | e[1]) % NBLK;
        while (used[b / 8] & (1 << (b % 8))) b = (b + 1) % NBLK;
        if (!memcmp(e, ed, 32)) return b;
        used[b / 8] |= (uint8_t)(1 << (b % 8));
    }
    return -1;
}

/* 一台机器的 n 号地址(1 = 机器自己, 2.. = 它发号的局域网设备): v4 = 127.a.b.n, v6 = fd…::n(写成和 v4 一样的数字); 不在名单 -1 */
int fwd_addr(const uint8_t ed[32], int n, char *v4, size_t c4, char *v6, size_t c6)
{
    int b = blk_of(ed);
    if (b < 0 || n < 1 || n > 254) return -1;
    snprintf(v4, c4, "127.%d.%d.%d", 1 + b / 256, b % 256, n);
    snprintf(v6, c6, "fd%02x:%x:%x:%x::%d", ed[0], (unsigned)ed[1] << 8 | ed[2], (unsigned)ed[3] << 8 | ed[4], (unsigned)ed[5] << 8 | ed[6], n);   /* 组内不写前导零(和系统显示的一样) */
    return 0;
}

static int lid_get(const char *ip, int make)            /* 本机给局域网设备 ip 的号; make: 没有就发一个(记进 conf); 0 = 没有 / 发完了 */
{
    int hi = 1;
    for (int k = 0; k < nlid; k++) { if (!strcmp(lid[k].ip, ip)) return lid[k].n; if (lid[k].n > hi) hi = lid[k].n; }
    if (!make || hi >= 254 || nlid >= 64) return 0;
    snprintf(lid[nlid].ip, sizeof lid[nlid].ip, "%s", ip); lid[nlid].n = hi + 1;
    logf_("局域网设备 %s 发号 %d", ip, hi + 1);
    return lid[nlid++].n;
}

static void lan_ip(const char *spec, char *ip, size_t cap) { const char *c = strrchr(spec, ':'); snprintf(ip, cap, "%.*s", c ? (int)(c - spec) : 0, spec); }

/* 服务层: 访客问 "lanid:IP:端口" — 开放了才回号(没开放不告诉) */
int fwd_lanid_text(buf_t *o, const char *spec, char *why, size_t wcap)
{
    int ok = 0; char ip[20], t[40];
    for (int k = 0; k < nlan; k++) ok |= !strcmp(lan[k], spec);
    if (!ok) { snprintf(why, wcap, "这个局域网设备没开放"); return -1; }
    lan_ip(spec, ip, sizeof ip);
    int had = nlid, n = lid_get(ip, 1);
    if (!n) { snprintf(why, wcap, "本机局域网设备的号发完了"); return -1; }
    if (nlid != had) conf_rewrite();
    snprintf(t, sizeof t, "lanid %d\n", n); buf_add(o, t, strlen(t));
    return 0;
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
        int had = nlid, n = 0; char ip[20], a4[20], a6[48]; if (h[0]) n = lid_get(h, 1);
        if ((!dup || nlid != had) && conf_rewrite()) { say(o, "ERR 写不了 conf\n"); return; }
        if (!dup) logf_("开放服务: %s", arg);
        snprintf(m, sizeof m, "%s开放 %s(TCP、UDP 都算); 别人要用: custhub forward <本地端口> %s %s [--udp | --both](要有本机的 port:%s 通行证)\n", dup ? "早就" : "已", arg, G.name, arg, arg);
        say(o, m);
        if (n && !fwd_addr(G.id.ed, n, a4, sizeof a4, a6, sizeof a6)) {
            lan_ip(arg, ip, sizeof ip);
            snprintf(m, sizeof m, "局域网设备 %s 是本机的 %d 号: 别人转发它时听 %s 和 %s\n", ip, n, a4, a6); say(o, m);
        }
        return;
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
    for (int k = 0; k < nlan; k++) {
        char ip[20], a4[20], a6[48]; lan_ip(lan[k], ip, sizeof ip); int n = lid_get(ip, 0);
        if (n && !fwd_addr(G.id.ed, n, a4, sizeof a4, a6, sizeof a6)) snprintf(m, sizeof m, "  %s(局域网设备 %d 号: %s / %s)\n", lan[k], n, a4, a6);
        else snprintf(m, sizeof m, "  %s(局域网设备)\n", lan[k]);
        say(o, m);
    }
}

static void f_hosts(int k)                              /* lspec → 要听的 IPv4 / IPv6 地址(h4 / h6, 不听的是 ""); 机器不在名单了返回时两样都空 */
{
    fwd_t *f = &F[k]; char h[64]; int p;
    f->h4[0] = f->h6[0] = 0;
    if (hostport(f->lspec, h, sizeof h, &p)) return;
    if (h[0] == '@') {
        member_t *mm = member_by_name(f->who);
        if (!mm || fwd_addr(mm->ed, h[1] ? atoi(h + 1) : 1, f->h4, sizeof f->h4, f->h6, sizeof f->h6)) f->h4[0] = f->h6[0] = 0;
    } else if (!strcmp(h, "0.0.0.0")) { snprintf(f->h4, sizeof f->h4, "0.0.0.0"); snprintf(f->h6, sizeof f->h6, "::"); }
    else if (strchr(h, ':')) snprintf(f->h6, sizeof f->h6, "%s", h);
    else snprintf(f->h4, sizeof f->h4, "%s", h);
}

static int f_port(int k) { char h[64]; int p; return hostport(F[k].lspec, h, sizeof h, &p) ? -1 : p; }

static void f_show(int k, char *o, size_t cap)          /* "127.a.b.1:端口 [fd…::1]:端口" */
{
    int p = f_port(k);
    if (F[k].h4[0] && F[k].h6[0]) snprintf(o, cap, "%s:%d [%s]:%d", F[k].h4, p, F[k].h6, p);
    else if (F[k].h6[0]) snprintf(o, cap, "[%s]:%d", F[k].h6, p);
    else if (F[k].h4[0]) snprintf(o, cap, "%s:%d", F[k].h4, p);
    else snprintf(o, cap, "%s", F[k].lspec);
}

static void f_close(int k)
{
    if (F[k].fd >= 0) p_close(F[k].fd);
    if (F[k].fd6 >= 0) p_close(F[k].fd6);
    F[k].fd = F[k].fd6 = -1;
}

static void f_listen(int k)                             /* 开还没开的(IPv4、IPv6 各一个, 平级); 开不了的写进 lerr, 半分钟后再试 */
{
    fwd_t *f = &F[k]; char lo[100] = "", why[200] = "", e[200] = ""; int p = f_port(k);
    f_hosts(k);
    f->lerr[0] = 0;
    if (f->udp == FWD_AXIS_UDP && !has_feat(G.id.ed, AXIS_UDP_FEAT)) {
        snprintf(f->lerr, sizeof f->lerr, "本机版本未启用 AXIS UDP");
        f->retry = now_ms() + 30000;
        return;
    }
    if (!f->h4[0] && !f->h6[0]) { char w[32]; memcpy(w, f->who, sizeof w); snprintf(f->lerr, sizeof f->lerr, "名单里没有 %s 了", w); f->retry = now_ms() + 30000; return; }
    if (f->h4[0] && f->fd < 0 && !strncmp(f->h4, "127.", 4) && strcmp(f->h4, "127.0.0.1")) snprintf(lo, sizeof lo, "%s", f->h4);
    if (f->h6[0] && f->fd6 < 0 && !strncmp(f->h6, "fd", 2)) { size_t l = strlen(lo); snprintf(lo + l, sizeof lo - l, "%s%s", l ? " " : "", f->h6); }
    if (lo[0]) p_lo_addr(lo, 0, why, sizeof why);       /* 回环网卡上没有的先加(加不了的下面开不了, 原因在 why) */
    if (f->h4[0] && f->fd < 0) f->fd = f->udp ? p_udp_bind_on(f->h4, p) : p_listen(f->h4, p);
    if (f->h6[0] && f->fd6 < 0) f->fd6 = f->udp ? p_udp_bind_on(f->h6, p) : p_listen(f->h6, p);
    if (f->h4[0] && f->fd < 0) snprintf(e, sizeof e, "IPv4 %s:%d", f->h4, p);
    if (f->h6[0] && f->fd6 < 0) { size_t l = strlen(e); snprintf(e + l, sizeof e - l, "%s[%s]:%d", l ? "、IPv6 " : "IPv6 ", f->h6, p); }
    if (e[0]) { snprintf(f->lerr, sizeof f->lerr, "本机 %s %s 开不了(%s), 半分钟后再试", f->udp ? "UDP" : "TCP", e, why[0] ? why : "被占了?"); f->retry = now_ms() + 30000; }
    if (!f->last[0]) snprintf(f->last, sizeof f->last, "监听中, 还没人连");
}

static const char *f_protocol(const fwd_t *f)
{
    return f->udp == FWD_AXIS_UDP ? "UDP (AXIS)" : f->udp == FWD_UDP ? "UDP" : "TCP";
}

static void f_detach(int k)                             /* 这条转发的 UDP 会话不再归它(马上空闲回收); TCP 的流照旧(只用 fwd 报结果) */
{
    for (int si = 0; si < MAXS; si++) if (G.s[si].kind == S_INIT && G.s[si].dg && G.s[si].fwd == k + 1) { G.s[si].fwd = 0; G.s[si].idle = 0; }
}

/* 加一条(本地 host:lp, UDP 或 TCP, 对方服务 svc = 端口 / 局域网IP:端口); 同地址同端口同协议的覆盖("@" 地址还要同一台机器) */
static int f_add(const char *host, int lp, member_t *mm, int udp, const char *svc)
{
    char ls[64]; snprintf(ls, sizeof ls, "%s:%d", host, lp);
    int k = 0; for (; k < nf; k++) if (!strcmp(F[k].lspec, ls) && !!F[k].udp == !!udp && (ls[0] != '@' || !strcmp(F[k].who, mm->name))) break;
    if (k == nf) { if (nf >= MAXF) return -1; memset(&F[nf], 0, sizeof F[nf]); F[nf].fd = F[nf].fd6 = -1; nf++; }
    else { f_close(k); f_detach(k); }
    snprintf(F[k].lspec, sizeof F[k].lspec, "%s", ls); snprintf(F[k].who, sizeof F[k].who, "%s", mm->name);
    const char *prefix = udp == FWD_AXIS_UDP ? AXIS_UDP_REQ : udp == FWD_UDP ? "udp:" : "port:";
    F[k].udp = udp; snprintf(F[k].req, sizeof F[k].req, "%s%s", prefix, svc);
    F[k].n = 0; F[k].drop = 0; F[k].fail_at = 0; F[k].last[0] = 0;
    f_listen(k);
    char sh[120]; f_show(k, sh, sizeof sh);
    logf_("转发: 本机 %s %s → %s 的 %s", f_protocol(&F[k]), sh, mm->name, svc);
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
        int k = f_add(host, l[i], mm, u ? udp : FWD_TCP, sv);
        if (k < 0) { say(o, "ERR 最多 64 条转发\n"); return -1; }
        int dup = 0; for (int j = 0; j < nks; j++) dup |= ks[j] == k;
        if (!dup && nks < 64) ks[nks++] = k;
        n++;
    }
    return n;
}

/* 访客端 FWD ip 的一行: "  名字[/局域网IP]  IPv4  IPv6[  本机有转发]" */
static void ip_line(buf_t *o, member_t *mm, int n, const char *lanip, int used)
{
    char m[300], nm[64], a4[20], a6[48];
    if (fwd_addr(mm->ed, n, a4, sizeof a4, a6, sizeof a6)) return;
    if (n == 1) snprintf(nm, sizeof nm, "%s", mm->name); else snprintf(nm, sizeof nm, "%s/%s", mm->name, lanip[0] ? lanip : "?");
    snprintf(m, sizeof m, "  %-24s %-16s %-28s%s\n", nm, a4, a6, used ? "  本机有转发" : ""); say(o, m);
}

static int f_num(int k)                                 /* 这条转发听的是那台机器的几号地址(1 = 机器, 2.. = 设备); 不是 "@" 地址 0 */
{
    return F[k].lspec[0] != '@' ? 0 : F[k].lspec[1] != ':' ? atoi(F[k].lspec + 1) : 1;
}

static void f_lanip(int k, char *ip, size_t cap)        /* 对方服务是局域网设备时它的 IP, 否则 "" */
{
    const char *sv = strchr(F[k].req, ':') + 1, *c = strrchr(sv, ':');
    snprintf(ip, cap, "%.*s", c ? (int)(c - sv) : 0, sv);
}

void fwd_cmd(buf_t *o, const char *op, const char *a, const char *b, const char *c)
{
    char m[500];
    if (op && !strcmp(op, "add")) {                     /* a = 本地 "@[N]:端口列表" / "IP:端口列表" / "…:sunshine"; b = 机器; c = [udp: | both:]端口列表 / 局域网IP:端口列表, 或 sunshine */
        char host[64], lps[160]; const char *col = strrchr(a, ':');
        if (!col || (size_t)(col - a) >= sizeof host) { say(o, "ERR 本地端口不对\n"); return; }
        snprintf(host, sizeof host, "%.*s", (int)(col - a), a); snprintf(lps, sizeof lps, "%s", col + 1);
        member_t *mm = member_find(b);
        if (!mm) { snprintf(m, sizeof m, "ERR %s\n", member_miss(b)); say(o, m); return; }
        if (!memcmp(mm->ed, G.id.ed, 32)) { say(o, "ERR 不用转发到本机自己\n"); return; }
        if (host[0] == '@') { int nn = host[1] ? atoi(host + 1) : 1; if (nn < 1 || nn > 254) { say(o, "ERR 设备号不对\n"); return; } }
        else if (strcmp(host, "0.0.0.0")) {             /* 指定地址: IPv4 或 [IPv6] */
            char t[80], hh[64]; int pp; snprintf(t, sizeof t, "%s:1", host);
            if (hostport(t, hh, sizeof hh, &pp) || (!strchr(hh, ':') && (svc_spec(t, hh, sizeof hh, &pp) || !hh[0])) || (strchr(hh, ':') && host[0] != '['))
                { say(o, "ERR 本地地址写 IPv4 或 [IPv6](如 127.0.0.1:8080、[::1]:8080)\n"); return; }
        }
        int n, udp = 0, lanp = 0; nks = 0;
        if (!strcmp(lps, "sunshine") || !strcmp(c, "sunshine")) {
            n = f_add_list(o, host, SUNSHINE_TCP, mm, 1, 0, "", SUNSHINE_TCP);
            if (n >= 0) { int n2 = f_add_list(o, host, SUNSHINE_UDP, mm, 0, 1, "", SUNSHINE_UDP); n = n2 < 0 ? -1 : n + n2; }
            udp = 1;
        } else {
            int tcp = 1; const char *sv = c;
            if (!strncmp(sv, AXIS_UDP_REQ, sizeof AXIS_UDP_REQ - 1)) {
                if (!has_feat(G.id.ed, AXIS_UDP_FEAT)) { say(o, "ERR 本机版本未启用 AXIS UDP\n"); return; }
                tcp = 0; udp = FWD_AXIS_UDP; sv += sizeof AXIS_UDP_REQ - 1;
            } else if (!strncmp(sv, "udp:", 4)) { tcp = 0; udp = FWD_UDP; sv += 4; }
            else if (!strncmp(sv, "both:", 5)) { udp = FWD_UDP; sv += 5; }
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
            fwd_t *f = &F[ks[i]]; char sh[120]; f_show(ks[i], sh, sizeof sh);
            snprintf(m, sizeof m, "已开 %s %s → %s %s\n", f_protocol(f), sh, f->who, strchr(f->req, ':') + 1); say(o, m);
            if (f->lerr[0]) { snprintf(m, sizeof m, "  但%s\n", f->lerr); say(o, m); }
        }
        if (host[0] == '@' && nks) {
            fwd_t *f = &F[ks[0]];
            snprintf(m, sizeof m, "连 %s 或 %s 的这些端口就是连 %s%s%s 的(这是它的固定地址, 每台机器上都一样; 重启照旧; 收回: custhub forward del %s)\n",
                     f->h4, f->h6, mm->name, lanp ? " 局域网里的 " : "", lanp ? strchr(f->req, ':') + 1 : "", mm->name);
        } else snprintf(m, sizeof m, "连 %s 的这些端口就是连 %s 的(重启照旧; 列出: custhub forward; 收回: custhub forward del <本地端口>)\n", strcmp(host, "0.0.0.0") ? host : "本机任一地址", mm->name);
        say(o, m);
        if (lanp && !has_feat(mm->ed, "lanport")) say(o, "注意: 对方版本还不认局域网设备转发, 等它自动升级\n");
        if (udp == FWD_AXIS_UDP && !has_feat(mm->ed, AXIS_UDP_FEAT))
            say(o, "注意: 尚未确认对方支持 AXIS UDP，请确认对端运行 AXIS 试验版。\n");
        else if (udp == FWD_UDP && !has_feat(mm->ed, "udpfwd"))
            say(o, "注意: 对方版本还不支持 UDP 转发(udpfwd), 等它自动升级; 之前 UDP 包会丢掉, 列表里写原因\n");
        return;
    }
    if (op && !strcmp(op, "del")) {                     /* a = 本地端口列表 / IP:端口列表 / 机器名 / sunshine; 只给端口 = 所有地址上的这些端口 */
        member_t *dm = member_find(a); char dh[64] = ""; const char *ps = a, *col = strrchr(a, ':');
        if (!dm && col && (size_t)(col - a) < sizeof dh) { snprintf(dh, sizeof dh, "%.*s", (int)(col - a), a[0] == '[' ? a + 1 : a); ps = col + 1; char *e = strchr(dh, ']'); if (e) *e = 0; }
        int pl[64], np = dm ? 0 : plist(!strcmp(ps, "sunshine") ? SUNSHINE_TCP "," SUNSHINE_UDP : ps, pl, 64), hit = 0;
        if (np < 0) { say(o, "ERR 写本地端口(可以是列表 / 区间 / sunshine)、IP:端口 或 机器名\n"); return; }
        for (int k = 0; k < nf; k++) {
            int in = 0;
            if (dm) in = !strcmp(F[k].who, dm->name);
            else { if (dh[0] && strcmp(F[k].h4, dh) && strcmp(F[k].h6, dh)) continue;
                for (int i = 0; i < np; i++) in |= f_port(k) == pl[i]; }
            if (!in) continue;
            f_close(k);
            f_detach(k);
            for (int si = 0; si < MAXS; si++) if (G.s[si].kind == S_INIT && G.s[si].fwd == nf) G.s[si].fwd = k + 1;   /* 最后一条挪到 k: 它的流跟着改 */
            F[k--] = F[--nf]; hit++;
        }
        if (!hit) { say(o, "ERR 没有这条转发\n"); return; }
        if (conf_rewrite()) { say(o, "ERR 写不了 conf\n"); return; }
        logf_("转发收回: 本机端口 %s", a);
        snprintf(m, sizeof m, "已收回 %d 条(TCP 已经连着的不断)\n", hit); say(o, m); return;
    }
    if (op && !strcmp(op, "ip")) {                      /* 各台机器的地址(和本机转发用到的它的设备地址); a = 只要这一台, b = 只要它的 b 号地址 */
        int any = 0; member_t *one = a[0] ? member_find(a) : NULL;
        if (a[0] && !one) { snprintf(m, sizeof m, "ERR %s\n", member_miss(a)); say(o, m); return; }
        for (int i = 0; i < G.trust.n; i++) {
            member_t *mm = &G.trust.m[i];
            if (!memcmp(mm->ed, G.id.ed, 32) || (one && one != mm)) continue;
            any = 1;
            if (b[0]) { int nn = atoi(b); if (nn >= 1 && nn <= 254) ip_line(o, mm, nn, "", 0); continue; }
            int used = 0; for (int k = 0; k < nf; k++) used |= !strcmp(F[k].who, mm->name) && f_num(k) == 1;
            ip_line(o, mm, 1, "", used);
            for (int k = 0; k < nf; k++) {              /* 用到的设备地址(同一个号只列一次) */
                int nn = f_num(k), seen = 0; if (nn < 2 || strcmp(F[k].who, mm->name)) continue;
                for (int j = 0; j < k; j++) seen |= !strcmp(F[j].who, mm->name) && f_num(j) == nn;
                char lip[20]; f_lanip(k, lip, sizeof lip);
                if (!seen) ip_line(o, mm, nn, lip, 1);
            }
        }
        if (!any) say(o, a[0] ? "ERR 名单里没有这台机器\n" : "名单里没有别的机器\n");
        return;
    }
    if (!nf) { say(o, "本机没有转发。开: custhub forward <本地端口> <机器> <端口 | 局域网IP:端口> [--udp | --both] [--lan]; 串流整套: custhub forward sunshine <机器>\n"); return; }
    say(o, "本机的转发:\n");
    for (int k = 0; k < nf; k++) {
        char ex[80] = "", sh[120], le[180] = ""; f_show(k, sh, sizeof sh);
        if (F[k].udp) snprintf(ex, sizeof ex, "; 会话 %d 个, 丢包 %ld", hop_dg_count(k), F[k].drop);
        if (F[k].lerr[0]) snprintf(le, sizeof le, "; %s", F[k].lerr);
        snprintf(m, sizeof m, "  %s %-21s → %s %s  连过 %d 次; %s%s%s\n", f_protocol(&F[k]), sh, F[k].who, strchr(F[k].req, ':') + 1, F[k].n, F[k].last, ex, le); say(o, m);
    }
}

/* ---------- 事件循环 ---------- */
void fwd_poll_add(pfd_t *p, int *np, int *map)          /* 第 k 条: IPv4 监听 6000+k, IPv6 监听 6000+MAXF+k */
{
    int64_t now = now_ms(); static int64_t chk;
    if (now - chk > 10000) {                            /* 名单变了(号段可能挪了 / 机器移出): "@" 地址跟着换, 重开监听 */
        chk = now;
        for (int k = 0; k < nf; k++) if (F[k].lspec[0] == '@' && (F[k].fd >= 0 || F[k].fd6 >= 0)) {
            char o4[20], o6[48]; memcpy(o4, F[k].h4, sizeof o4); memcpy(o6, F[k].h6, sizeof o6);
            f_hosts(k);
            if (strcmp(o4, F[k].h4) || strcmp(o6, F[k].h6)) { f_close(k); f_detach(k); logf_("转发: %s 的地址变了(名单有变), 重开监听", F[k].who); f_listen(k); }
        }
    }
    for (int k = 0; k < nf; k++) {
        if (((F[k].h4[0] || !F[k].h6[0]) && F[k].fd < 0) || (F[k].h6[0] && F[k].fd6 < 0)) { if (now >= F[k].retry) f_listen(k); }
        if (F[k].fd >= 0) { p[*np].fd = F[k].fd; p[*np].ev = P_IN; map[(*np)++] = 6000 + k; }
        if (F[k].fd6 >= 0) { p[*np].fd = F[k].fd6; p[*np].ev = P_IN; map[(*np)++] = 6000 + MAXF + k; }
    }
}

static void udp_in(int k, int lfd)                      /* 本地客户端发来的数据报: 按源地址找 / 开会话, 送出去 */
{
    static uint8_t b[65536]; char from[64];
    for (int i = 0; i < 64; i++) {
        long r = p_udp_recvfrom(lfd, b, sizeof b, from, sizeof from);
        if (r == P_AGAIN) return;
        if (r < 0) continue;
        int si = hop_dg_find(k, from);
        if (si < 0) {
            member_t *mm = member_by_name(F[k].who);
            if (!mm || now_ms() - F[k].fail_at < 5000 || hop_dg_count(k) >= DGSESS) { F[k].drop++; continue; }   /* 刚失败过: 5 秒内不重开, 免得每个包都开一次 */
            if (rec_by_ed(mm->ed) && F[k].udp == FWD_AXIS_UDP && !has_feat(mm->ed, AXIS_UDP_FEAT)) {
                fwd_note(k, "对方未启用 AXIS UDP"); F[k].drop++; continue;
            }
            if (rec_by_ed(mm->ed) && F[k].udp == FWD_UDP && !has_feat(mm->ed, "udpfwd")) {
                fwd_note(k, "对方版本不支持 UDP 转发(udpfwd), 等它自动升级"); F[k].drop++; continue;
            }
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
    int six = k >= MAXF; if (six) k -= MAXF;
    if (k < 0 || k >= nf) return;
    int lfd = six ? F[k].fd6 : F[k].fd;
    if (lfd < 0) return;
    if (F[k].udp) { udp_in(k, lfd); return; }
    int fd = p_accept(lfd, NULL, 0);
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
    char h[64]; int p;
    int fd = k >= 0 && k < nf ? (peer[0] == '[' ? F[k].fd6 : F[k].fd) : -1;   /* 回给客户端: 从它进来的那个 socket(IPv4 / IPv6) */
    if (fd < 0 || hostport(peer, h, sizeof h, &p) || p_udp_sendto(fd, h, p, b, n)) { if (k >= 0 && k < nf) F[k].drop++; }
}

void fwd_drop(int k, long n) { if (k >= 0 && k < nf) F[k].drop += n; }
