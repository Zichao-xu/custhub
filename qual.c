/* 可达自检(design-v3 §0 第 14 条): 可达节点是功能, 节点自检有资质就开、没有就关, 名单不管
 *   资质 = 有别的节点从外面回连本机报出的地址成功(Noise 握手证明连到的就是本机), 并且过了观察期
 *   观察期: 回连一直通、在线一段时间(默认 5 分钟, 期间每分钟测一次; 上次就可达的免观察, 见地址簿)才在位置记录里声明"我是可达节点"
 *   复查: 默认每 10 分钟请一个连着的成员回连一次; 不通就撤掉声明、停止转发, 1 分钟后再试
 *   请别人测: F_PROBE(内容 = 本机监听端口, 或 conf announce 的整个地址); 对方用它看到的本机 IP 拼地址去拨, 回 F_PROBEA "ok 地址" / "no 原因"
 *   报到中的节点(还没批准)也能请可达节点测, 跑接入命令的人当场看到端口结果; 不算可达的报到节点发 "-", 可达节点就不等了
 *   双栈: IPv4、IPv6 分开测、分开观察、分开算可达(任一可达 = 可达节点); IPv4 经 IPv4 链路请人测, IPv6 经 IPv6 链路(没有就请报了有 IPv6 的成员拨整个地址) */
#include "mesh.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* 测不了的成员(在它那边看本机是局域网地址, 比如走了隧道): 一段时间内不再请它测 */
static struct { uint8_t ed[32]; int64_t until; } SK[16];
static int skipped(const uint8_t ed[32]) { int64_t now = now_ms(); for (int k = 0; k < 16; k++) if (SK[k].until > now && !memcmp(SK[k].ed, ed, 32)) return 1; return 0; }
static void skip_add(const uint8_t ed[32]) { int k = 0; while (k < 15 && SK[k].until > now_ms()) k++; memcpy(SK[k].ed, ed, 32); SK[k].until = now_ms() + 600000; }

static int64_t env_s(const char *k, long def)
{
    const char *e = getenv(k);
    long v = e ? atol(e) : 0;
    return (v > 0 ? v : def) * (int64_t)1000;
}

/* 免观察: 上次就是可达的(地址簿里有本机, 一测不通就删) / 名单里带地址的老写法 */
static int seeded(void)
{
    member_t *me = member_by_ed(G.id.ed);
    return me && (hint_addr(G.id.ed) || (me->relay && me->addr[0]));
}
static int seeded6(void) { return member_by_ed(G.id.ed) && hint_addr6(G.id.ed); }

int me_seed(void) { return seeded() || seeded6(); }

/* 观察期进度存 <目录>/obs(已观察的毫秒数): 观察期中重启(比如升级)接着算, 不从头来; 一测不通或已算可达就删 */
static int64_t obs_wrote;
static int64_t obs_saved(void)
{
    char p[300], t[32]; snprintf(p, sizeof p, "%s/obs", G.dir);
    long n = m_read(p, t, sizeof t - 1);
    if (n <= 0) return 0;
    t[n] = 0; long long v = atoll(t);
    return v > 0 ? (int64_t)v : 0;
}
static void obs_save(int64_t ms)
{
    char p[300], t[32]; snprintf(p, sizeof p, "%s/obs", G.dir);
    if (ms <= 0) { remove(p); return; }
    int n = snprintf(t, sizeof t, "%lld\n", (long long)ms);
    m_write(p, t, (size_t)n);
}

static void port_state(const char *fmt, const char *a, const char *b)   /* 端口检测结果, 有变化才写日志 */
{
    char t[sizeof G.port_state];
    snprintf(t, sizeof t, fmt, a, b);
    if (strcmp(t, G.port_state)) logf_("端口: %s", t);
    snprintf(G.port_state, sizeof G.port_state, "%s", t);
}

static void set_fam(int six, int on, const char *why)
{
    if (six) { if (!on) hint_note6(G.id.ed, NULL); else hint_note6(G.id.ed, G.pub6); }
    else if (!on) hint_note(G.id.ed, NULL);             /* 不可达了: 下次启动要重新过观察期 */
    else if (strcmp(relay_addr(), "-")) hint_note(G.id.ed, relay_addr());
    int *f = six ? &G.r6 : &G.r4;
    if (on == *f) return;
    *f = on;
    if (on) logf_("可达: 对外地址 %s(%s)", six ? G.pub6 : relay_addr(), why);
    else logf_("%s不可达: %s", six ? "IPv6 " : "", why);
    G.me_relay = G.r4 || G.r6 || G.r4m;
    G.mypub_ms = 0;                                    /* 位置记录马上重发 */
}
static void set_relay(int on, const char *why) { set_fam(0, on, why); }

static void port6_state(const char *t)
{
    if (strcmp(t, G.port6_state)) logf_("IPv6 端口: %s", t);
    snprintf(G.port6_state, sizeof G.port6_state, "%s", t);
}

/* ---------- UDP 入站验证: 和 TCP 回连测试一样, 别人真发进来才算数 ----------
 * 本机有 UPnP 的 UDP 映射时, 请一个连着的成员(不在同一局域网)往 公网IP:映射端口 发 'Q' + 8 字节暗号; 5 秒内收到 = UDP 入站开着
 * 通了每 10 分钟复查; 不通就不报这个映射(退回查映射 / 打洞), 并让 UPnP 自修, 1 分钟后再验 */
static uint8_t unonce[8]; static int uwait; static int64_t udeadline, unext;

void qual_uprobe_got(const uint8_t *pl, size_t n)
{
    if (!uwait || n != 8 || memcmp(pl, unonce, 8)) return;
    uwait = 0;
    char h[64]; int p; char a[80] = "";
    if (!hostport(relay_addr(), h, sizeof h, &p)) snprintf(a, sizeof a, "%s:%d", h, G.upnp_udp);
    if (!G.uin_ok) logf_("UDP 入站: %s 从外面进得来(UPnP 映射, 回连验证过)", a);
    G.uin_ok = 1; G.mypub_ms = 0;
    snprintf(G.uin_state, sizeof G.uin_state, "已开启(UPnP 映射): %s 从外面进得来", a);
    unext = now_ms() + env_s("CUSTHUB_MESH_PROBE_S", 600);
}

void qual_uprobe_in(int from, const uint8_t *pl, size_t n)
{
    char t[120], addr[80], h[64]; int p;                /* "地址 暗号(16 位十六进制)" */
    if (n == 0 || n >= sizeof t) return;
    memcpy(t, pl, n); t[n] = 0;
    char hex[20], alt[8] = ""; uint8_t m[9];
    if (sscanf(t, "%79s %19s %7s", addr, hex, alt) < 2 || strlen(hex) != 16 || hostport(addr, h, sizeof h, &p)) return;
    m[0] = 'Q';
    for (int k = 0; k < 8; k++) { unsigned v; if (sscanf(hex + 2 * k, "%2x", &v) != 1) return; m[k + 1] = (uint8_t)v; }
    (void)from;
    if (!strcmp(alt, "alt") || G.ufd < 0) { nat_send_alt(addr, m, sizeof m); return; }   /* 测 NAT 过滤: 换个端口发; 本机没开 UDP 也临时开一个发 */
    udp_raw(addr, m, sizeof m); udp_raw(addr, m, sizeof m);   /* 发两遍: 防丢一个包就误判 */
}

static void uprobe_tick(int64_t now)
{
    if (!G.upnp_port || !G.upnp_udp || G.ufd < 0) {   /* 没有 UDP 映射: 没有可验的 */
        if (G.uin_ok || G.uin_state[0]) { G.uin_ok = 0; G.uin_state[0] = 0; G.mypub_ms = 0; }
        uwait = 0; return;
    }
    if (uwait && now > udeadline) {
        uwait = 0;
        if (G.uin_ok) logf_("UDP 入站: UPnP 映射着, 外面发进来的包却收不到");
        G.uin_ok = 0; G.mypub_ms = 0;
        snprintf(G.uin_state, sizeof G.uin_state, "不通: UPnP 映射着, 外面发进来的包收不到(已让路由器重新映射)");
        unext = now + env_s("CUSTHUB_MESH_PROBE_RETRY_S", 60);
        upnp_repair();
    }
    if (uwait || now < unext) return;
    char h[64]; int p;
    if (hostport(relay_addr(), h, sizeof h, &p)) return;    /* 还不知道本机公网 IP */
    int best = -1;                                      /* 请人验: TCP 链路、对方看本机不是局域网地址的、可达的优先 */
    for (int i = 0; i < MAXC; i++) {
        conn_t *c = &G.c[i]; unsigned a = 0, b = 0;
        if (c->state != C_UP || c->closing || c->guest || c->udp || c->fam == 6 || !c->pm) continue;
        if (sscanf(c->addr, "%u.%u", &a, &b) == 2 && (a == 10 || (a == 172 && b >= 16 && b < 32) || (a == 192 && b == 168) || (a == 100 && b >= 64 && b < 128))) continue;
        rec_t *r = rec_by_ed(c->peer);                 /* 老版本不认 F_UPROBE(不会发包): 不请它, 免得升级途中误判不通 */
        if (!r || !has_feat(c->peer, "uprobe")) continue; /* 对方报了支持 UDP 入站验证才请它 */
        if (best < 0 || (c->peer_relay && !G.c[best].peer_relay)) best = i;
    }
    if (best < 0) { unext = now + 15000; if (!G.uin_ok) snprintf(G.uin_state, sizeof G.uin_state, "检测中(没有能帮忙验的成员)"); return; }
    rnd(unonce, 8);
    char m[160]; int k = snprintf(m, sizeof m, "%s:%d ", h, G.upnp_udp);
    for (int j = 0; j < 8; j++) k += snprintf(m + k, sizeof m - (size_t)k, "%02x", unonce[j]);
    conn_send(best, F_UPROBE, 0, m, (size_t)k);
    uwait = 1; udeadline = now + 5000;
    if (!G.uin_state[0]) snprintf(G.uin_state, sizeof G.uin_state, "检测中(UPnP 映射 %s:%d)", h, G.upnp_udp);
}

/* ---------- 回环自测: 用自己的对外地址给自己下一次接入脚本(GET /sh, 和新机器跑接入命令发的请求一样) ----------
 *   为什么: "外面连得进来"是别的机器从外面测的; 新机器也可能和本机在同一局域网, 路由器不做回流(hairpin)时
 *           它连本机的公网地址不通(比如家里的 NAS 接入, 命令里写的是同一个家的公网地址)
 *   新机器相对本机只有两种位置: 局域网外(回连测试已证明) / 局域网内(等价于本机自己从局域网里连对外地址) → 两样都通 = 哪里都连得到
 *   通过的地址族写进位置记录(|h=), 接入命令(app.c join_line)只挑通过的; 也顺带证明本机真能发接入脚本(有缓存的发布物)
 *   默认 5 分钟测一次, 不通 1 分钟后再测, 对外地址变了马上重测; CUSTHUB_HP_S 改间隔, CUSTHUB_HP_ADDR 指定拨哪(测试: 模拟路由器不回流) */
static struct { int fd, st, six; size_t n; char buf[64], addr[96]; int64_t t0, next[2]; char last[2][96]; } HP = { .fd = -1 };

static void hp_set(int six, int ok, const char *why)
{
    int *f = six ? &G.hp6 : &G.hp4;
    char t[sizeof G.hp_state];
    snprintf(t, sizeof t, "%s%s %s", six ? "IPv6 " : "", ok ? "通过" : "不通", why);
    if (ok != *f || strcmp(t, G.hp_state)) logf_("回环自测: %s", t);
    snprintf(G.hp_state, sizeof G.hp_state, "%s", t);
    if (ok != *f) { *f = ok; G.mypub_ms = 0; }        /* 位置记录马上重发 */
}

static void hp_done(int ok, const char *why)
{
    if (HP.fd >= 0) p_close(HP.fd);
    HP.fd = -1;
    hp_set(HP.six, ok, why);
    HP.next[HP.six] = HP.t0 + (ok ? env_s("CUSTHUB_HP_S", 300) : env_s("CUSTHUB_HP_RETRY_S", 60));
}

static void hp_tick(int64_t now)
{
    for (int six = 0; six < 2; six++) {                 /* 不可达的地址族: 没有对外地址可测, 自然不算 */
        const char *a = six ? relay_addr6() : G.r4 ? relay_addr() : "";
        if (!a[0] || !strcmp(a, "-")) { if (six ? G.hp6 : G.hp4) hp_set(six, 0, "不可达了"); HP.last[six][0] = 0; continue; }
        if (strcmp(a, HP.last[six])) { snprintf(HP.last[six], sizeof HP.last[six], "%s", a); HP.next[six] = 0; if (six ? G.hp6 : G.hp4) hp_set(six, 0, "对外地址变了, 重测"); }
    }
    if (HP.fd >= 0) {
        if (now - HP.t0 > 5000) { hp_done(0, "5 秒没回音"); return; }
        pfd_t q = { HP.fd, HP.st == 1 ? P_OUT : P_IN, 0 };
        if (p_poll(&q, 1, 0) <= 0) return;
        if (HP.st == 1) {
            int e = p_dial_result(HP.fd);
            if (e) { char w[160]; snprintf(w, sizeof w, "连不上 %s(%s; 路由器多半没开回流)", HP.addr, p_strerr(e)); hp_done(0, w); return; }
            char rq[200]; int n = snprintf(rq, sizeof rq, "GET /sh HTTP/1.0\r\nHost: %s\r\n\r\n", HP.last[HP.six]);
            if (p_send(HP.fd, rq, (size_t)n) != n) { hp_done(0, "发不出请求"); return; }
            HP.st = 2; return;
        }
        long r = p_recv(HP.fd, HP.buf + HP.n, sizeof HP.buf - 1 - HP.n);
        if (r == P_AGAIN) return;
        if (r > 0) HP.n += (size_t)r;
        HP.buf[HP.n] = 0;
        if (r > 0 && HP.n < 12) return;
        char w[160];
        if (!strncmp(HP.buf, "HTTP/1.0 200", 12) || !strncmp(HP.buf, "HTTP/1.1 200", 12)) { snprintf(w, sizeof w, "%s 从局域网里也下得到接入脚本", HP.last[HP.six]); hp_done(1, w); }
        else { char *e = strchr(HP.buf, '\r'); if (e) *e = 0; snprintf(w, sizeof w, "%s 连上了但没给接入脚本(%s)", HP.addr, HP.n ? HP.buf : "对方关了"); hp_done(0, w); }
        return;
    }
    for (int six = 0; six < 2; six++) {
        if (!HP.last[six][0] || now < HP.next[six]) continue;
        const char *t = getenv("CUSTHUB_HP_ADDR"); char h[80], why[120]; int port;
        snprintf(HP.addr, sizeof HP.addr, "%s", t && *t ? t : HP.last[six]);
        HP.six = six; HP.t0 = now; HP.n = 0; HP.st = 1;
        if (hostport(HP.addr, h, sizeof h, &port) || (HP.fd = p_dial(h, port, 1, why, sizeof why)) < 0) {
            HP.fd = -1; char w[200]; snprintf(w, sizeof w, "拨不出去 %s(%s)", HP.addr, why); hp_set(six, 0, w);
            HP.next[six] = now + env_s("CUSTHUB_HP_RETRY_S", 60);
        }
        return;
    }
}

void qual_tick(void)
{
    int64_t now = now_ms();
    if (G.relay_off) { snprintf(G.port_state, sizeof G.port_state, "本机设了 relay off(不对外)"); set_relay(0, "本机设了 relay off"); set_fam(1, 0, "本机设了 relay off"); return; }
    if (G.lfd6 < 0 && G.r6) { G.ok6_since = 0; set_fam(1, 0, "没在监听 IPv6"); }
    if (G.lfd < 0) { port_state("没在监听%s%s", "", ""); set_relay(0, "没在监听"); return; }
    if (G.probing && now > G.probe_deadline) {
        G.probing = 0;
        if (G.probe_fam == 6) { G.ok6_since = 0; G.probe6_next = now + env_s("CUSTHUB_MESH_PROBE_RETRY_S", 60); port6_state("不通: 测试没回音"); set_fam(1, 0, "回连测试没回音"); }
        else {
            G.ok_since = 0; obs_save(0); G.probe_next = now + env_s("CUSTHUB_MESH_PROBE_RETRY_S", 60);
            port_state("不通: 测试没回音%s%s", "", "");
            set_relay(0, "回连测试没回音");
            upnp_repair();
        }
    }
    if (G.ok6_since && !G.r6 && (seeded6() || now - G.ok6_since >= env_s("CUSTHUB_MESH_OBS_S", 300)))
    {
        set_fam(1, 1, seeded6() ? "上次就可达, 免观察" : "过了观察期");
        char m[200]; snprintf(m, sizeof m, "已开启: %s 从外面连得进来, 可达", G.pub6); port6_state(m);
    }
    if (G.ok_since && !G.me_relay && (seeded() || now - G.ok_since >= env_s("CUSTHUB_MESH_OBS_S", 300))) {
        set_relay(1, seeded() ? "上次就可达, 免观察" : "过了观察期");
        obs_save(0);
    }
    if (G.ok_since && !G.me_relay && now - obs_wrote >= 5000) { obs_wrote = now; obs_save(now - G.ok_since); }
    upnp_tick();                                       /* 路由器自动映射 / 续租(到点才真做) */
    uprobe_tick(now);
    hp_tick(now);
    if (G.probing) return;
    char pl[80]; int port = 0; char host[64];
    if (now >= G.probe_next) {                         /* IPv4: 经 IPv4 链路请人测, 可达节点优先 */
        int best = -1;
        for (int i = 0; i < MAXC; i++) {
            conn_t *c = &G.c[i];
            if (c->state != C_UP || c->closing || c->probe_for || c->probe_in || c->guest || c->udp || (c->fam == 6 && !G.announce[0]) || skipped(c->peer)) continue;
            unsigned a = 0, b = 0;                         /* 经局域网地址连着的: 对方看到的是本机局域网地址, 测出来不算数 */
            if (!G.announce[0] && sscanf(c->addr, "%u.%u", &a, &b) == 2 && (a == 10 || (a == 172 && b >= 16 && b < 32) || (a == 192 && b == 168) || (a == 100 && b >= 64 && b < 128))) continue;
            if (best < 0 || (c->peer_relay && !G.c[best].peer_relay)) best = i;
        }
        if (best < 0) return;
        if (G.announce[0]) snprintf(pl, sizeof pl, "%s", G.announce);
        else if (!hostport(G.lspec, host, sizeof host, &port)) snprintf(pl, sizeof pl, "%d", G.upnp_port ? G.upnp_port : port);
        else return;
        conn_send(best, F_PROBE, 0, pl, strlen(pl));
        G.probing = 1; G.probe_fam = 4; G.probe_conn = best; G.probe_deadline = now + 15000;
        return;
    }
    char v6[64];
    if (G.lfd6 < 0 || now < G.probe6_next || hostport(G.lspec6, host, sizeof host, &port)) return;
    if (!G.announce6[0] && local_ip6(v6, sizeof v6)) { G.probe6_next = now + 60000; if (G.r6) { G.ok6_since = 0; set_fam(1, 0, "本机没有 IPv6 了"); } port6_state("本机没有 IPv6 地址"); return; }
    int best = -1, whole = 0;                          /* IPv6: 有 IPv6 链路就经它(对方看到的就是本机 IPv6); 没有就请报了有 IPv6 的成员拨整个地址 */
    for (int i = 0; i < MAXC; i++) {
        conn_t *c = &G.c[i];
        if (c->state != C_UP || c->closing || c->probe_for || c->probe_in || c->guest) continue;
        rec_t *r = rec_by_ed(c->peer);
        int w = c->fam == 6 ? 2 : (r && r->addr6[0]) ? 1 : 0;
        if (w && (best < 0 || w > (G.c[best].fam == 6 ? 2 : 1))) best = i;
    }
    if (best < 0) { G.probe6_next = now + 60000; port6_state("没有能测 IPv6 的机器(网里还没有别的机器有 IPv6)"); return; }
    (void)whole;                                       /* 总是给整个地址: 对方看到的可能是临时地址(会换), 要测的是固定地址 */
    if (G.announce6[0]) snprintf(pl, sizeof pl, "%s", G.announce6);
    else snprintf(pl, sizeof pl, "[%s]:%d", v6, port);
    conn_send(best, F_PROBE, 0, pl, strlen(pl));
    G.probing = 1; G.probe_fam = 6; G.probe_conn = best; G.probe_deadline = now + 15000;
}

void qual_probe_ans(int from, const uint8_t *pl, size_t n)
{
    (void)from;
    if (!G.probing || n >= 150) return;
    char t[160]; memcpy(t, pl, n); t[n] = 0;
    int64_t now = now_ms();
    G.probing = 0;
    if (!strncmp(t, "skip ", 5)) {                       /* 对方测不了(在它那边看本机是局域网地址): 不算不通, 马上换一台 */
        if (from >= 0 && from < MAXC) skip_add(G.c[from].peer);
        if (G.probe_fam == 6) G.probe6_next = now; else G.probe_next = now;
        return;
    }
    if (G.probe_fam == 6) {
        char m[200];
        if (!strncmp(t, "ok ", 3) && addr_fam(t + 3) == 6) {
            if (!G.ok6_since) G.ok6_since = now;
            snprintf(G.pub6, sizeof G.pub6, "%s", t + 3);
            if (G.r6) hint_note6(G.id.ed, G.pub6);
            G.probe6_next = now + (G.r6 ? env_s("CUSTHUB_MESH_PROBE_S", 600) : env_s("CUSTHUB_MESH_PROBE_RETRY_S", 60));   /* 观察期中每分钟测一次 */
            snprintf(m, sizeof m, "已开启: %s 从外面连得进来%s", G.pub6, G.r6 ? ", 可达" : seeded6() ? "" : ", 观察期中");
            port6_state(m);
        } else {
            G.ok6_since = 0;
            G.probe6_next = now + env_s("CUSTHUB_MESH_PROBE_RETRY_S", 60);
            snprintf(m, sizeof m, "不通: %s(多半是路由器 / 光猫的 IPv6 防火墙挡了入站; 可选, 不开也能接入)", t[0] == 'n' && t[1] == 'o' && t[2] == ' ' ? t + 3 : t);
            port6_state(m);
            set_fam(1, 0, "回连测试不通");
        }
        return;
    }
    if (!strncmp(t, "ok ", 3)) {
        if (!G.ok_since) {
            int64_t had = G.me_relay ? 0 : obs_saved();  /* 观察期中重启过: 接着算 */
            G.ok_since = now - had;
            if (had) logf_("观察期接着算: 已观察 %lld 秒", (long long)(had / 1000));
        }
        if (!G.announce[0]) snprintf(G.pub_addr, sizeof G.pub_addr, "%s", t + 3);
        if (G.me_relay) hint_note(G.id.ed, relay_addr());   /* 地址变了跟着记 */
        G.probe_next = now + (G.r4 ? env_s("CUSTHUB_MESH_PROBE_S", 600) : env_s("CUSTHUB_MESH_PROBE_RETRY_S", 60));   /* 观察期中每分钟测一次 */
        port_state(G.upnp_port ? "已开启(UPnP 自动映射): %s 从外面连得进来%s" : "已开启: %s 从外面连得进来%s",
                   relay_addr(), G.me_relay ? ", 可达" : seeded() ? "" : ", 观察期中");
    } else {
        G.ok_since = 0; obs_save(0);
        G.probe_next = now + env_s("CUSTHUB_MESH_PROBE_RETRY_S", 60);
        char hint[200] = "", host[64], ip[48] = ""; int port = 0;
        if (!hostport(G.lspec, host, sizeof host, &port)) {   /* 告诉跑命令的人怎么手动开(可选) */
            if (upnp_lan_ip()[0]) snprintf(ip, sizeof ip, "%s", upnp_lan_ip()); else if (p_local_ip("8.8.8.8", ip, sizeof ip)) snprintf(ip, sizeof ip, "本机");
            unsigned a = 0, b = 0; sscanf(ip, "%u.%u", &a, &b);
            int lan = a == 10 || (a == 172 && b >= 16 && b < 32) || (a == 192 && b == 168) || (a == 100 && b >= 64 && b < 128) || ip[0] < '0' || ip[0] > '9';
            if (lan) snprintf(hint, sizeof hint, "; 想让这台机器帮忙转发, 请在路由器上把 TCP %d 映射到 %s:%d(可选, 不开也能接入)", port, ip, port);
            else snprintf(hint, sizeof hint, "; 本机就有公网地址 %s, 请检查本机防火墙是否放行 TCP %d(可选, 不开也能接入)", ip, port);
        }
        port_state("不通: %s%s", t[0] == 'n' && t[1] == 'o' && t[2] == ' ' ? t + 3 : t, hint);
        set_relay(0, "回连测试不通");
        upnp_repair();
    }
}

void qual_probe_in(int from, const uint8_t *pl, size_t n)
{
    if (n == 0 || n >= 70) return;
    char t[80], addr[80], host[64]; int port;
    memcpy(t, pl, n); t[n] = 0;
    if (!strcmp(t, "-")) { if (G.c[from].closing == 3) conn_finish(from); return; }   /* 对方不算可达, 不用测 */
    int k = 0;
    for (int i = 0; i < MAXC; i++) if (G.c[i].state != C_FREE && G.c[i].probe_for) k++;
    if (k >= 8) { const char *m = "no 测试方太忙"; conn_send(from, F_PROBEA, 0, m, strlen(m)); return; }
    if (strchr(t, ':')) snprintf(addr, sizeof addr, "%s", t);   /* 对方指定了整个地址(announce) */
    else {                                                     /* 用本机看到的对方 IP + 它的监听端口 */
        if (hostport(G.c[from].addr, host, sizeof host, &port)) return;
        unsigned a = 0, b = 0;                         /* 本机看对方是局域网地址(同一局域网 / 走了隧道): 测出来的不是它的公网入口, 叫它换一台 */
        if (sscanf(host, "%u.%u", &a, &b) == 2 && (a == 10 || (a == 172 && b >= 16 && b < 32) || (a == 192 && b == 168) || (a == 100 && b >= 64 && b < 128))) {
            char m[120]; snprintf(m, sizeof m, "skip 在我这边看你是局域网地址 %s", host);
            conn_send(from, F_PROBEA, 0, m, strlen(m)); return;
        }
        int p = atoi(t);
        if (p <= 0 || p > 65535) return;
        snprintf(addr, sizeof addr, strchr(host, ':') ? "[%s]:%d" : "%s:%d", host, p);
    }
    probe_dial(addr, G.c[from].hs.rs, from, F_PROBEA);
}
