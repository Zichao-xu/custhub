/* NAT 类型检测: 映射(端口随不随目的地变) + 过滤(谁发来的包进得来), 合起来判全锥 / 地址受限 / 端口受限 / 对称
 *   每轮另开一个临时 UDP 端口(和 UDP 链路那个分开: 那个跟所有在线成员都打过招呼, 测不出"陌生人发得进来吗")
 *   映射: 从临时端口给两台可达节点(公网 IP 各不相同)发 'W', 各回 'w' + 它看到的 "IP:端口"; 两个不一样 = 对称型
 *   过滤: 经已有链路请人往这个映射发 'Q' + 暗号(F_UPROBE, 5 秒内看收没收到)
 *     陌生地址: 请一台临时端口从没联系过的机器(IP 和问过的可达节点、本机都不同)从它自己的 UDP 端口发 → 收到 = 全锥
 *     同地址换端口: 请问过映射的可达节点 R1 另开一个端口发(F_UPROBE 带 "alt", 对方要报 natf 功能) → 收到 = 地址受限; 收不到 = 端口受限
 *   结论只在真收到包时往"更开放"判(不会把受限误判成全锥); 收不到可能是丢包, 所以没测到全锥的 10 分钟后再测, 测到了 30 分钟复查
 *   结果写进位置记录(|n=代码), 别的机器 inventory 能看到; 网络变了马上重测 */
#include "mesh.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fd = -1, port, phase, nr, got_full, got_alt, asked_full, asked_alt;
static char ra[2][64], rm[2][64], hh[2][64], hn[2][32], who_full[32];
static uint8_t nfull[8], nalt[8];
static int64_t deadline, next_w, next_round = 5000;
static int sent_w;
static char seen[16][48]; static int nseen;   /* 检测端口问过映射的可达节点 IP(端口固定, 跨轮次都算联系过; 网络变了清掉) */
/* 端口分配规律(对称型才测): 一口气开 NS 个临时端口、按顺序各给 R1 发 'W', 看 NAT 依次分的公网端口 */
#define NS 5
static int sfd[NS], slp[NS], smp[NS], s_re; static char symwhy[200];

static const char *codes[] = { "", "none", "full", "addr", "port", "sym", "rstr" };

const char *nat_code(int t) { return t > 0 && t < (int)(sizeof codes / sizeof *codes) ? codes[t] : ""; }
int nat_parse(const char *s) { for (int t = 1; t < (int)(sizeof codes / sizeof *codes); t++) if (!strcmp(s, codes[t])) return t; return 0; }

/* 给人看的: 短的(inventory 能力栏后面) / 长的(netcheck) */
const char *nat_short(int t)
{
    static const char *s[] = { "", "无NAT", "全锥", "地址受限", "端口受限", "对称", "受限" };
    return t > 0 && t < 7 ? s[t] : "";
}
static const char *nat_long(int t)
{
    switch (t) {
    case 1: return "没有 NAT(本机直接是公网地址)";
    case 2: return "全锥: 映射固定, 外面谁往这个映射发包都收得到(相当于公网入口)";
    case 3: return "地址受限锥: 映射固定, 只收本机联系过的 IP 发来的包(打洞容易)";
    case 4: return "端口受限锥: 映射固定, 只收本机联系过的 IP+端口 发来的包(打洞可以)";
    case 5: return "对称型: 每个目的地换一个映射(打洞难, 多半靠中转)";
    case 6: return "受限锥(没细分出是地址受限还是端口受限)";
    }
    return "";
}

static void close_fd(void)
{
    if (fd >= 0) p_close(fd);
    fd = -1; phase = 0;
    for (int k = 0; k < NS; k++) if (sfd[k] > 0) { p_close(sfd[k]); sfd[k] = 0; }
}

static int bind_rand(int *lp)
{
    for (int k = 0; k < 6; k++) { uint8_t r[2]; rnd(r, 2); *lp = 30000 + (r[0] << 8 | r[1]) % 30000; int f = p_udp_bind(*lp); if (f >= 0) return f; }
    return -1;
}

/* 规律: 保留本地端口 / 顺序(步长固定) / 大致顺序(有别的连接插队) / 随机; code 给机器看, out 给人看 */
void nat_alloc_judge(const int *lp, const int *mp, int n, char *code, size_t ccap, char *out, size_t ocap)
{
    int v[NS * 4], m = 0, keep = 1;
    for (int k = 0; k < n && m < NS * 4; k++) if (mp[k] > 0) { v[m++] = mp[k]; if (mp[k] != lp[k]) keep = 0; }
    if (m < 3) { snprintf(code, ccap, "?"); snprintf(out, ocap, "端口分配规律没测出来(回答太少)"); return; }
    if (keep) { snprintf(code, ccap, "keep"); snprintf(out, ocap, "端口分配: 保留本地端口(公网端口 = 本机端口)"); return; }
    int d0 = v[1] - v[0], same = 1, near = 1, dmin = d0, dmax = d0, lo = v[0], hi = v[0];
    for (int k = 1; k < m; k++) {
        int d = v[k] - v[k - 1];
        if (d != d0) same = 0;
        if (d < -50 || d > 50 || d == 0) near = 0;
        if (d < dmin) dmin = d;
        if (d > dmax) dmax = d;
        if (v[k] < lo) lo = v[k];
        if (v[k] > hi) hi = v[k];
    }
    if (same && d0 && d0 >= -16 && d0 <= 16) { snprintf(code, ccap, "seq:%d", d0); snprintf(out, ocap, "端口分配: 顺序(每次 %+d, 能预测下一个)", d0); }
    else if (near) { snprintf(code, ccap, "near:%d:%d", dmin, dmax); snprintf(out, ocap, "端口分配: 大致顺序(每次 %+d~%+d, 中间有别的连接插队)", dmin, dmax); }
    else { snprintf(code, ccap, "rand:%d-%d", lo, hi); snprintf(out, ocap, "端口分配: 随机(%d 个样本落在 %d~%d)", m, lo, hi); }
}

void nat_reset(void) { close_fd(); nseen = 0; next_round = now_ms() + 5000; }

static void finish(int t, const char *why, int64_t again)
{
    int64_t now = now_ms();
    if (t && t != G.nat) { logf_("NAT 类型: %s; %s", nat_long(t), why); G.mypub_ms = 0; }
    if (t) { G.nat = t; snprintf(G.nat_map, sizeof G.nat_map, "%s", rm[0]); G.nat_at = wall_ms(); }
    if (t || !G.nat) snprintf(G.nat_why, sizeof G.nat_why, "%s", why);   /* 这轮测不出: 留着上次的结论 */
    close_fd(); next_round = now + again;
}

/* 选可达节点: 有 IPv4 地址、公网 IP 和本机不同; 有直连且报了 natf 的排前面(它能帮忙测"同地址换端口") */
static int pick_relays(void)
{
    nr = 0;
    char me[64] = "", h[64]; int p;
    if (!hostport(G.upunch, h, sizeof h, &p) || !hostport(G.pub_addr, h, sizeof h, &p)) snprintf(me, sizeof me, "%s", h);
    for (int pass = 0; pass < 2 && nr < 2; pass++)
        for (int i = 0; i < G.nr && nr < 2; i++) {
            rec_t *r = &G.r[i]; char rh[64]; int rp;
            if (!r->relay || addr_fam(r->addr) != 4 || !member_by_ed(r->ed) || !memcmp(r->ed, G.id.ed, 32) || hostport(r->addr, rh, sizeof rh, &rp)) continue;
            if (me[0] && strncmp(me, "127.", 4) && !strcmp(rh, me)) continue;   /* 同一个 NAT 后面: 看到的是回环, 不准 */
            int good = conn_by_peer(r->ed) >= 0 && has_feat(r->ed, "natf");
            if (pass == 0 && !good) continue;
            if (pass == 1 && good) continue;
            int dup = 0; for (int k = 0; k < nr; k++) { char kh[64]; int kp; if (!hostport(ra[k], kh, sizeof kh, &kp) && !strcmp(kh, rh)) dup = 1; }
            if (!dup) snprintf(ra[nr++], sizeof ra[0], "%s", r->addr);
        }
    return nr;
}

static void hex8(char *o, const uint8_t n[8]) { for (int k = 0; k < 8; k++) sprintf(o + 2 * k, "%02x", n[k]); }

/* 映射有了: 请人发包测过滤 */
static void ask_filter(int64_t now)
{
    char mh[64]; int mp; hostport(rm[0], mh, sizeof mh, &mp);
    char rh[2][64] = { "", "" }; int rp;
    for (int k = 0; k < nr; k++) hostport(ra[k], rh[k], sizeof rh[k], &rp);
    char m[160], hx[17];
    /* 陌生地址: 直连着的成员, 它的公网 IP 和问过的可达节点、本机都不同(局域网 / CGNAT 地址连着的看不出公网 IP, 不请) */
    int nh = 0;
    /* 不是可达节点的优先: 检测端口只问可达节点映射, 从没联系过它们(跨轮次、重启后都成立); 可达节点只用没问过的 */
    for (int i = 0, pass = 0; pass < 2 && nh < 2; i = i + 1 < MAXC ? i + 1 : (pass++, 0)) {
        conn_t *c = &G.c[i]; char ch[64]; int cp;
        if (c->state == C_UP && (pass == 0) == !!ed_relay(c->peer)) continue;
        if (c->state != C_UP || c->closing || c->guest || !c->pm || !has_feat(c->peer, "uprobe") || hostport(c->addr, ch, sizeof ch, &cp) || addr_fam(c->addr) != 4 || ip_priv(ch)) continue;
        if (!strcmp(ch, mh) || !strcmp(ch, rh[0]) || !strcmp(ch, rh[1])) continue;
        int was = 0; for (int k = 0; k < nseen; k++) if (!strcmp(seen[k], ch)) was = 1;
        if (was) continue;
        int dup = 0; for (int k = 0; k < nh; k++) if (!strcmp(hh[k], ch)) dup = 1;
        if (dup) continue;
        snprintf(hn[nh], sizeof hn[0], "%s", c->pm->name); snprintf(hh[nh++], sizeof hh[0], "%s", ch);
        hex8(hx, nfull);
        int n = snprintf(m, sizeof m, "%s %s", rm[0], hx);
        conn_send(i, F_UPROBE, 0, m, (size_t)n);
        asked_full = 1;
    }
    /* 同地址换端口: 问过映射的可达节点另开一个端口发 */
    for (int k = 0; k < nr && !asked_alt; k++)
        for (int i = 0; i < MAXC; i++) {
            conn_t *c = &G.c[i]; rec_t *r = c->state == C_UP ? rec_by_ed(c->peer) : NULL;
            if (!r || c->closing || c->guest || !c->pm || strcmp(r->addr, ra[k]) || !has_feat(c->peer, "natf")) continue;
            hex8(hx, nalt);
            int n = snprintf(m, sizeof m, "%s %s alt", rm[0], hx);
            conn_send(i, F_UPROBE, 0, m, (size_t)n);
            asked_alt = 1; break;
        }
    phase = 2; deadline = now + 5000;
}

static void alloc_from_main(void)                       /* 锥型: 只看映射端口是不是本机端口 */
{
    char h[64]; int mp;
    if (hostport(rm[0], h, sizeof h, &mp)) return;
    snprintf(G.nat_alloc, sizeof G.nat_alloc, "%s", mp == port ? "keep" : "");
}

static void judge(void)
{
    alloc_from_main();
    char mh[64]; int mp; hostport(rm[0], mh, sizeof mh, &mp);
    char ips[16][48]; int ni = p_local_ipv4s(ips, 16), local = 0;
    for (int k = 0; k < ni; k++) if (!strcmp(ips[k], mh) && mp == port) local = 1;
    char why[160];
    if (local && !getenv("CUSTHUB_NATF_FAKE")) {         /* 映射就是本机地址: 没有 NAT */
        snprintf(why, sizeof why, "%s", got_full ? "外面谁发都收得到" : asked_full ? "外面没联系过的发不进来(本机防火墙?)" : "");
        finish(1, why, 1800000); return;
    }
    if (got_full) { snprintf(why, sizeof why, "映射 %s, %s 从没联系过的地址发进来了", rm[0], who_full); finish(2, why, 1800000); return; }
    if (!asked_full && !asked_alt) { finish(0, "没有能帮忙发包的机器(要一台直连着、公网 IP 和可达节点不同的)", 600000); return; }
    if (got_alt) { snprintf(why, sizeof why, "映射 %s, 可达节点换个端口发进得来, 陌生地址发不进来", rm[0]); finish(3, why, 600000); return; }
    if (asked_alt) { snprintf(why, sizeof why, "映射 %s, 只有联系过的 IP+端口 发得进来", rm[0]); finish(4, why, 600000); return; }
    snprintf(why, sizeof why, "映射 %s, 陌生地址发不进来(能帮忙换端口测的可达节点没有)", rm[0]);
    finish(6, why, 600000);
}

static void rx(void)
{
    static char b[256]; char from[64];
    for (int k = 0; k < 32; k++) {
        long n = p_udp_recvfrom(fd, b, sizeof b - 1, from, sizeof from);
        if (n == P_AGAIN || n < 0) return;
        if (n < 1) continue;
        b[n] = 0;
        if (b[0] == 'w' && phase == 1) {
            char h[64]; int p;
            if (hostport(b + 1, h, sizeof h, &p) || ip_priv(h)) continue;
            for (int j = 0; j < nr; j++) if (!strcmp(ra[j], from) && !rm[j][0]) snprintf(rm[j], sizeof rm[j], "%s", b + 1);
        }
        if (b[0] == 'Q' && n == 9) {
            char fh[64]; int fp; if (hostport(from, fh, sizeof fh, &fp)) continue;
            if (!memcmp(b + 1, nfull, 8)) {                /* 再核一遍: 真是从没联系过的 IP 来的 */
                int known = 0; for (int j = 0; j < nr; j++) { char rh[64]; int rp; if (!hostport(ra[j], rh, sizeof rh, &rp) && !strcmp(rh, fh)) known = 1; }
                if (!known && !got_full) { got_full = 1; snprintf(who_full, sizeof who_full, "%s", "别的机器"); for (int j = 0; j < 2; j++) if (!strcmp(hh[j], fh)) snprintf(who_full, sizeof who_full, "%s", hn[j]); }
            }
            if (!memcmp(b + 1, nalt, 8)) { int same = 0; for (int j = 0; j < nr; j++) if (!strcmp(ra[j], from)) same = 1; if (!same) got_alt = 1; }
        }
    }
}

void nat_tick(void)
{
    int64_t now = now_ms();
    if (!member_by_ed(G.id.ed) || getenv("CUSTHUB_NATF_OFF")) return;
    if (fd >= 0) rx();
    if (phase == 1) {
        int have = 0; for (int j = 0; j < nr; j++) if (rm[j][0]) have++;
        if (have < nr && now < deadline) {
            if (now >= next_w && sent_w < 4) { for (int j = 0; j < nr; j++) if (!rm[j][0]) { char h[64]; int p; if (!hostport(ra[j], h, sizeof h, &p)) p_udp_sendto(fd, h, p, "W", 1); } sent_w++; next_w = now + 700; }
            return;
        }
        if (!have) { finish(0, "可达节点的 UDP 端口都没回(UDP 出不去?)", 600000); return; }
        if (!rm[0][0]) { snprintf(rm[0], sizeof rm[0], "%s", rm[1]); snprintf(ra[0], sizeof ra[0], "%s", ra[1]); rm[1][0] = 0; nr = 1; }
        if (nr == 2 && rm[1][0] && strcmp(rm[0], rm[1])) {
            char why[200], h0[64], h1[64]; int p0, p1;
            hostport(rm[0], h0, sizeof h0, &p0); hostport(rm[1], h1, sizeof h1, &p1);
            if (strcmp(h0, h1)) snprintf(why, sizeof why, "两台可达节点看到的出口 IP 都不一样(%s / %s), 疑似走了代理或多条线路分流", rm[0], rm[1]);
            else snprintf(why, sizeof why, "两台可达节点看到的映射不一样(%s / %s)", rm[0], rm[1]);
            snprintf(symwhy, sizeof symwhy, "%s", why);
            for (int k = 0; k < NS; k++) { int f = bind_rand(&slp[k]); sfd[k] = f >= 0 ? f : 0; smp[k] = 0; }
            char h[64]; int p; hostport(ra[0], h, sizeof h, &p);
            for (int k = 0; k < NS; k++) if (sfd[k] > 0) p_udp_sendto(sfd[k], h, p, "W", 1);   /* 背靠背按顺序发, 少让别的连接插队 */
            phase = 3; s_re = 0; deadline = now + 1500; next_w = now + 700;
            return;
        }
        ask_filter(now);
        if (!asked_full && !asked_alt) judge();
        return;
    }
    if (phase == 2) { if (now >= deadline || got_full) judge(); return; }
    if (phase == 3) {
        static char b[128]; char from[64], h[64]; int p, have = 0;
        for (int k = 0; k < NS; k++) if (sfd[k] > 0) {
            long n = p_udp_recvfrom(sfd[k], b, sizeof b - 1, from, sizeof from);
            if (n > 1 && b[0] == 'w' && !strcmp(from, ra[0])) { b[n] = 0; if (!hostport(b + 1, h, sizeof h, &p)) smp[k] = p; }
            if (smp[k]) have++;
        }
        if (have < NS && now >= next_w && !s_re && !hostport(ra[0], h, sizeof h, &p)) {   /* 丢了的补发一次(映射不变) */
            s_re = 1; for (int k = 0; k < NS; k++) if (sfd[k] > 0 && !smp[k]) p_udp_sendto(sfd[k], h, p, "W", 1);
        }
        if (have < NS && now < deadline) return;
        char code[40], t[120]; nat_alloc_judge(slp, smp, NS, code, sizeof code, t, sizeof t);
        snprintf(G.nat_alloc, sizeof G.nat_alloc, "%s", code);
        char why[340]; snprintf(why, sizeof why, "%s; %s", symwhy, t);
        finish(5, why, 1800000); return;
    }
    if (now < next_round) return;
    if (pick_relays() < 1) { next_round = now + 30000; return; }
    const char *e = getenv("CUSTHUB_NATF_PORT");
    char lh[64]; int lp = 0, fixed = 0;
    if (e) { port = atoi(e); fd = p_udp_bind(port); }
    else if (G.lfd >= 0 && !G.relay_off && !hostport(G.lspec, lh, sizeof lh, &lp) && lp > 0 && lp < 65534) {
        /* 开着监听的: 固定用 监听端口 + 2, 本机防火墙放行它(和监听端口一样); 随机端口会被本机防火墙挡, 把全锥测成端口受限 */
        static int opened; port = lp + 2;
        if (opened != port) { p_open_port(port, "udp", "custhub_nat"); opened = port; }
        fd = p_udp_bind(port); fixed = fd >= 0;
        if (fd < 0) fd = bind_rand(&port);
    } else fd = bind_rand(&port);
    if (fd < 0) { next_round = now + 60000; return; }
    if (!fixed) nseen = 0;                               /* 随机端口: 每轮都是新的, 不用记 */
    for (int k = 0; k < nr; k++) { char h[64]; int p; if (hostport(ra[k], h, sizeof h, &p)) continue; int d = 0; for (int j = 0; j < nseen; j++) if (!strcmp(seen[j], h)) d = 1; if (!d && nseen < 16) snprintf(seen[nseen++], sizeof seen[0], "%s", h); }
    memset(rm, 0, sizeof rm); memset(hh, 0, sizeof hh);
    got_full = got_alt = asked_full = asked_alt = 0; who_full[0] = 0;
    rnd(nfull, 8); rnd(nalt, 8);
    phase = 1; sent_w = 0; next_w = now; deadline = now + 3000;
}

/* 替别人测: F_UPROBE 带 "alt" = 另开一个端口发(测对方是不是只认 IP+端口) */
void nat_send_alt(const char *addr, const uint8_t *m, size_t n)
{
    char h[64]; int p;
    if (hostport(addr, h, sizeof h, &p)) return;
    int s = p_udp_bind(0);
    if (s < 0) return;
    p_udp_sendto(s, h, p, m, n); p_udp_sendto(s, h, p, m, n);
    p_close(s);
}

void nat_text(buf_t *o)
{
    char t[700];
    if (G.nat) {
        long ago = (long)((wall_ms() - G.nat_at) / 60000);
        snprintf(t, sizeof t, "NAT 类型: %s(%s; %ld 分钟前测)\n", nat_long(G.nat), G.nat_why, ago);
    } else snprintf(t, sizeof t, "NAT 类型: %s\n", phase ? "检测中" : G.nat_why[0] ? G.nat_why : "还没测");
    if (G.nat >= 2 && G.nat <= 4 && !strcmp(G.nat_alloc, "keep")) { size_t l = strlen(t); snprintf(t + l, sizeof t - l, "端口分配: 保留本地端口(公网端口 = 本机端口)\n"); }
    buf_add(o, t, strlen(t));
}
