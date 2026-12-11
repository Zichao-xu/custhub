/* 找人: 成员名单(主钥匙 SSHSIG 签, 版本只升不降) + 位置记录(节点自签, 序号大者胜), 两者都在链路上互传
 * 名单格式:
 *   custhub-mesh-trust <版本>
 *   node  <名字> <公钥 base64>
 *   relay <名字> <公钥 base64> <地址:端口>
 *   --end--
 *   -----BEGIN SSH SIGNATURE----- …(ssh-keygen -Y sign -n custhub-mesh-trust)
 * 位置记录: rec <公钥> <序号> <relay|node> <对外地址|-> <挂着的可达节点,…|-> <各可达节点状态,…|-> <版本> <签名> */
#include "mesh.h"
#include "axis_udp.h"
#include "vendor/monocypher-ed25519.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int sshsig_verify(const char *armored, const uint8_t *msg, size_t mlen, const char *ns, uint8_t (*keys)[32], int nkeys);

#define NS "custhub-mesh-trust"

const char *name_of(const uint8_t ed[32])
{
    static char ring[4][40]; static int k;
    member_t *m = member_by_ed(ed);
    char *o = ring[k++ & 3];
    if (m) snprintf(o, 40, "%s", m->name);
    else { char id[9]; short_id(ed, id); snprintf(o, 40, "?%s", id); }
    return o;
}

member_t *member_by_ed(const uint8_t ed[32])
{
    for (int i = 0; i < G.trust.n; i++) if (!memcmp(G.trust.m[i].ed, ed, 32)) return &G.trust.m[i];
    return NULL;
}
member_t *member_by_x(const uint8_t x[32])
{
    for (int i = 0; i < G.trust.n; i++) if (!memcmp(G.trust.m[i].x, x, 32)) return &G.trust.m[i];
    return NULL;
}
member_t *member_by_name(const char *name)
{
    for (int i = 0; i < G.trust.n; i++) if (!strcmp(G.trust.m[i].name, name)) return &G.trust.m[i];
    return NULL;
}
rec_t *rec_by_ed(const uint8_t ed[32])
{
    for (int i = 0; i < G.nr; i++) if (!memcmp(G.r[i].ed, ed, 32)) return &G.r[i];
    return NULL;
}

static int ok_name(const char *s)
{
    if (!*s || strlen(s) >= 32) return 0;
    for (; *s; s++) if (!((*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z') || (*s >= '0' && *s <= '9') || *s == '-' || *s == '_')) return 0;
    return 1;
}

int mtrust_parse(const char *text, size_t len, trust_t *t, const uint8_t master[32])
{
    if (len >= MAXTEXT) return -1;
    char buf[MAXTEXT];
    memcpy(buf, text, len); buf[len] = 0;
    char *end = strstr(buf, "\n--end--\n");
    if (!end || strncmp(buf, NS " ", strlen(NS) + 1)) return -1;
    size_t dlen = (size_t)(end - buf) + 9;
    uint8_t mk[1][32]; memcpy(mk[0], master, 32);
    if (!sshsig_verify(buf + dlen, (const uint8_t *)buf, dlen, NS, mk, 1)) return -1;
    memset(t, 0, sizeof *t);
    buf[dlen] = 0;
    char *save = NULL;
    for (char *ln = m_tok(buf, "\n", &save); ln; ln = m_tok(NULL, "\n", &save)) {
        char a[24], nm[40], k[64], ad[64];
        int f = sscanf(ln, "%23s %39s %63s %63s", a, nm, k, ad);
        if (!strcmp(a, NS)) { t->ver = atol(nm); continue; }
        if (!strcmp(a, "--end--")) break;
        int relay = !strcmp(a, "relay");                   /* 老写法 relay; 新写法 node 后面跟地址 = 种子线索 */
        if ((!relay && strcmp(a, "node")) || f < 3 || (relay && f < 4) || !ok_name(nm) || t->n >= MAXM) return -1;
        if (!relay && f >= 4 && strncmp(ad, "host=", 5)) relay = 1;
        member_t *m = &t->m[t->n++];
        snprintf(m->name, sizeof m->name, "%s", nm);
        if (b64_decode(k, strlen(k), m->ed, 32) != 32) return -1;
        ed_to_x(m->ed, m->x);
        m->relay = relay;
        if (relay) snprintf(m->addr, sizeof m->addr, "%s", ad);
        const char *h = strstr(ln, " host=");               /* 备注: 老版本按空格只读前 4 段, 多出来的不认也不报错 */
        if (h) sscanf(h + 6, "%63s", m->host);
    }
    if (t->ver <= 0) return -1;
    memcpy(t->text, text, len); t->tlen = len;
    return 0;
}

static void recompute_role(void) { }                  /* 可达节点不再由名单决定(qual.c 自检) */

/* 本机报给别人的功能: FEATURES; 测试用 CUSTHUB_TEST_NOFEAT=功能 装成不支持它(模拟旧版本对端) */
const char *my_feats(void)
{
    static char b[200]; static int done;
    if (done) return b;
    done = 1; snprintf(b, sizeof b, "%s%s", FEATURES,
                       axis_udp ? "," AXIS_UDP_FEAT "," AXIS_UDP_AUTO_FEAT : "");
    const char *e = getenv("CUSTHUB_TEST_NOFEAT"); size_t n = e ? strlen(e) : 0;
    char *p = n ? strstr(b, e) : NULL;
    if (p && (p == b || p[-1] == ',') && (p[n] == ',' || !p[n])) { if (p[n]) memmove(p, p + n + 1, strlen(p + n + 1) + 1); else if (p > b) p[-1] = 0; else *p = 0; }
    return b;
}

int has_feat(const uint8_t ed[32], const char *f)
{
    const char *list = !memcmp(ed, G.id.ed, 32) ? my_feats() : NULL;
    rec_t *r = list ? NULL : rec_by_ed(ed);
    if (!list) list = r ? r->feats : "";
    size_t n = strlen(f);
    for (const char *p = list; (p = strstr(p, f)); p += n)
        if ((p == list || p[-1] == ',') && (p[n] == ',' || !p[n])) return 1;
    return 0;
}

int ed_relay(const uint8_t ed[32])
{
    member_t *m = member_by_ed(ed);
    if (!m) return 0;
    rec_t *r = rec_by_ed(ed);
    return (r && r->relay) || (m->relay && m->addr[0]);
}

int mtrust_apply(const char *text, size_t len, const char *from)
{
    static trust_t nt;
    if (mtrust_parse(text, len, &nt, G.master)) { logf_("%s 给的名单验签不过, 丢弃", from); return -1; }
    if (nt.ver <= G.trust.ver) return 0;
    long old = G.trust.ver;
    int was_member = member_by_ed(G.id.ed) != NULL;
    G.trust = nt;
    char p[300]; snprintf(p, sizeof p, "%s/trust", G.dir);
    m_write(p, G.trust.text, G.trust.tlen);
    logf_("名单 v%ld → v%ld(来自 %s)", old, G.trust.ver, from);
    recompute_role();
    relay_sync();
    if (!was_member && member_by_ed(G.id.ed)) {         /* 刚被批准: 报到时的链路在可达节点那边还算报到, 断掉马上按成员重新接入 */
        member_t *me = member_by_ed(G.id.ed);
        if (me) snprintf(G.name, sizeof G.name, "%s", me->name);
        logf_("已被批准(名单 v%ld 里有本机, 名字 %s), 重新接入", G.trust.ver, G.name);
        for (int i = 0; i < MAXC; i++) if (G.c[i].state != C_FREE && G.c[i].initiator && !G.c[i].guest && !G.c[i].probe_for) conn_close(i, "被批准, 重新接入");
    }
    else if (member_by_ed(G.id.ed) && strcmp(G.name, member_by_ed(G.id.ed)->name)) {   /* 被改名了: 本机跟着改 */
        logf_("本机改名: %s → %s", G.name, member_by_ed(G.id.ed)->name);
        snprintf(G.name, sizeof G.name, "%s", member_by_ed(G.id.ed)->name);
    }
    for (int i = 0; i < MAXC; i++) {
        conn_t *c = &G.c[i];
        if (c->state == C_FREE || c->closing || (c->guest && !c->initiator)) continue;   /* 访客链路不靠名单 */
        c->pm = member_by_ed(c->peer);
        if (!c->pm) { conn_close(i, "已从名单移除"); continue; }
        c->peer_relay = ed_relay(c->peer);
    }
    for (int i = 0; i < G.nr; i++) if (!member_by_ed(G.r[i].ed)) { G.r[i] = G.r[--G.nr]; i--; }
    targets_sync();
    for (int t = 0; t < G.nt; t++) if (G.t[t].conn < 0) { G.t[t].next_try = 0; G.t[t].backoff = 1000; }   /* 新名单 = 新线索, 马上重试 */
    for (int i = 0; i < MAXC; i++) if (G.c[i].state == C_UP) conn_send(i, F_TRUST, 0, G.trust.text, G.trust.tlen);
    return 1;
}

/* ---------- 地址簿: 可达节点由表现决定(自检过了就在记录里声明), 名单不再写地址 ----------
 * 见过谁声明可达就记下它的地址(本机可达时也记自己), 存 <目录>/peers("<公钥> <地址>" 每行一个);
 * 重启后拿它找人, 发种子时附上(新机器从哪台下载都能连上所有可达的); 地址错了也无妨, 握手认公钥 */
static void hints_save(void)
{
    char p[300], o[MAXM * 200]; size_t n = 0;
    snprintf(p, sizeof p, "%s/peers", G.dir);
    for (int i = 0; i < G.nh; i++) {
        char b[48]; b64_encode(G.h[i].ed, 32, b);
        n += (size_t)snprintf(o + n, sizeof o - n, "%s %s%s%s\n", b, G.h[i].addr[0] ? G.h[i].addr : "-", G.h[i].addr6[0] ? " " : "", G.h[i].addr6);
    }
    if (n) m_write(p, o, n); else remove(p);
}

/* 一行 "<公钥> <IPv4 地址或 -> [<IPv6 地址>]" → 地址簿(种子 hint 行、peers 文件同一格式; 老版本只读前两段) */
static int hint_line(const char *l, hint_t *h)
{
    char kb[64], a4[64] = "", a6[80] = "";
    memset(h, 0, sizeof *h);
    if (sscanf(l, "%63s %63s %79s", kb, a4, a6) < 2 || b64_decode(kb, strlen(kb), h->ed, 32) != 32) return -1;
    if (strcmp(a4, "-") && addr_fam(a4) == 4) snprintf(h->addr, sizeof h->addr, "%s", a4);
    if (addr_fam(a6) == 6) snprintf(h->addr6, sizeof h->addr6, "%s", a6);
    return h->addr[0] || h->addr6[0] ? 0 : -1;
}

void hints_load(void)
{
    char p[300], t[MAXM * 200]; G.nh = 0;
    snprintf(p, sizeof p, "%s/peers", G.dir);
    long n = m_read(p, t, sizeof t - 1);
    if (n > 0) {
        t[n] = 0; char *sv = NULL;
        for (char *l = m_tok(t, "\n", &sv); l && G.nh < MAXM; l = m_tok(NULL, "\n", &sv)) if (!hint_line(l, &G.h[G.nh])) G.nh++;
        return;
    }
    for (int i = 0; i < G.trust.n && G.nh < MAXM; i++)   /* 老机器第一次: 名单里的老地址起头 */
        if (G.trust.m[i].relay && G.trust.m[i].addr[0]) { memset(&G.h[G.nh], 0, sizeof G.h[0]); memcpy(G.h[G.nh].ed, G.trust.m[i].ed, 32); snprintf(G.h[G.nh].addr, sizeof G.h[0].addr, "%s", G.trust.m[i].addr); G.nh++; }
    if (G.nh) hints_save();
}

static hint_t *hint_find(const uint8_t ed[32]) { for (int i = 0; i < G.nh; i++) if (!memcmp(G.h[i].ed, ed, 32)) return &G.h[i]; return NULL; }
const char *hint_addr(const uint8_t ed[32]) { hint_t *h = hint_find(ed); return h && h->addr[0] ? h->addr : NULL; }
const char *hint_addr6(const uint8_t ed[32]) { hint_t *h = hint_find(ed); return h && h->addr6[0] ? h->addr6 : NULL; }

static void hint_set(const uint8_t ed[32], const char *addr, int six)
{
    if (addr && (!addr[0] || !strcmp(addr, "-") || strchr(addr, ' ') || strchr(addr, ',') || addr_fam(addr) != (six ? 6 : 4))) return;
    hint_t *h = hint_find(ed);
    char *f = h ? (six ? h->addr6 : h->addr) : NULL; size_t fc = six ? sizeof G.h[0].addr6 : sizeof G.h[0].addr;
    if (!addr) {
        if (!h || !f[0]) return;
        f[0] = 0;
        if (!h->addr[0] && !h->addr6[0]) *h = G.h[--G.nh];
        hints_save(); return;
    }
    if (strlen(addr) >= fc || (h && !strcmp(f, addr))) return;
    if (!h) { if (G.nh >= MAXM) return; h = &G.h[G.nh++]; memset(h, 0, sizeof *h); memcpy(h->ed, ed, 32); f = six ? h->addr6 : h->addr; }
    snprintf(f, fc, "%s", addr);
    hints_save();
}
void hint_note(const uint8_t ed[32], const char *addr) { hint_set(ed, addr, 0); }
void hint_note6(const uint8_t ed[32], const char *addr6) { hint_set(ed, addr6, 1); }

size_t hints_text(char *o, size_t cap)
{
    size_t n = 0;                                       /* 本机在前: 新机器就是从这台下载的, 多半连得上 */
    for (int pass = 0; pass < 2; pass++) for (int i = 0; i < G.nh && n + 200 < cap; i++) {
        if (!member_by_ed(G.h[i].ed) || (!memcmp(G.h[i].ed, G.id.ed, 32)) == pass) continue;
        char b[48]; b64_encode(G.h[i].ed, 32, b);
        n += (size_t)snprintf(o + n, cap - n, "hint %s %s%s%s\n", b, G.h[i].addr[0] ? G.h[i].addr : "-", G.h[i].addr6[0] ? " " : "", G.h[i].addr6);
    }
    if (n < cap) o[n] = 0;
    return n;
}

int hint_import(const char *line) { hint_t h; if (hint_line(line, &h)) return 0;
    int got = 0;
    if (h.addr[0] && (!hint_addr(h.ed) || strcmp(hint_addr(h.ed), h.addr))) { hint_note(h.ed, h.addr); got++; }
    if (h.addr6[0] && (!hint_addr6(h.ed) || strcmp(hint_addr6(h.ed), h.addr6))) { hint_note6(h.ed, h.addr6); got++; }
    return got; }

void targets_sync(void)
{
    static target_t old[MAXT]; int no = G.nt;
    memcpy(old, G.t, sizeof old);
    G.nt = 0;
    /* 候选 = 位置记录里声明了可达的成员 + 地址簿里有的(+ 名单里带地址的老写法); 挂之前自己连一次, 握手就是确认 */
    for (int i = 0; i < G.trust.n && G.nt < MAXT; i++) {
        member_t *m = &G.trust.m[i];
        const char *ha = hint_addr(m->ed), *h6 = hint_addr6(m->ed);
        rec_t *r = rec_by_ed(m->ed);
        const char *a6 = r && r->addr6[0] == '[' ? r->addr6 : h6 ? h6 : "";   /* IPv6 可达地址: 记录里自报的先用 */
        int has_ep = r && r->eps[0];                     /* 报了局域网端点的成员也连(多端点: 都试一遍, 通的留下) */
        if ((!ed_relay(m->ed) && !ha && !a6[0] && !has_ep) || !memcmp(m->ed, G.id.ed, 32)) continue;
        target_t *t = &G.t[G.nt++];
        int found = 0;
        for (int k = 0; k < no; k++) if (!memcmp(old[k].ed, m->ed, 32)) { *t = old[k]; found = 1; break; }
        if (!found) { memset(t, 0, sizeof *t); memcpy(t->ed, m->ed, 32); t->conn = t->conn6 = -1; t->backoff = t->back6 = 1000; snprintf(t->why, sizeof t->why, "未连"); snprintf(t->why6, sizeof t->why6, "未连"); }
        snprintf(t->name, sizeof t->name, "%s", m->name);
        t->direct = !ed_relay(m->ed) && !ha && !a6[0];
        int nep = 0; char eb[200]; snprintf(eb, sizeof eb, "%s", has_ep ? r->eps : "");
        char *esv = NULL;
        for (char *e = m_tok(eb, ",", &esv); e && nep < 4; e = m_tok(NULL, ",", &esv)) if (addr_fam(e) == 4) snprintf(t->ep[nep++], sizeof t->ep[0], "%s", e);
        if (nep != t->nep && t->conn < 0) { t->next_try = 0; t->backoff = 1000; }
        t->nep = nep;
        if (strcmp(t->addr6, a6)) {
            if (found && a6[0]) logf_("%s IPv6 地址 %s", m->name, a6);
            snprintf(t->addr6, sizeof t->addr6, "%s", a6);
            if (t->conn6 < 0) { t->next6 = 0; t->back6 = 1000; }
        }
        const char *addr = ha ? ha : m->addr;              /* 不可达的成员 addr 为空, 只试端点 */
        if (r && r->relay && strcmp(r->addr, "-") && addr_fam(r->addr) == 4) addr = r->addr;   /* 可达节点自报的地址先试 */
        /* 自报的可能过时(可达节点又搬了、记录还在), 地址簿 / 老名单的也可能过时: 不同就轮流试 */
        const char *alt = ha && strcmp(addr, ha) ? ha : m->addr[0] && strcmp(addr, m->addr) ? m->addr : "";
        snprintf(t->alt, sizeof t->alt, "%s", alt);
        if (strcmp(t->addr, addr)) {
            if (found) logf_("%s 地址 %s → %s", m->name, t->addr, addr);
            snprintf(t->addr, sizeof t->addr, "%s", addr);
            if (t->conn < 0) { t->next_try = 0; t->backoff = 1000; }
        }
    }
    /* 正在拨的链路记的是旧下标, 重新对上 */
    for (int i = 0; i < MAXC; i++) if (G.c[i].state != C_FREE) G.c[i].target = -1;
    for (int t = 0; t < G.nt; t++) if (G.t[t].conn >= 0) {
        if (G.c[G.t[t].conn].state == C_FREE) G.t[t].conn = -1; else G.c[G.t[t].conn].target = t;
    }
    for (int t = 0; t < G.nt; t++) if (G.t[t].conn6 >= 0) {
        if (G.c[G.t[t].conn6].state == C_FREE) G.t[t].conn6 = -1; else G.c[G.t[t].conn6].target = t;
    }
}

/* 本机是什么机器: 平台|机器名|系统|机型, 只算一次; 空格换成 _、逗号换成 .(记录里按空格分段) */
const char *my_info(void)
{
    static char inf[120];                               /* 记录一整行最长 800, 留够余量 */
    if (inf[0]) return inf;
    char host[64], os[96], model[96], raw[400];
    p_hostname(host, sizeof host); p_machine(os, sizeof os, model, sizeof model);
    snprintf(raw, sizeof raw, "%s|%.40s|%.50s|%.50s", p_plat(), host, os, model);
    size_t o = 0;
    for (const char *c = raw; *c && o + 1 < sizeof inf; c++) {
        char ch = *c;
        if (ch == ' ' || ch == '\t') ch = '_';
        if (ch == ',') ch = '.';                          /* 逗号是记录里可达节点列表的分隔符(Mac15,6 → Mac15.6) */
        if (ch == '\r' || ch == '\n' || (unsigned char)ch < 32) continue;
        inf[o++] = ch;
    }
    inf[o] = 0;
    return inf;
}

/* ---------- 位置记录 ---------- */
static int rec_parse(const char *line, size_t n, rec_t *r)
{
    if (n >= sizeof r->line) return -1;
    char b[800]; memcpy(b, line, n); b[n] = 0;
    char *sp = strrchr(b, ' ');
    if (!sp) return -1;
    uint8_t sig[64];
    if (b64_decode(sp + 1, strlen(sp + 1), sig, 64) != 64) return -1;
    char f[8][320]; int k = 0;
    char tmp[800]; memcpy(tmp, b, (size_t)(sp - b)); tmp[sp - b] = 0;
    char *save = NULL;
    for (char *t = m_tok(tmp, " ", &save); t && k < 8; t = m_tok(NULL, " ", &save)) snprintf(f[k++], 320, "%s", t);
    if (k != 8 || strcmp(f[0], "rec")) return -1;
    memset(r, 0, sizeof *r);
    if (b64_decode(f[1], strlen(f[1]), r->ed, 32) != 32) return -1;
    if (crypto_ed25519_check(sig, r->ed, (const uint8_t *)b, (size_t)(sp - b))) return -1;
    r->seq = strtoull(f[2], NULL, 10);
    r->relay = !strcmp(f[3], "relay");
    snprintf(r->addr, sizeof r->addr, "%s", f[4]);
    snprintf(r->relays, sizeof r->relays, "%s", f[5]);
    snprintf(r->status, sizeof r->status, "%s", f[6]);
    char *bar = strchr(f[7], '|');                       /* 版本|平台|机器名|系统|机型: 老版本只认前面的版本号 */
    if (bar) {
        *bar = 0;
        char *s6 = strstr(bar + 1, "|6=");                /* 机器信息后面跟 |e=<局域网端点> |6=<IPv6 地址 / -> */
        if (s6) { *s6 = 0; snprintf(r->addr6, sizeof r->addr6, "%s", s6 + 3); }
        char *su = strstr(bar + 1, "|u=");
        if (su) { *su = 0; snprintf(r->upunch, sizeof r->upunch, "%s", su + 3); }
        char *sp = strstr(bar + 1, "|p=");
        if (sp) { *sp = 0; snprintf(r->punch, sizeof r->punch, "%s", sp + 3); }
        char *se = strstr(bar + 1, "|e=");               /* 从右往左切: …|f=功能|e=端点 */
        if (se) { *se = 0; snprintf(r->eps, sizeof r->eps, "%s", se + 3); }
        char *sf = strstr(bar + 1, "|f=");
        if (sf) { *sf = 0; snprintf(r->feats, sizeof r->feats, "%s", sf + 3); }
        char *sn = strstr(bar + 1, "|n=");               /* 机器信息后面: |m=1(IPv4 地址是映射入口) |n=NAT 类型 */
        if (sn) { *sn = 0; r->nat = nat_parse(sn + 3); }
        char *sh = strstr(bar + 1, "|h=");               /* |m=…|h=46: 回环自测通过的地址族 */
        r->hp[0] = 0; if (sh) { *sh = 0; snprintf(r->hp, sizeof r->hp, "%s", sh + 3); }
        char *sm = strstr(bar + 1, "|m=");
        if (sm) { *sm = 0; r->mapped = sm[3] == '1'; }
        snprintf(r->info, sizeof r->info, "%s", bar + 1);
    }
    snprintf(r->ver, sizeof r->ver, "%s", f[7]);
    memcpy(r->line, line, n); r->line[n] = 0;
    return 0;
}

static void flood(int except, const char *line)
{
    for (int i = 0; i < MAXC; i++) if (i != except && G.c[i].state == C_UP) conn_send(i, F_REC, 0, line, strlen(line));
}

void disc_rec_in(int from, const char *line, size_t n)
{
    rec_t r;
    if (rec_parse(line, n, &r)) return;
    member_t *m = member_by_ed(r.ed);
    if (!m || !memcmp(r.ed, G.id.ed, 32)) return;
    rec_t *cur = rec_by_ed(r.ed);
    if (cur && r.seq <= cur->seq) return;
    int fresh = !cur;
    if (!cur) { if (G.nr >= MAXR) return; cur = &G.r[G.nr++]; }
    int changed = fresh ? (r.relay || r.addr6[0] == '[' || r.eps[0]) : (r.relay != cur->relay || (r.relay && strcmp(cur->addr, r.addr)) || strcmp(cur->addr6, r.addr6) || strcmp(cur->eps, r.eps) || strcmp(cur->upunch, r.upunch));   /* 可达声明 / 端点有变 */
    r.rx_ms = now_ms();
    *cur = r;
    hint_note(r.ed, r.relay && addr_fam(r.addr) == 4 ? r.addr : NULL);   /* 地址簿跟着它自己的声明走: 重启 / 发种子用 */
    hint_note6(r.ed, r.addr6[0] == '[' ? r.addr6 : NULL);
    rel_saw(r.ver);
    if (changed) {
        targets_sync();
        for (int i = 0; i < MAXC; i++) if (G.c[i].state == C_UP && !memcmp(G.c[i].peer, r.ed, 32)) G.c[i].peer_relay = ed_relay(r.ed);
    }
    flood(from, cur->line);
}

void disc_on_up(int i)
{
    conn_send(i, F_TRUST, 0, G.trust.text, G.trust.tlen);
    for (int k = 0; k < G.nr; k++) conn_send(i, F_REC, 0, G.r[k].line, strlen(G.r[k].line));
    G.mypub_ms = 0;                                    /* 下一轮立刻重发自己的记录 */
}

static void clean(char *s) { for (; *s; s++) if (*s == ' ' || *s == ',' || *s == ':') *s = '_'; }

/* 谁都连不上(地址簿空了 / 全过时, 名单也没地址: 比如离线很久、升级前后名单变了): 去发布源取种子, 读里面的可达地址(和更新的名单) */
static void seed_import(const char *path)
{
    static char t[MAXTEXT + MAXM * 200 + 1024];
    long n = m_read(path, t, sizeof t - 1);
    if (n <= 0 || strncmp(t, "custhub-seed v1\n", 16)) return;
    t[n] = 0;
    char *tr = strstr(t, "\n--trust--\n");
    if (!tr) return;
    *tr = 0;
    mtrust_apply(tr + 11, strlen(tr + 11), "发布的种子");
    int got = 0;
    for (char *h = strstr(t, "\nhint "); h; h = strstr(h + 1, "\nhint ")) {
        char l[300]; size_t ll = strcspn(h + 6, "\n"); if (ll >= sizeof l) continue;
        memcpy(l, h + 6, ll); l[ll] = 0;
        uint8_t ed[32]; char kb[64];
        if (sscanf(l, "%63s", kb) != 1 || b64_decode(kb, strlen(kb), ed, 32) != 32 || !member_by_ed(ed) || !memcmp(ed, G.id.ed, 32)) continue;
        got += hint_import(l);
    }
    logf_("谁都连不上: 从发布的种子里拿到 %d 个新的可达地址", got);
    if (got) { targets_sync(); for (int k = 0; k < G.nt; k++) if (G.t[k].conn < 0) { G.t[k].next_try = 0; G.t[k].backoff = 1000; } }
}

static void lonely_tick(int any_up, int64_t now)
{
    static int h = -1, k = 0; static int64_t next;
    char path[300]; snprintf(path, sizeof path, "%s/seed.tmp", G.dir);
    if (h >= 0) { int r = p_fetch_poll(h); if (r) { h = -1; if (r == 1) seed_import(path); remove(path); } return; }
    long ls = atol(getenv("CUSTHUB_MESH_LONELY_S") ? getenv("CUSTHUB_MESH_LONELY_S") : "60");
    if (any_up || now - G.last_up_ms < ls * 1000 || now < next) return;
    char url[400]; const char *base = getenv("CUSTHUB_REL_URL");
    if (!base && G.relbase[0]) base = G.relbase;
    static const char *pre[] = { "", "https://ghfast.top/", "https://gh-proxy.com/" };
    if (base) snprintf(url, sizeof url, "%scusthub3.seed", base);
    else if (G.github[0]) snprintf(url, sizeof url, "%shttps://github.com/%s/releases/latest/download/custhub3.seed", pre[k++ % 3], G.github);
    else return;
    next = now + ls * 2000;
    h = p_fetch_start(url, path);
}

void disc_tick(void)
{
    int64_t now = now_ms();
    char relays[160] = "", status[320] = "", body[900], b64[48];
    int any_up = 0;
    for (int m = 0; m < G.trust.n; m++)                  /* 挂在 = 本机所有直连的成员(主动连的、对方连来的、打洞的、UDP): 别人选路时可以经本机中转 */
        if (memcmp(G.trust.m[m].ed, G.id.ed, 32) && conn_by_peer(G.trust.m[m].ed) >= 0 && strlen(relays) + strlen(G.trust.m[m].name) + 2 < sizeof relays) {
            any_up = 1; if (relays[0]) strcat(relays, ","); strcat(relays, G.trust.m[m].name);
        }
    for (int t = 0; t < G.nt; t++) {
        int up = conn_by_peer(G.t[t].ed) >= 0;
        char why[100]; snprintf(why, sizeof why, "%s", up ? "up" : G.t[t].why); clean(why);
        char item[140]; snprintf(item, sizeof item, "%s%s:%s", status[0] ? "," : "", G.t[t].name, why);
        strncat(status, item, sizeof status - strlen(status) - 1);
    }
    if (any_up) G.last_up_ms = now;
    lonely_tick(any_up, now);
    { const char *e = getenv("CUSTHUB_MESH_LONELY_S"); long ls = e ? atol(e) : 60;
      dht_tick(!any_up && now - G.last_up_ms >= ls * 1000);     /* DHT: 发布本机入口; 孤立时查别人的(dht.c) */
      dns_tick(!any_up && now - G.last_up_ms >= ls * 1000); }   /* DNS TXT: 孤立时查(dnsseed.c) */
    b64_encode(G.id.ed, 32, b64);
    /* 地址: IPv4 可达报 IPv4, 只有 IPv6 可达报 IPv6; IPv6 另外跟在机器信息后面(|6=地址, 有 IPv6 出口但连不进来 = -) */
    static char v6[64]; static int has6, v6_gen; static int64_t v6_at;
    if (!v6_at || now - v6_at > 30000 || v6_gen != G.net_gen) { v6_at = now; v6_gen = G.net_gen; has6 = G.announce6[0] || !local_ip6(v6, sizeof v6); }   /* 本机有没有 IPv6 出口, 半分钟看一次 */
    char six[96] = "";
    if (G.r6) snprintf(six, sizeof six, "|6=%s", G.pub6); else if (has6) snprintf(six, sizeof six, "|6=-");
    static char eps[200]; static int64_t ep_at; static int ep_gen;         /* 局域网端点: 本机各局域网 IPv4 + 监听端口(监听所有地址时), 半分钟看一次 */
    if (!ep_at || now - ep_at > 30000 || ep_gen != G.net_gen) {
        ep_at = now; ep_gen = G.net_gen; eps[0] = 0;
        char h[64]; int lp = 0;
        if (G.lfd >= 0 && !G.relay_off && !hostport(G.lspec, h, sizeof h, &lp) && !strcmp(h, "0.0.0.0")) {
            char ips[16][48]; int ni = p_local_ipv4s(ips, 16), ne = 0;
            for (int k = 0; k < ni && ne < 4; k++) {
                unsigned a, b, c, d;
                if (sscanf(ips[k], "%u.%u.%u.%u", &a, &b, &c, &d) != 4 || !(a == 10 || (a == 172 && b >= 16 && b < 32) || (a == 192 && b == 168))) continue;
                size_t l = strlen(eps); snprintf(eps + l, sizeof eps - l, "%s%s:%d", ne ? "," : "|e=", ips[k], lp); ne++;
            }
        }
    }
    char pun[160] = ""; if (G.punch[0] && !G.r4) snprintf(pun, sizeof pun, "|p=%s", G.punch);
    if (G.upunch[0]) { size_t l = strlen(pun); snprintf(pun + l, sizeof pun - l, "|u=%s", G.upunch); }
    /* |m=映射入口 |h=回环自测通过的地址族 |n=NAT 类型: 老版本从右往左先切 |n= 再切 |m=, 只看 |m= 后第一个字 → 有 |h= 时总带 |m=0/1 放它前面, 老版本连 |h= 一起丢掉 */
    int hp4 = G.hp4 && G.r4, hp6 = G.hp6 && G.r6, mp = G.r4m && !G.r4;
    char nt[32] = ""; if (mp || hp4 || hp6) snprintf(nt, sizeof nt, "|m=%d", mp); if (hp4 || hp6) { size_t l = strlen(nt); snprintf(nt + l, sizeof nt - l, "|h=%s%s", hp4 ? "4" : "", hp6 ? "6" : ""); }
    if (G.nat) { size_t l = strlen(nt); snprintf(nt + l, sizeof nt - l, "|n=%s", nat_code(G.nat)); }
    /* 整条记录 = "rec <公钥> <序号> " + 正文 + " <签名>", 收方(各版本)最多收 799 字节: 正文最多 RECBODY; 超了先去掉状态里的 ":up"(和"挂在"重复), 还超就状态写 - */
    for (int pass = 0; pass < 3; pass++) {
        if (pass == 1) {                                 /* 只留没连上的 */
            char only[320] = ""; for (int t = 0; t < G.nt; t++) if (conn_by_peer(G.t[t].ed) < 0) {
                char why[100]; snprintf(why, sizeof why, "%s", G.t[t].why); clean(why);
                char item[140]; snprintf(item, sizeof item, "%s%s:%s", only[0] ? "," : "", G.t[t].name, why);
                strncat(only, item, sizeof only - strlen(only) - 1);
            }
            snprintf(status, sizeof status, "%s", only);
        }
        if (pass == 2) status[0] = 0;
        int bn = snprintf(body, sizeof body, "%s %s %s %s %s|%s%s|f=%s%s%s%s", G.me_relay ? "relay" : "node",
             G.r4 ? relay_addr() : G.r4m ? G.map_addr : G.r6 ? G.pub6 : "-", relays[0] ? relays : "-", status[0] ? status : "-", CH_VERSION, my_info(), nt, my_feats(), eps, pun, six);
        if (bn >= 0 && bn <= RECBODY) break;
        static int told; if (pass == 2 && !told++) logf_("位置记录太长(%d 字节), 状态和后面的字段可能不全", bn);
    }
    if (strcmp(body, G.mybody) || now - G.mypub_ms > 20000) {
        uint64_t wall = (uint64_t)wall_ms();
        G.myseq = wall > G.myseq ? wall : G.myseq + 1;
        char full[800], sigb[100]; uint8_t sig[64];
        int n = snprintf(full, sizeof full, "rec %s %llu %s", b64, (unsigned long long)G.myseq, body);
        crypto_ed25519_sign(sig, G.id.edsk, (const uint8_t *)full, (size_t)n);
        b64_encode(sig, 64, sigb);
        snprintf(full + n, sizeof full - (size_t)n, " %s", sigb);
        snprintf(G.mybody, sizeof G.mybody, "%s", body);
        G.mypub_ms = now;
        flood(-1, full);
    }
    /* 兜底: 节点一台可达节点都挂不上超过 10 秒 → 读兜底来源的名单; 可达节点每 10 秒看一次(管理员放新名单的地方)
     * 来源是本地文件: 客户机守护从中转 HTTP 取来放这里, 中转上是管理员 put 的那份; 以后加 GitHub Release */
    if (G.fallback[0] && now - G.last_fb_ms > 10000 && (G.me_relay || (!any_up && now - G.last_up_ms > 10000))) {
        G.last_fb_ms = now;
        static char t[MAXTEXT];
        long n = m_read(G.fallback, t, sizeof t);
        if (n > 0) {
            int r = mtrust_apply(t, (size_t)n, "兜底来源");
            if (r != 0 || !G.me_relay) logf_("查兜底来源: %s", r > 0 ? "拿到新名单" : r == 0 ? "没有更新的" : "验签不过");
        }
    }
}

/* ---------- 待批准查询: 只回答主钥匙当场签过的请求(5 分钟内), 名单外机器的名字和来源地址不外泄给其他成员 ---------- */
#define PNS "custhub-mesh-pending"
void disc_pendq(int from, const uint8_t *pl, size_t n)
{
    if (n > 4000) return;                               /* 每个节点都收报到(新机器连得上谁就找谁), 都有待批准 */
    char t[4096]; memcpy(t, pl, n); t[n] = 0;
    char *nl = strchr(t, '\n');
    long long ts;
    if (!nl || sscanf(t, PNS " %lld", &ts) != 1) return;
    long long now = wall_ms() / 1000;
    uint8_t mk[1][32]; memcpy(mk[0], G.master, 32);
    if (ts < now - 300 || ts > now + 300 || !sshsig_verify(nl + 1, (const uint8_t *)t, (size_t)(nl - t + 1), PNS, mk, 1)) {
        logf_("%s 的待批准查询没有有效的主钥匙签名, 不答", name_of(G.c[from].peer)); return;
    }
    static char p[300], body[60000];
    snprintf(p, sizeof p, "%s/pending", G.dir);
    long bn = m_read(p, body, sizeof body);
    conn_send(from, F_PENDA, 0, body, bn > 0 ? (size_t)bn : 0);
}

void disc_penda(int from, const uint8_t *pl, size_t n)
{
    if (G.pq_fd <= 0 || !G.c[from].pm) return;
    char t[60001]; size_t k = n < 60000 ? n : 60000; memcpy(t, pl, k); t[k] = 0;
    char *sv = NULL;
    for (char *l = m_tok(t, "\n", &sv); l; l = m_tok(NULL, "\n", &sv)) {
        char o[700]; int on = snprintf(o, sizeof o, "%s %s\n", name_of(G.c[from].peer), l);
        buf_add(&G.pq_out, o, (size_t)on);
    }
    G.pq_wait--;
}

void disc_pend_tick(void)
{
    if (G.pq_fd <= 0 || (G.pq_wait > 0 && now_ms() < G.pq_deadline)) return;
    p_block(G.pq_fd);
    if (G.pq_wait > 0) { const char *w = "# 有节点没回答(超时)\n"; p_send(G.pq_fd, w, strlen(w)); }
    if (G.pq_out.len) p_send(G.pq_fd, G.pq_out.p, G.pq_out.len);
    p_close(G.pq_fd); G.pq_fd = 0; buf_free(&G.pq_out);
}

int mesh_conf_load(const char *dir)
{
    if (strlen(dir) >= sizeof G.dir - 40) { fprintf(stderr, "节点目录太长(最多 %d 个字节): %s\n", (int)sizeof G.dir - 40, dir); return -1; }
    snprintf(G.dir, sizeof G.dir, "%s", dir);
    char p[300], t[4096];
    snprintf(p, sizeof p, "%s/node.key", dir);
    if (ident_load(p, &G.id)) { fprintf(stderr, "读不了 %s(先 mesh keygen)\n", p); return -1; }
    snprintf(p, sizeof p, "%s/conf", dir);
    if (m_read(p, t, sizeof t) < 0) { fprintf(stderr, "读不了 %s\n", p); return -1; }
    int have_master = 0;
    char *save = NULL;
    for (char *ln = m_tok(t, "\n", &save); ln; ln = m_tok(NULL, "\n", &save)) {
        char k[16], v[300];
        if (sscanf(ln, "%15s %299[^\n]", k, v) != 2) continue;
        if (!strcmp(k, "name")) snprintf(G.name, sizeof G.name, "%s", v);
        else if (!strcmp(k, "listen")) snprintf(G.listen, sizeof G.listen, "%s", v);
        else if (!strcmp(k, "announce")) snprintf(G.announce, sizeof G.announce, "%s", v);
        else if (!strcmp(k, "listen6")) snprintf(G.listen6, sizeof G.listen6, "%s", v);
        else if (!strcmp(k, "announce6")) snprintf(G.announce6, sizeof G.announce6, "%s", v);
        else if (!strcmp(k, "ctl")) snprintf(G.ctl, sizeof G.ctl, "%s", v);
        else if (!strcmp(k, "fallback")) snprintf(G.fallback, sizeof G.fallback, "%s", v);
        else if (!strcmp(k, "dump")) G.dump = atoi(v);
        else if (!strcmp(k, "relay")) G.relay_off = !strcmp(v, "off");
        else if (!strcmp(k, "upnp")) G.upnp_off = !strcmp(v, "off");
        else if (!strcmp(k, "proxy")) { const char *h = strncmp(v, "http://", 7) ? v : v + 7; snprintf(G.proxy, sizeof G.proxy, "%s", h); char *e = strchr(G.proxy, '/'); if (e) *e = 0; }
        else if (!strcmp(k, "github")) snprintf(G.github, sizeof G.github, "%s", v);
        else if (!strcmp(k, "dnsseed")) snprintf(G.dnsseed, sizeof G.dnsseed, "%s", v);
        else if (!strcmp(k, "dns_server")) snprintf(G.dns_server, sizeof G.dns_server, "%s", v);
        else if (!strcmp(k, "release_base")) snprintf(G.relbase, sizeof G.relbase, "%s", v);
        else if (!strcmp(k, "hello")) snprintf(G.hello, sizeof G.hello, "%s", v);
        else if (!strcmp(k, "log")) log_open(v);
        else if (!strcmp(k, "master")) have_master = !ssh_pub(v, G.master);
        else if (!strcmp(k, "allow")) {
            char *s2 = NULL;
            for (char *x = m_tok(v, " ", &s2); x; x = m_tok(NULL, " ", &s2)) { if (strchr(x, ':')) fwd_conf_line("allow", x); else if (G.nallow < 32) G.allow[G.nallow++] = atoi(x); }
        }
        else if (!strcmp(k, "forward") || !strcmp(k, "forward-axis")) fwd_conf_line(k, v);
        else if (!strcmp(k, "lanid")) fwd_conf_line("lanid", v);
    }
    if (!have_master) { logf_("conf 里缺 master(主公钥)"); return -1; }
    static char tt[MAXTEXT];
    snprintf(p, sizeof p, "%s/trust", dir);
    long n = m_read(p, tt, sizeof tt);
    if (n <= 0 || mtrust_parse(tt, (size_t)n, &G.trust, G.master)) { logf_("%s 缺失、格式不对或验签不过", p); return -1; }
    member_t *me = member_by_ed(G.id.ed);
    if (me && !G.name[0]) snprintf(G.name, sizeof G.name, "%s", me->name);
    recompute_role();
    hints_load();
    alias_load();
    G.last_up_ms = now_ms();
    logf_("启动: 名单 v%ld, %s%s", G.trust.ver, G.me_relay ? "可达(从外面连得进来)" : "节点", me ? "" : "(本机不在名单里, 只能等批准)");
    return 0;
}
