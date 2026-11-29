/* DHT 兜底(四项第 4 项): 把本机入口地址签名后放进 BitTorrent 主线 DHT(BEP44 可变记录), custhub 网络不通时从 DHT 查别人的入口
 *   赋能不依赖: custhub 只是往公共 DHT 里搬运、从里面读, 不当唯一来源(网络里的位置记录照旧是主路), 不用任何私有服务器 / 域名
 *   记录: 键 = 节点 ed25519 公钥(本来就是 BEP44 要的那种钥匙), salt = "custhub", 值 = "custhub1 v4=<地址|-> m=<0|1> v6=<地址|-> t=<unix 秒>"
 *         签名就是 BEP44 的签名(节点钥匙签), 读的人用名单里的公钥验, 假的进不来; t 超过 3 小时的不用
 *   发布: 有入口(固定公网 / 映射公网 / IPv6 可达)的节点发; 入口变了马上发(seq = 当前秒, 只增不减), 没变 45 分钟续一次(DHT 里大约 2 小时过期);
 *         入口没了发一条空的盖掉旧的
 *   查: 本机孤立(一分钟没有任何链路)时, 挑几台成员查它们的入口, 记进地址簿去拨; custhub dht get <名字> 手动查
 *   实现: 只做客户端(查询都带 ro=1, 别的 DHT 节点不会把本机当路由节点); 一次一个查找: 从引导节点起迭代 get, 收 nodes 往目标靠近,
 *         收齐后 get 的取最新的有效记录、put 的发给最近的 8 个(带它们给的 token); IPv4 only; SHA1 / bencode 自己写, 不引库 */
#include "mesh.h"
#include "vendor/monocypher-ed25519.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---------- SHA1(只算短消息: 公钥 + salt) ---------- */
static uint32_t rol(uint32_t x, int n) { return x << n | x >> (32 - n); }
static void sha1_blk(uint32_t h[5], const uint8_t *p)
{
    uint32_t w[80], a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
    for (int i = 0; i < 16; i++) w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 | (uint32_t)p[4 * i + 2] << 8 | p[4 * i + 3];
    for (int i = 16; i < 80; i++) w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    for (int i = 0; i < 80; i++) {
        uint32_t f = i < 20 ? (b & c) | (~b & d) : i < 40 || i >= 60 ? b ^ c ^ d : (b & c) | (b & d) | (c & d);
        uint32_t k = i < 20 ? 0x5A827999 : i < 40 ? 0x6ED9EBA1 : i < 60 ? 0x8F1BBCDC : 0xCA62C1D6;
        uint32_t t = rol(a, 5) + f + e + k + w[i];
        e = d; d = c; c = rol(b, 30); b = a; a = t;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
}
void dht_sha1(const uint8_t *m, size_t n, uint8_t out[20])
{
    uint32_t h[5] = { 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0 };
    size_t i = 0;
    for (; i + 64 <= n; i += 64) sha1_blk(h, m + i);
    uint8_t t[128]; size_t r = n - i, tl = r < 56 ? 64 : 128;
    memset(t, 0, sizeof t); memcpy(t, m + i, r); t[r] = 0x80;
    uint64_t bits = (uint64_t)n * 8;
    for (int k = 0; k < 8; k++) t[tl - 1 - k] = (uint8_t)(bits >> (8 * k));
    sha1_blk(h, t); if (tl == 128) sha1_blk(h, t + 64);
    for (int k = 0; k < 5; k++) for (int j = 0; j < 4; j++) out[4 * k + j] = (uint8_t)(h[k] >> (24 - 8 * j));
}

/* ---------- bencode(只读需要的那几样) ---------- */
static const char *bskip(const char *p, const char *e)   /* 跳过一个元素, 返回它后面; 格式不对 NULL */
{
    if (p >= e) return NULL;
    if (*p == 'i') { p++; while (p < e && *p != 'e') p++; return p < e ? p + 1 : NULL; }
    if (*p == 'l' || *p == 'd') { p++; while (p < e && *p != 'e') { p = bskip(p, e); if (!p) return NULL; } return p < e ? p + 1 : NULL; }
    if (*p >= '0' && *p <= '9') {
        size_t n = 0; while (p < e && *p >= '0' && *p <= '9') { n = n * 10 + (size_t)(*p - '0'); p++; if (n > 65536) return NULL; }
        if (p >= e || *p != ':' || (size_t)(e - p - 1) < n) return NULL;
        return p + 1 + n;
    }
    return NULL;
}
static const char *bstr(const char *p, const char *e, size_t *len)   /* 字符串元素 → 内容起点 */
{
    size_t n = 0; if (p >= e || *p < '0' || *p > '9') return NULL;
    while (p < e && *p >= '0' && *p <= '9') { n = n * 10 + (size_t)(*p - '0'); p++; if (n > 65536) return NULL; }
    if (p >= e || *p != ':' || (size_t)(e - p - 1) < n) return NULL;
    *len = n; return p + 1;
}
/* 字典 d(指着 'd')里找 key, 找到返回值元素起点, ve = 值元素结尾 */
static const char *bget(const char *d, const char *e, const char *key, const char **ve)
{
    if (!d || d >= e || *d != 'd') return NULL;
    const char *p = d + 1; size_t kl = strlen(key);
    while (p < e && *p != 'e') {
        size_t n; const char *k = bstr(p, e, &n); if (!k) return NULL;
        const char *v = k + n, *vn = bskip(v, e); if (!vn) return NULL;
        if (n == kl && !memcmp(k, key, n)) { *ve = vn; return v; }
        p = vn;
    }
    return NULL;
}
static int bgets(const char *d, const char *e, const char *key, const char **s, size_t *n)
{
    const char *ve, *v = bget(d, e, key, &ve);
    return v && (*s = bstr(v, ve, n)) ? 0 : -1;
}

/* ---------- 查找 ---------- */
#define NC 96
#define SALT "custhub"
typedef struct { uint8_t id[20]; char ip[16]; int port, st, gst; int64_t at, gat; uint8_t tok[40]; int tl; } cand_t;   /* st: find_node 0 没问 1 问了 2 回了 3 不通; gst: get 0 没发 1 发了 2 回了 3 没回 */
static struct {
    int fd, op;                   /* op: 0 空闲 1 get 2 put */
    uint8_t target[20], k[32];
    cand_t c[NC]; int nc;
    int64_t deadline, put_at; int puts_sent, puts_ok;
    uint16_t tid;
    /* get 的结果 */
    int got; int64_t seq; char val[1000]; size_t vlen;
    /* put 的内容 */
    char pv[1000]; size_t pvl; int64_t pseq; uint8_t psig[64];
    void (*done)(int ok);
} D;                                                  /* 零初值(放 bss, 不占程序文件); fd 只在 op != 0 时有效 */
static uint8_t myid[20];
/* 回过话的 DHT 节点: 下次查找从它们起步(不全靠引导节点), 守护里存到 <目录>/dht.nodes, 重启也用得上 */
#define NG 32
static struct { uint8_t id[20]; char ip[16]; int port; } GN[NG]; static int ngn, gn_loaded;
static void gn_path(char *p, size_t cap) { if (G.dir[0]) snprintf(p, cap, "%s/dht.nodes", G.dir); else p[0] = 0; }
static void gn_load(void)
{
    char p[300], t[4096]; gn_loaded = 1; gn_path(p, sizeof p);
    long n = p[0] ? m_read(p, t, sizeof t - 1) : -1; if (n <= 0) return;
    t[n] = 0; char *sv = NULL;
    for (char *ln = m_tok(t, "\n", &sv); ln && ngn < NG; ln = m_tok(NULL, "\n", &sv)) {
        char hx[48], ip[16]; int port; if (sscanf(ln, "%40s %15s %d", hx, ip, &port) != 3 || strlen(hx) != 40) continue;
        for (int k = 0; k < 20; k++) { unsigned v; sscanf(hx + 2 * k, "%2x", &v); GN[ngn].id[k] = (uint8_t)v; }
        snprintf(GN[ngn].ip, sizeof GN[ngn].ip, "%s", ip); GN[ngn].port = port; ngn++;
    }
}
static void gn_save(void)
{
    char p[300], t[4096]; size_t l = 0; gn_path(p, sizeof p); if (!p[0]) return;
    for (int i = 0; i < ngn; i++) { for (int k = 0; k < 20; k++) l += (size_t)snprintf(t + l, sizeof t - l, "%02x", GN[i].id[k]); l += (size_t)snprintf(t + l, sizeof t - l, " %s %d\n", GN[i].ip, GN[i].port); }
    m_write(p, t, l);
}
static char boot_ip[12][16]; static int boot_port[12], nboot; static int64_t boot_at;

static void dist(const uint8_t a[20], const uint8_t b[20], uint8_t o[20]) { for (int i = 0; i < 20; i++) o[i] = a[i] ^ b[i]; }
static int closer(const cand_t *x, const cand_t *y)
{
    uint8_t a[20], b[20]; dist(x->id, D.target, a); dist(y->id, D.target, b);
    return memcmp(a, b, 20) < 0;
}

static void add_cand(const uint8_t id[20], const char *ip, int port)
{
    if (port <= 0 || port > 65535 || !strcmp(ip, "0.0.0.0")) return;
    for (int i = 0; i < D.nc; i++) if (!strcmp(D.c[i].ip, ip) && D.c[i].port == port) { if (id) memcpy(D.c[i].id, id, 20); return; }
    cand_t n; memset(&n, 0, sizeof n);
    if (id) memcpy(n.id, id, 20); else { memcpy(n.id, D.target, 20); n.id[0] ^= 0x80; }   /* 引导节点 id 不知道: 当很远的 */
    snprintf(n.ip, sizeof n.ip, "%s", ip); n.port = port;
    if (D.nc < NC) { D.c[D.nc++] = n; return; }
    int far = 0; for (int i = 1; i < D.nc; i++) if (closer(&D.c[far], &D.c[i])) far = i;   /* 满了: 换掉最远的 */
    if (closer(&n, &D.c[far]) && D.c[far].st != 1) D.c[far] = n;
}

static void boot(void)
{
    if (!nboot || now_ms() - boot_at > 3600000) {         /* 引导节点: 公共的主线 DHT 路由节点(不是 adams 的), 一小时解析一次 */
        nboot = 0; boot_at = now_ms();
        const char *e = getenv("CUSTHUB_DHT_BOOT");      /* 测试: "IP:端口,IP:端口" */
        /* 先用域名; 国内 DNS 常把这几个域名污染掉, 再带上它们现在的 IP 兜底(都是 BT 社区公共设施) */
        static const char *pub[] = { "router.bittorrent.com:6881", "dht.transmissionbt.com:6881", "router.utorrent.com:6881", "dht.libtorrent.org:25401",
                                     "67.215.246.10:6881", "87.98.162.88:6881", "212.129.33.59:6881", "82.221.103.244:6881", "185.157.221.247:25401" };
        char list[600]; snprintf(list, sizeof list, "%s", e ? e : "");
        if (!e) { size_t l = 0; for (int i = 0; i < 9; i++) l += (size_t)snprintf(list + l, sizeof list - l, "%s%s", i ? "," : "", pub[i]); }
        char *sv = NULL;
        for (char *t = m_tok(list, ",", &sv); t && nboot < 12; t = m_tok(NULL, ",", &sv)) {
            char h[64]; int p, dup = 0;
            if (hostport(t, h, sizeof h, &p) || p_resolve4(h, boot_ip[nboot], sizeof boot_ip[0])) continue;
            for (int k = 0; k < nboot; k++) if (!strcmp(boot_ip[k], boot_ip[nboot]) && boot_port[k] == p) dup = 1;
            if (!dup) boot_port[nboot++] = p;
        }
    }
    for (int i = 0; i < nboot; i++) add_cand(NULL, boot_ip[i], boot_port[i]);
    if (!gn_loaded) gn_load();
    for (int i = 0; i < ngn; i++) add_cand(GN[i].id, GN[i].ip, GN[i].port);
}

static void put_bs(buf_t *b, const void *s, size_t n) { char h[16]; int k = snprintf(h, sizeof h, "%zu:", n); buf_add(b, h, (size_t)k); buf_add(b, s, n); }
static void put_s(buf_t *b, const char *s) { put_bs(b, s, strlen(s)); }

/* find_node(人人都支持)往目标靠近; 靠近了再对最近的发 get(BEP44, 拿 token 和值; 不支持的节点不影响查找) */
static void send_q(cand_t *c, int get)
{
    buf_t b = { 0 }; uint16_t tt = (uint16_t)(D.tid + (get ? 2 : 0)); uint8_t t[2] = { (uint8_t)(tt >> 8), (uint8_t)tt };
    buf_add(&b, "d1:ad", 5); put_s(&b, "id"); put_bs(&b, myid, 20); put_s(&b, "ro"); buf_add(&b, "i1e", 3);
    put_s(&b, "target"); put_bs(&b, D.target, 20); buf_add(&b, "e", 1);
    put_s(&b, "q"); put_s(&b, get ? "get" : "find_node"); put_s(&b, "t"); put_bs(&b, t, 2); put_s(&b, "y"); put_s(&b, "q"); buf_add(&b, "e", 1);
    p_udp_sendto(D.fd, c->ip, c->port, b.p, b.len); buf_free(&b);
    if (get) { c->gst = 1; c->gat = now_ms(); } else { c->st = 1; c->at = now_ms(); }
}

static void send_put(cand_t *c)
{
    buf_t b = { 0 }; uint8_t t[2] = { (uint8_t)(D.tid >> 8), (uint8_t)(D.tid + 1) }; char sq[32];
    snprintf(sq, sizeof sq, "i%llde", (long long)D.pseq);
    buf_add(&b, "d1:ad", 5); put_s(&b, "id"); put_bs(&b, myid, 20); put_s(&b, "k"); put_bs(&b, D.k, 32);
    put_s(&b, "salt"); put_s(&b, SALT); put_s(&b, "seq"); buf_add(&b, sq, strlen(sq)); put_s(&b, "sig"); put_bs(&b, D.psig, 64);
    put_s(&b, "token"); put_bs(&b, c->tok, (size_t)c->tl); put_s(&b, "v"); put_bs(&b, D.pv, D.pvl); buf_add(&b, "e", 1);
    put_s(&b, "q"); put_s(&b, "put"); put_s(&b, "t"); put_bs(&b, t, 2); put_s(&b, "y"); put_s(&b, "q"); buf_add(&b, "e", 1);
    p_udp_sendto(D.fd, c->ip, c->port, b.p, b.len); buf_free(&b);
    D.puts_sent++;
}

/* BEP44 要签的: "4:salt7:custhub3:seqi<seq>e1:v<v 的 bencode>" */
static size_t sig_msg(char *o, size_t cap, int64_t seq, const char *v, size_t vl)
{
    int n = snprintf(o, cap, "4:salt%zu:%s3:seqi%llde1:v%zu:", strlen(SALT), SALT, (long long)seq, vl);
    if (n < 0 || (size_t)n + vl > cap) return 0;
    memcpy(o + n, v, vl); return (size_t)n + vl;
}

static void on_resp(const char *m, size_t n, const char *from)
{
    const char *e = m + n, *ve, *s; size_t sl;
    if (n < 2 || *m != 'd' || bgets(m, e, "t", &s, &sl) || sl != 2) return;
    uint16_t t = (uint16_t)((uint8_t)s[0] << 8 | (uint8_t)s[1]);
    if (t != D.tid && t != (uint16_t)(D.tid + 1) && t != (uint16_t)(D.tid + 2)) return;   /* 只认这次查找的: +0 find_node, +1 put, +2 get */
    char h[64]; int p; if (hostport(from, h, sizeof h, &p)) return;
    cand_t *c = NULL; for (int i = 0; i < D.nc; i++) if (!strcmp(D.c[i].ip, h) && D.c[i].port == p) c = &D.c[i];
    if (bgets(m, e, "y", &s, &sl) || sl != 1) return;
    if (t == (uint16_t)(D.tid + 1)) {                    /* put 的回答 */
        if (s[0] == 'r') D.puts_ok++;
        else if (getenv("CUSTHUB_DHT_DEBUG")) { const char *x, *xe; x = bget(m, e, "e", &xe); fprintf(stderr, "[dht] put 被拒 %s: %.*s\n", from, x ? (int)(xe - x) : 0, x ? x : ""); }
        return;
    }
    int isget = t == (uint16_t)(D.tid + 2);
    if (s[0] != 'r') { if (c) { if (isget) c->gst = 3; else c->st = 3; } return; }
    const char *r = bget(m, e, "r", &ve); if (!r) return;
    const char *rid; size_t idl;
    if (c) { if (isget) c->gst = 2; else c->st = 2; if (!bgets(r, ve, "id", &rid, &idl) && idl == 20) memcpy(c->id, rid, 20);
             const char *tk; size_t tkl; if (!bgets(r, ve, "token", &tk, &tkl) && tkl <= sizeof c->tok) { memcpy(c->tok, tk, tkl); c->tl = (int)tkl; } }
    const char *nd; size_t ndl;
    if (!bgets(r, ve, "nodes", &nd, &ndl))
        for (size_t k = 0; k + 26 <= ndl; k += 26) {
            const uint8_t *q = (const uint8_t *)nd + k; char ip[16];
            snprintf(ip, sizeof ip, "%u.%u.%u.%u", q[20], q[21], q[22], q[23]);
            add_cand(q, ip, q[24] << 8 | q[25]);
        }
    /* get: 有值就验 */
    const char *vv, *vve = NULL, *sig, *kk; size_t sigl, kl;
    if (D.op == 1 && (vv = bget(r, ve, "v", &vve)) && !bgets(r, ve, "sig", &sig, &sigl) && sigl == 64 && !bgets(r, ve, "k", &kk, &kl) && kl == 32 && !memcmp(kk, D.k, 32)) {
        const char *sq = bget(r, ve, "seq", &ve); long long seq = sq && *sq == 'i' ? atoll(sq + 1) : -1;
        size_t vl; const char *vs = bstr(vv, vve, &vl);
        static char msg[1200];
        size_t ml = vs ? sig_msg(msg, sizeof msg, seq, vs, vl) : 0;
        if (ml && seq > D.seq && vl < sizeof D.val && !crypto_ed25519_check((const uint8_t *)sig, D.k, (const uint8_t *)msg, ml)) {
            D.got = 1; D.seq = seq; memcpy(D.val, vs, vl); D.val[vl] = 0; D.vlen = vl;
        }
    }
}

static void dbg_sum(const char *w)
{
    if (!getenv("CUSTHUB_DHT_DEBUG")) return;
    int st[4] = { 0 }, gr = 0, tk = 0; for (int i = 0; i < D.nc; i++) { st[D.c[i].st]++; if (D.c[i].gst == 2) gr++; if (D.c[i].tl) tk++; }
    fprintf(stderr, "[dht] %s: 候选 %d(没问 %d 问了 %d 回了 %d 不通 %d) get 回了 %d 有 token %d, put 发 %d 成 %d\n", w, D.nc, st[0], st[1], st[2], st[3], gr, tk, D.puts_sent, D.puts_ok);
}
static void gn_keep(void)                                 /* 这次回过话的记下来(新的在前, 最多 32 个) */
{
    int add = 0;
    for (int i = 0; i < D.nc && add < 16; i++) {
        if (D.c[i].st != 2) continue;
        int dup = 0; for (int k = 0; k < ngn; k++) if (!strcmp(GN[k].ip, D.c[i].ip) && GN[k].port == D.c[i].port) dup = 1;
        if (dup) continue;
        if (ngn == NG) ngn--;
        memmove(&GN[1], &GN[0], sizeof GN[0] * (size_t)ngn);
        memcpy(GN[0].id, D.c[i].id, 20); snprintf(GN[0].ip, sizeof GN[0].ip, "%s", D.c[i].ip); GN[0].port = D.c[i].port; ngn++; add++;
    }
    if (add) gn_save();
}
static void finish(int ok) { dbg_sum("结束"); gn_keep(); void (*f)(int) = D.done; if (D.op) p_close(D.fd); D.fd = -1; D.op = 0; if (f) f(ok); }

/* 推进一步: 收包、补发、看收敛没有 */
void dht_step(void)
{
    if (!D.op) return;
    int64_t now = now_ms();
    static char b[2048]; char from[64];
    for (int k = 0; k < 64; k++) { long n = p_udp_recvfrom(D.fd, b, sizeof b, from, sizeof from); if (n == P_AGAIN || n < 0) break; if (n > 0) on_resp(b, (size_t)n, from); }
    if (D.put_at) {                                      /* put 发出去了: 等一会儿回答 */
        if (now - D.put_at > 3000 || D.puts_ok >= D.puts_sent) finish(D.puts_ok > 0);
        return;
    }
    for (int i = 0; i < D.nc; i++) {
        if (D.c[i].st == 1 && now - D.c[i].at > 1500) D.c[i].st = 3;
        if (D.c[i].gst == 1 && now - D.c[i].gat > 1500) D.c[i].gst = 3;
    }
    /* 按距离排: 简单插入排序(最多 96 个) */
    for (int i = 1; i < D.nc; i++) for (int j = i; j > 0 && closer(&D.c[j], &D.c[j - 1]); j--) { cand_t t = D.c[j]; D.c[j] = D.c[j - 1]; D.c[j - 1] = t; }
    int inflight = 0, open = 0, seen = 0;
    for (int i = 0; i < D.nc; i++) if (D.c[i].st == 1) inflight++;
    for (int i = 0; i < D.nc && seen < 8; i++) {          /* find_node: 最近的 8 个(不算不通的)都回了 = 收敛 */
        if (D.c[i].st == 3) continue;
        seen++;
        if (D.c[i].st == 0) { open++; if (inflight < 8) { send_q(&D.c[i], 0); inflight++; } }
    }
    int gwait = 0, gs = 0;                               /* get: 对回了 find_node 的最近 16 个发 */
    for (int i = 0; i < D.nc && gs < 16; i++) {
        if (D.c[i].st != 2) continue;
        gs++;
        if (D.c[i].gst == 0) send_q(&D.c[i], 1);
        if (D.c[i].gst <= 1) gwait++;
    }
    int greplied = 0; for (int i = 0; i < D.nc; i++) if (D.c[i].gst == 2) greplied++;
    if (D.op == 1 && D.got && greplied >= 3) { dbg_sum("取到了"); finish(1); return; }   /* get: 有有效记录、又有 3 个节点回过 get, 不再等 */
    if ((!open && !inflight && !gwait) || now > D.deadline) {
        if (D.op == 1) { dbg_sum("收敛"); finish(D.got); return; }
        dbg_sum("收敛");
        int sent = 0;                                     /* put: 发给最近的 8 个回了 get(给了 token)的 */
        for (int i = 0; i < D.nc && sent < 8; i++) if (D.c[i].gst == 2 && D.c[i].tl) { send_put(&D.c[i]); sent++; }
        if (!sent) { finish(0); return; }
        D.put_at = now;
    }
}

static int start(const uint8_t k[32], int op, void (*done)(int))
{
    if (D.op) return -1;
    if (!myid[0] && !myid[1]) rnd(myid, 20);
    D.fd = p_udp_open();
    if (D.fd < 0) return -1;
    memset(D.c, 0, sizeof D.c); D.nc = 0;
    memcpy(D.k, k, 32);
    uint8_t m[64]; memcpy(m, k, 32); memcpy(m + 32, SALT, strlen(SALT)); dht_sha1(m, 32 + strlen(SALT), D.target);
    D.op = op; D.done = done; D.got = 0; D.seq = -1; D.vlen = 0; D.put_at = 0; D.puts_ok = D.puts_sent = 0;
    uint8_t r[2]; rnd(r, 2); D.tid = (uint16_t)((r[0] << 8 | r[1]) & 0xfffc);
    D.deadline = now_ms() + 15000;
    boot();
    if (!D.nc) { p_close(D.fd); D.fd = -1; D.op = 0; return -1; }
    return 0;
}

int dht_busy(void) { return D.op != 0; }
int dht_fd(void) { return D.op ? D.fd : -1; }
int dht_get_start(const uint8_t k[32], void (*done)(int)) { return start(k, 1, done); }
const char *dht_result(int64_t *seq) { if (seq) *seq = D.seq; return D.got ? D.val : NULL; }
int dht_put_start(const uint8_t k[32], const uint8_t sk[64], const char *v, int64_t seq, void (*done)(int))
{
    size_t vl = strlen(v); static char msg[1200];
    if (vl >= sizeof D.pv) return -1;
    size_t ml = sig_msg(msg, sizeof msg, seq, v, vl);
    if (!ml || start(k, 2, done)) return -1;
    memcpy(D.pv, v, vl); D.pvl = vl; D.pseq = seq;
    crypto_ed25519_sign(D.psig, sk, (const uint8_t *)msg, ml);
    return 0;
}
int dht_puts_ok(void) { return D.puts_ok; }

/* ---------- 守护里: 发布本机入口 / 孤立时查别人 ---------- */
static char pubbed[300], last_put[300], dstate[300];
static int64_t next_pub, pub_wall, next_find; static int put_n, fidx;

static void my_value(char *o, size_t cap)
{
    snprintf(o, cap, "custhub1 v4=%s m=%d v6=%s", G.r4 ? relay_addr() : G.r4m ? G.map_addr : "-", !G.r4 && G.r4m, G.r6 ? G.pub6 : "-");
}

static void put_done(int ok)
{
    put_n = dht_puts_ok();
    if (ok) { snprintf(last_put, sizeof last_put, "%s", pubbed); pub_wall = wall_ms(); next_pub = now_ms() + 45 * 60000; logf_("DHT: 入口已发布(%d 个 DHT 节点存了): %s", put_n, pubbed); snprintf(dstate, sizeof dstate, "已发布"); }
    else { next_pub = now_ms() + 5 * 60000; snprintf(dstate, sizeof dstate, "发布失败(DHT 不通?), 5 分钟后再试"); }   /* dht_tick 看到"失败"就等到 next_pub */
}

static uint8_t find_ed[32];
static void find_done(int ok)
{
    int64_t seq; const char *v = dht_result(&seq);
    if (!ok || !v) return;
    char v4[80] = "-", v6[96] = "-"; long long t = 0; int m = 0;
    const char *p;
    if ((p = strstr(v, " v4="))) sscanf(p + 4, "%79s", v4);
    if ((p = strstr(v, " v6="))) sscanf(p + 4, "%95s", v6);
    if ((p = strstr(v, " m="))) m = atoi(p + 3);
    t = seq;
    if (strncmp(v, "custhub1 ", 9) || wall_ms() / 1000 - t > 3 * 3600) return;   /* 太旧的不用 */
    char b64[48], line[300]; b64_encode(find_ed, 32, b64);
    snprintf(line, sizeof line, "%s %s %s", b64, v4, strcmp(v6, "-") ? v6 : "");
    (void)m;
    if (hint_import(line)) { logf_("DHT: 查到 %s 的入口 v4=%s v6=%s(%lld 秒前发布), 记进地址簿去拨", name_of(find_ed), v4, v6, (long long)(wall_ms() / 1000 - t)); targets_sync(); }
}

void dht_tick(int lonely)
{
    static int64_t last_try, retry_at;
    if (getenv("CUSTHUB_DHT_OFF") || !member_by_ed(G.id.ed)) return;
    dht_step();
    if (D.op) return;
    int64_t now = now_ms();
    char v[300]; my_value(v, sizeof v);
    int empty = !strcmp(v, "custhub1 v4=- m=0 v6=-"), changed = strcmp(v, last_put) != 0;
    int want = !empty || (last_put[0] && changed);       /* 有入口就发; 入口没了发一条空的盖掉旧的(以前发过才发) */
    if (want && (changed || now >= next_pub) && now >= retry_at && (!last_try || now - last_try >= 20000)) {   /* 变了马上发(两次至少隔 20 秒), 没变 45 分钟续 */
        snprintf(pubbed, sizeof pubbed, "%s", v); last_try = now;
        char full[340]; int64_t seq = wall_ms() / 1000; snprintf(full, sizeof full, "%s t=%lld", v, (long long)seq);
        if (!dht_put_start(G.id.ed, G.id.edsk, full, seq, put_done)) snprintf(dstate, sizeof dstate, "发布中");
        else retry_at = now + 60000;
        return;
    }
    if (dstate[0] && strstr(dstate, "失败") && !D.op) retry_at = next_pub;
    if (lonely && now >= next_find) {                    /* 孤立: 轮流查名单里的成员 */
        int n = G.trust.n; if (!n) return;
        for (int k = 0; k < n; k++) {
            member_t *mm = &G.trust.m[(fidx + k) % n];
            if (!memcmp(mm->ed, G.id.ed, 32)) continue;
            fidx = (fidx + k + 1) % n;
            memcpy(find_ed, mm->ed, 32);
            if (!dht_get_start(mm->ed, find_done)) snprintf(dstate, sizeof dstate, "孤立中: 正在从 DHT 查 %s 的入口", mm->name);
            break;
        }
        next_find = now + 20000;
    }
}

void dht_text(buf_t *o)
{
    char t[600];
    if (getenv("CUSTHUB_DHT_OFF")) return;
    if (last_put[0]) snprintf(t, sizeof t, "DHT: %s(%s; %lld 分钟前, %d 个 DHT 节点存了)\n", dstate, last_put, (long long)((wall_ms() - pub_wall) / 60000), put_n);
    else snprintf(t, sizeof t, "DHT: %s\n", dstate[0] ? dstate : "本机没有入口可发布(只有可达的机器发)");
    buf_add(o, t, strlen(t));
}

/* ---------- 命令行: custhub dht get <名字> / dht selftest(在命令行进程里自己跑一次查找, 不经守护) ---------- */
static int run_blocking(void)
{
    while (dht_busy()) { pfd_t q = { dht_fd(), P_IN, 0 }; p_poll(&q, 1, 200); dht_step(); }
    return 0;
}

int cmd_dht_get(const uint8_t k[32], const char *name)
{
    if (dht_get_start(k, NULL)) { fprintf(stderr, "DHT 起不来(引导节点解析不了? 没网?)\n"); return 1; }
    run_blocking();
    int64_t seq; const char *v = dht_result(&seq);
    if (!v) { printf("%s: DHT 里没查到(没发布过, 或已过期)\n", name); return 3; }
    printf("%s: %s(签名验过, %lld 秒前发布)\n", name, v, (long long)(wall_ms() / 1000 - seq));
    return 0;
}

int cmd_dht_selftest(void)
{
    uint8_t seed[32], sk[64], pk[32]; rnd(seed, 32); crypto_ed25519_key_pair(sk, pk, seed);
    char v[120]; int64_t seq = wall_ms() / 1000; snprintf(v, sizeof v, "custhub1 selftest t=%lld", (long long)seq);
    int64_t t0 = now_ms();
    if (dht_put_start(pk, sk, v, seq, NULL)) { fprintf(stderr, "DHT 起不来(引导节点解析不了? 没网?)\n"); return 1; }
    run_blocking();
    int ok = dht_puts_ok();
    printf("放: %d 个 DHT 节点存了(%lld 毫秒)\n", ok, (long long)(now_ms() - t0));
    if (!ok) return 1;
    t0 = now_ms();
    if (dht_get_start(pk, NULL)) return 1;
    run_blocking();
    int64_t s2; const char *g = dht_result(&s2);
    printf("取: %s(%lld 毫秒)\n", g && !strcmp(g, v) ? "取回来了, 签名验过" : "没取回来", (long long)(now_ms() - t0));
    return g && !strcmp(g, v) ? 0 : 1;
}
