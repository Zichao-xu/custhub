/* DNS TXT 兜底(赋能不依赖, 和 DHT 并列): 管理员把几台固定公网节点的地址放进自己域名的 TXT 记录, 孤立的机器查它找人
 *   为什么: 孤立时原来去 GitHub 取种子、查 DHT; 国内 DNS 的可达性比这两样都好
 *   配置: conf dnsseed <域名>(种子里的 dns 行, join 时写进 conf); 解析器默认用系统的(平台层读), conf dns_server <IP[:端口]> 可指定
 *   记录: 每台一条 TXT "custhub1 <节点公钥 base64> <IPv4:端口>"; 不签名: 只是候选地址, 拨过去握手时核对公钥, 假的连不上(最多白拨一次)
 *         只认名单里的公钥; 只放固定公网 IP 的(映射入口会变, 交给位置记录和 DHT); custhub dns 打印建议的记录
 *   查: 孤立(一分钟没有任何链路)时每 2 分钟查一次; 自己拼 DNS 报文走 UDP, 不引库 */
#include "mesh.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DNSMAX 8                                 /* 一次最多问几个解析器 */
static struct {
    int fd1; uint16_t id; int64_t deadline, next, last_ms;   /* fd1: socket + 1(0 = 没在查) */
    char last[200];                              /* 上次查询的结果(给 custhub dns 看) */
} D;

static size_t put_name(uint8_t *b, size_t cap, const char *name)   /* 域名 → 一段段长度 + 字节, 0 结尾; 不对返回 0 */
{
    size_t o = 0;
    const char *p = name;
    while (*p) {
        size_t l = strcspn(p, ".");
        if (!l || l > 63 || o + l + 2 > cap) return 0;
        b[o++] = (uint8_t)l; memcpy(b + o, p, l); o += l;
        p += l; if (*p == '.') p++;
    }
    if (!o || o + 1 > cap) return 0;
    b[o++] = 0;
    return o;
}

/* 跳过报文里的一个域名(可能是压缩指针); 返回新位置, 不对返回 0 */
static size_t skip_name(const uint8_t *b, size_t n, size_t o)
{
    while (o < n) {
        if (!b[o]) return o + 1;
        if ((b[o] & 0xc0) == 0xc0) return o + 2 <= n ? o + 2 : 0;
        o += (size_t)b[o] + 1;
    }
    return 0;
}

/* 解析回答: 取出所有 TXT 字符串(一条 TXT 的几段拼起来), 交给 cb; 返回条数, 报文不对 -1 */
int dns_parse_txt(const uint8_t *b, size_t n, uint16_t id, void (*cb)(const char *txt, void *u), void *u)
{
    if (n < 12 || (b[0] << 8 | b[1]) != id || !(b[2] & 0x80)) return -1;
    if ((b[3] & 0x0f) != 0) return -1;            /* rcode 不是 0(没有这个域名之类) */
    int qd = b[4] << 8 | b[5], an = b[6] << 8 | b[7], got = 0;
    size_t o = 12;
    for (int i = 0; i < qd; i++) { o = skip_name(b, n, o); if (!o || o + 4 > n) return -1; o += 4; }
    for (int i = 0; i < an; i++) {
        o = skip_name(b, n, o);
        if (!o || o + 10 > n) return -1;
        int type = b[o] << 8 | b[o + 1]; size_t rl = (size_t)(b[o + 8] << 8 | b[o + 9]);
        o += 10;
        if (o + rl > n) return -1;
        if (type == 16) {
            char t[600]; size_t tl = 0, q = o;
            while (q < o + rl) { size_t sl = b[q++]; if (q + sl > o + rl || tl + sl >= sizeof t) break; memcpy(t + tl, b + q, sl); tl += sl; q += sl; }
            t[tl] = 0;
            cb(t, u); got++;
        }
        o += rl;
    }
    return got;
}

static void on_txt(const char *t, void *u)
{
    int *got = u;
    char kb[64], addr[80]; uint8_t ed[32];
    if (sscanf(t, "custhub1 %63s %79s", kb, addr) != 2) return;
    if (b64_decode(kb, strlen(kb), ed, 32) != 32 || !member_by_ed(ed) || !memcmp(ed, G.id.ed, 32)) return;
    char h[64]; int pt;
    if (hostport(addr, h, sizeof h, &pt)) return;
    const char *old = hint_addr(ed);
    if (!old || strcmp(old, addr)) { hint_note(ed, addr); (*got)++; }
}

static int servers(char sv[][48], int max)
{
    if (G.dns_server[0]) { snprintf(sv[0], 48, "%s", G.dns_server); return 1; }
    return p_dns_servers(sv, max);
}

void dns_tick(int lonely)
{
    int64_t now = now_ms();
    if (D.fd1) {                                  /* 等回答: 收到第一份有效的就算 */
        static uint8_t b[4096];
        for (int k = 0; k < 16; k++) {
            long r = p_udp_recv(D.fd1 - 1, b, sizeof b);
            if (r == P_AGAIN || r < 0) break;
            int got = 0, n = dns_parse_txt(b, (size_t)r, D.id, on_txt, &got);
            if (n < 0) continue;
            p_close(D.fd1 - 1); D.fd1 = 0; D.last_ms = wall_ms();
            snprintf(D.last, sizeof D.last, "%d 条 TXT, %d 个新地址", n, got);
            logf_("谁都连不上: 从 DNS TXT(%s)拿到 %d 个新的可达地址(共 %d 条)", G.dnsseed, got, n);
            if (got) { targets_sync(); for (int t = 0; t < G.nt; t++) if (G.t[t].conn < 0) { G.t[t].next_try = 0; G.t[t].backoff = 1000; } }
            return;
        }
        if (now > D.deadline) { p_close(D.fd1 - 1); D.fd1 = 0; D.last_ms = wall_ms(); snprintf(D.last, sizeof D.last, "解析器没回答"); }
        return;
    }
    if (!lonely || !G.dnsseed[0] || now < D.next) return;
    D.next = now + 120000;
    uint8_t q[300]; rnd((uint8_t *)&D.id, 2);
    q[0] = (uint8_t)(D.id >> 8); q[1] = (uint8_t)D.id; q[2] = 1; q[3] = 0;   /* RD = 1 */
    memset(q + 4, 0, 8); q[5] = 1;                    /* 一个问题 */
    size_t nl = put_name(q + 12, sizeof q - 16, G.dnsseed);
    if (!nl) { snprintf(D.last, sizeof D.last, "域名不对: %s", G.dnsseed); return; }
    size_t o = 12 + nl;
    q[o++] = 0; q[o++] = 16; q[o++] = 0; q[o++] = 1; /* TXT, IN */
    char sv[DNSMAX][48]; int ns = servers(sv, DNSMAX);
    if (ns <= 0) { snprintf(D.last, sizeof D.last, "没有可用的解析器(conf 里加 dns_server)"); return; }
    int fd = p_udp_open();
    if (fd < 0) return;
    D.fd1 = fd + 1;
    for (int k = 0; k < ns; k++) {                    /* 同一个问题发给每个解析器, 谁先回用谁 */
        char h[48]; int pt = 53;
        if (hostport(sv[k], h, sizeof h, &pt)) { snprintf(h, sizeof h, "%s", sv[k]); pt = 53; }
        p_udp_sendto(fd, h, pt, q, o);
    }
    D.deadline = now + 5000;
}

void dns_text(buf_t *o)                              /* custhub dns: 状态 + 建议放进 TXT 的记录 */
{
    char l[400];
    if (G.dnsseed[0]) snprintf(l, sizeof l, "DNS 兜底: %s(孤立时查)\n", G.dnsseed);
    else snprintf(l, sizeof l, "DNS 兜底: 没配(conf 里加 dnsseed <域名>, 或种子带 dns 行)\n");
    buf_add(o, l, strlen(l));
    if (D.last[0]) { snprintf(l, sizeof l, "  上次查: %s\n", D.last); buf_add(o, l, strlen(l)); }
    char sv[DNSMAX][48]; int ns = servers(sv, DNSMAX);
    snprintf(l, sizeof l, "  解析器: "); buf_add(o, l, strlen(l));
    for (int k = 0; k < ns; k++) { snprintf(l, sizeof l, "%s%s", k ? " " : "", sv[k]); buf_add(o, l, strlen(l)); }
    buf_add(o, ns > 0 ? "\n" : "(没有)\n", ns > 0 ? 1 : strlen("(没有)\n"));
    int n = 0;
    for (int i = 0; i < G.nr; i++) {
        rec_t *r = &G.r[i]; member_t *m = member_by_ed(r->ed);
        if (!m || !r->relay || r->mapped || !r->addr[0] || !strcmp(r->addr, "-")) continue;
        if (!n++) { snprintf(l, sizeof l, "建议的 TXT 记录(%s, 每条一个, 只放固定公网 IP 的节点):\n", G.dnsseed[0] ? G.dnsseed : "<域名>"); buf_add(o, l, strlen(l)); }
        char kb[48]; b64_encode(r->ed, 32, kb);
        snprintf(l, sizeof l, "  \"custhub1 %s %s\"    # %s\n", kb, r->addr, m->name); buf_add(o, l, strlen(l));
    }
    if (!n) { snprintf(l, sizeof l, "现在没有固定公网 IP 的可达节点可放\n"); buf_add(o, l, strlen(l)); }
}
