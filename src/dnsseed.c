/* DNS TXT fallback (optional, alongside DHT): the admin puts the addresses of several fixed public nodes in TXT records under their own domain so isolated machines can find peers
 *   Why: isolated machines previously fetched seeds from a code hosting service and queried DHT; DNS is more reachable locally than either
 *   Config: conf dnsseed <domain> (the dns line in the seed, written to conf on join); defaults to the system resolver (read by the platform layer), overridable with conf dns_server <IP[:port]>
 *   Records: one TXT "custhub1 <base64 node public key> <IPv4:port>" per node; unsigned: these are just candidate addresses, and the handshake verifies the public key when dialing, so fakes cannot connect (at most one wasted dial)
 *            Only accept public keys on the member list; only publish fixed public IPs (mapped entries change, so leave them to position records and DHT); custhub dns prints suggested records
 *   Lookup: query every 2 minutes while isolated (no links for one minute); build DNS packets directly and send over UDP, with no extra library */
#include "mesh.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DNSMAX 8                                 /* Maximum number of resolvers to query at once */
static struct {
    int fd1; uint16_t id; int64_t deadline, next, last_ms;   /* fd1: socket + 1 (0 = no query in progress) */
    char last[200];                              /* Last query results (for custhub dns) */
} D;

static size_t put_name(uint8_t *b, size_t cap, const char *name)   /* Domain name -> length-prefixed byte sequences terminated by 0; return 0 on error */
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

/* Skip a domain name in the packet (possibly a compression pointer); return the new position, or 0 on error */
static size_t skip_name(const uint8_t *b, size_t n, size_t o)
{
    while (o < n) {
        if (!b[o]) return o + 1;
        if ((b[o] & 0xc0) == 0xc0) return o + 2 <= n ? o + 2 : 0;
        o += (size_t)b[o] + 1;
    }
    return 0;
}

/* Parse the response: extract all TXT strings (concatenate segments within each TXT record) and pass them to cb; return the record count, or -1 for a malformed packet */
int dns_parse_txt(const uint8_t *b, size_t n, uint16_t id, void (*cb)(const char *txt, void *u), void *u)
{
    if (n < 12 || (b[0] << 8 | b[1]) != id || !(b[2] & 0x80)) return -1;
    if ((b[3] & 0x0f) != 0) return -1;            /* Nonzero rcode (nonexistent domain, etc.) */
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
    if (D.fd1) {                                  /* Wait for responses: accept the first valid one */
        static uint8_t b[4096];
        for (int k = 0; k < 16; k++) {
            long r = p_udp_recv(D.fd1 - 1, b, sizeof b);
            if (r == P_AGAIN || r < 0) break;
            int got = 0, n = dns_parse_txt(b, (size_t)r, D.id, on_txt, &got);
            if (n < 0) continue;
            p_close(D.fd1 - 1); D.fd1 = 0; D.last_ms = wall_ms();
            snprintf(D.last, sizeof D.last, N_("%d TXT records, %d new addresses"), n, got);
            logf_("isolated: DNS TXT (%s) gave %d new reachable addresses (%d records)", G.dnsseed, got, n);
            if (got) { targets_sync(); for (int t = 0; t < G.nt; t++) if (G.t[t].conn < 0) { G.t[t].next_try = 0; G.t[t].backoff = 1000; } }
            return;
        }
        if (now > D.deadline) { p_close(D.fd1 - 1); D.fd1 = 0; D.last_ms = wall_ms(); snprintf(D.last, sizeof D.last, N_("resolver did not answer")); }
        return;
    }
    if (!lonely || !G.dnsseed[0] || now < D.next) return;
    D.next = now + 120000;
    uint8_t q[300]; rnd((uint8_t *)&D.id, 2);
    q[0] = (uint8_t)(D.id >> 8); q[1] = (uint8_t)D.id; q[2] = 1; q[3] = 0;   /* RD = 1 */
    memset(q + 4, 0, 8); q[5] = 1;                    /* One question */
    size_t nl = put_name(q + 12, sizeof q - 16, G.dnsseed);
    if (!nl) { snprintf(D.last, sizeof D.last, N_("bad domain name: %s"), G.dnsseed); return; }
    size_t o = 12 + nl;
    q[o++] = 0; q[o++] = 16; q[o++] = 0; q[o++] = 1; /* TXT, IN */
    char sv[DNSMAX][48]; int ns = servers(sv, DNSMAX);
    if (ns <= 0) { snprintf(D.last, sizeof D.last, N_("no usable resolver (add dns_server to conf)")); return; }
    int fd = p_udp_open();
    if (fd < 0) return;
    D.fd1 = fd + 1;
    for (int k = 0; k < ns; k++) {                    /* Send the same question to each resolver and use the first response */
        char h[48]; int pt = 53;
        if (hostport(sv[k], h, sizeof h, &pt)) { snprintf(h, sizeof h, "%s", sv[k]); pt = 53; }
        p_udp_sendto(fd, h, pt, q, o);
    }
    D.deadline = now + 5000;
}

void dns_text(buf_t *o)                              /* custhub dns: status + suggested TXT records */
{
    char l[400];
    if (G.dnsseed[0]) snprintf(l, sizeof l, T("DNS fallback: %s (used when isolated)\n"), G.dnsseed);
    else snprintf(l, sizeof l, T("DNS fallback: not configured (add dnsseed <domain> to conf, or a dns line to the seed)\n"));
    buf_add(o, l, strlen(l));
    if (D.last[0]) { snprintf(l, sizeof l, T("  last lookup: %s\n"), Tx(D.last)); buf_add(o, l, strlen(l)); }
    char sv[DNSMAX][48]; int ns = servers(sv, DNSMAX);
    snprintf(l, sizeof l, T("  resolvers: ")); buf_add(o, l, strlen(l));
    for (int k = 0; k < ns; k++) { snprintf(l, sizeof l, "%s%s", k ? " " : "", sv[k]); buf_add(o, l, strlen(l)); }
    buf_add(o, ns > 0 ? "\n" : T("(none)\n"), ns > 0 ? 1 : strlen("(none)\n"));
    int n = 0;
    for (int i = 0; i < G.nr; i++) {
        rec_t *r = &G.r[i]; member_t *m = member_by_ed(r->ed);
        if (!m || !r->relay || r->mapped || !r->addr[0] || !strcmp(r->addr, "-")) continue;
        if (!n++) { snprintf(l, sizeof l, T("Suggested TXT records (%s, one each, only nodes with a fixed public IP):\n"), G.dnsseed[0] ? G.dnsseed : T("<domain>")); buf_add(o, l, strlen(l)); }
        char kb[48]; b64_encode(r->ed, 32, kb);
        snprintf(l, sizeof l, "  \"custhub1 %s %s\"    # %s\n", kb, r->addr, m->name); buf_add(o, l, strlen(l));
    }
    if (!n) { snprintf(l, sizeof l, T("No reachable node with a fixed public IP right now\n")); buf_add(o, l, strlen(l)); }
}
