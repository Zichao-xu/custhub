/* Peer discovery: member list (SSHSIG signed with the master key, versions only increase) + position records (self-signed by nodes, highest sequence number wins), both exchanged over links
 * Member list format:
 *   custhub-mesh-trust <version>
 *   node  <name> <base64 public key>
 *   relay <name> <base64 public key> <address:port>
 *   --end--
 *   -----BEGIN SSH SIGNATURE----- ...(ssh-keygen -Y sign -n custhub-mesh-trust)
 * Position record: rec <public key> <sequence number> <relay|node> <external address|-> <connected reachable nodes,...|-> <status of each reachable node,...|-> <version> <signature> */
#include "mesh.h"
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
        int relay = !strcmp(a, "relay");                   /* Old syntax: relay; new syntax: node followed by an address = seed hint */
        if ((!relay && strcmp(a, "node")) || f < 3 || (relay && f < 4) || !ok_name(nm) || t->n >= MAXM) return -1;
        if (!relay && f >= 4 && strncmp(ad, "host=", 5)) relay = 1;
        member_t *m = &t->m[t->n++];
        snprintf(m->name, sizeof m->name, "%s", nm);
        if (b64_decode(k, strlen(k), m->ed, 32) != 32) return -1;
        ed_to_x(m->ed, m->x);
        m->relay = relay;
        if (relay) snprintf(m->addr, sizeof m->addr, "%s", ad);
        const char *h = strstr(ln, " host=");               /* Note: older versions read only the first 4 space-separated fields and silently ignore the rest */
        if (h) sscanf(h + 6, "%63s", m->host);
    }
    if (t->ver <= 0) return -1;
    memcpy(t->text, text, len); t->tlen = len;
    return 0;
}

/* Features this machine advertises to others: service_features(); use CUSTHUB_TEST_NOFEAT=feature in tests to pretend it is unsupported (simulate an older peer) */
const char *my_feats(void)
{
    static char b[200], out[210]; static int done;
    if (done) goto end;
    done = 1; snprintf(b, sizeof b, "%s", service_features());
    const char *e = getenv("CUSTHUB_TEST_NOFEAT"); size_t n = e ? strlen(e) : 0;
    char *p = n ? strstr(b, e) : NULL;
    if (p && (p == b || p[-1] == ',') && (p[n] == ',' || !p[n])) { if (p[n]) memmove(p, p + n + 1, strlen(p + n + 1) + 1); else if (p > b) p[-1] = 0; else *p = 0; }
end:
    /* Older peers have no installer flag. Only exclude a known unavailable source. */
    snprintf(out, sizeof out, "%s%s%s", b, !mesh_host && rel_keeps() ? ",keep" : "",
             !mesh_host && G.me_relay && !rel_installer() ? ",nojoin" : "");
    return out;
}

static int list_has(const char *list, const char *item)
{
    size_t n = strlen(item);
    if (!n || !strcmp(list, "-")) return 0;
    for (const char *p = list; (p = strstr(p, item)); p += n)
        if ((p == list || p[-1] == ',') && (p[n] == ',' || !p[n])) return 1;
    return 0;
}

int has_feat(const uint8_t ed[32], const char *f)
{
    if (!memcmp(ed, G.id.ed, 32)) return list_has(my_feats(), f);
    rec_t *r = rec_by_ed(ed);
    return r && list_has(r->feats, f);
}

int ed_relay(const uint8_t ed[32])
{
    member_t *m = member_by_ed(ed);
    if (!m) return 0;
    rec_t *r = rec_by_ed(ed);
    return (r && r->relay) || (m->relay && m->addr[0]);
}

static void hints_save(void);

int mtrust_apply(const char *text, size_t len, const char *from)
{
    static trust_t nt;
    if (mtrust_parse(text, len, &nt, G.master)) { logf_("member list from %s failed verification, dropped", from); return -1; }
    if (nt.ver <= G.trust.ver) return 0;
    long old = G.trust.ver;
    int was_member = member_by_ed(G.id.ed) != NULL;
    G.trust = nt;
    char p[300]; snprintf(p, sizeof p, "%s/trust", G.dir);
    m_write(p, G.trust.text, G.trust.tlen);
    logf_("member list v%ld -> v%ld (from %s)", old, G.trust.ver, from);
    relay_sync();
    if (!was_member && member_by_ed(G.id.ed)) {         /* Just approved: the reachable node still treats the registration link as such; disconnect and immediately rejoin as a member */
        member_t *me = member_by_ed(G.id.ed);
        if (me) snprintf(G.name, sizeof G.name, "%s", me->name);
        logf_("approved (list v%ld has this machine as %s), reconnecting", G.trust.ver, G.name);
        for (int i = 0; i < MAXC; i++) if (G.c[i].state != C_FREE && G.c[i].initiator && !G.c[i].guest && !G.c[i].probe_for) conn_close(i, N_("approved, reconnecting"));
    }
    else if (member_by_ed(G.id.ed) && strcmp(G.name, member_by_ed(G.id.ed)->name)) {   /* Renamed: update this machine's name to match */
        logf_("renamed: %s -> %s", G.name, member_by_ed(G.id.ed)->name);
        snprintf(G.name, sizeof G.name, "%s", member_by_ed(G.id.ed)->name);
    }
    for (int i = 0; i < MAXC; i++) {
        conn_t *c = &G.c[i];
        if (c->state == C_FREE || c->closing || (c->guest && !c->initiator)) continue;   /* Guest links do not depend on the member list */
        c->pm = member_by_ed(c->peer);
        if (!c->pm) { conn_close(i, N_("removed from the member list")); continue; }
        c->peer_relay = ed_relay(c->peer);
    }
    for (int i = 0; i < G.nr; i++) if (!member_by_ed(G.r[i].ed)) { G.r[i] = G.r[--G.nr]; i--; }
    int before = G.nh;
    for (int i = 0; i < G.nh; i++) if (!member_by_ed(G.h[i].ed)) { G.h[i] = G.h[--G.nh]; i--; }
    if (before != G.nh) hints_save();
    targets_sync();
    for (int t = 0; t < G.nt; t++) if (G.t[t].conn < 0) { G.t[t].next_try = 0; G.t[t].backoff = 1000; }   /* New member list = new hints, retry immediately */
    for (int i = 0; i < MAXC; i++) if (G.c[i].state == C_UP) conn_send(i, F_TRUST, 0, G.trust.text, G.trust.tlen);
    return 1;
}

/* ---------- Address book: performance determines reachability (advertise it in the record after passing the self-test), addresses are no longer written to the member list ----------
 * Remember the address of every node seen advertising reachability (including this machine when reachable), stored in <directory>/peers (one "<public key> <address>" per line);
 * use it to find peers after restart and include it when distributing seeds (new machines can connect to all reachable nodes regardless of the download source); stale addresses are harmless, the handshake verifies the public key */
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

/* One line "<public key> <IPv4 address or -> [<IPv6 address>]" -> address book (seed hint lines and the peers file share this format; older versions read only the first two fields) */
static int hint_line(const char *l, hint_t *h)
{
    char kb[64], a4[64] = "", a6[80] = "", host[64]; int port;
    memset(h, 0, sizeof *h);
    if (sscanf(l, "%63s %63s %79s", kb, a4, a6) < 2 || b64_decode(kb, strlen(kb), h->ed, 32) != 32) return -1;
    if (addr_fam(a4) == 4 && !hostport(a4, host, sizeof host, &port)) snprintf(h->addr, sizeof h->addr, "%s", a4);
    if (addr_fam(a6) == 6 && !hostport(a6, host, sizeof host, &port)) snprintf(h->addr6, sizeof h->addr6, "%s", a6);
    return h->addr[0] || h->addr6[0] ? 0 : -1;
}

static hint_t *hint_find(const uint8_t ed[32]) { for (int i = 0; i < G.nh; i++) if (!memcmp(G.h[i].ed, ed, 32)) return &G.h[i]; return NULL; }

void hints_load(void)
{
    char p[300], line[300]; G.nh = 0;
    snprintf(p, sizeof p, "%s/peers", G.dir);
    FILE *f = p_fopen(p, "rb");
    if (f) {
        /* A merged book may have more lines than members. Count only
         * current identities and keep the last address of each family. */
        while (fgets(line, sizeof line, f)) {
            if (!strchr(line, '\n') && !feof(f)) {
                int c;
                while ((c = fgetc(f)) != EOF && c != '\n') {}
                continue;
            }
            hint_t h;
            if (hint_line(line, &h) || !member_by_ed(h.ed)) continue;
            hint_t *old = hint_find(h.ed);
            if (!old) G.h[G.nh++] = h;
            else {
                if (h.addr[0]) memcpy(old->addr, h.addr, sizeof h.addr);
                if (h.addr6[0]) memcpy(old->addr6, h.addr6, sizeof h.addr6);
            }
        }
        fclose(f);
        if (G.nh) return;
    }
    for (int i = 0; i < G.trust.n; i++)   /* First run on an older machine: start with legacy addresses from the member list */
        if (G.trust.m[i].relay && G.trust.m[i].addr[0]) { memset(&G.h[G.nh], 0, sizeof G.h[0]); memcpy(G.h[G.nh].ed, G.trust.m[i].ed, 32); snprintf(G.h[G.nh].addr, sizeof G.h[0].addr, "%s", G.trust.m[i].addr); G.nh++; }
    if (G.nh) hints_save();
}

const char *hint_addr(const uint8_t ed[32]) { hint_t *h = hint_find(ed); return h && h->addr[0] ? h->addr : NULL; }
const char *hint_addr6(const uint8_t ed[32]) { hint_t *h = hint_find(ed); return h && h->addr6[0] ? h->addr6 : NULL; }

static int hint_set(const uint8_t ed[32], const char *addr, int six)
{
    if (addr && (strchr(addr, ' ') || strchr(addr, ',') || addr_fam(addr) != (six ? 6 : 4))) return 0;
    hint_t *h = hint_find(ed);
    char *f = h ? (six ? h->addr6 : h->addr) : NULL; size_t fc = six ? sizeof G.h[0].addr6 : sizeof G.h[0].addr;
    if (!addr) {
        if (!h || !f[0]) return 0;
        f[0] = 0; h->dht_until[six] = 0;
        if (!h->addr[0] && !h->addr6[0]) *h = G.h[--G.nh];
        hints_save(); return 1;
    }
    if (strlen(addr) >= fc || (h && !strcmp(f, addr))) return 0;
    if (!h) { if (G.nh >= MAXM) return 0; h = &G.h[G.nh++]; memset(h, 0, sizeof *h); memcpy(h->ed, ed, 32); f = six ? h->addr6 : h->addr; }
    snprintf(f, fc, "%s", addr);
    hints_save(); return 1;
}
void hint_note(const uint8_t ed[32], const char *addr) { hint_set(ed, addr, 0); }
void hint_note6(const uint8_t ed[32], const char *addr6) { hint_set(ed, addr6, 1); }

size_t hints_text(char *o, size_t cap, const char *only)
{
    size_t n = 0;                                       /* This machine first: the new machine downloaded from it, so it can probably connect */
    for (int pass = 0; pass < 2; pass++) for (int i = 0; i < G.nh && n + 200 < cap; i++) {
        if (!member_by_ed(G.h[i].ed) || (!memcmp(G.h[i].ed, G.id.ed, 32)) == pass) continue;
        if (only) {
            char l[1024], *sv = NULL; int hit = 0; snprintf(l, sizeof l, "%s", only);
            for (char *t = m_tok(l, " ,", &sv); t; t = m_tok(NULL, " ,", &sv)) hit |= !strcmp(t, member_by_ed(G.h[i].ed)->name);
            if (!hit) continue;
        }
        char b[48]; b64_encode(G.h[i].ed, 32, b);
        n += (size_t)snprintf(o + n, cap - n, "hint %s %s%s%s\n", b, G.h[i].addr[0] ? G.h[i].addr : "-", G.h[i].addr6[0] ? " " : "", G.h[i].addr6);
    }
    if (n < cap) o[n] = 0;
    return n;
}

static int64_t recovery_wait(void)
{
    const char *e = getenv("CUSTHUB_MESH_LONELY_S");
    return (int64_t)(e ? atoi(e) : 60) * 1000;
}

#define POSITION_MS 20000

static int64_t silence_due(const rec_t *r, int64_t wait)
{
    /* Forwarded positions need room for a regular publication and a missed update. */
    if (r->observed != DIRECT_PEER && wait < 2 * POSITION_MS) wait = 2 * POSITION_MS;
    return r->rx_ms + wait;
}

static int silent(const rec_t *r, int64_t now, int64_t wait)
{
    return now >= silence_due(r, wait) && conn_by_peer(r->ed) < 0;
}

/* Recheck at reply time. A link or fresh signed position may have
 * arrived while DNS, DHT or the seed fetch was in flight. */
int hint_import(const char *line, int64_t seq)
{
    hint_t h;
    if (hint_line(line, &h) || !member_by_ed(h.ed) || !memcmp(h.ed, G.id.ed, 32)) return 0;
    rec_t *r = rec_by_ed(h.ed);
    int64_t now = now_ms();
    if (r ? !silent(r, now, recovery_wait()) : conn_by_peer(h.ed) >= 0) return 0;
    if (seq && r && seq < (int64_t)(r->seq / 1000)) return 0;
    /* Let a verified DHT answer win over late static hints in this lookup
     * round, without locking out another source on the next attempt. */
    int got = 0;
    for (int six = 0; six <= 1; six++) {
        const char *addr = six ? h.addr6 : h.addr;
        if (!*addr) continue;
        hint_t *old = hint_find(h.ed);
        if (!seq && old && now < old->dht_until[six]) continue;
        got += hint_set(h.ed, addr, six);
        if (seq && (old = hint_find(h.ed))) old->dht_until[six] = now + DHT_FIND_MS;
    }
    return got;
}

void targets_sync(void)
{
    static target_t old[MAXM]; int no = G.nt;
    memcpy(old, G.t, (size_t)no * sizeof *old);
    G.nt = 0;
    /* Candidates = members advertising reachability in position records + address book entries (+ legacy member list entries with addresses); connect once directly before attaching, the handshake confirms reachability */
    for (int i = 0; i < G.trust.n; i++) {
        member_t *m = &G.trust.m[i];
        if (!memcmp(m->ed, G.id.ed, 32)) continue;
        target_t *prev = NULL;
        for (int k = 0; k < no; k++) if (!memcmp(old[k].ed, m->ed, 32)) { prev = &old[k]; break; }
        const char *ha = hint_addr(m->ed), *h6 = hint_addr6(m->ed);
        /* A peer may restart within its observation period. Retry a proven
         * dial locally, without putting it back in the exported book. */
        if (!ha && prev && prev->verified4) ha = prev->addr;
        if (!h6 && prev && prev->verified6) h6 = prev->addr6;
        rec_t *r = rec_by_ed(m->ed);
        const char *a6 = h6 ? h6 : r && r->addr6[0] == '[' ? r->addr6 : "";
        int has_ep = r && r->eps[0];                     /* Also connect to members advertising LAN endpoints (multiple endpoints: try all and keep those that work) */
        if (!ed_relay(m->ed) && !ha && !a6[0] && !has_ep) continue;
        target_t *t = &G.t[G.nt++];
        if (prev) *t = *prev;
        else { memset(t, 0, sizeof *t); memcpy(t->ed, m->ed, 32); t->conn = t->conn6 = -1; t->backoff = t->back6 = 1000; snprintf(t->why, sizeof t->why, N_("not connected")); snprintf(t->why6, sizeof t->why6, T("not connected")); }
        snprintf(t->name, sizeof t->name, "%s", m->name);
        t->direct = !ed_relay(m->ed) && !ha && !a6[0];
        int nep = 0, ep_changed = 0; char eb[200]; snprintf(eb, sizeof eb, "%s", has_ep ? r->eps : "");
        char *esv = NULL;
        for (char *e = m_tok(eb, ",", &esv); e && nep < 4; e = m_tok(NULL, ",", &esv)) if (addr_fam(e) == 4) {
            if (strcmp(t->ep[nep], e)) ep_changed = 1;
            snprintf(t->ep[nep++], sizeof t->ep[0], "%s", e);
        }
        if (nep != t->nep) ep_changed = 1;
        t->nep = nep;
        if (strcmp(t->addr6, a6)) {
            t->verified6 = 0;
            if (prev && a6[0]) logf_("%s IPv6 address %s", m->name, a6);
            snprintf(t->addr6, sizeof t->addr6, "%s", a6);
            t->next6 = 0; t->back6 = 1000;
        }
        /* Each new signed position also updates the book. A later fallback
         * hint can therefore take precedence over a stale position. */
        const char *reported = r && r->relay && addr_fam(r->addr) == 4 ? r->addr : "";
        const char *addr = ha ? ha : *reported ? reported : m->addr;
        const char *alt = *reported && strcmp(addr, reported) ? reported : strcmp(addr, m->addr) ? m->addr : "";
        if (ep_changed || strcmp(t->addr, addr) || strcmp(t->alt, alt)) {
            if (strcmp(t->addr, addr)) {
                if (prev) logf_("%s address %s -> %s", m->name, t->addr, addr);
                t->verified4 = 0;
            }
            snprintf(t->addr, sizeof t->addr, "%s", addr);
            snprintf(t->alt, sizeof t->alt, "%s", alt);
            t->attempt = 0; t->next_try = 0; t->backoff = 1000;
        }
    }
    /* Links being dialed still hold old indices; remap them */
    for (int i = 0; i < MAXC; i++) if (G.c[i].state != C_FREE) G.c[i].target = -1;
    for (int t = 0; t < G.nt; t++) if (G.t[t].conn >= 0) {
        if (G.c[G.t[t].conn].state == C_FREE) G.t[t].conn = -1; else G.c[G.t[t].conn].target = t;
    }
    for (int t = 0; t < G.nt; t++) if (G.t[t].conn6 >= 0) {
        if (G.c[G.t[t].conn6].state == C_FREE) G.t[t].conn6 = -1; else G.c[G.t[t].conn6].target = t;
    }
}

/* This machine's identity: platform|hostname|OS|model, computed once; replace spaces with _ and commas with . (record fields are space-separated) */
const char *my_info(void)
{
    static char inf[120];                               /* A full record line is limited to 800, leave enough headroom */
    if (inf[0]) return inf;
    char host[64], os[96], model[96], raw[400];
    p_hostname(host, sizeof host); p_machine(os, sizeof os, model, sizeof model);
    snprintf(raw, sizeof raw, "%s|%.40s|%.50s|%.50s", p_plat(), host, os, model);
    size_t o = 0;
    for (const char *c = raw; *c && o + 1 < sizeof inf; c++) {
        char ch = *c;
        if (ch == ' ' || ch == '\t') ch = '_';
        if (ch == ',') ch = '.';                          /* Commas separate reachable nodes in the record (Mac15,6 -> Mac15.6) */
        if (ch == '\r' || ch == '\n' || (unsigned char)ch < 32) continue;
        inf[o++] = ch;
    }
    inf[o] = 0;
    return inf;
}

/* ---------- Position records ---------- */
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
    char *bar = strchr(f[7], '|');                       /* version|platform|hostname|OS|model: older versions recognize only the leading version number */
    if (bar) {
        *bar = 0;
        char *s6 = strstr(bar + 1, "|6=");                /* Machine info is followed by |e=<LAN endpoint> |6=<IPv6 address / -> */
        if (s6) { *s6 = 0; snprintf(r->addr6, sizeof r->addr6, "%s", s6 + 3); }
        char *su = strstr(bar + 1, "|u=");
        if (su) { *su = 0; snprintf(r->upunch, sizeof r->upunch, "%s", su + 3); }
        char *sp = strstr(bar + 1, "|p=");
        if (sp) { *sp = 0; snprintf(r->punch, sizeof r->punch, "%s", sp + 3); }
        char *se = strstr(bar + 1, "|e=");               /* Split from right to left: ...|f=features|e=endpoints */
        if (se) { *se = 0; snprintf(r->eps, sizeof r->eps, "%s", se + 3); }
        char *sf = strstr(bar + 1, "|f=");
        if (sf) { *sf = 0; snprintf(r->feats, sizeof r->feats, "%s", sf + 3); }
        char *sn = strstr(bar + 1, "|n=");               /* After machine info: |m=1 (IPv4 address is a mapped entry) |n=NAT type */
        if (sn) { *sn = 0; r->nat = nat_parse(sn + 3); }
        char *sh = strstr(bar + 1, "|h=");               /* |m=...|h=46: address families that passed the loopback self-test */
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
    if (!cur) { if (G.nr >= MAXM) return; cur = &G.r[G.nr++]; }
    int changed = fresh ? (r.relay || r.addr6[0] == '[' || r.eps[0]) : (r.relay != cur->relay || (r.relay && strcmp(cur->addr, r.addr)) || strcmp(cur->addr6, r.addr6) || strcmp(cur->eps, r.eps) || strcmp(cur->upunch, r.upunch));   /* Reachability advertisement / endpoints changed */
    r.rx_ms = now_ms();
    r.observed = conn_by_peer(r.ed) >= 0 ? DIRECT_PEER : fresh ? FORWARDED_ONCE : REPEATED;
    /* A single cached announcement cannot by itself establish history. */
    r.was_entry = m->relay || hint_find(r.ed) || (!fresh && (cur->relay || cur->was_entry));
    *cur = r;
    /* A newer position can also undo a fallback hint without changing its own text. */
    changed |= hint_set(r.ed, r.relay && addr_fam(r.addr) == 4 ? r.addr : NULL, 0);
    changed |= hint_set(r.ed, r.addr6[0] == '[' ? r.addr6 : NULL, 1);
    if (!mesh_host && !has_feat(r.ed, "leaf")) rel_saw(r.ver);
    if (changed) {
        targets_sync();
        for (int i = 0; i < MAXC; i++) if (G.c[i].state == C_UP && !memcmp(G.c[i].peer, r.ed, 32)) G.c[i].peer_relay = ed_relay(r.ed);
    }
    flood(from, cur->line);
}

void disc_on_up(int i)
{
    /* A forwarded copy can arrive just before our own handshake. */
    rec_t *r = rec_by_ed(G.c[i].peer);
    if (r) r->observed = DIRECT_PEER;
    conn_send(i, F_TRUST, 0, G.trust.text, G.trust.tlen);
    for (int k = 0; k < G.nr; k++) conn_send(i, F_REC, 0, G.r[k].line, strlen(G.r[k].line));
    G.mypub_ms = 0;                                    /* Resend this machine's record immediately on the next round */
}

static void clean(char *s) { for (; *s; s++) if (*s == ' ' || *s == ',' || *s == ':') *s = '_'; }

/* A configured distribution source can supply newer membership and addresses. */
static void seed_import(const char *path)
{
    static char t[MAXSEED];
    long n = m_read(path, t, sizeof t - 1);
    if (n <= 0 || strncmp(t, "custhub-seed v1\n", 16)) return;
    t[n] = 0;
    char *tr = strstr(t, "\n--trust--\n");
    if (!tr) return;
    *tr = 0;
    mtrust_apply(tr + 11, strlen(tr + 11), N_("published seed"));
    int got = 0;
    for (char *h = strstr(t, "\nhint "); h; h = strstr(h + 1, "\nhint ")) {
        char l[300]; size_t ll = strcspn(h + 6, "\n"); if (ll >= sizeof l) continue;
        memcpy(l, h + 6, ll); l[ll] = 0;
        got += hint_import(l, 0);
    }
    logf_("%d new reachable addresses from the published seed", got);
    if (got) targets_sync();
}

/* Delayed forwarding can refresh just one endpoint. Check that both are
 * quiet and that either signed neighbor list names the other. */
static int lost_group(const rec_t *const missing[], int i)
{
    for (int j = 0; j < G.trust.n; j++) {
        if (i == j || !missing[j]) continue;
        if (list_has(missing[i]->relays, G.trust.m[j].name) ||
            list_has(missing[j]->relays, G.trust.m[i].name)) return 1;
    }
    return 0;
}

typedef struct {
    int64_t check, due, gap, newest;
    unsigned first, tried, count;
} recovery_t;

static const member_t *partition_probe(recovery_t *p, int64_t now, int64_t wait)
{
    if (mesh_host || now < p->check) return NULL;
    int64_t scan = wait > 0 && wait < DHT_FIND_MS ? wait : DHT_FIND_MS;
    p->check = now + scan;
    const rec_t *missing[MAXM] = {0};
    const member_t *entry[MAXM];
    unsigned count = 0, active = 0, mine = MAXM, unseen = 0;
    int64_t newest = 0;
    for (int i = 0; i < G.trust.n; i++) {
        member_t *m = &G.trust.m[i];
        if (!memcmp(m->ed, G.id.ed, 32)) { mine = active++; continue; }
        rec_t *r = rec_by_ed(m->ed);
        if (r && list_has(r->feats, "leaf")) continue;
        if (conn_by_peer(m->ed) >= 0) { active++; continue; }
        int64_t due = r ? silence_due(r, wait) : G.started_ms + wait;
        if (due > now) {
            if (r) active++;
            if (due < p->check) p->check = due;
        } else if (!r) {
            unseen++;
            if (m->relay || hint_find(m->ed)) entry[count++] = m;
        } else {
            missing[i] = r;
            if (r->observed == FORWARDED_ONCE) unseen++;
        }
    }
    if (unseen < 2) count = 0;                       /* One sleeping peer is not a split */
    for (int i = 0; i < G.trust.n; i++) {
        const rec_t *r = missing[i];
        if (!r) continue;
        /* A cached record can corroborate its neighbor even if only one
         * endpoint later updates. On its own it cannot establish an entry. */
        int replay = r->observed == FORWARDED_ONCE;
        if (!r->was_entry && (replay || !r->relay)) continue;
        if (!(replay && unseen >= 2) && !lost_group(missing, i)) continue;
        if (r->rx_ms > newest) newest = r->rx_ms;
        entry[count++] = &G.trust.m[i];
    }
    if (!count || mine >= active) { p->count = 0; return NULL; }
    /* Signed order spreads first attempts; no peer can reserve another's
     * turn. Different views and disabled sources don't block the group. */
    if (p->count != count || newest > p->newest) {
        int64_t spread = count > 1 ? DHT_FIND_MS : scan;
        int64_t due = now + (active > 1 ? spread * mine / (active - 1) : 0);
        p->due = due;
        p->count = count;
        p->first = mine;
        p->newest = newest;
        p->tried = 0;
        p->gap = DHT_FIND_MS;
    }
    if (now >= p->due) return entry[(p->first + p->tried) % count];
    if (p->due < p->check) p->check = p->due;
    return NULL;
}

static void probe_sent(recovery_t *p, int64_t now, int64_t retry)
{
    if (retry > 0) p->due = retry;
    else {
        if (++p->tried == p->count) {
            p->tried = 0;
            p->gap *= 2;
            if (p->gap > DHT_REFRESH_MS) p->gap = DHT_REFRESH_MS;
        }
        p->due = now + p->gap;
    }
    if (p->due < p->check) p->check = p->due;
}

static int seed_tick(int discover, int64_t now, int64_t wait)
{
    static int h = -1; static unsigned k; static int64_t next;
    char path[300]; snprintf(path, sizeof path, "%s/seed.tmp", G.dir);
    if (h >= 0) { int r = p_fetch_poll(h); if (r) { h = -1; if (r == 1) seed_import(path); remove(path); } return 0; }
    if (!discover || now < next) return 0;
    char url[400];
    if (!rel_url(url, sizeof url, NULL, NULL, "custhub3.seed", k++)) return 0;
    next = now + wait * 2;
    h = p_fetch_start(url, path);
    return 1;
}

void disc_tick(void)
{
    int64_t now = now_ms();
    char relays[160] = "", status[320] = "", body[900], b64[48];
    int any_up = 0;
    for (int m = 0; m < G.trust.n; m++)                  /* Connected to = all members directly connected to this machine (outbound, inbound, punching, UDP): others can route through this machine as a relay */
        if (memcmp(G.trust.m[m].ed, G.id.ed, 32) && conn_by_peer(G.trust.m[m].ed) >= 0) {
            any_up = 1;
            /* Publish paths to this endpoint, but never offer a leaf as a transit hop. */
            if (has_feat(G.trust.m[m].ed, "leaf") || strlen(relays) + strlen(G.trust.m[m].name) + 2 >= sizeof relays) continue;
            if (relays[0]) strcat(relays, ",");
            strcat(relays, G.trust.m[m].name);
        }
    for (int t = 0; t < G.nt; t++) {
        int up = conn_by_peer(G.t[t].ed) >= 0;
        char why[100]; snprintf(why, sizeof why, "%s", up ? "up" : G.t[t].why); clean(why);
        char item[140]; snprintf(item, sizeof item, "%s%s:%s", status[0] ? "," : "", G.t[t].name, why);
        strncat(status, item, sizeof status - strlen(status) - 1);
    }
    if (any_up) G.last_up_ms = now;
    int64_t wait = recovery_wait();
    int lonely = !any_up && now - G.last_up_ms >= wait;
    static recovery_t recovery;
    if (!any_up) recovery.count = 0;
    const member_t *target = any_up ? partition_probe(&recovery, now, wait) : NULL;
    int64_t retry = dht_tick(lonely, target);
    int queried = dns_tick(lonely || target);
    queried |= seed_tick(lonely || target, now, wait);
    if (target && (retry >= 0 || queried)) probe_sent(&recovery, now, retry);
    b64_encode(G.id.ed, 32, b64);
    /* Address: advertise IPv4 if reachable over IPv4, IPv6 if reachable only over IPv6; also append IPv6 to machine info (|6=address, IPv6 outbound access but no inbound connectivity = -) */
    static char v6[64]; static int has6, v6_gen; static int64_t v6_at;
    if (!v6_at || now - v6_at > 30000 || v6_gen != G.net_gen) { v6_at = now; v6_gen = G.net_gen; has6 = G.announce6[0] || !local_ip6(v6, sizeof v6); }   /* Check every half minute whether this machine has outbound IPv6 access */
    char six[96] = "";
    if (G.r6) snprintf(six, sizeof six, "|6=%s", G.pub6); else if (has6) snprintf(six, sizeof six, "|6=-");
    static char eps[200]; static int64_t ep_at; static int ep_gen;         /* LAN endpoints: each LAN IPv4 address on this machine + listening port (when listening on all addresses), checked every half minute */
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
    /* |m=mapped entry |h=address families that passed the loopback self-test |n=NAT type: older versions split from right to left, first |n= then |m=, and read only the first character after |m= -> always put |m=0/1 before |h= when present so older versions discard |h= along with it */
    int hp4 = G.hp4 && G.r4, hp6 = G.hp6 && G.r6, mp = G.r4m && !G.r4;
    char nt[32] = ""; if (mp || hp4 || hp6) snprintf(nt, sizeof nt, "|m=%d", mp); if (hp4 || hp6) { size_t l = strlen(nt); snprintf(nt + l, sizeof nt - l, "|h=%s%s", hp4 ? "4" : "", hp6 ? "6" : ""); }
    if (G.nat) { size_t l = strlen(nt); snprintf(nt + l, sizeof nt - l, "|n=%s", nat_code(G.nat)); }
    /* Full record = "rec <public key> <sequence number> " + body + " <signature>", receivers (all versions) accept at most 799 bytes: body limited to RECBODY; if too long, first remove ":up" from statuses (duplicates "connected to"), then use - for statuses if still too long */
    for (int pass = 0; pass < 3; pass++) {
        if (pass == 1) {                                 /* Keep only those that failed to connect */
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
        static int told; if (pass == 2 && !told++) logf_("position record too long (%d bytes), later fields may be cut", bn);
    }
    if (strcmp(body, G.mybody) || now - G.mypub_ms > POSITION_MS) {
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
    /* Fallback: if a node cannot connect to any reachable node for over 10 seconds -> read the member list from the fallback source; reachable nodes check every 10 seconds (where the administrator puts new member lists)
     * The source is a local file: the client daemon fetches it over HTTP from the relay and saves it here; on the relay it is the copy the administrator uploaded with put; add release hosting later */
    if (G.fallback[0] && now - G.last_fb_ms > 10000 && (G.me_relay || (!any_up && now - G.last_up_ms > 10000))) {
        G.last_fb_ms = now;
        static char t[MAXTEXT];
        long n = m_read(G.fallback, t, sizeof t);
        if (n > 0) {
            int r = mtrust_apply(t, (size_t)n, N_("fallback source"));
            if (r != 0 || !G.me_relay) logf_("fallback source: %s", r > 0 ? "got a new member list" : r == 0 ? "nothing newer" : "verification failed");
        }
    }
}

/* ---------- Pending approval queries: answer only requests freshly signed with the master key (within 5 minutes), keeping names and source addresses of machines outside the member list private from other members ---------- */
#define PNS "custhub-mesh-pending"
void disc_pendq(int from, const uint8_t *pl, size_t n)
{
    if (n > 4000) return;                               /* Every node accepts registrations (new machines contact whichever node they can reach), so every node has pending approvals */
    char t[4096]; memcpy(t, pl, n); t[n] = 0;
    char *nl = strchr(t, '\n');
    long long ts;
    if (!nl || sscanf(t, PNS " %lld", &ts) != 1) return;
    long long now = wall_ms() / 1000;
    uint8_t mk[1][32]; memcpy(mk[0], G.master, 32);
    if (ts < now - 300 || ts > now + 300 || !sshsig_verify(nl + 1, (const uint8_t *)t, (size_t)(nl - t + 1), PNS, mk, 1)) {
        logf_("pending query from %s has no valid master-key signature, ignored", name_of(G.c[from].peer)); return;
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
    if (G.pq_wait > 0) { const char *w = T("# some nodes did not answer (timeout)\n"); p_send(G.pq_fd, w, strlen(w)); }
    if (G.pq_out.len) p_send(G.pq_fd, G.pq_out.p, G.pq_out.len);
    p_close(G.pq_fd); G.pq_fd = 0; buf_free(&G.pq_out);
}

int mesh_conf_load(const char *dir)
{
    if (strlen(dir) >= sizeof G.dir - 40) { fprintf(stderr, T("node directory path too long (max %d bytes): %s\n"), (int)sizeof G.dir - 40, dir); return -1; }
    snprintf(G.dir, sizeof G.dir, "%s", dir);
    char p[300], t[4096];
    snprintf(p, sizeof p, "%s/node.key", dir);
    if (ident_load(p, &G.id)) { fprintf(stderr, T("cannot read %s (run mesh keygen first)\n"), p); return -1; }
    snprintf(p, sizeof p, "%s/conf", dir);
    if (m_read(p, t, sizeof t) < 0) { fprintf(stderr, T("cannot read %s\n"), p); return -1; }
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
        else if (!strcmp(k, "github")) snprintf(G.github, sizeof G.github, "%s", strcmp(v, "-") ? v : "");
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
        else if (!strcmp(k, "forward")) fwd_conf_line("forward", v);
        else if (!strcmp(k, "lanid")) fwd_conf_line("lanid", v);
    }
    if (!have_master) { logf_("conf has no master (master public key)"); return -1; }
    static char tt[MAXTEXT];
    snprintf(p, sizeof p, "%s/trust", dir);
    long n = m_read(p, tt, sizeof tt);
    if (n <= 0 || mtrust_parse(tt, (size_t)n, &G.trust, G.master)) { logf_("%s is missing, malformed or fails verification", p); return -1; }
    member_t *me = member_by_ed(G.id.ed);
    if (me && !G.name[0]) snprintf(G.name, sizeof G.name, "%s", me->name);
    hints_load();
    alias_load();
    G.started_ms = G.last_up_ms = now_ms();
    logf_("start: member list v%ld, %s%s", G.trust.ver, G.me_relay ? "reachable (accepts connections from outside)" : "node", me ? "" : " (not in the member list, waiting for approval)");
    return 0;
}
