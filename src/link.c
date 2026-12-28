/* Link: TCP + Noise IK; wire format [2-byte length][Noise message]; after the handshake, each message is a frame [type 1][stream ID 4][payload]
 * Nodes connect outbound to reachable nodes on the member list; reachable nodes also accept inbound connections and connect to each other (for duplicate links, "keep the one whose initiator has the smaller public key")
 * First handshake payload (encrypted) = "custhub-mesh/version <ed25519 public key> <self-reported info>": reachable nodes use it to mark unlisted nodes as pending approval */
#include "mesh.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

g_t G;
static const char HELLO[] = "custhub-mesh/" MESH_VER;
/* Check-in interval while awaiting approval (new member lists are only available at check-in): every 15 seconds for the first 15 minutes after startup (the user running the join command is waiting), then every 10 minutes
 * Set the CUSTHUB_MESH_PENDING_S environment variable to use a different fixed interval in seconds (for testing) */
static int64_t pending_backoff(void)
{
    static int64_t t0;
    if (!t0) t0 = now_ms();
    const char *e = getenv("CUSTHUB_MESH_PENDING_S");
    long v = e ? atol(e) : 0;
    if (v > 0 && v < 3600) return v * (int64_t)1000;
    return now_ms() - t0 < 15 * 60000 ? 15000 : 600000;
}
#define PENDING_BACKOFF pending_backoff()

static int conn_alloc(int fd, int initiator)
{
    for (int i = 0; i < MAXC; i++) if (G.c[i].state == C_FREE) {
        conn_t *c = &G.c[i];
        memset(c, 0, sizeof *c);
        c->fd = fd; c->initiator = initiator; c->target = -1;
        c->born = c->last_rx = c->last_tx = now_ms();
        c->next_sid = initiator ? 1 : 2;          /* One end uses odd IDs, the other even, to avoid collisions */
        return i;
    }
    return -1;
}

int addr_fam(const char *a)
{
    if (!a || !a[0] || !strcmp(a, "-")) return 0;
    return a[0] == '[' ? 6 : 4;
}

int local_ip6(char *out, size_t cap)
{
    const char *e = getenv("CUSTHUB_IP6");
    if (e) { snprintf(out, cap, "%s", e); return *e ? 0 : -1; }
    return p_local_ip6(out, cap);
}

int conn_by_peer_fam(const uint8_t ed[32], int fam)
{
    int best = -1;
    for (int i = 0; i < MAXC; i++)
        if (G.c[i].state == C_UP && !memcmp(G.c[i].peer, ed, 32) && (fam == 'u' ? G.c[i].udp != 0 : !G.c[i].udp && (!fam || G.c[i].fam == fam)) && (best < 0 || G.c[i].born > G.c[best].born)) best = i;
    return best;
}

/* Routing: choose among direct links to the peer by heartbeat latency, preferring IPv6 > IPv4 > UDP; switch only for a clear speed gain. If a link drops, immediately fall back to another (active streams stay on their original links) */
int conn_by_peer(const uint8_t ed[32])
{
    int best = -1, bs = 0, known = 0, mr[MAXC];
    for (int i = 0; i < MAXC; i++) {                     /* Use each link's minimum latency over the last 30 seconds; treat unmeasured links (just connected) as fast as the fastest known link so preferences apply immediately */
        mr[i] = 0;
        if (G.c[i].state != C_UP || memcmp(G.c[i].peer, ed, 32)) continue;
        for (int k = 0; k < (G.c[i].rn < 6 ? G.c[i].rn : 6); k++) if (!mr[i] || G.c[i].rs[k] < mr[i]) mr[i] = G.c[i].rs[k];
        if (mr[i] && (!known || mr[i] < known)) known = mr[i];
    }
    for (int i = 0; i < MAXC; i++) {
        conn_t *c = &G.c[i];
        if (c->state != C_UP || memcmp(c->peer, ed, 32)) continue;
        int s = (mr[i] ? mr[i] : known) + (c->udp ? 25 : c->fam == 6 ? 0 : 20);   /* Prefer IPv6 (switch only if at least 20ms slower) and TCP over UDP (switch only if UDP is at least 5ms faster) */
        if (best < 0 || s < bs || (s == bs && c->born > G.c[best].born)) { best = i; bs = s; }
    }
    return best;
}

uint32_t conn_new_sid(int i) { uint32_t s = G.c[i].next_sid; G.c[i].next_sid += 2; return s; }

static int raw_send(conn_t *c, const uint8_t *m, size_t n)
{
    uint8_t h[2] = { (uint8_t)(n >> 8), (uint8_t)n };
    if (buf_add(&c->out, h, 2) || buf_add(&c->out, m, n)) return -1;
    c->last_tx = now_ms(); c->txb += (int64_t)n + 2;
    return 0;
}

int conn_send(int i, int type, uint32_t sid, const void *pl, size_t n)
{
    conn_t *c = &G.c[i];
    if (c->guest && *c->gp.grant && type != F_PING && type != F_PONG &&
        type != F_DATA && type != F_FIN && type != F_CLOSE && type != F_CREDIT) return -1;
    if (c->state != C_UP || n > MAXMSG - 5 - 16) return -1;
    static uint8_t f[MAXMSG], ct[MAXMSG];
    f[0] = (uint8_t)type;
    f[1] = (uint8_t)(sid >> 24); f[2] = (uint8_t)(sid >> 16); f[3] = (uint8_t)(sid >> 8); f[4] = (uint8_t)sid;
    if (n) memcpy(f + 5, pl, n);
    long cn = cs_seal(&c->tx, f, n + 5, ct);
    if (raw_send(c, ct, (size_t)cn)) return -1;
    if (c->out.len > OUTDROP) { conn_close(i, N_("send backlog too large")); return -1; }
    return 0;
}

void conn_close(int i, const char *why)
{
    conn_t *c = &G.c[i];
    if (c->state == C_FREE) return;
    if (c->state == C_UP && !c->closing && (member_by_ed(G.id.ed) || c->guest)) logf_("link down %s: %s", name_of(c->peer), why);
    int pending = c->initiator && !member_by_ed(G.id.ed) && !c->guest;
    for (int t = 0; t < G.nt; t++) if (G.t[t].conn6 == i) {
        G.t[t].conn6 = -1; snprintf(G.t[t].why6, sizeof G.t[t].why6, "%s", why); G.t[t].next6 = now_ms() + G.t[t].back6;
    }
    for (int t = 0; t < G.nt; t++) if (G.t[t].conn == i) {
        target_t *tg = &G.t[t];
        tg->conn = -1;
        snprintf(tg->why, sizeof tg->why, "%s", pending ? N_("registered, waiting for approval") : why);
        tg->next_try = now_ms() + (pending ? PENDING_BACKOFF : tg->backoff);   /* Backoff has already doubled in dial */
        if (pending) logf_("registered with %s, waiting for approval (again in %lld s)", tg->name, (long long)(PENDING_BACKOFF / 1000));
    }
    if (c->probe_for && c->state != C_UP) {            /* Testing another node's port: connection failed */
        int f = c->probe_for - 1; char m[140];
        snprintf(m, sizeof m, "no %s", why);
        if (G.c[f].state == C_UP) conn_send(f, c->probe_ans ? c->probe_ans : F_PROBEA, 0, m, strlen(m));
        if (G.c[f].closing == 3) conn_finish(f);
    }
    if (G.probing && G.probe_conn == i) { G.probing = 0; if (G.probe_fam == 6) G.probe6_next = 0; else G.probe_next = 0; }   /* The connect-back test request was lost with this link: immediately retry on another link */
    int was_up = c->state == C_UP;
    c->state = C_FREE;
    if (was_up) hop_conn_down(i);
    if (c->fd >= 0) p_close(c->fd);
    if (c->udp) { udp_free(c->udp - 1); c->udp = 0; }
    buf_free(&c->in); buf_free(&c->out);
    memset(&c->hs, 0, sizeof c->hs); memset(&c->tx, 0, sizeof c->tx); memset(&c->rx, 0, sizeof c->rx);
}

/* Finish a check-in / test link: half-close once queued data is sent (if the buffer is already empty, conn_write won't run again, so half-close here) */
void conn_finish(int i)
{
    conn_t *c = &G.c[i];
    if (c->state != C_UP) return;
    c->closing = 1;
    if (!c->out.len) { p_shut_wr(c->fd); c->closing = 2; }
}

/* Two links to the same peer over the same protocol: if each side dialed once, keep "the one whose initiator has the smaller public key"; if one side dialed twice, keep the newer link */
static void dedupe(int i)
{
    conn_t *c = &G.c[i];
    for (int j = 0; j < MAXC; j++) {
        if (c->hold || G.c[j].hold) continue;        /* The link used to keep the mapping coexists with regular links (its sole purpose is to keep the NAT mapping alive) */
        if (j == i || G.c[j].state != C_UP || memcmp(G.c[j].peer, c->peer, 32) || G.c[j].fam != c->fam || !G.c[j].udp != !c->udp) continue;   /* Keep one link each for v4, v6, and UDP */
        int drop = j;
        if (c->initiator != G.c[j].initiator) {        /* Each side dialed once: both sides apply the same rule regardless of whether they count as reachable (otherwise each drops a different link and they keep reconnecting) */
            int me_small = memcmp(G.id.ed, c->peer, 32) < 0;
            int keep_mine = me_small;                 /* Keep the link initiated by the side with the smaller public key */
            drop = (c->initiator == keep_mine) ? j : i;
        }
        conn_close(drop, N_("duplicate link"));
        if (drop == i) return;
    }
}

static void on_up(int i)
{
    conn_t *c = &G.c[i];
    c->state = C_UP;
    c->peer_relay = c->pm ? ed_relay(c->peer) : 0;
    if (!member_by_ed(G.id.ed) && !c->guest) {         /* This machine is still awaiting approval and has no pass: this link is only for check-in; disconnect once the reachable node sends the member list */
        if (G.relay_off || G.lfd < 0) conn_send(i, F_PROBE, 0, "-", 1);   /* This machine does not count as reachable: tell the reachable node not to wait for a connect-back test request */
        return;
    }
    logf_("link up %s (%s, %s%s%s)", name_of(c->peer), c->udp ? "UDP" : c->punch ? "punched" : c->initiator ? "outbound" : "inbound", c->addr, c->proxy ? ", via proxy" : "", c->guest ? ", guest" : "");
    if (c->target >= 0) {
        target_t *t = &G.t[c->target];
        if (t->conn == i) {
            if (!strcmp(c->addr, t->addr)) t->verified4 = 1;
            t->backoff = 1000; t->attempt = 0;
            snprintf(t->why, sizeof t->why, "%s", c->proxy ? N_("up via proxy") : "up");
        } else if (t->conn6 == i) {
            if (!strcmp(c->addr, t->addr6)) t->verified6 = 1;
            t->back6 = 1000; snprintf(t->why6, sizeof t->why6, "up");
        }
    }
    G.last_up_ms = now_ms();
    dedupe(i);
    if (c->state == C_UP) disc_on_up(i);
}

static void on_frame(int i, const uint8_t *f, size_t n)
{
    if (n < 5) { conn_close(i, N_("frame too short")); return; }
    int type = f[0];
    uint32_t sid = (uint32_t)f[1] << 24 | (uint32_t)f[2] << 16 | (uint32_t)f[3] << 8 | f[4];
    const uint8_t *pl = f + 5; size_t pn = n - 5;
    if (G.c[i].guest && *G.c[i].gp.grant && (type < F_PING || type > F_CREDIT || type == F_REC || type == F_TRUST)) {
        conn_close(i, N_("bad request")); return;
    }
    switch (type) {
    case F_PING:  conn_send(i, F_PONG, 0, pl, pn < 16 ? pn : 0); break;   /* Echo the timestamp unchanged */
    case F_PONG:
        if (pn == 8) {                                   /* Round-trip latency: use the timestamp from when this machine sent the heartbeat; smooth the result */
            int64_t t = 0; for (int k = 0; k < 8; k++) t = t << 8 | pl[k];
            int64_t d = now_ms() - t;
            if (d >= 0 && d < 60000) {
                G.c[i].rtt = G.c[i].rtt ? (G.c[i].rtt * 3 + (int)d + 3) / 4 : ((int)d ? (int)d : 1);
                G.c[i].rs[G.c[i].rn++ % 6] = (int)d ? (int)d : 1;
            }
        }
        break;
    case F_REC:   disc_rec_in(i, (const char *)pl, pn); break;
    case F_TRUST: mtrust_apply((const char *)pl, pn, name_of(G.c[i].peer)); break;
    case F_PENDQ: disc_pendq(i, pl, pn); break;
    case F_PENDA: disc_penda(i, pl, pn); break;
    case F_PROBE: qual_probe_in(i, pl, pn); break;
    case F_PROBEA: qual_probe_ans(i, pl, pn); break;
    case F_WHO:   conn_send(i, F_WHOA, 0, G.c[i].addr, strlen(G.c[i].addr)); break;   /* Peer address as seen by this machine */
    case F_UPROBE: qual_uprobe_in(i, pl, pn); break;
    case F_MPROBE: map_probe_in(i, pl, pn); break;
    case F_MPROBEA: map_probe_ans(i, pl, pn); break;
    case F_WHOA:  { char a[80]; size_t k = pn < sizeof a - 1 ? pn : sizeof a - 1; memcpy(a, pl, k); a[k] = 0; if (G.c[i].hold) map_who_ans(i, a); else punch_who_ans(i, a); } break;
    default:      hop_frame(i, type, sid, pl, pn); break;
    }
}

/* Unlisted node checking in: record the handshake payload's ed25519 public key (must match the x25519 key authenticated by the handshake) and self-reported info in <directory>/pending */
static void note_pending(conn_t *c, const uint8_t *pl, long n)
{
    char t[300], ver[40] = "", edb[64] = "", info[200] = "";
    if (n <= 0 || n >= (long)sizeof t) return;
    memcpy(t, pl, (size_t)n); t[n] = 0;
    if (sscanf(t, "%39s %63s %199[^\n]", ver, edb, info) < 2) return;
    uint8_t ed[32], x[32];
    if (b64_decode(edb, strlen(edb), ed, 32) != 32) return;
    ed_to_x(ed, x);
    if (memcmp(x, c->hs.rs, 32)) { logf_("registration key does not match the handshake identity (from %s), ignored", c->addr); return; }
    for (char *p = info; *p; p++) if ((unsigned char)*p < 0x20) *p = '_';
    char path[300], old[16384], line[512], out[16384] = "";
    snprintf(path, sizeof path, "%s/pending", G.dir);
    long on = m_read(path, old, sizeof old);
    size_t ol = 0; int count = 0;
    if (on > 0) {   /* Keep only the latest line per public key, up to 100 lines total */
        char *save = NULL;
        for (char *l = m_tok(old, "\n", &save); l; l = m_tok(NULL, "\n", &save)) {
            if (!strncmp(l, edb, strlen(edb)) && l[strlen(edb)] == ' ') continue;
            if (++count > 99) break;
            ol += (size_t)snprintf(out + ol, sizeof out - ol, "%s\n", l);
            if (ol >= sizeof out - 600) break;
        }
    }
    int ln = snprintf(line, sizeof line, "%s %lld %s %s\n", edb, (long long)(wall_ms() / 1000), c->addr, info[0] ? info : "-");
    if (ol + (size_t)ln < sizeof out) { memcpy(out + ol, line, (size_t)ln); ol += (size_t)ln; }
    m_write(path, out, ol);
    logf_("pending: %s (%s, from %s)", edb, info[0] ? info : "-", c->addr);
}

/* Unlisted node presenting a pass (starting on the second line of the first handshake payload): once verified, let it join as a guest and relay only to machines in the pass's to field */
static int guest_admit(conn_t *c, const uint8_t *pl, long n)
{
    char why[80], edb[64] = "", ver[40] = "";
    const char *nl = memchr(pl, '\n', (size_t)n);
    if (!nl) return 0;
    if (sscanf((const char *)pl, "%39s %63s", ver, edb) != 2) return 0;
    uint8_t ed[32], x[32];
    if (b64_decode(edb, strlen(edb), ed, 32) != 32) return 0;
    ed_to_x(ed, x);
    if (memcmp(x, c->hs.rs, 32)) return 0;
    if (pass_parse(nl + 1, (size_t)(n - (nl + 1 - (const char *)pl)), G.master, &c->gp, why, sizeof why) ||
        pass_allows(&c->gp, ed, NULL, NULL, wall_ms() / 1000, why, sizeof why)) {
        logf_("pass of guest ?%.8s rejected (%s), treated as a registration", edb, why);
        return 0;
    }
    if (c->web_mode && (!c->gp.grant[0] || !c->gp.target[0] || !strcmp(c->gp.svc, "revoke"))) return 0;
    if (c->web_mode == WEB_DROP && (strcmp(c->gp.svc, "drop") || !(c->gp.rights & GR_ONCE))) return 0;
    c->guest = 1; c->pm = NULL; memcpy(c->peer, ed, 32);
    return 1;
}

static void on_msg(int i, uint8_t *m, size_t n)
{
    conn_t *c = &G.c[i];
    static uint8_t out[MAXMSG], pl[MAXMSG];
    if (c->state == C_HS && !c->initiator) {            /* Responder received the first message */
        long r = hs_read1(&c->hs, m, n, pl, sizeof pl);
        if (r < 0) { conn_close(i, N_("handshake failed")); return; }
        member_t *pm = member_by_x(c->hs.rs);
        if (pm && c->web_mode) { conn_close(i, N_("bad grant")); return; }
        if (pm && r >= 6 && !memcmp(pl + r - 6, " probe", 6)) {   /* A member connected to test this machine's port: the handshake authenticated this machine; disconnect after replying */
            long w = hs_write2(&c->hs, (const uint8_t *)HELLO, sizeof HELLO - 1, out, &c->tx, &c->rx);
            raw_send(c, out, (size_t)w);
            c->state = C_UP; c->closing = 1; c->probe_in = 1; c->pm = pm; memcpy(c->peer, pm->ed, 32);
            return;
        }
        if (!pm && guest_admit(c, pl, r)) {               /* Guest: connect to whichever node is accessible (all nodes accept guests) */
            static const char GH[] = "custhub-mesh/" MESH_VER " guest";
            long w = hs_write2(&c->hs, (const uint8_t *)GH, sizeof GH - 1, out, &c->tx, &c->rx);
            raw_send(c, out, (size_t)w);
            on_up(i);
            return;
        }
        if (!pm && (c->web_mode || memchr(pl, '\n', (size_t)r) || mesh_host)) {
            /* A presented but rejected pass is not a check-in. */
            conn_close(i, N_("bad grant")); return;
        }
        if (!pm) {
            /* Unlisted node checking in: record it, finish the handshake, send the current member list, then disconnect (once approved, it can use this list to join as a full member) */
            note_pending(c, pl, r);
            long w = hs_write2(&c->hs, (const uint8_t *)HELLO, sizeof HELLO - 1, out, &c->tx, &c->rx);
            raw_send(c, out, (size_t)w);
            c->state = C_UP; c->closing = 3; c->pm = NULL; memset(c->peer, 0, 32);   /* Wait for its connect-back test request (up to 15 seconds) */
            conn_send(i, F_TRUST, 0, G.trust.text, G.trust.tlen);
            return;
        }
        c->pm = pm; memcpy(c->peer, pm->ed, 32);
        long w = hs_write2(&c->hs, (const uint8_t *)HELLO, sizeof HELLO - 1, out, &c->tx, &c->rx);
        raw_send(c, out, (size_t)w);
        on_up(i);
        return;
    }
    if (c->state == C_HS) {                             /* Initiator received the response */
        long r = hs_read2(&c->hs, m, n, pl, sizeof pl, &c->tx, &c->rx);
        if (r < 0) { conn_close(i, N_("handshake failed (wrong peer key)")); return; }
        if (c->probe_for) {                              /* Testing another node's port: a successful handshake means the address accepts inbound connections and belongs to that node */
            int f = c->probe_for - 1; char m[100];
            snprintf(m, sizeof m, "ok %s", c->addr);
            if (G.c[f].state == C_UP) conn_send(f, c->probe_ans ? c->probe_ans : F_PROBEA, 0, m, strlen(m));
            if (G.c[f].closing == 3) conn_finish(f);
            c->probe_for = 0; c->state = C_UP;
            conn_close(i, N_("connect-back test done"));
            return;
        }
        if (!member_by_ed(G.id.ed) && r >= 6 && !memcmp(pl + r - 6, " guest", 6)) c->guest = 1;   /* The reachable node accepted this machine's pass */
        on_up(i);
        return;
    }
    if (c->closing == 1) return;                        /* Link set to disconnect after sending: ignore everything the peer sends */
    long r = cs_open(&c->rx, m, n, pl);
    if (r < 0) { conn_close(i, N_("decryption failed")); return; }
    c->last_rx = now_ms();
    if (c->closing == 3) {                              /* Check-in link: accept only connect-back test requests */
        if (r >= 5 && pl[0] == F_PROBE) qual_probe_in(i, pl + 5, (size_t)r - 5);
        return;
    }
    on_frame(i, pl, (size_t)r);
}

static void hs_start(int i);
static void conn_write(int i);
static const void *memmem_(const void *h, size_t hn, const void *n, size_t nn)
{
    for (size_t i = 0; i + nn <= hn; i++) if (!memcmp((const char *)h + i, n, nn)) return (const char *)h + i;
    return NULL;
}

static void conn_read(int i)
{
    conn_t *c = &G.c[i];
    static uint8_t tmp[65536];
    long r = p_recv(c->fd, tmp, sizeof tmp);
    if (r == 0) { conn_close(i, N_("closed by peer")); return; }
    if (r == P_AGAIN) return;
    if (r < 0) { conn_close(i, p_strerr(p_lasterr())); return; }
    conn_feed(i, tmp, (size_t)r);
}

void conn_feed(int i, const uint8_t *tmp, size_t r)
{
    conn_t *c = &G.c[i];
    c->last_rx = now_ms(); c->rxb += (int64_t)r;
    if (buf_add(&c->in, tmp, r)) { conn_close(i, N_("out of memory")); return; }
    if (c->state == C_CONNECTING && c->proxy == 2) {   /* Proxy response: only a 2xx status line means connected; wait for all headers before starting the handshake (the proxy won't forward peer bytes before the handshake) */
        const uint8_t *e = memmem_(c->in.p, c->in.len, "\r\n\r\n", 4);
        if (!e) { if (c->in.len > 4096) conn_close(i, N_("proxy answer too long")); return; }
        char st[80]; size_t sl = 0;
        while (sl < sizeof st - 1 && sl < c->in.len && c->in.p[sl] != '\r') { st[sl] = (char)c->in.p[sl]; sl++; }
        st[sl] = 0;
        int code = 0; sscanf(st, "HTTP/%*s %d", &code);
        if (code < 200 || code > 299) { char m[120]; snprintf(m, sizeof m, N_("proxy refused: %s"), st); conn_close(i, m); return; }
        buf_eat(&c->in, (size_t)(e + 4 - c->in.p));
        c->proxy = 3;
        hs_start(i);
        conn_write(i);
        return;
    }
    /* A browser bridge always writes this prefix before forwarding any bytes.
     * It only narrows admission. The holder still proves possession in Noise. */
    if (c->state == C_HS && !c->initiator && !c->udp && !c->web_mode) {
        if (c->in.len >= sizeof WEB_DROP_PREFIX - 1 && !memcmp(c->in.p, WEB_DROP_PREFIX, sizeof WEB_DROP_PREFIX - 1)) {
            c->web_mode = WEB_DROP;
            buf_eat(&c->in, sizeof WEB_DROP_PREFIX - 1);
        } else if (c->in.len >= sizeof WEB_SCOPE_PREFIX - 1 && !memcmp(c->in.p, WEB_SCOPE_PREFIX, sizeof WEB_SCOPE_PREFIX - 1)) {
            c->web_mode = WEB_SCOPED;
            buf_eat(&c->in, sizeof WEB_SCOPE_PREFIX - 1);
        }
    }
    if (c->state == C_HS && !c->initiator && !c->udp && !c->web_mode && c->in.len >= 4 && !memcmp(c->in.p, "GET ", 4)) {   /* Regular HTTP download (rel.c): the first handshake message's length prefix cannot be "GE" */
        if (c->in.len > 4096) { conn_close(i, N_("HTTP request too long")); return; }
        if (!memmem_(c->in.p, c->in.len, "\r\n\r\n", 4) && !memmem_(c->in.p, c->in.len, "\n\n", 2)) return;   /* Wait for all request headers */
        static char rq[4097]; size_t rn = c->in.len; memcpy(rq, c->in.p, rn); rq[rn] = 0;
        int fd = c->fd; c->fd = -1;
        conn_close(i, "HTTP");
        http_take(fd, rq, rn, c->addr);
        return;
    }
    size_t off = 0;
    while (c->state != C_FREE && c->in.len - off >= 2) {
        size_t n = (size_t)c->in.p[off] << 8 | c->in.p[off + 1];
        if (c->in.len - off - 2 < n) break;
        on_msg(i, c->in.p + off + 2, n);
        off += 2 + n;
    }
    if (c->state != C_FREE) buf_eat(&c->in, off);
}

static void conn_write(int i)
{
    conn_t *c = &G.c[i];
    if (c->state == C_CONNECTING && c->proxy == 2) return;   /* Wait for the proxy response */
    if (c->state == C_CONNECTING) {
        int err = c->udp ? 0 : p_dial_result(c->fd);
        if (err) { conn_close(i, c->proxy ? N_("cannot reach the proxy") : p_strerr(err)); return; }
        if (c->proxy == 1) {                            /* Connected to the proxy: ask it to connect to the peer (HTTP CONNECT), then start the handshake after a 200 response */
            char rq[200]; int n = snprintf(rq, sizeof rq, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", c->addr, c->addr);
            if (p_send(c->fd, rq, (size_t)n) != n) { conn_close(i, N_("proxy did not accept the request")); return; }
            c->proxy = 2; return;
        }
        if (punch_conn_ready(i)) return;
        hs_start(i);
    }
    if (c->udp) { udp_send_conn(i); return; }
    while (c->out.len) {
        long w = p_send(c->fd, c->out.p, c->out.len);
        if (w == P_AGAIN) return;
        if (w < 0) { conn_close(i, p_strerr(p_lasterr())); return; }
        buf_eat(&c->out, (size_t)w);
    }
    /* Check-in link: half-close after sending the member list, then close when the peer closes or after 5 seconds (an immediate close may cause an RST if data remains unread) */
    if (c->closing == 1 && !c->out.len) { p_shut_wr(c->fd); c->closing = 2; }
}

static void hs_start(int i)                             /* Initiator: send the first handshake message */
{
    conn_t *c = &G.c[i];
    {
        c->state = C_HS;
        static uint8_t m1[PASSMAX + 512];
        static char pl[PASSMAX + 300]; char edb[48];
        b64_encode(G.id.ed, 32, edb);
        int pn = snprintf(pl, sizeof pl, "%s %s %s", HELLO, edb, c->probe_for ? "probe" : G.hello[0] ? G.hello : G.name);
        if (!member_by_ed(G.id.ed) && !c->probe_for) {                    /* Unlisted: attach a pass if available; join as a guest if the reachable node accepts it */
            pl[pn++] = '\n';
            int k = pass_load(NULL, NULL, pl + pn, sizeof pl - (size_t)pn, NULL, 0);
            if (k) pn += k; else pn--;
        }
        long n = hs_write1(&c->hs, (const uint8_t *)pl, (size_t)pn, m1);
        raw_send(c, m1, (size_t)n);
    }
}

static void dial(int t, int six)
{
    target_t *tg = &G.t[t];
    char host[64]; int port;
    char *why = six ? tg->why6 : tg->why; size_t wc = six ? sizeof tg->why6 : sizeof tg->why;
    const char *addr;
    int via = 0;
    if (six) {
        tg->next6 = now_ms() + tg->back6; tg->back6 = tg->back6 < 8000 ? tg->back6 * 2 : 8000;
        addr = tg->addr6;
    } else {
        /* Multiple endpoints: try the self-reported address, address book / old member list entries, and all LAN endpoints reported by the peer in turn (skip this machine's own addresses); keep successful connections */
        const char *cand[8]; int nc = 0;
        if (tg->addr[0]) cand[nc++] = tg->addr;
        if (tg->alt[0]) cand[nc++] = tg->alt;
        static char mine[16][48]; static int nmine; static int64_t mine_at; static int mine_gen;
        if (!mine_at || now_ms() - mine_at > 30000 || mine_gen != G.net_gen) { mine_at = now_ms(); mine_gen = G.net_gen; nmine = p_local_ipv4s(mine, 16); }
        for (int k = 0; k < tg->nep && nc < 8; k++) {
            char h[64]; int pp, own = 0;
            if (hostport(tg->ep[k], h, sizeof h, &pp)) continue;
            char lh[64]; int lp = 0;                        /* This machine's own address + its listening port = dialing itself; skip */
            if (!hostport(G.lspec, lh, sizeof lh, &lp)) for (int j = 0; j < nmine; j++) if (!strcmp(mine[j], h) && pp == lp) own = 1;
            if (!own) cand[nc++] = tg->ep[k];
        }
        int cap = tg->direct ? 60000 : 8000;            /* Nodes with only LAN endpoints (probably on a different LAN): use a longer backoff */
        if (!nc) { tg->next_try = now_ms() + cap; snprintf(why, wc, N_("no address to try")); return; }
        /* Try direct twice first. Then alternate whole passes, so every
         * address gets both paths even when the candidate count is even. */
        unsigned attempt = tg->attempt++;
        int round = (int)(attempt % nc);
        via = G.proxy[0] && attempt >= 2 && ((attempt - 2) / nc) % 2 == 0;
        addr = cand[round];
        if (round + 1 < nc) tg->next_try = now_ms() + 1000;   /* More candidates left this round: try the next one in one second */
        else { tg->next_try = now_ms() + tg->backoff; tg->backoff = tg->backoff < cap ? tg->backoff * 2 : cap; }
    }
    if (hostport(addr, host, sizeof host, &port)) { snprintf(why, wc, N_("bad address: %s"), addr); return; }
    char ph[64]; int pp = 0;
    if (via && hostport(G.proxy, ph, sizeof ph, &pp)) { snprintf(why, wc, N_("bad proxy in conf: %s"), G.proxy); via = 0; }
    int fd = via ? p_dial(ph, pp, 1, why, wc) : p_dial(host, port, 1, why, wc);
    if (fd < 0) return;
    int i = conn_alloc(fd, 1);
    if (i < 0) { p_close(fd); return; }
    conn_t *c = &G.c[i];
    c->state = C_CONNECTING; c->target = t; c->fam = addr_fam(addr); c->proxy = via;
    snprintf(c->addr, sizeof c->addr, "%s", addr);
    member_t *pm = member_by_ed(tg->ed);
    if (!pm) { conn_close(i, N_("not in the member list")); return; }
    c->pm = pm; memcpy(c->peer, tg->ed, 32);
    hs_init(&c->hs, 1, G.id.xsec, G.id.x, pm->x);
    if (six) tg->conn6 = i; else tg->conn = i;
}

/* Network changes on this machine (switching Wi-Fi, getting a new address after an ONT reboot, plugging or unplugging Ethernet): check local addresses every 2 seconds; on change, recheck and reconnect immediately without waiting for a timeout
 *   Send heartbeats on all links immediately; close any with no reply within 3 seconds (likely bound to an address that no longer exists); restart mapping discovery, UPnP, connect-back tests, dialing and UDP hot standby from scratch */
void net_watch(void)
{
    static char last[800]; static int64_t at; static int first = 1;
    int64_t now = now_ms();
    if (now - at < 2000) return;
    at = now;
    char ips[16][48], cur[800] = "", v6[64], tmp[48]; int n = p_local_ipv4s(ips, 16); size_t l = 0;
    for (int a = 0; a < n; a++) for (int b = a + 1; b < n; b++) if (strcmp(ips[a], ips[b]) > 0) { memcpy(tmp, ips[a], 48); memcpy(ips[a], ips[b], 48); memcpy(ips[b], tmp, 48); }   /* Sort: the system may return addresses in a different order, which does not count as a change */
    for (int k = 0; k < n; k++) l += (size_t)snprintf(cur + l, sizeof cur - l, "%s ", ips[k]);
    if (!local_ip6(v6, sizeof v6)) l += (size_t)snprintf(cur + l, sizeof cur - l, "%s", v6);
    const char *sf = getenv("CUSTHUB_NET_SIG_FILE");     /* Test: change this file's contents to simulate a network change */
    char sb[64]; long sn = sf ? m_read(sf, sb, sizeof sb - 1) : -1;
    if (sn > 0 && l < sizeof cur) { sb[sn] = 0; snprintf(cur + l, sizeof cur - l, " %s", sb); }
    if (first) { first = 0; snprintf(last, sizeof last, "%s", cur); return; }
    if (!strcmp(cur, last)) return;
    logf_("local network changed: [%s] -> [%s], reconnecting", last, cur);
    snprintf(last, sizeof last, "%s", cur);
    G.net_gen++; G.net_changed = now;
    for (int i = 0; i < MAXC; i++) if (G.c[i].state == C_UP) { G.c[i].ping_at = 0; G.c[i].last_tx = 0; }
    for (int t = 0; t < G.nt; t++) { G.t[t].attempt = 0; G.t[t].next_try = G.t[t].next6 = 0; G.t[t].backoff = G.t[t].back6 = 1000; }
    G.probe_next = G.probe6_next = 0; G.mypub_ms = 0;
    punch_reset(); upnp_reset(); nat_reset(); map_reset();
}

/* Punching link: both peers dial the same address pair simultaneously, forming one TCP connection; the peer with the smaller public key initiates Noise, and the other waits for the handshake once connected (punch_conn_ready) */
int link_punch(int fd, const uint8_t ed[32], const char *addr)
{
    member_t *pm = member_by_ed(ed);
    if (!pm) { p_close(fd); return -1; }
    int init = memcmp(G.id.ed, ed, 32) < 0;
    int i = conn_alloc(fd, init);
    if (i < 0) { p_close(fd); return -1; }
    conn_t *c = &G.c[i];
    c->state = C_CONNECTING; c->punch = 1; c->fam = 4; c->pm = pm; memcpy(c->peer, ed, 32);
    snprintf(c->addr, sizeof c->addr, "%s", addr);
    if (init) hs_init(&c->hs, 1, G.id.xsec, G.id.x, pm->x);
    return i;
}

/* UDP link (KCP session us-1 in udp.c): the initiator supplies ed and sends the first handshake message as in TCP dialing; the responder waits for the handshake */
int conn_new_udp(int us, int init, const uint8_t ed[32], const char *addr)
{
    member_t *pm = init ? member_by_ed(ed) : NULL;
    if (init && !pm) return -1;
    int i = conn_alloc(-1, init);
    if (i < 0) return -1;
    conn_t *c = &G.c[i];
    c->udp = us; c->fam = 4;
    snprintf(c->addr, sizeof c->addr, "%s", addr);
    if (init) {
        c->pm = pm; memcpy(c->peer, ed, 32);
        hs_init(&c->hs, 1, G.id.xsec, G.id.x, pm->x);
        c->state = C_CONNECTING;
        conn_write(i);                                   /* No need to wait for a connection: send the first handshake message immediately */
    } else {
        c->state = C_HS;
        hs_init(&c->hs, 0, G.id.xsec, G.id.x, NULL);
    }
    return i;
}

/* A reachable node accepts an inbound link; another program may also pass us the fd (the relay on 8443 routes connections by the first byte and forwards ours to us) */
static void take_inbound(int fd, const char *addr)
{
    p_nb(fd);
    int i = conn_alloc(fd, 0);
    if (i < 0) { p_close(fd); return; }
    G.c[i].state = C_HS; G.c[i].fam = addr_fam(addr);
    snprintf(G.c[i].addr, sizeof G.c[i].addr, "%s", addr);
    hs_init(&G.c[i].hs, 0, G.id.xsec, G.id.x, NULL);
}

int link_hold(int fd, const uint8_t ed[32], const char *addr)
{
    member_t *pm = member_by_ed(ed);
    if (!pm) { p_close(fd); return -1; }
    int i = conn_alloc(fd, 1);
    if (i < 0) { p_close(fd); return -1; }
    conn_t *c = &G.c[i];
    c->state = C_CONNECTING; c->hold = 1; c->fam = 4; c->pm = pm; memcpy(c->peer, ed, 32); c->target = -1;
    snprintf(c->addr, sizeof c->addr, "%s", addr);
    hs_init(&c->hs, 1, G.id.xsec, G.id.x, pm->x);
    return i;
}

static void do_accept(int lfd)
{
    char a[80];
    int fd = p_accept(lfd, a, sizeof a);
    if (fd >= 0) take_inbound(fd, a);
}

void link_accept(int lfd) { do_accept(lfd); }

int listen_on(const char *spec)
{
    char host[64]; int port;
    if (hostport(spec, host, sizeof host, &port)) return -1;
    return p_listen(host, port);
}

/* Log one line when closing an unresponsive link: link type, lifetime, amounts sent and received, time since last receive and number of attached streams; for UDP, also check whether peer packets are still arriving (yes = KCP stuck retransmitting lost packets, no = path down / peer's egress changed) */
static void conn_diag(int i)
{
    conn_t *c = &G.c[i]; int64_t now = now_ms(); int ns = 0;
    for (int k = 0; k < MAXS; k++) if (G.s[k].kind != S_FREE && G.s[k].conn == i) ns++;
    char u[200] = ""; if (c->udp) udp_diag(c->udp - 1, u, sizeof u);
    logf_("link diagnostics %s: %s %s, up %.1f s, in %lld / out %lld bytes, last received %.1f s ago, %lld bytes pending, %d streams%s%s",
          name_of(c->peer), c->udp ? "UDP" : c->fam == 6 ? "TCP IPv6" : "TCP IPv4", c->addr, (now - c->born) / 1000.0, (long long)c->rxb, (long long)c->txb, (now - c->last_rx) / 1000.0, (long long)c->out.len, ns, u[0] ? "; " : "", u);
}

/* Test: CUSTHUB_TEST_CUT_BYTES=N cuts a member link after N bytes sent and received (simulating a mid-transfer disconnect); CUSTHUB_TEST_CUTS=count limits the number of cuts (default 3) */
static int test_cut(conn_t *c)
{
    static int64_t at = -1; static int left = -1;
    if (at < 0) { const char *e = getenv("CUSTHUB_TEST_CUT_BYTES"), *k = getenv("CUSTHUB_TEST_CUTS"); at = e ? atoll(e) : 0; left = k ? atoi(k) : 3; }
    if (at <= 0 || left <= 0 || !c->pm || c->rxb + c->txb < at) return 0;
    left--; return 1;
}

static void tick(void)
{
    int64_t now = now_ms();
    for (int i = 0; i < MAXC; i++) {
        conn_t *c = &G.c[i];
        if (c->state == C_FREE) continue;
        if (c->state != C_UP && now - c->born > (c->punch && c->state == C_CONNECTING ? 3000 : 8000)) { conn_close(i, N_("connect / handshake timeout")); continue; }
        if (c->state != C_UP) continue;
        if (c->guest && !c->initiator && wall_ms() / 1000 - (*c->gp.grant ? 0 : PASSSKEW) >= c->gp.until) { conn_close(i, N_("guest pass expired")); continue; }
        if (c->closing == 3 && now - c->born > 5000) conn_finish(i);    /* No test request will arrive on the check-in link: close it after sending */
        if (c->closing) { if (now - c->born > (c->probe_in ? 3000 : 20000)) conn_close(i, N_("registration done")); continue; }
        if (now - c->last_rx > 9000) { conn_diag(i); conn_close(i, N_("no reply for 9 seconds")); continue; }
        if (test_cut(c)) { conn_close(i, N_("test: link cut")); continue; }
        if (G.net_changed && now - G.net_changed > 3000 && c->last_rx < G.net_changed && now - G.net_changed < 15000) { conn_close(i, N_("local network changed, no reply on this link")); continue; }
        if (now - c->last_tx > 3000 || now - c->ping_at > 5000) {   /* Timestamp heartbeats (to measure latency); send every 5 seconds even when there is traffic */
            uint8_t ts[8]; for (int k = 0; k < 8; k++) ts[k] = (uint8_t)(now >> (56 - 8 * k));
            conn_send(i, F_PING, 0, ts, 8); c->ping_at = now;
        }
    }
    for (int t = 0; t < G.nt; t++) {
        target_t *tg = &G.t[t];
        static int have6, h6_gen; static int64_t h6_at;  /* Skip IPv6 dialing if this machine has no IPv6 egress (check every half minute and immediately on network changes) */
        if (!h6_at || now - h6_at > 30000 || h6_gen != G.net_gen) { char v6[64]; h6_at = now; h6_gen = G.net_gen; have6 = !local_ip6(v6, sizeof v6); }
        if (have6 && tg->addr6[0] && tg->conn6 < 0 && now >= tg->next6 && conn_by_peer_fam(tg->ed, 6) < 0) dial(t, 1);   /* IPv6 link: keep it up alongside IPv4 (hot standby) */
        if (tg->conn >= 0 || now < tg->next_try) continue;
        if (conn_by_peer_fam(tg->ed, 4) >= 0) continue; /* The peer has already connected to us */
        if (!tg->addr[0] && !tg->alt[0] && !tg->nep) continue;   /* IPv6 address only */
        dial(t, 0);
    }
    net_watch();
    map_tick();
    events_tick();
    udp_sync();
    disc_tick();
    disc_pend_tick();
    qual_tick();
    punch_tick();
    nat_tick();
    if (!G.relay_off && (G.lfd < 0 || G.lfd6 < 0) && now - G.lretry_ms > 30000) { G.lretry_ms = now; relay_sync(); }
    for (int q = 0; q < MAXQ; q++) if (G.q[q].fd > 0 && now - G.q[q].born > 5000) { p_close(G.q[q].fd); G.q[q].fd = 0; }
}

/* Listener (design-v3 section 0, item 14): every node listens (except with conf relay off); the connect-back test determines whether it qualifies as reachable (qual.c)
 * Defaults to 0.0.0.0:8444, overridable by listen in conf; on Linux, also allow traffic through the firewall's INPUT chain when opening the listener (hosts often have third-party DROP rules) */
const char *relay_addr6(void) { return G.r6 ? G.pub6 : ""; }

const char *relay_addr(void)
{
    return G.announce[0] ? G.announce : G.pub_addr[0] ? G.pub_addr : "-";
}

void relay_sync(void)
{
    char want[80] = "", host[64]; int port = 0;
    member_t *me = member_by_ed(G.id.ed);
    if (G.relay_off) ;
    else if (G.listen[0]) snprintf(want, sizeof want, "%s", G.listen);
    else {                                             /* For legacy member list entries with an address, use the specified port and save it in <directory>/lport so it stays the same after the address is removed from the member list */
        char lp[300], pt[16] = ""; snprintf(lp, sizeof lp, "%s/lport", G.dir);
        if (me && me->relay && !hostport(me->addr, host, sizeof host, &port)) {
            snprintf(pt, sizeof pt, "%d\n", port);
            char old[16] = ""; long on = m_read(lp, old, sizeof old - 1); if (on > 0) old[on] = 0;
            if (port != 8444 && strcmp(old, pt)) m_write(lp, pt, strlen(pt));
        } else { long on = m_read(lp, pt, sizeof pt - 1); port = on > 0 ? (pt[on] = 0, atoi(pt)) : 0; }
        snprintf(want, sizeof want, "0.0.0.0:%d", port > 0 && port < 65536 ? port : 8444);
    }
    if (G.lfd >= 0 && strcmp(want, G.lspec)) {
        p_close(G.lfd); G.lfd = -1;
        logf_("stopped listening on %s", G.lspec); G.lspec[0] = 0;
    }
    char w6[80] = "";                                   /* When listening on all IPv4 addresses, also listen on all IPv6 addresses regardless of whether this machine currently has a public IPv6 address (addresses acquired after dialing must also accept connections) */
    static char w6_failed[80];                          /* If the listener fails to open (IPv6 disabled in the kernel / specified address not yet available), log only once and retry every half minute on tick */
    if (G.relay_off) ;
    else if (G.listen6[0]) snprintf(w6, sizeof w6, "%s", G.listen6);
    else if (!hostport(want, host, sizeof host, &port) && !strcmp(host, "0.0.0.0")) snprintf(w6, sizeof w6, "[::]:%d", port);
    if (G.lfd6 >= 0 && strcmp(w6, G.lspec6)) { p_close(G.lfd6); G.lfd6 = -1; logf_("stopped listening on %s", G.lspec6); G.lspec6[0] = 0; }
    if (w6[0] && G.lfd6 < 0) {
        if ((G.lfd6 = listen_on(w6)) >= 0) { snprintf(G.lspec6, sizeof G.lspec6, "%s", w6); logf_("listening on %s", w6); w6_failed[0] = 0; }
        else if (strcmp(w6_failed, w6)) { snprintf(w6_failed, sizeof w6_failed, "%s", w6); logf_("cannot listen on %s (%s), retrying later", w6, p_strerr(p_lasterr())); }
    }
    if (!want[0] || G.lfd >= 0) return;
    G.lfd = listen_on(want);
    if (G.lfd < 0) { logf_("cannot listen on %s, retrying later", want); return; }
    snprintf(G.lspec, sizeof G.lspec, "%s", want);
    logf_("listening on %s (reachable only after the connect-back test and the observation period)", want);
    if (!hostport(want, host, sizeof host, &port)) p_open_firewall(port);
}

/* Test the port for the node on link from: dial addr, expecting the peer's static public key to be x; return the result to from when the handshake completes or fails */
int probe_dial(const char *addr, const uint8_t x[32], int from, int ans)
{
    char host[64], why[96]; int port;
    if (hostport(addr, host, sizeof host, &port)) return -1;
    int fd = p_dial(host, port, 1, why, sizeof why);
    if (fd < 0) { char m[140]; snprintf(m, sizeof m, "no %s", why); conn_send(from, ans, 0, m, strlen(m)); return -1; }
    int i = conn_alloc(fd, 1);
    if (i < 0) { p_close(fd); return -1; }
    conn_t *c = &G.c[i];
    c->state = C_CONNECTING; c->probe_for = from + 1; c->probe_ans = ans; c->fam = addr_fam(addr);
    snprintf(c->addr, sizeof c->addr, "%s", addr);
    hs_init(&c->hs, 1, G.id.xsec, G.id.x, x);
    return 0;
}

int mesh_run(const char *dir)
{
    p_init();
    if (mesh_conf_load(dir)) return 1;
    if (mesh_host) { G.relay_off = G.upnp_off = 1; G.ctl[0] = 0; }
    G.lfd = G.cfd = G.lfd6 = G.ufd = -1;
    relay_sync();
    if (G.ctl[0]) {
        /* Exclusive control port: failure to acquire it means another instance is already running on this machine. An upgrade replacement waits for the previous instance to release it (if still unavailable, terminate the lingering old process);
         * otherwise (the service manager started another instance), exit immediately with code 0 so it is not treated as a failure or restarted repeatedly */
        int succ = rel_successor();
        for (int k = 0; k < (succ ? 80 : 4) && (G.cfd = listen_on(G.ctl)) < 0; k++) {
            if (succ && k == 40) { logf_("control port %s still taken: cleaning up a leftover process", G.ctl); p_kill_strays(); }
            p_sleep_ms(250);
        }
        if (G.cfd < 0 && !succ) { logf_("another instance is running here (control port %s taken), exiting", G.ctl); exit(0); }
        if (G.cfd < 0) { logf_("cannot open control port %s", G.ctl); return 1; }
        uint8_t r[16]; rnd(r, 16);                      /* Control port token: generate a new one on every startup */
        for (int i = 0; i < 16; i++) snprintf(G.ctl_token + 2 * i, 3, "%02x", r[i]);
        char tp[300]; snprintf(tp, sizeof tp, "%s/ctl.token", G.dir);
        if (m_write(tp, G.ctl_token, 32)) { logf_("cannot write the control token %s", tp); return 1; }
        p_group_share(tp, 0);                            /* Allow accounts in the custhub group to read it (do nothing if the group does not exist / not running as root) */
    }
    targets_sync();
    if (!mesh_host) rel_start();
    static pfd_t p[MAXC + MAXS + MAXQ + 2 * 16 + 8 + 8 + 8 + 8 + 8 + 8 + 16];
    static int map[MAXC + MAXS + MAXQ + 2 * 16 + 8 + 8 + 8 + 8 + 8 + 8 + 16];
    for (;;) {
        if (mesh_host && mesh_host->running && mesh_host->running() <= 0) {
            for (int i = 0; i < MAXC; i++) conn_close(i, N_("offline"));
            int state;
            while ((state = mesh_host->running()) == 0) p_sleep_ms(250);
            if (state < 0) return 0;
            G.net_gen++; G.net_changed = now_ms(); G.mypub_ms = 0;
            for (int t = 0; t < G.nt; t++) G.t[t].next_try = G.t[t].next6 = 0;
        }
        int n = 0;
        if (G.lfd >= 0) { p[n].fd = G.lfd; p[n].ev = P_IN; map[n++] = -1; }
        if (G.lfd6 >= 0) { p[n].fd = G.lfd6; p[n].ev = P_IN; map[n++] = -3; }
        if (G.cfd >= 0) { p[n].fd = G.cfd; p[n].ev = P_IN; map[n++] = -2; }
        if (G.ufd >= 0) { p[n].fd = G.ufd; p[n].ev = P_IN; map[n++] = -4; }
        for (int i = 0; i < MAXC; i++) if (G.c[i].state != C_FREE && G.c[i].fd >= 0) {
            p[n].fd = G.c[i].fd;
            p[n].ev = (short)(P_IN | (G.c[i].out.len || (G.c[i].state == C_CONNECTING && G.c[i].proxy != 2) ? P_OUT : 0));   /* Wait only for readability while awaiting the proxy's reply; otherwise constant writability causes a busy loop */
            map[n++] = i;
        }
        for (int q = 0; q < MAXQ; q++) if (G.q[q].fd > 0) { p[n].fd = G.q[q].fd; p[n].ev = P_IN; map[n++] = 1000 + q; }
        hop_poll_add(p, &n, map);
        sh_poll_add(p, &n, map);
        bench_poll_add(p, &n, map);
        file_poll_add(p, &n, map);
        info_poll_add(p, &n, map);
        rel_poll_add(p, &n, map);
        pkg_poll_add(p, &n, map);
        fwd_poll_add(p, &n, map);
        int r = p_poll(p, n, udp_active() ? 20 : 300);   /* UDP links present: KCP needs a 20ms tick */
        if (r < 0) { logf_("poll: %s", p_strerr(p_lasterr())); return 1; }
        for (int k = 0; r > 0 && k < n; k++) {
            short rev = p[k].rev;
            if (!rev) continue;
            int m = map[k];
            if (m == -1) do_accept(G.lfd);
            else if (m == -3) do_accept(G.lfd6);
            else if (m == -4) udp_io();
            else if (m == -2) ctl_accept();
            else if (m < 1000) {
                if (G.c[m].state == C_FREE || G.c[m].fd != (int)p[k].fd) continue;
                if (rev & (P_IN | P_HUP)) conn_read(m);
                if (G.c[m].state != C_FREE && (rev & P_OUT)) conn_write(m);
            }
            else if (m < 2000) ctl_io(m - 1000);
            else if (m < 3000) hop_io(m - 2000, rev);
            else if (m < 4000) sh_io(m - 3000, rev);
            else if (m < 5000) rel_io(m - 4000, rev);
            else if (m >= 9000) info_io(m - 9000, rev);
            else if (m >= 8000) file_io(m - 8000, rev);
            else if (m >= 7000) bench_io(m - 7000, rev);
            else if (m >= 6000) fwd_io(m - 6000, rev);
            else pkg_io(m - 5000, rev);
        }
        for (int i = 0; i < MAXC; i++) if (G.c[i].state != C_FREE && G.c[i].state != C_CONNECTING && G.c[i].out.len) conn_write(i);
        udp_tick();
        tick();
        sh_tick();
        hop_tick();
        bench_tick();
        file_tick();
        info_tick();
        if (!mesh_host) rel_tick();
    }
}
