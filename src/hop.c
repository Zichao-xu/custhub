/* Streams: member forwarding (paired S_FWD) + both endpoint roles on this machine (S_INIT initiates / S_RESP receives)
 *   OPEN  payload = destination public key 32 + source public key 32 + remaining hops 1; members translate stream IDs at each hop
 *   Each stream starts with one end-to-end Noise IK handshake (the first DATA carries the encrypted service request), then all DATA is end-to-end ciphertext: reachable nodes see only who connects to whom
 *   The connectivity layer ignores permissions: the receiver passes "who wants to open what" to the service layer (svc.c), which decides together with the pass layer whether to accept
 *   Credit: WIN bytes in flight per direction; the receiver returns CREDIT after writing locally. Reachable nodes ignore credit and forward it unchanged
 *   UDP sessions (request udp:..., dg): same streams, one DATA frame = one datagram (each frame is a complete message, fragmented and reassembled by the link, never split or merged; relays still forward unchanged)
 *     No queuing: drop and count packets on insufficient credit or link backlog (real-time streams favor loss over delay); no FIN, each end cleans up independently on idle timeout */
#include "mesh.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ROUTE_ERR "\xe8\xb7\xaf\xe7\x94\xb1:"     /* protocol: this path failed, try another. Versions up to 40 compare exactly these bytes */
#define OPEN_TTL 3                                    /* Number of times an OPEN may be forwarded */

static int s_find(int conn, uint32_t sid)
{
    for (int i = 0; i < MAXS; i++) if (G.s[i].kind != S_FREE && G.s[i].conn == conn && G.s[i].sid == sid) return i;
    return -1;
}

static int s_alloc(int kind)
{
    for (int i = 0; i < MAXS; i++) if (G.s[i].kind == S_FREE) {
        memset(&G.s[i], 0, sizeof G.s[i]);
        G.s[i].kind = kind; G.s[i].fd = -1; G.s[i].pair = -1; G.s[i].conn = -1; G.s[i].credit = WIN; G.s[i].win = WIN;
        return i;
    }
    return -1;
}

static long win_extra;                                  /* Total window granted across all streams beyond their initial windows */

static void s_free(int si)
{
    stream_t *s = &G.s[si];
    if (s->kind == S_RESP && s->up)                     /* Access log: one start line and one end line per accepted stream; grep "access" to see who used what on this machine and when */
        logf_("access end: %s used %s, %lld s, %lld bytes in / %lld bytes out%s", name_of(s->dst), s->req,
              (long long)((now_ms() - s->born + 500) / 1000), (long long)s->nin, (long long)s->nout, s->drop ? ", some UDP packets dropped" : "");
    if (s->win > WIN) win_extra -= s->win - WIN;
    if (s->fd >= 0) p_close(s->fd);
    buf_free(&s->lout);
    buf_free(&s->proof);
    memset(s, 0, sizeof *s);
}

static void st_close(int si, const char *why)   /* Notify the peer and free resources */
{
    stream_t *s = &G.s[si];
    if (s->conn >= 0 && G.c[s->conn].state == C_UP) conn_send(s->conn, F_CLOSE, s->sid, why, strlen(why));
    s_free(si);
}

static int avoided(int c, const int *avoid, int na)
{
    for (int k = 0; k < na; k++) {
        conn_t *a = &G.c[avoid[k]];
        if (avoid[k] == c || (a->state == C_UP && !memcmp(a->peer, G.c[c].peer, 32))) return 1;
    }
    return 0;
}

/* Walk signed neighbor lists backwards from the destination, one layer per
 * remaining relay. Pick the lowest-latency live link (either direction) in
 * the first layer we can reach. Each member enters the queue at most once. */
static int next_hop(const uint8_t dst[32], const int *avoid, int na, int ttl)
{
    int k = conn_by_peer(dst);
    if (k >= 0 && !avoided(k, avoid, na)) return k;
    if (!ttl) return -1;
    member_t *queue[MAXM], *target = member_by_ed(dst);
    uint8_t seen[MAXM] = { 0 };
    int head = 0, tail = 0;
    if (target) { queue[tail++] = target; seen[target - G.trust.m] = 1; }
    while (head < tail && ttl-- > 0) {
        int end = tail, best = -1, bs = 0;
        while (head < end) {
            rec_t *r = rec_by_ed(queue[head++]->ed);
            if (!r || !strcmp(r->relays, "-")) continue;
            char tmp[sizeof r->relays], *sv = NULL;
            memcpy(tmp, r->relays, sizeof tmp);
            for (char *t = m_tok(tmp, ",", &sv); t; t = m_tok(NULL, ",", &sv)) {
                member_t *m = member_by_name(t);
                if (!m || seen[m - G.trust.m]) continue;
                seen[m - G.trust.m] = 1;
                if (!memcmp(m->ed, G.id.ed, 32) || has_feat(m->ed, "leaf")) continue;
                int c = conn_by_peer(m->ed);
                if (c < 0) { queue[tail++] = m; continue; }
                if (avoided(c, avoid, na)) continue;
                int s = G.c[c].rtt ? G.c[c].rtt : 500;
                if (best < 0 || s < bs) { best = c; bs = s; }
            }
        }
        if (best >= 0) return best;
    }
    if (!G.me_relay)                                   /* Positions may not have arrived yet */
        for (int t = 0; t < G.nt; t++) {
            int c = conn_by_peer(G.t[t].ed);
            if (c >= 0 && !avoided(c, avoid, na) && !has_feat(G.t[t].ed, "leaf")) return c;
        }
    return -1;
}

int route(const uint8_t dst[32], const int *avoid, int na)
{
    return next_hop(dst, avoid, na, OPEN_TTL);
}

static void send_open(int conn, uint32_t sid, const uint8_t dst[32], const uint8_t src[32], int ttl)
{
    uint8_t o[65];
    memcpy(o, dst, 32); memcpy(o + 32, src, 32); o[64] = (uint8_t)ttl;
    conn_send(conn, F_OPEN, sid, o, sizeof o);
}

/* ---------- Initiator ---------- */
static void init_fail(int si, const char *why)
{
    stream_t *s = &G.s[si];
    char m[200]; int n = snprintf(m, sizeof m, "ERR %s\n", why);
    if (s->fwd) fwd_note(s->fwd - 1, why);
    else if (s->fd >= 0 && p_send(s->fd, m, (size_t)n) < 0) { /* Client already disconnected */ }
    logf_("connect %s %s failed: %s", name_of(s->dst), s->req, why);
    s_free(si);
}

static void init_try(int si)
{
    stream_t *s = &G.s[si];
    member_t *m = member_by_ed(s->dst);
    if (!m) { init_fail(si, N_("not in the member list")); return; }
    if (s->ntried >= 8) { init_fail(si, grant_req(s->req) ? N_("offline") : N_("every known path failed")); return; }
    int r = route(s->dst, s->tried, s->ntried);
    if (r < 0) { init_fail(si, grant_req(s->req) ? N_("offline") : N_("no path (no reachable node connected)")); return; }
    s->tried[s->ntried++] = r;
    s->conn = r; s->sid = conn_new_sid(r);
    hs_init(&s->hs, 1, G.id.xsec, G.id.x, m->x);
    static uint8_t m1[PASSMAX + 256]; static char pl[PASSMAX + sizeof s->req];
    int pn = snprintf(pl, sizeof pl, "%s\n", s->req);              /* One request line + this machine's pass (empty if absent, in which case the peer will reject it) */
    if (s->proof.len) { memcpy(pl + pn, s->proof.p, s->proof.len); pn += (int)s->proof.len; }
    else {
        int len = pass_load(s->dst, s->req, pl + pn, sizeof pl - (size_t)pn, NULL, 0);
        if (!len && grant_req(s->req)) { init_fail(si, N_("no pass")); return; }
        pn += len;
    }
    long n = hs_write1(&s->hs, (const uint8_t *)pl, (size_t)pn, m1);
    send_open(r, s->sid, s->dst, G.id.ed, OPEN_TTL);
    conn_send(r, F_DATA, s->sid, m1, (size_t)n);
}

int hop_open_local(int fd, const uint8_t dst[32], const char *req)
{
    return hop_open_proof(fd, dst, req, NULL, 0);
}

int hop_open_proof(int fd, const uint8_t dst[32], const char *req, const void *proof, size_t n)
{
    if (n > PASSMAX || strlen(req) >= sizeof G.s[0].req) return -1;
    int si = s_alloc(S_INIT);
    if (si < 0) return -1;
    if (n && buf_add(&G.s[si].proof, proof, n)) { s_free(si); return -1; }
    G.s[si].fd = fd; snprintf(G.s[si].req, sizeof G.s[si].req, "%s", req); memcpy(G.s[si].dst, dst, 32);
    init_try(si);
    return 0;
}

int hop_open_fwd(int fd, const uint8_t dst[32], const char *req, int k)
{
    int si = s_alloc(S_INIT);
    if (si < 0) return -1;
    G.s[si].fd = fd; G.s[si].fwd = k + 1; snprintf(G.s[si].req, sizeof G.s[si].req, "%s", req); memcpy(G.s[si].dst, dst, 32);
    init_try(si);
    return 0;
}

/* UDP forwarding session: the guest has no local fd and sends and receives via the listening socket in fwd.c */
int hop_dg_open(const uint8_t dst[32], const char *req, int k, const char *peer)
{
    int si = s_alloc(S_INIT);
    if (si < 0) return -1;
    stream_t *s = &G.s[si];
    s->fwd = k + 1; s->dg = 1; s->idle = now_ms(); snprintf(s->peer, sizeof s->peer, "%s", peer);
    snprintf(s->req, sizeof s->req, "%s", req); memcpy(s->dst, dst, 32);
    init_try(si);
    return G.s[si].kind == S_FREE ? -1 : si;
}

int hop_dg_find(int k, const char *peer)
{
    for (int i = 0; i < MAXS; i++) if (G.s[i].kind == S_INIT && G.s[i].dg && G.s[i].fwd == k + 1 && !strcmp(G.s[i].peer, peer)) return i;
    return -1;
}

int hop_dg_count(int k)
{
    int n = 0;
    for (int i = 0; i < MAXS; i++) n += G.s[i].kind == S_INIT && G.s[i].dg && G.s[i].fwd == k + 1;
    return n;
}

#define DGQ (64 * 1024)         /* Drop UDP packets immediately if the link send buffer (including unsent packets queued in KCP) exceeds this threshold (no tunnel queuing: at most ~50ms of extra backlog at 10Mbit/s) */
#define DGPEND (64 * 1024)      /* Buffer packets arriving before handshake completion (2-byte length + payload), then send them once connected */

static void dg_lost(stream_t *s)                        /* Drop one packet: the guest immediately counts it against that forwarding rule (visible in the list) */
{
    s->drop++;
    if (s->kind == S_INIT) fwd_drop(s->fwd - 1, 1);
}

void hop_dg_send(int si, const uint8_t *b, size_t n)
{
    stream_t *s = &G.s[si];
    static uint8_t ct[DGMAX + 16]; static long lim;
    if (!lim) { const char *e = getenv("CUSTHUB_TEST_DGMAX"); lim = e && atol(e) > 0 && atol(e) < DGMAX ? atol(e) : DGMAX; }
    s->idle = now_ms();
    if ((long)n > lim) { dg_lost(s); return; }
    if (!s->up) {
        uint8_t l[2] = { (uint8_t)(n >> 8), (uint8_t)n };
        if (s->lout.len + n + 2 > DGPEND || buf_add(&s->lout, l, 2) || buf_add(&s->lout, b, n)) dg_lost(s);
        return;
    }
    if (s->conn < 0 || s->credit < (long)n || (long)G.c[s->conn].out.len + udp_backlog(s->conn) > DGQ) { dg_lost(s); return; }
    long c = cs_seal(&s->tx, b, n, ct);
    if (conn_send(s->conn, F_DATA, s->sid, ct, (size_t)c)) { dg_lost(s); return; }
    if (G.c[s->conn].udp) udp_send_conn(s->conn);       /* UDP link: hand off to KCP immediately (without waiting for the 20ms tick), counting only packets actually queued in KCP as backlog */
    s->credit -= (long)n; s->nout += (long)n;
}

static void send_credit(stream_t *s);

static void dg_out(int si, const uint8_t *b, size_t n)   /* Deliver one datagram from the peer locally */
{
    stream_t *s = &G.s[si];
    char h[48]; int p;
    s->idle = now_ms(); s->unacked += (long)n; s->nin += (long)n;
    if (s->fd < 0) fwd_udp_out(s->fwd - 1, s->peer, b, n);
    else if (hostport(s->peer, h, sizeof h, &p) || p_udp_sendto(s->fd, h, p, b, n)) dg_lost(s);
    if (s->unacked >= 32 * 1024) send_credit(s);
}

void hop_tick(void)
{
    static int64_t last; int64_t now = now_ms();
    if (now - last < 1000) return;
    last = now;
    const char *e = getenv("CUSTHUB_UDP_IDLE_MS");
    int64_t lim = e && atoi(e) > 0 ? atoi(e) : 60000;
    for (int si = 0; si < MAXS; si++) {
        stream_t *s = &G.s[si];
        if ((s->kind == S_INIT || s->kind == S_RESP) && s->dg && now - s->idle > lim) st_close(si, N_("UDP session idle timeout"));
    }
}

/* ---------- Receiver ---------- */
static void resp_first(int si, const uint8_t *pl, size_t n)
{
    stream_t *s = &G.s[si];
    static uint8_t txt[PASSMAX + sizeof s->req]; uint8_t m2[128];
    long r = hs_read1(&s->hs, pl, n, txt, sizeof txt - 1);
    if (r < 0) { st_close(si, N_("end-to-end handshake failed")); return; }
    txt[r] = 0;
    char *nl = strchr((char *)txt, '\n'), why[64];
    if (!nl) { st_close(si, N_("malformed request")); return; }
    *nl = 0;
    s->fd = svc_open(s->hs.rs, (const char *)txt, nl + 1, (size_t)(r - (nl + 1 - (char *)txt)), s->dst, why, sizeof why);
    snprintf(s->req, sizeof s->req, "%s", (const char *)txt);
    if (s->fd < 0) { st_close(si, why); return; }
    long w = hs_write2(&s->hs, NULL, 0, m2, &s->tx, &s->rx);
    conn_send(s->conn, F_DATA, s->sid, m2, (size_t)w);
    s->up = 1; s->born = s->idle = now_ms();
    if ((s->dg = !strncmp(s->req, "udp:", 4))) fwd_udp_target(s->req + 4, s->peer, sizeof s->peer);
    {
        conn_t *c = &G.c[s->conn]; char via[80];
        if (!memcmp(c->peer, s->dst, 32)) snprintf(via, sizeof via, N_("direct %s%s"), c->udp ? "UDP" : "TCP", c->fam == 6 ? " IPv6" : "");
        else snprintf(via, sizeof via, N_("relayed by %s"), name_of(c->peer));
        logf_("access start: %s opened %s here with a pass (%s)", name_of(s->dst), s->req, via);
    }
}

/* ---------- Endpoint frame reception ---------- */
static void ep_finish_check(int si)
{
    stream_t *s = &G.s[si];
    if (s->lfin && s->rfin && !s->lout.len) st_close(si, N_("done"));
}

static void ep_frame(int si, int type, const uint8_t *pl, size_t n)
{
    stream_t *s = &G.s[si];
    static uint8_t pt[MAXMSG];
    switch (type) {
    case F_DATA:
        if (!s->up && s->kind == S_RESP) { resp_first(si, pl, n); return; }
        if (!s->up) {
            if (hs_read2(&s->hs, pl, n, pt, sizeof pt, &s->tx, &s->rx) < 0) {
                conn_send(s->conn, F_CLOSE, s->sid, N_("end-to-end handshake failed"), strlen("end-to-end handshake failed"));
                init_fail(si, N_("peer identity mismatch")); return;
            }
            s->up = 1;
            if (s->dg) {                                /* Send packets buffered before the handshake */
                buf_t q = s->lout; memset(&s->lout, 0, sizeof s->lout);
                for (size_t o = 0; o + 2 <= q.len; ) { size_t l = (size_t)q.p[o] << 8 | q.p[o + 1]; hop_dg_send(si, q.p + o + 2, l); o += 2 + l; }
                buf_free(&q);
                if (s->kind == S_FREE) return;          /* Excessive link backlog caused a disconnect while sending buffered packets */
            }
            if (s->fwd) fwd_note(s->fwd - 1, NULL);
            else if (p_send(s->fd, "OK\n", 3) != 3) { st_close(si, N_("local client is gone")); return; }
            logf_("connected to %s %s (via %s%s)", name_of(s->dst), s->req, name_of(G.c[s->conn].peer), G.c[s->conn].fam == 6 ? ", IPv6" : "");
            return;
        }
        {
            long r = cs_open(&s->rx, pl, n, pt);
            if (r < 0) { st_close(si, N_("decryption failed")); return; }
            if (s->dg) { dg_out(si, pt, (size_t)r); return; }
            if (buf_add(&s->lout, pt, (size_t)r)) st_close(si, N_("out of memory"));
        }
        return;
    case F_FIN:
        s->rfin = 1;
        if (!s->lout.len && s->fd >= 0) p_shut_wr(s->fd);
        ep_finish_check(si);
        return;
    case F_CREDIT:
        if (n == 4) s->credit += (long)((uint32_t)pl[0] << 24 | (uint32_t)pl[1] << 16 | (uint32_t)pl[2] << 8 | pl[3]);
        return;
    case F_CLOSE: {
        char why[128]; size_t k = n < sizeof why - 1 ? n : sizeof why - 1;
        memcpy(why, pl, k); why[k] = 0;
        if (s->kind == S_INIT && !s->up) {
            if (!strncmp(why, ROUTE_ERR, strlen(ROUTE_ERR))) { logf_("path failed (%s), trying another", why + strlen(ROUTE_ERR) + 1); init_try(si); }
            else init_fail(si, why);
            return;
        }
        /* Peer closed: send nothing more over the link; write everything already received locally before cleanup (DATA, FIN and CLOSE often arrive in the same batch) */
        s->conn = -1; s->lfin = s->rfin = 1;
        if (s->up && s->lout.len && s->fd >= 0) return;
        s_free(si);
        return;
    }
    }
}

void hop_frame(int i, int type, uint32_t sid, const uint8_t *pl, size_t n)
{
    if (type == F_OPEN) {
        if (n != 65 || s_find(i, sid) >= 0) return;
        const uint8_t *dst = pl, *src = pl + 32; int ttl = pl[64];
        if (mesh_host && memcmp(dst, G.id.ed, 32)) {
            conn_send(i, F_CLOSE, sid, ROUTE_ERR " unavailable", sizeof(ROUTE_ERR " unavailable") - 1);
            return;
        }
        if (!memcmp(dst, G.id.ed, 32)) {
            int si = s_alloc(S_RESP);
            if (si < 0) { conn_send(i, F_CLOSE, sid, "full", 4); return; }
            G.s[si].conn = i; G.s[si].sid = sid;
            hs_init(&G.s[si].hs, 0, G.id.xsec, G.id.x, NULL);
            return;
        }
        char why[160];
        if (G.c[i].guest && !G.c[i].initiator) {          /* Guests may open streams only to machines in the pass's to field and must specify themselves as the source */
            char pw[80];
            if (memcmp(src, G.c[i].peer, 32) || pass_allows(&G.c[i].gp, G.c[i].peer, dst, NULL, wall_ms() / 1000, pw, sizeof pw)) {
                snprintf(why, sizeof why, N_("not relaying: %s"), memcmp(src, G.c[i].peer, 32) ? N_("the source is not the visitor itself") : pw);
                conn_send(i, F_CLOSE, sid, why, strlen(why));
                return;
            }
        }
        int r = ttl == 0 ? -1 : next_hop(dst, &i, 1, ttl - 1);
        if (r < 0) {
            snprintf(why, sizeof why, ROUTE_ERR " " N_("%s cannot reach %s"), G.name, name_of(dst));
            conn_send(i, F_CLOSE, sid, why, strlen(why));
            return;
        }
        int a = s_alloc(S_FWD), b = a >= 0 ? s_alloc(S_FWD) : -1;
        if (b < 0) { if (a >= 0) s_free(a); conn_send(i, F_CLOSE, sid, ROUTE_ERR " full", strlen(ROUTE_ERR " full")); return; }
        G.s[a].conn = i; G.s[a].sid = sid; G.s[a].pair = b;
        G.s[b].conn = r; G.s[b].sid = conn_new_sid(r); G.s[b].pair = a;
        send_open(r, G.s[b].sid, dst, src, ttl - 1);
        logf_("relay %s -> %s (%s -> %s)", name_of(src), name_of(dst), name_of(G.c[i].peer), name_of(G.c[r].peer));
        return;
    }
    int si = s_find(i, sid);
    if (si < 0) return;
    stream_t *s = &G.s[si];
    if (s->kind != S_FWD) { ep_frame(si, type, pl, n); return; }
    stream_t *p = &G.s[s->pair];
    if (type == F_DATA && G.dump) {
        char path[300]; snprintf(path, sizeof path, "%s/dump", G.dir);
        FILE *f = fopen(path, "ab"); if (f) { fwrite(pl, 1, n, f); fclose(f); }
    }
    conn_send(p->conn, type, p->sid, pl, n);
    if (type == F_CLOSE) { int pi = s->pair; s_free(si); s_free(pi); }
}

void hop_conn_down(int i)
{
    for (int si = 0; si < MAXS; si++) {
        stream_t *s = &G.s[si];
        if (s->kind == S_FREE || s->conn != i) continue;
        if (s->kind == S_FWD) {
            int pi = s->pair;
            if (pi >= 0 && G.c[G.s[pi].conn].state == C_UP)
                conn_send(G.s[pi].conn, F_CLOSE, G.s[pi].sid, ROUTE_ERR " " N_("relay link lost"), strlen(ROUTE_ERR " relay link lost"));
            s_free(si); if (pi >= 0) s_free(pi);
        } else if (s->kind == S_INIT && !s->up) init_try(si);
        else s_free(si);
    }
}

/* ---------- Local connection I/O ---------- */
static int can_read(stream_t *s)
{
    return s->up && !s->lfin && s->credit > 0 && s->conn >= 0 && G.c[s->conn].out.len < OUTMAX;
}

void hop_poll_add(pfd_t *p, int *np, int *map)
{
    for (int si = 0; si < MAXS; si++) {
        stream_t *s = &G.s[si];
        if ((s->kind != S_INIT && s->kind != S_RESP) || s->fd < 0 || !s->up) continue;
        short ev = s->dg ? P_IN : (short)((s->lout.len ? P_OUT : 0) | (can_read(s) ? P_IN : 0));
        if (!ev) continue;
        p[*np].fd = s->fd; p[*np].ev = ev; map[(*np)++] = 2000 + si;
    }
}

/* Return credit for bytes written locally; if the local end has drained everything (keeping up), grant another window to double it (up to WINMAX, with the total capped by WINBUDGET):
 * Like TCP receive window autotuning, this lets high-latency links use all available bandwidth; older receivers grant no extra credit, senders work as usual, and both sides remain compatible */
static void send_credit(stream_t *s)
{
    if (s->conn < 0) return;
    long g = s->unacked;
    if (!s->lout.len && s->win < WINMAX && win_extra < WINBUDGET) {
        long more = s->win < WINMAX - s->win ? s->win : WINMAX - s->win;
        if (more > WINBUDGET - win_extra) more = WINBUDGET - win_extra;
        s->win += more; win_extra += more; g += more;
    }
    uint8_t c[4] = { (uint8_t)(g >> 24), (uint8_t)(g >> 16), (uint8_t)(g >> 8), (uint8_t)g };
    conn_send(s->conn, F_CREDIT, s->sid, c, 4);
    s->unacked = 0;
}

void hop_io(int si, short rev)
{
    stream_t *s = &G.s[si];
    if (s->kind == S_FREE) return;
    if (s->dg) {                                        /* Server-side UDP session: receive at most 64 packets at a time, accepting only replies from the destination */
        static uint8_t b[65536]; char from[64];
        for (int k = 0; k < 64 && G.s[si].kind != S_FREE; k++) {
            long r = p_udp_recvfrom(s->fd, b, sizeof b, from, sizeof from);
            if (r == P_AGAIN) break;
            if (r < 0 || strcmp(from, s->peer)) continue;
            hop_dg_send(si, b, (size_t)r);
        }
        return;
    }
    if ((rev & P_OUT) && s->lout.len) {
        long w = p_send(s->fd, s->lout.p, s->lout.len);
        if (w == P_FAIL) { st_close(si, N_("local write failed")); return; }
        if (w > 0) {
            buf_eat(&s->lout, (size_t)w); s->unacked += w; s->nin += w;
            if (s->unacked >= 32 * 1024 || !s->lout.len) send_credit(s);
            if (s->rfin && !s->lout.len) p_shut_wr(s->fd);
        }
    }
    if ((rev & (P_IN | P_HUP)) && can_read(s)) {
        static uint8_t b[CHUNK], ct[CHUNK + 16];
        size_t want = s->credit < CHUNK ? (size_t)s->credit : CHUNK;
        long r = p_recv(s->fd, b, want);
        if (r == 0) { s->lfin = 1; conn_send(s->conn, F_FIN, s->sid, NULL, 0); }
        else if (r == P_FAIL) { st_close(si, N_("local read failed")); return; }
        else if (r == P_AGAIN) { }
        else {
            long n = cs_seal(&s->tx, b, (size_t)r, ct);
            conn_send(s->conn, F_DATA, s->sid, ct, (size_t)n);
            s->credit -= r; s->nout += r;
        }
    }
    if (G.s[si].kind != S_FREE) ep_finish_check(si);
}
