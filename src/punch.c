/* Punching (TCP simultaneous open): connect two machines directly when neither accepts inbound connections and they are on different LANs (on failure, relay via a reachable node as usual)
 *   STUN: This machine uses a fixed punching port (listening port + 10) to connect to /whoami on a reachable node, which returns the "IP:port" it sees = this port's public mapping;
 *         query two different reachable nodes and record the punching endpoint in the position record (|p=) only if the mappings match (destination-independent NAT mapping); different mappings = symmetric NAT, do not advertise
 *   DISCO: The punching endpoint propagates through the network with the position record, with no separate messages
 *   Simultaneous dialing: When both peers advertise punching endpoints, neither is reachable, and no direct link exists, each dials the other's punching endpoint from its punching port once per second in the same time window (first 6 seconds of every 15, by each peer's clock);
 *           when the SYNs cross, both NATs have opened holes, forming a single TCP connection (simultaneous open); the peer with the smaller public key is the Noise initiator */
#include "mesh.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static struct { int fd, st; char buf[600]; size_t n; int64_t t0; } Q = { -1, 0, "", 0, 0 };
static char got[2][64], asked[2][64]; static int ngot, nask, sym_logged; static int64_t next_q;

int ip_priv(const char *h)
{
    unsigned a = 0, b = 0;
    if (sscanf(h, "%u.%u", &a, &b) != 2) return 1;
    return a == 10 || (a == 172 && b >= 16 && b < 32) || (a == 192 && b == 168) || (a == 100 && b >= 64 && b < 128) || a == 0;
}

static void q_close(void) { if (Q.fd >= 0) p_close(Q.fd); Q.fd = -1; Q.st = 0; Q.n = 0; }

/* Ask the peer over an existing punching link (local port = punching port) what address it sees for this machine: discover the TCP mapping without a reachable node */
void punch_who_ans(int from, const char *addr)
{
    char h[64]; int port;
    if (from < 0 || from >= MAXC || !G.c[from].punch || hostport(addr, h, sizeof h, &port) || ip_priv(h) || G.r4) return;
    if (!G.punch[0]) { logf_("punch endpoint: %s (found over the punch link to %s)", addr, name_of(G.c[from].peer)); snprintf(G.punch, sizeof G.punch, "%s", addr); G.mypub_ms = 0; }
}

static void round_done(int64_t now)
{
    if (ngot && (ngot == 1 || !strcmp(got[0], got[1]))) {
        if (strcmp(G.punch, got[0])) { logf_("punch endpoint: %s (local port %d)", got[0], G.punch_port); G.mypub_ms = 0; }
        snprintf(G.punch, sizeof G.punch, "%s", got[0]); sym_logged = 0;
    } else if (ngot == 2) {
        if (G.punch[0] || !sym_logged) logf_("punch: two reachable nodes see different mappings (%s / %s), symmetric NAT, no punch endpoint reported", got[0], got[1]);
        G.punch[0] = 0; sym_logged = 1; G.mypub_ms = 0;
    }
    next_q = now + (ngot ? 300000 : 30000);
    ngot = nask = 0;
}

/* Pick a reachable node (IPv4 address) not yet queried */
static const char *pick(void)
{
    for (int i = 0; i < G.nr; i++) {
        rec_t *r = &G.r[i];
        if (!r->relay || addr_fam(r->addr) != 4 || !strcmp(r->addr, "-") || !member_by_ed(r->ed)) continue;
        int dup = 0; for (int k = 0; k < nask; k++) if (!strcmp(asked[k], r->addr)) dup = 1;
        if (!dup) return r->addr;
    }
    return NULL;
}

static void stun_tick(int64_t now)
{
    if (Q.fd >= 0) {
        if (now - Q.t0 > 4000) { q_close(); if (nask >= 2 || !pick()) round_done(now); return; }
        pfd_t q = { Q.fd, Q.st == 1 ? P_OUT : P_IN, 0 };
        if (p_poll(&q, 1, 0) <= 0) return;
        if (Q.st == 1) {
            if (p_dial_result(Q.fd)) { q_close(); return; }
            char rq[160]; int n = snprintf(rq, sizeof rq, "GET /whoami HTTP/1.0\r\nHost: %s\r\n\r\n", asked[nask - 1]);
            if (p_send(Q.fd, rq, (size_t)n) != n) { q_close(); return; }
            Q.st = 2; return;
        }
        long r = p_recv(Q.fd, Q.buf + Q.n, sizeof Q.buf - 1 - Q.n);
        if (r == P_AGAIN) return;
        if (r > 0) { Q.n += (size_t)r; if (Q.n < sizeof Q.buf - 1) return; }
        Q.buf[Q.n] = 0;
        const char *b = strstr(Q.buf, "\r\n\r\n"); char a[64] = "", h[64]; int port;
        if (b && !strncmp(Q.buf, "HTTP/1.0 200", 12) && sscanf(b + 4, "%63s", a) == 1 && !hostport(a, h, sizeof h, &port) && !ip_priv(h)) snprintf(got[ngot++], sizeof got[0], "%s", a);
        q_close();
        if (nask >= 2 || !pick()) round_done(now);
        return;
    }
    if (now < next_q && !nask) return;
    if (!nask) for (int i = 0, k = 0; i < MAXC && k < 2; i++)   /* Also query over existing punching links each round (any directly connected member can reply) */
        if (G.c[i].state == C_UP && G.c[i].punch && !G.c[i].udp && has_feat(G.c[i].peer, "who")) { conn_send(i, F_WHO, 0, NULL, 0); k++; }
    const char *ad = pick(); char h[64], why[96]; int port;
    if (!ad || nask >= 2) { if (nask || ngot) round_done(now); else next_q = now + 5000; return; }   /* No known reachable node yet: check again in 5 seconds */
    snprintf(asked[nask++], sizeof asked[0], "%s", ad);
    if (hostport(ad, h, sizeof h, &port) || (Q.fd = p_dial_from(h, port, G.punch_port, why, sizeof why)) < 0) { Q.fd = -1; return; }
    Q.st = 1; Q.n = 0; Q.t0 = now;
}

/* ---------- UDP: mapping discovery (send 'W' to the same IP:port on two reachable nodes, get 'w' plus the address back), punching (when there is no direct TCP link) ---------- */
static char ua[8][64], ug[8][64]; static int nua, nug, usym; static int64_t udl, next_uq;   /* Query all reachable nodes at once (some are unreachable over UDP) */

void punch_udp_reply(const char *from, const char *addr)
{
    char h[64]; int port;
    if (!udl || hostport(addr, h, sizeof h, &port) || ip_priv(h) || nug >= 8) return;
    for (int k = 0; k < nua; k++) if (!strcmp(ua[k], from)) { snprintf(ug[nug++], sizeof ug[0], "%s", addr); ua[k][0] = 0; return; }
}

static void ustun_tick(int64_t now)
{
    if (G.ufd < 0) { G.upunch[0] = 0; return; }
    char ph[64]; int pp;                                 /* UPnP UDP mapping verified by a connect-back test: advertise it directly (fixed, accepts incoming packets at any time, no punching needed), skip discovery */
    if (G.uin_ok && G.upnp_udp && !hostport(relay_addr(), ph, sizeof ph, &pp)) {
        char a[80]; snprintf(a, sizeof a, "%s:%d", ph, G.upnp_udp);
        if (strcmp(G.upunch, a)) { logf_("UDP address: %s (UPnP mapping, verified)", a); snprintf(G.upunch, sizeof G.upunch, "%s", a); G.mypub_ms = 0; }
        usym = 0; udl = 0; return;
    }
    if (!G.uin_ok && G.upnp_udp && !hostport(relay_addr(), ph, sizeof ph, &pp)) {   /* Mapping unverified / verification failed: stop advertising it and fall back to mapping discovery */
        char a[80]; snprintf(a, sizeof a, "%s:%d", ph, G.upnp_udp);
        if (!strcmp(G.upunch, a)) { G.upunch[0] = 0; G.mypub_ms = 0; next_uq = 0; }
    }
    if (udl) {
        if (now < udl && nug < nua) return;
        udl = 0;
        /* Take the majority: the router may map one local port to two public ports (fixed UPnP mapping + one assigned for outbound traffic); members that connected first see the former;
         * use a mapping if at least two replies agree, or use the only reply; assume symmetric NAT only if all replies differ */
        int top = -1, tc = 0;
        for (int k = 0; k < nug; k++) { int c = 0; for (int j = 0; j < nug; j++) if (!strcmp(ug[j], ug[k])) c++; if (c > tc) { tc = c; top = k; } }
        if (nug && (tc >= 2 || nug == 1)) {
            if (strcmp(G.upunch, ug[top])) { logf_("UDP punch endpoint: %s", ug[top]); G.mypub_ms = 0; }
            snprintf(G.upunch, sizeof G.upunch, "%s", ug[top]); usym = 0;
        } else if (nug >= 2) {
            if (G.upunch[0] || !usym) logf_("UDP punch: %d members all see different mappings (%s / %s ...), symmetric NAT, not reported", nug, ug[0], ug[1]);
            G.upunch[0] = 0; usym = 1; G.mypub_ms = 0;
        }
        next_uq = now + (nug ? 300000 : 30000);
        return;
    }
    if (now < next_uq) return;
    nua = nug = 0;
    char me[64] = "", mh[64]; int mp;                    /* This machine's public IP: skip peers behind the same IP (same NAT) because queries loop back and give inaccurate results */
    if (!hostport(G.pub_addr, mh, sizeof mh, &mp) || !hostport(G.upunch, mh, sizeof mh, &mp) || !hostport(G.punch, mh, sizeof mh, &mp)) snprintf(me, sizeof me, "%s", mh);
    for (int i = 0; i < G.nr && nua < 8; i++) {
        rec_t *r = &G.r[i]; char rh[64]; int rp;
        if (!r->relay || addr_fam(r->addr) != 4 || !strcmp(r->addr, "-") || !member_by_ed(r->ed)) continue;
        if (me[0] && strncmp(me, "127.", 4) && !hostport(r->addr, rh, sizeof rh, &rp) && !strcmp(rh, me)) continue;   /* Exclude loopback (local testing) */
        snprintf(ua[nua++], sizeof ua[0], "%s", r->addr);
    }
    for (int i = 0; i < MAXC && nua < 8; i++) {          /* Any member with a working UDP link can also reply (it sees this machine's UDP mapping) */
        char rh[64]; int rp;
        if (G.c[i].state != C_UP || !G.c[i].udp || hostport(G.c[i].addr, rh, sizeof rh, &rp) || ip_priv(rh)) continue;
        int dup = 0; for (int k = 0; k < nua; k++) if (!strcmp(ua[k], G.c[i].addr)) dup = 1;
        if (!dup) snprintf(ua[nua++], sizeof ua[0], "%s", G.c[i].addr);
    }
    if (!nua) { next_uq = now + 5000; return; }
    for (int k = 0; k < nua; k++) udp_raw(ua[k], "W", 1);
    udl = now + 3000;
}

/* UDP hot standby: keep a UDP link to every online member (traffic normally uses TCP, switching immediately to UDP if TCP drops)
 *   Peer UDP addresses: try the LAN endpoint / reachable address (same port number as TCP) / UDP punching endpoint in rotation; either peer can dial, keep one of any duplicates using the public key rule
 *   Both peers dial during the punching window (punching requires simultaneous dialing); back off on failed attempts, up to 5 minutes */
static struct { uint8_t ed[32]; int64_t next, back; int rr; } UB[MAXM]; static int nub;

static void udp_links(int64_t now)
{
    static char mine[16][48]; static int nmine, mine_gen; static int64_t mine_at;
    if (!mine_at || now - mine_at > 30000 || mine_gen != G.net_gen) { mine_at = now; mine_gen = G.net_gen; nmine = p_local_ipv4s(mine, 16); }
    char lh[64]; int lp = 0; hostport(G.lspec, lh, sizeof lh, &lp);
    for (int i = 0; i < G.nr; i++) {
        rec_t *r = &G.r[i]; char h[64]; int port;
        if (!member_by_ed(r->ed) || !memcmp(r->ed, G.id.ed, 32) || now - r->rx_ms > 120000) continue;
        int b = 0; while (b < nub && memcmp(UB[b].ed, r->ed, 32)) b++;
        if (b == nub) { if (nub >= MAXM) continue; memset(&UB[nub], 0, sizeof UB[0]); memcpy(UB[nub].ed, r->ed, 32); UB[nub].back = 15000; nub++; }
        if (conn_by_peer_fam(r->ed, 'u') >= 0) { UB[b].back = 15000; UB[b].next = 0; continue; }
        int busy = 0; for (int k = 0; k < MAXC; k++) if (G.c[k].state != C_FREE && G.c[k].udp && !memcmp(G.c[k].peer, r->ed, 32)) busy = 1;
        if (busy || now < UB[b].next) continue;
        const char *cand[8]; int nc = 0;
        char eb[200]; snprintf(eb, sizeof eb, "%s", r->eps); char *sv = NULL;
        static char eps[4][64]; int ne = 0;
        for (char *e = m_tok(eb, ",", &sv); e && ne < 4; e = m_tok(NULL, ",", &sv)) {
            if (hostport(e, h, sizeof h, &port)) continue;
            int own = 0; for (int k = 0; k < nmine; k++) if (!strcmp(mine[k], h) && port == lp) own = 1;
            if (!own) { snprintf(eps[ne], sizeof eps[0], "%s", e); cand[nc++] = eps[ne++]; }
        }
        if (r->upunch[0] && !hostport(r->upunch, h, sizeof h, &port) && !ip_priv(h)) cand[nc++] = r->upunch;   /* Try the measured UDP mapping first */
        if (r->relay && addr_fam(r->addr) == 4 && strcmp(r->addr, "-") && strcmp(r->addr, r->upunch)) cand[nc++] = r->addr;
        if (!nc) continue;
        const char *a = cand[UB[b].rr++ % nc];
        uint8_t m[33]; m[0] = 'P'; memcpy(m + 1, G.id.ed, 32);
        udp_raw(a, m, sizeof m);                         /* Greeting: open a hole in this machine's NAT */
        udp_dial(r->ed, a);                              /* The handshake packet itself also punches a hole, and KCP retransmits it; if both peers dial, drop the duplicate link using the public key rule */
        UB[b].next = now + UB[b].back; UB[b].back = UB[b].back < 300000 ? UB[b].back * 2 : 300000;
    }
}

void punch_reset(void)
{
    q_close(); nask = ngot = 0; next_q = 0;               /* Restart TCP mapping discovery */
    udl = 0; nua = nug = 0; next_uq = 0;                 /* Restart UDP mapping discovery */
    for (int b = 0; b < nub; b++) { UB[b].next = 0; UB[b].back = 15000; }   /* Redial the UDP hot standby immediately */
}

void punch_desc(char *tcp, char *udp, size_t cap)
{
    if (G.r4) snprintf(tcp, cap, T("not needed (this machine is reachable)"));
    else if (G.punch[0]) snprintf(tcp, cap, T("%s (same mapping for every destination, can punch)"), G.punch);
    else snprintf(tcp, cap, "%s", sym_logged ? T("symmetric NAT, cannot punch") : T("not found yet"));
    if (G.ufd < 0) snprintf(udp, cap, T("UDP is off"));
    else if (G.uin_ok) snprintf(udp, cap, T("not needed (inbound UDP is open)"));
    else if (G.upunch[0]) snprintf(udp, cap, T("%s (same mapping for every destination, can punch)"), G.upunch);
    else snprintf(udp, cap, "%s", usym ? T("symmetric NAT, cannot punch") : T("not found yet (reachable nodes not answering on UDP?)"));
}

void punch_tick(void)
{
    int64_t now = now_ms();
    char h[64]; int lp = 0;
    const char *e = getenv("CUSTHUB_PUNCH_PORT");
    G.punch_port = G.lfd >= 0 && !G.relay_off && !hostport(G.lspec, h, sizeof h, &lp) ? (e ? atoi(e) : lp + 10) : 0;
    if (!member_by_ed(G.id.ed)) return;
    int punching = G.punch_port && !G.r4;                /* TCP: reachable nodes need neither mapping discovery nor punching */
    if (!punching) { if (G.punch[0]) { G.punch[0] = 0; G.mypub_ms = 0; } q_close(); }
    else stun_tick(now);
    ustun_tick(now);                                     /* UDP: every machine discovers and advertises its mapping (a reachable node's UDP port may differ from its TCP port, e.g., if the router itself occupies it) */
    if ((wall_ms() / 1000) % 15 >= 6) return;            /* Shared time window for both peers */
    static int64_t last; if (now - last < 1000) return; last = now;
    if (G.ufd >= 0 && !getenv("CUSTHUB_NO_UDP")) udp_links(now);
    if (!punching || !G.punch[0] || getenv("CUSTHUB_NO_TCP_PUNCH")) return;
    for (int i = 0; i < G.nr; i++) {
        rec_t *r = &G.r[i]; int port;
        if (!r->punch[0] || r->relay || !member_by_ed(r->ed) || !memcmp(r->ed, G.id.ed, 32)) continue;   /* Dial reachable peers as usual, no punching needed */
        if (conn_by_peer_fam(r->ed, 4) >= 0 || hostport(r->punch, h, sizeof h, &port) || ip_priv(h)) continue;
        int busy = 0; for (int k = 0; k < MAXC; k++) if (G.c[k].state != C_FREE && G.c[k].punch && !memcmp(G.c[k].peer, r->ed, 32)) busy = 1;
        if (busy) continue;
        char why[96]; int fd = p_dial_from(h, port, G.punch_port, why, sizeof why);
        if (fd >= 0) link_punch(fd, r->ed, r->punch);
    }
}

int punch_conn_ready(int i)
{
    conn_t *c = &G.c[i];
    if (!c->punch || c->initiator) return 0;            /* The initiator sends the first handshake message as usual */
    c->state = C_HS;
    hs_init(&c->hs, 0, G.id.xsec, G.id.x, NULL);
    return 1;
}
