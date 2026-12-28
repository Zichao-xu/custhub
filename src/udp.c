/* UDP links (design-v3: TCP is the foundation, UDP punching speeds things up): use UDP punching for a direct connection when two machines have no direct TCP link
 *   One UDP socket (same port number as the TCP listener) sends and receives all UDP packets, classified by first byte:
 *     'W'            Mapping query (STUN): reply with 'w' + the peer's "IP:port" as seen by this machine
 *     'w' address    Mapping query response (punch.c)
 *     'P' public key Punching greeting: open a hole in this machine's NAT (no need to verify the payload, the Noise handshake confirms identity)
 *     'K' KCP segment Reliable transport: one session (conv) = one link; same Noise handshake + frames as TCP links, with KCP providing the byte stream
 *   KCP: vendor/ikcp.c (MIT), stream mode, fast retransmit, MTU 1200 (no fragmentation) */
#include "mesh.h"
#include "vendor/ikcp.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAXU MAXM                    /* One UDP session per peer, independent of the two TCP families */
#define UMTU 1200
static struct { int used, conn; ikcpcb *k; char addr[64]; uint32_t conv; long rxn; int64_t rx_ms; } U[MAXU];   /* rxn / rx_ms: number of KCP packets received and time of the last one (for diagnostics) */
static char ubind[16];

static int loss_drop(void)                               /* For testing: CUSTHUB_UDP_LOSS=percentage, drop that percentage of outgoing packets */
{
    static int pct = -1;
    if (pct < 0) { const char *e = getenv("CUSTHUB_UDP_LOSS"); pct = e ? atoi(e) : 0; }
    return pct > 0 && rand() % 100 < pct;
}

void udp_raw(const char *addr, const void *b, size_t n)
{
    char h[64]; int port;
    if (G.ufd < 0 || hostport(addr, h, sizeof h, &port) || loss_drop()) return;
    p_udp_sendto(G.ufd, h, port, b, n);
}

static int k_out(const char *buf, int len, ikcpcb *k, void *user)
{
    (void)k;
    int s = (int)(intptr_t)user;
    static char d[UMTU + 8];
    if (len > UMTU) return -1;
    d[0] = 'K'; memcpy(d + 1, buf, (size_t)len);
    udp_raw(U[s].addr, d, (size_t)len + 1);
    return 0;
}

static int u_new(uint32_t conv, const char *addr)
{
    for (int s = 0; s < MAXU; s++) if (!U[s].used) {
        ikcpcb *k = ikcp_create(conv, (void *)(intptr_t)s);
        if (!k) return -1;
        ikcp_setoutput(k, k_out);
        ikcp_setmtu(k, UMTU);
        ikcp_wndsize(k, 512, 512);
        ikcp_nodelay(k, 1, 20, 2, 1);                    /* Fast mode: 20ms tick (hot standby links stay up, so avoid ticking too often), retransmit after 2 duplicate ACKs, no congestion backoff */
        k->stream = 1;
        memset(&U[s], 0, sizeof U[s]);
        U[s].used = 1; U[s].k = k; U[s].conv = conv; U[s].conn = -1;
        snprintf(U[s].addr, sizeof U[s].addr, "%s", addr);
        return s;
    }
    return -1;
}

void udp_diag(int s, char *out, size_t cap)
{
    if (s < 0 || s >= MAXU || !U[s].used) { snprintf(out, cap, N_("UDP session is gone")); return; }
    ikcpcb *k = U[s].k; uint32_t mx = 0;
    for (struct IQUEUEHEAD *q = k->snd_buf.next; q != &k->snd_buf; q = q->next) { struct IKCPSEG *g = iqueue_entry(q, struct IKCPSEG, node); if (g->xmit > mx) mx = g->xmit; }
    if (U[s].rxn) snprintf(out, cap, N_("%ld UDP packets from the peer, last one %.1f s ago; KCP %d segments pending, max %u retransmits, rto %d ms%s"), U[s].rxn, (now_ms() - U[s].rx_ms) / 1000.0, ikcp_waitsnd(k), (unsigned)mx, (int)k->rx_rto, k->state ? N_(", declared dead") : "");
    else snprintf(out, cap, N_("no UDP packet from the peer; KCP %d segments pending"), ikcp_waitsnd(k));
}

void udp_free(int s)
{
    if (s < 0 || s >= MAXU || !U[s].used) return;
    ikcp_release(U[s].k);
    memset(&U[s], 0, sizeof U[s]);
}

int udp_active(void) { for (int s = 0; s < MAXU; s++) if (U[s].used) return 1; return 0; }

/* Open / close the UDP socket in sync with the TCP listener, using the same port number */
void udp_sync(void)
{
    char h[64], want[16] = ""; int port = 0;
    if (!G.relay_off && G.lfd >= 0 && !hostport(G.lspec, h, sizeof h, &port)) snprintf(want, sizeof want, "%d", port);
    if (G.ufd >= 0 && strcmp(want, ubind)) { p_close(G.ufd); G.ufd = -1; ubind[0] = 0; }
    if (!want[0] || G.ufd >= 0) return;
    G.ufd = p_udp_bind(port);
    if (G.ufd < 0) { logf_("cannot open UDP port %d, UDP disabled", port); return; }
    snprintf(ubind, sizeof ubind, "%s", want);
    logf_("UDP listening on 0.0.0.0:%d", port);
}

/* Initiated by this machine: open a UDP link to the peer's punching endpoint (the side with the smaller public key is the Noise initiator) */
int udp_dial(const uint8_t ed[32], const char *addr)
{
    member_t *pm = member_by_ed(ed);
    if (!pm || G.ufd < 0) return -1;
    uint8_t r[4]; rnd(r, 4);
    uint32_t conv = (uint32_t)r[0] | (uint32_t)r[1] << 8 | (uint32_t)r[2] << 16 | (uint32_t)r[3] << 24;
    int s = u_new(conv ? conv : 1, addr);
    if (s < 0) return -1;
    int i = conn_new_udp(s + 1, 1, ed, addr);
    if (i < 0) { udp_free(s); return -1; }
    U[s].conn = i;
    return i;
}

/* Outgoing link bytes -> KCP (preserve backpressure: stop accepting bytes while KCP has too much queued for transmission) */
void udp_send_conn(int i)
{
    conn_t *c = &G.c[i];
    int s = c->udp - 1;
    if (s < 0 || !U[s].used) return;
    while (c->out.len && ikcp_waitsnd(U[s].k) < 1024) {
        size_t n = c->out.len < 65536 ? c->out.len : 65536;
        if (ikcp_send(U[s].k, (const char *)c->out.p, (int)n) < 0) break;
        buf_eat(&c->out, n);
    }
}

long udp_backlog(int i)                                 /* UDP link: approximate number of bytes queued in KCP that still won't fit in the send window on the next flush; actual backlog excludes bytes in flight and those submitted this tick */
{
    int s = G.c[i].udp - 1;
    if (s < 0 || !U[s].used) return 0;
    ikcpcb *k = U[s].k;
    long wnd = (long)(k->snd_wnd < k->rmt_wnd ? k->snd_wnd : k->rmt_wnd), room = wnd - (long)(k->snd_nxt - k->snd_una);
    long q = (long)k->nsnd_que - (room > 0 ? room : 0);
    return q > 0 ? q * (long)k->mss : 0;
}

static void drain(int s)
{
    static char b[MAXMSG + 1024];
    int n;
    while (U[s].used && (n = ikcp_peeksize(U[s].k)) > 0) {
        if (n > (int)sizeof b) { conn_close(U[s].conn, N_("UDP packet too large")); return; }
        if (ikcp_recv(U[s].k, b, n) != n) return;
        int i = U[s].conn;
        if (i < 0 || G.c[i].state == C_FREE || G.c[i].udp != s + 1) return;
        conn_feed(i, (const uint8_t *)b, (size_t)n);
    }
}

void udp_io(void)
{
    static char b[2048]; char from[64];
    for (int k = 0; k < 256; k++) {
        long n = p_udp_recvfrom(G.ufd, b, sizeof b - 1, from, sizeof from);
        if (n == P_AGAIN || n < 0) return;
        if (n < 1) continue;
        if (b[0] == 'W') { char r[80]; int rn = snprintf(r, sizeof r, "w%s", from); udp_raw(from, r, (size_t)rn); continue; }
        if (b[0] == 'w') { b[n] = 0; punch_udp_reply(from, b + 1); continue; }
        if (b[0] == 'P') continue;                       /* Punching greeting: receiving it means the hole is open, KCP handles retransmissions automatically */
        if (b[0] == 'Q') { qual_uprobe_got((const uint8_t *)b + 1, (size_t)n - 1); continue; }   /* Packet for inbound UDP validation */
        if (b[0] != 'K' || n < 25) continue;
        const uint8_t *p = (const uint8_t *)b + 1;
        uint32_t conv = (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
        int s = -1;
        for (int j = 0; j < MAXU; j++) if (U[j].used && U[j].conv == conv && !strcmp(U[j].addr, from)) { s = j; break; }
        if (s < 0) {                                     /* New session: the peer dialed first, so this machine is the Noise responder */
            if (G.relay_off) continue;
            s = u_new(conv, from);
            if (s < 0) continue;
            int i = conn_new_udp(s + 1, 0, NULL, from);
            if (i < 0) { udp_free(s); continue; }
            U[s].conn = i;
        }
        U[s].rxn++; U[s].rx_ms = now_ms();
        ikcp_input(U[s].k, (const char *)p, n - 1);
        drain(s);
    }
}

void udp_tick(void)
{
    uint32_t now = (uint32_t)now_ms();
    for (int s = 0; s < MAXU; s++) if (U[s].used) {
        int i = U[s].conn;
        if (i < 0 || G.c[i].state == C_FREE || G.c[i].udp != s + 1) { udp_free(s); continue; }
        if (G.c[i].out.len) udp_send_conn(i);
        ikcp_update(U[s].k, now);
    }
}
