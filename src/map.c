/* Mapped public access (item 3 of 4): Nodes behind full-cone NAT (e.g., carrier CGNAT) maintain their own IPv4 mapping as a public entry, replacing NATMap
 *   Conditions: NAT detection reports full-cone NAT (nat.c), this machine has no fixed public IPv4 address (G.r4), and listening is enabled (punching port = listening port + 10)
 *   Keep the mapping: Open a persistent connection from the punching port to a reachable node (a regular Noise link with a heartbeat every 3 seconds so NAT retains the mapping); listen on the same port simultaneously (port reuse)
 *   Confirmation: Every minute, ask the peer over this link what address it sees for this machine (F_WHO) = current entry "IP:port"; redial immediately if the link drops, restart everything immediately if this machine's network changes
 *   Verification: When the entry first appears, changes, or every 10 minutes, ask a directly connected member to dial back using the full address (F_MPROBE, Noise handshake proves it reached this machine); advertise only on success
 *   Advertisement: Report this address as reachable in the position record with |m=1 (mapped, subject to change), resend immediately on change (propagates across the network over links in seconds); other machines dial it directly as usual
 *   Withdrawal: If the entry goes unconfirmed for over 150 seconds (link dropped and could not be reestablished), verification fails, or NAT is no longer full-cone, stop advertising immediately so others do not dial a stale address
 *   No separate UDP handling: The hot standby link already keeps the UDP punching endpoint (|u=) in continuous use, with a recheck every 5 minutes; full-cone NAT lets others send to it directly */
#include "mesh.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int lfd = -1, lport, hold = -1, probing, pconn = -1, fails;
static int64_t next_dial, next_who, next_verify, pdeadline, back = 5000;
static char why[160] = "";
static uint8_t bad[32], holded[32]; static int has_bad;              /* Peer whose last link to keep the mapping failed to come up or dropped: Try another peer first next time (the router may retain a stale connection entry for the fixed port and the same peer) */

static int enabled(void)
{
    if (G.nat != 2 || G.r4 || !G.punch_port || G.relay_off || !member_by_ed(G.id.ed) || getenv("CUSTHUB_MAP_OFF")) return 0;
    return 1;
}

static void withdraw(const char *w)
{
    if (G.r4m) { logf_("mapped entry %s no longer published: %s", G.map_addr, w); G.r4m = 0; G.me_relay = G.r4 || G.r6; G.mypub_ms = 0; }
    snprintf(why, sizeof why, "%s", w);
}

void map_reset(void)
{
    withdraw(N_("local network changed, keeping a new mapping"));
    if (hold >= 0 && G.c[hold].state != C_FREE && G.c[hold].hold) conn_close(hold, N_("network changed, keeping a new mapping"));
    hold = -1; probing = 0; next_dial = next_who = next_verify = 0; back = 5000;
    G.map_addr[0] = 0; G.map_seen_ms = 0;
}

static void teardown(const char *w)
{
    withdraw(w);
    if (hold >= 0 && G.c[hold].state != C_FREE && G.c[hold].hold) conn_close(hold, N_("mapping no longer kept"));
    hold = -1;
    if (lfd >= 0) { p_close(lfd); lfd = -1; }
    G.map_addr[0] = 0; G.map_seen_ms = 0; probing = 0;
}

/* Peer to keep the mapping: Choose a reachable node with a fixed public IPv4 address, a direct connection (proving it can be dialed), and low latency */
static int pick(char *addr, size_t cap, uint8_t ed[32])
{
    int best = -1, br = 0, nbad = 0;
    for (int pass = 0; pass < 2 && best < 0; pass++)
    for (int i = 0; i < G.nr; i++) {
        rec_t *r = &G.r[i]; char h[64]; int p;
        if (pass == 0 && has_bad && !memcmp(r->ed, bad, 32)) { nbad++; continue; }
        if (!r->relay || r->mapped || addr_fam(r->addr) != 4 || !member_by_ed(r->ed) || !memcmp(r->ed, G.id.ed, 32) || hostport(r->addr, h, sizeof h, &p) || ip_priv(h)) continue;
        int c = conn_by_peer_fam(r->ed, 4), rt = c >= 0 && G.c[c].rtt ? G.c[c].rtt : 900;
        if (best < 0 || rt < br) { best = i; br = rt; }
    }
    (void)nbad;
    if (best < 0) return -1;
    snprintf(addr, cap, "%s", G.r[best].addr); memcpy(ed, G.r[best].ed, 32);
    return 0;
}

static void verify(int64_t now)
{
    int best = -1;                                       /* Who to ask to dial back: A directly connected peer that advertises mprobe and is outside the LAN (the peer sees a non-private address for this machine), preferably a reachable node */
    for (int i = 0; i < MAXC; i++) {
        conn_t *c = &G.c[i]; char h[64]; int p;
        if (c->state != C_UP || c->closing || c->guest || c->hold || !c->pm || !has_feat(c->peer, "mprobe") || hostport(c->addr, h, sizeof h, &p) || (addr_fam(c->addr) == 4 && ip_priv(h))) continue;
        if (best < 0 || (c->peer_relay && !G.c[best].peer_relay)) best = i;
    }
    if (best < 0) { next_verify = now + 30000; if (!G.r4m) snprintf(why, sizeof why, N_("entry %s is waiting for someone to verify it (no direct peer that can run a connect-back test)"), G.map_addr); return; }
    conn_send(best, F_MPROBE, 0, G.map_addr, strlen(G.map_addr));
    probing = 1; pconn = best; pdeadline = now + 15000;
}

void map_tick(void)
{
    int64_t now = now_ms();
    if (!enabled()) { if (lfd >= 0 || hold >= 0 || G.r4m) teardown(G.nat == 2 ? N_("this machine has a fixed public IPv4 / no longer listening") : N_("NAT is no longer full cone")); return; }
    if (lfd >= 0 && lport != G.punch_port) { p_close(lfd); lfd = -1; }
    if (lfd < 0) {
        static int opened;
        if (opened != G.punch_port) { p_open_port(G.punch_port, "tcp", "custhub_map"); opened = G.punch_port; }   /* Allow the entry port through this machine's firewall */
        lfd = p_listen_reuse(G.punch_port); lport = G.punch_port;
        if (lfd < 0) { snprintf(why, sizeof why, N_("cannot listen on punch port %d"), G.punch_port); return; }
    }
    pfd_t q = { lfd, P_IN, 0 };                         /* Handle connections through the entry the same way as those on the listening port */
    for (int k = 0; k < 8 && p_poll(&q, 1, 0) > 0 && (q.rev & P_IN); k++) link_accept(lfd);
    /* Link to keep the mapping */
    if (hold >= 0 && (G.c[hold].state == C_FREE || !G.c[hold].hold || memcmp(G.c[hold].peer, holded, 32))) { memcpy(bad, holded, 32); has_bad = 1; hold = -1; next_dial = now + back; back = back < 60000 ? back * 2 : 60000; }
    if (hold < 0 && now >= next_dial) {
        char a[64], h[64], w[96]; int p; uint8_t ed[32];
        if (pick(a, sizeof a, ed) || hostport(a, h, sizeof h, &p)) { next_dial = now + 10000; snprintf(why, sizeof why, N_("no reachable node can keep the mapping (needs one with a fixed public IPv4)")); }
        else {
            int fd = p_dial_from(h, p, G.punch_port, w, sizeof w);
            if (fd < 0) { next_dial = now + back; snprintf(why, sizeof why, N_("cannot dial %s from the punch port: %s"), a, w); }
            else { hold = link_hold(fd, ed, a); memcpy(holded, ed, 32); next_who = 0; }
        }
    }
    if (hold >= 0 && G.c[hold].state == C_UP && now >= next_who) { conn_send(hold, F_WHO, 0, NULL, 0); next_who = now + 60000; back = 5000; has_bad = 0; }
    /* Entry expiration: Stop advertising after more than 150 seconds without confirmation */
    if (G.map_addr[0] && G.map_seen_ms && wall_ms() - G.map_seen_ms > 150000) withdraw(N_("entry not confirmed for over 150 seconds (the link keeping it is down)"));
    if (probing && (G.c[pconn].state != C_UP || G.c[pconn].born > pdeadline - 15000)) { probing = 0; next_verify = 0; }   /* The link the question went out on is gone (typical right after an IP change): ask someone else now */
    if (probing && now > pdeadline) { probing = 0; fails++; withdraw(N_("no answer to the connect-back test")); next_verify = now + 60000; }
    if (!probing && G.map_addr[0] && wall_ms() - G.map_seen_ms <= 150000 && now >= next_verify) verify(now);
}

void map_who_ans(int from, const char *addr)
{
    char h[64]; int p;
    if (from != hold || hostport(addr, h, sizeof h, &p) || addr_fam(addr) != 4 || ip_priv(h)) return;
    G.map_seen_ms = wall_ms();
    if (!strcmp(addr, G.map_addr)) return;
    if (G.map_addr[0]) logf_("mapped entry changed: %s -> %s, verifying and publishing again", G.map_addr, addr);
    else logf_("mapped entry: %s (kept through %s), verifying", addr, name_of(G.c[from].peer));
    withdraw(N_("entry changed, verifying"));
    snprintf(G.map_addr, sizeof G.map_addr, "%s", addr);
    probing = 0; next_verify = 0;                        /* Verify immediately */
}

/* Test for a peer: Dial back using the full address it supplies (accept only public IPv4 addresses to prevent internal network scans) */
void map_probe_in(int from, const uint8_t *pl, size_t n)
{
    char a[80], h[64]; int p;
    if (n == 0 || n >= sizeof a) return;
    memcpy(a, pl, n); a[n] = 0;
    if (hostport(a, h, sizeof h, &p) || addr_fam(a) != 4 || ip_priv(h) || !G.c[from].pm) { conn_send(from, F_MPROBEA, 0, "no " N_("bad address"), strlen("no " N_("bad address"))); return; }
    int k = 0; for (int i = 0; i < MAXC; i++) if (G.c[i].state != C_FREE && G.c[i].probe_for) k++;
    if (k >= 8) { conn_send(from, F_MPROBEA, 0, "no " N_("the tester is busy"), strlen("no " N_("the tester is busy"))); return; }
    probe_dial(a, G.c[from].hs.rs, from, F_MPROBEA);
}

void map_probe_ans(int from, const uint8_t *pl, size_t n)
{
    if (!probing || from != pconn || n >= 150) return;
    char t[160]; memcpy(t, pl, n); t[n] = 0;
    probing = 0;
    int64_t now = now_ms();
    if (!strncmp(t, "ok ", 3) && !strcmp(t + 3, G.map_addr)) {
        fails = 0; G.map_ok_ms = wall_ms(); next_verify = now + 600000;
        if (!G.r4m) { logf_("mapped entry %s accepts outside connections (verified by %s), published as a reachable IPv4 address", G.map_addr, name_of(G.c[from].peer)); G.r4m = 1; G.me_relay = 1; G.mypub_ms = 0; }
        why[0] = 0;
        return;
    }
    fails++;
    char w[200]; snprintf(w, sizeof w, N_("connect-back test failed: %s"), t[0] == 'n' && t[1] == 'o' && t[2] == ' ' ? t + 3 : t);
    withdraw(w);
    next_verify = now + (fails < 3 ? 60000 : 600000);
}

void map_text(buf_t *o)
{
    char t[500];
    if (!enabled() && !G.r4m) return;
    int64_t w = wall_ms();
    if (G.r4m) snprintf(t, sizeof t, T("Mapped entry: publishing %s (mapped public IPv4, followed when it changes; confirmed %lld s ago, verified %lld min ago)\n"),
                         G.map_addr, (long long)((w - G.map_seen_ms) / 1000), (long long)((w - G.map_ok_ms) / 60000));
    else if (G.map_addr[0]) snprintf(t, sizeof t, T("Mapped entry: %s not published: %s\n"), G.map_addr, why[0] ? Tx(why) : T("verifying"));
    else snprintf(t, sizeof t, T("Mapped entry: none yet (%s)\n"), why[0] ? Tx(why) : T("setting up the mapping"));
    buf_add(o, t, strlen(t));
}

void map_json(buf_t *o)
{
    char t[600];
    int64_t w = wall_ms();
    int n = snprintf(t, sizeof t, ",\"map\":{\"published\":%s,\"addr\":\"%s\",\"confirmed_s_ago\":%lld,\"verified_s_ago\":%lld,\"why\":",
                     G.r4m ? "true" : "false", G.map_addr, (long long)(G.map_seen_ms ? (w - G.map_seen_ms) / 1000 : -1), (long long)(G.map_ok_ms ? (w - G.map_ok_ms) / 1000 : -1));
    buf_add(o, t, (size_t)n); json_str(o, G.r4m ? "" : why); buf_add(o, "}", 1);
}
