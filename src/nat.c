/* NAT type detection: mapping (whether the port varies by destination) + filtering (whose packets get through) determine full cone / address-restricted / port-restricted / symmetric
 *   Open a separate temporary UDP port each round (the UDP link port has contacted all online members, so it cannot test whether strangers' packets get through)
 *   Mapping: send 'W' from the temporary port to two reachable nodes with distinct public IPs; each replies with 'w' + the "IP:port" it sees; different replies = symmetric
 *   Filtering: use existing links to ask peers to send 'Q' + a secret token to this mapping (F_UPROBE, wait up to 5 seconds for receipt)
 *     Unknown address: ask a machine the temporary port has never contacted (IP distinct from the queried reachable nodes and this machine) to send from its own UDP port -> received = full cone
 *     Same address, different port: ask reachable node R1 queried for the mapping to send from a new port (F_UPROBE with "alt", peer must advertise natf) -> received = address-restricted; not received = port-restricted
 *   Classify as more open only on actual packet receipt (never mistake restricted for full cone); packets may be lost, so retest after 10 minutes unless full cone was detected, then recheck after 30 minutes
 *   Write the result to the position record (|n=code), visible in inventory on other machines; retest immediately on network changes */
#include "mesh.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fd = -1, port, phase, nr, got_full, got_alt, asked_full, asked_alt;
static char ra[2][64], rm[2][64], hh[2][64], hn[2][32], who_full[32];
static uint8_t nfull[8], nalt[8];
static int64_t deadline, next_w, next_round = 5000;
static int sent_w;
static char seen[16][48]; static int nseen;   /* IPs of reachable nodes queried for mappings by the test port (fixed port, so contacts count across rounds; clear on network changes) */
/* Port allocation pattern (test only for symmetric NAT): open NS temporary ports at once, send 'W' to R1 from each in order, and observe the public ports NAT assigns in sequence */
#define NS 5
static int sfd[NS], slp[NS], smp[NS], s_re; static char symwhy[200];

static const char *codes[] = { "", "none", "full", "addr", "port", "sym", "rstr" };

const char *nat_code(int t) { return t > 0 && t < (int)(sizeof codes / sizeof *codes) ? codes[t] : ""; }
int nat_parse(const char *s) { for (int t = 1; t < (int)(sizeof codes / sizeof *codes); t++) if (!strcmp(s, codes[t])) return t; return 0; }

/* Human-readable: short (after the capabilities column in inventory) / long (netcheck) */
const char *nat_short(int t)
{
    static const char *s[] = { "", N_("no NAT"), N_("full cone"), N_("addr-restricted"), N_("port-restricted"), N_("symmetric"), N_("restricted") };
    return t > 0 && t < 7 ? T(s[t]) : "";
}
static const char *nat_long(int t)
{
    switch (t) {
    case 1: return T("no NAT (this machine has a public address)");
    case 2: return T("full cone: fixed mapping, anyone outside can send to it (as good as a public entry)");
    case 3: return T("address-restricted cone: fixed mapping, only IPs contacted before can send to it (punching is easy)");
    case 4: return T("port-restricted cone: fixed mapping, only IP+port pairs contacted before can send to it (punching works)");
    case 5: return T("symmetric: a new mapping per destination (punching is hard, mostly relayed)");
    case 6: return T("restricted cone (address- or port-restricted, not determined)");
    }
    return "";
}

static void close_fd(void)
{
    if (fd >= 0) p_close(fd);
    fd = -1; phase = 0;
    for (int k = 0; k < NS; k++) if (sfd[k] > 0) { p_close(sfd[k]); sfd[k] = 0; }
}

static int bind_rand(int *lp)
{
    for (int k = 0; k < 6; k++) { uint8_t r[2]; rnd(r, 2); *lp = 30000 + (r[0] << 8 | r[1]) % 30000; int f = p_udp_bind(*lp); if (f >= 0) return f; }
    return -1;
}

/* Pattern: local port preserved / sequential (fixed stride) / roughly sequential (other connections interleaved) / random; code for machines, out for humans */
void nat_alloc_judge(const int *lp, const int *mp, int n, char *code, size_t ccap, char *out, size_t ocap)
{
    int v[NS * 4], m = 0, keep = 1;
    for (int k = 0; k < n && m < NS * 4; k++) if (mp[k] > 0) { v[m++] = mp[k]; if (mp[k] != lp[k]) keep = 0; }
    if (m < 3) { snprintf(code, ccap, "?"); snprintf(out, ocap, N_("port allocation unknown (too few answers)")); return; }
    if (keep) { snprintf(code, ccap, "keep"); snprintf(out, ocap, N_("port allocation: preserved (public port = local port)")); return; }
    int d0 = v[1] - v[0], same = 1, near = 1, dmin = d0, dmax = d0, lo = v[0], hi = v[0];
    for (int k = 1; k < m; k++) {
        int d = v[k] - v[k - 1];
        if (d != d0) same = 0;
        if (d < -50 || d > 50 || d == 0) near = 0;
        if (d < dmin) dmin = d;
        if (d > dmax) dmax = d;
        if (v[k] < lo) lo = v[k];
        if (v[k] > hi) hi = v[k];
    }
    if (same && d0 && d0 >= -16 && d0 <= 16) { snprintf(code, ccap, "seq:%d", d0); snprintf(out, ocap, N_("port allocation: sequential (%+d each time, the next one is predictable)"), d0); }
    else if (near) { snprintf(code, ccap, "near:%d:%d", dmin, dmax); snprintf(out, ocap, N_("port allocation: roughly sequential (%+d to %+d each time, other connections in between)"), dmin, dmax); }
    else { snprintf(code, ccap, "rand:%d-%d", lo, hi); snprintf(out, ocap, N_("port allocation: random (%d samples within %d-%d)"), m, lo, hi); }
}

void nat_reset(void) { close_fd(); nseen = 0; next_round = now_ms() + 5000; }

static void finish(int t, const char *why, int64_t again)
{
    int64_t now = now_ms();
    if (t && t != G.nat) { logf_("NAT type: %s; %s", nat_long(t), why); G.mypub_ms = 0; }
    if (t) { G.nat = t; snprintf(G.nat_map, sizeof G.nat_map, "%s", rm[0]); G.nat_at = wall_ms(); }
    if (t || !G.nat) snprintf(G.nat_why, sizeof G.nat_why, "%s", why);   /* Inconclusive this round: keep the previous result */
    close_fd(); next_round = now + again;
}

/* Select reachable nodes with an IPv4 address and a public IP different from this machine's; prefer directly connected nodes advertising natf (they can test the same address with a different port) */
static int pick_relays(void)
{
    nr = 0;
    char me[64] = "", h[64]; int p;
    if (!hostport(G.upunch, h, sizeof h, &p) || !hostport(G.pub_addr, h, sizeof h, &p)) snprintf(me, sizeof me, "%s", h);
    for (int pass = 0; pass < 2 && nr < 2; pass++)
        for (int i = 0; i < G.nr && nr < 2; i++) {
            rec_t *r = &G.r[i]; char rh[64]; int rp;
            if (!r->relay || addr_fam(r->addr) != 4 || !member_by_ed(r->ed) || !memcmp(r->ed, G.id.ed, 32) || hostport(r->addr, rh, sizeof rh, &rp)) continue;
            if (me[0] && strncmp(me, "127.", 4) && !strcmp(rh, me)) continue;   /* Behind the same NAT: the observed loopback is unreliable */
            int good = conn_by_peer(r->ed) >= 0 && has_feat(r->ed, "natf");
            if (pass == 0 && !good) continue;
            if (pass == 1 && good) continue;
            int dup = 0; for (int k = 0; k < nr; k++) { char kh[64]; int kp; if (!hostport(ra[k], kh, sizeof kh, &kp) && !strcmp(kh, rh)) dup = 1; }
            if (!dup) snprintf(ra[nr++], sizeof ra[0], "%s", r->addr);
        }
    return nr;
}

static void hex8(char *o, const uint8_t n[8]) { for (int k = 0; k < 8; k++) sprintf(o + 2 * k, "%02x", n[k]); }

/* Mapping obtained: ask peers to send packets to test filtering */
static void ask_filter(int64_t now)
{
    char mh[64]; int mp; hostport(rm[0], mh, sizeof mh, &mp);
    char rh[2][64] = { "", "" }; int rp;
    for (int k = 0; k < nr; k++) hostport(ra[k], rh[k], sizeof rh[k], &rp);
    char m[160], hx[17];
    /* Unknown address: a directly connected member whose public IP differs from those of the queried reachable nodes and this machine (skip LAN / CGNAT connections because the public IP is unknown) */
    int nh = 0;
    /* Prefer members other than reachable nodes: the test port only queries reachable nodes for mappings, so it has never contacted these members (even across rounds and restarts); use only unqueried reachable nodes */
    for (int i = 0, pass = 0; pass < 2 && nh < 2; i = i + 1 < MAXC ? i + 1 : (pass++, 0)) {
        conn_t *c = &G.c[i]; char ch[64]; int cp;
        if (c->state == C_UP && (pass == 0) == !!ed_relay(c->peer)) continue;
        if (c->state != C_UP || c->closing || c->guest || !c->pm || !has_feat(c->peer, "uprobe") || hostport(c->addr, ch, sizeof ch, &cp) || addr_fam(c->addr) != 4 || ip_priv(ch)) continue;
        if (!strcmp(ch, mh) || !strcmp(ch, rh[0]) || !strcmp(ch, rh[1])) continue;
        int was = 0; for (int k = 0; k < nseen; k++) if (!strcmp(seen[k], ch)) was = 1;
        if (was) continue;
        int dup = 0; for (int k = 0; k < nh; k++) if (!strcmp(hh[k], ch)) dup = 1;
        if (dup) continue;
        snprintf(hn[nh], sizeof hn[0], "%s", c->pm->name); snprintf(hh[nh++], sizeof hh[0], "%s", ch);
        hex8(hx, nfull);
        int n = snprintf(m, sizeof m, "%s %s", rm[0], hx);
        conn_send(i, F_UPROBE, 0, m, (size_t)n);
        asked_full = 1;
    }
    /* Same address, different port: the reachable node queried for the mapping sends from a new port */
    for (int k = 0; k < nr && !asked_alt; k++)
        for (int i = 0; i < MAXC; i++) {
            conn_t *c = &G.c[i]; rec_t *r = c->state == C_UP ? rec_by_ed(c->peer) : NULL;
            if (!r || c->closing || c->guest || !c->pm || strcmp(r->addr, ra[k]) || !has_feat(c->peer, "natf")) continue;
            hex8(hx, nalt);
            int n = snprintf(m, sizeof m, "%s %s alt", rm[0], hx);
            conn_send(i, F_UPROBE, 0, m, (size_t)n);
            asked_alt = 1; break;
        }
    phase = 2; deadline = now + 5000;
}

static void alloc_from_main(void)                       /* Cone NAT: only check whether the mapped port matches the port on this machine */
{
    char h[64]; int mp;
    if (hostport(rm[0], h, sizeof h, &mp)) return;
    snprintf(G.nat_alloc, sizeof G.nat_alloc, "%s", mp == port ? "keep" : "");
}

static void judge(void)
{
    alloc_from_main();
    char mh[64]; int mp; hostport(rm[0], mh, sizeof mh, &mp);
    char ips[16][48]; int ni = p_local_ipv4s(ips, 16), local = 0;
    for (int k = 0; k < ni; k++) if (!strcmp(ips[k], mh) && mp == port) local = 1;
    char why[160];
    if (local && !getenv("CUSTHUB_NATF_FAKE")) {         /* Mapping matches this machine's address: no NAT */
        snprintf(why, sizeof why, "%s", got_full ? N_("anyone outside can send in") : asked_full ? N_("strangers outside cannot send in (local firewall?)") : "");
        finish(1, why, 1800000); return;
    }
    if (got_full) { snprintf(why, sizeof why, N_("mapping %s, %s got in from an address never contacted"), rm[0], who_full); finish(2, why, 1800000); return; }
    if (!asked_full && !asked_alt) { finish(0, N_("no machine available to help (needs a direct peer whose public IP differs from the reachable node's)"), 600000); return; }
    if (got_alt) { snprintf(why, sizeof why, N_("mapping %s, the reachable node gets in from another port, strangers do not"), rm[0]); finish(3, why, 600000); return; }
    if (asked_alt) { snprintf(why, sizeof why, N_("mapping %s, only IP+port pairs contacted before get in"), rm[0]); finish(4, why, 600000); return; }
    snprintf(why, sizeof why, N_("mapping %s, strangers do not get in (no reachable node could test from another port)"), rm[0]);
    finish(6, why, 600000);
}

static void rx(void)
{
    static char b[256]; char from[64];
    for (int k = 0; k < 32; k++) {
        long n = p_udp_recvfrom(fd, b, sizeof b - 1, from, sizeof from);
        if (n == P_AGAIN || n < 0) return;
        if (n < 1) continue;
        b[n] = 0;
        if (b[0] == 'w' && phase == 1) {
            char h[64]; int p;
            if (hostport(b + 1, h, sizeof h, &p) || ip_priv(h)) continue;
            for (int j = 0; j < nr; j++) if (!strcmp(ra[j], from) && !rm[j][0]) snprintf(rm[j], sizeof rm[j], "%s", b + 1);
        }
        if (b[0] == 'Q' && n == 9) {
            char fh[64]; int fp; if (hostport(from, fh, sizeof fh, &fp)) continue;
            if (!memcmp(b + 1, nfull, 8)) {                /* Double-check that the packet really came from an IP never contacted before */
                int known = 0; for (int j = 0; j < nr; j++) { char rh[64]; int rp; if (!hostport(ra[j], rh, sizeof rh, &rp) && !strcmp(rh, fh)) known = 1; }
                if (!known && !got_full) { got_full = 1; snprintf(who_full, sizeof who_full, "%s", N_("another machine")); for (int j = 0; j < 2; j++) if (!strcmp(hh[j], fh)) snprintf(who_full, sizeof who_full, "%s", hn[j]); }
            }
            if (!memcmp(b + 1, nalt, 8)) { int same = 0; for (int j = 0; j < nr; j++) if (!strcmp(ra[j], from)) same = 1; if (!same) got_alt = 1; }
        }
    }
}

void nat_tick(void)
{
    int64_t now = now_ms();
    if (!member_by_ed(G.id.ed) || getenv("CUSTHUB_NATF_OFF")) return;
    if (fd >= 0) rx();
    if (phase == 1) {
        int have = 0; for (int j = 0; j < nr; j++) if (rm[j][0]) have++;
        if (have < nr && now < deadline) {
            if (now >= next_w && sent_w < 4) { for (int j = 0; j < nr; j++) if (!rm[j][0]) { char h[64]; int p; if (!hostport(ra[j], h, sizeof h, &p)) p_udp_sendto(fd, h, p, "W", 1); } sent_w++; next_w = now + 700; }
            return;
        }
        if (!have) { finish(0, N_("no reachable node answered on UDP (outbound UDP blocked?)"), 600000); return; }
        if (!rm[0][0]) { snprintf(rm[0], sizeof rm[0], "%s", rm[1]); snprintf(ra[0], sizeof ra[0], "%s", ra[1]); rm[1][0] = 0; nr = 1; }
        if (nr == 2 && rm[1][0] && strcmp(rm[0], rm[1])) {
            char why[200], h0[64], h1[64]; int p0, p1;
            hostport(rm[0], h0, sizeof h0, &p0); hostport(rm[1], h1, sizeof h1, &p1);
            if (strcmp(h0, h1)) snprintf(why, sizeof why, N_("two reachable nodes see different public IPs (%s / %s), probably a proxy or several uplinks"), rm[0], rm[1]);
            else snprintf(why, sizeof why, N_("two reachable nodes see different mappings (%s / %s)"), rm[0], rm[1]);
            snprintf(symwhy, sizeof symwhy, "%s", why);
            for (int k = 0; k < NS; k++) { int f = bind_rand(&slp[k]); sfd[k] = f >= 0 ? f : 0; smp[k] = 0; }
            char h[64]; int p; hostport(ra[0], h, sizeof h, &p);
            for (int k = 0; k < NS; k++) if (sfd[k] > 0) p_udp_sendto(sfd[k], h, p, "W", 1);   /* Send back-to-back in order to minimize interleaving with other connections */
            phase = 3; s_re = 0; deadline = now + 1500; next_w = now + 700;
            return;
        }
        ask_filter(now);
        if (!asked_full && !asked_alt) judge();
        return;
    }
    if (phase == 2) { if (now >= deadline || got_full) judge(); return; }
    if (phase == 3) {
        static char b[128]; char from[64], h[64]; int p, have = 0;
        for (int k = 0; k < NS; k++) if (sfd[k] > 0) {
            long n = p_udp_recvfrom(sfd[k], b, sizeof b - 1, from, sizeof from);
            if (n > 1 && b[0] == 'w' && !strcmp(from, ra[0])) { b[n] = 0; if (!hostport(b + 1, h, sizeof h, &p)) smp[k] = p; }
            if (smp[k]) have++;
        }
        if (have < NS && now >= next_w && !s_re && !hostport(ra[0], h, sizeof h, &p)) {   /* Retransmit lost packets once (mapping unchanged) */
            s_re = 1; for (int k = 0; k < NS; k++) if (sfd[k] > 0 && !smp[k]) p_udp_sendto(sfd[k], h, p, "W", 1);
        }
        if (have < NS && now < deadline) return;
        char code[40], t[120]; nat_alloc_judge(slp, smp, NS, code, sizeof code, t, sizeof t);
        snprintf(G.nat_alloc, sizeof G.nat_alloc, "%s", code);
        char why[340]; snprintf(why, sizeof why, "%s; %s", symwhy, t);
        finish(5, why, 1800000); return;
    }
    if (now < next_round) return;
    if (pick_relays() < 1) { next_round = now + 30000; return; }
    const char *e = getenv("CUSTHUB_NATF_PORT");
    char lh[64]; int lp = 0, fixed = 0;
    if (e) { port = atoi(e); fd = p_udp_bind(port); }
    else if (G.lfd >= 0 && !G.relay_off && !hostport(G.lspec, lh, sizeof lh, &lp) && lp > 0 && lp < 65534) {
        /* When listening, always use listening port + 2 and allow it through this machine's firewall (like the listening port); the firewall would block a random port, misclassifying full cone as port-restricted */
        static int opened; port = lp + 2;
        if (opened != port) { p_open_port(port, "udp", "custhub_nat"); opened = port; }
        fd = p_udp_bind(port); fixed = fd >= 0;
        if (fd < 0) fd = bind_rand(&port);
    } else fd = bind_rand(&port);
    if (fd < 0) { next_round = now + 60000; return; }
    if (!fixed) nseen = 0;                               /* Random port: new each round, no need to track it */
    for (int k = 0; k < nr; k++) { char h[64]; int p; if (hostport(ra[k], h, sizeof h, &p)) continue; int d = 0; for (int j = 0; j < nseen; j++) if (!strcmp(seen[j], h)) d = 1; if (!d && nseen < 16) snprintf(seen[nseen++], sizeof seen[0], "%s", h); }
    memset(rm, 0, sizeof rm); memset(hh, 0, sizeof hh);
    got_full = got_alt = asked_full = asked_alt = 0; who_full[0] = 0;
    rnd(nfull, 8); rnd(nalt, 8);
    phase = 1; sent_w = 0; next_w = now; deadline = now + 3000;
}

/* Testing for a peer: F_UPROBE with "alt" = send from a new port (test whether the peer accepts only the IP+port pair) */
void nat_send_alt(const char *addr, const uint8_t *m, size_t n)
{
    char h[64]; int p;
    if (hostport(addr, h, sizeof h, &p)) return;
    int s = p_udp_bind(0);
    if (s < 0) return;
    p_udp_sendto(s, h, p, m, n); p_udp_sendto(s, h, p, m, n);
    p_close(s);
}

void nat_text(buf_t *o)
{
    char t[700];
    if (G.nat) {
        long ago = (long)((wall_ms() - G.nat_at) / 60000);
        snprintf(t, sizeof t, T("NAT type: %s (%s; tested %ld min ago)\n"), nat_long(G.nat), Tx(G.nat_why), ago);
    } else snprintf(t, sizeof t, T("NAT type: %s\n"), phase ? T("checking") : G.nat_why[0] ? Tx(G.nat_why) : T("not tested yet"));
    if (G.nat >= 2 && G.nat <= 4 && !strcmp(G.nat_alloc, "keep")) { size_t l = strlen(t); snprintf(t + l, sizeof t - l, T("Port allocation: preserved (public port = local port)\n")); }
    buf_add(o, t, strlen(t));
}
