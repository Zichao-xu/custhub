/* Reachability self-check (design-v3 section 0, item 14): Being a reachable node is a feature. Each node enables it if qualified and disables it otherwise, independently of the member list.
 *   Qualification = another node successfully connects back from outside to the address advertised by this machine (the Noise handshake proves it reached this machine), and the observation period has passed.
 *   Observation period: Stay online with uninterrupted connect-back success for a while (default 5 minutes, tested every minute; previously reachable nodes are exempt, see address book) before declaring "I am a reachable node" in the position record.
 *   Recheck: By default, ask a connected member to connect back every 10 minutes. On failure, withdraw the declaration, stop forwarding, and retry after 1 minute.
 *   Request a test: F_PROBE (payload = this machine's listening port or the full address from conf announce). The peer builds the address using the IP it sees for this machine, dials it, and returns F_PROBEA "ok address" / "no reason".
 *   Nodes checking in (not yet approved) can also ask a reachable node to test, so whoever runs the join command sees the port result immediately. A checking-in node that does not count as reachable sends "-" so the reachable node stops waiting.
 *   Dual stack: Test, observe, and determine reachability separately for IPv4 and IPv6 (either reachable = reachable node). Request IPv4 tests over an IPv4 link and IPv6 tests over an IPv6 link (if none, ask a member advertising IPv6 to dial the full address). */
#include "mesh.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Temporarily skip members that cannot test (they see a LAN address for this machine, e.g., through a tunnel). */
static struct { uint8_t ed[32]; int64_t until; } SK[16];
static int skipped(const uint8_t ed[32]) { int64_t now = now_ms(); for (int k = 0; k < 16; k++) if (SK[k].until > now && !memcmp(SK[k].ed, ed, 32)) return 1; return 0; }
static void skip_add(const uint8_t ed[32]) { int k = 0; while (k < 15 && SK[k].until > now_ms()) k++; memcpy(SK[k].ed, ed, 32); SK[k].until = now_ms() + 600000; }

static int64_t env_s(const char *k, long def)
{
    const char *e = getenv(k);
    long v = e ? atol(e) : 0;
    return (v > 0 ? v : def) * (int64_t)1000;
}

/* Skip observation if previously reachable (this machine is in the address book; remove it on the first failed test) or using the legacy member list format with addresses. */
static int seeded(void)
{
    member_t *me = member_by_ed(G.id.ed);
    return me && (hint_addr(G.id.ed) || (me->relay && me->addr[0]));
}
static int seeded6(void) { return member_by_ed(G.id.ed) && hint_addr6(G.id.ed); }

int me_seed(void) { return seeded() || seeded6(); }

/* Save observation progress in <directory>/obs (milliseconds observed). Resume after a restart during the observation period (e.g., an upgrade) without starting over. Delete on the first failed test or once deemed reachable. */
static int64_t obs_wrote;
static int64_t obs_saved(void)
{
    char p[300], t[32]; snprintf(p, sizeof p, "%s/obs", G.dir);
    long n = m_read(p, t, sizeof t - 1);
    if (n <= 0) return 0;
    t[n] = 0; long long v = atoll(t);
    return v > 0 ? (int64_t)v : 0;
}
static void obs_save(int64_t ms)
{
    char p[300], t[32]; snprintf(p, sizeof p, "%s/obs", G.dir);
    if (ms <= 0) { remove(p); return; }
    int n = snprintf(t, sizeof t, "%lld\n", (long long)ms);
    m_write(p, t, (size_t)n);
}

static void port_state(const char *fmt, const char *a, const char *b)   /* Log port test results only when they change. */
{
    char t[sizeof G.port_state];
    snprintf(t, sizeof t, fmt, a, b);
    if (strcmp(t, G.port_state)) logf_("port: %s", t);
    snprintf(G.port_state, sizeof G.port_state, "%s", t);
}

static void set_fam(int six, int on, const char *why)
{
    if (six) { if (!on) hint_note6(G.id.ed, NULL); else hint_note6(G.id.ed, G.pub6); }
    else if (!on) hint_note(G.id.ed, NULL);             /* No longer reachable: Repeat the observation period on the next startup. */
    else if (strcmp(relay_addr(), "-")) hint_note(G.id.ed, relay_addr());
    int *f = six ? &G.r6 : &G.r4;
    if (on == *f) return;
    *f = on;
    if (on) logf_("reachable: public address %s (%s)", six ? G.pub6 : relay_addr(), why);
    else logf_("%snot reachable: %s", six ? "IPv6 " : "", why);
    G.me_relay = G.r4 || G.r6 || G.r4m;
    G.mypub_ms = 0;                                    /* Resend the position record immediately. */
}
static void set_relay(int on, const char *why) { set_fam(0, on, why); }

static void port6_state(const char *t)
{
    if (strcmp(t, G.port6_state)) logf_("IPv6 port: %s", t);
    snprintf(G.port6_state, sizeof G.port6_state, "%s", t);
}

/* ---------- Inbound UDP verification: As with the TCP connect-back test, only actual incoming traffic from a peer counts. ----------
 * If this machine has a UPnP UDP mapping, ask a connected member outside the same LAN to send 'Q' + an 8-byte secret to publicIP:mappedPort. Receipt within 5 seconds = inbound UDP is open.
 * On success, recheck every 10 minutes. On failure, stop advertising this mapping (fall back to mapping discovery / punching), let UPnP repair it automatically, and retry after 1 minute. */
static uint8_t unonce[8]; static int uwait; static int64_t udeadline, unext;

void qual_uprobe_got(const uint8_t *pl, size_t n)
{
    if (!uwait || n != 8 || memcmp(pl, unonce, 8)) return;
    uwait = 0;
    char h[64]; int p; char a[80] = "";
    if (!hostport(relay_addr(), h, sizeof h, &p)) snprintf(a, sizeof a, "%s:%d", h, G.upnp_udp);
    if (!G.uin_ok) logf_("inbound UDP: %s is open from outside (UPnP mapping, verified by connect-back)", a);
    G.uin_ok = 1; G.mypub_ms = 0;
    snprintf(G.uin_state, sizeof G.uin_state, N_("open (UPnP mapping): %s accepts packets from outside"), a);
    unext = now_ms() + env_s("CUSTHUB_MESH_PROBE_S", 600);
}

void qual_uprobe_in(int from, const uint8_t *pl, size_t n)
{
    char t[120], addr[80], h[64]; int p;                /* "address secret(16 hex digits)" */
    if (n == 0 || n >= sizeof t) return;
    memcpy(t, pl, n); t[n] = 0;
    char hex[20], alt[8] = ""; uint8_t m[9];
    if (sscanf(t, "%79s %19s %7s", addr, hex, alt) < 2 || strlen(hex) != 16 || hostport(addr, h, sizeof h, &p)) return;
    m[0] = 'Q';
    for (int k = 0; k < 8; k++) { unsigned v; if (sscanf(hex + 2 * k, "%2x", &v) != 1) return; m[k + 1] = (uint8_t)v; }
    (void)from;
    if (!strcmp(alt, "alt") || G.ufd < 0) { nat_send_alt(addr, m, sizeof m); return; }   /* Test NAT filtering: Send from a different port. If UDP is disabled on this machine, temporarily open a UDP socket to send. */
    udp_raw(addr, m, sizeof m); udp_raw(addr, m, sizeof m);   /* Send twice to avoid a false negative from a single lost packet. */
}

static void uprobe_tick(int64_t now)
{
    if (!G.upnp_port || !G.upnp_udp || G.ufd < 0) {   /* No UDP mapping: Nothing to verify. */
        if (G.uin_ok || G.uin_state[0]) { G.uin_ok = 0; G.uin_state[0] = 0; G.mypub_ms = 0; }
        uwait = 0; return;
    }
    if (uwait && now > udeadline) {
        uwait = 0;
        if (G.uin_ok) logf_("inbound UDP: UPnP mapping is there but packets from outside do not arrive");
        G.uin_ok = 0; G.mypub_ms = 0;
        snprintf(G.uin_state, sizeof G.uin_state, N_("blocked: UPnP mapping is there but packets from outside do not arrive (asked the router to map again)"));
        unext = now + env_s("CUSTHUB_MESH_PROBE_RETRY_S", 60);
        upnp_repair();
    }
    if (uwait || now < unext) return;
    char h[64]; int p;
    if (hostport(relay_addr(), h, sizeof h, &p)) return;    /* This machine's public IP is still unknown. */
    int best = -1;                                      /* Request verification over a TCP link from a peer that sees a non-LAN address for this machine, preferring reachable peers. */
    for (int i = 0; i < MAXC; i++) {
        conn_t *c = &G.c[i]; unsigned a = 0, b = 0;
        if (c->state != C_UP || c->closing || c->guest || c->udp || c->fam == 6 || !c->pm) continue;
        if (sscanf(c->addr, "%u.%u", &a, &b) == 2 && (a == 10 || (a == 172 && b >= 16 && b < 32) || (a == 192 && b == 168) || (a == 100 && b >= 64 && b < 128))) continue;
        rec_t *r = rec_by_ed(c->peer);                 /* Older versions do not recognize F_UPROBE (and will not send packets). Skip them to avoid false negatives during upgrades. */
        if (!r || !has_feat(c->peer, "uprobe")) continue; /* Ask only peers that advertise support for inbound UDP verification. */
        if (best < 0 || (c->peer_relay && !G.c[best].peer_relay)) best = i;
    }
    if (best < 0) { unext = now + 15000; if (!G.uin_ok) snprintf(G.uin_state, sizeof G.uin_state, N_("checking (no member can help verify)")); return; }
    rnd(unonce, 8);
    char m[160]; int k = snprintf(m, sizeof m, "%s:%d ", h, G.upnp_udp);
    for (int j = 0; j < 8; j++) k += snprintf(m + k, sizeof m - (size_t)k, "%02x", unonce[j]);
    conn_send(best, F_UPROBE, 0, m, (size_t)k);
    uwait = 1; udeadline = now + 5000;
    if (!G.uin_state[0]) snprintf(G.uin_state, sizeof G.uin_state, N_("checking (UPnP mapping %s:%d)"), h, G.upnp_udp);
}

/* ---------- Loopback self-test: Download the join script from this machine via its own external address (GET /sh, the same request a new machine sends when running the join command). ----------
 *   Why: Other machines test whether connections from outside succeed. A new machine may share this machine's LAN, and if the router lacks hairpin support,
 *           it cannot reach this machine's public address (e.g., a home NAS joining via a command that specifies the same home's public address).
 *   A new machine can only be outside this machine's LAN (verified by the connect-back test) or inside it (equivalent to this machine connecting to its own external address from the LAN). Both tests pass = reachable from anywhere.
 *   Record passing address families in the position record (|h=). The join command (app.c join_line) selects only those that pass. This also proves this machine can serve the join script (has cached release artifacts).
 *   Test every 5 minutes by default, retry after 1 minute on failure, and retest immediately when the external address changes. CUSTHUB_HP_S sets the interval, CUSTHUB_HP_ADDR specifies where to dial (testing: simulate a router without hairpin support). */
static struct { int fd, st, six; size_t n; char buf[64], addr[96]; int64_t t0, next[2]; char last[2][96]; } HP = { .fd = -1 };

static void hp_set(int six, int ok, const char *why)
{
    int *f = six ? &G.hp6 : &G.hp4;
    char t[sizeof G.hp_state];
    snprintf(t, sizeof t, "%s%s %s", six ? "IPv6 " : "", ok ? N_("passed") : N_("failed"), why);
    if (ok != *f || strcmp(t, G.hp_state)) logf_("loopback self-test: %s", t);
    snprintf(G.hp_state, sizeof G.hp_state, "%s", t);
    if (ok != *f) { *f = ok; G.mypub_ms = 0; }        /* Resend the position record immediately. */
}

static void hp_done(int ok, const char *why)
{
    if (HP.fd >= 0) p_close(HP.fd);
    HP.fd = -1;
    hp_set(HP.six, ok, why);
    HP.next[HP.six] = HP.t0 + (ok ? env_s("CUSTHUB_HP_S", 300) : env_s("CUSTHUB_HP_RETRY_S", 60));
}

static void hp_tick(int64_t now)
{
    for (int six = 0; six < 2; six++) {                 /* Unreachable address families have no external address to test, so they do not count. */
        const char *a = six ? relay_addr6() : G.r4 ? relay_addr() : "";
        if (!a[0] || !strcmp(a, "-")) { if (six ? G.hp6 : G.hp4) hp_set(six, 0, N_("no longer reachable")); HP.last[six][0] = 0; continue; }
        if (strcmp(a, HP.last[six])) { snprintf(HP.last[six], sizeof HP.last[six], "%s", a); HP.next[six] = 0; if (six ? G.hp6 : G.hp4) hp_set(six, 0, N_("public address changed, testing again")); }
    }
    if (HP.fd >= 0) {
        if (now - HP.t0 > 5000) { hp_done(0, N_("no answer in 5 seconds")); return; }
        pfd_t q = { HP.fd, HP.st == 1 ? P_OUT : P_IN, 0 };
        if (p_poll(&q, 1, 0) <= 0) return;
        if (HP.st == 1) {
            int e = p_dial_result(HP.fd);
            if (e) { char w[160]; snprintf(w, sizeof w, N_("cannot connect to %s (%s; the router probably has no NAT loopback)"), HP.addr, p_strerr(e)); hp_done(0, w); return; }
            char rq[200]; int n = snprintf(rq, sizeof rq, "GET /sh HTTP/1.0\r\nHost: %s\r\n\r\n", HP.last[HP.six]);
            if (p_send(HP.fd, rq, (size_t)n) != n) { hp_done(0, N_("cannot send the request")); return; }
            HP.st = 2; return;
        }
        long r = p_recv(HP.fd, HP.buf + HP.n, sizeof HP.buf - 1 - HP.n);
        if (r == P_AGAIN) return;
        if (r > 0) HP.n += (size_t)r;
        HP.buf[HP.n] = 0;
        if (r > 0 && HP.n < 12) return;
        char w[160];
        if (!strncmp(HP.buf, "HTTP/1.0 200", 12) || !strncmp(HP.buf, "HTTP/1.1 200", 12)) { snprintf(w, sizeof w, N_("%s serves the join script from inside the LAN too"), HP.last[HP.six]); hp_done(1, w); }
        else { char *e = strchr(HP.buf, '\r'); if (e) *e = 0; snprintf(w, sizeof w, N_("%s accepted the connection but gave no join script (%s)"), HP.addr, HP.n ? HP.buf : N_("closed by peer")); hp_done(0, w); }
        return;
    }
    for (int six = 0; six < 2; six++) {
        if (!HP.last[six][0] || now < HP.next[six]) continue;
        const char *t = getenv("CUSTHUB_HP_ADDR"); char h[80], why[120]; int port;
        snprintf(HP.addr, sizeof HP.addr, "%s", t && *t ? t : HP.last[six]);
        HP.six = six; HP.t0 = now; HP.n = 0; HP.st = 1;
        if (hostport(HP.addr, h, sizeof h, &port) || (HP.fd = p_dial(h, port, 1, why, sizeof why)) < 0) {
            HP.fd = -1; char w[200]; snprintf(w, sizeof w, N_("cannot dial %s (%s)"), HP.addr, why); hp_set(six, 0, w);
            HP.next[six] = now + env_s("CUSTHUB_HP_RETRY_S", 60);
        }
        return;
    }
}

void qual_tick(void)
{
    int64_t now = now_ms();
    if (G.relay_off) { snprintf(G.port_state, sizeof G.port_state, N_("relay off is set on this machine (not open to others)")); set_relay(0, N_("relay off is set on this machine")); set_fam(1, 0, N_("relay off is set on this machine")); return; }
    if (G.lfd6 < 0 && G.r6) { G.ok6_since = 0; set_fam(1, 0, N_("not listening on IPv6")); }
    if (G.lfd < 0) { port_state(N_("not listening%s%s"), "", ""); set_relay(0, N_("not listening")); return; }
    if (G.probing && now > G.probe_deadline) {
        G.probing = 0;
        if (G.probe_fam == 6) { G.ok6_since = 0; G.probe6_next = now + env_s("CUSTHUB_MESH_PROBE_RETRY_S", 60); port6_state(N_("closed: no answer to the test")); set_fam(1, 0, N_("no answer to the connect-back test")); }
        else {
            G.ok_since = 0; obs_save(0); G.probe_next = now + env_s("CUSTHUB_MESH_PROBE_RETRY_S", 60);
            port_state(N_("closed: no answer to the test%s%s"), "", "");
            set_relay(0, N_("no answer to the connect-back test"));
            upnp_repair();
        }
    }
    if (G.ok6_since && !G.r6 && (seeded6() || now - G.ok6_since >= env_s("CUSTHUB_MESH_OBS_S", 300)))
    {
        set_fam(1, 1, seeded6() ? N_("reachable last time, no observation period") : N_("observation period passed"));
        char m[200]; snprintf(m, sizeof m, N_("open: %s accepts outside connections, reachable"), G.pub6); port6_state(m);
    }
    if (G.ok_since && !G.me_relay && (seeded() || now - G.ok_since >= env_s("CUSTHUB_MESH_OBS_S", 300))) {
        set_relay(1, seeded() ? N_("reachable last time, no observation period") : N_("observation period passed"));
        obs_save(0);
    }
    if (G.ok_since && !G.me_relay && now - obs_wrote >= 5000) { obs_wrote = now; obs_save(now - G.ok_since); }
    upnp_tick();                                       /* Automatic router port mapping / lease renewal (only performed when due). */
    uprobe_tick(now);
    hp_tick(now);
    if (G.probing) return;
    char pl[80]; int port = 0; char host[64];
    if (now >= G.probe_next) {                         /* IPv4: Request a test over an IPv4 link, preferring reachable nodes. */
        int best = -1;
        for (int i = 0; i < MAXC; i++) {
            conn_t *c = &G.c[i];
            if (c->state != C_UP || c->closing || c->probe_for || c->probe_in || c->guest || c->udp || (c->fam == 6 && !G.announce[0]) || skipped(c->peer)) continue;
            unsigned a = 0, b = 0;                         /* Connections via a LAN address: The peer sees this machine's LAN address, so the test result does not count. */
            if (!G.announce[0] && sscanf(c->addr, "%u.%u", &a, &b) == 2 && (a == 10 || (a == 172 && b >= 16 && b < 32) || (a == 192 && b == 168) || (a == 100 && b >= 64 && b < 128))) continue;
            if (best < 0 || (c->peer_relay && !G.c[best].peer_relay)) best = i;
        }
        if (best < 0) return;
        if (G.announce[0]) snprintf(pl, sizeof pl, "%s", G.announce);
        else if (!hostport(G.lspec, host, sizeof host, &port)) snprintf(pl, sizeof pl, "%d", G.upnp_port ? G.upnp_port : port);
        else return;
        conn_send(best, F_PROBE, 0, pl, strlen(pl));
        G.probing = 1; G.probe_fam = 4; G.probe_conn = best; G.probe_deadline = now + 15000;
        return;
    }
    char v6[64];
    if (G.lfd6 < 0 || now < G.probe6_next || hostport(G.lspec6, host, sizeof host, &port)) return;
    if (!G.announce6[0] && local_ip6(v6, sizeof v6)) { G.probe6_next = now + 60000; if (G.r6) { G.ok6_since = 0; set_fam(1, 0, N_("this machine has no IPv6 any more")); } port6_state(N_("no IPv6 address on this machine")); return; }
    int best = -1, whole = 0;                          /* IPv6: Use an IPv6 link if available (the peer sees this machine's IPv6 address); otherwise, ask a member advertising IPv6 to dial the full address. */
    for (int i = 0; i < MAXC; i++) {
        conn_t *c = &G.c[i];
        if (c->state != C_UP || c->closing || c->probe_for || c->probe_in || c->guest) continue;
        rec_t *r = rec_by_ed(c->peer);
        int w = c->fam == 6 ? 2 : (r && r->addr6[0]) ? 1 : 0;
        if (w && (best < 0 || w > (G.c[best].fam == 6 ? 2 : 1))) best = i;
    }
    if (best < 0) { G.probe6_next = now + 60000; port6_state(N_("no machine can test IPv6 (no other member has IPv6 yet)")); return; }
    (void)whole;                                       /* Always supply the full address: The peer may see a temporary address (subject to change), but the test must use the stable address. */
    if (G.announce6[0]) snprintf(pl, sizeof pl, "%s", G.announce6);
    else snprintf(pl, sizeof pl, "[%s]:%d", v6, port);
    conn_send(best, F_PROBE, 0, pl, strlen(pl));
    G.probing = 1; G.probe_fam = 6; G.probe_conn = best; G.probe_deadline = now + 15000;
}

void qual_probe_ans(int from, const uint8_t *pl, size_t n)
{
    (void)from;
    if (!G.probing || n >= 150) return;
    char t[160]; memcpy(t, pl, n); t[n] = 0;
    int64_t now = now_ms();
    G.probing = 0;
    if (!strncmp(t, "skip ", 5)) {                       /* The peer cannot test (it sees a LAN address for this machine). Do not count this as a failure. Try another peer immediately. */
        if (from >= 0 && from < MAXC) skip_add(G.c[from].peer);
        if (G.probe_fam == 6) G.probe6_next = now; else G.probe_next = now;
        return;
    }
    if (G.probe_fam == 6) {
        char m[200];
        if (!strncmp(t, "ok ", 3) && addr_fam(t + 3) == 6) {
            if (!G.ok6_since) G.ok6_since = now;
            snprintf(G.pub6, sizeof G.pub6, "%s", t + 3);
            if (G.r6) hint_note6(G.id.ed, G.pub6);
            G.probe6_next = now + (G.r6 ? env_s("CUSTHUB_MESH_PROBE_S", 600) : env_s("CUSTHUB_MESH_PROBE_RETRY_S", 60));   /* Test every minute during the observation period. */
            snprintf(m, sizeof m, N_("open: %s accepts outside connections%s"), G.pub6, G.r6 ? N_(", reachable") : seeded6() ? "" : N_(", under observation"));
            port6_state(m);
        } else {
            G.ok6_since = 0;
            G.probe6_next = now + env_s("CUSTHUB_MESH_PROBE_RETRY_S", 60);
            snprintf(m, sizeof m, N_("closed: %s (probably the IPv6 firewall of the router / modem; optional, joining works without it)"), t[0] == 'n' && t[1] == 'o' && t[2] == ' ' ? t + 3 : t);
            port6_state(m);
            set_fam(1, 0, N_("connect-back test failed"));
        }
        return;
    }
    if (!strncmp(t, "ok ", 3)) {
        if (!G.ok_since) {
            int64_t had = G.me_relay ? 0 : obs_saved();  /* Restarted during the observation period: Resume where we left off. */
            G.ok_since = now - had;
            if (had) logf_("observation period continues: %lld s so far", (long long)(had / 1000));
        }
        if (!G.announce[0]) snprintf(G.pub_addr, sizeof G.pub_addr, "%s", t + 3);
        if (G.me_relay) hint_note(G.id.ed, relay_addr());   /* Update the recorded address when it changes. */
        G.probe_next = now + (G.r4 ? env_s("CUSTHUB_MESH_PROBE_S", 600) : env_s("CUSTHUB_MESH_PROBE_RETRY_S", 60));   /* Test every minute during the observation period. */
        port_state(G.upnp_port ? N_("open (UPnP mapping): %s accepts outside connections%s") : N_("open: %s accepts outside connections%s"),
                   relay_addr(), G.me_relay ? N_(", reachable") : seeded() ? "" : N_(", under observation"));
    } else {
        G.ok_since = 0; obs_save(0);
        G.probe_next = now + env_s("CUSTHUB_MESH_PROBE_RETRY_S", 60);
        char hint[200] = "", host[64], ip[48] = ""; int port = 0;
        if (!hostport(G.lspec, host, sizeof host, &port)) {   /* Tell whoever runs the command how to enable it manually (optional). */
            if (upnp_lan_ip()[0]) snprintf(ip, sizeof ip, "%s", upnp_lan_ip()); else if (p_local_ip("8.8.8.8", ip, sizeof ip)) snprintf(ip, sizeof ip, N_("this machine"));
            unsigned a = 0, b = 0; sscanf(ip, "%u.%u", &a, &b);
            int lan = a == 10 || (a == 172 && b >= 16 && b < 32) || (a == 192 && b == 168) || (a == 100 && b >= 64 && b < 128) || ip[0] < '0' || ip[0] > '9';
            if (lan) snprintf(hint, sizeof hint, N_("; to let this machine relay for others, map TCP %d to %s:%d on the router (optional, joining works without it)"), port, ip, port);
            else snprintf(hint, sizeof hint, N_("; this machine has the public address %s, check that its firewall allows TCP %d (optional, joining works without it)"), ip, port);
        }
        port_state(N_("closed: %s%s"), t[0] == 'n' && t[1] == 'o' && t[2] == ' ' ? t + 3 : t, hint);
        set_relay(0, N_("connect-back test failed"));
        upnp_repair();
    }
}

void qual_probe_in(int from, const uint8_t *pl, size_t n)
{
    if (n == 0 || n >= 70) return;
    char t[80], addr[80], host[64]; int port;
    memcpy(t, pl, n); t[n] = 0;
    if (!strcmp(t, "-")) { if (G.c[from].closing == 3) conn_finish(from); return; }   /* The peer does not count as reachable. No test needed. */
    int k = 0;
    for (int i = 0; i < MAXC; i++) if (G.c[i].state != C_FREE && G.c[i].probe_for) k++;
    if (k >= 8) { const char *m = "no " N_("the tester is busy"); conn_send(from, F_PROBEA, 0, m, strlen(m)); return; }
    if (strchr(t, ':')) snprintf(addr, sizeof addr, "%s", t);   /* The peer specified the full address (announce). */
    else {                                                     /* Use the peer's IP as seen by this machine + its listening port. */
        if (hostport(G.c[from].addr, host, sizeof host, &port)) return;
        unsigned a = 0, b = 0;                         /* This machine sees a LAN address for the peer (same LAN / through a tunnel). The test would miss its public entry point, so tell it to try another machine. */
        if (sscanf(host, "%u.%u", &a, &b) == 2 && (a == 10 || (a == 172 && b >= 16 && b < 32) || (a == 192 && b == 168) || (a == 100 && b >= 64 && b < 128))) {
            char m[120]; snprintf(m, sizeof m, "skip " N_("from here your address looks like a LAN address %s"), host);
            conn_send(from, F_PROBEA, 0, m, strlen(m)); return;
        }
        int p = atoi(t);
        if (p <= 0 || p > 65535) return;
        snprintf(addr, sizeof addr, strchr(host, ':') ? "[%s]:%d" : "%s:%d", host, p);
    }
    probe_dial(addr, G.c[from].hs.rs, from, F_PROBEA);
}
