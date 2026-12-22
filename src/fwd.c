/* Service forwarding: the guest opens a port on this machine; custhub routes incoming TCP to a service on another machine (automatically selects direct / punching / IPv6 / relay)
 *   Server: custhub expose <port | LAN_IP:port>  expose a service (saved in conf under allow, effective immediately); expose del ...  revoke; expose  list
 *           LAN_IP:port = the server connects to a device on its LAN for the guest (e.g. a NAS behind a router); IPv4 literals only (no DNS lookup, no blocking the daemon)
 *   Guest:  custhub forward <local_port> <machine> <port | LAN_IP:port> [--udp | --both] [--lan]   persistent (saved in conf under forward, survives restarts)
 *           Ports can be lists / ranges (47998-48000,48010), with equal counts on both sides; one command sets up multiple forwards; sunshine = full streaming suite (TCP 47984,47989,48010 + UDP 47998-48000,48002,48010)
 *           Addresses (dual stack, equal priority): one subnet per machine, IPv4 127.a.b.0/24 + IPv6 fdXX:XXXX:XXXX:XXXX::/64, with .1 / ::1 for the machine itself;
 *             The IPv4 starting subnet is derived from the public key; advance if taken by an earlier member (all clients have the same member list and get the same result); derive the IPv6 subnet directly from the public key
 *             Each machine assigns IDs to its exposed LAN devices (2, 3, ..., saved in conf as lanid lines, never changed or reused after deletion); guests request them when setting up forwarding (request lanid:IP:port)
 *             ID N -> 127.a.b.N and ...::N (write the same digits in both)
 *           By default, forwarding listens on both addresses: the same port can forward to multiple machines / devices simultaneously; use these addresses in IP-only applications such as streaming software; custhub forward ip lists them
 *           (The platform layer adds missing addresses to the loopback interface: IPv6 on Linux / Windows, both on macOS)
 *           Local IP:port = listen only on the specified address (e.g. 127.0.0.1:8080); --lan = listen on all addresses (0.0.0.0 and ::, also usable by other devices on this machine's LAN)
 *           custhub forward del <local_port[list] | IP:port | machine | sunshine>  /  custhub forward  list (listener status, connection count, last result, UDP sessions / packet loss)
 *   Permissions: each connection carries a pass as usual (service port:<port> or port:<LAN_IP:port>, port:* also works; TCP and UDP share a pass for the same port), verified by the peer's service layer
 *   UDP: one session per client source address (one end-to-end stream, dg in hop.c), one datagram = one frame; up to 16 sessions per forward, reclaimed after 60 seconds idle; the peer must advertise udpfwd */
#include "mesh.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAXF 64
#define DGSESS 16                                      /* Maximum client sessions per UDP forward */
#define SUNSHINE_TCP "47984,47989,48010"               /* Ports required for Sunshine / Moonlight streaming */
#define SUNSHINE_UDP "47998-48000,48002,48010"
typedef struct {
    char lspec[64], who[32], req[96];   /* lspec: conf syntax "@:port" (machine address) / "@N:port" (device N) / "0.0.0.0:port" (--lan) / explicit "IP:port" */
    int fd, fd6, n, udp; char h4[20], h6[48], lerr[160], last[120]; int64_t retry, fail_at; long drop;
} fwd_t;
static fwd_t F[MAXF];
static int nf;
static char lan[16][64]; static int nlan;               /* Exposed LAN device "IP:port" */
static struct { char ip[16]; int n; } lid[64]; static int nlid;   /* IDs this machine assigns to LAN devices (never changed or reused after deletion) */

/* ---------- Reading and writing conf ---------- */
void fwd_conf_line(const char *k, const char *v)       /* When disc.c reads conf: allow entries containing a colon / forward lines */
{
    if (!strcmp(k, "allow") && nlan < 16) { snprintf(lan[nlan++], sizeof lan[0], "%s", v); return; }
    if (!strcmp(k, "lanid") && nlid < 64) { if (sscanf(v, "%15s %d", lid[nlid].ip, &lid[nlid].n) == 2 && lid[nlid].n >= 2 && lid[nlid].n <= 254) nlid++; return; }
    if (!strcmp(k, "forward") && nf < MAXF) {
        char a[64], b[32], c[96];
        if (sscanf(v, "%63s %31s %95s", a, b, c) != 3) return;
        memset(&F[nf], 0, sizeof F[nf]); F[nf].fd = F[nf].fd6 = -1;
        snprintf(F[nf].lspec, sizeof F[nf].lspec, "%s", a); snprintf(F[nf].who, sizeof F[nf].who, "%s", b);
        F[nf].udp = !strncmp(c, "udp:", 4);
        snprintf(F[nf].req, sizeof F[nf].req, "%s%s", F[nf].udp ? "" : "port:", c);
        nf++;
    }
}

static int conf_rewrite(void)                            /* Rewrite allow / forward lines from the current state, leaving everything else unchanged */
{
    static char t[8192], o[8192]; char p[300]; size_t ol = 0;
    snprintf(p, sizeof p, "%s/conf", G.dir);
    long n = m_read(p, t, sizeof t - 1);
    if (n < 0) return -1;
    t[n] = 0;
    char *sv = NULL;
    for (char *ln = m_tok(t, "\n", &sv); ln; ln = m_tok(NULL, "\n", &sv)) {
        if (!strncmp(ln, "allow ", 6) || !strncmp(ln, "forward ", 8) || !strncmp(ln, "lanid ", 6)) continue;
        ol += (size_t)snprintf(o + ol, sizeof o - ol, "%s\n", ln);
        if (ol >= sizeof o - 1) return -1;
    }
    if (G.nallow || nlan) {
        ol += (size_t)snprintf(o + ol, sizeof o - ol, "allow");
        for (int k = 0; k < G.nallow; k++) ol += (size_t)snprintf(o + ol, sizeof o - ol, " %d", G.allow[k]);
        for (int k = 0; k < nlan; k++) ol += (size_t)snprintf(o + ol, sizeof o - ol, " %s", lan[k]);
        ol += (size_t)snprintf(o + ol, sizeof o - ol, "\n");
    }
    for (int k = 0; k < nlid; k++) ol += (size_t)snprintf(o + ol, sizeof o - ol, "lanid %s %d\n", lid[k].ip, lid[k].n);
    for (int k = 0; k < nf; k++) ol += (size_t)snprintf(o + ol, sizeof o - ol, "forward %s %s %s\n", F[k].lspec, F[k].who, F[k].udp ? F[k].req : F[k].req + 5);
    if (ol >= sizeof o - 1) return -1;
    return m_write(p, o, ol);
}

/* "80" / "192.168.1.10:80" -> 0 if valid; LAN form accepts only IPv4 literals */
static int svc_spec(const char *s, char *host, size_t hcap, int *port)
{
    char *e; long v = strtol(s, &e, 10);
    if (e != s && !*e) { if (v <= 0 || v > 65535) return -1; host[0] = 0; *port = (int)v; return 0; }
    unsigned a, b, c, d; char tail;
    if (hostport(s, host, hcap, port) || *port <= 0 || *port > 65535) return -1;
    if (sscanf(host, "%u.%u.%u.%u%c", &a, &b, &c, &d, &tail) != 4 || a > 255 || b > 255 || c > 255 || d > 255) return -1;
    return 0;
}

/* Port list "47998-48000,48010" -> individual ports; return the count, -1 on invalid syntax */
static int plist(const char *s, int *out, int max)
{
    int n = 0; char b[160], *sv = NULL;
    snprintf(b, sizeof b, "%s", s);
    for (char *t = m_tok(b, ",", &sv); t; t = m_tok(NULL, ",", &sv)) {
        char *e; long lo = strtol(t, &e, 10), hi = lo;
        if (e == t) return -1;
        if (*e == '-') { char *e2; hi = strtol(e + 1, &e2, 10); if (e2 == e + 1) return -1; e = e2; }
        if (*e || lo <= 0 || hi > 65535 || hi < lo) return -1;
        for (long p = lo; p <= hi; p++) { if (n >= max) return -1; out[n++] = (int)p; }
    }
    return n ? n : -1;
}

/* Server: check whether the "port" / "LAN_IP:port" after udp: is exposed -> destination "IP:port" */
int fwd_udp_target(const char *spec, char *out, size_t cap)
{
    char h[64]; int p, ok = 0;
    if (svc_spec(spec, h, sizeof h, &p)) return -1;
    if (!h[0]) { for (int k = 0; k < G.nallow; k++) ok |= G.allow[k] == p; snprintf(out, cap, "127.0.0.1:%d", p); }
    else { for (int k = 0; k < nlan; k++) ok |= !strcmp(lan[k], spec); snprintf(out, cap, "%s", spec); }
    return ok ? 0 : -1;
}

/* Service layer: check whether "port:IP:port" is exposed; if so, start a nonblocking connection and return the fd */
int fwd_lan_open(const char *spec, char *why, size_t wcap)
{
    char h[64]; int p, ok = 0;
    if (svc_spec(spec, h, sizeof h, &p) || !h[0]) { snprintf(why, wcap, N_("unknown service")); return -1; }
    for (int k = 0; k < nlan; k++) if (!strcmp(lan[k], spec)) ok = 1;
    if (!ok) { snprintf(why, wcap, N_("this LAN device is not exposed")); return -1; }
    int fd = p_dial(h, p, 1, why, wcap);
    if (fd < 0) return -1;
    return fd;
}

/* ---------- Addresses ---------- */
#define NBLK (254 * 256)                                /* IPv4 subnet 127.a.b.0/24: a = 1..254 (avoid 127.0.x.x), b = 0..255 */

static int blk_of(const uint8_t ed[32])                 /* Assign in member list order: derive the starting point from the public key, advance if taken by an earlier member; -1 if absent from the member list */
{
    static uint8_t used[NBLK / 8];
    memset(used, 0, sizeof used);
    for (int i = 0; i < G.trust.n; i++) {
        const uint8_t *e = G.trust.m[i].ed;
        int b = ((int)e[0] << 8 | e[1]) % NBLK;
        while (used[b / 8] & (1 << (b % 8))) b = (b + 1) % NBLK;
        if (!memcmp(e, ed, 32)) return b;
        used[b / 8] |= (uint8_t)(1 << (b % 8));
    }
    return -1;
}

/* Address n of a machine (1 = the machine itself, 2.. = LAN devices it assigned IDs to): v4 = 127.a.b.n, v6 = fd...::n (use the same digits as v4); -1 if absent from the member list */
int fwd_addr(const uint8_t ed[32], int n, char *v4, size_t c4, char *v6, size_t c6)
{
    int b = blk_of(ed);
    if (b < 0 || n < 1 || n > 254) return -1;
    snprintf(v4, c4, "127.%d.%d.%d", 1 + b / 256, b % 256, n);
    snprintf(v6, c6, "fd%02x:%x:%x:%x::%d", ed[0], (unsigned)ed[1] << 8 | ed[2], (unsigned)ed[3] << 8 | ed[4], (unsigned)ed[5] << 8 | ed[6], n);   /* Omit leading zeros within each group (match the system display) */
    return 0;
}

static int lid_get(const char *ip, int make)            /* ID this machine assigned to LAN device ip; make: assign one if missing (save in conf); 0 = missing / no IDs left */
{
    int hi = 1;
    for (int k = 0; k < nlid; k++) { if (!strcmp(lid[k].ip, ip)) return lid[k].n; if (lid[k].n > hi) hi = lid[k].n; }
    if (!make || hi >= 254 || nlid >= 64) return 0;
    snprintf(lid[nlid].ip, sizeof lid[nlid].ip, "%s", ip); lid[nlid].n = hi + 1;
    logf_("LAN device %s gets number %d", ip, hi + 1);
    return lid[nlid++].n;
}

static void lan_ip(const char *spec, char *ip, size_t cap) { const char *c = strrchr(spec, ':'); snprintf(ip, cap, "%.*s", c ? (int)(c - spec) : 0, spec); }

/* Service layer: when a guest requests "lanid:IP:port", return the ID only if exposed (otherwise withhold it) */
int fwd_lanid_text(buf_t *o, const char *spec, char *why, size_t wcap)
{
    int ok = 0; char ip[20], t[40];
    for (int k = 0; k < nlan; k++) ok |= !strcmp(lan[k], spec);
    if (!ok) { snprintf(why, wcap, N_("this LAN device is not exposed")); return -1; }
    lan_ip(spec, ip, sizeof ip);
    int had = nlid, n = lid_get(ip, 1);
    if (!n) { snprintf(why, wcap, N_("no LAN device numbers left on this machine")); return -1; }
    if (nlid != had) conf_rewrite();
    snprintf(t, sizeof t, "lanid %d\n", n); buf_add(o, t, strlen(t));
    return 0;
}

/* ---------- Control port commands ---------- */
static void say(buf_t *o, const char *s) { buf_add(o, s, strlen(s)); }

void fwd_expose(buf_t *o, const char *op, const char *arg)
{
    char m[300], h[64]; int p;
    int pl[64], np = !strcmp(arg, "sunshine") ? plist(SUNSHINE_TCP "," SUNSHINE_UDP, pl, 64) : !strchr(arg, ':') && strpbrk(arg, ",-") ? plist(arg, pl, 64) : 0;
    if (op && np) {                                     /* Port list / range / sunshine: add / revoke each port individually */
        int add = !strcmp(op, "add"), hit = 0;
        if (np < 0) { say(o, T("ERR bad port list (e.g. 47998-48000,48010)\n")); return; }
        for (int i = 0; i < np; i++) {
            int at = -1; for (int k = 0; k < G.nallow; k++) if (G.allow[k] == pl[i]) at = k;
            if (add && at < 0) { if (G.nallow >= 32) { say(o, T("ERR at most 32 ports\n")); return; } G.allow[G.nallow++] = pl[i]; hit++; }
            if (!add && at >= 0) { G.allow[at] = G.allow[--G.nallow]; hit++; }
        }
        if (hit && conf_rewrite()) { say(o, T("ERR cannot write conf\n")); return; }
        if (hit) logf_("%s service: %s", add ? "exposed" : "withdrew", arg);
        if (add) snprintf(m, sizeof m, T("Exposed %s (TCP and UDP); to use it elsewhere: custhub forward %s %s%s\n"), arg, strcmp(arg, "sunshine") ? arg : "sunshine", G.name, strcmp(arg, "sunshine") ? T(" <port> [--udp | --both]") : "");
        else snprintf(m, sizeof m, hit ? T("Withdrew %s\n") : T("ERR it was not exposed\n"), arg);
        say(o, m); return;
    }
    if (op && !strcmp(op, "add")) {
        if (svc_spec(arg, h, sizeof h, &p)) { say(o, T("ERR give a port (8080), a port list (47998-48000,48010), sunshine, or LAN-IP:port (192.168.1.10:80)\n")); return; }
        int dup = 0;
        if (!h[0]) { for (int k = 0; k < G.nallow; k++) if (G.allow[k] == p) dup = 1; if (!dup) { if (G.nallow >= 32) { say(o, T("ERR at most 32 ports\n")); return; } G.allow[G.nallow++] = p; } }
        else { for (int k = 0; k < nlan; k++) if (!strcmp(lan[k], arg)) dup = 1; if (!dup) { if (nlan >= 16) { say(o, T("ERR at most 16 LAN devices\n")); return; } snprintf(lan[nlan++], sizeof lan[0], "%s", arg); } }
        int had = nlid, n = 0; char ip[20], a4[20], a6[48]; if (h[0]) n = lid_get(h, 1);
        if ((!dup || nlid != had) && conf_rewrite()) { say(o, T("ERR cannot write conf\n")); return; }
        if (!dup) logf_("exposed service: %s", arg);
        snprintf(m, sizeof m, T("%s %s (TCP and UDP); to use it elsewhere: custhub forward <local port> %s %s [--udp | --both] (needs a port:%s pass for this machine)\n"), dup ? T("Already exposed") : T("Exposed"), arg, G.name, arg, arg);
        say(o, m);
        if (n && !fwd_addr(G.id.ed, n, a4, sizeof a4, a6, sizeof a6)) {
            lan_ip(arg, ip, sizeof ip);
            snprintf(m, sizeof m, T("LAN device %s is number %d on this machine: forwards to it listen on %s and %s\n"), ip, n, a4, a6); say(o, m);
        }
        return;
    }
    if (op && !strcmp(op, "del")) {
        int hit = 0;
        for (int k = 0; k < G.nallow; k++) if (!svc_spec(arg, h, sizeof h, &p) && !h[0] && G.allow[k] == p) { G.allow[k--] = G.allow[--G.nallow]; hit = 1; }
        for (int k = 0; k < nlan; k++) if (!strcmp(lan[k], arg)) { if (k != --nlan) memcpy(lan[k], lan[nlan], sizeof lan[0]); k--; hit = 1; }
        if (!hit) { say(o, T("ERR it was not exposed\n")); return; }
        if (conf_rewrite()) { say(o, T("ERR cannot write conf\n")); return; }
        logf_("withdrew service: %s", arg);
        snprintf(m, sizeof m, T("Withdrew %s (new connections are refused; existing ones stay up)\n"), arg); say(o, m); return;
    }
    if (!G.nallow && !nlan) { say(o, T("This machine exposes no services. Expose one: custhub expose <port | LAN-IP:port>\n")); return; }
    say(o, T("Services exposed by this machine (others use them with a pass through custhub forward):\n"));
    for (int k = 0; k < G.nallow; k++) { snprintf(m, sizeof m, "  %d\n", G.allow[k]); say(o, m); }
    for (int k = 0; k < nlan; k++) {
        char ip[20], a4[20], a6[48]; lan_ip(lan[k], ip, sizeof ip); int n = lid_get(ip, 0);
        if (n && !fwd_addr(G.id.ed, n, a4, sizeof a4, a6, sizeof a6)) snprintf(m, sizeof m, T("  %s (LAN device %d: %s / %s)\n"), lan[k], n, a4, a6);
        else snprintf(m, sizeof m, T("  %s (LAN device)\n"), lan[k]);
        say(o, m);
    }
}

static void f_hosts(int k)                              /* lspec -> IPv4 / IPv6 listen addresses (h4 / h6, "" for unused addresses); return both empty if the machine is no longer on the member list */
{
    fwd_t *f = &F[k]; char h[64]; int p;
    f->h4[0] = f->h6[0] = 0;
    if (hostport(f->lspec, h, sizeof h, &p)) return;
    if (h[0] == '@') {
        member_t *mm = member_by_name(f->who);
        if (!mm || fwd_addr(mm->ed, h[1] ? atoi(h + 1) : 1, f->h4, sizeof f->h4, f->h6, sizeof f->h6)) f->h4[0] = f->h6[0] = 0;
    } else if (!strcmp(h, "0.0.0.0")) { snprintf(f->h4, sizeof f->h4, "0.0.0.0"); snprintf(f->h6, sizeof f->h6, "::"); }
    else if (strchr(h, ':')) snprintf(f->h6, sizeof f->h6, "%s", h);
    else snprintf(f->h4, sizeof f->h4, "%s", h);
}

static int f_port(int k) { char h[64]; int p; return hostport(F[k].lspec, h, sizeof h, &p) ? -1 : p; }

static void f_show(int k, char *o, size_t cap)          /* "127.a.b.1:port [fd...::1]:port" */
{
    int p = f_port(k);
    if (F[k].h4[0] && F[k].h6[0]) snprintf(o, cap, "%s:%d [%s]:%d", F[k].h4, p, F[k].h6, p);
    else if (F[k].h6[0]) snprintf(o, cap, "[%s]:%d", F[k].h6, p);
    else if (F[k].h4[0]) snprintf(o, cap, "%s:%d", F[k].h4, p);
    else snprintf(o, cap, "%s", F[k].lspec);
}

static void f_close(int k)
{
    if (F[k].fd >= 0) p_close(F[k].fd);
    if (F[k].fd6 >= 0) p_close(F[k].fd6);
    F[k].fd = F[k].fd6 = -1;
}

static void f_listen(int k)                             /* Open missing listeners (one each for IPv4 and IPv6, equal priority); record failures in lerr and retry after half a minute */
{
    fwd_t *f = &F[k]; char lo[100] = "", why[200] = "", e[200] = ""; int p = f_port(k);
    f_hosts(k);
    f->lerr[0] = 0;
    if (!f->h4[0] && !f->h6[0]) { char w[32]; memcpy(w, f->who, sizeof w); snprintf(f->lerr, sizeof f->lerr, N_("%s is no longer a member"), w); f->retry = now_ms() + 30000; return; }
    if (f->h4[0] && f->fd < 0 && !strncmp(f->h4, "127.", 4) && strcmp(f->h4, "127.0.0.1")) snprintf(lo, sizeof lo, "%s", f->h4);
    if (f->h6[0] && f->fd6 < 0 && !strncmp(f->h6, "fd", 2)) { size_t l = strlen(lo); snprintf(lo + l, sizeof lo - l, "%s%s", l ? " " : "", f->h6); }
    if (lo[0]) p_lo_addr(lo, 0, why, sizeof why);       /* Add missing loopback addresses first (if that fails, the listener below cannot open; why holds the reason) */
    if (f->h4[0] && f->fd < 0) f->fd = f->udp ? p_udp_bind_on(f->h4, p) : p_listen(f->h4, p);
    if (f->h6[0] && f->fd6 < 0) f->fd6 = f->udp ? p_udp_bind_on(f->h6, p) : p_listen(f->h6, p);
    if (f->h4[0] && f->fd < 0) snprintf(e, sizeof e, "IPv4 %s:%d", f->h4, p);
    if (f->h6[0] && f->fd6 < 0) { size_t l = strlen(e); snprintf(e + l, sizeof e - l, "%s[%s]:%d", l ? T(", IPv6 ") : "IPv6 ", f->h6, p); }
    if (e[0]) { snprintf(f->lerr, sizeof f->lerr, N_("cannot listen on local %s %s (%s), retrying in 30 seconds"), f->udp ? "UDP" : "TCP", e, why[0] ? why : N_("in use?")); f->retry = now_ms() + 30000; }
    if (!f->last[0]) snprintf(f->last, sizeof f->last, N_("listening, no connections yet"));
}

static void f_detach(int k)                             /* Detach this forward's UDP sessions (immediately reclaimable as idle); TCP streams continue unchanged (fwd is used only to report results) */
{
    for (int si = 0; si < MAXS; si++) if (G.s[si].kind == S_INIT && G.s[si].dg && G.s[si].fwd == k + 1) { G.s[si].fwd = 0; G.s[si].idle = 0; }
}

/* Add a forward (local host:lp, UDP or TCP, peer service svc = port / LAN_IP:port); replace any matching address, port and protocol ("@" addresses must also match the machine) */
static int f_add(const char *host, int lp, member_t *mm, int udp, const char *svc)
{
    char ls[64]; snprintf(ls, sizeof ls, "%s:%d", host, lp);
    int k = 0; for (; k < nf; k++) if (!strcmp(F[k].lspec, ls) && F[k].udp == udp && (ls[0] != '@' || !strcmp(F[k].who, mm->name))) break;
    if (k == nf) { if (nf >= MAXF) return -1; memset(&F[nf], 0, sizeof F[nf]); F[nf].fd = F[nf].fd6 = -1; nf++; }
    else { f_close(k); f_detach(k); }
    snprintf(F[k].lspec, sizeof F[k].lspec, "%s", ls); snprintf(F[k].who, sizeof F[k].who, "%s", mm->name);
    F[k].udp = udp; snprintf(F[k].req, sizeof F[k].req, "%s:%s", udp ? "udp" : "port", svc);
    F[k].n = 0; F[k].drop = 0; F[k].fail_at = 0; F[k].last[0] = 0;
    f_listen(k);
    char sh[120]; f_show(k, sh, sizeof sh);
    logf_("forward: local %s %s -> %s %s", udp ? "UDP" : "TCP", sh, mm->name, svc);
    return k;
}

static int ks[64], nks;                                 /* Forwards added this time (returned to the CLI) */

/* Add one forward per pair of local ports lps and remote ports rps (equal counts; rhost is nonempty for a remote LAN device); return the number added, or write the error to o and return -1 */
static int f_add_list(buf_t *o, const char *host, const char *lps, member_t *mm, int tcp, int udp, const char *rhost, const char *rps)
{
    int l[64], r[64], nl = plist(lps, l, 64), nr = plist(rps, r, 64), n = 0;
    if (nl < 0 || nr < 0) { say(o, T("ERR bad port (use a port, a list or a range, e.g. 47998-48000,48010)\n")); return -1; }
    if (nl != nr) { say(o, T("ERR local and remote port counts must match\n")); return -1; }
    for (int i = 0; i < nl; i++) for (int u = 0; u < 2; u++) {
        if (!(u ? udp : tcp)) continue;
        char sv[96]; if (rhost[0]) snprintf(sv, sizeof sv, "%s:%d", rhost, r[i]); else snprintf(sv, sizeof sv, "%d", r[i]);
        int k = f_add(host, l[i], mm, u, sv);
        if (k < 0) { say(o, T("ERR at most 64 forwards\n")); return -1; }
        int dup = 0; for (int j = 0; j < nks; j++) dup |= ks[j] == k;
        if (!dup && nks < 64) ks[nks++] = k;
        n++;
    }
    return n;
}

/* One line of guest-side FWD ip output: "  name[/LAN_IP]  IPv4  IPv6[  forwarding on this machine]" */
static void ip_line(buf_t *o, member_t *mm, int n, const char *lanip, int used)
{
    char m[300], nm[64], a4[20], a6[48];
    if (fwd_addr(mm->ed, n, a4, sizeof a4, a6, sizeof a6)) return;
    if (n == 1) snprintf(nm, sizeof nm, "%s", mm->name); else snprintf(nm, sizeof nm, "%s/%s", mm->name, lanip[0] ? lanip : "?");
    snprintf(m, sizeof m, "  %-24s %-16s %-28s%s\n", nm, a4, a6, used ? T("  has forwards") : ""); say(o, m);
}

static int f_num(int k)                                 /* Address ID on that machine this forward listens on (1 = machine, 2.. = device); 0 for non-"@" addresses */
{
    return F[k].lspec[0] != '@' ? 0 : F[k].lspec[1] != ':' ? atoi(F[k].lspec + 1) : 1;
}

static void f_lanip(int k, char *ip, size_t cap)        /* IP of the remote LAN device if it hosts the service, otherwise "" */
{
    const char *sv = strchr(F[k].req, ':') + 1, *c = strrchr(sv, ':');
    snprintf(ip, cap, "%.*s", c ? (int)(c - sv) : 0, sv);
}

void fwd_cmd(buf_t *o, const char *op, const char *a, const char *b, const char *c)
{
    char m[500];
    if (op && !strcmp(op, "add")) {                     /* a = local "@[N]:port_list" / "IP:port_list" / "...:sunshine"; b = machine; c = [udp: | both:]port_list / LAN_IP:port_list, or sunshine */
        char host[64], lps[160]; const char *col = strrchr(a, ':');
        if (!col || (size_t)(col - a) >= sizeof host) { say(o, T("ERR bad local port\n")); return; }
        snprintf(host, sizeof host, "%.*s", (int)(col - a), a); snprintf(lps, sizeof lps, "%s", col + 1);
        member_t *mm = member_find(b);
        if (!mm) { snprintf(m, sizeof m, "ERR %s\n", member_miss(b)); say(o, m); return; }
        if (!memcmp(mm->ed, G.id.ed, 32)) { say(o, T("ERR no need to forward to this machine itself\n")); return; }
        if (host[0] == '@') { int nn = host[1] ? atoi(host + 1) : 1; if (nn < 1 || nn > 254) { say(o, T("ERR bad device number\n")); return; } }
        else if (strcmp(host, "0.0.0.0")) {             /* Explicit address: IPv4 or [IPv6] */
            char t[80], hh[64]; int pp; snprintf(t, sizeof t, "%s:1", host);
            if (hostport(t, hh, sizeof hh, &pp) || (!strchr(hh, ':') && (svc_spec(t, hh, sizeof hh, &pp) || !hh[0])) || (strchr(hh, ':') && host[0] != '['))
                { say(o, T("ERR the local address must be IPv4 or [IPv6] (e.g. 127.0.0.1:8080, [::1]:8080)\n")); return; }
        }
        int n, udp = 0, lanp = 0; nks = 0;
        if (!strcmp(lps, "sunshine") || !strcmp(c, "sunshine")) {
            n = f_add_list(o, host, SUNSHINE_TCP, mm, 1, 0, "", SUNSHINE_TCP);
            if (n >= 0) { int n2 = f_add_list(o, host, SUNSHINE_UDP, mm, 0, 1, "", SUNSHINE_UDP); n = n2 < 0 ? -1 : n + n2; }
            udp = 1;
        } else {
            int tcp = 1; const char *sv = c;
            if (!strncmp(sv, "udp:", 4)) { tcp = 0; udp = 1; sv += 4; } else if (!strncmp(sv, "both:", 5)) { udp = 1; sv += 5; }
            char rh[64] = "", rps[160]; const char *rc = strrchr(sv, ':');
            if (rc) {                                   /* LAN_IP:port_list */
                int pp; char t[96]; snprintf(rh, sizeof rh, "%.*s", (int)(rc - sv) < 63 ? (int)(rc - sv) : 63, sv);
                snprintf(t, sizeof t, "%s:1", rh);
                if (svc_spec(t, rh, sizeof rh, &pp) || !rh[0]) { say(o, T("ERR the remote service must be a port or LAN-IP:port\n")); return; }
                lanp = 1;
            }
            snprintf(rps, sizeof rps, "%s", rc ? rc + 1 : sv);
            n = f_add_list(o, host, lps, mm, tcp, udp, rh, rps);
        }
        conf_rewrite();                                 /* Save forwards already added even if an error occurs midway */
        if (n < 0) return;
        for (int i = 0; i < nks; i++) {
            fwd_t *f = &F[ks[i]]; char sh[120]; f_show(ks[i], sh, sizeof sh);
            snprintf(m, sizeof m, T("Forwarding %s %s -> %s %s\n"), f->udp ? "UDP" : "TCP", sh, f->who, f->req + (f->udp ? 4 : 5)); say(o, m);
            if (f->lerr[0]) { snprintf(m, sizeof m, T("  but %s\n"), Tx(f->lerr)); say(o, m); }
        }
        if (host[0] == '@' && nks) {
            fwd_t *f = &F[ks[0]];
            snprintf(m, sizeof m, T("These ports on %s or %s now reach %s%s%s (its fixed addresses, the same on every machine; kept across restarts; remove: custhub forward del %s)\n"),
                     f->h4, f->h6, mm->name, lanp ? T(" LAN device ") : "", lanp ? strchr(f->req, ':') + 1 : "", mm->name);
        } else snprintf(m, sizeof m, T("These ports on %s now reach %s (kept across restarts; list: custhub forward; remove: custhub forward del <local port>)\n"), strcmp(host, "0.0.0.0") ? host : T("any local address"), mm->name);
        say(o, m);
        if (lanp && !has_feat(mm->ed, "lanport")) say(o, T("Note: the remote version does not support LAN device forwarding yet; it will upgrade itself\n"));
        if (udp && !has_feat(mm->ed, "udpfwd")) say(o, T("Note: the remote version does not support UDP forwarding (udpfwd) yet; it will upgrade itself. Until then UDP packets are dropped and the list shows why\n"));
        return;
    }
    if (op && !strcmp(op, "del")) {                     /* a = local port list / IP:port_list / machine name / sunshine; ports alone = those ports on all addresses */
        member_t *dm = member_find(a); char dh[64] = ""; const char *ps = a, *col = strrchr(a, ':');
        if (!dm && col && (size_t)(col - a) < sizeof dh) { snprintf(dh, sizeof dh, "%.*s", (int)(col - a), a[0] == '[' ? a + 1 : a); ps = col + 1; char *e = strchr(dh, ']'); if (e) *e = 0; }
        int pl[64], np = dm ? 0 : plist(!strcmp(ps, "sunshine") ? SUNSHINE_TCP "," SUNSHINE_UDP : ps, pl, 64), hit = 0;
        if (np < 0) { say(o, T("ERR give a local port (or list / range / sunshine), IP:port or a machine name\n")); return; }
        for (int k = 0; k < nf; k++) {
            int in = 0;
            if (dm) in = !strcmp(F[k].who, dm->name);
            else { if (dh[0] && strcmp(F[k].h4, dh) && strcmp(F[k].h6, dh)) continue;
                for (int i = 0; i < np; i++) in |= f_port(k) == pl[i]; }
            if (!in) continue;
            f_close(k);
            f_detach(k);
            for (int si = 0; si < MAXS; si++) if (G.s[si].kind == S_INIT && G.s[si].fwd == nf) G.s[si].fwd = k + 1;   /* Move the last entry to k and update its streams accordingly */
            F[k--] = F[--nf]; hit++;
        }
        if (!hit) { say(o, T("ERR no such forward\n")); return; }
        if (conf_rewrite()) { say(o, T("ERR cannot write conf\n")); return; }
        logf_("forward removed: local port %s", a);
        snprintf(m, sizeof m, T("Removed %d forwards (existing TCP connections stay up)\n"), hit); say(o, m); return;
    }
    if (op && !strcmp(op, "ip")) {                      /* Addresses of each machine (and its device addresses used by forwards on this machine); a = only this machine, b = only its address with ID b */
        int any = 0; member_t *one = a[0] ? member_find(a) : NULL;
        if (a[0] && !one) { snprintf(m, sizeof m, "ERR %s\n", member_miss(a)); say(o, m); return; }
        for (int i = 0; i < G.trust.n; i++) {
            member_t *mm = &G.trust.m[i];
            if (!memcmp(mm->ed, G.id.ed, 32) || (one && one != mm)) continue;
            any = 1;
            if (b[0]) { int nn = atoi(b); if (nn >= 1 && nn <= 254) ip_line(o, mm, nn, "", 0); continue; }
            int used = 0; for (int k = 0; k < nf; k++) used |= !strcmp(F[k].who, mm->name) && f_num(k) == 1;
            ip_line(o, mm, 1, "", used);
            for (int k = 0; k < nf; k++) {              /* Device addresses in use (list each ID only once) */
                int nn = f_num(k), seen = 0; if (nn < 2 || strcmp(F[k].who, mm->name)) continue;
                for (int j = 0; j < k; j++) seen |= !strcmp(F[j].who, mm->name) && f_num(j) == nn;
                char lip[20]; f_lanip(k, lip, sizeof lip);
                if (!seen) ip_line(o, mm, nn, lip, 1);
            }
        }
        if (!any) say(o, a[0] ? T("ERR no such member\n") : T("There are no other members\n"));
        return;
    }
    if (!nf) { say(o, T("No forwards on this machine. Add one: custhub forward <local port> <machine> <port | LAN-IP:port> [--udp | --both] [--lan]; game streaming: custhub forward sunshine <machine>\n")); return; }
    say(o, T("Forwards on this machine:\n"));
    for (int k = 0; k < nf; k++) {
        char ex[80] = "", sh[120], le[180] = ""; f_show(k, sh, sizeof sh);
        if (F[k].udp) snprintf(ex, sizeof ex, T("; %d sessions, %ld packets dropped"), hop_dg_count(k), F[k].drop);
        if (F[k].lerr[0]) snprintf(le, sizeof le, "; %s", Tx(F[k].lerr));
        snprintf(m, sizeof m, T("  %s %-21s -> %s %s  %d connections; %s%s%s\n"), F[k].udp ? "UDP" : "TCP", sh, F[k].who, F[k].req + (F[k].udp ? 4 : 5), F[k].n, Tx(F[k].last), ex, le); say(o, m);
    }
}

/* ---------- Event loop ---------- */
void fwd_poll_add(pfd_t *p, int *np, int *map)          /* Forward k: IPv4 listener 6000+k, IPv6 listener 6000+MAXF+k */
{
    int64_t now = now_ms(); static int64_t chk;
    if (now - chk > 10000) {                            /* Member list changed (subnets may have shifted / machines removed): update "@" addresses accordingly and reopen listeners */
        chk = now;
        for (int k = 0; k < nf; k++) if (F[k].lspec[0] == '@' && (F[k].fd >= 0 || F[k].fd6 >= 0)) {
            char o4[20], o6[48]; memcpy(o4, F[k].h4, sizeof o4); memcpy(o6, F[k].h6, sizeof o6);
            f_hosts(k);
            if (strcmp(o4, F[k].h4) || strcmp(o6, F[k].h6)) { f_close(k); f_detach(k); logf_("forward: the address of %s changed (member list changed), listening again", F[k].who); f_listen(k); }
        }
    }
    for (int k = 0; k < nf; k++) {
        if (((F[k].h4[0] || !F[k].h6[0]) && F[k].fd < 0) || (F[k].h6[0] && F[k].fd6 < 0)) { if (now >= F[k].retry) f_listen(k); }
        if (F[k].fd >= 0) { p[*np].fd = F[k].fd; p[*np].ev = P_IN; map[(*np)++] = 6000 + k; }
        if (F[k].fd6 >= 0) { p[*np].fd = F[k].fd6; p[*np].ev = P_IN; map[(*np)++] = 6000 + MAXF + k; }
    }
}

static void udp_in(int k, int lfd)                      /* Datagram from a local client: find / open a session by source address and send it out */
{
    static uint8_t b[65536]; char from[64];
    for (int i = 0; i < 64; i++) {
        long r = p_udp_recvfrom(lfd, b, sizeof b, from, sizeof from);
        if (r == P_AGAIN) return;
        if (r < 0) continue;
        int si = hop_dg_find(k, from);
        if (si < 0) {
            member_t *mm = member_by_name(F[k].who);
            if (!mm || now_ms() - F[k].fail_at < 5000 || hop_dg_count(k) >= DGSESS) { F[k].drop++; continue; }   /* Recent failure: wait 5 seconds before reopening to avoid reopening on every packet */
            if (rec_by_ed(mm->ed) && !has_feat(mm->ed, "udpfwd")) { fwd_note(k, T("the remote version does not support UDP forwarding (udpfwd), waiting for its upgrade")); F[k].drop++; continue; }
            if ((si = hop_dg_open(mm->ed, F[k].req, k, from)) < 0) { F[k].drop++; continue; }
            F[k].n++;
            if (strncmp(F[k].last, "last attempt failed", 19)) snprintf(F[k].last, sizeof F[k].last, N_("last attempt: connecting"));
        }
        hop_dg_send(si, b, (size_t)r);
    }
}

void fwd_io(int k, short rev)
{
    (void)rev;
    int six = k >= MAXF; if (six) k -= MAXF;
    if (k < 0 || k >= nf) return;
    int lfd = six ? F[k].fd6 : F[k].fd;
    if (lfd < 0) return;
    if (F[k].udp) { udp_in(k, lfd); return; }
    int fd = p_accept(lfd, NULL, 0);
    if (fd < 0) return;
    member_t *mm = member_by_name(F[k].who);
    if (!mm) { char w[32]; memcpy(w, F[k].who, sizeof w); snprintf(F[k].last, sizeof F[k].last, N_("%s is no longer a member"), w); p_close(fd); return; }
    p_nb(fd);
    F[k].n++;
    if (hop_open_fwd(fd, mm->ed, F[k].req, k)) { snprintf(F[k].last, sizeof F[k].last, N_("too many streams, not connected this time")); p_close(fd); return; }
    snprintf(F[k].last, sizeof F[k].last, N_("last attempt: connecting"));
}

void fwd_note(int k, const char *why)
{
    if (k < 0 || k >= nf) return;
    if (why) { snprintf(F[k].last, sizeof F[k].last, N_("last attempt failed: %s"), why); F[k].fail_at = now_ms(); }
    else snprintf(F[k].last, sizeof F[k].last, N_("last attempt: connected"));
}

void fwd_udp_out(int k, const char *peer, const uint8_t *b, size_t n)
{
    char h[64]; int p;
    int fd = k >= 0 && k < nf ? (peer[0] == '[' ? F[k].fd6 : F[k].fd) : -1;   /* Reply to the client on the socket it came in on (IPv4 / IPv6) */
    if (fd < 0 || hostport(peer, h, sizeof h, &p) || p_udp_sendto(fd, h, p, b, n)) { if (k >= 0 && k < nf) F[k].drop++; }
}

void fwd_drop(int k, long n) { if (k >= 0 && k < nf) F[k].drop += n; }
