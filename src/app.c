/* Control port (listens on 127.0.0.1 only): applications access the network here
 *   FEAT <name> <feature>\n -> yes\n | no\n (whether the peer advertises this feature in its position record)
 *   CONNECT <name|public key> <port|sh>\n -> OK\n followed by a byte stream to the peer's service (local port / shell); on failure, ERR reason\n
 *   LS\n                          -> Network status as seen by this machine
 *   TRUST\n                       -> Raw current member list
 *   TRUSTPUT <base64>\n           -> Submit a new member list (accept only if the signature is valid and the version is newer, then propagate over links throughout the network)
 *   PENDQ <base64>\n              -> Query signed on the spot with the master key ("custhub-mesh-pending <seconds>\n" + signature), forwarded to connected reachable nodes to aggregate their pending approvals
 * The first line of each connection must be AUTH <token> (randomly generated on each daemon startup and written to <dir>/ctl.token; only local root / administrators / the user can read it)
 * mesh connect is a small client for ssh ProxyCommand: stdin/stdout <-> control port
 * The control port currently skips authentication (the peer's service and pass layers enforce access); add a local token for the production release */
#include "mesh.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>

static void add(buf_t *o, const char *fmt, ...);

void ctl_accept(void)
{
    int fd = p_accept(G.cfd, NULL, 0);
    if (fd < 0) return;
    for (int q = 0; q < MAXQ; q++) if (G.q[q].fd <= 0) {
        memset(&G.q[q], 0, sizeof G.q[q]);
        G.q[q].fd = fd; G.q[q].born = now_ms();
        return;
    }
    p_close(fd);
}

static void put_all(int fd, const void *pv, size_t n)
{
    const char *p = pv;
    p_block(fd);
    while (n) { long w = p_send(fd, p, n); if (w <= 0) break; p += w; n -= (size_t)w; }
}

static void put_str(int fd, const char *s) { put_all(fd, s, strlen(s)); }

static int resolve(const char *s, uint8_t ed[32])
{
    member_t *m = member_find(s);
    if (m) { memcpy(ed, m->ed, 32); return 0; }
    return b64_decode(s, strlen(s), ed, 32) == 32 && member_by_ed(ed) ? 0 : -1;
}

static void ctl_do(int qi)
{
    ctlq_t *q = &G.q[qi];
    long r = p_recv(q->fd, q->line + q->n, sizeof q->line - 1 - q->n);
    if (r == P_AGAIN) return;
    if (r <= 0) { p_close(q->fd); q->fd = 0; return; }
    q->n += (size_t)r; q->line[q->n] = 0;
    char *nl = strchr(q->line, '\n');
    if (!nl) { if (q->n >= sizeof q->line - 1) { p_close(q->fd); q->fd = 0; } return; }
    if (!q->authed) {                                   /* First line: token (constant-time comparison) */
        *nl = 0;
        char *la = strlen(q->line) > 37 && q->line[37] == ' ' ? q->line + 38 : NULL;     /* AUTH <token> [language] */
        if (la) { la[-1] = 0; size_t k = 0; for (; la[k] && k < sizeof q->lang - 1; k++) q->lang[k] = la[k]; q->lang[k] = 0; lang_set(q->lang); }
        int bad = strncmp(q->line, "AUTH ", 5) || strlen(q->line + 5) != 32 || !G.ctl_token[0];
        unsigned diff = 0;
        for (int i = 0; !bad && i < 32; i++) diff |= (unsigned)(q->line[5 + i] ^ G.ctl_token[i]);
        if (bad || diff) { put_str(q->fd, T("ERR bad token\n")); p_close(q->fd); q->fd = 0; return; }
        q->authed = 1;
        size_t rest = q->n - (size_t)(nl + 1 - q->line);
        memmove(q->line, nl + 1, rest); q->n = rest; q->line[q->n] = 0;
        nl = strchr(q->line, '\n');
        if (!nl) return;                                /* Command not yet received */
    }
    *nl = 0;
    int fd = q->fd; q->fd = 0;
    char cmd[16], a[64], b[160];
    int f = sscanf(q->line, "%15s %63s %159s", cmd, a, b);
    if (f >= 1 && !strcmp(cmd, "TRUST")) { put_all(fd, G.trust.text, G.trust.tlen); p_close(fd); return; }
    if (f >= 2 && (!strcmp(cmd, "TRUSTPUT") || !strcmp(cmd, "PENDQ"))) {
        static uint8_t d[MAXTEXT];
        const char *arg = q->line + strlen(cmd) + 1;
        long dn = b64_decode(arg, strlen(arg), d, sizeof d - 1);
        if (dn <= 0) { put_str(fd, T("ERR bad base64\n")); p_close(fd); return; }
        d[dn] = 0;
        if (!strcmp(cmd, "TRUSTPUT")) {
            long old = G.trust.ver;
            int r = mtrust_apply((const char *)d, (size_t)dn, N_("local control port"));
            char m[120];
            snprintf(m, sizeof m, r > 0 ? T("OK member list v%ld -> v%ld, spreading over the links\n") : r == 0 ? T("OK already at v%ld, not older than it (v%ld)\n") : T("ERR bad signature or format (current v%ld)\n%.0ld"),
                     old, G.trust.ver);
            put_str(fd, m); p_close(fd); return;
        }
        if (G.pq_fd > 0) { put_str(fd, T("ERR the previous query is still running\n")); p_close(fd); return; }
        int n = 0;
        uint8_t asked[MAXC][32]; int na = 0;                /* Query each directly connected member once per machine: a check-in may reach any of them */
        for (int i = 0; i < MAXC; i++) {
            if (G.c[i].state != C_UP || G.c[i].closing || !G.c[i].pm || G.c[i].guest) continue;
            int dup = 0; for (int k = 0; k < na; k++) if (!memcmp(asked[k], G.c[i].peer, 32)) dup = 1;
            if (dup) continue;
            memcpy(asked[na++], G.c[i].peer, 32); conn_send(i, F_PENDQ, 0, d, (size_t)dn); n++;
        }
        if (!n) { put_str(fd, T("ERR no connected members\n")); p_close(fd); return; }
        G.pq_fd = fd; G.pq_wait = n; G.pq_deadline = now_ms() + 4000; G.pq_out.len = 0;
        return;
    }
    if (f >= 1 && !strcmp(cmd, "QUIT")) {                /* For custhub remove: exit normally (exit code 0 so the service manager won't restart it as a failure) */
        put_str(fd, T("OK exiting\n")); p_close(fd);
        logf_("got QUIT, exiting");
        exit(0);
    }
    if (f >= 2 && !strcmp(cmd, "PING")) {               /* custhub ping <name> */
        uint8_t ed[32]; buf_t o = { 0 };
        if (resolve(a, ed)) { put_str(fd, "ERR "); put_str(fd, member_miss(a)); put_str(fd, "\n"); p_close(fd); return; }
        if (f >= 3 && !strcmp(b, "json")) ping_json(&o, ed); else ping_text(&o, ed);
        put_all(fd, o.p, o.len); buf_free(&o); p_close(fd); return;
    }
    if (f == 3 && !strcmp(cmd, "FEAT")) {               /* Does the peer advertise a feature? FEAT <name> <feature> -> yes / no (file transfers use this to decide whether to reconnect after a disconnect) */
        uint8_t ed[32];
        if (resolve(a, ed)) { put_str(fd, "ERR "); put_str(fd, member_miss(a)); put_str(fd, "\n"); p_close(fd); return; }
        put_str(fd, has_feat(ed, b) ? "yes\n" : "no\n"); p_close(fd); return;
    }
    if (f >= 2 && !strcmp(cmd, "TARGETS")) {             /* Target expression -> list of names (for custhub exec) */
        char out[2048]; put_str(fd, targets_resolve(q->line + 8, out, sizeof out) ? out : out); put_str(fd, "\n"); p_close(fd); return;
    }
    if (f >= 1 && !strcmp(cmd, "EVENTS")) {              /* EVENTS <after which ID (-1 = ID only)> [json] */
        buf_t o = { 0 }; long since = f >= 2 ? atol(a) : 0;
        if (since < 0) { char l[40]; snprintf(l, sizeof l, "%ld\n", events_last()); put_str(fd, l); p_close(fd); return; }
        events_text(&o, since, f >= 3 && !strcmp(b, "json")); put_all(fd, o.p, o.len); buf_free(&o); p_close(fd); return;
    }
    if (f >= 3 && !strcmp(cmd, "CHECK")) {               /* CHECK <name> <condition> [value] */
        char c3[64] = "", v[64] = "", out[200]; sscanf(q->line, "%*s %*s %63s %63s", c3, v);
        events_check(a, c3, v, out, sizeof out); put_str(fd, out); put_str(fd, "\n"); p_close(fd); return;
    }
    if (f >= 1 && !strcmp(cmd, "LOG")) {                 /* custhub log (this machine): LOG <line count> [keyword (encode spaces as %20)] */
        buf_t o = { 0 }; char key[160] = ""; size_t kl = 0;
        for (const char *c = f >= 3 ? b : ""; *c && kl < sizeof key - 1; c++) { if (c[0] == '%' && c[1] == '2' && (c[2] == '0' || c[2] == '5')) { key[kl++] = c[2] == '0' ? ' ' : '%'; c += 2; } else key[kl++] = *c; }
        key[kl] = 0; log_tail(&o, f >= 2 ? atoi(a) : LOG_DEFAULT_LINES, key); put_all(fd, o.p, o.len); buf_free(&o); p_close(fd); return;
    }
    if (f >= 1 && !strcmp(cmd, "INV")) { buf_t o = { 0 }; inventory_text(&o, f >= 2 && !strcmp(a, "json")); put_all(fd, o.p, o.len); buf_free(&o); p_close(fd); return; }
    if (f >= 1 && !strcmp(cmd, "NETCHECK")) { buf_t o = { 0 }; if (f >= 2 && !strcmp(a, "json")) netcheck_json(&o); else netcheck_text(&o); put_all(fd, o.p, o.len); buf_free(&o); p_close(fd); return; }
    if (f >= 1 && !strcmp(cmd, "LINE")) {               /* One-line join command for a new machine: use the address of a reachable machine running the latest version on the network (read-only HTTP in rel.c) */
        char l[700]; join_line(l, sizeof l); put_str(fd, l); p_close(fd); return;
    }
    if (f >= 1 && !strcmp(cmd, "CODE")) {               /* Join code for this machine (group accounts can't read the key, so ask the daemon) */
        char code[8], l[16]; join_code(G.id.ed, code); snprintf(l, sizeof l, "%s\n", code);
        put_str(fd, l); p_close(fd); return;
    }
    if (f >= 1 && (!strcmp(cmd, "PASSLS") || !strcmp(cmd, "PASSPUT"))) {   /* custhub pass: install / list passes on this machine (only root can write to the pass store, so the daemon handles it) */
        buf_t o = { 0 };
        if (!strcmp(cmd, "PASSPUT")) {
            static uint8_t d[PASSMAX + 1]; char slot[300];
            const char *arg = f >= 2 ? q->line + 8 : "";
            long dn = b64_decode(arg, strlen(arg), d, sizeof d - 1);
            if (dn <= 0) { put_str(fd, T("ERR bad base64\n")); p_close(fd); return; }
            d[dn] = 0;
            if (pass_store((const char *)d, (size_t)dn, slot, sizeof slot)) { add(&o, "ERR %s\n", slot); put_all(fd, o.p, o.len); buf_free(&o); p_close(fd); return; }
            logf_("installed a pass from the local control port (%s)", slot);
            pass_text(&o, (const char *)d, (size_t)dn, 0);
        } else pass_text(&o, NULL, 0, f == 2 && !strcmp(a, "json"));
        put_all(fd, o.p, o.len); buf_free(&o); p_close(fd); return;
    }
    if (f >= 1 && !strcmp(cmd, "DNS")) { buf_t o = { 0 }; dns_text(&o); put_all(fd, o.p, o.len); buf_free(&o); p_close(fd); return; }
    if (f >= 1 && !strcmp(cmd, "DHT")) { buf_t o = { 0 }; dht_text(&o); put_all(fd, o.p, o.len); buf_free(&o); p_close(fd); return; }
    if (f >= 1 && !strcmp(cmd, "EXPOSE")) {             /* Service forwarding, server: EXPOSE [add|del <port | LAN IP:port>] */
        buf_t o = { 0 }; fwd_expose(&o, f >= 3 ? a : NULL, f >= 3 ? b : ""); put_all(fd, o.p, o.len); buf_free(&o); p_close(fd); return;
    }
    if (f >= 1 && !strcmp(cmd, "FWD")) {                /* Service forwarding, guest: FWD [add <local IP:port> <machine> <port | LAN IP:port> | del <local port>] */
        char x[64] = "", y[64] = "", z[96] = ""; sscanf(q->line, "%*s %*s %63s %63s %95s", x, y, z);
        buf_t o = { 0 }; fwd_cmd(&o, f >= 2 ? a : NULL, x, y, z); put_all(fd, o.p, o.len); buf_free(&o); p_close(fd); return;
    }
    if (f >= 1 && !strcmp(cmd, "ALIAS")) {              /* Alias: ALIAS [ls|json|tsv | add|set <human|ai> <machine> <alias>... | del ... | resolve <name>] */
        buf_t o = { 0 }; alias_ctl(&o, f >= 2 ? q->line + 6 : ""); put_all(fd, o.p, o.len); buf_free(&o); p_close(fd); return;
    }
    if (f >= 1 && !strcmp(cmd, "LS")) {
        buf_t o = { 0 }; ls_text(&o, 1);
        put_all(fd, o.p, o.len); buf_free(&o); p_close(fd); return;
    }
    uint8_t ed[32];
    if (f == 3 && !strcmp(cmd, "REVOKE")) {
        uint8_t proof[PASSMAX]; char req[48], why[96]; pass_t p;
        char *data = strrchr(q->line, ' ') + 1;
        long n = b64_decode(data, strlen(data), proof, sizeof proof);
        if (n > 0 && !resolve(a, ed) && grant_id_ok(b) &&
            !pass_parse((char *)proof, (size_t)n, G.master, &p, why, sizeof why) &&
            !strcmp(p.svc, "revoke") && !strcmp(b, p.grant) &&
            !pass_allows(&p, G.id.ed, ed, NULL, wall_ms() / 1000, why, sizeof why)) {
            snprintf(req, sizeof req, "revoke:%s", p.grant);
            if (!memcmp(ed, G.id.ed, 32)) {
                if (!grant_mark_revoked(&p)) { put_str(fd, "OK\nREVOKED "); put_str(fd, p.grant); put_str(fd, "\n"); }
                p_close(fd); return;
            }
            if (!hop_open_proof(fd, ed, req, proof, (size_t)n)) return;
        }
        put_str(fd, T("ERR bad request\n")); p_close(fd); return;
    }
    if (f == 3 && !strcmp(cmd, "CONNECT")) {
        int relayok = !strncmp(b, "relay+", 6);           /* Speed test: local flag for "test even via relay" (custhub bench --via-relay), never sent to the peer */
        if (relayok) memmove(b, b + 6, strlen(b + 6) + 1);
        int port = atoi(b);
        char req[160];
        int scoped = grant_req(b) && strncmp(b, "revoke:", 7);
        if (scoped) snprintf(req, sizeof req, "%s", b);
        else if (!strcmp(b, "sh")) snprintf(req, sizeof req, "sh");
        else if (!strncmp(b, "bench:", 6) || !strcmp(b, "file") || !strncmp(b, "info:", 5) || !strncmp(b, "lanid:", 6)) snprintf(req, sizeof req, "%s", b);
        else snprintf(req, sizeof req, "port:%d", port);
        if (resolve(a, ed)) { put_str(fd, "ERR "); put_str(fd, member_miss(a)); put_str(fd, "\n"); p_close(fd); return; }
        if (!strncmp(b, "bench:", 6) && !relayok && conn_by_peer(ed) < 0) {   /* Testing via a relay measures the relay machine's bandwidth and consumes its uplink capacity (it may be a customer's machine) */
            char m[300];
            snprintf(m, sizeof m, T("ERR no direct link to %s now (only through a relay): the result would be the relay's bandwidth and use its uplink; wait for a direct link with custhub wait %s direct, or add --via-relay to test anyway\n"), a, a);
            put_str(fd, m); p_close(fd); return;
        }
        const char *need = scoped ? "grants" : !strncmp(b, "bench:", 6) ? "bench" : !strcmp(b, "file") ? "file" : !strncmp(b, "info:", 5) ? "info" : !strncmp(b, "lanid:", 6) ? "lanid" : NULL;
        if (!strcmp(b, "sh") && has_feat(ed, "leaf")) need = "sh";
        /* Check the exact local grant on each attempt, even while a peer sleeps.
         * The destination checks it again before doing any work. */
        char proof[PASSMAX], reason[160];
        int len = scoped ? pass_load(ed, req, proof, sizeof proof, reason, sizeof reason) : 0;
        if (scoped && (!len || !peer_online(ed, rec_by_ed(ed)))) {
            put_str(fd, "ERR "); put_str(fd, len ? N_("offline") : reason); put_str(fd, "\n"); p_close(fd); return;
        }
        if (need && !has_feat(ed, need)) {               /* Peer doesn't advertise this feature: explain immediately and skip the attempt */
            rec_t *r = rec_by_ed(ed); char m[200];
            snprintf(m, sizeof m, T("ERR the remote version (%s) does not support %s yet, try again after it upgrades itself\n"), r && r->ver[0] ? r->ver : T("unknown"), need);
            put_str(fd, m); p_close(fd); return;
        }
        if ((!scoped && strcmp(b, "sh") && strcmp(b, "file") && strncmp(b, "bench:", 6) && strncmp(b, "info:", 5) && strncmp(b, "lanid:", 6) && (port <= 0 || port > 65535)) || hop_open_proof(fd, ed, req, proof, (size_t)len)) { put_str(fd, T("ERR bad arguments or too many streams\n")); p_close(fd); }
        return;
    }
    put_str(fd, T("ERR unknown command\n"));
    p_close(fd);
}

void ctl_io(int qi)                                     /* answers are in the language of whoever asks; everything else the daemon says is English */
{
    lang_set(G.q[qi].lang);
    ctl_do(qi);
    lang_set("en");
}

static void add(buf_t *o, const char *fmt, ...)
{
    char t[1200]; va_list ap; va_start(ap, fmt);
    int n = vsnprintf(t, sizeof t, fmt, ap); va_end(ap);
    if (n > 0) buf_add(o, t, (size_t)n < sizeof t ? (size_t)n : sizeof t - 1);
}

/* Universal one-line join command (Windows from Win7 onward: Win+R / cmd / PowerShell, triggers UAC; Mac / Linux: terminal), with the download source on the first line for users
 * Address: an online machine running the latest version (at least 0.3.11, with read-only HTTP), including this machine; first consider only those that passed the loopback self-test (qual.c: reachable from inside and outside the LAN),
 *       falling back to those tested successfully only from outside if none qualify (machines on the same LAN may fail to connect, noted on the first line); otherwise use only the configured repository or return no command */
void join_line(char *out, size_t cap)
{
    const char *best = NULL, *bv = "0.3.11", *who = ""; char self[80] = "";
    int64_t now = now_ms(); int hp = 0;
    member_t *me = member_by_ed(G.id.ed);
    for (int strict = 1; strict >= 0 && !best; strict--)  /* First consider only machines that passed the loopback self-test */
    for (int six = 0; six < 2 && !best; six++) {        /* Prefer IPv4 addresses (new machines likely have only IPv4); use IPv6 only if none are available */
        const char *ma = six ? relay_addr6() : G.r4 ? relay_addr() : "";
        if (strict && !(six ? G.hp6 : G.hp4)) ma = "";
        if (ma[0] && strcmp(ma, "-") && rel_installer() && ver_cmp(CH_VERSION, bv) >= 0) { snprintf(self, sizeof self, "%s", ma); best = self; bv = CH_VERSION; who = me ? me->name : T("this machine"); }
        for (int i = 0; i < G.nr; i++) {
            rec_t *r = &G.r[i];
            const char *a = six ? (r->addr6[0] == '[' ? r->addr6 : "") : (r->relay && addr_fam(r->addr) == 4 ? r->addr : "");
            member_t *m = member_by_ed(r->ed);
            if (!a[0] || !strcmp(a, "-") || now - r->rx_ms > 180000 || !m || has_feat(r->ed, "nojoin")) continue;
            if (strict && !strchr(r->hp, six ? '6' : '4')) continue;
            if (ver_cmp(r->ver, bv) > 0 || (!best && ver_cmp(r->ver, bv) >= 0)) { best = a; bv = r->ver; who = m->name; }
        }
        if (best) hp = strict;
    }
    if (best) {
        snprintf(out, cap, "http://%s(%s, %s)\npowershell -c \"start powershell -verb runas -args '-NoExit -c iex(New-Object Net.WebClient).DownloadString(''http://%s/ps1'')'\"; curl -fsSL http://%s/sh|sh\n",
                 best, who, hp ? T("works from inside and outside the LAN") : T("works from outside only: machines on the same LAN cannot use this command"), best, best);
        return;
    }
    if (!G.github[0]) { snprintf(out, cap, "\n"); return; }
    char ps[300], sh[300];
    rel_url(ps, sizeof ps, G.github, NULL, "custhub3-join.ps1", 1);
    rel_url(sh, sizeof sh, G.github, NULL, "custhub3-join.sh", 0);
    snprintf(out, cap, "-\npowershell -c \"start powershell -verb runas -args 'irm %s|iex;pause'\"; curl -fsSL %s|sh\n", ps, sh);
}

static const char *link_kind(const conn_t *c) { return c->udp ? "UDP" : c->fam == 6 ? "TCP IPv6" : "TCP IPv4"; }

/* ---------- custhub inventory: basic information for all machines from position records (no connections to any machine) ---------- */
static void split_info(const char *mi, char f[4][100])
{
    char b[400]; snprintf(b, sizeof b, "%s", mi);
    for (char *c = b; *c; c++) if (*c == '_') *c = ' ';
    for (int k = 0; k < 4; k++) f[k][0] = 0;
    char *p = b; for (int k = 0; k < 4 && p; k++) { char *bar = k < 3 ? strchr(p, '|') : NULL; if (bar) *bar = 0; snprintf(f[k], 100, "%s", p); p = bar ? bar + 1 : NULL; }
}

static const char *cap_of(int v4, int v6, int punch, int json);
static int my_v4(void);
/* Capabilities column: append the NAT type for machines without public IPv4, e.g. "IPv6(full cone)" "P2P(port-restricted)" */
static const char *cap_nat(int v4, int v6, int punch, int nat)
{
    static char b[48];
    if (v4 || !nat || nat == 1) return cap_of(v4, v6, punch, 0);
    snprintf(b, sizeof b, "%s(%s)", cap_of(v4, v6, punch, 0), nat_short(nat));
    return b;
}
/* v4: 0 = no IPv4 entry, 1 = static public IP, 2 = mapped public IP (mapping kept on full-cone NAT, subject to change) */
const char *cap_name(int v4, int v6, int punch, int json)
{
    if (json) return v4 && v6 ? (v4 == 2 ? "dualstack_mapped" : "dualstack") : v4 ? (v4 == 2 ? "public_mapped" : "public") : v6 ? "ipv6" : punch ? "p2p" : "relay";
    return v4 && v6 ? (v4 == 2 ? T("dual(mapped)") : T("dual-stack")) : v4 ? (v4 == 2 ? T("public(mapped)") : T("public")) : v6 ? "IPv6" : punch ? "P2P" : T("relay");
}
static const char *cap_of(int v4, int v6, int punch, int json) { return cap_name(v4, v6, punch, json); }
static int my_v4(void) { return G.r4 ? 1 : G.r4m ? 2 : 0; }

/* Target expression: comma-separated names or groups; groups use each machine's self-reported platform: @all @online @win @win7 @linux @android @mac (all exclude this machine)
 * On return 0, out = "A-2 A-7"; on failure, return -1 with out = "ERR reason" */
int targets_resolve(const char *expr, char *out, size_t cap)
{
    char e[1024]; snprintf(e, sizeof e, "%s", expr); out[0] = 0; size_t ol = 0; int n = 0;
    uint8_t seen[MAXM][32];
    char *sv = NULL;
    for (char *t = m_tok(e, ",", &sv); t; t = m_tok(NULL, ",", &sv)) {
        while (*t == ' ') t++;
        if (!*t) continue;
        int grp = t[0] == '@', hit = 0;
        member_t *one = grp ? NULL : member_find(t);        /* Name or alias */
        if (!grp && !one) { snprintf(out, cap, "ERR %s", member_miss(t)); return -1; }
        for (int i = 0; i < G.trust.n; i++) {
            member_t *m = &G.trust.m[i];
            if (!grp && m != one) continue;
            if (grp) {
                if (!memcmp(m->ed, G.id.ed, 32)) continue;
                rec_t *r = rec_by_ed(m->ed);
                if (has_feat(m->ed, "leaf") && !has_feat(m->ed, "sh")) continue;
                int online = peer_online(m->ed, r);
                const char *plat = r ? r->info : "";
                if (!strcmp(t, "@all")) ;
                else if (!strcmp(t, "@online")) { if (!online) continue; }
                else if (!strcmp(t, "@win")) { if (strncmp(plat, "win", 3)) continue; }
                else if (!strcmp(t, "@win7")) { if (strncmp(plat, "win7", 4)) continue; }
                else if (!strcmp(t, "@linux")) { if (strncmp(plat, "linux", 5)) continue; }
                else if (!strcmp(t, "@android")) { if (strncmp(plat, "android", 7)) continue; }
                else if (!strcmp(t, "@mac")) { if (strncmp(plat, "mac", 3)) continue; }
                else { snprintf(out, cap, T("ERR unknown group %s (known: @all @online @win @win7 @linux @android @mac)"), t); return -1; }
            }
            hit = 1;
            int dup = 0; for (int k = 0; k < n; k++) if (!memcmp(seen[k], m->ed, 32)) dup = 1;
            if (dup || n >= MAXM) continue;
            memcpy(seen[n++], m->ed, 32);
            ol += (size_t)snprintf(out + ol, cap - ol, "%s%s", ol ? " " : "", m->name);
        }
        if (!hit && !grp) { snprintf(out, cap, T("ERR %s is not a member"), t); return -1; }
    }
    if (!n) { snprintf(out, cap, T("ERR no matching machine")); return -1; }
    return 0;
}

/* Pad with spaces to the display width (Chinese characters take 2 cells), truncating overflow; w = 0 disables padding and truncation */
static void cell(buf_t *o, const char *s, int w)
{
    int used = 0, cw;
    for (int n; *s && (n = cp_next(s, &cw)) && (!w || used + cw <= w); s += n, used += cw) buf_add(o, s, (size_t)n);
    if (w) { buf_add(o, " ", 1); while (used++ < w) buf_add(o, " ", 1); }
}

void inventory_text(buf_t *o, int json)
{
    int64_t now = now_ms(); int first = 1;
    if (json) add(o, "[");
    int wst = label_w(4, T("State"), T("self"), T("online"), T("offline")), wve = label_w(2, T("Version"), "0.0.00"), wca = 22;
    if (!json) { cell(o, T("Name"), 6); cell(o, T("State"), wst); cell(o, T("Host"), 16); cell(o, T("System"), 30); cell(o, T("Version"), wve); cell(o, T("Capability"), wca); cell(o, T("Seen"), 11); cell(o, T("Link from here"), 0); add(o, "\n"); }
    for (int t = 0; t < G.trust.n; t++) {
        member_t *m = &G.trust.m[t];
        int self = !memcmp(m->ed, G.id.ed, 32);
        rec_t *r = self ? NULL : rec_by_ed(m->ed);
        char f[4][100]; split_info(self ? my_info() : r ? r->info : "", f);
        const char *ver = self ? CH_VERSION : r ? r->ver : "";
        int c = self ? -1 : conn_by_peer(m->ed);
        long age = r ? (long)((now - r->rx_ms) / 1000) : -1;
        int online = self || peer_online(m->ed, r);
        int v4 = self ? my_v4() : r && r->relay && addr_fam(r->addr) == 4 ? (r->mapped ? 2 : 1) : 0, v6 = self ? G.r6 : r && r->addr6[0] == '[';
        int punch = self ? (G.punch[0] || G.upunch[0]) : r && (r->punch[0] || r->upunch[0]);
        const char *addr = self ? (G.r4 ? relay_addr() : G.r4m ? G.map_addr : "") : r && r->relay ? r->addr : "";
        char link[160] = "";
        if (c >= 0) snprintf(link, sizeof link, "%s %dms %s", G.c[c].udp ? "UDP" : G.c[c].fam == 6 ? "TCP IPv6" : "TCP IPv4", G.c[c].rtt, G.c[c].addr);
        else if (!self && online) { int k = route(m->ed, NULL, 0); if (k >= 0) snprintf(link, sizeof link, T("via %s"), name_of(G.c[k].peer)); }
        if (json) {
            add(o, "%s{\"name\":", first ? "" : ","); json_str(o, m->name);
            add(o, ",\"self\":%s,\"online\":%s,\"version\":", self ? "true" : "false", online ? "true" : "false"); json_str(o, ver);
            add(o, ",\"platform\":"); json_str(o, f[0]); add(o, ",\"host\":"); json_str(o, f[1][0] ? f[1] : m->host);
            add(o, ",\"os\":"); json_str(o, f[2]); add(o, ",\"model\":"); json_str(o, f[3]);
            add(o, ",\"capability\":\"%s\",\"addr\":", cap_of(v4, v6, punch, 1)); json_str(o, addr);
            add(o, ",\"nat\":\"%s\"", nat_code(self ? G.nat : r ? r->nat : 0));
            add(o, ",\"addr6\":"); json_str(o, self ? (G.r6 ? G.pub6 : "") : r && r->addr6[0] == '[' ? r->addr6 : "");
            add(o, ",\"features\":"); json_str(o, self ? my_feats() : r ? r->feats : "");
            add(o, ",\"aliases\":[");
            { char al[500]; snprintf(al, sizeof al, "%s", alias_of(m->ed, " ")); char *sv = NULL; int k = 0;
              for (char *x = m_tok(al, " ", &sv); x; x = m_tok(NULL, " ", &sv)) { if (k++) add(o, ","); json_str(o, x); } }
            add(o, "]");
            add(o, ",\"last_seen_s\":%ld,\"link\":", self ? 0L : age);
            if (c >= 0) { add(o, "{\"kind\":\"%s\",\"addr\":", G.c[c].udp ? "udp" : G.c[c].fam == 6 ? "tcp6" : "tcp4"); json_str(o, G.c[c].addr); add(o, ",\"rtt_ms\":%d}", G.c[c].rtt); }
            else if (link[0]) { add(o, "{\"kind\":\"relay\",\"via\":"); json_str(o, link + 4); add(o, "}"); }
            else add(o, "null");
            add(o, "}"); first = 0;
        } else {
            char ag[24]; if (self) snprintf(ag, sizeof ag, "-"); else if (age < 0) snprintf(ag, sizeof ag, T("never seen")); else snprintf(ag, sizeof ag, T("%lds ago"), age);
            cell(o, m->name, 6); cell(o, self ? T("self") : online ? T("online") : T("offline"), wst); cell(o, f[1][0] ? f[1] : m->host[0] ? m->host : "-", 16);
            cell(o, f[2][0] ? f[2] : "-", 30); cell(o, ver[0] ? ver : "-", wve); cell(o, online || self ? cap_nat(v4, v6, punch, self ? G.nat : r ? r->nat : 0) : "-", wca); cell(o, ag, 11);
            cell(o, self ? T("self") : link[0] ? link : "-", 0);
            const char *al = alias_of(m->ed, ", "); if (al[0]) add(o, T("  alias %s"), al);
            add(o, "\n");
        }
    }
    if (json) add(o, "]\n");
}

void ping_text(buf_t *o, const uint8_t ed[32])
{
    int n = 0, best = conn_by_peer(ed);
    for (int i = 0; i < MAXC; i++) {
        conn_t *c = &G.c[i];
        if (c->state != C_UP || memcmp(c->peer, ed, 32)) continue;
        char r[32]; if (c->rtt) snprintf(r, sizeof r, "%dms", c->rtt); else snprintf(r, sizeof r, T("measuring"));
        add(o, T("  %s %-9s %-46s latency %s\n"), i == best ? "→" : " ", link_kind(c), c->addr, r); n++;
    }
    if (best >= 0) { add(o, T("Direct: %s %s\n"), link_kind(&G.c[best]), G.c[best].addr); return; }
    int k = route(ed, NULL, 0);
    if (k >= 0) add(o, T("No direct link, relayed by %s (%s to it, latency %dms)\n"), name_of(G.c[k].peer), link_kind(&G.c[k]), G.c[k].rtt);
    else add(o, T("No path: no direct link and no relay available%s\n"), n ? "" : T(" (is it offline?)"));
}

static const char *kind_json(const conn_t *c) { return c->udp ? "udp" : c->fam == 6 ? "tcp6" : "tcp4"; }

/* netcheck --json: English field names, original status descriptions (in Chinese) kept in *_state for users */
static void netcheck_report(buf_t *o, int scoped)
{
    char ips[16][48], tp[200], up[200], v6[64]; int ni = p_local_ipv4s(ips, 16);
    add(o, "{\"name\":"); json_str(o, G.name);
    add(o, ",\"capability\":\"%s\",\"local_addrs\":[", cap_of(my_v4(), G.r6, G.punch[0] || G.upunch[0], 1));
    for (int k = 0; k < ni; k++) { if (k) add(o, ","); json_str(o, ips[k]); }
    add(o, "],\"tcp_in\":{\"ok\":%s", G.r4 ? "true" : "false");
    if (scoped) {
        /* A browser only sees this target. Omit peers and free-form states
         * that can contain other members' names or endpoints. */
        add(o, "},\"udp_in\":{\"ok\":%s},\"ipv6\":{\"ok\":%s},\"nat\":{\"type\":\"%s\"}",
            G.uin_ok ? "true" : "false", G.r6 ? "true" : "false", nat_code(G.nat));
        add(o, ",\"platform\":"); json_str(o, p_plat());
        add(o, ",\"version\":"); json_str(o, CH_VERSION);
        add(o, "}\n"); return;
    }
    add(o, ",\"addr\":"); json_str(o, G.r4 ? relay_addr() : "");
    add(o, ",\"state\":"); json_str(o, G.port_state);
    add(o, "},\"udp_in\":{\"ok\":%s,\"state\":", G.uin_ok ? "true" : "false"); json_str(o, G.uin_state);
    add(o, "},\"hairpin\":{\"v4\":%s,\"v6\":%s,\"state\":", G.hp4 && G.r4 ? "true" : "false", G.hp6 && G.r6 ? "true" : "false"); json_str(o, G.hp_state);
    add(o, "},\"upnp\":{\"tcp_port\":%d,\"udp_port\":%d,\"why\":", G.upnp_port, G.upnp_udp); json_str(o, G.upnp_off ? "off" : G.upnp_why);
    int has6 = !local_ip6(v6, sizeof v6);
    add(o, "},\"ipv6\":{\"addr\":"); json_str(o, has6 ? v6 : "");
    add(o, ",\"ok\":%s,\"state\":", G.r6 ? "true" : "false"); json_str(o, G.port6_state);
    punch_desc(tp, up, sizeof tp);
    add(o, "},\"punch\":{\"tcp\":"); json_str(o, G.punch); add(o, ",\"udp\":"); json_str(o, G.upunch);
    add(o, ",\"tcp_state\":"); json_str(o, tp); add(o, ",\"udp_state\":"); json_str(o, up);
    add(o, "},\"nat\":{\"type\":\"%s\",\"map\":", nat_code(G.nat)); json_str(o, G.nat ? G.nat_map : "");
    add(o, ",\"why\":"); json_str(o, G.nat_why); add(o, ",\"alloc\":"); json_str(o, G.nat_alloc); add(o, ",\"tested_at\":%lld", (long long)(G.nat_at / 1000));
    add(o, "}"); map_json(o);
    add(o, ",\"links\":[");
    int first = 1;
    for (int i = 0; i < MAXC; i++) {
        conn_t *c = &G.c[i];
        if (c->state != C_UP || !c->pm) continue;
        add(o, "%s{\"name\":", first ? "" : ","); json_str(o, c->pm->name);
        add(o, ",\"kind\":\"%s\",\"addr\":", kind_json(c)); json_str(o, c->addr);
        add(o, ",\"rtt_ms\":%d}", c->rtt); first = 0;
    }
    add(o, "]}\n");
}

void netcheck_json(buf_t *o) { netcheck_report(o, 0); }
void netcheck_scoped_json(buf_t *o) { netcheck_report(o, 1); }

void ping_json(buf_t *o, const uint8_t ed[32])
{
    int best = conn_by_peer(ed), first = 1;
    add(o, "{\"links\":[");
    for (int i = 0; i < MAXC; i++) {
        conn_t *c = &G.c[i];
        if (c->state != C_UP || memcmp(c->peer, ed, 32)) continue;
        add(o, "%s{\"kind\":\"%s\",\"addr\":", first ? "" : ",", kind_json(c)); json_str(o, c->addr);
        add(o, ",\"rtt_ms\":%d,\"chosen\":%s}", c->rtt, i == best ? "true" : "false"); first = 0;
    }
    add(o, "],\"route\":");
    if (best >= 0) add(o, "\"direct\"");
    else { int k = route(ed, NULL, 0); if (k >= 0) { add(o, "{\"via\":"); json_str(o, name_of(G.c[k].peer)); add(o, "}"); } else add(o, "null"); }
    add(o, "}\n");
}

void netcheck_text(buf_t *o)
{
    char ips[16][48], tp[200], up[200], v6[64]; int ni = p_local_ipv4s(ips, 16);
    add(o, T("This node %s, capability: %s\n"), G.name, cap_of(my_v4(), G.r6, G.punch[0] || G.upunch[0], 0));
    add(o, T("Local addresses:")); for (int k = 0; k < ni; k++) add(o, " %s", ips[k]); add(o, "%s\n", ni ? "" : T(" (none)"));
    add(o, T("TCP inbound: %s\n"), G.port_state[0] ? Tx(G.port_state) : T("checking"));
    if (G.r4 || G.r6) add(o, T("Loopback self-test: %s\n"), G.hp_state[0] ? Tx(G.hp_state) : T("checking (fetching the join script from our own public address; the join command is offered once it works)"));
    add(o, T("UDP inbound: %s\n"), G.ufd < 0 ? T("UDP is off") : G.uin_state[0] ? Tx(G.uin_state) : G.upnp_port ? T("UPnP did not map UDP") : T("no mapping (relies on punching)"));
    char um[80]; snprintf(um, sizeof um, G.upnp_udp ? T("mapped TCP %d and UDP %d") : T("mapped TCP %d (UDP not mapped)"), G.upnp_port, G.upnp_udp);
    add(o, "UPnP: %s\n", G.upnp_off ? T("off (upnp off in conf)") : G.upnp_port ? um : G.upnp_why[0] ? Tx(G.upnp_why) : T("checking"));
    add(o, "IPv6: %s\n", local_ip6(v6, sizeof v6) ? T("no public IPv6 on this machine") : G.port6_state[0] ? Tx(G.port6_state) : v6);
    punch_desc(tp, up, sizeof tp);
    add(o, T("TCP punch: %s\nUDP punch: %s\n"), tp, up);
    nat_text(o);
    map_text(o);
    dht_text(o);
    add(o, T("Direct links:\n"));
    for (int t = 0; t < G.trust.n; t++) {
        member_t *m = &G.trust.m[t]; char l[400] = ""; size_t ll = 0;
        if (!memcmp(m->ed, G.id.ed, 32)) continue;
        for (int i = 0; i < MAXC; i++) {
            conn_t *c = &G.c[i];
            if (c->state != C_UP || memcmp(c->peer, m->ed, 32)) continue;
            if (c->rtt) ll += (size_t)snprintf(l + ll, sizeof l - ll, " %s %dms", link_kind(c), c->rtt); else ll += (size_t)snprintf(l + ll, sizeof l - ll, " %s", link_kind(c));
        }
        if (ll) add(o, "  %-10s%s\n", m->name, l);
    }
}

void ls_text(buf_t *o, int local)
{
    char id[9]; short_id(G.id.ed, id);
    add(o, T("This node %s(%s...) %s, member list v%ld, version %s%s\n"), G.name, id, G.me_relay ? T("reachable") : T("node"), G.trust.ver, CH_VERSION,
        member_by_ed(G.id.ed) ? "" : T(", not approved yet"));
    add(o, T("Port: %s\n"), G.port_state[0] ? Tx(G.port_state) : T("checking"));
    if (G.port6_state[0]) add(o, "IPv6: %s\n", Tx(G.port6_state));
    add(o, T("Capability: %s\n"), cap_of(my_v4(), G.r6, G.punch[0] || G.upunch[0], 0));   /* This machine's own capabilities (for the UI, consistent with what others derive from its record) */
    if (G.nat) add(o, "NAT: %s\n", nat_code(G.nat));
    if (!G.r4 && G.punch_port) add(o, T("Punch: %s\n"), G.punch[0] ? G.punch : T("no usable punch endpoint (still checking, or symmetric NAT)"));
    if (G.ufd >= 0 && G.uin_state[0]) add(o, T("UDP inbound: %s\n"), Tx(G.uin_state));
    if (G.ufd >= 0 && !G.uin_ok) add(o, T("UDP punch: %s\n"), G.upunch[0] ? G.upunch : T("no usable punch endpoint (still checking, no UDP to reachable nodes, or symmetric NAT)"));
    add(o, T("Attached to:\n"));
    for (int t = 0; t < G.nt; t++) {
        int c = conn_by_peer(G.t[t].ed);
        int c4 = conn_by_peer_fam(G.t[t].ed, 4), c6 = conn_by_peer_fam(G.t[t].ed, 6);
        (void)c;
        const char *a4 = c4 >= 0 ? G.c[c4].addr : G.t[t].addr[0] ? G.t[t].addr : G.t[t].nep ? G.t[t].ep[0] : "";   /* Once connected, show the address actually used */
        if (a4[0]) add(o, "  %-10s %-22s %s\n", G.t[t].name, a4, c4 >= 0 ? T("ok") : Tx(G.t[t].why));
        char v6[64];
        if (G.t[t].addr6[0] && !local_ip6(v6, sizeof v6)) add(o, "  %-10s %-22s %s\n", G.t[t].name, G.t[t].addr6, c6 >= 0 ? T("ok") : Tx(G.t[t].why6));
    }
    add(o, T("Links:\n"));
    for (int i = 0; i < MAXC; i++) if (G.c[i].state == C_UP)
        add(o, "  %-10s %s %s\n", name_of(G.c[i].peer), G.c[i].udp ? "UDP" : G.c[i].hold ? T("mapping") : G.c[i].punch ? T("punched") : G.c[i].initiator ? T("outbound") : T("inbound"), G.c[i].addr);
    add(o, T("Positions:\n"));
    int64_t now = now_ms();
    for (int i = 0; i < G.nr; i++) {
        rec_t *r = &G.r[i];
        add(o, T("  %-10s %s addr=%s via=%s state=%s info=%s ver=%s(%lds ago)%s%s\n"), name_of(r->ed), r->relay ? T("reachable") : T("node"),
            r->addr, r->relays, r->status, r->info[0] ? r->info : "-", r->ver, (long)((now - r->rx_ms) / 1000), r->addr6[0] ? " IPv6=" : "", r->addr6);
        if (r->eps[0]) { o->len--; add(o, T(" eps=%s\n"), r->eps); }
        if (r->punch[0]) { o->len--; add(o, T(" punch=%s\n"), r->punch); }
        if (r->upunch[0]) { o->len--; add(o, T(" udppunch=%s\n"), r->upunch); }
        if (r->nat) { o->len--; add(o, " NAT=%s\n", nat_code(r->nat)); }
        if (r->mapped) { o->len--; add(o, T(" mapped\n")); }
        if (!peer_online(r->ed, r)) { o->len--; add(o, " offline=1\n"); }
        if (has_feat(r->ed, "leaf") && !has_feat(r->ed, "sh")) { o->len--; add(o, " shell=0\n"); }
    }
    int hdr = 0;
    for (int t = 0; local && t < G.trust.n; t++) {
        const char *al = alias_of(G.trust.m[t].ed, ", ");
        if (!al[0]) continue;
        if (!hdr++) add(o, T("Aliases (local only):\n"));
        add(o, "  %-10s %s\n", G.trust.m[t].name, al);
    }
}

/* ---------- Command-line side ---------- */
int ctl_open_raw(const char *dir)
{
    char p[300], t[4096], ctl[64] = "";
    p_init();
    snprintf(p, sizeof p, "%s/conf", dir);
    if (m_read(p, t, sizeof t) < 0) {
        if (!p_group_member()) { char u[100]; p_username(u, sizeof u);
            fprintf(stderr, T("account %s is not in the custhub group and cannot use custhub here.\n  Ask the administrator to run: sudo custhub user add %s (then log in again); or use sudo custhub ... this time\n"), u, u); }
        else fprintf(stderr, T("cannot read %s (not joined yet? run custhub join first)\n"), p);
        return -1;
    }
    char *s = strstr(t, "ctl ");
    if (!s || (s != t && s[-1] != '\n') || sscanf(s + 4, "%63s", ctl) != 1) { fprintf(stderr, T("no ctl in conf\n")); return -1; }
    char host[64]; int port;
    if (hostport(ctl, host, sizeof host, &port)) return -1;
    char tok[64] = "", why[64];
    snprintf(p, sizeof p, "%s/ctl.token", dir);
    if (m_read(p, tok, sizeof tok) < 32) {
        if (!p_group_member()) {
            char u[100]; p_username(u, sizeof u);
            fprintf(stderr, T("account %s is not in the custhub group and cannot use custhub here.\n  Ask the administrator to run: sudo custhub user add %s (then log in again); or use sudo custhub ... this time\n"), u, u);
        } else if (!G.quiet) fprintf(stderr, T("cannot read the control token %s (daemon not running?)\n"), p);
        return -1;
    }
    tok[strcspn(tok, "\r\n")] = 0;
    int fd = p_dial(host, port, 0, why, sizeof why);
    if (fd < 0) { if (!G.quiet) fprintf(stderr, T("cannot reach the local daemon (%s): %s\n"), ctl, Tx(why)); return -1; }
    char l[80]; int n = snprintf(l, sizeof l, "AUTH %s %s\n", tok, lang_get());
    if (p_send(fd, l, (size_t)n) != n) { p_close(fd); return -1; }
    return fd;
}

long ctl_req(const char *dir, const char *line, char *out, size_t cap)   /* Send one message to this machine's node and collect all replies */
{
    int fd = ctl_open_raw(dir);
    if (fd < 0) return -1;
    size_t l = strlen(line);
    if (p_send(fd, line, l) != (long)l || p_send(fd, "\n", 1) != 1) { p_close(fd); return -1; }
    size_t n = 0; long r;
    while (n < cap - 1 && (r = p_recv(fd, out + n, cap - 1 - n)) > 0) n += (size_t)r;
    p_close(fd);
    out[n] = 0;
    return (long)n;
}

int cmd_ctl(const char *dir, const char *line)    /* Send a one-line command and print the reply (for administration scripts) */
{
    int fd = ctl_open_raw(dir);
    if (fd < 0) return 1;
    size_t n = strlen(line);
    if (p_send(fd, line, n) != (long)n || p_send(fd, "\n", 1) != 1) return 1;
    char b[4096]; long r; int err = 0, first = 1;
    while ((r = p_recv(fd, b, sizeof b)) > 0) { if (first && !strncmp(b, "ERR", 3)) err = 1; first = 0; fwrite(b, 1, (size_t)r, stdout); }
    return err;
}

int cmd_ls(const char *dir)
{
    int fd = ctl_open_raw(dir);
    if (fd < 0) return 1;
    if (p_send(fd, "LS\n", 3) != 3) return 1;
    char b[4096]; long r;
    while ((r = p_recv(fd, b, sizeof b)) > 0) fwrite(b, 1, (size_t)r, stdout);
    return 0;
}


/* If given an alias, identify the machine before acting ("Office PC = A-8"); report each alias only once per process */
static void say_alias(const char *dir, const char *target)
{
    static char said[8][64]; static int ns;
    for (int i = 0; i < ns; i++) if (!strcmp(said[i], target)) return;
    if (G.quiet || strlen(target) >= sizeof said[0]) return;
    char l[120], r[100]; snprintf(l, sizeof l, "ALIAS resolve %s", target);
    if (ctl_req(dir, l, r, sizeof r) <= 0 || !strncmp(r, "ERR", 3)) return;
    r[strcspn(r, "\r\n")] = 0;
    if (strcmp(r, target)) fprintf(stderr, "(%s = %s)\n", target, r);
    if (ns < 8) snprintf(said[ns++], sizeof said[0], "%s", target);
}

int ctl_open(const char *dir, const char *target, const char *req)
{
    return ctl_open_detail(dir, target, req, 0, NULL, 0);
}

int ctl_open_detail(const char *dir, const char *target, const char *req, int64_t deadline, char *why, size_t cap)
{
    if (why) snprintf(why, cap, N_("cannot connect"));
    say_alias(dir, target);
    int fd = ctl_open_raw(dir);
    if (fd < 0) return -1;
    char l[256]; int n = snprintf(l, sizeof l, "CONNECT %s %s\n", target, req);
    if (n < 0 || (size_t)n >= sizeof l) { p_close(fd); return -1; }
    if (p_send(fd, l, n) != n) { p_close(fd); return -1; }
    char resp[200]; size_t k = 0;
    while (k < sizeof resp - 1) {
        if (deadline) {
            int64_t left = deadline - now_ms();
            pfd_t p = { fd, P_IN, 0 };
            if (left <= 0 || p_poll(&p, 1, left > INT32_MAX ? INT32_MAX : (int)left) <= 0) {
                if (why) snprintf(why, cap, N_("offline"));
                p_close(fd); return -1;
            }
        }
        long r = p_recv(fd, resp + k, 1);
        if (r <= 0 || resp[k++] == '\n') break;
    }
    resp[k] = 0;
    if (strncmp(resp, "OK\n", 3)) {
        if (why) {
            resp[strcspn(resp, "\r\n")] = 0;
            snprintf(why, cap, "%s", !strncmp(resp, "ERR ", 4) ? resp + 4 : N_("offline"));
        } else fprintf(stderr, "mesh %s: %s", strcmp(req, "sh") ? "connect" : "sh", k ? Tx(resp) : T("no answer from the daemon\n"));
        p_close(fd); return -1;
    }
    return fd;
}

int cmd_info(const char *dir, const char *target, const char *req)   /* Read-only view: print the peer's reply verbatim */
{
    int fd = ctl_open(dir, target, req);
    if (fd < 0) return 1;
    buf_t o = { 0 }; char b[8192]; long r;
    while ((r = p_recv(fd, b, sizeof b)) > 0) buf_add(&o, b, (size_t)r);
    p_close(fd);
    buf_add(&o, "", 1);
    int log = !strncmp(req, "info:log", 8);             /* a report comes in English: translate line by line; log lines stay */
    for (char *l = (char *)o.p; l && *l; ) {
        char *nl = strchr(l, '\n'); if (nl) *nl = 0;
        printf("%s%s", log ? l : Tx(l), nl ? "\n" : "");
        l = nl ? nl + 1 : NULL;
    }
    buf_free(&o);
    return 0;
}

int cmd_connect(const char *dir, const char *target, const char *port)
{
    int fd = ctl_open(dir, target, port);
    if (fd < 0) return 1;
    return p_pump_stdio(fd);
}

/* Pass overview (custhub pass): one = the newly installed pass (show only that one), otherwise show all passes stored on this machine */
void pass_text(buf_t *o, const char *one, size_t olen, int json)
{
    static char t[PASSMAX + 1]; static pass_t P; char why[160], p[1300];
    int64_t now = wall_ms() / 1000; int shown = 0;
    if (json) add(o, "[");
    else if (!one) add(o, T("Passes on this machine %s:\n"), G.name);
    for (int k = one ? -1 : 0; k < (one ? 0 : PASSSLOTS); k++) {
        long n;
        if (k < 0) { n = (long)olen; memcpy(t, one, olen); t[olen] = 0; }
        else {
            if (k) snprintf(p, sizeof p, "%s/pass.%d", G.dir, k); else snprintf(p, sizeof p, "%s/pass", G.dir);
            n = m_read(p, t, sizeof t);
        }
        if (n <= 0 || pass_parse(t, (size_t)n, G.master, &P, why, sizeof why)) continue;
        if (json) {
            /* Metadata only. A local time check never implies consent at the destination. */
            add(o, "%s{\"targets\":[", shown++ ? "," : "");
            if (P.to_all) json_str(o, "*");
            else for (int i = 0; i < P.nto; i++) {
                if (i) add(o, ",");
                json_str(o, name_of(P.to[i]));
            }
            add(o, "],\"service\":"); json_str(o, P.svc);
            add(o, ",\"grant\":"); json_str(o, P.grant);
            add(o, ",\"action\":"); json_str(o, grant_mode(&P));
            add(o, ",\"path\":"); json_str(o, P.dir);
            add(o, ",\"from\":%lld,\"until\":", (long long)P.from);
            if (P.until == PASSNEVER) add(o, "null"); else add(o, "%lld", (long long)P.until);
            add(o, ",\"valid_local\":%s}", pass_allows(&P, G.id.ed, NULL, NULL, now, why, sizeof why) ? "false" : "true");
            continue;
        }
        char tos[400] = ""; size_t tl = 0;
        if (P.to_all) snprintf(tos, sizeof tos, T("all machines"));
        else for (int i = 0; i < P.nto && tl < sizeof tos - 40; i++) tl += (size_t)snprintf(tos + tl, sizeof tos - tl, "%s%s", i ? "," : "", name_of(P.to[i]));
        int64_t left = P.until - now;
        char st[60];
        if (P.from > now + PASSSKEW) snprintf(st, sizeof st, T("not valid yet"));
        else if (P.until == PASSNEVER) snprintf(st, sizeof st, T("permanent"));
        else if (left <= 0) snprintf(st, sizeof st, T("expired"));
        else snprintf(st, sizeof st, T("%d hours %d min left"), (int)(left / 3600), (int)(left % 3600 / 60));
        add(o, T("%saccess to %s, services %s, %s\n"), one ? T("Installed: ") : "  ", tos, P.svc, st);
        if (P.cmd[0]) add(o, T("%s  shell may only run: %s\n"), one ? "" : "  ", P.cmd);
        if (P.dir[0]) add(o, T("%s  files only in: %s\n"), one ? "" : "  ", P.dir);
        if (P.grant[0]) add(o, "  --grant %s (%s)\n", P.grant, grant_mode(&P));
        if (one && P.grant[0]) return;
        if (one) { add(o, T("You can now run: custhub sh %s\n"), P.to_all ? T("<machine>") : name_of(P.to[0])); return; }
        shown++;
    }
    if (json) add(o, "]\n");
    else if (!shown) add(o, T("  (none) Ask the administrator to sign one: custhub key pass --for %s --to <machine>\n"), G.name);
}
