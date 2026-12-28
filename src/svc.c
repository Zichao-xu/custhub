/* Service layer (design-v3 section 0, items 4 and 11): The receiver passes "who, what to open, and the pass presented" here
 *   Check with the pass module first (deny by default: no pass, no access, even for member list members), then connect to the service on this machine
 *   Services register as peers and know nothing about each other: local ports (request "port:<n>", must also be in conf's allow list), shell (request "sh", sh.c); cp will go here too */
#include "mesh.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* These short identifiers are advertised in the signed position record.
 * Detailed resource rights are only disclosed to the authenticated holder. */
static const struct { const char *request, *feature; int embedded; } services[] = {
    { "sh", "sh", 0 }, { "port:", "lanport", 0 }, { "udp:", "udpfwd", 0 },
    { "lanid:", "lanid", 0 }, { "bench:", "bench", 0 }, { "info:", "info", 0 },
    { "net:", "info.read", 0 }, { "logs:", "", 0 },
    { "pkg:", "", 0 }, { "file", "file", 0 }, { "file:", "grants", 1 },
    { "status:", "device.status", 1 }, { "revoke:", "", 1 }, { "caps:", "", 1 }
};

static int enabled(size_t i)
{
    if (!strcmp(services[i].feature, "device.status")) return mesh_host && mesh_host->status;
    return !mesh_host || services[i].embedded;
}

int service_enabled(const char *req)
{
    if (grant_req(req) && !has_feat(G.id.ed, "grants")) return 0;
    for (size_t i = 0; i < sizeof services / sizeof *services; i++) {
        const char *key = services[i].request;
        if (strchr(key, ':') ? !strncmp(req, key, strlen(key)) : !strcmp(req, key)) return enabled(i);
    }
    return 0;
}

const char *service_features(void)
{
    static char list[sizeof ((rec_t *)0)->feats];
    snprintf(list, sizeof list, "%s", mesh_host ? "leaf" : "who,uprobe,events,natf,mprobe");
    for (size_t i = 0; i < sizeof services / sizeof *services; i++) {
        if (enabled(i) && *services[i].feature) {
            size_t n = strlen(list);
            snprintf(list + n, sizeof list - n, ",%s", services[i].feature);
        }
    }
    size_t n = strlen(list);
    snprintf(list + n, sizeof list - n, ",fresume,file.read,file.write,file.list%s%s",
             mesh_host && mesh_host->photo ? ",photos.read,photos.write" : "",
             mesh_host && mesh_host->resource ? ",compute.hash" : "");
    return list;
}

static int svc_port(int p, char *why, size_t wcap)
{
    int ok = 0;
    for (int k = 0; k < G.nallow; k++) if (G.allow[k] == p) ok = 1;
    if (!ok) { snprintf(why, wcap, N_("port not exposed")); return -1; }
    char w[64];
    int fd = p_dial("127.0.0.1", p, 0, w, sizeof w);
    if (fd < 0) { snprintf(why, wcap, N_("nothing listens on this port")); return -1; }
    p_nb(fd);
    return fd;
}

/* Public packages use the existing member handshake in both directions. */
static int package_request(const char *req) { return req && !strncmp(req, "pkg:", 4); }

int svc_open(const uint8_t rs[32], const char *req, const char *pass, size_t plen, uint8_t who[32], char *why, size_t wcap)
{
    static pass_t P;
    char id[9]; uint8_t x[32];
    memset(who, 0, 32);
    if (!service_enabled(req)) { snprintf(why, wcap, N_("unknown service")); goto deny; }
    if (package_request(req)) {
        member_t *m = member_by_x(rs);
        if (!m) { snprintf(why, wcap, N_("not a member")); goto deny; }
        memcpy(who, m->ed, 32);
        int fd = pkg_accept(req, why, wcap);
        if (fd >= 0) return fd;
        goto deny;
    }
    if (!plen) { snprintf(why, wcap, N_("no pass")); goto deny; }
    if (pass_parse(pass, plen, G.master, &P, why, wcap)) goto deny;
    ed_to_x(P.key, x);
    if (memcmp(x, rs, 32)) { snprintf(why, wcap, N_("pass was issued to another machine")); goto deny; }
    memcpy(who, P.key, 32);
    int g = pass_grant(&P, P.key, G.id.ed, req, wall_ms() / 1000, why, wcap);   /* Access level: full / restricted commands / restricted directory / upload only */
    if (g < 0) goto deny;
    if (P.grant[0]) {
        int fd = grant_open(&P, req, why, wcap);
        if (fd >= 0) return fd;
        goto deny;
    }
    if (!strcmp(req, "sh")) { int fd = sh_accept(g == PG_CMD ? P.cmd : NULL, why, wcap); if (fd >= 0) return fd; goto deny; }
    if (!strncmp(req, "bench:", 6)) { int fd = bench_accept(req, why, wcap); if (fd >= 0) return fd; goto deny; }
    if (!strcmp(req, "file")) { int fd = file_accept(g == PG_DIR || g == PG_DROP ? P.dir : NULL, g == PG_DROP, NULL, why, wcap); if (fd >= 0) return fd; goto deny; }
    if (!strncmp(req, "info:", 5)) { int fd = info_accept(req, why, wcap); if (fd >= 0) return fd; goto deny; }
    if (!strncmp(req, "lanid:", 6)) { int fd = info_accept(req, why, wcap); if (fd >= 0) return fd; goto deny; }   /* LAN device ID: Query using the device's port pass */
    if (!strncmp(req, "udp:", 4)) {                    /* UDP forwarding (fwd.c): Temporary UDP socket, accepts only packets from the target (hop.c sends and receives by dg) */
        char t[48]; int fd;
        if (fwd_udp_target(req + 4, t, sizeof t)) { snprintf(why, wcap, N_("port not exposed")); goto deny; }
        if ((fd = p_udp_bind_on(!strncmp(t, "127.", 4) ? "127.0.0.1" : NULL, 0)) >= 0) return fd;
        snprintf(why, wcap, N_("cannot open a UDP socket")); goto deny;
    }
    if (!strncmp(req, "port:", 5) && strchr(req + 5, ':')) {   /* port:LAN_IP:port: Connect to a device on this machine's LAN on behalf of a guest (fwd.c) */
        int fd = fwd_lan_open(req + 5, why, wcap);
        if (fd >= 0) return fd;
        goto deny;
    }
    if (!strncmp(req, "port:", 5)) {
        char *e; long p = strtol(req + 5, &e, 10);
        if (e != req + 5 && !*e && p > 0 && p <= 65535) {
            int fd = svc_port((int)p, why, wcap);
            if (fd >= 0) return fd;
            goto deny;
        }
    }
    snprintf(why, wcap, N_("unknown service"));
deny:
    {   /* Who to log: The public key in the pass; if the pass is missing or fails verification, look up the peer's handshake public key in the member list (log a short ID for nonmembers) */
        member_t *m = member_by_ed(who);
        if (!m) m = member_by_x(rs);
        if (!m) { uint8_t z[32] = { 0 }; short_id(memcmp(who, z, 32) ? who : rs, id); }
        logf_("access denied: %s asked for %s: %s", m ? m->name : id, req, why);
    }
    return -1;
}

static void pass_slot(int k, char *p, size_t cap)
{
    if (k) snprintf(p, cap, "%s/pass.%d", G.dir, k); else snprintf(p, cap, "%s/pass", G.dir);
}

/* Unlocked means usable: The master key is in ssh-agent, but no pass is valid for this connection (expired / excludes this machine / excludes this service)
 *   -> Sign a pass for this machine on the spot (all machines, all services, PASSAUTO_H hours, 0 = forever), save it, then use it; sign another on the next connection after expiry
 *   Do nothing if the master key is unavailable (locked / no agent); do not cache its absence, so retrying immediately after unlocking works (querying the local agent takes only a few milliseconds) */
static int pass_auto(char *buf, size_t cap)
{
    static char t[PASSMAX];
    char why[160], slot[1300];
    if (!member_by_ed(G.id.ed)) return 0;
    size_t n = pass_sign(G.id.ed, "all", "sh file info port:*", NULL, NULL, NULL, PASSAUTO_H, t, sizeof t, NULL, why, sizeof why);
    if (!n || n > cap) return 0;
    if (pass_store(t, n, slot, sizeof slot)) logf_("cannot store the auto-signed pass: %s", slot);
    else if (PASSAUTO_H > 0) logf_("master key unlocked and no matching pass: signed one for this machine (all machines, all services, %d hours)", PASSAUTO_H);
    else logf_("master key unlocked and no matching pass: signed one for this machine (all machines, all services, permanent)");
    memcpy(buf, t, n);
    return (int)n;
}

int pass_load(const uint8_t *dst, const char *svc, char *buf, size_t cap, char *reason, size_t rcap)
{
    if (package_request(svc)) return 0;  /* No pass to load, issue or store. */
    static char t[PASSMAX + 1]; static pass_t P;
    char p[1300], why[120]; int fk = -1;
    const char *id = svc && grant_req(svc) ? strchr(svc, ':') + 1 : NULL;
    if (reason) snprintf(reason, rcap, N_("no pass"));
    int64_t now = wall_ms() / 1000;
    for (int k = 0; k < PASSSLOTS; k++) {
        pass_slot(k, p, sizeof p);
        long n = m_read(p, t, sizeof t);
        if (n <= 0 || (size_t)n > cap) continue;
        if (pass_parse(t, (size_t)n, G.master, &P, why, sizeof why)) { if (fk < 0) fk = k; continue; }   /* A pass that fails verification may be the only one: Let the peer explain why */
        if (id && strcmp(id, P.grant)) continue;
        if (!svc ? !pass_allows(&P, G.id.ed, dst, NULL, now, why, sizeof why) : pass_grant(&P, G.id.ed, dst, svc, now, why, sizeof why) >= 0) { memcpy(buf, t, (size_t)n); return (int)n; }
        if (reason && id) snprintf(reason, rcap, "%s", why);
        if (fk < 0) fk = k;
    }
    if (id) return 0;   /* Never substitute a broad default pass. */
    if (dst) { int an = pass_auto(buf, cap); if (an) return an; }
    if (fk < 0) return 0;                      /* No suitable pass: Send the first one (the peer will explain the rejection) */
    pass_slot(fk, p, sizeof p);
    long n = m_read(p, buf, cap);
    return n > 0 ? (int)n : 0;
}

static int same_scope(const pass_t *a, const pass_t *b)
{
    if (strcmp(a->grant, b->grant) || memcmp(a->key, b->key, 32) || a->to_all != b->to_all || a->nto != b->nto || strcmp(a->svc, b->svc) || strcmp(a->cmd, b->cmd) || strcmp(a->dir, b->dir)) return 0;
    for (int i = 0; i < a->nto; i++) if (memcmp(a->to[i], b->to[i], 32)) return 0;
    return 1;
}

int pass_store(const char *text, size_t len, char *slot, size_t scap)
{
    static pass_t N, P; static char t[PASSMAX + 1];
    char p[1300], why[120];
    if (pass_parse(text, len, G.master, &N, why, sizeof why)) { snprintf(slot, scap, "%s", why); return -1; }
    if (memcmp(N.key, G.id.ed, 32)) { snprintf(slot, scap, N_("issued to another machine (its key is not this node's)")); return -1; }
    int64_t now = wall_ms() / 1000;
    int pick = -1, empty = -1, dead = -1, soon = -1; int64_t su = 0;
    for (int k = 0; k < PASSSLOTS; k++) {
        pass_slot(k, p, sizeof p);
        long n = m_read(p, t, sizeof t);
        if (n <= 0 || pass_parse(t, (size_t)n, G.master, &P, why, sizeof why)) { if (empty < 0) empty = k; continue; }
        if (same_scope(&N, &P)) { pick = k; break; }
        if (P.until <= now) { if (dead < 0) dead = k; continue; }
        if (soon < 0 || P.until < su) { soon = k; su = P.until; }
    }
    if (pick < 0) pick = empty >= 0 ? empty : dead >= 0 ? dead : soon;
    pass_slot(pick, p, sizeof p);
    if (m_write(p, text, len)) { snprintf(slot, scap, N_("cannot write %s"), p); return -1; }
    snprintf(slot, scap, "%s", p);
    return 0;
}
