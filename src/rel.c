/* Releases (design-v3 section 0, items 15 and 16): Each machine fetches from GitHub itself, preferring the network if available. Run a trial after swapping binaries and roll back if unable to connect to the network.
 *
 * 0.3 series releases (GitHub Release assets; machines running 0.2.x do not see these names):
 *   custhub3.release              Manifest, same format as the member list: body ends with --end--, followed by the master key signature (namespace custhub-rel)
 *     custhub-rel v1
 *     version 0.3.0
 *     signed <seconds>
 *     only <name or node public key> ...        Optional: staged rollout to listed nodes only
 *     file <platform> <byte count> <sha512 hex>
 *     --end--
 *   custhub3-<version>-<platform>[.exe]   Per-platform binaries
 * Sources: members reporting newer versions in position records (reachable nodes first, full packages via the pkg service with resumable downloads) -> direct GitHub -> ghfast -> gh-proxy
 *   The signature + sha512 verify packages and manifests regardless of source. Package downloads (pkg) require no pass and are open only to members on the member list.
 *   Every package is kept KEEP times in the network. Machines running it count; the rest is spread by a formula every machine computes alike (see keepers), so nobody assigns anything.
 *   Only machines with room to spare take part (feature word "keep"): the room for their own next upgrade is never used for others.
 *   The running program is byte for byte the package for its platform: it is served from there, with no second copy.
 * Files in the node directory: rel.release (latest verified manifest on hand)  rel-<asset name> (cached package for others to fetch)  rel-<asset name>.part (download in progress)
 *   Beside the binary: .new (the next version, downloaded right there: on Windows the node directory is closed to ordinary users and a renamed file would stay so) / .old / .bad; in the directory: upgrade.pending ("old version new version start count") and upgrade.bad ("version rollback count") */
#include "mesh.h"
#include "vendor/monocypher.h"
#include "vendor/monocypher-ed25519.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RNS     "custhub-rel"
#define RELMAX  (64 * 1024)
#define BINMAX  (32L * 1024 * 1024)
#define MAXF    24
#define MAXPEER 7                /* Members asked for one asset */
static const char *const mirrors[] = { "", "https://ghfast.top/", "https://gh-proxy.com/" };
enum { WEB_SOURCES = sizeof mirrors / sizeof *mirrors, MAXSRC = MAXPEER + WEB_SOURCES };

int sshsig_verify(const char *armored, const uint8_t *msg, size_t mlen, const char *ns, uint8_t (*keys)[32], int nkeys);

typedef struct { char plat[32]; long size; uint8_t sha[64]; } relf_t;
typedef struct { char ver[16]; long long signed_at; int nf, gray, me; relf_t f[MAXF]; } rel_t;

/* Fetch one asset at a time: try each source in order until a download passes verification. */
typedef struct {
    int active, is_manifest;
    char asset[96], dst[400];               /* dst: final destination (rel-<asset name> or rel.release) */
    relf_t want;                            /* Package: expected size + sha512 */
    int nsrc, si;
    struct { int peer; uint8_t ed[32];                  /* peer: 1 = only what it has itself, 2 = please get it for me */
             char url[300]; } src[MAXSRC];
    int fh;                                 /* Active http download handle, -1 if none */
    int sock, got_ok;                       /* Active in-network stream (local end), -1 if none */
    FILE *part; long have;
    int64_t started, last;                  /* last: when the member last sent something */
} job_t;

static char wanted[96];                                  /* Package another machine asked for that no member has: fetched once, in case this machine reaches GitHub */
static int man_fail;                                     /* Consecutive release manifest fetch failures (log only the first) */

static rel_t R;                             /* Latest verified manifest on hand */
static job_t J = { .fh = -1, .sock = -1 };
static int64_t next_check, trial_ms;
static int in_trial;
static char *const *RARGV;

static int64_t env_s(const char *k, long def)
{
    const char *e = getenv(k);
    long v = e ? atol(e) : 0;
    return (v > 0 ? v : def) * (int64_t)1000;
}

long ver_cmp(const char *a, const char *b)
{
    int x[3] = { 0 }, y[3] = { 0 };
    sscanf(a, "%d.%d.%d", &x[0], &x[1], &x[2]); sscanf(b, "%d.%d.%d", &y[0], &y[1], &y[2]);
    for (int i = 0; i < 3; i++) if (x[i] != y[i]) return x[i] - y[i];
    return 0;
}

void rel_set_args(char *const *argv) { RARGV = argv; }

static void path_in(char *out, size_t cap, const char *name) { snprintf(out, cap, "%s/%s", G.dir, name); }

static void asset_of(const char *ver, const char *plat, char *out, size_t cap)
{
    snprintf(out, cap, "custhub3-%s-%s%s", ver, plat, strncmp(plat, "win", 3) ? "" : ".exe");
}

static int hex64(const char *s, uint8_t o[64])
{
    if (strlen(s) != 128) return -1;
    for (int i = 0; i < 64; i++) { unsigned v; if (sscanf(s + 2 * i, "%2x", &v) != 1) return -1; o[i] = (uint8_t)v; }
    return 0;
}

static int rel_parse(const char *text, size_t len, rel_t *r)
{
    static char b[RELMAX + 1];
    if (len > RELMAX || len < 20) return -1;
    memcpy(b, text, len); b[len] = 0;
    if (strncmp(b, RNS " v1\n", strlen(RNS) + 4)) return -1;
    char *end = strstr(b, "\n--end--\n");
    if (!end) return -1;
    size_t dlen = (size_t)(end - b) + 9;
    uint8_t mk[1][32]; memcpy(mk[0], G.master, 32);
    if (!sshsig_verify(b + dlen, (const uint8_t *)b, dlen, RNS, mk, 1)) return -1;
    b[dlen] = 0;
    memset(r, 0, sizeof *r);
    char me_b64[48]; b64_encode(G.id.ed, 32, me_b64);
    char *sv = NULL;
    for (char *l = m_tok(b, "\n", &sv); l; l = m_tok(NULL, "\n", &sv)) {
        char k[16] = "", a[130] = "", c[40] = "", d[160] = "";
        int n = sscanf(l, "%15s %129s %39s %159s", k, a, c, d);
        if (!strcmp(k, "version") && n >= 2 && strlen(a) < sizeof r->ver) snprintf(r->ver, sizeof r->ver, "%s", a);
        else if (!strcmp(k, "signed") && n >= 2) r->signed_at = atoll(a);
        else if (!strcmp(k, "only")) {
            r->gray = 1;
            char *s2 = NULL;
            for (char *t = m_tok(l + 5, " ", &s2); t; t = m_tok(NULL, " ", &s2))
                if ((G.name[0] && !strcmp(t, G.name)) || !strcmp(t, me_b64)) r->me = 1;
        }
        else if (!strcmp(k, "file") && n == 4 && r->nf < MAXF) {
            relf_t *f = &r->f[r->nf];
            snprintf(f->plat, sizeof f->plat, "%s", a);
            f->size = atol(c);
            if (f->size <= 0 || f->size > BINMAX || hex64(d, f->sha)) return -1;
            r->nf++;
        }
    }
    return r->ver[0] && r->nf ? 0 : -1;
}

static relf_t *my_file(rel_t *r)
{
    for (int i = 0; i < r->nf; i++) if (!strcmp(r->f[i].plat, CH_PLAT)) return &r->f[i];
    return NULL;
}

/* The file's content is exactly this package */
static int file_is(const char *path, const relf_t *f)
{
    if (!f || p_fsize(path) != f->size) return 0;
    FILE *in = fopen(path, "rb");
    if (!in) return 0;
    crypto_sha512_ctx c; crypto_sha512_init(&c);
    static uint8_t b[65536]; size_t k;
    while ((k = fread(b, 1, sizeof b, in)) > 0) crypto_sha512_update(&c, b, k);
    fclose(in);
    uint8_t h[64]; crypto_sha512_final(&c, h);
    return !crypto_verify64(h, f->sha);
}

/* The running program is this package. Hashed once per manifest: the answer changes only when the manifest does (an upgrade restarts the process) */
static int own_is(const relf_t *f)
{
    static uint8_t sha[64]; static int known, same;
    if (!f || strcmp(f->plat, CH_PLAT)) return 0;
    if (!known || memcmp(sha, f->sha, 64)) {
        char cur[400]; known = 1; memcpy(sha, f->sha, 64);
        same = !p_self_path(cur, sizeof cur) && file_is(cur, f);
    }
    return same;
}

static relf_t *file_of(const char *asset)
{
    char a[96];
    for (int i = 0; i < R.nf; i++) { asset_of(R.ver, R.f[i].plat, a, sizeof a); if (!strcmp(a, asset)) return &R.f[i]; }
    return NULL;
}

/* Open a package on hand: the cached file, or the running program (not during a trial: it may be rolled back at any moment) */
static FILE *open_pkg(const char *asset)
{
    char n[140], p[400];
    snprintf(n, sizeof n, "rel-%s", asset); path_in(p, sizeof p, n);
    FILE *f = fopen(p, "rb");
    if (f || in_trial || !own_is(file_of(asset)) || p_self_path(p, sizeof p)) return f;
    return fopen(p, "rb");
}

static int bad_count(const char *ver)
{
    char p[400], t[2048]; path_in(p, sizeof p, "upgrade.bad");
    if (m_read(p, t, sizeof t) <= 0) return 0;
    char v[32]; int n = 0, off = 0, k;
    while (sscanf(t + off, "%31s %d%n", v, &n, &k) == 2) { if (!strcmp(v, ver)) return n; off += k; }
    return 0;
}

static void bad_add(const char *ver)
{
    char p[400], o[2048]; int n = bad_count(ver) + 1;
    path_in(p, sizeof p, "upgrade.bad");
    snprintf(o, sizeof o, "%s %d\n", ver, n);
    m_write(p, o, strlen(o));
}

/* ---------- Sources ---------- */
static int peer_list(uint8_t (*out)[32], int max, const char *need_ver)
{
    int n = 0;
    for (int pass = 0; pass < 2; pass++)                 /* Reachable nodes first, then regular members */
        for (int i = 0; i < G.nr && n < max; i++) {
            rec_t *r = &G.r[i];
            if (has_feat(r->ed, "leaf") || ver_cmp(r->ver, need_ver) < 0 || !member_by_ed(r->ed) || !memcmp(r->ed, G.id.ed, 32) || (pass == 0) != (ed_relay(r->ed) != 0)) continue;
            memcpy(out[n++], r->ed, 32);
        }
    return n;
}

/* ---------- Who keeps which package ---------- */
#define STALL_MS 10000           /* A member sending nothing for this long: ask the next one */
#define KEEP     3               /* Copies of every package in the network, running programs included */
#define SETTLE_S 120             /* Look around this long before keeping anything for others: while a release spreads, the other machines are just restarting and few have announced themselves yet */
#define GONE_S   600             /* A machine silent for this long no longer counts: the next in line takes over */

static int64_t keep_since;
static int keeping;                                      /* This machine has room to keep packages for others (advertised as "keep") */
int rel_keeps(void) { return keeping; }
static int installer;
int rel_installer(void) { return installer; }

static int counts(const rec_t *r) { return !has_feat(r->ed, "leaf") && member_by_ed(r->ed) && memcmp(r->ed, G.id.ed, 32) && (conn_by_peer(r->ed) >= 0 || now_ms() - r->rx_ms < env_s("CUSTHUB_REL_GONE_S", GONE_S)); }

static int runs(const rec_t *r, const relf_t *f)         /* Does it run exactly this package? (Android reports android-*, but runs linux-*) */
{
    const char *p = r->info; size_t n = strlen(f->plat);
    if (ver_cmp(r->ver, R.ver)) return 0;
    if (!strncmp(p, "android-", 8) && !strncmp(f->plat, "linux-", 6)) { p += 8; n -= 6; return !strncmp(p, f->plat + 6, n) && (!p[n] || p[n] == '|'); }
    return !strncmp(p, f->plat, n) && (!p[n] || p[n] == '|');
}

static void rank_of(const uint8_t ed[32], const relf_t *f, uint8_t out[16])
{
    uint8_t t[96]; memcpy(t, ed, 32); memcpy(t + 32, f->sha, 64);
    crypto_blake2b(out, 16, t, sizeof t);
}

/* Machines that should keep this package besides those running it: the lowest hashes of public key + sha512 among all that are around and have room. Everyone gets the same answer from the same records. Lists others only; *mine = this machine's place (0 = first), -1 if not in line */
static int keepers(const relf_t *f, uint8_t (*out)[32], int max, int *mine)
{
    uint8_t me[16], h[16], best[KEEP][16]; int n = 0; *mine = keeping ? 0 : -1;
    if (max > KEEP) max = KEEP;
    rank_of(G.id.ed, f, me);
    for (int i = 0; i < G.nr; i++) {
        rec_t *r = &G.r[i];
        if (!counts(r) || !has_feat(r->ed, "keep") || runs(r, f)) continue;
        rank_of(r->ed, f, h);
        if (keeping && memcmp(h, me, 16) < 0) ++*mine;
        int k = n; while (k > 0 && memcmp(h, best[k - 1], 16) < 0) k--;
        if (k >= max) continue;
        if (n < max) n++;
        for (int m = n - 1; m > k; m--) { memcpy(best[m], best[m - 1], 16); memcpy(out[m], out[m - 1], 32); }
        memcpy(best[k], h, 16); memcpy(out[k], r->ed, 32);
    }
    return n;
}

static int should_keep(const relf_t *f)
{
    uint8_t ed[KEEP][32]; int mine, seeds = 0;
    for (int i = 0; i < G.nr; i++) seeds += counts(&G.r[i]) && runs(&G.r[i], f);
    keepers(f, ed, KEEP, &mine);
    return mine >= 0 && mine < KEEP - seeds && now_ms() - keep_since >= env_s("CUSTHUB_REL_SETTLE_S", SETTLE_S);
}

static int add_ed(uint8_t (*out)[32], int n, int max, const uint8_t ed[32])
{
    for (int i = 0; i < n; i++) if (!memcmp(out[i], ed, 32)) return n;
    if (n < max) memcpy(out[n++], ed, 32);
    return n;
}

/* Whom to ask for a package: machines running it (reachable ones first), then those that should keep it, then anyone else on this version (up to 44 every machine keeps everything) */
static int pkg_list(const relf_t *f, uint8_t (*out)[32])
{
    uint8_t ed[MAXPEER][32]; int n = 0, mine, k;
    for (int pass = 0; pass < 2; pass++)
        for (int i = 0; i < G.nr; i++)
            if (counts(&G.r[i]) && runs(&G.r[i], f) && (pass == 0) == (ed_relay(G.r[i].ed) != 0)) n = add_ed(out, n, MAXPEER - KEEP, G.r[i].ed);
    k = keepers(f, ed, KEEP, &mine);
    for (int i = 0; i < k; i++) n = add_ed(out, n, MAXPEER, ed[i]);
    k = peer_list(ed, MAXPEER, R.ver);
    for (int i = 0; i < k; i++) n = add_ed(out, n, MAXPEER, ed[i]);
    return n;
}

static void add_peer_sources(job_t *j, const relf_t *f, const char *need_ver)
{
    uint8_t ed[MAXPEER][32]; int n = f ? pkg_list(f, ed) : peer_list(ed, MAXPEER, need_ver);
    for (int i = 0; i < n; i++) { j->src[j->nsrc].peer = 1; memcpy(j->src[j->nsrc].ed, ed[i], 32); j->nsrc++; }
}

/* An explicit join repository is independent of this node's update
 * settings. Return the number of sources so callers can rotate or stop. */
int rel_url(char *out, size_t cap, const char *repo, const char *ver, const char *asset, unsigned k)
{
    if (!repo) {
        const char *base = getenv("CUSTHUB_REL_URL");
        if (!base && G.relbase[0]) base = G.relbase;
        if (base) { snprintf(out, cap, "%s%s", base, asset); return 1; }
        repo = G.github;
    }
    if (!*repo) return 0;
    const char *pre = mirrors[k % WEB_SOURCES];
    if (ver) snprintf(out, cap, "%shttps://github.com/%s/releases/download/v%s/%s", pre, repo, ver, asset);
    else snprintf(out, cap, "%shttps://github.com/%s/releases/latest/download/%s", pre, repo, asset);
    return WEB_SOURCES;
}

static void add_web_sources(job_t *j, const char *ver)
{
    for (int k = 0; j->nsrc < MAXSRC; k++) {
        int n = rel_url(j->src[j->nsrc].url, sizeof j->src[0].url, NULL, j->is_manifest ? NULL : ver, j->asset, k);
        if (!n) break;
        j->src[j->nsrc++].peer = 0;
        if (k + 1 == n) break;
    }
}

static void job_stop_src(void)
{
    if (J.fh >= 0) { p_fetch_kill(J.fh); J.fh = -1; }
    if (J.sock >= 0) { p_close(J.sock); J.sock = -1; }
    if (J.part) { fclose(J.part); J.part = NULL; }
}

static void job_try(void);

static void job_begin(int is_manifest, const char *asset, const char *dst, const relf_t *want, const char *ver)
{
    job_stop_src();
    memset(&J, 0, sizeof J); J.fh = J.sock = -1;
    J.active = 1; J.is_manifest = is_manifest; J.started = now_ms();
    snprintf(J.asset, sizeof J.asset, "%s", asset);
    snprintf(J.dst, sizeof J.dst, "%s", dst);
    if (want) J.want = *want;
    add_peer_sources(&J, want, ver);
    int np = J.nsrc;
    add_web_sources(&J, ver);
    /* No member has it and GitHub is out of reach: ask one member, another one each time, to get it (see wanted) */
    static unsigned turn;
    if (want && np && strcmp(asset, wanted) && J.nsrc < MAXSRC) { J.src[J.nsrc] = J.src[turn++ % (unsigned)np]; J.src[J.nsrc++].peer = 2; }
    job_try();
}

static void job_done(int ok);

static void job_try(void)
{
    char part[420];
    snprintf(part, sizeof part, "%s.part", J.dst);
    while (J.si < J.nsrc) {
        if (J.src[J.si].peer) {
            int fd[2];
            FILE *f = fopen(part, "ab");               /* In-network fetch: resume from the existing data (resumable download) */
            if (!f) { J.si++; continue; }
            fseek(f, 0, SEEK_END); J.have = ftell(f);
            if (J.is_manifest) { fclose(f); remove(part); f = fopen(part, "wb"); J.have = 0; if (!f) { J.si++; continue; } }
            if (p_pair(fd)) { fclose(f); J.si++; continue; }
            char req[160]; snprintf(req, sizeof req, "pkg:%s:%ld%s", J.asset, J.have, J.src[J.si].peer == 1 ? "d" : "");   /* d: only if you have it yourself (older versions ignore the letter) */
            if (hop_open_local(fd[0], J.src[J.si].ed, req)) { p_close(fd[0]); p_close(fd[1]); fclose(f); J.si++; continue; }
            J.part = f; J.sock = fd[1]; J.got_ok = 0; J.last = now_ms();
            if (!J.is_manifest) logf_("fetch %s: asking %s (from byte %ld)", J.asset, name_of(J.src[J.si].ed), J.have);   /* Poll the manifest every 30 seconds without logging */
            return;
        }
        remove(part);
        J.fh = p_fetch_start(J.src[J.si].url, part);
        if (J.fh >= 0) { if (!J.is_manifest) logf_("fetch %s: %s", J.asset, J.src[J.si].url); return; }
        J.si++;
    }
    if (!J.is_manifest || !man_fail++) logf_("fetch %s: every source failed%s", J.asset, J.is_manifest ? " (further failures not logged until it works again)" : "");
    job_done(0);
}

static int job_verify(const char *part)
{
    static char t[RELMAX + 1];
    if (J.is_manifest) {
        long n = m_read(part, t, sizeof t);
        rel_t r;
        if (n <= 0 || rel_parse(t, (size_t)n, &r)) return -1;
        /* Accept only newer manifests: a higher version or a reissue of the same version (e.g., a corrected sha512). Otherwise try the next source. */
        if (R.ver[0] && (ver_cmp(r.ver, R.ver) < 0 || (!ver_cmp(r.ver, R.ver) && r.signed_at <= R.signed_at))) return -2;   /* No newer than the local copy: normal (no new version), not a verification failure */
        return 0;
    }
    return file_is(part, &J.want) ? 0 : -1;
}

static void src_finished(int ok)                        /* Current source finished: ok = all data received */
{
    char part[420]; snprintf(part, sizeof part, "%s.part", J.dst);
    job_stop_src();
    int v = ok ? job_verify(part) : -1;
    if (ok && !v && !p_replace(part, J.dst)) { job_done(1); return; }
    if (ok && v != -2) logf_("fetch %s: checksum mismatch, trying another source", J.asset);   /* Manifest simply no newer than this machine's copy: skip logging (polling every 30 seconds would flood the log) */
    if (ok) remove(part);
    J.si++;
    job_try();
}

/* ---------- Local end of in-network fetches ---------- */
void rel_poll_add(pfd_t *p, int *np, int *map)
{
    if (J.sock >= 0) { p[*np].fd = J.sock; p[*np].ev = P_IN; map[(*np)++] = 4000; }
}

void rel_io(int code, short rev)
{
    (void)code;
    if (J.sock < 0 || !(rev & (P_IN | P_HUP))) return;
    static uint8_t b[65536];
    long r = p_recv(J.sock, b, sizeof b);
    if (r == P_AGAIN) return;
    if (r <= 0) {                                        /* Ended early (connection lost, or it could not get the package either): keep what came, the next one continues from there */
        int whole = J.got_ok && (J.is_manifest || J.have >= J.want.size);
        if (J.got_ok && !whole) logf_("fetch %s: %s sent %ld of %ld bytes", J.asset, name_of(J.src[J.si].ed), J.have, J.want.size);
        src_finished(whole); return;
    }
    J.last = now_ms();
    size_t off = 0;
    if (!J.got_ok) {                                     /* The connectivity layer first replies with one OK / ERR line */
        if (r < 3 || memcmp(b, "OK\n", 3)) { logf_("fetch %s: %s refused (%.*s)", J.asset, name_of(J.src[J.si].ed), (int)(r > 80 ? 80 : r), (char *)b); src_finished(0); return; }
        J.got_ok = 1; off = 3;
    }
    if (r > (long)off && fwrite(b + off, 1, (size_t)r - off, J.part) != (size_t)r - off) { src_finished(0); return; }
    J.have += r - (long)off;
    if (!J.is_manifest && J.have > J.want.size) src_finished(0);
}

/* ---------- Upgrade process ---------- */
static void self_paths(char *cur, char *nw, char *old, char *bad, size_t cap)
{
    if (p_self_path(cur, cap)) cur[0] = 0;
    snprintf(nw, cap, "%s.new", cur); snprintf(old, cap, "%s.old", cur); snprintf(bad, cap, "%s.bad", cur);
}

static void restart(const char *exe)
{
    if (!RARGV) { logf_("cannot restart myself (no command line), exiting so the service manager restarts me"); exit(3); }
    const char *av[16]; int n = 0;
    av[n++] = exe;
    for (int i = 1; RARGV[i] && n < 15; i++) av[n++] = RARGV[i];
    av[n] = NULL;
    p_exec_self(exe, av);
    logf_("restart into %s failed", exe);
}

static void pending_write(const char *from, const char *to, int tries)
{
    char p[400], o[100]; path_in(p, sizeof p, "upgrade.pending");
    snprintf(o, sizeof o, "%s %s %d\n", from, to, tries);
    m_write(p, o, strlen(o));
}

static int pending_read(char *from, char *to, int *tries)
{
    char p[400], t[100]; path_in(p, sizeof p, "upgrade.pending");
    if (m_read(p, t, sizeof t) <= 0) return 0;
    return sscanf(t, "%31s %31s %d", from, to, tries) == 3;
}

static void pending_clear(void) { char p[400]; path_in(p, sizeof p, "upgrade.pending"); remove(p); }

static void rollback(const char *from, const char *to, const char *why)
{
    char cur[400], nw[420], old[420], bad[420];
    self_paths(cur, nw, old, bad, sizeof cur);
    bad_add(to); pending_clear(); in_trial = 0;
    remove(bad);
    if (p_replace(cur, bad) || p_replace(old, cur)) { logf_("rollback rename failed (%s -> %s)", to, from); return; }
    logf_("rolling back %s -> %s: %s", to, from, why);
    restart(cur);
}

static void swap_in(const char *ver)                     /* .new is already downloaded and verified: run it once, then swap */
{
    char cur[400], nw[420], old[420], bad[420], out[200], expect[64];
    self_paths(cur, nw, old, bad, sizeof cur);
    p_make_exec(nw);
    const char *av[] = { nw, "version", NULL };
    snprintf(expect, sizeof expect, "custhub %s ", ver);
    if (p_run(av, out, sizeof out, 20) != 0 || strncmp(out, expect, strlen(expect))) {
        remove(nw); bad_add(ver); logf_("new version %s does not run or reports a wrong version (%.60s), not upgrading", ver, out); return;
    }
    remove(old);
    FILE *ex = fopen(old, "rb");                         /* Cannot delete: another process still holds it (a leftover old process on Windows). A running binary can be renamed, so move it aside. */
    if (ex) { fclose(ex); char st[460]; snprintf(st, sizeof st, "%s.%lld", old, (long long)wall_ms()); if (!p_replace(old, st)) logf_("old version %s is still in use, moved to %s", old, st); }
    if (p_replace(cur, old)) { remove(nw); logf_("cannot move the old version away"); return; }
    if (p_replace(nw, cur)) { p_replace(old, cur); logf_("cannot put the new version in place"); return; }
    pending_write(CH_VERSION, ver, 0);
    logf_("installed %s (was %s), restarting into a trial run", ver, CH_VERSION);
    restart(cur);
    pending_clear(); p_replace(cur, nw); p_replace(old, cur);   /* Restart failed: swap back */
}

static void after_manifest(void);

/* Keep only the latest version: delete old packages when the manifest moves to a new version (also sweep earlier leftovers at startup) */
static void drop_ver(const rel_t *r, const char *ver)
{
    char asset[96], n[120], p[400], pp[420];
    for (int i = 0; i < r->nf; i++) {
        asset_of(ver, r->f[i].plat, asset, sizeof asset);
        snprintf(n, sizeof n, "rel-%s", asset); path_in(p, sizeof p, n);
        snprintf(pp, sizeof pp, "%s.part", p);
        remove(p); remove(pp);
    }
}

static void drop_older(void)
{
    int x = 0, y = 0, z = 0, k = R.ver[0] ? sscanf(R.ver, "%d.%d.%d", &x, &y, &z) : 0;
    char v[32];
    if (k == 1) {                                         /* Starting with 37, versions are single numbers (ver_cmp on old machines treats 37 as 37.0.0 and still upgrades). Delete the preceding few versions and leftovers from the 0.3.x era. */
        for (int b = x > 4 ? x - 3 : 1; b < x; b++) { snprintf(v, sizeof v, "%d", b); drop_ver(&R, v); }
        for (int c = 0; c < 100; c++) { snprintf(v, sizeof v, "0.3.%d", c); drop_ver(&R, v); }
        return;
    }
    if (k != 3) return;
    for (int b = y > 0 ? y - 1 : 0; b <= y; b++)
        for (int c = 0; c < (b == y ? z : 100); c++) { snprintf(v, sizeof v, "%d.%d.%d", x, b, c); drop_ver(&R, v); }
}

#define SMALL   65536            /* Join scripts: every machine keeps them, because it puts its own address into them when serving */

/* Room for this machine's own next upgrade: its package becomes the program, plus a little for the manifest */
static int64_t own_room(void) { relf_t *m = my_file(&R); return m ? (int64_t)m->size + SMALL : 0; }

/* Too little left for the next upgrade (small router flash): give up packages cached for other platforms until there is */
static void make_room(void)
{
    char asset[96], n[120], p[400], pp[420]; int gone = 0; int64_t left;
    relf_t *mine = my_file(&R);
    for (int i = R.nf - 1; i >= 0 && (left = p_disk_free(G.dir)) >= 0 && left < own_room(); i--) {
        if (&R.f[i] == mine || R.f[i].size < SMALL) continue;
        asset_of(R.ver, R.f[i].plat, asset, sizeof asset);
        snprintf(n, sizeof n, "rel-%s", asset); path_in(p, sizeof p, n);
        snprintf(pp, sizeof pp, "%s.part", p);
        gone += !remove(p); gone += !remove(pp);
    }
    if (gone) logf_("disk nearly full: deleted %d packages cached for other platforms", gone);
}

/* Join scripts fit as long as the next upgrade still does */
static int room_small(const relf_t *f) { int64_t left = p_disk_free(G.dir); return left < 0 || left - f->size >= own_room(); }

/* Room for whatever the formula may ask of this machine (at worst, in a tiny network, everything) on top of its own next upgrade and both log files. Packages already kept count as room, so keeping them changes nothing */
static void keeping_check(void)
{
    int64_t left = p_disk_free(G.dir), all = 0, have = 0; int was = keeping;
    int scripts = 0, cached = 0;
    for (int i = 0; i < R.nf; i++) {
        char asset[96], n[120], p[400];
        int script = !strcmp(R.f[i].plat, "join.sh") || !strcmp(R.f[i].plat, "join.ps1");
        if (!script && (R.f[i].size < SMALL || own_is(&R.f[i]))) continue;
        asset_of(R.ver, R.f[i].plat, asset, sizeof asset); snprintf(n, sizeof n, "rel-%s", asset); path_in(p, sizeof p, n);
        int64_t k = p_fsize(p);
        if (script) { scripts++; cached += k == R.f[i].size; continue; }
        all += R.f[i].size; if (k > 0) have += k;
    }
    installer = scripts && scripts == cached;
    keeping = R.nf && (left < 0 || left + have >= own_room() + 2 * (int64_t)log_max() + all);
    if (keeping && !was) keep_since = now_ms();
    static int told; if (R.nf && !keeping && (was || !told)) { told = 1; logf_("only %lld KB free: not keeping packages for other machines", (long long)left / 1024); }
}

static int job_is_mine(void) { relf_t *m = my_file(&R); return m && !memcmp(m->sha, J.want.sha, 64); }   /* Package for this machine's own platform */

/* Lowest version above `have` that a member reports; NULL if none */
static const char *newer_in_net(const char *have)
{
    const char *v = NULL;
    for (int i = 0; i < G.nr; i++)
        if (!has_feat(G.r[i].ed, "leaf") && member_by_ed(G.r[i].ed) && ver_cmp(G.r[i].ver, have) > 0 && (!v || ver_cmp(G.r[i].ver, v) < 0)) v = G.r[i].ver;
    return v;
}

/* Fetch this machine's own next version, straight to .new beside the program */
static void next_own(const relf_t *f)
{
    char cur[400], nw[420], old[420], bad[420], part[440], dir[400], asset[96];
    self_paths(cur, nw, old, bad, sizeof cur);
    if (!cur[0]) { logf_("cannot find the path of this program, not upgrading"); return; }
    if (file_is(nw, f)) { swap_in(R.ver); return; }
    snprintf(part, sizeof part, "%s.part", nw);
    snprintf(dir, sizeof dir, "%s", cur);
    char *e = dir; for (char *c = dir; *c; c++) if (*c == '/' || *c == '\\') e = c;
    e[e == dir] = 0;
    int64_t have = p_fsize(part), left = p_disk_free(dir);
    if (left >= 0 && left + (have > 0 ? have : 0) < f->size + SMALL && !remove(old))   /* The running version becomes the new .old, so rolling back still works */
        logf_("disk nearly full: deleted the version before the running one to make room for %s", R.ver);
    asset_of(R.ver, f->plat, asset, sizeof asset);
    job_begin(0, asset, nw, f, R.ver);
}

static int turns; static unsigned at;                    /* Files left to look at in this check; where to go on */

static void next_pkg(void)                               /* This machine's own upgrade first, then the join scripts and the packages this machine should keep for others */
{
    char asset[96], dst[400], p[400];
    relf_t *mine = my_file(&R);
    if (mine && ver_cmp(R.ver, CH_VERSION) > 0 && bad_count(R.ver) < 2 && (!R.gray || R.me)) { next_own(mine); return; }
    keeping_check();
    for (; turns > 0; turns--) {                         /* Each file once per check, starting where the last check ended: one that cannot be fetched does not hold up the others */
        relf_t *f = &R.f[at++ % R.nf];
        if (own_is(f)) continue;
        asset_of(R.ver, f->plat, asset, sizeof asset);
        snprintf(p, sizeof p, "rel-%s", asset); path_in(dst, sizeof dst, p);
        if (p_fsize(dst) >= 0 || newer_in_net(R.ver)) continue;   /* The network has moved on: nobody needs these any more, get the new manifest instead */
        int asked = !strcmp(asset, wanted) && keeping;
        if (f->size < SMALL ? !room_small(f) : !should_keep(f) && !asked) continue;
        turns--;
        job_begin(0, asset, dst, f, R.ver);
        if (asked) wanted[0] = 0;
        return;
    }
}

static void job_done(int ok)
{
    int was_manifest = J.is_manifest;
    char asset[96]; snprintf(asset, sizeof asset, "%s", J.asset);
    J.active = 0;
    if (was_manifest) turns = R.nf;                      /* after_manifest sets it again for a new one */
    if (!ok) { if (was_manifest ? R.ver[0] : !job_is_mine() && now_ms() < next_check) next_pkg(); return; }   /* No newer manifest: recheck the one on hand (reachable nodes fill gaps in the cache) */
    if (was_manifest) { after_manifest(); return; }
    logf_("fetched %s, checksum ok", asset);
    if (job_is_mine() || now_ms() < next_check) next_pkg();   /* Caching for others never delays the manifest check: when one is due, rel_tick runs it and caching goes on afterwards */
}

static void load_manifest(void)
{
    char p[400]; static char t[RELMAX + 1];
    path_in(p, sizeof p, "rel.release");
    long n = m_read(p, t, sizeof t);
    rel_t r;
    if (n > 0 && !rel_parse(t, (size_t)n, &r)) R = r;
}

static void after_manifest(void)
{
    rel_t old = R;
    load_manifest();
    if (man_fail) { logf_("release manifest available again"); man_fail = 0; }
    if (old.ver[0] && ver_cmp(R.ver, old.ver) > 0) {
        char cur[400], nw[420], o[420], bad[420], part[440];
        drop_ver(&old, old.ver);
        self_paths(cur, nw, o, bad, sizeof cur); snprintf(part, sizeof part, "%s.part", nw);
        if (cur[0]) remove(part);                        /* Half of an older version: resuming it would only fail verification */
    }
    if (!old.ver[0] || ver_cmp(R.ver, old.ver) > 0) {     /* Log only when the manifest changes */
        logf_("release manifest %s (running %s)", R.ver, CH_VERSION);
        if (R.gray && !R.me && ver_cmp(R.ver, CH_VERSION) > 0) logf_("%s is a canary release that does not include this machine, not upgrading", R.ver);
        if (!my_file(&R) && ver_cmp(R.ver, CH_VERSION) > 0) logf_("%s has no package for this platform (%s)", R.ver, CH_PLAT);
    }
    turns = R.nf;
    next_pkg();
}

static void check_now(void)
{
    char dst[400];
    const char *have = R.ver[0] && ver_cmp(R.ver, CH_VERSION) > 0 ? R.ver : CH_VERSION;
    const char *v = newer_in_net(have);                  /* Some network members report newer versions: query them first */
    /* None does. Manifest on hand installed: only GitHub can have news. No manifest yet (just installed), or one that leaves this machine out: ask members too, it may have been signed again for everyone */
    char need[16]; snprintf(need, sizeof need, "%s", v ? v : !R.ver[0] ? CH_VERSION : ver_cmp(R.ver, CH_VERSION) > 0 ? R.ver : "9999.0.0");
    make_room();
    path_in(dst, sizeof dst, "rel.release");
    job_begin(1, "custhub3.release", dst, NULL, need);
}

void rel_saw(const char *ver)                            /* Another member's version seen in a position record */
{
    if (ver_cmp(ver, CH_VERSION) > 0 && (!R.ver[0] || ver_cmp(ver, R.ver) > 0)) {
        if (J.active && !J.is_manifest && !job_is_mine()) { job_stop_src(); J.active = 0; }   /* Caching an outdated package for others: drop it */
        if (J.active) return;
        int64_t soon = now_ms() + 3000;
        if (next_check > soon) next_check = soon;
    }
}

int rel_successor(void)                                  /* Is this process the trial instance taking over after an upgrade? (Used at startup to wait for the previous instance to release the port.) */
{
    char from[32], to[32]; int tries;
    return pending_read(from, to, &tries) && !strcmp(to, CH_VERSION);
}

void rel_start(void)
{
    char cur[400];
    load_manifest();
    if (R.nf) keeping_check();
    drop_older();
    if (!p_self_path(cur, sizeof cur)) p_drop_aside(cur);
    relf_t *mine = my_file(&R);
    if (own_is(mine)) {                                  /* Versions up to 43 kept a second copy of the running program */
        char asset[96], n[120], p[400];
        asset_of(R.ver, mine->plat, asset, sizeof asset); snprintf(n, sizeof n, "rel-%s", asset); path_in(p, sizeof p, n);
        remove(p);
    }
    char from[32], to[32]; int tries;
    next_check = now_ms() + env_s("CUSTHUB_REL_FIRST_S", 20);
    if (!pending_read(from, to, &tries)) return;
    if (strcmp(to, CH_VERSION)) { pending_clear(); return; }   /* The running version is not the trial version */
    if (++tries > 3) { rollback(from, to, N_("3 starts in a row without being confirmed")); return; }
    pending_write(from, to, tries);
    in_trial = 1; trial_ms = now_ms();
    logf_("trying %s (start %d, was %s)", to, tries, from);
}

void rel_tick(void)
{
    int64_t now = now_ms();
    if (in_trial) {
        int up = 0;
        for (int i = 0; i < MAXC; i++) if (G.c[i].state == C_UP && !G.c[i].closing && !G.c[i].probe_for && G.c[i].pm) up = 1;
        char from[32], to[32]; int tries;
        if (!pending_read(from, to, &tries)) in_trial = 0;
        else if (up) {
            pending_clear(); in_trial = 0; logf_("%s confirmed (connected to the network)", to);
            char cur[400], nw[420], old[420], bad[420]; self_paths(cur, nw, old, bad, sizeof cur);
            p_drop_aside(cur);
            remove(bad);                    /* Keep one old version and replace it on the next upgrade to allow rollback if the service malfunctions after joining the network. */
        }
        else if (now - trial_ms > env_s("CUSTHUB_REL_TRIAL_S", 120)) rollback(from, to, N_("did not connect to the network during the trial"));
    }
    if (J.fh >= 0) {
        int r = p_fetch_poll(J.fh);
        if (r != 0) { J.fh = -1; src_finished(r > 0); }
    } else if (J.active && J.sock < 0 && now - J.started > 600000) { logf_("fetch %s timed out", J.asset); job_stop_src(); J.active = 0; }
    else if (J.sock >= 0 && now - J.last > STALL_MS) { logf_("fetch %s: %s went silent", J.asset, name_of(J.src[J.si].ed)); src_finished(0); }
    http_tick();
    if (!J.active && now >= next_check) {
        next_check = now + env_s("CUSTHUB_REL_CHECK_S", 30);   /* Each machine polls the release manifest (about 2KB) every 30 seconds and fetches it within 3 seconds of seeing a newer version on the network (rel_saw). */
        check_now();
    }
}

/* ---------- pkg service (for others to fetch packages): request "pkg:<asset name>:<starting byte offset>" ---------- */
#define MAXPS 8
static void slot_free(int k);
static void via_begin(int k, const char *asset, const relf_t *want);
static void http_reply(int fd, const char *status);
static int http_head(uint8_t *b, size_t cap, int text, long size)   /* Specify UTF-8 for scripts: otherwise Win7 WebClient decodes them as GBK, causing Chinese text to swallow line breaks */
{
    return snprintf((char *)b, cap, "HTTP/1.0 200 OK\r\nContent-Type: %s\r\nContent-Length: %ld\r\nConnection: close\r\n\r\n", text ? "text/plain; charset=utf-8" : "application/octet-stream", size);
}
static struct {
    int used, s; FILE *f; char *mem; size_t mlen, mo; uint8_t b[16384]; size_t n, o; int64_t born;
    /* Passing on a package this machine does not have: read from a member, write to the caller, nothing on disk. raw: to a member that checks it by itself, otherwise over HTTP */
    int via, raw, in, ok, nsrc, si; uint8_t src[MAXPEER][32]; relf_t want; long got; crypto_sha512_ctx sha; int64_t last; char asset[96];
} PS[MAXPS];

int pkg_accept(const char *req, char *why, size_t wcap)
{
    char asset[100]; long off = 0;
    const char *a = req + 4, *c = strrchr(a, ':');
    if (!c || (size_t)(c - a) >= sizeof asset || c == a) { snprintf(why, wcap, N_("malformed request")); return -1; }
    memcpy(asset, a, (size_t)(c - a)); asset[c - a] = 0;
    off = atol(c + 1);
    for (const char *x = asset; *x; x++)
        if (!((*x >= 'a' && *x <= 'z') || (*x >= 'A' && *x <= 'Z') || (*x >= '0' && *x <= '9') || *x == '.' || *x == '-' || *x == '_')) { snprintf(why, wcap, N_("bad name")); return -1; }
    if (strncmp(asset, "custhub3", 8) || strstr(asset, "..")) { snprintf(why, wcap, N_("bad name")); return -1; }
    char p[400]; path_in(p, sizeof p, "rel.release");
    for (int k = 0; k < MAXPS; k++) if (!PS[k].used) {
        FILE *f = strcmp(asset, "custhub3.release") ? open_pkg(asset) : fopen(p, "rb");
        relf_t *want = f || strchr(c, 'd') ? NULL : file_of(asset);   /* Up to 44 a machine asks a few members at random and expects any of them to have everything: pass it on */
        if (!f && !want) { snprintf(why, wcap, N_("this machine does not have the package")); return -1; }
        if (off < 0 || (want && off > want->size) || (f && fseek(f, off, SEEK_SET))) { if (f) fclose(f); snprintf(why, wcap, N_("bad position")); return -1; }
        int fd[2];
        if (p_pair(fd)) { if (f) fclose(f); snprintf(why, wcap, N_("cannot open a channel")); return -1; }
        memset(&PS[k], 0, sizeof PS[k]);
        PS[k].used = 1; PS[k].s = fd[1]; PS[k].f = f; PS[k].born = now_ms(); PS[k].in = -1;
        if (want) { via_begin(k, asset, want); PS[k].raw = 1; PS[k].got = off; }
        return fd[0];
    }
    snprintf(why, wcap, N_("too many downloads at once"));
    return -1;
}

void pkg_poll_add(pfd_t *p, int *np, int *map)
{
    for (int k = 0; k < MAXPS; k++) if (PS[k].used) {
        int wait = PS[k].via && PS[k].o == PS[k].n;      /* Passing on: read the next piece only after the last one is out */
        p[*np].fd = PS[k].s; p[*np].ev = wait ? 0 : P_OUT; map[(*np)++] = 5000 + k;
        if (wait && PS[k].in >= 0) { p[*np].fd = PS[k].in; p[*np].ev = P_IN; map[(*np)++] = 5000 + MAXPS + k; }
    }
}

static void via_begin(int k, const char *asset, const relf_t *want)   /* http_tick asks the first member */
{
    PS[k].via = 1; PS[k].want = *want; snprintf(PS[k].asset, sizeof PS[k].asset, "%s", asset);
    crypto_sha512_init(&PS[k].sha); PS[k].nsrc = pkg_list(want, PS[k].src);
    logf_("passing on %s", asset);
}

/* Ask the next member, continuing where the last one stopped; no member left: point an HTTP caller to GitHub (right after a release the packages are still spreading) if nothing was sent yet, otherwise cut the connection (the caller sees a short file) */
static void via_next(int k)
{
    if (PS[k].in >= 0) p_close(PS[k].in);
    PS[k].in = -1; PS[k].ok = 0;
    while (PS[k].si < PS[k].nsrc) {
        int fd[2]; char req[160]; const uint8_t *ed = PS[k].src[PS[k].si++];
        if (p_pair(fd)) continue;
        snprintf(req, sizeof req, "pkg:%s:%ldd", PS[k].asset, PS[k].got);
        if (hop_open_local(fd[0], ed, req)) { p_close(fd[0]); p_close(fd[1]); continue; }
        PS[k].in = fd[1]; PS[k].last = now_ms();
        return;
    }
    logf_("no member could provide %s", PS[k].asset);
    snprintf(wanted, sizeof wanted, "%s", PS[k].asset);
    if (!PS[k].got && !PS[k].raw) {
        static job_t w; char st[400] = "404 Not Found";
        memset(&w, 0, sizeof w); snprintf(w.asset, sizeof w.asset, "%s", PS[k].asset); add_web_sources(&w, R.ver);
        if (w.nsrc) snprintf(st, sizeof st, "302 Found\r\nLocation: %s", w.src[0].url);
        http_reply(PS[k].s, st); PS[k].s = -1;
    }
    slot_free(k);
}

static void via_io(int k)
{
    static uint8_t t[8192]; long off = 0, r = p_recv(PS[k].in, t, sizeof t);
    if (r == P_AGAIN) return;
    if (r <= 0) { via_next(k); return; }
    PS[k].last = now_ms();
    PS[k].o = PS[k].n = 0;
    if (!PS[k].ok) {                                     /* The connectivity layer first replies with one OK / ERR line */
        if (r < 3 || memcmp(t, "OK\n", 3)) { via_next(k); return; }
        PS[k].ok = 1; off = 3;
        if (r == off) return;
    }
    r -= off;
    if (r > PS[k].want.size - PS[k].got) { logf_("%s from %s is too long, not passed on", PS[k].asset, name_of(PS[k].src[PS[k].si - 1])); slot_free(k); return; }
    if (!PS[k].got && !PS[k].raw) PS[k].n = (size_t)http_head(PS[k].b, sizeof PS[k].b, 0, PS[k].want.size);
    crypto_sha512_update(&PS[k].sha, t + off, (size_t)r);
    PS[k].got += r;
    if (PS[k].got == PS[k].want.size) {                  /* Hold back the last piece until the whole checks out: many routers have no sha512 tool, but a short file fails everywhere */
        uint8_t h[64]; crypto_sha512_final(&PS[k].sha, h);
        if (!PS[k].raw && crypto_verify64(h, PS[k].want.sha)) { logf_("%s from %s does not match the manifest, not passed on", PS[k].asset, name_of(PS[k].src[PS[k].si - 1])); slot_free(k); return; }
        p_close(PS[k].in); PS[k].in = -1;
    }
    memcpy(PS[k].b + PS[k].n, t + off, (size_t)r); PS[k].n += (size_t)r;
}

void pkg_io(int k, short rev)
{
    if (k >= MAXPS && k < 2 * MAXPS) { k -= MAXPS; if (PS[k].used && PS[k].via && PS[k].in >= 0 && PS[k].o == PS[k].n && (rev & (P_IN | P_HUP))) via_io(k); return; }
    if (k < 0 || k >= MAXPS || !PS[k].used) return;
    if (rev & P_HUP) goto done;
    if (!(rev & P_OUT)) return;
    if (PS[k].o == PS[k].n) {                            /* Send headers (HTTP) first, then in-memory content, then the file */
        PS[k].o = 0;
        if (PS[k].mem && PS[k].mo < PS[k].mlen) { size_t m = PS[k].mlen - PS[k].mo; if (m > sizeof PS[k].b) m = sizeof PS[k].b; memcpy(PS[k].b, PS[k].mem + PS[k].mo, m); PS[k].mo += m; PS[k].n = m; }
        else PS[k].n = PS[k].f ? fread(PS[k].b, 1, sizeof PS[k].b, PS[k].f) : 0;
        if (!PS[k].n) goto done;
    }
    long w = p_send(PS[k].s, PS[k].b + PS[k].o, PS[k].n - PS[k].o);
    if (w > 0) PS[k].o += (size_t)w; else if (w == P_FAIL) goto done;
    if (PS[k].via && PS[k].o == PS[k].n && PS[k].got == PS[k].want.size) goto done;
    return;
done:
    slot_free(k);
}

static void slot_free(int k)
{
    if (PS[k].f) fclose(PS[k].f);
    free(PS[k].mem);
    if (PS[k].via && PS[k].in >= 0) p_close(PS[k].in);
    if (PS[k].s >= 0) { p_shut_wr(PS[k].s); p_close(PS[k].s); }
    memset(&PS[k], 0, sizeof PS[k]);
}

/* ---------- Read-only HTTP (for machines without custhub yet: replace the address in the join command with http://IP:port of any reachable machine) ----------
 * Route the first packet on the listening port here if it starts with "GET " (the first connectivity handshake message never does). Paths mirror GitHub Release:
 *   /releases/latest/download/custhub3.release | custhub3.seed (generated on demand from this machine's current member list) | custhub3-join.ps1 | custhub3-join.sh
 *   /releases/download/v<version>/custhub3-<version>-<platform>[.exe]    Serve only assets in the latest manifest on hand
 * When serving join scripts, replace the GitHub address with the request's Host so all subsequent downloads come back to this machine. Read-only, close after sending. */

static char *script_for(const char *plat, const char *host, size_t *len)
{
    char asset[96], n[120], p[400], from[160], to[160];
    asset_of(R.ver, plat, asset, sizeof asset);
    snprintf(n, sizeof n, "rel-%s", asset); path_in(p, sizeof p, n);
    static char t[65536];
    long k = m_read(p, t, sizeof t - 1);
    if (k <= 0) return NULL;
    t[k] = 0;
    /* Read the release base from the cached installer. The serving peer may
     * have received it from another member and have no repository of its own. */
    const char *prefix = !strcmp(plat, "join.sh") ? "${CUSTHUB_BASE:-" : "$base = '";
    const char *base = strstr(t, prefix);
    if (!base) return NULL;
    base += strlen(prefix);
    size_t width = strcspn(base, "}'\r\n");
    if (!width || width >= sizeof from || (base[width] != '}' && base[width] != '\'')) return NULL;
    memcpy(from, base, width); from[width] = 0;
    snprintf(to, sizeof to, "http://%s/releases", host);
    char *o = malloc((size_t)k * 2 + 1024); size_t ol = 0;
    if (!o) return NULL;
    for (const char *s = t; *s; ) {
        const char *h = strstr(s, from);
        size_t pre = h ? (size_t)(h - s) : strlen(s);
        if (ol + pre + strlen(to) + 1 > (size_t)k * 2 + 1024) { free(o); return NULL; }
        memcpy(o + ol, s, pre); ol += pre; s += pre;
        if (h) { memcpy(o + ol, to, strlen(to)); ol += strlen(to); s += strlen(from); }
    }
    *len = ol;
    return o;
}

static int name_ok_http(const char *s)
{
    if (!*s || strncmp(s, "custhub3", 8) || strstr(s, "..")) return 0;
    for (; *s; s++) if (!((*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z') || (*s >= '0' && *s <= '9') || *s == '.' || *s == '-' || *s == '_')) return 0;
    return 1;
}

static void http_reply(int fd, const char *status)
{
    char h[1000]; int n = snprintf(h, sizeof h, "HTTP/1.0 %s\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n%s\n", status, status);
    p_send(fd, h, (size_t)n); p_shut_wr(fd); p_close(fd);
}

void http_take(int fd, const char *req, size_t n, const char *peer)
{
    char line[400], path[300] = "", host[100] = "";
    size_t l = 0; while (l < n && l < sizeof line - 1 && req[l] != '\r' && req[l] != '\n') { line[l] = req[l]; l++; } line[l] = 0;
    if (sscanf(line, "GET %299s", path) != 1) { http_reply(fd, "400 Bad Request"); return; }
    char *q = strchr(path, '?'); if (q) *q = 0;
    for (const char *h = req; h && h < req + n; h = strchr(h, '\n')) {
        if (*h == '\n') h++;
        if (!strncmp(h, "Host:", 5) || !strncmp(h, "host:", 5)) { sscanf(h + 5, " %99[^\r\n ]", host); break; }
    }
    for (char *c = host; *c; c++) if (!((*c >= '0' && *c <= '9') || (*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z') || *c == '.' || *c == ':' || *c == '-' || *c == '[' || *c == ']')) { host[0] = 0; break; }
    if (!strcmp(path, "/whoami") && peer) {             /* STUN for punching: return the peer's address:port as seen by this machine */
        char h[200]; int hn = snprintf(h, sizeof h, "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n%s\n", peer);
        p_send(fd, h, (size_t)hn); p_shut_wr(fd); p_close(fd); return;
    }
    if (!R.ver[0]) { http_reply(fd, "503 Service Unavailable"); return; }
    const char *lat = "/releases/latest/download/", *dl = "/releases/download/v";
    char file[400] = "", asset[96] = "", *mem = NULL; size_t mlen = 0;
    if (!strncmp(path, lat, strlen(lat))) {
        const char *nm = path + strlen(lat);
        if (!strcmp(nm, "custhub3.release")) path_in(file, sizeof file, "rel.release");
        else if (!strcmp(nm, "custhub3.seed")) mem = seed_make(G.github, G.dnsseed, NULL, &mlen);
        else if (!strcmp(nm, "custhub3-join.ps1") && host[0]) mem = script_for("join.ps1", host, &mlen);
        else if (!strcmp(nm, "custhub3-join.sh") && host[0]) mem = script_for("join.sh", host, &mlen);
    } else if (!strcmp(path, "/ps1") && host[0]) { mem = script_for("join.ps1", host, &mlen);    /* Short address: the join command must fit in Win+R (259 characters) */
    } else if (!strcmp(path, "/sh") && host[0]) { mem = script_for("join.sh", host, &mlen);
    } else if (!strncmp(path, dl, strlen(dl))) {
        const char *v = path + strlen(dl), *sl = strchr(v, '/');
        char pre[64]; snprintf(pre, sizeof pre, "custhub3-%s-", R.ver);
        if (sl && (size_t)(sl - v) == strlen(R.ver) && !strncmp(v, R.ver, strlen(R.ver)) && name_ok_http(sl + 1) && !strncmp(sl + 1, pre, strlen(pre))) {
            if (strlen(sl + 1) < sizeof asset) snprintf(asset, sizeof asset, "%s", sl + 1);
        }
    }
    FILE *f = file[0] ? fopen(file, "rb") : asset[0] ? open_pkg(asset) : NULL; long size = 0;
    relf_t *want = asset[0] ? file_of(asset) : NULL;     /* Listed but not here: pass it on from another member */
    if (f) { fseek(f, 0, SEEK_END); size = ftell(f); fseek(f, 0, SEEK_SET); }
    if (!mem && !f && !want) { http_reply(fd, "404 Not Found"); return; }
    if (mem) size = (long)mlen;
    for (int k = 0; k < MAXPS; k++) if (!PS[k].used) {
        memset(&PS[k], 0, sizeof PS[k]);
        PS[k].used = 1; PS[k].s = fd; PS[k].f = f; PS[k].mem = mem; PS[k].mlen = mlen; PS[k].born = now_ms(); PS[k].in = -1;
        if (!mem && !f) {
            via_begin(k, asset, want); return;
        }
        PS[k].n = (size_t)http_head(PS[k].b, sizeof PS[k].b, mem != NULL, size);
        logf_("HTTP sent %s to %s", path, host[0] ? host : "?");
        return;
    }
    if (f) fclose(f);
    free(mem);
    http_reply(fd, "503 Service Unavailable");
}

void http_tick(void)                                     /* Close stalled downloads after 10 minutes */
{
    int64_t now = now_ms();
    for (int k = 0; k < MAXPS; k++) if (PS[k].used) {
        if (now - PS[k].born > 600000) slot_free(k);
        else if (PS[k].via && !PS[k].si) via_next(k);
        else if (PS[k].via && PS[k].in >= 0 && PS[k].o == PS[k].n && now - PS[k].last > STALL_MS) via_next(k);   /* This member went silent */
    }
}
