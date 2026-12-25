/* Deployment (design-v3 section 0, item 17): custhub join / run / remove
 *   join: seed (master public key + hosted repository + seed member list) -> install in installation directory -> node key -> conf -> register system service -> check in
 *         Display the join code (derived from the node public key) and wait up to 10 minutes for "Joined"; closing is fine, the service keeps waiting in the background. Safe to rerun
 *   run:  The system service runs this (networking + self-update)
 *   remove: Unregister the service and delete the installation directory
 * Seed custhub3.seed (distributed with the Release; the same hosted repository is the trust anchor for both the seed and the program, and the embedded master public key verifies the member list signature):
 *   custhub-seed v1
 *   master ssh-ed25519 AAAA...
 *   github owner/name
 *   --trust--
 *   <original member list signed with the master key> */
#include "mesh.h"
#include "vendor/monocypher-ed25519.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CTL_V3 "127.0.0.1:7481"                  /* The 0.2 network layer uses 7471 to avoid conflicts when old and new versions coexist on the same machine */

void join_code(const uint8_t ed[32], char out[8])
{
    static const char A[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";   /* Crockford base32: omit I L O U to avoid confusion when read aloud */
    uint8_t h[64];
    crypto_sha512(h, ed, 32);
    uint32_t v = (uint32_t)h[0] << 22 | (uint32_t)h[1] << 14 | (uint32_t)h[2] << 6 | h[3] >> 2;   /* First 30 bits */
    for (int i = 5; i >= 0; i--) { out[i < 3 ? i : i + 1] = A[v & 31]; v >>= 5; }
    out[3] = '-'; out[7] = 0;
}

/* Default node directory: use ~/.custhub/node if installed in user mode (conf exists there), otherwise use node under the system installation directory */
const char *node_default(void)
{
    static char d[1200]; char c[1300];
    const char *e = getenv("CUSTHUB_HOME");
    if (!e || !*e) {
        snprintf(d, sizeof d, "%s%snode", p_user_dir(), strncmp(CH_PLAT, "win", 3) ? "/" : "\\");
        snprintf(c, sizeof c, "%s%sconf", d, strncmp(CH_PLAT, "win", 3) ? "/" : "\\");
        FILE *f = fopen(c, "rb");
        if (f) { fclose(f); return d; }
    }
    snprintf(d, sizeof d, "%s%snode", p_install_dir(), strncmp(CH_PLAT, "win", 3) ? "/" : "\\");
    return d;
}

static const char *exe_name(void) { return strncmp(CH_PLAT, "win", 3) ? "custhub" : "custhub.exe"; }

static void sep_join(char *out, size_t cap, const char *a, const char *b)
{
    snprintf(out, cap, "%s%s%s", a, strncmp(CH_PLAT, "win", 3) ? "/" : "\\", b);
}

static int copy_file(const char *from, const char *to)
{
    char tmp[1200]; snprintf(tmp, sizeof tmp, "%s.tmp", to);
    FILE *a = fopen(from, "rb"), *b = fopen(tmp, "wb");
    static unsigned char buf[65536]; size_t k; int ok = a && b;
    while (ok && (k = fread(buf, 1, sizeof buf, a)) > 0) ok = fwrite(buf, 1, k, b) == k;
    if (a) fclose(a);
    if (b && fclose(b)) ok = 0;
    if (ok) { p_make_exec(tmp); ok = !p_replace(tmp, to); }
    if (!ok) remove(tmp);
    return ok ? 0 : -1;
}

/* Fetch the seed from the --seed file or the repository host (direct -> ghfast -> gh-proxy) */
static long get_seed(const char *file, const char *repo, const char *dir, char *buf, size_t cap)
{
    if (file) return m_read(file, buf, cap);
    if (!repo) return -1;
    char out[1200]; sep_join(out, sizeof out, dir, "seed.tmp");
    static const char *pre[] = { "", "https://ghfast.top/", "https://gh-proxy.com/" };
    for (int k = 0; k < 3; k++) {
        char url[400];
        snprintf(url, sizeof url, "%shttps://github.com/%s/releases/latest/download/custhub3.seed", pre[k], repo);
        printf(T("  Fetching seed: %s\n"), url); fflush(stdout);
        int h = p_fetch_start(url, out), r = 0;
        for (int t = 0; h >= 0 && t < 1200 && !(r = p_fetch_poll(h)); t++) p_sleep_ms(100);
        if (r == 1) { long n = m_read(out, buf, cap); remove(out); if (n > 0) return n; }
        if (r == 0 && h >= 0) p_fetch_kill(h);
    }
    return -1;
}

static int seed_parse(char *t, char *master_line, size_t mc, char *repo, size_t rc, const char **trust)
{
    if (strncmp(t, "custhub-seed v1\n", 16)) return -1;
    char *tr = strstr(t, "\n--trust--\n");
    if (!tr) return -1;
    *tr = 0; *trust = tr + 11;
    char *m = strstr(t, "\nmaster "), *g = strstr(t, "\ngithub ");
    if (!m) return -1;
    m += 8; size_t ml = strcspn(m, "\n");
    if (ml >= mc) return -1;
    memcpy(master_line, m, ml); master_line[ml] = 0;
    repo[0] = 0;
    if (g) { g += 8; size_t gl = strcspn(g, "\n"); if (gl < rc) { memcpy(repo, g, gl); repo[gl] = 0; } }
    return 0;
}

/* Query the daemon on this machine for the first line (This machine ...) and the "Port:" line */
static int ask_state(const char *node, char *first, size_t fc, char *port, size_t pc)
{
    char la[4]; snprintf(la, sizeof la, "%s", lang_get()); lang_set("en");
    int fd = ctl_open_raw(node); lang_set(la);
    if (fd < 0) return -1;
    if (p_send(fd, "LS\n", 3) != 3) { p_close(fd); return -1; }
    static char b[16384]; size_t n = 0; long r;
    while (n < sizeof b - 1 && (r = p_recv(fd, b + n, sizeof b - 1 - n)) > 0) n += (size_t)r;
    p_close(fd);
    b[n] = 0;
    char *nl = strchr(b, '\n'); if (!nl) return -1;
    *nl = 0; snprintf(first, fc, "%s", b);
    if (strncmp(first, "This node ", 10)) return -1;    /* ERR bad token: the daemon has just restarted and the token on disk is not its own yet, ask again */
    char *p = strstr(nl + 1, "Port: ");
    port[0] = 0;
    if (p) { size_t l = strcspn(p, "\n"); if (l >= pc) l = pc - 1; memcpy(port, p, l); port[l] = 0; }
    return 0;
}

int cmd_join3(int argc, char **argv)
{
    const char *proxy_opt = NULL;
    const char *seedf = NULL, *repo = NULL; int wait_s = 600;
    for (int i = 0; i < argc; i++) {
        if (!strcmp(argv[i], "--seed") && i + 1 < argc) seedf = argv[++i];
        else if (!strcmp(argv[i], "--github") && i + 1 < argc) repo = argv[++i];
        else if (!strcmp(argv[i], "--wait") && i + 1 < argc) wait_s = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--user")) p_set_user_mode(1);
        else if (!strcmp(argv[i], "--proxy") && i + 1 < argc) proxy_opt = argv[++i];
        else { fprintf(stderr, T("usage: custhub join --github owner/name | --seed file [--user] [--wait seconds] [--proxy host:port | --proxy off]\n"
                 "  --user   user mode (admin computers): installs in your home directory, runs from your own login items, no root\n"
                 "  --proxy  go out through this HTTP proxy when direct connections fail (default: detect the installing user's proxy; off = never)\n")); return 2; }
    }
    static char crepo[100];
    if (!seedf && !repo) {                              /* Rejoin / repair: get the repository from github in this machine's conf */
        char cp[1300], ct[8192]; snprintf(cp, sizeof cp, "%s%sconf", node_default(), strncmp(CH_PLAT, "win", 3) ? "/" : "\\");
        char *g = m_read(cp, ct, sizeof ct) > 0 ? strstr(ct, "github ") : NULL;
        if (g && (g == ct || g[-1] == '\n') && sscanf(g + 7, "%99s", crepo) == 1) repo = crepo;
        else { fprintf(stderr, T("This machine has never joined: use the one-line command first (curl ... custhub3-join.sh | sh), or custhub join --github owner/name\n")); return 2; }
        if (strstr(node_default(), p_user_dir()) == node_default()) p_set_user_mode(1);
    }
    if (!p_user_mode() && !p_is_admin() && !getenv("CUSTHUB_HOME")) { fprintf(stderr, T("administrator / root rights needed (Linux / Mac: prefix with sudo; Windows: run as administrator)\n")); return 1; }
    char why[400];
    if (p_service_ready(why, sizeof why)) { fprintf(stderr, T("cannot join, nothing was changed: %s\n"), Tx(why)); return 1; }
    const char *dir = p_install_dir();
    char node[1200], exe[1200], self[1200], p[1300];
    sep_join(node, sizeof node, dir, "node"); sep_join(exe, sizeof exe, dir, exe_name());
    if (strlen(node) >= sizeof G.dir - 40) { fprintf(stderr, T("install path too long (max %d bytes): %s\n"), (int)sizeof G.dir - 40, node); return 1; }
    if (p_mkdir(dir) || p_mkdir(node)) { fprintf(stderr, T("cannot create %s\n"), node); return 1; }
    if (!p_user_mode()) p_public_dir(dir); else p_private_dir(dir);   /* System installation: anyone can run the program; restrict the node directory (keys, tokens) to root / administrators */
    if (p_private_dir(node)) { fprintf(stderr, T("cannot restrict permissions of %s\n"), node); return 1; }
    printf(T("custhub %s (%s) joining\n  install directory: %s\n"), CH_VERSION, CH_PLAT, dir);

    static char seed[MAXTEXT + 4096]; char master_line[200], srepo[100]; const char *trust;
    long sn = get_seed(seedf, repo, dir, seed, sizeof seed);
    if (sn <= 0 || seed_parse(seed, master_line, sizeof master_line, srepo, sizeof srepo, &trust)) { fprintf(stderr, T("cannot fetch or read the seed (custhub3.seed)\n")); return 1; }
    if (ssh_pub(master_line, G.master)) { fprintf(stderr, T("bad master public key in the seed\n")); return 1; }
    static trust_t t;
    if (mtrust_parse(trust, strlen(trust), &t, G.master)) { fprintf(stderr, T("the member list in the seed fails verification\n")); return 1; }
    if (!repo) repo = srepo[0] ? srepo : NULL;
    char sdns[130] = "";                                /* dns line in the seed: domain for DNS TXT fallback */
    { const char *d = strstr(seed, "\ndns "); if (d) { size_t l = strcspn(d + 5, "\n"); if (l < sizeof sdns) { memcpy(sdns, d + 5, l); sdns[l] = 0; } } }

    if (p_self_path(self, sizeof self)) { fprintf(stderr, T("cannot find the path of this program\n")); return 1; }
    if (strcmp(self, exe) && copy_file(self, exe)) {
        /* Rerun: if the old version is still running (Windows allows renaming but not overwriting a running executable), move it aside before installing; service registration below stops the old version */
        char aside[1300]; snprintf(aside, sizeof aside, "%s.old", exe);   /* Use the same name as for updates so it gets deleted when the new version is confirmed */
        remove(aside);
        int moved = !p_replace(exe, aside);
        if (!moved) { snprintf(aside, sizeof aside, "%s.old.%lld", exe, (long long)wall_ms()); moved = !p_replace(exe, aside); }   /* .old is also in use */
        if (!moved || copy_file(self, exe)) { fprintf(stderr, T("cannot install to %s (old one still running? run custhub remove first)\n"), exe); return 1; }
        printf(T("  The old program is still running, moved to %s\n"), aside);
    }
    char how[400];
    if (!getenv("CUSTHUB_HOME") || getenv("CUSTHUB_PATH_DIR")) {
        if (p_path_link(exe, 1, how, sizeof how)) printf(T("  Not added to PATH: %s (use the full path %s)\n"), Tx(how), exe);
        else if (how[0]) printf(T("  Command: custhub -> %s\n"), Tx(how));
    }

    sep_join(p, sizeof p, node, "node.key");
    if (ident_load(p, &G.id) && ident_new(p, &G.id)) { fprintf(stderr, T("cannot generate the node key\n")); return 1; }
    /* Member list: use the seed's copy if there is no local copy or the seed's is newer */
    sep_join(p, sizeof p, node, "trust");
    static char old[MAXTEXT]; static trust_t ot;
    long on = m_read(p, old, sizeof old);
    if (on <= 0 || mtrust_parse(old, (size_t)on, &ot, G.master) || ot.ver < t.ver) m_write(p, trust, strlen(trust));
    else t = ot;                                        /* The local copy is newer (e.g., already approved): use it to decide */
    /* Address book: add reachable addresses from the seed that this machine has not recorded yet (on rejoin, local entries are newer, so do not overwrite them) */
    sep_join(p, sizeof p, node, "peers");
    {
        static char pb[MAXM * 200 * 2]; long pn = m_read(p, pb, sizeof pb / 2); size_t pl = pn > 0 ? (size_t)pn : 0; int add = 0;
        if (pl && pb[pl - 1] != '\n') pb[pl++] = '\n';
        pb[pl] = 0;
        for (const char *h = strstr(seed, "\nhint "); h; h = strstr(h + 1, "\nhint ")) {
            char kb[64], kk[70], l[300]; size_t ll = strcspn(h + 6, "\n");   /* Record "<public key> <v4|-> [<v6>]" verbatim */
            if (ll >= sizeof l || sscanf(h + 6, "%63s", kb) != 1) continue;
            memcpy(l, h + 6, ll); l[ll] = 0;
            snprintf(kk, sizeof kk, "%s ", kb);
            if (strstr(pb, kk) || pl + ll + 2 > sizeof pb) continue;
            pl += (size_t)snprintf(pb + pl, sizeof pb - pl, "%s\n", l); add++;
        }
        if (add) { m_write(p, pb, pl); printf(T("  %d reachable addresses (from the seed)\n"), add); }
    }
    /* conf: rewrite, preserving only the few entries added manually on this machine */
    sep_join(p, sizeof p, node, "conf");
    static char oc[8192], nc[8192]; char host[100], logp[1300];
    long ol = m_read(p, oc, sizeof oc);
    p_hostname(host, sizeof host);
    for (char *c = host; *c; c++) if (*c == ' ') *c = '_';
    sep_join(logp, sizeof logp, node, "mesh.log");
    const char *ctl = getenv("CUSTHUB_CTL");           /* For testing: use a different control port if an instance is already running on this machine */
    int n = snprintf(nc, sizeof nc, "master %s\nctl %s\nlog %s\nhello %s %s %s\n", master_line, ctl && *ctl ? ctl : CTL_V3, logp, host, p_plat(), CH_VERSION);
    if (repo) n += snprintf(nc + n, sizeof nc - (size_t)n, "github %s\n", repo);
    if (sdns[0]) n += snprintf(nc + n, sizeof nc - (size_t)n, "dnsseed %s\n", sdns);
    if (ol > 0) {
        char *sv = NULL;
        for (char *l = m_tok(oc, "\n", &sv); l; l = m_tok(NULL, "\n", &sv))
            if (!strncmp(l, "relay ", 6) || !strncmp(l, "upnp ", 5) || !strncmp(l, "allow ", 6) || !strncmp(l, "listen ", 7) || !strncmp(l, "announce ", 9) || !strncmp(l, "release_base ", 13) ||
                (!strncmp(l, "proxy ", 6) && !proxy_opt) || (!strncmp(l, "dnsseed ", 8) && !sdns[0]) || !strncmp(l, "dns_server ", 11))
                n += snprintf(nc + n, sizeof nc - (size_t)n, "%s\n", l);
    }
    {   /* Proxy: use --proxy if supplied; if absent from both the command line and conf, detect the installer's proxy (used only if direct access fails, so misconfiguration does no harm) */
        char px[100];
        if (proxy_opt && strcmp(proxy_opt, "off")) { n += snprintf(nc + n, sizeof nc - (size_t)n, "proxy %s\n", proxy_opt); printf(T("  Using proxy %s when direct connections fail (proxy line in conf)\n"), proxy_opt); }
        else if (!proxy_opt && !strstr(nc, "\nproxy ") && !p_sys_proxy(px, sizeof px)) {
            n += snprintf(nc + n, sizeof nc - (size_t)n, "proxy %s\n", px);
            printf(T("  Detected proxy %s on this machine: used when direct connections fail (proxy line in conf; delete it, or reinstall with --proxy off)\n"), px);
        }
    }
    if (!strstr(nc, "\nrelay ")) n += snprintf(nc + n, sizeof nc - (size_t)n, "%s", p_conf_default());
    if (m_write(p, nc, (size_t)n)) { fprintf(stderr, T("cannot write %s\n"), p); return 1; }
    if (!p_user_mode() && !getenv("CUSTHUB_HOME")) {    /* Access on this machine: accounts in the custhub group do not need root (via the daemon on this machine) */
        char gw[200];
        if (p_group_setup(gw, sizeof gw)) printf(T("  %s (only root / administrators can use custhub)\n"), Tx(gw));
        else {
            p_group_share(node, 1); p_group_share(p, 0);
            const char *who = p_invoker();
            if (who && !p_group_user(who, 1, gw, sizeof gw)) printf(T("  Account %s added to the custhub group: log in again to use custhub without sudo\n"), who);
        }
    }

    printf(T("  Registering the system service (%s)\n"), p_service_kind()); fflush(stdout);
    p_service_remove(node, why, sizeof why);           /* Rerun: stop the old instance first */
    if (p_service_install(exe, node, why, sizeof why)) { fprintf(stderr, T("cannot register the service: %s\n"), Tx(why)); return 1; }

    char code[8]; join_code(G.id.ed, code);
    G.quiet = 1;                                        /* The daemon on this machine is normally unreachable for a second or two after a service restart; avoid flooding the screen */
    snprintf(G.dir, sizeof G.dir, "%s", node);
    member_t *me = NULL;
    for (int i = 0; i < t.n; i++) if (!memcmp(t.m[i].ed, G.id.ed, 32)) me = &t.m[i];
    if (me) printf(T("\nThis machine is already a member (%s), no approval needed\n"), me->name);
    else printf(T("\n  Join code: %s\n  Give it to the administrator, who runs: custhub key approve %s <name>\n"), code, code);
    printf(T("  Waiting (up to %d seconds; you can close this, the service keeps waiting in the background)...\n"), wait_s); fflush(stdout);
    char first[400], port[400], lastport[400] = "";
    int64_t end = now_ms() + (int64_t)wait_s * 1000, down_since = now_ms();
    while (now_ms() < end) {
        if (ask_state(node, first, sizeof first, port, sizeof port)) {
            if (now_ms() - down_since > 20000) { fprintf(stderr, T("the service did not start (no local daemon after 20 seconds), see %s\n"), logp); return 1; }
            p_sleep_ms(500); continue;
        }
        down_since = now_ms();
        if (port[0] && strcmp(port, lastport) && !strstr(port, "checking")) { printf("  %s\n", Tx(port)); fflush(stdout); snprintf(lastport, sizeof lastport, "%s", port); }
        if (!strstr(first, "not approved yet")) {
            char nm[64] = ""; sscanf(first, "This node %63[^(]", nm);
            printf(T("\nJoined as %s\n"), nm[0] ? nm : "?");
            return 0;
        }
        p_sleep_ms(1000);
    }
    printf(T("\nNot approved yet (join code %s). The service keeps waiting and joins once approved\n"), code);
    return 0;
}

/* Add the missing PATH entry at service startup (machines upgraded from older installations never ran the new join): only do this if running the executable in the installation directory */
void path_ensure(void)
{
    char self[1200], e1[1200], e2[1200], how[400];
    if (getenv("CUSTHUB_HOME") && !getenv("CUSTHUB_PATH_DIR")) return;
    if (p_self_path(self, sizeof self)) return;
    sep_join(e1, sizeof e1, p_install_dir(), exe_name()); sep_join(e2, sizeof e2, p_user_dir(), exe_name());
    if (strcmp(self, e1) && strcmp(self, e2)) return;
    if (!strcmp(self, e2)) p_set_user_mode(1);
    if (p_path_link(self, 1, how, sizeof how)) logf_("not added to PATH: %s", how);
    if (p_user_mode()) return;
    char node[1200], conf[1300];                        /* Machines with older installations: grant the missing access permissions to the custhub group */
    sep_join(node, sizeof node, p_install_dir(), "node"); sep_join(conf, sizeof conf, node, "conf");
    p_public_dir(p_install_dir()); p_private_dir(node);
    if (!p_group_setup(how, sizeof how)) { p_group_share(node, 1); p_group_share(conf, 0); }
    else logf_("%s", how);
}

/* custhub user add|del <account> | ls: manage which accounts on this machine can use custhub (requires root / administrator privileges) */
int cmd_user(int argc, char **argv)
{
    char why[300], l[2000];
    if (argc == 1 && !strcmp(argv[0], "ls")) {
        if (p_group_list(l, sizeof l)) { printf(T("There is no custhub group yet (only root / administrators can use custhub)\n")); return 0; }
        printf(T("custhub group (sh / connect / ls / pass without root): %s\n"), l[0] ? l : T("(nobody)"));
        return 0;
    }
    if (argc != 2 || (strcmp(argv[0], "add") && strcmp(argv[0], "del"))) {
        fprintf(stderr, T("usage: custhub user add <account> | del <account> | ls\n  accounts in the group can open shells on other machines with this machine's passes, without root: add trusted people only\n")); return 2;
    }
    int add = !strcmp(argv[0], "add");
    if (p_group_user(argv[1], add, why, sizeof why)) { fprintf(stderr, T("%s failed: %s\n"), add ? T("add") : T("remove"), Tx(why)); return 1; }
    printf(add ? T("%s added to the custhub group (takes effect at the next login)\n") : T("%s removed from the custhub group\n"), argv[1]);
    return 0;
}

int cmd_run(int argc, char **argv)
{
    char node[1200];
    if (argc > 0) snprintf(node, sizeof node, "%s", argv[0]);
    else snprintf(node, sizeof node, "%s", node_default());
    return mesh_run(node);
}

int cmd_remove3(int argc, char **argv)
{
    if (argc == 1 && !strcmp(argv[0], "--user")) p_set_user_mode(1);
    else if (argc > 0) { fprintf(stderr, T("usage: custhub remove [--user]\n")); return 2; }
    if (!p_user_mode() && !p_is_admin() && !getenv("CUSTHUB_HOME")) { fprintf(stderr, T("administrator / root rights needed\n")); return 1; }
    const char *dir = p_install_dir();
    char node[1200], why[160];
    sep_join(node, sizeof node, dir, "node");
    G.quiet = 1;
    int fd = ctl_open_raw(node);                       /* First ask the running instance to exit on its own (on Windows, an update starts a new process that ending the task may not stop) */
    if (fd >= 0) { char b[64]; p_send(fd, "QUIT\n", 5); while (p_recv(fd, b, sizeof b) > 0) {} p_close(fd); }
    p_service_remove(node, why, sizeof why);
    char exe[1200], how[400]; sep_join(exe, sizeof exe, dir, exe_name());
    if (!getenv("CUSTHUB_HOME") || getenv("CUSTHUB_PATH_DIR")) p_path_link(exe, 0, how, sizeof how);
    p_sleep_ms(1500);
    int r = p_rmtree(dir);
    printf(r ? T("Service removed; some files in %s are locked and will be deleted after a restart\n") : T("Service removed, deleted %s\n"), dir);
    return 0;
}
