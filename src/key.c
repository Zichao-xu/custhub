/* Control plane: issue passes (design-v3 section 0, item 11). For the master key holder; the private key stays in ssh-agent, and this program only requests a signature
 *   mesh pass <dir> --to all|name-or-public-key,... --svc "sh port:22,3389" [--for name|public-key] [--hours N] [--out file]
 *     --to    Machines accessible (names in the member list or node public keys)
 *     --svc   Allowed services: sh (terminal, command execution, speed tests, also includes file and info)  file (file transfers)  info (read-only network status and logs)  port:*  port:22,3389 (space-separated)
 *     --for   Recipient; omitted = this machine's own node, written directly to <dir>/pass. Machines outside the member list (guests) require a public key
 *     --hours Validity in hours, default 2, no upper limit; 0 = permanent; counted from now (backdate the start by 1 minute in case the peer's clock is slightly fast)
 *     --out   Write to a file (otherwise print to stdout when --for specifies someone else)
 *   After signing, verify with the pass module itself; produce no output if verification fails */
#include "mesh.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int key_of(const char *s, uint8_t out[32], int member_only)
{
    member_t *m = member_find(s);
    if (m) { memcpy(out, m->ed, 32); return 0; }
    if (b64_decode(s, strlen(s), out, 32) != 32) return -1;
    return member_only && !member_by_ed(out) ? -1 : 0;
}

static void utc_fmt(int64_t t, char out[24])
{
    if (t == PASSNEVER) { snprintf(out, 24, "never"); return; }
    time_t tt = (time_t)t;
    struct tm *g = gmtime(&tt);
    if (!g) { snprintf(out, 24, "?"); return; }
    snprintf(out, 24, "%04d-%02d-%02dT%02d:%02d:%02dZ", g->tm_year + 1900, g->tm_mon + 1, g->tm_mday, g->tm_hour, g->tm_min, g->tm_sec);
}

static int ok_svc(const char *s)
{
    char b[200]; snprintf(b, sizeof b, "%s", s);
    char *sv = NULL; int n = 0;
    for (char *t = m_tok(b, " ", &sv); t; t = m_tok(NULL, " ", &sv), n++) {
        if (!strcmp(t, "sh") || !strcmp(t, "file") || !strcmp(t, "info") || !strcmp(t, "port:*") || !strcmp(t, "cmd") || !strcmp(t, "drop")) continue;
        if (strncmp(t, "port:", 5) || !t[5]) return 0;
        for (const char *c = t + 5; *c; c++) if (!((*c >= '0' && *c <= '9') || *c == ',')) return 0;
    }
    return n > 0;
}

size_t pass_sign(const uint8_t who[32], const char *tos, const char *svc, const char *cmd, const char *dir, const char *mode, double hours, char *text, size_t cap, int64_t *until, char *why, size_t wcap)
{
    static char body[PASSMAX], extra[2 * PASSLINE + 128]; static pass_t P;
    char whob[48], fs[24], us[24];
    b64_encode(who, 32, whob);
    int64_t now = wall_ms() / 1000, from = mode ? now : now - 60, u = hours > 0 ? now + (int64_t)(hours * 3600) : PASSNEVER;
    utc_fmt(from, fs); utc_fmt(u, us);
    int el = 0;                                           /* Two optional restriction lines: cmd limits commands, dir limits directories */
    if (cmd && *cmd) el += snprintf(extra + el, sizeof extra - (size_t)el, "cmd %s\n", cmd);
    if (dir && *dir) el += snprintf(extra + el, sizeof extra - (size_t)el, "dir %s\n", dir);
    extra[el] = 0;
    if (mode) {
        uint8_t dst[32], id[16]; char grant[33];
        member_t *m = b64_decode(tos, strlen(tos), dst, 32) == 32 ? member_by_ed(dst) : NULL;
        if (!m || !hours || strchr(tos, ' ')) { snprintf(why, wcap, N_("bad grant")); return 0; }
        if (!strcmp(svc, "revoke")) {
            if (!grant_id_ok(mode)) { snprintf(why, wcap, N_("bad grant")); return 0; }
            memcpy(grant, mode, sizeof grant);
            mode = "revoke";
        } else {
            if (strlen(mode) > 5 || strspn(mode, "abcdefghijklmnopqrstuvwxyz") != strlen(mode)) {
                snprintf(why, wcap, N_("bad grant")); return 0;
            }
            rnd(id, sizeof id);
            for (size_t i = 0; i < sizeof id; i++) snprintf(grant + i * 2, 3, "%02x", id[i]);
        }
        snprintf(extra + el, sizeof extra - (size_t)el, "grant %s %s\ntarget %s\n", grant, mode, m->name);
    }
    int bl = snprintf(body, sizeof body, "custhub-pass v1\nkey %s\nto %s\nsvc %s\n%sfrom %s\nuntil %s\n--end--\n", whob, tos, svc, extra, fs, us);
    if (bl <= 0 || (size_t)bl >= sizeof body || (size_t)bl >= cap) { snprintf(why, wcap, N_("pass too long")); return 0; }

    uint8_t tbs[256], req[512], resp[512], sig[64];
    size_t tn = sshsig_tbs("custhub-pass", (const uint8_t *)body, (size_t)bl, tbs, sizeof tbs);
    size_t rn = agent_sign_req(G.master, tbs, tn, req, sizeof req);
    long an = p_agent_call(req, rn, resp, sizeof resp, why, wcap);
    if (an < 0) return 0;
    if (agent_sign_resp(resp, (size_t)an, sig)) { snprintf(why, wcap, N_("no master key in ssh-agent (unlock first)")); return 0; }
    size_t al = sshsig_armor(G.master, "custhub-pass", sig, text + bl, cap - (size_t)bl);
    if (!al) { snprintf(why, wcap, N_("pass too long")); return 0; }
    memcpy(text, body, (size_t)bl);
    char w2[120];
    if (pass_parse(text, (size_t)bl + al, G.master, &P, w2, sizeof w2) || pass_allows(&P, who, NULL, NULL, now, w2, sizeof w2)) {
        snprintf(why, wcap, N_("the signed pass fails its own check (%s), not written"), w2); return 0;
    }
    if (until) *until = u;
    return (size_t)bl + al;
}

int cmd_pass(int argc, char **argv)
{
    const char *dir = NULL, *to = NULL, *svc = NULL, *forw = NULL, *out = NULL, *cmd = NULL, *rdir = NULL, *mode = NULL; double hours = 2;
    for (int i = 0; i < argc; i++) {
        const char *a = argv[i], *v = i + 1 < argc ? argv[i + 1] : NULL;
        if (!strcmp(a, "--to") && v) { to = v; i++; }
        else if (!strcmp(a, "--svc") && v) { svc = v; i++; }
        else if (!strcmp(a, "--for") && v) { forw = v; i++; }
        else if (!strcmp(a, "--out") && v) { out = v; i++; }
        else if (!strcmp(a, "--hours") && v) { hours = atof(v); i++; }
        else if (!strcmp(a, "--cmd") && v) { cmd = v; i++; }
        else if (!strcmp(a, "--grant") && !mode && i + 1 < argc) mode = argv[++i];
        else if (!strcmp(a, "--path") && v) { rdir = v; i++; }
        else if (!dir && a[0] != '-') dir = a;
        else { dir = NULL; break; }
    }
    if (!dir || !to) {
        fprintf(stderr, T("usage: custhub key pass --to all|machine,... [--svc \"sh file info port:22\" (default sh)] [--for name|key] [--hours N (default 2; 0 = permanent)] [--out file|-]\n"
                 "                       [--cmd \"command\" (the shell runs only this; svc defaults to cmd)] [--path dir (files only in here; with svc file, or drop = upload only)]\n"
                 "  without --for: for this machine, active at once; with --for: saved as <name>.pass, send it over, they install it with custhub pass <file>\n"));
        return 2;
    }
    G.quiet = 1;
    if (mesh_conf_load(dir)) { fprintf(stderr, T("cannot read the node configuration in %s (needs node.key, master in conf, trust)\n"), dir); return 2; }
    if (!(hours >= 0 && hours <= 1e6)) { fprintf(stderr, T("--hours must be 0 (permanent) or a positive number\n")); return 2; }
    if (mode && !svc) svc = !strcmp(mode, "once") ? "drop" : "file";
    if (!svc) svc = cmd ? "cmd" : "sh";
    if (mode) {
        if (!hours || cmd || !strcmp(to, "all") || strchr(to, ',') ||
            (!rdir && (!strcmp(svc, "file") || !strcmp(svc, "drop"))) ||
            (rdir && strcmp(svc, "file") && strcmp(svc, "drop")) ||
            (strcmp(svc,"file") && strcmp(svc,"drop") && strcmp(svc,"status") && strcmp(svc,"photos") && strcmp(svc,"compute") && strcmp(svc,"info"))) {
            fprintf(stderr, T("usage: custhub key pass --to <name> --grant read|write|rw|once --path <directory> [--for <name|key>] [--hours <n>]\n"));
            return 2;
        }
        if (!strcmp(svc, "info") && strcmp(mode, "read")) { fprintf(stderr, "%s\n", T("bad grant")); return 2; }
        if (!strcmp(svc, "photos")) rdir = "photos";
        if (!strcmp(svc, "compute")) rdir = "inbox";
    }
    if (!mode && !ok_svc(svc)) { fprintf(stderr, T("bad --svc: only sh, file, info, cmd, drop, port:*, port:22,3389 (separated by spaces)\n")); return 2; }
    {
        char b[200]; snprintf(b, sizeof b, " %s ", svc);
        int hcmd = strstr(b, " cmd ") != NULL, hdrop = strstr(b, " drop ") != NULL, hfile = strstr(b, " file ") != NULL, hsh = strstr(b, " sh ") != NULL;
        if (hcmd != !!cmd) { fprintf(stderr, T("--cmd and cmd in svc go together\n")); return 2; }
        if (cmd && (strchr(cmd, '\n') || strchr(cmd, '\r') || strlen(cmd) >= PASSLINE)) { fprintf(stderr, T("--cmd must be a single line of at most %d bytes\n"), PASSLINE - 1); return 2; }
        if (hdrop && !rdir) { fprintf(stderr, T("svc drop (drop box) needs --path\n")); return 2; }
        if (rdir && !mode && !hdrop && !hfile) { fprintf(stderr, T("--path only applies to files: svc must have file or drop\n")); return 2; }
        if (rdir && hsh) fprintf(stderr, T("Note: svc contains sh; a shell reaches the whole disk, so --path restricts nothing\n"));
        if (rdir && (strchr(rdir, '\n') || strchr(rdir, '\r') || strlen(rdir) >= PASSLINE)) { fprintf(stderr, T("--path must be a single line of at most %d bytes\n"), PASSLINE - 1); return 2; }
    }

    uint8_t who[32]; char whob[48];
    if (!forw) memcpy(who, G.id.ed, 32);
    else if (key_of(forw, who, 0)) { fprintf(stderr, T("--for %s: neither a member name nor a node key\n"), forw); return 2; }
    b64_encode(who, 32, whob);

    static char tos[PASSTO * 48 + 8];
    size_t tl = 0; int nto = 0;
    if (!strcmp(to, "all")) tl = (size_t)snprintf(tos, sizeof tos, "all");
    else {
        char b[PASSTO * 48]; snprintf(b, sizeof b, "%s", to);
        char *sv = NULL;
        for (char *t = m_tok(b, ",", &sv); t; t = m_tok(NULL, ",", &sv)) {
            uint8_t k[32]; char kb[48];
            if (++nto > PASSTO) { fprintf(stderr, T("--to takes at most %d machines\n"), PASSTO); return 2; }
            if (key_of(t, k, 1)) { fprintf(stderr, T("--to %s: no such member\n"), t); return 2; }
            b64_encode(k, 32, kb);
            tl += (size_t)snprintf(tos + tl, sizeof tos - tl, "%s%s", tl ? " " : "", kb);
        }
    }
    static char text[PASSMAX]; char why[160], us[24], ex[48]; int64_t until;
    size_t len = pass_sign(who, tos, svc, cmd, rdir, mode, hours, text, sizeof text, &until, why, sizeof why);
    if (!len) { fprintf(stderr, T("cannot sign: %s\n"), Tx(why)); return 1; }
    if (mode) {
        pass_t p;
        if (pass_parse(text, len, G.master, &p, why, sizeof why)) return 1;
        fprintf(stderr, "  --grant %s  (%s)\n", p.grant, grant_mode(&p));
    }
    utc_fmt(until, us);
    if (until == PASSNEVER) snprintf(ex, sizeof ex, T("permanent")); else snprintf(ex, sizeof ex, T("until %s"), us);
    char path[1300];
    if (!forw && !out) {                                  /* For this machine: save in its pass store (multiple passes can coexist) */
        if (pass_store(text, len, path, sizeof path)) { fprintf(stderr, T("cannot store it: %s\n"), path); return 1; }
        fprintf(stderr, T("Pass -> this machine (%s): access to %s, services %s, %s\n"), path, to, svc, ex);
        return 0;
    }
    if (forw && !out) {                                   /* For others: save as <name>.pass by default (guest-<first 6 characters>.pass if specified by public key) */
        member_t *fm = member_find(forw); int named = fm != NULL;
        if (named) snprintf(path, sizeof path, "%s.pass", fm->name);
        else { char sh6[8]; snprintf(sh6, sizeof sh6, "%.6s", whob); for (char *c = sh6; *c; c++) if (*c == '/' || *c == '+') *c = '_';
               snprintf(path, sizeof path, "guest-%s.pass", sh6); }
        out = path;
    }
    if (out && strcmp(out, "-")) {
        if (m_write(out, text, len)) { fprintf(stderr, T("cannot write %s\n"), out); return 1; }
        fprintf(stderr, T("Pass -> %s: for %s, access to %s, services %s, %s\n"), out, forw ? forw : T("this machine"), to, svc, ex);
        if (forw) fprintf(stderr, T("  Send this file over; they run: custhub pass %s\n"), out);
    } else fwrite(text, 1, len, stdout);
    return 0;
}

/* ===================== custhub key: administration (master key holder) =====================
 *   key unlock [hours]       Passphrase -> load the master key into ssh-agent (default permanent = until locked or ssh-agent exits, time-limited if hours are given; same derivation as passkey.py, master key unchanged)
 *   key lock | status
 *   key pending              Check-ins received by each reachable node (query signed on the spot with the master key), including join codes
 *   key approve <join-code> <name>    Approve: add a node line to the member list, increment version by 1, sign, and hand to this machine's node for propagation over links
 *   key remove <name> | ls
 *   key pass ...             Sign a pass (same as mesh pass, directory defaults to this machine's node)
 *   key seed [--github repo] [--out file]    Seed custhub3.seed (master public key + repo + current member list); for initial network setup with no nodes yet, use --trust member-list --master master-public-key
 *   key sign-trust <member-list-body> [--master master-public-key] [--out file]    Initial network setup: sign the first member list
 *   key release <version> <custhub3-version-platform file>... [--only "name ..."] [--out file]    Sign the release manifest custhub3.release
 *   Common option --dir <node-dir>: defaults to node under the installation directory; the CUSTHUB_PASSPHRASE environment variable can supply the passphrase (for testing) */
#include "vendor/monocypher-ed25519.h"

long agent_sshsig(const char *ns, const uint8_t *msg, size_t n, char *armor, size_t cap, char *why, size_t wcap)
{
    uint8_t tbs[256], req[512], resp[512], sig[64];
    size_t tn = sshsig_tbs(ns, msg, n, tbs, sizeof tbs);
    size_t rn = agent_sign_req(G.master, tbs, tn, req, sizeof req);
    long an = p_agent_call(req, rn, resp, sizeof resp, why, wcap);
    if (an < 0) return -1;
    if (agent_sign_resp(resp, (size_t)an, sig)) { snprintf(why, wcap, N_("no master key in ssh-agent (run custhub key unlock first)")); return -1; }
    size_t al = sshsig_armor(G.master, ns, sig, armor, cap);
    if (!al) { snprintf(why, wcap, N_("signature too long")); return -1; }
    return (long)al;
}

static void master_line(char *out, size_t cap)
{
    uint8_t kb[51]; char b[100];
    b64_encode(kb, ssh_keyblob(G.master, kb), b);
    snprintf(out, cap, "ssh-ed25519 %s custhub-master", b);
}

/* The CLI and peer downloads export the same signed list. Neither a release
 * repository nor a DNS fallback is needed to bootstrap from a trusted file. */
char *seed_make(const char *repo, const char *dns, const char *entry, size_t *len)
{
    if (!G.trust.tlen) return NULL;
    char ml[200]; master_line(ml, sizeof ml);
    if (!repo || !strcmp(repo, "-")) repo = "";
    if (!dns || !strcmp(dns, "-")) dns = "";
    if (strlen(repo) >= sizeof G.github || strlen(dns) >= sizeof G.dnsseed ||
        strpbrk(repo, "\r\n") || strpbrk(dns, "\r\n")) return NULL;
    static char hs[MAXM * 200];
    size_t hn = hints_text(hs, sizeof hs, entry);
    if (entry && !hn) return NULL;
    char gh[sizeof G.github + sizeof "github \n"] = "", dl[sizeof G.dnsseed + sizeof "dns \n"] = "";
    if (*repo) snprintf(gh, sizeof gh, "github %s\n", repo);
    if (*dns) snprintf(dl, sizeof dl, "dns %s\n", dns);
    size_t cap = sizeof ml + sizeof gh + sizeof dl + sizeof "custhub-seed v1\nmaster \n--trust--\n" + hn + G.trust.tlen;
    char *s = malloc(cap);
    if (!s) return NULL;
    int n = snprintf(s, cap, "custhub-seed v1\nmaster %s\n%s%s%s--trust--\n", ml, gh, dl, hs);
    if (n < 0 || (size_t)n + G.trust.tlen > cap) { free(s); return NULL; }
    memcpy(s + n, G.trust.text, G.trust.tlen);
    *len = (size_t)n + G.trust.tlen;
    return s;
}

/* Member list: remove / add one line, increment version by 1, sign, and hand to this machine's node */
static int trust_edit(const char *dir, const char *drop_name, const char *add_line)
{
    static char t[MAXTEXT], body[MAXTEXT], out[MAXTEXT + 2048], why[160];
    char p[600]; snprintf(p, sizeof p, "%s/trust", dir);
    long n = m_read(p, t, sizeof t);
    char *end = n > 0 ? strstr(t, "\n--end--\n") : NULL;
    if (!end) { fprintf(stderr, T("cannot read the local member list %s\n"), p); return 1; }
    *end = 0;
    char *nl = strchr(t, '\n');
    size_t bl = (size_t)snprintf(body, sizeof body, "custhub-mesh-trust %ld\n", G.trust.ver + 1);
    for (char *l = nl ? nl + 1 : NULL, *nx; l && *l; l = nx) {
        nx = strchr(l, '\n'); if (nx) *nx++ = 0;
        char kind[16], nm[40];
        if (drop_name && sscanf(l, "%15s %39s", kind, nm) == 2 && !strcmp(nm, drop_name)) continue;
        char kb[64];                                    /* The member list only defines membership and is published with the seed; also strip addresses and machine names (host=) from the old format */
        if (sscanf(l, "%15s %39s %63s", kind, nm, kb) == 3 && (!strcmp(kind, "relay") || !strcmp(kind, "node"))) {
            bl += (size_t)snprintf(body + bl, sizeof body - bl, "node %s %s\n", nm, kb);
            continue;
        }
        bl += (size_t)snprintf(body + bl, sizeof body - bl, "%s\n", l);
    }
    if (add_line) bl += (size_t)snprintf(body + bl, sizeof body - bl, "%s\n", add_line);
    bl += (size_t)snprintf(body + bl, sizeof body - bl, "--end--\n");
    long al = agent_sshsig("custhub-mesh-trust", (const uint8_t *)body, bl, out + bl, sizeof out - bl, why, sizeof why);
    if (al < 0) { fprintf(stderr, T("cannot sign: %s\n"), Tx(why)); return 1; }
    memcpy(out, body, bl);
    size_t tl = bl + (size_t)al;
    static char b64[(MAXTEXT + 2048) * 4 / 3 + 16], line[(MAXTEXT + 2048) * 4 / 3 + 32], resp[512];
    b64_encode((const uint8_t *)out, tl, b64);
    snprintf(line, sizeof line, "TRUSTPUT %s", b64);
    if (ctl_req(dir, line, resp, sizeof resp) < 0) { fprintf(stderr, T("cannot reach the local node (%s)\n"), dir); return 1; }
    printf("%s", resp);
    return strncmp(resp, "OK", 2) ? 1 : 0;
}

/* Pending approvals at each reachable node: one "<reachable-node> <public-key> <time> <source> <self-reported-info>" per line */
static long pending_text(const char *dir, char *out, size_t cap)
{
    char q[64], why[160]; static char t[2048], b64[3000], line[3100];
    int ql = snprintf(q, sizeof q, "custhub-mesh-pending %lld\n", (long long)(wall_ms() / 1000));
    long al = agent_sshsig("custhub-mesh-pending", (const uint8_t *)q, (size_t)ql, t + ql, sizeof t - (size_t)ql, why, sizeof why);
    if (al < 0) { fprintf(stderr, T("cannot sign: %s\n"), Tx(why)); return -1; }
    memcpy(t, q, (size_t)ql);
    b64_encode((const uint8_t *)t, (size_t)ql + (size_t)al, b64);
    snprintf(line, sizeof line, "PENDQ %s", b64);
    long n = ctl_req(dir, line, out, cap);
    if (n < 0) fprintf(stderr, T("cannot reach the local node (%s)\n"), dir);
    return n;
}

static int key_unlock(double hours, int no_node)          /* no_node: no node yet; skip the master public key comparison and print the derived key */
{
    char ph[1024];
    const char *e = getenv("CUSTHUB_PASSPHRASE");
    if (e) snprintf(ph, sizeof ph, "%s", e);
    else if (p_read_secret(T("Passphrase: "), ph, sizeof ph)) { fprintf(stderr, T("no passphrase read\n")); return 1; }
    uint8_t seed[32], s2[32], sk[64], pk[32];
    printf(T("Deriving the master key (takes a few seconds)...\n")); fflush(stdout);
    int r = passphrase_seed(ph, "ssh", seed);
    memset(ph, 0, sizeof ph);
    if (r) { fprintf(stderr, T("bad passphrase: at least 8 words\n")); return 1; }
    memcpy(s2, seed, 32);
    crypto_ed25519_key_pair(sk, pk, s2);                  /* Erases s2 */
    if (no_node) { memcpy(G.master, pk, 32); char ml[200]; master_line(ml, sizeof ml); printf(T("Master public key (no node yet, not compared): %s\n"), ml); }
    else if (memcmp(pk, G.master, 32)) { memset(seed, 0, 32); memset(sk, 0, 64); fprintf(stderr, T("this passphrase gives a different master key than the local member list uses, not loaded\n")); return 1; }
    uint8_t req[300], resp[64]; char why[160];
    size_t rn = agent_add_req(seed, pk, "custhub-master", (uint32_t)(hours * 3600), req, sizeof req);
    long an = p_agent_call(req, rn, resp, sizeof resp, why, sizeof why);
    memset(seed, 0, 32); memset(sk, 0, 64); memset(req, 0, sizeof req);
    if (an < 0) { fprintf(stderr, T("cannot load it into ssh-agent: %s\n"), Tx(why)); return 1; }
    if (an < 1 || resp[0] != 6) { fprintf(stderr, T("ssh-agent refused it\n")); return 1; }
    if (hours > 0) printf(T("Unlocked for %g hours\n"), hours); else printf(T("Unlocked (permanent, until locked or ssh-agent exits)\n"));
    return 0;
}

static int key_lock(void)
{
    uint8_t req[128], resp[64]; char why[160];
    size_t rn = agent_remove_req(G.master, req, sizeof req);
    long an = p_agent_call(req, rn, resp, sizeof resp, why, sizeof why);
    if (an < 0) { fprintf(stderr, T("cannot reach ssh-agent: %s\n"), Tx(why)); return 1; }
    printf(an >= 1 && resp[0] == 6 ? T("Locked\n") : T("It was not unlocked\n"));
    return 0;
}

static int key_status(void)
{
    uint8_t req[16]; static uint8_t resp[65536]; char why[160];
    size_t rn = agent_list_req(req, sizeof req);
    long an = p_agent_call(req, rn, resp, sizeof resp, why, sizeof why);
    if (an < 0) { printf(T("Locked (%s)\n"), Tx(why)); return 1; }
    int on = agent_list_has(resp, (size_t)an, G.master);
    printf(on ? T("Unlocked\n") : T("Locked\n"));
    return on ? 0 : 1;
}

static int key_release(int argc, char **argv)
{
    const char *ver = argc > 0 ? argv[0] : NULL, *only = NULL, *out = NULL;
    static char body[16384], text[20000], why[160];
    if (!ver) { fprintf(stderr, T("usage: custhub key release <version> <custhub3-version-platform file>... [--only \"name ...\"] [--out file]\n")); return 2; }
    size_t bl = (size_t)snprintf(body, sizeof body, "custhub-rel v1\nversion %s\nsigned %lld\n", ver, (long long)(wall_ms() / 1000));
    for (int i = 1; i < argc; i++) if (!strcmp(argv[i], "--only") && i + 1 < argc) only = argv[i + 1];
    if (only) bl += (size_t)snprintf(body + bl, sizeof body - bl, "only %s\n", only);
    int nf = 0;
    char pre[64]; snprintf(pre, sizeof pre, "custhub3-%s-", ver);
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--only") || !strcmp(argv[i], "--out") || !strcmp(argv[i], "--master")) { if (!strcmp(argv[i], "--out")) out = argv[i + 1]; i++; continue; }
        const char *b = strrchr(argv[i], '/'); b = b ? b + 1 : argv[i];
        const char *bs = strrchr(b, '\\'); if (bs) b = bs + 1;
        if (strncmp(b, pre, strlen(pre))) { fprintf(stderr, T("%s: the file name must be %s<platform>[.exe]\n"), argv[i], pre); return 2; }
        char plat[40]; snprintf(plat, sizeof plat, "%s", b + strlen(pre));
        size_t pl = strlen(plat); if (pl > 4 && !strcmp(plat + pl - 4, ".exe")) plat[pl - 4] = 0;
        FILE *f = fopen(argv[i], "rb");
        if (!f) { fprintf(stderr, T("cannot read %s\n"), argv[i]); return 1; }
        crypto_sha512_ctx c; crypto_sha512_init(&c);
        static uint8_t buf[65536]; size_t k; long tot = 0;
        while ((k = fread(buf, 1, sizeof buf, f)) > 0) { crypto_sha512_update(&c, buf, k); tot += (long)k; }
        fclose(f);
        uint8_t h[64]; crypto_sha512_final(&c, h);
        bl += (size_t)snprintf(body + bl, sizeof body - bl, "file %s %ld ", plat, tot);
        for (int j = 0; j < 64; j++) bl += (size_t)snprintf(body + bl, sizeof body - bl, "%02x", h[j]);
        bl += (size_t)snprintf(body + bl, sizeof body - bl, "\n");
        nf++;
    }
    if (!nf) { fprintf(stderr, T("no program files given\n")); return 2; }
    bl += (size_t)snprintf(body + bl, sizeof body - bl, "--end--\n");
    long al = agent_sshsig("custhub-rel", (const uint8_t *)body, bl, text + bl, sizeof text - bl, why, sizeof why);
    if (al < 0) { fprintf(stderr, T("cannot sign: %s\n"), Tx(why)); return 1; }
    memcpy(text, body, bl);
    if (out) { if (m_write(out, text, bl + (size_t)al)) { fprintf(stderr, T("cannot write %s\n"), out); return 1; } fprintf(stderr, T("Release manifest %s -> %s (%d platforms)\n"), ver, out, nf); }
    else fwrite(text, 1, bl + (size_t)al, stdout);
    return 0;
}

/* Auto-number A-1, A-2 ...: take the larger of the highest A-N in the member list and the number recorded on this machine (never reuse removed numbers), then add 1 */
#define NUMPFX "A-"
static int next_number(const char *dir)
{
    int mx = 0; char p[1300], t[64];
    for (int i = 0; i < G.trust.n; i++) {
        const char *nm = G.trust.m[i].name; char *e;
        if (!strncmp(nm, NUMPFX, 2)) { long v = strtol(nm + 2, &e, 10); if (!*e && v > mx) mx = (int)v; }
    }
    snprintf(p, sizeof p, "%s/numbers", dir);
    if (m_read(p, t, sizeof t) > 0) { int v = atoi(t); if (v > mx) mx = v; }
    return mx + 1;
}
static void number_used(const char *dir, const char *name)
{
    char *e; if (strncmp(name, NUMPFX, 2)) return;
    long v = strtol(name + 2, &e, 10); if (*e || v <= 0) return;
    char p[1300], t[64]; snprintf(p, sizeof p, "%s/numbers", dir);
    if (m_read(p, t, sizeof t) > 0 && atoi(t) >= v) return;
    int n = snprintf(t, sizeof t, "%ld\n", v); m_write(p, t, (size_t)n);
}
static void host_clean(const char *in, char *out, size_t cap)   /* Machine name note: keep only letters, digits, - _ . */
{
    size_t o = 0;
    for (; *in && o + 1 < cap; in++) if ((*in >= 'a' && *in <= 'z') || (*in >= 'A' && *in <= 'Z') || (*in >= '0' && *in <= '9') || *in == '-' || *in == '_' || *in == '.') out[o++] = *in;
    out[o] = 0;
}

int cmd_key(int argc, char **argv)
{
    char dir[1200] = "";
    int k = 0; char *av[64];
    for (int i = 0; i < argc && k < 63; i++) {
        if (!strcmp(argv[i], "--dir") && i + 1 < argc) { snprintf(dir, sizeof dir, "%s", argv[++i]); continue; }
        av[k++] = argv[i];
    }
    av[k] = NULL;
    if (!dir[0]) snprintf(dir, sizeof dir, "%s", node_default());
    const char *c = k ? av[0] : "";
    if (!strcmp(c, "pass")) {                            /* Same as mesh pass, directory defaults to this machine's node */
        char *pv[66]; int pn = 0; pv[pn++] = dir;
        for (int i = 1; i < k; i++) pv[pn++] = av[i];
        return cmd_pass(pn, pv);
    }
    G.quiet = 1;
    /* Initial network setup: unlock / sign-trust / seed work even without a node (master public key supplied via --master or derived by unlock) */
    const char *mopt = NULL, *topt = NULL;
    for (int i = 1; i + 1 < k; i++) { if (!strcmp(av[i], "--master")) mopt = av[i + 1]; else if (!strcmp(av[i], "--trust")) topt = av[i + 1]; }
    if (mopt && ssh_pub(mopt, G.master)) { fprintf(stderr, T("bad --master (expected \"ssh-ed25519 AAAA...\")\n")); return 2; }
    if (!strcmp(c, "sign-trust") || (!strcmp(c, "seed") && topt)) {
        if (!mopt) { char p[1300], t[4096]; snprintf(p, sizeof p, "%s/conf", dir);
                     char *m = m_read(p, t, sizeof t) > 0 ? strstr(t, "master ") : NULL;
                     if (!m || ssh_pub(m + 7, G.master)) { fprintf(stderr, T("--master \"ssh-ed25519 ...\" needed (or master in the local node's conf)\n")); return 2; } }
        if (!strcmp(c, "sign-trust")) {
            const char *in = k > 1 ? av[1] : NULL, *out = NULL;
            for (int i = 1; i + 1 < k; i++) if (!strcmp(av[i], "--out")) out = av[i + 1];
            static char body[MAXTEXT], text[MAXTEXT + 2048]; char why[160];
            long n = in ? m_read(in, body, sizeof body) : -1;
            if (n <= 0 || strncmp(body, "custhub-mesh-trust ", 19) || n < 9 || strcmp(body + n - 8, "--end--\n")) {
                fprintf(stderr, T("usage: custhub key sign-trust <member list file> [--master key] [--out file]\n  content: first line custhub-mesh-trust <version>, then node <name> <key> [<address:8444>] per line (an address = seed hint), last line --end--\n")); return 2; }
            long al = agent_sshsig("custhub-mesh-trust", (const uint8_t *)body, (size_t)n, text + n, sizeof text - (size_t)n, why, sizeof why);
            if (al < 0) { fprintf(stderr, T("cannot sign: %s\n"), Tx(why)); return 1; }
            memcpy(text, body, (size_t)n);
            static trust_t t;
            if (mtrust_parse(text, (size_t)n + (size_t)al, &t, G.master)) { fprintf(stderr, T("the signed member list fails its own check (bad format? names may only contain letters, digits, _ and -)\n")); return 1; }
            if (out) { if (m_write(out, text, (size_t)n + (size_t)al)) { fprintf(stderr, T("cannot write %s\n"), out); return 1; } fprintf(stderr, T("Member list v%ld (%d members) -> %s\n"), t.ver, t.n, out); }
            else fwrite(text, 1, (size_t)n + (size_t)al, stdout);
            return 0;
        }
        static char t[MAXTEXT];
        long tn = m_read(topt, t, sizeof t);
        if (tn <= 0 || mtrust_parse(t, (size_t)tn, &G.trust, G.master)) { fprintf(stderr, T("%s is not a member list signed by the master key\n"), topt); return 1; }
        goto loaded;
    }
    int agent_only = !strcmp(c, "unlock") || !strcmp(c, "lock") || !strcmp(c, "status");
    if (mopt && (agent_only || !strcmp(c, "release"))) goto loaded;   /* Operations requiring only the master public key: no node needed if --master is given */
    if (!strcmp(c, "unlock") && !mopt) {                 /* No node yet: unlock loads the key directly and prints the derived master public key */
        char p[1300], t[4096]; snprintf(p, sizeof p, "%s/conf", dir);
        if (m_read(p, t, sizeof t) <= 0) return key_unlock(k > 1 ? atof(av[1]) : 0, 1);
    }
    if (mesh_conf_load(dir)) {
        /* Unlock / lock / check status need only the master public key in conf; the member list need not exist yet */
        char p[1300], t[4096]; snprintf(p, sizeof p, "%s/conf", dir);
        char *m = m_read(p, t, sizeof t) > 0 ? strstr(t, "master ") : NULL;
        if (!agent_only || !m || ssh_pub(m + 7, G.master)) { fprintf(stderr, T("cannot read the local node %s (run custhub join first, or use --dir)\n"), dir); return 2; }
    }
loaded:
    if (!strcmp(c, "unlock")) return key_unlock(k > 1 && av[1][0] != '-' ? atof(av[1]) : 0, 0);
    if (!strcmp(c, "lock")) return key_lock();
    if (!strcmp(c, "status")) return key_status();
    if (!strcmp(c, "revoke")) {
        if (k != 3 || !grant_id_ok(av[2])) { fprintf(stderr, T("usage: custhub key revoke <name> <grant>\n")); return 2; }
        return grant_revoke(dir, av[1], av[2]);
    }
    if (!strcmp(c, "release")) return key_release(k - 1, av + 1);
    if (!strcmp(c, "ls")) {
        printf(T("Member list v%ld (%d members)\n"), G.trust.ver, G.trust.n);
        for (int i = 0; i < G.trust.n; i++) {
            char code[8], b[48]; join_code(G.trust.m[i].ed, code); b64_encode(G.trust.m[i].ed, 32, b);
            printf("  %-14s %s  %-18s %s%s%s\n", G.trust.m[i].name, code, G.trust.m[i].host[0] ? G.trust.m[i].host : "-", b, G.trust.m[i].relay ? T("  seed ") : "", G.trust.m[i].relay ? G.trust.m[i].addr : "");
        }
        return 0;
    }
    if (!strcmp(c, "seed")) {
        const char *repo = G.github[0] ? G.github : NULL, *out = NULL, *dns = G.dnsseed[0] ? G.dnsseed : NULL, *entry = NULL;
        for (int i = 1; i + 1 < k; i++) { if (!strcmp(av[i], "--github")) repo = av[++i]; else if (!strcmp(av[i], "--out")) out = av[++i]; else if (!strcmp(av[i], "--dns")) dns = av[++i]; else if (!strcmp(av[i], "--entry")) entry = av[++i]; }
        size_t len;
        char *s = seed_make(repo, dns, entry, &len);
        if (!s) {
            if (entry) fprintf(stderr, T("%s: no reachable address, the seed would have no entry\n"), entry);
            else fprintf(stderr, T("bad arguments\n"));
            return 1;
        }
        int failed = out ? m_write(out, s, len) != 0 : fwrite(s, 1, len, stdout) != len;
        free(s);
        if (failed) { if (out) fprintf(stderr, T("cannot write %s\n"), out); return 1; }
        if (out) fprintf(stderr, T("Seed -> %s (member list v%ld)\n"), out, G.trust.ver);
        return 0;
    }
    if (!strcmp(c, "pending") || !strcmp(c, "approve")) {
        static char t[65536];
        if (!strcmp(c, "approve") && (k < 2 || k > 3 || (k == 3 && !member_name_ok(av[2])))) { fprintf(stderr, T("usage: custhub key approve <join code> [name (letters, digits, _ -, at most 31; omitted = numbered %sN)]\n"), NUMPFX); return 2; }
        if (pending_text(dir, t, sizeof t) < 0) return 1;
        char want[8] = "";
        if (k >= 2) { for (int i = 0, o = 0; av[1][i] && o < 7; i++) { char ch = av[1][i]; if (ch == '-') continue; if (ch >= 'a' && ch <= 'z') ch -= 32; want[o++] = ch; if (o == 3) want[o++] = '-'; } }
        char hit[48] = "", hhost[64] = ""; int shown = 0;
        char *sv = NULL;
        for (char *l = m_tok(t, "\n", &sv); l; l = m_tok(NULL, "\n", &sv)) {
            char rly[40], edb[64], ts[24], from[80], info[300] = "";
            if (sscanf(l, "%39s %63s %23s %79s %299[^\n]", rly, edb, ts, from, info) < 4) { if (l[0] == '#') fprintf(stderr, "%s\n", l); continue; }
            uint8_t ed[32]; char code[8];
            if (b64_decode(edb, strlen(edb), ed, 32) != 32 || member_by_ed(ed)) continue;
            join_code(ed, code);
            if (!strcmp(c, "pending")) { printf(T("  %s  %s  from %s (via %s)  %s\n"), code, edb, from, rly, info); shown++; }
            else if (!strcmp(code, want)) { snprintf(hit, sizeof hit, "%s", edb); char h0[64] = ""; sscanf(info, "%63s", h0); host_clean(h0, hhost, sizeof hhost); }
        }
        if (!strcmp(c, "pending")) { if (!shown) printf(T("Nothing waiting for approval\n")); return 0; }
        if (!hit[0]) { fprintf(stderr, T("no machine with join code %s is waiting (see custhub key pending)\n"), want); return 1; }
        char nm[40];
        if (k == 3) snprintf(nm, sizeof nm, "%s", av[2]); else snprintf(nm, sizeof nm, NUMPFX "%d", next_number(dir));
        if (member_by_name(nm)) { fprintf(stderr, T("the name %s is already taken\n"), nm); return 1; }
        char line[200]; snprintf(line, sizeof line, "node %s %s", nm, hit);
        int r = trust_edit(dir, NULL, line);
        if (!r) { number_used(dir, nm); printf(T("Approved %s (join code %s%s%s), the new member list is spreading over the links\n"), nm, want, hhost[0] ? T(", host ") : "", hhost); }
        return r;
    }
    if (!strcmp(c, "rename")) {                          /* Rename: public key unchanged */
        member_t *m = k == 3 ? member_find(av[1]) : NULL;
        if (!m || !member_name_ok(av[2])) { fprintf(stderr, T("usage: custhub key rename <member name or alias> <new name (letters, digits, _ -, at most 31)>\n")); return 2; }
        if (member_by_name(av[2])) { fprintf(stderr, T("the name %s is already taken\n"), av[2]); return 1; }
        char was[32]; snprintf(was, sizeof was, "%s", m->name); av[1] = was;
        char kb[48], line[240]; b64_encode(m->ed, 32, kb);
        snprintf(line, sizeof line, "node %s %s", av[2], kb);
        int r = trust_edit(dir, av[1], line);
        if (!r) { number_used(dir, av[2]); printf(T("%s renamed to %s\n"), av[1], av[2]); }
        return r;
    }
    if (!strcmp(c, "remove")) {
        member_t *m = k == 2 ? member_find(av[1]) : NULL;
        if (!m) { fprintf(stderr, T("usage: custhub key remove <member name or alias>\n")); return 2; }
        char nm[32]; snprintf(nm, sizeof nm, "%s", m->name);
        return trust_edit(dir, nm, NULL);
    }
    fprintf(stderr, T("usage: custhub key unlock [hours (omitted = permanent)] | lock | status | pending | approve <join code> [name] | rename <name> <new name> | remove <name> | ls\n"
                 "                  | pass ... | seed [--github repository] [--entry name,...] [--trust list --master key] [--out file]\n"
                 "                  | sign-trust <member list> [--master key] [--out file] | release <version> <file>... [--only ...] [--out file]   [--dir node directory]\n"));
    return 2;
}
