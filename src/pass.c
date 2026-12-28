/* Pass module (design-v3 section 0, rule 11): pure checks, no network or system access, no global state reads
 *   Inputs: raw pass, master public key, who is using it, target node, requested service, current time -> allow / deny + reason
 *   Alongside the identity layer, below the connectivity layer: connectivity asks "can it join the network / should we relay for it", services ask "can it use this service"
 *
 * Format (same as the member list: body ends with --end--, followed by a signature from ssh-keygen -Y sign -n custhub-pass):
 *   custhub-pass v1
 *   key   <initiating node's public key in base64>
 *   to    all | <node public key in base64> ...
 *   svc   sh file info port:* port:22,3389 cmd drop   (any combination, space-separated)
 *   cmd   <one command>                   (optional; required only if svc includes cmd: the shell can run only this command, like OpenSSH's ForceCommand)
 *   dir   <directory>                     (optional; file service confined to this directory: file = read/write, drop = upload new files only)
 *   from  2026-11-19T18:00:00Z           (UTC)
 *   until 2026-11-19T20:00:00Z | never   (no duration limit; never = permanent)
 *   --end--
 *   -----BEGIN SSH SIGNATURE----- ... (master key) */
#include "mesh.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PNS "custhub-pass"

int sshsig_verify(const char *armored, const uint8_t *msg, size_t mlen, const char *ns, uint8_t (*keys)[32], int nkeys);

/* "YYYY-MM-DDTHH:MM:SSZ" -> seconds since 1970; return -1 if invalid */
static int64_t utc_parse(const char *s)
{
    int y, mo, d, h, mi, se; char z;
    if (strlen(s) != 20 || sscanf(s, "%4d-%2d-%2dT%2d:%2d:%2d%c", &y, &mo, &d, &h, &mi, &se, &z) != 7 || z != 'Z') return -1;
    if (y < 2000 || y > 9999 || mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || se > 59 || h < 0 || mi < 0 || se < 0) return -1;
    y -= mo <= 2;                                      /* Gregorian day count (days_from_civil algorithm) */
    int64_t era = y / 400, yoe = y - era * 400;
    int64_t doy = (153 * (mo + (mo > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    int64_t days = era * 146097 + doe - 719468;
    return days * 86400 + h * 3600 + mi * 60 + se;
}

/* New restrictions are mandatory signed lines. Older readers reject the entire pass. */
int grant_id_ok(const char *id)
{
    return id && strlen(id) == 32 && strspn(id, "0123456789abcdef") == 32;
}

static const struct { const char *mode; int rights; } modes[] = {
    { "read", GR_READ }, { "write", GR_WRITE }, { "rw", GR_READ | GR_WRITE },
    { "once", GR_WRITE | GR_ONCE }, { "hash", 0 }, { "revoke", 0 }
};

const char *grant_mode(const pass_t *p)
{
    if (!p->grant[0]) return "";
    if (!strcmp(p->svc, "revoke")) return "revoke";
    for (size_t i = 0; i < sizeof modes / sizeof *modes; i++)
        if (modes[i].rights == p->rights) return modes[i].mode;
    return "";
}

/* CLI, MCP and WebAssembly share this mapping. Targets independently
 * verify the signed request and current local permissions. */
const grant_spec_t grant_ops[GA_COUNT] = {
    [GA_CAPS] = {"capabilities", "caps"}, [GA_STATUS] = {"device", "status"},
    [GA_GET] = {"pull", "file"}, [GA_PUT] = {"send", "file"},
    [GA_RECEIPT] = {"receipt", "file"}, [GA_HASH] = {"hash", "file"},
    [GA_NET] = {"netcheck", "net"}, [GA_LOGS] = {"log", "logs"}, [GA_LIST] = {"files", "file"}
};

int grant_supports(int op, const char *service, const char *mode)
{
    int file = !strcmp(service, "file"), photo = !strcmp(service, "photos");
    int read = !strcmp(mode, "read") || !strcmp(mode, "rw");
    int write = !strcmp(mode, "write") || !strcmp(mode, "rw");
    switch (op) {
    case GA_CAPS: return strcmp(service, "revoke") != 0;
    case GA_LIST: return file && read;
    case GA_GET: return (file || photo) && read;
    case GA_PUT: case GA_RECEIPT: return ((file || photo) && write) || !strcmp(service, "drop");
    case GA_HASH: return !strcmp(service, "compute");
    case GA_STATUS: return !strcmp(service, "status");
    case GA_NET: case GA_LOGS: return !strcmp(service, "info");
    default: return 0;
    }
}

int grant_cursor(const char *arg)
{
    if (!arg || !*arg || strlen(arg) > 20 || arg[strspn(arg, "0123456789")]) return 0;
    while (*arg == '0') arg++;
    size_t n = strlen(arg);
    return n < 19 || (n == 19 && strcmp(arg, "9223372036854775807") <= 0);
}

int grant_line(int op, const char *arg, char *line, size_t cap)
{
    if (!arg) arg = "";
    if (strpbrk(arg, "\r\n")) return -1;
    int n;
    switch (op) {
    case GA_LIST:
        if (*arg && !grant_cursor(arg)) return -1;
        n = snprintf(line, cap, "LIST%s%s\n", *arg ? " " : "", arg); break;
    case GA_GET: case GA_HASH:
        n = snprintf(line, cap, "%s\n%s\n", op == GA_GET ? "GET" : "HASH", arg); break;
    case GA_RECEIPT:
        if (!grant_id_ok(arg)) return -1;
        n = snprintf(line, cap, "STATUS %s\n", arg); break;
    default: return 0;
    }
    return n < 0 || (size_t)n >= cap ? -1 : n;
}

static int info_req(const char *req)
{
    return !strncmp(req, "net:", 4) || !strncmp(req, "logs:", 5);
}

int grant_req(const char *req)
{
    const char *id = strchr(req, ':');
    return id && grant_id_ok(id + 1) && (info_req(req) || !strncmp(req, "file:", 5) ||
        !strncmp(req, "status:", 7) || !strncmp(req, "revoke:", 7) || !strncmp(req, "caps:", 5));
}

static int svc_ok(const char *line, const char *req);
static int why_(char *why, size_t wcap, const char *m) { if (why) snprintf(why, wcap, "%s", m); return -1; }

int pass_parse(const char *text, size_t len, const uint8_t master[32], pass_t *p, char *why, size_t wcap)
{
    static char buf[PASSMAX + 1];
    if (len > PASSMAX) return why_(why, wcap, N_("pass too long"));
    memcpy(buf, text, len); buf[len] = 0;
    if (strncmp(buf, PNS " v1\n", strlen(PNS) + 4)) return why_(why, wcap, N_("not a pass"));
    char *end = strstr(buf, "\n--end--\n");
    if (!end) return why_(why, wcap, N_("pass is incomplete"));
    size_t dlen = (size_t)(end - buf) + 9;
    uint8_t mk[1][32]; memcpy(mk[0], master, 32);
    if (!sshsig_verify(buf + dlen, (const uint8_t *)buf, dlen, PNS, mk, 1)) return why_(why, wcap, N_("bad pass signature"));
    memset(p, 0, sizeof *p);
    p->from = p->until = -1;
    buf[dlen] = 0;
    int haskey = 0;
    const char *mode = NULL;
    char *save = NULL;
    for (char *ln = m_tok(buf, "\n", &save); ln; ln = m_tok(NULL, "\n", &save)) {
        char *sp = NULL, *k = m_tok(ln, " ", &sp), *v = sp ? sp : (char *)"";
        if (!k || !strcmp(k, PNS)) continue;
        if (!strcmp(k, "--end--")) break;
        if (!strcmp(k, "key")) { if (b64_decode(v, strlen(v), p->key, 32) != 32) return why_(why, wcap, N_("bad key in pass")); haskey = 1; }
        else if (!strcmp(k, "to")) {
            char *s2 = NULL;
            for (char *t = m_tok(v, " ", &s2); t; t = m_tok(NULL, " ", &s2)) {
                if (!strcmp(t, "all")) { p->to_all = 1; continue; }
                if (p->nto >= PASSTO || b64_decode(t, strlen(t), p->to[p->nto], 32) != 32) return why_(why, wcap, N_("bad to in pass"));
                p->nto++;
            }
        }
        else if (!strcmp(k, "svc")) { if (strlen(v) >= sizeof p->svc) return why_(why, wcap, N_("svc in pass too long")); snprintf(p->svc, sizeof p->svc, "%s", v); }
        else if (!strcmp(k, "from")) p->from = utc_parse(v);
        else if (!strcmp(k, "until")) p->until = !strcmp(v, "never") ? PASSNEVER : utc_parse(v);
        else if (!strcmp(k, "cmd") || !strcmp(k, "dir")) {   /* Older versions reject the entire pass if they don't recognize these two lines: restricted passes grant no broader access on older machines */
            char *d = !strcmp(k, "cmd") ? p->cmd : p->dir;
            if (!*v || strlen(v) >= PASSLINE) return why_(why, wcap, N_("bad cmd / dir in pass"));
            snprintf(d, PASSLINE, "%s", v);
        }
        else if (!strcmp(k, "grant")) {
            char *right = strchr(v, ' ');
            if (!right || mode) return why_(why, wcap, N_("bad grant"));
            *right++ = 0;
            if (!grant_id_ok(v)) return why_(why, wcap, N_("bad grant"));
            for (size_t i = 0; i < sizeof modes / sizeof *modes; i++)
                if (!strcmp(right, modes[i].mode)) { mode = modes[i].mode; p->rights = modes[i].rights; break; }
            if (!mode) return why_(why, wcap, N_("bad grant"));
            memcpy(p->grant, v, 33);
        }
        else if (!strcmp(k, "target")) {
            if (p->target[0] || !member_name_ok(v))
                return why_(why, wcap, N_("bad grant"));
            memcpy(p->target, v, strlen(v) + 1);
        }
        else if (!strcmp(k, "via")) return why_(why, wcap, N_("delegation is not supported yet"));
        else return why_(why, wcap, N_("unknown line in pass"));
    }
    if (mode) {
        int valid = 0;
        if (!strcmp(p->svc, "revoke")) valid = !strcmp(mode, "revoke") && !*p->dir;
        else if (!strcmp(p->svc, "status")) valid = !strcmp(mode, "read") && !*p->dir;
        else if (!strcmp(p->svc, "info")) valid = !strcmp(mode, "read") && !*p->dir && *p->target;
        else if (!strcmp(p->svc, "compute")) valid = !strcmp(mode, "hash") && !strcmp(p->dir, "inbox");
        else if (!strcmp(p->svc, "photos")) valid = !strcmp(p->dir, "photos") && (p->rights == GR_READ || p->rights == GR_WRITE);
        else if (!strcmp(p->svc, "file")) valid = *p->dir && p->rights && !(p->rights & GR_ONCE);
        else if (!strcmp(p->svc, "drop")) valid = *p->dir && (p->rights & GR_ONCE);
        if (!valid || p->cmd[0] || p->to_all || p->nto != 1 || p->until == PASSNEVER)
            return why_(why, wcap, N_("bad grant"));
    } else if (*p->target) return why_(why, wcap, N_("bad grant"));
    if (!haskey) return why_(why, wcap, N_("pass has no key"));
    if (!p->to_all && !p->nto) return why_(why, wcap, N_("pass has no to"));
    if (!p->svc[0]) return why_(why, wcap, N_("pass has no svc"));
    if (p->from < 0 || p->until < 0 || p->until <= p->from) return why_(why, wcap, N_("bad validity period in pass"));
    if (svc_ok(p->svc, "cmd") != !!p->cmd[0]) return why_(why, wcap, N_("pass needs both svc cmd and a cmd line"));
    if (svc_ok(p->svc, "drop") && !p->dir[0]) return why_(why, wcap, N_("pass with svc drop needs a dir line"));
    return 0;
}

/* Does the svc line grant this service? Requests are "sh" or "port:<n>"; UDP "udp:<...>" and device ID queries "lanid:<...>" count as the same port (the port defines the service, regardless of TCP / UDP) */
static int svc_ok(const char *line, const char *req)
{
    char b[sizeof ((pass_t *)0)->svc], u[128];
    snprintf(b, sizeof b, "%s", line);
    if (!strncmp(req, "udp:", 4)) { snprintf(u, sizeof u, "port:%s", req + 4); req = u; }
    if (!strncmp(req, "lanid:", 6)) { snprintf(u, sizeof u, "port:%s", req + 6); req = u; }   /* Querying a LAN device's ID = using that device's port */
    const char *want = !strncmp(req, "port:", 5) ? req + 5 : NULL;   /* "22" / "192.168.1.10:80" (LAN device): match each list entry in full, never infer a match from a numeric prefix */
    char *s = NULL;
    for (char *t = m_tok(b, " ", &s); t; t = m_tok(NULL, " ", &s)) {
        if (!strcmp(t, req)) return 1;
        if (want && *want && !strncmp(t, "port:", 5)) {
            if (!strcmp(t + 5, "*")) return 1;
            char *s2 = NULL;
            for (char *n = m_tok(t + 5, ",", &s2); n; n = m_tok(NULL, ",", &s2)) if (!strcmp(n, want)) return 1;
        }
    }
    return 0;
}

int pass_allows(const pass_t *p, const uint8_t who[32], const uint8_t node[32], const char *svc, int64_t now_s, char *why, size_t wcap)
{
    if (memcmp(p->key, who, 32)) return why_(why, wcap, N_("pass was issued to another machine"));
    int skew = p->grant[0] ? 0 : PASSSKEW;
    if (now_s + skew < p->from) return why_(why, wcap, N_("pass is not valid yet"));
    if (p->until != PASSNEVER && now_s - skew >= p->until) return why_(why, wcap, N_("pass has expired"));
    if (node && !p->to_all) {
        int in = 0;
        for (int i = 0; i < p->nto && !in; i++) in = !memcmp(p->to[i], node, 32);
        if (!in) return why_(why, wcap, N_("pass does not cover this machine"));
    }
    if (svc && !svc_ok(p->svc, svc)) return why_(why, wcap, N_("pass does not cover this service"));
    return 0;
}

/* Access this pass grants for req (used by both the service layer and pass selection on this machine):
 *   PG_FULL full access / PG_CMD shell limited to the cmd line / PG_DIR files confined to dir / PG_DROP uploads to dir only; <0 denied (why)
 *   sh includes file, info, and speed tests; speed tests require sh (cmd excluded to prevent command-restricted users from flooding the link with traffic) */
int pass_grant(const pass_t *p, const uint8_t who[32], const uint8_t node[32], const char *req, int64_t now_s, char *why, size_t wcap)
{
    if (pass_allows(p, who, node, NULL, now_s, why, wcap)) return -1;
    if (*p->grant || grant_req(req)) {
        if (grant_req(req) && !strcmp(strchr(req, ':') + 1, p->grant)) {
            if (!strcmp(p->svc, "revoke")) {
                if (!strncmp(req, "revoke:", 7)) return PG_FULL;
            } else if (!strncmp(req, "caps:", 5)) return PG_FULL;
            else if (!strcmp(p->svc, "info")) {
                if (info_req(req)) return PG_FULL;
            } else if (!strcmp(p->svc, "status")) {
                if (!strncmp(req, "status:", 7)) return PG_FULL;
            } else if (!strncmp(req, "file:", 5)) return p->rights & GR_ONCE ? PG_DROP : PG_DIR;
        }
        return why_(why, wcap, N_("pass does not cover this service"));
    }
    int sh = svc_ok(p->svc, "sh");
    if (!strncmp(req, "bench:", 6)) { if (sh) return PG_FULL; }
    else if (!strncmp(req, "info:", 5)) { if (sh || svc_ok(p->svc, "info")) return PG_FULL; }
    else if (!strcmp(req, "sh")) { if (sh) return PG_FULL; if (svc_ok(p->svc, "cmd")) return PG_CMD; }
    else if (!strcmp(req, "file")) {
        if (sh) return PG_FULL;
        if (svc_ok(p->svc, "file")) return p->dir[0] ? PG_DIR : PG_FULL;
        if (svc_ok(p->svc, "drop")) return PG_DROP;
    }
    else if (svc_ok(p->svc, req)) return PG_FULL;
    return why_(why, wcap, N_("pass does not cover this service"));
}
