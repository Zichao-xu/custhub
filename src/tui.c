/* custhub with no arguments: terminal UI (design-v3 section 0, item 20)
 *   Get all data from this machine's daemon (control port LS / TRUST). Delegate admin actions to custhub's own subcommands (run as subprocesses and capture output for display). No duplicate logic.
 *   Master key locked: show only this machine's card + buttons (Unlock / Quit). Hide all other machines on the network.
 *   Once unlocked (enter the passphrase in a UI dialog): list machines, open a shell, view pending requests / approve, sign passes, join new customers, remove from the member list, lock.
 *   Show aliases (ALIAS tsv) alongside names. Press e to edit. Details show the forwarding address (FWD ip). Press f to view forwarding / open ports on this machine.
 * Use only ANSI escape sequences (the platform module enables VT mode on the Windows 10 console). No curses dependency. */
#include "mesh.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>

typedef struct { char name[32], code[8], key[48], addr[64], via[96], status[128], ver[16], host[64], plat[24], os[64], model[64]; int relay, rec, link, link4, link6, linku, self, punch, nat, mapped; long age; char addr6[80], tp[64], up[64], alias[420], fv4[20], fv6[48]; int fused; } row_t;
typedef struct { char code[8], key[48], from[80], host[64], plat[24], ver[16]; } pend_t;

static row_t RW[MAXM]; static int nrw;
static void set_info(row_t *r, const char *mi);
static pend_t PD[32]; static int npd;
static int mynat;                                         /* This machine's NAT type ("NAT: ..." in ls) */
static char my6[200] = "", mycap[32] = "", mytp[200] = "", myup[200] = "";   /* This machine's IPv6 / capabilities / TCP and UDP punching (corresponding lines in ls) */        /* This machine's capabilities ("Capabilities: ..." in ls) */                            /* This machine's IPv6 line ("IPv6: ..." in ls) */
static char tdir[1200], tself[1200], me[64] = "?", info[200] = "", msg[600] = "", mykey[48] = "";
static int unlocked, sel, top, rows = 24, cols = 80, msg_err;
static int64_t t_ls, t_status, t_pend;
static int watching; static char watch_base[1024]; static int64_t watch_end;

/* ---------- Output ---------- */
static buf_t S;
static void out(const char *fmt, ...)
{
    char t[2048]; va_list ap; va_start(ap, fmt);
    int n = vsnprintf(t, sizeof t, fmt, ap); va_end(ap);
    if (n > 0) buf_add(&S, t, (size_t)n < sizeof t ? (size_t)n : sizeof t - 1);
}
static void flush_out(void) { p_stdout_write(S.p, S.len); S.len = 0; }

/* Truncate or pad with spaces to w cells by display width */
static void cell(const char *s, int w)
{
    int used = 0, cw;
    for (int n; *s && (n = cp_next(s, &cw)) && used + cw <= w; s += n, used += cw) buf_add(&S, s, (size_t)n);
    for (; used < w; used++) buf_add(&S, " ", 1);
}
static void col(const char *s, int w) { cell(s, w - 1); buf_add(&S, " ", 1); }       /* a column: always a gap before the next one */

/* ---------- Fetch data ---------- */
static int show;                                         /* 1: the answer goes to the screen as it is, 0: it is parsed here, so ask for English */
static long ctl_get(const char *cmd, char *b, size_t cap)
{
    G.quiet = 1;
    char la[4]; snprintf(la, sizeof la, "%s", lang_get()); if (!show) lang_set("en");
    int fd = ctl_open_raw(tdir); lang_set(la);
    if (fd < 0) return -1;
    size_t l = strlen(cmd);
    if (p_send(fd, cmd, l) != (long)l || p_send(fd, "\n", 1) != 1) { p_close(fd); return -1; }
    size_t n = 0; long r;
    while (n < cap - 1 && (r = p_recv(fd, b + n, cap - 1 - n)) > 0) n += (size_t)r;
    p_close(fd); b[n] = 0;
    return (long)n;
}

/* Run custhub's own subcommands and capture stdout + stderr */
static int self_run(char *o, size_t cap, ...)
{
    const char *av[16]; int k = 0; va_list ap; va_start(ap, cap);
    av[k++] = tself;
    for (const char *a; k < 15 && (a = va_arg(ap, const char *)); ) av[k++] = a;
    va_end(ap); av[k] = NULL;
    p_setenv("CUSTHUB_LANG", show ? lang_get() : "en");
    int r = p_run(av, o, cap, 30);
    p_setenv("CUSTHUB_LANG", lang_get());
    return r;
}

static void last_line(const char *o, char *dst, size_t cap)    /* Last nonempty line of output */
{
    const char *e = o + strlen(o);
    while (e > o && (e[-1] == '\n' || e[-1] == '\r' || e[-1] == ' ')) e--;
    const char *b = e; while (b > o && b[-1] != '\n') b--;
    while (*b == ' ') b++;
    snprintf(dst, cap, "%.*s", (int)(e - b), b);
}

static void set_msg(int err, const char *fmt, ...)
{
    va_list ap; va_start(ap, fmt); vsnprintf(msg, sizeof msg, fmt, ap); va_end(ap);
    msg_err = err;
}

static void load_ls(void)
{
    static char t[MAXTEXT + 1024], l[32768];
    if (ctl_get("TRUST", t, sizeof t) < 0) { set_msg(1, T("cannot reach the local daemon (is the custhub service running?)")); return; }
    if (ctl_get("LS", l, sizeof l) < 0) return;
    {                                                    /* Alerts: show only events worth reporting (offline too long, version stuck, degraded capabilities) on the prompt line */
        static long evl = -1; static char e[16384];
        if (evl < 0) { if (ctl_get("EVENTS -1", e, sizeof e) >= 0) evl = atol(e); }
        else { char q[40]; snprintf(q, sizeof q, "EVENTS %ld", evl);
            if (ctl_get(q, e, sizeof e) >= 0) { char *sv2 = NULL;
                for (char *ln = m_tok(e, "\n", &sv2); ln; ln = m_tok(NULL, "\n", &sv2)) {
                    long id; long long ts; char nm[32], ty[16], fr[40], to[40];
                    if (sscanf(ln, "%ld %lld %31s %15s %39s %39s", &id, &ts, nm, ty, fr, to) != 6) continue;
                    evl = id; char m[200];
                    if (!strcmp(ty, "offline_long")) snprintf(m, sizeof m, T("Alert: %s offline for over 10 minutes"), nm);
                    else if (!strcmp(ty, "behind")) snprintf(m, sizeof m, T("Alert: %s stuck on version %s (the network is on %s)"), nm, fr, to);
                    else if (!strcmp(ty, "capability") && (!strcmp(to, "relay") || (!strcmp(to, "p2p") && strcmp(fr, "relay")))) snprintf(m, sizeof m, T("Alert: %s capability dropped %s -> %s"), nm, fr, to);
                    else continue;
                    set_msg(1, m);
                } } }
    }
    int was = sel; char wasn[32] = ""; if (was < nrw) snprintf(wasn, sizeof wasn, "%s", RW[was].name);
    nrw = 0; my6[0] = 0; mycap[0] = 0; mynat = 0; mytp[0] = 0; myup[0] = 0;
    char *sv = NULL;
    for (char *ln = m_tok(t, "\n", &sv); ln && nrw < MAXM; ln = m_tok(NULL, "\n", &sv)) {
        char k[8], nm[32], kb[48], ad[64] = "";
        int f = sscanf(ln, "%7s %31s %47s %63s", k, nm, kb, ad);
        if (f < 3 || (strcmp(k, "relay") && strcmp(k, "node"))) continue;
        row_t *r = &RW[nrw++]; memset(r, 0, sizeof *r);
        snprintf(r->name, sizeof r->name, "%s", nm); snprintf(r->key, sizeof r->key, "%s", kb);
        r->relay = !strcmp(k, "relay"); snprintf(r->addr, sizeof r->addr, "%s", ad);
        uint8_t ed[32]; if (b64_decode(kb, strlen(kb), ed, 32) == 32) join_code(ed, r->code);
        const char *h = strstr(ln, " host="); if (h) sscanf(h + 6, "%63s", r->host);
    }
    sv = NULL; int sec = 0;
    for (char *ln = m_tok(l, "\n", &sv); ln; ln = m_tok(NULL, "\n", &sv)) {
        if (!strncmp(ln, "IPv6: ", 6)) { snprintf(my6, sizeof my6, "%s", ln + 6); continue; }
        if (!strncmp(ln, "Capability: ", 12)) { snprintf(mycap, sizeof mycap, "%s", ln + 12); continue; }
        if (!strncmp(ln, "NAT: ", 5)) { mynat = nat_parse(ln + 5); continue; }
        if (!strncmp(ln, "Punch: ", 7)) { snprintf(mytp, sizeof mytp, "%s", ln + 7); continue; }
        if (!strncmp(ln, "UDP punch: ", 11)) { snprintf(myup, sizeof myup, "%s", ln + 11); continue; }
        if (!strncmp(ln, "This node ", 10)) {
            sscanf(ln + 10, "%63[^(]", me);
            snprintf(info, sizeof info, "%s", ln);
            continue;
        }
        if (!strcmp(ln, "Links:")) { sec = 1; continue; }
        if (!strcmp(ln, "Positions:")) { sec = 2; continue; }
        if (ln[0] != ' ') { sec = 0; continue; }
        char nm[32];
        if (sscanf(ln, " %31s", nm) != 1) continue;
        row_t *r = NULL; for (int i = 0; i < nrw; i++) if (!strcmp(RW[i].name, nm)) r = &RW[i];
        if (!r) continue;
        if (sec == 1) {                                 /* "  Name  Outbound/Inbound  Address": types of links between this machine and the peer */
            char dir_[16], la[96] = "";
            r->link = 1;
            int f = sscanf(ln, " %*s %15s %95s", dir_, la);
            if (f == 2 && !strcmp(dir_, "UDP")) r->linku = 1; else if (f == 2 && la[0] == '[') r->link6 = 1; else r->link4 = 1;
        }
        else if (sec == 2) {
            char ad[64] = "", via[96] = "", st[128] = "", vr[16] = "", mi[200] = ""; long age = 0;
            const char *mm = strstr(ln, "info=");
            if (mm) sscanf(mm + 5, "%199s", mi);
            if (mi[0] && strcmp(mi, "-")) set_info(r, mi);
            const char *a = strstr(ln, "addr="), *b = strstr(ln, "via="), *c = strstr(ln, "state="), *d = strstr(ln, "ver=");
            if (a) sscanf(a + 5, "%63s", ad);
            if (b) sscanf(b + 4, "%95s", via);
            if (c) sscanf(c + 6, "%127s", st);
            if (d) sscanf(d + 4, "%15[^(](%lds", vr, &age);
            r->rec = 1; r->age = age;
            r->relay = strstr(ln, " reachable ") != NULL;         /* Determine reachability from the peer's own report (self-check), not the member list */
            if (strcmp(ad, "-")) snprintf(r->addr, sizeof r->addr, "%s", ad);
            r->punch = strstr(ln, "punch=") != NULL;        /* Reported a punching endpoint (" Punching=" for TCP or " UDP punching=") */
            const char *tp = strstr(ln, " punch="), *up = strstr(ln, " udppunch=");
            if (tp) sscanf(tp + 7, "%63s", r->tp);
            if (up) sscanf(up + 10, "%63s", r->up);
            const char *v6 = strstr(ln, " IPv6=[");      /* Reachable IPv6 address */
            if (v6) sscanf(v6 + 6, "%79s", r->addr6);
            r->mapped = strstr(ln, " mapped") != NULL;
            const char *nt = strstr(ln, " NAT=");         /* Self-reported NAT type */
            if (nt) { char nc[16] = ""; sscanf(nt + 5, "%15s", nc); r->nat = nat_parse(nc); }
            snprintf(r->via, sizeof r->via, "%s", via); snprintf(r->status, sizeof r->status, "%s", st); snprintf(r->ver, sizeof r->ver, "%s", vr);
        }
    }
    {                                                    /* Alias "Name\tAlias\tWho\tTime" + forwarding address "  Name  IPv4  IPv6  [Forwarding on this machine]" */
        static char a[32768]; char *s2 = NULL;
        if (ctl_get("ALIAS tsv", a, sizeof a) > 0 && strncmp(a, "ERR", 3))
            for (char *ln = m_tok(a, "\n", &s2); ln; ln = m_tok(NULL, "\n", &s2)) {
                char nm[32], al[64]; if (sscanf(ln, "%31[^\t]\t%63[^\t]", nm, al) != 2) continue;
                for (int i = 0; i < nrw; i++) if (!strcmp(RW[i].name, nm)) { size_t l = strlen(RW[i].alias); snprintf(RW[i].alias + l, sizeof RW[i].alias - l, "%s%s", l ? ", " : "", al); }
            }
        s2 = NULL;
        if (ctl_get("FWD ip", a, sizeof a) > 0 && strncmp(a, "ERR", 3))
            for (char *ln = m_tok(a, "\n", &s2); ln; ln = m_tok(NULL, "\n", &s2)) {
                char nm[64], v4[20], v6[48]; if (sscanf(ln, " %63s %19s %47s", nm, v4, v6) != 3 || strchr(nm, '/')) continue;
                for (int i = 0; i < nrw; i++) if (!strcmp(RW[i].name, nm)) { snprintf(RW[i].fv4, sizeof RW[i].fv4, "%s", v4); snprintf(RW[i].fv6, sizeof RW[i].fv6, "%s", v6); RW[i].fused = strstr(ln, "has forwards") != NULL; }
            }
    }
    for (int i = 0; i < nrw; i++) if (!strcmp(RW[i].name, me) || (RW[i].key[0] && !strcmp(RW[i].key, mykey))) { RW[i].self = 1; snprintf(RW[i].ver, sizeof RW[i].ver, "%s", CH_VERSION); set_info(&RW[i], my_info()); }
    if (wasn[0]) for (int i = 0; i < nrw; i++) if (!strcmp(RW[i].name, wasn)) sel = i;
    t_ls = now_ms();
}

static void load_status(void)
{
    static char o[2048];
    self_run(o, sizeof o, "key", "--dir", tdir, "status", (const char *)NULL);
    unlocked = !strncmp(o, "Unlocked", 8);
    t_status = now_ms();
}

static void load_pending(void)
{
    static char o[16384];
    t_pend = now_ms();
    if (!unlocked) { npd = 0; return; }
    self_run(o, sizeof o, "key", "--dir", tdir, "pending", (const char *)NULL);
    npd = 0;
    char *sv = NULL;
    for (char *ln = m_tok(o, "\n", &sv); ln && npd < 32; ln = m_tok(NULL, "\n", &sv)) {
        pend_t p; memset(&p, 0, sizeof p);
        /* "  Join code  Public key  From address (via reachable node)  Machine name Platform Version" */
        if (sscanf(ln, " %7s %47s", p.code, p.key) != 2 || strlen(p.code) != 7 || p.code[3] != '-') continue;
        const char *f = strstr(ln, "from "), *e = f ? strstr(f, ")") : NULL;
        if (!f) continue;
        sscanf(f + 5, "%79[^(]", p.from);
        if (e) sscanf(e + 1, "%63s %23s %15s", p.host, p.plat, p.ver);
        int dup = 0; for (int i = 0; i < npd; i++) if (!strcmp(PD[i].code, p.code)) dup = 1;
        if (!dup) PD[npd++] = p;
    }
    if (watching) {                                     /* New customer join: wait for a new request that appears after the click */
        for (int i = 0; i < npd; i++) if (!strstr(watch_base, PD[i].code)) {
            watching = 0; sel = nrw + i;
            set_msg(0, T("New machine: %s %s (%s), press a to approve"), PD[i].code, PD[i].host, PD[i].plat);
            break;
        }
        if (watching && now_ms() > watch_end) { watching = 0; set_msg(1, T("No new machine in 30 minutes, stopped waiting")); }
    }
}

/* Platform|Machine name|OS|Model (_ means space) -> individual columns */
static void set_info(row_t *r, const char *mi)
{
    char b[200]; snprintf(b, sizeof b, "%s", mi);
    char *s6 = strstr(b, "|6="); if (s6) *s6 = 0;      /* The IPv6 and LAN endpoint sections are not machine information */
    char *se = strstr(b, "|e="); if (se) *se = 0;
    char *sp = strstr(b, "|p="); if (sp) *sp = 0;
    char *su = strstr(b, "|u="); if (su) *su = 0;
    for (char *c = b; *c; c++) if (*c == '_') *c = ' ';
    char *f[4] = { b, "", "", "" }; int k = 1;
    for (char *c = b; *c && k < 4; c++) if (*c == '|') { *c = 0; f[k++] = c + 1; }
    snprintf(r->plat, sizeof r->plat, "%s", f[0]);
    if (f[1][0]) snprintf(r->host, sizeof r->host, "%s", f[1]);
    snprintf(r->os, sizeof r->os, "%s", f[2]); snprintf(r->model, sizeof r->model, "%s", f[3]);
}

/* ---------- Draw ---------- */
static int online(const row_t *r) { return r->self || r->link || (r->rec && r->age < 150 && strstr(r->status, ":up")); }

static void draw(void)
{
    p_tty_size(&rows, &cols);
    if (rows < 8) rows = 8;
    if (cols < 40) cols = 40;
    S.len = 0;
    out("\x1b[H\x1b[2J");
    char head[300];
    snprintf(head, sizeof head, T(" custhub %s · this node %s · master key: %s%s"), CH_VERSION, me, unlocked ? T("unlocked") : T("locked"),
             watching ? T(" · waiting for a new machine...") : "");
    out("\x1b[7m"); cell(head, cols); out("\x1b[0m\r\n");
    int wn = 16; for (int i = 0; i < nrw; i++) if (RW[i].alias[0]) wn = 26;   /* If aliases exist, widen the name column slightly and append aliases to names */
    int wst = 1 + label_w(3, T("State"), T("online"), T("offline")), wve = 1 + label_w(3, T("Version"), CH_VERSION, "0.0.00");
    int who = cols >= 120 ? 18 : 14, wca = cols >= 120 ? 24 : 14;
    int wc = cols - wn - wst - who - wve - wca;          /* Split the remaining width among OS / Model / Connection */
    if (wc < 12) wc = 12;
    int wos = wc * 30 / 100, wmo = wc * 30 / 100, wcn = wc - wos - wmo;
    out("\x1b[1m"); col(wn > 16 ? T("  Name / alias") : T("  Name"), wn); col(T("State"), wst); col(T("Host"), who); col(T("System"), wos); col(T("Model"), wmo); col(T("Version"), wve); col(T("Capability"), wca); cell(T("Connection"), wcn); out("\x1b[0m\r\n");
    int nitems = nrw + (unlocked ? npd : 0);
    if (sel >= nitems) sel = nitems ? nitems - 1 : 0;
    int area = rows - 8 - (unlocked && npd ? 1 : 0);
    if (sel < top) top = sel;
    if (sel >= top + area) top = sel - area + 1;
    int shown = 0;
    for (int i = top; i < nitems && shown < area; i++, shown++) {
        if (i == nrw) { out("\x1b[1m"); cell(T("  Waiting for approval (press a)"), cols); out("\x1b[0m\r\n"); if (++shown >= area) break; }
        char line[400], conn[200];
        if (i < nrw) {
            row_t *r = &RW[i]; int on = online(r);
            if (r->self) snprintf(conn, sizeof conn, T("self%s"), !my6[0] || strstr(my6, "no IPv6 address") ? "" : strstr(my6, ", reachable") ? T(" (IPv6 reachable)") : strstr(my6, "open") ? T(" (IPv6 under observation)") : T(" (has IPv6, closed from outside)"));
            else if (r->link) {                          /* Specify protocols: show whether TCP (IPv4 / IPv6) and UDP are each available */
                const char *tcp = r->link4 && r->link6 ? "TCP(IPv4+IPv6)" : r->link6 ? "TCP(IPv6)" : r->link4 ? "TCP" : "";
                snprintf(conn, sizeof conn, T("direct %s%s%s%s%s"), tcp, tcp[0] && r->linku ? "+" : "", r->linku ? "UDP" : "", r->relay ? " " : "", r->relay ? r->addr : "");
            }
            else if (r->rec && strcmp(r->via, "-")) snprintf(conn, sizeof conn, T("via %s"), r->via);
            else snprintf(conn, sizeof conn, "%s", r->relay ? r->addr : "-");
            out(i == sel ? "\x1b[7m" : "");
            snprintf(line, sizeof line, "%s %-5s %s", i == sel ? ">" : " ", r->name, r->alias); col(line, wn);
            out(i == sel ? "" : on ? "\x1b[32m" : "\x1b[2m"); col(r->self ? T("self") : on ? T("online") : T("offline"), wst); out(i == sel ? "" : "\x1b[0m");
            char osb[100]; snprintf(osb, sizeof osb, "%s", r->os[0] ? r->os : r->plat[0] ? r->plat : "-");
            col(r->host[0] ? r->host : "-", who); col(osb, wos); col(r->model[0] ? r->model : "-", wmo);
            col(r->ver[0] ? r->ver : "-", wve);
            /* Capabilities: use each machine's own report (same for all viewers): dual stack > public IPv4 > IPv6 > P2P (punching available) > relay (relay only) */
            int v4 = r->relay && addr_fam(r->addr) == 4, v6 = r->addr6[0] == '[';
            const char *cap = r->self ? (mycap[0] ? Tx(mycap) : "-") : !r->rec ? "-" : cap_name(v4 ? (r->mapped ? 2 : 1) : 0, v6, r->punch, 0);
            int nat = r->self ? mynat : r->nat; char capn[48];   /* Append the NAT type for machines without public IPv4, as in inventory */
            if (strcmp(cap, "-") && !(r->self ? !strncmp(mycap, "public", 6) || !strncmp(mycap, "dual", 4) : v4) && nat >= 2) { snprintf(capn, sizeof capn, "%s(%s)", cap, nat_short(nat)); cap = capn; }
            col(cap, wca);
            cell(conn, wcn);
            out("\x1b[0m\r\n");
        } else {
            pend_t *p = &PD[i - nrw];
            out(i == sel ? "\x1b[7m" : "\x1b[33m");
            snprintf(line, sizeof line, T("%s %s  %s  %s  %s  from %s"), i == sel ? ">" : " ", p->code, p->host, p->plat, p->ver, p->from);
            cell(line, cols); out("\x1b[0m\r\n");
        }
    }
    for (; shown < area; shown++) out("\r\n");
    /* Details */
    char det[900] = "";
    if (sel < nrw && nrw) {
        row_t *r = &RW[sel];
        snprintf(det, sizeof det, T(" %s  join code %s  %s%s%s%s  %s  key %.12s…%s"), r->name, r->code, r->relay ? T("reachable ") : T("node"), r->relay && addr_fam(r->addr) == 4 ? r->addr : "",
                 r->addr6[0] ? (r->relay && addr_fam(r->addr) == 4 ? "  IPv6 " : "IPv6 ") : "", r->addr6, r->plat[0] ? r->plat : "", r->key, r->rec && !r->self ? "  " : "");
        if (r->rec && !r->self) { size_t l = strlen(det); snprintf(det + l, sizeof det - l, T("seen %lds ago"), r->age); }
        if (r->self && my6[0]) { size_t l = strlen(det); snprintf(det + l, sizeof det - l, "  IPv6: %s", Tx(my6)); }
        const char *tpa = r->self ? mytp : r->tp, *upa = r->self ? myup : r->up;   /* Punching endpoints: TCP / UDP */
        if (tpa[0] || upa[0]) { size_t l = strlen(det); snprintf(det + l, sizeof det - l, T("  punch TCP %s  UDP %s"), tpa[0] ? tpa : "-", upa[0] ? upa : "-"); }
        /* Second line: alias + forwarding address (enter it in the streaming software. Mark it if this machine has forwarding enabled) */
        char d2[400] = ""; size_t l2 = 0;
        if (r->alias[0]) l2 += (size_t)snprintf(d2 + l2, sizeof d2 - l2, T(" alias %s"), r->alias);
        if (r->fv4[0]) l2 += (size_t)snprintf(d2 + l2, sizeof d2 - l2, T("  address %s  %s%s"), r->fv4, r->fv6, r->fused ? T(" (has forwards, press f)") : "");
        else if (!r->self) l2 += (size_t)snprintf(d2 + l2, sizeof d2 - l2, T("  address -"));
        size_t l = strlen(det); snprintf(det + l, sizeof det - l, "\n%s", d2);
    } else if (sel >= nrw && sel - nrw < npd) {
        pend_t *p = &PD[sel - nrw]; snprintf(det, sizeof det, T(" waiting %s  host %s  key %.12s…"), p->code, p->host, p->key);
    }
    out("\x1b[2m"); cell("─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────", cols); out("\x1b[0m\r\n");
    { char *nl = strchr(det, '\n'); if (nl) *nl = 0; cell(det, cols); out("\r\n"); cell(nl ? nl + 1 : "", cols); out("\r\n"); }
    out(msg_err ? "\x1b[31m" : "\x1b[36m"); cell(msg[0] ? msg : "", cols); out("\x1b[0m\r\n");
    out("\x1b[2m");
    cell(T(" ↑↓ select  Enter shell  e alias  f forwards  v passes  i install pass  r refresh  q quit"), cols); out("\r\n");
    cell(T(" a approve  s sign pass  n new machine  d remove  l lock"), cols);
    out("\x1b[0m");
    flush_out();
}

/* ---------- Locked: draw only this machine ----------
 * Without the master key, hide all other machines on the network (including names, addresses, and OS). Show only this machine's card + a few buttons (Left/Right / Tab to select, Enter to activate). */
static const char *LBTN[] = { N_("Unlock master key"), N_("Quit") };
enum { LB_UNLOCK, LB_QUIT, LB_N };
static int lsel;                                         /* Selected button on the lock screen */

static const char *const KVL[] = { N_("Host"), N_("System"), N_("Model"), N_("Version"), N_("Join code"), N_("Capability"), N_("Public addr"), N_("Punch"), N_("Public key") };
static void kv(const char *k, const char *v)             /* One card row: "   Key     Value" */
{
    if (!v || !v[0]) return;
    int w = disp_w(k); for (size_t i = 0; i < sizeof KVL / sizeof *KVL; i++) if (disp_w(T(KVL[i])) > w) w = disp_w(T(KVL[i]));
    out("   \x1b[2m"); cell(k, w + 2); out("\x1b[0m"); cell(v, cols - w - 6); out("\r\n");
}

static void buttons(const char *const *lb, int n, int on, int indent)
{
    for (int i = 0; i < indent; i++) out(" ");
    for (int i = 0; i < n; i++) {
        out(i == on ? "\x1b[7m" : "\x1b[2m");
        out("[ %s ]", T(lb[i])); out("\x1b[0m  ");
    }
    out("\r\n");
}

static void draw_locked(void)
{
    p_tty_size(&rows, &cols);
    if (rows < 8) rows = 8;
    if (cols < 40) cols = 40;
    S.len = 0;
    out("\x1b[H\x1b[2J");
    char head[300];
    snprintf(head, sizeof head, T(" custhub %s · this node %s · master key: locked"), CH_VERSION, me);
    out("\x1b[7m"); cell(head, cols); out("\x1b[0m\r\n\r\n");
    row_t *r = NULL; for (int i = 0; i < nrw; i++) if (RW[i].self) r = &RW[i];
    row_t fb; if (!r) { memset(&fb, 0, sizeof fb); snprintf(fb.name, sizeof fb.name, "%s", me); set_info(&fb, my_info()); r = &fb; }
    char b[200];
    out(T("   \x1b[1mThis node %s\x1b[0m\r\n\r\n"), r->name);
    kv(T("Host"), r->host); kv(T("System"), r->os[0] ? r->os : r->plat); kv(T("Model"), r->model);
    kv(T("Version"), CH_VERSION); kv(T("Join code"), r->code); kv(T("Capability"), Tx(mycap));
    if (r->relay && addr_fam(r->addr) == 4) kv(T("Public addr"), r->addr);
    kv("IPv6", Tx(my6));
    if (mytp[0] || myup[0]) { snprintf(b, sizeof b, "TCP %s  UDP %s", mytp[0] ? Tx(mytp) : "-", myup[0] ? Tx(myup) : "-"); kv(T("Punch"), b); }
    if (r->key[0]) { snprintf(b, sizeof b, "%.16s…", r->key); kv(T("Public key"), b); }
    out("\r\n");
    buttons(LBTN, LB_N, lsel, 3);
    out(T("\r\n   \x1b[2mUnlock the master key to see other machines, approve and sign passes\x1b[0m\r\n"));
    out("\x1b[%d;1H", rows - 1);
    out(msg_err ? "\x1b[31m" : "\x1b[36m"); cell(msg[0] ? msg : "", cols); out("\x1b[0m\r\n");
    out("\x1b[2m"); cell(T(" ←→ / Tab select  Enter confirm  u unlock master key  q quit"), cols); out("\x1b[0m");
    flush_out();
}

/* ---------- Input ---------- */
static int in_fd;
static long read_key(char *b, size_t cap, int ms)
{
    pfd_t q = { in_fd, P_IN, 0 };
    if (p_poll(&q, 1, ms) <= 0 || !q.rev) return 0;
    long r = p_recv(in_fd, b, cap - 1);
    if (r == P_AGAIN) return 0;
    if (r <= 0) return -1;
    b[r] = 0;
    return r;
}

/* Read input on the bottom line. Enter confirms (return 1), Esc / Ctrl-C cancels (return 0) */
static int prompt(const char *ask, char *val, size_t cap)
{
    size_t n = strlen(val);
    for (;;) {
        S.len = 0;
        out("\x1b[%d;1H\x1b[2K\x1b[33m", rows);
        out("%s", ask); out("\x1b[0m%s\x1b[?25h", val);
        flush_out();
        char b[64]; long r = read_key(b, sizeof b, 60000);
        if (r < 0) return 0;
        for (long i = 0; i < r; i++) {
            unsigned char c = (unsigned char)b[i];
            if (c == '\r' || c == '\n') { S.len = 0; out("\x1b[?25l"); flush_out(); return 1; }
            if (c == 3 || (c == 27 && r == 1)) { S.len = 0; out("\x1b[?25l"); flush_out(); return 0; }
            if (c == 27) break;                         /* Ignore arrow keys and similar keys */
            if (c == 127 || c == 8) { while (n && ((unsigned char)val[n - 1] & 0xC0) == 0x80) n--; if (n) n--; val[n] = 0; continue; }
            if (c >= 32 && n + 1 < cap) { val[n++] = (char)c; val[n] = 0; }
        }
    }
}

static void screen(int on)
{
    S.len = 0;
    if (on) { p_tty_raw(1); out("\x1b[?1049h\x1b[?25l"); }
    else out("\x1b[0m\x1b[?25h\x1b[?1049l");
    flush_out();
    if (!on) p_tty_raw(0);
}

/* Show text full-screen (pass list, subcommand output). Press any key to return */
static void pager(const char *title, const char *text)
{
    S.len = 0;
    out("\x1b[H\x1b[2J\x1b[7m"); cell(title, cols); out("\x1b[0m\r\n");
    int ln = 1;
    for (const char *p = text; *p && ln < rows - 2; ln++) {
        const char *e = strchr(p, '\n'); size_t l = e ? (size_t)(e - p) : strlen(p);
        const unsigned char *q = (const unsigned char *)p, *qe = q + l;   /* Count the screen rows a long line occupies */
        int w = 0;
        while (q < qe) {
            int cw, len = cp_next((const char *)q, &cw);
            if (w + cw > cols) { w = 0; if (++ln >= rows - 2) break; }   /* Don't insert newlines: let the terminal wrap so copied text stays on one line */
            buf_add(&S, q, (size_t)len); w += cw; q += len;
        }
        out("\r\n");
        p += l; if (*p) p++;
    }
    out(T("\x1b[%d;1H\x1b[2m Press any key to go back\x1b[0m"), rows);
    flush_out();
    char b[64]; read_key(b, sizeof b, 600000);
}

static void osc52(const char *s)                        /* Terminal clipboard (supported by iTerm2 / Windows Terminal / kitty / tmux, etc.) */
{
    static char b64[4096]; size_t n = strlen(s);
    if (n > 2800) return;
    b64_encode((const uint8_t *)s, n, b64);
    S.len = 0; out("\x1b]52;c;%s\x07", b64); flush_out();
}

/* ---------- Actions ---------- */
static void act_shell(void)
{
    if (sel >= nrw) return;
    row_t *r = &RW[sel];
    if (r->self) { set_msg(1, T("this is the local machine")); return; }
    screen(0);
    printf(T("\x1b[2J\x1b[H── custhub sh %s (exit to return to the list) ──\n"), r->name); fflush(stdout);
    char *av[3] = { tdir, r->name, NULL };
    int64_t t0 = now_ms();
    int rc = cmd_sh(2, av);
    if (rc == 255 && now_ms() - t0 < 5000) {             /* Failed to open (no pass / cannot connect): pause so the user can read the reason */
        printf(T("\nPress Enter to return to the list")); fflush(stdout);
        p_tty_raw(1); in_fd = p_stdin_fd(); char b[16]; read_key(b, sizeof b, 600000); p_tty_raw(0);
    }
    screen(1);
    set_msg(rc == 255, rc == 255 ? T("shell on %s did not open (no pass? unlock and press s to sign one)") : T("shell on %s ended"), r->name);
}

/* e: edit the selected machine's aliases (space-separated, clear to delete all). Humans and AI share the same aliases (custhub alias) */
static void act_alias(void)
{
    if (sel >= nrw) { set_msg(1, T("select a machine first")); return; }
    row_t *r = &RW[sel];
    char v[420] = "", ask[200], cmd[700], o[1200];
    for (const char *p = r->alias; *p; ) {                 /* Replace the display separator (ideographic comma) with a space */
        if (!strncmp(p, ", ", 2)) { strcat(v, " "); p += 2; } else { size_t l = strlen(v); v[l] = *p++; v[l + 1] = 0; }
    }
    snprintf(ask, sizeof ask, T(" Aliases of %s (separated by spaces, empty = delete all, Esc to cancel): "), r->name);
    if (!prompt(ask, v, sizeof v)) return;
    size_t cl = (size_t)snprintf(cmd, sizeof cmd, "ALIAS set human %s", r->name); char *sv = NULL;
    for (char *x = m_tok(v, " ", &sv); x && cl < sizeof cmd - 1; x = m_tok(NULL, " ", &sv)) cl += (size_t)snprintf(cmd + cl, sizeof cmd - cl, " %s", x);
    show = 1; long got = ctl_get(cmd, o, sizeof o); show = 0;
    if (got < 0) { set_msg(1, T("cannot reach the local daemon")); return; }
    char l[400]; snprintf(l, sizeof l, "%s", o); l[strcspn(l, "\n")] = 0;
    int err = !strncmp(l, "ERR", 3);
    set_msg(err, "%s", Tx(err ? l + 4 : l));
    load_ls();
}

/* f: Forwarding / exposed services on this machine / addresses of all machines (all read-only; use custhub forward / expose on the command line to enable or revoke) */
static void act_fwd(void)
{
    static char t[24000], a[8000]; size_t n = 0;
    show = 1;
    if (ctl_get("FWD", a, sizeof a) >= 0) n += (size_t)snprintf(t + n, sizeof t - n, "%s\n", a);
    if (ctl_get("EXPOSE", a, sizeof a) >= 0) n += (size_t)snprintf(t + n, sizeof t - n, "%s\n", a);
    if (ctl_get("FWD ip", a, sizeof a) >= 0 && n < sizeof t) n += (size_t)snprintf(t + n, sizeof t - n, T("Machine addresses (for streaming software; they work once a forward is set up here):\n%s"), a);
    show = 0;
    if (n < sizeof t) snprintf(t + n, sizeof t - n, T("\nAdd / remove: custhub forward <local port> <machine> <port> / custhub forward del ...; expose: custhub expose ...\n"));
    pager(T(" Forwards (custhub forward / expose)"), t);
}

static void act_pass_list(void)
{
    static char o[16384];
    show = 1; self_run(o, sizeof o, "pass", "--dir", tdir, (const char *)NULL); show = 0;
    pager(T(" Passes on this machine (custhub pass)"), o);
}

static void act_pass_install(void)
{
    char f[600] = "";
    if (!prompt(T(" Pass file path (Esc to cancel): "), f, sizeof f) || !f[0]) return;
    static char o[4096];
    show = 1; int rc = self_run(o, sizeof o, "pass", "--dir", tdir, f, (const char *)NULL); show = 0;
    char l[400]; last_line(o, l, sizeof l);
    set_msg(rc != 0, "%s", rc ? Tx(l) : T("Pass installed"));
    if (!rc) pager(T(" Pass installed"), o);
}

/* Unlock dialog: passphrase (no echo, dots only) / duration / [Unlock] [Cancel], Tab or Up/Down to change focus, Enter to confirm, Esc to cancel
 * Pass the passphrase to the key unlock subcommand via CUSTHUB_PASSPHRASE (same logic as the CLI), then clear it immediately when the command finishes */
static void env_pass(const char *v) { p_setenv("CUSTHUB_PASSPHRASE", v); }

static int u8len(const char *s) { int n = 0; for (; *s; s++) if (((unsigned char)*s & 0xC0) != 0x80) n++; return n; }

static void draw_unlock(const char *ph, const char *hrs, int f, const char *err, int busy)
{
    static const char *ub[] = { N_("Unlock"), N_("Cancel") };
    int w = cols - 8 < 64 ? cols - 8 : 64, x = (cols - w) / 2 + 1, y = rows / 2 - 4; if (y < 2) y = 2;
    char dots[200]; int nd = u8len(ph); int lw = label_w(2, T("Phrase"), T("Time")); if (nd > w - 8 - lw) nd = w - 8 - lw;
    size_t k = 0; for (int i = 0; i < nd && k + 4 < sizeof dots; i++) { memcpy(dots + k, "\xe2\x80\xa2", 3); k += 3; } dots[k] = 0;   /* • */
    char l[300];
    S.len = 0;
    for (int i = 0; i < 9; i++) { out("\x1b[%d;%dH\x1b[0m", y + i, x); cell("", w); }      /* Clear an area first */
    out("\x1b[%d;%dH\x1b[7m", y, x); cell(T(" Unlock master key"), w); out("\x1b[0m");
    out("\x1b[%d;%dH", y + 2, x + 2); out(f == 0 ? "\x1b[1;4m" : "\x1b[2m"); out(T("Phrase")); out("\x1b[0m  ");
    snprintf(l, sizeof l, "%s%s", dots, f == 0 && !busy ? "_" : ""); cell("", lw - disp_w(T("Phrase"))); cell(l, w - 6 - lw);
    out("\x1b[%d;%dH", y + 3, x + 2); out(f == 1 ? "\x1b[1;4m" : "\x1b[2m"); out(T("Time")); out("\x1b[0m  ");
    snprintf(l, sizeof l, "%s%s %s", hrs, f == 1 && !busy ? "_" : "", atof(hrs) > 0 ? T("hours") : T("(0 = permanent)")); cell("", lw - disp_w(T("Time"))); cell(l, w - 6 - lw);
    out("\x1b[%d;%dH", y + 5, x); buttons(ub, 2, f >= 2 ? f - 2 : -1, 2);
    out("\x1b[%d;%dH", y + 7, x + 2);
    out(busy ? "\x1b[36m" : err[0] ? "\x1b[31m" : "\x1b[2m");
    cell(busy ? T("Deriving the master key (a few seconds)...") : err[0] ? err : T("Tab / ↑↓ move  Enter confirm  Esc cancel  Ctrl-U clear"), w - 4);
    out("\x1b[0m");
    flush_out();
}

static void act_unlock(void)
{
    char ph[1024] = "", hrs[16] = "0", err[300] = "";
    int f = 0;
    for (;;) {
        draw_unlock(ph, hrs, f, err, 0);
        char b[256]; long r = read_key(b, sizeof b, 600000);
        if (r < 0) break;
        if (r == 0) continue;
        int go = 0, quit = 0;
        if (!strcmp(b, "\x1b[A") || !strcmp(b, "\x1bOA") || !strcmp(b, "\x1b[Z")) { f = (f + 3) % 4; continue; }
        if (!strcmp(b, "\x1b[B") || !strcmp(b, "\x1bOB") || !strcmp(b, "\t")) { f = (f + 1) % 4; continue; }
        if (f >= 2 && (!strcmp(b, "\x1b[D") || !strcmp(b, "\x1b[C") || !strcmp(b, "\x1bOD") || !strcmp(b, "\x1bOC"))) { f = f == 2 ? 3 : 2; continue; }
        for (long i = 0; i < r && !go && !quit; i++) {
            unsigned char c = (unsigned char)b[i];
            if (c == '\r' || c == '\n') { if (f == 3) quit = 1; else go = 1; break; }
            if (c == 3 || (c == 27 && r == 1)) { quit = 1; break; }
            if (c == 27) break;                          /* Ignore other escape sequences */
            if (f >= 2) continue;
            char *v = f == 0 ? ph : hrs; size_t cap = f == 0 ? sizeof ph : sizeof hrs, n = strlen(v);
            if (c == 21) { memset(v, 0, cap); continue; }                         /* Ctrl-U */
            if (c == 127 || c == 8) { while (n && ((unsigned char)v[n - 1] & 0xC0) == 0x80) n--; if (n) n--; v[n] = 0; continue; }
            if (f == 1 && !((c >= '0' && c <= '9') || c == '.')) continue;
            if (c >= 32 && n + 1 < cap) { v[n++] = (char)c; v[n] = 0; }
        }
        if (quit) break;
        if (!go) continue;
        if (!ph[0]) { snprintf(err, sizeof err, T("enter the passphrase first")); f = 0; continue; }
        if (atof(hrs) < 0) { snprintf(err, sizeof err, T("time cannot be negative")); f = 1; continue; }
        draw_unlock(ph, hrs, f, "", 1);
        static char o[4096];
        env_pass(ph);
        int rc = self_run(o, sizeof o, "key", "--dir", tdir, "unlock", hrs, (const char *)NULL);
        env_pass(NULL);
        memset(ph, 0, sizeof ph);
        if (!rc) {
            load_status(); load_pending(); load_ls();
            sel = 0; top = 0;
            set_msg(!unlocked, !unlocked ? T("the subcommand says unlocked, but ssh-agent has no master key") : atof(hrs) > 0 ? T("Unlocked for %s hours: admin functions available") : T("Unlocked (permanent, until locked): admin functions available"), hrs);
            return;
        }
        last_line(o, err, sizeof err); if (!err[0]) snprintf(err, sizeof err, T("not unlocked"));
        f = 0;
    }
    memset(ph, 0, sizeof ph);
    set_msg(0, T("not unlocked"));
}

static void act_lock(void)
{
    static char o[1024];
    self_run(o, sizeof o, "key", "--dir", tdir, "lock", (const char *)NULL);
    load_status(); npd = 0;
    set_msg(0, T("Locked"));
}

static void act_approve(void)
{
    if (sel < nrw || sel - nrw >= npd) { set_msg(1, T("select a machine waiting for approval first")); return; }
    pend_t *p = &PD[sel - nrw];
    char nm[64] = "";
    char ask[200]; snprintf(ask, sizeof ask, T(" Approve %s (%s), name (Enter = numbered A-N, Esc to cancel): "), p->code, p->host);
    if (!prompt(ask, nm, sizeof nm)) return;
    static char o[4096]; int rc;
    if (nm[0]) rc = self_run(o, sizeof o, "key", "--dir", tdir, "approve", p->code, nm, (const char *)NULL);
    else rc = self_run(o, sizeof o, "key", "--dir", tdir, "approve", p->code, (const char *)NULL);
    char l[400] = ""; const char *hit = strstr(o, "Approved ");
    if (hit) { const char *e = strchr(hit, '\n'); snprintf(l, sizeof l, "%.*s", (int)(e ? e - hit : (long)strlen(hit)), hit); } else last_line(o, l, sizeof l);
    set_msg(rc != 0, "%s", Tx(l));
    char got[40] = ""; if (hit) sscanf(hit + 9, "%39[^( ]", got);
    load_ls(); load_pending();
    for (int i = 0; i < nrw; i++) if (got[0] && !strcmp(RW[i].name, got)) sel = i;
}

static void act_sign(void)
{
    if (sel >= nrw) { set_msg(1, T("select the target machine first")); return; }
    row_t *r = &RW[sel];
    char who[64] = "", svc[100] = "sh", hrs[16] = "2";
    char ask[200]; snprintf(ask, sizeof ask, T(" Pass for %s, given to (Enter = this machine, or a member name): "), r->name);
    if (!prompt(ask, who, sizeof who)) return;
    if (!prompt(T(" Services (sh / port:3389 / port:* , separated by spaces): "), svc, sizeof svc) || !svc[0]) return;
    if (!prompt(T(" Hours (0 = permanent): "), hrs, sizeof hrs) || !hrs[0]) return;
    static char o[4096]; int rc;
    show = 1;
    if (who[0]) rc = self_run(o, sizeof o, "key", "--dir", tdir, "pass", "--to", r->name, "--for", who, "--svc", svc, "--hours", hrs, (const char *)NULL);
    else rc = self_run(o, sizeof o, "key", "--dir", tdir, "pass", "--to", r->name, "--svc", svc, "--hours", hrs, (const char *)NULL);
    show = 0;
    char l[400]; last_line(o, l, sizeof l);
    if (rc) { set_msg(1, "%s", Tx(l)); return; }
    if (who[0]) pager(T(" Pass signed: send the file over, they run custhub pass <file>"), o);
    else set_msg(0, T("Pass signed: this machine to %s, services %s, %s (press Enter for a shell)"), r->name, svc, atof(hrs) > 0 ? hrs : T("permanent"));
}

static void act_remove(void)
{
    if (sel >= nrw) return;
    row_t *r = &RW[sel];
    if (r->self) { set_msg(1, T("cannot remove the local machine")); return; }
    char yn[8] = ""; char ask[200]; snprintf(ask, sizeof ask, T(" Remove %s? It disconnects at once and has to join again to come back. Type y to confirm: "), r->name);
    if (!prompt(ask, yn, sizeof yn) || strcmp(yn, "y")) { set_msg(0, T("not removed")); return; }
    static char o[4096];
    int rc = self_run(o, sizeof o, "key", "--dir", tdir, "remove", r->name, (const char *)NULL);
    char l[400]; last_line(o, l, sizeof l);
    set_msg(rc != 0, "%s", Tx(l));
    load_ls();
}

static void act_new_client(void)
{
    /* One line for all platforms (provided by the daemon, see join_line in app.c): the address is http://IP:port of a reachable machine on the network (even Win7 can download from it); first half for Windows, second half for Mac / Linux */
    static char b[1024], text[3200];
    if (ctl_get("LINE", b, sizeof b) <= 0 || !strchr(b, '\n')) { set_msg(1, T("the local daemon gave no join command (old version?)")); return; }
    char *line = strchr(b, '\n'); *line++ = 0;
    char *e = strchr(line, '\n'); if (e) *e = 0;
    osc52(line);
    snprintf(text, sizeof text,
             T("Join command (copied to the clipboard if the terminal supports it; otherwise copy it below):\n"
                 "\n"
                 "%s\n"
                 "\n"
                 "  Windows (7 and later): paste into Win+R / cmd / PowerShell, answer Yes to UAC\n"
                 "  Mac / Linux: paste into a terminal (asks for the sudo password once)\n"
                 "  Downloads from: %s\n"
                 "\n"
                 "Once it runs over there, \"New machine\" shows up here; select it and press a to approve (waits up to 30 minutes).\n"), line,
             strcmp(b, "-") ? b : T("GitHub (no reachable machine with a recent version; not available on Win7)"));
    pager(T(" Add a machine"), text);
    watching = 1; watch_end = now_ms() + 1800000;
    size_t n = 0; watch_base[0] = 0;
    for (int i = 0; i < npd && n + 9 < sizeof watch_base; i++) n += (size_t)snprintf(watch_base + n, sizeof watch_base - n, "%s ", PD[i].code);
    set_msg(0, T("Waiting for a new machine... (it appears under \"Waiting for approval\" once the command has run)"));
}

/* ---------- Main loop ---------- */
int cmd_tui(const char *dir)
{
    snprintf(tdir, sizeof tdir, "%s", dir);
    if (p_self_path(tself, sizeof tself)) { fprintf(stderr, T("cannot find the path of this program\n")); return 1; }
    static char probe[256];
    G.quiet = 0;
    int fd = ctl_open_raw(tdir);                        /* Try connecting first; on failure, report the reason as the regular CLI does (not in the group / not joined / service not running) */
    if (fd < 0) return 1;
    p_close(fd); (void)probe;
    G.quiet = 1;
    if (!p_tty_raw(1)) { p_tty_raw(0); fprintf(stderr, T("not a terminal: see custhub help for commands\n")); return 2; }
    if (!p_tty_ansi()) { p_tty_raw(0); fprintf(stderr, T("this terminal has no ANSI support (Win7 console), no interface: use the command line (custhub help)\n")); return 2; }
    in_fd = p_stdin_fd();
    screen(1);
    load_ls(); load_status(); load_pending();
    if (!msg[0]) set_msg(0, unlocked ? T("Master key unlocked: admin functions available") : T("Locked: showing this machine only; unlock to see the network and manage it"));
    for (;;) {
        int was = unlocked;
        if (unlocked) draw(); else draw_locked();
        char b[64]; long r = read_key(b, sizeof b, 2000);
        if (r < 0) break;
        int64_t now = now_ms();
        if (now - t_ls > 2000) load_ls();
        if (now - t_status > 15000) load_status();
        if (unlocked && now - t_pend > (watching ? 5000 : 20000)) load_pending();
        if (was && !unlocked) { npd = 0; watching = 0; lsel = 0; set_msg(1, T("Master key expired or locked: showing this machine only")); }
        if (r == 0) continue;
        if (!was) {                                      /* Locked screen: buttons only */
            if (!strcmp(b, "\x1b[D") || !strcmp(b, "\x1bOD") || !strcmp(b, "\x1b[A") || !strcmp(b, "\x1bOA") || !strcmp(b, "\x1b[Z") || !strcmp(b, "h") || !strcmp(b, "k")) { lsel = (lsel + LB_N - 1) % LB_N; continue; }
            if (!strcmp(b, "\x1b[C") || !strcmp(b, "\x1bOC") || !strcmp(b, "\x1b[B") || !strcmp(b, "\x1bOB") || !strcmp(b, "\t") || !strcmp(b, "l") || !strcmp(b, "j")) { lsel = (lsel + 1) % LB_N; continue; }
            int a = -1;
            if (b[0] == '\r' || b[0] == '\n') a = lsel;
            else if (b[0] == 'u') a = LB_UNLOCK;
            else if (b[0] == 'q' || b[0] == 3) a = LB_QUIT;
            else if (b[0] == 'r') { load_ls(); load_status(); set_msg(0, T("Refreshed")); }
            if (a == LB_QUIT) break;
            if (a == LB_UNLOCK) act_unlock();
            continue;
        }
        int nitems = nrw + (unlocked ? npd : 0);
        if (!strcmp(b, "\x1b[A") || !strcmp(b, "\x1bOA") || !strcmp(b, "k")) { if (sel > 0) sel--; continue; }
        if (!strcmp(b, "\x1b[B") || !strcmp(b, "\x1bOB") || !strcmp(b, "j")) { if (sel + 1 < nitems) sel++; continue; }
        if (b[0] == 'q' || b[0] == 3) break;
        if (b[0] == '\r' || b[0] == '\n') { if (sel < nrw) act_shell(); else if (unlocked) act_approve(); continue; }
        switch (b[0]) {
        case 'r': load_ls(); load_status(); load_pending(); set_msg(0, T("Refreshed")); break;
        case 'v': act_pass_list(); break;
        case 'e': act_alias(); break;
        case 'f': act_fwd(); break;
        case 'i': act_pass_install(); break;
        case 'u': set_msg(0, T("already unlocked")); break;
        case 'l': act_lock(); lsel = 0; break;
        case 'a': act_approve(); break;
        case 's': act_sign(); break;
        case 'n': act_new_client(); break;
        case 'd': act_remove(); break;
        default: break;
        }
    }
    screen(0);
    return 0;
}
