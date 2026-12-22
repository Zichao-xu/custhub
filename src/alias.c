/* Alias: a name humans and AI can give a machine ("office PC", "box", "remote PC"), accepted wherever a machine name is used
 *   Stored only on this machine (aliases file in the node directory, unsigned and never broadcast): aliases are just labels, public keys identify machines; other machines cannot fool this machine by assigning themselves aliases
 *   One entry per line: public key, alias, added by (human / ai), time added (unix seconds); aliases follow public keys and survive machine renames; aliases of machines removed from the member list are neither shown nor resolved
 *   Resolution: member list names take precedence over aliases; an alias can refer to multiple machines, in which case list them instead of guessing
 *   Only the daemon on this machine writes the file (both CLI and UI use ALIAS on the control port) */
#include "mesh.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define MAXA 256
#define PERM 8                                            /* Maximum number of aliases per machine */
typedef struct { uint8_t ed[32]; char a[48]; char by[8]; long long at; } alias_t;
static alias_t A[MAXA]; static int na;

static void say(buf_t *o, const char *s) { buf_add(o, s, strlen(s)); }

void alias_load(void)
{
    static char t[MAXA * 160]; char p[300];
    na = 0;
    snprintf(p, sizeof p, "%s/aliases", G.dir);
    if (m_read(p, t, sizeof t) < 0) return;
    char *sv = NULL;
    for (char *ln = m_tok(t, "\n", &sv); ln && na < MAXA; ln = m_tok(NULL, "\n", &sv)) {
        char kb[64], a[64], by[16]; long long at = 0;
        if (ln[0] == '#' || sscanf(ln, "%63s %63s %15s %lld", kb, a, by, &at) < 2 || strlen(a) >= sizeof A[0].a) continue;
        alias_t *x = &A[na];
        if (b64_decode(kb, strlen(kb), x->ed, 32) != 32) continue;
        snprintf(x->a, sizeof x->a, "%s", a); snprintf(x->by, sizeof x->by, "%s", strcmp(by, "ai") ? "human" : "ai"); x->at = at;
        na++;
    }
}

static int save(void)
{
    static char o[MAXA * 160]; size_t ol = 0; char p[300], kb[48];
    ol += (size_t)snprintf(o, sizeof o, T("# custhub aliases (local only): key alias added-by time; edit with custhub alias\n"));
    for (int i = 0; i < na; i++) {
        b64_encode(A[i].ed, 32, kb);
        ol += (size_t)snprintf(o + ol, sizeof o - ol, "%s %s %s %lld\n", kb, A[i].a, A[i].by, A[i].at);
    }
    snprintf(p, sizeof p, "%s/aliases", G.dir);
    return m_write(p, o, ol);
}

/* User-supplied machine identifier -> member list entry: prefer names, then aliases unique to one machine */
member_t *member_find(const char *s)
{
    member_t *m = member_by_name(s);
    if (m) return m;
    for (int i = 0; i < na; i++) {
        if (strcmp(A[i].a, s)) continue;
        member_t *x = member_by_ed(A[i].ed);
        if (!x) continue;
        if (m && m != x) return NULL;                   /* Matches multiple machines: do not guess */
        m = x;
    }
    return m;
}

/* Human-readable resolution failure: list the machines if the alias matches several; otherwise report that the machine is not on the member list */
const char *member_miss(const char *s)
{
    static char w[400]; size_t l = 0; int n = 0;
    for (int i = 0; i < na; i++) {
        member_t *x = strcmp(A[i].a, s) ? NULL : member_by_ed(A[i].ed);
        if (!x) continue;
        if (n) l += (size_t)snprintf(w + l, sizeof w - l, ", %s", x->name);
        else l += (size_t)snprintf(w + l, sizeof w - l, T("alias %s is on %s"), s, x->name);
        n++;
        if (l >= sizeof w - 60) break;
    }
    if (n > 1) { snprintf(w + l, sizeof w - l, T("; use the machine name")); return w; }
    snprintf(w, sizeof w, T("%s is not a member (nor an alias; list aliases: custhub alias)"), s);
    return w;
}

/* This machine's aliases joined with sep; none = "" */
const char *alias_of(const uint8_t ed[32], const char *sep)
{
    static char w[PERM * 52]; size_t l = 0; w[0] = 0;
    for (int i = 0; i < na; i++) if (!memcmp(A[i].ed, ed, 32)) l += (size_t)snprintf(w + l, sizeof w - l, "%s%s", l ? sep : "", A[i].a);
    return w;
}

static int reserved(const char *s) { return !strcmp(s, "ls") || !strcmp(s, "del") || !strcmp(s, "set") || !strcmp(s, "json") || !strcmp(s, "tsv"); }

/* Alias validity: 1..47 bytes, no whitespace or , : @ / [ ] # " ' \, not just digits and dots (like a port or IP), no conflict with member list names */
static const char *bad_alias(const char *s)
{
    size_t n = strlen(s);
    if (!n || n >= sizeof A[0].a) return T("an alias is 1 to 47 bytes long");
    int digits = 1;
    for (const unsigned char *c = (const unsigned char *)s; *c; c++) {
        if (*c <= 0x20 || *c == 0x7f || strchr(",:@/[]#\"'\\", *c)) return T("an alias cannot contain spaces or , : @ / [ ] # \" ' \\");
        if (!((*c >= '0' && *c <= '9') || *c == '.')) digits = 0;
    }
    if (digits) return T("an alias cannot be all digits (it would clash with ports and IPs)");
    if (s[0] == '-' || reserved(s)) return T("an alias cannot start with - or be ls / del / set / json / tsv");
    if (member_by_name(s)) return T("that is already the name of a member");
    return NULL;
}

static int find(const uint8_t ed[32], const char *a)
{
    for (int i = 0; i < na; i++) if (!memcmp(A[i].ed, ed, 32) && !strcmp(A[i].a, a)) return i;
    return -1;
}

static int count(const uint8_t ed[32]) { int n = 0; for (int i = 0; i < na; i++) n += !memcmp(A[i].ed, ed, 32); return n; }

static const char *by_name(const char *by) { return strcmp(by, "ai") ? T("human") : "AI"; }

static void list(buf_t *o, int how)                       /* how: 0 human-readable, 1 json, 2 tsv (for the UI) */
{
    char m[400]; int first = 1, any = 0;
    if (how == 1) say(o, "[");
    for (int t = 0; t < G.trust.n; t++) {
        member_t *mm = &G.trust.m[t]; size_t l = 0;
        for (int i = 0; i < na; i++) {
            if (memcmp(A[i].ed, mm->ed, 32)) continue;
            if (how == 1) {
                say(o, first ? "{\"name\":" : ",{\"name\":"); json_str(o, mm->name); say(o, ",\"alias\":"); json_str(o, A[i].a);
                snprintf(m, sizeof m, ",\"by\":\"%s\",\"at\":%lld}", A[i].by, A[i].at); say(o, m); first = 0;
            } else if (how == 2) { snprintf(m, sizeof m, "%s\t%s\t%s\t%lld\n", mm->name, A[i].a, A[i].by, A[i].at); say(o, m); }
            else {
                char d[16] = "?"; time_t tt = (time_t)A[i].at; struct tm *tm = A[i].at ? localtime(&tt) : NULL;
                if (tm) strftime(d, sizeof d, "%Y-%m-%d", tm);
                if (!l) { snprintf(m, sizeof m, "  %-8s", mm->name); say(o, m); l = 1; }
                snprintf(m, sizeof m, T("  %s (added by %s %s)"), A[i].a, by_name(A[i].by), d); say(o, m);
            }
            any = 1;
        }
        if (l) say(o, "\n");
    }
    if (how == 1) say(o, "]\n");
    if (!how && !any) say(o, T("No aliases yet. Add one: custhub alias <machine> <alias>... (e.g. custhub alias A-8 office-pc)\n"));
}

/* Control port ALIAS <args>:
 *   ALIAS [ls | json | tsv]                         List
 *   ALIAS add <human|ai> <machine> <alias>...        Add
 *   ALIAS set <human|ai> <machine> [alias...]        Replace all aliases for this machine (for the UI; none = delete all)
 *   ALIAS del <alias> | del <machine> <alias>...     Delete (alias alone = remove it from all machines that have it)
 *   ALIAS resolve <name or alias>                    -> name / ERR reason */
void alias_ctl(buf_t *o, const char *args)
{
    char t[2048], *av[24]; int n = 0; char *sv = NULL, m[600];
    snprintf(t, sizeof t, "%s", args ? args : "");
    for (char *x = m_tok(t, " ", &sv); x && n < 24; x = m_tok(NULL, " ", &sv)) av[n++] = x;
    if (!n || !strcmp(av[0], "ls")) { list(o, 0); return; }
    if (!strcmp(av[0], "json")) { list(o, 1); return; }
    if (!strcmp(av[0], "tsv")) { list(o, 2); return; }
    if (!strcmp(av[0], "resolve") && n == 2) {
        member_t *mm = member_find(av[1]);
        snprintf(m, sizeof m, mm ? "%s\n" : "ERR %s\n", mm ? mm->name : member_miss(av[1])); say(o, m); return;
    }
    if ((!strcmp(av[0], "add") && n >= 4) || (!strcmp(av[0], "set") && n >= 3)) {
        const char *by = strcmp(av[1], "ai") ? "human" : "ai";
        member_t *mm = member_find(av[2]);
        if (!mm) { snprintf(m, sizeof m, "ERR %s\n", member_miss(av[2])); say(o, m); return; }
        int set = !strcmp(av[0], "set");
        for (int i = 3; i < n; i++) {                   /* Validate everything first: if any check fails, change nothing */
            const char *why = bad_alias(av[i]);
            if (why) { snprintf(m, sizeof m, "ERR %s: %s\n", av[i], Tx(why)); say(o, m); return; }
        }
        int had = count(mm->ed), keep = 0, add = 0;
        for (int i = 3; i < n; i++) { int dup = 0; for (int j = 3; j < i; j++) dup |= !strcmp(av[i], av[j]); if (!dup) { if (find(mm->ed, av[i]) >= 0) keep++; else add++; } }
        if ((set ? keep : had) + add > PERM) { snprintf(m, sizeof m, T("ERR at most %d aliases per machine (%s already has %d)\n"), PERM, mm->name, had); say(o, m); return; }
        if (na - (set ? had - keep : 0) + add > MAXA) { say(o, T("ERR too many aliases (256 in total)\n")); return; }
        int del = 0;
        if (set) for (int i = 0; i < na; i++) {
            if (memcmp(A[i].ed, mm->ed, 32)) continue;
            int still = 0; for (int j = 3; j < n; j++) still |= !strcmp(A[i].a, av[j]);
            if (!still) { A[i--] = A[--na]; del++; }
        }
        for (int i = 3; i < n; i++) {
            if (find(mm->ed, av[i]) >= 0) continue;
            alias_t *x = &A[na++]; memcpy(x->ed, mm->ed, 32);
            snprintf(x->a, sizeof x->a, "%s", av[i]); snprintf(x->by, sizeof x->by, "%s", by); x->at = (long long)time(NULL);
        }
        if ((add || del) && save()) { alias_load(); say(o, T("ERR cannot write the alias file\n")); return; }
        if (add || del) logf_("alias: %s is now called %s (changed by %s)", mm->name, count(mm->ed) ? alias_of(mm->ed, ", ") : "(no alias)", by_name(by));
        const char *now = alias_of(mm->ed, ", ");
        if (!add && !del) snprintf(m, sizeof m, T("%s aliases unchanged: %s\n"), mm->name, now[0] ? now : T("(none)"));
        else snprintf(m, sizeof m, T("%s aliases: %s\n"), mm->name, now[0] ? now : T("(none left)"));
        say(o, m);
        for (int i = 3; i < n; i++) {                   /* Same alias on other machines: warn that using it will prompt for a machine name */
            for (int j = 0; j < na; j++) if (!strcmp(A[j].a, av[i]) && memcmp(A[j].ed, mm->ed, 32) && member_by_ed(A[j].ed)) {
                snprintf(m, sizeof m, T("Note: %s is also an alias of %s; using it will ask for the machine name\n"), av[i], member_by_ed(A[j].ed)->name); say(o, m); break;
            }
        }
        return;
    }
    if (!strcmp(av[0], "del") && n >= 2) {
        int hit = 0;
        if (n == 2) { for (int i = 0; i < na; i++) if (!strcmp(A[i].a, av[1])) { A[i--] = A[--na]; hit++; } }
        else {
            member_t *mm = member_find(av[1]);
            if (!mm) { snprintf(m, sizeof m, "ERR %s\n", member_miss(av[1])); say(o, m); return; }
            for (int j = 2; j < n; j++) { int k = find(mm->ed, av[j]); if (k >= 0) { A[k] = A[--na]; hit++; } }
        }
        if (!hit) { say(o, T("ERR no such alias (list aliases: custhub alias)\n")); return; }
        if (save()) { alias_load(); say(o, T("ERR cannot write the alias file\n")); return; }
        logf_("alias: removed %d", hit);
        snprintf(m, sizeof m, T("removed %d aliases\n"), hit); say(o, m); return;
    }
    say(o, T("ERR usage: custhub alias [<machine> <alias>... | del <alias> | del <machine> <alias>...]\n"));
}
