/* l10n.c - interface languages. Texts are English in the source; the catalog l10n.inc is maintained by tools/l10n.py.
   The daemon speaks English except while it answers a local command, whose language comes with the request. */
#include "mesh.h"
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

static const char *const CODE[] = { "en", "zh", "es", "pt", "fr", "ru", "ja" };     /* same order as LANGS in tools/l10n.py */
#define NLANG ((int)(sizeof CODE / sizeof *CODE))
#define M(en, ...) { en, __VA_ARGS__ },
static const char *const CAT[][7] = {
#include "l10n.inc"
    { "", 0, 0, 0, 0, 0, 0 }
};
#define NCAT ((int)(sizeof CAT / sizeof *CAT))
static int cur;

const char *lang_get(void) { return CODE[cur]; }

/* "zh_CN.UTF-8", "pt-BR", "ja"... ; unknown = English */
void lang_set(const char *s)
{
    cur = 0;
    for (int i = 1; s && i < NLANG; i++)
        if (!strncmp(s, CODE[i], 2) && !((s[2] >= 'a' && s[2] <= 'z') || (s[2] >= 'A' && s[2] <= 'Z'))) cur = i;
}

/* Choice zero follows the system. Keep native names readable in every locale. */
static const char *const names[] = { "English", "简体中文", "Español", "Português", "Français", "Русский", "日本語" }; /* l10n-ok */
static int saved, system_lang, overridden;
int lang_count(void) { return NLANG + 1; }
int lang_choice(void) { return saved; }
const char *lang_name(int i) { return i ? names[i-1] : T("System default"); }
static const char *code(int i) { return i ? CODE[i-1] : "auto"; }

static int choice(const char *s)
{
    for (int i = 0; i < lang_count(); i++) if (!strcmp(s, code(i))) return i;
    return -1;
}

static int pref_path(char *path, size_t cap)
{
    int n = snprintf(path, cap, "%s%clanguage", p_user_dir(), p_sep());
    return n > 0 && (size_t)n < cap ? 0 : -1;
}

void lang_init(void)
{
    const char *e = getenv("CUSTHUB_LANG");
    overridden = e && *e;
    static const char *const V[] = { "LC_ALL", "LC_MESSAGES", "LANG" };
    char b[32] = "", path[1200];
    const char *locale = NULL;
    for (size_t i = 0; i < sizeof V / sizeof *V; i++) {
        locale = getenv(V[i]); if (locale && *locale) break;
    }
    if (!locale || !*locale) locale = !p_ui_lang(b, sizeof b) ? b : "en";
    lang_set(locale);
    system_lang = cur;
    saved = !pref_path(path, sizeof path) && m_read(path, b, sizeof b) > 0 ? choice(b) : 0;
    if (saved < 0) saved = 0;
    if (overridden) lang_set(e);
    else if (saved) cur = saved - 1;
}

int lang_save(int i)
{
    char path[1200];
    if (pref_path(path, sizeof path) || p_mkdir(p_user_dir()) || m_write(path, code(i), strlen(code(i)))) return -1;
    saved = i;
    cur = saved ? saved - 1 : system_lang;
    return 0;
}

int cmd_lang(int argc, char **argv, int json)
{
    int effective = cur;
    if (json) cur = 0;
    int i = argc == 2 ? saved : argc == 3 ? choice(argv[2]) : -1;
    if (i < 0) {
        fprintf(stderr, T("Usage: custhub lang [auto|en|zh|es|pt|fr|ru|ja]\n"));
        return 2;
    }
    if (argc == 3 && lang_save(i)) { fprintf(stderr, "%s\n", T("Cannot save language")); return 1; }
    if (argc == 2 || overridden) cur = effective;
    if (json) printf("{\"language\":\"%s\",\"effective\":\"%s\"}\n", code(saved), lang_get());
    else {
        printf("%s: %s (%s)\n", T("Language"), lang_name(saved), code(saved));
        if (!saved || overridden) printf("%s: %s (%s)\n", overridden ? "CUSTHUB_LANG" : T("System"), names[cur], lang_get());
    }
    return 0;
}

const char *T(const char *en)
{
    if (cur) for (int i = 0; i < NCAT; i++) if (!strcmp(CAT[i][0], en)) return CAT[i][cur] ? CAT[i][cur] : en;
    return en;
}

/* length of the printf specifier at p, 0 = none */
static size_t spec(const char *p)
{
    if (*p != '%') return 0;
    size_t n = 1 + strspn(p + 1, "-+ #0123456789.*lzh");
    return p[n] ? n + 1 : 0;
}

/* does s match the format f? at[] / len[] receive the filled-in values. steps bounds the work: s may come from another machine */
static int steps;
static int match(const char *f, const char *s, const char **at, size_t *len, int n)
{
    for (; *f; f++, s++) {
        if (*f == '\n' && !f[1] && !*s) return 1;            /* a single line taken out of an output has lost its newline */
        if (--steps < 0) return 0;
        size_t k = spec(f);
        if (k && f[k - 1] != '%') {
            if (n >= 10) return 0;
            for (const char *e = s + strlen(s); e >= s; e--)          /* longest first: values may contain the separator */
                if (match(f + k, e, at, len, n + 1)) { at[n] = s; len[n] = (size_t)(e - s); return 1; }
            return 0;
        }
        if (k) f += k - 1;
        if (*f != *s) return 0;
    }
    return !*s;
}

/* Translate a finished English text (a stored state, or a reason another machine sent): find the format it came from
   and fill the same values into the translation. Unknown texts are returned as they are. */
const char *Tx(const char *s)
{
    static char ring[8][600]; static int r, depth;
    if (!cur || !s || !*s || strlen(s) > 500) return s;
    int best = -1; size_t lit = 0; const char *at[10]; size_t len[10];
    for (int i = 0; i < NCAT; i++) {
        const char *f = CAT[i][0]; size_t l = 0;
        for (const char *p = f; *p; ) { size_t k = spec(p); if (k) p += k; else { l += *p != ' '; p++; } }
        if (!CAT[i][cur] || l < 3 || l <= lit || strlen(f) > 300) continue;      /* the most specific format wins */
        size_t k = strcspn(f, "%");
        steps = 20000;
        if (!strncmp(f, s, k) && match(f, s, at, len, 0)) { best = i; lit = l; }
    }
    if (best < 0 || depth > 2) return s;
    steps = 20000; match(CAT[best][0], s, at, len, 0);
    char o[600]; size_t w = 0; int n = 0;
    for (const char *p = CAT[best][cur]; *p && w + 1 < sizeof o; ) {
        size_t k = spec(p);
        if (!k) { o[w++] = *p++; continue; }
        if (p[k - 1] == '%') o[w++] = '%';
        else if (n < 10) {
            char v[520]; snprintf(v, sizeof v, "%.*s", (int)len[n], at[n]); n++;
            depth++; const char *t = Tx(v); depth--;                  /* a reason inside a reason */
            size_t tl = strlen(t); if (tl > sizeof o - 1 - w) tl = sizeof o - 1 - w;
            memcpy(o + w, t, tl); w += tl;
        }
        p += k;
    }
    if (w && o[w - 1] == '\n' && s[strlen(s) - 1] != '\n') w--;
    o[w] = 0;
    char *res = ring[r++ % 8]; memcpy(res, o, w + 1);
    return res;
}

/* long help text: every line is a catalog entry of its own */
/* the run of two or more spaces between the columns of a help line */
static const char *gap(const char *s) { s += strspn(s, " "); return strstr(s, "  "); }

void T_LINES(FILE *o, const char *s)
{
    while (*s) {
        size_t n = strcspn(s, "\n"); char l[400];
        if (n < sizeof l) {
            memcpy(l, s, n); l[n] = 0; const char *t = T(l), *a = gap(l), *b = t == l ? NULL : gap(t);
            if (a && b) {                                /* "  command   what it does": keep the second column where English has it */
                char k[400]; snprintf(k, sizeof k, "%.*s", (int)(b - t), t);
                int w = (int)(a - l) + (int)strspn(a, " ") - disp_w(k);
                fprintf(o, "%s%*s%s", k, w < 2 ? 2 : w, "", b + strspn(b, " "));
            } else fputs(t, o);
        } else fwrite(s, 1, n, o);
        s += n; if (*s) { fputc('\n', o); s++; }
    }
}

/* CJK and fullwidth characters take 2 cells */
int cp_next(const char *s, int *w)
{
    unsigned c = (unsigned char)*s; int n = 1;
    if (c >= 0xF0) { c &= 7; n = 4; } else if (c >= 0xE0) { c &= 15; n = 3; } else if (c >= 0xC0) { c &= 31; n = 2; }
    for (int i = 1; i < n; i++) { if (!s[i]) { n = i; break; } c = c << 6 | (s[i] & 63); }
    *w = (c >= 0x1100 && c <= 0x115F) || (c >= 0x2E80 && c <= 0xA4CF) || (c >= 0xAC00 && c <= 0xD7A3) || (c >= 0xF900 && c <= 0xFAFF) ||
         (c >= 0xFE30 && c <= 0xFE4F) || (c >= 0xFF00 && c <= 0xFF60) || (c >= 0xFFE0 && c <= 0xFFE6) ? 2 : 1;
    return n;
}
int disp_w(const char *s) { int t = 0, w; while (*s) { s += cp_next(s, &w); t += w; } return t; }
int label_w(int n, ...)
{
    int m = 0; va_list v; va_start(v, n);
    while (n--) { int w = disp_w(va_arg(v, const char *)); if (w > m) m = w; }
    va_end(v); return m;
}
