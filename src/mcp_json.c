/* JSON-RPC input is untrusted. Parse the entire document before dispatch.
 * Flat preorder tokens double as an explicit container stack while reading.
 * Only the transport frame size limits nesting. No locale conversions. */
#include "mcp_json.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static const char *space(const char *p, const char *end)
{
    while (p < end && (*p == ' ' || *p == '\r' || *p == '\n' || *p == '\t')) p++;
    return p;
}

static int hex4(const char *p, const char *end)
{
    if (end - p < 4) return -1;
    int n = 0;
    for (int i = 0; i < 4; i++) {
        int c = (unsigned char)p[i];
        if (c >= '0' && c <= '9') n = 16*n + c - '0';
        else if ((c | 32) >= 'a' && (c | 32) <= 'f') n = 16*n + (c | 32) - 'a' + 10;
        else return -1;
    }
    return n;
}

static const char *string(const char *p, const char *end, char **next)
{
    char *s = *next;
    while (p < end) {
        unsigned c = (unsigned char)*p++;
        if (c == '"') { *s++ = 0; *next = s; return p; }
        if (c < 32) return NULL;
        if (c == '\\') {
            if (p == end || !*p) return NULL;
            if (*p != 'u') {
                const char *keys = "\"\\/bfnrt", *k = strchr(keys, *p++);
                if (!k) return NULL;
                *s++ = "\"\\/\b\f\n\r\t"[k - keys]; continue;
            }
            int cp = hex4(++p, end);
            if (cp <= 0) return NULL;  /* No embedded NUL in C arguments. */
            p += 4;
            if (cp >= 0xd800 && cp <= 0xdbff) {
                if (end-p < 6 || *p != '\\' || p[1] != 'u') return NULL;
                int low = hex4(p+2, end);
                if (low < 0xdc00 || low > 0xdfff) return NULL;
                p += 6; cp = 0x10000 + ((cp - 0xd800) << 10) + low - 0xdc00;
            } else if (cp >= 0xdc00 && cp <= 0xdfff) return NULL;
            if (cp < 128) { *s++ = (char)cp; continue; }
            int count = cp < 0x800 ? 1 : cp < 0x10000 ? 2 : 3;
            *s++ = (char)((count == 1 ? 0xc0 : count == 2 ? 0xe0 : 0xf0) | (cp >> (6*count)));
            while (count--) *s++ = (char)(0x80 | ((cp >> (6*count)) & 63));
        } else {
            *s++ = (char)c;
            if (c < 128) continue;
            int count = c < 0xe0 ? 1 : c < 0xf0 ? 2 : 3;
            if (c < 0xc2 || c > 0xf4 || end-p < count ||
                (c == 0xe0 && (unsigned char)*p < 0xa0) || (c == 0xed && (unsigned char)*p >= 0xa0) ||
                (c == 0xf0 && (unsigned char)*p < 0x90) || (c == 0xf4 && (unsigned char)*p >= 0x90)) return NULL;
            while (count--) {
                if (((unsigned char)*p & 0xc0) != 0x80) return NULL;
                *s++ = *p++;
            }
        }
    }
    return NULL;
}

static const char *number(const char *p, const char *end)
{
    if (*p == '-') p++;
    if (p == end || *p < '0' || *p > '9') return NULL;
    if (*p == '0') p++;
    else while (p < end && *p >= '0' && *p <= '9') p++;
    for (int i = 0; i < 2; i++) {
        if (p == end || (i ? (*p != 'e' && *p != 'E') : *p != '.')) continue;
        p++;
        if (i && p < end && (*p == '+' || *p == '-')) p++;
        if (p == end || *p < '0' || *p > '9') return NULL;
        while (p < end && *p >= '0' && *p <= '9') p++;
    }
    return p;
}

void mj_free(mj_doc *d)
{
    free(d->data); free(d->v); memset(d, 0, sizeof *d);
}

int mj_read(mj_doc *d, const char *input, size_t size)
{
    const char *end = input + size, *p = space(input, end);
    char *s = d->data = malloc(size + 1);
    size_t parent = SIZE_MAX;
    int key = 0;
    if (!s) return -1;
    for (;;) {
        if (p == end || (key && *p != '"')) goto bad;
        if (d->count == d->cap) {
            size_t cap = d->cap ? 2*d->cap : 32;
            if (cap > SIZE_MAX / sizeof *d->v) goto bad;
            mj_token *v = realloc(d->v, cap * sizeof *v);
            if (!v) goto bad;
            d->cap = cap; d->v = v;
        }
        mj_token *t = &d->v[d->count++];
        t->type = *p; t->text = s; t->end = 1;
        if (*p == '{' || *p == '[') {
            p = space(p+1, end);
            if (p == end) goto bad;
            if (*p == (t->type == '{' ? '}' : ']')) p++;
            else {
                t->end = parent; parent = d->count - 1;
                key = t->type == '{'; continue;
            }
        } else if (*p == '"') {
            p = string(p+1, end, &s);
            if (!p) goto bad;
        } else {
            const char *start = p;
            const char *word = *p == 't' ? "true" : *p == 'f' ? "false" : *p == 'n' ? "null" : NULL;
            if (word) {
                size_t n = strlen(word);
                if ((size_t)(end-p) < n || memcmp(p, word, n)) goto bad;
                p += n;
            } else {
                p = number(p, end);
                if (!p) goto bad;
                t->type = '#';
            }
            memcpy(s, start, (size_t)(p-start)); s += p-start; *s++ = 0;
        }
        p = space(p, end);
        if (key) {
            if (p == end || *p != ':') goto bad;
            p = space(p+1, end); key = 0; continue;
        }
        for (;;) {
            if (parent == SIZE_MAX) { if (p != end) goto bad; return 0; }
            if (p == end) goto bad;
            mj_token *container = d->v + parent;
            if (*p == ',') { p = space(p+1, end); key = container->type == '{'; break; }
            if (*p != (container->type == '{' ? '}' : ']')) goto bad;
            p = space(p+1, end);
            size_t up = container->end; container->end = d->count - parent; parent = up;
        }
    }
bad:
    mj_free(d); return -1;
}

const mj_token *mj_get(const mj_token *object, const char *key)
{
    /* A duplicate is invalid even for optional keys. Never treat it as absent. */
    static const mj_token duplicate = {0};
    const mj_token *found = NULL;
    if (!object || object->type != '{') return NULL;
    for (size_t k = 1; k < object->end; k += 1 + object[k+1].end) {
        if (strcmp(object[k].text, key)) continue;
        if (found) return &duplicate;
        found = object + k + 1;
    }
    return found;
}
