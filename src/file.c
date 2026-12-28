/* File transfer (custhub send / pull): peer's built-in "file" service (either file or sh in the pass; file + dir line = restricted to that directory, drop + dir = new uploads only)
 *   send:  client "PUT <size> <hash>\n<remote path>\n<filename>\n" -> server "OK <resume offset>\n" | "ERR reason\n"
 *          client sends remaining bytes -> server receives all bytes, verifies hash, renames into place -> "DONE\n" | "ERR reason\n"
 *   pull:  client "GET\n<remote path>\n" -> server "OK <size> <hash> <filename>\n" | "ERR reason\n"
 *          client "FROM <start offset>\n" -> server sends through EOF and closes -> client verifies hash and renames into place
 *   list:  "LIST [cursor]\n" -> one JSON page of direct children for an explicit file read grant
 *   Resume: save partial transfers as "<target>.<first 8 hash digits>.custhub-part"; resume the same file (same hash) at the partial file's size
 *   Integrity: BLAKE2b-256 over the entire file; discard the partial (temporary) file on mismatch, rename over the target only on match
 *   Paths: UTF-8 (Chinese characters and spaces work on Windows); if the remote path is an existing directory or ends in / or \, use the original filename inside it
 *   file:<grant> requires a task id after the PUT hash. DONE includes the task, size and digest. STATUS <task> retrieves the saved receipt. */
#include "mesh.h"
#include "vendor/monocypher.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAXF 8
#define FCHUNK 65536
enum { FS_HEAD, FS_RECV, FS_SEND, FS_HASH, FS_LIST, FS_DONE };
typedef struct {
    int used, fd, st, get, drop;  /* drop: upload box (pass svc is drop): only new files may be uploaded to root; no downloads or overwrites */
    char root[1100];              /* Real path of the pass's dir line: restrict access to this directory (empty = unrestricted) */
    void *f, *scan; buf_t in, out;
    char path[1100], part[1200], hash[65];
    pass_t scope;               /* Authenticated by svc_open. grant is empty for legacy file streams. */
    char task[33], journal[400];
    int photo;
    int64_t size, got, end;
    crypto_blake2b_ctx h;
} fs_t;
static fs_t F[MAXF];
const char *file_grant_id, *file_task_id;

static void hexof(const uint8_t *b, size_t n, char *o) { for (size_t i = 0; i < n; i++) snprintf(o + 2 * i, 3, "%02x", b[i]); }

/* Hash the entire file (read up to upto bytes, -1 = all), also updating ctx (hash the existing portion first when resuming) */
static int hash_file(const char *path, int64_t upto, crypto_blake2b_ctx *ctx, char *hex)
{
    static uint8_t b[FCHUNK]; crypto_blake2b_ctx own; crypto_blake2b_ctx *c = ctx ? ctx : &own;
    if (!ctx) crypto_blake2b_init(c, 32);
    void *f = p_fopen(path, "rb");
    if (!f) return -1;
    int64_t left = upto; size_t r;
    while ((upto < 0 || left > 0) && (r = fread(b, 1, upto < 0 || left > (int64_t)sizeof b ? sizeof b : (size_t)left, (FILE *)f)) > 0) {
        crypto_blake2b_update(c, b, r); left -= (int64_t)r;
    }
    int failed = ferror((FILE *)f);
    if (fclose((FILE *)f) || failed || (upto > 0 && left > 0)) return -1;
    if (hex) { uint8_t d[32]; crypto_blake2b_final(c, d); hexof(d, 32, hex); }
    return 0;
}

static const char *base_of(const char *p)
{
    const char *b = p;
    for (const char *c = p; *c; c++) if (*c == '/' || *c == '\\') b = c + 1;
    return b;
}

/* Target path: append the filename if the given path is an existing directory or ends in a separator */
static int target_of(const char *dst, const char *name, char *out, size_t cap)
{
    size_t n = strlen(dst);
    int dir = n && (dst[n - 1] == '/' || dst[n - 1] == '\\');
    if (!dir && p_isdir(dst)) dir = 2;
    int len = dir ? snprintf(out, cap, "%s%s%s", dst, dir == 2 ? (char[]){ p_sep(), 0 } : "", name)
                  : snprintf(out, cap, "%s", dst);
    return len < 0 || (size_t)len >= cap ? -1 : 0;
}

static int name_ok(const char *n) { return *n && strcmp(n, ".") && strcmp(n, "..") && !strpbrk(n, "/\\\r\n"); }
static int hex_ok(const char *s, size_t len) { return strlen(s) == len && strspn(s, "0123456789abcdef") == len; }

/* Directory restriction: the path must remain within root after resolving symlinks / junctions / .. (root is already a real path)
 *   Resolve relative paths (no leading /, \, or drive letter) against root so holders of directory-restricted passes need not know its absolute path on the peer */
static int is_abs(const char *p) { return p[0] == '/' || p[0] == '\\' || (((p[0] | 32) >= 'a' && (p[0] | 32) <= 'z') && p[1] == ':'); }
static int in_root(const fs_t *x, const char *p, char *out, size_t cap)
{
    int n = x->root[0] && !is_abs(p) ? snprintf(out, cap, "%s%c%s", x->root, p_sep(), p) : snprintf(out, cap, "%s", p);
    return n < 0 || (size_t)n >= cap ? -1 : 0;
}
static int under_root(const fs_t *x, const char *p)    /* p must already exist */
{
    char r[1100];
    if (!x->root[0]) return 1;
    if (p_realpath(p, r, sizeof r)) return 0;
    size_t n = strlen(x->root);
    if (strncmp(r, x->root, n)) return 0;
    return !r[n] || r[n] == p_sep() || x->root[n - 1] == p_sep();
}

/* ---------- Server (in the daemon) ---------- */
int file_accept(const char *root, int drop, const pass_t *scope, char *why, size_t wcap)
{
    char rr[1100] = "";
    if (scope && (!root || !*root || !grant_id_ok(scope->grant))) { snprintf(why, wcap, N_("bad grant")); return -1; }
    if (scope && !grant_active(scope, why, wcap)) return -1;
    if (root && p_realpath(root, rr, sizeof rr)) { snprintf(why, wcap, N_("the directory this pass is limited to does not exist here")); return -1; }
    for (int k = 0; k < MAXF; k++) if (!F[k].used) {
        int sp[2];
        if (p_pair(sp)) { snprintf(why, wcap, N_("cannot open a file channel")); return -1; }
        memset(&F[k], 0, sizeof F[k]);
        F[k].used = 1; F[k].fd = sp[1]; F[k].st = FS_HEAD; F[k].end = now_ms() + 30000;
        if (scope) { F[k].scope = *scope; F[k].photo = !strcmp(scope->svc, "photos"); }
        snprintf(F[k].root, sizeof F[k].root, "%s", rr); F[k].drop = drop || (scope && (scope->rights & GR_ONCE));
        return sp[0];
    }
    snprintf(why, wcap, N_("too many file transfers at once"));
    return -1;
}

static void fclose_(int k)
{
    fs_t *x = &F[k];
    if (x->f) fclose((FILE *)x->f);
    p_files_close(x->scan);
    if (x->photo && x->get && x->path[0]) p_remove(x->path);
    p_close(x->fd); buf_free(&x->in); buf_free(&x->out);
    x->used = 0;
}
static void reply(fs_t *x, const char *s) { buf_add(&x->out, s, strlen(s)); }
static void fail(fs_t *x, const char *why) { char l[600]; snprintf(l, sizeof l, "ERR %s\n", why); reply(x, l); x->st = FS_DONE; }

/* Extract a complete, unambiguous line. */
static int take_line(buf_t *in, char *out, size_t cap)
{
    for (size_t i = 0; i < in->len; i++) if (in->p[i] == '\n') {
        if (i >= cap || memchr(in->p, 0, i)) return 0;
        size_t n = i;
        memcpy(out, in->p, n); out[n] = 0;
        if (n && out[n - 1] == '\r') out[n - 1] = 0;
        buf_eat(in, i + 1);
        return !strchr(out, '\r');
    }
    return 0;
}

/* A single-threaded receiver serializes these changes. The private record is
 * reserved before OK and marked committing before publishing. After a crash
 * in that gap, do not repeat a write just because the reply went missing. */
static void journal_path(fs_t *x)
{
    uint8_t key[96], d[32]; char hex[65];
    memcpy(key, x->scope.key, 32);
    memcpy(key + 32, x->scope.grant, 32);
    memcpy(key + 64, x->task, 32);
    crypto_blake2b(d, sizeof d, key, x->scope.rights & GR_ONCE ? 64 : sizeof key);
    hexof(d, sizeof d, hex);
    snprintf(x->journal, sizeof x->journal, "%s/file-%s", G.dir, hex);
}

static int save_task(fs_t *x, char state)
{
    char row[200], path[65]; uint8_t d[32];
    crypto_blake2b(d, sizeof d, (const uint8_t *)x->path, strlen(x->path));
    hexof(d, sizeof d, path);
    int n = snprintf(row, sizeof row, "%c %s %lld %s %s\n", state, x->task, (long long)x->size, x->hash, path);
    return m_write(x->journal, row, (size_t)n);
}

static void receipt(fs_t *x, int replay)
{
    char line[160];
    if (replay) { snprintf(line, sizeof line, "OK %lld\n", (long long)x->size); reply(x, line); }
    if (x->task[0]) snprintf(line, sizeof line, "DONE %s %lld %s\n", x->task, (long long)x->size, x->hash);
    else strcpy(line, "DONE\n");
    reply(x, line); x->st = FS_DONE;
}

/* Read one chunk per poll. The same bounded work verifies a scoped write
 * after publication and answers the read-only HASH operation. */
static void hash_start(fs_t *x)
{
    if (!under_root(x, x->path) || x->size < 0 || p_fsize(x->path) != x->size ||
        !(x->f = p_fopen(x->path, "rb"))) {
        fail(x, x->task[0] ? N_("result unknown") : N_("cannot read this file")); return;
    }
    x->got = 0; crypto_blake2b_init(&x->h, 32); x->st = FS_HASH;
}

/* Return 1 if this request is complete, 0 if PUT can proceed. With a one-use
 * grant every task shares one reservation. STATUS never reserves a new task. */
static int check_task(fs_t *x, int status)
{
    char row[200], saved[33], hash[65], path[65], state, extra; long long size;
    journal_path(x);
    errno = 0;
    long n = m_read(x->journal, row, sizeof row);
    if (n == -1 && errno == ENOENT && !status) {
        if (x->drop && p_fsize(x->path) >= 0) { fail(x, N_("a file with this name exists (drop box does not overwrite)")); return 1; }
        if (save_task(x, 'P')) { fail(x, N_("remote disk write failed (full?)")); return 1; }
        return 0;
    }
    if (n <= 0 || sscanf(row, "%c %32s %lld %64s %64s %c", &state, saved, &size, hash, path, &extra) != 5 ||
        !grant_id_ok(saved) || !hex_ok(path, 64) || size < 0 || !hex_ok(hash, 64) || !strchr("PCD", state)) {
        fail(x, N_("result unknown")); return 1;
    }
    if (strcmp(saved, x->task)) { fail(x, N_("this grant is already in use for a different task")); return 1; }
    if (status) {
        if (state == 'P') { reply(x, "PENDING "); reply(x, saved); reply(x, "\n"); x->st = FS_DONE; }
        else if (state == 'C') fail(x, N_("result unknown"));
        else { x->size = size; strcpy(x->hash, hash); receipt(x, 0); }
        return 1;
    }
    uint8_t d[32]; char dest[65];
    crypto_blake2b(d, sizeof d, (const uint8_t *)x->path, strlen(x->path));
    hexof(d, sizeof d, dest);
    if (strcmp(path, dest) || size != x->size || strcmp(hash, x->hash)) {
        fail(x, N_("this task refers to a different file")); return 1;
    }
    if (state == 'P') return 0;
    if (state == 'C') {
        for (int j = 0; j < MAXF; j++) if (F[j].used && F[j].st == FS_HASH && !strcmp(F[j].journal, x->journal)) {
            fail(x, N_("result unknown")); return 1;
        }
        /* Reconcile from the published bytes. Never republish if the commit
         * state is uncertain. The photo host also reconciles by task id. */
        hash_start(x);
        if (x->st == FS_HASH) { char line[48]; snprintf(line, sizeof line, "OK %lld\n", size); reply(x, line); }
        return 1;
    }
    receipt(x, 1); return 1;
}

static int active(fs_t *x)
{
    char why[160];
    if (!x->scope.grant[0] || grant_active(&x->scope, why, sizeof why)) return 1;
    if (x->f) { fclose((FILE *)x->f); x->f = NULL; }
    if (x->st == FS_RECV) p_remove(x->part);
    x->out.len = 0;
    if (x->st == FS_SEND) x->st = FS_DONE;  /* No control messages in a raw download. */
    else fail(x, why);
    return 0;
}

static int valid_parent(const fs_t *x)
{
    if (!x->root[0]) return 1;
    char par[sizeof x->path]; strcpy(par, x->path);
    size_t n = (size_t)(base_of(par) - par);
    if (!n) return 0;
    if (n > 1 && par[n - 2] != ':') n--;
    par[n] = 0;
    return under_root(x, par);
}

static void hash_step(fs_t *x, uint8_t *buf)
{
    size_t n = fread(buf, 1, FCHUNK, (FILE *)x->f);
    x->got += (int64_t)n; x->end = now_ms() + 120000;
    crypto_blake2b_update(&x->h, buf, n);
    if (n == FCHUNK && x->got < x->size) return;
    int failed = ferror((FILE *)x->f);
    if (fclose((FILE *)x->f)) failed = 1;
    x->f = NULL;
    if (failed || x->got != x->size || p_fsize(x->path) != x->size) {
        fail(x, x->task[0] ? N_("result unknown") : N_("cannot read this file")); return;
    }
    uint8_t d[32]; char hx[65]; crypto_blake2b_final(&x->h, d); hexof(d, 32, hx);
    if (!active(x)) return;
    if (!x->task[0]) {
        char line[128]; snprintf(line, sizeof line, "HASH %lld %s\n", (long long)x->size, hx);
        reply(x, line); x->st = FS_DONE; return;
    }
    if (strcmp(hx, x->hash)) { fail(x, N_("result unknown")); return; }
    if (x->photo) {
        char why[160] = "";
        if (!grant_photo(&x->scope, 1, x->task, x->path, why, sizeof why)) { fail(x, why); return; }
    }
    if (save_task(x, 'D')) { fail(x, N_("result unknown")); return; }
    if (x->photo) p_remove(x->path);
    receipt(x, 0);
}

/* Checked before sending a directory entry as a UTF-8 JSON string. Reject
 * controls, noncanonical encodings, surrogate code points and names that
 * cannot round-trip through the existing GET header. */
int file_leaf_ok(const char *s)
{
    size_t n = strlen(s);
    if (n >= FILE_NAME_CAP || !name_ok(s) || *s == '.' || *s == ' ' || s[n-1] == ' ' || s[n-1] == '.' || strchr(s, ':') ||
        (n >= sizeof ".custhub-part" - 1 && !strcmp(s + n - (sizeof ".custhub-part" - 1), ".custhub-part"))) return 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; ) {
        unsigned c = *p++;
        if (c < 0x20 || c == 0x7f) return 0;
        if (c < 0x80) continue;
        if (c < 0xc2 || c > 0xf4 || (c == 0xc2 && *p < 0xa0) ||
            (c == 0xe0 && *p < 0xa0) || (c == 0xed && *p >= 0xa0) ||
            (c == 0xf0 && *p < 0x90) || (c == 0xf4 && *p >= 0x90)) return 0;
        for (int i = c < 0xe0 ? 1 : c < 0xf0 ? 2 : 3; i; i--) if ((*p++ & 0xc0) != 0x80) return 0;
    }
    return 1;
}

/* Like HASH, bound work per poll. A cursor counts only visible files in
 * directory order. No index or open directory survives between pages. */
static void list_step(fs_t *x)
{
    char name[FILE_NAME_CAP], tail[64];
    x->end = now_ms() + 120000;
    for (size_t work = 0; work < FCHUNK; work += sizeof name) {
        int64_t bytes = 0;
        int more = p_files_next(&x->scan, x->root, name, sizeof name, &bytes);
        if (more < 0) { fail(x, N_("cannot read this directory")); return; }
        if (!more) { strcpy(tail, "],\"next\":null}\n"); goto finish; }
        if (!*name || bytes < 0 || !file_leaf_ok(name) ||
            in_root(x, name, x->path, sizeof x->path) || !under_root(x, x->path)) continue;
        if (x->got < x->size) { x->got++; continue; }
        size_t before = x->in.len;
        const char *prefix = x->got == x->size ? "{\"name\":" : ",{\"name\":";
        if (buf_add(&x->in, prefix, strlen(prefix))) { fail(x, N_("out of memory")); return; }
        json_str(&x->in, name);
        snprintf(tail, sizeof tail, ",\"bytes\":%lld}", (long long)bytes);
        if (buf_add(&x->in, tail, strlen(tail))) { fail(x, N_("out of memory")); return; }
        if (x->in.len + sizeof tail > MAXMSG) {
            x->in.len = before;
            snprintf(tail, sizeof tail, "],\"next\":%lld}\n", (long long)x->got);
            goto finish;
        }
        x->got++;
    }
    return;
finish:
    p_files_close(x->scan); x->scan = NULL;
    if (!active(x)) return;
    if (buf_add(&x->in, tail, strlen(tail))) { fail(x, N_("out of memory")); return; }
    x->out = x->in; memset(&x->in, 0, sizeof x->in);
    x->st = FS_DONE;
}

static void recv_more(int k);
static void head(int k)
{
    fs_t *x = &F[k];
    char l1[200], l2[1024], l3[FILE_NAME_CAP];
    int scoped = !!x->scope.grant[0];
    if (!active(x)) return;
    /* Wait for the whole header, without counting raw file bytes against it. */
    size_t lines = 0;
    for (size_t i = 0; i < x->in.len && lines < 3; i++) {
        if (i >= sizeof l1 + sizeof l2 + sizeof l3) break;
        if (x->in.p[i] == '\n') lines++;
    }
    if (!lines) { if (x->in.len >= sizeof l1) fail(x, N_("bad request")); return; }
    if (!x->get && !strncmp((char *)x->in.p, "LIST", 4)) {
        if (!scoped || strcmp(x->scope.svc, "file") || !(x->scope.rights & GR_READ) || !x->root[0]) {
            fail(x, N_("pass does not cover this service")); return;
        }
        if (!has_feat(G.id.ed, "file.list")) { fail(x, N_("unknown service")); return; }
        if (!take_line(&x->in, l1, sizeof l1) || x->in.len) { fail(x, N_("bad request")); return; }
        if (l1[4]) {
            if (l1[4] != ' ' || !grant_cursor(l1 + 5)) { fail(x, N_("bad request")); return; }
            errno = 0; x->size = strtoll(l1 + 5, NULL, 10);
            if (errno == ERANGE || x->size < 0) { fail(x, N_("bad request")); return; }
        }
        if (!under_root(x, x->root)) { fail(x, N_("the pass only allows its own directory")); return; }
        if (buf_add(&x->in, "{\"files\":[", 10)) { fail(x, N_("out of memory")); return; }
        x->st = FS_LIST; return;
    }
    if (scoped && !strcmp(x->scope.svc, "compute")) {
        if (strncmp((char *)x->in.p, "HASH\n", 5)) { fail(x, N_("pass does not cover this service")); return; }
        if (lines < 2) { if (x->in.len >= sizeof l1 + sizeof l2) fail(x, N_("bad request")); return; }
        if (!take_line(&x->in, l1, sizeof l1) || !take_line(&x->in, l2, sizeof l2) || !name_ok(l2) || is_abs(l2) ||
            in_root(x, l2, x->path, sizeof x->path) || !under_root(x, x->path)) {
            fail(x, N_("cannot read this file")); return;
        }
        x->size = p_fsize(x->path); hash_start(x); return;
    }
    if (!x->get && !strncmp((char *)x->in.p, "GET", 3)) {
        if (lines < 2) { if (x->in.len >= sizeof l1 + sizeof l2) fail(x, N_("bad request")); return; }
        if (!take_line(&x->in, l1, sizeof l1) || strcmp(l1, "GET") || !take_line(&x->in, l2, sizeof l2)) { fail(x, N_("bad request")); return; }
        if (x->drop) { fail(x, N_("this pass may only drop files, not fetch them")); return; }
        if (scoped && !(x->scope.rights & GR_READ)) { fail(x, N_("pass does not cover this service")); return; }
        if (x->photo) {
            for (int j = 0; j < MAXF; j++) if (F[j].used && F[j].get && !strcmp(F[j].scope.grant, x->scope.grant)) {
                fail(x, N_("too many file transfers at once")); return;
            }
            char name[44], why[160] = "";
            snprintf(name, sizeof name, "%s.export", x->scope.grant);
            if (!name_ok(l2) || strlen(l2) >= sizeof l3 || in_root(x, name, x->path, sizeof x->path)) { fail(x, N_("bad request")); return; }
            x->get = 1;
            if (!grant_photo(&x->scope, 0, x->scope.grant, x->path, why, sizeof why)) { fail(x, why); return; }
        } else if (in_root(x, l2, x->path, sizeof x->path)) { fail(x, N_("bad request")); return; }
        if (!under_root(x, x->path)) { fail(x, N_("the pass only allows its own directory")); return; }
        x->get = 1;
        x->size = p_fsize(x->path);
        if (x->size < 0) { fail(x, p_isdir(x->path) ? N_("remote path is a directory (one file at a time)") : N_("no such file on the remote machine")); return; }
        if (!name_ok(base_of(x->path)) || hash_file(x->path, -1, NULL, x->hash)) { fail(x, N_("cannot read this file")); return; }
        char r[400]; snprintf(r, sizeof r, "OK %lld %s %s\n", (long long)x->size, x->hash, x->photo ? l2 : base_of(x->path));
        reply(x, r); x->st = FS_HEAD;                     /* Wait for FROM */
        return;
    }
    if (x->get) {
        if (!take_line(&x->in, l1, sizeof l1) || strncmp(l1, "FROM ", 5) || !under_root(x, x->path)) { fail(x, N_("bad request")); return; }
        char *end; int64_t from = strtoll(l1 + 5, &end, 10);
        if (end == l1 + 5 || *end || from < 0 || from > x->size) { fail(x, N_("bad resume position")); return; }
        x->f = p_fopen(x->path, "rb");
        if (!x->f || p_fseek64(x->f, from)) { fail(x, N_("cannot read this file")); return; }
        logf_("file: sent %s (from byte %lld of %lld)", x->path, (long long)from, (long long)x->size);
        x->st = FS_SEND; return;
    }
    if (scoped && !(x->scope.rights & GR_WRITE)) { fail(x, N_("pass does not cover this service")); return; }
    if (scoped && !strncmp((char *)x->in.p, "STATUS ", 7)) {
        if (!take_line(&x->in, l1, sizeof l1) || !grant_id_ok(l1 + 7)) { fail(x, N_("bad request")); return; }
        strcpy(x->task, l1 + 7); check_task(x, 1); return;
    }
    if (!strncmp((char *)x->in.p, "PUT ", 4)) {
        if (lines < 3) { if (x->in.len >= sizeof l1 + sizeof l2 + sizeof l3) fail(x, N_("bad request")); return; }
        if (!take_line(&x->in, l1, sizeof l1) || !take_line(&x->in, l2, sizeof l2) || !take_line(&x->in, l3, sizeof l3)) { fail(x, N_("bad request")); return; }
        long long sz; char hx[80], ag[33] = "", extra;
        int fields = sscanf(l1, "PUT %lld %79s %32s %c", &sz, hx, ag, &extra);
        if (fields < 2 || fields > 3 || sz < 0 || !hex_ok(hx, 64) || !name_ok(l3) || !l2[0] ||
            (scoped ? !grant_id_ok(ag) : ag[0] && strcmp(ag, "again"))) { fail(x, N_("bad request")); return; }
        x->size = sz; strcpy(x->hash, hx);
        if (x->photo) {
            if (strcmp(l2, "./") && strcmp(l2, ".")) { fail(x, N_("bad request")); return; }
            snprintf(l2, sizeof l2, "%s%s", x->scope.grant, ag);
        }
        char dest[sizeof x->path];
        if (in_root(x, l2, dest, sizeof dest) || (x->photo && p_isdir(dest)) ||
            target_of(dest, l3, x->path, sizeof x->path) || !valid_parent(x)) {
            fail(x, N_("the pass only allows its own directory")); return;
        }
        if (p_isdir(x->path)) { fail(x, N_("remote path is a directory")); return; }
        if (scoped) {
            strcpy(x->task, ag);
            if (check_task(x, 0)) return;
        }
        char pth[1100], tag[65]; strcpy(pth, x->path);
        if (scoped) strcpy(tag, base_of(x->journal) + 5);    /* Keep incomplete tasks separate, even for the same file. */
        else snprintf(tag, sizeof tag, "%.8s", hx);
        snprintf(x->part, sizeof x->part, "%s.%s.custhub-part", pth, tag);
        /* An earlier receive for the same partial file is still active (sender disconnected and immediately retried): close it first (flush buffers to disk), then resume at the on-disk size to prevent concurrent writes */
        for (int j = 0; j < MAXF; j++) if (j != k && F[j].used && F[j].st == FS_RECV && !strcmp(F[j].path, x->path)) {
            if (strcmp(F[j].part, x->part)) { fail(x, N_("this grant is already in use for a different task")); return; }
            logf_("file: %s restarted, closing the unfinished transfer", x->path); fclose_(j);
        }
        if (!strcmp(ag, "again") && p_fsize(x->part) < 0 && p_fsize(x->path) == x->size) {   /* Reconnect within the same invocation: all bytes arrived last time but DONE was lost; skip retransmitting from scratch */
            char th[65];
            if (under_root(x, x->path) && !hash_file(x->path, -1, NULL, th) && !strcmp(th, x->hash)) { receipt(x, 1); logf_("file: %s was already complete", x->path); return; }
        }
        if (x->drop && p_fsize(x->path) >= 0) { fail(x, N_("a file with this name exists (drop box does not overwrite)")); return; }
        int64_t have = p_fsize(x->part);                  /* Resume: partial transfer of the same file */
        if (have >= 0 && !under_root(x, x->part)) { fail(x, N_("the pass only allows its own directory")); return; }
        if (have < 0 || have > x->size) have = 0;
        crypto_blake2b_init(&x->h, 32);
        if (have && hash_file(x->part, have, &x->h, NULL)) have = 0, crypto_blake2b_init(&x->h, 32);
        if (!active(x)) return;
        x->f = p_part_open(x->part, have > 0);
        if (!x->f) { fail(x, N_("cannot write this path (directory missing or no permission)")); return; }
        x->got = have;
        char r[80]; snprintf(r, sizeof r, "OK %lld\n", (long long)have); reply(x, r);
        logf_("file: receiving %s (%lld bytes%s)", x->path, (long long)x->size, have ? ", resumed" : "");
        x->st = FS_RECV;
        if (x->got >= x->size) recv_more(k);             /* Empty file / all bytes already on disk from the last attempt: finish immediately without waiting for data */
        return;
    }
    fail(x, N_("bad request"));
}

static void recv_more(int k)
{
    fs_t *x = &F[k];
    if (!x->in.len && x->got < x->size) return;
    size_t n = x->in.len;
    if ((int64_t)n > x->size - x->got) n = (size_t)(x->size - x->got);
    if (n && fwrite(x->in.p, 1, n, (FILE *)x->f) != n) { fail(x, N_("remote disk write failed (full?)")); return; }
    crypto_blake2b_update(&x->h, x->in.p, n);
    x->got += (int64_t)n; buf_eat(&x->in, x->in.len);
    if (x->got < x->size) return;
    int write_failed = fclose((FILE *)x->f); x->f = NULL;
    if (write_failed) { fail(x, N_("remote disk write failed (full?)")); return; }
    uint8_t d[32]; char hx[65]; crypto_blake2b_final(&x->h, d); hexof(d, 32, hx);
    if (strcmp(hx, x->hash)) { p_remove(x->part); fail(x, N_("content does not match the original (discarded, send it again)")); return; }
    if (!valid_parent(x) || !under_root(x, x->part)) { fail(x, N_("the pass only allows its own directory")); return; }
    if (!active(x)) return;
    if (x->task[0] && save_task(x, 'C')) { fail(x, N_("remote disk write failed (full?)")); return; }
    if (x->drop ? p_publish_new(x->part, x->path) : p_replace(x->part, x->path)) {
        if (x->task[0]) save_task(x, 'P');
        fail(x, x->drop && p_fsize(x->path) >= 0 ? N_("a file with this name exists (drop box does not overwrite)") :
             N_("received, but cannot move it into place (in use? no permission?)")); return;
    }
    logf_("file: received %s", x->path);
    if (x->task[0]) hash_start(x);
    else receipt(x, 0);
}

void file_poll_add(pfd_t *p, int *np, int *map)
{
    for (int k = 0; k < MAXF; k++) if (F[k].used) {
        short ev = (short)(P_IN | (F[k].out.len || F[k].st == FS_SEND || F[k].st == FS_HASH || F[k].st == FS_LIST ? P_OUT : 0));
        p[*np].fd = F[k].fd; p[*np].ev = ev; map[(*np)++] = 8000 + k;
    }
}

void file_io(int k, short rev)
{
    static uint8_t b[FCHUNK];
    if (k < 0 || k >= MAXF || !F[k].used) return;
    fs_t *x = &F[k];
    if ((x->st == FS_RECV || x->st == FS_SEND || x->st == FS_HASH || x->st == FS_LIST) && !active(x)) rev &= ~P_IN;
    if (rev & (P_IN | P_HUP)) {
        long r = p_recv(x->fd, b, sizeof b);
        if (r == 0 || r == P_FAIL) {                     /* Peer closed the connection: keep the partial file for resumption */
            if (x->st == FS_RECV && x->got < x->size) logf_("file: %s cut at %lld / %lld bytes, kept for resume", x->path, (long long)x->got, (long long)x->size);
            fclose_(k); return;
        }
        if (r > 0 && (x->st == FS_HEAD || x->st == FS_RECV)) {
            buf_add(&x->in, b, (size_t)r); x->end = now_ms() + 120000;
            if (x->st == FS_HEAD) head(k);
            if (x->st == FS_RECV) recv_more(k);
        }
    }
    if (!x->used) return;
    if ((rev & P_OUT) && x->out.len) {
        long w = p_send(x->fd, x->out.p, x->out.len);
        if (w > 0) buf_eat(&x->out, (size_t)w); else if (w == P_FAIL) { fclose_(k); return; }
    }
    if ((rev & P_OUT) && x->st == FS_HASH && !x->out.len) hash_step(x, b);
    if ((rev & P_OUT) && x->st == FS_LIST) list_step(x);
    if ((rev & P_OUT) && x->st == FS_SEND && !x->out.len) {
        size_t r = fread(b, 1, sizeof b, (FILE *)x->f);
        if (r > 0) { long w = p_send(x->fd, b, r); if (w == P_FAIL) { fclose_(k); return; } if (w > 0 && (size_t)w < r) buf_add(&x->out, b + w, r - (size_t)w); if (w == P_AGAIN) buf_add(&x->out, b, r); x->end = now_ms() + 120000; }
        else { p_shut_wr(x->fd); x->st = FS_DONE; }
    }
    if (x->st == FS_DONE && !x->out.len) p_shut_wr(x->fd);
}

void file_tick(void)
{
    int64_t now = now_ms();
    for (int k = 0; k < MAXF; k++) if (F[k].used) {
        if (now > F[k].end) fclose_(k);   /* Keep partial files after a stall. */
        else if (F[k].st != FS_DONE && !active(&F[k]) && !F[k].out.len) fclose_(k);
    }
}

/* ---------- Client (custhub send / pull) ---------- */
/* Auto-reconnect on disconnect: CONNECT again within the same invocation (normal route selection: direct / punching / relay), resuming from bytes on disk at the peer (send) or this machine's .custhub-part (pull);
 *   Give up only after RETRIES consecutive attempts without progress (reset on progress), backing off 1, 2, 4 ... seconds between attempts, capped at 15 seconds; still print "Run again to resume" on giving up
 *   send requires the peer to advertise fresume (on a repeated PUT it closes the old receive first to prevent concurrent writes); otherwise, as before, just prompt the user to retry on disconnect
 *   pull relies only on this machine's partial file and can reconnect to any peer version
 *   Treat stalls as disconnects: disconnect and reconnect if no bytes move for STALL milliseconds (default 120 seconds) */
/* Results: human-readable output goes to stderr / stdout; with --json, print only one final JSON line to stdout */
static int JS, HOLD; static char ERR_[400];          /* HOLD: suppress errors during attempts; print them only when giving up */
static int RECON, EVER; static int64_t FROM0;       /* RECON: reconnect count for this invocation; EVER: connected to the peer's file service at least once (as before, report initial connection failure immediately without retrying); FROM0: resume offset on first connection (left by a previous invocation) */
static char RES_[400];                               /* Resume offsets for each reconnect, as JSON array contents */
static char VERIFIED[65];
static int FAILS; static int64_t BESTC;
static void client_start(int json)
{
    JS = json; HOLD = RECON = EVER = FAILS = 0; FROM0 = BESTC = -1;
    ERR_[0] = RES_[0] = VERIFIED[0] = 0;
}
static void hash_bytes(const uint8_t *p, size_t len, char hex[65])
{
    uint8_t d[32];
    crypto_blake2b(d, sizeof d, len ? p : (const uint8_t *)"", len);
    hexof(d, sizeof d, hex);
}
static const char *upload_task(void) { return file_task_id ? file_task_id : file_grant_id; }
static int bad(const char *fmt, const char *a)
{
    snprintf(ERR_, sizeof ERR_, fmt, a ? a : "");
    size_t n = strlen(ERR_); while (n && ERR_[n - 1] == '\n') ERR_[--n] = 0;
    if (!JS && !HOLD) fprintf(stderr, "%s\n", Tx(ERR_));
    return 1;
}
static int result(buf_t *out, const char *op, int rc, const char *who, const char *path, int64_t bytes, int64_t t0, const buf_t *content)
{
    if (!JS) return rc;
    buf_t o = { 0 }; char h[600];
    int n = snprintf(h, sizeof h, "{\"op\":\"%s\",\"ok\":%s,\"name\":", op, rc ? "false" : "true"); buf_add(&o, h, (size_t)n); json_str(&o, who);
    buf_add(&o, ",\"path\":", 8); json_str(&o, path ? path : "");
    if (file_grant_id) {
        grant_result(&o, rc ? ERR_ : NULL, 0);
        buf_add(&o, ",\"grant\":", 9); json_str(&o, file_grant_id);
        if (!strcmp(op, "send")) { buf_add(&o, ",\"task\":", 8); json_str(&o, upload_task()); }
        if (!rc) { buf_add(&o, ",\"blake2b\":", 11); json_str(&o, VERIFIED); }
    }
    n = snprintf(h, sizeof h, ",\"bytes\":%lld,\"resumed_from\":%lld,\"reconnects\":%d,\"resumes\":[%s],\"ms\":%lld,\"error\":", (long long)bytes, (long long)(FROM0 < 0 ? 0 : FROM0), RECON, RES_, (long long)(now_ms() - t0)); buf_add(&o, h, (size_t)n);
    if (rc) json_str(&o, ERR_); else buf_add(&o, "null", 4);
    if (!rc && content) {
        size_t len = 4 * ((content->len + 2) / 3);
        char *encoded = malloc(len + 1);
        if (!encoded) { buf_free(&o); return 1; }
        b64_encode(content->p, content->len, encoded);
        const char field[] = ",\"content_base64\":\"";
        int failed = buf_add(&o, field, sizeof field - 1) || buf_add(&o, encoded, len) || buf_add(&o, "\"", 1);
        free(encoded);
        if (failed) { buf_free(&o); return 1; }
    }
    buf_add(&o, "}\n", 2);
    if (out) { buf_free(out); *out = o; }
    else { fwrite(o.p, 1, o.len, stdout); buf_free(&o); }
    return rc;
}

static int stall_ms(void) { const char *e = getenv("CUSTHUB_FILE_STALL_MS"); int v = e ? atoi(e) : 0; return v > 0 ? v : 120000; }
static int retries(void) { const char *e = getenv("CUSTHUB_FILE_RETRIES"); int v = e ? atoi(e) : -1; return v >= 0 ? v : 6; }

static int wait_fd(int fd, short ev, int ms)          /* 0 = ready (or peer closed / error; let the next read or write determine which) */
{
    int64_t end = now_ms() + ms;
    for (;;) {
        pfd_t p = { fd, ev, 0 };
        int left = (int)(end - now_ms()); if (left <= 0) return -1;
        int r = p_poll(&p, 1, left);
        if (r > 0) return 0;
        if (r < 0) return -1;
    }
}
/* Write all bytes; -1 = disconnected or stalled */
static int put_all_fd(int fd, const void *b, size_t n, int ms)
{
    const uint8_t *p = b;
    while (n) {
        long w = p_send(fd, p, n);
        if (w > 0) { p += w; n -= (size_t)w; continue; }
        if (w != P_AGAIN || wait_fd(fd, P_OUT, ms)) return -1;
    }
    return 0;
}
/* Read some bytes; >0 = byte count, 0 = peer closed / error, -1 = stalled */
static long get_some(int fd, void *b, size_t n, int ms)
{
    for (;;) {
        long r = p_recv(fd, b, n);
        if (r > 0) return r;
        if (r == 0 || r == P_FAIL) return 0;
        if (wait_fd(fd, P_IN, ms)) return -1;
    }
}
static int line_in(int fd, char *out, size_t cap, int ms)
{
    size_t k = 0; char c;
    while (k < cap - 1) { if (get_some(fd, &c, 1, ms) <= 0) return -1; if (c == '\n') break; out[k++] = c; }
    out[k] = 0; return 0;
}

static void progress(int64_t done, int64_t total, int64_t t0, int fin)
{
    static int64_t last; static int tty = -1;
    if (tty < 0) tty = p_stderr_tty();
    if (JS) return;
    int64_t now = now_ms();
    if (!fin && (!tty || now - last < 500)) return;      /* Outside a terminal (script or AI invocation): skip progress updates and print only the final line */
    last = now;
    double s = (now - t0) / 1000.0 + 0.001;
    fprintf(stderr, "%s  %5.1f%%  %lld / %lld MB  %.2f MB/s   ", tty ? "\r" : "", total ? done * 100.0 / total : 100.0, (long long)(done >> 20), (long long)(total >> 20), done / s / 1048576.0);
    if (fin) fprintf(stderr, "\n");
}

/* Result of one attempt */
enum { X_DONE, X_FATAL, X_BROKE };
int file_wait_seconds;
static int quiet_open(const char *dir, const char *who, int *fd)
{
    int q = G.quiet; if (RECON) G.quiet = 1;
    char req[40] = "file";
    if (file_grant_id) snprintf(req, sizeof req, "file:%s", file_grant_id);
    /* Wait at the caller before sending any bytes. Each attempt checks the
     * exact same grant. A denied or expired request is never put on hold. */
    int64_t deadline = !EVER && file_wait_seconds ? now_ms() + (int64_t)file_wait_seconds * 1000 : 0;
    char why[256]; int waiting = 0;
    for (;;) {
        *fd = ctl_open_detail(dir, who, req, deadline, file_grant_id ? why : NULL, sizeof why);
        if (*fd >= 0) break;
        if (!file_grant_id) {
            G.quiet = q;
            bad(N_("cannot connect to %s (offline, no pass, or no file transfer support)"), who);
            return X_BROKE;
        }
        int offline = !strcmp(why, "offline");
        int64_t left = deadline - now_ms();
        if (!offline || left <= 0) {
            G.quiet = q; bad("%s", why);
            return offline && !deadline ? X_BROKE : X_FATAL;
        }
        if (!JS && !waiting++) fprintf(stderr, T("  Waiting for %s to come online. No file sent yet.\n"), who);
        p_sleep_ms(left < 1000 ? (int)left : 1000); /* Same interval as custhub wait. */
    }
    G.quiet = q;
    p_nb(*fd);
    return X_DONE;
}

/* After disconnect: decide whether to retry (reset the counter on progress); wait a bit */
/* Count confirmed progress: use the peer's OK <bytes on disk> for send and this machine's partial file for pull; reset the counter on progress */
static int again(int64_t now_at, int64_t size, const char *dir, const char *upload_to)
{
    if (!EVER || ++FAILS > retries()) return 0;
    /* Only ask about resume at the first interruption of an upload.
     * Older receivers cannot safely close a previous writer. */
    if (upload_to && !RECON) {
        char query[200], reply[16];
        int n = snprintf(query, sizeof query, "FEAT %s fresume", upload_to);
        if (n < 0 || (size_t)n >= sizeof query || ctl_req(dir, query, reply, sizeof reply) < 0 ||
            strcmp(reply, "yes\n")) return 0;
    }
    int wait = 1000 << (FAILS - 1 < 4 ? FAILS - 1 : 4); if (wait > 15000) wait = 15000;
    RECON++;
    if (!JS) fprintf(stderr, T("  %s; %lld / %lld MB done, reconnecting in %d s (attempt %d)...\n"), Tx(ERR_), (long long)(now_at >> 20), (long long)(size >> 20), wait / 1000, RECON);
    p_sleep_ms(wait);
    return 1;
}
/* Giving up: for disconnects, append "Run again to resume" and the reconnect count; only now print the reason */
static int give_up(int r)
{
    char e[400]; snprintf(e, sizeof e, "%s", ERR_);
    if (r == X_BROKE) {
        char *k = strstr(e, " (run it again"); if (!k) k = strstr(e, ", run it again"); if (k) *k = 0;
        if (RECON) snprintf(ERR_, sizeof ERR_, N_("%s (reconnected %d times without success; run the same command again to resume)"), e, RECON);
        else snprintf(ERR_, sizeof ERR_, N_("%s (run the same command again to resume)"), e);
    }
    if (!JS) fprintf(stderr, "%s\n", Tx(ERR_));
    return 1;
}
static void note_from(int64_t from)
{
    if (from > BESTC) { BESTC = from; FAILS = 0; }
    if (FROM0 < 0) { FROM0 = from; return; }
    size_t l = strlen(RES_); if (l + 24 < sizeof RES_) snprintf(RES_ + l, sizeof RES_ - l, "%s%lld", l ? "," : "", (long long)from);
}

static int send_once(const char *dir, const char *local, const char *who, const char *rpath, int64_t size, const char *hx, int64_t *done, const uint8_t *data)
{
    int fd, st = stall_ms();
    int opened = quiet_open(dir, who, &fd); if (opened != X_DONE) return opened;
    char h[1600]; int n = file_grant_id ?
        snprintf(h, sizeof h, "PUT %lld %s %s\n%s\n%s\n", (long long)size, hx, upload_task(), rpath, base_of(local)) :
        snprintf(h, sizeof h, "PUT %lld %s%s\n%s\n%s\n", (long long)size, hx, RECON ? " again" : "", rpath, base_of(local));
    if (n <= 0 || (size_t)n >= sizeof h || strpbrk(rpath, "\r\n") || !name_ok(base_of(local))) { p_close(fd); bad("%s", N_("bad request")); return X_FATAL; }
    if (put_all_fd(fd, h, (size_t)n, st)) { p_close(fd); bad(N_("send failed%s"), ""); return X_BROKE; }
    char l[700]; l[0] = 0;
    if (line_in(fd, l, sizeof l, st)) { p_close(fd); bad(N_("no answer from the remote machine (connection lost?)%s"), ""); return X_BROKE; }
    if (strncmp(l, "OK ", 3)) { p_close(fd); bad(N_("refused: %s"), strncmp(l, "ERR ", 4) ? l : l + 4); return X_FATAL; }
    char *end; int64_t from = strtoll(l + 3, &end, 10);
    if (end == l + 3 || *end || from < 0 || from > size) { p_close(fd); bad("%s", N_("bad resume position")); return X_FATAL; }
    note_from(from); *done = from; EVER = 1;
    FILE *f = data ? NULL : p_fopen(local, "rb");
    if (!data && (!f || p_fseek64(f, from))) { if (f) fclose(f); p_close(fd); bad(N_("cannot read %s"), local); return X_FATAL; }
    if (from && !JS) fprintf(stderr, RECON ? T("  resuming at %lld MB\n") : T("  resuming the earlier transfer at %lld MB\n"), (long long)(from >> 20));
    static uint8_t b[FCHUNK]; int64_t t0 = now_ms();
    const char *dly = getenv("CUSTHUB_SEND_DELAY_MS");   /* Testing: pause between chunks to allow a mid-transfer disconnect */
    while (*done < size) {
        size_t r = f ? fread(b, 1, sizeof b, f) : (size_t)(size - *done);
        if (!r) break;
        if (r > sizeof b) r = sizeof b;
        if (dly) p_sleep_ms(atoi(dly));
        if (put_all_fd(fd, f ? b : data + *done, r, st)) { if (f) fclose(f); p_close(fd); bad(N_("connection lost during transfer (run the same command again to resume)%s"), ""); return X_BROKE; }
        *done += (int64_t)r; progress(*done, size, t0, 0);
    }
    if (f) fclose(f);
    progress(*done, size, t0, 1);
    /* The last chunk is still in transit (up to an 8MB window, which takes time on slow links); allow ample time for acknowledgment; the daemon closes this connection on disconnect, so no needless waiting */
    if (line_in(fd, l, sizeof l, st * 5)) {
        p_close(fd);
        if (file_grant_id) bad("%s", N_("result unknown"));
        else bad(N_("no confirmation from the remote machine (connection lost?), run it again to resume%s"), "");
        return X_BROKE;
    }
    p_close(fd);
    char expected[160] = "DONE";
    if (file_grant_id) snprintf(expected, sizeof expected, "DONE %s %lld %s", upload_task(), (long long)size, hx);
    if (strcmp(l, expected)) { bad(N_("remote: %s"), strncmp(l, "ERR ", 4) ? N_("result unknown") : l + 4); return X_FATAL; }
    strcpy(VERIFIED, hx);
    return X_DONE;
}

static int send_file(const char *dir, const char *local, const char *who, const char *rpath,
                     const uint8_t *data, size_t len, buf_t *out)
{
    int64_t T0 = now_ms();
    if ((file_task_id && !file_grant_id) || (file_grant_id && (!grant_id_ok(file_grant_id) || !grant_id_ok(upload_task()))))
        return result(out, "send", bad("%s", N_("bad request")), who, rpath, 0, T0, NULL);
    int64_t size = data ? (int64_t)len : p_fsize(local);
    if (size < 0) return result(out, "send", bad(p_isdir(local) ? N_("%s is a directory (one file at a time)") : N_("no such local file: %s"), local), who, rpath, 0, T0, NULL);
    char hx[65];
    if (data) hash_bytes(data, len, hx);
    else {
        if (p_stderr_tty()) fprintf(stderr, T("  hashing...\r"));
        if (hash_file(local, -1, NULL, hx)) return result(out, "send", bad(N_("cannot read %s"), local), who, rpath, 0, T0, NULL);
    }
    int64_t done = 0; HOLD = 1;
    for (;;) {
        /* An in-memory upload always targets the grant root, even if
         * a directory exists with the same name as the file. */
        int r = send_once(dir, local, who, data ? "." : rpath, size, hx, &done, data);
        if (r == X_DONE) break;
        if (r == X_FATAL || !again(done, size, dir, who)) return result(out, "send", give_up(r), who, rpath, done, T0, NULL);
    }
    if (!JS) printf(T("Sent to %s: %s\n"), who, rpath);
    if (!JS && file_grant_id) printf(T("Task %s · %lld bytes · BLAKE2b %s\n"), upload_task(), (long long)size, VERIFIED);
    if (RECON && !JS) fprintf(stderr, T("  (%d interruptions, all resumed automatically)\n"), RECON);
    return result(out, "send", 0, who, rpath, size, T0, NULL);
}

static int pull_once(const char *dir, const char *local, const char *who, const char *rpath, char *path, size_t pcap, int64_t *sz, int64_t *done, char *want,
                     buf_t *received, size_t limit)
{
    int fd, st = stall_ms();
    int opened = quiet_open(dir, who, &fd); if (opened != X_DONE) return opened;
    char h[1200]; int n = grant_line(GA_GET, rpath, h, sizeof h);
    if (n <= 0 || (size_t)n >= sizeof h || strpbrk(rpath, "\r\n")) { p_close(fd); bad("%s", N_("bad request")); return X_FATAL; }
    if (put_all_fd(fd, h, (size_t)n, st)) { p_close(fd); bad(N_("send failed%s"), ""); return X_BROKE; }
    char l[700] = "", hx[80], nm[400]; long long size;
    if (line_in(fd, l, sizeof l, st)) { p_close(fd); bad(N_("no answer from the remote machine (connection lost?)%s"), ""); return X_BROKE; }
    if (sscanf(l, "OK %lld %79s %399[^\n]", &size, hx, nm) != 3 || size < 0 || !hex_ok(hx, 64) || !name_ok(nm)) { p_close(fd); bad(N_("remote: %s"), strncmp(l, "ERR ", 4) ? l : l + 4); return X_FATAL; }
    if (received && (uint64_t)size > limit) { p_close(fd); bad("%s", N_("file too large")); return X_FATAL; }
    if (received && strcmp(nm, rpath)) { p_close(fd); bad("%s", N_("result unknown")); return X_FATAL; }
    if (want[0] && ((received && *sz != size) || strcmp(want, hx))) { p_close(fd); bad(N_("the remote file changed during transfer (run it again to fetch the new one)%s"), ""); return X_FATAL; }
    snprintf(want, 65, "%s", hx); *sz = size; EVER = 1;
    char part[1200]; int64_t have;
    if (received) {
        snprintf(path, pcap, "%s", rpath);
        have = (int64_t)received->len;
    } else {
        if (target_of(local, nm, path, pcap)) { p_close(fd); bad("%s", N_("bad request")); return X_FATAL; }
        snprintf(part, sizeof part, "%s.%.8s.custhub-part", path, hx);
        have = p_fsize(part);
        if (have < 0 || have > size) have = 0;
    }
    note_from(have); *done = have;
    FILE *f = received ? NULL : p_part_open(part, have > 0);
    if (!received && !f) { p_close(fd); bad(N_("cannot write %s here"), part); return X_FATAL; }
    if (have && !JS) fprintf(stderr, RECON ? T("  resuming at %lld MB\n") : T("  resuming the earlier transfer at %lld MB\n"), (long long)(have >> 20));
    n = snprintf(h, sizeof h, "FROM %lld\n", (long long)have);
    if (put_all_fd(fd, h, (size_t)n, st)) { if (f) fclose(f); p_close(fd); bad(N_("send failed%s"), ""); return X_BROKE; }
    static uint8_t b[FCHUNK]; long r = 1; int64_t t0 = now_ms();
    const char *dly = getenv("CUSTHUB_PULL_DELAY_MS");   /* Testing: pause between chunks (slower reads also slow the peer's sends) to allow a mid-transfer disconnect */
    while (*done < size && (r = get_some(fd, b, sizeof b, st)) > 0) {
        if (dly) p_sleep_ms(atoi(dly));
        if ((int64_t)r > size - *done) r = (long)(size - *done);
        if (received) {
            if (buf_add(received, b, (size_t)r)) { p_close(fd); bad("%s", N_("out of memory")); return X_FATAL; }
        } else if (fwrite(b, 1, (size_t)r, f) != (size_t)r) { fclose(f); p_close(fd); bad(N_("local disk write failed%s"), ""); return X_FATAL; }
        *done += r; progress(*done, size, t0, 0);
    }
    int failed = f && fclose(f); p_close(fd); progress(*done, size, t0, 1);
    if (failed) { bad(N_("local disk write failed%s"), ""); return X_FATAL; }
    if (*done < size) { bad(N_("connection lost during transfer (run the same command again to resume)%s"), ""); return X_BROKE; }
    char got[65];
    if (received) hash_bytes(received->p, received->len, got);
    if ((!received && hash_file(part, -1, NULL, got)) || strcmp(got, hx)) {
        if (!received) p_remove(part);
        bad(N_("content does not match the original (discarded, fetch it again)%s"), ""); return X_FATAL;
    }
    if (!received && p_replace(part, path)) { bad(N_("received, but cannot move it to %s (in use? no permission?)"), path); return X_FATAL; }
    strcpy(VERIFIED, got);
    return X_DONE;
}

static int pull_file(const char *dir, const char *local, const char *who, const char *rpath,
                     buf_t *received, size_t limit, buf_t *out)
{
    int64_t T0 = now_ms();
    if (file_task_id || (file_grant_id && !grant_id_ok(file_grant_id))) return result(out, "pull", bad("%s", N_("bad request")), who, local, 0, T0, NULL);
    char path[1100] = "", want[65] = ""; int64_t size = 0, done = 0; HOLD = 1;
    for (;;) {
        int r = pull_once(dir, local, who, rpath, path, sizeof path, &size, &done, want, received, limit);
        if (r == X_DONE) break;
        if (r == X_FATAL || !again(done, size, dir, NULL)) return result(out, "pull", give_up(r), who, path[0] ? path : local, done, T0, NULL);
    }
    if (!JS) printf(T("Saved here: %s\n"), path);
    if (RECON && !JS) fprintf(stderr, T("  (%d interruptions, all resumed automatically)\n"), RECON);
    return result(out, "pull", 0, who, path, size, T0, received);
}

int cmd_send(const char *dir, const char *local, const char *who, const char *rpath, int json)
{
    client_start(json);
    return send_file(dir, local, who, rpath, NULL, 0, NULL);
}

int cmd_pull(const char *dir, const char *local, const char *who, const char *rpath, int json)
{
    client_start(json);
    return pull_file(dir, local, who, rpath, NULL, 0, NULL);
}

int file_agent(const char *dir, const char *who, const char *grant, const char *task, const char *name,
               const uint8_t *send_data, size_t send_size, size_t limit, buf_t *out)
{
    if (!out) return 1;
    const char *old_grant = file_grant_id, *old_task = file_task_id;
    int wait = file_wait_seconds, rc;
    buf_t bytes = { 0 };
    client_start(1);
    file_grant_id = grant ? grant : ""; file_task_id = task;
    file_wait_seconds = 0;
    int photo = send_data && name && !strcmp(name, ".");
    if (!dir || !who || !*who || strpbrk(who, " \t\r\n") || !grant_id_ok(grant) ||
        !name || (!photo && !file_leaf_ok(name)) ||
        (send_data ? !grant_id_ok(task) : (task || send_size))) {
        rc = result(out, send_data ? "send" : "pull", bad("%s", N_("bad request")), who ? who : "", name, 0, now_ms(), NULL);
    } else if (send_size > limit || limit > OUTDROP) {
        rc = result(out, "send", bad("%s", N_("file too large")), who, name, 0, now_ms(), NULL);
    } else if (send_data) {
        rc = send_file(dir, photo ? "photo" : name, who, name, send_data, send_size, out);
    } else {
        rc = pull_file(dir, name, who, name, &bytes, limit, out);
    }
    /* Keep partial data for reconnects only within this request. */
    buf_free(&bytes);
    file_grant_id = old_grant; file_task_id = old_task;
    file_wait_seconds = wait;
    return rc;
}
