/* File transfer (custhub send / pull): peer's built-in "file" service (either file or sh in the pass; file + dir line = restricted to that directory, drop + dir = new uploads only)
 *   send:  client "PUT <size> <hash>\n<remote path>\n<filename>\n" -> server "OK <resume offset>\n" | "ERR reason\n"
 *          client sends remaining bytes -> server receives all bytes, verifies hash, renames into place -> "DONE\n" | "ERR reason\n"
 *   pull:  client "GET\n<remote path>\n" -> server "OK <size> <hash> <filename>\n" | "ERR reason\n"
 *          client "FROM <start offset>\n" -> server sends through EOF and closes -> client verifies hash and renames into place
 *   Resume: save partial transfers as "<target>.<first 8 hash digits>.custhub-part"; resume the same file (same hash) at the partial file's size
 *   Integrity: BLAKE2b-256 over the entire file; discard the partial (temporary) file on mismatch, rename over the target only on match
 *   Paths: UTF-8 (Chinese characters and spaces work on Windows); if the remote path is an existing directory or ends in / or \, use the original filename inside it */
#include "mesh.h"
#include "vendor/monocypher.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAXF 8
#define FCHUNK 65536
enum { FS_HEAD, FS_RECV, FS_SEND, FS_DONE };
typedef struct {
    int used, fd, st, get, drop;  /* drop: upload box (pass svc is drop): only new files may be uploaded to root; no downloads or overwrites */
    char root[1100];              /* Real path of the pass's dir line: restrict access to this directory (empty = unrestricted) */
    void *f; buf_t in, out;
    char path[1100], part[1200], hash[65];
    int64_t size, got, end;
    crypto_blake2b_ctx h;
} fs_t;
static fs_t F[MAXF];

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
    fclose((FILE *)f);
    if (upto > 0 && left > 0) return -1;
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
static void target_of(const char *dst, const char *name, char *out, size_t cap)
{
    size_t n = strlen(dst);
    int dir = n && (dst[n - 1] == '/' || dst[n - 1] == '\\');
    if (!dir && p_isdir(dst)) dir = 2;
    if (dir) snprintf(out, cap, "%s%s%s", dst, dir == 2 ? (char[]){ p_sep(), 0 } : "", name);
    else snprintf(out, cap, "%s", dst);
}

static int name_ok(const char *n) { return *n && strcmp(n, ".") && strcmp(n, "..") && !strchr(n, '/') && !strchr(n, '\\'); }

/* Directory restriction: the path must remain within root after resolving symlinks / junctions / .. (root is already a real path)
 *   Resolve relative paths (no leading /, \, or drive letter) against root so holders of directory-restricted passes need not know its absolute path on the peer */
static int is_abs(const char *p) { return p[0] == '/' || p[0] == '\\' || (((p[0] | 32) >= 'a' && (p[0] | 32) <= 'z') && p[1] == ':'); }
static void in_root(const fs_t *x, const char *p, char *out, size_t cap)
{
    if (x->root[0] && !is_abs(p)) snprintf(out, cap, "%s%c%s", x->root, p_sep(), p);
    else snprintf(out, cap, "%s", p);
}
static int under_root(const fs_t *x, const char *p)    /* p must already exist */
{
    char r[1100];
    if (!x->root[0]) return 1;
    if (p_realpath(p, r, sizeof r)) return 0;
    size_t n = strlen(x->root);
    if (strncmp(r, x->root, n)) return 0;
    return !r[n] || r[n] == '/' || r[n] == '\\' || x->root[n - 1] == '/' || x->root[n - 1] == '\\';
}

/* ---------- Server (in the daemon) ---------- */
int file_accept(const char *root, int drop, char *why, size_t wcap)
{
    char rr[1100] = "";
    if (root && p_realpath(root, rr, sizeof rr)) { snprintf(why, wcap, N_("the directory this pass is limited to does not exist here")); return -1; }
    for (int k = 0; k < MAXF; k++) if (!F[k].used) {
        int sp[2];
        if (p_pair(sp)) { snprintf(why, wcap, N_("cannot open a file channel")); return -1; }
        memset(&F[k], 0, sizeof F[k]);
        F[k].used = 1; F[k].fd = sp[1]; F[k].st = FS_HEAD; F[k].end = now_ms() + 30000;
        snprintf(F[k].root, sizeof F[k].root, "%s", rr); F[k].drop = drop;
        return sp[0];
    }
    snprintf(why, wcap, N_("too many file transfers at once"));
    return -1;
}

static void fclose_(int k)
{
    fs_t *x = &F[k];
    if (x->f) fclose((FILE *)x->f);
    p_close(x->fd); buf_free(&x->in); buf_free(&x->out);
    x->used = 0;
}
static void reply(fs_t *x, const char *s) { buf_add(&x->out, s, strlen(s)); }
static void fail(fs_t *x, const char *why) { char l[600]; snprintf(l, sizeof l, "ERR %s\n", why); reply(x, l); x->st = FS_DONE; }

/* Extract one line from in (excluding the newline); 0 = incomplete */
static int take_line(buf_t *in, char *out, size_t cap)
{
    for (size_t i = 0; i < in->len; i++) if (in->p[i] == '\n') {
        size_t n = i < cap - 1 ? i : cap - 1;
        memcpy(out, in->p, n); out[n] = 0;
        if (n && out[n - 1] == '\r') out[n - 1] = 0;
        buf_eat(in, i + 1);
        return 1;
    }
    return 0;
}

static void recv_more(int k);
static void head(int k)
{
    fs_t *x = &F[k];
    char l1[200], l2[1024], l3[300];
    size_t keep = x->in.len; (void)keep;
    if (!memchr(x->in.p, '\n', x->in.len)) return;
    if (!strncmp((char *)x->in.p, "GET", 3)) {
        int n = 0; for (size_t i = 0; i < x->in.len; i++) if (x->in.p[i] == '\n') n++;
        if (n < 2) return;
        take_line(&x->in, l1, sizeof l1); take_line(&x->in, l2, sizeof l2);
        x->get = 1;
        if (x->drop) { fail(x, N_("this pass may only drop files, not fetch them")); return; }
        { char t[1024]; in_root(x, l2, t, sizeof t); snprintf(l2, sizeof l2, "%s", t); }
        if (x->root[0] && !under_root(x, l2)) { fail(x, N_("the pass only allows its own directory")); return; }
        x->size = p_fsize(l2);
        if (x->size < 0) { fail(x, p_isdir(l2) ? N_("remote path is a directory (one file at a time)") : N_("no such file on the remote machine")); return; }
        if (hash_file(l2, -1, NULL, x->hash)) { fail(x, N_("cannot read this file")); return; }
        snprintf(x->path, sizeof x->path, "%s", l2);
        char r[400]; snprintf(r, sizeof r, "OK %lld %s %s\n", (long long)x->size, x->hash, base_of(l2));
        reply(x, r); x->st = FS_HEAD;                     /* Wait for FROM */
        return;
    }
    if (!strncmp((char *)x->in.p, "FROM ", 5) && x->get) {
        take_line(&x->in, l1, sizeof l1);
        int64_t from = atoll(l1 + 5);
        if (from < 0 || from > x->size) { fail(x, N_("bad resume position")); return; }
        x->f = p_fopen(x->path, "rb");
        if (!x->f || p_fseek64(x->f, from)) { fail(x, N_("cannot read this file")); return; }
        logf_("file: sent %s (from byte %lld of %lld)", x->path, (long long)from, (long long)x->size);
        x->st = FS_SEND; return;
    }
    if (!strncmp((char *)x->in.p, "PUT ", 4)) {
        int n = 0; for (size_t i = 0; i < x->in.len; i++) if (x->in.p[i] == '\n') n++;
        if (n < 3) return;
        take_line(&x->in, l1, sizeof l1); take_line(&x->in, l2, sizeof l2); take_line(&x->in, l3, sizeof l3);
        long long sz; char hx[80], ag[16] = "";
        if (sscanf(l1, "PUT %lld %79s %15s", &sz, hx, ag) < 2 || sz < 0 || strlen(hx) != 64 || !name_ok(l3) || !l2[0]) { fail(x, N_("bad request")); return; }
        x->size = sz; snprintf(x->hash, sizeof x->hash, "%s", hx);
        { char t[1024]; in_root(x, l2, t, sizeof t); snprintf(l2, sizeof l2, "%s", t); }
        target_of(l2, l3, x->path, sizeof x->path);
        if (p_isdir(x->path)) { fail(x, N_("remote path is a directory")); return; }
        if (x->root[0]) {                                 /* Directory restriction: the destination directory must resolve to a location within root */
            char par[1100]; snprintf(par, sizeof par, "%s", x->path);
            char *b = (char *)base_of(par);
            if (b > par) b[-1] = 0;                       /* Strip the filename and its preceding separator */
            if (!par[0]) snprintf(par, sizeof par, "%c", p_sep());   /* File is directly under the root directory */
            if (!under_root(x, par)) { fail(x, N_("the pass only allows its own directory")); return; }
        }
        char pth[1100], hh[16]; memcpy(pth, x->path, sizeof pth); memcpy(hh, x->hash, 8); hh[8] = 0;
        snprintf(x->part, sizeof x->part, "%s.%s.custhub-part", pth, hh);
        /* An earlier receive for the same partial file is still active (sender disconnected and immediately retried): close it first (flush buffers to disk), then resume at the on-disk size to prevent concurrent writes */
        for (int j = 0; j < MAXF; j++) if (j != k && F[j].used && F[j].st == FS_RECV && !strcmp(F[j].part, x->part)) { logf_("file: %s restarted, closing the unfinished transfer", x->path); fclose_(j); }
        if (!strcmp(ag, "again") && p_fsize(x->part) < 0 && p_fsize(x->path) == x->size) {   /* Reconnect within the same invocation: all bytes arrived last time but DONE was lost; skip retransmitting from scratch */
            char th[65];
            if (!hash_file(x->path, -1, NULL, th) && !strcmp(th, x->hash)) { char r[80]; snprintf(r, sizeof r, "OK %lld\nDONE\n", (long long)x->size); reply(x, r); x->st = FS_DONE; logf_("file: %s was already complete", x->path); return; }
        }
        if (x->drop && p_fsize(x->path) >= 0) { fail(x, N_("a file with this name exists (drop box does not overwrite)")); return; }
        int64_t have = p_fsize(x->part);                  /* Resume: partial transfer of the same file */
        if (have < 0 || have > x->size) have = 0;
        crypto_blake2b_init(&x->h, 32);
        if (have && hash_file(x->part, have, &x->h, NULL)) have = 0, crypto_blake2b_init(&x->h, 32);
        x->f = p_fopen(x->part, have ? "ab" : "wb");
        if (!x->f) { fail(x, N_("cannot write this path (directory missing or no permission)")); return; }
        x->got = have;
        char r[80]; snprintf(r, sizeof r, "OK %lld\n", (long long)have); reply(x, r);
        logf_("file: receiving %s (%lld bytes%s)", x->path, (long long)x->size, have ? ", resumed" : "");
        x->st = FS_RECV;
        if (x->got >= x->size) recv_more(k);             /* Empty file / all bytes already on disk from the last attempt: finish immediately without waiting for data */
        return;
    }
    if (x->in.len > 2048) fail(x, N_("bad request"));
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
    fclose((FILE *)x->f); x->f = NULL;
    uint8_t d[32]; char hx[65]; crypto_blake2b_final(&x->h, d); hexof(d, 32, hx);
    if (strcmp(hx, x->hash)) { p_remove(x->part); fail(x, N_("content does not match the original (discarded, send it again)")); return; }
    if (p_replace(x->part, x->path)) { fail(x, N_("received, but cannot move it into place (in use? no permission?)")); return; }
    logf_("file: received %s", x->path);
    reply(x, "DONE\n"); x->st = FS_DONE;
}

void file_poll_add(pfd_t *p, int *np, int *map)
{
    for (int k = 0; k < MAXF; k++) if (F[k].used) {
        short ev = (short)(P_IN | (F[k].out.len || F[k].st == FS_SEND ? P_OUT : 0));
        p[*np].fd = F[k].fd; p[*np].ev = ev; map[(*np)++] = 8000 + k;
    }
}

void file_io(int k, short rev)
{
    static uint8_t b[FCHUNK];
    if (k < 0 || k >= MAXF || !F[k].used) return;
    fs_t *x = &F[k];
    if (rev & (P_IN | P_HUP)) {
        long r = p_recv(x->fd, b, sizeof b);
        if (r == 0 || r == P_FAIL) {                     /* Peer closed the connection: keep the partial file for resumption */
            if (x->st == FS_RECV && x->got < x->size) logf_("file: %s cut at %lld / %lld bytes, kept for resume", x->path, (long long)x->got, (long long)x->size);
            fclose_(k); return;
        }
        if (r > 0) {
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
    for (int k = 0; k < MAXF; k++) if (F[k].used && now > F[k].end) fclose_(k);   /* Close after two minutes of inactivity (keep the partial file for resumption) */
}

/* ---------- Client (custhub send / pull) ---------- */
/* Auto-reconnect on disconnect: CONNECT again within the same invocation (normal route selection: direct / punching / relay), resuming from bytes on disk at the peer (send) or this machine's .custhub-part (pull);
 *   Give up only after RETRIES consecutive attempts without progress (reset on progress), backing off 1, 2, 4 ... seconds between attempts, capped at 15 seconds; still print "Run again to resume" on giving up
 *   send requires the peer to advertise fresume (on a repeated PUT it closes the old receive first to prevent concurrent writes); otherwise, as before, just prompt the user to retry on disconnect
 *   pull relies only on this machine's partial file and can reconnect to any peer version
 *   Treat stalls as disconnects: disconnect and reconnect if no bytes move for STALL milliseconds (default 120 seconds) */
/* Results: human-readable output goes to stderr / stdout; with --json, print only one final JSON line to stdout */
static int JS, HOLD; static char ERR_[400];          /* HOLD: suppress errors during attempts; print them only when giving up */
static int RECON, EVER; static int64_t FROM0 = -1;  /* RECON: reconnect count for this invocation; EVER: connected to the peer's file service at least once (as before, report initial connection failure immediately without retrying); FROM0: resume offset on first connection (left by a previous invocation) */
static char RES_[400];                               /* Resume offsets for each reconnect, as JSON array contents */
static int bad(const char *fmt, const char *a)
{
    snprintf(ERR_, sizeof ERR_, fmt, a ? a : "");
    size_t n = strlen(ERR_); while (n && ERR_[n - 1] == '\n') ERR_[--n] = 0;
    if (!JS && !HOLD) fprintf(stderr, "%s\n", Tx(ERR_));
    return 1;
}
static int result(const char *op, int rc, const char *who, const char *path, int64_t bytes, int64_t t0)
{
    if (!JS) return rc;
    buf_t o = { 0 }; char h[600];
    int n = snprintf(h, sizeof h, "{\"op\":\"%s\",\"ok\":%s,\"name\":", op, rc ? "false" : "true"); buf_add(&o, h, (size_t)n); json_str(&o, who);
    buf_add(&o, ",\"path\":", 8); json_str(&o, path ? path : "");
    n = snprintf(h, sizeof h, ",\"bytes\":%lld,\"resumed_from\":%lld,\"reconnects\":%d,\"resumes\":[%s],\"ms\":%lld,\"error\":", (long long)bytes, (long long)(FROM0 < 0 ? 0 : FROM0), RECON, RES_, (long long)(now_ms() - t0)); buf_add(&o, h, (size_t)n);
    if (rc) json_str(&o, ERR_); else buf_add(&o, "null", 4);
    buf_add(&o, "}\n", 2); fwrite(o.p, 1, o.len, stdout); buf_free(&o);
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

static int peer_has(const char *dir, const char *who, const char *feat)   /* Ask this machine's daemon whether the peer advertised this feature (older daemon does not recognize this command = unavailable) */
{
    int fd = ctl_open_raw(dir);
    if (fd < 0) return 0;
    char l[200]; int n = snprintf(l, sizeof l, "FEAT %s %s\n", who, feat);
    if (p_send(fd, l, (size_t)n) != n) { p_close(fd); return 0; }
    char r[16] = ""; size_t k = 0;
    while (k < sizeof r - 1) { long g = p_recv(fd, r + k, 1); if (g <= 0 || r[k] == '\n') break; k++; }
    r[k] = 0; p_close(fd);
    return !strcmp(r, "yes");
}

/* Result of one attempt */
enum { X_DONE, X_FATAL, X_BROKE };
static const char *quiet_open(const char *dir, const char *who, int *fd)    /* Connect to the peer's file service; return the reason on failure (suppress daemon messages on stderr during reconnects) */
{
    int q = G.quiet; if (RECON) G.quiet = 1;
    *fd = ctl_open(dir, who, "file");
    G.quiet = q;
    if (*fd < 0) return T("cannot connect");
    p_nb(*fd);
    return NULL;
}

/* After disconnect: decide whether to retry (reset the counter on progress); wait a bit */
/* Count confirmed progress: use the peer's OK <bytes on disk> for send and this machine's partial file for pull; reset the counter on progress */
static int FAILS; static int64_t BESTC = -1;
static int again(int64_t now_at, int64_t size, int can)
{
    if (!can || !EVER) return 0;
    if (++FAILS > retries()) return 0;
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

static int send_once(const char *dir, const char *local, const char *who, const char *rpath, int64_t size, const char *hx, int64_t *done)
{
    int fd, st = stall_ms();
    if (quiet_open(dir, who, &fd)) { bad(N_("cannot connect to %s (offline, no pass, or no file transfer support)"), who); return X_BROKE; }
    char h[1600]; int n = snprintf(h, sizeof h, "PUT %lld %s%s\n%s\n%s\n", (long long)size, hx, RECON ? " again" : "", rpath, base_of(local));
    if (put_all_fd(fd, h, (size_t)n, st)) { p_close(fd); bad(N_("send failed%s"), ""); return X_BROKE; }
    char l[700]; l[0] = 0;
    if (line_in(fd, l, sizeof l, st)) { p_close(fd); bad(N_("no answer from the remote machine (connection lost?)%s"), ""); return X_BROKE; }
    if (strncmp(l, "OK ", 3)) { p_close(fd); bad(N_("refused: %s"), strncmp(l, "ERR ", 4) ? l : l + 4); return X_FATAL; }
    int64_t from = atoll(l + 3); note_from(from); *done = from; EVER = 1;
    void *f = p_fopen(local, "rb");
    if (!f || p_fseek64(f, from)) { if (f) fclose((FILE *)f); p_close(fd); bad(N_("cannot read %s"), local); return X_FATAL; }
    if (from && !JS) fprintf(stderr, RECON ? T("  resuming at %lld MB\n") : T("  resuming the earlier transfer at %lld MB\n"), (long long)(from >> 20));
    static uint8_t b[FCHUNK]; size_t r; int64_t t0 = now_ms();
    const char *dly = getenv("CUSTHUB_SEND_DELAY_MS");   /* Testing: pause between chunks to allow a mid-transfer disconnect */
    while (*done < size && (r = fread(b, 1, sizeof b, (FILE *)f)) > 0) {
        if (dly) p_sleep_ms(atoi(dly));
        if (put_all_fd(fd, b, r, st)) { fclose((FILE *)f); p_close(fd); bad(N_("connection lost during transfer (run the same command again to resume)%s"), ""); return X_BROKE; }
        *done += (int64_t)r; progress(*done, size, t0, 0);
    }
    fclose((FILE *)f); progress(*done, size, t0, 1);
    /* The last chunk is still in transit (up to an 8MB window, which takes time on slow links); allow ample time for acknowledgment; the daemon closes this connection on disconnect, so no needless waiting */
    if (line_in(fd, l, sizeof l, st * 5)) { p_close(fd); bad(N_("no confirmation from the remote machine (connection lost?), run it again to resume%s"), ""); return X_BROKE; }
    p_close(fd);
    if (strcmp(l, "DONE")) { bad(N_("remote: %s"), strncmp(l, "ERR ", 4) ? l : l + 4); return X_FATAL; }
    return X_DONE;
}

int cmd_send(const char *dir, const char *local, const char *who, const char *rpath, int json)
{
    JS = json; int64_t T0 = now_ms();
    int64_t size = p_fsize(local);
    if (size < 0) return result("send", bad(p_isdir(local) ? N_("%s is a directory (one file at a time)") : N_("no such local file: %s"), local), who, rpath, 0, T0);
    char hx[65]; if (p_stderr_tty()) fprintf(stderr, T("  hashing...\r"));
    if (hash_file(local, -1, NULL, hx)) return result("send", bad(N_("cannot read %s"), local), who, rpath, 0, T0);
    int can = peer_has(dir, who, "fresume");             /* Reconnect only if the peer closes the old receive first; otherwise, make just one attempt as before */
    int64_t done = 0; HOLD = 1;
    for (;;) {
        int r = send_once(dir, local, who, rpath, size, hx, &done);
        if (r == X_DONE) break;
        if (r == X_FATAL || !again(done, size, can)) return result("send", give_up(r), who, rpath, done, T0);
    }
    if (!JS) printf(T("Sent to %s: %s\n"), who, rpath);
    if (RECON && !JS) fprintf(stderr, T("  (%d interruptions, all resumed automatically)\n"), RECON);
    return result("send", 0, who, rpath, size, T0);
}

static int pull_once(const char *dir, const char *local, const char *who, const char *rpath, char *path, size_t pcap, int64_t *sz, int64_t *done, char *want)
{
    int fd, st = stall_ms();
    if (quiet_open(dir, who, &fd)) { bad(N_("cannot connect to %s (offline, no pass, or no file transfer support)"), who); return X_BROKE; }
    char h[1200]; int n = snprintf(h, sizeof h, "GET\n%s\n", rpath);
    if (put_all_fd(fd, h, (size_t)n, st)) { p_close(fd); bad(N_("send failed%s"), ""); return X_BROKE; }
    char l[700] = "", hx[80], nm[400]; long long size;
    if (line_in(fd, l, sizeof l, st)) { p_close(fd); bad(N_("no answer from the remote machine (connection lost?)%s"), ""); return X_BROKE; }
    if (sscanf(l, "OK %lld %79s %399[^\n]", &size, hx, nm) != 3) { p_close(fd); bad(N_("remote: %s"), strncmp(l, "ERR ", 4) ? l : l + 4); return X_FATAL; }
    if (want[0] && strcmp(want, hx)) { p_close(fd); bad(N_("the remote file changed during transfer (run it again to fetch the new one)%s"), ""); return X_FATAL; }
    snprintf(want, 65, "%s", hx); *sz = size; EVER = 1;
    char part[1200];
    target_of(local, nm, path, pcap);
    snprintf(part, sizeof part, "%s.%.8s.custhub-part", path, hx);
    int64_t have = p_fsize(part);
    if (have < 0 || have > size) have = 0;
    note_from(have); *done = have;
    void *f = p_fopen(part, have ? "ab" : "wb");
    if (!f) { p_close(fd); bad(N_("cannot write %s here"), part); return X_FATAL; }
    if (have && !JS) fprintf(stderr, RECON ? T("  resuming at %lld MB\n") : T("  resuming the earlier transfer at %lld MB\n"), (long long)(have >> 20));
    n = snprintf(h, sizeof h, "FROM %lld\n", (long long)have);
    if (put_all_fd(fd, h, (size_t)n, st)) { fclose((FILE *)f); p_close(fd); bad(N_("send failed%s"), ""); return X_BROKE; }
    static uint8_t b[FCHUNK]; long r = 1; int64_t t0 = now_ms();
    const char *dly = getenv("CUSTHUB_PULL_DELAY_MS");   /* Testing: pause between chunks (slower reads also slow the peer's sends) to allow a mid-transfer disconnect */
    while (*done < size && (r = get_some(fd, b, sizeof b, st)) > 0) {
        if (dly) p_sleep_ms(atoi(dly));
        if ((int64_t)r > size - *done) r = (long)(size - *done);
        if (fwrite(b, 1, (size_t)r, (FILE *)f) != (size_t)r) { fclose((FILE *)f); p_close(fd); bad(N_("local disk write failed%s"), ""); return X_FATAL; }
        *done += r; progress(*done, size, t0, 0);
    }
    fclose((FILE *)f); p_close(fd); progress(*done, size, t0, 1);
    if (*done < size) { bad(N_("connection lost during transfer (run the same command again to resume)%s"), ""); return X_BROKE; }
    char got[65];
    if (hash_file(part, -1, NULL, got) || strcmp(got, hx)) { p_remove(part); bad(N_("content does not match the original (discarded, fetch it again)%s"), ""); return X_FATAL; }
    if (p_replace(part, path)) { bad(N_("received, but cannot move it to %s (in use? no permission?)"), path); return X_FATAL; }
    return X_DONE;
}

int cmd_pull(const char *dir, const char *local, const char *who, const char *rpath, int json)
{
    JS = json; int64_t T0 = now_ms();
    char path[1100] = "", want[65] = ""; int64_t size = 0, done = 0; HOLD = 1;
    for (;;) {
        int r = pull_once(dir, local, who, rpath, path, sizeof path, &size, &done, want);
        if (r == X_DONE) break;
        if (r == X_FATAL || !again(done, size, 1)) return result("pull", give_up(r), who, path[0] ? path : local, done, T0);
    }
    if (!JS) printf(T("Saved here: %s\n"), path);
    if (RECON && !JS) fprintf(stderr, T("  (%d interruptions, all resumed automatically)\n"), RECON);
    return result("pull", 0, who, path, size, T0);
}
