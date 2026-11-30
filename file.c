/* 传文件(custhub send / pull): 对方内置 "file" 服务(通行证里有 file 或 sh 都行; file + dir 行 = 只能在那个目录里, drop + dir = 只能往里投新文件)
 *   send:  客户端 "PUT <大小> <哈希>\n<对方路径>\n<文件名>\n"  → 服务端 "OK <从哪接着收>\n" | "ERR 原因\n"
 *          客户端发剩下的字节 → 服务端收齐、核对哈希、改名到位 → "DONE\n" | "ERR 原因\n"
 *   pull:  客户端 "GET\n<对方路径>\n" → 服务端 "OK <大小> <哈希> <文件名>\n" | "ERR 原因\n"
 *          客户端 "FROM <从哪开始>\n" → 服务端发到底、关 → 客户端核对哈希、改名到位
 *   断点续传: 没收完的存在 "<目标>.<哈希前 8 位>.custhub-part", 同一个文件(哈希一样)再传就从它的大小接着来
 *   完整性: BLAKE2b-256 整个文件; 不一致不留半截(临时文件), 一致才改名覆盖目标
 *   路径: UTF-8(Windows 上中文、空格都行); 对方路径是已有目录或以 / \ 结尾, 就放进去、用原文件名 */
#include "mesh.h"
#include "vendor/monocypher.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAXF 8
#define FCHUNK 65536
enum { FS_HEAD, FS_RECV, FS_SEND, FS_DONE };
typedef struct {
    int used, fd, st, get, drop;  /* drop: 投递箱(通行证 svc 是 drop): 只能往 root 里放新文件, 不能取、不能覆盖 */
    char root[1100];              /* 通行证 dir 行的真实路径: 只能在它里面(空 = 不限) */
    void *f; buf_t in, out;
    char path[1100], part[1200], hash[65];
    int64_t size, got, end;
    crypto_blake2b_ctx h;
} fs_t;
static fs_t F[MAXF];

static void hexof(const uint8_t *b, size_t n, char *o) { for (size_t i = 0; i < n; i++) snprintf(o + 2 * i, 3, "%02x", b[i]); }

/* 整个文件的哈希(读到 upto 字节为止, -1 = 全部), 顺带算进 ctx(续传时把已有的部分先算进去) */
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

/* 目标路径: 给的是已有目录或以分隔符结尾, 就接上文件名 */
static void target_of(const char *dst, const char *name, char *out, size_t cap)
{
    size_t n = strlen(dst);
    int dir = n && (dst[n - 1] == '/' || dst[n - 1] == '\\');
    if (!dir && p_isdir(dst)) dir = 2;
    if (dir) snprintf(out, cap, "%s%s%s", dst, dir == 2 ? (char[]){ p_sep(), 0 } : "", name);
    else snprintf(out, cap, "%s", dst);
}

static int name_ok(const char *n) { return *n && strcmp(n, ".") && strcmp(n, "..") && !strchr(n, '/') && !strchr(n, '\\'); }

/* 限定目录: 路径要解开符号链接 / junction / .. 之后还在 root 里(root 已是真实路径)
 *   相对路径(不以 / \ 或盘符开头)按 root 算, 拿到限定目录通行证的人不用知道它在对方机器上的绝对位置 */
static int is_abs(const char *p) { return p[0] == '/' || p[0] == '\\' || (((p[0] | 32) >= 'a' && (p[0] | 32) <= 'z') && p[1] == ':'); }
static void in_root(const fs_t *x, const char *p, char *out, size_t cap)
{
    if (x->root[0] && !is_abs(p)) snprintf(out, cap, "%s%c%s", x->root, p_sep(), p);
    else snprintf(out, cap, "%s", p);
}
static int under_root(const fs_t *x, const char *p)    /* p 必须已存在 */
{
    char r[1100];
    if (!x->root[0]) return 1;
    if (p_realpath(p, r, sizeof r)) return 0;
    size_t n = strlen(x->root);
    if (strncmp(r, x->root, n)) return 0;
    return !r[n] || r[n] == '/' || r[n] == '\\' || x->root[n - 1] == '/' || x->root[n - 1] == '\\';
}

/* ---------- 服务端(守护里) ---------- */
int file_accept(const char *root, int drop, char *why, size_t wcap)
{
    char rr[1100] = "";
    if (root && p_realpath(root, rr, sizeof rr)) { snprintf(why, wcap, "通行证限定的目录在本机不存在"); return -1; }
    for (int k = 0; k < MAXF; k++) if (!F[k].used) {
        int sp[2];
        if (p_pair(sp)) { snprintf(why, wcap, "开不了传文件通道"); return -1; }
        memset(&F[k], 0, sizeof F[k]);
        F[k].used = 1; F[k].fd = sp[1]; F[k].st = FS_HEAD; F[k].end = now_ms() + 30000;
        snprintf(F[k].root, sizeof F[k].root, "%s", rr); F[k].drop = drop;
        return sp[0];
    }
    snprintf(why, wcap, "同时传的文件太多了");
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

/* 从 in 里取一行(不含换行); 0 = 还没收齐 */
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
        if (x->drop) { fail(x, "这张通行证只能往对方投文件, 不能取"); return; }
        { char t[1024]; in_root(x, l2, t, sizeof t); snprintf(l2, sizeof l2, "%s", t); }
        if (x->root[0] && !under_root(x, l2)) { fail(x, "通行证只允许通行证限定的目录"); return; }
        x->size = p_fsize(l2);
        if (x->size < 0) { fail(x, p_isdir(l2) ? "对方路径是目录(一次只传一个文件)" : "对方没有这个文件"); return; }
        if (hash_file(l2, -1, NULL, x->hash)) { fail(x, "读不了这个文件"); return; }
        snprintf(x->path, sizeof x->path, "%s", l2);
        char r[400]; snprintf(r, sizeof r, "OK %lld %s %s\n", (long long)x->size, x->hash, base_of(l2));
        reply(x, r); x->st = FS_HEAD;                     /* 等 FROM */
        return;
    }
    if (!strncmp((char *)x->in.p, "FROM ", 5) && x->get) {
        take_line(&x->in, l1, sizeof l1);
        int64_t from = atoll(l1 + 5);
        if (from < 0 || from > x->size) { fail(x, "续传位置不对"); return; }
        x->f = p_fopen(x->path, "rb");
        if (!x->f || p_fseek64(x->f, from)) { fail(x, "读不了这个文件"); return; }
        logf_("传文件: 发出 %s(从 %lld 字节起, 共 %lld)", x->path, (long long)from, (long long)x->size);
        x->st = FS_SEND; return;
    }
    if (!strncmp((char *)x->in.p, "PUT ", 4)) {
        int n = 0; for (size_t i = 0; i < x->in.len; i++) if (x->in.p[i] == '\n') n++;
        if (n < 3) return;
        take_line(&x->in, l1, sizeof l1); take_line(&x->in, l2, sizeof l2); take_line(&x->in, l3, sizeof l3);
        long long sz; char hx[80], ag[16] = "";
        if (sscanf(l1, "PUT %lld %79s %15s", &sz, hx, ag) < 2 || sz < 0 || strlen(hx) != 64 || !name_ok(l3) || !l2[0]) { fail(x, "请求不对"); return; }
        x->size = sz; snprintf(x->hash, sizeof x->hash, "%s", hx);
        { char t[1024]; in_root(x, l2, t, sizeof t); snprintf(l2, sizeof l2, "%s", t); }
        target_of(l2, l3, x->path, sizeof x->path);
        if (p_isdir(x->path)) { fail(x, "对方这个路径是目录"); return; }
        if (x->root[0]) {                                 /* 限定目录: 放文件的那个目录解开之后要在 root 里 */
            char par[1100]; snprintf(par, sizeof par, "%s", x->path);
            char *b = (char *)base_of(par);
            if (b > par) b[-1] = 0;                       /* 去掉文件名(和它前面的分隔符) */
            if (!par[0]) snprintf(par, sizeof par, "%c", p_sep());   /* 文件就在根目录下 */
            if (!under_root(x, par)) { fail(x, "通行证只允许通行证限定的目录"); return; }
        }
        char pth[1100], hh[16]; memcpy(pth, x->path, sizeof pth); memcpy(hh, x->hash, 8); hh[8] = 0;
        snprintf(x->part, sizeof x->part, "%s.%s.custhub-part", pth, hh);
        /* 同一个半截文件还有旧的接收没结束(发送方刚被掐断、马上又发): 先关掉旧的(缓冲写盘), 再按落盘的大小续传, 不然两边一起往里写 */
        for (int j = 0; j < MAXF; j++) if (j != k && F[j].used && F[j].st == FS_RECV && !strcmp(F[j].part, x->part)) { logf_("传文件: %s 重新开始传, 关掉上一次没收完的", x->path); fclose_(j); }
        if (!strcmp(ag, "again") && p_fsize(x->part) < 0 && p_fsize(x->path) == x->size) {   /* 同一次调用里重连: 上次其实收齐了、只是 DONE 没送到, 不再从头传 */
            char th[65];
            if (!hash_file(x->path, -1, NULL, th) && !strcmp(th, x->hash)) { char r[80]; snprintf(r, sizeof r, "OK %lld\nDONE\n", (long long)x->size); reply(x, r); x->st = FS_DONE; logf_("传文件: %s 上次已经收好了", x->path); return; }
        }
        if (x->drop && p_fsize(x->path) >= 0) { fail(x, "对方已有同名文件(投递箱不覆盖)"); return; }
        int64_t have = p_fsize(x->part);                  /* 续传: 同一个文件没收完的部分 */
        if (have < 0 || have > x->size) have = 0;
        crypto_blake2b_init(&x->h, 32);
        if (have && hash_file(x->part, have, &x->h, NULL)) have = 0, crypto_blake2b_init(&x->h, 32);
        x->f = p_fopen(x->part, have ? "ab" : "wb");
        if (!x->f) { fail(x, "对方写不了这个路径(目录不存在或没权限)"); return; }
        x->got = have;
        char r[80]; snprintf(r, sizeof r, "OK %lld\n", (long long)have); reply(x, r);
        logf_("传文件: 收 %s(%lld 字节%s)", x->path, (long long)x->size, have ? ", 续传" : "");
        x->st = FS_RECV;
        if (x->got >= x->size) recv_more(k);             /* 空文件 / 上次已经全落盘: 不等数据, 直接收尾 */
        return;
    }
    if (x->in.len > 2048) fail(x, "请求不对");
}

static void recv_more(int k)
{
    fs_t *x = &F[k];
    if (!x->in.len && x->got < x->size) return;
    size_t n = x->in.len;
    if ((int64_t)n > x->size - x->got) n = (size_t)(x->size - x->got);
    if (n && fwrite(x->in.p, 1, n, (FILE *)x->f) != n) { fail(x, "对方写盘失败(满了?)"); return; }
    crypto_blake2b_update(&x->h, x->in.p, n);
    x->got += (int64_t)n; buf_eat(&x->in, x->in.len);
    if (x->got < x->size) return;
    fclose((FILE *)x->f); x->f = NULL;
    uint8_t d[32]; char hx[65]; crypto_blake2b_final(&x->h, d); hexof(d, 32, hx);
    if (strcmp(hx, x->hash)) { p_remove(x->part); fail(x, "收到的内容和原文件对不上(已丢弃, 重传一次)"); return; }
    if (p_replace(x->part, x->path)) { fail(x, "收齐了但放不到目标位置(被占用? 没权限?)"); return; }
    logf_("传文件: 收好 %s", x->path);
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
        if (r == 0 || r == P_FAIL) {                     /* 对方关了: 没收完的留着续传 */
            if (x->st == FS_RECV && x->got < x->size) logf_("传文件: %s 断在 %lld / %lld 字节, 留着续传", x->path, (long long)x->got, (long long)x->size);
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
    for (int k = 0; k < MAXF; k++) if (F[k].used && now > F[k].end) fclose_(k);   /* 两分钟没动静就收(没收完的留着续传) */
}

/* ---------- 客户端(custhub send / pull) ---------- */
/* 断了自动重连: 同一次调用里重新 CONNECT(路照常选: 直连 / 打洞 / 中转), 按对方已落盘的部分(send)或本机的 .custhub-part(pull)接着传;
 *   连续 RETRIES 次一点进度都没有才放弃(有进度就清零), 每次之间退避 1, 2, 4 … 最多 15 秒; 放弃时照旧提示"再执行一次会接着传"
 *   send 要对方报 fresume(它重发 PUT 时会先关掉旧的接收, 不会两边一起写); 对方没报就和以前一样, 断了只提示重来
 *   pull 只靠本机的半截文件, 对方是哪个版本都能重连
 *   卡住也算断: STALL 毫秒(默认 120 秒)一个字节都没动就断开重连 */
/* 结果: 人看的写 stderr / stdout; --json 时只在最后打一行 JSON 到 stdout */
static int JS, HOLD; static char ERR_[400];          /* HOLD: 尝试中的错误先不打, 最后放弃时才打 */
static int RECON, EVER; static int64_t FROM0 = -1;  /* RECON: 这次调用里重连了几次; EVER: 连上过对方的 file 服务(一开始就连不上的不重试, 和以前一样马上报); FROM0: 第一次连上时从哪接着传(以前的调用留下的) */
static char RES_[400];                               /* 每次重连接着传的位置, JSON 数组内容 */
static int bad(const char *fmt, const char *a)
{
    snprintf(ERR_, sizeof ERR_, fmt, a ? a : "");
    size_t n = strlen(ERR_); while (n && ERR_[n - 1] == '\n') ERR_[--n] = 0;
    if (!JS && !HOLD) fprintf(stderr, "%s\n", ERR_);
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

static int wait_fd(int fd, short ev, int ms)          /* 0 = 就绪(或对方关了 / 出错, 交给下一步的读写看) */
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
/* 全部写出; -1 = 断了或卡住 */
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
/* 读一点; >0 字节数, 0 对方关 / 出错, -1 卡住 */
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
    if (!fin && (!tty || now - last < 500)) return;      /* 不在终端里(脚本、AI 调用): 不刷进度, 只给最后一行 */
    last = now;
    double s = (now - t0) / 1000.0 + 0.001;
    fprintf(stderr, "%s  %5.1f%%  %lld / %lld MB  %.2f MB/s   ", tty ? "\r" : "", total ? done * 100.0 / total : 100.0, (long long)(done >> 20), (long long)(total >> 20), done / s / 1048576.0);
    if (fin) fprintf(stderr, "\n");
}

static int peer_has(const char *dir, const char *who, const char *feat)   /* 问本机守护: 对方报没报这个功能(老守护不认这条命令 = 没有) */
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

/* 一次尝试的结果 */
enum { X_DONE, X_FATAL, X_BROKE };
static const char *quiet_open(const char *dir, const char *who, int *fd)    /* 连对方的 file 服务; 失败返回原因(重连时不往 stderr 刷守护的话) */
{
    int q = G.quiet; if (RECON) G.quiet = 1;
    *fd = ctl_open(dir, who, "file");
    G.quiet = q;
    if (*fd < 0) return "连不上";
    p_nb(*fd);
    return NULL;
}

/* 断了之后: 要不要再来一次(有进度就清零计数); 等一会儿 */
/* 进度按对方确认的算: send 看对方回的 OK <已落盘>, pull 看本机半截文件; 推进了就清零 */
static int FAILS; static int64_t BESTC = -1;
static int again(int64_t now_at, int64_t size, int can)
{
    if (!can || !EVER) return 0;
    if (++FAILS > retries()) return 0;
    int wait = 1000 << (FAILS - 1 < 4 ? FAILS - 1 : 4); if (wait > 15000) wait = 15000;
    RECON++;
    if (!JS) fprintf(stderr, "  %s; 已传 %lld / %lld MB, %d 秒后第 %d 次重连…\n", ERR_, (long long)(now_at >> 20), (long long)(size >> 20), wait / 1000, RECON);
    p_sleep_ms(wait);
    return 1;
}
/* 放弃: 断线类的补上"再执行一次会接着传"和重连了几次, 这时才把原因打出来 */
static int give_up(int r)
{
    char e[400]; snprintf(e, sizeof e, "%s", ERR_);
    if (r == X_BROKE) {
        char *k = strstr(e, "(再执行一次"); if (!k) k = strstr(e, ", 再执行一次"); if (k) *k = 0;
        if (RECON) snprintf(ERR_, sizeof ERR_, "%s(自动重连了 %d 次还是不通; 再执行一次同样的命令会接着传)", e, RECON);
        else snprintf(ERR_, sizeof ERR_, "%s(再执行一次同样的命令会接着传)", e);
    }
    if (!JS) fprintf(stderr, "%s\n", ERR_);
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
    if (quiet_open(dir, who, &fd)) { bad("连不上 %s(不在线、没通行证, 或对方不支持传文件)", who); return X_BROKE; }
    char h[1600]; int n = snprintf(h, sizeof h, "PUT %lld %s%s\n%s\n%s\n", (long long)size, hx, RECON ? " again" : "", rpath, base_of(local));
    if (put_all_fd(fd, h, (size_t)n, st)) { p_close(fd); bad("发不出去%s", ""); return X_BROKE; }
    char l[700]; l[0] = 0;
    if (line_in(fd, l, sizeof l, st)) { p_close(fd); bad("对方没回话(连接断了?)%s", ""); return X_BROKE; }
    if (strncmp(l, "OK ", 3)) { p_close(fd); bad("对方拒绝: %s", strncmp(l, "ERR ", 4) ? l : l + 4); return X_FATAL; }
    int64_t from = atoll(l + 3); note_from(from); *done = from; EVER = 1;
    void *f = p_fopen(local, "rb");
    if (!f || p_fseek64(f, from)) { if (f) fclose((FILE *)f); p_close(fd); bad("读不了 %s", local); return X_FATAL; }
    if (from && !JS) fprintf(stderr, RECON ? "  接着 %lld MB 续传\n" : "  接着上次的 %lld MB 续传\n", (long long)(from >> 20));
    static uint8_t b[FCHUNK]; size_t r; int64_t t0 = now_ms();
    const char *dly = getenv("CUSTHUB_SEND_DELAY_MS");   /* 测试用: 每块之间停一下, 好在半截掐断 */
    while (*done < size && (r = fread(b, 1, sizeof b, (FILE *)f)) > 0) {
        if (dly) p_sleep_ms(atoi(dly));
        if (put_all_fd(fd, b, r, st)) { fclose((FILE *)f); p_close(fd); bad("传到一半断了(再执行一次同样的命令会接着传)%s", ""); return X_BROKE; }
        *done += (int64_t)r; progress(*done, size, t0, 0);
    }
    fclose((FILE *)f); progress(*done, size, t0, 1);
    /* 最后一段还在路上(窗口最大 8MB, 慢线路上要一会儿), 等确认给足时间; 断了守护会关这条连接, 不用干等 */
    if (line_in(fd, l, sizeof l, st * 5)) { p_close(fd); bad("对方没回确认(连接断了?), 再执行一次会续传%s", ""); return X_BROKE; }
    p_close(fd);
    if (strcmp(l, "DONE")) { bad("对方: %s", strncmp(l, "ERR ", 4) ? l : l + 4); return X_FATAL; }
    return X_DONE;
}

int cmd_send(const char *dir, const char *local, const char *who, const char *rpath, int json)
{
    JS = json; int64_t T0 = now_ms();
    int64_t size = p_fsize(local);
    if (size < 0) return result("send", bad(p_isdir(local) ? "%s 是目录(一次只传一个文件)" : "本机没有这个文件: %s", local), who, rpath, 0, T0);
    char hx[65]; if (p_stderr_tty()) fprintf(stderr, "  核对用的哈希…\r");
    if (hash_file(local, -1, NULL, hx)) return result("send", bad("读不了 %s", local), who, rpath, 0, T0);
    int can = peer_has(dir, who, "fresume");             /* 对方会先关旧的接收才敢重连; 不支持就和以前一样只来一次 */
    int64_t done = 0; HOLD = 1;
    for (;;) {
        int r = send_once(dir, local, who, rpath, size, hx, &done);
        if (r == X_DONE) break;
        if (r == X_FATAL || !again(done, size, can)) return result("send", give_up(r), who, rpath, done, T0);
    }
    if (!JS) printf("已发到 %s: %s\n", who, rpath);
    if (RECON && !JS) fprintf(stderr, "  (中途断了 %d 次, 都自动接上了)\n", RECON);
    return result("send", 0, who, rpath, size, T0);
}

static int pull_once(const char *dir, const char *local, const char *who, const char *rpath, char *path, size_t pcap, int64_t *sz, int64_t *done, char *want)
{
    int fd, st = stall_ms();
    if (quiet_open(dir, who, &fd)) { bad("连不上 %s(不在线、没通行证, 或对方不支持传文件)", who); return X_BROKE; }
    char h[1200]; int n = snprintf(h, sizeof h, "GET\n%s\n", rpath);
    if (put_all_fd(fd, h, (size_t)n, st)) { p_close(fd); bad("发不出去%s", ""); return X_BROKE; }
    char l[700] = "", hx[80], nm[400]; long long size;
    if (line_in(fd, l, sizeof l, st)) { p_close(fd); bad("对方没回话(连接断了?)%s", ""); return X_BROKE; }
    if (sscanf(l, "OK %lld %79s %399[^\n]", &size, hx, nm) != 3) { p_close(fd); bad("对方: %s", strncmp(l, "ERR ", 4) ? l : l + 4); return X_FATAL; }
    if (want[0] && strcmp(want, hx)) { p_close(fd); bad("对方的文件在传的过程中变了(再执行一次会从头拉新的)%s", ""); return X_FATAL; }
    snprintf(want, 65, "%s", hx); *sz = size; EVER = 1;
    char part[1200];
    target_of(local, nm, path, pcap);
    snprintf(part, sizeof part, "%s.%.8s.custhub-part", path, hx);
    int64_t have = p_fsize(part);
    if (have < 0 || have > size) have = 0;
    note_from(have); *done = have;
    void *f = p_fopen(part, have ? "ab" : "wb");
    if (!f) { p_close(fd); bad("本机写不了 %s", part); return X_FATAL; }
    if (have && !JS) fprintf(stderr, RECON ? "  接着 %lld MB 续传\n" : "  接着上次的 %lld MB 续传\n", (long long)(have >> 20));
    n = snprintf(h, sizeof h, "FROM %lld\n", (long long)have);
    if (put_all_fd(fd, h, (size_t)n, st)) { fclose((FILE *)f); p_close(fd); bad("发不出去%s", ""); return X_BROKE; }
    static uint8_t b[FCHUNK]; long r = 1; int64_t t0 = now_ms();
    const char *dly = getenv("CUSTHUB_PULL_DELAY_MS");   /* 测试用: 每块之间停一下(收得慢, 对方也发得慢), 好在半截掐断 */
    while (*done < size && (r = get_some(fd, b, sizeof b, st)) > 0) {
        if (dly) p_sleep_ms(atoi(dly));
        if ((int64_t)r > size - *done) r = (long)(size - *done);
        if (fwrite(b, 1, (size_t)r, (FILE *)f) != (size_t)r) { fclose((FILE *)f); p_close(fd); bad("本机写盘失败%s", ""); return X_FATAL; }
        *done += r; progress(*done, size, t0, 0);
    }
    fclose((FILE *)f); p_close(fd); progress(*done, size, t0, 1);
    if (*done < size) { bad("传到一半断了(再执行一次同样的命令会接着传)%s", ""); return X_BROKE; }
    char got[65];
    if (hash_file(part, -1, NULL, got) || strcmp(got, hx)) { p_remove(part); bad("收到的内容和原文件对不上(已丢弃, 重传一次)%s", ""); return X_FATAL; }
    if (p_replace(part, path)) { bad("收齐了但放不到 %s(被占用? 没权限?)", path); return X_FATAL; }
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
    if (!JS) printf("已拉到本机: %s\n", path);
    if (RECON && !JS) fprintf(stderr, "  (中途断了 %d 次, 都自动接上了)\n", RECON);
    return result("pull", 0, who, path, size, T0);
}
