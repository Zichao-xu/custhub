/* 流: 可达节点转发(S_FWD 成对) + 本机两端(S_INIT 发起 / S_RESP 接收)
 *   OPEN  内容 = 目标公钥 32 + 来源公钥 32 + 剩余跳数 1; 可达节点按 route() 往下转, 流号逐段翻译
 *   流里先跑一次端到端 Noise IK(第一条 DATA 带要开的服务, 加密), 之后 DATA 都是端到端密文: 可达节点只看得到谁连谁
 *   连通层不管权限: 接收端把"谁、要开什么"交给服务层(svc.c), 由它和通行证层决定接不接
 *   额度: 每个方向 WIN 字节在途; 收端写给本地后回 CREDIT。可达节点不管额度, 只原样转
 *   UDP 会话(请求 udp:…, dg): 同一套流, 一个 DATA 帧 = 一个数据报(帧是整条消息, 链路分段再拼, 不拆不合; 中转照旧原样转)
 *     不排队: 额度不够或链路积压就丢并计数(实时流宁丢不迟); 没有 FIN, 两头各自空闲超时回收 */
#include "mesh.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "axis_udp.h"

#define ROUTE_ERR "路由:"

const axis_udp_api *axis_udp;

static int s_find(int conn, uint32_t sid)
{
    for (int i = 0; i < MAXS; i++) if (G.s[i].kind != S_FREE && G.s[i].conn == conn && G.s[i].sid == sid) return i;
    return -1;
}

static int s_alloc(int kind)
{
    for (int i = 0; i < MAXS; i++) if (G.s[i].kind == S_FREE) {
        memset(&G.s[i], 0, sizeof G.s[i]);
        G.s[i].kind = kind; G.s[i].fd = -1; G.s[i].pair = -1; G.s[i].conn = -1; G.s[i].credit = WIN; G.s[i].win = WIN;
        return i;
    }
    return -1;
}

static long win_extra;                                  /* 所有流比起步多给出去的窗口 */

static void s_free(int si)
{
    stream_t *s = &G.s[si];
    if (s->kind == S_RESP && s->up)                     /* 访问日志: 每条放进来的流一行开始、一行结束, grep "访问" 就是谁什么时候用了本机什么 */
        logf_("访问 结束: %s 开 %s, %lld 秒, 收 %lld 字节 / 发 %lld 字节%s", name_of(s->dst), s->req,
              (long long)((now_ms() - s->born + 500) / 1000), (long long)s->nin, (long long)s->nout, s->drop ? ", 丢了一些 UDP 包" : "");
    if (s->win > WIN) win_extra -= s->win - WIN;
    if (s->fd >= 0) p_close(s->fd);
    buf_free(&s->lout);
    if (s->axis) axis_udp->free_session(s->axis);
    memset(s, 0, sizeof *s);
}

static void st_close(int si, const char *why)   /* 告诉对端并释放 */
{
    stream_t *s = &G.s[si];
    if (s->conn >= 0 && G.c[s->conn].state == C_UP) conn_send(s->conn, F_CLOSE, s->sid, why, strlen(why));
    s_free(si);
}

static int avoided(int c, const int *avoid, int na)
{
    for (int k = 0; k < na; k++) if (avoid[k] == c) return 1;
    return 0;
}

/* 选下一跳: 直连对方 > 对方位置记录里挂着的可达节点(且我和它连着) > (我不是可达节点时)任一可达节点 */
int route(const uint8_t dst[32], const int *avoid, int na)
{
    int k = conn_by_peer(dst);
    if (k >= 0 && !avoided(k, avoid, na)) return k;
    rec_t *r = rec_by_ed(dst);
    if (r && strcmp(r->relays, "-")) {                   /* 对方直连着的成员里, 本机也直连着的: 挑延迟最低的经它转(可不可达都行) */
        char tmp[160], *sv = NULL; snprintf(tmp, sizeof tmp, "%s", r->relays);
        int best = -1, bs = 0;
        for (char *t = m_tok(tmp, ",", &sv); t; t = m_tok(NULL, ",", &sv)) {
            member_t *m = member_by_name(t);
            if (!m || !memcmp(m->ed, G.id.ed, 32)) continue;
            int c = conn_by_peer(m->ed);
            if (c < 0 || avoided(c, avoid, na)) continue;
            int s = G.c[c].rtt ? G.c[c].rtt : 500;
            if (best < 0 || s < bs) { best = c; bs = s; }
        }
        if (best >= 0) return best;
    }
    if (!G.me_relay)
        for (int t = 0; t < G.nt; t++) {
            int c = conn_by_peer(G.t[t].ed);
            if (c >= 0 && !avoided(c, avoid, na)) return c;
        }
    return -1;
}

static void send_open(int conn, uint32_t sid, const uint8_t dst[32], const uint8_t src[32], int ttl)
{
    uint8_t o[65];
    memcpy(o, dst, 32); memcpy(o + 32, src, 32); o[64] = (uint8_t)ttl;
    conn_send(conn, F_OPEN, sid, o, sizeof o);
}

/* ---------- 发起端 ---------- */
static void init_fail(int si, const char *why)
{
    stream_t *s = &G.s[si];
    char m[200]; int n = snprintf(m, sizeof m, "ERR %s\n", why);
    if (s->fwd) fwd_note(s->fwd - 1, why);
    else if (s->fd >= 0 && p_send(s->fd, m, (size_t)n) < 0) { /* 客户端已走 */ }
    logf_("连接 %s %s 失败: %s", name_of(s->dst), s->req, why);
    s_free(si);
}

static void init_try(int si)
{
    stream_t *s = &G.s[si];
    member_t *m = member_by_ed(s->dst);
    if (!m) { init_fail(si, "名单里没有这个节点"); return; }
    if (s->ntried >= 8) { init_fail(si, "试过的路都不通"); return; }
    int r = route(s->dst, s->tried, s->ntried);
    if (r < 0) { init_fail(si, "找不到路(没有连得上的可达节点)"); return; }
    s->tried[s->ntried++] = r;
    s->conn = r; s->sid = conn_new_sid(r);
    s->up = 0;
    hs_init(&s->hs, 1, G.id.xsec, G.id.x, m->x);
    static uint8_t m1[PASSMAX + 256]; static char pl[PASSMAX + 160];
    const char *service = s->req;
    int explicit_axis = s->dg && !strncmp(service, AXIS_UDP_REQ, sizeof AXIS_UDP_REQ - 1);
    s->axis_auto = s->dg && !s->axis_skip && !strncmp(service, "udp:", 4) &&
                   member_by_ed(G.id.ed) && has_feat(G.id.ed, AXIS_UDP_AUTO_FEAT) &&
                   has_feat(m->ed, AXIS_UDP_AUTO_FEAT);
    if (s->axis) { axis_udp->free_session(s->axis); s->axis = NULL; }
    int pn = snprintf(pl, sizeof pl, "%s%s\n", s->axis_auto ? "axis2-" : "", service);
    if (explicit_axis || s->axis_auto) {
        if (!axis_udp) { init_fail(si, "本机版本未启用 AXIS UDP"); return; }
        s->axis = axis_udp->new_session((uint8_t *)pl + pn, s->axis_auto ? DGMAX : AXIS_UDP_PAYLOAD_MAX);
        if (s->axis) {
            pn += AXIS_UDP_PUBLIC_KEY;
            s->born = now_ms();
        } else if (s->axis_auto) {
            s->axis_auto = 0; s->axis_skip = 1;
            pn = snprintf(pl, sizeof pl, "%s\n", service);
        } else {
            init_fail(si, "AXIS 会话初始化失败"); return;
        }
        if (explicit_axis) service += sizeof AXIS_UDP_REQ - sizeof "udp:";
    }
    pn += pass_load(s->dst, service, pl + pn, PASSMAX);
    long n = hs_write1(&s->hs, (const uint8_t *)pl, (size_t)pn, m1);
    send_open(r, s->sid, s->dst, G.id.ed, 3);
    conn_send(r, F_DATA, s->sid, m1, (size_t)n);
}

/* A failed automatic attempt may retry the same authorized UDP service over Noise. */
static void axis_retry_udp(int si, int tell_peer)
{
    stream_t *s = &G.s[si];
    if (tell_peer) {
        const char *why = "切回兼容 UDP";
        conn_send(s->conn, F_CLOSE, s->sid, why, strlen(why));
        if (s->kind == S_FREE) return;
    }
    s->axis_skip = 1;
    s->ntried = 0;
    init_try(si);
}

int hop_open_local(int fd, const uint8_t dst[32], const char *req)
{
    int si = s_alloc(S_INIT);
    if (si < 0) return -1;
    G.s[si].fd = fd; snprintf(G.s[si].req, sizeof G.s[si].req, "%s", req); memcpy(G.s[si].dst, dst, 32);
    init_try(si);
    return 0;
}

int hop_open_fwd(int fd, const uint8_t dst[32], const char *req, int k)
{
    int si = s_alloc(S_INIT);
    if (si < 0) return -1;
    G.s[si].fd = fd; G.s[si].fwd = k + 1; snprintf(G.s[si].req, sizeof G.s[si].req, "%s", req); memcpy(G.s[si].dst, dst, 32);
    init_try(si);
    return 0;
}

/* UDP 转发的会话: 访客端没有本地 fd, 收发经 fwd.c 的监听 socket */
int hop_dg_open(const uint8_t dst[32], const char *req, int k, const char *peer)
{
    int si = s_alloc(S_INIT);
    if (si < 0) return -1;
    stream_t *s = &G.s[si];
    s->fwd = k + 1; s->dg = 1; s->idle = now_ms(); snprintf(s->peer, sizeof s->peer, "%s", peer);
    snprintf(s->req, sizeof s->req, "%s", req); memcpy(s->dst, dst, 32);
    init_try(si);
    return G.s[si].kind == S_FREE ? -1 : si;
}

int hop_dg_find(int k, const char *peer)
{
    for (int i = 0; i < MAXS; i++) if (G.s[i].kind == S_INIT && G.s[i].dg && G.s[i].fwd == k + 1 && !strcmp(G.s[i].peer, peer)) return i;
    return -1;
}

int hop_dg_count(int k)
{
    int n = 0;
    for (int i = 0; i < MAXS; i++) n += G.s[i].kind == S_INIT && G.s[i].dg && G.s[i].fwd == k + 1;
    return n;
}

#define DGQ (64 * 1024)         /* 链路发送缓冲(含 KCP 里排着没发的)超过这个, UDP 包直接丢(不在隧道里排队: 10Mbit/s 时最多多积 ~50ms) */
#define DGPEND (64 * 1024)      /* 握手完成前到的包先存着(2 字节长度 + 内容), 连上补发 */

static int axis_emit(void *ctx, const uint8_t *packet, size_t len)
{
    stream_t *s = ctx;
    /* Keep conn_send below its synchronous link-close threshold while AXIS holds keys. */
    if (s->conn < 0 || G.c[s->conn].out.len > DGQ) return -1;
    return conn_send(s->conn, F_DATA, s->sid, packet, len);
}

static void dg_lost(stream_t *s)                        /* 丢一个包: 访客端马上计到那条转发上(列表里看得到) */
{
    s->drop++;
    if (s->kind == S_INIT) fwd_drop(s->fwd - 1, 1);
}

void hop_dg_send(int si, const uint8_t *b, size_t n)
{
    stream_t *s = &G.s[si];
    static uint8_t ct[DGMAX + 16]; static long lim;
    if (!lim) { const char *e = getenv("CUSTHUB_TEST_DGMAX"); lim = e && atol(e) > 0 && atol(e) < DGMAX ? atol(e) : DGMAX; }
    s->idle = now_ms();
    if ((long)n > lim) { dg_lost(s); return; }
    if (s->axis && !s->axis_auto && n > AXIS_UDP_PAYLOAD_MAX) { dg_lost(s); return; }
    if (!s->up || (s->axis && !axis_udp->ready(s->axis))) {
        uint8_t l[2] = { (uint8_t)(n >> 8), (uint8_t)n };
        if (s->lout.len + n + 2 > DGPEND || buf_add(&s->lout, l, 2)) { dg_lost(s); return; }
        if (n && buf_add(&s->lout, b, n)) { s->lout.len -= 2; dg_lost(s); }
        return;
    }
    if (s->conn < 0 || s->credit < (long)n || (long)G.c[s->conn].out.len + udp_backlog(s->conn) > DGQ) { dg_lost(s); return; }
    if (s->axis) {
        if (axis_udp->send(s->axis, b, n, axis_emit, s)) { dg_lost(s); return; }
    } else {
        long c = cs_seal(&s->tx, b, n, ct);
        if (conn_send(s->conn, F_DATA, s->sid, ct, (size_t)c)) { dg_lost(s); return; }
    }
    if (G.c[s->conn].udp) udp_send_conn(s->conn);       /* UDP 链路: 马上交给 KCP(不等 20ms 节拍), 积压只看 KCP 真排着的 */
    s->credit -= (long)n; s->nout += (long)n;
}

static void dg_flush(int si)
{
    stream_t *s = &G.s[si];
    buf_t q = s->lout; memset(&s->lout, 0, sizeof s->lout);
    for (size_t o = 0; s->kind != S_FREE && o + 2 <= q.len; ) {
        size_t len = (size_t)q.p[o] << 8 | q.p[o + 1];
        if (len > q.len - o - 2) break;
        hop_dg_send(si, q.p + o + 2, len);
        o += len + 2;
    }
    buf_free(&q);
}

static void send_credit(stream_t *s);

static void dg_out(int si, const uint8_t *b, size_t n)   /* 对方来的一个数据报交给本地 */
{
    stream_t *s = &G.s[si];
    char h[48]; int p;
    s->idle = now_ms(); s->unacked += (long)n; s->nin += (long)n;
    if (s->fd < 0) fwd_udp_out(s->fwd - 1, s->peer, b, n);
    else if (hostport(s->peer, h, sizeof h, &p) || p_udp_sendto(s->fd, h, p, b, n)) dg_lost(s);
    if (s->unacked >= 32 * 1024) send_credit(s);
}

void hop_tick(void)
{
    static int64_t last; int64_t now = now_ms();
    if (now - last < 1000) return;
    last = now;
    const char *e = getenv("CUSTHUB_UDP_IDLE_MS");
    int64_t lim = e && atoi(e) > 0 ? atoi(e) : 60000;
    for (int si = 0; si < MAXS; si++) {
        stream_t *s = &G.s[si];
        if ((s->kind != S_INIT && s->kind != S_RESP) || !s->dg) continue;
        if (now - s->idle > lim) { st_close(si, "UDP 会话空闲超时"); continue; }
        if (s->kind == S_INIT && s->axis_auto && !axis_udp->ready(s->axis) && now - s->born > 4000) {
            logf_("%s 的 AXIS 会话未就绪，重试兼容 UDP", name_of(s->dst));
            axis_retry_udp(si, 1);
            continue;
        }
        if (!s->axis || !s->up) continue;
        if (!member_by_ed(G.id.ed) || !member_by_ed(s->dst)) {
            st_close(si, "成员名单已收回该连接的权限");
        } else if (s->kind == S_RESP && wall_ms() / 1000 - PASSSKEW >= s->axis_pass_until) {
            st_close(si, "通行证已过期");
        } else if (s->kind == S_RESP && fwd_udp_target(s->req + 4, s->peer, sizeof s->peer)) {
            st_close(si, "端口已收回");
        } else if (!axis_udp->ready(s->axis) && now - s->born > 15000) {
            if (s->kind == S_INIT) fwd_note(s->fwd - 1, "AXIS 握手超时");
            st_close(si, "AXIS 握手超时");
        } else {
            axis_udp->tick(s->axis, axis_emit, s);
        }
    }
}

/* ---------- 接收端 ---------- */
static void resp_first(int si, const uint8_t *pl, size_t n)
{
    stream_t *s = &G.s[si];
    static uint8_t txt[PASSMAX + 161]; uint8_t m2[128];
    long r = hs_read1(&s->hs, pl, n, txt, sizeof txt - 1);
    if (r < 0) { st_close(si, "端到端握手失败"); return; }
    txt[r] = 0;
    char *nl = strchr((char *)txt, '\n'), why[64];
    if (!nl) { st_close(si, "请求格式不对"); return; }
    *nl = 0;
    const char *service = (const char *)txt, *pass = nl + 1;
    size_t pass_len = (size_t)(r - (pass - (const char *)txt));
    uint8_t public_key[AXIS_UDP_PUBLIC_KEY];
    const uint8_t *reply = NULL;
    size_t reply_len = 0;
    int64_t *pass_until = NULL;
    s->axis_auto = !strncmp(service, AXIS_UDP_AUTO_REQ, sizeof AXIS_UDP_AUTO_REQ - 1);
    int axis_mode = s->axis_auto || !strncmp(service, AXIS_UDP_REQ, sizeof AXIS_UDP_REQ - 1);
    if (axis_mode) {
        if (!has_feat(G.id.ed, s->axis_auto ? AXIS_UDP_AUTO_FEAT : AXIS_UDP_FEAT)) {
            st_close(si, "对方未启用 AXIS UDP"); return;
        }
        if (pass_len < AXIS_UDP_PUBLIC_KEY || !member_by_x(s->hs.rs)) {
            st_close(si, "AXIS UDP 需要已在名单的节点和有效公钥"); return;
        }
        service += (s->axis_auto ? sizeof AXIS_UDP_AUTO_REQ : sizeof AXIS_UDP_REQ) - sizeof "udp:";
        pass += AXIS_UDP_PUBLIC_KEY;
        pass_len -= AXIS_UDP_PUBLIC_KEY;
        pass_until = &s->axis_pass_until;
    }
    s->fd = svc_open(s->hs.rs, service, pass, pass_len, s->dst, pass_until, why, sizeof why);
    snprintf(s->req, sizeof s->req, "%s", service);
    if (s->fd < 0) { st_close(si, why); return; }
    if (axis_mode) {
        s->axis = axis_udp->new_session(public_key, s->axis_auto ? DGMAX : AXIS_UDP_PAYLOAD_MAX);
        if (!s->axis || axis_udp->bind(s->axis, (const uint8_t *)nl + 1)) {
            st_close(si, "AXIS 公钥或会话无效"); return;
        }
        reply = public_key;
        reply_len = sizeof public_key;
    }
    long w = hs_write2(&s->hs, reply, reply_len, m2, &s->tx, &s->rx);
    if (conn_send(s->conn, F_DATA, s->sid, m2, (size_t)w)) {
        if (s->kind != S_FREE) st_close(si, "连接确认发送失败");
        return;
    }
    s->up = 1; s->born = s->idle = now_ms();
    if ((s->dg = !strncmp(s->req, "udp:", 4))) fwd_udp_target(s->req + 4, s->peer, sizeof s->peer);
    {
        conn_t *c = &G.c[s->conn]; char via[80];
        if (!memcmp(c->peer, s->dst, 32)) snprintf(via, sizeof via, "直连 %s%s", c->udp ? "UDP" : "TCP", c->fam == 6 ? " IPv6" : "");
        else snprintf(via, sizeof via, "经 %s 中转", name_of(c->peer));
        logf_("访问 开始: %s 凭通行证开本机 %s(%s%s)", name_of(s->dst), s->req, via, axis_mode ? ", AXIS" : "");
    }
}

/* ---------- 端点收帧 ---------- */
static void ep_finish_check(int si)
{
    stream_t *s = &G.s[si];
    if (s->lfin && s->rfin && !s->lout.len) st_close(si, "完成");
}

static void ep_frame(int si, int type, const uint8_t *pl, size_t n)
{
    stream_t *s = &G.s[si];
    static uint8_t pt[MAXMSG];
    switch (type) {
    case F_DATA:
        if (!s->up && s->kind == S_RESP) { resp_first(si, pl, n); return; }
        if (!s->up) {
            long reply_len = hs_read2(&s->hs, pl, n, pt, sizeof pt, &s->tx, &s->rx);
            if (reply_len < 0) {
                conn_send(s->conn, F_CLOSE, s->sid, "端到端握手失败", strlen("端到端握手失败"));
                init_fail(si, "对方身份不对"); return;
            }
            s->up = 1;
            if (s->axis) {
                if (reply_len != AXIS_UDP_PUBLIC_KEY || axis_udp->bind(s->axis, pt)) {
                    if (s->axis_auto) { axis_retry_udp(si, 1); return; }
                    fwd_note(s->fwd - 1, "对方未确认 AXIS UDP");
                    st_close(si, "对方未确认 AXIS UDP");
                    return;
                }
                s->born = now_ms();
                axis_udp->start(s->axis, axis_emit, s);
                return;
            }
            if (s->dg) {                                /* 握手前存着的包补发 */
                dg_flush(si);
                if (s->kind == S_FREE) return;          /* 补发时链路积压过多被断了 */
            }
            if (s->fwd) fwd_note(s->fwd - 1, NULL);
            else if (p_send(s->fd, "OK\n", 3) != 3) { st_close(si, "本地客户端已走"); return; }
            logf_("已连上 %s %s(经 %s%s)", name_of(s->dst), s->req, name_of(G.c[s->conn].peer), G.c[s->conn].fam == 6 ? ", IPv6" : "");
            return;
        }
        if (s->axis) {
            int was_ready = axis_udp->ready(s->axis);
            int bytes = axis_udp->receive(s->axis, pl, n, pt, axis_emit, s);
            if (!was_ready && axis_udp->ready(s->axis) && s->kind == S_INIT) {
                fwd_note(s->fwd - 1, NULL);
                logf_("已连上 %s %s(经 %s, AXIS)", name_of(s->dst), s->req, name_of(G.c[s->conn].peer));
                dg_flush(si);
            }
            if (bytes >= 0 && s->kind != S_FREE) dg_out(si, pt, (size_t)bytes);
            return;
        }
        {
            long r = cs_open(&s->rx, pl, n, pt);
            if (r < 0) { st_close(si, "解密失败"); return; }
            if (s->dg) { dg_out(si, pt, (size_t)r); return; }
            if (buf_add(&s->lout, pt, (size_t)r)) st_close(si, "内存不足");
        }
        return;
    case F_FIN:
        s->rfin = 1;
        if (!s->lout.len && s->fd >= 0) p_shut_wr(s->fd);
        ep_finish_check(si);
        return;
    case F_CREDIT:
        if (n == 4) s->credit += (long)((uint32_t)pl[0] << 24 | (uint32_t)pl[1] << 16 | (uint32_t)pl[2] << 8 | pl[3]);
        return;
    case F_CLOSE: {
        char why[128]; size_t k = n < sizeof why - 1 ? n : sizeof why - 1;
        memcpy(why, pl, k); why[k] = 0;
        if (s->kind == S_INIT && !s->up) {
            if (!strncmp(why, ROUTE_ERR, strlen(ROUTE_ERR))) { logf_("这条路不通(%s), 换一条", why); init_try(si); }
            else if (s->axis_auto) axis_retry_udp(si, 0);
            else init_fail(si, why);
            return;
        }
        if (s->axis) {
            if (s->kind == S_INIT) {
                if (!axis_udp->ready(s->axis) && !strncmp(why, ROUTE_ERR, strlen(ROUTE_ERR))) { init_try(si); return; }
                if (strcmp(why, "UDP 会话空闲超时")) fwd_note(s->fwd - 1, why);
            }
            s_free(si);
            return;
        }
        /* 对端已关: 不再往链路发任何东西; 已收到的先写给本地再收尾(同一批里 DATA、FIN、CLOSE 常常一起到) */
        s->conn = -1; s->lfin = s->rfin = 1;
        if (s->up && s->lout.len && s->fd >= 0) return;
        s_free(si);
        return;
    }
    }
}

void hop_frame(int i, int type, uint32_t sid, const uint8_t *pl, size_t n)
{
    if (type == F_OPEN) {
        if (n != 65 || s_find(i, sid) >= 0) return;
        const uint8_t *dst = pl, *src = pl + 32; int ttl = pl[64];
        if (!memcmp(dst, G.id.ed, 32)) {
            int si = s_alloc(S_RESP);
            if (si < 0) { conn_send(i, F_CLOSE, sid, "满了", 6); return; }
            G.s[si].conn = i; G.s[si].sid = sid;
            hs_init(&G.s[si].hs, 0, G.id.xsec, G.id.x, NULL);
            return;
        }
        char why[160];
        if (G.c[i].guest && !G.c[i].initiator) {          /* 访客只能开往通行证 to 里的机器, 来源必须是它自己 */
            char pw[80];
            if (memcmp(src, G.c[i].peer, 32) || pass_allows(&G.c[i].gp, G.c[i].peer, dst, NULL, wall_ms() / 1000, pw, sizeof pw)) {
                snprintf(why, sizeof why, "不转发: %s", memcmp(src, G.c[i].peer, 32) ? "来源不是访客自己" : pw);
                conn_send(i, F_CLOSE, sid, why, strlen(why));
                return;
            }
        }
        int avoid[1] = { i };
        int r = ttl == 0 ? -1 : route(dst, avoid, 1);   /* 每个节点都帮转(和两边都直连就行), 不只是可达的 */
        if (r < 0) {
            snprintf(why, sizeof why, ROUTE_ERR " %s 到不了 %s", G.name, name_of(dst));
            conn_send(i, F_CLOSE, sid, why, strlen(why));
            return;
        }
        int a = s_alloc(S_FWD), b = a >= 0 ? s_alloc(S_FWD) : -1;
        if (b < 0) { if (a >= 0) s_free(a); conn_send(i, F_CLOSE, sid, ROUTE_ERR " 满了", strlen(ROUTE_ERR " 满了")); return; }
        G.s[a].conn = i; G.s[a].sid = sid; G.s[a].pair = b;
        G.s[b].conn = r; G.s[b].sid = conn_new_sid(r); G.s[b].pair = a;
        send_open(r, G.s[b].sid, dst, src, ttl - 1);
        logf_("转发 %s → %s(%s → %s)", name_of(src), name_of(dst), name_of(G.c[i].peer), name_of(G.c[r].peer));
        return;
    }
    int si = s_find(i, sid);
    if (si < 0) return;
    stream_t *s = &G.s[si];
    if (s->kind != S_FWD) { ep_frame(si, type, pl, n); return; }
    stream_t *p = &G.s[s->pair];
    if (type == F_DATA && G.dump) {
        char path[300]; snprintf(path, sizeof path, "%s/dump", G.dir);
        FILE *f = fopen(path, "ab"); if (f) { fwrite(pl, 1, n, f); fclose(f); }
    }
    conn_send(p->conn, type, p->sid, pl, n);
    if (type == F_CLOSE) { int pi = s->pair; s_free(si); s_free(pi); }
}

void hop_conn_down(int i)
{
    for (int si = 0; si < MAXS; si++) {
        stream_t *s = &G.s[si];
        if (s->kind == S_FREE || s->conn != i) continue;
        if (s->kind == S_FWD) {
            int pi = s->pair;
            if (pi >= 0 && G.c[G.s[pi].conn].state == C_UP)
                conn_send(G.s[pi].conn, F_CLOSE, G.s[pi].sid, ROUTE_ERR " 转发链路断了", strlen(ROUTE_ERR " 转发链路断了"));
            s_free(si); if (pi >= 0) s_free(pi);
        } else if (s->kind == S_INIT && !s->up) init_try(si);
        else s_free(si);
    }
}

/* ---------- 本地连接收发 ---------- */
static int can_read(stream_t *s)
{
    return s->up && !s->lfin && s->credit > 0 && s->conn >= 0 && G.c[s->conn].out.len < OUTMAX;
}

void hop_poll_add(pfd_t *p, int *np, int *map)
{
    for (int si = 0; si < MAXS; si++) {
        stream_t *s = &G.s[si];
        if ((s->kind != S_INIT && s->kind != S_RESP) || s->fd < 0 || !s->up) continue;
        short ev = s->dg ? P_IN : (short)((s->lout.len ? P_OUT : 0) | (can_read(s) ? P_IN : 0));
        if (!ev) continue;
        p[*np].fd = s->fd; p[*np].ev = ev; map[(*np)++] = 2000 + si;
    }
}

/* 回额度 = 已经写给本地的字节; 本地这头已经收干净(消费得过来)就再多给一份, 窗口翻倍(到 WINMAX, 总量受 WINBUDGET 管):
 * 像 TCP 的接收窗口自动调整, 高延迟线路靠它跑满带宽; 旧版本收方不多给, 发方照常, 两边兼容 */
static void send_credit(stream_t *s)
{
    if (s->conn < 0) return;
    long g = s->unacked;
    if (!s->lout.len && s->win < WINMAX && win_extra < WINBUDGET) {
        long more = s->win < WINMAX - s->win ? s->win : WINMAX - s->win;
        if (more > WINBUDGET - win_extra) more = WINBUDGET - win_extra;
        s->win += more; win_extra += more; g += more;
    }
    uint8_t c[4] = { (uint8_t)(g >> 24), (uint8_t)(g >> 16), (uint8_t)(g >> 8), (uint8_t)g };
    conn_send(s->conn, F_CREDIT, s->sid, c, 4);
    s->unacked = 0;
}

void hop_io(int si, short rev)
{
    stream_t *s = &G.s[si];
    if (s->kind == S_FREE) return;
    if (s->dg) {                                        /* 服务端 UDP 会话: 一次最多收 64 个包, 只认目标发回来的 */
        static uint8_t b[65536]; char from[64];
        for (int k = 0; k < 64 && G.s[si].kind != S_FREE; k++) {
            long r = p_udp_recvfrom(s->fd, b, sizeof b, from, sizeof from);
            if (r == P_AGAIN) break;
            if (r < 0 || strcmp(from, s->peer)) continue;
            hop_dg_send(si, b, (size_t)r);
        }
        return;
    }
    if ((rev & P_OUT) && s->lout.len) {
        long w = p_send(s->fd, s->lout.p, s->lout.len);
        if (w == P_FAIL) { st_close(si, "本地写失败"); return; }
        if (w > 0) {
            buf_eat(&s->lout, (size_t)w); s->unacked += w; s->nin += w;
            if (s->unacked >= 32 * 1024 || !s->lout.len) send_credit(s);
            if (s->rfin && !s->lout.len) p_shut_wr(s->fd);
        }
    }
    if ((rev & (P_IN | P_HUP)) && can_read(s)) {
        static uint8_t b[CHUNK], ct[CHUNK + 16];
        size_t want = s->credit < CHUNK ? (size_t)s->credit : CHUNK;
        long r = p_recv(s->fd, b, want);
        if (r == 0) { s->lfin = 1; conn_send(s->conn, F_FIN, s->sid, NULL, 0); }
        else if (r == P_FAIL) { st_close(si, "本地读失败"); return; }
        else if (r == P_AGAIN) { }
        else {
            long n = cs_seal(&s->tx, b, (size_t)r, ct);
            conn_send(s->conn, F_DATA, s->sid, ct, (size_t)n);
            s->credit -= r; s->nout += r;
        }
    }
    if (G.s[si].kind != S_FREE) ep_finish_check(si);
}
