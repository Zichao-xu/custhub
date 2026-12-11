/* 服务层(design-v3 §0 第 4、11 条): 接收端把"谁、要开什么、带的通行证"交到这里
 *   先问通行证模块(默认拒绝: 没有通行证一律不开, 名单成员也一样), 再接到本机服务
 *   服务平级注册, 互不认识: 本机端口(请求 "port:<n>", 还要在 conf 的 allow 里)、shell(请求 "sh", sh.c); 以后 cp 也加在这里 */
#include "mesh.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int svc_port(int p, char *why, size_t wcap)
{
    int ok = 0;
    for (int k = 0; k < G.nallow; k++) if (G.allow[k] == p) ok = 1;
    if (!ok) { snprintf(why, wcap, "端口不开放"); return -1; }
    char w[64];
    int fd = p_dial("127.0.0.1", p, 0, w, sizeof w);
    if (fd < 0) { snprintf(why, wcap, "本机这个端口没有服务"); return -1; }
    p_nb(fd);
    return fd;
}

int svc_open(const uint8_t rs[32], const char *req, const char *pass, size_t plen, uint8_t who[32],
             int64_t *pass_until, char *why, size_t wcap)
{
    static pass_t P;
    char id[9]; uint8_t x[32];
    memset(who, 0, 32);
    if (!strncmp(req, "pkg:", 4)) {                    /* 取包: 包本来就是公开的, 免通行证, 只对名单成员开(design-v3 §0 第 15 条) */
        member_t *m = member_by_x(rs);
        if (!m) { snprintf(why, wcap, "不是成员"); goto deny; }
        memcpy(who, m->ed, 32);
        int fd = pkg_accept(req, why, wcap);
        if (fd >= 0) return fd;
        goto deny;
    }
    if (!plen) { snprintf(why, wcap, "没有通行证"); goto deny; }
    if (pass_parse(pass, plen, G.master, &P, why, wcap)) goto deny;
    ed_to_x(P.key, x);
    if (memcmp(x, rs, 32)) { snprintf(why, wcap, "通行证不是发给这台机器的"); goto deny; }
    memcpy(who, P.key, 32);
    int g = pass_grant(&P, P.key, G.id.ed, req, wall_ms() / 1000, why, wcap);   /* 放行到什么程度: 完整 / 限定命令 / 限定目录 / 只能投 */
    if (g < 0) goto deny;
    if (pass_until) *pass_until = P.until;
    if (!strcmp(req, "sh")) { int fd = sh_accept(g == PG_CMD ? P.cmd : NULL, why, wcap); if (fd >= 0) return fd; goto deny; }
    if (!strncmp(req, "bench:", 6)) { int fd = bench_accept(req, why, wcap); if (fd >= 0) return fd; goto deny; }
    if (!strcmp(req, "file")) { int fd = file_accept(g == PG_DIR || g == PG_DROP ? P.dir : NULL, g == PG_DROP, why, wcap); if (fd >= 0) return fd; goto deny; }
    if (!strncmp(req, "info:", 5)) { int fd = info_accept(req, why, wcap); if (fd >= 0) return fd; goto deny; }
    if (!strncmp(req, "lanid:", 6)) { int fd = info_accept(req, why, wcap); if (fd >= 0) return fd; goto deny; }   /* 局域网设备的号: 凭这个设备的 port 通行证问 */
    if (!strncmp(req, "udp:", 4)) {                    /* UDP 转发(fwd.c): 临时 UDP socket, 只收目标回来的包(hop.c 按 dg 收发) */
        char t[48]; int fd;
        if (fwd_udp_target(req + 4, t, sizeof t)) { snprintf(why, wcap, "端口不开放"); goto deny; }
        if ((fd = p_udp_bind_on(!strncmp(t, "127.", 4) ? "127.0.0.1" : NULL, 0)) >= 0) return fd;
        snprintf(why, wcap, "开不了 UDP socket"); goto deny;
    }
    if (!strncmp(req, "port:", 5) && strchr(req + 5, ':')) {   /* port:局域网IP:端口: 替访客连本机局域网里的设备(fwd.c) */
        int fd = fwd_lan_open(req + 5, why, wcap);
        if (fd >= 0) return fd;
        goto deny;
    }
    if (!strncmp(req, "port:", 5)) {
        char *e; long p = strtol(req + 5, &e, 10);
        if (e != req + 5 && !*e && p > 0 && p <= 65535) {
            int fd = svc_port((int)p, why, wcap);
            if (fd >= 0) return fd;
            goto deny;
        }
    }
    snprintf(why, wcap, "不认识的服务");
deny:
    {   /* 记谁: 通行证里的公钥; 没有 / 验不过的通行证就用握手里的对方公钥查名单(名单外的记短 ID) */
        member_t *m = member_by_ed(who);
        if (!m) m = member_by_x(rs);
        if (!m) { uint8_t z[32] = { 0 }; short_id(memcmp(who, z, 32) ? who : rs, id); }
        logf_("访问 拒绝: %s 开 %s: %s", m ? m->name : id, req, why);
    }
    return -1;
}

static void pass_slot(int k, char *p, size_t cap)
{
    if (k) snprintf(p, cap, "%s/pass.%d", G.dir, k); else snprintf(p, cap, "%s/pass", G.dir);
}

/* 解锁 = 能用: 主钥匙在 ssh-agent 里, 却没有对这次连接有效的通行证(过期 / 不含这台 / 不含这项服务)
 *   → 当场给本机签一张(进全部机器、全部服务、PASSAUTO_H 小时, 0 = 永久)存起来再用; 过期了下次连接再签
 *   主钥匙不在(上锁 / 没 agent)就什么都不做; 不缓存"不在", 刚解锁马上重试就能用(问一次本机 agent 只要几毫秒) */
static int pass_auto(char *buf, size_t cap)
{
    static char t[PASSMAX];
    char why[160], slot[1300];
    if (!member_by_ed(G.id.ed)) return 0;
    size_t n = pass_sign(G.id.ed, "all", "sh file info port:*", NULL, NULL, PASSAUTO_H, t, sizeof t, NULL, why, sizeof why);
    if (!n || n > cap) return 0;
    if (pass_store(t, n, slot, sizeof slot)) logf_("自动签的通行证存不了: %s", slot);
    else if (PASSAUTO_H > 0) logf_("主钥匙解锁着, 没有合适的通行证: 自动给本机签了一张(进全部机器、全部服务、%d 小时)", PASSAUTO_H);
    else logf_("主钥匙解锁着, 没有合适的通行证: 自动给本机签了一张(进全部机器、全部服务、永久)");
    memcpy(buf, t, n);
    return (int)n;
}

int pass_load(const uint8_t *dst, const char *svc, char *buf, size_t cap)
{
    static char t[PASSMAX + 1]; static pass_t P;
    char p[1300], why[120]; int fk = -1;
    int64_t now = wall_ms() / 1000;
    for (int k = 0; k < PASSSLOTS; k++) {
        pass_slot(k, p, sizeof p);
        long n = m_read(p, t, sizeof t);
        if (n <= 0 || (size_t)n > cap) continue;
        if (pass_parse(t, (size_t)n, G.master, &P, why, sizeof why)) { if (fk < 0) fk = k; continue; }   /* 验不过的也可能是唯一一张: 交给对方说原因 */
        if (!svc ? !pass_allows(&P, G.id.ed, dst, NULL, now, why, sizeof why) : pass_grant(&P, G.id.ed, dst, svc, now, why, sizeof why) >= 0) { memcpy(buf, t, (size_t)n); return (int)n; }
        if (fk < 0) fk = k;
    }
    if (dst) { int an = pass_auto(buf, cap); if (an) return an; }
    if (fk < 0) return 0;                      /* 没有合适的: 给第一张(对方会说拒绝原因; 取包不要通行证) */
    pass_slot(fk, p, sizeof p);
    long n = m_read(p, buf, cap);
    return n > 0 ? (int)n : 0;
}

static int same_scope(const pass_t *a, const pass_t *b)
{
    if (memcmp(a->key, b->key, 32) || a->to_all != b->to_all || a->nto != b->nto || strcmp(a->svc, b->svc) || strcmp(a->cmd, b->cmd) || strcmp(a->dir, b->dir)) return 0;
    for (int i = 0; i < a->nto; i++) if (memcmp(a->to[i], b->to[i], 32)) return 0;
    return 1;
}

int pass_store(const char *text, size_t len, char *slot, size_t scap)
{
    static pass_t N, P; static char t[PASSMAX + 1];
    char p[1300], why[120];
    if (pass_parse(text, len, G.master, &N, why, sizeof why)) { snprintf(slot, scap, "%s", why); return -1; }
    if (memcmp(N.key, G.id.ed, 32)) { snprintf(slot, scap, "不是发给本机的(通行证里的公钥不是本机节点的)"); return -1; }
    int64_t now = wall_ms() / 1000;
    int pick = -1, empty = -1, dead = -1, soon = -1; int64_t su = 0;
    for (int k = 0; k < PASSSLOTS; k++) {
        pass_slot(k, p, sizeof p);
        long n = m_read(p, t, sizeof t);
        if (n <= 0 || pass_parse(t, (size_t)n, G.master, &P, why, sizeof why)) { if (empty < 0) empty = k; continue; }
        if (same_scope(&N, &P)) { pick = k; break; }
        if (P.until <= now) { if (dead < 0) dead = k; continue; }
        if (soon < 0 || P.until < su) { soon = k; su = P.until; }
    }
    if (pick < 0) pick = empty >= 0 ? empty : dead >= 0 ? dead : soon;
    pass_slot(pick, p, sizeof p);
    if (m_write(p, text, len)) { snprintf(slot, scap, "写不了 %s", p); return -1; }
    snprintf(slot, scap, "%s", p);
    return 0;
}
