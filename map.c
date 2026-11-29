/* 映射公网(四项第 3 项): 全锥 NAT 后面(比如运营商 CGNAT)的节点, 自己保住一个 IPv4 映射当公网入口, 替代 NATMap
 *   条件: NAT 检测判为全锥(nat.c), 本机没有固定公网 IPv4(G.r4), 开着监听(有打洞端口 = 监听端口 + 10)
 *   保映射: 从打洞端口拨一条到可达节点的长连接(普通 Noise 链路, 3 秒一次心跳, NAT 就一直记着这个映射); 同一端口同时监听(端口复用)
 *   确认: 每分钟经这条链路问一次对方看到的本机地址(F_WHO) = 当前入口 "IP:端口"; 链路断了马上重拨, 本机网络变了马上全部重来
 *   验证: 入口新出现 / 变了 / 每 10 分钟, 请一台直连着的成员按整个地址拨回来(F_MPROBE, Noise 握手证明连到的是本机), 通了才公布
 *   公布: 位置记录里报这个地址当可达地址, 带 |m=1(映射, 会变), 变了马上重发(沿链路几秒传遍全网); 别的机器照常拨它直连
 *   撤回: 入口超过 150 秒没确认(链路断了没重建起来) / 验证不通 / 不再是全锥 → 马上不报, 免得别人拨一个已经失效的地址
 *   UDP 不另外做: UDP 打洞端点(|u=)本来就被热备链路一直用着、5 分钟复查一次, 全锥下别人直接发得进来 */
#include "mesh.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int lfd = -1, lport, hold = -1, probing, pconn = -1, fails;
static int64_t next_dial, next_who, next_verify, pdeadline, back = 5000;
static char why[160] = "";
static uint8_t bad[32], holded[32]; static int has_bad;              /* 上一条保映射链路没起来 / 断了的那台: 下次先换一台(固定端口 + 同一对端的旧连接记录可能卡在路由器上) */

static int enabled(void)
{
    if (G.nat != 2 || G.r4 || !G.punch_port || G.relay_off || !member_by_ed(G.id.ed) || getenv("CUSTHUB_MAP_OFF")) return 0;
    return 1;
}

static void withdraw(const char *w)
{
    if (G.r4m) { logf_("映射入口 %s 不再公布: %s", G.map_addr, w); G.r4m = 0; G.me_relay = G.r4 || G.r6; G.mypub_ms = 0; }
    snprintf(why, sizeof why, "%s", w);
}

void map_reset(void)
{
    withdraw("本机网络变了, 重新保映射");
    if (hold >= 0 && G.c[hold].state != C_FREE && G.c[hold].hold) conn_close(hold, "网络变了, 重新保映射");
    hold = -1; probing = 0; next_dial = next_who = next_verify = 0; back = 5000;
    G.map_addr[0] = 0; G.map_seen_ms = 0;
}

static void teardown(const char *w)
{
    withdraw(w);
    if (hold >= 0 && G.c[hold].state != C_FREE && G.c[hold].hold) conn_close(hold, "不保映射了");
    hold = -1;
    if (lfd >= 0) { p_close(lfd); lfd = -1; }
    G.map_addr[0] = 0; G.map_seen_ms = 0; probing = 0;
}

/* 保映射的对端: 可达节点里, 有固定公网 IPv4、直连着的(说明拨得通)、延迟低的 */
static int pick(char *addr, size_t cap, uint8_t ed[32])
{
    int best = -1, br = 0, nbad = 0;
    for (int pass = 0; pass < 2 && best < 0; pass++)
    for (int i = 0; i < G.nr; i++) {
        rec_t *r = &G.r[i]; char h[64]; int p;
        if (pass == 0 && has_bad && !memcmp(r->ed, bad, 32)) { nbad++; continue; }
        if (!r->relay || r->mapped || addr_fam(r->addr) != 4 || !member_by_ed(r->ed) || !memcmp(r->ed, G.id.ed, 32) || hostport(r->addr, h, sizeof h, &p) || ip_priv(h)) continue;
        int c = conn_by_peer_fam(r->ed, 4), rt = c >= 0 && G.c[c].rtt ? G.c[c].rtt : 900;
        if (best < 0 || rt < br) { best = i; br = rt; }
    }
    (void)nbad;
    if (best < 0) return -1;
    snprintf(addr, cap, "%s", G.r[best].addr); memcpy(ed, G.r[best].ed, 32);
    return 0;
}

static void verify(int64_t now)
{
    int best = -1;                                       /* 请谁拨: 直连着、报了 mprobe、不在同一局域网(对方看本机不是私网地址)的, 可达节点优先 */
    for (int i = 0; i < MAXC; i++) {
        conn_t *c = &G.c[i]; char h[64]; int p;
        if (c->state != C_UP || c->closing || c->guest || c->hold || !c->pm || !has_feat(c->peer, "mprobe") || hostport(c->addr, h, sizeof h, &p) || (addr_fam(c->addr) == 4 && ip_priv(h))) continue;
        if (best < 0 || (c->peer_relay && !G.c[best].peer_relay)) best = i;
    }
    if (best < 0) { next_verify = now + 30000; if (!G.r4m) snprintf(why, sizeof why, "入口 %s 等人帮忙验证(没有直连着、能回连测试的机器)", G.map_addr); return; }
    conn_send(best, F_MPROBE, 0, G.map_addr, strlen(G.map_addr));
    probing = 1; pconn = best; pdeadline = now + 15000;
}

void map_tick(void)
{
    int64_t now = now_ms();
    if (!enabled()) { if (lfd >= 0 || hold >= 0 || G.r4m) teardown(G.nat == 2 ? "本机有固定公网 IPv4 / 不监听了" : "NAT 不是全锥了"); return; }
    if (lfd >= 0 && lport != G.punch_port) { p_close(lfd); lfd = -1; }
    if (lfd < 0) {
        static int opened;
        if (opened != G.punch_port) { p_open_port(G.punch_port, "tcp", "custhub_map"); opened = G.punch_port; }   /* 本机防火墙放行入口端口 */
        lfd = p_listen_reuse(G.punch_port); lport = G.punch_port;
        if (lfd < 0) { snprintf(why, sizeof why, "打洞端口 %d 开不了监听", G.punch_port); return; }
    }
    pfd_t q = { lfd, P_IN, 0 };                         /* 入口进来的连接: 和监听端口进来的一样处理 */
    for (int k = 0; k < 8 && p_poll(&q, 1, 0) > 0 && (q.rev & P_IN); k++) link_accept(lfd);
    /* 保映射的链路 */
    if (hold >= 0 && (G.c[hold].state == C_FREE || !G.c[hold].hold || memcmp(G.c[hold].peer, holded, 32))) { memcpy(bad, holded, 32); has_bad = 1; hold = -1; next_dial = now + back; back = back < 60000 ? back * 2 : 60000; }
    if (hold < 0 && now >= next_dial) {
        char a[64], h[64], w[96]; int p; uint8_t ed[32];
        if (pick(a, sizeof a, ed) || hostport(a, h, sizeof h, &p)) { next_dial = now + 10000; snprintf(why, sizeof why, "没有能保映射的可达节点(要有固定公网 IPv4 的)"); }
        else {
            int fd = p_dial_from(h, p, G.punch_port, w, sizeof w);
            if (fd < 0) { next_dial = now + back; snprintf(why, sizeof why, "从打洞端口拨 %s 失败: %s", a, w); }
            else { hold = link_hold(fd, ed, a); memcpy(holded, ed, 32); next_who = 0; }
        }
    }
    if (hold >= 0 && G.c[hold].state == C_UP && now >= next_who) { conn_send(hold, F_WHO, 0, NULL, 0); next_who = now + 60000; back = 5000; has_bad = 0; }
    /* 入口过期: 超过 150 秒没确认就不报 */
    if (G.map_addr[0] && G.map_seen_ms && wall_ms() - G.map_seen_ms > 150000) withdraw("入口超过 150 秒没确认(保映射的链路断了)");
    if (probing && now > pdeadline) { probing = 0; fails++; withdraw("回连测试没回音"); next_verify = now + 60000; }
    if (!probing && G.map_addr[0] && wall_ms() - G.map_seen_ms <= 150000 && now >= next_verify) verify(now);
}

void map_who_ans(int from, const char *addr)
{
    char h[64]; int p;
    if (from != hold || hostport(addr, h, sizeof h, &p) || addr_fam(addr) != 4 || ip_priv(h)) return;
    G.map_seen_ms = wall_ms();
    if (!strcmp(addr, G.map_addr)) return;
    if (G.map_addr[0]) logf_("映射入口变了: %s → %s, 马上验证、重新公布", G.map_addr, addr);
    else logf_("映射入口: %s(保映射的链路经 %s), 验证中", addr, name_of(G.c[from].peer));
    withdraw("入口变了, 验证中");
    snprintf(G.map_addr, sizeof G.map_addr, "%s", addr);
    probing = 0; next_verify = 0;                        /* 马上验证 */
}

/* 替别人测: 按它给的整个地址拨回去(只接受公网 IPv4 地址, 防止被拿来扫内网) */
void map_probe_in(int from, const uint8_t *pl, size_t n)
{
    char a[80], h[64]; int p;
    if (n == 0 || n >= sizeof a) return;
    memcpy(a, pl, n); a[n] = 0;
    if (hostport(a, h, sizeof h, &p) || addr_fam(a) != 4 || ip_priv(h) || !G.c[from].pm) { conn_send(from, F_MPROBEA, 0, "no 地址不对", strlen("no 地址不对")); return; }
    int k = 0; for (int i = 0; i < MAXC; i++) if (G.c[i].state != C_FREE && G.c[i].probe_for) k++;
    if (k >= 8) { conn_send(from, F_MPROBEA, 0, "no 测试方太忙", strlen("no 测试方太忙")); return; }
    probe_dial(a, G.c[from].hs.rs, from, F_MPROBEA);
}

void map_probe_ans(int from, const uint8_t *pl, size_t n)
{
    if (!probing || from != pconn || n >= 150) return;
    char t[160]; memcpy(t, pl, n); t[n] = 0;
    probing = 0;
    int64_t now = now_ms();
    if (!strncmp(t, "ok ", 3) && !strcmp(t + 3, G.map_addr)) {
        fails = 0; G.map_ok_ms = wall_ms(); next_verify = now + 600000;
        if (!G.r4m) { logf_("映射入口 %s 从外面连得进来(%s 回连验证过), 公布为 IPv4 可达地址", G.map_addr, name_of(G.c[from].peer)); G.r4m = 1; G.me_relay = 1; G.mypub_ms = 0; }
        why[0] = 0;
        return;
    }
    fails++;
    char w[200]; snprintf(w, sizeof w, "回连测试不通: %s", t[0] == 'n' && t[1] == 'o' && t[2] == ' ' ? t + 3 : t);
    withdraw(w);
    next_verify = now + (fails < 3 ? 60000 : 600000);
}

void map_text(buf_t *o)
{
    char t[500];
    if (!enabled() && !G.r4m) return;
    int64_t w = wall_ms();
    if (G.r4m) snprintf(t, sizeof t, "映射入口: %s 在公布(IPv4 映射公网, 会变, 变了自动跟; %lld 秒前确认, %lld 分钟前回连验证过)\n",
                         G.map_addr, (long long)((w - G.map_seen_ms) / 1000), (long long)((w - G.map_ok_ms) / 60000));
    else if (G.map_addr[0]) snprintf(t, sizeof t, "映射入口: %s 没公布: %s\n", G.map_addr, why[0] ? why : "验证中");
    else snprintf(t, sizeof t, "映射入口: 还没有(%s)\n", why[0] ? why : "正在保映射");
    buf_add(o, t, strlen(t));
}

void map_json(buf_t *o)
{
    char t[600];
    int64_t w = wall_ms();
    int n = snprintf(t, sizeof t, ",\"map\":{\"published\":%s,\"addr\":\"%s\",\"confirmed_s_ago\":%lld,\"verified_s_ago\":%lld,\"why\":",
                     G.r4m ? "true" : "false", G.map_addr, (long long)(G.map_seen_ms ? (w - G.map_seen_ms) / 1000 : -1), (long long)(G.map_ok_ms ? (w - G.map_ok_ms) / 1000 : -1));
    buf_add(o, t, (size_t)n); json_str(o, G.r4m ? "" : why); buf_add(o, "}", 1);
}
