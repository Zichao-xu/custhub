/* custhub 网络层 POC(design-v3 §2~§3): 不依赖 SSH 的去中心化网络
 * 身份 = 节点 ed25519 公钥; 链路 = TCP + Noise IK; 可达节点转发 + 端到端 Noise; 名单(主钥匙签) / 位置记录(节点自签)分开
 * 单线程 poll 事件循环; 输入一律定长, 超长即拒
 * 核心不碰操作系统: 系统相关的一律经 plat.h(平台模块编译时选, design-v3 §0) */
#ifndef MESH_H
#define MESH_H
#include <stddef.h>
#include <stdint.h>

#include "plat.h"

#define MESH_VER  "0.0.1"            /* 网络层协议版本(握手里报); 程序版本是 CH_VERSION, 平台名 CH_PLAT, 都由构建时 -D 给 */
#define MAXC      128            /* 链路 */
#define MAXS      256            /* 流(转发两端各占一个) */
#define MAXT      64             /* 本机要连的对端: 可达节点 + 报了局域网端点的成员 */
#define MAXQ      16             /* 控制口上还没说要干什么的连接 */
#define MAXM      128            /* 名单成员 */
#define MAXR      128            /* 位置记录 */
#define MAXTEXT   (32 * 1024)    /* 名单文件 */
#define MAXMSG    65535          /* 一条 Noise 消息 */
#define RECBODY   640            /* 位置记录正文最长: 整条 = "rec "(4) + 公钥(44) + 序号(最多 20) + 签名(88) + 空格 + 正文 ≤ 799(rec_t.line 800, 各版本一样) */
#define CHUNK     16000          /* 一个 DATA 帧最多带的明文 */
/* 本机支持的功能(记录里报给别人, |f=): 用到某个功能前先看对方有没有, 不按版本号猜(升级途中新旧混跑也不误判)
 * who: F_WHO 查映射  uprobe: UDP 入站验证  natf: 替别人测 NAT 过滤(F_UPROBE 带 alt = 另开端口发)  lanport: 服务 port:<局域网IP:端口>(替访客连本机局域网里的设备)  mprobe: 替别人回连测映射入口(F_MPROBE)  fresume: 传文件同一次调用里断了重连续传(重发 PUT 时先关旧的接收; 带 again 时目标已经一样就直接 DONE)  udpfwd: UDP 转发(服务 udp:<端口> / udp:<局域网IP:端口>)  bench: 测速服务  file: 传文件服务  info: 远程只读查看  events: 事件 */
#define AXIS_UDP_REQ "axis-udp:"
#define AXIS_UDP_FEAT "axisudp1"
#define AXIS_UDP_AUTO_REQ "axis2-udp:"
#define AXIS_UDP_AUTO_FEAT "axisudp2"
#define FEATURES  "who,uprobe,bench,file,info,events,natf,lanport,mprobe,fresume,udpfwd,lanid"
#define WIN       (256 * 1024)   /* 每条流每个方向起步的在途额度(明文字节) */
#define WINMAX    (8 * 1024 * 1024)   /* 收方把窗口长到的上限(高延迟线路: 延迟 x 带宽) */
#define WINBUDGET (64L * 1024 * 1024) /* 所有流多给的窗口加起来的上限(防内存撑爆) */
#define OUTMAX    (1024 * 1024)  /* 链路发送缓冲超过这个就先不读本地数据 */
#define OUTDROP   (32 * 1024 * 1024)

/* ---------- util.c ---------- */
typedef struct { uint8_t *p; size_t len, cap; } buf_t;
int    buf_add(buf_t *b, const void *d, size_t n);
void   buf_eat(buf_t *b, size_t n);
void   buf_free(buf_t *b);
void   logf_(const char *fmt, ...);
long   b64_decode(const char *in, size_t inlen, uint8_t *out, size_t cap);
void   b64_encode(const uint8_t *in, size_t n, char *out);   /* out 至少 4*ceil(n/3)+1 */
long   m_read(const char *path, char *buf, size_t cap);
int    m_write(const char *path, const char *data, size_t len);
int    ssh_pub(const char *line, uint8_t pub[32]);           /* "ssh-ed25519 AAAA..." → 32 字节 */
int    hostport(const char *s, char *host, size_t hcap, int *port);
void   short_id(const uint8_t pub[32], char out[9]);

/* ---------- noise.c: Noise_IK_25519_ChaChaPoly_BLAKE2b ---------- */
typedef struct { uint8_t k[32]; uint64_t n; } cs_t;
typedef struct {
    uint8_t ck[64], h[64], k[32]; int hask; uint64_t n;
    uint8_t s_sec[32], s_pub[32], e_sec[32], e_pub[32], rs[32], re[32];
    int initiator;
} hs_t;
void hs_init(hs_t *h, int initiator, const uint8_t s_sec[32], const uint8_t s_pub[32], const uint8_t rs[32]);
long hs_write1(hs_t *h, const uint8_t *pl, size_t pn, uint8_t *out);          /* 发起方 → 长度 */
long hs_read1(hs_t *h, const uint8_t *in, size_t n, uint8_t *pl, size_t pcap); /* 应答方; 读完 h->rs 是对方静态公钥 */
long hs_write2(hs_t *h, const uint8_t *pl, size_t pn, uint8_t *out, cs_t *tx, cs_t *rx);
long hs_read2(hs_t *h, const uint8_t *in, size_t n, uint8_t *pl, size_t pcap, cs_t *tx, cs_t *rx);
long cs_seal(cs_t *c, const uint8_t *p, size_t n, uint8_t *out);              /* out = n+16 */
long cs_open(cs_t *c, const uint8_t *in, size_t n, uint8_t *out);             /* -1 验不过 */

/* ---------- 身份 ---------- */
typedef struct { uint8_t seed[32], edsk[64], ed[32], xsec[32], x[32]; } ident_t;
int  ident_load(const char *path, ident_t *id);
int  ident_new(const char *path, ident_t *id);
void ed_to_x(const uint8_t ed[32], uint8_t x[32]);

/* ---------- 名单 / 位置记录 (disc.c) ---------- */
typedef struct { char name[32]; uint8_t ed[32], x[32]; int relay; char addr[64], host[64]; } member_t;   /* host: 批准时记下的机器名(名单行末 host=…, 只作备注) */
typedef struct { long ver; int n; member_t m[MAXM]; char text[MAXTEXT]; size_t tlen; } trust_t;
typedef struct { uint8_t ed[32]; char addr[64], addr6[80]; } hint_t;   /* addr6: IPv6 可达地址(没有 "") */   /* 地址簿: 见过的可达地址(本机也在内), 存 <目录>/peers, 重启后拿它找人 */
typedef struct {
    uint8_t ed[32]; uint64_t seq; int64_t rx_ms;
    int relay; char addr[64], relays[160], status[320], ver[16], info[200];
    char addr6[80];               /* "" = 没报 IPv6; "-" = 有 IPv6 出口但连不进来; "[…]:端口" = IPv6 可达 */
    char feats[160];              /* 自报支持的功能(逗号分开; 老版本没有 = 空) */
    char upunch[64];              /* 自报的 UDP 打洞端点(UDP 端口在公网上的映射) */
    char punch[64];               /* 自报的打洞端点(本机打洞端口在公网上的映射, 不同目的地映射不变时才报) */
    int nat;                      /* 自报的 NAT 类型(nat.c; 0 = 没报) */
    int mapped;                   /* 自报的 IPv4 地址是映射入口(全锥 NAT 上保住的, 会变), 不是固定公网 */
    char hp[4];                   /* 自报的回环自测通过的地址族("4" / "6" / "46", 空 = 没测通或老版本): 用对外地址给自己下过接入脚本, 局域网内外都连得到 */
    char eps[200];                /* 自报的局域网端点 "10.0.0.5:8444,192.168.1.2:8444"(多端点: 别人都试一遍, 同一局域网的自然直连) */   /* info: 平台|机器名|系统|机型(空格换成 _), 跟在版本后面用 | 隔开 */
    char line[800];
} rec_t;

/* ---------- 通行证(pass.c, design-v3 §0 第 11 条) ---------- */
#define PASSMAX   4096           /* 通行证原文 */
#define PASSTO    32             /* to 最多几台 */
#define PASSLINE  512            /* cmd / dir 行最长 */
#define PASSNEVER INT64_MAX      /* until never: 永久有效 */
#define PASSSKEW  300            /* 时钟容差前后 5 分钟 */
typedef struct { uint8_t key[32]; int to_all, nto; uint8_t to[PASSTO][32]; char svc[160]; int64_t from, until;
                 char cmd[PASSLINE], dir[PASSLINE]; } pass_t;   /* cmd: svc 有 cmd 时 shell 只能跑这一条; dir: 文件服务(file / drop)只能在这个目录里 */
enum { PG_FULL = 0, PG_CMD, PG_DIR, PG_DROP };           /* pass_grant: 放行到什么程度(<0 = 不放行) */

/* ---------- 链路 / 流 ---------- */
enum { C_FREE, C_CONNECTING, C_HS, C_UP };
typedef struct {
    int state, fd, initiator, target, peer_relay;
    int rtt; int64_t ping_at;     /* 来回延迟(毫秒, 心跳测的, 平滑过, 0 = 还不知道) / 上次发心跳 */
    int rs[6], rn;                /* 最近 6 次(约 30 秒)的延迟: 选路看最低的, 偶尔一次慢不换路 */
    int udp;                      /* UDP 链路: KCP 会话下标 + 1(0 = TCP); fd 为 -1 */
    int punch;                    /* 打洞拨的(TCP 同时打开): 双方都在拨, 公钥小的一方当 Noise 发起方 */
    int fam;                      /* 4 / 6: 这条链路走的是 IPv4 还是 IPv6(同一对端两种各留一条, 热备; 收发优先 v6) */
    int closing;                  /* 1 = 发完就断, 不收任何帧; 3 = 名单外节点的报到链路: 发了名单, 再等一会儿它的回连测试请求 */
    int probe_for;                /* 回连测试的拨号(本机替别人测): 请求方链路下标 + 1; 0 = 不是 */
    int probe_in;                 /* 对方拨过来只为测本机端口: 握手完就断 */
    int probe_ans;                /* 替别人测完回哪种帧: F_PROBEA / F_MPROBEA */
    int hold;                     /* 保映射的链路(map.c): 从打洞端口拨到可达节点的长连接, 不参与去重 */
    int proxy;                    /* 经 HTTP 代理拨的(conf proxy): 1 = 在连代理, 2 = 等代理回 CONNECT, 3 = 通了; 这条看不出本机真实出口, 不拿来查映射 */
    member_t *pm;                 /* 对方在名单里的那一行(握手后); 访客链路上可达节点这边是 NULL */
    int guest;                    /* 访客链路(design-v3 §0 第 11 条: 通行证即入场券): 可达节点这边 = 对方是名单外的持证人; 发起方这边 = 本机以访客身份挂上 */
    pass_t gp;                    /* 可达节点这边: 访客出示的通行证(只转发到它 to 里的机器, 到期断开) */
    uint8_t peer[32];             /* 对方 ed25519 公钥 */
    char addr[64];
    hs_t hs; cs_t tx, rx;
    buf_t in, out;
    int64_t born, last_rx, last_tx;
    int64_t rxb, txb;             /* 这条链路收 / 发的字节(诊断用) */
    uint32_t next_sid;
} conn_t;

enum { F_PING = 1, F_PONG, F_REC, F_TRUST, F_OPEN, F_DATA, F_FIN, F_CLOSE, F_CREDIT, F_PENDQ, F_PENDA, F_PROBE, F_PROBEA, F_WHO, F_WHOA, F_UPROBE, F_MPROBE, F_MPROBEA };   /* F_MPROBE: 请对方拨本机的映射入口(整个地址), 回 F_MPROBEA "ok 地址" / "no 原因"(map.c) */   /* F_UPROBE: 请对方往本机 UDP 入站地址发个包(验证 UDP 入站) */   /* F_WHO: 你看我是什么地址(查映射, 任何直连的成员都能答) */
enum { S_FREE, S_FWD, S_INIT, S_RESP };
typedef struct {
    int kind, conn, pair, fd, up, lfin, rfin;
    char req[128];                /* 要开的服务: "port:<n>" / "sh" / "pkg:<附件名>:<位置>" */
    uint32_t sid;
    uint8_t dst[32];
    hs_t hs; cs_t tx, rx;
    struct axis_udp_session *axis;
    int64_t axis_pass_until;
    int axis_auto, axis_skip;
    buf_t lout;                   /* 待写给本地连接 */
    long credit, unacked;         /* 还能发多少 / 已写给本地还没回额度的 */
    long win;                     /* 本机给对方的窗口(收方): 从 WIN 起, 本地消费得过来就翻倍, 最大 WINMAX */
    int tried[8], ntried;
    int fwd;                      /* 服务转发(fwd.c)开的: 第几条 + 1; 本地连接是应用自己的, 不写控制口的 OK / ERR 那行 */
    int64_t born, nin, nout;      /* 接收端访问日志: 开始时刻 / 对方送进本机的字节 / 本机送出去的字节 */
    int dg;                       /* UDP 会话(请求 udp:…): 一个 DATA 帧 = 一个数据报, 不排队(送不出就丢并计数), 空闲超时回收 */
    char peer[64];                /* UDP 会话的本地那头 "IP:端口": 访客端 = 客户端源地址, 服务端 = 要发去的服务 */
    int64_t idle;                 /* UDP 会话最后一次有包的时刻 */
    long drop;                    /* UDP 会话丢的包(额度不够 / 积压 / 超大 / 本地发不出) */
} stream_t;

typedef struct {
    uint8_t ed[32]; char name[32], addr[64], alt[64], why[96];   /* addr: 可达节点自报(没有就是名单); alt: 名单里的线索(与 addr 不同时轮流试) */
    int conn, flip; int64_t next_try, backoff;
    int dfail;                    /* 直接拨连续失败几次(配了 proxy 时, 2 次起改经代理拨, 之后直拨 / 代理轮流) */
    char addr6[80], why6[96]; int conn6; int64_t next6, back6;   /* IPv6 那条(对方 IPv6 可达才有), 和 IPv4 那条同时挂着 */
    char ep[4][64]; int nep, direct;  /* 对方报的局域网端点; direct = 对方不可达, 只试端点(退避放长) */
} target_t;

typedef struct { int fd, authed; char line[48 * 1024]; size_t n; int64_t born; } ctlq_t;   /* 一行令牌 + 一行命令(TRUSTPUT 带整份名单) */

typedef struct {
    char dir[256], name[32];
    ident_t id;
    uint8_t master[32];
    trust_t trust; int me_relay;
    char listen[64], announce[64], ctl[64], fallback[256];
    char proxy[96];               /* conf proxy 主机:端口: HTTP 代理(CONNECT), 直连不通时链路经它出去(客户机只能走代理上网时) */
    char hello[200];              /* 报到时自报的信息(机器名、通道公钥等), 管理员批准时对照用 */
    int allow[32], nallow;            /* conf allow 里开放的本机端口(TCP、UDP 都算) */
    int lfd, cfd;
    char lspec[80]; int64_t lretry_ms;  /* 可达节点监听(由名单决定) */
    int pq_fd, pq_wait; int64_t pq_deadline; buf_t pq_out;   /* 控制口上等着的"待批准"查询 */
    conn_t c[MAXC]; stream_t s[MAXS]; target_t t[MAXT]; int nt; ctlq_t q[MAXQ];
    rec_t r[MAXR]; int nr;
    uint64_t myseq; char mybody[900]; int64_t mypub_ms;
    int64_t last_up_ms, last_fb_ms;
    int dump;                     /* 调试: 可达节点把转发的 DATA 原样追加到 dir/dump */
    /* 可达自检(qual.c, design-v3 §0 第 14 条) */
    int relay_off;                /* conf: relay off = 本机不算可达, 也不开监听 */
    int probing, probe_conn; int64_t probe_next, probe_deadline, ok_since;
    char pub_addr[64];            /* 回连测试通过的对外地址 */
    int lfd6; char lspec6[80];    /* IPv6 监听(本机有 IPv6 才开) */
    char listen6[80], announce6[80];   /* conf: listen6 / announce6(同 listen / announce, IPv6 那个) */
    int r4, r6;                   /* IPv4 / IPv6 各自可达; me_relay = 任一可达 */
    char pub6[80]; int64_t ok6_since, probe6_next; int probe_fam;   /* IPv6 回连测试: 地址、观察起点; 当前这次测的是 4 还是 6 */
    char port_state[320];         /* 端口检测结果(给 ls / join 看) */
    char port6_state[320];        /* IPv6 那一份 */
    int upnp_off, upnp_port;      /* conf: upnp off; 路由器上映射出去的外部端口(0 = 没映射) */
    int upnp_udp;                 /* UDP 也映射上了: 外部端口(先试和 TCP 同一个, 占了就顺延; 0 = 没映射) */
    int uin_ok; char uin_state[200];   /* UDP 入站: 回连验证过(别人发到本机 UDP 映射的包收到了) / 结果说明 */
    int hp4, hp6; char hp_state[200];   /* 回环自测(qual.c): 用对外地址给自己下接入脚本通过(IPv4 / IPv6) / 最近一次结果说明 */
    char github[100];             /* conf: github 仓库(owner/name), 发布物从它的 Release 取 */
    char dnsseed[128], dns_server[64];   /* conf dnsseed <域名>: 孤立时查它的 TXT 找人(dnsseed.c); dns_server <IP[:端口]>: 指定解析器(默认系统的) */
    char relbase[200];            /* conf: release_base <网址>, 发布物从这里取(自建发布源 / 镜像), 取代 GitHub 那一串 */
    char upnp_why[96];
    int quiet;                    /* 命令行工具: 没配日志文件时不往 stderr 打日志 */
    hint_t h[MAXM]; int nh;       /* 地址簿(disc.c) */
    int net_gen; int64_t net_changed;   /* 本机网络变化(地址变了)的次数 / 时刻: 各处地址缓存跟着刷新 */
    int ufd; char upunch[64];     /* UDP 链路(udp.c): socket / 本机 UDP 打洞端点 */
    char punch[64]; int punch_port;   /* 打洞(punch.c): 本机打洞端点 / 本机打洞用的本地端口 */
    int r4m; char map_addr[64];   /* 映射公网(map.c): IPv4 入口验证过、在公布 / 当前入口 "IP:端口" */
    int64_t map_seen_ms, map_ok_ms;   /* 入口最后一次确认(保映射的链路问到)、最后一次回连验证通过(墙钟毫秒) */
    int nat; char nat_map[64], nat_why[360], nat_alloc[40]; int64_t nat_at;   /* nat_alloc: 端口分配规律 keep / seq:步长 / near:最小:最大 / rand:低-高 / ?(没测) / ""(锥型不测) */   /* NAT 类型(nat.c): 类型 / 测时的映射 / 依据 / 测的时刻(墙钟) */
    char ctl_token[33];           /* 控制口令牌: 每次启动随机生成, 写进 <目录>/ctl.token(只有 root / 管理员 / 本人读得到) */
} g_t;
extern g_t G;

void log_open(const char *path);
char *m_tok(char *s, const char *delim, char **save);
void json_str(buf_t *o, const char *s);
const char *log_path(void);                              /* util.c: 本机日志文件路径 */
const void *m_mem(const void *h, size_t hn, const void *n, size_t nn);   /* util.c: memmem */                 /* util.c: 追加一个 JSON 字符串(带引号、转义) */   /* strtok_r(Win7 的 msvcrt 没有) */
int  cmd_mesh(int argc, char **argv);                    /* main.c: mesh 子命令入口 */
int  cmd_passcheck(char **a);
/* sshsig.c: ssh-keygen -Y sign 格式验签(只认给定公钥) → 1 通过 */
int  sshsig_verify(const char *armored, const uint8_t *msg, size_t mlen, const char *ns, uint8_t (*keys)[32], int nkeys);
int  cmd_pass(int argc, char **argv);                    /* key.c: 签发通行证 */
/* sig.c: SSHSIG 拼装 + ssh-agent 签名请求(纯计算) */
size_t ssh_keyblob(const uint8_t pub[32], uint8_t out[51]);
size_t sshsig_tbs(const char *ns, const uint8_t *msg, size_t mlen, uint8_t *out, size_t cap);      /* 要交给私钥签的那段 */
size_t sshsig_armor(const uint8_t pub[32], const char *ns, const uint8_t sig[64], char *out, size_t cap);  /* -----BEGIN SSH SIGNATURE----- … */
size_t agent_sign_req(const uint8_t pub[32], const uint8_t *data, size_t n, uint8_t *out, size_t cap);
int    agent_sign_resp(const uint8_t *r, size_t n, uint8_t sig[64]);
size_t agent_add_req(const uint8_t seed[32], const uint8_t pub[32], const char *comment, uint32_t life_s, uint8_t *out, size_t cap);
size_t agent_remove_req(const uint8_t pub[32], uint8_t *out, size_t cap);
size_t agent_list_req(uint8_t *out, size_t cap);
int    agent_list_has(const uint8_t *r, size_t n, const uint8_t pub[32]);
/* key.c: 用 ssh-agent 里的主钥匙签一段 → SSHSIG 签名原文; 失败 -1 */
long   agent_sshsig(const char *ns, const uint8_t *msg, size_t n, char *armor, size_t cap, char *why, size_t wcap);
int    cmd_key(int argc, char **argv);
/* link.c */
int  mesh_run(const char *dir);
int  listen_on(const char *spec);
void relay_sync(void);
const char *relay_addr(void);
int  conn_send(int i, int type, uint32_t sid, const void *pl, size_t n);
void conn_close(int i, const char *why);
void conn_finish(int i);                                 /* 发完已排队的就半关 */
int  conn_by_peer(const uint8_t ed[32]);                 /* 到对端的链路: 有 IPv6 的先用 */
int  conn_by_peer_fam(const uint8_t ed[32], int fam);
int  local_ip6(char *out, size_t cap);                   /* 本机 IPv6 出口地址(测试可用 CUSTHUB_IP6 指定); 0 有 */
int  addr_fam(const char *a);                            /* "[…]:端口" → 6, 其余 → 4 */
const char *relay_addr6(void);                           /* 本机 IPv6 可达地址, 没有 "" */
uint32_t conn_new_sid(int i);
/* hop.c */
void hop_frame(int i, int type, uint32_t sid, const uint8_t *pl, size_t n);
void hop_conn_down(int i);
int  hop_open_local(int fd, const uint8_t dst[32], const char *req);
int  hop_open_fwd(int fd, const uint8_t dst[32], const char *req, int k);   /* 服务转发: 同上, 结果报给 fwd_note */
#define DGMAX 65400              /* UDP 转发一个数据报最大(一个 DATA 帧装得下; 更大的丢并计数) */
int  hop_dg_find(int k, const char *peer);              /* UDP 转发: 第 k 条转发里客户端 peer 的会话; 没有 -1 */
int  hop_dg_open(const uint8_t dst[32], const char *req, int k, const char *peer);   /* 开一个会话 → 流下标; 满了 -1 */
int  hop_dg_count(int k);
void hop_dg_send(int si, const uint8_t *b, size_t n);   /* 本地收到的一个数据报送给对方(送不出就丢并计数) */
void hop_tick(void);                                     /* UDP 会话空闲回收 */
/* fwd.c: 服务转发 */
void fwd_conf_line(const char *k, const char *v);
int  fwd_lan_open(const char *spec, char *why, size_t wcap);
void fwd_expose(buf_t *o, const char *op, const char *arg);
void fwd_cmd(buf_t *o, const char *op, const char *a, const char *b, const char *c);
int  fwd_addr(const uint8_t ed[32], int n, char *v4, size_t c4, char *v6, size_t c6);   /* 一台机器的 n 号地址(1 = 机器, 2.. = 它发号的局域网设备): 127.a.b.n + fd…::n; 不在名单 -1 */
int  fwd_lanid_text(buf_t *o, const char *spec, char *why, size_t wcap);   /* 服务端: 访客问局域网设备 IP:端口 的号 → "lanid N" */
long ctl_req(const char *dir, const char *line, char *out, size_t cap);   /* 命令行: 对本机节点说一句, 收全部回答 */
void fwd_poll_add(pfd_t *p, int *np, int *map);
void fwd_io(int k, short rev);
void fwd_note(int k, const char *why);                   /* 转发的流: why NULL = 连上了, 否则失败原因 */
void fwd_udp_out(int k, const char *peer, const uint8_t *b, size_t n);   /* UDP 转发: 对方回来的数据报发给本地客户端 */
void fwd_drop(int k, long n);                            /* UDP 转发: 访客端会话丢了 n 个包(计到这条转发上) */
int  fwd_udp_target(const char *spec, char *out, size_t cap);   /* 服务端: udp:后面的 端口 / 局域网IP:端口 开放了没有 → 目标 "IP:端口"; 0 开了 */
void hop_poll_add(pfd_t *p, int *np, int *map);
void hop_io(int si, short rev);
int  route(const uint8_t dst[32], const int *avoid, int navoid);
/* disc.c */
int  mesh_conf_load(const char *dir);
int  mtrust_parse(const char *text, size_t len, trust_t *t, const uint8_t master[32]);
int  mtrust_apply(const char *text, size_t len, const char *from);
member_t *member_by_ed(const uint8_t ed[32]);
member_t *member_by_x(const uint8_t x[32]);
member_t *member_by_name(const char *name);
member_t *member_find(const char *s);                   /* alias.c: 人 / AI 写的机器: 名字优先, 其次外号(挂在几台上的不认) */
const char *member_miss(const char *s);                 /* 找不到的原因(外号挂在几台上 → 列出) */
const char *alias_of(const uint8_t ed[32], const char *sep);
void alias_load(void);
void alias_ctl(buf_t *o, const char *args);
rec_t *rec_by_ed(const uint8_t ed[32]);
void disc_rec_in(int from, const char *line, size_t n);
void disc_on_up(int i);
void disc_tick(void);
void targets_sync(void);
void disc_pendq(int from, const uint8_t *pl, size_t n);   /* 可达节点: 主钥匙签名的查询 → 回待批准名单 */
void disc_penda(int from, const uint8_t *pl, size_t n);   /* 查询方: 收各可达节点的回答 */
void disc_pend_tick(void);
void hints_load(void);                                   /* 读 <目录>/peers; 没有就从名单里的老地址起头 */
void hint_note(const uint8_t ed[32], const char *addr);  /* 记下 / 更新一个可达地址(addr NULL = 删掉) */
const char *hint_addr(const uint8_t ed[32]);
const char *hint_addr6(const uint8_t ed[32]);
void hint_note6(const uint8_t ed[32], const char *addr6);   /* 同上, IPv6 那个 */
size_t hints_text(char *o, size_t cap);
int  hint_import(const char *line);                       /* "<公钥> <v4|-> [<v6>]" 记进地址簿, 返回新增 / 变了几个 */                  /* 种子里的 "hint <公钥> <地址>" 行(只含名单成员) */
const char *my_feats(void);                              /* 本机报的功能(FEATURES, 测试可去掉一项) */
int  has_feat(const uint8_t ed[32], const char *f);      /* 对方(或本机)报了支持这个功能 */
int  ed_relay(const uint8_t ed[32]);                      /* 是可达节点: 自己在记录里声明了, 或名单里带地址(种子线索) */
/* qual.c: 可达自检 */
void qual_tick(void);
void qual_uprobe_in(int from, const uint8_t *pl, size_t n);   /* 替别人验 UDP 入站: 往它给的地址发 'Q' + 暗号 */
void qual_uprobe_got(const uint8_t *pl, size_t n);           /* 本机 UDP 收到 'Q' + 暗号 */
/* punch.c: 打洞(STUN 经可达节点 /whoami 查映射, 端点写进位置记录, 双方按同一时间窗同时拨) */
void punch_tick(void);
int  punch_conn_ready(int i);
int  link_punch(int fd, const uint8_t ed[32], const char *addr);   /* link.c */
int  conn_new_udp(int us, int init, const uint8_t ed[32], const char *addr);   /* link.c: UDP 链路(KCP 会话 us-1); 发起方给 ed */
void conn_feed(int i, const uint8_t *b, size_t n);       /* link.c: 链路收到的字节(TCP 读到的 / KCP 交上来的) */
void punch_udp_reply(const char *from, const char *addr); /* punch.c: UDP 查映射的回答 */
void punch_who_ans(int from, const char *addr);          /* punch.c: 经已有链路问来的映射(打洞链路 = 打洞端口的映射) */
/* udp.c */
void udp_sync(void);
void udp_io(void);
void udp_tick(void);
int  udp_active(void);
int  udp_dial(const uint8_t ed[32], const char *addr);
void udp_send_conn(int i);
long udp_backlog(int i);                                 /* UDP 链路在 KCP 里排着没发的字节(约数; 不含在途; TCP 链路 0) */
void udp_free(int s);
void udp_raw(const char *addr, const void *b, size_t n);                             /* 打洞链路连通: 本机是应答方就转入等握手; 1 = 已处理 */
void udp_diag(int s, char *out, size_t cap);           /* UDP 链路诊断: 收到的包数、最后一个多久前、KCP 积压 / 重传 */
int  me_seed(void);                                      /* 上次就是可达的(地址簿里有本机) / 名单里带地址的老种子: 免观察、先收报到 */
void upnp_tick(void);                                    /* upnp.c */
/* rel.c: 发布物 + 自升级 */
long ver_cmp(const char *a, const char *b);
void rel_set_args(char *const *argv);                    /* 整个命令行(重启进新版时原样带上) */
void rel_start(void);
void rel_tick(void);
void rel_saw(const char *ver);
void rel_poll_add(pfd_t *p, int *np, int *map);          /* map 4000 */
void rel_io(int code, short rev);
int  pkg_accept(const char *req, char *why, size_t wcap);   /* pkg 服务: 返回交给连通层的本地 fd */
void pkg_poll_add(pfd_t *p, int *np, int *map);          /* map 5000 起 */
void pkg_io(int k, short rev);
void http_take(int fd, const char *req, size_t n, const char *peer);       /* 只读 HTTP: 监听口上收到 GET */
void http_tick(void);
void join_line(char *out, size_t cap);                    /* app.c: 一行接入命令(第一行是地址, - = 退回 GitHub) */
const char *upnp_lan_ip(void);
void qual_probe_in(int from, const uint8_t *pl, size_t n);   /* 别人请本机替它测端口 */
void qual_probe_ans(int from, const uint8_t *pl, size_t n);  /* 本机请别人测的结果 */
int  probe_dial(const char *addr, const uint8_t x[32], int from, int ans);   /* link.c: 替 from 拨 addr, 握手证明是对方; 结果用 ans 帧回 */
int  link_hold(int fd, const uint8_t ed[32], const char *addr);   /* link.c: 保映射的出站链路(fd 已从打洞端口拨出) */
void link_accept(int lfd);                                /* link.c: 收一个入站(映射入口的监听也走这里) */
/* map.c: 映射公网(全锥 NAT 后面的节点自己保住一个 IPv4 映射当公网入口) */
/* dht.c: DHT 兜底(BEP44) */
void dht_tick(int lonely);
void dns_tick(int lonely);                              /* dnsseed.c: 孤立时查 conf dnsseed 域名的 TXT */
void dns_text(buf_t *o);
int  dns_parse_txt(const uint8_t *b, size_t n, uint16_t id, void (*cb)(const char *txt, void *u), void *u);
void dht_step(void);
void dht_text(buf_t *o);
int  dht_busy(void);
int  dht_fd(void);
int  dht_get_start(const uint8_t k[32], void (*done)(int));
int  dht_put_start(const uint8_t k[32], const uint8_t sk[64], const char *v, int64_t seq, void (*done)(int));
const char *dht_result(int64_t *seq);
int  dht_puts_ok(void);
void dht_sha1(const uint8_t *m, size_t n, uint8_t out[20]);
int  cmd_dht_get(const uint8_t k[32], const char *name);
int  cmd_dht_selftest(void);
void map_tick(void);
void map_reset(void);
void map_who_ans(int from, const char *addr);
void map_probe_in(int from, const uint8_t *pl, size_t n);
void map_probe_ans(int from, const uint8_t *pl, size_t n);
void map_text(buf_t *o);
void map_json(buf_t *o);
const char *name_of(const uint8_t ed[32]);
/* pass.c 通行证模块(纯判断, design-v3 §0 第 11 条) */
int  pass_parse(const char *text, size_t len, const uint8_t master[32], pass_t *p, char *why, size_t wcap);   /* 验签 + 解析; 0 好 */
/* who 用这张通行证进 node(NULL = 只问能不能进网)、用 svc("sh" / "port:<n>", NULL = 不问服务)行不行; 0 行 */
int  pass_allows(const pass_t *p, const uint8_t who[32], const uint8_t node[32], const char *svc, int64_t now_s, char *why, size_t wcap);
int  pass_grant(const pass_t *p, const uint8_t who[32], const uint8_t node[32], const char *req, int64_t now_s, char *why, size_t wcap);   /* PG_*, <0 不放行 */
/* svc.c 服务层: 发起方(握手证明的 x25519 公钥 rs)带着请求和通行证要开服务 → 本地 fd(非阻塞); -1 拒绝(why 写原因)
 *   who 填发起方 ed25519 公钥(取自通行证) */
int  svc_open(const uint8_t rs[32], const char *req, const char *pass, size_t plen, uint8_t who[32],
              int64_t *pass_until, char *why, size_t wcap);
/* sh.c: sh 服务 */
int  sh_accept(const char *forced, char *why, size_t wcap);   /* 新会话 → 交给连通层的本地 fd; forced: 限定命令(通行证 cmd 行), NULL = 照工程师给的 */
void sh_poll_add(pfd_t *p, int *np, int *map);           /* map 编号 3000 起 */
/* events.c: 事件(watch / wait / 告警) */
void events_tick(void);
void events_text(buf_t *o, long since, int json);
long events_last(void);
int  events_check(const char *name, const char *cond, const char *val, char *out, size_t cap);
int  cmd_watch(const char *dir, int json, int notify);
int  cmd_alerts(const char *dir, const char *what);
int  cmd_wait(const char *dir, const char *name, const char *cond, const char *val, int tmo);
/* info.c: 远程只读查看 */
int  info_accept(const char *req, char *why, size_t wcap);
void info_poll_add(pfd_t *p, int *np, int *map);         /* map 编号 9000 起 */
void info_io(int k, short rev);
void info_tick(void);
void log_tail(buf_t *o, int lines, const char *key);
/* file.c: 传文件 */
int  file_accept(const char *root, int drop, char *why, size_t wcap);   /* root: 只能在这个目录里(NULL 不限); drop: 只能往里投新文件 */
void file_poll_add(pfd_t *p, int *np, int *map);         /* map 编号 8000 起 */
void file_io(int k, short rev);
void file_tick(void);
int  cmd_send(const char *dir, const char *local, const char *who, const char *rpath, int json);
int  cmd_pull(const char *dir, const char *local, const char *who, const char *rpath, int json);
/* bench.c: 测速服务 */
int  bench_accept(const char *req, char *why, size_t wcap);
void bench_poll_add(pfd_t *p, int *np, int *map);        /* map 编号 7000 起 */
void bench_io(int k, short rev);
void bench_tick(void);
void sh_io(int code, short rev);
void sh_tick(void);
int  cmd_sh(int argc, char **argv);
int  ctl_open(const char *dir, const char *target, const char *req);   /* app.c: 经本机守护开到对方服务的流, 返回 fd; 失败已打印原因 */
int  ctl_open_raw(const char *dir);                      /* app.c: 连本机守护的控制口 */
/* join.c: 部署 */
void join_code(const uint8_t ed[32], char out[8]);       /* 接入码 XXX-XXX */
/* kdf.c: 口令派生(同 passkey.py) */
int  scrypt_kdf(const uint8_t *pw, size_t pn, const uint8_t *salt, size_t sn, uint32_t N, int r, int p, uint8_t *out, size_t dk);
int  passphrase_seed(const char *phrase, const char *label, uint8_t seed[32]);
int  cmd_join3(int argc, char **argv);
int  cmd_run(int argc, char **argv);
void path_ensure(void);
int  cmd_user(int argc, char **argv);
int  cmd_tui(const char *dir);
int  rel_successor(void);                                 /* rel.c: 本进程是升级后接班试用的那份 */
const char *my_info(void);                               /* disc.c: 本机 平台|机器名|系统|机型 */                           /* tui.c: custhub 不带参数的终端界面 */                     /* custhub user add|del|ls */                                  /* 服务启动时把命令补进 PATH(安装目录里那份才做) */
int  cmd_remove3(int argc, char **argv);
const char *node_default(void);                          /* 默认节点目录(用户模式装过就用它) */
#define PASSSLOTS 8              /* 本机存的通行证: <目录>/pass, pass.1 … pass.7 */
int  pass_load(const uint8_t *dst, const char *svc, char *buf, size_t cap);   /* 发起方: 挑一张对 dst + 服务有效的(dst NULL: 没过期就行); 没有返回 0 */
int  pass_store(const char *text, size_t len, char *slot, size_t scap);       /* 存进 <目录>: 同对象同范围的替换, 否则空位 / 过期的 / 最早到期的; 0 成功 */
size_t pass_sign(const uint8_t who[32], const char *tos, const char *svc, const char *cmd, const char *dir, double hours, char *text, size_t cap, int64_t *until, char *why, size_t wcap);   /* key.c: 问 ssh-agent 里的主钥匙签一张, 签完自验; 签不了返回 0 */
#define PASSAUTO_H 0             /* 主钥匙解锁着、没有合适的通行证时, 给本机自动签的有效小时数(0 = 永久) */
int  cmd_pass_local(int argc, char **argv);              /* custhub pass [文件]: 装上 / 列出本机通行证(经本机守护) */
void pass_text(buf_t *o, const char *one, size_t olen);  /* 通行证一览(守护里用) */
/* app.c */
void ctl_accept(void);
void ctl_io(int qi);
int  cmd_connect(const char *dir, const char *target, const char *port);
int  cmd_ls(const char *dir);
int  cmd_ctl(const char *dir, const char *line);
void ls_text(buf_t *o, int local);                       /* local: 本机控制口(带外号); 别的机器来看(info:ls)不带 */
void ping_text(buf_t *o, const uint8_t ed[32]);          /* custhub ping: 到对端的各条链路、延迟、现在走哪条 */
void netcheck_text(buf_t *o);
const char *cap_name(int v4, int v6, int punch, int json);   /* app.c: 能力名(v4: 0 没有 / 1 固定公网 / 2 映射公网) */
void netcheck_json(buf_t *o);
void ping_json(buf_t *o, const uint8_t ed[32]);
void inventory_text(buf_t *o, int json);
int  targets_resolve(const char *expr, char *out, size_t cap);   /* app.c: 目标表达式 → 名字列表 */
int  cmd_exec(int argc, char **argv);                    /* exec.c */
int  cmd_info(const char *dir, const char *target, const char *req);   /* app.c: 远程只读查看 */                 /* custhub inventory: 所有机器的基本信息(位置记录里的, 不连机器) */                            /* custhub netcheck: 本机网络状况 */
void punch_desc(char *tcp, char *udp, size_t cap);       /* punch.c: TCP / UDP 打洞查映射的结果说明 */
void net_watch(void);
void punch_reset(void);
int  ip_priv(const char *h);                             /* punch.c: 私网 / CGNAT / 0.x 地址 */
/* nat.c: NAT 类型检测 */
void nat_tick(void);
void nat_reset(void);
void nat_send_alt(const char *addr, const uint8_t *m, size_t n);
void nat_text(buf_t *o);
const char *nat_code(int t);
int  nat_parse(const char *s);
const char *nat_short(int t);
void nat_alloc_judge(const int *lp, const int *mp, int n, char *code, size_t ccap, char *out, size_t ocap);                                  /* punch.c: 网络变了, 马上重查映射、重新打洞 */
void upnp_reset(void);
void upnp_repair(void);                                  /* upnp.c: 映射着却回连不通: 删掉重申请 */                                   /* upnp.c: 网络变了, 重新找路由器、重新映射 */                                    /* link.c: 本机网络变了(地址变化)就马上重查重连 */

#endif
