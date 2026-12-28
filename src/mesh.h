/* custhub network layer POC (design-v3 Sections 2-3): decentralized networking independent of SSH
 * Identity = node ed25519 public key; link = TCP + Noise IK; reachable node forwarding + end-to-end Noise; separate member list (signed by the master key) and position records (self-signed by nodes)
 * Single-threaded poll event loop; all inputs are fixed-length, oversized inputs are rejected
 * The core never accesses the OS directly: all OS-specific operations go through plat.h (platform module selected at compile time, design-v3 Section 0) */
#ifndef MESH_H
#define MESH_H
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "plat.h"

#define MESH_VER  "0.0.1"            /* Network protocol version (reported in the handshake); program version CH_VERSION and platform name CH_PLAT are both set via -D at build time */
#define MAXM      128            /* Signed members, one position and one dial target per member */
#define MAXC      (2 * MAXM)     /* A member can have both IPv4 and IPv6 links */
#define MAXS      256            /* Stream (one at each end of a forwarded connection) */
#define MAXQ      16             /* Control port connections that have yet to specify a request */
#define MAXTEXT   (32 * 1024)    /* Member list file */
#define MAXSEED   (MAXTEXT + MAXM * 200 + 1024) /* Signed list, address hints and optional sources */
#define WEB_DROP_PREFIX "CHDROP1\n"
#define WEB_SCOPE_PREFIX "CHSCOPE\n"
#define MAXMSG    65535          /* One Noise message */
#define RECBODY   640            /* Maximum position record body length: full record = "rec " (4) + public key (44) + sequence number (up to 20) + signature (88) + spaces + body <= 799 (rec_t.line 800, same across all versions) */
#define CHUNK     16000          /* Maximum plaintext per DATA frame */
/* Features supported by this machine (advertised in position records via |f=): check peer support before using a feature instead of guessing from the version number (avoids misjudgments during mixed-version upgrades)
 * who: F_WHO mapping lookup  uprobe: inbound UDP verification  natf: test NAT filtering for peers (F_UPROBE with alt = send from a newly opened port)  lanport: port:<LAN IP:port> service (connect guests to devices on this machine's LAN)  mprobe: run a connect-back test on a peer's mapped entry (F_MPROBE)  fresume: reconnect and resume interrupted file transfers within the same invocation (close the old receiver before resending PUT; with again, return DONE immediately if the destination already matches)  udpfwd: UDP forwarding (udp:<port> / udp:<LAN IP:port> service)  bench: speed test service  file: file transfer service  info: read-only remote inspection  events: events */
/* The service table in svc.c also determines which of these features may open. */
#define WIN       (256 * 1024)   /* Initial in-flight allowance per stream per direction (plaintext bytes) */
#define WINMAX    (8 * 1024 * 1024)   /* Maximum window size the receiver can grow to (high-latency links: latency x bandwidth) */
#define WINBUDGET (64L * 1024 * 1024) /* Total extra window allowance across all streams (prevents memory exhaustion) */
#define OUTMAX    (1024 * 1024)  /* Pause local reads when the link send buffer exceeds this threshold */
#define OUTDROP   (32 * 1024 * 1024)

/* ---------- util.c ---------- */
typedef struct { uint8_t *p; size_t len, cap; } buf_t;
int    buf_add(buf_t *b, const void *d, size_t n);
void   buf_eat(buf_t *b, size_t n);
void   buf_free(buf_t *b);
long   log_max(void);                         /* Size at which mesh.log moves to mesh.log.1 */
void   logf_(const char *fmt, ...);
long   b64_decode(const char *in, size_t inlen, uint8_t *out, size_t cap);
void   b64_encode(const uint8_t *in, size_t n, char *out);   /* out must hold at least 4*ceil(n/3)+1 */
long   m_read(const char *path, char *buf, size_t cap);
int    m_write(const char *path, const char *data, size_t len);
int    ssh_pub(const char *line, uint8_t pub[32]);           /* "ssh-ed25519 AAAA..." -> 32 bytes */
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
long hs_write1(hs_t *h, const uint8_t *pl, size_t pn, uint8_t *out);          /* Initiator -> length */
long hs_read1(hs_t *h, const uint8_t *in, size_t n, uint8_t *pl, size_t pcap); /* Responder; after reading, h->rs holds the peer's static public key */
long hs_write2(hs_t *h, const uint8_t *pl, size_t pn, uint8_t *out, cs_t *tx, cs_t *rx);
long hs_read2(hs_t *h, const uint8_t *in, size_t n, uint8_t *pl, size_t pcap, cs_t *tx, cs_t *rx);
long cs_seal(cs_t *c, const uint8_t *p, size_t n, uint8_t *out);              /* out = n+16 */
long cs_open(cs_t *c, const uint8_t *in, size_t n, uint8_t *out);             /* -1 on verification failure */

/* ---------- Identity ---------- */
typedef struct { uint8_t seed[32], edsk[64], ed[32], xsec[32], x[32]; } ident_t;
int  ident_from_seed(ident_t *id);
int  seed_hints(const char *node, const char *seed);
char *seed_make(const char *repo, const char *dns, const char *entry, size_t *len);
int  seed_parse(char *t, char *master_line, size_t mc, char *repo, size_t rc, const char **trust);
int  ident_load(const char *path, ident_t *id);
int  ident_new(const char *path, ident_t *id);
void ed_to_x(const uint8_t ed[32], uint8_t x[32]);

/* ---------- Member list / position records (disc.c) ---------- */
typedef struct { char name[32]; uint8_t ed[32], x[32]; int relay; char addr[64], host[64]; } member_t;   /* host: hostname recorded at approval (host=... at the end of the member list entry, for reference only) */
typedef struct { long ver; int n; member_t m[MAXM]; char text[MAXTEXT]; size_t tlen; } trust_t;
typedef struct {
    uint8_t ed[32]; char addr[64], addr6[80];       /* Persisted in <directory>/peers */
    int64_t dht_until[2];                              /* Local precedence over unsigned replies, never persisted */
} hint_t;
typedef struct {
    uint8_t ed[32]; uint64_t seq; int64_t rx_ms;
    enum { FORWARDED_ONCE, REPEATED, DIRECT_PEER } observed;
    int was_entry;                /* Local history survives withdrawal during requalification */
    int relay; char addr[64], relays[160], status[320], ver[16], info[200];
    char addr6[80];               /* "" = no IPv6 advertised; "-" = outbound IPv6 available but inbound connections fail; "[...]:port" = reachable over IPv6 */
    char feats[160];              /* Self-reported supported features (comma-separated; empty for older versions that omit this field) */
    char upunch[64];              /* Self-reported UDP punching endpoint (public mapping of the UDP port) */
    char punch[64];               /* Self-reported punching endpoint (public mapping of this machine's punching port, advertised only if unchanged across destinations) */
    int nat;                      /* Self-reported NAT type (nat.c; 0 = unreported) */
    int mapped;                   /* The advertised IPv4 address is a mapped entry (maintained on a full-cone NAT, subject to change), not a static public address */
    char hp[4];                   /* Self-reported address families that passed the loopback self-test ("4" / "6" / "46", empty = no successful test or older version): downloaded the join script from itself via its external address, reachable both inside and outside the LAN */
    char eps[200];                /* Self-reported LAN endpoints "10.0.0.5:8444,192.168.1.2:8444" (multiple endpoints: peers try them all, enabling direct connections on the same LAN) */   /* info: platform|hostname|OS|model (spaces replaced with _), appended to the version with a | separator */
    char line[800];
} rec_t;

/* ---------- Pass (pass.c, design-v3 Section 0, item 11) ---------- */
#define PASSMAX   4096           /* Original pass text */
#define PASSTO    32             /* Maximum number of machines in to */
#define PASSLINE  512            /* Maximum cmd / dir line length */
#define PASSNEVER INT64_MAX      /* until never: valid indefinitely */
#define PASSSKEW  300            /* Clock tolerance: +/- 5 minutes */
typedef struct { uint8_t key[32]; int to_all, nto; uint8_t to[PASSTO][32]; char svc[160]; int64_t from, until;
                 char grant[33], target[32]; int rights;
                 char cmd[PASSLINE], dir[PASSLINE]; } pass_t;   /* cmd: if svc includes cmd, the shell can run only this command; dir: file services (file / drop) are restricted to this directory */
enum { PG_FULL = 0, PG_CMD, PG_DIR, PG_DROP };           /* pass_grant: access level granted (<0 = access denied) */

enum { GR_READ = 1, GR_WRITE = 2, GR_ONCE = 4 };
int grant_id_ok(const char *id);
const char *grant_mode(const pass_t *p);
int grant_photo(const pass_t *p, int write, const char *task, const char *path, char *why, size_t cap);
int grant_active(const pass_t *p, char *why, size_t wcap);
int grant_open(const pass_t *p, const char *req, char *why, size_t wcap);
int grant_req(const char *req);
/* Preserve the operation numbers used by the WebAssembly API. */
enum { GA_NONE, GA_CAPS, GA_STATUS, GA_GET, GA_PUT, GA_RECEIPT, GA_HASH, GA_NET, GA_LOGS, GA_LIST, GA_COUNT };
typedef struct { const char *name, *prefix; } grant_spec_t;
extern const grant_spec_t grant_ops[GA_COUNT];
int grant_supports(int op, const char *service, const char *mode);
int grant_cursor(const char *arg);
int grant_line(int op, const char *arg, char *line, size_t cap);
int grant_query(const char *dir, const char *target, int op, const char *grant, const char *arg, int json, buf_t *dest);
int file_leaf_ok(const char *name);
const char *mcp_protocol(const char *version);
int cmd_mcp(int argc, char **argv);
int mcp_http(int port, const char *origin, const char *token_file, size_t limit,
             int (*request)(const char *input, size_t n, buf_t *out));
void grant_result(buf_t *o, const char *error, int pending);
int hop_open_proof(int fd, const uint8_t dst[32], const char *req, const void *proof, size_t n);
int info_reply(buf_t o, char *why, size_t wcap);
int grant_mark_revoked(const pass_t *p);
int grant_revoke(const char *dir, const char *target, const char *id);
extern const char *file_grant_id, *file_task_id;

/* A host drives one embedded node. Callbacks run on the mesh worker. */
typedef struct {
    int (*running)(void); /* foreground / suspended / stop: 1 / 0 / -1 */
    int (*resource)(const char *name, int rights, int64_t issued, char *root, size_t cap);
    int (*status)(char *json, size_t cap);
    int (*photo)(int write, const char *task, const char *path, char *why, size_t cap);
} mesh_host_t;
extern const mesh_host_t *mesh_host;
void mesh_embed(const mesh_host_t *host);
int peer_online(const uint8_t ed[32], const rec_t *r);
const char *service_features(void);
int service_enabled(const char *req);

/* ---------- Links / streams ---------- */
enum { C_FREE, C_CONNECTING, C_HS, C_UP };
typedef struct {
    int state, fd, initiator, target, peer_relay;
    int rtt; int64_t ping_at;     /* Round-trip latency (ms, measured by heartbeats, smoothed, 0 = unknown) / last heartbeat sent */
    int rs[6], rn;                /* Last 6 latency samples (about 30 seconds): route selection uses the minimum so an occasional spike does not trigger a route change */
    int udp;                      /* UDP link: KCP session index + 1 (0 = TCP); fd is -1 */
    int punch;                    /* Dialed for punching (TCP simultaneous open): both sides dial, and the side with the smaller public key initiates Noise */
    int fam;                      /* 4 / 6: whether this link uses IPv4 or IPv6 (keep one of each per peer for hot standby; prefer v6 for sending and receiving) */
    int closing;                  /* 1 = disconnect after sending, receive no frames; 3 = check-in link for a node outside the member list: after sending the member list, wait briefly for its connect-back test request */
    int probe_for;                /* Connect-back test dial (this machine tests for another node): requester's link index + 1; 0 = not a test */
    int probe_in;                 /* Peer dialed solely to test this machine's port: disconnect after the handshake */
    int probe_ans;                /* Frame to return after testing for another node: F_PROBEA / F_MPROBEA */
    int hold;                     /* Link to keep the mapping (map.c): persistent connection dialed from the punching port to a reachable node, excluded from deduplication */
    int proxy;                    /* Dialed via HTTP proxy (conf proxy): 1 = connecting to proxy, 2 = awaiting proxy's CONNECT response, 3 = connected; this link hides this machine's actual egress address, so skip it for mapping discovery */
    member_t *pm;                 /* Peer's entry in the member list (after handshake); NULL on the reachable node's side of a guest link */
    enum { WEB_NONE, WEB_DROP, WEB_SCOPED } web_mode;  /* Browser links must present a signed, limited grant. */
    int guest;                    /* Guest link (design-v3 section 0, item 11: a pass grants entry): reachable node side = peer holds a pass but is outside the member list; initiator side = this machine connected as a guest */
    pass_t gp;                    /* Reachable node side: pass presented by the guest (forward only to machines in its to field, disconnect on expiry) */
    uint8_t peer[32];             /* Peer's ed25519 public key */
    char addr[64];
    hs_t hs; cs_t tx, rx;
    buf_t in, out;
    int64_t born, last_rx, last_tx;
    int64_t rxb, txb;             /* Bytes received / sent on this link (for diagnostics) */
    uint32_t next_sid;
} conn_t;

enum { F_PING = 1, F_PONG, F_REC, F_TRUST, F_OPEN, F_DATA, F_FIN, F_CLOSE, F_CREDIT, F_PENDQ, F_PENDA, F_PROBE, F_PROBEA, F_WHO, F_WHOA, F_UPROBE, F_MPROBE, F_MPROBEA };   /* F_MPROBE: ask the peer to dial this machine's mapped entry (full address) and reply with F_MPROBEA "ok address" / "no reason" (map.c) */   /* F_UPROBE: ask the peer to send a packet to this machine's inbound UDP address (verify inbound UDP) */   /* F_WHO: what address do you see for me (mapping discovery, any directly connected member can answer) */
enum { S_FREE, S_FWD, S_INIT, S_RESP };
typedef struct {
    int kind, conn, pair, fd, up, lfin, rfin;
    char req[128];                /* Service to open: "port:<n>" / "sh" / "pkg:<attachment-name>:<location>" */
    uint32_t sid;
    uint8_t dst[32];
    hs_t hs; cs_t tx, rx;
    buf_t proof;                  /* Optional explicit signed revocation for this open */
    buf_t lout;                   /* Pending writes to the local connection */
    long credit, unacked;         /* Remaining send credit / bytes written locally for which credit has not yet been returned */
    long win;                     /* Receive window this machine grants the peer: starts at WIN, doubles while local consumption keeps up, capped at WINMAX */
    int tried[8], ntried;
    int fwd;                      /* Opened by service forwarding (fwd.c): entry index + 1; the application owns the local connection, so omit the control port's OK / ERR line */
    int64_t born, nin, nout;      /* Receiver access log: start time / bytes the peer sent to this machine / bytes this machine sent out */
    int dg;                       /* UDP session (request udp:...): one DATA frame = one datagram, no queuing (drop and count failed sends), reclaim on idle timeout */
    char peer[64];                /* Local end of the UDP session, "IP:port": guest side = client's source address, server side = destination service */
    int64_t idle;                 /* Time of the last packet on the UDP session */
    long drop;                    /* Packets dropped by the UDP session (insufficient credit / backlog / oversized / local send failure) */
} stream_t;

typedef struct {
    uint8_t ed[32]; char name[32], addr[64], alt[64], why[96];   /* addr: reachable node's self-reported address (fallback to member list); alt: address hint from the member list (alternate attempts if different from addr) */
    int verified4, verified6;     /* Keep a successful outbound candidate locally through requalification */
    int conn; unsigned attempt; int64_t next_try, backoff;   /* IPv4 address and proxy rotation share one cursor */
    char addr6[80], why6[96]; int conn6; int64_t next6, back6;   /* IPv6 link (only if the peer is reachable over IPv6), kept connected alongside the IPv4 link */
    char ep[4][64]; int nep, direct;  /* Peer's reported LAN endpoint; direct = peer is unreachable, try only the endpoint (longer backoff) */
} target_t;

typedef struct { int fd, authed; char lang[4]; char line[48 * 1024]; size_t n; int64_t born; } ctlq_t;   /* One token line + one command line (TRUSTPUT includes the entire member list) */

typedef struct {
    char dir[256], name[32];
    ident_t id;
    uint8_t master[32];
    trust_t trust; int me_relay;
    char listen[64], announce[64], ctl[64], fallback[256];
    char proxy[96];               /* conf proxy host:port: HTTP proxy (CONNECT) for outbound links when direct connections fail (when the client can access the Internet only through a proxy) */
    char hello[200];              /* Information self-reported at check-in (machine name, channel public key, etc.) for the administrator to cross-check during approval */
    int allow[32], nallow;            /* Ports on this machine opened by conf allow (both TCP and UDP) */
    int lfd, cfd;
    char lspec[80]; int64_t lretry_ms;  /* Reachable node listener (determined by the member list) */
    int pq_fd, pq_wait; int64_t pq_deadline; buf_t pq_out;   /* Outstanding "pending approval" queries on the control port */
    conn_t c[MAXC]; stream_t s[MAXS]; target_t t[MAXM]; int nt; ctlq_t q[MAXQ];
    rec_t r[MAXM]; int nr;
    uint64_t myseq; char mybody[900]; int64_t mypub_ms;
    int64_t started_ms, last_up_ms, last_fb_ms;
    int dump;                     /* Debug: reachable node appends forwarded DATA verbatim to dir/dump */
    /* Reachability self-test (qual.c, design-v3 section 0, item 14) */
    int relay_off;                /* conf: relay off = this machine is not considered reachable and does not listen */
    int probing, probe_conn; int64_t probe_next, probe_deadline, ok_since;
    char pub_addr[64];            /* External address that passed the connect-back test */
    int lfd6; char lspec6[80];    /* IPv6 listener (enabled only if this machine has IPv6) */
    char listen6[80], announce6[80];   /* conf: listen6 / announce6 (IPv6 equivalents of listen / announce) */
    int r4, r6;                   /* IPv4 / IPv6 reachability tracked separately; me_relay = either is reachable */
    char pub6[80]; int64_t ok6_since, probe6_next; int probe_fam;   /* IPv6 connect-back test: address, observation start; whether the current test is for 4 or 6 */
    char port_state[320];         /* Port test results (for ls / join) */
    char port6_state[320];        /* IPv6 counterpart */
    int upnp_off, upnp_port;      /* conf: upnp off; external port mapped on the router (0 = no mapping) */
    int upnp_udp;                 /* UDP mapped too: external port (try the TCP port first, then increment if taken; 0 = no mapping) */
    int uin_ok; char uin_state[200];   /* Inbound UDP: connect-back verified (received a packet sent by another node to this machine's UDP mapping) / result description */
    int hp4, hp6; char hp_state[200];   /* Loopback self-test (qual.c): successfully downloaded the join script from this machine via its external address (IPv4 / IPv6) / latest result description */
    char github[100];             /* conf: github repository (owner/name), fetch artifacts from its Release */
    char dnsseed[128], dns_server[64];   /* conf dnsseed <domain>: query its TXT records for peers when isolated (dnsseed.c); dns_server <IP[:port]>: specify resolver (default: system resolver) */
    char relbase[200];            /* conf: release_base <URL>, fetch artifacts here (self-hosted release source / mirror), replacing the default hosting URL sequence */
    char upnp_why[96];
    int quiet;                    /* CLI tool: do not log to stderr when no log file is configured */
    hint_t h[MAXM]; int nh;       /* Address book (disc.c) */
    int net_gen; int64_t net_changed;   /* Count / time of network changes on this machine (address changes): refresh all address caches accordingly */
    int ufd; char upunch[64];     /* UDP link (udp.c): socket / this machine's UDP punching endpoint */
    char punch[64]; int punch_port;   /* Punching (punch.c): this machine's punching endpoint / local port used for punching */
    int r4m; char map_addr[64];   /* Public network mapping (map.c): IPv4 entry verified and being advertised / current entry "IP:port" */
    int64_t map_seen_ms, map_ok_ms;   /* Last entry confirmation (queried over the link used to keep the mapping), last successful connect-back verification (wall-clock milliseconds) */
    int nat; char nat_map[64], nat_why[360], nat_alloc[40]; int64_t nat_at;   /* nat_alloc: port allocation pattern keep / seq:step / near:min:max / rand:low-high / ? (untested) / "" (skip testing for cone NAT) */   /* NAT type (nat.c): type / mapping at test time / evidence / test time (wall clock) */
    char ctl_token[33];           /* Control port token: randomly generated at each startup, written to <dir>/ctl.token (readable only by root / administrators / the current user) */
} g_t;
extern g_t G;

void log_open(const char *path);
char *m_tok(char *s, const char *delim, char **save);
void json_str(buf_t *o, const char *s);
const char *log_path(void);                              /* util.c: log file path on this machine */
const void *m_mem(const void *h, size_t hn, const void *n, size_t nn);   /* util.c: memmem */                 /* util.c: append a JSON string (quoted and escaped) */   /* strtok_r (unavailable in Win7's msvcrt) */
int  cmd_mesh(int argc, char **argv);                    /* main.c: mesh subcommand entry point */
int  cmd_passcheck(char **a);
/* sshsig.c: verify ssh-keygen -Y sign format signatures (accept only the given public key) -> 1 on success */
int  sshsig_verify(const char *armored, const uint8_t *msg, size_t mlen, const char *ns, uint8_t (*keys)[32], int nkeys);
int  cmd_pass(int argc, char **argv);                    /* key.c: issue a pass */
/* sig.c: SSHSIG assembly + ssh-agent signing request (pure computation) */
size_t ssh_keyblob(const uint8_t pub[32], uint8_t out[51]);
size_t sshsig_tbs(const char *ns, const uint8_t *msg, size_t mlen, uint8_t *out, size_t cap);      /* Data to sign with the private key */
size_t sshsig_armor(const uint8_t pub[32], const char *ns, const uint8_t sig[64], char *out, size_t cap);  /* -----BEGIN SSH SIGNATURE----- … */
size_t agent_sign_req(const uint8_t pub[32], const uint8_t *data, size_t n, uint8_t *out, size_t cap);
int    agent_sign_resp(const uint8_t *r, size_t n, uint8_t sig[64]);
size_t agent_add_req(const uint8_t seed[32], const uint8_t pub[32], const char *comment, uint32_t life_s, uint8_t *out, size_t cap);
size_t agent_remove_req(const uint8_t pub[32], uint8_t *out, size_t cap);
size_t agent_list_req(uint8_t *out, size_t cap);
int    agent_list_has(const uint8_t *r, size_t n, const uint8_t pub[32]);
/* key.c: sign data with the master key in ssh-agent -> raw SSHSIG signature text; -1 on failure */
long   agent_sshsig(const char *ns, const uint8_t *msg, size_t n, char *armor, size_t cap, char *why, size_t wcap);
int    cmd_key(int argc, char **argv);
/* link.c */
int  mesh_run(const char *dir);
int  listen_on(const char *spec);
void relay_sync(void);
const char *relay_addr(void);
int  conn_send(int i, int type, uint32_t sid, const void *pl, size_t n);
void conn_close(int i, const char *why);
void conn_finish(int i);                                 /* Half-close after sending all queued data */
int  conn_by_peer(const uint8_t ed[32]);                 /* Link to the peer: prefer IPv6 when available */
int  conn_by_peer_fam(const uint8_t ed[32], int fam);
int  local_ip6(char *out, size_t cap);                   /* This machine's outbound IPv6 address (override with CUSTHUB_IP6 for testing); 0 if available */
int  addr_fam(const char *a);                            /* Missing or "-" -> 0, "[...]:port" -> 6, otherwise -> 4 */
const char *relay_addr6(void);                           /* This machine's reachable IPv6 address, "" if none */
uint32_t conn_new_sid(int i);
/* hop.c */
void hop_frame(int i, int type, uint32_t sid, const uint8_t *pl, size_t n);
void hop_conn_down(int i);
int  hop_open_local(int fd, const uint8_t dst[32], const char *req);
int  hop_open_fwd(int fd, const uint8_t dst[32], const char *req, int k);   /* Service forwarding: same as above, report the result to fwd_note */
#define DGMAX 65400              /* Maximum forwarded UDP datagram size (must fit in one DATA frame; drop and count larger datagrams) */
int  hop_dg_find(int k, const char *peer);              /* UDP forwarding: session for client peer in forwarding rule k; -1 if none */
int  hop_dg_open(const uint8_t dst[32], const char *req, int k, const char *peer);   /* Open a session -> stream index; -1 if full */
int  hop_dg_count(int k);
void hop_dg_send(int si, const uint8_t *b, size_t n);   /* Send a locally received datagram to the peer (drop and count if sending fails) */
void hop_tick(void);                                     /* Reclaim idle UDP sessions */
/* fwd.c: service forwarding */
void fwd_conf_line(const char *k, const char *v);
int  fwd_lan_open(const char *spec, char *why, size_t wcap);
void fwd_expose(buf_t *o, const char *op, const char *arg);
void fwd_cmd(buf_t *o, const char *op, const char *a, const char *b, const char *c);
int  fwd_addr(const uint8_t ed[32], int n, char *v4, size_t c4, char *v6, size_t c6);   /* Address n for a machine (1 = machine, 2.. = LAN devices it assigns numbers to): 127.a.b.n + fd...::n; -1 if absent from the member list */
int  fwd_lanid_text(buf_t *o, const char *spec, char *why, size_t wcap);   /* Server: guest requests the number for a LAN device at IP:port -> "lanid N" */
long ctl_req(const char *dir, const char *line, char *out, size_t cap);   /* CLI: send one message to the node on this machine and collect all replies */
void fwd_poll_add(pfd_t *p, int *np, int *map);
void fwd_io(int k, short rev);
void fwd_note(int k, const char *why);                   /* Forwarded stream: why NULL = connected, otherwise the reason for failure */
void fwd_udp_out(int k, const char *peer, const uint8_t *b, size_t n);   /* UDP forwarding: send datagrams from the peer back to the local client */
void fwd_drop(int k, long n);                            /* UDP forwarding: the guest-side session lost n packets (counted against this forward) */
int  fwd_udp_target(const char *spec, char *out, size_t cap);   /* Server: check whether the port / LAN IP:port after udp: is open -> target "IP:port"; 0 = open */
void hop_poll_add(pfd_t *p, int *np, int *map);
void hop_io(int si, short rev);
int  route(const uint8_t dst[32], const int *avoid, int navoid);
/* disc.c */
int  mesh_conf_load(const char *dir);
int  mtrust_parse(const char *text, size_t len, trust_t *t, const uint8_t master[32]);
int  mtrust_apply(const char *text, size_t len, const char *from);
int member_name_ok(const char *s);
member_t *member_by_ed(const uint8_t ed[32]);
member_t *member_by_x(const uint8_t x[32]);
member_t *member_by_name(const char *name);
member_t *member_find(const char *s);                   /* alias.c: machine specified by a human / AI: prefer the name, then the alias (reject shared aliases) */
const char *member_miss(const char *s);                 /* Reason lookup failed (alias shared by multiple machines -> list them) */
const char *alias_of(const uint8_t ed[32], const char *sep);
void alias_load(void);
void alias_ctl(buf_t *o, const char *args);
rec_t *rec_by_ed(const uint8_t ed[32]);
void disc_rec_in(int from, const char *line, size_t n);
void disc_on_up(int i);
void disc_tick(void);
void targets_sync(void);
void disc_pendq(int from, const uint8_t *pl, size_t n);   /* Reachable node: query signed with the master key -> return the member list pending approval */
void disc_penda(int from, const uint8_t *pl, size_t n);   /* Requester: collect replies from each reachable node */
void disc_pend_tick(void);
void hints_load(void);                                   /* Read <dir>/peers; if missing, start with old addresses from the member list */
void hint_note(const uint8_t ed[32], const char *addr);  /* Record / update a reachable address (addr NULL = delete) */
const char *hint_addr(const uint8_t ed[32]);
const char *hint_addr6(const uint8_t ed[32]);
void hint_note6(const uint8_t ed[32], const char *addr6);   /* Same as above for IPv6 */
size_t hints_text(char *o, size_t cap, const char *only);   /* only: include only these names (space- or comma-separated), NULL = all */
int  hint_import(const char *line, int64_t seq);                       /* Import changed fallback addresses for a missing member */
int  rel_installer(void);                                /* Current manifest's join scripts are cached */
int  rel_keeps(void);                                    /* Room to keep packages for other machines */
const char *my_feats(void);                              /* Features advertised by this machine (one may be omitted for testing) */
int  has_feat(const uint8_t ed[32], const char *f);      /* The peer (or this machine) advertised support for this feature */
int  ed_relay(const uint8_t ed[32]);                      /* Reachable node: declared itself reachable in its record or has an address in the member list (seed hint) */
/* qual.c: reachability self-check */
void qual_tick(void);
void qual_uprobe_in(int from, const uint8_t *pl, size_t n);   /* Test inbound UDP for a peer: send 'Q' + secret to the address it supplied */
void qual_uprobe_got(const uint8_t *pl, size_t n);           /* This machine received 'Q' + secret over UDP */
/* punch.c: punching (STUN queries a reachable node's /whoami for the mapping, endpoints go into position records, both sides dial simultaneously in the same time window) */
void punch_tick(void);
int  punch_conn_ready(int i);
int  link_punch(int fd, const uint8_t ed[32], const char *addr);   /* link.c */
int  conn_new_udp(int us, int init, const uint8_t ed[32], const char *addr);   /* link.c: UDP link (KCP session us-1); the initiator supplies ed */
void conn_feed(int i, const uint8_t *b, size_t n);       /* link.c: bytes received on the link (read from TCP / delivered by KCP) */
void punch_udp_reply(const char *from, const char *addr); /* punch.c: reply to a UDP mapping query */
void punch_who_ans(int from, const char *addr);          /* punch.c: mapping queried over an existing link (punching link = mapping of the punching port) */
/* udp.c */
void udp_sync(void);
void udp_io(void);
void udp_tick(void);
int  udp_active(void);
int  udp_dial(const uint8_t ed[32], const char *addr);
void udp_send_conn(int i);
long udp_backlog(int i);                                 /* Unsent bytes queued in KCP for a UDP link (approximate; excludes bytes in flight; 0 for TCP links) */
void udp_free(int s);
void udp_raw(const char *addr, const void *b, size_t n);                             /* Punching link connected: if this machine is the responder, start waiting for the handshake; 1 = handled */
void udp_diag(int s, char *out, size_t cap);           /* UDP link diagnostics: packets received, time since the last packet, KCP backlog / retransmissions */
int  me_seed(void);                                      /* Previously reachable (this machine is in the address book) / old seed with an address in the member list: skip the observation period and accept check-ins immediately */
void upnp_tick(void);                                    /* upnp.c */
/* rel.c: release artifacts + self-upgrade */
long ver_cmp(const char *a, const char *b);
void rel_set_args(char *const *argv);                    /* Full command line (pass through unchanged when restarting into the new version) */
int  rel_url(char *out, size_t cap, const char *repo, const char *ver, const char *asset, unsigned k);
void rel_start(void);
void rel_tick(void);
void rel_saw(const char *ver);
void rel_poll_add(pfd_t *p, int *np, int *map);          /* map 4000 */
void rel_io(int code, short rev);
int  pkg_accept(const char *req, char *why, size_t wcap);   /* pkg service: return the local fd to pass to the connectivity layer */
void pkg_poll_add(pfd_t *p, int *np, int *map);          /* map starts at 5000 */
void pkg_io(int k, short rev);
void http_take(int fd, const char *req, size_t n, const char *peer);       /* Read-only HTTP: GET received on the listening port */
void http_tick(void);
void join_line(char *out, size_t cap);                    /* app.c: source and join command, - for configured repository, empty if neither is available */
const char *upnp_lan_ip(void);
void qual_probe_in(int from, const uint8_t *pl, size_t n);   /* A peer asked this machine to test its port */
void qual_probe_ans(int from, const uint8_t *pl, size_t n);  /* Result of a test this machine requested from a peer */
int  probe_dial(const char *addr, const uint8_t x[32], int from, int ans);   /* link.c: dial addr on behalf of from, verify the peer's identity via handshake; return the result in an ans frame */
int  link_hold(int fd, const uint8_t ed[32], const char *addr);   /* link.c: outbound link to keep the mapping (fd already dialed from the punching port) */
void link_accept(int lfd);                                /* link.c: accept an inbound connection (also used by the mapped entry listener) */
/* map.c: public mapping (a node behind full-cone NAT maintains its own IPv4 mapping as a public entry point) */
/* dht.c: DHT fallback (BEP44) */
#define DHT_FIND_MS    20000
#define DHT_REFRESH_MS (45 * 60000)
int64_t dht_tick(int lonely, const member_t *target);    /* Deferred until timestamp, 0 for attempted, -1 if disabled */
int  dns_tick(int discover);                              /* dnsseed.c: on loss of connectivity, query TXT records for the conf dnsseed domain */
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
/* pass.c pass module (pure logic, design-v3 section 0, rule 11) */
int  pass_parse(const char *text, size_t len, const uint8_t master[32], pass_t *p, char *why, size_t wcap);   /* Verify signature + parse; 0 = success */
/* Can who use this pass to access node (NULL = check network admission only) and use svc ("sh" / "port:<n>", NULL = skip service check)? 0 = allowed */
int  pass_allows(const pass_t *p, const uint8_t who[32], const uint8_t node[32], const char *svc, int64_t now_s, char *why, size_t wcap);
int  pass_grant(const pass_t *p, const uint8_t who[32], const uint8_t node[32], const char *req, int64_t now_s, char *why, size_t wcap);   /* PG_*, <0 = denied */
/* svc.c service layer: initiator (x25519 public key rs verified by handshake) requests a service with a request and pass -> local fd (nonblocking); -1 = denied (reason in why)
 *   Set who to the initiator's ed25519 public key (from the pass) */
int  svc_open(const uint8_t rs[32], const char *req, const char *pass, size_t plen, uint8_t who[32], char *why, size_t wcap);
/* sh.c: sh service */
int  sh_accept(const char *forced, char *why, size_t wcap);   /* New session -> local fd handed to the connectivity layer; forced: restricted command (cmd line in pass), NULL = use the engineer's command */
void sh_poll_add(pfd_t *p, int *np, int *map);           /* map IDs start at 3000 */
/* events.c: events (watch / wait / alerts) */
void events_tick(void);
void events_text(buf_t *o, long since, int json);
long events_last(void);
int  events_check(const char *name, const char *cond, const char *val, char *out, size_t cap);
int  cmd_watch(const char *dir, int json, int notify);
int  cmd_alerts(const char *dir, const char *what);
int  cmd_wait(const char *dir, const char *name, const char *cond, const char *val, int tmo);
/* info.c: read-only remote inspection */
int  info_accept(const char *req, char *why, size_t wcap);
void info_poll_add(pfd_t *p, int *np, int *map);         /* map IDs start at 9000 */
void info_io(int k, short rev);
void info_tick(void);
void log_tail(buf_t *o, int lines, const char *key);
/* file.c: file transfer */
enum { FILE_NAME_CAP = 300 };  /* File service header, including the terminating NUL */
int  file_accept(const char *root, int drop, const pass_t *scope, char *why, size_t wcap);   /* root: restrict access to this directory (NULL = unrestricted); drop: only allow uploading new files into it */
void file_poll_add(pfd_t *p, int *np, int *map);         /* map IDs start at 8000 */
void file_io(int k, short rev);
void file_tick(void);
int  cmd_send(const char *dir, const char *local, const char *who, const char *rpath, int json);
int  cmd_pull(const char *dir, const char *local, const char *who, const char *rpath, int json);
/* A non-NULL send_data uploads bytes, including an empty file. Otherwise
 * include the verified content as base64. out replaces CLI stdout. */
int  file_agent(const char *dir, const char *who, const char *grant, const char *task, const char *name,
                const uint8_t *send_data, size_t send_size, size_t limit, buf_t *out);
/* bench.c: speed test service */
int  bench_accept(const char *req, char *why, size_t wcap);
void bench_poll_add(pfd_t *p, int *np, int *map);        /* map IDs start at 7000 */
void bench_io(int k, short rev);
void bench_tick(void);
void sh_io(int code, short rev);
void sh_tick(void);
int  cmd_sh(int argc, char **argv);
int  ctl_open_detail(const char *dir, const char *target, const char *req, int64_t deadline, char *why, size_t cap);
extern int file_wait_seconds;
int  ctl_open(const char *dir, const char *target, const char *req);   /* app.c: open a stream to the peer's service via the daemon on this machine, return fd; reason already printed on failure */
int  ctl_open_raw(const char *dir);                      /* app.c: connect to the daemon's control port on this machine */
/* join.c: deployment */
void join_code(const uint8_t ed[32], char out[8]);       /* Join code XXX-XXX */
/* kdf.c: password-based key derivation (same as passkey.py) */
int  scrypt_kdf(const uint8_t *pw, size_t pn, const uint8_t *salt, size_t sn, uint32_t N, int r, int p, uint8_t *out, size_t dk);
int  passphrase_seed(const char *phrase, const char *label, uint8_t seed[32]);
int  cmd_join3(int argc, char **argv);
int  cmd_run(int argc, char **argv);
void path_ensure(void);
int  cmd_user(int argc, char **argv);
int  cmd_tui(const char *dir);
int  rel_successor(void);                                 /* rel.c: this process is the trial instance taking over after an upgrade */
const char *my_info(void);                               /* disc.c: this machine's platform|hostname|OS|model */                           /* tui.c: terminal UI for custhub without arguments */                     /* custhub user add|del|ls */                                  /* Add the command to PATH at service startup (only for the copy in the installation directory) */
int  cmd_remove3(int argc, char **argv);
const char *node_default(void);                          /* Default node directory (use the user-mode directory if installed in user mode) */
#define PASSSLOTS 8              /* Passes stored on this machine: <directory>/pass, pass.1 ... pass.7 */
int  pass_load(const uint8_t *dst, const char *svc, char *buf, size_t cap, char *reason, size_t rcap);   /* Initiator: pick a pass valid for dst + service (dst NULL: any unexpired pass); return 0 if none */
int  pass_store(const char *text, size_t len, char *slot, size_t scap);       /* Save in <directory>: replace a pass with the same subject and scope, otherwise use an empty slot / expired pass / earliest-expiring pass; 0 = success */
size_t pass_sign(const uint8_t who[32], const char *tos, const char *svc, const char *cmd, const char *dir, const char *mode, double hours, char *text, size_t cap, int64_t *until, char *why, size_t wcap);   /* key.c: ask the master key in ssh-agent to sign a pass, then verify it locally; return 0 if signing is unavailable */
#define PASSAUTO_H 0             /* Validity in hours of a pass automatically signed for this machine when the master key is unlocked and no suitable pass exists (0 = forever) */
int  cmd_pass_local(int argc, char **argv, int json);              /* custhub pass [file]: install / list passes on this machine (via the daemon on this machine) */
void pass_text(buf_t *o, const char *one, size_t olen, int json);  /* Pass overview (used by the daemon) */
/* app.c */
void ctl_accept(void);
void ctl_io(int qi);
int  cmd_connect(const char *dir, const char *target, const char *port);
int  cmd_ls(const char *dir);
int  cmd_ctl(const char *dir, const char *line);
void ls_text(buf_t *o, int local);                       /* local: control port on this machine (include aliases); omit aliases for queries from other machines (info:ls) */
void ping_text(buf_t *o, const uint8_t ed[32]);          /* custhub ping: all links to the peer, their latencies, and the link currently in use */
void netcheck_text(buf_t *o);
const char *cap_name(int v4, int v6, int punch, int json);   /* app.c: capability name (v4: 0 = none / 1 = static public IP / 2 = mapped public IP) */
void netcheck_json(buf_t *o);
void netcheck_scoped_json(buf_t *o);
#define LOG_DEFAULT_LINES 100
void ping_json(buf_t *o, const uint8_t ed[32]);
void inventory_text(buf_t *o, int json);
int  targets_resolve(const char *expr, char *out, size_t cap);   /* app.c: target expression -> list of names */
int  cmd_exec(int argc, char **argv);                    /* exec.c */
int  cmd_info(const char *dir, const char *target, const char *req);   /* app.c: read-only remote inspection */                 /* custhub inventory: basic information for all machines (from position records, without connecting to the machines) */                            /* custhub netcheck: network status on this machine */
void punch_desc(char *tcp, char *udp, size_t cap);       /* punch.c: descriptions of mapping lookup results for TCP / UDP punching */
void net_watch(void);
void punch_reset(void);
int  ip_priv(const char *h);                             /* punch.c: private / CGNAT / 0.x addresses */
/* nat.c: NAT type detection */
void nat_tick(void);
void nat_reset(void);
void nat_send_alt(const char *addr, const uint8_t *m, size_t n);
void nat_text(buf_t *o);
const char *nat_code(int t);
int  nat_parse(const char *s);
const char *nat_short(int t);
void nat_alloc_judge(const int *lp, const int *mp, int n, char *code, size_t ccap, char *out, size_t ocap);                                  /* punch.c: network changed, immediately recheck mappings and retry punching */
void upnp_reset(void);
void upnp_repair(void);                                  /* upnp.c: mapping exists but connect-back fails: delete it and request a new one */                                   /* upnp.c: network changed, rediscover the router and recreate mappings */                                    /* link.c: immediately recheck and reconnect when the network on this machine changes (address change) */

#endif
