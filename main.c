/* custhub(v3) 的命令行入口; 测试脚本里本机编的那份叫 ./mesh, 是同一个程序
 *   keygen <目录>              生成节点钥匙 <目录>/node.key(已有就不动), 打印公钥
 *   pub <目录>                 打印公钥
 *   run <目录>                 跑网络守护(读 <目录>/conf、trust)
 *   connect <目录> <名字> <端口> 标准输入输出接到对方本机端口(给 ssh ProxyCommand 用)
 *   ls <目录>                  本机视角的网络状态
 *   ctl <目录> "<一行命令>"     直接对本机网络守护说一句(TRUST / TRUSTPUT / PENDQ, 管理脚本用)
 *   sh <目录> <名字> [-- 命令…]  到对方的 shell(交互, 或跑一条命令、退出码原样带回); 要通行证里有 sh
 *   join --github 仓库 | --seed 文件     接入(装进安装目录、注册服务、报到、显示接入码); remove 卸载
 *   code <目录>                本机接入码
 *   pass <目录> --to … --svc … [--for …] [--hours N] [--out 文件]
 *                              签发通行证(主钥匙在 ssh-agent 里), 见 key.c
 *   passcheck <通行证> <主公钥文件> <用的人公钥> <进哪台|-> <服务|-> <现在(秒)>
 *                              单独考通行证模块: 打印 "ok" 或拒绝原因(测试用) */
#include "mesh.h"
#include "vendor/monocypher-ed25519.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static int is_node_dir(const char *d)                    /* 有 conf 或 node.key 的目录 */
{
    char p[1300]; FILE *f;
    snprintf(p, sizeof p, "%s/conf", d); if ((f = fopen(p, "rb"))) { fclose(f); return 1; }
    snprintf(p, sizeof p, "%s/node.key", d); if ((f = fopen(p, "rb"))) { fclose(f); return 1; }
    return 0;
}

/* forward ip [机器 [号]]: 问守护各台的地址(IPv4 + IPv6); show = 打印出来并补"本机有转发"的那些, 否则补列出来的全部(开转发前)
 *   "补" = 回环网卡上没有的加上(平台层: macOS 用 sudo 问一次密码; Linux / Windows 守护自己会加, 这里多试一次无妨) */
static int fwd_ip_cli(const char *dir, const char *who, int n, int show)
{
    static char out[16384]; char l[80], why[300], need[600] = ""; size_t nl = 0;
    if (n > 1) snprintf(l, sizeof l, "FWD ip %s %d", who, n); else snprintf(l, sizeof l, "FWD ip %s", who);
    if (ctl_req(dir, l, out, sizeof out) < 0) { if (show) fprintf(stderr, "连不上本机节点(%s)\n", dir); return 1; }
    if (!strncmp(out, "ERR", 3)) { if (show) fputs(out, stderr); return 1; }
    if (show) fputs(out, stdout);
    char *sv = NULL;
    for (char *ln = m_tok(out, "\n", &sv); ln; ln = m_tok(NULL, "\n", &sv)) {
        if (show && !strstr(ln, "本机有转发")) continue;
        char *s2 = NULL;
        for (char *t = m_tok(ln, " ", &s2); t; t = m_tok(NULL, " ", &s2))
            if ((!strncmp(t, "127.", 4) || (!strncmp(t, "fd", 2) && strchr(t, ':'))) && nl + strlen(t) + 2 < sizeof need)
                nl += (size_t)snprintf(need + nl, sizeof need - nl, "%s%s", nl ? " " : "", t);
    }
    if (need[0] && p_lo_addr(need, 1, why, sizeof why)) { fprintf(stderr, "本机回环网卡加地址没成功: %s\n", why); return 1; }
    return 0;
}

/* 开到局域网设备的转发前: 问那台机器给这个设备的号(lanid:IP:端口, 凭这个设备的 port 通行证); 拿不到 0 */
static int fwd_lanid(const char *dir, const char *who, const char *svc)
{
    char req[120], b[64] = ""; const char *c = strrchr(svc, ':'); int p[1];
    if (!c) return 0;
    long first = strtol(c + 1, NULL, 10); p[0] = (int)first;
    snprintf(req, sizeof req, "lanid:%.*s:%d", (int)(c - svc), svc, p[0]);
    int fd = ctl_open(dir, who, req);
    if (fd < 0) return 0;
    size_t k = 0; long r;
    while (k < sizeof b - 1 && (r = p_recv(fd, b + k, sizeof b - 1 - k)) > 0) k += (size_t)r;
    b[k] = 0; p_close(fd);
    int n = 0;
    return sscanf(b, "lanid %d", &n) == 1 && n >= 2 && n <= 254 ? n : 0;
}

int cmd_mesh(int argc, char **argv)
{
    argv = p_args_utf8(argc, argv);
    int JSON = 0;                                        /* --json(除了 exec 自己处理): 给脚本 / AI 的结构化输出 */
    if (argc > 1 && strcmp(argv[1], "exec")) {
        int w = 1;
        for (int r = 1; r < argc; r++) { if (!strcmp(argv[r], "--json")) JSON = 1; else argv[w++] = argv[r]; }
        argc = w; argv[argc] = NULL;
    }
    p_private_files();                                   /* 钥匙、令牌、通行证、日志: 只有自己能读写 */
    const char *c = argc > 1 ? argv[1] : "";
    /* sh / connect / ls / code 的节点目录可以省: 第一个参数不是节点目录就用默认的(用户模式装过就用它) */
    static char *av2[64];
    if (argc >= 2 && argc < 62 && (!strcmp(c, "sh") || !strcmp(c, "connect") || !strcmp(c, "ls") || !strcmp(c, "code") || !strcmp(c, "line") || !strcmp(c, "ping") || !strcmp(c, "netcheck") || !strcmp(c, "bench") || !strcmp(c, "send") || !strcmp(c, "pull") || !strcmp(c, "inventory") || !strcmp(c, "exec") || !strcmp(c, "log") || !strcmp(c, "watch") || !strcmp(c, "wait") || !strcmp(c, "alerts") || !strcmp(c, "expose") || !strcmp(c, "forward") || !strcmp(c, "dht") || !strcmp(c, "dns") || !strcmp(c, "alias")) &&
        (argc == 2 || !is_node_dir(argv[2]))) {
        av2[0] = argv[0]; av2[1] = argv[1]; av2[2] = (char *)node_default();
        for (int i = 2; i < argc; i++) av2[i + 1] = argv[i];
        argc++; av2[argc] = NULL; argv = av2;
    }
    if (argc == 1 && p_tty_raw(1)) { p_tty_raw(0); return cmd_tui(node_default()); }   /* 不带参数 + 在终端里: 界面 */
    if (argc <= 3 && !strcmp(c, "tui")) return cmd_tui(argc == 3 ? argv[2] : node_default());
    char p[300], b64[48];
    if (argc == 3 && (!strcmp(c, "keygen") || !strcmp(c, "pub"))) {
        if (!strcmp(c, "keygen")) {                      /* 目录没有就建(连上一级), 只给自己 */
            char par[1200]; snprintf(par, sizeof par, "%s", argv[2]);
            char *sl = strrchr(par, '/'), *bs = strrchr(par, '\\'); if (bs > sl) sl = bs;
            if (sl && sl != par) { *sl = 0; p_mkdir(par); }
            p_mkdir(argv[2]); p_private_dir(argv[2]);
        }
        snprintf(p, sizeof p, "%s/node.key", argv[2]);
        int have = ident_load(p, &G.id) == 0;
        if (!have && (strcmp(c, "keygen") || ident_new(p, &G.id))) { fprintf(stderr, "%s 失败\n", p); return 1; }
        b64_encode(G.id.ed, 32, b64);
        printf("%s\n", b64);
        return 0;
    }
    if (argc == 3 && !strcmp(c, "run")) { p_run_prepare(argv[2]); path_ensure(); return mesh_run(argv[2]); }
    if (argc == 2 && !strcmp(c, "run")) { p_run_prepare(node_default()); path_ensure(); return cmd_run(0, argv + 2); }   /* 默认安装目录下的 node */
    if (argc == 3 && !strcmp(c, "ls")) return cmd_ls(argv[2]);
    if (argc == 5 && !strcmp(c, "connect")) return cmd_connect(argv[2], argv[3], argv[4]);
    if (argc == 4 && !strcmp(c, "ctl")) return cmd_ctl(argv[2], argv[3]);
    if (argc == 8 && !strcmp(c, "passcheck")) return cmd_passcheck(argv + 2);
    if (!strcmp(c, "pass")) return cmd_pass_local(argc - 2, argv + 2);
    if (argc == 8 && !strcmp(c, "scrypt")) {             /* 测试用: scrypt 口令 盐 N r p 长度 → 十六进制 */
        uint8_t o[128]; size_t dk = (size_t)atoi(argv[7]);
        if (dk > sizeof o || scrypt_kdf((const uint8_t *)argv[2], strlen(argv[2]), (const uint8_t *)argv[3], strlen(argv[3]),
                                         (uint32_t)atol(argv[4]), atoi(argv[5]), atoi(argv[6]), o, dk)) return 1;
        for (size_t i = 0; i < dk; i++) printf("%02x", o[i]);
        printf("\n"); return 0;
    }
    if (argc == 2 && !strcmp(c, "masterpub")) {          /* 测试用: 环境变量 CUSTHUB_PASSPHRASE 的口令 → 主公钥(同 passkey.py pub) */
        uint8_t seed[32], sk[64], pk[32]; const char *ph = getenv("CUSTHUB_PASSPHRASE");
        if (!ph || passphrase_seed(ph, "ssh", seed)) { fprintf(stderr, "口令不对: 至少 8 个词\n"); return 1; }
        crypto_ed25519_key_pair(sk, pk, seed);
        uint8_t kb[51]; char b[100]; b64_encode(kb, ssh_keyblob(pk, kb), b);
        printf("ssh-ed25519 %s custhub-master\n", b); return 0;
    }
    if (argc == 3 && !strcmp(c, "line")) {               /* 新机器的一行接入命令(问守护: 它知道谁现在可达) */
        static char b[1024]; int fd = ctl_open_raw(argv[2]);
        if (fd < 0 || p_send(fd, "LINE\n", 5) != 5) { fprintf(stderr, "连不上本机守护\n"); return 1; }
        size_t n = 0; long r; while (n < sizeof b - 1 && (r = p_recv(fd, b + n, sizeof b - 1 - n)) > 0) n += (size_t)r;
        p_close(fd); b[n] = 0;
        char *nl = strchr(b, '\n'); if (!nl) { fprintf(stderr, "守护没给(旧版本?)\n"); return 1; }
        *nl = 0; fprintf(stderr, "%s\n", strcmp(b, "-") ? b : "(网里没有可达的 0.3.11 以上的机器, 用 GitHub 的; Win7 用不了)");
        fputs(nl + 1, stdout); return 0;
    }
    if (argc == 4 && !strcmp(c, "ping")) {               /* 到某台的各条链路、延迟、现在走哪条; 每秒一次, 共 4 次(--json 只要一次) */
        char l[120]; snprintf(l, sizeof l, "PING %s%s", argv[3], JSON ? " json" : "");
        if (JSON) return cmd_ctl(argv[2], l);
        for (int k = 0; k < 4; k++) { if (k) { p_sleep_ms(1000); printf("\n"); } if (cmd_ctl(argv[2], l)) return 1; fflush(stdout); }
        return 0;
    }
    if (!strcmp(c, "dns") && argc == 3) return cmd_ctl(argv[2], "DNS");
    if (!strcmp(c, "alias") && argc >= 3) {              /* 外号: custhub alias [<机器> <外号>… | del <外号> | del <机器> <外号>…] [--json] */
        char l[1200]; size_t ll;
        if (argc == 3) return cmd_ctl(argv[2], JSON ? "ALIAS json" : "ALIAS ls");
        if (!strcmp(argv[3], "del") && argc >= 5) ll = (size_t)snprintf(l, sizeof l, "ALIAS del");
        else if (argc >= 5 && strcmp(argv[3], "del")) {
            const char *by = getenv("CUSTHUB_BY");          /* 谁加的: CUSTHUB_BY=ai / human; 没写时 AI 代理的环境(Claude Code 的 CLAUDECODE)算 AI */
            int ai = by ? !strcmp(by, "ai") : getenv("CLAUDECODE") != NULL;
            ll = (size_t)snprintf(l, sizeof l, "ALIAS add %s", ai ? "ai" : "human");
        } else { fprintf(stderr, "用法: custhub alias                       列出外号\n      custhub alias <机器> <外号>…        起外号(机器可以写名字或已有外号)\n      custhub alias del <外号>            删掉这个外号(挂在几台上的都删)\n      custhub alias del <机器> <外号>…    只删这台的\n"); return 2; }
        for (int i = !strcmp(argv[3], "del") ? 4 : 3; i < argc && ll < sizeof l - 1; i++) {
            if (strchr(argv[i], ' ') || strchr(argv[i], '\t')) { fprintf(stderr, "外号里不能有空格: %s\n", argv[i]); return 2; }
            ll += (size_t)snprintf(l + ll, sizeof l - ll, " %s", argv[i]);
        }
        if (ll >= sizeof l - 1) { fprintf(stderr, "太长了\n"); return 2; }
        char out[4096];
        if (ctl_req(argv[2], l, out, sizeof out) < 0) return 1;
        if (!strncmp(out, "ERR ", 4)) { fputs(out + 4, stderr); return 1; }   /* 错误进 stderr, 退出码 1 */
        if (!out[0]) { fprintf(stderr, "本机守护不认 ALIAS(版本太旧? 等它自动升级)\n"); return 1; }
        fputs(out, stdout); return 0;
    }   /* DNS TXT 兜底: 状态 + 建议的记录 */
    if (!strcmp(c, "dht") && argc >= 3) {                /* DHT 兜底: custhub dht(本机发布状态) / dht get <名字> / dht selftest */
        if (argc == 3) return cmd_ctl(argv[2], "DHT");
        if (argc == 4 && !strcmp(argv[3], "selftest")) return cmd_dht_selftest();
        if (argc == 5 && !strcmp(argv[3], "get")) {
            static char t[MAXTEXT]; int fd = ctl_open_raw(argv[2]); size_t n = 0; long r;
            if (fd < 0 || p_send(fd, "TRUST\n", 6) != 6) return 1;
            while (n < sizeof t - 1 && (r = p_recv(fd, t + n, sizeof t - 1 - n)) > 0) n += (size_t)r;
            p_close(fd); t[n] = 0;
            char *sv = NULL;
            for (char *ln = m_tok(t, "\n", &sv); ln; ln = m_tok(NULL, "\n", &sv)) {
                char k[8], nm[32], kb[48]; uint8_t ed[32];
                if (sscanf(ln, "%7s %31s %47s", k, nm, kb) == 3 && (!strcmp(k, "relay") || !strcmp(k, "node")) && !strcmp(nm, argv[4]) && b64_decode(kb, strlen(kb), ed, 32) == 32)
                    return cmd_dht_get(ed, nm);
            }
            fprintf(stderr, "名单里没有 %s\n", argv[4]); return 1;
        }
        fprintf(stderr, "用法: custhub dht              本机在 DHT 里的发布状态\n       custhub dht get <名字>     从公共 DHT 查这台的入口(不经 custhub 网络)\n       custhub dht selftest       用临时钥匙往公共 DHT 放一条再取回来, 看通不通\n"); return 2;
    }
    if (!strcmp(c, "expose") && argc >= 3) {             /* 服务转发, 服务端: custhub expose [del] [<端口 | 局域网IP:端口>] */
        char l[200];
        if (argc == 3) return cmd_ctl(argv[2], "EXPOSE");
        if (argc == 4 && strcmp(argv[3], "del")) { snprintf(l, sizeof l, "EXPOSE add %s", argv[3]); return cmd_ctl(argv[2], l); }
        if (argc == 5 && !strcmp(argv[3], "del")) { snprintf(l, sizeof l, "EXPOSE del %s", argv[4]); return cmd_ctl(argv[2], l); }
        fprintf(stderr, "用法: custhub expose <端口 | 端口列表 | sunshine | 局域网IP:端口>   开放给别人经 custhub forward 用(TCP、UDP 都算)\n"
                        "       端口列表: 47998-48000,48010; sunshine = 串流整套(47984,47989,47998-48000,48002,48010)\n"
                        "       custhub expose del <同上>   收回\n       custhub expose            列出\n"); return 2;
    }
    if (!strcmp(c, "forward") && argc >= 3) {            /* 服务转发, 访客: custhub forward <本地端口> <机器> <端口 | 局域网IP:端口> [--udp | --both] [--lan] */
        char l[400]; int lan = 0, w = 3, bad = 0; const char *pr = "";
        for (int k = 3; k < argc; k++) {
            if (!strcmp(argv[k], "--lan")) lan = 1;
            else if (!strcmp(argv[k], "--axis-udp") || !strcmp(argv[k], "--udp") || !strcmp(argv[k], "--both")) {
                const char *mode = !strcmp(argv[k], "--axis-udp") ? AXIS_UDP_REQ : !strcmp(argv[k], "--udp") ? "udp:" : "both:";
                if (*pr && strcmp(pr, mode) && (!strcmp(pr, AXIS_UDP_REQ) || !strcmp(mode, AXIS_UDP_REQ))) bad = 1;
                pr = mode;
            }
            else { bad |= strlen(argv[k]) > 90 || strpbrk(argv[k], " \t\r\n") != NULL; argv[w++] = argv[k]; }
        }
        argc = w;
        const char *h = lan ? "0.0.0.0" : "@";          /* "@" = 那台机器的地址(守护算) */
        if (!strcmp(pr, AXIS_UDP_REQ) && (argc != 6 || !strcmp(argv[3], "sunshine") || !strcmp(argv[5], "sunshine"))) bad = 1;
        if (bad) argc = 0;
        if (argc == 3) return cmd_ctl(argv[2], "FWD");
        if ((argc == 4 || argc == 5) && !strcmp(argv[3], "ip")) return fwd_ip_cli(argv[2], argc == 5 ? argv[4] : "", 0, 1);
        if (argc == 5 && !strcmp(argv[3], "del")) { snprintf(l, sizeof l, "FWD del %s", argv[4]); return cmd_ctl(argv[2], l); }
        if (argc == 5 && !strcmp(argv[3], "sunshine")) {
            if (!lan) fwd_ip_cli(argv[2], argv[4], 1, 0);
            snprintf(l, sizeof l, "FWD add %s:sunshine %s sunshine", h, argv[4]); return cmd_ctl(argv[2], l);
        }
        if (argc == 6 && (atoi(argv[3]) > 0 || argv[3][0] == '[')) {
            int at = strchr(argv[3], ':') != NULL;      /* 本地写了 IP:端口 / [IPv6]:端口 */
            char hh[16]; snprintf(hh, sizeof hh, "%s", h);
            if (!lan && !at) {
                int n = 1;
                if (strchr(argv[5], ':')) {             /* 对方局域网里的设备: 用那台机器给它的号 */
                    n = fwd_lanid(argv[2], argv[4], argv[5]);
                    if (!n) { fprintf(stderr, "拿不到 %s 给局域网设备 %s 的号(它要在线、版本要报 lanid、你要有这个设备的 port 通行证)。\n  也可以本地写 IP:端口 指定地址, 如 127.0.0.1:%s\n", argv[4], argv[5], argv[3]); return 1; }
                    snprintf(hh, sizeof hh, "@%d", n);
                }
                fwd_ip_cli(argv[2], argv[4], n, 0);
            }
            snprintf(l, sizeof l, "FWD add %s%s%s %s %s%s", at ? "" : hh, at ? "" : ":", argv[3], argv[4], pr, argv[5]); return cmd_ctl(argv[2], l);
        }
        fprintf(stderr, "用法: custhub forward <本地端口> <机器> <端口 | 局域网IP:端口> [--udp | --both | --axis-udp] [--lan]   连本机端口 = 连那台的服务(常驻)\n"
                        "       默认同时听那台机器的两个固定地址 127.a.b.1 和 fd…::1(局域网设备是 .N / ::N, 号由那台机器发; 每台机器上都一样)\n"
                        "       同一端口可以同时转给好几台 / 好几个设备; 串流软件这类只认 IP 的填这个地址\n"
                        "       端口可写列表 / 区间(47998-48000,48010), 本地和对方个数一样; 默认 TCP, --udp 只转 UDP, --both 两样都转\n"
                        "       --axis-udp 试验转发，两端需支持 AXIS，每个 UDP 数据报最多 1199 字节\n"
                        "       本地写 IP:端口 = 只听指定地址(如 127.0.0.1:8080、[::1]:8080); --lan: 听所有地址(0.0.0.0 和 ::), 本机局域网里的别的设备也能用\n"
                        "       custhub forward sunshine <机器> [--lan]   串流整套(Moonlight 连 Sunshine): TCP 47984,47989,48010 + UDP 47998-48000,48002,48010\n"
                        "       custhub forward ip [机器]   各台机器(和用到的它的设备)的地址\n"
                        "       custhub forward del <本地端口 | 列表 | IP:端口 | 机器 | sunshine>   收回\n       custhub forward            列出\n"); return 2;
    }
    if (argc == 3 && !strcmp(c, "netcheck")) return cmd_ctl(argv[2], JSON ? "NETCHECK json" : "NETCHECK");
    if (argc == 4 && !strcmp(c, "netcheck")) return cmd_info(argv[2], argv[3], JSON ? "info:netcheck:json" : "info:netcheck");   /* 看别的机器的 netcheck(只读; 要 info 或 sh 通行证) */
    if (argc >= 3 && !strcmp(c, "log")) {                /* custhub log [名字] [--grep 关键字] [--lines 行数]: 不给名字 = 本机 */
        const char *who = NULL, *key = ""; int lines = 100;
        for (int k = 3; k < argc; k++) {
            if (!strcmp(argv[k], "--grep") && k + 1 < argc) key = argv[++k];
            else if (!strcmp(argv[k], "--lines") && k + 1 < argc) lines = atoi(argv[++k]);
            else if (argv[k][0] != '-' && !who) who = argv[k];
            else { fprintf(stderr, "用法: custhub log [名字] [--grep 关键字] [--lines 行数]\n"); return 2; }
        }
        char ek[200]; size_t el = 0;                     /* 关键字里的空格、% 编码一下(请求按空格分段) */
        for (const char *c2 = key; *c2 && el < sizeof ek - 4; c2++) { if (*c2 == ' ') { memcpy(ek + el, "%20", 3); el += 3; } else if (*c2 == '%') { memcpy(ek + el, "%25", 3); el += 3; } else ek[el++] = *c2; }
        ek[el] = 0;
        char rq[300];
        if (!who) { snprintf(rq, sizeof rq, "LOG %d %s", lines, ek); return cmd_ctl(argv[2], rq); }
        snprintf(rq, sizeof rq, "info:log:%d:%s", lines, ek);
        return cmd_info(argv[2], who, rq);
    }
    if (argc == 3 && !strcmp(c, "inventory")) return cmd_ctl(argv[2], JSON ? "INV json" : "INV");   /* 所有机器的基本信息(系统、机型、版本、能力、本机到它怎么连) */
    if (argc >= 4 && !strcmp(c, "exec")) return cmd_exec(argc - 2, argv + 2);
    if (argc == 4 && !strcmp(c, "alerts")) return cmd_alerts(argv[2], argv[3]);   /* custhub alerts on|off|status */
    if (argc >= 3 && !strcmp(c, "watch")) {              /* custhub watch [--json] [--notify] */
        int nt = 0; for (int k = 3; k < argc; k++) { if (!strcmp(argv[k], "--notify")) nt = 1; else { fprintf(stderr, "用法: custhub watch [--json] [--notify]\n"); return 2; } }
        return cmd_watch(argv[2], JSON, nt);
    }
    if (argc >= 5 && !strcmp(c, "wait")) {               /* custhub wait <名字> <条件> [值] [--timeout 秒] */
        const char *val = NULL; int tmo = 600, k = 5;
        if (k < argc && strcmp(argv[k], "--timeout")) val = argv[k++];
        if (k + 1 < argc && !strcmp(argv[k], "--timeout")) { tmo = atoi(argv[k + 1]); k += 2; }
        if (k != argc || (!strcmp(argv[4], "version") && !val)) { fprintf(stderr, "用法: custhub wait <名字> <online|offline|reachable|direct|version 版本> [--timeout 秒]\n"); return 2; }
        return cmd_wait(argv[2], argv[3], argv[4], val, tmo);
    }
    if (argc == 6 && !strcmp(c, "send")) return cmd_send(argv[2], argv[3], argv[4], argv[5], JSON);   /* custhub send 本机文件 A-2 对方路径 */
    if (argc == 6 && !strcmp(c, "pull")) return cmd_pull(argv[2], argv[3], argv[4], argv[5], JSON);   /* custhub pull 本机路径 A-2 对方文件 */
    int VIA_RELAY = 0;
    if (!strcmp(c, "bench")) { int w = 2; for (int r = 2; r < argc; r++) { if (!strcmp(argv[r], "--via-relay")) VIA_RELAY = 1; else argv[w++] = argv[r]; } argc = w; argv[argc] = NULL; }
    if ((argc == 4 || argc == 5) && !strcmp(c, "bench")) {   /* 测速: 上传、下载各测几秒(默认 5), 走平常的流(同样的加密、额度、选路); 没有直连默认不测(--via-relay 才测) */
        int secs = argc == 5 ? atoi(argv[4]) : 5; if (secs < 1 || secs > 60) secs = 5;
        const char *rp = VIA_RELAY ? "relay+" : "";
        char l[120]; snprintf(l, sizeof l, "PING %s", argv[3]);
        if (!JSON && cmd_ctl(argv[2], l)) return 1;
        static uint8_t z[65536]; memset(z, 0, sizeof z);
        char rq[40]; snprintf(rq, sizeof rq, "%sbench:up", rp);
        int fd = ctl_open(argv[2], argv[3], rq);   /* 上传: 往对方灌, 对方收下就扔 */
        if (fd < 0) return 1;
        int64_t t0 = now_ms(), sent = 0;
        while (now_ms() - t0 < (int64_t)secs * 1000) { long w = p_send(fd, z, sizeof z); if (w <= 0) break; sent += w; }
        double up = sent / ((now_ms() - t0) / 1000.0) / 1048576.0;
        p_close(fd);
        snprintf(rq, sizeof rq, "%sbench:dn:%d", rp, secs);
        fd = ctl_open(argv[2], argv[3], rq);               /* 下载: 对方尽力发, 收到底为止 */
        if (fd < 0) return 1;
        int64_t got = 0, t1 = 0; long r;
        while ((r = p_recv(fd, z, sizeof z)) > 0) { if (!t1) t1 = now_ms(); got += r; }
        double dn = t1 ? got / ((now_ms() - t1) / 1000.0 + 0.001) / 1048576.0 : 0;
        p_close(fd);
        if (JSON) printf("{\"name\":\"%s\",\"secs\":%d,\"up_mbps\":%.2f,\"down_mbps\":%.2f,\"up_bytes\":%lld,\"down_bytes\":%lld}\n", argv[3], secs, up, dn, (long long)sent, (long long)got);
        else printf("上传 %.2f MB/s(%lld MB / %d 秒, 含发送缓冲, 略偏高)\n下载 %.2f MB/s(%lld MB)\n", up, (long long)(sent >> 20), secs, dn, (long long)(got >> 20));
        return 0;
    }   /* 本机网络状况: 入站、UPnP、IPv6、打洞、各直连延迟 */
    if (argc == 3 && !strcmp(c, "code")) {               /* 本机接入码 */
        snprintf(p, sizeof p, "%s/node.key", argv[2]);
        char code[8];
        if (ident_load(p, &G.id)) return cmd_ctl(argv[2], "CODE");   /* 钥匙只有 root 能读: 问守护 */
        join_code(G.id.ed, code); printf("%s\n", code); return 0;
    }
    /* 要 root / 管理员的命令: 不是就自己换成 sudo 重跑(会问密码); 用户模式装的(管理电脑)不用 */
    int user_inst = strstr(node_default(), p_user_dir()) == node_default();
    int want_root = !strcmp(c, "join") || !strcmp(c, "remove") || !strcmp(c, "user") || (!strcmp(c, "key") && !user_inst);
    for (int i = 2; i < argc; i++) if (!strcmp(argv[i], "--user") || !strcmp(argv[i], "--dir")) want_root = 0;   /* --dir: 指定了自己的节点目录(测试 / 第一次建网) */
    if (!strcmp(c, "remove") && user_inst) want_root = 0;
    if (want_root && !p_is_admin() && !getenv("CUSTHUB_HOME") && !(argc >= 3 && !strcmp(c, "user") && !strcmp(argv[2], "ls"))) {
        p_elevate(argc, argv);
        fprintf(stderr, "custhub %s 要 root / 管理员权限: %s\n", c, strncmp(CH_PLAT, "win", 3) ? "用 sudo custhub …" : "用\"以管理员身份运行\"的终端");
        return 1;
    }
    if (!strcmp(c, "user")) return cmd_user(argc - 2, argv + 2);
    if (!strcmp(c, "join")) return cmd_join3(argc - 2, argv + 2);
    if (!strcmp(c, "key")) return cmd_key(argc - 2, argv + 2);
    if (!strcmp(c, "remove")) return cmd_remove3(argc - 2, argv + 2);
    if (argc == 2 && !strcmp(c, "version")) { printf("custhub %s %s\n", CH_VERSION, CH_PLAT); return 0; }
    if (argc >= 4 && !strcmp(c, "sh")) return cmd_sh(argc - 2, argv + 2);
    int all = argc >= 3 && !strcmp(c, "help") && !strcmp(argv[2], "all");
    FILE *o = !strcmp(c, "help") ? stdout : stderr;
    fprintf(o, "custhub %s(%s)\n\n"
            "接入 / 卸载\n"
            "  custhub join                      接入网络(装好、注册服务、加进 PATH、显示接入码)\n"
            "  custhub remove                    卸载(服务、PATH、安装目录一起撤)\n\n"
            "日常\n"
            "  custhub ls                        网里有谁、通不通\n"
            "  custhub alias [<机器> <外号>…]    给机器起外号(公司电脑、盒子…; 只存本机), 填机器名的地方都认; alias del <外号> 删\n"
            "  custhub sh <机器>                 打开对方终端\n"
            "  custhub sh <机器> -- <命令>       在对方跑一条命令, 退出码原样带回\n"
            "  custhub connect <机器> <端口>     接到对方本机端口(可给 ssh 当 ProxyCommand)\n"
            "  custhub pass <文件>               装上别人发给你的通行证\n"
            "  custhub pass                      看本机有哪些通行证、到哪天过期\n\n"
            "本机账号(要 root, 不是 root 会自动 sudo)\n"
            "  custhub user add <账号>           让这个账号不用 root 也能用 custhub(加进 custhub 组)\n"
            "  custhub user del <账号> | ls      移出 / 列出\n\n"
            "管理员(要主钥匙)\n"
            "  custhub key unlock | lock | status         解锁 / 上锁主钥匙\n"
            "  custhub key pending                        待批准的机器(带接入码)\n"
            "  custhub key approve <接入码> <名字>        批准并起名\n"
            "  custhub key remove <名字>                  移出网络\n"
            "  custhub line                               新机器的一行接入命令(从网里一台可达机器 http 下载, Win7 也能装)\n"
            "  custhub ping <名字>                        到这台的各条直连(TCP / UDP)、延迟、现在走哪条\n"
            "  custhub netcheck                           本机网络状况: 入站、UPnP、IPv6、打洞、各直连延迟\n"
            "  custhub send <本机文件> <名字> <对方路径>     发文件过去(对方路径是目录就放进去); 断了再执行一次会续传\n"
            "  custhub pull <本机路径> <名字> <对方文件>     把对方的文件拉过来(本机路径是目录就放进去); 同上\n"
            "  custhub inventory [--json]                  所有机器的基本信息(系统、机型、版本、能力、本机到它怎么连), 不连机器\n"
            "  custhub exec <目标> [--json] [--timeout 秒] -- 命令…   多台并行跑一条命令; 目标: 名字 / A-2,A-7 / @all @online @win @win7 @linux @android @mac\n"
            "  custhub netcheck <名字>                     看别的机器的网络状况(只读; 要 info 或 sh 通行证)\n"
            "  custhub log [名字] [--grep 关键字] [--lines 行数]   看日志(不给名字 = 本机; 别的机器要 info 或 sh 通行证)\n"
            "  custhub watch [--json] [--notify]           持续看事件(上线、离线、版本、能力、直连); --notify 离线太久、版本卡住、能力变差时弹通知\n"
            "  custhub alerts on|off|status                这台电脑、当前用户: 登录时自动后台看着, 有问题弹通知\n"
            "  custhub wait <名字> <online|offline|reachable|direct|version 版本> [--timeout 秒]   等到条件成立(返回 0), 超时返回 4\n"
            "  custhub expose <端口[列表] | sunshine | 局域网IP:端口>   开放本机服务(或本机局域网里的设备)给别人转发; expose del 收回; expose 列出\n"
            "  custhub forward <本地端口> <名字> <端口 | 局域网IP:端口> [--udp | --both | --axis-udp] [--lan]   连本机端口 = 连那台的服务(常驻; 要它的 port 通行证)\n"
            "  custhub forward sunshine <名字> [--lan]     串流整套端口(Moonlight 连那台的 Sunshine, TCP + UDP)\n"
            "  custhub forward ip [名字]                  各台机器的地址(IPv4 + IPv6, forward 默认听它们, 串流软件填它)\n"
            "  custhub forward del <本地端口 | 名字> | forward   收回 / 列出\n"
            "  custhub dns                                  DNS TXT 兜底: 状态, 和该往自己域名里放的 TXT 记录\n"
            "  custhub dht [get <名字> | selftest]          本机在公共 DHT 的发布状态 / 从 DHT 查某台入口(网络不通时的兜底) / 测 DHT 通不通\n"
            "  custhub bench <名字> [秒] [--via-relay]    到这台的上传 / 下载速度(要有它的 shell 通行证; 默认各 5 秒; 没有直连默认不测)\n"
            "  custhub key pass --to <机器,…> [--for <人>] [--svc \"sh file info port:N\"] [--hours 2(0 = 永久)]\n"
            "                                             签通行证; 不写 --for 是给自己, 直接生效\n"
            "                                             写 --for 时存成 <人>.pass, 发给对方\n\n"
            "其他\n"
            "  custhub                           不带参数: 终端界面(列表、开 shell、通行证; 解锁后批准、签证、新客户接入)\n"
            "  custhub version | code | help [all]\n", CH_VERSION, CH_PLAT);
    if (all) fprintf(o, "\n不常用\n"
            "  custhub join --github 仓库 | --seed 文件 [--user]   指定种子; --user 用户模式(装在家目录, 不要 root)\n"
            "  custhub run [节点目录]                系统服务跑的就是它\n"
            "  custhub keygen <目录> | pub <目录>     生成 / 打印节点钥匙\n"
            "  custhub key ls                         名单\n"
            "  custhub key seed | sign-trust | release …   第一次建网、发版(见 README)\n"
            "  以上命令都可以在最前面写节点目录(测试用), 或 custhub key --dir <目录> …\n");
    return strcmp(c, "help") ? 2 : 0;
}

/* custhub pass [--dir 目录] [文件]: 带文件 = 装上别人发来的通行证; 不带 = 列出本机的。都经本机守护(custhub 组的账号也能用) */
int cmd_pass_local(int argc, char **argv)
{
    const char *dir = NULL, *file = NULL;
    for (int i = 0; i < argc; i++) {
        if (!strcmp(argv[i], "--dir") && i + 1 < argc) dir = argv[++i];
        else if (!file && argv[i][0] != '-') file = argv[i];
        else { fprintf(stderr, "用法: custhub pass [文件]\n  带文件: 装上别人发给你的通行证; 不带: 列出本机的通行证\n"
                               "  (给别人签通行证是 custhub key pass)\n"); return 2; }
    }
    if (!dir) dir = node_default();
    static char t[PASSMAX + 1], line[PASSMAX * 2 + 32];
    if (file) {
        long n = m_read(file, t, sizeof t);
        if (n <= 0) { fprintf(stderr, "读不了 %s\n", file); return 1; }
        int k = snprintf(line, sizeof line, "PASSPUT ");
        b64_encode((const uint8_t *)t, (size_t)n, line + k);
    } else snprintf(line, sizeof line, "PASSLS");
    return cmd_ctl(dir, line);
}
int cmd_passcheck(char **a)
{
    static char t[PASSMAX + 2], mk[512];
    static pass_t P;
    uint8_t master[32], who[32], node[32];
    char why[80];
    long n = m_read(a[0], t, sizeof t);
    if (n < 0 || m_read(a[1], mk, sizeof mk) < 0 || ssh_pub(mk, master) ||
        b64_decode(a[2], strlen(a[2]), who, 32) != 32 || (strcmp(a[3], "-") && b64_decode(a[3], strlen(a[3]), node, 32) != 32)) {
        fprintf(stderr, "参数不对\n"); return 2;
    }
    if (pass_parse(t, n < 0 ? 0 : (size_t)n, master, &P, why, sizeof why)) { printf("%s\n", why); return 1; }
    if (!strncmp(a[4], "grant:", 6)) {                   /* 服务层的判断: 放行到什么程度 */
        int g = pass_grant(&P, who, strcmp(a[3], "-") ? node : NULL, a[4] + 6, atoll(a[5]), why, sizeof why);
        if (g < 0) { printf("%s\n", why); return 1; }
        printf("ok%s\n", g == PG_CMD ? " cmd" : g == PG_DIR ? " dir" : g == PG_DROP ? " drop" : "");
        return 0;
    }
    if (pass_allows(&P, who, strcmp(a[3], "-") ? node : NULL, strcmp(a[4], "-") ? a[4] : NULL, atoll(a[5]), why, sizeof why)) {
        printf("%s\n", why); return 1;
    }
    printf("ok\n");
    return 0;
}
