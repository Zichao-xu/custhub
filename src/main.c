/* CLI entry point for custhub(v3); the build compiled on this machine is called ./mesh in test scripts, but is the same program
 *   keygen <dir>              Generate node key <dir>/node.key (leave it unchanged if present), print the public key
 *   pub <dir>                 Print the public key
 *   run <dir>                 Run the network daemon (reads <dir>/conf and trust)
 *   connect <dir> <name> <port> Connect stdin/stdout to the peer's local port (for ssh ProxyCommand)
 *   ls <dir>                  Network status as seen from this machine
 *   ctl <dir> "<one-line command>" Send a command directly to this machine's network daemon (TRUST / TRUSTPUT / PENDQ, for admin scripts)
 *   sh <dir> <name> [-- command...] Open a shell on the peer (interactive or run one command and return its exit code unchanged); requires sh in the pass
 *   join --github repo | --seed file     Join (install into the installation directory, register the service, check in, show the join code); remove uninstalls
 *   code <dir>                This machine's join code
 *   pass <dir> --to ... --svc ... [--for ...] [--hours N] [--out file]
 *                              Issue a pass (master key in ssh-agent), see key.c
 *   passcheck <pass> <master public key file> <user public key> <target machine|-> <service|-> <now(seconds)>
 *                              Test the pass module in isolation: print "ok" or the reason for rejection (for tests) */
#include "mesh.h"
#include "vendor/monocypher-ed25519.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static int is_node_dir(const char *d)                    /* Directory containing conf or node.key */
{
    char p[1300]; FILE *f;
    snprintf(p, sizeof p, "%s/conf", d); if ((f = fopen(p, "rb"))) { fclose(f); return 1; }
    snprintf(p, sizeof p, "%s/node.key", d); if ((f = fopen(p, "rb"))) { fclose(f); return 1; }
    return 0;
}

/* forward ip [machine [ID]]: ask the daemon for each machine's addresses (IPv4 + IPv6); show = print them and add missing ones with forwards on this machine, otherwise add all missing addresses listed (before enabling forwarding)
 *   "Add missing" = add addresses absent from the loopback interface (platform layer: macOS prompts once for a password via sudo; on Linux / Windows the daemon adds them itself, so retrying here is harmless) */
static int fwd_ip_cli(const char *dir, const char *who, int n, int show)
{
    static char out[16384]; char l[80], why[300], need[600] = ""; size_t nl = 0;
    if (n > 1) snprintf(l, sizeof l, "FWD ip %s %d", who, n); else snprintf(l, sizeof l, "FWD ip %s", who);
    if (ctl_req(dir, l, out, sizeof out) < 0) { if (show) fprintf(stderr, T("cannot reach the local node (%s)\n"), dir); return 1; }
    if (!strncmp(out, "ERR", 3)) { if (show) fputs(out, stderr); return 1; }
    if (show) fputs(out, stdout);
    char *sv = NULL;
    for (char *ln = m_tok(out, "\n", &sv); ln; ln = m_tok(NULL, "\n", &sv)) {
        if (show && !strstr(ln, T("  has forwards"))) continue;
        char *s2 = NULL;
        for (char *t = m_tok(ln, " ", &s2); t; t = m_tok(NULL, " ", &s2))
            if ((!strncmp(t, "127.", 4) || (!strncmp(t, "fd", 2) && strchr(t, ':'))) && nl + strlen(t) + 2 < sizeof need)
                nl += (size_t)snprintf(need + nl, sizeof need - nl, "%s%s", nl ? " " : "", t);
    }
    if (need[0] && p_lo_addr(need, 1, why, sizeof why)) { fprintf(stderr, T("cannot add addresses to the loopback interface: %s\n"), Tx(why)); return 1; }
    return 0;
}

/* Before forwarding to a LAN device: ask the machine for the ID it assigned to the device (lanid:IP:port, using the device's port pass); return 0 if unavailable */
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
    if (argc > 1 && !strcmp(argv[1], "mcp")) {
        p_private_files();
        return cmd_mcp(argc - 2, argv + 2);
    }
    int JSON = 0;                                        /* --json (except exec, which handles it itself): structured output for scripts / AI */
    if (argc > 1 && strcmp(argv[1], "exec")) {
        int w = 1;
        for (int r = 1; r < argc; r++) { if (!strcmp(argv[r], "--json")) JSON = 1; else argv[w++] = argv[r]; }
        argc = w; argv[argc] = NULL;
    }
    int js = JSON; for (int i = 1; i < argc && strcmp(argv[i], "--"); i++) js |= !strcmp(argv[i], "--json");
    if (!js && !(argc > 1 && !strcmp(argv[1], "run"))) lang_init();       /* the daemon and --json speak English */
    p_private_files();                                   /* Keys, tokens, passes, logs: only the owner can read and write */
    const char *c = argc > 1 ? argv[1] : "";
    if (!strcmp(c, "send") || !strcmp(c, "pull")) {
        int w = 2;
        for (int r = 2; r < argc; r++) {
            if (!strcmp(argv[r], "--wait")) {
                char *end = NULL;
                long s = ++r < argc ? strtol(argv[r], &end, 10) : 0;
                if (file_wait_seconds || s <= 0 || s > INT32_MAX || *end) { fprintf(stderr, T("bad arguments\n")); return 2; }
                file_wait_seconds = (int)s; continue;
            }
            if (strcmp(argv[r], "--grant") && strcmp(argv[r], "--task")) { argv[w++] = argv[r]; continue; }
            const char **field = !strcmp(argv[r], "--task") ? &file_task_id : &file_grant_id;
            if (*field || ++r >= argc || !grant_id_ok(argv[r])) { fprintf(stderr, "%s\n", T("bad grant")); return 2; }
            *field = argv[r];
        }
        if (file_wait_seconds && !file_grant_id) { fprintf(stderr, "%s\n", T("bad grant")); return 2; }
        argc = w; argv[w] = NULL;
    }
    if (!strcmp(c, "lang")) {
        if (JSON) lang_init();
        return cmd_lang(argc, argv, JSON);
    }
    /* The node directory is optional for sh / connect / ls / code: if the first argument is not a node directory, use the default (prefer the user-mode installation if present) */
    static char *av2[64];
    if (argc >= 2 && argc < 62 && (!strcmp(c, "sh") || !strcmp(c, "connect") || !strcmp(c, "ls") || !strcmp(c, "code") || !strcmp(c, "line") || !strcmp(c, "ping") || !strcmp(c, "netcheck") || !strcmp(c, "bench") || !strcmp(c, "send") || !strcmp(c, "pull") || !strcmp(c, "capabilities") || !strcmp(c, "files") || !strcmp(c, "receipt") || !strcmp(c, "device") || !strcmp(c, "hash") || !strcmp(c, "inventory") || !strcmp(c, "exec") || !strcmp(c, "log") || !strcmp(c, "watch") || !strcmp(c, "wait") || !strcmp(c, "alerts") || !strcmp(c, "expose") || !strcmp(c, "forward") || !strcmp(c, "dht") || !strcmp(c, "dns") || !strcmp(c, "alias")) &&
        (argc == 2 || !is_node_dir(argv[2]))) {
        av2[0] = argv[0]; av2[1] = argv[1]; av2[2] = (char *)node_default();
        for (int i = 2; i < argc; i++) av2[i + 1] = argv[i];
        argc++; av2[argc] = NULL; argv = av2;
    }
    if (argc == 1 && p_tty_raw(1)) { p_tty_raw(0); return cmd_tui(node_default()); }   /* No arguments + running in a terminal: show the UI */
    if (argc <= 3 && !strcmp(c, "tui")) return cmd_tui(argc == 3 ? argv[2] : node_default());
    char p[300], b64[48];
    if (argc == 3 && (!strcmp(c, "keygen") || !strcmp(c, "pub"))) {
        if (!strcmp(c, "keygen")) {                      /* Create the directory and its parent if missing, with owner-only access */
            char par[1200]; snprintf(par, sizeof par, "%s", argv[2]);
            char *sl = strrchr(par, '/'), *bs = strrchr(par, '\\'); if (bs > sl) sl = bs;
            if (sl && sl != par) { *sl = 0; p_mkdir(par); }
            p_mkdir(argv[2]); p_private_dir(argv[2]);
        }
        snprintf(p, sizeof p, "%s/node.key", argv[2]);
        int have = ident_load(p, &G.id) == 0;
        if (!have && (strcmp(c, "keygen") || ident_new(p, &G.id))) { fprintf(stderr, T("%s failed\n"), p); return 1; }
        b64_encode(G.id.ed, 32, b64);
        printf("%s\n", b64);
        return 0;
    }
    if (argc == 3 && !strcmp(c, "run")) { p_run_prepare(argv[2]); path_ensure(); return mesh_run(argv[2]); }
    if (argc == 2 && !strcmp(c, "run")) { p_run_prepare(node_default()); path_ensure(); return cmd_run(0, argv + 2); }   /* node under the default installation directory */
    if (argc == 3 && !strcmp(c, "ls")) return cmd_ls(argv[2]);
    if (argc == 5 && !strcmp(c, "connect")) return cmd_connect(argv[2], argv[3], argv[4]);
    if (argc == 4 && !strcmp(c, "ctl")) return cmd_ctl(argv[2], argv[3]);
    if (argc == 8 && !strcmp(c, "passcheck")) return cmd_passcheck(argv + 2);
    if (!strcmp(c, "pass")) return cmd_pass_local(argc - 2, argv + 2, JSON);
    if (argc == 8 && !strcmp(c, "scrypt")) {             /* For tests: scrypt password salt N r p length -> hex */
        uint8_t o[128]; size_t dk = (size_t)atoi(argv[7]);
        if (dk > sizeof o || scrypt_kdf((const uint8_t *)argv[2], strlen(argv[2]), (const uint8_t *)argv[3], strlen(argv[3]),
                                         (uint32_t)atol(argv[4]), atoi(argv[5]), atoi(argv[6]), o, dk)) return 1;
        for (size_t i = 0; i < dk; i++) printf("%02x", o[i]);
        printf("\n"); return 0;
    }
    if (argc == 2 && !strcmp(c, "masterpub")) {          /* For tests: passphrase from the CUSTHUB_PASSPHRASE environment variable -> master public key (same as passkey.py pub) */
        uint8_t seed[32], sk[64], pk[32]; const char *ph = getenv("CUSTHUB_PASSPHRASE");
        if (!ph || passphrase_seed(ph, "ssh", seed)) { fprintf(stderr, T("bad passphrase: at least 8 words\n")); return 1; }
        crypto_ed25519_key_pair(sk, pk, seed);
        uint8_t kb[51]; char b[100]; b64_encode(kb, ssh_keyblob(pk, kb), b);
        printf("ssh-ed25519 %s custhub-master\n", b); return 0;
    }
    if (argc == 3 && !strcmp(c, "line")) {               /* One-line join command for a new machine (ask the daemon, which knows who is currently reachable) */
        static char b[1024];
        if (ctl_req(argv[2], "LINE", b, sizeof b) < 0) { fprintf(stderr, T("cannot reach the local daemon\n")); return 1; }
        char *nl = strchr(b, '\n'); if (!nl) { fprintf(stderr, T("the daemon gave none (old version?)\n")); return 1; }
        if (!nl[1]) { fprintf(stderr, "%s\n", T("Use custhub join --seed custhub3.seed with a trusted file")); return 1; }
        *nl = 0; fprintf(stderr, "%s\n", strcmp(b, "-") ? b : T("(no reachable machine on 0.3.11 or later, using GitHub; does not work on Win7)"));
        fputs(nl + 1, stdout); return 0;
    }
    if (argc == 4 && !strcmp(c, "ping")) {               /* Show all links to a machine, their latencies, and the link in use; once per second, 4 times total (once with --json) */
        char l[120]; snprintf(l, sizeof l, "PING %s%s", argv[3], JSON ? " json" : "");
        if (JSON) return cmd_ctl(argv[2], l);
        for (int k = 0; k < 4; k++) { if (k) { p_sleep_ms(1000); printf("\n"); } if (cmd_ctl(argv[2], l)) return 1; fflush(stdout); }
        return 0;
    }
    if (!strcmp(c, "dns") && argc == 3) return cmd_ctl(argv[2], "DNS");
    if (!strcmp(c, "alias") && argc >= 3) {              /* Alias: custhub alias [<machine> <alias>... | del <alias> | del <machine> <alias>...] [--json] */
        char l[1200]; size_t ll;
        if (argc == 3) return cmd_ctl(argv[2], JSON ? "ALIAS json" : "ALIAS ls");
        if (!strcmp(argv[3], "del") && argc >= 5) ll = (size_t)snprintf(l, sizeof l, "ALIAS del");
        else if (argc >= 5 && strcmp(argv[3], "del")) {
            const char *by = getenv("CUSTHUB_BY");          /* Who added it: CUSTHUB_BY=ai / human; if unset, count an AI agent environment (CLAUDECODE for Claude Code) as AI */
            int ai = by ? !strcmp(by, "ai") : getenv("CLAUDECODE") != NULL;
            ll = (size_t)snprintf(l, sizeof l, "ALIAS add %s", ai ? "ai" : "human");
        } else { fprintf(stderr, T("usage: custhub alias                       list aliases\n"
                 "      custhub alias <machine> <alias>...    add aliases (the machine by name or existing alias)\n"
                 "      custhub alias del <alias>             delete this alias (from every machine that has it)\n"
                 "      custhub alias del <machine> <alias>...  delete it from this machine only\n")); return 2; }
        for (int i = !strcmp(argv[3], "del") ? 4 : 3; i < argc && ll < sizeof l - 1; i++) {
            if (strchr(argv[i], ' ') || strchr(argv[i], '\t')) { fprintf(stderr, T("an alias cannot contain spaces: %s\n"), argv[i]); return 2; }
            ll += (size_t)snprintf(l + ll, sizeof l - ll, " %s", argv[i]);
        }
        if (ll >= sizeof l - 1) { fprintf(stderr, T("too long\n")); return 2; }
        char out[4096];
        if (ctl_req(argv[2], l, out, sizeof out) < 0) return 1;
        if (!strncmp(out, "ERR ", 4)) { fputs(out + 4, stderr); return 1; }   /* Errors go to stderr, exit code 1 */
        if (!out[0]) { fprintf(stderr, T("the local daemon does not know ALIAS (old version? wait for its upgrade)\n")); return 1; }
        fputs(out, stdout); return 0;
    }   /* DNS TXT fallback: status + suggested records */
    if (!strcmp(c, "dht") && argc >= 3) {                /* DHT fallback: custhub dht (this machine's publication status) / dht get <name> / dht selftest */
        if (argc == 3) return cmd_ctl(argv[2], "DHT");
        if (argc == 4 && !strcmp(argv[3], "selftest")) return cmd_dht_selftest();
        if (argc == 5 && !strcmp(argv[3], "get")) {
            static char t[MAXTEXT];
            if (ctl_req(argv[2], "TRUST", t, sizeof t) < 0) return 1;
            char *sv = NULL;
            for (char *ln = m_tok(t, "\n", &sv); ln; ln = m_tok(NULL, "\n", &sv)) {
                char k[8], nm[32], kb[48]; uint8_t ed[32];
                if (sscanf(ln, "%7s %31s %47s", k, nm, kb) == 3 && (!strcmp(k, "relay") || !strcmp(k, "node")) && !strcmp(nm, argv[4]) && b64_decode(kb, strlen(kb), ed, 32) == 32)
                    return cmd_dht_get(ed, nm);
            }
            fprintf(stderr, T("%s is not a member\n"), argv[4]); return 1;
        }
        fprintf(stderr, T("usage: custhub dht              what this machine publishes in the DHT\n"
                 "       custhub dht get <name>     look up a machine's entry in the public DHT (without the custhub network)\n"
                 "       custhub dht selftest       put a record with a temporary key into the public DHT and read it back\n")); return 2;
    }
    if (!strcmp(c, "expose") && argc >= 3) {             /* Service forwarding, server: custhub expose [del] [<port | LAN_IP:port>] */
        char l[200];
        if (argc == 3) return cmd_ctl(argv[2], "EXPOSE");
        if (argc == 4 && strcmp(argv[3], "del")) { snprintf(l, sizeof l, "EXPOSE add %s", argv[3]); return cmd_ctl(argv[2], l); }
        if (argc == 5 && !strcmp(argv[3], "del")) { snprintf(l, sizeof l, "EXPOSE del %s", argv[4]); return cmd_ctl(argv[2], l); }
        fprintf(stderr, T("usage: custhub expose <port | port list | sunshine | LAN-IP:port>   let others use it through custhub forward (TCP and UDP)\n"
                 "       port list: 47998-48000,48010; sunshine = game streaming set (47984,47989,47998-48000,48002,48010)\n"
                 "       custhub expose del <same as above>   withdraw\n"
                 "       custhub expose            list\n")); return 2;
    }
    if (!strcmp(c, "forward") && argc >= 3) {            /* Service forwarding, guest: custhub forward <local port> <machine> <port | LAN_IP:port> [--udp | --both] [--lan] */
        char l[400]; int lan = 0, w = 3, bad = 0; const char *pr = "";
        for (int k = 3; k < argc; k++) {
            if (!strcmp(argv[k], "--lan")) lan = 1; else if (!strcmp(argv[k], "--udp")) pr = "udp:"; else if (!strcmp(argv[k], "--both")) pr = "both:";
            else { bad |= strlen(argv[k]) > 90 || strpbrk(argv[k], " \t\r\n") != NULL; argv[w++] = argv[k]; }
        }
        argc = w;
        const char *h = lan ? "0.0.0.0" : "@";          /* "@" = that machine's address (computed by the daemon) */
        if (bad) argc = 0;
        if (argc == 3) return cmd_ctl(argv[2], "FWD");
        if ((argc == 4 || argc == 5) && !strcmp(argv[3], "ip")) return fwd_ip_cli(argv[2], argc == 5 ? argv[4] : "", 0, 1);
        if (argc == 5 && !strcmp(argv[3], "del")) { snprintf(l, sizeof l, "FWD del %s", argv[4]); return cmd_ctl(argv[2], l); }
        if (argc == 5 && !strcmp(argv[3], "sunshine")) {
            if (!lan) fwd_ip_cli(argv[2], argv[4], 1, 0);
            snprintf(l, sizeof l, "FWD add %s:sunshine %s sunshine", h, argv[4]); return cmd_ctl(argv[2], l);
        }
        if (argc == 6 && (atoi(argv[3]) > 0 || argv[3][0] == '[')) {
            int at = strchr(argv[3], ':') != NULL;      /* Local endpoint specified as IP:port / [IPv6]:port */
            char hh[16]; snprintf(hh, sizeof hh, "%s", h);
            if (!lan && !at) {
                int n = 1;
                if (strchr(argv[5], ':')) {             /* Device on the peer's LAN: use the ID assigned by that machine */
                    n = fwd_lanid(argv[2], argv[4], argv[5]);
                    if (!n) { fprintf(stderr, T("cannot get the number %s assigns to LAN device %s (it must be online, support lanid, and you need a port pass for the device).\n  You can also give a local IP:port, e.g. 127.0.0.1:%s\n"), argv[4], argv[5], argv[3]); return 1; }
                    snprintf(hh, sizeof hh, "@%d", n);
                }
                fwd_ip_cli(argv[2], argv[4], n, 0);
            }
            snprintf(l, sizeof l, "FWD add %s%s%s %s %s%s", at ? "" : hh, at ? "" : ":", argv[3], argv[4], pr, argv[5]); return cmd_ctl(argv[2], l);
        }
        fprintf(stderr, T("usage: custhub forward <local port> <machine> <port | LAN-IP:port> [--udp | --both] [--lan]   a local port that reaches a service on that machine (permanent)\n"
                 "       listens on the machine's two fixed addresses 127.a.b.1 and fd...::1 (LAN devices get .N / ::N, assigned by that machine; the same on every machine)\n"
                 "       one port can go to several machines / devices at once; use this address in software that only takes an IP\n"
                 "       ports may be lists / ranges (47998-48000,48010), as many local as remote; TCP by default, --udp for UDP only, --both for both\n"
                 "       local IP:port = listen on that address only (127.0.0.1:8080, [::1]:8080); --lan: listen on all addresses (0.0.0.0 and ::) so other LAN devices can use it\n"
                 "       custhub forward sunshine <machine> [--lan]   game streaming set (Moonlight to Sunshine): TCP 47984,47989,48010 + UDP 47998-48000,48002,48010\n"
                 "       custhub forward ip [machine]   addresses of the machines (and of their devices in use)\n"
                 "       custhub forward del <local port | list | IP:port | machine | sunshine>   remove\n"
                 "       custhub forward            list\n")); return 2;
    }
    if (!strcmp(c, "netcheck") || !strcmp(c, "log")) {
        for (int i = 3; i < argc; i++) if (!strcmp(argv[i], "--grant")) {
            if (i != 4 || argc != 6 || !grant_id_ok(argv[5])) {
                fprintf(stderr, "%s\n", T("bad grant")); return 2;
            }
            return grant_query(argv[2], argv[3], !strcmp(c, "log") ? GA_LOGS : GA_NET, argv[5], NULL, JSON, NULL);
        }
    }
    if (argc == 3 && !strcmp(c, "netcheck")) return cmd_ctl(argv[2], JSON ? "NETCHECK json" : "NETCHECK");
    if (argc == 4 && !strcmp(c, "netcheck")) return cmd_info(argv[2], argv[3], JSON ? "info:netcheck:json" : "info:netcheck");   /* View another machine's netcheck (read-only; requires an info or sh pass) */
    if (argc >= 3 && !strcmp(c, "log")) {                /* custhub log [name] [--grep keyword] [--lines count]: no name = this machine */
        const char *who = NULL, *key = ""; int lines = LOG_DEFAULT_LINES;
        for (int k = 3; k < argc; k++) {
            if (!strcmp(argv[k], "--grep") && k + 1 < argc) key = argv[++k];
            else if (!strcmp(argv[k], "--lines") && k + 1 < argc) lines = atoi(argv[++k]);
            else if (argv[k][0] != '-' && !who) who = argv[k];
            else { fprintf(stderr, T("usage: custhub log [name] [--grep keyword] [--lines count]\n")); return 2; }
        }
        char ek[200]; size_t el = 0;                     /* Encode spaces and % in the keyword (requests are split on spaces) */
        for (const char *c2 = key; *c2 && el < sizeof ek - 4; c2++) { if (*c2 == ' ') { memcpy(ek + el, "%20", 3); el += 3; } else if (*c2 == '%') { memcpy(ek + el, "%25", 3); el += 3; } else ek[el++] = *c2; }
        ek[el] = 0;
        char rq[300];
        if (!who) { snprintf(rq, sizeof rq, "LOG %d %s", lines, ek); return cmd_ctl(argv[2], rq); }
        snprintf(rq, sizeof rq, "info:log:%d:%s", lines, ek);
        return cmd_info(argv[2], who, rq);
    }
    if (argc == 3 && !strcmp(c, "inventory")) return cmd_ctl(argv[2], JSON ? "INV json" : "INV");   /* Basic information for all machines (OS, model, version, capabilities, how this machine connects to each) */
    if (argc >= 4 && !strcmp(c, "exec")) return cmd_exec(argc - 2, argv + 2);
    if (argc == 4 && !strcmp(c, "alerts")) return cmd_alerts(argv[2], argv[3]);   /* custhub alerts on|off|status */
    if (argc >= 3 && !strcmp(c, "watch")) {              /* custhub watch [--json] [--notify] */
        int nt = 0; for (int k = 3; k < argc; k++) { if (!strcmp(argv[k], "--notify")) nt = 1; else { fprintf(stderr, T("usage: custhub watch [--json] [--notify]\n")); return 2; } }
        return cmd_watch(argv[2], JSON, nt);
    }
    if (argc >= 5 && !strcmp(c, "wait")) {               /* custhub wait <name> <condition> [value] [--timeout seconds] */
        const char *val = NULL; int tmo = 600, k = 5;
        if (k < argc && strcmp(argv[k], "--timeout")) val = argv[k++];
        if (k + 1 < argc && !strcmp(argv[k], "--timeout")) { tmo = atoi(argv[k + 1]); k += 2; }
        if (k != argc || (!strcmp(argv[4], "version") && !val)) { fprintf(stderr, T("usage: custhub wait <name> <online|offline|reachable|direct|version X> [--timeout seconds]\n")); return 2; }
        return cmd_wait(argv[2], argv[3], argv[4], val, tmo);
    }
    if (!strcmp(c, "files")) {
        if (argc < 5 || argc > 6 || !grant_id_ok(argv[4]) ||
            (argc == 6 && !grant_cursor(argv[5]))) {
            fprintf(stderr, T("usage: custhub files <name> <grant> [cursor]\n")); return 2;
        }
        return grant_query(argv[2], argv[3], GA_LIST, argv[4], argc == 6 ? argv[5] : NULL, JSON, NULL);
    }
    if (!strcmp(c, "capabilities") || !strcmp(c, "device") || !strcmp(c, "receipt") || !strcmp(c, "hash")) {
        int hash = !strcmp(c, "hash"), receipt = !strcmp(c, "receipt");
        if (argc < 5 || argc > 6 || !grant_id_ok(argv[4]) ||
            (argc == 6 && !(receipt || hash)) || (hash && argc != 6) ||
            (receipt && argc == 6 && !grant_id_ok(argv[5]))) {
            fprintf(stderr, T("usage: custhub capabilities|device|receipt|hash <name> <grant> [task|file]\n")); return 2;
        }
        int action = hash ? GA_HASH : receipt ? GA_RECEIPT : !strcmp(c, "device") ? GA_STATUS : GA_CAPS;
        return grant_query(argv[2], argv[3], action, argv[4], argc == 6 ? argv[5] : receipt ? argv[4] : NULL, JSON, NULL);
    }
    if (argc == 6 && !strcmp(c, "send")) return cmd_send(argv[2], argv[3], argv[4], argv[5], JSON);   /* custhub send local_file A-2 remote_path */
    if (argc == 6 && !strcmp(c, "pull")) return cmd_pull(argv[2], argv[3], argv[4], argv[5], JSON);   /* custhub pull local_path A-2 remote_file */
    int VIA_RELAY = 0;
    if (!strcmp(c, "bench")) { int w = 2; for (int r = 2; r < argc; r++) { if (!strcmp(argv[r], "--via-relay")) VIA_RELAY = 1; else argv[w++] = argv[r]; } argc = w; argv[argc] = NULL; }
    if ((argc == 4 || argc == 5) && !strcmp(c, "bench")) {   /* Speed test: test upload and download for a few seconds each (default 5) over a regular stream (same encryption, quota, routing); skip by default without a direct link (requires --via-relay to test) */
        int secs = argc == 5 ? atoi(argv[4]) : 5; if (secs < 1 || secs > 60) secs = 5;
        const char *rp = VIA_RELAY ? "relay+" : "";
        char l[120]; snprintf(l, sizeof l, "PING %s", argv[3]);
        if (!JSON && cmd_ctl(argv[2], l)) return 1;
        static uint8_t z[65536]; memset(z, 0, sizeof z);
        char rq[40]; snprintf(rq, sizeof rq, "%sbench:up", rp);
        int fd = ctl_open(argv[2], argv[3], rq);   /* Upload: send data to the peer, which discards it on receipt */
        if (fd < 0) return 1;
        int64_t t0 = now_ms(), sent = 0;
        while (now_ms() - t0 < (int64_t)secs * 1000) { long w = p_send(fd, z, sizeof z); if (w <= 0) break; sent += w; }
        double up = sent / ((now_ms() - t0) / 1000.0) / 1048576.0;
        p_close(fd);
        snprintf(rq, sizeof rq, "%sbench:dn:%d", rp, secs);
        fd = ctl_open(argv[2], argv[3], rq);               /* Download: the peer sends as fast as possible; receive until the end */
        if (fd < 0) return 1;
        int64_t got = 0, t1 = 0; long r;
        while ((r = p_recv(fd, z, sizeof z)) > 0) { if (!t1) t1 = now_ms(); got += r; }
        double dn = t1 ? got / ((now_ms() - t1) / 1000.0 + 0.001) / 1048576.0 : 0;
        p_close(fd);
        if (JSON) printf("{\"name\":\"%s\",\"secs\":%d,\"up_mbps\":%.2f,\"down_mbps\":%.2f,\"up_bytes\":%lld,\"down_bytes\":%lld}\n", argv[3], secs, up, dn, (long long)sent, (long long)got);
        else printf(T("Upload %.2f MB/s (%lld MB / %d s, includes send buffers, slightly high)\nDownload %.2f MB/s (%lld MB)\n"), up, (long long)(sent >> 20), secs, dn, (long long)(got >> 20));
        return 0;
    }   /* This machine's network status: inbound connectivity, UPnP, IPv6, punching, latency of each direct link */
    if (argc == 3 && !strcmp(c, "code")) {               /* This machine's join code */
        snprintf(p, sizeof p, "%s/node.key", argv[2]);
        char code[8];
        if (ident_load(p, &G.id)) return cmd_ctl(argv[2], "CODE");   /* Only root can read the key: ask the daemon */
        join_code(G.id.ed, code); printf("%s\n", code); return 0;
    }
    /* Commands requiring root / administrator privileges: automatically rerun with sudo if unprivileged (prompts for a password); unnecessary for user-mode installations (admin machine) */
    int user_inst = strstr(node_default(), p_user_dir()) == node_default();
    int want_root = !strcmp(c, "join") || !strcmp(c, "remove") || !strcmp(c, "user") || (!strcmp(c, "key") && !user_inst);
    for (int i = 2; i < argc; i++) if (!strcmp(argv[i], "--user") || !strcmp(argv[i], "--dir")) want_root = 0;   /* --dir: custom node directory specified (tests / initial network setup) */
    if (!strcmp(c, "remove") && user_inst) want_root = 0;
    if (want_root && !p_is_admin() && !getenv("CUSTHUB_HOME") && !(argc >= 3 && !strcmp(c, "user") && !strcmp(argv[2], "ls"))) {
        p_elevate(argc, argv);
        fprintf(stderr, T("custhub %s needs root / administrator rights: %s\n"), c, strncmp(CH_PLAT, "win", 3) ? T("use sudo custhub ...") : T("use a terminal opened with \"Run as administrator\""));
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
    fprintf(o, "custhub %s (%s)\n\n", CH_VERSION, CH_PLAT);
    T_LINES(o,
                 "Join / leave\n"
                 "  custhub join                      join the network (installs, registers the service, adds to PATH, shows the join code)\n"
                 "  custhub remove                    uninstall (service, PATH and install directory)\n"
                 "\n"
                 "Everyday\n"
                 "  custhub ls                        who is in the network and whether they are up\n"
                 "  custhub lang [auto|en|zh|es|pt|fr|ru|ja]  display language (g in the terminal UI)\n"
                 "  custhub alias [<machine> <alias>...]  give machines aliases (local only), usable wherever a name is; alias del <alias> removes one\n"
                 "  custhub sh <machine>              open a terminal on it\n"
                 "  custhub sh <machine> -- <command> run one command there, exit code passed through\n"
                 "  custhub connect <machine> <port>  connect to a local port over there (works as an ssh ProxyCommand)\n"
                 "  custhub pass <file>               install a pass someone sent you\n"
                 "  custhub pass                      list the passes on this machine and when they expire\n"
                 "\n"
                 "Local accounts (root needed, sudo is used automatically)\n"
                 "  custhub user add <account>        let this account use custhub without root (adds it to the custhub group)\n"
                 "  custhub user del <account> | ls   remove / list\n"
                 "\n"
                 "Administrator (master key needed)\n"
                 "  custhub key unlock | lock | status         unlock / lock the master key\n"
                 "  custhub key pending                        machines waiting for approval (with join codes)\n"
                 "  custhub key approve <join code> <name>     approve and name a machine\n"
                 "  custhub key remove <name>                  remove from the network\n"
                 "  custhub line                               one-line join command for a new machine (downloads from a reachable member, works on Win7)\n"
                 "  custhub ping <name>                        every direct link to it (TCP / UDP), latency, and the one in use\n"
                 "  custhub netcheck                           network state here: inbound, UPnP, IPv6, punching, latency of direct links\n"
                 "  custhub send <local file> <name> <remote path>     send a file (into the path if it is a directory); run it again to resume\n"
                 "  custhub pull <local path> <name> <remote file>     fetch a file (into the path if it is a directory); same as above\n"
                 "  custhub inventory [--json]                  basics of every machine (system, model, version, capability, link from here), contacts none of them\n"
                 "  custhub exec <targets> [--json] [--timeout seconds] -- command...   run a command on several machines at once; targets: name / A-2,A-7 / @all @online @win @win7 @linux @android @mac\n"
                 "  custhub exec <targets> [--json] [--timeout seconds] --script <local script>   run a local script (sh / bash / python; .ps1 for Windows): no quoting, leaves no file behind\n"
                 "  custhub netcheck <name>                     network state of another machine (read-only; needs an info or sh pass)\n"
                 "  custhub log [name] [--grep keyword] [--lines count]   show the log (no name = this machine; others need an info or sh pass)\n"
                 "  custhub watch [--json] [--notify]           follow events (online, offline, version, capability, direct links); --notify pops up when one is offline too long, stuck on a version or loses capability\n"
                 "  custhub alerts on|off|status                for this user on this computer: watch in the background from login, notify on problems\n"
                 "  custhub wait <name> <online|offline|reachable|direct|version X> [--timeout seconds]   wait for a condition (returns 0), 4 on timeout\n"
                 "  custhub expose <port[list] | sunshine | LAN-IP:port>   let others forward to a local service (or a LAN device); expose del withdraws; expose lists\n"
                 "  custhub forward <local port> <name> <port | LAN-IP:port> [--udp | --both] [--lan]   a local port that reaches a service there (permanent; needs its port pass)\n"
                 "  custhub forward sunshine <name> [--lan]     game streaming ports (Moonlight to Sunshine there, TCP + UDP)\n"
                 "  custhub forward ip [name]                   addresses of the machines (IPv4 + IPv6; forward listens on them by default)\n"
                 "  custhub forward del <local port | name> | forward   remove / list\n"
                 "  custhub dns                                 DNS TXT fallback: state, and the TXT records to put in your domain\n"
                 "  custhub dht [get <name> | selftest]         what this machine publishes in the public DHT / look up an entry (fallback when isolated) / test the DHT\n"
                 "  custhub bench <name> [seconds] [--via-relay]   upload / download speed (needs its shell pass; 5 seconds each by default; not without a direct link)\n"
                 "  custhub key pass --to <machine,...> [--for <who>] [--svc \"sh file info port:N\"] [--hours 2 (0 = permanent)]\n"
                 "                                              sign a pass; without --for it is for yourself and active at once\n"
                 "                                              with --for it is saved as <who>.pass, send it over\n"
                 "\n"
                 "Other\n"
                 "  custhub                           no arguments: terminal interface (list, shells, passes; approve, sign and add machines once unlocked)\n"
                 "  custhub version | code | help [all]\n"
                 "  CUSTHUB_LANG=en|zh|es|pt|fr|ru|ja   display language (default: the system language; logs and --json are always English)\n");
    if (all) T_LINES(o, "\n"
                 "Scoped access for devices and agents (use --json to read results)\n"
                 "  custhub inventory --json\n"
                 "  custhub pass --json\n"
                 "  custhub mcp --grant ID [--grant ID ...] [--dir DIR] [--max-bytes N]\n"
                 "              [--http PORT --token-file FILE [--origin https://HOST]]\n"
                 "  custhub capabilities|device <name> <grant>\n"
                 "  custhub files <name> <grant> [cursor]\n"
                 "  custhub netcheck|log <name> --grant <grant>\n"
                 "  custhub send <local> <name> <remote> --grant <grant> [--task <task>] [--wait <seconds>]\n"
                 "  custhub pull <local> <name> <remote> --grant <grant> [--wait <seconds>]\n"
                 "  custhub receipt <name> <grant> [<task>]\n"
                 "  custhub hash <name> <grant> <file>\n"
                 "  custhub key pass --to <name> --path <dir> --grant read|write|rw|once\n"
                 "  custhub key pass --to <name> --svc photos --grant read|write\n"
                 "  custhub key pass --to <name> --svc status|info --grant read\n"
                 "  custhub key pass --to <name> --svc compute --grant hash\n"
                 "  custhub key revoke <name> <grant>\n"
                 "\n"
                 "Rarely needed\n"
                 "  custhub join --github repository | --seed file [--user]   choose the seed; --user = user mode (home directory, no root)\n"
                 "  custhub run [node directory]           what the system service runs\n"
                 "  custhub keygen <dir> | pub <dir>       create / print a node key\n"
                 "  custhub key ls                         member list\n"
                 "  custhub key seed | sign-trust | release ...   first network, releases (see README)\n"
                 "  All commands accept a node directory as the first argument (for tests), or custhub key --dir <dir> ...\n");
    return strcmp(c, "help") ? 2 : 0;
}

/* custhub pass [--dir dir] [file]: with a file = install a pass sent by someone else; without one = list passes on this machine. Both go through this machine's daemon (also available to accounts in the custhub group) */
int cmd_pass_local(int argc, char **argv, int json)
{
    const char *dir = NULL, *file = NULL;
    for (int i = 0; i < argc; i++) {
        if (!strcmp(argv[i], "--dir") && i + 1 < argc) dir = argv[++i];
        else if (!file && argv[i][0] != '-') file = argv[i];
        else { fprintf(stderr, T("usage: custhub pass [file]\n"
                 "  with a file: install a pass someone sent you; without: list the passes on this machine\n"
                 "  (to sign a pass for someone else: custhub key pass)\n")); return 2; }
    }
    if (!dir) dir = node_default();
    static char t[PASSMAX + 1], line[PASSMAX * 2 + 32];
    if (file) {
        long n = m_read(file, t, sizeof t);
        if (n <= 0) { fprintf(stderr, T("cannot read %s\n"), file); return 1; }
        int k = snprintf(line, sizeof line, "PASSPUT ");
        b64_encode((const uint8_t *)t, (size_t)n, line + k);
    } else snprintf(line, sizeof line, "PASSLS%s", json ? " json" : "");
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
        fprintf(stderr, T("bad arguments\n")); return 2;
    }
    if (pass_parse(t, n < 0 ? 0 : (size_t)n, master, &P, why, sizeof why)) { printf("%s\n", Tx(why)); return 1; }
    if (!strncmp(a[4], "grant:", 6)) {                   /* Service-layer decision: how much access to grant */
        int g = pass_grant(&P, who, strcmp(a[3], "-") ? node : NULL, a[4] + 6, atoll(a[5]), why, sizeof why);
        if (g < 0) { printf("%s\n", Tx(why)); return 1; }
        printf("ok%s\n", g == PG_CMD ? " cmd" : g == PG_DIR ? " dir" : g == PG_DROP ? " drop" : "");
        return 0;
    }
    if (pass_allows(&P, who, strcmp(a[3], "-") ? node : NULL, strcmp(a[4], "-") ? a[4] : NULL, atoll(a[5]), why, sizeof why)) {
        printf("%s\n", Tx(why)); return 1;
    }
    printf("ok\n");
    return 0;
}
