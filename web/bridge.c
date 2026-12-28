/* Loopback-only POSIX adapter. Each WS binary message carries one Noise packet
 * (the same payload as link.c, minus its 16-bit TCP length). No pass store,
 * node identity or control port. Serve this directory via a trusted TLS proxy. */
#define _POSIX_C_SOURCE 200809L
#include "mesh.h"
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

static struct sockaddr_in target;
static const char *origin;
static int console_enabled;
static char config[96];

static int exact(int fd, uint8_t *p, size_t n, int write_mode)
{
    while (n) {
        ssize_t r = write_mode ? send(fd, p, n, 0) : recv(fd, p, n, 0);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return -1;
        p += r; n -= (size_t)r;
    }
    return 0;
}
static int sendall(int fd, const void *p, size_t n) { return exact(fd, (uint8_t *)p, n, 1); }
static int take(int fd, void *p, size_t n) { return exact(fd, p, n, 0); }

static int ws_send(int fd, int op, uint8_t *data, unsigned n)
{
    uint8_t h[4] = { 128 | op, n < 126 ? n : 126, n >> 8, n };
    return sendall(fd, h, n < 126 ? 2 : 4) || sendall(fd, data, n);
}

static void pump(int ws, int node)
{
    struct pollfd fds[] = {{ws, POLLIN, 0}, {node, POLLIN, 0}};
    uint8_t in[MAXMSG], out[MAXMSG], h[2], mask[4];
    unsigned at = 0;
    while (poll(fds, 2, 120000) > 0) {
        if (fds[1].revents) {
            if (take(node, h, 2)) return;
            unsigned n = (unsigned)h[0] << 8 | h[1];
            if (take(node, out, n) || ws_send(ws, 2, out, n)) return;
        }
        if (!fds[0].revents) continue;
        if (take(ws, h, 2) || (h[0] & 112) || !(h[1] & 128)) return;
        int end = h[0] & 128, op = h[0] & 15;
        unsigned n = h[1] & 127;
        if (n == 127 || (op >= 8 && (n > 125 || !end))) return;
        if (n == 126) {
            if (take(ws, h, 2)) return;
            n = (unsigned)h[0] << 8 | h[1];
        }
        if (n > MAXMSG - at || take(ws, mask, 4) || take(ws, in + at, n)) return;
        for (unsigned i = 0; i < n; i++) in[at + i] ^= mask[i % 4];
        if (op == 8) { ws_send(ws, 8, in + at, n); return; }
        if (op == 9) { if (ws_send(ws, 10, in + at, n)) return; continue; }
        if (op == 10) continue;
        if (op != (at ? 0 : 2) || !n) return;
        at += n;
        if (!end) continue;
        h[0] = at >> 8; h[1] = at;
        if (sendall(node, h, 2) || sendall(node, in, at)) return;
        at = 0;
    }
}

static void timeout(int fd)
{
    struct timeval t = {30, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &t, sizeof t);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &t, sizeof t);
}

static void serve(int fd)
{
    char req[8192], *key = NULL, *site = NULL, *host = NULL, *save = NULL;
    size_t n = 0;
    timeout(fd);
    while (n < sizeof req - 1) {
        if (take(fd, req + n, 1) || !req[n]) return;
        n++;
        if (n >= 4 && !memcmp(req + n - 4, "\r\n\r\n", 4)) break;
    }
    if (n == sizeof req - 1) return;
    req[n] = 0;
    char path[64], method[8], proto[16];
    if (sscanf(req, "%7s %63s %15s", method, path, proto) != 3 || strcmp(method, "GET")) return;
    int upgrade = 0, version = 0;
    for (char *s = strtok_r(req, "\r\n", &save); s; s = strtok_r(NULL, "\r\n", &save)) {
        char *v = strchr(s, ':');
        if (!v) continue;
        *v++ = 0;
        v += strspn(v, " \t");
        if (!strcasecmp(s, "Origin")) site = v;
        if (!strcasecmp(s, "Host")) host = v;
        if (!strcasecmp(s, "Sec-WebSocket-Key")) key = v;
        if (!strcasecmp(s, "Upgrade")) upgrade = !strcasecmp(v, "websocket");
        if (!strcasecmp(s, "Sec-WebSocket-Version")) version = !strcmp(v, "13");
    }
    if (!host || strcasecmp(host, strstr(origin, "://") + 3)) return;
    char hdr[1024];
    int scoped = console_enabled && !strcmp(path, "/session");
    if (scoped || !strcmp(path, "/mesh")) {
        uint8_t raw[20]; char joined[64], digest[32];
        if (!upgrade || !version || !key || strlen(key) != 24 || !site || strcmp(site, origin) ||
            b64_decode(key, 24, raw, sizeof raw) != 16) return;
        int peer = socket(AF_INET, SOCK_STREAM, 0);
        if (peer < 0) return;
        timeout(peer);
        if (connect(peer, (struct sockaddr *)&target, sizeof target) < 0) return;
        /* Only the signed, scoped visitor protocol is allowed on the console.
         * The original drop endpoint remains restricted to one-use uploads. */
        const char *prefix = scoped ? WEB_SCOPE_PREFIX : WEB_DROP_PREFIX;
        if (sendall(peer, prefix, strlen(prefix))) return;
        snprintf(joined, sizeof joined, "%s258EAFA5-E914-47DA-95CA-C5AB0DC85B11", key);
        dht_sha1((uint8_t *)joined, strlen(joined), raw);
        b64_encode(raw, sizeof raw, digest);
        snprintf(hdr, sizeof hdr, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                 "Connection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", digest);
        if (!sendall(fd, hdr, strlen(hdr))) pump(fd, peer);
        return;
    }
    static const struct { const char *path, *type; } files[] = {
        {"/index.html","text/html; charset=utf-8"}, {"/drop.js","text/javascript; charset=utf-8"},
        {"/client.js","text/javascript; charset=utf-8"}, {"/console.html","text/html; charset=utf-8"},
        {"/console.css","text/css"}, {"/console.js","text/javascript; charset=utf-8"},
        {"/drop.css","text/css"}, {"/guest.wasm","application/wasm"}, {"/custhub.svg","image/svg+xml"},
        {"/config","text/plain"}, {"/zh-CN.json","application/json"}, {NULL, NULL}
    };
    if (!strcmp(path, "/")) strcpy(path, "/index.html");
    if (!strcmp(path, "/console")) strcpy(path, "/console.html");
    if (!console_enabled && !strncmp(path, "/console.", 9)) path[0] = 0;
    for (int i = 0; files[i].path; i++) if (!strcmp(path, files[i].path)) {
        snprintf(hdr, sizeof hdr, "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: %s\r\n"
            "%sCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n"
            "Content-Security-Policy: default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; "
            "img-src 'self'; connect-src 'self' %s://%s; base-uri 'none'; frame-ancestors 'none'; form-action 'none'\r\n\r\n",
            files[i].type, console_enabled ? "X-CustHub-Console: 1\r\n" : "", !strncmp(origin, "https:", 6) ? "wss" : "ws", strstr(origin, "://") + 3);
        if (!strcmp(path, "/config")) {
            if (!sendall(fd, hdr, strlen(hdr))) sendall(fd, config, strlen(config));
            return;
        }
        FILE *f = fopen(files[i].path + 1, "rb");
        if (!f || sendall(fd, hdr, strlen(hdr))) return;
        while ((n = fread(req, 1, sizeof req, f))) if (sendall(fd, req, n)) break;
        return;
    }
    const char miss[] = "HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n";
    sendall(fd, miss, sizeof miss - 1);
}

static int port(const char *s)
{
    char *end;
    long n = strtol(s, &end, 10);
    return *end || n < 1 || n > 65535 ? 0 : (int)n;
}

int main(int argc, char **argv)
{
    uint8_t raw[32];
    if (argc > 1 && !strcmp(argv[1], "--console")) { console_enabled = 1; argc--; argv++; }
    if ((argc != 5 && argc != 6) || !port(argv[1]) || !port(argv[2]) ||
        strlen(argv[3]) != 44 || strlen(argv[4]) != 44 ||
        b64_decode(argv[3], 44, raw, sizeof raw) != 32 || b64_decode(argv[4], 44, raw, sizeof raw) != 32 ||
        (argc == 6 && (strncmp(argv[5], "https://", 8) || !argv[5][8] || strlen(argv[5]) > 300 ||
          strspn(argv[5]+8,"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-.:[]") != strlen(argv[5]+8)))) {
        fprintf(stderr, "usage: custhub-web [--console] HTTP_PORT MESH_PORT MASTER_PUBLIC_KEY ENTRY_PUBLIC_KEY [https://host]\n");
        return 2;
    }
    char local[48];
    snprintf(local, sizeof local, "http://127.0.0.1:%d", port(argv[1]));
    origin = argc == 6 ? argv[5] : local;
    snprintf(config, sizeof config, "%s\n%s\n", argv[3], argv[4]);
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET; inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    addr.sin_port = htons(port(argv[1]));
    target = addr; target.sin_port = htons(port(argv[2]));
    int fd = socket(AF_INET, SOCK_STREAM, 0), yes = 1;
    if (fd < 0 || setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes) ||
        bind(fd, (struct sockaddr *)&addr, sizeof addr) || listen(fd, SOMAXCONN)) {
        perror("custhub-web"); return 1;
    }
    signal(SIGPIPE, SIG_IGN);
    signal(SIGCHLD, SIG_DFL);
    fprintf(stderr, "custhub-web %s (listening on %s)\n", origin, local);
    int active = 0;
    for (;;) {
        /* The HTTP and WS worker budget follows member capacity, not dual-stack link count. */
        while (active) {
            if (waitpid(-1, NULL, active < MAXM ? WNOHANG : 0) > 0) active--;
            else break;
        }
        if (active >= MAXM) continue;
        int client = accept(fd, NULL, NULL);
        if (client < 0) { if (errno == EINTR) continue; perror("accept"); return 1; }
        pid_t pid = fork();
        if (!pid) { close(fd); serve(client); _exit(0); }
        if (pid > 0) active++;
        close(client);
    }
}
