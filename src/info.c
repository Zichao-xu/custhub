/* Remote read-only access (custhub netcheck <name> / custhub log <name>): the peer's built-in "info:..." service is read-only and requires info or sh in the pass
 *   info:netcheck            Peer's netcheck (inbound access, UPnP, IPv6, punching, latency of each direct link)
 *   info:ls                  Peer's ls (raw daemon state)
 *   info:log:<lines>:<key>   Last few lines of the peer's log (only those containing the key; encode spaces in the key as %20)
 *   One-shot: close after writing all text */
#include "mesh.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAXI 8
static struct { int used, fd, shut; buf_t out; int64_t end; } I[MAXI];

/* Last lines log lines containing key (empty key = all), scanning at most the last 1MB of the log */
void log_tail(buf_t *o, int lines, const char *key)
{
    const char *p = log_path();
    if (!p || !p[0]) { { const char *m = T("(no log file configured)\n"); buf_add(o, m, strlen(m)); }; return; }
    void *f = p_fopen(p, "rb");
    if (!f) { { const char *m = T("(cannot read the log)\n"); buf_add(o, m, strlen(m)); }; return; }
    static char b[1024 * 1024 + 1];
    fseek((FILE *)f, 0, SEEK_END); long sz = ftell((FILE *)f);
    long from = sz > (long)sizeof b - 1 ? sz - (long)sizeof b + 1 : 0;
    fseek((FILE *)f, from, SEEK_SET);
    size_t n = fread(b, 1, sizeof b - 1, (FILE *)f); fclose((FILE *)f); b[n] = 0;
    char *start = from ? strchr(b, '\n') : b;           /* Start with the next line after the truncation point */
    if (!start) return;
    if (from) start++;
    if (lines <= 0 || lines > 5000) lines = LOG_DEFAULT_LINES;
    /* Count backward to find lines lines containing the keyword, then output them in forward order */
    char *e = b + n; int cnt = 0; char *cut = start;
    while (e > start) {
        char *ls = e - 1; while (ls > start && ls[-1] != '\n') ls--;
        if (!key[0] || m_mem(ls, (size_t)(e - ls), key, strlen(key))) { if (++cnt > lines) { cut = e; break; } }
        e = ls;
    }
    for (char *l = cut; l < b + n; ) {
        char *nl = memchr(l, '\n', (size_t)(b + n - l)); char *le = nl ? nl + 1 : b + n;
        if (!key[0] || m_mem(l, (size_t)(le - l), key, strlen(key))) buf_add(o, l, (size_t)(le - l));
        l = le;
    }
}

/* A scoped grant sees only event types and local times. No free-form fields
 * such as peer names, paths, service arguments or error text leave the node. */
static const char *event_type(const char *msg)
{
    if (!strncmp(msg, "start: ", 7)) return "start";
    if (!strncmp(msg, "listening on ", 13)) return "listening";
    if (!strncmp(msg, "cannot listen on ", 17)) return "listen.failed";
    if (!strncmp(msg, "local network changed: ", 23)) return "network.changed";
    if (!strncmp(msg, "link up ", 8)) return "link.up";
    if (!strncmp(msg, "link down ", 10)) return "link.down";
    if (!strncmp(msg, "connect ", 8)) return "connect.failed";
    if (!strncmp(msg, "access start: ", 14)) return "access.start";
    if (!strncmp(msg, "access end: ", 12)) return "access.end";
    if (!strncmp(msg, "access denied: ", 15)) return "access.denied";
    if (!strncmp(msg, "file: receiving ", 16)) return "file.receiving";
    if (!strncmp(msg, "file: received ", 15)) return "file.received";
    if (!strncmp(msg, "file: sent ", 11)) return "file.sent";
    if (!strncmp(msg, "shell started ", 14)) return "shell.started";
    if (!strncmp(msg, "shell failed to start: ", 23)) return "shell.failed";
    if (!strncmp(msg, "shell exited ", 13)) return "shell.exited";
    if (!strncmp(msg, "UPnP: not mapped ", 17)) return "upnp.failed";
    return NULL;
}

static int log_events(buf_t *out)
{
    buf_t tail = { 0 };
    int rc = -1, first = 1;
    log_tail(&tail, LOG_DEFAULT_LINES, "");
    if (buf_add(&tail, "", 1) || buf_add(out, "{\"events\":[", 11)) goto done;
    char *save = NULL;
    for (char *s = m_tok((char *)tail.p, "\n", &save); s; s = m_tok(NULL, "\n", &save)) {
        /* Match logf_ timestamps exactly before including them in JSON. */
        static const char stamp[] = "00-00 00:00:00.000 [";
        size_t k = 0;
        while (stamp[k] && (stamp[k] == '0' ? s[k] >= '0' && s[k] <= '9' : s[k] == stamp[k])) k++;
        if (stamp[k]) continue;
        const char *msg = strstr(s + k, "] ");
        if (!msg) continue;
        const char *type = event_type(msg + 2);
        if (!type) continue;
        char item[96];
        int n = snprintf(item, sizeof item, "%s{\"time\":\"%.*s\",\"type\":\"%s\"}", first ? "" : ",", (int)k - 2, s, type);
        if (n < 0 || (size_t)n >= sizeof item || buf_add(out, item, (size_t)n)) goto done;
        first = 0;
    }
    rc = buf_add(out, "]}\n", 3);
done:
    buf_free(&tail);
    return rc;
}

int info_accept(const char *req, char *why, size_t wcap)
{
    buf_t o = { 0 };
    if (!strncmp(req, "net:", 4) && grant_req(req)) netcheck_scoped_json(&o);
    else if (!strncmp(req, "logs:", 5) && grant_req(req)) {
        if (log_events(&o)) { buf_free(&o); snprintf(why, wcap, N_("cannot open a channel")); return -1; }
    } else if (!strcmp(req, "info:netcheck")) netcheck_text(&o);
    else if (!strcmp(req, "info:netcheck:json")) netcheck_json(&o);
    else if (!strcmp(req, "info:ls")) ls_text(&o, 0);
    else if (!strncmp(req, "info:log:", 9)) {
        int lines = atoi(req + 9); const char *k = strchr(req + 9, ':'); char key[128] = ""; size_t kl = 0;
        for (const char *c = k ? k + 1 : ""; *c && kl < sizeof key - 1; c++) {   /* %20 -> space, %25 -> % */
            if (c[0] == '%' && c[1] == '2' && (c[2] == '0' || c[2] == '5')) { key[kl++] = c[2] == '0' ? ' ' : '%'; c += 2; }
            else key[kl++] = *c;
        }
        key[kl] = 0;
        log_tail(&o, lines, key);
    } else if (!strncmp(req, "lanid:", 6)) { if (fwd_lanid_text(&o, req + 6, why, wcap)) { buf_free(&o); return -1; } }   /* Guest requests the LAN device's number (fwd.c) */
    else { snprintf(why, wcap, N_("unknown info request")); return -1; }
    return info_reply(o, why, wcap);
}

int info_reply(buf_t o, char *why, size_t wcap)
{
    for (int k = 0; k < MAXI; k++) if (!I[k].used) {
        int sp[2];
        if (p_pair(sp)) { buf_free(&o); snprintf(why, wcap, N_("cannot open a channel")); return -1; }
        I[k].used = 1; I[k].fd = sp[1]; I[k].out = o; I[k].shut = 0; I[k].end = now_ms() + 60000;
        return sp[0];
    }
    buf_free(&o); snprintf(why, wcap, N_("too many info requests at once"));
    return -1;
}

static void iclose(int k) { p_close(I[k].fd); buf_free(&I[k].out); I[k].used = 0; }

void info_poll_add(pfd_t *p, int *np, int *map)
{
    for (int k = 0; k < MAXI; k++) if (I[k].used) { p[*np].fd = I[k].fd; p[*np].ev = (short)(P_IN | (I[k].out.len ? P_OUT : 0)); map[(*np)++] = 9000 + k; }
}

void info_io(int k, short rev)
{
    static uint8_t b[4096];
    if (k < 0 || k >= MAXI || !I[k].used) return;
    if ((rev & P_OUT) && I[k].out.len) {
        long w = p_send(I[k].fd, I[k].out.p, I[k].out.len);
        if (w > 0) buf_eat(&I[k].out, (size_t)w); else if (w == P_FAIL) { iclose(k); return; }
    }
    if (!I[k].out.len && !I[k].shut) { p_shut_wr(I[k].fd); I[k].shut = 1; }   /* After writing: half-close and wait for the peer to finish receiving and close */
    if (rev & (P_IN | P_HUP)) { long r = p_recv(I[k].fd, b, sizeof b); if (r == 0 || r == P_FAIL) iclose(k); }
}

void info_tick(void)
{
    int64_t now = now_ms();
    for (int k = 0; k < MAXI; k++) if (I[k].used && now > I[k].end) iclose(k);
}
