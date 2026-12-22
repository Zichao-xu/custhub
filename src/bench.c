/* Speed test service (custhub bench): peer opens "bench:up" = discard incoming data (test upload), "bench:dn:<seconds>" = send zero bytes as fast as possible, close when time is up (test download)
 *   Same permissions as shell (only those who can open sh can run tests, to prevent arbitrary traffic flooding); data uses regular streams (same encryption, quotas, and routing), so the measured speed is the actual usable speed */
#include "mesh.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAXB 8
static struct { int used, fd, src; int64_t end; } B[MAXB];

int bench_accept(const char *req, char *why, size_t wcap)
{
    int src = !strncmp(req, "bench:dn:", 9), secs = src ? atoi(req + 9) : 0;
    if (!src && strcmp(req, "bench:up")) { snprintf(why, wcap, N_("unknown bench request")); return -1; }
    if (src && (secs < 1 || secs > 60)) { snprintf(why, wcap, N_("bench duration must be 1-60 seconds")); return -1; }
    for (int k = 0; k < MAXB; k++) if (!B[k].used) {
        int sp[2];
        if (p_pair(sp)) { snprintf(why, wcap, N_("cannot open a bench channel")); return -1; }
        B[k].used = 1; B[k].fd = sp[1]; B[k].src = src; B[k].end = now_ms() + (int64_t)secs * 1000;
        return sp[0];
    }
    snprintf(why, wcap, N_("too many bench sessions"));
    return -1;
}

static void bclose(int k) { p_close(B[k].fd); B[k].used = 0; }

void bench_poll_add(pfd_t *p, int *np, int *map)
{
    for (int k = 0; k < MAXB; k++) if (B[k].used) { p[*np].fd = B[k].fd; p[*np].ev = (short)(B[k].src ? P_IN | P_OUT : P_IN); map[(*np)++] = 7000 + k; }
}

void bench_io(int k, short rev)
{
    static uint8_t z[65536];
    if (k < 0 || k >= MAXB || !B[k].used) return;
    if (rev & (P_IN | P_HUP)) {                          /* Upload: discard incoming data; also detect when the downloader closes here */
        long r = p_recv(B[k].fd, z, sizeof z);
        if (r == 0 || r == P_FAIL) { bclose(k); return; }
    }
    if (B[k].src && (rev & P_OUT)) {
        if (now_ms() >= B[k].end) { p_shut_wr(B[k].fd); B[k].src = 0; return; }   /* Time is up: half-close and wait for the peer to close */
        memset(z, 0, sizeof z);
        long w = p_send(B[k].fd, z, sizeof z);
        if (w == P_FAIL) bclose(k);
    }
}

void bench_tick(void)
{
    int64_t now = now_ms();
    for (int k = 0; k < MAXB; k++) if (B[k].used && now > B[k].end + 120000) bclose(k);   /* Fallback: clean up after two minutes if neither side closes */
}
