/* UPnP port mapping (design-v3 section 0, item 14: automatically map on the router when possible, renew per lease)
 *   Discover the router via SSDP (239.255.255.250:1900; for tests, set CUSTHUB_UPNP_SSDP=host:port to point to a mock router)
 *   -> Fetch the description file to find the WANIPConnection / WANPPPConnection control URL -> AddPortMapping (external 8444 -> this machine's listening port)
 *   Lease for 1 hour, renew every half hour; use 0 if the router only accepts permanent mappings (725); try a few higher ports if the external port is taken (718)
 *   Block for a few seconds only at startup and renewal (on the LAN); on failure, proceed with the connect-back test as usual and prompt the command user to open the port manually */
#include "mesh.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static struct { char ctl_host[64], ctl_path[256], svc[96], lan_ip[48]; int ctl_port, ext, uext, tried, perm; int64_t next; } U;

static int64_t env_s(const char *k, long def)
{
    const char *e = getenv(k);
    long v = e ? atol(e) : 0;
    return (v > 0 ? v : def) * (int64_t)1000;
}

static int url_split(const char *u, char *host, size_t hc, int *port, char *path, size_t pc)
{
    if (strncmp(u, "http://", 7)) return -1;
    const char *h = u + 7, *sl = strchr(h, '/');
    char hp[96]; size_t hl = sl ? (size_t)(sl - h) : strlen(h);
    if (hl >= sizeof hp) return -1;
    memcpy(hp, h, hl); hp[hl] = 0;
    snprintf(path, pc, "%s", sl ? sl : "/");
    char *c = strrchr(hp, ':');
    if (c) { *c = 0; *port = atoi(c + 1); } else *port = 80;
    snprintf(host, hc, "%s", hp);
    return *port > 0 ? 0 : -1;
}

/* Make one HTTP/1.0 request, wait up to ms milliseconds; return the status code and store the body in out */
static int http(const char *host, int port, const char *head, const char *body, char *out, size_t cap, int ms)
{
    char why[64];
    int fd = p_dial(host, port, 1, why, sizeof why);
    if (fd < 0) return -1;
    int64_t end = now_ms() + ms;
    pfd_t q = { fd, P_OUT, 0 };
    if (p_poll(&q, 1, ms) <= 0 || p_dial_result(fd)) { p_close(fd); return -1; }
    size_t hl = strlen(head), bl = body ? strlen(body) : 0;
    if (p_send(fd, head, hl) != (long)hl || (bl && p_send(fd, body, bl) != (long)bl)) { p_close(fd); return -1; }
    size_t n = 0;
    while (n < cap - 1) {
        int64_t left = end - now_ms();
        if (left <= 0) break;
        q.ev = P_IN; q.rev = 0;
        if (p_poll(&q, 1, (int)left) <= 0) break;
        long r = p_recv(fd, out + n, cap - 1 - n);
        if (r == P_AGAIN) continue;
        if (r <= 0) break;
        n += (size_t)r;
    }
    p_close(fd);
    out[n] = 0;
    int st = 0;
    if (sscanf(out, "HTTP/%*s %d", &st) != 1) return -1;
    char *b = strstr(out, "\r\n\r\n");
    if (b) memmove(out, b + 4, strlen(b + 4) + 1);
    return st;
}

static const char *tag_after(const char *x, const char *from, const char *tag, char *val, size_t vc)
{
    char o[48], c[48];
    snprintf(o, sizeof o, "<%s>", tag); snprintf(c, sizeof c, "</%s>", tag);
    const char *a = strstr(from, o);
    if (!a) return NULL;
    a += strlen(o);
    const char *e = strstr(a, c);
    if (!e || (size_t)(e - a) >= vc) return NULL;
    memcpy(val, a, (size_t)(e - a)); val[e - a] = 0;
    (void)x;
    return e;
}

static int discover(char *why, size_t wcap)
{
    char tgt[64] = "239.255.255.250"; int tport = 1900;
    const char *e = getenv("CUSTHUB_UPNP_SSDP");
    if (e && hostport(e, tgt, sizeof tgt, &tport)) return snprintf(why, wcap, N_("bad CUSTHUB_UPNP_SSDP")), -1;
    int fd = p_udp_open();
    if (fd < 0) return snprintf(why, wcap, N_("cannot open UDP")), -1;
    static const char *st[] = { "urn:schemas-upnp-org:device:InternetGatewayDevice:1", "urn:schemas-upnp-org:service:WANIPConnection:1",
                                "urn:schemas-upnp-org:device:InternetGatewayDevice:2" };
    for (int i = 0; i < 3; i++) {
        char m[300]; int n = snprintf(m, sizeof m, "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: %s\r\n\r\n", st[i]);
        p_udp_sendto(fd, tgt, tport, m, (size_t)n);
        /* Multicast follows the default route: if it uses a proxy's virtual interface (utun / TUN), it cannot reach the LAN -> also unicast once to .1 on each LAN subnet and to this machine
         * (If this machine is the router, this also finds its own miniupnpd, which centrally assigns ports to prevent conflicts on the same LAN) */
        char ips[16][48]; int ni = e ? 0 : p_local_ipv4s(ips, 16);
        for (int k = 0; k < ni; k++) {
            unsigned a, b2, c, d;
            if (sscanf(ips[k], "%u.%u.%u.%u", &a, &b2, &c, &d) != 4) continue;
            if (!(a == 10 || (a == 172 && b2 >= 16 && b2 < 32) || (a == 192 && b2 == 168))) continue;
            char gw[48]; snprintf(gw, sizeof gw, "%u.%u.%u.1", a, b2, c);
            p_udp_sendto(fd, gw, 1900, m, (size_t)n);
            if (strcmp(gw, ips[k])) p_udp_sendto(fd, ips[k], 1900, m, (size_t)n);
        }
    }
    char loc[300] = "", b[2048];
    int64_t end = now_ms() + 2500;
    while (!loc[0] && now_ms() < end) {
        pfd_t q = { fd, P_IN, 0 };
        if (p_poll(&q, 1, (int)(end - now_ms())) <= 0) break;
        long r = p_udp_recv(fd, b, sizeof b - 1);
        if (r <= 0) continue;
        b[r] = 0;
        for (char *l = b; l && *l; ) {
            char *nl = strstr(l, "\r\n"); if (nl) *nl = 0;
            if (!strncmp(l, "LOCATION:", 9) || !strncmp(l, "Location:", 9) || !strncmp(l, "location:", 9)) {
                const char *v = l + 9; while (*v == ' ') v++;
                snprintf(loc, sizeof loc, "%s", v);
            }
            l = nl ? nl + 2 : NULL;
        }
    }
    p_close(fd);
    if (!loc[0]) return snprintf(why, wcap, N_("no UPnP router found on the LAN")), -1;
    char host[64], path[256]; int port;
    if (url_split(loc, host, sizeof host, &port, path, sizeof path)) return snprintf(why, wcap, N_("the router gave a bad address")), -1;
    static char x[16384]; char head[512];
    snprintf(head, sizeof head, "GET %s HTTP/1.0\r\nHost: %s:%d\r\nConnection: close\r\n\r\n", path, host, port);
    if (http(host, port, head, NULL, x, sizeof x, 3000) != 200) return snprintf(why, wcap, N_("cannot fetch the router's description")), -1;
    static const char *svcs[] = { "urn:schemas-upnp-org:service:WANIPConnection:2", "urn:schemas-upnp-org:service:WANIPConnection:1",
                                  "urn:schemas-upnp-org:service:WANPPPConnection:1" };
    for (int i = 0; i < 3; i++) {
        const char *s = strstr(x, svcs[i]);
        char cu[256];
        if (!s || !tag_after(x, s, "controlURL", cu, sizeof cu)) continue;
        snprintf(U.svc, sizeof U.svc, "%s", svcs[i]);
        if (!strncmp(cu, "http://", 7)) { if (url_split(cu, U.ctl_host, sizeof U.ctl_host, &U.ctl_port, U.ctl_path, sizeof U.ctl_path)) continue; }
        else { snprintf(U.ctl_host, sizeof U.ctl_host, "%s", host); U.ctl_port = port; snprintf(U.ctl_path, sizeof U.ctl_path, "%s%s", cu[0] == '/' ? "" : "/", cu); }
        if (p_local_ip(U.ctl_host, U.lan_ip, sizeof U.lan_ip)) return snprintf(why, wcap, N_("cannot determine the LAN address")), -1;
        return 0;
    }
    return snprintf(why, wcap, N_("the router does not support port mapping (no WANIPConnection)")), -1;
}

static int add_map(int ext, int in, int lease, int *fault, const char *proto)
{
    static char body[2048], head[600], out[8192];
    snprintf(body, sizeof body,
        "<?xml version=\"1.0\"?>\r\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">"
        "<s:Body><u:AddPortMapping xmlns:u=\"%s\"><NewRemoteHost></NewRemoteHost><NewExternalPort>%d</NewExternalPort>"
        "<NewProtocol>%s</NewProtocol><NewInternalPort>%d</NewInternalPort><NewInternalClient>%s</NewInternalClient>"
        "<NewEnabled>1</NewEnabled><NewPortMappingDescription>custhub</NewPortMappingDescription>"
        "<NewLeaseDuration>%d</NewLeaseDuration></u:AddPortMapping></s:Body></s:Envelope>\r\n", U.svc, ext, proto, in, U.lan_ip, lease);
    snprintf(head, sizeof head, "POST %s HTTP/1.0\r\nHost: %s:%d\r\nContent-Type: text/xml; charset=\"utf-8\"\r\n"
             "SOAPAction: \"%s#AddPortMapping\"\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
             U.ctl_path, U.ctl_host, U.ctl_port, U.svc, (int)strlen(body));
    int st = http(U.ctl_host, U.ctl_port, head, body, out, sizeof out, 3000);
    char code[16] = "";
    *fault = 0;
    if (st != 200 && tag_after(out, out, "errorCode", code, sizeof code)) *fault = atoi(code);
    return st == 200 ? 0 : -1;
}

/* Map this machine's listening port; return the external port on success or 0 on failure (write the reason to why) */
static int map_now(int in, char *why, size_t wcap)
{
    if (!U.ctl_host[0] && discover(why, wcap)) return 0;
    int fault = 0, lease = U.perm ? 0 : 3600;
    for (int k = 0; k < 16; k++) {
        int ext = (U.ext ? U.ext : 8444) + (U.ext ? 0 : k);
        if (!add_map(ext, in, lease, &fault, "TCP")) {   /* UDP: try the same external port as TCP first, then higher ports if taken (used by the router itself / mapped by someone else); failure does not affect TCP */
            int f2 = 0, ue = U.uext ? U.uext : ext; G.upnp_udp = 0;
            for (int j = 0; j < 16 && !G.upnp_udp; j++) {
                if (!add_map(ue, in, lease, &f2, "UDP")) { G.upnp_udp = ue; U.uext = ue; break; }
                if (f2 != 718 && f2 != 729) break;
                ue = ext + j + 1;
            }
            if (!G.upnp_udp) U.uext = 0;
            return ext;
        }
        if (fault == 725 && lease) { lease = 0; U.perm = 1; k--; continue; }   /* Only permanent mappings accepted: remember this and use permanent mappings directly on renewal */
        if ((fault != 718 && fault != 729) || U.ext) break;          /* 718 taken by another mapping / 729 used by the router itself (e.g., this program also runs on the router): try the next port */
    }
    U.ctl_host[0] = 0;                                               /* Rediscover next time */
    snprintf(why, wcap, fault ? N_("the router refused the mapping (error %d)") : N_("the router did not answer the mapping request"), fault);
    return 0;
}

/* Call once per iteration: map / renew when due; result in G.upnp_port (0 = no mapping) */
void upnp_reset(void) { U.next = 0; U.ctl_host[0] = 0; U.ext = 0; U.uext = 0; }

static void del_map(int ext, const char *proto)
{
    static char body[1024], head[600], out[4096];
    snprintf(body, sizeof body,
        "<?xml version=\"1.0\"?>\r\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">"
        "<s:Body><u:DeletePortMapping xmlns:u=\"%s\"><NewRemoteHost></NewRemoteHost><NewExternalPort>%d</NewExternalPort>"
        "<NewProtocol>%s</NewProtocol></u:DeletePortMapping></s:Body></s:Envelope>\r\n", U.svc, ext, proto);
    snprintf(head, sizeof head, "POST %s HTTP/1.0\r\nHost: %s:%d\r\nContent-Type: text/xml; charset=\"utf-8\"\r\n"
             "SOAPAction: \"%s#DeletePortMapping\"\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
             U.ctl_path, U.ctl_host, U.ctl_port, U.svc, (int)strlen(body));
    http(U.ctl_host, U.ctl_port, head, body, out, sizeof out, 3000);
}

/* Router reports an active mapping but the connect-back test fails (e.g., a router firewall reload cleared miniupnpd's forwarding rules but kept the registration): delete and reapply to force the router to reinstall the rules; at most once every 5 minutes */
void upnp_repair(void)
{
    static int64_t last;
    int64_t now = now_ms();
    if (!G.upnp_port || !U.ctl_host[0] || (last && now - last < 300000)) return;
    last = now;
    logf_("UPnP: the router claims TCP %d is mapped but connect-back fails: removing and asking again", G.upnp_port);
    del_map(G.upnp_port, "TCP"); if (G.upnp_udp) del_map(G.upnp_udp, "UDP");
    U.next = 0;                                          /* Reapply immediately on the next iteration (same external port) */
}



void upnp_tick(void)
{
    int64_t now = now_ms();
    if (G.relay_off || G.upnp_off || G.lfd < 0 || now < U.next) return;
    char host[64], why[96]; int in;
    if (hostport(G.lspec, host, sizeof host, &in)) return;
    if (!strcmp(host, "127.0.0.1") && !getenv("CUSTHUB_UPNP_SSDP")) { U.next = now + 3600000; return; }   /* Listening only on this machine's loopback interface: mapping is pointless */
    int ext = map_now(in, why, sizeof why);
    if (ext) {
        if (ext != G.upnp_port) logf_("UPnP: the router maps TCP %d to %s:%d here", ext, U.lan_ip, in);
        G.upnp_port = ext; U.ext = ext;
        U.next = now + env_s("CUSTHUB_UPNP_RENEW_S", 1800);
    } else {
        if (G.upnp_port || !U.tried) logf_("UPnP: not mapped (%s)", why);
        G.upnp_port = 0; U.ext = 0; G.upnp_udp = 0;
        U.next = now + env_s("CUSTHUB_UPNP_RETRY_S", 1800);
    }
    snprintf(G.upnp_why, sizeof G.upnp_why, "%s", ext ? "" : why);
    U.tried = 1;
}

const char *upnp_lan_ip(void) { return U.lan_ip; }
