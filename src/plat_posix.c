/* Platform module: POSIX (Linux / OpenWrt / macOS). Only this file and plat_win.c may include system headers */
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700                 /* posix_openpt / grantpt / ptsname (required by glibc) */
#endif
#include "plat.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#include <netdb.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <termios.h>
#include <pwd.h>
#include <grp.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <dirent.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#ifdef __APPLE__
#include <sys/sysctl.h>
#include <TargetConditionals.h>
#endif

static int would(int e) { return e == EAGAIN || e == EWOULDBLOCK || e == EINTR; }

#ifdef __linux__
static void android_tz(void);
static int tz_ours;
#endif
int p_init(void)
{
    signal(SIGPIPE, SIG_IGN);
#ifdef __linux__
    android_tz();
#endif
    return 0;
}

int p_poll(pfd_t *p, int n, int ms)
{
    static struct pollfd q[1024];
    if (n > (int)(sizeof q / sizeof q[0])) n = (int)(sizeof q / sizeof q[0]);
    for (int i = 0; i < n; i++) {
        q[i].fd = p[i].fd; q[i].revents = 0;
        q[i].events = (short)((p[i].ev & P_IN ? POLLIN : 0) | (p[i].ev & P_OUT ? POLLOUT : 0));
    }
    int r = poll(q, (nfds_t)n, ms);
    if (r < 0) return errno == EINTR ? 0 : -1;
    for (int i = 0; i < n; i++)
        p[i].rev = (short)((q[i].revents & POLLIN ? P_IN : 0) | (q[i].revents & POLLOUT ? P_OUT : 0) |
                           (q[i].revents & (POLLHUP | POLLERR | POLLNVAL) ? P_HUP : 0));
    return r;
}

/* Always use read / write: works for sockets, pseudoterminals, stdin and stdout (SIGPIPE ignored; SO_NOSIGPIPE as a fallback on macOS) */
long p_recv(int fd, void *b, size_t n)
{
    ssize_t r = read(fd, b, n);
    if (r >= 0) return (long)r;
    if (errno == EIO) return 0;                         /* Pseudoterminal: all shell-side descriptors closed = EOF */
    return would(errno) ? P_AGAIN : P_FAIL;
}

long p_send(int fd, const void *b, size_t n)
{
    ssize_t r = write(fd, b, n);
    if (r >= 0) return (long)r;
    return would(errno) ? P_AGAIN : P_FAIL;
}

void p_close(int fd) { close(fd); }
void p_shut_wr(int fd) { shutdown(fd, SHUT_WR); }

void p_nb(int fd)
{
    int one = 1;
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
#ifdef SO_NOSIGPIPE
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#endif
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
}

void p_block(int fd) { fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) & ~O_NONBLOCK); }
int p_lasterr(void) { return errno; }
const char *p_strerr(int e) { return strerror(e); }

int p_dial(const char *host, int port, int nb, char *why, size_t wcap)
{
    struct addrinfo hints, *ai = NULL;
    char ps[8];
    memset(&hints, 0, sizeof hints);
    hints.ai_socktype = SOCK_STREAM;
    snprintf(ps, sizeof ps, "%d", port);
    if (getaddrinfo(host, ps, &hints, &ai) || !ai) { snprintf(why, wcap, N_("cannot resolve %s"), host); return -1; }
    int fd = socket(ai->ai_family, SOCK_STREAM, 0);
    if (fd < 0) { snprintf(why, wcap, "%s", strerror(errno)); freeaddrinfo(ai); return -1; }
    if (nb) p_nb(fd);
    int r = connect(fd, ai->ai_addr, ai->ai_addrlen);
    freeaddrinfo(ai);
    if (r < 0 && !(nb && errno == EINPROGRESS)) { snprintf(why, wcap, "%s", strerror(errno)); close(fd); return -1; }
    return fd;
}

int p_dial_from(const char *host, int port, int lport, char *why, size_t wcap)
{
    struct sockaddr_in a, l; int one = 1;
    memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &a.sin_addr) != 1) { snprintf(why, wcap, N_("not an IPv4 address: %s"), host); return -1; }
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { snprintf(why, wcap, "%s", strerror(errno)); return -1; }
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
#ifdef SO_REUSEPORT
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
#endif
    memset(&l, 0, sizeof l); l.sin_family = AF_INET; l.sin_port = htons((uint16_t)lport);
    if (bind(fd, (struct sockaddr *)&l, sizeof l)) { snprintf(why, wcap, N_("cannot bind local port %d: %s"), lport, strerror(errno)); close(fd); return -1; }
    p_nb(fd);
    if (connect(fd, (struct sockaddr *)&a, sizeof a) < 0 && errno != EINPROGRESS) { snprintf(why, wcap, "%s", strerror(errno)); close(fd); return -1; }
    return fd;
}

int p_dial_result(int fd)
{
    int err = 0; socklen_t l = sizeof err;
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &l)) return errno;
    return err;
}

int p_listen(const char *host, int port)
{
    struct addrinfo hints, *ai = NULL;
    char ps[8]; int one = 1;
    memset(&hints, 0, sizeof hints);
    hints.ai_socktype = SOCK_STREAM; hints.ai_flags = AI_PASSIVE;
    snprintf(ps, sizeof ps, "%d", port);
    if (getaddrinfo(host, ps, &hints, &ai) || !ai) return -1;
    int fd = socket(ai->ai_family, SOCK_STREAM, 0);
    if (fd < 0) { freeaddrinfo(ai); return -1; }
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (ai->ai_family == AF_INET6) setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one);   /* Open one listener each for v4 and v6 */
    if (bind(fd, ai->ai_addr, ai->ai_addrlen) || listen(fd, 64)) { freeaddrinfo(ai); close(fd); return -1; }
    freeaddrinfo(ai);
    p_nb(fd);
    return fd;
}

int p_accept(int lfd, char *peer, size_t pcap)
{
    struct sockaddr_storage sa; socklen_t l = sizeof sa;
    int fd = accept(lfd, (struct sockaddr *)&sa, &l);
    if (fd < 0) return -1;
    char h[64] = "?"; int port = 0;
    if (sa.ss_family == AF_INET) { struct sockaddr_in *s4 = (void *)&sa; inet_ntop(AF_INET, &s4->sin_addr, h, sizeof h); port = ntohs(s4->sin_port); }
    else if (sa.ss_family == AF_INET6) { struct sockaddr_in6 *s6 = (void *)&sa; inet_ntop(AF_INET6, &s6->sin6_addr, h, sizeof h); port = ntohs(s6->sin6_port); }
    if (peer) snprintf(peer, pcap, strchr(h, ':') ? "[%s]:%d" : "%s:%d", h, port);   /* Enclose IPv6 addresses in square brackets */
    p_nb(fd);
    return fd;
}

void p_open_firewall(int port)
{
#ifdef __linux__
    char cmd[300];
    snprintf(cmd, sizeof cmd, "command -v iptables >/dev/null 2>&1 && { iptables -C INPUT -p tcp --dport %d -j ACCEPT 2>/dev/null"
             " || iptables -I INPUT 1 -p tcp --dport %d -j ACCEPT; } >/dev/null 2>&1", port, port);
    if (system(cmd)) { /* Missing iptables or insufficient permissions: nonfatal */ }
    snprintf(cmd, sizeof cmd, "command -v ip6tables >/dev/null 2>&1 && { ip6tables -C INPUT -p tcp --dport %d -j ACCEPT 2>/dev/null"
             " || ip6tables -I INPUT 1 -p tcp --dport %d -j ACCEPT; } >/dev/null 2>&1", port, port);
    if (system(cmd)) { /* Same as above, for IPv6 */ }
    snprintf(cmd, sizeof cmd, "command -v iptables >/dev/null 2>&1 && { iptables -C INPUT -p udp --dport %d -j ACCEPT 2>/dev/null"
             " || iptables -I INPUT 1 -p udp --dport %d -j ACCEPT; } >/dev/null 2>&1", port, port);
    if (system(cmd)) { /* UDP link */ }
    /* OpenWrt fw4 (nftables): the iptables rule cannot reach fw4's input_wan, so incoming WAN traffic is still rejected; write a uci rule (survives reloads) and insert it immediately */
    char fw[1400];
    snprintf(fw, sizeof fw, "[ -x /sbin/fw4 ] && command -v uci >/dev/null 2>&1 && command -v nft >/dev/null 2>&1 && {"
             " { [ \"$(uci -q get firewall.custhub.dest_port)\" = %d ] && [ \"$(uci -q get firewall.custhub.proto)\" = 'tcp udp' ]; } || { uci -q delete firewall.custhub; uci set firewall.custhub=rule;"
             " uci set firewall.custhub.name=custhub; uci set firewall.custhub.src=wan; uci set firewall.custhub.proto='tcp udp';"
             " uci set firewall.custhub.dest_port=%d; uci set firewall.custhub.target=ACCEPT; uci commit firewall; };"
             " nft list chain inet fw4 input_wan | grep -q 'tcp dport %d .*accept' || nft insert rule inet fw4 input_wan tcp dport %d counter accept comment custhub;"
             " nft list chain inet fw4 input_wan | grep -q 'udp dport %d .*accept' || nft insert rule inet fw4 input_wan udp dport %d counter accept comment custhub; } >/dev/null 2>&1",
             port, port, port, port, port, port);
    if (system(fw)) { /* OpenWrt without fw4: nonfatal */ }
#else
    (void)port;
#endif
}

void p_open_port(int port, const char *proto, const char *tag)
{
#ifdef __linux__
    char cmd[1400];
    snprintf(cmd, sizeof cmd, "command -v iptables >/dev/null 2>&1 && { iptables -C INPUT -p %s --dport %d -j ACCEPT 2>/dev/null"
             " || iptables -I INPUT 1 -p %s --dport %d -j ACCEPT; } >/dev/null 2>&1", proto, port, proto, port);
    if (system(cmd)) { /* Missing iptables or insufficient permissions: nonfatal */ }
    snprintf(cmd, sizeof cmd, "[ -x /sbin/fw4 ] && command -v uci >/dev/null 2>&1 && command -v nft >/dev/null 2>&1 && {"
             " { [ \"$(uci -q get firewall.%s.dest_port)\" = %d ] && [ \"$(uci -q get firewall.%s.proto)\" = %s ]; } || { uci -q delete firewall.%s; uci set firewall.%s=rule;"
             " uci set firewall.%s.name=%s; uci set firewall.%s.src=wan; uci set firewall.%s.proto=%s;"
             " uci set firewall.%s.dest_port=%d; uci set firewall.%s.target=ACCEPT; uci commit firewall; };"
             " nft list chain inet fw4 input_wan | grep -q '%s dport %d .*accept' || nft insert rule inet fw4 input_wan %s dport %d counter accept comment %s; } >/dev/null 2>&1",
             tag, port, tag, proto, tag, tag, tag, tag, tag, tag, proto, tag, port, tag, proto, port, proto, port, tag);
    if (system(cmd)) { /* OpenWrt without fw4: nonfatal */ }
#else
    (void)port; (void)proto; (void)tag;
#endif
}

int p_listen_reuse(int port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    if (fd < 0) return -1;
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
#ifdef SO_REUSEPORT
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
#endif
    struct sockaddr_in a; memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_port = htons((uint16_t)port);
    if (bind(fd, (struct sockaddr *)&a, sizeof a) || listen(fd, 64)) { close(fd); return -1; }
    p_nb(fd);
    return fd;
}

int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

int64_t wall_ms(void) { struct timeval tv; gettimeofday(&tv, NULL); return (int64_t)tv.tv_sec * 1000 + tv.tv_usec / 1000; }

void rnd(uint8_t *out, size_t n)
{
    int fd = open("/dev/urandom", O_RDONLY);
    size_t got = 0;
    while (fd >= 0 && got < n) { ssize_t r = read(fd, out + got, n - got); if (r <= 0) break; got += (size_t)r; }
    if (fd >= 0) close(fd);
    if (got != n) { fprintf(stderr, T("cannot get random bytes\n")); abort(); }
}

int64_t p_disk_free(const char *dir) { struct statvfs s; return statvfs(dir, &s) ? -1 : (int64_t)s.f_bavail * (int64_t)s.f_frsize; }
int p_replace(const char *from, const char *to) { return rename(from, to) ? -1 : 0; }
int p_publish_new(const char *from, const char *to)
{
    if (link(from, to)) return -1;
    unlink(from);
    return 0;
}
void *p_part_open(const char *path, int resume)
{
    int fd = open(path, O_WRONLY | O_NOFOLLOW | O_NONBLOCK | (resume ? O_APPEND : O_CREAT), 0600);
    if (fd < 0) return NULL;
    struct stat st;
    FILE *f = NULL;
    if (!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_nlink == 1 &&
        (resume || !ftruncate(fd, 0))) f = fdopen(fd, resume ? "ab" : "wb");
    if (!f) close(fd);
    return f;
}
void *p_fopen(const char *path, const char *mode) { return fopen(path, mode); }
int p_fseek64(void *f, int64_t off) { return fseeko((FILE *)f, (off_t)off, SEEK_SET) ? -1 : 0; }
int64_t p_fsize(const char *path) { struct stat st; return !stat(path, &st) && S_ISREG(st.st_mode) ? (int64_t)st.st_size : -1; }
int p_files_next(void **scan, const char *root, char *name, size_t cap, int64_t *size)
{
    DIR *d = *scan;
    if (!d) {
        int fd = open(root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) return -1;
        d = fdopendir(fd);
        if (!d) { close(fd); return -1; }
        *scan = d;
    }
    errno = 0;
    struct dirent *e = readdir(d);
    if (!e) return errno ? -1 : 0;
    name[0] = 0;
    struct stat st;
    if (*e->d_name == '.' || strlen(e->d_name) >= cap ||
        fstatat(dirfd(d), e->d_name, &st, AT_SYMLINK_NOFOLLOW) || !S_ISREG(st.st_mode)) return 1;
#ifdef UF_HIDDEN
    if (st.st_flags & UF_HIDDEN) return 1;
#endif
    strcpy(name, e->d_name);
    *size = (int64_t)st.st_size;
    return 1;
}
void p_files_close(void *scan) { if (scan) closedir((DIR *)scan); }
int p_stderr_tty(void) { return isatty(2); }
void p_hide_console(void) { }

#if TARGET_OS_IOS
int p_autostart_on(const char *name) { return 0; }
int p_autostart(const char *name, int on, const char *args, char *why, size_t wcap) { return -1; }
void p_notify(const char *title, const char *msg) { }
#else
static int as_write(const char *p, const char *t, size_t n)
{
    FILE *f = fopen(p, "wb");
    if (!f) return -1;
    int ok = fwrite(t, 1, n, f) == n;
    return fclose(f) || !ok ? -1 : 0;
}

static void as_path(const char *name, char *p, size_t cap)
{
    const char *h = getenv("HOME") ? getenv("HOME") : "";
#ifdef __APPLE__
    snprintf(p, cap, "%s/Library/LaunchAgents/com.custhub.%s.plist", h, name);
#else
    snprintf(p, cap, "%s/.config/autostart/custhub-%s.desktop", h, name);
#endif
}

int p_autostart_on(const char *name) { char p[1100]; as_path(name, p, sizeof p); return access(p, F_OK) == 0; }

int p_autostart(const char *name, int on, const char *args, char *why, size_t wcap)
{
    char p[1100], self[1200], cmd[2600], t[3000]; as_path(name, p, sizeof p);
    if (p_self_path(self, sizeof self)) { snprintf(why, wcap, N_("cannot find the path of this program")); return -1; }
#ifdef __APPLE__
    snprintf(cmd, sizeof cmd, "launchctl unload -w '%s' >/dev/null 2>&1", p);
    if (system(cmd)) { /* Not previously installed: harmless */ }
    if (!on) { remove(p); return 0; }
    char d[1100]; snprintf(d, sizeof d, "%s/Library/LaunchAgents", getenv("HOME") ? getenv("HOME") : ""); mkdir(d, 0755);
    char argx[1200] = ""; size_t al = 0; char a2[400]; snprintf(a2, sizeof a2, "%s", args);
    for (char *sv = NULL, *w = strtok_r(a2, " ", &sv); w; w = strtok_r(NULL, " ", &sv)) al += (size_t)snprintf(argx + al, sizeof argx - al, "<string>%s</string>", w);
    int n = snprintf(t, sizeof t, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
                     "<plist version=\"1.0\"><dict><key>Label</key><string>com.custhub.%s</string><key>ProgramArguments</key><array><string>%s</string>%s</array>"
                     "<key>RunAtLoad</key><true/><key>KeepAlive</key><true/><key>ProcessType</key><string>Background</string></dict></plist>\n", name, self, argx);
    if (as_write(p, t, (size_t)n)) { snprintf(why, wcap, N_("cannot write %s"), p); return -1; }
    snprintf(cmd, sizeof cmd, "launchctl load -w '%s' >/dev/null 2>&1", p);
    if (system(cmd)) { snprintf(why, wcap, N_("launchctl did not load it")); return -1; }
    return 0;
#else
    snprintf(cmd, sizeof cmd, "pkill -f '%s %s' >/dev/null 2>&1", self, args);
    if (system(cmd)) { /* Not running */ }
    if (!on) { remove(p); return 0; }
    char d[1100]; snprintf(d, sizeof d, "%s/.config", getenv("HOME") ? getenv("HOME") : ""); mkdir(d, 0755);
    snprintf(d, sizeof d, "%s/.config/autostart", getenv("HOME") ? getenv("HOME") : ""); mkdir(d, 0755);
    int n = snprintf(t, sizeof t, "[Desktop Entry]\nType=Application\nName=custhub %s\nExec=%s %s\nX-GNOME-Autostart-enabled=true\nNoDisplay=true\n", name, self, args);
    if (as_write(p, t, (size_t)n)) { snprintf(why, wcap, N_("cannot write %s"), p); return -1; }
    snprintf(cmd, sizeof cmd, "nohup '%s' %s >/dev/null 2>&1 &", self, args);   /* Start immediately for the current login session too */
    if (system(cmd)) { snprintf(why, wcap, N_("did not start")); return -1; }
    return 0;
#endif
}
void p_notify(const char *title, const char *msg)
{
    char t[200], m[400], cmd[800]; size_t k = 0;   /* Strip quotes and backslashes to avoid problems when building the command */
    for (const char *c = title; *c && k < sizeof t - 1; c++) if (*c != '"' && *c != '\\' && *c != '\'' && *c != '`' && *c != '$') t[k++] = *c;
    t[k] = 0; k = 0;
    for (const char *c = msg; *c && k < sizeof m - 1; c++) if (*c != '"' && *c != '\\' && *c != '\'' && *c != '`' && *c != '$') m[k++] = *c;
    m[k] = 0;
#ifdef __APPLE__
    snprintf(cmd, sizeof cmd, "osascript -e 'display notification \"%s\" with title \"%s\"' >/dev/null 2>&1", m, t);
#else
    snprintf(cmd, sizeof cmd, "command -v notify-send >/dev/null 2>&1 && notify-send '%s' '%s' >/dev/null 2>&1", t, m);
#endif
    if (system(cmd)) { /* No notification service: nonfatal */ }
}
#endif
int p_isdir(const char *path) { struct stat st; return !stat(path, &st) && S_ISDIR(st.st_mode); }
int p_remove(const char *path) { return remove(path); }
char p_sep(void) { return '/'; }
int p_realpath(const char *path, char *out, size_t cap)
{
    char *r = realpath(path, NULL);
    if (!r) return -1;
    int bad = strlen(r) >= cap;
    if (!bad) snprintf(out, cap, "%s", r);
    free(r);
    return bad ? -1 : 0;
}

int p_pump_stdio(int fd)
{
    char b[16384];
    struct pollfd p[2] = { { 0, POLLIN, 0 }, { fd, POLLIN, 0 } };
    for (;;) {
        if (poll(p, 2, -1) < 0) { if (errno == EINTR) continue; return 1; }
        if (p[0].revents) {
            ssize_t r = read(0, b, sizeof b);
            if (r <= 0) { shutdown(fd, SHUT_WR); p[0].fd = -1; }
            else for (ssize_t o = 0; o < r;) { ssize_t w = send(fd, b + o, (size_t)(r - o), 0); if (w <= 0) return 1; o += w; }
        }
        if (p[1].revents) {
            ssize_t r = recv(fd, b, sizeof b, 0);
            if (r <= 0) return 0;
            for (ssize_t o = 0; o < r;) { ssize_t w = write(1, b + o, (size_t)(r - o)); if (w <= 0) return 1; o += w; }
        }
    }
}

long p_agent_call(const uint8_t *req, size_t n, uint8_t *resp, size_t cap, char *why, size_t wcap)
{
    const char *path = getenv("SSH_AUTH_SOCK");
    struct sockaddr_un a;
    if (!path || !*path || strlen(path) >= sizeof a.sun_path) { snprintf(why, wcap, N_("no ssh-agent (SSH_AUTH_SOCK not set)")); return -1; }
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) { snprintf(why, wcap, "%s", strerror(errno)); return -1; }
    memset(&a, 0, sizeof a); a.sun_family = AF_UNIX; memcpy(a.sun_path, path, strlen(path));
    if (connect(fd, (struct sockaddr *)&a, sizeof a)) { snprintf(why, wcap, N_("cannot reach ssh-agent: %s"), strerror(errno)); close(fd); return -1; }
    for (size_t o = 0; o < n;) { ssize_t w = write(fd, req + o, n - o); if (w <= 0) { snprintf(why, wcap, N_("cannot write to ssh-agent")); close(fd); return -1; } o += (size_t)w; }
    uint8_t h[4]; size_t got = 0;
    while (got < 4) { ssize_t r = read(fd, h + got, 4 - got); if (r <= 0) break; got += (size_t)r; }
    size_t len = got == 4 ? (size_t)h[0] << 24 | (size_t)h[1] << 16 | (size_t)h[2] << 8 | h[3] : 0;
    if (got != 4 || len == 0 || len > cap) { snprintf(why, wcap, N_("bad answer from ssh-agent")); close(fd); return -1; }
    for (got = 0; got < len;) { ssize_t r = read(fd, resp + got, len - got); if (r <= 0) { snprintf(why, wcap, N_("incomplete answer from ssh-agent")); close(fd); return -1; } got += (size_t)r; }
    close(fd);
    return (long)len;
}

/* ---------- Pseudoterminal ---------- */
int p_pair(int fd[2])
{
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fd)) return -1;
    for (int i = 0; i < 2; i++) { fcntl(fd[i], F_SETFD, FD_CLOEXEC); fcntl(fd[i], F_SETFL, fcntl(fd[i], F_GETFL) | O_NONBLOCK); }
    return 0;
}

#if TARGET_OS_IOS
/* No terminal or child processes on a sandboxed node. */
int p_pty_open(const char *cmd, int rows, int cols, const char *term, int *fd, char *why, size_t wcap) { return -1; }
void p_pty_resize(int h, int rows, int cols) { }
int p_pty_exit(int h, int *code) { return -1; }
void p_pty_close(int h) { }
void p_pty_eof(int h) { }
#else
#define MAXPTY 32
static struct { int used, mfd, exited, code; pid_t pid; } PT[MAXPTY];

static void reap(int h)
{
    int st;
    if (PT[h].exited || !PT[h].pid) return;
    if (waitpid(PT[h].pid, &st, WNOHANG) == PT[h].pid) {
        PT[h].exited = 1;
        PT[h].code = WIFEXITED(st) ? WEXITSTATUS(st) : WIFSIGNALED(st) ? 128 + WTERMSIG(st) : 255;
    }
}

int p_pty_open(const char *cmd, int rows, int cols, const char *term, int *fd, char *why, size_t wcap)
{
    int h = -1;
    for (int i = 0; i < MAXPTY; i++) {
        if (PT[i].used == 2) { reap(i); if (PT[i].exited) PT[i].used = 0; }   /* Closed but not yet reaped */
        if (!PT[i].used && h < 0) h = i;
    }
    if (h < 0) { snprintf(why, wcap, N_("too many shells")); return -1; }
    int m = posix_openpt(O_RDWR | O_NOCTTY);
    if (m < 0 || grantpt(m) || unlockpt(m)) { snprintf(why, wcap, N_("cannot open a pty: %s"), strerror(errno)); if (m >= 0) close(m); return -1; }
    const char *sn = ptsname(m);
    char sname[128]; snprintf(sname, sizeof sname, "%s", sn ? sn : "");
    struct winsize ws; memset(&ws, 0, sizeof ws); ws.ws_row = (unsigned short)rows; ws.ws_col = (unsigned short)cols;
    /* Configure the terminal here before fork: input may arrive before the shell starts and must not be echoed under the default settings */
    int s0 = open(sname, O_RDWR | O_NOCTTY);
    if (s0 < 0) { snprintf(why, wcap, N_("cannot open the pty slave: %s"), strerror(errno)); close(m); return -1; }
    ioctl(s0, TIOCSWINSZ, &ws);
    if (cmd) {                                          /* Command execution: disable input echo and output newline conversion for scripts (preserve output byte for byte) */
        struct termios t;
        if (!tcgetattr(s0, &t)) { t.c_lflag &= ~(unsigned)(ECHO | ECHONL | ECHOCTL); t.c_oflag &= ~(unsigned)OPOST; tcsetattr(s0, TCSANOW, &t); }
    }
    pid_t pid = fork();
    if (pid < 0) { snprintf(why, wcap, N_("fork failed: %s"), strerror(errno)); close(s0); close(m); return -1; }
    if (pid == 0) {
        setsid();
        int s = open(sname, O_RDWR);
        if (s < 0) _exit(127);
#ifdef TIOCSCTTY
        ioctl(s, TIOCSCTTY, 0);
#endif
        dup2(s, 0); dup2(s, 1); dup2(s, 2);
        for (int f = 3; f < 1024; f++) close(f);
        /* Restore default signal handlers and clear the signal mask (as sshd does): starting the daemon in the background from a noninteractive shell leaves SIGINT and others ignored,
         * which propagates to the shell and prevents it from cleaning up the foreground command after Ctrl-C */
        for (int sg = 1; sg < 32; sg++) if (sg != SIGKILL && sg != SIGSTOP) signal(sg, SIG_DFL);
        sigset_t none; sigemptyset(&none); sigprocmask(SIG_SETMASK, &none, NULL);
        struct passwd *pw = getpwuid(getuid());
        const char *sh = pw && pw->pw_shell && *pw->pw_shell ? pw->pw_shell : "/bin/sh";
        if (pw) { setenv("HOME", pw->pw_dir, 1); setenv("USER", pw->pw_name, 1); setenv("LOGNAME", pw->pw_name, 1); }
        setenv("SHELL", sh, 1);
#ifdef __linux__
        if (tz_ours) unsetenv("TZ");                    /* Do not pass the time zone set for our own use on Android to the shell */
#endif
        setenv("TERM", term && *term ? term : "xterm-256color", 1);
        if (cmd) { execl("/bin/sh", "sh", "-c", cmd, (char *)NULL); _exit(127); }
        if (pw && pw->pw_dir && chdir(pw->pw_dir)) { /* Stay in the current directory if the home directory is inaccessible */ }
        const char *b = strrchr(sh, '/');
        char a0[64]; snprintf(a0, sizeof a0, "-%s", b ? b + 1 : sh);   /* Login shell */
        execl(sh, a0, (char *)NULL);
        execl("/bin/sh", "-sh", (char *)NULL);
        _exit(127);
    }
    close(s0);
    fcntl(m, F_SETFD, FD_CLOEXEC); fcntl(m, F_SETFL, fcntl(m, F_GETFL) | O_NONBLOCK);
    PT[h].used = 1; PT[h].mfd = m; PT[h].pid = pid; PT[h].exited = 0; PT[h].code = 0;
    *fd = m;
    return h;
}

void p_pty_resize(int h, int rows, int cols)
{
    if (h < 0 || h >= MAXPTY || PT[h].used != 1) return;
    struct winsize ws; memset(&ws, 0, sizeof ws); ws.ws_row = (unsigned short)rows; ws.ws_col = (unsigned short)cols;
    ioctl(PT[h].mfd, TIOCSWINSZ, &ws);
}

int p_pty_exit(int h, int *code)
{
    if (h < 0 || h >= MAXPTY || !PT[h].used) return 1;
    reap(h);
    if (PT[h].exited) *code = PT[h].code;
    return PT[h].exited;
}

void p_pty_close(int h)
{
    if (h < 0 || h >= MAXPTY || PT[h].used != 1) return;
    reap(h);
    if (!PT[h].exited) kill(-PT[h].pid, SIGHUP);
    close(PT[h].mfd);
    reap(h);
    PT[h].used = PT[h].exited ? 0 : 2;                 /* 2 = await the next reap */
}

/* ---------- Local terminal ---------- */
static struct termios saved; static int raw_on;
static volatile sig_atomic_t winch;
static void on_winch(int s) { (void)s; winch = 1; }

int p_tty_raw(int on)
{
    if (!isatty(0)) return 0;
    if (on && !raw_on) {
        struct termios t;
        if (tcgetattr(0, &saved)) return 0;
        t = saved;
        t.c_iflag &= ~(unsigned)(IGNBRK | BRKINT | PARMRK | ISTRIP | INLCR | IGNCR | ICRNL | IXON);
        t.c_oflag &= ~(unsigned)OPOST;
        t.c_lflag &= ~(unsigned)(ECHO | ECHONL | ICANON | ISIG | IEXTEN);
        t.c_cflag &= ~(unsigned)(CSIZE | PARENB); t.c_cflag |= CS8;
        t.c_cc[VMIN] = 1; t.c_cc[VTIME] = 0;
        tcsetattr(0, TCSANOW, &t);
        raw_on = 1;
        signal(SIGWINCH, on_winch);
    } else if (!on && raw_on) { tcsetattr(0, TCSANOW, &saved); raw_on = 0; }
    return 1;
}

int p_tty_ansi(void) { return 1; }

int p_tty_size(int *rows, int *cols)
{
    struct winsize ws;
    if (ioctl(0, TIOCGWINSZ, &ws) || !ws.ws_row || !ws.ws_col) return -1;
    *rows = ws.ws_row; *cols = ws.ws_col;
    return 0;
}

int p_tty_resized(void) { int w = winch; winch = 0; return w; }

void p_pty_eof(int h)
{
    if (h < 0 || h >= MAXPTY || PT[h].used != 1) return;
    char eot = 4;                                       /* Pseudoterminals cannot be half-closed: send ^D (means "end of input" at the start of a line) */
    if (write(PT[h].mfd, &eot, 1) < 0) { /* Ignore write failures */ }
}

#endif
int p_stdin_fd(void) { return 0; }

int p_stdout_write(const void *b, size_t n)
{
    const char *p = b;
    while (n) {
        ssize_t w = write(1, p, n);
        if (w < 0 && (errno == EAGAIN || errno == EINTR)) { struct pollfd q = { 1, POLLOUT, 0 }; poll(&q, 1, 1000); continue; }
        if (w <= 0) return -1;
        p += w; n -= (size_t)w;
    }
    return 0;
}

char **p_args_utf8(int argc, char **argv) { (void)argc; return argv; }

/* ---------- UDP ---------- */
int p_resolve4(const char *host, char *ip, size_t cap, int numeric)
{
    struct addrinfo hints, *ai = NULL;
    memset(&hints, 0, sizeof hints); hints.ai_family = AF_INET; hints.ai_socktype = SOCK_DGRAM;
    if (numeric) hints.ai_flags = AI_NUMERICHOST;
    if (getaddrinfo(host, NULL, &hints, &ai) || !ai) return -1;
    int r = inet_ntop(AF_INET, &((struct sockaddr_in *)ai->ai_addr)->sin_addr, ip, (socklen_t)cap) ? 0 : -1;
    freeaddrinfo(ai);
    return r;
}

int p_udp_open(void)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    fcntl(fd, F_SETFD, FD_CLOEXEC); fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    return fd;
}

int p_udp_sendto(int fd, const char *host, int port, const void *b, size_t n)
{
    if (strchr(host, ':')) {
        struct sockaddr_in6 a6; memset(&a6, 0, sizeof a6); a6.sin6_family = AF_INET6; a6.sin6_port = htons((unsigned short)port);
        if (inet_pton(AF_INET6, host, &a6.sin6_addr) != 1) return -1;
        return sendto(fd, b, n, 0, (struct sockaddr *)&a6, sizeof a6) == (ssize_t)n ? 0 : -1;
    }
    struct sockaddr_in a; memset(&a, 0, sizeof a);
    a.sin_family = AF_INET; a.sin_port = htons((unsigned short)port);
    if (inet_pton(AF_INET, host, &a.sin_addr) != 1) return -1;
    return sendto(fd, b, n, 0, (struct sockaddr *)&a, sizeof a) == (ssize_t)n ? 0 : -1;
}

int p_udp_bind(int port) { return p_udp_bind_on(NULL, port); }

static int lo_has(const char *ip)                       /* Check whether any interface on this machine has this address (compare binary values regardless of notation) */
{
    struct ifaddrs *ia, *x; int hit = 0, v6 = strchr(ip, ':') != NULL; unsigned char want[16];
    if (inet_pton(v6 ? AF_INET6 : AF_INET, ip, want) != 1 || getifaddrs(&ia)) return 0;
    for (x = ia; x; x = x->ifa_next) if (x->ifa_addr) {
        if (!v6 && x->ifa_addr->sa_family == AF_INET) hit |= !memcmp(&((struct sockaddr_in *)x->ifa_addr)->sin_addr, want, 4);
        if (v6 && x->ifa_addr->sa_family == AF_INET6) hit |= !memcmp(&((struct sockaddr_in6 *)x->ifa_addr)->sin6_addr, want, 16);
    }
    freeifaddrs(ia);
    return hit;
}

static int lo_ok(const char *ip)                        /* Accept only 127.x and IPv6 addresses starting with fd (prevent other addresses from being assigned to loopback) */
{
    struct in6_addr a6; struct in_addr a4;
    if (inet_pton(AF_INET, ip, &a4) == 1) return ((const unsigned char *)&a4)[0] == 127;
    return inet_pton(AF_INET6, ip, &a6) == 1 && a6.s6_addr[0] == 0xfd;
}

#ifdef __linux__
struct lo_in6_ifreq { struct in6_addr addr; uint32_t plen; int ifindex; };   /* Kernel in6_ifreq (not exposed by glibc / musl) */
static int lo_add6(const char *ip)
{
    struct lo_in6_ifreq r; memset(&r, 0, sizeof r);
    if (inet_pton(AF_INET6, ip, &r.addr) != 1 || !(r.ifindex = (int)if_nametoindex("lo"))) return -1;
    r.plen = 128;
    int s = socket(AF_INET6, SOCK_DGRAM, 0);
    if (s < 0) return -1;
    int rc = ioctl(s, SIOCSIFADDR, &r) && errno != EEXIST ? -1 : 0;
    close(s);
    return rc;
}
#endif

int p_lo_addr(const char *ips, int ask, char *why, size_t wcap)
{
    char list[600], need[600] = ""; size_t nl = 0; int bad = 0;
    snprintf(list, sizeof list, "%s", ips);
    for (char *sv = NULL, *ip = strtok_r(list, " ", &sv); ip; ip = strtok_r(NULL, " ", &sv)) {
        if (!lo_ok(ip)) { snprintf(why, wcap, N_("%s is not a loopback address"), ip); return -1; }
        if (!strchr(ip, ':') && strncmp(ip, "127.", 4) == 0) {
#ifndef __APPLE__
            continue;                                   /* Linux: the entire 127.x range already belongs to this machine */
#endif
        }
        if (lo_has(ip)) continue;
#ifdef __linux__
        if (strchr(ip, ':')) {
            if (lo_add6(ip) || !lo_has(ip)) { snprintf(why, wcap, geteuid() ? N_("adding IPv6 address %s to lo needs root (the daemon is not running as root)") : N_("cannot add IPv6 address %s to lo"), ip); bad = 1; }
            continue;
        }
#endif
        nl += (size_t)snprintf(need + nl, sizeof need - nl, "%s%s", nl ? " " : "", ip);
    }
#if defined(__APPLE__) && !TARGET_OS_IOS                /* macOS loopback has only 127.0.0.1 / ::1; add other addresses as individual aliases (lost on reboot), then install a boot task to restore them */
    if (!need[0]) return bad ? -1 : 0;
    int root = geteuid() == 0;
    if (!root && !(ask && isatty(0))) { snprintf(why, wcap, N_("macOS needs an administrator to add the address %s once: run custhub forward ip in a terminal (asks for your password)"), need); return -1; }
    static char cmd[8000]; size_t cl = 0; int fail = 0;
    char tmps[8][32]; int nt = 0;
    cl += (size_t)snprintf(cmd + cl, sizeof cmd - cl, "%s/bin/sh -c '", root ? "" : "sudo ");
    snprintf(list, sizeof list, "%s", need);
    for (char *sv = NULL, *ip = strtok_r(list, " ", &sv); ip && nt < 8; ip = strtok_r(NULL, " ", &sv)) {
        int v6 = strchr(ip, ':') != NULL; char t[1200], pl[200];
        snprintf(tmps[nt], sizeof tmps[nt], "/tmp/custhub-lo.XXXXXX");
        int fd = mkstemp(tmps[nt]);
        if (fd < 0) { fail = 1; break; }
        snprintf(pl, sizeof pl, "/Library/LaunchDaemons/com.custhub.lo.%s.plist", ip);
        int n = snprintf(t, sizeof t, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
                         "<plist version=\"1.0\"><dict><key>Label</key><string>com.custhub.lo.%s</string><key>ProgramArguments</key><array>"
                         "<string>/sbin/ifconfig</string><string>lo0</string>%s<string>%s</string>%s</array>"
                         "<key>RunAtLoad</key><true/></dict></plist>\n", ip, v6 ? "<string>inet6</string>" : "<string>alias</string>", ip,
                         v6 ? "<string>prefixlen</string><string>128</string><string>alias</string>" : "<string>up</string>");
        int w = (int)write(fd, t, (size_t)n); close(fd); nt++;
        if (w != n) { fail = 1; break; }
        cl += (size_t)snprintf(cmd + cl, sizeof cmd - cl, "%s/sbin/ifconfig lo0 %s %s %s && cp %s %s && chown root:wheel %s && chmod 644 %s",
                               nt > 1 ? " && " : "", v6 ? "inet6" : "alias", ip, v6 ? "prefixlen 128 alias" : "up", tmps[nt - 1], pl, pl, pl);
    }
    cl += (size_t)snprintf(cmd + cl, sizeof cmd - cl, "'");
    if (!fail) {
        if (!root) fprintf(stderr, T("macOS needs an administrator to add the loopback address %s (only once, automatic after a restart), enter your password:\n"), need);
        fail = system(cmd) != 0;
    }
    for (int i = 0; i < nt; i++) unlink(tmps[i]);
    snprintf(list, sizeof list, "%s", need);
    for (char *sv = NULL, *ip = strtok_r(list, " ", &sv); ip; ip = strtok_r(NULL, " ", &sv)) if (!lo_has(ip)) fail = 1;
    if (fail) { snprintf(why, wcap, N_("cannot add %s to lo0"), need); return -1; }
    (void)bad;
    return 0;
#else
    (void)ask;
    if (need[0]) { snprintf(why, wcap, N_("this system cannot add the loopback address %s"), need); return -1; }
    return bad ? -1 : 0;
#endif
}

int p_udp_bind_on(const char *host, int port)
{
    int v6 = host && strchr(host, ':') != NULL, one = 1;
    int fd = socket(v6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0), big = 1 << 20;
    if (fd < 0) return -1;
    fcntl(fd, F_SETFD, FD_CLOEXEC); fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &big, sizeof big); setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &big, sizeof big);
    if (v6) {
        struct sockaddr_in6 a; memset(&a, 0, sizeof a); a.sin6_family = AF_INET6; a.sin6_port = htons((unsigned short)port);
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one);
        if (inet_pton(AF_INET6, host, &a.sin6_addr) != 1 || bind(fd, (struct sockaddr *)&a, sizeof a)) { close(fd); return -1; }
        return fd;
    }
    struct sockaddr_in a; memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_port = htons((unsigned short)port);
    if (host && inet_pton(AF_INET, host, &a.sin_addr) != 1) { close(fd); return -1; }
    if (bind(fd, (struct sockaddr *)&a, sizeof a)) { close(fd); return -1; }
    return fd;
}

long p_udp_recvfrom(int fd, void *b, size_t cap, char *from, size_t fcap)
{
    struct sockaddr_storage a; socklen_t l = sizeof a; char h[INET6_ADDRSTRLEN];
    ssize_t r = recvfrom(fd, b, cap, 0, (struct sockaddr *)&a, &l);
    if (r < 0) return would(errno) ? P_AGAIN : P_FAIL;
    if (a.ss_family == AF_INET && inet_ntop(AF_INET, &((struct sockaddr_in *)&a)->sin_addr, h, sizeof h)) snprintf(from, fcap, "%s:%d", h, ntohs(((struct sockaddr_in *)&a)->sin_port));
    else if (a.ss_family == AF_INET6 && inet_ntop(AF_INET6, &((struct sockaddr_in6 *)&a)->sin6_addr, h, sizeof h)) snprintf(from, fcap, "[%s]:%d", h, ntohs(((struct sockaddr_in6 *)&a)->sin6_port));
    else return P_AGAIN;
    return (long)r;
}

long p_udp_recv(int fd, void *b, size_t cap)
{
    ssize_t r = recvfrom(fd, b, cap, 0, NULL, NULL);
    if (r >= 0) return (long)r;
    return would(errno) ? P_AGAIN : P_FAIL;
}

int p_local_ip(const char *peer_host, char *out, size_t cap)
{
    struct sockaddr_in a; socklen_t l = sizeof a;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_port = htons(9);
    if (inet_pton(AF_INET, peer_host, &a.sin_addr) != 1 || connect(fd, (struct sockaddr *)&a, sizeof a) ||
        getsockname(fd, (struct sockaddr *)&a, &l) || !inet_ntop(AF_INET, &a.sin_addr, out, (socklen_t)cap)) { close(fd); return -1; }
    close(fd);
    return 0;
}

int p_local_ip6(char *out, size_t cap)
{
    struct sockaddr_in6 a; socklen_t l = sizeof a;
    int fd = socket(AF_INET6, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    memset(&a, 0, sizeof a); a.sin6_family = AF_INET6; a.sin6_port = htons(9);
    inet_pton(AF_INET6, "2001:4860:4860::8888", &a.sin6_addr);   /* Send no packets; just query the routing table for the source address */
    int ok = !connect(fd, (struct sockaddr *)&a, sizeof a) && !getsockname(fd, (struct sockaddr *)&a, &l)
             && (a.sin6_addr.s6_addr[0] & 0xe0) == 0x20 && inet_ntop(AF_INET6, &a.sin6_addr, out, (socklen_t)cap);
    close(fd);
    if (!ok) return -1;
#ifdef __linux__
    /* With privacy extensions enabled, outbound connections use temporary addresses that change: advertise reachability using a stable address on the same interface (/proc/net/if_inet6 flags: 0x01 temporary, 0x20 deprecated, 0x40 tentative) */
    FILE *f = fopen("/proc/net/if_inet6", "r");
    if (!f) return 0;
    char hx[40], dev[32], want[32] = "", line[200], src[33]; unsigned idx, plen, scope, flags;
    for (int i = 0; i < 16; i++) snprintf(src + 2 * i, 3, "%02x", a.sin6_addr.s6_addr[i]);
    while (fgets(line, sizeof line, f)) if (sscanf(line, "%32s %x %x %x %x %31s", hx, &idx, &plen, &scope, &flags, dev) == 6 && !strcmp(hx, src)) snprintf(want, sizeof want, "%s", dev);
    rewind(f);
    while (want[0] && fgets(line, sizeof line, f)) {
        if (sscanf(line, "%32s %x %x %x %x %31s", hx, &idx, &plen, &scope, &flags, dev) != 6 || strcmp(dev, want) || scope || (flags & 0x61)) continue;
        unsigned char b[16]; for (int i = 0; i < 16; i++) { unsigned v; sscanf(hx + 2 * i, "%2x", &v); b[i] = (unsigned char)v; }
        if ((b[0] & 0xe0) != 0x20) continue;
        char t[64]; if (inet_ntop(AF_INET6, b, t, sizeof t)) snprintf(out, cap, "%s", t);
        break;
    }
    fclose(f);
#endif
    return 0;
}

int p_local_ipv4s(char (*out)[48], int max)
{
    struct ifaddrs *ia = NULL; int n = 0;
    if (getifaddrs(&ia)) return 0;
    for (struct ifaddrs *i = ia; i && n < max; i = i->ifa_next) {
        if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET) continue;
        struct sockaddr_in *a = (struct sockaddr_in *)i->ifa_addr;
        if ((ntohl(a->sin_addr.s_addr) >> 24) == 127) continue;
        if (inet_ntop(AF_INET, &a->sin_addr, out[n], 48)) n++;
    }
    freeifaddrs(ia);
    return n;
}

/* ---------- Self-upgrade ---------- */
int p_self_path(char *out, size_t cap)
{
#ifdef __APPLE__
    extern int _NSGetExecutablePath(char *, uint32_t *);
    char tmp[1024]; uint32_t n = sizeof tmp;
    if (_NSGetExecutablePath(tmp, &n) != 0 || !realpath(tmp, out)) return -1;
    (void)cap;
    return 0;
#else
    ssize_t n = readlink("/proc/self/exe", out, cap - 1);
    if (n <= 0) return -1;
    out[n] = 0;
    return 0;
#endif
}

#if TARGET_OS_IOS
/* Updates are installed by iOS. The portable network loop never runs programs. */
int p_run(const char *const *argv, char *out, size_t cap, int timeout_s) { return -1; }
void p_make_exec(const char *path) { }
void p_drop_aside(const char *exe) { }
void p_exec_self(const char *exe, const char *const *argv) { }
int p_fetch_start(const char *url, const char *out) { return -1; }
int p_fetch_poll(int h) { return -1; }
void p_fetch_kill(int h) { }
#else
int p_run(const char *const *argv, char *out, size_t cap, int timeout_s)
{
    int fd[2];
    if (pipe(fd)) return -1;
    pid_t pid = fork();
    if (pid < 0) { close(fd[0]); close(fd[1]); return -1; }
    if (pid == 0) {
        close(fd[0]); dup2(fd[1], 1); dup2(fd[1], 2);
        int nul = open("/dev/null", O_RDONLY); if (nul >= 0) dup2(nul, 0);
        for (int f = 3; f < 1024; f++) close(f);
        execvp(argv[0], (char *const *)argv); _exit(127);   /* Search PATH: systemctl / launchctl are specified without absolute paths */
    }
    close(fd[1]);
    size_t n = 0; int timed = 0;
    time_t end = time(NULL) + timeout_s;
    for (;;) {
        int left = (int)(end - time(NULL));
        if (left <= 0) { timed = 1; break; }
        struct pollfd q = { fd[0], POLLIN, 0 };
        int r = poll(&q, 1, left * 1000);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) { timed = 1; break; }
        char tmp[4096];
        ssize_t k = read(fd[0], tmp, sizeof tmp);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) break;
        if (out && n + 1 < cap) { size_t c = (size_t)k < cap - 1 - n ? (size_t)k : cap - 1 - n; memcpy(out + n, tmp, c); n += c; }
    }
    close(fd[0]);
    if (out) out[n] = 0;
    if (timed) kill(pid, SIGKILL);
    int st;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    if (timed) return -2;
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

void p_make_exec(const char *path) { chmod(path, 0755); }
void p_drop_aside(const char *exe) { (void)exe; }

void p_exec_self(const char *exe, const char *const *argv) { execv(exe, (char *const *)argv); }

#define MAXFETCH 8
static pid_t FP[MAXFETCH];

int p_fetch_start(const char *url, const char *out)
{
    int h = -1;
    for (int i = 0; i < MAXFETCH && h < 0; i++) if (!FP[i]) h = i;
    if (h < 0) return -1;
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {                                     /* Try available system download tools in order; any successful download counts as success */
        int nul = open("/dev/null", O_RDWR); if (nul >= 0) { dup2(nul, 0); dup2(nul, 1); dup2(nul, 2); }
        for (int f = 3; f < 1024; f++) close(f);
        signal(SIGPIPE, SIG_DFL);
        const char *t[3][10] = {
            { "curl", "-fsSL", "--connect-timeout", "15", "--max-time", "600", "-o", out, url, NULL },
            { "wget", "-q", "-T", "30", "-O", out, url, NULL },
            { "uclient-fetch", "-q", "-T", "30", "-O", out, url, NULL } };
        for (int k = 0; k < 3; k++) {
            pid_t c = fork();
            if (c == 0) { execvp(t[k][0], (char *const *)t[k]); _exit(127); }
            int st = 0;
            if (c > 0 && waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 0) _exit(0);
            unlink(out);
        }
        _exit(1);
    }
    FP[h] = pid;
    return h;
}

int p_fetch_poll(int h)
{
    if (h < 0 || h >= MAXFETCH || !FP[h]) return -1;
    int st;
    pid_t r = waitpid(FP[h], &st, WNOHANG);
    if (r == 0) return 0;
    FP[h] = 0;
    return r > 0 && WIFEXITED(st) && WEXITSTATUS(st) == 0 ? 1 : -1;
}

void p_fetch_kill(int h)
{
    if (h < 0 || h >= MAXFETCH || !FP[h]) return;
    kill(FP[h], SIGKILL); waitpid(FP[h], NULL, 0); FP[h] = 0;
}

#endif
/* ---------- Deployment ---------- */
static int is_file(const char *p) { struct stat st; return stat(p, &st) == 0 && S_ISREG(st.st_mode); }
#ifdef __linux__
static int is_android(void) { static int a = -1; if (a < 0) a = is_file("/system/bin/getprop"); return a; }
#else
static int is_android(void) { return 0; }
#endif
static int is_dir(const char *p) { struct stat st; return stat(p, &st) == 0 && S_ISDIR(st.st_mode); }

static int user_mode;
void p_set_user_mode(int on) { user_mode = on; }
int p_user_mode(void) { return user_mode; }

const char *p_user_dir(void)
{
    static char d[1024];
    const char *h = getenv("HOME");
    if (!h || !*h) { struct passwd *pw = getpwuid(getuid()); h = pw ? pw->pw_dir : "/tmp"; }
    snprintf(d, sizeof d, "%s/.custhub", h);
    return d;
}

const char *p_install_dir(void)
{
    const char *e = getenv("CUSTHUB_HOME");
    if (e && *e) return e;
    if (user_mode) return p_user_dir();
#ifdef __APPLE__
    return "/Library/Application Support/custhub";
#else
#ifdef __linux__
    if (is_android()) return "/data/local/tmp/custhub";  /* Location where the adb user can write and execute files */
#endif
    return is_file("/etc/openwrt_release") ? "/usr/lib/custhub" : "/opt/custhub";
#endif
}

int p_is_admin(void) { return geteuid() == 0 || (is_android() && geteuid() == 2000); }   /* Android: the adb user has sufficient privileges to install */
int p_mkdir(const char *path) { return mkdir(path, 0700) == 0 || errno == EEXIST ? 0 : -1; }
void p_private_files(void) { umask(077); }
int p_private_dir(const char *path) { return chmod(path, 0700) ? -1 : 0; }
/* ---------- Android ----------
 * Use the same binary as on other Linux systems; detect Android at runtime by the presence of /system/bin/getprop. All system information is in system properties (no os-release; hostname always localhost; no zoneinfo) */
#ifdef __linux__
static struct { const char *k; char v[96]; } AP[] = {
    { "ro.product.manufacturer", "" }, { "ro.product.model", "" }, { "ro.build.version.release", "" }, { "ro.build.version.incremental", "" },
    { "ro.product.marketname", "" }, { "ro.config.marketing_name", "" }, { "ro.vendor.oplus.market.name", "" }, { "ro.vivo.market.name", "" } };   /* Last four: vendor-specific product names */
#define NAP (sizeof AP / sizeof AP[0])
static const char *aprop(const char *key)               /* Read all required properties at once (one "[name]: [value]" per line), then use the cache */
{
    static int got;
    if (!got) {
        got = 1;
        FILE *f = popen("/system/bin/getprop 2>/dev/null", "r");
        char l[600];
        while (f && fgets(l, sizeof l, f)) {
            char *m = strstr(l, "]: ["), *e = strrchr(l, ']');
            if (l[0] != '[' || !m || e < m + 4) continue;
            *m = 0; *e = 0;
            for (size_t i = 0; i < NAP; i++) if (!strcmp(l + 1, AP[i].k)) snprintf(AP[i].v, sizeof AP[i].v, "%s", m + 4);
        }
        if (f) pclose(f);
    }
    for (size_t i = 0; i < NAP; i++) if (!strcmp(key, AP[i].k)) return AP[i].v;
    return "";
}
static void android_tz(void)                            /* Time zone: ask the system's date for the current offset in hours (restart required after DST changes) */
{
    static int done;
    if (done || !is_android()) return;
    done = 1; unsetenv("TZ");                           /* Recalculate because the environment carries over when an upgrade replaces the executable */
    FILE *f = popen("/system/bin/date +%z 2>/dev/null", "r");
    char z[16] = "", tz[40];
    if (f) { if (!fgets(z, sizeof z, f)) z[0] = 0; pclose(f); }
    if ((z[0] != '+' && z[0] != '-') || strspn(z + 1, "0123456789") != 4) return;
    snprintf(tz, sizeof tz, "<%.5s>%c%.2s:%.2s", z, z[0] == '+' ? '-' : '+', z + 1, z + 3);   /* POSIX notation: UTC+8 is -08:00 */
    setenv("TZ", tz, 1); tz_ours = 1;
}
#endif

void p_hostname(char *out, size_t cap)
{
    if (gethostname(out, cap)) snprintf(out, cap, "host");
    out[cap - 1] = 0;
#ifdef __linux__
    if (is_android() && !strcmp(out, "localhost")) {    /* No hostname set: use the product name, falling back to the model */
        for (size_t i = 4; i < NAP; i++) if (aprop(AP[i].k)[0]) { snprintf(out, cap, "%s", AP[i].v); return; }
        if (aprop("ro.product.model")[0]) snprintf(out, cap, "%s", aprop("ro.product.model"));
    }
#endif
}
const char *p_plat(void)                                /* Release packages are still linux-* (CH_PLAT), but the reported platform is android-* */
{
#ifdef __linux__
    static char a[40];
    if (is_android() && !strncmp(CH_PLAT, "linux-", 6)) { snprintf(a, sizeof a, "android-%s", &CH_PLAT[6]); return a; }
#endif
    return CH_PLAT;
}
void p_sleep_ms(int ms) { poll(NULL, 0, ms); }

const char *p_service_kind(void)
{
    const char *k = getenv("CUSTHUB_SVC_KIND");
    if (k && *k) return k;
    if (is_android()) return "android";
    if (user_mode) return is_dir("/Library/LaunchAgents") ? "launchd-user" : is_file("/bin/systemctl") || is_file("/usr/bin/systemctl") ? "systemd-user" : "";
    if (is_dir("/Library/LaunchDaemons")) return "launchd";
    if (is_file("/etc/openwrt_release")) return "procd";
    if (is_file("/bin/systemctl") || is_file("/usr/bin/systemctl")) return "systemd";
    return "";
}

#if !TARGET_OS_IOS
#define SD_UNIT "/etc/systemd/system/custhub.service"
#define PROCD   "/etc/init.d/custhub"
#define PLIST   "/Library/LaunchDaemons/com.custhub.run.plist"

static int dry(void) { return getenv("CUSTHUB_SVC_DRY") != NULL; }

static char run_out[300];                                /* Output of the last system command (included in the error message on failure) */
static int run_q(const char *const *av)                /* Run a system command; only log it during a dry run */
{
    if (dry()) return 0;
    char out[512];
    int r = p_run(av, out, sizeof out, 60);
    for (char *c = out; *c; c++) if (*c == '\n' || *c == '\r') *c = ' ';
    snprintf(run_out, sizeof run_out, "%s%s", r == 127 ? T("command not found: ") : "", out);
    return r;
}

static int put_file(const char *dir, const char *path, const char *text, int exec)
{
    char p[1200];
    if (dry()) {                                        /* Dry run: write to dir/dry/<filename> */
        const char *b = strrchr(path, '/');
        snprintf(p, sizeof p, "%s/dry", dir); p_mkdir(p);
        snprintf(p, sizeof p, "%s/dry/%s", dir, b ? b + 1 : path);
    } else snprintf(p, sizeof p, "%s", path);
    FILE *f = fopen(p, "w");
    if (!f) return -1;
    int ok = fputs(text, f) >= 0;
    ok = fclose(f) == 0 && ok;
    if (exec) chmod(p, 0755);
    return ok ? 0 : -1;
}

#endif
/* ---------- Android startup at boot ----------
 * With root (Magisk / KernelSU / APatch all support /data/adb/service.d): install a boot script that waits for boot to complete, starts custhub and restarts it 5 seconds after a crash; custhub drops privileges to adb before running
 * Without root: the system provides no boot hook, so custhub can only run in the background and someone must start it again after a reboot
 * Save the installed script contents in the node directory's boot file (first line: ok / no): skip requesting root if unchanged (each request triggers a prompt); the daemon replaces the script itself if it changes (upgrade) */
#ifdef __linux__
#define BOOT "/data/adb/service.d/custhub.sh"
static char boot_s[1600];
static const char *boot_script(const char *dir)         /* dir = node directory */
{
    char h[300]; snprintf(h, sizeof h, "%s", dir); char *sl = strrchr(h, '/'); if (sl) *sl = 0;
    snprintf(boot_s, sizeof boot_s, "#!/system/bin/sh\n"
                 "# custhub: started at boot, restarted when it dies (installed by custhub join, deleted by custhub remove)\n"
                 "export PATH=$PATH:/system/bin:/system/xbin:/vendor/bin\n"
                 "H=%s S=" BOOT " P=/data/adb/custhub.pid\n"
        "[ \"$1\" = loop ] || { setsid sh $S loop </dev/null >/dev/null 2>&1 & exit 0; }\n"
        "o=$(cat $P 2>/dev/null); [ -n \"$o\" ] && [ \"$o\" != $$ ] && grep -q custhub.sh /proc/$o/cmdline 2>/dev/null && exit 0\n"
        "echo $$ >$P\n"
        "until [ \"$(getprop sys.boot_completed)\" = 1 ]; do sleep 3; done\n"
        "while [ -f $S ] && [ -x $H/custhub ]; do\n"
        "  pgrep -f \"custhub run %s\" >/dev/null || $H/custhub run %s </dev/null >/dev/null 2>&1\n"
        "  sleep 5\ndone\nrm -f $P\n", h, dir, dir);
    return boot_s;
}
static int as_root(const char *cmds)                    /* Feed commands to root's sh via standard input; return the exit code, nonzero if root is unavailable */
{
    FILE *f = popen(geteuid() == 0 ? "sh >/dev/null 2>&1" : "su -c sh >/dev/null 2>&1", "w");
    if (!f) return -1;
    fputs(cmds, f);
    int st = pclose(f);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}
static int boot_mark(const char *dir, const char *want, char *state)   /* 1 if the saved script matches the desired script; state holds the result from that time */
{
    char p[1300], b[1700]; snprintf(p, sizeof p, "%s/boot", dir);
    FILE *f = fopen(p, "r"); if (!f) return 0;
    size_t n = fread(b, 1, sizeof b - 1, f); fclose(f); b[n] = 0;
    if (n < 3) return 0;
    *state = b[0];
    return !strcmp(b + 3, want);
}
static int boot_install(const char *dir)
{
    static char c[2400]; const char *s = boot_script(dir);
    char h[300]; snprintf(h, sizeof h, "%s", dir); char *sl = strrchr(h, '/'); if (sl) *sl = 0;
    snprintf(c, sizeof c, "[ -d /data/adb/service.d ] || exit 3\n[ \"$(id -u)\" = 0 ] || exit 4\ncat >" BOOT ".tmp <<'CUSTHUB_EOF' || exit 5\n%sCUSTHUB_EOF\n"
             "chmod 755 " BOOT ".tmp && mv " BOOT ".tmp " BOOT " || exit 6\nchown -R 2000:2000 %s\nsh " BOOT "\nexit 0\n", s, h);
    int bad = as_root(c);
    char p[1300]; snprintf(p, sizeof p, "%s/boot", dir);
    FILE *f = fopen(p, "w");
    if (f) { fprintf(f, "%s\n%s", bad ? "no" : "ok", s); fclose(f); }
    if (f && geteuid() == 0 && chown(p, 2000, 2000)) { /* No effect */ }
    return bad ? -1 : 0;
}
#endif

/* At daemon startup: on Android, drop privileges to adb and install or update the boot script if missing or outdated (in a separate process to avoid delaying startup) */
void p_run_prepare(const char *dir)
{
#ifdef __linux__
    char std[1200]; snprintf(std, sizeof std, "%s/node", p_install_dir());
    if (!is_android() || strcmp(dir, std)) return;
    if (geteuid() == 0) {
        static const gid_t gs[] = { 2000, 1004, 1007, 1011, 1015, 1028, 1078, 1079, 3001, 3002, 3003, 3006, 3009, 3011 };   /* Groups used by adb shell */
        if (setgroups(sizeof gs / sizeof gs[0], gs) || setgid(2000) || setuid(2000)) { fprintf(stderr, T("cannot drop to the adb identity: %s\n"), strerror(errno)); exit(1); }
        prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);             /* Otherwise we cannot change our own SELinux domain */
        int fd = open("/proc/self/attr/current", O_WRONLY);
        if (fd >= 0) { if (write(fd, "u:r:shell:s0", 12) < 0) { /* Stay in the original domain if the switch fails */ } close(fd); }
    }
    char st = 0;
    if (boot_mark(dir, boot_script(dir), &st)) return;
    pid_t c = fork();
    if (c == 0) {
        if (fork()) _exit(0);
        setsid();
        for (int f = 0; f < 1024; f++) close(f);
        int nul = open("/dev/null", O_RDWR); if (nul == 0) { dup2(0, 1); dup2(0, 2); }
        boot_install(dir); _exit(0);
    }
    if (c > 0) waitpid(c, NULL, 0);
#else
    (void)dir;
#endif
}
const char *p_conf_default(void) { return is_android() ? "relay off\nupnp off\n" : ""; }

/* Normalize the proxy address: strip http:// and the trailing /; reject non-HTTP proxies such as socks */
static int proxy_norm(const char *v, char *out, size_t cap)
{
    if (!v || !*v) return -1;
    if (strstr(v, "://") && strncmp(v, "http://", 7) && strncmp(v, "HTTP://", 7)) return -1;
    if (!strncmp(v, "http://", 7) || !strncmp(v, "HTTP://", 7)) v += 7;
    const char *at = strchr(v, '@'); if (at) v = at + 1;   /* Username/password authentication is unsupported; keep only the address (use it if the connection succeeds, otherwise report that the proxy refused the connection) */
    size_t n = strcspn(v, "/ \t\r\n");
    if (!n || n >= cap || !memchr(v, ':', n)) return -1;
    memcpy(out, v, n); out[n] = 0;
    return 0;
}
int p_dns_servers(char out[][48], int max)           /* IPv4 nameserver from /etc/resolv.conf (OpenWrt's dnsmasq at 127.0.0.1 works too) */
{
    FILE *f = fopen("/etc/resolv.conf", "r");
    if (!f) return 0;
    char l[256]; int n = 0;
    while (n < max && fgets(l, sizeof l, f)) {
        char ip[64]; struct in_addr a;
        if (sscanf(l, "nameserver %63s", ip) == 1 && inet_pton(AF_INET, ip, &a) == 1) snprintf(out[n++], 48, "%s", ip);
    }
    fclose(f);
    return n;
}
int p_sys_proxy(char *out, size_t cap)
{
    static const char *k[] = { "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy" };
    for (int i = 0; i < 4; i++) if (!proxy_norm(getenv(k[i]), out, cap)) return 0;
    return -1;
}
   /* Phones default to outbound connections only, with no listening or router changes */

#if TARGET_OS_IOS
void p_group_share(const char *path, int dir) { }
#else
int p_service_ready(char *why, size_t wcap) { (void)why; (void)wcap; return 0; }

int p_service_install(const char *exe, const char *dir, char *why, size_t wcap)
{
    const char *k = p_service_kind();
    static char t[4096];
    if (!strcmp(k, "systemd")) {
        snprintf(t, sizeof t, "[Unit]\nDescription=custhub\nAfter=network-online.target\nWants=network-online.target\n\n"
                 "[Service]\nExecStart=\"%s\" run \"%s\"\nRestart=always\nRestartSec=5\nKillMode=process\n\n"
                 "[Install]\nWantedBy=multi-user.target\n", exe, dir);
        if (put_file(dir, SD_UNIT, t, 0)) { snprintf(why, wcap, N_("cannot write %s"), SD_UNIT); return -1; }
        const char *a[] = { "systemctl", "daemon-reload", NULL }, *b[] = { "systemctl", "enable", "custhub", NULL }, *c[] = { "systemctl", "restart", "custhub", NULL };
        run_q(a); run_q(b);
        if (run_q(c)) { snprintf(why, wcap, N_("systemctl restart custhub failed: %s"), run_out); return -1; }
    } else if (!strcmp(k, "procd")) {
        snprintf(t, sizeof t, "#!/bin/sh /etc/rc.common\n"
                 "# custhub: started at boot, restarted by procd when it dies\n"
                 "START=99\n"
                 "USE_PROCD=1\n"
                 "\n"
                 "start_service() {\n"
                 "\tprocd_open_instance\n"
                 "\tprocd_set_param command \"%s\" run \"%s\"\n"
                 "\tprocd_set_param respawn 3600 5 0\n"
                 "\tprocd_close_instance\n"
                 "}\n", exe, dir);
        if (put_file(dir, PROCD, t, 1)) { snprintf(why, wcap, N_("cannot write %s"), PROCD); return -1; }
        const char *a[] = { PROCD, "enable", NULL }, *b[] = { PROCD, "restart", NULL };
        run_q(a);
        if (run_q(b)) { snprintf(why, wcap, N_("%s restart failed: %s"), PROCD, run_out); return -1; }
    } else if (!strcmp(k, "launchd")) {
        snprintf(t, sizeof t, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                 "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
                 "<plist version=\"1.0\"><dict>\n<key>Label</key><string>com.custhub.run</string>\n"
                 "<key>ProgramArguments</key><array><string>%s</string><string>run</string><string>%s</string></array>\n"
                 "<key>RunAtLoad</key><true/>\n<key>KeepAlive</key><true/>\n<key>ThrottleInterval</key><integer>5</integer>\n"
                 "</dict></plist>\n", exe, dir);
        if (put_file(dir, PLIST, t, 0)) { snprintf(why, wcap, N_("cannot write %s"), PLIST); return -1; }
        const char *a[] = { "launchctl", "bootout", "system/com.custhub.run", NULL }, *b[] = { "launchctl", "bootstrap", "system", PLIST, NULL };
        run_q(a);
        if (run_q(b)) { snprintf(why, wcap, N_("launchctl bootstrap failed: %s"), run_out); return -1; }
    } else if (!strcmp(k, "launchd-user")) {            /* User mode (Mac): LaunchAgent for the current user's account */
        char pl[1100], dom[40]; snprintf(pl, sizeof pl, "%s/Library/LaunchAgents/com.custhub.run.plist", getenv("HOME") ? getenv("HOME") : "");
        snprintf(dom, sizeof dom, "gui/%d", (int)getuid());
        snprintf(t, sizeof t, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                 "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
                 "<plist version=\"1.0\"><dict>\n<key>Label</key><string>com.custhub.run</string>\n"
                 "<key>ProgramArguments</key><array><string>%s</string><string>run</string><string>%s</string></array>\n"
                 "<key>RunAtLoad</key><true/>\n<key>KeepAlive</key><true/>\n<key>ThrottleInterval</key><integer>5</integer>\n"
                 "</dict></plist>\n", exe, dir);
        if (put_file(dir, pl, t, 0)) { snprintf(why, wcap, N_("cannot write %s"), pl); return -1; }
        char svc[60]; snprintf(svc, sizeof svc, "%s/com.custhub.run", dom);
        const char *a[] = { "launchctl", "bootout", svc, NULL }, *b[] = { "launchctl", "bootstrap", dom, pl, NULL };
        run_q(a);
        if (run_q(b)) { snprintf(why, wcap, N_("launchctl bootstrap %s failed: %s"), dom, run_out); return -1; }
    } else if (!strcmp(k, "systemd-user")) {            /* User mode (Linux): systemd --user */
        char u[1100]; snprintf(u, sizeof u, "%s/.config/systemd/user/custhub.service", getenv("HOME") ? getenv("HOME") : "");
        if (!dry()) { char d1[1100]; snprintf(d1, sizeof d1, "%s/.config", getenv("HOME")); mkdir(d1, 0755);
                      snprintf(d1, sizeof d1, "%s/.config/systemd", getenv("HOME")); mkdir(d1, 0755);
                      snprintf(d1, sizeof d1, "%s/.config/systemd/user", getenv("HOME")); mkdir(d1, 0755); }
        snprintf(t, sizeof t, "[Unit]\nDescription=custhub (user mode)\n\n[Service]\nExecStart=\"%s\" run \"%s\"\nRestart=always\nRestartSec=5\n\n[Install]\nWantedBy=default.target\n", exe, dir);
        if (put_file(dir, u, t, 0)) { snprintf(why, wcap, N_("cannot write %s"), u); return -1; }
        const char *a[] = { "systemctl", "--user", "daemon-reload", NULL }, *b[] = { "systemctl", "--user", "enable", "custhub", NULL },
                   *c[] = { "systemctl", "--user", "restart", "custhub", NULL };
        run_q(a); run_q(b);
        if (run_q(c)) { snprintf(why, wcap, N_("systemctl --user restart custhub failed: %s"), run_out); return -1; }
#ifdef __linux__
    } else if (!strcmp(k, "android") && !dry()) {
        if (boot_install(dir)) {
            printf(T("  No root (or no /data/adb/service.d): it works now, but will not come back after the phone restarts\n")); fflush(stdout);
            pid_t pid = fork();
            if (pid == 0) {
                setsid();
                int nul = open("/dev/null", O_RDWR); if (nul >= 0) { dup2(nul, 0); dup2(nul, 1); dup2(nul, 2); }
                for (int f = 3; f < 1024; f++) close(f);
                execl(exe, exe, "run", dir, (char *)NULL); _exit(127);
            }
        } else { printf(T("  Start at boot: installed\n")); fflush(stdout); }
#endif
    } else if (!strcmp(k, "android")) {                 /* Dry run: start below */
    } else { snprintf(why, wcap, N_("unknown service manager on this machine (expected systemd / procd / launchd)")); return -1; }
    if (dry()) {                                        /* Dry run: start directly in the background without changing the system */
        pid_t pid = fork();
        if (pid == 0) {
            setsid();
            int nul = open("/dev/null", O_RDWR); if (nul >= 0) { dup2(nul, 0); dup2(nul, 1); dup2(nul, 2); }
            for (int f = 3; f < 1024; f++) close(f);
            execl(exe, exe, "run", dir, (char *)NULL); _exit(127);
        }
        char p[1200]; snprintf(p, sizeof p, "%s/dry/pid", dir);
        FILE *f = fopen(p, "w"); if (f) { fprintf(f, "%d\n", (int)pid); fclose(f); }
    }
    return 0;
}

int p_service_remove(const char *dir, char *why, size_t wcap)
{
    const char *k = p_service_kind();
    (void)why; (void)wcap;
    if (dry()) {
        char p[1200], t[32]; snprintf(p, sizeof p, "%s/dry/pid", dir);
        FILE *f = fopen(p, "r");
        if (f) { if (fgets(t, sizeof t, f)) kill((pid_t)atoi(t), SIGTERM); fclose(f); }
        return 0;
    }
#ifdef __linux__
    if (!strcmp(k, "android")) {
        char c[600], st = 0; int r = -1;
        snprintf(c, sizeof c, "rm -f " BOOT "\no=$(cat /data/adb/custhub.pid 2>/dev/null)\n[ -n \"$o\" ] && grep -q custhub.sh /proc/$o/cmdline 2>/dev/null && kill $o\nrm -f /data/adb/custhub.pid\npkill -f 'custhub run %s'\nexit 0\n", dir);
        boot_mark(dir, "", &st);
        if (st == 'o') r = as_root(c);                  /* Request root only if a boot script was previously installed */
        if (r) { char e[700]; snprintf(e, sizeof e, "pkill -f 'custhub run %s' >/dev/null 2>&1", dir); if (system(e)) { /* Not running */ } }
        char p[1300]; snprintf(p, sizeof p, "%s/boot", dir); unlink(p);
        p_sleep_ms(500);
        return 0;
    }
#endif
    if (!strcmp(k, "systemd")) {
        const char *a[] = { "systemctl", "disable", "--now", "custhub", NULL }; run_q(a);
        unlink(SD_UNIT);
        const char *b[] = { "systemctl", "daemon-reload", NULL }; run_q(b);
    } else if (!strcmp(k, "procd")) {
        const char *a[] = { PROCD, "stop", NULL }, *b[] = { PROCD, "disable", NULL }; run_q(a); run_q(b);
        unlink(PROCD);
    } else if (!strcmp(k, "launchd")) {
        const char *a[] = { "launchctl", "bootout", "system/com.custhub.run", NULL }; run_q(a);
        unlink(PLIST);
    } else if (!strcmp(k, "launchd-user")) {
        char svc[60], pl[1100]; snprintf(svc, sizeof svc, "gui/%d/com.custhub.run", (int)getuid());
        snprintf(pl, sizeof pl, "%s/Library/LaunchAgents/com.custhub.run.plist", getenv("HOME") ? getenv("HOME") : "");
        const char *a[] = { "launchctl", "bootout", svc, NULL }; run_q(a);
        unlink(pl);
    } else if (!strcmp(k, "systemd-user")) {
        char u[1100]; snprintf(u, sizeof u, "%s/.config/systemd/user/custhub.service", getenv("HOME") ? getenv("HOME") : "");
        const char *a[] = { "systemctl", "--user", "disable", "--now", "custhub", NULL }; run_q(a);
        unlink(u);
        const char *b[] = { "systemctl", "--user", "daemon-reload", NULL }; run_q(b);
    }
    return 0;
}

/* Add the command to PATH: root -> symlink /usr/local/bin/custhub (OpenWrt: /usr/bin/custhub) to exe; regular users -> ~/.local/bin/custhub,
 * then append a PATH line to ~/.zshrc (and ~/.bashrc if it exists), marked "# custhub" for removal by marker during uninstall
 * Leave any existing non-symlink file of the same name at that location untouched. Dry runs leave the system unchanged; CUSTHUB_PATH_DIR overrides the symlink directory (for testing) */
#define RC_LINE "export PATH=\"$HOME/.local/bin:$PATH\"  # custhub\n"
static void rc_edit(const char *home, const char *name, int on, int create)
{
    char p[1200]; snprintf(p, sizeof p, "%s/%s", home, name);
    static char t[262144]; size_t n = 0;
    FILE *f = fopen(p, "r");
    if (!f && !(on && create)) return;
    if (f) { n = fread(t, 1, sizeof t - 1, f); fclose(f); }
    t[n] = 0;
    if (n == sizeof t - 1) return;                      /* Leave oversized files untouched */
    int has = strstr(t, "# custhub") != NULL;
    if (on) {
        if (has || strstr(t, ".local/bin")) return;     /* Already present (added by us or previously set by the user) */
        f = fopen(p, "a"); if (!f) return;
        if (n && t[n - 1] != '\n') fputc('\n', f);
        fputs(RC_LINE, f); fclose(f);
        if (create && n == 0) chmod(p, 0644);
    } else if (has) {
        f = fopen(p, "w"); if (!f) return;              /* Truncate and rewrite to preserve the original permissions */
        for (char *l = t; *l; ) {
            char *e = strchr(l, '\n'); size_t k = e ? (size_t)(e - l + 1) : strlen(l);
            if (!(strstr(l, "# custhub") && strstr(l, "# custhub") < l + k)) fwrite(l, 1, k, f);
            l += k;
        }
        fclose(f);
    }
}

int p_path_link(const char *exe, int on, char *how, size_t cap)
{
    how[0] = 0;
    const char *pd = getenv("CUSTHUB_PATH_DIR");
    if ((dry() || is_android()) && !(pd && *pd)) return 0;
    int user = geteuid() != 0;
    const char *home = getenv("HOME");
    if (user && (!home || !*home)) { struct passwd *pw = getpwuid(getuid()); home = pw ? pw->pw_dir : NULL; }
    char d[1100], ln[1200];
    if (pd && *pd) snprintf(d, sizeof d, "%s", pd);
    else if (!user) snprintf(d, sizeof d, "%s", is_file("/etc/openwrt_release") ? "/usr/bin" : "/usr/local/bin");
    else if (home) snprintf(d, sizeof d, "%s/.local/bin", home);
    else { snprintf(how, cap, N_("cannot find the home directory")); return -1; }
    snprintf(ln, sizeof ln, "%s/custhub", d);
    struct stat st; char cur[1200]; long cl = -1;
    int there = lstat(ln, &st) == 0;
    if (there && S_ISLNK(st.st_mode)) { cl = (long)readlink(ln, cur, sizeof cur - 1); if (cl >= 0) cur[cl] = 0; }
    if (!on) {
        if (there && S_ISLNK(st.st_mode) && cl >= 0 && strstr(cur, "custhub")) unlink(ln);
        if (user && home && !(pd && *pd)) { rc_edit(home, ".zshrc", 0, 0); rc_edit(home, ".bashrc", 0, 0); rc_edit(home, ".profile", 0, 0); }
        snprintf(how, cap, "%s", ln);
        return 0;
    }
    if (there && !S_ISLNK(st.st_mode)) { snprintf(how, cap, N_("%s is another file, left alone"), ln); return -1; }
    if (!(there && cl >= 0 && !strcmp(cur, exe))) {
        if (!is_dir(d)) {                               /* Allow others to traverse newly created directories (umask is 077) */
            if (user && home) { char l1[1100]; snprintf(l1, sizeof l1, "%s/.local", home); if (!mkdir(l1, 0755)) chmod(l1, 0755); }
            if (mkdir(d, 0755) == 0) chmod(d, 0755);
        }
        if (there) unlink(ln);
        if (symlink(exe, ln)) { snprintf(how, cap, N_("cannot link %s: %s"), ln, strerror(errno)); return -1; }
    }
    if (user && home && !(pd && *pd)) {
        const char *sh = getenv("SHELL");
        int zsh = (sh && strstr(sh, "zsh")) || is_dir("/Library");   /* Mac defaults to zsh */
        rc_edit(home, ".zshrc", 1, zsh);
        rc_edit(home, ".bashrc", 1, 0);
        snprintf(how, cap, N_("%s (takes effect in new terminals)"), ln);
    } else snprintf(how, cap, "%s", ln);
    return 0;
}

/* ---------- Who can use custhub on this machine: the custhub user group ---------- */
#define GRP "custhub"
static int has_cmd(const char *c)
{
    static const char *dirs[] = { "/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/local/sbin", "/usr/local/bin" };
    char p[200];
    for (size_t i = 0; i < sizeof dirs / sizeof dirs[0]; i++) { snprintf(p, sizeof p, "%s/%s", dirs[i], c); if (access(p, X_OK) == 0) return 1; }
    return 0;
}

int p_group_setup(char *why, size_t wcap)
{
    why[0] = 0;
    if (dry() || is_android() || getgrnam(GRP)) return 0;   /* Android does not support creating user groups */
    int r;
    if (is_dir("/Library")) { const char *a[] = { "dseditgroup", "-o", "create", "-r", "custhub users", GRP, NULL }; r = run_q(a); }
    else if (has_cmd("groupadd")) { const char *a[] = { "groupadd", "-r", GRP, NULL }; r = run_q(a); }
    else { const char *a[] = { "addgroup", "-S", GRP, NULL }; r = run_q(a); }
    if (r || !getgrnam(GRP)) { snprintf(why, wcap, N_("cannot create the group %s: %s"), GRP, run_out); return -1; }
    return 0;
}

void p_group_share(const char *path, int dir)
{
    if (dry()) return;
    struct group *g = getgrnam(GRP);
    if (!g || geteuid() != 0) return;
    if (chown(path, (uid_t)-1, g->gr_gid) == 0) chmod(path, dir ? 0710 : 0640);
}

int p_group_user(const char *user, int add, char *why, size_t wcap)
{
    why[0] = 0;
    if (!getpwnam(user)) { snprintf(why, wcap, N_("no such account: %s"), user); return -1; }
    if (dry()) return 0;
    if (p_group_setup(why, wcap)) return -1;
    int r;
    if (is_dir("/Library")) { const char *a[] = { "dseditgroup", "-o", "edit", add ? "-a" : "-d", user, "-t", "user", GRP, NULL }; r = run_q(a); }
    else if (add && has_cmd("usermod")) { const char *a[] = { "usermod", "-aG", GRP, user, NULL }; r = run_q(a); }
    else if (!add && has_cmd("gpasswd")) { const char *a[] = { "gpasswd", "-d", user, GRP, NULL }; r = run_q(a); }
    else { const char *a[] = { add ? "addgroup" : "delgroup", user, GRP, NULL }; r = run_q(a); }
    if (r) { snprintf(why, wcap, "%s", run_out); return -1; }
    return 0;
}

int p_group_list(char *out, size_t cap)
{
    out[0] = 0;
    struct group *g = getgrnam(GRP);
    if (!g) return -1;
    size_t n = 0;
    for (char **m = g->gr_mem; m && *m && n < cap - 1; m++) n += (size_t)snprintf(out + n, cap - n, "%s%s", n ? " " : "", *m);
    return 0;
}

int p_group_member(void)
{
    if (p_is_admin()) return 1;
    struct group *g = getgrnam(GRP);
    if (!g) return 0;
    gid_t l[256]; int n = getgroups(256, l);
    for (int i = 0; i < n; i++) if (l[i] == g->gr_gid) return 1;
    return getegid() == g->gr_gid;
}

void p_public_dir(const char *path) { if (!dry()) chmod(path, 0755); }

void p_username(char *out, size_t cap)
{
    struct passwd *pw = getpwuid(geteuid());
    if (pw) snprintf(out, cap, "%s", pw->pw_name);
    else snprintf(out, cap, "uid %u", (unsigned)geteuid());   /* /etc/passwd is empty on Android */
}

const char *p_invoker(void)
{
    const char *u = getenv("SUDO_USER");
    return u && *u && strcmp(u, "root") ? u : NULL;
}

int p_elevate(int argc, char **argv)
{
    if (geteuid() == 0 || !has_cmd("sudo")) return -1;
    char self[1200];
    if (p_self_path(self, sizeof self)) return -1;
    static char *av[80]; int k = 0;
    av[k++] = "sudo"; av[k++] = "--preserve-env=SSH_AUTH_SOCK,CUSTHUB_PASSPHRASE"; av[k++] = self;
    for (int i = 1; i < argc && k < 79; i++) av[k++] = argv[i];
    av[k] = NULL;
    fflush(stdout); fflush(stderr);
    execvp("sudo", av);
    return -1;
}

#endif
/* ---------- Identify this machine ---------- */
#ifndef __APPLE__
static void read_line_file(const char *p, char *out, size_t cap)
{
    out[0] = 0; FILE *f = fopen(p, "r"); if (!f) return;
    if (fgets(out, (int)cap, f)) { size_t n = strcspn(out, "\r\n"); out[n] = 0; while (n && out[n - 1] == ' ') out[--n] = 0; }
    fclose(f);
}
static void kv_file(const char *p, const char *key, char *out, size_t cap)   /* Files in KEY="value" format */
{
    out[0] = 0; FILE *f = fopen(p, "r"); if (!f) return;
    char l[400]; size_t kl = strlen(key);
    while (fgets(l, sizeof l, f)) if (!strncmp(l, key, kl) && l[kl] == '=') {
        char *v = l + kl + 1; v[strcspn(v, "\r\n")] = 0;
        size_t n = strlen(v); if (n && (v[0] == '"' || v[0] == '\'')) { v++; n -= 2; if ((long)n < 0) n = 0; v[n] = 0; }
        snprintf(out, cap, "%s", v); break;
    }
    fclose(f);
}
#endif
void p_machine(char *os, size_t ocap, char *model, size_t mcap)
{
    os[0] = model[0] = 0;
#ifdef __APPLE__
    char v[64] = "", m[96] = ""; size_t n = sizeof v;
    if (!sysctlbyname("kern.osproductversion", v, &n, NULL, 0)) snprintf(os, ocap, TARGET_OS_IOS ? "iOS %s" : "macOS %s", v);
    n = sizeof m;
    if (!sysctlbyname(TARGET_OS_IOS ? "hw.machine" : "hw.model", m, &n, NULL, 0)) snprintf(model, mcap, "Apple %s", m);
#else
#ifdef __linux__
    if (is_android()) {                                 /* "Android 12 (version number)", "manufacturer model" */
        const char *inc = aprop("ro.build.version.incremental"), *man = aprop("ro.product.manufacturer"), *mod = aprop("ro.product.model");
        snprintf(os, ocap, "Android %s%s%s%s", aprop("ro.build.version.release"), inc[0] ? " (" : "", inc, inc[0] ? ")" : "");
        snprintf(model, mcap, "%s%s%s", man, man[0] && mod[0] ? " " : "", mod);
        return;
    }
#endif
    if (is_file("/etc/openwrt_release")) kv_file("/etc/openwrt_release", "DISTRIB_DESCRIPTION", os, ocap);
    if (!os[0]) kv_file("/etc/os-release", "PRETTY_NAME", os, ocap);
    read_line_file("/tmp/sysinfo/model", model, mcap);                     /* OpenWrt: router model */
    if (!model[0]) read_line_file("/proc/device-tree/model", model, mcap);  /* ARM boards */
    if (!model[0]) {
        char ven[64], prod[64]; read_line_file("/sys/devices/virtual/dmi/id/sys_vendor", ven, sizeof ven);
        read_line_file("/sys/devices/virtual/dmi/id/product_name", prod, sizeof prod);
        if (prod[0]) snprintf(model, mcap, "%s%s%s", ven, ven[0] ? " " : "", prod);
    }
#endif
}

void p_kill_strays(void) { }

int p_rmtree(const char *path)
{
    struct stat st;
    if (lstat(path, &st)) return 0;
    if (!S_ISDIR(st.st_mode)) return unlink(path) ? -1 : 0;
    DIR *d = opendir(path);
    int bad = 0;
    if (d) {
        struct dirent *e;
        char p[2048];
        while ((e = readdir(d))) {
            if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
            snprintf(p, sizeof p, "%s/%s", path, e->d_name);
            if (p_rmtree(p)) bad = 1;
        }
        closedir(d);
    }
    return rmdir(path) || bad ? -1 : 0;
}

int p_read_secret(const char *prompt, char *buf, size_t cap)
{
    int fd = open("/dev/tty", O_RDWR);
    if (fd < 0) fd = 0;
    struct termios t, o; int tty = !tcgetattr(fd, &o);
    if (write(fd == 0 ? 2 : fd, prompt, strlen(prompt)) < 0) { /* Read even if writing the prompt fails */ }
    if (tty) { t = o; t.c_lflag &= ~(unsigned)ECHO; t.c_lflag |= ECHONL; tcsetattr(fd, TCSANOW, &t); }
    size_t n = 0; char c;
    while (n < cap - 1 && read(fd, &c, 1) == 1 && c != '\n') buf[n++] = c;
    buf[n] = 0;
    if (tty) tcsetattr(fd, TCSANOW, &o);
    if (fd > 0) close(fd);
    return n ? 0 : -1;
}

int p_ui_lang(char *b, size_t cap) { (void)b; (void)cap; return -1; }     /* LANG and friends say it */

void p_setenv(const char *k, const char *v)
{
    if (v) setenv(k, v, 1); else unsetenv(k);
}
