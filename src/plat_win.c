/* Platform module: Windows (Win10 1809 and later, design-v3 section 0). Only this file and plat_posix.c may include system headers */
#include "plat.h"
#include "plat_win.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <shellapi.h>
#include <aclapi.h>
#include <sddl.h>
#include <tlhelp32.h>
#include <iphlpapi.h>
#include <stdio.h>
#include <io.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>

#define RtlGenRandom SystemFunction036
BOOLEAN NTAPI RtlGenRandom(PVOID buf, ULONG len);   /* advapi32 */

static int would(int e) { return e == WSAEWOULDBLOCK || e == WSAEINTR; }

int p_init(void)
{
    /* Long-lived clients can open many control connections per process. */
    static int initialized;
    if (initialized) return 0;
    WSADATA w;
    int rc = WSAStartup(MAKEWORD(2, 2), &w);
    if (!rc) initialized = 1;
    return rc;
}

int p_poll(pfd_t *p, int n, int ms)
{
    static WSAPOLLFD q[1024];
    if (n > (int)(sizeof q / sizeof q[0])) n = (int)(sizeof q / sizeof q[0]);
    for (int i = 0; i < n; i++) {
        q[i].fd = (SOCKET)p[i].fd; q[i].revents = 0;
        q[i].events = (short)((p[i].ev & P_IN ? POLLRDNORM : 0) | (p[i].ev & P_OUT ? POLLWRNORM : 0));
    }
    int r = WSAPoll(q, (ULONG)n, ms);
    if (r < 0) return would(WSAGetLastError()) ? 0 : -1;
    for (int i = 0; i < n; i++)
        p[i].rev = (short)((q[i].revents & POLLRDNORM ? P_IN : 0) | (q[i].revents & POLLWRNORM ? P_OUT : 0) |
                           (q[i].revents & (POLLHUP | POLLERR | POLLNVAL) ? P_HUP : 0));
    return r;
}

long p_recv(int fd, void *b, size_t n)
{
    int r = recv((SOCKET)fd, (char *)b, (int)n, 0);
    if (r >= 0) return r;
    return would(WSAGetLastError()) ? P_AGAIN : P_FAIL;
}

long p_send(int fd, const void *b, size_t n)
{
    int r = send((SOCKET)fd, (const char *)b, (int)n, 0);
    if (r >= 0) return r;
    return would(WSAGetLastError()) ? P_AGAIN : P_FAIL;
}

void p_close(int fd) { closesocket((SOCKET)fd); }
void p_shut_wr(int fd) { shutdown((SOCKET)fd, SD_SEND); }

void p_nb(int fd)
{
    u_long one = 1; BOOL nd = TRUE;
    SetHandleInformation((HANDLE)(uintptr_t)fd, HANDLE_FLAG_INHERIT, 0);
    setsockopt((SOCKET)fd, IPPROTO_TCP, TCP_NODELAY, (const char *)&nd, sizeof nd);
    ioctlsocket((SOCKET)fd, FIONBIO, &one);
}

void p_block(int fd) { u_long z = 0; ioctlsocket((SOCKET)fd, FIONBIO, &z); }
int p_lasterr(void) { return WSAGetLastError(); }

const char *p_strerr(int e)
{
    static char b[64];
    switch (e) {
    case WSAECONNREFUSED: return T("connection refused");
    case WSAECONNRESET:   return T("connection reset");
    case WSAETIMEDOUT:    return T("timed out");
    case WSAEHOSTUNREACH: case WSAENETUNREACH: return T("network unreachable");
    }
    snprintf(b, sizeof b, T("WSA error %d"), e);
    return b;
}

int p_dial(const char *host, int port, int nb, char *why, size_t wcap)
{
    struct addrinfo hints, *ai = NULL;
    char ps[8];
    memset(&hints, 0, sizeof hints);
    hints.ai_socktype = SOCK_STREAM;
    snprintf(ps, sizeof ps, "%d", port);
    if (getaddrinfo(host, ps, &hints, &ai) || !ai) { snprintf(why, wcap, N_("cannot resolve %s"), host); return -1; }
    SOCKET s = socket(ai->ai_family, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) { snprintf(why, wcap, "%s", p_strerr(WSAGetLastError())); freeaddrinfo(ai); return -1; }
    if (nb) p_nb((int)s);
    int r = connect(s, ai->ai_addr, (int)ai->ai_addrlen);
    freeaddrinfo(ai);
    if (r < 0) {
        int e = WSAGetLastError();
        if (!(nb && (e == WSAEWOULDBLOCK || e == WSAEINPROGRESS))) { snprintf(why, wcap, "%s", p_strerr(e)); closesocket(s); return -1; }
    }
    return (int)s;
}

int p_dial_from(const char *host, int port, int lport, char *why, size_t wcap)
{
    struct sockaddr_in a, l; int one = 1;
    memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_port = htons((u_short)port);
    if (inet_pton(AF_INET, host, &a.sin_addr) != 1) { snprintf(why, wcap, N_("not an IPv4 address: %s"), host); return -1; }
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) { snprintf(why, wcap, N_("cannot open a socket")); return -1; }
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof one);
    memset(&l, 0, sizeof l); l.sin_family = AF_INET; l.sin_port = htons((u_short)lport);
    if (bind(s, (struct sockaddr *)&l, sizeof l)) { snprintf(why, wcap, N_("cannot bind local port %d"), lport); closesocket(s); return -1; }
    p_nb((int)s);
    if (connect(s, (struct sockaddr *)&a, sizeof a) == SOCKET_ERROR && WSAGetLastError() != WSAEWOULDBLOCK) { snprintf(why, wcap, N_("cannot dial (%d)"), WSAGetLastError()); closesocket(s); return -1; }
    return (int)s;
}

int p_dial_result(int fd)
{
    int err = 0, l = sizeof err;
    if (getsockopt((SOCKET)fd, SOL_SOCKET, SO_ERROR, (char *)&err, &l)) return WSAGetLastError();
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
    SOCKET s = socket(ai->ai_family, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) { freeaddrinfo(ai); return -1; }
    setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&one, sizeof one);
    if (ai->ai_family == AF_INET6) setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&one, sizeof one);   /* Open one listener each for v4 and v6 */   /* On Windows, SO_REUSEADDR lets a second process take over the same port: require exclusive access */
    if (bind(s, ai->ai_addr, (int)ai->ai_addrlen) || listen(s, 64)) { freeaddrinfo(ai); closesocket(s); return -1; }
    freeaddrinfo(ai);
    p_nb((int)s);
    return (int)s;
}

int p_listen_reuse(int port)
{
    struct sockaddr_in a; int one = 1;
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) return -1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof one);   /* Same as p_dial_from: share the same port */
    memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_port = htons((u_short)port);
    if (bind(s, (struct sockaddr *)&a, sizeof a) || listen(s, 64)) { closesocket(s); return -1; }
    p_nb((int)s);
    return (int)s;
}

int p_accept(int lfd, char *peer, size_t pcap)
{
    struct sockaddr_storage sa; int l = sizeof sa;
    SOCKET s = accept((SOCKET)lfd, (struct sockaddr *)&sa, &l);
    if (s == INVALID_SOCKET) return -1;
    char h[64] = "?"; int port = 0;
    if (sa.ss_family == AF_INET) { struct sockaddr_in *s4 = (void *)&sa; inet_ntop(AF_INET, &s4->sin_addr, h, sizeof h); port = ntohs(s4->sin_port); }
    else if (sa.ss_family == AF_INET6) { struct sockaddr_in6 *s6 = (void *)&sa; inet_ntop(AF_INET6, &s6->sin6_addr, h, sizeof h); port = ntohs(s6->sin6_port); }
    if (peer) snprintf(peer, pcap, strchr(h, ':') ? "[%s]:%d" : "%s:%d", h, port);   /* Enclose IPv6 addresses in square brackets */
    p_nb((int)s);
    return (int)s;
}

/* Windows Firewall blocks inbound traffic by default: allow this program (IPv4, IPv6, all ports, all network profiles), removing and re-adding the rule at each startup (the program path may have changed) */
void p_open_firewall(int port)
{
    static int done; char self[1200], prog[1300], o[512];
    (void)port;
    if (done || p_self_path(self, sizeof self)) return;
    done = 1;
    snprintf(prog, sizeof prog, "program=%s", self);
    const char *del[] = { "netsh", "advfirewall", "firewall", "delete", "rule", "name=custhub", NULL };
    const char *add[] = { "netsh", "advfirewall", "firewall", "add", "rule", "name=custhub", "dir=in", "action=allow", prog, "enable=yes", "profile=any", NULL };
    p_run(del, o, sizeof o, 20);
    p_run(add, o, sizeof o, 20);
}

void p_open_port(int port, const char *proto, const char *tag) { (void)port; (void)proto; (void)tag; }   /* The program rule above allows all ports */

int64_t now_ms(void) { return (int64_t)GetTickCount64(); }

int64_t wall_ms(void)
{
    FILETIME ft; GetSystemTimeAsFileTime(&ft);
    uint64_t t = ((uint64_t)ft.dwHighDateTime << 32 | ft.dwLowDateTime) / 10000;   /* Milliseconds since 1601 */
    return (int64_t)(t - 11644473600000ULL);
}

void rnd(uint8_t *out, size_t n)
{
    if (!RtlGenRandom(out, (ULONG)n)) { fprintf(stderr, T("cannot get random bytes\n")); abort(); }
}

static WCHAR *wide(const char *s);
int64_t p_disk_free(const char *dir)
{
    WCHAR *w = wide(dir); ULARGE_INTEGER f;
    int ok = w && GetDiskFreeSpaceExW(w, &f, NULL, NULL);
    free(w);
    return ok ? (int64_t)f.QuadPart : -1;
}
int p_replace(const char *from, const char *to)      /* UTF-8 path (Chinese supported) */
{
    WCHAR *a = wide(from), *b = wide(to);
    int ok = a && b && MoveFileExW(a, b, MOVEFILE_REPLACE_EXISTING);
    free(a); free(b);
    return ok ? 0 : -1;
}
int p_publish_new(const char *from, const char *to)
{
    WCHAR *a = wide(from), *b = wide(to);
    int ok = a && b && MoveFileW(a, b);
    free(a); free(b);
    return ok ? 0 : -1;
}
void *p_part_open(const char *path, int resume)
{
    WCHAR *p = wide(path);
    if (!p) return NULL;
    HANDLE h = CreateFileW(p, GENERIC_WRITE | FILE_READ_ATTRIBUTES, 0, NULL,
                            resume ? OPEN_EXISTING : OPEN_ALWAYS, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    free(p);
    if (h == INVALID_HANDLE_VALUE) return NULL;
    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(h, &info) || info.nNumberOfLinks != 1 ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
        (!resume && !SetEndOfFile(h))) { CloseHandle(h); return NULL; }
    int fd = _open_osfhandle((intptr_t)h, _O_BINARY | _O_WRONLY | (resume ? _O_APPEND : 0));
    if (fd < 0) { CloseHandle(h); return NULL; }
    FILE *f = _fdopen(fd, resume ? "ab" : "wb");
    if (!f) _close(fd);
    return f;
}
void *p_fopen(const char *path, const char *mode)
{
    WCHAR *p = wide(path), *m = wide(mode);
    FILE *f = p && m ? _wfopen(p, m) : NULL;
    free(p); free(m);
    return f;
}
int p_fseek64(void *f, int64_t off) { return _fseeki64((FILE *)f, off, SEEK_SET) ? -1 : 0; }
int64_t p_fsize(const char *path)
{
    WCHAR *p = wide(path); WIN32_FILE_ATTRIBUTE_DATA a; int ok = p && GetFileAttributesExW(p, GetFileExInfoStandard, &a);
    free(p);
    if (!ok || (a.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) return -1;
    return (int64_t)a.nFileSizeHigh << 32 | a.nFileSizeLow;
}
void b64_encode(const uint8_t *in, size_t n, char *out);
/* Windows 10/11 system notification: use the built-in PowerShell and its app identity to show one notification; pass the script via -EncodedCommand so Chinese characters and quotes need no escaping; unavailable on Win7, so skip it */
void p_notify(const char *title, const char *msg)
{
    if (WINMOD.con_write) return;                        /* Win7 module: no system notifications */
    char t[300], m[600]; size_t k = 0;
    for (const char *c = title; *c && k < sizeof t - 2; c++) { if (*c == '\'') t[k++] = '\''; t[k++] = *c; } t[k] = 0; k = 0;
    for (const char *c = msg; *c && k < sizeof m - 2; c++) { if (*c == '\'') m[k++] = '\''; m[k++] = *c; } m[k] = 0;
    char s[2400];
    snprintf(s, sizeof s,
        "$a='{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe';"
        "[Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,ContentType=WindowsRuntime]|Out-Null;"
        "$x=[Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02);"
        "$e=$x.GetElementsByTagName('text');$e.Item(0).AppendChild($x.CreateTextNode('%s'))|Out-Null;$e.Item(1).AppendChild($x.CreateTextNode('%s'))|Out-Null;"
        "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($a).Show([Windows.UI.Notifications.ToastNotification]::new($x))", t, m);
    WCHAR *w = wide(s);
    if (!w) return;
    size_t wl = wcslen(w) * 2;
    char *enc = malloc(wl * 4 / 3 + 8);
    if (enc) {
        b64_encode((const uint8_t *)w, wl, enc);
        const char *av[] = { "powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-EncodedCommand", enc, NULL };
        char o[256]; p_run(av, o, sizeof o, 20);
        free(enc);
    }
    free(w);
}

void p_hide_console(void) { HWND h = GetConsoleWindow(); if (h) ShowWindow(h, SW_HIDE); }

int p_autostart_on(const char *name)
{
    char tn[80], o[512]; snprintf(tn, sizeof tn, "custhub-%s", name);
    const char *av[] = { "schtasks", "/query", "/tn", tn, NULL };
    return p_run(av, o, sizeof o, 20) == 0;
}

int p_autostart(const char *name, int on, const char *args, char *why, size_t wcap)
{
    char tn[80], self[1200], tr[1600], o[1024]; snprintf(tn, sizeof tn, "custhub-%s", name);
    const char *end[] = { "schtasks", "/end", "/tn", tn, NULL }, *del[] = { "schtasks", "/delete", "/tn", tn, "/f", NULL };
    p_run(end, o, sizeof o, 20); p_run(del, o, sizeof o, 20);
    if (!on) return 0;
    if (p_self_path(self, sizeof self)) { snprintf(why, wcap, N_("cannot find the path of this program")); return -1; }
    snprintf(tr, sizeof tr, "\"%s\" %s", self, args);
    const char *mk[] = { "schtasks", "/create", "/tn", tn, "/sc", "onlogon", "/rl", "limited", "/tr", tr, "/f", NULL };   /* When the current user logs in */
    if (p_run(mk, o, sizeof o, 30)) { snprintf(why, wcap, N_("cannot create the logon task: %.160s"), o); return -1; }
    const char *run[] = { "schtasks", "/run", "/tn", tn, NULL };
    p_run(run, o, sizeof o, 20);
    return 0;
}
int p_stderr_tty(void) { DWORD m; return GetConsoleMode(GetStdHandle(STD_ERROR_HANDLE), &m) != 0; }
int p_files_next(void **scan, const char *root, char *name, size_t cap, int64_t *size)
{
    WIN32_FIND_DATAW e;
    if (!*scan) {
        size_t len = strlen(root);
        char *pattern = malloc(len + 3);
        if (!pattern) return -1;
        snprintf(pattern, len + 3, "%s%s*", root, len && root[len - 1] == '\\' ? "" : "\\");
        WCHAR *w = wide(pattern);
        free(pattern);
        if (!w) return -1;
        HANDLE h = FindFirstFileW(w, &e);
        DWORD error = GetLastError();
        free(w);
        if (h == INVALID_HANDLE_VALUE) return error == ERROR_FILE_NOT_FOUND ? 0 : -1;
        *scan = h;
    } else if (!FindNextFileW(*scan, &e)) return GetLastError() == ERROR_NO_MORE_FILES ? 0 : -1;
    name[0] = 0;
    if (e.cFileName[0] == L'.' || (e.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_DEVICE |
        FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM))) return 1;
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, e.cFileName, -1, name, (int)cap, NULL, NULL)) name[0] = 0;
    *size = (int64_t)(((uint64_t)e.nFileSizeHigh << 32) | e.nFileSizeLow);
    return 1;
}
void p_files_close(void *scan) { if (scan) FindClose(scan); }

int p_isdir(const char *path) { WCHAR *p = wide(path); DWORD a = p ? GetFileAttributesW(p) : INVALID_FILE_ATTRIBUTES; free(p); return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY); }
int p_remove(const char *path) { WCHAR *p = wide(path); int r = p ? _wremove(p) : -1; free(p); return r; }
char p_sep(void) { return '\\'; }
int p_realpath(const char *path, char *out, size_t cap)   /* GetFinalPathNameByHandleW is available since Vista (including Win7); strip the \\?\ prefix */
{
    WCHAR *p = wide(path), buf[1100];
    if (!p) return -1;
    HANDLE h = CreateFileW(p, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    free(p);
    if (h == INVALID_HANDLE_VALUE) return -1;
    DWORD n = GetFinalPathNameByHandleW(h, buf, 1100, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    CloseHandle(h);
    if (!n || n >= 1100) return -1;
    WCHAR *w = buf;
    if (!wcsncmp(w, L"\\\\?\\UNC\\", 8)) { w += 6; *w = L'\\'; }    /* \\?\UNC\srv\x → \\srv\x */
    else if (!wcsncmp(w, L"\\\\?\\", 4)) w += 4;
    int m = WideCharToMultiByte(CP_UTF8, 0, w, -1, out, (int)cap, NULL, NULL);
    return m > 0 ? 0 : -1;
}

static DWORD WINAPI pump_in(LPVOID arg)          /* stdin -> socket; half-close at EOF */
{
    SOCKET s = (SOCKET)(intptr_t)arg; char b[16384]; DWORD r;
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
    while (ReadFile(in, b, sizeof b, &r, NULL) && r > 0)
        for (DWORD o = 0; o < r;) { int w = send(s, b + o, (int)(r - o), 0); if (w <= 0) return 0; o += (DWORD)w; }
    shutdown(s, SD_SEND);
    return 0;
}

int p_pump_stdio(int fd)
{
    char b[16384];
    CreateThread(NULL, 0, pump_in, (LPVOID)(intptr_t)fd, 0, NULL);
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    for (;;) {
        int r = recv((SOCKET)fd, b, sizeof b, 0);
        if (r <= 0) return 0;
        DWORD w; if (!WriteFile(out, b, (DWORD)r, &w, NULL)) return 1;
    }
}

long p_agent_call(const uint8_t *req, size_t n, uint8_t *resp, size_t cap, char *why, size_t wcap)
{
    /* Built-in Windows OpenSSH agent service: named pipe */
    HANDLE h = CreateFileA("\\\\.\\pipe\\openssh-ssh-agent", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) { snprintf(why, wcap, N_("cannot reach ssh-agent (is the Windows OpenSSH Authentication Agent service running?)")); return -1; }
    DWORD w, r; uint8_t hd[4]; size_t got = 0;
    if (!WriteFile(h, req, (DWORD)n, &w, NULL) || w != n) { snprintf(why, wcap, N_("cannot write to ssh-agent")); CloseHandle(h); return -1; }
    while (got < 4 && ReadFile(h, hd + got, (DWORD)(4 - got), &r, NULL) && r > 0) got += r;
    size_t len = got == 4 ? (size_t)hd[0] << 24 | (size_t)hd[1] << 16 | (size_t)hd[2] << 8 | hd[3] : 0;
    if (got != 4 || len == 0 || len > cap) { snprintf(why, wcap, N_("bad answer from ssh-agent")); CloseHandle(h); return -1; }
    for (got = 0; got < len;) { if (!ReadFile(h, resp + got, (DWORD)(len - got), &r, NULL) || !r) { snprintf(why, wcap, N_("incomplete answer from ssh-agent")); CloseHandle(h); return -1; } got += r; }
    CloseHandle(h);
    return (long)len;
}

/* ---------- Pseudoterminal (design-v3 section 0, item 6: ConPTY available since Win10 1809) ----------
 * Interactive sessions: ConPTY (VT output sequences, equivalent to a POSIX pseudoterminal); command execution: ordinary pipes (byte-for-byte output, real input EOF)
 * WSAPoll cannot poll pipes or consoles: use a socket pair per session and background threads to bridge sockets <-> pipes; the core sees only sockets
 * Put the process in a job object so closing the session terminates the entire process tree */
int p_pair(int fd[2])
{
    int l = p_listen("127.0.0.1", 0);
    if (l < 0) return -1;
    struct sockaddr_in a; int al = sizeof a;
    if (getsockname((SOCKET)l, (struct sockaddr *)&a, &al)) { closesocket((SOCKET)l); return -1; }
    char why[64];
    int c = p_dial("127.0.0.1", ntohs(a.sin_port), 0, why, sizeof why);
    if (c < 0) { closesocket((SOCKET)l); return -1; }
    p_block(l);
    SOCKET s = accept((SOCKET)l, NULL, NULL);
    closesocket((SOCKET)l);
    if (s == INVALID_SOCKET) { closesocket((SOCKET)c); return -1; }
    p_nb(c); p_nb((int)s);
    fd[0] = c; fd[1] = (int)s;
    return 0;
}

typedef void *hpcon_t;
typedef HRESULT (WINAPI *create_pc_t)(COORD, HANDLE, HANDLE, DWORD, hpcon_t *);
typedef HRESULT (WINAPI *resize_pc_t)(hpcon_t, COORD);
typedef void (WINAPI *close_pc_t)(hpcon_t);
static create_pc_t pc_create; static resize_pc_t pc_resize; static close_pc_t pc_close;
#ifndef PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE
#define PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE 0x00020016
#endif

typedef struct {
    volatile LONG refs;
    HANDLE proc, job, in_w, out_r;
    hpcon_t hpc;
    SOCKET br;                    /* Bridge end (blocking, used by the thread) */
    int core, conpty, legacy;     /* core: end handed to the core; legacy: interactive shell without ConPTY (the version-specific module handles line editing) */
} wpty_t;
#define MAXPTY 32
static wpty_t *WP[MAXPTY];

static void wp_release(wpty_t *w)
{
    if (InterlockedDecrement(&w->refs)) return;
    if (w->in_w) CloseHandle(w->in_w);
    if (w->out_r) CloseHandle(w->out_r);
    if (w->proc) CloseHandle(w->proc);
    if (w->job) CloseHandle(w->job);
    closesocket(w->br);
    free(w);
}

static DWORD WINAPI t_in(LPVOID a)          /* socket -> child process input */
{
    wpty_t *w = a; char b[16384];
    void *ls = NULL; char *tc = NULL, *ec = NULL;          /* One per session (multiple shells can run concurrently) */
    if (w->legacy && (!(ls = calloc(1, WINMOD.line_state_size)) || !(tc = malloc(16384 * 2 + 4096)) || !(ec = malloc(16384 * 4 + 4096)))) goto out;
    for (;;) {
        int r = recv(w->br, b, sizeof b, 0);
        if (r <= 0) break;
        DWORD k; const char *src = b; int n = r;
        if (w->legacy) {                                 /* Line editing: echo to the peer and send complete lines to the child process */
            int nc = 0, ne = 0;
            WINMOD.line_edit(ls, b, r, tc, &nc, ec, &ne);
            for (int o = 0; o < ne;) { int q = send(w->br, ec + o, ne - o, 0); if (q <= 0) goto out; o += q; }
            src = tc; n = nc;
        }
        for (int o = 0; o < n; o += (int)k) if (!WriteFile(w->in_w, src + o, (DWORD)(n - o), &k, NULL) || !k) goto out;
    }
out:
    free(ls); free(tc); free(ec);
    if (!w->conpty) { HANDLE h = w->in_w; w->in_w = NULL; CloseHandle(h); }   /* Command execution: closing the input signals real EOF */
    wp_release(w);
    return 0;
}

static DWORD WINAPI t_out(LPVOID a)         /* Child process output -> socket; half-close at EOF so the core knows output is complete */
{
    wpty_t *w = a; char b[16384]; DWORD r;
    while (ReadFile(w->out_r, b, sizeof b, &r, NULL) && r)
        for (DWORD o = 0; o < r;) { int k = send(w->br, b + o, (int)(r - o), 0); if (k <= 0) goto out; o += (DWORD)k; }
out:
    shutdown(w->br, SD_SEND);
    wp_release(w);
    return 0;
}

static DWORD WINAPI t_wait(LPVOID a)        /* ConPTY: close the pseudoconsole after the process exits so the output pipe reaches EOF */
{
    wpty_t *w = a;
    WaitForSingleObject(w->proc, INFINITE);
    pc_close(w->hpc);
    wp_release(w);
    return 0;
}

/* Child processes inherit the "ignore Ctrl-C" flag: a daemon started from an ssh session or service often has it set, preventing Ctrl-C from interrupting commands in ConPTY
 * Before starting an interactive session, clear this process's flag and install a handler that swallows Ctrl-C: the daemon remains uninterrupted and children no longer inherit the "ignore" flag */
static BOOL WINAPI swallow_ctrl(DWORD t) { (void)t; return TRUE; }

static WCHAR *wide(const char *s)
{
    int n = MultiByteToWideChar(CP_UTF8, 0, s, -1, NULL, 0);
    WCHAR *w = n > 0 ? malloc((size_t)n * sizeof(WCHAR)) : NULL;
    if (w) MultiByteToWideChar(CP_UTF8, 0, s, -1, w, n);
    return w;
}

int p_pty_open(const char *cmd, int rows, int cols, const char *term, int *fd, char *why, size_t wcap)
{
    (void)term;
    int h = -1;
    for (int i = 0; i < MAXPTY && h < 0; i++) if (!WP[i]) h = i;
    if (h < 0) { snprintf(why, wcap, N_("too many shells")); return -1; }
    if (!cmd && !pc_create) {
        HMODULE k = GetModuleHandleA("kernel32.dll");
        pc_create = (create_pc_t)(void *)GetProcAddress(k, "CreatePseudoConsole");
        pc_resize = (resize_pc_t)(void *)GetProcAddress(k, "ResizePseudoConsole");
        pc_close = (close_pc_t)(void *)GetProcAddress(k, "ClosePseudoConsole");
    }
    int legacy = !cmd && (!pc_create || !pc_resize || !pc_close);
    if (legacy && !WINMOD.line_edit) { snprintf(why, wcap, N_("this Windows has no ConPTY (needs Win10 1809 or later; use the win7 build on Win7)")); return -1; }

    int sp[2];
    if (p_pair(sp)) { snprintf(why, wcap, N_("cannot open a shell channel")); return -1; }
    wpty_t *w = calloc(1, sizeof *w);
    if (!w) { closesocket((SOCKET)sp[0]); closesocket((SOCKET)sp[1]); snprintf(why, wcap, N_("out of memory")); return -1; }
    w->core = sp[0]; w->br = (SOCKET)sp[1]; w->conpty = !cmd && !legacy; w->legacy = legacy;
    p_block(sp[1]);

    /* Command line: interactive = PowerShell (fall back to cmd); command execution = cmd /c with UTF-8 output */
    char sysd[MAX_PATH] = "C:\\Windows", ps[MAX_PATH + 64], line[32768];
    GetEnvironmentVariableA("SystemRoot", sysd, sizeof sysd);
    snprintf(ps, sizeof ps, "%s\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", sysd);
    if (legacy)              /* Without ConPTY: connect pipes to an interactive cmd (switch to UTF-8 first, as for command execution) */
        snprintf(line, sizeof line, "%s\\System32\\cmd.exe /d /s /c \"chcp 65001 >nul && %s\\System32\\cmd.exe /d\"", sysd, sysd);
    else if (!cmd) {
        if (GetFileAttributesA(ps) != INVALID_FILE_ATTRIBUTES) snprintf(line, sizeof line, "\"%s\" -NoLogo", ps);
        else snprintf(line, sizeof line, "%s\\System32\\cmd.exe", sysd);
    } else   /* Switch to the UTF-8 code page first, then start a new cmd to run the command (cmd records the code page at startup, so changing it in the same cmd has no effect on cmd itself) */
        snprintf(line, sizeof line, "%s\\System32\\cmd.exe /d /s /c \"chcp 65001 >nul && %s\\System32\\cmd.exe /d /s /c \"%s\"\"", sysd, sysd, cmd);
    WCHAR *wl = wide(line);

    HANDLE in_r = NULL, out_w = NULL;
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    STARTUPINFOEXW si; PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si); memset(&pi, 0, sizeof pi);
    si.StartupInfo.cb = sizeof si;
    LPPROC_THREAD_ATTRIBUTE_LIST al = NULL;
    BOOL ok = FALSE; DWORD flags = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT;
    const char *fail = T("cannot open a pipe");
    int piped = cmd || legacy;
    if (!CreatePipe(&in_r, &w->in_w, piped ? &sa : NULL, 0) || !CreatePipe(&w->out_r, &out_w, piped ? &sa : NULL, 0)) goto bad;
    if (piped) {
        SetHandleInformation(w->in_w, HANDLE_FLAG_INHERIT, 0);
        SetHandleInformation(w->out_r, HANDLE_FLAG_INHERIT, 0);
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
        si.StartupInfo.hStdInput = in_r; si.StartupInfo.hStdOutput = out_w; si.StartupInfo.hStdError = out_w;
        si.StartupInfo.wShowWindow = SW_HIDE;
        flags |= CREATE_NEW_CONSOLE;                      /* Provide a hidden console: without a console, chcp 65001 has no effect and output uses the system code page */
        fail = T("cannot start the process");
        ok = CreateProcessW(NULL, wl, NULL, NULL, TRUE, flags, NULL, NULL, &si.StartupInfo, &pi);
    } else {
        COORD sz = { (SHORT)cols, (SHORT)rows };
        static int ctrl_fixed;
        if (!ctrl_fixed) { SetConsoleCtrlHandler(NULL, FALSE); SetConsoleCtrlHandler(swallow_ctrl, TRUE); ctrl_fixed = 1; }
        fail = T("cannot open a pseudo console");
        if (FAILED(pc_create(sz, in_r, out_w, 0, &w->hpc))) goto bad;
        SIZE_T n = 0;
        InitializeProcThreadAttributeList(NULL, 1, 0, &n);
        al = malloc(n);
        if (!al || !InitializeProcThreadAttributeList(al, 1, 0, &n) ||
            !UpdateProcThreadAttribute(al, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, w->hpc, sizeof w->hpc, NULL, NULL)) goto bad;
        si.lpAttributeList = al;
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;  /* Use the pseudoconsole without inheriting the daemon's stdin and stdout */
        flags |= EXTENDED_STARTUPINFO_PRESENT;
        fail = T("cannot start the process");
        ok = CreateProcessW(NULL, wl, NULL, NULL, FALSE, flags, NULL, NULL, &si.StartupInfo, &pi);
    }
    if (!ok) goto bad;
    CloseHandle(in_r); CloseHandle(out_w); in_r = out_w = NULL;
    if (al) { DeleteProcThreadAttributeList(al); free(al); al = NULL; }
    free(wl); wl = NULL;
    w->proc = pi.hProcess;
    w->job = CreateJobObjectW(NULL, NULL);
    if (w->job) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION li; memset(&li, 0, sizeof li);
        li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(w->job, JobObjectExtendedLimitInformation, &li, sizeof li);
        AssignProcessToJobObject(w->job, w->proc);
    }
    ResumeThread(pi.hThread); CloseHandle(pi.hThread);
    w->refs = 1 + 2 + (w->conpty ? 1 : 0);           /* Handle table + two bridge threads (+ a thread waiting for process exit) */
    HANDLE t;
    if ((t = CreateThread(NULL, 0, t_in, w, 0, NULL))) CloseHandle(t); else wp_release(w);
    if ((t = CreateThread(NULL, 0, t_out, w, 0, NULL))) CloseHandle(t); else wp_release(w);
    if (w->conpty) { if ((t = CreateThread(NULL, 0, t_wait, w, 0, NULL))) CloseHandle(t); else wp_release(w); }
    WP[h] = w;
    *fd = w->core;
    return h;
bad:
    snprintf(why, wcap, N_("%s (error %lu)"), fail, (unsigned long)GetLastError());
    if (in_r) CloseHandle(in_r);
    if (out_w) CloseHandle(out_w);
    if (w->in_w) CloseHandle(w->in_w);
    if (w->out_r) CloseHandle(w->out_r);
    if (w->hpc) pc_close(w->hpc);
    if (al) { DeleteProcThreadAttributeList(al); free(al); }
    free(wl);
    closesocket((SOCKET)w->core); closesocket(w->br); free(w);
    return -1;
}

void p_pty_resize(int h, int rows, int cols)
{
    if (h < 0 || h >= MAXPTY || !WP[h] || !WP[h]->conpty) return;
    COORD sz = { (SHORT)cols, (SHORT)rows };
    pc_resize(WP[h]->hpc, sz);
}

int p_pty_exit(int h, int *code)
{
    if (h < 0 || h >= MAXPTY || !WP[h]) return 1;
    if (WaitForSingleObject(WP[h]->proc, 0) != WAIT_OBJECT_0) return 0;
    DWORD c = 255; GetExitCodeProcess(WP[h]->proc, &c);
    *code = (int)c;
    return 1;
}

void p_pty_eof(int h)
{
    if (h < 0 || h >= MAXPTY || !WP[h]) return;
    if (!WP[h]->conpty) shutdown((SOCKET)WP[h]->core, SD_SEND);   /* The bridge thread closes the child's input at EOF (after delivering all previously written data) */
}

void p_pty_close(int h)
{
    if (h < 0 || h >= MAXPTY || !WP[h]) return;
    wpty_t *w = WP[h]; WP[h] = NULL;
    if (w->job) TerminateJobObject(w->job, 1); else TerminateProcess(w->proc, 1);
    closesocket((SOCKET)w->core);
    wp_release(w);
}

/* ---------- Local terminal (engineers using mesh sh on Windows) ---------- */
#ifndef ENABLE_VIRTUAL_TERMINAL_INPUT
#define ENABLE_VIRTUAL_TERMINAL_INPUT 0x0200
#endif
#ifndef ENABLE_VIRTUAL_TERMINAL_PROCESSING
#define ENABLE_VIRTUAL_TERMINAL_PROCESSING 0x0004
#endif
#ifndef DISABLE_NEWLINE_AUTO_RETURN
#define DISABLE_NEWLINE_AUTO_RETURN 0x0008
#endif
static DWORD in_mode, out_mode; static UINT out_cp; static int raw_on, last_r, last_c, vt_ok = 1;
int p_tty_ansi(void) { return vt_ok || WINMOD.con_write; }   /* Win7: the console does not recognize it, so the version-specific module translates it */

static HANDLE con_out(void)                      /* Console output: still accessible after stdout is replaced with a pipe (for forwarding Chinese text) */
{
    static HANDLE h;
    if (!h) { h = CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL); if (h == INVALID_HANDLE_VALUE) h = GetStdHandle(STD_OUTPUT_HANDLE); }
    return h;
}

int p_tty_raw(int on)
{
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE), out = con_out();
    DWORD m;
    if (!GetConsoleMode(in, &m)) return 0;
    if (on && !raw_on) {
        in_mode = m; GetConsoleMode(out, &out_mode); out_cp = GetConsoleOutputCP();
        DWORD raw = m & ~(DWORD)(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT);
        if (!SetConsoleMode(in, raw | ENABLE_VIRTUAL_TERMINAL_INPUT)) SetConsoleMode(in, raw);   /* The Win7 console does not recognize the VT flag: retry without it */
        vt_ok = SetConsoleMode(out, out_mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING | DISABLE_NEWLINE_AUTO_RETURN) != 0;
        if (vt_ok) SetConsoleOutputCP(CP_UTF8);         /* Skip the switch on consoles without ANSI support (Win7): raster fonts cannot display UTF-8, so the version-specific module converts output to UTF-16 and writes it */
        raw_on = 1;
        p_tty_size(&last_r, &last_c);
    } else if (!on && raw_on) { SetConsoleMode(in, in_mode); SetConsoleMode(out, out_mode); SetConsoleOutputCP(out_cp); raw_on = 0; }
    return 1;
}

int p_tty_size(int *rows, int *cols)
{
    CONSOLE_SCREEN_BUFFER_INFO i;
    if (!GetConsoleScreenBufferInfo(con_out(), &i)) return -1;
    *rows = i.srWindow.Bottom - i.srWindow.Top + 1; *cols = i.srWindow.Right - i.srWindow.Left + 1;
    return 0;
}

int p_tty_resized(void)
{
    int r, c;
    if (!raw_on || p_tty_size(&r, &c) || (r == last_r && c == last_c)) return 0;
    last_r = r; last_c = c;
    return 1;
}

static DWORD WINAPI t_stdin(LPVOID a)       /* stdin (console or pipe) -> socket */
{
    SOCKET s = (SOCKET)(intptr_t)a; char b[16384]; DWORD r;
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE); DWORD m;
    for (;;) {
        if (raw_on && !vt_ok && WINMOD.key_read && GetConsoleMode(in, &m)) {   /* Win7: read and translate key events directly (arrow keys, etc. cannot be read as-is) */
            int k = WINMOD.key_read(in, b, sizeof b);
            if (k < 0) break;
            r = (DWORD)k;
            if (!r) continue;
        } else if (!ReadFile(in, b, sizeof b, &r, NULL) || !r) break;
        for (DWORD o = 0; o < r;) { int k = send(s, b + o, (int)(r - o), 0); if (k <= 0) return 0; o += (DWORD)k; }
    }
    shutdown(s, SD_SEND);
    return 0;
}

int p_stdin_fd(void)
{
    static int fd = -1;
    int sp[2];
    if (fd >= 0) return fd;
    if (p_pair(sp)) return -1;
    p_block(sp[1]);
    HANDLE t = CreateThread(NULL, 0, t_stdin, (LPVOID)(intptr_t)sp[1], 0, NULL);
    if (!t) { closesocket((SOCKET)sp[0]); closesocket((SOCKET)sp[1]); return -1; }
    CloseHandle(t);
    return fd = sp[0];
}

static int out_hooked;                       /* stdout has been replaced with a pipe (forwarding Chinese text / control codes, see cp_hook below): keep using it */
int p_stdout_write(const void *b, size_t n)
{
    if (out_hooked) return fwrite(b, 1, n, stdout) == n ? 0 : -1;
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    const char *p = b; DWORD w;
    while (n) { if (!WriteFile(out, p, (DWORD)n, &w, NULL) || !w) return -1; p += w; n -= w; }
    return 0;
}

/* Program output is UTF-8. When the console code page is not UTF-8 (Win7 cmd / PowerShell 2.0, Win10 cmd: usually 936)
 * Do not switch code pages: the default Win7 raster font cannot display UTF-8, so switching garbles everything (even existing Chinese text in the window is redrawn incorrectly)
 * Approach: replace stdout / stderr with pipes when connected to a console; a background thread converts UTF-8 to UTF-16 and writes it back to the console via WriteConsoleW (independent of font and code page)
 * Apply only to ordinary commands: leave the UI, sh, connect (raw bytes), and run (service) unchanged */
typedef struct { HANDLE r, con; HANDLE th; int fd; void *st; } cpump_t;
static cpump_t CP[2];

static DWORD WINAPI cp_pump(LPVOID a)
{
    cpump_t *p = a;
    char b[4100]; int keep = 0; DWORD n; static WCHAR w[2][4200];
    WCHAR *wb = w[p == &CP[1]];
    while (ReadFile(p->r, b + keep, (DWORD)(sizeof b - 4 - (size_t)keep), &n, NULL) && n) {
        if (p->st) { WINMOD.con_write(p->st, p->con, b, n); continue; }   /* Win7: translate ANSI control codes as well */
        int len = keep + (int)n, cut = len;
        for (int k = 1; k <= 3 && k <= len; k++) {                /* Save any incomplete trailing UTF-8 character for the next read */
            unsigned char c = (unsigned char)b[len - k];
            if ((c & 0xC0) == 0x80) continue;
            int need = c >= 0xF0 ? 4 : c >= 0xE0 ? 3 : c >= 0xC0 ? 2 : 1;
            if (need > k) cut = len - k;
            break;
        }
        int wn = MultiByteToWideChar(CP_UTF8, 0, b, cut, wb, 4200);
        DWORD wr; if (wn > 0) WriteConsoleW(p->con, wb, (DWORD)wn, &wr, NULL);
        keep = len - cut; memmove(b, b + cut, (size_t)keep);
    }
    return 0;
}

static void cp_flush(void)
{
    fflush(stdout); fflush(stderr);
    for (int k = 0; k < 2; k++) if (CP[k].th) { _close(CP[k].fd); }
    for (int k = 0; k < 2; k++) if (CP[k].th) { WaitForSingleObject(CP[k].th, 2000); CP[k].th = NULL; }
}

static void cp_hook(int k, DWORD std, int fd, FILE *f)
{
    HANDLE con = GetStdHandle(std); DWORD m; HANDLE r, w;
    if (!con || con == INVALID_HANDLE_VALUE || !GetConsoleMode(con, &m)) return;
    /* The runtime closes the original console handle when switching to a pipe: open a separate console output handle for the forwarding thread */
    con = con_out();
    if (con == INVALID_HANDLE_VALUE) return;
    if (!CreatePipe(&r, &w, NULL, 0)) { CloseHandle(con); return; }
    int wfd = _open_osfhandle((intptr_t)w, _O_BINARY | _O_WRONLY);
    if (wfd < 0) { CloseHandle(r); CloseHandle(w); return; }
    fflush(f);
    if (_dup2(wfd, fd)) { _close(wfd); CloseHandle(r); return; }
    _close(wfd);
    setvbuf(f, NULL, _IONBF, 0);
    CP[k].r = r; CP[k].con = con; CP[k].fd = fd;
    if (WINMOD.con_write) CP[k].st = calloc(1, WINMOD.con_state_size);
    if (!k) out_hooked = 1;
    CP[k].th = CreateThread(NULL, 0, cp_pump, &CP[k], 0, NULL);
}

char **p_args_utf8(int argc, char **argv)
{
    const char *c = argc > 1 ? argv[1] : "";
    UINT cp = GetConsoleOutputCP();
    int legacy = WINMOD.con_write != NULL;               /* Win7: the console lacks ANSI support and uses raster fonts, so forward UI and sh output too (translate control codes) */
    int plain = argc > 1 && strcmp(c, "sh") && strcmp(c, "connect") && strcmp(c, "tui") && strcmp(c, "run") && strcmp(c, "ctl");
    if (!strcmp(c, "mcp")) { _setmode(_fileno(stdin), _O_BINARY); _setmode(_fileno(stdout), _O_BINARY); }
    if (strcmp(c, "mcp") && strcmp(c, "run") && strcmp(c, "connect") && strcmp(c, "ctl") && ((legacy) || (cp && cp != CP_UTF8 && plain))) {
        cp_hook(0, STD_OUTPUT_HANDLE, 1, stdout); cp_hook(1, STD_ERROR_HANDLE, 2, stderr);
        if (CP[0].th || CP[1].th) atexit(cp_flush);
    }
    int wn = 0;
    LPWSTR *wa = CommandLineToArgvW(GetCommandLineW(), &wn);
    if (!wa || wn < argc) return argv;
    char **out = calloc((size_t)argc + 1, sizeof *out);
    if (!out) return argv;
    for (int i = 0; i < argc; i++) {
        LPWSTR w = wa[wn - argc + i];
        int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
        out[i] = n > 0 ? malloc((size_t)n) : NULL;
        if (!out[i]) return argv;
        WideCharToMultiByte(CP_UTF8, 0, w, -1, out[i], n, NULL, NULL);
    }
    return out;
}

/* ---------- UDP ---------- */
int p_resolve4(const char *host, char *ip, size_t cap, int numeric)
{
    struct addrinfo hints, *ai = NULL;
    memset(&hints, 0, sizeof hints); hints.ai_family = AF_INET; hints.ai_socktype = SOCK_DGRAM;
    if (numeric) hints.ai_flags = AI_NUMERICHOST;
    if (getaddrinfo(host, NULL, &hints, &ai) || !ai) return -1;
    int r = inet_ntop(AF_INET, &((struct sockaddr_in *)ai->ai_addr)->sin_addr, ip, (size_t)cap) ? 0 : -1;
    freeaddrinfo(ai);
    return r;
}

int p_udp_open(void)
{
    SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s == INVALID_SOCKET) return -1;
    u_long one = 1; ioctlsocket(s, FIONBIO, &one);
    SetHandleInformation((HANDLE)(uintptr_t)s, HANDLE_FLAG_INHERIT, 0);
    return (int)s;
}

int p_udp_sendto(int fd, const char *host, int port, const void *b, size_t n)
{
    if (strchr(host, ':')) {
        struct sockaddr_in6 a6; memset(&a6, 0, sizeof a6); a6.sin6_family = AF_INET6; a6.sin6_port = htons((unsigned short)port);
        if (inet_pton(AF_INET6, host, &a6.sin6_addr) != 1) return -1;
        return sendto((SOCKET)fd, (const char *)b, (int)n, 0, (struct sockaddr *)&a6, sizeof a6) == (int)n ? 0 : -1;
    }
    struct sockaddr_in a; memset(&a, 0, sizeof a);
    a.sin_family = AF_INET; a.sin_port = htons((unsigned short)port);
    if (inet_pton(AF_INET, host, &a.sin_addr) != 1) return -1;
    return sendto((SOCKET)fd, (const char *)b, (int)n, 0, (struct sockaddr *)&a, sizeof a) == (int)n ? 0 : -1;
}

int p_udp_bind(int port) { return p_udp_bind_on(NULL, port); }

/* Loopback addresses: the entire 127.x range already supports listening; IPv6 has only ::1, so add fd... addresses to the loopback interface (requires admin rights; the service runs as SYSTEM; runtime only, the daemon re-adds them at each boot) */
int p_lo_addr(const char *ips, int ask, char *why, size_t wcap)
{
    (void)ask;
    char list[600]; int bad = 0; NET_LUID luid; int have = 0;
    snprintf(list, sizeof list, "%s", ips);
    for (char *sv = NULL, *ip = strtok_s(list, " ", &sv); ip; ip = strtok_s(NULL, " ", &sv)) {
        struct in_addr a4; struct in6_addr a6;
        if (inet_pton(AF_INET, ip, &a4) == 1) { if (((unsigned char *)&a4)[0] != 127) { snprintf(why, wcap, N_("%s is not a loopback address"), ip); return -1; } continue; }
        if (inet_pton(AF_INET6, ip, &a6) != 1 || a6.s6_addr[0] != 0xfd) { snprintf(why, wcap, N_("%s is not a loopback address"), ip); return -1; }
        if (!have) {                                    /* Find the loopback interface */
            static unsigned char buf[32768]; ULONG bl = sizeof buf;
            IP_ADAPTER_ADDRESSES *aa = (IP_ADAPTER_ADDRESSES *)buf;
            if (GetAdaptersAddresses(AF_INET6, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER, NULL, aa, &bl) == NO_ERROR)
                for (IP_ADAPTER_ADDRESSES *ad = aa; ad; ad = ad->Next) if (ad->IfType == IF_TYPE_SOFTWARE_LOOPBACK) { luid = ad->Luid; have = 1; break; }
            if (!have) { snprintf(why, wcap, N_("cannot find the loopback interface")); return -1; }
        }
        MIB_UNICASTIPADDRESS_ROW r; InitializeUnicastIpAddressEntry(&r);
        r.Address.si_family = AF_INET6; r.Address.Ipv6.sin6_family = AF_INET6; r.Address.Ipv6.sin6_addr = a6;
        r.InterfaceLuid = luid; r.OnLinkPrefixLength = 128; r.DadState = IpDadStatePreferred;
        DWORD e = CreateUnicastIpAddressEntry(&r);
        if (e != NO_ERROR && e != ERROR_OBJECT_ALREADY_EXISTS) {
            snprintf(why, wcap, e == ERROR_ACCESS_DENIED ? N_("adding IPv6 address %s to the loopback interface needs an administrator (the daemon is not running as SYSTEM)") : N_("cannot add IPv6 address %s to the loopback interface"), ip); bad = 1;
        }
    }
    return bad ? -1 : 0;
}

int p_udp_bind_on(const char *host, int port)
{
    int v6 = host && strchr(host, ':') != NULL;
    SOCKET s = socket(v6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0); int big = 1 << 20;
    if (s == INVALID_SOCKET) return -1;
    u_long one = 1; ioctlsocket(s, FIONBIO, &one);
    SetHandleInformation((HANDLE)(uintptr_t)s, HANDLE_FLAG_INHERIT, 0);
    BOOL no = FALSE; DWORD got = 0;                      /* Windows makes the next recvfrom fail when the peer's port is unreachable (ICMP): disable this behavior */
    WSAIoctl(s, _WSAIOW(IOC_VENDOR, 12), &no, sizeof no, NULL, 0, &got, NULL, NULL);
    setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char *)&big, sizeof big); setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char *)&big, sizeof big);
    if (v6) {
        DWORD on = 1; struct sockaddr_in6 a; memset(&a, 0, sizeof a); a.sin6_family = AF_INET6; a.sin6_port = htons((u_short)port);
        setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&on, sizeof on);
        if (inet_pton(AF_INET6, host, &a.sin6_addr) != 1 || bind(s, (struct sockaddr *)&a, sizeof a)) { closesocket(s); return -1; }
        return (int)s;
    }
    struct sockaddr_in a; memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_port = htons((u_short)port);
    if ((host && inet_pton(AF_INET, host, &a.sin_addr) != 1) || bind(s, (struct sockaddr *)&a, sizeof a)) { closesocket(s); return -1; }
    return (int)s;
}

long p_udp_recvfrom(int fd, void *b, size_t cap, char *from, size_t fcap)
{
    struct sockaddr_storage a; int l = sizeof a; char h[INET6_ADDRSTRLEN];
    int r = recvfrom((SOCKET)fd, (char *)b, (int)cap, 0, (struct sockaddr *)&a, &l);
    if (r < 0) { int e = WSAGetLastError(); return would(e) || e == WSAECONNRESET ? P_AGAIN : P_FAIL; }
    if (a.ss_family == AF_INET && inet_ntop(AF_INET, &((struct sockaddr_in *)&a)->sin_addr, h, sizeof h)) snprintf(from, fcap, "%s:%d", h, ntohs(((struct sockaddr_in *)&a)->sin_port));
    else if (a.ss_family == AF_INET6 && inet_ntop(AF_INET6, &((struct sockaddr_in6 *)&a)->sin6_addr, h, sizeof h)) snprintf(from, fcap, "[%s]:%d", h, ntohs(((struct sockaddr_in6 *)&a)->sin6_port));
    else return P_AGAIN;
    return r;
}

long p_udp_recv(int fd, void *b, size_t cap)
{
    int r = recvfrom((SOCKET)fd, (char *)b, (int)cap, 0, NULL, NULL);
    if (r >= 0) return r;
    return would(WSAGetLastError()) ? P_AGAIN : P_FAIL;
}

int p_local_ip6(char *out, size_t cap)
{
    struct sockaddr_in6 a; int l = sizeof a;
    SOCKET s = socket(AF_INET6, SOCK_DGRAM, 0);
    if (s == INVALID_SOCKET) return -1;
    memset(&a, 0, sizeof a); a.sin6_family = AF_INET6; a.sin6_port = htons(9);
    inet_pton(AF_INET6, "2001:4860:4860::8888", &a.sin6_addr);   /* Send no packets, just query the routing table for the source address to use */
    int ok = !connect(s, (struct sockaddr *)&a, sizeof a) && !getsockname(s, (struct sockaddr *)&a, &l)
             && (a.sin6_addr.s6_addr[0] & 0xe0) == 0x20 && inet_ntop(AF_INET6, &a.sin6_addr, out, cap);
    closesocket(s);
    if (!ok) return -1;
    /* Outbound connections default to temporary addresses (privacy extensions, rotated daily): advertise reachability using a stable address on the same interface */
    static unsigned char buf[32768]; ULONG bl = sizeof buf;
    IP_ADAPTER_ADDRESSES *aa = (IP_ADAPTER_ADDRESSES *)buf;
    if (GetAdaptersAddresses(AF_INET6, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER, NULL, aa, &bl) != NO_ERROR) return 0;
    for (IP_ADAPTER_ADDRESSES *ad = aa; ad; ad = ad->Next) {
        int mine = 0;
        for (IP_ADAPTER_UNICAST_ADDRESS *u = ad->FirstUnicastAddress; u; u = u->Next)
            if (u->Address.lpSockaddr->sa_family == AF_INET6 && !memcmp(&((struct sockaddr_in6 *)u->Address.lpSockaddr)->sin6_addr, &a.sin6_addr, 16)) mine = 1;
        if (!mine) continue;
        for (IP_ADAPTER_UNICAST_ADDRESS *u = ad->FirstUnicastAddress; u; u = u->Next) {
            struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)u->Address.lpSockaddr;
            if (s6->sin6_family != AF_INET6 || (s6->sin6_addr.s6_addr[0] & 0xe0) != 0x20 || u->SuffixOrigin == IpSuffixOriginRandom || u->DadState != IpDadStatePreferred) continue;
            char t[64]; if (inet_ntop(AF_INET6, &s6->sin6_addr, t, sizeof t)) snprintf(out, cap, "%s", t);
            return 0;
        }
    }
    return 0;
}

int p_local_ipv4s(char (*out)[48], int max)
{
    char hn[256]; struct addrinfo h, *ai = NULL; int n = 0;
    if (gethostname(hn, sizeof hn)) return 0;
    memset(&h, 0, sizeof h); h.ai_family = AF_INET;
    if (getaddrinfo(hn, NULL, &h, &ai)) return 0;
    for (struct addrinfo *i = ai; i && n < max; i = i->ai_next) {
        struct sockaddr_in *a = (struct sockaddr_in *)i->ai_addr;
        unsigned char *b = (unsigned char *)&a->sin_addr;
        if (b[0] == 127) continue;
        snprintf(out[n++], 48, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
    }
    freeaddrinfo(ai);
    return n;
}

int p_local_ip(const char *peer_host, char *out, size_t cap)
{
    struct sockaddr_in a; int l = sizeof a;
    SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s == INVALID_SOCKET) return -1;
    memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_port = htons(9);
    if (inet_pton(AF_INET, peer_host, &a.sin_addr) != 1 || connect(s, (struct sockaddr *)&a, sizeof a) ||
        getsockname(s, (struct sockaddr *)&a, &l) || !inet_ntop(AF_INET, &a.sin_addr, out, cap)) { closesocket(s); return -1; }
    closesocket(s);
    return 0;
}

/* ---------- Self-update ---------- */
int p_self_path(char *out, size_t cap)
{
    DWORD n = GetModuleFileNameA(NULL, out, (DWORD)cap);
    return n > 0 && n < cap ? 0 : -1;
}

static int cmdline_of(const char *const *argv, char *cl, size_t cap)   /* Quote arguments according to CommandLineToArgvW rules */
{
    size_t o = 0;
    for (int i = 0; argv[i]; i++) {
        const char *a = argv[i];
        if (o + strlen(a) * 2 + 4 >= cap) return -1;
        if (i) cl[o++] = ' ';
        cl[o++] = '"';
        for (const char *p = a; *p; p++) {
            size_t bs = 0;
            while (*p == '\\') { bs++; p++; }
            if (!*p) { while (bs--) { cl[o++] = '\\'; cl[o++] = '\\'; } break; }
            if (*p == '"') { while (bs--) { cl[o++] = '\\'; cl[o++] = '\\'; } cl[o++] = '\\'; cl[o++] = '"'; }
            else { while (bs--) cl[o++] = '\\'; cl[o++] = *p; }
        }
        cl[o++] = '"';
    }
    cl[o] = 0;
    return 0;
}

int p_run(const char *const *argv, char *out, size_t cap, int timeout_s)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE rd, wr;
    char cl[8192];
    if (cmdline_of(argv, cl, sizeof cl) || !CreatePipe(&rd, &wr, &sa, 0)) return -1;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOA si; PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = wr; si.hStdError = wr; si.hStdInput = NULL;
    if (!CreateProcessA(NULL, cl, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) { CloseHandle(rd); CloseHandle(wr); return -1; }
    CloseHandle(wr); CloseHandle(pi.hThread);
    size_t n = 0; int timed = 0;
    ULONGLONG end = GetTickCount64() + (ULONGLONG)timeout_s * 1000;
    for (;;) {
        DWORD avail = 0;
        if (!PeekNamedPipe(rd, NULL, 0, NULL, &avail, NULL)) break;
        if (avail) {
            char tmp[4096]; DWORD k = 0;
            if (!ReadFile(rd, tmp, avail < sizeof tmp ? avail : sizeof tmp, &k, NULL) || !k) break;
            if (out && n + 1 < cap) { size_t c = k < cap - 1 - n ? k : cap - 1 - n; memcpy(out + n, tmp, c); n += c; }
            continue;
        }
        if (GetTickCount64() >= end) { timed = 1; break; }
        if (WaitForSingleObject(pi.hProcess, 50) == WAIT_OBJECT_0) { if (PeekNamedPipe(rd, NULL, 0, NULL, &avail, NULL) && avail) continue; break; }
    }
    CloseHandle(rd);
    if (out) out[n] = 0;
    DWORD code = (DWORD)-1;
    if (timed) TerminateProcess(pi.hProcess, 1);
    WaitForSingleObject(pi.hProcess, 5000);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    return timed ? -2 : (int)code;
}

void p_make_exec(const char *path) { (void)path; }

void p_drop_aside(const char *exe)
{
    char q[MAX_PATH * 2]; WIN32_FIND_DATAA fd;
    const char *b = strrchr(exe, '\\'); size_t dir = b ? (size_t)(b + 1 - exe) : 0, base = strlen(exe + dir) + 5;   /* 5: ".old." */
    snprintf(q, sizeof q, "%s.old.*", exe);
    HANDLE h = FindFirstFileA(q, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        const char *n = fd.cFileName;
        if (strlen(n) <= base || n[base + strspn(n + base, "0123456789")]) continue;   /* Also drops short-name matches of the wildcard */
        snprintf(q, sizeof q, "%.*s%s", (int)dir, exe, n);
        DeleteFileA(q);
    } while (FindNextFileA(h, &fd));
    FindClose(h);
}

void p_exec_self(const char *exe, const char *const *argv)   /* Start a new process to take over, then exit; a nonzero exit code lets the service manager's "restart on failure" provide an extra fallback */
{
    (void)exe;
    char cl[8192];
    if (cmdline_of(argv, cl, sizeof cl)) return;
    STARTUPINFOA si; PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    DWORD fl = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP;
    if (!CreateProcessA(NULL, cl, NULL, NULL, FALSE, fl | CREATE_BREAKAWAY_FROM_JOB, NULL, NULL, &si, &pi) &&
        !CreateProcessA(NULL, cl, NULL, NULL, FALSE, fl, NULL, NULL, &si, &pi)) return;
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    ExitProcess(3);
}

/* Download: WinHTTP (load winhttp.dll on demand, no extra DLL in the import table), background thread */
typedef void *HINET_;
typedef struct { DWORD dwStructSize; LPWSTR lpszScheme; DWORD dwSchemeLength; int nScheme; LPWSTR lpszHostName; DWORD dwHostNameLength;
                 WORD nPort; LPWSTR lpszUserName; DWORD dwUserNameLength; LPWSTR lpszPassword; DWORD dwPasswordLength;
                 LPWSTR lpszUrlPath; DWORD dwUrlPathLength; LPWSTR lpszExtraInfo; DWORD dwExtraInfoLength; } urlc_t;
static struct {
    HINET_ (WINAPI *open)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
    BOOL (WINAPI *crack)(LPCWSTR, DWORD, DWORD, urlc_t *);
    HINET_ (WINAPI *connect)(HINET_, LPCWSTR, WORD, DWORD);
    HINET_ (WINAPI *req)(HINET_, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD);
    BOOL (WINAPI *send)(HINET_, LPCWSTR, DWORD, LPVOID, DWORD, DWORD, DWORD_PTR);
    BOOL (WINAPI *recv)(HINET_, LPVOID);
    BOOL (WINAPI *query)(HINET_, DWORD, LPCWSTR, LPVOID, LPDWORD, LPDWORD);
    BOOL (WINAPI *read)(HINET_, LPVOID, DWORD, LPDWORD);
    BOOL (WINAPI *close)(HINET_);
    BOOL (WINAPI *timeouts)(HINET_, int, int, int, int);
    BOOL (WINAPI *setopt)(HINET_, DWORD, LPVOID, DWORD);
} WH;

static int wh_load(void)
{
    static int st;
    if (st) return st > 0 ? 0 : -1;
    HMODULE m = LoadLibraryA("winhttp.dll");
    st = -1;
    if (!m) return -1;
#define L(f, n) if (!(*(FARPROC *)&WH.f = GetProcAddress(m, n))) return -1
    L(open, "WinHttpOpen"); L(crack, "WinHttpCrackUrl"); L(connect, "WinHttpConnect"); L(req, "WinHttpOpenRequest");
    L(send, "WinHttpSendRequest"); L(recv, "WinHttpReceiveResponse"); L(query, "WinHttpQueryHeaders");
    L(read, "WinHttpReadData"); L(close, "WinHttpCloseHandle"); L(timeouts, "WinHttpSetTimeouts");
#undef L
    *(FARPROC *)&WH.setopt = GetProcAddress(m, "WinHttpSetOption");   /* Optional */
    st = 1;
    return 0;
}

#define MAXFETCH 8
typedef struct { volatile LONG state; WCHAR url[2048]; char out[MAX_PATH * 2]; } fetch_t;   /* state: 0 empty 1 downloading 2 ready 3 failed */
static fetch_t *FT[MAXFETCH];

static DWORD WINAPI t_fetch(LPVOID a)
{
    fetch_t *f = a; int ok = 0;
    WCHAR host[256], path[2048];
    urlc_t u; memset(&u, 0, sizeof u); u.dwStructSize = sizeof u;
    u.lpszHostName = host; u.dwHostNameLength = 256; u.lpszUrlPath = path; u.dwUrlPathLength = 2048; u.dwSchemeLength = (DWORD)-1;
    HINET_ s = NULL, c = NULL, r = NULL;
    FILE *fp = NULL;
    if (!WH.crack(f->url, 0, 0, &u)) goto out;
    s = WH.open(L"custhub", 0 /* WINHTTP_ACCESS_TYPE_DEFAULT_PROXY */, NULL, NULL, 0);
    if (!s) goto out;
    WH.timeouts(s, 15000, 15000, 30000, 60000);
    if (WH.setopt) { DWORD pr = 0x80 | 0x200 | 0x800;      /* TLS 1.0 / 1.1 / 1.2: Win7 disables 1.2 by default (the hosting service requires 1.2); leave settings unchanged if unsupported by the OS, and fall back to nodes in the network if the package cannot be fetched */
                     WH.setopt(s, 84 /* WINHTTP_OPTION_SECURE_PROTOCOLS */, &pr, sizeof pr); }
    c = WH.connect(s, host, u.nPort, 0);
    if (!c) goto out;
    r = WH.req(c, L"GET", path, NULL, NULL, NULL, u.nScheme == 2 /* INTERNET_SCHEME_HTTPS */ ? 0x00800000 /* WINHTTP_FLAG_SECURE */ : 0);
    if (!r || !WH.send(r, NULL, 0, NULL, 0, 0, 0) || !WH.recv(r, NULL)) goto out;
    DWORD code = 0, cl = sizeof code;
    if (!WH.query(r, 19 | 0x20000000 /* STATUS_CODE | FLAG_NUMBER */, NULL, &code, &cl, NULL) || code != 200) goto out;
    fp = fopen(f->out, "wb");
    if (!fp) goto out;
    char b[16384]; DWORD k;
    for (;;) {
        if (!WH.read(r, b, sizeof b, &k)) goto out;
        if (!k) break;
        if (fwrite(b, 1, k, fp) != k) goto out;
    }
    ok = fclose(fp) == 0; fp = NULL;
out:
    if (fp) fclose(fp);
    if (!ok) DeleteFileA(f->out);
    if (r) WH.close(r);
    if (c) WH.close(c);
    if (s) WH.close(s);
    InterlockedExchange(&f->state, ok ? 2 : 3);
    return 0;
}

int p_fetch_start(const char *url, const char *out)
{
    if (wh_load()) return -1;
    int h = -1;
    for (int i = 0; i < MAXFETCH && h < 0; i++) if (!FT[i]) h = i;
    if (h < 0) return -1;
    fetch_t *f = calloc(1, sizeof *f);
    if (!f || !MultiByteToWideChar(CP_UTF8, 0, url, -1, f->url, 2048)) { free(f); return -1; }
    snprintf(f->out, sizeof f->out, "%s", out);
    f->state = 1;
    HANDLE t = CreateThread(NULL, 0, t_fetch, f, 0, NULL);
    if (!t) { free(f); return -1; }
    CloseHandle(t);
    FT[h] = f;
    return h;
}

int p_fetch_poll(int h)
{
    if (h < 0 || h >= MAXFETCH || !FT[h]) return -1;
    LONG s = FT[h]->state;
    if (s == 1) return 0;
    free(FT[h]); FT[h] = NULL;
    return s == 2 ? 1 : -1;
}

void p_fetch_kill(int h)                    /* Cannot stop the thread: leave it alone to clean up after downloading (small memory leak) */
{
    if (h < 0 || h >= MAXFETCH || !FT[h]) return;
    FT[h] = NULL;
}

/* ---------- Deployment: Windows uses a scheduled task (run as SYSTEM, start at boot, launch every 5 minutes, restart on failure), same as 0.2 ---------- */
static int user_mode;
void p_set_user_mode(int on) { user_mode = on; }
int p_user_mode(void) { return user_mode; }
const char *p_user_dir(void)
{
    static char d[MAX_PATH + 32];
    char la[MAX_PATH] = "C:\\Users\\Public";
    GetEnvironmentVariableA("LOCALAPPDATA", la, sizeof la);
    snprintf(d, sizeof d, "%s\\custhub", la);
    return d;
}

const char *p_install_dir(void)
{
    static char d[MAX_PATH + 32];
    const char *e = getenv("CUSTHUB_HOME");
    if (e && *e) return e;
    if (user_mode) return p_user_dir();
    char pd[MAX_PATH] = "C:\\ProgramData";
    GetEnvironmentVariableA("ProgramData", pd, sizeof pd);
    snprintf(d, sizeof d, "%s\\custhub", pd);
    return d;
}

int p_is_admin(void)
{
    SID_IDENTIFIER_AUTHORITY nt = { SECURITY_NT_AUTHORITY };
    PSID g; BOOL m = FALSE;
    if (!AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &g)) return 0;
    if (!CheckTokenMembership(NULL, g, &m)) m = FALSE;
    FreeSid(g);
    return m;
}

int p_mkdir(const char *path) { return CreateDirectoryA(path, NULL) || GetLastError() == ERROR_ALREADY_EXISTS ? 0 : -1; }
void p_private_files(void) { }                    /* Windows relies on directory access controls (p_private_dir), inherited by child objects */
int p_private_dir(const char *path)
{
    /* Disable parent inheritance (Users can read ProgramData by default), grant full control only to SYSTEM and Administrators, and propagate to all subdirectories and files */
    PSECURITY_DESCRIPTOR sd = NULL; PACL dacl = NULL; BOOL present = FALSE, def = FALSE;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", SDDL_REVISION_1, &sd, NULL)) return -1;
    int r = -1;
    if (GetSecurityDescriptorDacl(sd, &present, &dacl, &def) && present &&
        SetNamedSecurityInfoA((LPSTR)path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, NULL, NULL, dacl, NULL) == ERROR_SUCCESS) r = 0;
    LocalFree(sd);
    return r;
}
const char *p_plat(void) { return CH_PLAT; }
void p_run_prepare(const char *dir) { (void)dir; }
const char *p_conf_default(void) { return ""; }

/* Normalize the proxy address: strip http:// and the trailing /; reject non-HTTP proxies such as socks */
static int proxy_norm(const char *v, char *out, size_t cap)
{
    if (!v || !*v) return -1;
    if (strstr(v, "://") && strncmp(v, "http://", 7) && strncmp(v, "HTTP://", 7)) return -1;
    if (!strncmp(v, "http://", 7) || !strncmp(v, "HTTP://", 7)) v += 7;
    const char *at = strchr(v, '@'); if (at) v = at + 1;   /* Proxy authentication is unsupported: keep only the address if credentials are present (use it if the connection succeeds, otherwise report that the proxy refused the connection) */
    size_t n = strcspn(v, "/ \t\r\n");
    if (!n || n >= cap || !memchr(v, ':', n)) return -1;
    memcpy(out, v, n); out[n] = 0;
    return 0;
}
int p_dns_servers(char out[][48], int max)           /* DNS list from GetNetworkParams (iphlpapi, already linked) */
{
    ULONG sz = 0; int n = 0;
    if (GetNetworkParams(NULL, &sz) != ERROR_BUFFER_OVERFLOW || !sz) return 0;
    FIXED_INFO *fi = malloc(sz);
    if (!fi) return 0;
    if (GetNetworkParams(fi, &sz) == NO_ERROR)
        for (IP_ADDR_STRING *a = &fi->DnsServerList; a && n < max; a = a->Next)
            if (a->IpAddress.String[0] && strcmp(a->IpAddress.String, "0.0.0.0")) snprintf(out[n++], 48, "%s", a->IpAddress.String);
    free(fi);
    return n;
}
int p_sys_proxy(char *out, size_t cap)                 /* Environment variables -> current user's system proxy (WinHttpGetIEProxyConfigForCurrentUser, loaded on demand) */
{
    static const char *k[] = { "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy" };
    for (int i = 0; i < 4; i++) if (!proxy_norm(getenv(k[i]), out, cap)) return 0;
    typedef struct { BOOL fAutoDetect; LPWSTR lpszAutoConfigUrl, lpszProxy, lpszProxyBypass; } iecfg_t;
    HMODULE m = LoadLibraryA("winhttp.dll");
    BOOL (WINAPI *get)(iecfg_t *) = NULL;
    if (m) *(FARPROC *)&get = GetProcAddress(m, "WinHttpGetIEProxyConfigForCurrentUser");
    iecfg_t c; memset(&c, 0, sizeof c);
    if (!get || !get(&c)) return -1;
    char v[600] = ""; int rc = -1;
    if (c.lpszProxy) WideCharToMultiByte(CP_UTF8, 0, c.lpszProxy, -1, v, sizeof v, NULL, NULL);
    if (v[0]) {                                         /* "host:port" or "http=a:1;https=b:2;socks=..." */
        if (!strchr(v, '=')) rc = proxy_norm(v, out, cap);
        else {
            const char *want[] = { "https=", "http=" };
            for (int w = 0; w < 2 && rc; w++) {
                char *h = strstr(v, want[w]);
                if (h) { char t[300]; size_t n = strcspn(h + strlen(want[w]), ";"); if (n < sizeof t) { memcpy(t, h + strlen(want[w]), n); t[n] = 0; rc = proxy_norm(t, out, cap); } }
            }
        }
    }
    if (c.lpszAutoConfigUrl) GlobalFree(c.lpszAutoConfigUrl);
    if (c.lpszProxy) GlobalFree(c.lpszProxy);
    if (c.lpszProxyBypass) GlobalFree(c.lpszProxyBypass);
    return rc;
}

void p_hostname(char *out, size_t cap) { DWORD n = (DWORD)cap; if (!GetComputerNameA(out, &n)) snprintf(out, cap, "win"); }
void p_sleep_ms(int ms) { Sleep((DWORD)ms); }
const char *p_service_kind(void) { const char *k = getenv("CUSTHUB_SVC_KIND"); return k && *k ? k : "task"; }

static int wdry(void) { return getenv("CUSTHUB_SVC_DRY") != NULL; }
static int run_w(const char *const *av) { if (wdry()) return 0; char o[512]; return p_run(av, o, sizeof o, 60); }

/* System tools print in the console code page: convert to UTF-8 on one line, so the reason can be shown */
static void tool_text(char *s, size_t cap)
{
    WCHAR w[1024];
    int n = MultiByteToWideChar(CP_OEMCP, 0, s, -1, w, 1024);
    if (n <= 0 || !WideCharToMultiByte(CP_UTF8, 0, w, -1, s, (int)cap, NULL, NULL)) { s[0] = 0; return; }
    size_t k = 0;
    for (char *p = s; *p; p++) { char c = *p == '\r' || *p == '\n' || *p == '\t' ? ' ' : *p; if (c != ' ' || (k && s[k - 1] != ' ')) s[k++] = c; }
    while (k && s[k - 1] == ' ') k--;
    s[k] = 0;
}

/* Run schtasks; on failure why = what it was doing, the exit code and its own words */
static int task_w(const char *const *av, char *why, size_t wcap)
{
    if (wdry()) return 0;
    char o[1024]; o[0] = 0;
    int c = p_run(av, o, 340, 60);
    if (!c) return 0;
    if (c == -2) { snprintf(why, wcap, N_("schtasks %s did not finish within 60 seconds"), av[1]); return -1; }
    tool_text(o, sizeof o);
    snprintf(why, wcap, N_("schtasks %s failed (exit code %d): %s"), av[1], c, o);
    return -1;
}

/* Task Scheduler must stay running: with it stopped, schtasks hangs instead of failing. Slimmed-down Windows often disables
 * TimeBrokerSvc, and Task Scheduler then exits by itself a moment after starting, so a start only counts once it has lasted 5 seconds */
int p_service_ready(char *why, size_t wcap)
{
    if (wdry()) return 0;
    SERVICE_STATUS st; memset(&st, 0, sizeof st);
    DWORD e = 0; int up = 0;
    SC_HANDLE m = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT), s = m ? OpenServiceA(m, "Schedule", SERVICE_QUERY_STATUS | SERVICE_START) : NULL;
    if (!s || !QueryServiceStatus(s, &st)) e = GetLastError();
    else if (st.dwCurrentState == SERVICE_RUNNING) up = 1;
    else if (!StartServiceA(s, 0, NULL) && GetLastError() != ERROR_SERVICE_ALREADY_RUNNING) e = GetLastError();
    else for (int i = 0, held = 0; i < 60 && !up; i++) {
        Sleep(500);
        if (!QueryServiceStatus(s, &st)) { e = GetLastError(); break; }
        if (st.dwCurrentState == SERVICE_STOPPED) { e = st.dwWin32ExitCode; break; }
        held = st.dwCurrentState == SERVICE_RUNNING ? held + 1 : 0;
        up = held >= 10;
    }
    if (s) CloseServiceHandle(s);
    if (m) CloseServiceHandle(m);
    if (up) return 0;
    snprintf(why, wcap, N_("the Windows Task Scheduler service does not stay running (error %lu), and custhub needs it to run in the background. On a slimmed-down Windows, make sure the services Schedule and TimeBrokerSvc are not disabled, restart, then join again"), (unsigned long)e);
    return -1;
}

int p_service_install(const char *exe, const char *dir, char *why, size_t wcap)
{
    if (user_mode) { snprintf(why, wcap, N_("user mode (--user) is not supported on Windows: install as a system service from an administrator PowerShell")); return -1; }
    static char xml[4096], xp[MAX_PATH * 2];
    int n = snprintf(xml, sizeof xml,
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n"
        "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n"
        "<RegistrationInfo><Description>custhub</Description></RegistrationInfo>\r\n"
        "<Triggers><BootTrigger><Enabled>true</Enabled></BootTrigger>\r\n"
        "<TimeTrigger><StartBoundary>2020-01-01T00:00:00</StartBoundary><Enabled>true</Enabled>"
        "<Repetition><Interval>PT5M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition></TimeTrigger></Triggers>\r\n"
        "<Principals><Principal id=\"Author\"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>\r\n"
        "<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>"
        "<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>"
        "<AllowHardTerminate>true</AllowHardTerminate><StartWhenAvailable>true</StartWhenAvailable>"
        "<RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>"
        "<IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>"
        "<AllowStartOnDemand>true</AllowStartOnDemand><Enabled>true</Enabled><Hidden>false</Hidden>"
        "<RunOnlyIfIdle>false</RunOnlyIfIdle><WakeToRun>false</WakeToRun><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><Priority>5</Priority>"
        "<RestartOnFailure><Interval>PT1M</Interval><Count>999</Count></RestartOnFailure></Settings>\r\n"
        "<Actions Context=\"Author\"><Exec><Command>%s</Command><Arguments>run \"%s\"</Arguments></Exec></Actions>\r\n"
        "</Task>\r\n", exe, dir);
    if (n <= 0 || n >= (int)sizeof xml) { snprintf(why, wcap, N_("path too long")); return -1; }
    static WCHAR w[4300];
    w[0] = 0xFEFF;                                       /* schtasks /xml requires UTF-16 */
    int k = MultiByteToWideChar(CP_UTF8, 0, xml, n, w + 1, 4299);
    if (k <= 0) { snprintf(why, wcap, N_("encoding failed")); return -1; }
    if (wdry()) { snprintf(xp, sizeof xp, "%s\\dry", dir); p_mkdir(xp); snprintf(xp, sizeof xp, "%s\\dry\\custhub.xml", dir); }
    else snprintf(xp, sizeof xp, "%s\\custhub-task.xml", dir);
    FILE *f = fopen(xp, "wb");
    if (!f || fwrite(w, 2, (size_t)k + 1, f) != (size_t)k + 1) { if (f) fclose(f); snprintf(why, wcap, N_("cannot write %s"), xp); return -1; }
    fclose(f);
    const char *c[] = { "schtasks", "/create", "/tn", "custhub", "/xml", xp, "/f", NULL };
    const char *r[] = { "schtasks", "/run", "/tn", "custhub", NULL };
    if (task_w(c, why, wcap)) { DeleteFileA(xp); return -1; }
    if (!wdry()) { DeleteFileA(xp); return task_w(r, why, wcap); }
    const char *av[] = { exe, "run", dir, NULL };         /* Dry run: leave the system untouched and start directly in the background */
    char cl[8192];
    if (cmdline_of(av, cl, sizeof cl)) return -1;
    STARTUPINFOA si; PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    if (!CreateProcessA(NULL, cl, NULL, NULL, FALSE, DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP, NULL, NULL, &si, &pi)) { snprintf(why, wcap, N_("did not start")); return -1; }
    snprintf(xp, sizeof xp, "%s\\dry\\pid", dir);
    f = fopen(xp, "w"); if (f) { fprintf(f, "%lu\n", (unsigned long)pi.dwProcessId); fclose(f); }
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return 0;
}

int p_service_remove(const char *dir, char *why, size_t wcap)
{
    (void)why; (void)wcap;
    if (wdry()) {
        char p[MAX_PATH * 2], t[32]; snprintf(p, sizeof p, "%s\\dry\\pid", dir);
        FILE *f = fopen(p, "r");
        if (f) {
            if (fgets(t, sizeof t, f)) { HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, (DWORD)atol(t)); if (h) { TerminateProcess(h, 1); CloseHandle(h); } }
            fclose(f);
        }
        return 0;
    }
    const char *e[] = { "schtasks", "/end", "/tn", "custhub", NULL }, *d[] = { "schtasks", "/delete", "/tn", "custhub", "/f", NULL };
    run_w(e); run_w(d);
    return 0;
}

/* Add the command to PATH: append the exe directory to the system PATH (user mode: current user's PATH), then broadcast the change so new terminals pick it up
 * Only SYSTEM / Administrators can access the node directory, so use a terminal opened with "Run as administrator" (like sudo on Linux). Dry runs leave the registry untouched */
static int path_has(const WCHAR *path, const WCHAR *d, size_t *at, size_t *len)
{
    size_t dl = wcslen(d);
    for (const WCHAR *p = path; *p; ) {
        const WCHAR *e = wcschr(p, L';'); size_t k = e ? (size_t)(e - p) : wcslen(p);
        size_t kk = k; while (kk && p[kk - 1] == L'\\') kk--;
        if (kk == dl && !_wcsnicmp(p, d, dl)) { *at = (size_t)(p - path); *len = k; return 1; }
        p += k; if (*p) p++;
    }
    return 0;
}

int p_path_link(const char *exe, int on, char *how, size_t cap)
{
    how[0] = 0;
    if (wdry()) return 0;
    char dir[MAX_PATH + 32]; snprintf(dir, sizeof dir, "%s", exe);
    char *sl = strrchr(dir, '\\'); if (!sl) { snprintf(how, cap, N_("cannot determine the directory of %s"), exe); return -1; }
    *sl = 0;
    WCHAR *wd = wide(dir); if (!wd) return -1;
    HKEY root = user_mode ? HKEY_CURRENT_USER : HKEY_LOCAL_MACHINE;
    const WCHAR *sub = user_mode ? L"Environment" : L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment";
    HKEY k; int r = -1;
    if (RegOpenKeyExW(root, sub, 0, KEY_QUERY_VALUE | KEY_SET_VALUE, &k)) { snprintf(how, cap, N_("cannot open the environment variables in the registry")); free(wd); return -1; }
    static WCHAR cur[32768], nw[32768 + MAX_PATH + 4];
    DWORD type = REG_EXPAND_SZ, sz = sizeof cur - sizeof(WCHAR);
    LONG q = RegQueryValueExW(k, L"Path", NULL, &type, (BYTE *)cur, &sz);
    if (q == ERROR_FILE_NOT_FOUND) { cur[0] = 0; type = REG_EXPAND_SZ; }
    else if (q || (type != REG_SZ && type != REG_EXPAND_SZ)) { snprintf(how, cap, N_("cannot read PATH")); goto out; }
    else cur[sz / sizeof(WCHAR)] = 0;
    size_t at, len; int has = path_has(cur, wd, &at, &len), changed = 0;
    if (on && !has) {
        size_t cl = wcslen(cur);
        while (cl && cur[cl - 1] == L';') cur[--cl] = 0;
        _snwprintf(nw, sizeof nw / sizeof nw[0], L"%ls%ls%ls", cur, cl ? L";" : L"", wd); nw[sizeof nw / sizeof nw[0] - 1] = 0;
        changed = 1;
    } else if (!on && has) {
        size_t e = at + len; if (cur[e] == L';') e++; else if (at && cur[at - 1] == L';') at--;
        wcsncpy(nw, cur, at); nw[at] = 0; wcscat(nw, cur + e);
        changed = 1;
    }
    if (changed) {
        if (RegSetValueExW(k, L"Path", 0, type, (const BYTE *)nw, (DWORD)((wcslen(nw) + 1) * sizeof(WCHAR)))) { snprintf(how, cap, N_("cannot write PATH")); goto out; }
        DWORD_PTR res; SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0, (LPARAM)L"Environment", SMTO_ABORTIFHUNG, 3000, &res);
    }
    snprintf(how, cap, on ? N_("%s added to PATH (takes effect in new administrator terminals)") : N_("%s removed from PATH"), dir);
    r = 0;
out:
    RegCloseKey(k); free(wd);
    return r;
}

/* ---------- Who can use this machine: local group custhub ---------- */
static int grp_sid(char *out, size_t cap)              /* Group SID string; -1 if the group does not exist */
{
    BYTE sid[SECURITY_MAX_SID_SIZE]; DWORD sl = sizeof sid; WCHAR dom[256]; DWORD dl = 256; SID_NAME_USE use;
    if (!LookupAccountNameW(NULL, L"custhub", sid, &sl, dom, &dl, &use)) return -1;
    char *ss = NULL;
    if (!ConvertSidToStringSidA(sid, &ss)) return -1;
    snprintf(out, cap, "%s", ss); LocalFree(ss);
    return 0;
}

static int set_sddl(const char *path, const char *sddl)
{
    PSECURITY_DESCRIPTOR sd = NULL; PACL dacl = NULL; BOOL present = FALSE, def = FALSE;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(sddl, SDDL_REVISION_1, &sd, NULL)) return -1;
    int r = -1;
    if (GetSecurityDescriptorDacl(sd, &present, &dacl, &def) && present &&
        SetNamedSecurityInfoA((LPSTR)path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, NULL, NULL, dacl, NULL) == ERROR_SUCCESS) r = 0;
    LocalFree(sd);
    return r;
}

int p_group_setup(char *why, size_t wcap)
{
    char sid[200]; why[0] = 0;
    if (wdry() || !grp_sid(sid, sizeof sid)) return 0;
    const char *a[] = { "net", "localgroup", "custhub", "/add", NULL };
    char o[512]; p_run(a, o, sizeof o, 60);
    if (grp_sid(sid, sizeof sid)) { snprintf(why, wcap, N_("cannot create the local group custhub")); return -1; }
    return 0;
}

void p_group_share(const char *path, int dir)
{
    char sid[200], sddl[400];
    if (wdry() || dir || grp_sid(sid, sizeof sid)) return;   /* Windows needs no explicit directory traversal permission (everyone can bypass traverse checking by default) */
    snprintf(sddl, sizeof sddl, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;%s)", sid);
    set_sddl(path, sddl);
}

int p_group_user(const char *user, int add, char *why, size_t wcap)
{
    why[0] = 0;
    if (wdry()) return 0;
    if (p_group_setup(why, wcap)) return -1;
    const char *a[] = { "net", "localgroup", "custhub", user, add ? "/add" : "/delete", NULL };
    char o[512];
    int r = p_run(a, o, sizeof o, 60);
    if (r) { for (char *c = o; *c; c++) if (*c == '\r' || *c == '\n') *c = ' '; snprintf(why, wcap, N_("net localgroup failed (%d): %.200s"), r, o); return -1; }
    return 0;
}

int p_group_list(char *out, size_t cap)
{
    out[0] = 0;
    char sid[200]; if (grp_sid(sid, sizeof sid)) return -1;
    const char *a[] = { "net", "localgroup", "custhub", NULL };
    static char o[8192];
    if (p_run(a, o, sizeof o, 60)) return -1;
    char *d = strstr(o, "-----"); if (!d) return 0;     /* Members appear after the dashed line and before the last line ("The command completed successfully") */
    d = strchr(d, '\n'); if (!d) return 0;
    char *lines[64]; int nl = 0;
    for (char *l = strtok(d + 1, "\r\n"); l && nl < 64; l = strtok(NULL, "\r\n")) if (*l) lines[nl++] = l;
    size_t n = 0;
    for (int i = 0; i + 1 < nl && n < cap - 1; i++) n += (size_t)snprintf(out + n, cap - n, "%s%s", n ? " " : "", lines[i]);
    return 0;
}

int p_group_member(void)
{
    if (p_is_admin()) return 1;
    BYTE sid[SECURITY_MAX_SID_SIZE]; DWORD sl = sizeof sid; WCHAR dom[256]; DWORD dl = 256; SID_NAME_USE use; BOOL m = FALSE;
    if (!LookupAccountNameW(NULL, L"custhub", sid, &sl, dom, &dl, &use)) return 0;
    if (!CheckTokenMembership(NULL, sid, &m)) m = FALSE;
    return m;
}

void p_public_dir(const char *path)
{
    if (wdry()) return;                                 /* SYSTEM / Administrators have full control, Users can only read and execute (child objects inherit; the node directory has separate permissions and does not inherit) */
    set_sddl(path, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)");
}

void p_username(char *out, size_t cap)
{
    char u[256]; DWORD n = sizeof u;
    if (!GetUserNameA(u, &n)) snprintf(u, sizeof u, "?");
    snprintf(out, cap, "%s", u);
}

const char *p_invoker(void)
{
    static char u[256]; DWORD n = sizeof u;
    if (!GetUserNameA(u, &n) || !u[0] || u[strlen(u) - 1] == '$' || !_stricmp(u, "SYSTEM")) return NULL;
    return u;
}

int p_elevate(int argc, char **argv) { (void)argc; (void)argv; return -1; }   /* A UAC prompt would send output to another window: skip it and suggest an administrator terminal */

/* ---------- Identify this machine ---------- */
static void reg_str(HKEY root, const WCHAR *sub, const WCHAR *name, char *out, size_t cap)
{
    out[0] = 0; WCHAR w[256]; DWORD sz = sizeof w - sizeof(WCHAR), type = 0; HKEY k;
    if (RegOpenKeyExW(root, sub, 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &k)) return;
    if (!RegQueryValueExW(k, name, NULL, &type, (BYTE *)w, &sz) && (type == REG_SZ || type == REG_EXPAND_SZ)) {
        w[sz / sizeof(WCHAR)] = 0;
        WideCharToMultiByte(CP_UTF8, 0, w, -1, out, (int)cap, NULL, NULL);
    }
    RegCloseKey(k);
}
void p_machine(char *os, size_t ocap, char *model, size_t mcap)
{
    const WCHAR *cv = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
    char prod[128], disp[32], build[16];
    reg_str(HKEY_LOCAL_MACHINE, cv, L"ProductName", prod, sizeof prod);
    reg_str(HKEY_LOCAL_MACHINE, cv, L"DisplayVersion", disp, sizeof disp);
    reg_str(HKEY_LOCAL_MACHINE, cv, L"CurrentBuild", build, sizeof build);
    char *w10 = strstr(prod, "Windows 10");
    if (w10 && atoi(build) >= 22000) w10[9] = '1';     /* ProductName on Win11 still says Windows 10 */
    snprintf(os, ocap, "%s%s%s", prod, disp[0] ? " " : "", disp);
    char ven[96], mod[96];
    reg_str(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"SystemManufacturer", ven, sizeof ven);
    reg_str(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"SystemProductName", mod, sizeof mod);
    snprintf(model, mcap, "%s%s%s", ven, ven[0] && mod[0] ? " " : "", mod);
}

void p_kill_strays(void)
{
    char dir[MAX_PATH + 32]; snprintf(dir, sizeof dir, "%s\\", p_install_dir());
    size_t dl = strlen(dir);
    DWORD me = GetCurrentProcessId();
    HANDLE sn = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (sn == INVALID_HANDLE_VALUE) return;
    PROCESSENTRY32 pe; pe.dwSize = sizeof pe;
    for (BOOL ok = Process32First(sn, &pe); ok; ok = Process32Next(sn, &pe)) {
        if (pe.th32ProcessID == me || _strnicmp(pe.szExeFile, "custhub", 7)) continue;
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE, FALSE, pe.th32ProcessID);
        if (!h) continue;
        char path[MAX_PATH * 2]; DWORD n = sizeof path;
        if (QueryFullProcessImageNameA(h, 0, path, &n) && !_strnicmp(path, dir, dl)) TerminateProcess(h, 1);
        CloseHandle(h);
    }
    CloseHandle(sn);
}

int p_rmtree(const char *path)
{
    DWORD a = GetFileAttributesA(path);
    if (a == INVALID_FILE_ATTRIBUTES) return 0;
    if (!(a & FILE_ATTRIBUTE_DIRECTORY)) {
        SetFileAttributesA(path, FILE_ATTRIBUTE_NORMAL);
        if (DeleteFileA(path)) return 0;
        /* A running program cannot be deleted, only renamed: move it to the temp directory and delete it there after a reboot.
         * Scheduling its own path instead would delete a copy installed again before that reboot */
        char tmp[MAX_PATH], aside[MAX_PATH * 2]; DWORD n = GetTempPathA(sizeof tmp, tmp);
        if (n && n < sizeof tmp) {
            snprintf(aside, sizeof aside, "%scusthub-%lu-%llu.old", tmp, (unsigned long)GetCurrentProcessId(), (unsigned long long)GetTickCount64());
            if (MoveFileExA(path, aside, 0)) { MoveFileExA(aside, NULL, MOVEFILE_DELAY_UNTIL_REBOOT); return 0; }
        }
        MoveFileExA(path, NULL, MOVEFILE_DELAY_UNTIL_REBOOT);
        return -1;
    }
    char q[MAX_PATH * 2], p[MAX_PATH * 2]; WIN32_FIND_DATAA fd; int bad = 0;
    snprintf(q, sizeof q, "%s\\*", path);
    HANDLE h = FindFirstFileA(q, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (!strcmp(fd.cFileName, ".") || !strcmp(fd.cFileName, "..")) continue;
            snprintf(p, sizeof p, "%s\\%s", path, fd.cFileName);
            if (p_rmtree(p)) bad = 1;
        } while (FindNextFileA(h, &fd));
        FindClose(h);
    }
    if (!RemoveDirectoryA(path)) MoveFileExA(path, NULL, MOVEFILE_DELAY_UNTIL_REBOOT);
    return bad ? -1 : 0;
}

int p_read_secret(const char *prompt, char *buf, size_t cap)
{
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE), out = GetStdHandle(STD_ERROR_HANDLE);
    DWORD m = 0, w; int con = GetConsoleMode(in, &m);
    WriteFile(out, prompt, (DWORD)strlen(prompt), &w, NULL);
    if (con) SetConsoleMode(in, m & ~(DWORD)ENABLE_ECHO_INPUT);
    size_t n = 0; char c; DWORD r;
    while (n < cap - 1 && ReadFile(in, &c, 1, &r, NULL) && r == 1 && c != '\n') if (c != '\r') buf[n++] = c;
    buf[n] = 0;
    if (con) { SetConsoleMode(in, m); WriteFile(out, "\r\n", 2, &w, NULL); }
    return n ? 0 : -1;
}

int p_ui_lang(char *b, size_t cap)
{
    static const struct { int id; const char *code; } L[] = { { LANG_CHINESE, "zh" }, { LANG_SPANISH, "es" }, { LANG_PORTUGUESE, "pt" }, { LANG_FRENCH, "fr" }, { LANG_RUSSIAN, "ru" }, { LANG_JAPANESE, "ja" } };
    int id = PRIMARYLANGID(GetUserDefaultUILanguage());
    for (size_t i = 0; i < sizeof L / sizeof *L; i++) if (L[i].id == id) { snprintf(b, cap, "%s", L[i].code); return 0; }
    return -1;
}

void p_setenv(const char *k, const char *v)            /* _putenv: available even in Win7's bundled msvcrt; updates both the CRT and process environments, inherited by child processes */
{
    static char e[1200];
    snprintf(e, sizeof e, "%s=%s", k, v ? v : ""); _putenv(e);
    memset(e, 0, sizeof e);
}
