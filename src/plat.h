/* Platform interface (design-v3 section 0): the core accesses the OS only through these functions
 * Each target platform links exactly one implementation at build time: plat_posix.c (Linux / OpenWrt / macOS), plat_win.c (Win10 1809 and later)
 * Only C99 standard headers are allowed here; system headers are confined to platform modules
 * All fds are sockets (including local services and the control port) */
#ifndef PLAT_H
#define PLAT_H
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* ---------- socket ---------- */
enum { P_IN = 1, P_OUT = 2, P_HUP = 4 };   /* P_HUP: hangup or error (only in rev) */
typedef struct { int fd; short ev, rev; } pfd_t;
#define P_AGAIN (-1)                        /* Nonblocking: cannot read / write now, try again later */
#define P_FAIL  (-2)                        /* Error; see p_strerr(p_lasterr()) for the reason */

int  p_init(void);                          /* Process-wide initialization (Windows: WSAStartup; POSIX: ignore SIGPIPE) */
int  p_poll(pfd_t *p, int n, int ms);       /* Number ready; 0 if interrupted by a signal; -1 on error */
long p_recv(int fd, void *b, size_t n);     /* >0 byte count; 0 if peer closed; P_AGAIN; P_FAIL */
long p_send(int fd, const void *b, size_t n); /* >0 byte count; P_AGAIN; P_FAIL */
void p_close(int fd);
void p_shut_wr(int fd);                     /* Half-close: no more writes */
void p_nb(int fd);                          /* Nonblocking + no inheritance by child processes + TCP_NODELAY */
void p_block(int fd);
int  p_lasterr(void);
const char *p_strerr(int e);

/* Connect to host:port. With nb=1, nonblocking; connection may still be in progress on return (wait for P_OUT, then check p_dial_result)
 * Return -1 on failure and write the reason to why */
int  p_dial(const char *host, int port, int nb, char *why, size_t wcap);
int  p_dial_from(const char *host, int port, int lport, char *why, size_t wcap);   /* Dial from a fixed local port (nonblocking; for punching, one port can dial multiple destinations concurrently) */
int  p_dial_result(int fd);                 /* 0 if connected; otherwise the error number */
int  p_listen(const char *host, int port);  /* Nonblocking listening fd; -1 on failure */
int  p_listen_reuse(int port);              /* Listen on 0.0.0.0:port and allow concurrent outbound dialing from the same port (p_dial_from; mapped entry: the persistent connection used to keep the mapping shares a port with the listener) */
int  p_accept(int lfd, char *peer, size_t pcap);   /* New fd (nonblocking), peer = "address:port"; -1 if none */
void p_open_firewall(int port);             /* Allow inbound traffic after the node is deemed reachable and starts listening (Linux: iptables); no-op on other platforms */
void p_open_port(int port, const char *proto, const char *tag);   /* Allow inbound traffic on another port: proto "udp" / "tcp", tag is the rule name (OpenWrt uci section name); for NAT detection / mapped entry; no-op on Windows, where the program is already allowed */

/* UDP (for UPnP router discovery) */
int  p_resolve4(const char *host, char *ip, size_t cap, int numeric);   /* Resolve IPv4, or only accept numeric addresses without DNS */
int  p_udp_open(void);                      /* Nonblocking UDP socket; -1 on failure */
int  p_udp_sendto(int fd, const char *host, int port, const void *b, size_t n);   /* 0 on success */
long p_udp_recv(int fd, void *b, size_t cap); /* >0 byte count; P_AGAIN; P_FAIL */
int  p_dns_servers(char out[][48], int max);   /* System-configured DNS resolvers (IPv4 literals); return the count */
int  p_udp_bind(int port);                   /* Nonblocking UDP socket bound to 0.0.0.0:port (for UDP links); -1 on failure */
int  p_udp_bind_on(const char *host, int port);   /* As above, bound to host (IPv4 literal; NULL = 0.0.0.0) */
int  p_lo_addr(const char *ips, int ask, char *why, size_t wcap);   /* Enable this machine to listen on these loopback addresses (space-separated; 127.x.y.z / fd...): skip existing addresses, add missing ones to the loopback interface;
                                            Linux / Windows support 127.x out of the box; IPv6 addresses must be added (the daemon adds them itself when running as root / a system account and re-adds them at each boot);
                                            macOS requires aliases for both (requires root; ask = interactive CLI, prompt once for a password via sudo) and setup to add them automatically at boot; -1 + why if any cannot be added */
long p_udp_recvfrom(int fd, void *b, size_t cap, char *from, size_t fcap);   /* Same as p_udp_recv, from = "IP:port" */
int  p_local_ip(const char *peer_host, char *out, size_t cap);   /* LAN address this machine uses to reach peer_host; 0 on success */
int  p_local_ipv4s(char (*out)[48], int max);                  /* IPv4 addresses of this machine's network interfaces (excluding loopback), return the count */
int  p_local_ip6(char *out, size_t cap);                        /* IPv6 source address this machine uses to reach the public Internet (global unicast 2000::/3 only); 0 on success */

/* ---------- Time / random numbers / files ---------- */
int64_t now_ms(void);                       /* Monotonic clock in milliseconds */
int64_t wall_ms(void);                      /* Milliseconds since 1970 */
void rnd(uint8_t *out, size_t n);           /* Terminate the program if unavailable */
int64_t p_disk_free(const char *dir);       /* Bytes this program can still write on the disk holding dir; -1 if unknown */
int  p_publish_new(const char *from, const char *to); /* Commit without replacing an existing name */
void *p_part_open(const char *path, int resume);    /* Regular private file, no link traversal at the leaf */
int  p_replace(const char *from, const char *to);  /* Atomic rename with replacement; 0 on success */
/* Files (all paths are UTF-8; converted to wide characters on Windows, so Chinese paths work too) */
void *p_fopen(const char *path, const char *mode);   /* Equivalent to fopen, returns FILE * */
int  p_fseek64(void *f, int64_t off);                /* 0 on success */
int64_t p_fsize(const char *path);                   /* File size; -1 if missing / a directory */
/* Start with *scan = NULL. One directory entry per call. 1 = entry (empty
 * name skips non-files, links and hidden entries), 0 = end, -1 = error. */
int  p_files_next(void **scan, const char *root, char *name, size_t cap, int64_t *size);
void p_files_close(void *scan);
int  p_isdir(const char *path);
int  p_remove(const char *path);
char p_sep(void);                                    /* Path separator: '/' or '\\' */
int  p_realpath(const char *path, char *out, size_t cap);   /* Real path (absolute, with all symlinks / junctions fully resolved); -1 if the path does not exist */

/* ---------- ssh-agent (for signing by the master key holder; the private key stays in the agent and never enters this program) ---------- */
/* Send one complete request (including the 4-byte length) to the agent, read one reply (excluding the length) -> reply byte count; -1 on failure, write the reason to why */
long p_agent_call(const uint8_t *req, size_t n, uint8_t *resp, size_t cap, char *why, size_t wcap);

/* ---------- Pseudoterminal (sh server) ---------- */
int  p_pair(int fd[2]);                     /* A pair of connected sockets (nonblocking) */
/* Start a shell with a pseudoterminal: cmd = NULL for an interactive login shell, otherwise sh -c cmd (no echo, byte-for-byte output); return a handle (>=0), *fd works with p_poll and p_recv / p_send
 * On failure, return -1 and write the reason to why */
int  p_pty_open(const char *cmd, int rows, int cols, const char *term, int *fd, char *why, size_t wcap);
void p_pty_resize(int h, int rows, int cols);
int  p_pty_exit(int h, int *code);          /* 1 exited (code = exit status, or 128+signal if killed by a signal); 0 still running */
void p_pty_eof(int h);                      /* End of input from the engineer (call only after writing all received input): send ^D on POSIX; on Windows, close the child's stdin when running a command */
void p_pty_close(int h);                    /* Hang up if still running (Windows: including the entire process tree it spawned); reap the process */

/* ---------- Local terminal (sh client) ---------- */
int  p_tty_raw(int on);                     /* Enable raw mode / restore settings if stdin is a terminal; return whether it is a terminal */
int  p_stderr_tty(void);
void p_notify(const char *title, const char *msg);
int  p_autostart(const char *name, int on, const char *args, char *why, size_t wcap);   /* Automatically run "this program args" when the current user logs in (Mac login item / Windows scheduled task at logon / Linux desktop autostart); on=1 install and start immediately, 0 stop and remove */
int  p_autostart_on(const char *name);               /* Whether installed */
void p_hide_console(void);                           /* Windows: hide the console window when running in the background; do nothing on other systems */      /* Desktop notification (Mac: Notification Center; Linux: notify-send; Windows: print only, no popup) */                    /* Whether stderr is a terminal (refresh the progress bar only in a terminal) */
int  p_tty_ansi(void);                      /* Whether the terminal supports ANSI escapes (colors, cursor); the Win7 console does not */
int  p_tty_size(int *rows, int *cols);      /* 0 on successful retrieval */
int  p_tty_resized(void);                   /* Whether the window size has changed since the last query */
int  p_read_secret(const char *prompt, char *buf, size_t cap);   /* Read one line from the terminal without echo; 0 on success */
int  p_ui_lang(char *b, size_t cap);        /* language of the system interface where the environment does not say (Windows); 0 = found */
void p_setenv(const char *k, const char *v);   /* Set / unset (v=NULL) an environment variable for this process; subsequently spawned children inherit it */
int  p_stdin_fd(void);                      /* stdin usable with p_poll and readable with p_recv (Windows: a background thread bridges it to a socket) */
int  p_stdout_write(const void *b, size_t n);   /* Write until complete; 0 on success */

/* ---------- Self-update (rel.c) ---------- */
int  p_self_path(char *out, size_t cap);    /* Full path to this program; 0 on success */
int  p_run(const char *const *argv, char *out, size_t cap, int timeout_s);   /* Run a program and capture stdout; return its exit code, -2 on timeout */
void p_drop_aside(const char *exe);                     /* Delete old programs moved aside as <exe>.old.<digits> while something still ran them (only Windows needs to move them); one still running stays until the next call */
void p_make_exec(const char *path);
void p_exec_self(const char *exe, const char *const *argv);   /* Replace this program with exe and continue running (POSIX: same process; Windows: start a new process, then exit); returning means failure */
/* Download url to out in the background (https via system tools: curl / wget / uclient-fetch; Windows uses WinHTTP) without blocking the event loop */
int  p_fetch_start(const char *url, const char *out);       /* Handle >= 0; -1 on failure */
int  p_fetch_poll(int h);                   /* 0 still downloading; 1 complete; -1 failed (both terminal states release the handle) */
void p_fetch_kill(int h);

/* ---------- Deployment (join.c): installation directory, system service ---------- */
void p_set_user_mode(int on);               /* User mode (management computer): install in the user's home directory and run as a login item under their account, no root required */
int  p_user_mode(void);
const char *p_install_dir(void);            /* System: /opt/custhub etc.; user mode: ~/.custhub; override with the CUSTHUB_HOME environment variable (for testing) */
const char *p_user_dir(void);               /* User-mode installation directory (ignore CUSTHUB_HOME) */
int  p_is_admin(void);
int  p_mkdir(const char *path);             /* An existing directory also counts as success; only the owner can enter a newly created one (POSIX 0700) */
void p_private_files(void);                 /* Only the owner can read and write files subsequently created by this process (POSIX umask 077); call at program startup */
int  p_private_dir(const char *path);       /* Restrict an existing directory: POSIX 0700; Windows allows only SYSTEM and Administrators (inherited by children); 0 on success */
void p_hostname(char *out, size_t cap);
const char *p_plat(void);                   /* Reported platform name: normally CH_PLAT; Android runs the linux-* package but reports android-* */
void p_machine(char *os, size_t ocap, char *model, size_t mcap);   /* OS ("Windows 11 Pro 24H2" / "macOS 15.1" / "Debian GNU/Linux 12" / "OpenWrt 23.05"), device model (manufacturer + model); leave empty if unavailable */
void p_sleep_ms(int ms);
/* Register a system service: start at boot, restart automatically on failure, run "exe run dir"; start immediately after registration
 * Dry run (environment variable CUSTHUB_SVC_DRY=1): write service files under dir/dry/, leave the system untouched, and run "exe run dir" directly in the background instead
 * Specify the type with CUSTHUB_SVC_KIND=systemd|procd|launchd|task (for testing), otherwise detect automatically */
void p_run_prepare(const char *dir);        /* Before daemon startup: on Android, drop privileges to adb and add the boot script if missing; do nothing on other systems */
const char *p_conf_default(void);           /* Default lines added to conf on a new join (Android: relay off, upnp off) */
int  p_sys_proxy(char *out, size_t cap);    /* On join, detect the installer's HTTP proxy -> "host:port" (-1 if none): check HTTPS_PROXY / HTTP_PROXY environment variables (upper and lower case); on Windows also check the current user's system proxy */
int  p_service_ready(char *why, size_t wcap);   /* Before a join writes anything: can this system register a background service at all? 0 = yes (Windows: Task Scheduler must be running) */
int  p_service_install(const char *exe, const char *dir, char *why, size_t wcap);
int  p_service_remove(const char *dir, char *why, size_t wcap);
const char *p_service_kind(void);
/* Who can use this machine (design-v3 section 0, item 19): accounts in the custhub group can run sh / connect / ls / pass without root (via the daemon on this machine, without access to the node key)
 *   POSIX: group custhub; node directory 0710 root:custhub, conf and ctl.token 0640 root:custhub, everything else (keys, passes, logs) accessible only to root
 *   Windows: local group custhub; add group read access to conf and ctl.token, restrict everything else to SYSTEM / Administrators
 * Dry runs leave the system untouched on all platforms */
int  p_group_setup(char *why, size_t wcap);                 /* Create the group if missing; 0 on success (creation failure is nonfatal) */
void p_group_share(const char *path, int dir);              /* Grant group read access (file) / traversal access (directory); do nothing if the group does not exist */
int  p_group_user(const char *user, int add, char *why, size_t wcap);   /* Add an account to / remove it from the group; 0 on success */
int  p_group_list(char *out, size_t cap);                   /* Space-separated accounts in the group; 0 on success */
int  p_group_member(void);                                  /* Whether the current account belongs to the group (membership effective in the current session) */
void p_public_dir(const char *path);                        /* Install directory: anyone can enter and run programs (POSIX 0755; Windows grants Users read and execute permissions) */
void p_username(char *out, size_t cap);                     /* Current account name */
const char *p_invoker(void);                                /* Original account when running under sudo (Windows: current account); return NULL if unavailable */
int  p_elevate(int argc, char **argv);                      /* Rerun the same command as root (POSIX: sudo, prompts for a password); returning means failure */
/* Add the command to PATH (on=1) / remove it (on=0): POSIX creates a symlink in /usr/local/bin (OpenWrt: /usr/bin; user mode: ~/.local/bin + shell config),
 * Windows adds the exe directory to PATH. how records what was done or why nothing was done; 0 on success. Dry runs leave the system untouched */
int  p_path_link(const char *exe, int on, char *how, size_t cap);
void p_kill_strays(void);                   /* Terminate other lingering custhub processes from the install directory (old processes after a Windows upgrade); no-op on POSIX (handled by the service manager) */
int  p_rmtree(const char *path);            /* Delete the entire directory; schedule anything that cannot be deleted (running programs on Windows) for deletion after reboot */           /* "systemd" / "procd" / "launchd" / "task" (Windows scheduled task) / "" */

/* ---------- Command line ---------- */
/* Command-line arguments are always UTF-8: POSIX returns them unchanged; Windows retrieves them again from the wide-character command line (the ANSI code page would turn Chinese characters into question marks)
 * argv may be a trailing subset of the full command line (custhub passes argv + 1 to mesh); align from the end by argument count */
char **p_args_utf8(int argc, char **argv);

/* ---------- Lightweight client ---------- */
int  p_pump_stdio(int fd);                  /* stdin/stdout <-> fd until the peer closes the connection; 0 on normal completion */

/* l10n.c: interface languages, see tools/l10n.py */
#define FORMAT_ARG __attribute__((format_arg(1)))          /* the compiler checks the arguments against the English text */
const char *T(const char *en) FORMAT_ARG;
const char *Tx(const char *s);
void   T_LINES(FILE *o, const char *s);
#define N_(s) s
void   lang_init(void);
int    lang_count(void);
int    lang_choice(void);
const char *lang_name(int i);
int    lang_save(int i);
int    cmd_lang(int argc, char **argv, int json);
void   lang_set(const char *s);
const char *lang_get(void);
int  cp_next(const char *s, int *w);         /* bytes of the first character of s, *w = the terminal cells it takes */
int  disp_w(const char *s);
int  label_w(int n, ...);                    /* the widest of n texts, for columns that must fit every language */
#endif
