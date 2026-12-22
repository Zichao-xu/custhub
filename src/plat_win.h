/* Windows platform internals: interface between plat_win.c (shared code) and version-specific modules
 *   Win10 1809 and later: plat_win10.c (no workarounds needed)
 *   Win7 / 8 / 8.1: plat_win7.c (interactive shell without ConPTY: pipes + line editing and echo; consoles without ANSI support: output and keystroke translation)
 * Link one of the two at build time (build.sh), keeping #if out of the main code */
#ifndef PLAT_WIN_H
#define PLAT_WIN_H
#include <stddef.h>

typedef struct {
    const char *name;
    /* Interactive shell without ConPTY: peer keystrokes in[0..n) -> to_child[*nc] for the child process, echo[*ne] echoed back to the peer
     *   to_child needs at least 2n+4096 bytes, echo at least 4n+4096; st is a zero-initialized session state of line_state_size bytes; NULL = unsupported (requires ConPTY) */
    void (*line_edit)(void *st, const char *in, int n, char *to_child, int *nc, char *echo, int *ne);
    size_t line_state_size;
    /* For consoles without ANSI support (Win7): translate program output (UTF-8 with ANSI control codes) into console calls that write to con (console output handle); st is a zero-initialized buffer of con_state_size bytes
     *   NULL = the console supports ANSI natively (Win10) */
    void (*con_write)(void *st, void *con, const char *s, size_t n);
    size_t con_state_size;
    /* As above: read a batch of keystrokes in raw mode (console input handle in), translate them into terminal bytes (UTF-8, ESC [ x for arrow keys, etc.); return the byte count, 0 = no keystrokes in this batch, -1 = error */
    int (*key_read)(void *in, char *b, int cap);
} winmod_t;

extern const winmod_t WINMOD;
#endif
