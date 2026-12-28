/* Exercise the normal position parser and scheduler with a local clock.
 * No sockets, test switches in the daemon, or real-time backoff sleeps. */
#include "../src/mesh.h"
#include <assert.h>
static int64_t ms;
#define now_ms() ms
#include "../src/disc.c"

static ident_t ids[14];
static recovery_t p;

static void init(int n, int me)
{
    memset(&p, 0, sizeof p);
    memset(&G, 0, sizeof G);
    strcpy(G.dir, ".");
    G.quiet = 1; G.id = ids[me]; G.trust.n = n;
    for (int i = 0; i < n; i++) {
        memcpy(G.trust.m[i].ed, ids[i].ed, 32);
        snprintf(G.trust.m[i].name, sizeof G.trust.m[i].name, "n%d", i);
    }
}

static void link_up(int i)
{
    G.c[i].state = C_UP;
    memcpy(G.c[i].peer, ids[i].ed, 32);
}

static void position(int i, int seq, int relay)
{
    char key[48], line[800], b[100]; uint8_t sig[64];
    b64_encode(ids[i].ed, 32, key);
    int n = snprintf(line, sizeof line, "rec %s %d %s %s - 1|dev|f=info", key, seq,
                     relay ? "relay 192.0.2.1:8000" : "node -", i == 3 ? "n2" : "-");
    crypto_ed25519_sign(sig, ids[i].edsk, (const uint8_t *)line, (size_t)n);
    b64_encode(sig, sizeof sig, b);
    snprintf(line + n, sizeof line - n, " %s", b);
    disc_rec_in(1, line, strlen(line));
    assert(rec_by_ed(ids[i].ed));
}

static void pair(int seq, int relay)
{
    position(2, seq, relay);
    position(3, seq, 0); /* Only this end has room to report the edge. */
}

static void timing(void)
{
    init(4, 0); link_up(1);
    ms = 1000; pair(1, 1);
    assert(!partition_probe(&p, ms + 60000, 60000)); /* Just one replay */
    ms += 61000; pair(2, 1);
    assert(!partition_probe(&p, ms + POSITION_MS, 5000)); /* Normal indirect traffic */
    assert(partition_probe(&p, ms + 60000, 60000) == &G.trust.m[2]);
    probe_sent(&p, ms + 60000, 0);
    ms += 70000; position(2, 3, 1); position(3, 2, 0); /* Only n2 advances. */
    assert(partition_probe(&p, ms + 60000, 60000) == &G.trust.m[2]);
    ms += 65000; pair(4, 0);
    assert(!hint_addr(ids[2].ed));
    assert(partition_probe(&p, ms + 60000, 60000) == &G.trust.m[2]);
}

static void schedule(void)
{
    init(14, 13); ms = 1000; pair(1, 1); pair(2, 1);
    for (int i = 0; i < 13; i++) if (i != 2 && i != 3) link_up(i);
    ms += 60000;
    assert(!partition_probe(&p, ms, 60000));
    ms += DHT_FIND_MS;
    assert(partition_probe(&p, ms, 60000) == &G.trust.m[2]);
    probe_sent(&p, ms, ms + 1000);
    assert(!p.tried && p.gap == DHT_FIND_MS);
    for (int i = 0; i < 12; i++) {
        ms = p.due;
        assert(partition_probe(&p, ms, 60000) == &G.trust.m[2]);
        probe_sent(&p, ms, 0);
    }
    assert(p.due - ms == DHT_REFRESH_MS);
    link_up(2);
    assert(!partition_probe(&p, p.due, 60000));
}

static void restart(void)
{
    init(4, 0); link_up(1); ms = 1000;
    hint_note(ids[2].ed, "192.0.2.1:8000");
    pair(1, 1); /* Local neighbor sent its old cache on reconnect. */
    assert(partition_probe(&p, ms + 60000, 60000) == &G.trust.m[2]);
    probe_sent(&p, ms + 60000, 0);
    ms += 70000; position(2, 2, 1); position(3, 1, 0);
    assert(partition_probe(&p, ms + 60000, 60000) == &G.trust.m[2]);
    init(4, 0); link_up(1); hint_note(ids[2].ed, "192.0.2.1:8000");
    pair(1, 1);
    ms += 70000; position(3, 2, 0); /* This time only the non-entry advances. */
    assert(partition_probe(&p, ms + 60000, 60000) == &G.trust.m[2]);
    init(3, 0); link_up(1); hint_note(ids[2].ed, "192.0.2.1:8000");
    assert(!partition_probe(&p, 60000, 60000));
}

static void families(int six_first)
{
    init(4, 0); ms = 100000;
    char k[48], v4[160], v6[160], both[180];
    b64_encode(ids[2].ed, 32, k);
    snprintf(v4, sizeof v4, "%s 192.0.2.3:8300", k);
    snprintf(v6, sizeof v6, "%s - [2001:db8::2]:8000", k);
    snprintf(both, sizeof both, "%s 192.0.2.4:8400 [2001:db8::4]:8400", k);
    assert(hint_import(six_first ? v6 : v4, 100) == 1);
    ms += 125;
    assert(hint_import(both, 0) == 1);
    targets_sync();
    assert(G.nt == 1 && !strcmp(G.t[0].addr, six_first ? "192.0.2.4:8400" : "192.0.2.3:8300"));
    assert(!strcmp(G.t[0].addr6, six_first ? "[2001:db8::2]:8000" : "[2001:db8::4]:8400"));
    ms += DHT_FIND_MS;
    assert(hint_import(both, 0) == 1);
}

int main(void)
{
    for (int i = 0; i < 14; i++) { ids[i].seed[0] = (uint8_t)(i + 1); assert(!ident_from_seed(&ids[i])); }
    timing(); schedule(); restart(); families(0); families(1);
    return 0;
}
