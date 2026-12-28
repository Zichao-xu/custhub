/* One temporary visitor, one authenticated stream. The JS host provides browser
 * randomness, an ordered WebSocket and file chunks. Keys never leave the page. */
#include "mesh.h"
#include "vendor/monocypher.h"
#include <string.h>

#define API(name) __attribute__((export_name(#name)))
__attribute__((import_module("browser"), import_name("random"))) void browser_random(uint8_t *, size_t);
void rnd(uint8_t *p, size_t n) { browser_random(p, n); }
__attribute__((import_module("browser"), import_name("send"))) void wire(const uint8_t *, size_t);

static ident_t id;
static uint8_t master[32], entry[32], io[MAXMSG + 1], pkt[MAXMSG], plain[MAXMSG], box[MAXMSG];
static char key[48], ticket[PASSMAX + 1], request[48], sha[65];
static char peer[48], argument[FILE_NAME_CAP], expected[65];
static pass_t grant;
static hs_t hs;
static cs_t tx, rx, up, down;
static crypto_blake2b_ctx hash;
static unsigned credit, consumed, block;
static long long size, pos;
static char line[640];
/* Scoped diagnostics and event summaries fit one message. File contents
 * are always streamed via io, independently of this text limit. */
static char response[MAXMSG + 1];
static size_t used;
enum { GUEST, STREAM, IDLE, REQUEST, DATA, RECEIPT, DOWNLOAD, TEXT, FINISHED };
static int phase, op, console;
static int64_t checked_at;

/* The browser copies into this fixed buffer, never directly into protocol state. */
API(buffer) uint8_t *buffer(void) { return io; }
API(capacity) int capacity(void) { return MAXMSG; }
API(target) const char *target(void) { return grant.target; }
API(folder) const char *folder(void) { return grant.dir; }
API(task) const char *task(void) { return grant.grant; }
API(peerKey) const char *peer_key(void) { return peer; }
API(service) const char *service(void) { return grant.svc; }
API(action) const char *action(void) { return grant_mode(&grant); }
API(supports) int supports(int operation) { return grant_supports(operation, grant.svc, action()); }
API(expires) double expires(void) { return (double)grant.until; }
API(digest) const char *digest(void) { return sha; }
API(offset) double offset(void) { return (double)pos; }
API(total) double total(void) { return (double)size; }
API(blockSize) unsigned block_size(void) { return block; }
API(result) const char *result(void) { return response; }
API(chunk) int chunk(void) { return phase == DATA ? (int)(credit < CHUNK ? credit : CHUNK) : 0; }

API(start) const char *start(unsigned n)
{
    if (n != 90 || b64_decode((char *)io, 44, master, 32) != 32 ||
        b64_decode((char *)io + 45, 44, entry, 32) != 32) return NULL;
    rnd(id.seed, sizeof id.seed);
    if (ident_from_seed(&id)) return NULL;
    b64_encode(id.ed, 32, key);
    return key;
}

/* Failed imports never replace the current signed scope. The original drop
 * page keeps its single-purpose API and cannot prepare other operations. */
static int select_pass(unsigned n, double now, int panel)
{
    pass_t next;
    if (!n || n > PASSMAX || memchr(io, 0, n) ||
        pass_parse((char *)io, n, master, &next, NULL, 0)) return -1;
    if (panel) {
        /* Forward only this pass. Never relay unrelated text pasted before
         * or after its signature, even if the signed portion verifies. */
        io[n] = 0;
        const char *end = strstr((char *)io, "\n--end--\n");
        const char *sig = end ? end + 9 : NULL;
        static const char begin[] = "-----BEGIN SSH SIGNATURE-----\n", finish[] = "-----END SSH SIGNATURE-----";
        const char *last = sig ? strstr(sig, finish) : NULL;
        if (!last || strncmp(sig, begin, sizeof begin - 1)) return -1;
        const char *tail = last + sizeof finish - 1;
        if (tail[strspn(tail, "\r\n")]) return -1;
    }
    if (memcmp(id.ed, next.key, 32)) return -2;
    if (next.until == PASSNEVER || next.nto != 1 || next.to_all || !*next.target || !*next.grant) return -3;
    int drop = !strcmp(next.svc, "drop") && next.rights == (GR_WRITE | GR_ONCE) && *next.dir;
    if (!drop && (!panel || (strcmp(next.svc, "file") && strcmp(next.svc, "photos") &&
        strcmp(next.svc, "compute") && strcmp(next.svc, "status") && strcmp(next.svc, "info")))) return -3;
    if (!(now >= next.from && now < next.until)) return -4;
    char req[sizeof request];
    snprintf(req, sizeof req, "%s:%s", grant_ops[panel ? GA_CAPS : GA_PUT].prefix, next.grant);
    if (pass_grant(&next, id.ed, next.to[0], req, (int64_t)now, NULL, 0) < 0) return -3;
    grant = next;
    checked_at = (int64_t)now;
    console = panel;
    phase = FINISHED;
    op = panel ? GA_NONE : GA_PUT;
    strcpy(request, req);
    strcpy(argument, grant.grant);
    b64_encode(grant.to[0], 32, peer);
    memcpy(ticket, io, n); ticket[n] = 0;
    return 0;
}

API(authorize) int authorize(unsigned n, double now) { return select_pass(n, now, 0); }
API(consolePass) int console_pass(unsigned n, double now) { return select_pass(n, now, 1); }

static int filename(unsigned n)
{
    if (!n || n >= sizeof argument || memchr(io, 0, n)) return 0;
    io[n] = 0;
    return !strpbrk((char *)io, "/\\\r\n") && strcmp((char *)io, ".") && strcmp((char *)io, "..");
}

/* The UI can choose an operation but no raw service or destination. */
API(prepare) int prepare(int operation, unsigned n)
{
    if (!console) return -12;
    op = GA_NONE;
    phase = FINISHED;
    if (n >= sizeof argument || memchr(io, 0, n)) return -5;
    io[n] = 0;
    if (!supports(operation)) return -12;
    if (operation == GA_LIST) {
        if (n && !grant_cursor((char *)io)) return -5;
    } else if (operation == GA_GET || operation == GA_HASH) {
        if (!filename(n) || io[1] == ':') return -5;
    } else if (operation == GA_PUT || operation == GA_RECEIPT) {
        if (!grant_id_ok((char *)io) ||
            ((grant.rights & GR_ONCE) && strcmp((char *)io, grant.grant))) return -12;
    } else if (n) return -12;
    snprintf(request, sizeof request, "%s:%s", grant_ops[operation].prefix, grant.grant);
    if (pass_grant(&grant, id.ed, grant.to[0], request, checked_at, NULL, 0) < 0) return -12;
    memcpy(argument, io, n + 1);
    op = operation;
    return 0;
}

static void frame(int type, const uint8_t *p, size_t n)
{
    uint8_t h[] = {type, 0, 0, 0, type == F_PONG ? 0 : 1};
    memcpy(pkt, h, sizeof h);
    memcpy(pkt + sizeof h, p, n);
    long m = cs_seal(&tx, pkt, sizeof h + n, box);
    wire(box, (size_t)m);
}

static void send_data(size_t n)
{
    long m = cs_seal(&up, io, n, plain);
    frame(F_DATA, plain, (size_t)m);
    credit -= n;
}

static void handshake(const uint8_t peer[32], int outer)
{
    uint8_t x[32];
    ed_to_x(peer, x);
    hs_init(&hs, 1, id.xsec, id.x, x);
    int n = outer ? snprintf((char *)io, sizeof io, "custhub-mesh/" MESH_VER " %s scoped\n%s", key, ticket)
                  : snprintf((char *)io, sizeof io, "%s\n%s", request, ticket);
    long m = hs_write1(&hs, io, (size_t)n, plain);
    if (outer) wire(plain, (size_t)m);
    else frame(F_DATA, plain, (size_t)m);
}

API(connect) void guest_connect(void)
{
    if (!op) return;
    pos = size = 0; used = consumed = block = 0; credit = WIN;
    response[0] = 0;
    phase = GUEST; handshake(entry, 1);
}

API(hashBegin) void hash_begin(void) { crypto_blake2b_init(&hash, 32); }
API(hashPart) void hash_part(unsigned n)
{
    if (n <= MAXMSG) crypto_blake2b_update(&hash, io, n);
}
API(hashEnd) void hash_end(void)
{
    uint8_t h[32]; crypto_blake2b_final(&hash, h);
    for (int i = 0; i < 32; i++) snprintf(sha + 2*i, 3, "%02x", h[i]);
}

API(put) int put(unsigned n, double total)
{
    if (phase != IDLE || op != GA_PUT || !filename(n)) return -5;
    if (!(total >= 0 && total < 0x1p53 && total == (long long)total) || !*sha) return -6;
    char file[sizeof argument]; memcpy(file, io, n + 1);
    size = (long long)total; phase = REQUEST;
    int len = snprintf((char *)io, sizeof io, "PUT %lld %s %s\n.\n%s\n", size, sha, argument, file);
    send_data((size_t)len);
    return 0;
}

API(push) int push(unsigned n)
{
    if (!n || n > (unsigned)chunk() || pos + n > size) return -6;
    send_data(n); pos += n;
    if (pos == size) phase = RECEIPT;
    return 0;
}

/* No server text is displayed directly. A terminal error is never a receipt. */
static int failure(const char *s)
{
    if (strstr(s, "revoked")) return -7;
    if (strstr(s, "expired") || strstr(s, "valid yet")) return -4;
    if (strstr(s, "cannot reach") || strstr(s, "route") || strstr(s, "offline") || strstr(s, "link lost")) return -8;
    if (strstr(s, "unknown service") || strstr(s, "not support") || strstr(s, "unknown line in pass")) return -9;
    if (strstr(s, "different") || strstr(s, "already")) return -10;
    if (strstr(s, "exists")) return -11;
    if (strstr(s, "pass") || strstr(s, "denied") || strstr(s, "permission")) return -12;
    if (strstr(s, "unknown")) return -13;
    if (strstr(s, "disk")) return -14;
    if (strstr(s, "no such file") || strstr(s, "cannot read") || strstr(s, "is a directory")) return -19;
    return -6;
}

/* The target sends the text services after the handshake. Only PUT waits
 * for the caller to provide metadata. */
static int opened(void)
{
    if (op == GA_PUT) { phase = IDLE; return 1; }
    int n = grant_line(op, argument, (char *)io, sizeof io);
    if (n < 0) return -5;
    phase = !n || op == GA_LIST ? TEXT : REQUEST;
    if (n) send_data((size_t)n);
    return 0;
}

static int finish_text(void)
{
    if (used && response[used - 1] == '\n') used--;
    response[used] = 0;
    if (op == GA_LIST && !strcmp(response, "ERR bad request")) return -9;
    if (!strncmp(response, "ERR ", 4)) return failure(response + 4);
    if (used < 2 || response[0] != '{' || response[used - 1] != '}') return -6;
    phase = FINISHED;
    return 6;
}

static int download(unsigned n)
{
    if (pos + n > size) return -15;
    hash_part(n);
    block = n;
    pos += n;
    if (pos < size) return 4;
    hash_end();
    if (strcmp(sha, expected)) { block = 0; return -15; }
    phase = FINISHED;
    return 5;
}

/* Parse only canonical nonnegative sizes that a browser can represent
 * exactly. Compare the complete header, including the task or requested name. */
static int metadata(void)
{
    if (op == GA_RECEIPT && !strncmp(line, "PENDING ", 8) && !strcmp(line + 8, argument)) {
        strcpy(response, line);
        phase = FINISHED;
        return 6;
    }
    const char *fields = strchr(line, ' ');
    if (op == GA_RECEIPT && fields) fields = strchr(fields + 1, ' ');
    if (!fields || sscanf(fields, "%lld %64s", &size, expected) != 2 ||
        size < 0 || size >= (1LL << 53) || strspn(expected, "0123456789abcdef") != 64) return -6;
    char canonical[sizeof line];
    if (op == GA_GET) snprintf(canonical, sizeof canonical, "OK %lld %s %s", size, expected, argument);
    else if (op == GA_HASH) snprintf(canonical, sizeof canonical, "HASH %lld %s", size, expected);
    else snprintf(canonical, sizeof canonical, "DONE %s %lld %s", argument, size, expected);
    if (strcmp(line, canonical)) return -15;
    if (op != GA_GET) {
        strcpy(response, line);
        phase = FINISHED;
        return 6;
    }
    hash_begin();
    phase = DOWNLOAD;
    memcpy(io, "FROM 0\n", 7);
    send_data(7);
    return size ? 0 : download(0);
}

static int reply(void)
{
    if (!strncmp(line, "ERR ", 4)) return failure(line + 4);
    if (phase == REQUEST) {
        if (op != GA_PUT) return metadata();
        char junk;
        if (sscanf(line, "OK %lld%c", &pos, &junk) != 1 || pos < 0 || pos > size) return -6;
        phase = pos == size ? RECEIPT : DATA;
        return 2;
    }
    if (phase == RECEIPT) {
        char done[160];
        snprintf(done, sizeof done, "DONE %s %lld %s", argument, size, sha);
        if (strcmp(line, done)) return -15;
        phase = FINISHED;
        return 3;
    }
    return -6;
}

static int consume(unsigned n)
{
    if (phase == DOWNLOAD) return download(n);
    if (phase == TEXT) {
        if (n >= sizeof response - used) return -20;
        if (memchr(io, 0, n)) return -6;
        memcpy(response + used, io, n);
        used += n;
        if (op == GA_LIST) {
            const uint8_t *nl = memchr(io, '\n', n);
            if (nl) return nl == io + n - 1 ? finish_text() : -6;
        }
        return 0;
    }
    int event = 0;
    for (unsigned i = 0; i < n; i++) {
        if (!io[i] || used >= sizeof line - 1) return -6;
        if (io[i] != '\n') { line[used++] = (char)io[i]; continue; }
        line[used] = 0; used = 0;
        event = reply();
        if (event < 0) return event;
        /* Only the PUT offset and DONE receipt may share a packet. */
        if (i + 1 < n && event != 2) return -6;
    }
    return event;
}

API(receive) int receive(unsigned n)
{
    block = 0;
    if (phase == FINISHED) return 0;
    if (!n || n > MAXMSG) return -6;
    if (phase == GUEST) {
        long m = hs_read2(&hs,io,n,plain,MAXMSG,&tx,&rx);
        if (m < 0) return -16;
        if (m < 6 || memcmp(plain + m - 6," guest",6)) return -9;
        uint8_t open[65];
        memcpy(open,grant.to[0],32); memcpy(open+32,id.ed,32); open[64] = 3;
        frame(F_OPEN,open,sizeof open);
        phase = STREAM; handshake(grant.to[0], 0); return 0;
    }
    long m = cs_open(&rx, io, n, plain);
    if (m < 5) return -6;
    uint8_t *p = plain + 5;
    m -= 5;
    if (*plain == F_PING) { frame(F_PONG,p,m < 16 ? m : 0); return 0; }
    if (*plain == F_TRUST || *plain == F_REC) return -9;
    if (memcmp(plain + 1,"\0\0\0\1",4)) return 0;
    if (*plain == F_CLOSE) {
        p[m] = 0;
        int rc = failure((char *)p);
        if (phase == RECEIPT && (rc == -8 || rc == -6)) return -13;
        return rc;
    }
    if (*plain == F_FIN) return phase == TEXT && op != GA_LIST ? finish_text() : -13;
    if (*plain == F_CREDIT && m == 4) {
        uint32_t returned = (uint32_t)p[0]<<24 | (uint32_t)p[1]<<16 | (uint32_t)p[2]<<8 | p[3];
        if (returned > WINMAX - credit) return -6;
        credit += returned; return 0;
    }
    if (*plain != F_DATA) return 0;
    if (phase == STREAM) {
        if (hs_read2(&hs,p,(size_t)m,io,MAXMSG,&up,&down) < 0) return -16;
        return opened();
    }
    m = cs_open(&down, p, (size_t)m, io);
    if (m < 0) return -6;
    int event = consume((unsigned)m);
    /* Return the plaintext bytes consumed in batches as in hop_io(). The
     * credit frame uses separate buffers so the download block stays in io. */
    consumed += (unsigned)m;
    if (event >= 0 && consumed >= 32 * 1024) {
        uint8_t c[] = {consumed >> 24, consumed >> 16, consumed >> 8, consumed};
        frame(F_CREDIT, c, sizeof c);
        consumed = 0;
    }
    return event;
}
