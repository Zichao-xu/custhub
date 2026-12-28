/* Optional stateless MCP transport. Only loopback TCP here. A trusted
 * reverse proxy terminates HTTPS and preserves Host, Origin and Authorization.
 * The caller initializes the platform and supplies the same dispatcher as stdio. */
#include "mesh.h"
#include <string.h>

typedef struct {
    const char *origin, *host;
    char token[67]; /* 64 hex characters and optional CRLF */
    size_t limit;
    int (*request)(const char *, size_t, buf_t *);
} endpoint_t;

typedef struct {
    int fd, close;
    int64_t deadline;
    buf_t in, out;
    size_t header, body, sent, reply;
    char status[256];
} client_t;

/* As on the control port, an idle peer has five seconds to speak. Allow
 * the file service's transfer interval for an authenticated body or reply. */
enum { IDLE_MS = 5000, TRANSFER_MS = 120000 };

static int dns_origin(const char *origin)
{
    if (strncmp(origin, "https://", 8)) return 0;
    const char *name = origin + 8, *p = name;
    for (;;) {
        const char *label = p;
        int letter = 0;
        for (; *p && *p != '.' && *p != ':'; p++) {
            if ((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z')) letter = 1;
            else if ((*p < '0' || *p > '9') && *p != '-') return 0;
        }
        if (p == label || p - label > 63 || *label == '-' || p[-1] == '-') return 0;
        if (*p != '.') {
            if (!letter || p - name > 253) return 0;  /* No IP literals. */
            break;
        }
        p++;
    }
    if (!*p) return 1;
    int port = 0;
    for (p++; *p; p++) {
        if (*p < '0' || *p > '9') return 0;
        port = port * 10 + (*p - '0');
        if (port > 65535) return 0;
    }
    return port > 0;
}

static int load_token(endpoint_t *ep, const char *file)
{
    if (!file || !*file) return -1;
    int64_t size = p_fsize(file);
    if (size < 64 || size > 66) return -1;
    FILE *f = p_fopen(file, "rb");
    if (!f) return -1;
    size_t n = fread(ep->token, 1, sizeof ep->token, f);
    int ok = feof(f) && !ferror(f) && n == (size_t)size;
    fclose(f);
    if (!ok) return -1;
    if (ep->token[n-1] == '\n') {
        n--;
        if (ep->token[n-1] == '\r') n--;
    }
    ep->token[64] = 0;
    return n == 64 && strspn(ep->token, "0123456789abcdefABCDEF") == 64 ? 0 : -1;
}

static void lower(char *s)
{
    for (; *s; s++) if (*s >= 'A' && *s <= 'Z') *s += 'a' - 'A';
}

static char *trim(char *s)
{
    s += strspn(s, " \t");
    size_t n = strlen(s);
    while (n && (s[n-1] == ' ' || s[n-1] == '\t')) s[--n] = 0;
    return s;
}

static int authorized(char *s, const char *token)
{
    if (!s) return 0;
    char *value = strchr(s, ' ');
    if (!value) return 0;
    *value++ = 0; lower(s);
    value += strspn(value, " ");
    if (strcmp(s, "bearer") || strlen(value) != 64) return 0;
    volatile unsigned different = 0;
    for (size_t i = 0; i < 64; i++) different |= (unsigned char)value[i] ^ (unsigned char)token[i];
    return different == 0;
}

static int json_type(char *value)
{
    if (!value) return 0;
    lower(value);
    char *param = strchr(value, ';');
    if (param) {
        *param++ = 0;
        param = trim(param);
        if (strcmp(param, "charset=utf-8") && strcmp(param, "charset=\"utf-8\"")) return 0;
    }
    return !strcmp(trim(value), "application/json");
}

/* Parse only a complete, bounded header. Reject ambiguous framing before
 * dispatch, including duplicate security-sensitive or framing fields. */
static const char *headers(client_t *c, const endpoint_t *ep)
{
    enum { HOST, ORIGIN, AUTH, VERSION, LENGTH, TYPE, CONNECTION, FIELDS };
    static const char *keys[FIELDS] = { "host", "origin", "authorization", "mcp-protocol-version",
                                        "content-length", "content-type", "connection" };
    char *field[FIELDS] = {0};
    char *line = (char *)c->in.p, *end = strstr(line, "\r\n");
    if (!end) return "400 Bad Request";
    *end = 0;
    char *path = strchr(line, ' ');
    if (!path || path == line) return "400 Bad Request";
    *path++ = 0;
    char *ver = strchr(path, ' ');
    if (!ver || strcmp(ver, " HTTP/1.1")) return "400 Bad Request";
    *ver = 0;
    if (strcmp(path, "/mcp")) return "404 Not Found";
    if (strcmp(line, "POST")) return "405 Method Not Allowed";
    for (line = end + 2; *line; line = end + 2) {
        end = strstr(line, "\r\n");
        if (!end) return "400 Bad Request";
        *end = 0;
        char *value = strchr(line, ':');
        if (!value || value == line) return "400 Bad Request";
        *value++ = 0;
        lower(line);
        if (strspn(line, "abcdefghijklmnopqrstuvwxyz0123456789!#$%&'*+-.^_\x60|~") != strlen(line))
            return "400 Bad Request";
        for (unsigned char *p = (unsigned char *)value; *p; p++)
            if ((*p < 32 && *p != '\t') || *p == 127) return "400 Bad Request";
        if (!strcmp(line, "transfer-encoding") || !strcmp(line, "trailer") || !strcmp(line, "upgrade"))
            return "400 Bad Request";
        if (!strcmp(line, "expect")) return "417 Expectation Failed";
        if (!strcmp(line, "content-encoding")) return "415 Unsupported Media Type";
        for (int i = 0; i < FIELDS; i++) if (!strcmp(line, keys[i])) {
            if (field[i]) return "400 Bad Request";
            field[i] = trim(value);
            break;
        }
    }
    if (!field[HOST]) return "400 Bad Request";
    if (strcmp(field[HOST], ep->host) || (field[ORIGIN] && strcmp(field[ORIGIN], ep->origin)))
        return "403 Forbidden";
    if (!authorized(field[AUTH], ep->token)) return "401 Unauthorized";
    if (field[VERSION] && strcmp(field[VERSION], mcp_protocol(field[VERSION]))) return "400 Bad Request";
    if (!json_type(field[TYPE])) return "415 Unsupported Media Type";
    if (!field[LENGTH]) return "411 Length Required";
    if (!*field[LENGTH]) return "400 Bad Request";
    for (const char *p = field[LENGTH]; *p; p++) {
        if (*p < '0' || *p > '9') return "400 Bad Request";
        unsigned d = (unsigned)(*p - '0');
        if (d > ep->limit || c->body > (ep->limit - d) / 10) return "413 Content Too Large";
        c->body = c->body * 10 + d;
    }
    if (field[CONNECTION]) {
        lower(field[CONNECTION]);
        c->close = strcmp(field[CONNECTION], "keep-alive") != 0;
    }
    return NULL;
}

static int reply(client_t *c, const char *status)
{
    if (*status != '2') c->close = 1;
    int n = snprintf(c->status, sizeof c->status,
        "HTTP/1.1 %s\r\nContent-Length: %zu\r\n%s%sCache-Control: no-store\r\nConnection: %s\r\n\r\n",
        status, c->out.len, c->out.len ? "Content-Type: application/json\r\n" : "",
        !strncmp(status, "401", 3) ? "WWW-Authenticate: Bearer\r\n" :
        !strncmp(status, "405", 3) ? "Allow: POST\r\n" : "", c->close ? "close" : "keep-alive");
    if (n <= 0 || (size_t)n >= sizeof c->status) return -1;
    c->reply = (size_t)n;
    c->deadline = now_ms() + TRANSFER_MS;
    buf_free(&c->in);
    return 0;
}

/* Read one chunk per turn. Only a verified header admits a request body.
 * Check just the newly received bytes and the previous delimiter prefix. */
static int read_request(client_t *c, const endpoint_t *ep)
{
    uint8_t data[CHUNK];
    long n = p_recv(c->fd, data, sizeof data);
    if (n <= 0) return n == P_AGAIN ? 0 : -1;
    size_t before = c->in.len;
    if (buf_add(&c->in, data, (size_t)n)) return -1;
    if (!c->header) {
        size_t i = before > 3 ? before - 3 : 0;
        while (i + 4 <= c->in.len && memcmp(c->in.p + i, "\r\n\r\n", 4)) i++;
        if (i + 4 > MAXTEXT) return reply(c, "431 Request Header Fields Too Large");
        if (i + 4 > c->in.len) return 0;
        c->header = i + 4;
        if (memchr(c->in.p, 0, c->header)) return reply(c, "400 Bad Request");
        c->in.p[i+2] = 0;
        const char *error = headers(c, ep);
        if (error) return reply(c, error);
        c->deadline = now_ms() + TRANSFER_MS;
    }
    size_t received = c->in.len - c->header;
    if (received > c->body) return reply(c, "400 Bad Request");  /* No pipelining. */
    if (received < c->body) return 0;
    if (buf_add(&c->in, "", 1)) return -1;
    int rc = ep->request((char *)c->in.p + c->header, c->body, &c->out);
    return reply(c, rc < 0 ? "400 Bad Request" : c->out.len ? "200 OK" : "202 Accepted");
}

static void reset(client_t *c, int fd)
{
    buf_free(&c->in);
    buf_free(&c->out);
    *c = (client_t){ .fd = fd, .deadline = now_ms() + IDLE_MS };
}

/* Keep the response separate from its header to avoid copying large JSON
 * results. A persistent connection must authenticate again on every POST. */
static int write_reply(client_t *c)
{
    const uint8_t *p = (uint8_t *)c->status;
    size_t n;
    if (c->sent < c->reply) {
        p += c->sent;
        n = c->reply - c->sent;
    } else {
        p = c->out.p + (c->sent - c->reply);
        n = c->out.len - (c->sent - c->reply);
    }
    long sent = p_send(c->fd, p, n < CHUNK ? n : CHUNK);
    if (sent <= 0) return sent == P_AGAIN ? 0 : -1;
    c->sent += (size_t)sent;
    if (c->sent == c->reply + c->out.len) {
        if (c->close) return -1;
        reset(c, c->fd);
    }
    return 0;
}

int mcp_http(int port, const char *origin, const char *token_file, size_t limit,
             int (*request)(const char *input, size_t n, buf_t *out))
{
    endpoint_t ep = { .limit = limit, .request = request };
    char local[48];
    if (!request || !limit || limit > SIZE_MAX / 2 - MAXTEXT - CHUNK ||
        port < 1 || port > 65535 || load_token(&ep, token_file)) return 2;
    if (origin && *origin) {
        if (!dns_origin(origin)) return 2;
        ep.origin = origin;
        ep.host = origin + 8;
    } else {
        snprintf(local, sizeof local, "http://127.0.0.1:%d", port);
        ep.origin = local;
        ep.host = local + 7;
    }
    int listener = p_listen("127.0.0.1", port);
    if (listener < 0) return 1;
    client_t clients[MAXQ] = {0};
    int count = 0;
    for (;;) {
        pfd_t fds[MAXQ + 1] = { {listener, P_IN, 0} };
        int64_t now = now_ms();
        int wait = -1;
        for (int i = 0; i < count; i++) {
            client_t *c = &clients[i];
            int events = c->reply ? P_OUT | (c->close ? 0 : P_IN) : P_IN;
            fds[i+1] = (pfd_t){ c->fd, (short)events, 0 };
            int left = c->deadline > now ? (int)(c->deadline - now) : 0;
            if (wait < 0 || left < wait) wait = left;
        }
        if (p_poll(fds, count + 1, wait) < 0 || (fds[0].rev & P_HUP)) break;
        now = now_ms();
        for (int i = count - 1; i >= 0; i--) {
            client_t *c = &clients[i];
            int rev = fds[i+1].rev;
            if (now < c->deadline) {
                if (!rev) continue;
                if (c->reply) {
                    if (rev & P_IN) c->close = 1;  /* Early next request. */
                    if (!(rev & P_HUP) && (!(rev & P_OUT) || !write_reply(c))) continue;
                } else if ((rev & P_IN) && !read_request(c, &ep)) continue;
            }
            p_close(c->fd);
            reset(c, -1);
            clients[i] = clients[--count];
            clients[count] = (client_t){0};
        }
        if (fds[0].rev & P_IN) {
            int fd = p_accept(listener, NULL, 0);
            if (fd < 0) continue;
            if (count == MAXQ) p_close(fd);
            else reset(&clients[count++], fd);
        }
    }
    for (int i = 0; i < count; i++) {
        p_close(clients[i].fd);
        reset(&clients[i], -1);
    }
    p_close(listener);
    return 1;
}
