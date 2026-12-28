/* MCP is a peer of the CLI. Select only explicitly allowed local grants.
 * The regular daemon and destination still authorize every actual request. */
#include "mesh.h"
#include "mcp_json.h"
#include <stdlib.h>
#include <string.h>

typedef struct {
    char device[32], service[16], action[8], path[PASSLINE], grant[33];
    int64_t until;
} scope_t;
static scope_t scopes[PASSSLOTS];
static int count;
static const char *dir;
static size_t max_bytes = MAXMSG;

enum { DEVICE = 1, GRANT = 2, FILENAME = 4, TASK = 8, CONTENT = 16, CURSOR = 32 };
static const struct {
    const char *name, *description;
    unsigned args;
} tools[GA_COUNT] = {
    [GA_NONE] = {"list_devices", "List only configured grants and their scopes. Local metadata, not a live check.", 0},
    [GA_CAPS] = {"check_access", "Verify one device grant. Optional before a specific action.", DEVICE | GRANT},
    [GA_LIST] = {"list_files", "List regular files in a shared folder. Continue with data.next until null.", DEVICE | GRANT | CURSOR},
    [GA_STATUS] = {"device_status", "Get battery and free storage from the approved device.", DEVICE | GRANT},
    [GA_NET] = {"network_status", "Get a network summary without peer details.", DEVICE | GRANT},
    [GA_LOGS] = {"recent_events", "Get event categories and times without raw logs.", DEVICE | GRANT},
    [GA_HASH] = {"file_checksum", "Compute a BLAKE2b-256 checksum on the target without downloading.", DEVICE | GRANT | FILENAME},
    [GA_PUT] = {"send_file", "Upload to an approved folder. May replace a file unless using drop. Reuse the task on retries. Photos need an explicit grant.", DEVICE | GRANT | FILENAME | TASK | CONTENT},
    [GA_GET] = {"get_file", "Get one verified file as base64. For photos specify the photo grant and selected.jpg.", DEVICE | GRANT | FILENAME},
    [GA_RECEIPT] = {"get_receipt", "Check an upload by task ID. Pending or unknown does not confirm delivery.", DEVICE | GRANT | TASK}
};
static const char *const fields[] = {"device", "grant", "filename", "task", "content_base64", "cursor"};
static const char *const schemas[] = {
    "{\"type\":\"string\",\"description\":\"Device name from list_devices\"}",
    "{\"type\":\"string\",\"pattern\":\"^[0-9a-f]{32}$\",\"description\":\"Required for ambiguous access or photos\"}",
    "{\"type\":\"string\",\"description\":\"One file name without a directory\"}",
    "{\"type\":\"string\",\"pattern\":\"^[0-9a-f]{32}$\",\"description\":\"Fresh upload ID. Optional only for a single-use drop\"}",
    "{\"type\":\"string\",\"description\":\"Standard padded base64\"}",
    "{\"type\":\"integer\",\"minimum\":0}"
};

static void add(buf_t *out, const char *s) { buf_add(out, s, strlen(s)); }
static const char *str(const mj_token *v, const char *name)
{
    const mj_token *s = mj_get(v, name);
    return s && s->type == '"' ? s->text : NULL;
}

static int copy_field(char *dest, size_t cap, const char *s)
{
    if (!s || strlen(s) >= cap) return -1;
    strcpy(dest, s);
    return 0;
}

/* PASSLS is one local metadata query, with no keys or signing authority. */
static int load_scopes(int initial)
{
    char *reply = malloc(MAXMSG + 1);
    if (!reply) return -1;
    long n = ctl_req(dir, "PASSLS json", reply, MAXMSG + 1);
    mj_doc d = {0};
    int ok = n > 0 && !mj_read(&d, reply, (size_t)n) && d.v[0].type == '[';
    free(reply);
    if (!ok) { mj_free(&d); return -1; }
    for (int i = 0; i < count; i++) {
        scope_t *s = scopes+i;
        /* Refresh only the IDs explicitly selected at launch. The daemon
         * reopens the pass on each real operation, even without discovery. */
        s->until = 0;
        const mj_token *row = NULL;
        for (size_t j = 1; j < d.count; j += d.v[j].end) {
            const char *g = str(d.v+j, "grant");
            if (!g || strcmp(s->grant, g)) continue;
            if (row) { row = NULL; break; }
            row = d.v+j;
        }
        const mj_token *to = mj_get(row, "targets"), *active = mj_get(row, "valid_local"), *expiry = mj_get(row, "until");
        if (to && to->type == '[' && to->end == 2 && to[1].type == '"' &&
            active && active->type == 't' && expiry && expiry->type == '#' &&
            !copy_field(s->device, sizeof s->device, to[1].text) && member_name_ok(s->device) &&
            !copy_field(s->service, sizeof s->service, str(row, "service")) && strcmp(s->service, "revoke") &&
            !copy_field(s->action, sizeof s->action, str(row, "action")) &&
            !copy_field(s->path, sizeof s->path, str(row, "path"))) {
            int64_t until = strtoll(expiry->text, NULL, 10);
            if (until > wall_ms()/1000 && until != PASSNEVER) s->until = until;
        }
        if (initial && !s->until) ok = 0;
    }
    mj_free(&d);
    return ok ? 0 : -1;
}

static unsigned required(int op) { return tools[op].args & ~(GRANT | CURSOR | (op == GA_PUT ? TASK : 0)); }

static void tool_list(buf_t *b)
{
    add(b, "{\"tools\":[");
    int shown = 0;
    for (int op = 0; op < GA_COUNT; op++) {
        int enabled = op == GA_NONE;
        for (int i = 0; i < count; i++)
            if (scopes[i].until > wall_ms()/1000 && grant_supports(op, scopes[i].service, scopes[i].action)) enabled = 1;
        if (!enabled) continue;
        if (shown++) add(b, ",");
        add(b, "{\"name\":"); json_str(b, tools[op].name);
        add(b, ",\"description\":"); json_str(b, tools[op].description);
        add(b, ",\"inputSchema\":{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{");
        for (int prop = 1; prop >= 0; prop--) {
            unsigned args = prop ? tools[op].args : required(op);
            int printed = 0;
            for (size_t k = 0; k < sizeof fields / sizeof *fields; k++) if (args & (1u << k)) {
                if (printed++) add(b, ",");
                json_str(b, fields[k]);
                if (prop) { add(b, ":"); add(b, schemas[k]); }
            }
            if (prop) add(b, "},\"required\":[");
        }
        add(b, "]},\"annotations\":{\"readOnlyHint\":");
        add(b, op == GA_PUT ? "false,\"destructiveHint\":true" : "true");
        add(b, "}}");
    }
    add(b, "]}");
}

static void list_devices(buf_t *b)
{
    char tmp[160];
    snprintf(tmp, sizeof tmp, "{\"op\":\"list_devices\",\"ok\":true,\"code\":\"ok\",\"retryable\":false,\"max_bytes\":%lu,\"grants\":[", (unsigned long)max_bytes);
    add(b, tmp);
    int shown = 0;
    for (int i = 0; i < count; i++) {
        scope_t *s = scopes+i;
        if (s->until <= wall_ms()/1000) continue;
        if (shown++) add(b, ",");
        add(b, "{\"device\":"); json_str(b, s->device);
        add(b, ",\"service\":"); json_str(b, s->service);
        add(b, ",\"action\":"); json_str(b, s->action);
        add(b, ",\"grant\":"); json_str(b, s->grant);
        add(b, ",\"path\":"); json_str(b, s->path);
        snprintf(tmp, sizeof tmp, ",\"until\":%lld}", (long long)s->until);
        add(b, tmp);
    }
    add(b, "]}");
}

static int error_result(buf_t *b, const char *code)
{
    b->len = 0;
    add(b, "{\"ok\":false,\"retryable\":false,\"code\":"); json_str(b, code); add(b, "}");
    return 1;
}

static int transfer(const scope_t *s, const char *name, const char *task, const char *content, buf_t *b)
{
    int photo = !strcmp(s->service, "photos");
    if (photo && !content && strcmp(name, "selected.jpg")) return error_result(b, "invalid_arguments");
    uint8_t *data = NULL;
    long bytes = 0;
    if (content) {
        if (!strcmp(s->action, "once")) {
            if (task && strcmp(task, s->grant)) return error_result(b, "conflict");
            task = s->grant;
        }
        if (!grant_id_ok(task)) return error_result(b, "invalid_arguments");
        size_t n = strlen(content);
        if (n > 4*((max_bytes+2)/3)) return error_result(b, "too_large");
        if (n % 4) return error_result(b, "invalid_arguments");
        data = malloc(n/4*3 + 1);
        char *check = malloc(n+1);
        if (!data || !check) { free(data); free(check); return error_result(b, "failed"); }
        bytes = b64_decode(content, n, data, n/4*3);
        if (bytes >= 0) b64_encode(data, (size_t)bytes, check);
        int bad = bytes < 0 || strcmp(content, check);
        free(check);
        if (bad || (size_t)bytes > max_bytes) {
            free(data); return error_result(b, bad ? "invalid_arguments" : "too_large");
        }
    }
    int rc = file_agent(dir, s->device, s->grant, task, photo && content ? "." : name, data,
                        (size_t)bytes, max_bytes, b);
    free(data);
    return rc;
}

static int invoke(int op, const mj_token *args, buf_t *out)
{
    unsigned seen = 0;
    if (args && args->type != '{') return error_result(out, "invalid_arguments");
    for (size_t k = 1; args && k < args->end; k += 1 + args[k+1].end) {
        size_t j = 0;
        while (j < sizeof fields / sizeof *fields && strcmp(fields[j], args[k].text)) j++;
        unsigned bit = 1u << j;
        if (!(tools[op].args & bit) || (seen & bit) || args[k+1].type != (bit == CURSOR ? '#' : '"'))
            return error_result(out, "invalid_arguments");
        seen |= bit;
    }
    if ((seen & required(op)) != required(op)) return error_result(out, "invalid_arguments");
    if (op == GA_NONE) { list_devices(out); return 0; }
    const char *device = str(args, "device"), *id = str(args, "grant"), *name = str(args, "filename");
    const char *task = str(args, "task");
    if (!device || (id && !grant_id_ok(id)) || (task && !grant_id_ok(task)) ||
        (name && !file_leaf_ok(name))) return error_result(out, "invalid_arguments");
    const scope_t *match = NULL;
    int expired = 0;
    for (int i = 0; i < count; i++) {
        const scope_t *s = scopes+i;
        if (!s->until || strcmp(device, s->device) || (id && strcmp(id, s->grant)) || !grant_supports(op, s->service, s->action)) continue;
        if (s->until <= wall_ms()/1000) { expired = 1; continue; }
        if (match) return error_result(out, "ambiguous");
        match = s;
    }
    if (!match) return error_result(out, expired ? "expired" : "denied");
    if (!id && !strcmp(match->service, "photos")) return error_result(out, "grant_required");
    if (op == GA_GET || op == GA_PUT) return transfer(match, name, task, str(args, "content_base64"), out);
    const mj_token *cursor = mj_get(args, "cursor");
    if (cursor && !grant_cursor(cursor->text)) return error_result(out, "invalid_arguments");
    return grant_query(dir, device, op, match->grant, cursor ? cursor->text : task ? task : name, 1, out);
}

static void tool_call(buf_t *out, int op, const mj_token *args)
{
    buf_t b = {0};
    int rc = invoke(op, args, &b);
    while (b.len && (b.p[b.len-1] == '\r' || b.p[b.len-1] == '\n')) b.len--;
    /* Validate the returned JSON before embedding it in a new envelope. */
    mj_doc result = {0};
    if (!b.len || mj_read(&result, (char *)b.p, b.len) || result.v->type != '{' ||
        !mj_get(result.v, "ok") || mj_get(result.v, "ok")->type != (rc ? 'f' : 't'))
        rc = error_result(&b, op == GA_PUT ? "unknown" : "failed");
    mj_free(&result);
    add(out, "{\"isError\":"); add(out, rc ? "true" : "false");
    add(out, ",\"content\":[{\"type\":\"text\",\"text\":");
    if (buf_add(&b, "", 1)) { buf_free(&b); return; }
    json_str(out, (char *)b.p);
    add(out, "}],\"structuredContent\":");
    buf_add(out, b.p, b.len-1); add(out, "}");
    buf_free(&b);
}

static void envelope(buf_t *out, const mj_token *id)
{
    add(out, "{\"jsonrpc\":\"2.0\",\"id\":");
    if (!id) add(out, "null");
    else if (id->type == '"') json_str(out, id->text);
    else add(out, id->text);
}
static int rpc_error(buf_t *out, const mj_token *id, int code, const char *reason)
{
    char tmp[60];
    snprintf(tmp, sizeof tmp, ",\"error\":{\"code\":%d,\"message\":", code);
    envelope(out, id); add(out, tmp); json_str(out, reason); add(out, "}}");
    return code == -32700 || code == -32600 ? -1 : 0;
}

const char *mcp_protocol(const char *v)
{
    if (v && (!strcmp(v, "2025-03-26") || !strcmp(v, "2025-06-18"))) return v;
    return "2025-11-25";
}

static int dispatch(const mj_token *root, buf_t *out)
{
    const mj_token *id = mj_get(root, "id"), *params = mj_get(root, "params");
    const char *version = str(root, "jsonrpc"), *method = str(root, "method");
    if (!version || strcmp(version, "2.0") || !method ||
        (id && id->type != '"' && (id->type != '#' || strpbrk(id->text, ".eE"))))
        return rpc_error(out, NULL, -32600, "Invalid Request");
    if (!id) return 0; /* Notifications never dispatch tools, even a write. */
    if (params && params->type != '{') return rpc_error(out, id, -32602, "Invalid params");
    int op = 0;
    if (!strcmp(method, "tools/call")) {
        const char *name = str(params, "name");
        if (!name) return rpc_error(out, id, -32602, "Missing tool name");
        while (op < GA_COUNT && strcmp(name, tools[op].name)) op++;
        if (op == GA_COUNT) return rpc_error(out, id, -32602, "Unknown tool");
    } else if (strcmp(method, "initialize") && strcmp(method, "ping") && strcmp(method, "tools/list")) {
        return rpc_error(out, id, -32601, "Method not found");
    }
    if ((!strcmp(method, "tools/list") || (!strcmp(method, "tools/call") && op == GA_NONE)) && load_scopes(0))
        return rpc_error(out, id, -32603, "Local node unavailable");
    envelope(out, id); add(out, ",\"result\":");
    if (!strcmp(method, "initialize")) {
        const char *v = mcp_protocol(str(params, "protocolVersion"));
        add(out, "{\"protocolVersion\":"); json_str(out, v);
        add(out, ",\"capabilities\":{\"tools\":{}},\"serverInfo\":{\"name\":\"custhub\",\"version\":\"" CH_VERSION "\"}}");
    } else if (!strcmp(method, "ping")) add(out, "{}");
    else if (!strcmp(method, "tools/list")) tool_list(out);
    else tool_call(out, op, mj_get(params, "arguments"));
    add(out, "}");
    return 0;
}

static int request(const char *input, size_t n, buf_t *out)
{
    mj_doc d = {0};
    if (mj_read(&d, input, n)) return rpc_error(out, NULL, -32700, "Parse error");
    int rc = dispatch(d.v, out);
    mj_free(&d);
    return rc;
}

static int stdio_loop(size_t limit)
{
    buf_t in = {0}, out = {0};
    int c, rc = 0, full = 0;
    while ((c = getchar()) != EOF) {
        if (c != '\n') {
            unsigned char byte = (unsigned char)c;
            if (in.len >= limit) full = 1;
            else if (buf_add(&in, &byte, 1)) { rc = 1; break; }
            continue;
        }
        if (full) rpc_error(&out, NULL, -32600, "Request too large");
        else if (in.len) request((char *)in.p, in.len, &out);
        if (out.len && (fwrite(out.p, 1, out.len, stdout) != out.len || putchar('\n') == EOF || fflush(stdout))) {
            rc = 1; break;
        }
        in.len = out.len = 0; full = 0;
    }
    buf_free(&in); buf_free(&out);
    return rc || ferror(stdin);
}

int cmd_mcp(int argc, char **argv)
{
    int port = 0, sized = 0;
    const char *origin = NULL, *token = NULL;
    for (int k = 0; k < argc; k += 2) {
        const char *arg = argv[k];
        if (k+1 >= argc || !*argv[k+1]) goto usage;
        const char *v = argv[k+1];
        if (!strcmp(arg, "--dir") && !dir) dir = v;
        else if (!strcmp(arg, "--grant") && count < PASSSLOTS && grant_id_ok(v)) {
            for (int i = 0; i < count; i++) if (!strcmp(scopes[i].grant, v)) goto usage;
            strcpy(scopes[count++].grant, v);
        } else if (!strcmp(arg, "--token-file") && !token) token = v;
        else if (!strcmp(arg, "--origin") && !origin) origin = v;
        else if (!strcmp(arg, "--http") && !port && !v[strspn(v, "0123456789")]) {
            long n = strtol(v, NULL, 10);
            if (n < 1 || n > 65535) goto usage;
            port = (int)n;
        } else if (!strcmp(arg, "--max-bytes") && !sized && !v[strspn(v, "0123456789")]) {
            long n = strtol(v, NULL, 10);
            if (n < 1 || n > OUTDROP) goto usage;
            max_bytes = (size_t)n; sized = 1;
        } else goto usage;
    }
    if (!count || (port ? !token : (token || origin))) goto usage;
    if (!dir) dir = node_default();
    G.quiet = 1; /* PASSLS supplies canonical device names, no CLI alias lookup. */
    if (p_init() || load_scopes(1)) { fprintf(stderr, "%s\n", T("bad grant")); return 1; }
    /* Budget base64 plus the existing control document allowance. */
    size_t limit = MAXTEXT + 4*((max_bytes+2)/3);
    return port ? mcp_http(port, origin, token, limit, request) : stdio_loop(limit);
usage:
    fprintf(stderr, "%s", T("bad arguments\n"));
    return 2;
}
