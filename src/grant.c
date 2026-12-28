/* Scoped services use the same authenticated stream and master-signed pass.
 * Local consent, suspension and revocation are evaluated at the destination. */
#include "mesh.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>

const mesh_host_t *mesh_host;
void mesh_embed(const mesh_host_t *host) { mesh_host = host; }

static void marker(const pass_t *p, char path[320])
{
    snprintf(path, 320, "%s/revoked-%s", G.dir, p->grant);
}

static int resolve_scope(const pass_t *p, char *root, size_t cap, char *why, size_t wcap)
{
    if (pass_allows(p, p->key, G.id.ed, NULL, wall_ms() / 1000, why, wcap)) return 0;
    char path[320], b[2];
    marker(p, path);
    errno = 0;
    if (m_read(path, b, sizeof b) != -1 || errno != ENOENT) {
        snprintf(why, wcap, N_("grant revoked")); return 0;
    }
    if (!strcmp(p->svc, "info")) {
        if (mesh_host || !has_feat(G.id.ed, "info.read")) { snprintf(why, wcap, N_("unknown service")); return 0; }
        return 1;
    }
    if (mesh_host) {
        const char *name = !strcmp(p->svc, "status") ? "status" : p->dir;
        int hash = !strcmp(p->svc, "compute");
        int file = !strcmp(p->svc, "file") || !strcmp(p->svc, "drop");
        char unused[32] = "";
        if (mesh_host->running && mesh_host->running() != 1) {
            snprintf(why, wcap, N_("offline")); return 0;
        }
        if ((file && strcmp(name, "inbox")) || !mesh_host->resource ||
            (hash && !mesh_host->resource("compute", GR_READ, p->from, unused, sizeof unused)) ||
            !mesh_host->resource(name, hash ? GR_READ : p->rights, p->from, root, cap)) {
            snprintf(why, wcap, N_("pass does not cover this service")); return 0;
        }
    } else {
        if (strcmp(p->svc, "file") && strcmp(p->svc, "drop")) {
            snprintf(why, wcap, N_("unknown service")); return 0;
        }
        snprintf(root, cap, "%s", p->dir);
    }
    return 1;
}

int grant_active(const pass_t *p, char *why, size_t wcap)
{
    char root[1100];
    return resolve_scope(p, root, sizeof root, why, wcap);
}

int grant_photo(const pass_t *p, int write, const char *task, const char *path, char *why, size_t cap)
{
    if (!mesh_host || !mesh_host->photo || strcmp(p->svc, "photos") ||
        !(p->rights & (write ? GR_WRITE : GR_READ)) || !grant_id_ok(task)) {
        snprintf(why, cap, N_("unknown service")); return 0;
    }
    if (!grant_active(p, why, cap)) return 0;
    char key[65];
    snprintf(key, sizeof key, "%s%s", p->grant, task);
    return mesh_host->photo(write, key, path, why, cap);
}

int grant_mark_revoked(const pass_t *p)
{
    char path[320]; marker(p, path);
    return m_write(path, "1", 1);
}

int grant_open(const pass_t *p, const char *req, char *why, size_t wcap)
{
    char root[1100] = "", reply[512] = "";
    if (!strcmp(p->svc, "revoke")) {
        if (grant_mark_revoked(p)) { snprintf(why, wcap, N_("remote disk write failed (full?)")); return -1; }
        snprintf(reply, sizeof reply, "REVOKED %s", p->grant);
    } else {
        if (!resolve_scope(p, root, sizeof root, why, wcap)) return -1;
        if (!strcmp(p->svc, "info") && strncmp(req, "caps:", 5)) return info_accept(req, why, wcap);
        if (!strncmp(req, "file:", 5))
            return file_accept(root, !!(p->rights & GR_ONCE), p, why, wcap);
        if (!strncmp(req, "caps:", 5)) {
            if (*root && !p_isdir(root)) { snprintf(why, wcap, N_("the directory this pass is limited to does not exist here")); return -1; }
            snprintf(reply, sizeof reply,
                     "{\"service\":\"%s\",\"action\":\"%s\",\"until\":%lld,\"available\":true}",
                     p->svc, grant_mode(p), (long long)p->until);
        } else if (!mesh_host || !mesh_host->status || !mesh_host->status(reply, sizeof reply)) {
            snprintf(why, wcap, N_("unknown service")); return -1;
        }
    }
    buf_t out = { 0 };
    if (buf_add(&out, reply, strlen(reply)) || buf_add(&out, "\n", 1)) {
        buf_free(&out); snprintf(why, wcap, N_("cannot open a channel")); return -1;
    }
    return info_reply(out, why, wcap);
}

/* The revocation carries its own signature. Do not consume a pass slot.
 * Only a response from the target confirms persistence. */
int grant_revoke(const char *dir, const char *target, const char *id)
{
    member_t *m = member_find(target);
    if (!m) { fprintf(stderr, "%s\n", member_miss(target)); return 2; }
    char dst[48], ticket[PASSMAX], why[160], request[PASSMAX * 2], response[256], expected[100];
    b64_encode(m->ed, 32, dst);
    size_t n = pass_sign(G.id.ed, dst, "revoke", NULL, NULL, id, 2, ticket, sizeof ticket, NULL, why, sizeof why);
    if (!n) { fprintf(stderr, T("cannot sign: %s\n"), Tx(why)); return 1; }
    int prefix = snprintf(request, sizeof request, "REVOKE %s %s ", dst, id);
    b64_encode((uint8_t *)ticket, n, request + prefix);
    snprintf(expected, sizeof expected, "OK\nREVOKED %s\n", id);
    if (ctl_req(dir, request, response, sizeof response) <= 0 || strcmp(response, expected)) {
        fprintf(stderr, T("Revocation not confirmed. Retry when the target is online.\n")); return 1;
    }
    printf(T("Revoked %s\n"), id);
    return 0;
}

/* Machine callers should not have to match display translations. Map the
 * established English protocol messages at the CLI boundary. */
void grant_result(buf_t *o, const char *error, int pending)
{
    const char *code = "ok";
    if (pending) code = "pending";
    else if (error) {
        const char *e = error;
        if (!strncmp(e, "refused: ", 9)) e += 9;
        if (!strncmp(e, "remote: ", 8)) e += 8;
        if (!strncmp(e, "offline", 7)) code = "offline";
        else if (!strncmp(e, "result unknown", 14)) code = "unknown";
        else if (!strcmp(e, "file too large")) code = "too_large";
        else if (!strcmp(e, "grant revoked")) code = "revoked";
        else if (!strcmp(e, "pass has expired")) code = "expired";
        else if (!strcmp(e, "unknown service") || strstr(e, "does not support")) code = "unsupported";
        else if (!strncmp(e, "pass ", 5) || !strcmp(e, "no pass") || !strncmp(e, "the pass ", 9) ||
                 !strncmp(e, "this pass ", 10) || !strcmp(e, "bad grant")) code = "denied";
        else if (strstr(e, "different task") || strstr(e, "different file") || strstr(e, "file with this name exists")) code = "conflict";
        else code = "failed";
    }
    char b[96];
    int retry = pending || !strcmp(code, "offline");
    int n = snprintf(b, sizeof b, ",\"code\":\"%s\",\"retryable\":%s", code, retry ? "true" : "false");
    buf_add(o, b, (size_t)n);
}

int grant_query(const char *dir, const char *target, int action, const char *grant, const char *arg, int json, buf_t *dest)
{
    char req[48], header_line[1100];
    if (action <= GA_NONE || action >= GA_COUNT || !grant_id_ok(grant)) return 2;
    int len = grant_line(action, arg, header_line, sizeof header_line);
    if (len < 0) return 2;
    const char *line = len ? header_line : NULL, *op = grant_ops[action].name;
    snprintf(req, sizeof req, "%s:%s", grant_ops[action].prefix, grant);
    int receipt = action == GA_RECEIPT, listing = action == GA_LIST;
    static char reply[MAXMSG + 1];  /* The CLI accepts a single JSON record, including the recent event list. */
    char task[33] = "", digest[65] = "", why[256], extra;
    const char *error = N_("result unknown");
    int pending = 0;
    long long size = -1;
    if (receipt) strcpy(task, arg);
    int fd = ctl_open_detail(dir, target, req, 0, why, sizeof why);
    if (fd < 0) { error = why; goto finish; }
    size_t n = 0;
    if (line && p_send(fd, line, strlen(line)) != (long)strlen(line)) goto finish;
    while (n < sizeof reply - 1) {
        long r = p_recv(fd, reply + n, sizeof reply - 1 - n);
        if (r <= 0) break;
        n += (size_t)r;
        if (memchr(reply, '\n', n)) break;
    }
    if (!n || reply[n-1] != '\n' || memchr(reply, 0, n) || memchr(reply, '\n', n - 1)) goto finish;
    reply[n-1] = 0;
    if (!strncmp(reply, "ERR ", 4)) { error = reply + 4; goto finish; }
    if (line && !listing) {
        char returned[33];
        if (receipt) {
            pending = !strncmp(reply, "PENDING ", 8) && !strcmp(reply + 8, task);
            if (!pending && (sscanf(reply, "DONE %32s %lld %64s%c", returned, &size, digest, &extra) != 3 ||
                             strcmp(returned, task))) goto finish;
        } else if (sscanf(reply, "HASH %lld %64s%c", &size, digest, &extra) != 2) goto finish;
        if (!pending && (size < 0 || strlen(digest) != 64 || strspn(digest, "0123456789abcdef") != 64)) goto finish;
    } else if (n < 3 || reply[0] != '{' || reply[n-2] != '}') goto finish;
    error = NULL;
finish:
    if (fd >= 0) p_close(fd);
    if (json) {
        buf_t o = { 0 };
        char header[192];
        int len = snprintf(header, sizeof header, "{\"op\":\"%s\",\"ok\":%s,\"grant\":\"%s\",\"name\":",
                           op, !error && !pending ? "true" : "false", grant);
        buf_add(&o, header, (size_t)len); json_str(&o, target);
        if (receipt) { buf_add(&o, ",\"task\":", 8); json_str(&o, task); }
        if (error) { buf_add(&o, ",\"error\":", 9); json_str(&o, error); }
        else if (!line || listing) { buf_add(&o, ",\"data\":", 8); buf_add(&o, reply, strlen(reply)); }
        else if (!pending) {
            len = snprintf(header, sizeof header, ",\"bytes\":%lld,\"blake2b\":\"%s\"", size, digest);
            buf_add(&o, header, (size_t)len);
        }
        grant_result(&o, error, pending);
        buf_add(&o, "}\n", 2);
        if (dest) *dest = o;
        else { fwrite(o.p, 1, o.len, stdout); buf_free(&o); }
    } else if (error) fprintf(stderr, "%s\n", Tx(error));
    else puts(reply);
    return error ? 1 : pending ? 4 : 0;
}
