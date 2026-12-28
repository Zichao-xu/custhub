/* The app owns the local resource boundary. The same signed pass, stream and file
 * handlers as desktop enforce the per-caller boundary inside it. */
#include "Node.h"
#include "vendor/monocypher.h"
#include <pthread.h>
#include <string.h>

static char home[sizeof G.dir], files[1024], photos[1024];
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static int foreground, battery = -1;
static int64_t allowed_from[ACCESS_COUNT];
static node_state_t state;
static char display_name[32];

int node_prepare(const char *dir, const char *inbox, char code[8])
{
    if (strlen(dir) >= sizeof home - 40 || strlen(inbox) >= sizeof files) return 0;
    p_private_files();
    if (p_private_dir(dir)) return 0;
    strcpy(home, dir);
    strcpy(files, inbox);
    snprintf(photos, sizeof photos, "%s/photos", home);
    if (p_mkdir(photos)) return 0;
    char p[300]; ident_t id;
    snprintf(p, sizeof p, "%s/node.key", home);
    if (p_fsize(p) < 0 ? ident_new(p, &id) : ident_load(p, &id)) return 0;
    join_code(id.ed, code);
    crypto_wipe(&id, sizeof id);
    snprintf(p, sizeof p, "%s/conf", home);
    state = p_fsize(p) > 0 ? AWAITING_APPROVAL : NO_NETWORK;
    return 1;
}

int node_enroll(const char *file)
{
    /* A picker-selected seed is the trust anchor on first use. Never replace an
     * existing enrollment or accept a path/service directive from the seed. */
    static char seed[MAXSEED];
    static trust_t t;
    char master[200], repo[100], conf[512], path[300]; const char *trust;
    uint8_t pub[32];
    if (state != NO_NETWORK || m_read(file, seed, sizeof seed) <= 0 ||
        seed_parse(seed, master, sizeof master, repo, sizeof repo, &trust) ||
        strchr(master, '\r') || ssh_pub(master, pub) || mtrust_parse(trust, strlen(trust), &t, pub)) return 0;
    int entries = seed_hints(home, seed);
    if (entries < 0) return 0;
    for (int i = 0; i < t.n; i++) entries += t.m[i].relay;
    snprintf(path, sizeof path, "%s/peers", home);
    if (!entries && p_fsize(path) <= 0) return 0;
    snprintf(path, sizeof path, "%s/trust", home);
    if (m_write(path, trust, strlen(trust))) return 0;
    snprintf(path, sizeof path, "%s/conf", home);
    snprintf(conf, sizeof conf, "master %s\nrelay off\nupnp off\nhello iPhone %s %s\n", master, p_plat(), CH_VERSION);
    if (m_write(path, conf, strlen(conf))) return 0;
    state = AWAITING_APPROVAL;
    return 1;
}

void node_foreground(int active)
{
    pthread_mutex_lock(&lock);
    foreground = active;
    pthread_mutex_unlock(&lock);
}

node_state_t node_state(char name[32])
{
    pthread_mutex_lock(&lock);
    node_state_t current = state;
    strcpy(name, display_name);
    pthread_mutex_unlock(&lock);
    return current;
}

static int running(void)
{
    member_t *me = member_by_ed(G.id.ed);
    node_state_t current = me ? CONNECTING : AWAITING_APPROVAL;
    for (int i = 0; me && i < MAXC; i++)
        if (G.c[i].state == C_UP && G.c[i].pm && !G.c[i].closing) { current = CONNECTED; break; }
    pthread_mutex_lock(&lock);
    state = current;
    strcpy(display_name, me ? me->name : "");
    int active = foreground;
    pthread_mutex_unlock(&lock);
    return active;
}

void node_battery(int percent)
{
    pthread_mutex_lock(&lock);
    battery = percent;
    pthread_mutex_unlock(&lock);
}

/* Local consents last for the app process. The second-resolution cutoff on a
 * re-grant must exclude passes from the same second as a preceding withdrawal. */
void node_share(int item, int on)
{
    pthread_mutex_lock(&lock);
    int64_t now = wall_ms() / 1000;
    if (!on) allowed_from[item] = -(now + 1);
    else if (allowed_from[item] <= 0)
        allowed_from[item] = now > -allowed_from[item] ? now : -allowed_from[item];
    pthread_mutex_unlock(&lock);
}

int node_sharing(int item)
{
    pthread_mutex_lock(&lock);
    int enabled = allowed_from[item] > 0;
    pthread_mutex_unlock(&lock);
    return enabled;
}

static int enabled(int item, int64_t issued)
{
    return allowed_from[item] > 0 && issued >= allowed_from[item];
}

static int resource(const char *name, int rights, int64_t issued, char *root, size_t cap)
{
    const char *path = NULL;
    int read = !!(rights & GR_READ), write = !!(rights & GR_WRITE);
    if (!(read || write) || (rights & ~(GR_READ | GR_WRITE | GR_ONCE))) return 0;
    pthread_mutex_lock(&lock);
    if (foreground == 1) {
        if (!strcmp(name, "inbox") && (!read || enabled(INBOX_READ, issued)) &&
            (!write || enabled(INBOX_WRITE, issued))) path = files;
        else if (!strcmp(name, "photos") && (!read || enabled(PHOTO_READ, issued)) &&
                 (!write || enabled(PHOTO_ADD, issued))) path = photos;
        else if (!strcmp(name, "status") && !write && enabled(DEVICE_INFO, issued)) path = "";
        else if (!strcmp(name, "compute") && !write && enabled(CHECKSUM, issued) &&
                 enabled(INBOX_READ, issued)) path = "";
    }
    pthread_mutex_unlock(&lock);
    if (!path || strlen(path) >= cap || (path == photos &&
        ((read && !photo_authorized(0)) || (write && !photo_authorized(1))))) return 0;
    strcpy(root, path);
    return 1;
}

static int status(char *json, size_t cap)
{
    pthread_mutex_lock(&lock);
    int current = battery;
    pthread_mutex_unlock(&lock);
    char percent[16] = "null";
    if (current >= 0) snprintf(percent, sizeof percent, "%d", current);
    int n = snprintf(json, cap, "{\"battery_pct\":%s,\"free_bytes\":%lld}", percent, (long long)p_disk_free(home));
    return n > 0 && (size_t)n < cap;
}

/* The worker serializes imports. An add-only library cannot be queried after
 * an interrupted commit. Record intent before submission, then fail closed
 * if we ever see that intent without a final result. */
static int photo(int add, const char *task, const char *path, char *why, size_t cap)
{
    if (!add) return photo_transfer(0, path, why, cap);
    if (!task || strlen(task) != 64 || strspn(task, "0123456789abcdef") != 64) {
        snprintf(why, cap, "invalid photo task"); return 0;
    }
    char record[sizeof home + 80], previous[16];
    snprintf(record, sizeof record, "%s/photo-%s", home, task);
    if (p_fsize(record) >= 0) {
        if (m_read(record, previous, sizeof previous) == 4 && !strcmp(previous, "done")) return 1;
        snprintf(why, cap, "result unknown"); return 0;
    }
    if (m_write(record, "pending", 7)) { snprintf(why, cap, "cannot record photo task"); return 0; }
    if (!photo_transfer(1, path, why, cap)) {
        p_remove(record);
        return 0;
    }
    if (!m_write(record, "done", 4)) return 1;
    snprintf(why, cap, "result unknown"); return 0;
}

void node_start(void)
{
    static const mesh_host_t host = { running, resource, status, photo };
    mesh_embed(&host);
    if (mesh_run(home)) {
        pthread_mutex_lock(&lock);
        state = FAILED;
        pthread_mutex_unlock(&lock);
    }
}
