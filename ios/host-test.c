/* Drive the real iOS host with foreground / consent events on a POSIX test host.
 * Stand in for PhotoKit only. Each import prints a line before returning to
 * the host so the test can disconnect the caller before its receipt. */
#include "Node.h"
#include <pthread.h>
#include <string.h>

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t resume_import = PTHREAD_COND_INITIALIZER;
static int hold;

/* PhotoKit allows both operations. App consent still starts off for each. */
int photo_authorized(int add) { (void)add; return 1; }
int photo_transfer(int add, const char *path, char *why, size_t cap)
{
    if (!add) {
        static const char selected[] = "\xff\xd8\0selected\xff\xd9";
        return !m_write(path, selected, sizeof selected - 1);
    }
    char image[32];
    if (m_read(path, image, sizeof image) != 12 || strcmp(image, "Sample file\n")) {
        snprintf(why, cap, "unexpected photo"); return 0;
    }
    pthread_mutex_lock(&lock);
    puts("imported"); fflush(stdout);
    while (hold) pthread_cond_wait(&resume_import, &lock);
    pthread_mutex_unlock(&lock);
    return 1;
}

static void *worker(void *arg) { (void)arg; node_start(); return NULL; }

int main(int argc, char **argv)
{
    char code[8];
    if (argc != 4 || !node_prepare(argv[1], argv[2], code) || !node_enroll(argv[3])) return 1;
    puts(code); fflush(stdout);
    node_foreground(1);
    node_share(INBOX_READ, 1);
    node_share(INBOX_WRITE, 1);
    pthread_t thread;
    if (pthread_create(&thread, NULL, worker, NULL)) return 1;
    int c;
    while ((c = getchar()) != EOF) {
        if (c == 'b') node_foreground(0);
        if (c == 'f') node_foreground(1);
        if (c == 'x') node_share(INBOX_WRITE, 0);
        if (c == 'w') node_share(INBOX_WRITE, 1);
        if (c == 's') { node_battery(73); node_share(DEVICE_INFO, 1); }
        if (c == 'h') node_share(CHECKSUM, 1);
        if (c == 'r') node_share(INBOX_READ, 0);
        if (c == 'p') node_share(PHOTO_ADD, 1);
        if (c == 'g') node_share(PHOTO_READ, 1);
        if (c == 'a' || c == 'c') {
            pthread_mutex_lock(&lock);
            hold = c == 'a';
            pthread_cond_signal(&resume_import);
            pthread_mutex_unlock(&lock);
        }
        putchar(c); fflush(stdout);
    }
    node_foreground(-1);
    pthread_join(thread, NULL);
    return 0;
}
