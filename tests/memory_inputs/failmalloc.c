/* LD_PRELOAD shim: makes exactly one allocation fail, so every out-of-memory path of the real program can be
 * walked one by one.
 *   FAILMALLOC_AT=N     the Nth malloc/calloc/realloc after main() starts returns NULL (1-based)
 *   FAILMALLOC_COUNT=f  write the total number of allocations to file f at exit */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void *(*real_malloc)(size_t);
static void *(*real_calloc)(size_t, size_t);
static void *(*real_realloc)(void *, size_t);
static unsigned long seen, fail_at;
static int armed;
static char boot[4096];
static size_t boot_used;

static int hit(void) { return armed && ++seen == fail_at; }

static void resolve(void) {
    if (!real_calloc) real_calloc = (void *(*)(size_t, size_t))dlsym(RTLD_NEXT, "calloc");
    if (!real_malloc) real_malloc = (void *(*)(size_t))dlsym(RTLD_NEXT, "malloc");
    if (!real_realloc) real_realloc = (void *(*)(void *, size_t))dlsym(RTLD_NEXT, "realloc");
}

void *malloc(size_t n) { if (!real_malloc) resolve(); return hit() ? NULL : real_malloc(n); }
void *realloc(void *p, size_t n) { if (!real_realloc) resolve(); return hit() ? NULL : real_realloc(p, n); }
void *calloc(size_t a, size_t b) {
    if (!real_calloc) { /* dlsym itself may calloc */
        void *p = boot + boot_used;
        boot_used += (a * b + 15) & ~(size_t)15;
        return boot_used <= sizeof boot ? p : NULL;
    }
    return hit() ? NULL : real_calloc(a, b);
}

__attribute__((constructor)) static void init(void) {
    const char *s = getenv("FAILMALLOC_AT");
    resolve();
    fail_at = s ? strtoul(s, NULL, 10) : 0;
    armed = 1;
}

__attribute__((destructor)) static void report(void) {
    const char *f = getenv("FAILMALLOC_COUNT");
    char b[32];
    int fd, n;
    armed = 0;
    if (!f) return;
    fd = open(f, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return;
    n = snprintf(b, sizeof b, "%lu\n", seen);
    if (write(fd, b, (size_t)n) != n) _exit(3);
    close(fd);
}
