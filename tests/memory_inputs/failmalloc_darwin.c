/* Darwin interpose shim with the same contract as failmalloc.c.
 * LD_PRELOAD does not replace malloc on Darwin. Load this library with DYLD_INSERT_LIBRARIES.
 *   FAILMALLOC_AT=N     the Nth malloc/calloc/realloc after the constructor returns NULL (1-based)
 *   FAILMALLOC_COUNT=f  write the total number of allocations to file f at exit */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static unsigned long seen, fail_at;
static int armed;

static int hit(void) { return armed && ++seen == fail_at; }

void *fm_malloc(size_t n) { return hit() ? NULL : malloc(n); }
void *fm_realloc(void *p, size_t n) { return hit() ? NULL : realloc(p, n); }
void *fm_calloc(size_t a, size_t b) { return hit() ? NULL : calloc(a, b); }

__attribute__((used)) static struct { const void *r; const void *o; }
im_malloc __attribute__((section("__DATA,__interpose"))) = { (const void *)&fm_malloc, (const void *)&malloc };
__attribute__((used)) static struct { const void *r; const void *o; }
im_realloc __attribute__((section("__DATA,__interpose"))) = { (const void *)&fm_realloc, (const void *)&realloc };
__attribute__((used)) static struct { const void *r; const void *o; }
im_calloc __attribute__((section("__DATA,__interpose"))) = { (const void *)&fm_calloc, (const void *)&calloc };

__attribute__((constructor)) static void init(void) {
    const char *s = getenv("FAILMALLOC_AT");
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
