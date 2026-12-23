/* Windows shims for the CHROMA C VM. Linux builds compile chroma_win.c as an empty unit. */
#ifndef CHROMA_WIN_H
#define CHROMA_WIN_H

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <sys/stat.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#ifndef S_IFLNK
#define S_IFLNK 0xA000
#endif
#ifndef S_ISLNK
#define S_ISLNK(m) (((m) & S_IFMT) == S_IFLNK)
#endif
#ifndef S_ISDIR
#define S_ISDIR(m) (((m) & _S_IFMT) == _S_IFDIR)
#endif
#ifndef S_ISREG
#define S_ISREG(m) (((m) & _S_IFMT) == _S_IFREG)
#endif

#ifndef CLOCK_REALTIME
#define CLOCK_REALTIME 0
#endif

#if !defined(_SSIZE_T_) && !defined(_SSIZE_T_DEFINED)
typedef intptr_t ssize_t;
#define _SSIZE_T_DEFINED
#endif

int chroma_win_lstat(const char *path, struct stat *st);
ssize_t chroma_win_readlink(const char *path, char *buf, size_t cap);
void *chroma_win_memmem(const void *hay, size_t haylen, const void *needle, size_t needlelen);
int chroma_win_strcasecmp(const char *a, const char *b);
int chroma_win_clock_gettime(int clk, struct timespec *ts);
int chroma_win_random(void *buf, size_t n);

/* 1 if the Windows path form must be refused, 0 otherwise. */
int chroma_win_path_hazard(const char *path);

/* Resolve to a drive-absolute identity path with '/', long names, and reparse points followed.
 * Returns 0 on success, -1 if the path cannot be resolved. */
int chroma_win_identity(const char *path, char *out, size_t cap);

/* 1 if path is equal to root or a child of root, 0 if outside, -1 if unresolved. */
int chroma_win_path_inside(const char *path, const char *root);
char chroma_win_current_drive(void);

#define lstat chroma_win_lstat
#define readlink chroma_win_readlink
#define memmem chroma_win_memmem
#define strcasecmp chroma_win_strcasecmp
#define clock_gettime chroma_win_clock_gettime

#endif /* _WIN32 */
#endif /* CHROMA_WIN_H */
