/* Windows host helpers for CHROMA. On non-Windows this file is an empty translation unit. */
#ifndef _WIN32
typedef int chroma_win_linux_placeholder;
#else

#include "chroma_win.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <wctype.h>
#include <bcrypt.h>
#include <winioctl.h>

#ifndef REPARSE_DATA_BUFFER_HEADER_SIZE
typedef struct _REPARSE_DATA_BUFFER {
    ULONG ReparseTag;
    USHORT ReparseDataLength;
    USHORT Reserved;
    union {
        struct {
            USHORT SubstituteNameOffset;
            USHORT SubstituteNameLength;
            USHORT PrintNameOffset;
            USHORT PrintNameLength;
            ULONG Flags;
            WCHAR PathBuffer[1];
        } SymbolicLinkReparseBuffer;
        struct {
            USHORT SubstituteNameOffset;
            USHORT SubstituteNameLength;
            USHORT PrintNameOffset;
            USHORT PrintNameLength;
            WCHAR PathBuffer[1];
        } MountPointReparseBuffer;
        struct {
            UCHAR DataBuffer[1];
        } GenericReparseBuffer;
    } DUMMYUNIONNAME;
} REPARSE_DATA_BUFFER;
#endif

#pragma comment(lib, "bcrypt.lib")

static int utf8_to_wide(const char *s, wchar_t *out, size_t cap) {
    int n;
    if (!s || !out || cap == 0) return -1;
    /* v0.3.6: no ANSI code-page fallback; paths are UTF-8 like Python's wide-char APIs. Invalid UTF-8 fails. */
    n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, out, (int)cap);
    if (n <= 0) return -1;
    return 0;
}

static int wide_to_utf8(const wchar_t *s, char *out, size_t cap) {
    int n;
    if (!s || !out || cap == 0) return -1;
    n = WideCharToMultiByte(CP_UTF8, 0, s, -1, out, (int)cap, NULL, NULL);
    return n > 0 ? 0 : -1;
}

static char current_drive(void); /* defined below */

char chroma_win_current_drive(void) {
    return current_drive();
}

static char current_drive(void) {
    wchar_t cwd[PATH_MAX];
    DWORD n = GetCurrentDirectoryW(PATH_MAX, cwd);
    if (n == 0 || n >= PATH_MAX || !iswalpha(cwd[0]) || cwd[1] != L':') return 'C';
    return (char)toupper((unsigned char)cwd[0]);
}

/* Map a CHROMA path onto a host path. POSIX '/x' uses the current drive, matching Python on Windows. */
static int to_host_utf8(const char *path, char *out, size_t cap) {
    size_t i, n;
    if (!path || !path[0] || !out || cap < 4) return -1;
    if (path[0] == '/' && path[1] != '/') {
        if (snprintf(out, cap, "%c:%s", current_drive(), path) >= (int)cap) return -1;
    } else {
        if (strlen(path) + 1 > cap) return -1;
        memcpy(out, path, strlen(path) + 1);
    }
    for (i = 0; out[i]; i++) if (out[i] == '/') out[i] = '\\';
    n = strlen(out);
    while (n > 3 && out[n - 1] == '\\') out[--n] = 0;
    return 0;
}

static void set_errno_from_win(DWORD err) {
    if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND || err == ERROR_INVALID_NAME ||
        err == ERROR_BAD_PATHNAME || err == ERROR_INVALID_DRIVE) {
        errno = ENOENT;
    } else if (err == ERROR_ACCESS_DENIED || err == ERROR_SHARING_VIOLATION) {
        errno = EACCES;
    } else {
        errno = EINVAL;
    }
}

static int is_device_stem(const char *stem) {
    static const char *devs[] = {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
        NULL
    };
    char up[16];
    size_t i, n = strlen(stem);
    if (n == 0 || n >= sizeof up) return 0;
    for (i = 0; i < n; i++) up[i] = (char)toupper((unsigned char)stem[i]);
    up[n] = 0;
    for (i = 0; devs[i]; i++) if (strcmp(up, devs[i]) == 0) return 1;
    return 0;
}

int chroma_win_path_hazard(const char *path) {
    const char *p;
    if (!path || !path[0]) return 0;
    if ((path[0] == '\\' && path[1] == '\\') || (path[0] == '/' && path[1] == '/')) return 1;
    /* v0.3.6: drive-relative "C:foo" / "C:" depends on a per-drive cwd (SPEC refuses it). */
    if (isalpha((unsigned char)path[0]) && path[1] == ':' && path[2] != '/' && path[2] != '\\') return 1;
    /* RT-08a: detect \\?\ and \\.\ regardless of mixed '/' and '\' separators (matches policy.py). */
    for (p = path; p[0] && p[1] && p[2] && p[3]; p++) {
        if ((p[0] == '\\' || p[0] == '/') && (p[1] == '\\' || p[1] == '/') &&
            (p[2] == '?' || p[2] == '.') && (p[3] == '\\' || p[3] == '/')) {
            return 1;
        }
    }
    p = path;
    if (isalpha((unsigned char)p[0]) && p[1] == ':') p += 2;
    for (; *p; ) {
        const char *start;
        size_t len, stem_len;
        char stem[64];
        while (*p == '/' || *p == '\\') p++;
        if (!*p) break;
        start = p;
        while (*p && *p != '/' && *p != '\\') p++;
        len = (size_t)(p - start);
        if (len == 0) continue;
        if (start[len - 1] == ' ' || start[len - 1] == '.') {
            if (!(len == 1 && start[0] == '.') && !(len == 2 && start[0] == '.' && start[1] == '.')) return 1;
        }
        if (memchr(start, ':', len)) return 1;
        stem_len = 0;
        while (stem_len < len && start[stem_len] != '.' && stem_len + 1 < sizeof stem) {
            stem[stem_len] = start[stem_len];
            stem_len++;
        }
        stem[stem_len] = 0;
        if (is_device_stem(stem)) return 1;
    }
    return 0;
}

int chroma_win_lstat(const char *path, struct stat *st) {
    char host[PATH_MAX * 2];
    wchar_t whost[PATH_MAX * 2];
    WIN32_FILE_ATTRIBUTE_DATA fad;
    DWORD err;
    if (!st) { errno = EINVAL; return -1; }
    memset(st, 0, sizeof *st);
    if (to_host_utf8(path, host, sizeof host) != 0 || utf8_to_wide(host, whost, PATH_MAX * 2) != 0) {
        errno = EINVAL; /* v0.3.6: too long or not UTF-8 is unresolvable, not "missing" */
        return -1;
    }
    if (!GetFileAttributesExW(whost, GetFileExInfoStandard, &fad)) {
        /* Python os.lstat reports reserved device names as existing character devices.
         * GetFileAttributesExW returns ERROR_INVALID_PARAMETER for those names. */
        const char *base = strrchr(host, '\\');
        char stem[64];
        size_t si = 0;
        base = base ? base + 1 : host;
        while (base[si] && base[si] != '.' && si + 1 < sizeof stem) {
            stem[si] = base[si];
            si++;
        }
        stem[si] = 0;
        if (is_device_stem(stem)) {
            st->st_mode = (unsigned short)(0x2000 | 0666); /* character device, matches Python */
            return 0;
        }
        err = GetLastError();
        set_errno_from_win(err);
        return -1;
    }
    if (fad.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
        st->st_mode = (unsigned short)(S_IFLNK | 0777);
    } else if (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
        st->st_mode = (unsigned short)(_S_IFDIR | 0777);
    } else {
        st->st_mode = (unsigned short)(_S_IFREG | 0666);
    }
    st->st_size = ((__int64)fad.nFileSizeHigh << 32) | fad.nFileSizeLow;
    return 0;
}

static int strip_nt_prefix(wchar_t *w) {
    if (wcsncmp(w, L"\\\\?\\UNC\\", 8) == 0) return -1;
    if (wcsncmp(w, L"\\??\\UNC\\", 8) == 0) return -1;
    if (wcsncmp(w, L"\\\\?\\", 4) == 0) {
        memmove(w, w + 4, (wcslen(w + 4) + 1) * sizeof(wchar_t));
    } else if (wcsncmp(w, L"\\??\\", 4) == 0) {
        memmove(w, w + 4, (wcslen(w + 4) + 1) * sizeof(wchar_t));
    }
    if (wcsncmp(w, L"UNC\\", 4) == 0) return -1;
    return 0;
}

ssize_t chroma_win_readlink(const char *path, char *buf, size_t cap) {
    char host[PATH_MAX * 2];
    wchar_t whost[PATH_MAX * 2];
    HANDLE h;
    BYTE raw[MAXIMUM_REPARSE_DATA_BUFFER_SIZE];
    DWORD got = 0;
    REPARSE_DATA_BUFFER *rp;
    wchar_t target[PATH_MAX * 2];
    char utf8[PATH_MAX * 2];
    size_t n, i;
    USHORT off, len;

    if (!buf || cap == 0) { errno = EINVAL; return -1; }
    if (to_host_utf8(path, host, sizeof host) != 0 || utf8_to_wide(host, whost, PATH_MAX * 2) != 0) {
        errno = EINVAL; /* v0.3.6: too long or not UTF-8 is unresolvable, not "missing" */
        return -1;
    }
    h = CreateFileW(whost, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                    FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        set_errno_from_win(GetLastError());
        return -1;
    }
    if (!DeviceIoControl(h, FSCTL_GET_REPARSE_POINT, NULL, 0, raw, sizeof raw, &got, NULL)) {
        CloseHandle(h);
        errno = EINVAL;
        return -1;
    }
    CloseHandle(h);
    rp = (REPARSE_DATA_BUFFER *)raw;
    if (rp->ReparseTag == IO_REPARSE_TAG_SYMLINK) {
        off = rp->SymbolicLinkReparseBuffer.SubstituteNameOffset / sizeof(WCHAR);
        len = rp->SymbolicLinkReparseBuffer.SubstituteNameLength / sizeof(WCHAR);
        if ((size_t)len + 1 >= PATH_MAX * 2) { errno = ENAMETOOLONG; return -1; }
        memcpy(target, rp->SymbolicLinkReparseBuffer.PathBuffer + off, len * sizeof(WCHAR));
        target[len] = 0;
    } else if (rp->ReparseTag == IO_REPARSE_TAG_MOUNT_POINT) {
        off = rp->MountPointReparseBuffer.SubstituteNameOffset / sizeof(WCHAR);
        len = rp->MountPointReparseBuffer.SubstituteNameLength / sizeof(WCHAR);
        if ((size_t)len + 1 >= PATH_MAX * 2) { errno = ENAMETOOLONG; return -1; }
        memcpy(target, rp->MountPointReparseBuffer.PathBuffer + off, len * sizeof(WCHAR));
        target[len] = 0;
    } else {
        errno = EINVAL;
        return -1;
    }
    if (strip_nt_prefix(target) != 0) { errno = EINVAL; return -1; }
    if (wide_to_utf8(target, utf8, sizeof utf8) != 0) { errno = EINVAL; return -1; }
    for (i = 0; utf8[i]; i++) if (utf8[i] == '\\') utf8[i] = '/';
    n = strlen(utf8);
    if (n > cap) { errno = ENAMETOOLONG; return -1; } /* v0.3.6: never return a truncated target */
    memcpy(buf, utf8, n);
    return (ssize_t)n;
}

void *chroma_win_memmem(const void *hay, size_t haylen, const void *needle, size_t needlelen) {
    const unsigned char *h = (const unsigned char *)hay;
    size_t i;
    if (!needlelen) return (void *)hay;
    if (!hay || !needle || needlelen > haylen) return NULL;
    for (i = 0; i + needlelen <= haylen; i++) {
        if (h[i] == ((const unsigned char *)needle)[0] && memcmp(h + i, needle, needlelen) == 0) {
            return (void *)(h + i);
        }
    }
    return NULL;
}

int chroma_win_strcasecmp(const char *a, const char *b) {
    return _stricmp(a, b);
}

int chroma_win_clock_gettime(int clk, struct timespec *ts) {
    FILETIME ft;
    ULARGE_INTEGER uli;
    const unsigned long long epoch = 116444736000000000ULL;
    (void)clk;
    if (!ts) { errno = EINVAL; return -1; }
    GetSystemTimeAsFileTime(&ft);
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    if (uli.QuadPart < epoch) { errno = EINVAL; return -1; }
    uli.QuadPart -= epoch;
    ts->tv_sec = (time_t)(uli.QuadPart / 10000000ULL);
    ts->tv_nsec = (long)((uli.QuadPart % 10000000ULL) * 100);
    return 0;
}

int chroma_win_random(void *buf, size_t n) {
    if (!buf || n == 0 || n > 256) return -1;
    if (BCryptGenRandom(NULL, (PUCHAR)buf, (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) return -1;
    return 0;
}

static int long_component_path(const wchar_t *whost, char *out, size_t cap) {
    wchar_t wlong[PATH_MAX * 2];
    DWORD n = GetLongPathNameW(whost, wlong, PATH_MAX * 2);
    if (n == 0 || n >= PATH_MAX * 2) return -1;
    return wide_to_utf8(wlong, out, cap);
}

int chroma_win_identity(const char *path, char *out, size_t cap) {
    char host[PATH_MAX * 2];
    char pending[256][512];
    char cur[PATH_MAX * 2];
    size_t tail = 0, head = 0;
    int nonexistent = 0, saw_reparse = 0, hops = 0;
    size_t i, n;

    if (!path || !out || cap < 4) return -1;
    if (chroma_win_path_hazard(path)) return -1;
    if (to_host_utf8(path, host, sizeof host) != 0) return -1;
    for (i = 0; host[i]; i++) if (host[i] == '\\') host[i] = '/';
    if (!(isalpha((unsigned char)host[0]) && host[1] == ':' && host[2] == '/')) return -1;
    host[0] = (char)toupper((unsigned char)host[0]);

    n = strlen(host);
    i = 3;
    while (i < n) {
        size_t start, slen;
        while (i < n && host[i] == '/') i++;
        if (i >= n) break;
        start = i;
        while (i < n && host[i] != '/') i++;
        slen = i - start;
        if (tail >= 256 || slen >= sizeof pending[0]) return -1;
        memcpy(pending[tail], host + start, slen);
        pending[tail][slen] = 0;
        tail++;
    }
    snprintf(cur, sizeof cur, "%c:/", host[0]);

    while (head < tail) {
        char comp[512];
        char nxt[PATH_MAX * 2];
        struct stat st;
        strcpy(comp, pending[head++]);
        if (!comp[0] || strcmp(comp, ".") == 0) continue;
        if (strcmp(comp, "..") == 0) {
            if (nonexistent) return -1;
            if (cur[3] == 0) return -1; /* RT-09b: traversal above Windows drive root */
            {
                char *sl = strrchr(cur, '/');
                if (sl && sl != cur + 2) *sl = 0;
                else { cur[2] = '/'; cur[3] = 0; }
            }
            continue;
        }
        if (snprintf(nxt, sizeof nxt, "%s%s%s", cur, (cur[strlen(cur) - 1] == '/' ? "" : "/"), comp) >= (int)sizeof nxt) return -1;
        if (nonexistent) {
            if (strlen(nxt) + 1 > sizeof cur) return -1;
            strcpy(cur, nxt);
            continue;
        }
        if (chroma_win_lstat(nxt, &st) != 0) {
            if (errno == ENOENT) {
                nonexistent = 1;
                strcpy(cur, nxt);
                continue;
            }
            return -1;
        }
        if (S_ISLNK(st.st_mode)) {
            char tbuf[PATH_MAX * 2];
            ssize_t rl;
            char tsegs[256][512];
            size_t nt = 0, ti = 0, rem, k;
            hops++;
            if (hops > 40) return -1;
            saw_reparse = 1;
            rl = chroma_win_readlink(nxt, tbuf, sizeof tbuf - 1);
            if (rl < 0) return -1;
            tbuf[rl] = 0;
            if (chroma_win_path_hazard(tbuf)) return -1;
            if (tbuf[0] == '/' && tbuf[1] != '/') {
                /* POSIX target: stay on the current drive. */
                char mapped[PATH_MAX * 2];
                if (snprintf(mapped, sizeof mapped, "%c:%s", cur[0], tbuf) >= (int)sizeof mapped) return -1;
                strcpy(tbuf, mapped);
            }
            if (!(isalpha((unsigned char)tbuf[0]) && tbuf[1] == ':' && (tbuf[2] == '/' || tbuf[2] == 0))) {
                /* Relative target: splice in front of the remaining components. */
            } else {
                tbuf[0] = (char)toupper((unsigned char)tbuf[0]);
                cur[0] = tbuf[0];
                cur[1] = ':';
                cur[2] = '/';
                cur[3] = 0;
                ti = 2;
            }
            while (ti < strlen(tbuf)) {
                size_t st0, sl0;
                while (tbuf[ti] == '/') ti++;
                if (!tbuf[ti]) break;
                st0 = ti;
                while (tbuf[ti] && tbuf[ti] != '/') ti++;
                sl0 = ti - st0;
                if (nt >= 256 || sl0 >= sizeof tsegs[0]) return -1;
                memcpy(tsegs[nt], tbuf + st0, sl0);
                tsegs[nt][sl0] = 0;
                nt++;
            }
            rem = tail - head;
            if (nt + rem > 256) return -1;
            if (rem > 0) memmove(&pending[nt], &pending[head], rem * sizeof pending[0]);
            for (k = 0; k < nt; k++) strcpy(pending[k], tsegs[k]);
            head = 0;
            tail = nt + rem;
            continue;
        }
        {
            wchar_t wnext[PATH_MAX * 2];
            char hostn[PATH_MAX * 2];
            char longp[PATH_MAX * 2];
            if (to_host_utf8(nxt, hostn, sizeof hostn) != 0 || utf8_to_wide(hostn, wnext, PATH_MAX * 2) != 0) return -1;
            if (long_component_path(wnext, longp, sizeof longp) == 0) {
                size_t z;
                for (z = 0; longp[z]; z++) if (longp[z] == '\\') longp[z] = '/';
                if (strlen(longp) + 1 > sizeof cur) return -1;
                strcpy(cur, longp);
            } else {
                strcpy(cur, nxt);
            }
        }
    }
    if (saw_reparse && nonexistent) return -1; /* RT-09a: refuse dangling reparse point */
    if (strlen(cur) + 1 > cap) return -1;
    strcpy(out, cur);
    return 0;
}

/* Windows path comparison: CompareStringOrdinal ignore-case. 1 equal, 0 different, -1 failed. */
static int win_ordinal_equal(const wchar_t *a, int na, const wchar_t *b, int nb) {
    int rc = CompareStringOrdinal(a, na, b, nb, TRUE);
    if (rc == 0) return -1;
    return rc == CSTR_EQUAL ? 1 : 0;
}

int chroma_win_path_inside(const char *path, const char *root) {
    char ip[PATH_MAX * 2], ir[PATH_MAX * 2];
    wchar_t wp[PATH_MAX * 2], wr[PATH_MAX * 2];
    size_t rl;
    int eq;
    if (chroma_win_identity(path, ip, sizeof ip) != 0) return -1;
    if (chroma_win_identity(root, ir, sizeof ir) != 0) return -1;
    rl = strlen(ir);
    while (rl > 3 && ir[rl - 1] == '/') ir[--rl] = 0;
    if (utf8_to_wide(ip, wp, PATH_MAX * 2) != 0) return -1;
    if (utf8_to_wide(ir, wr, PATH_MAX * 2) != 0) return -1;
    eq = win_ordinal_equal(wp, -1, wr, -1);
    if (eq < 0) return -1;
    if (eq > 0) return 1;
    {
        size_t cl = wcslen(wp);
        size_t rlw = wcslen(wr);
        if (rlw == 3 && wr[1] == L':' && wr[2] == L'/') {
            if (cl >= 3) {
                eq = win_ordinal_equal(wp, 3, wr, 3);
                if (eq < 0) return -1;
                if (eq > 0) return 1;
            }
        } else if (cl > rlw && wp[rlw] == L'/') {
            eq = win_ordinal_equal(wp, (int)rlw, wr, (int)rlw);
            if (eq < 0) return -1;
            if (eq > 0) return 1;
        }
    }
    return 0;
}

#endif /* _WIN32 */
