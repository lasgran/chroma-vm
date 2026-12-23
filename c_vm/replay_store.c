/* replay_store.c — CHROMA v0.3 durable, atomic, concurrency-safe replay store (POSIX + Windows MinGW-w64) */
#ifndef _WIN32
#if defined(__APPLE__)
/* flock/LOCK_EX are Darwin extensions; _POSIX_C_SOURCE alone hides them. */
#define _DARWIN_C_SOURCE
#endif
#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "replay_store.h"
#include "chrm.h"
#include "json_canon.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#ifdef _WIN32
#include "chroma_win.h"
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <direct.h>
#include <io.h>
typedef HANDLE lock_handle_t;
#define LOCK_INVALID INVALID_HANDLE_VALUE
#else
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>
typedef int lock_handle_t;
#define LOCK_INVALID (-1)
#endif

#define REPLAY_SCHEMA "chroma-replay-store/0.3"
static const char *REPLAY_NS[3] = {"frames", "s5_nonces", "exec_nonces"};

static void sanitize_node(const char *node_id, char *out, size_t cap) {
    size_t i = 0, o = 0;
    for (; node_id && node_id[i] && o + 1 < cap; i++) {
        unsigned char c = (unsigned char)node_id[i];
        if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            c == '.' || c == '_' || c == '-') {
            out[o++] = (char)c;
        } else {
            out[o++] = '_';
        }
    }
    if (o == 0 && cap > 4) { strcpy(out, "node"); return; }
    out[o] = 0;
}

#ifdef _WIN32
/* v0.3.6: replay store paths are UTF-8; use the wide APIs so non-ASCII paths match Python (CreateFileW). */
static wchar_t *rs_wide(const char *s) {
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, NULL, 0);
    wchar_t *w;
    if (n <= 0) return NULL;
    w = (wchar_t *)malloc((size_t)n * sizeof(wchar_t));
    if (!w) return NULL;
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, w, n) <= 0) { free(w); return NULL; }
    return w;
}
static HANDLE rs_CreateFile(const char *p, DWORD acc, DWORD share, DWORD disp) {
    wchar_t *w = rs_wide(p); HANDLE h;
    if (!w) { SetLastError(ERROR_INVALID_NAME); return INVALID_HANDLE_VALUE; }
    h = CreateFileW(w, acc, share, NULL, disp, FILE_ATTRIBUTE_NORMAL, NULL);
    free(w); return h;
}
static BOOL rs_DeleteFile(const char *p) { wchar_t *w = rs_wide(p); BOOL ok; if (!w) return FALSE; ok = DeleteFileW(w); free(w); return ok; }
static DWORD rs_GetFileAttributes(const char *p) { wchar_t *w = rs_wide(p); DWORD a; if (!w) return INVALID_FILE_ATTRIBUTES; a = GetFileAttributesW(w); free(w); return a; }
/* stat() uses the ANSI code page. Replay-store paths are UTF-8. */
static int rs_stat(const char *path, struct stat *st) {
    wchar_t *w = rs_wide(path);
    WIN32_FILE_ATTRIBUTE_DATA fad;
    DWORD err;
    if (!st) { errno = EINVAL; return -1; }
    memset(st, 0, sizeof *st);
    if (!w) { errno = EINVAL; return -1; }
    if (!GetFileAttributesExW(w, GetFileExInfoStandard, &fad)) {
        err = GetLastError();
        free(w);
        errno = (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) ? ENOENT : EINVAL;
        return -1;
    }
    free(w);
    if (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) st->st_mode = _S_IFDIR | 0777;
    else st->st_mode = _S_IFREG | 0666;
    st->st_size = ((long long)fad.nFileSizeHigh << 32) | fad.nFileSizeLow;
    return 0;
}
#define stat(path, st) rs_stat(path, st)
static BOOL rs_ReplaceFile(const char *dst, const char *src) {
    wchar_t *wd = rs_wide(dst), *ws = rs_wide(src); BOOL ok;
    if (!wd || !ws) { free(wd); free(ws); SetLastError(ERROR_INVALID_NAME); return FALSE; }
    ok = ReplaceFileW(wd, ws, NULL, 0, NULL, NULL); free(wd); free(ws); return ok;
}
static BOOL rs_MoveFileEx(const char *src, const char *dst, DWORD flags) {
    wchar_t *wd = rs_wide(dst), *ws = rs_wide(src); BOOL ok;
    if (!wd || !ws) { free(wd); free(ws); SetLastError(ERROR_INVALID_NAME); return FALSE; }
    ok = MoveFileExW(ws, wd, flags); free(wd); free(ws); return ok;
}
#endif

static void parent_dir_of(const char *path, char *out, size_t cap) {
    const char *s1 = strrchr(path, '/');
    const char *s2 = strrchr(path, '\\');
    const char *slash = s1;
    if (s2 && (!slash || s2 > slash)) slash = s2;
    if (!slash) {
        snprintf(out, cap, ".");
    } else if (slash == path) {
        snprintf(out, cap, "/");
    } else {
        size_t len = (size_t)(slash - path);
        if (len >= cap) len = cap - 1;
        memcpy(out, path, len);
        out[len] = 0;
    }
}

#ifdef _WIN32
/* v0.3.6: environment values are UTF-16 on Windows; getenv returns the ANSI code page, which loses non-ASCII. */
static const char *rs_getenv_utf8(const char *name) {
    wchar_t wname[64], *wval;
    DWORD n;
    int len;
    char *out;
    if (MultiByteToWideChar(CP_UTF8, 0, name, -1, wname, 64) <= 0) return NULL;
    n = GetEnvironmentVariableW(wname, NULL, 0);
    if (n == 0) return NULL;
    wval = (wchar_t *)malloc((size_t)n * sizeof(wchar_t));
    if (!wval) return NULL;
    if (GetEnvironmentVariableW(wname, wval, n) == 0) { free(wval); return NULL; }
    len = WideCharToMultiByte(CP_UTF8, 0, wval, -1, NULL, 0, NULL, NULL);
    out = len > 0 ? (char *)malloc((size_t)len) : NULL;
    if (out && WideCharToMultiByte(CP_UTF8, 0, wval, -1, out, len, NULL, NULL) <= 0) { free(out); out = NULL; }
    free(wval);
    return out; /* intentionally not freed: lives for the process, like getenv */
}
#define RS_GETENV(n) rs_getenv_utf8(n)
static int rs_mkdir(const char *p) {
    wchar_t *w = rs_wide(p);
    int rc;
    if (!w) { errno = EINVAL; return -1; }
    rc = _wmkdir(w);
    free(w);
    return rc;
}
#else
#define RS_GETENV(n) getenv(n)
#endif

char *replay_default_path(const char *node_id, char *err, size_t errcap) {
    char safe[128];
    const char *env = RS_GETENV("CHROMA_REPLAY_STORE");
    char *res;
    size_t need;
    sanitize_node(node_id, safe, sizeof safe);

    if (env && env[0]) {
        struct stat st;
        size_t elen = strlen(env);
        int is_dir = (env[elen - 1] == '/' || env[elen - 1] == '\\') || (stat(env, &st) == 0 && S_ISDIR(st.st_mode));
        if (is_dir) {
            need = elen + strlen(safe) + 32;
            res = (char *)malloc(need);
            if (!res) { snprintf(err, errcap, "REPLAY_STORE_ERROR:OOM"); return NULL; }
            if (env[elen - 1] == '/' || env[elen - 1] == '\\') snprintf(res, need, "%sreplay-%s.json", env, safe);
            else snprintf(res, need, "%s/replay-%s.json", env, safe);
            return res;
        }
        res = (char *)malloc(elen + 1);
        if (!res) { snprintf(err, errcap, "REPLAY_STORE_ERROR:OOM"); return NULL; }
        memcpy(res, env, elen + 1);
        return res;
    }

    {
        const char *home = RS_GETENV("HOME");
        char dirbuf[1024];
#ifdef _WIN32
        if (!home || !home[0]) home = RS_GETENV("USERPROFILE");
#endif
        if (!home || !home[0]) {
            snprintf(err, errcap, "REPLAY_STORE_ERROR:HOME_UNSET");
            return NULL;
        }
        snprintf(dirbuf, sizeof dirbuf, "%s/.chroma", home);
#ifdef _WIN32
        if (rs_mkdir(dirbuf) != 0 && errno != EEXIST) {
            snprintf(err, errcap, "REPLAY_STORE_ERROR:CANNOT_CREATE_DEFAULT_DIR:%s", strerror(errno));
            return NULL;
        }
#else
        if (mkdir(dirbuf, 0700) != 0 && errno != EEXIST) {
            snprintf(err, errcap, "REPLAY_STORE_ERROR:CANNOT_CREATE_DEFAULT_DIR:%s", strerror(errno));
            return NULL;
        }
#endif
        need = strlen(dirbuf) + strlen(safe) + 32;
        res = (char *)malloc(need);
        if (!res) { snprintf(err, errcap, "REPLAY_STORE_ERROR:OOM"); return NULL; }
        snprintf(res, need, "%s/replay-%s.json", dirbuf, safe);
        return res;
    }
}

static lock_handle_t open_and_lock(const char *path, char *err, size_t errcap) {
    char pdir[1024], lockp[1100];
    struct stat st;
    parent_dir_of(path, pdir, sizeof pdir);
    if (stat(pdir, &st) != 0 || !S_ISDIR(st.st_mode)) {
        snprintf(err, errcap, "REPLAY_STORE_ERROR:PARENT_MISSING:%s", pdir);
        return LOCK_INVALID;
    }
    if (stat(path, &st) == 0 && S_ISDIR(st.st_mode)) {
        snprintf(err, errcap, "REPLAY_STORE_ERROR:PATH_IS_DIR:%s", path);
        return LOCK_INVALID;
    }
    if (snprintf(lockp, sizeof lockp, "%s.lock", path) >= (int)sizeof lockp) {
        snprintf(err, errcap, "REPLAY_STORE_ERROR:PATH_TOO_LONG");
        return LOCK_INVALID;
    }
#ifdef _WIN32
    {
        HANDLE h = rs_CreateFile(lockp, GENERIC_READ | GENERIC_WRITE,
                               FILE_SHARE_READ | FILE_SHARE_WRITE, OPEN_ALWAYS);
        OVERLAPPED ov;
        if (h == INVALID_HANDLE_VALUE) {
            snprintf(err, errcap, "REPLAY_STORE_ERROR:LOCK_OPEN_FAILED:%lu", (unsigned long)GetLastError());
            return LOCK_INVALID;
        }
        memset(&ov, 0, sizeof ov);
        if (!LockFileEx(h, LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &ov)) {
            snprintf(err, errcap, "REPLAY_STORE_ERROR:LOCK_FAILED:%lu", (unsigned long)GetLastError());
            CloseHandle(h);
            return LOCK_INVALID;
        }
        return h;
    }
#else
    {
        int fd = open(lockp, O_CREAT | O_RDWR, 0600);
        if (fd < 0) {
            snprintf(err, errcap, "REPLAY_STORE_ERROR:LOCK_OPEN_FAILED:%s", strerror(errno));
            return LOCK_INVALID;
        }
        if (flock(fd, LOCK_EX) != 0) {
            snprintf(err, errcap, "REPLAY_STORE_ERROR:LOCK_FAILED:%s", strerror(errno));
            close(fd);
            return LOCK_INVALID;
        }
        return fd;
    }
#endif
}

static void unlock_and_close(lock_handle_t h) {
#ifdef _WIN32
    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    UnlockFileEx(h, 0, 1, 0, &ov);
    CloseHandle(h);
#else
    flock(h, LOCK_UN);
    close(h);
#endif
}

static js_val *make_empty_store(void) {
    js_val *o = js_new(JS_OBJ);
    int i;
    js_obj_set(o, "schema", js_cstr(REPLAY_SCHEMA));
    for (i = 0; i < 3; i++) js_obj_set(o, REPLAY_NS[i], js_new(JS_OBJ));
    return o;
}

static js_val *read_store_locked(const char *path, char *err, size_t errcap) {
    struct stat st;
    uint8_t *raw;
    size_t len = 0;
    js_val *v;
    const js_val *sch, *frames;
    char jerr[128];
    int i;
    size_t j;

    if (stat(path, &st) != 0) {
        if (errno == ENOENT) return make_empty_store();
        snprintf(err, errcap, "REPLAY_STORE_ERROR:STAT_FAILED:%s", strerror(errno));
        return NULL;
    }
    if (st.st_size == 0) {
        snprintf(err, errcap, "REPLAY_STORE_ERROR:CORRUPT_EMPTY_FILE");
        return NULL;
    }
#ifdef _WIN32
    {
        HANDLE h = rs_CreateFile(path, GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, OPEN_EXISTING);
        LARGE_INTEGER sz;
        DWORD got = 0;
        if (h == INVALID_HANDLE_VALUE) {
            snprintf(err, errcap, "REPLAY_STORE_ERROR:READ_FAILED");
            return NULL;
        }
        if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 0 || sz.QuadPart > 64 * 1024 * 1024) {
            CloseHandle(h);
            snprintf(err, errcap, "REPLAY_STORE_ERROR:READ_FAILED");
            return NULL;
        }
        len = (size_t)sz.QuadPart;
        raw = (uint8_t *)malloc(len + 1);
        if (!raw) {
            CloseHandle(h);
            snprintf(err, errcap, "REPLAY_STORE_ERROR:OOM");
            return NULL;
        }
        if (len && (!ReadFile(h, raw, (DWORD)len, &got, NULL) || got != (DWORD)len)) {
            free(raw);
            CloseHandle(h);
            snprintf(err, errcap, "REPLAY_STORE_ERROR:READ_FAILED");
            return NULL;
        }
        CloseHandle(h);
        raw[len] = 0;
    }
#else
    raw = read_file(path, &len);
    if (!raw) {
        snprintf(err, errcap, "REPLAY_STORE_ERROR:READ_FAILED");
        return NULL;
    }
#endif
    v = utf8_valid(raw, len) ? js_parse((const char *)raw, len, jerr, sizeof jerr) : NULL; /* memoria F04 */
    free(raw);
    if (!v || v->type != JS_OBJ) {
        js_free(v);
        snprintf(err, errcap, "REPLAY_STORE_ERROR:CORRUPT_JSON");
        return NULL;
    }
    sch = js_obj_get(v, "schema");
    if (!sch || sch->type != JS_STR || strcmp(sch->s, REPLAY_SCHEMA) != 0) {
        js_free(v);
        snprintf(err, errcap, "REPLAY_STORE_ERROR:BAD_SCHEMA");
        return NULL;
    }
    /* Validate frames: { id: { "expires_at_ms": int, "state": "reserved"|"completed" } } */
    frames = js_obj_get(v, "frames");
    if (!frames || frames->type != JS_OBJ) {
        js_free(v);
        snprintf(err, errcap, "REPLAY_STORE_ERROR:BAD_NAMESPACE:frames");
        return NULL;
    }
    for (j = 0; j < frames->m; j++) {
        const js_val *ent = frames->members[j].val;
        const js_val *ev, *sv;
        if (!frames->members[j].key[0] || !ent || ent->type != JS_OBJ) {
            js_free(v); snprintf(err, errcap, "REPLAY_STORE_ERROR:BAD_ENTRY:frames"); return NULL;
        }
        ev = js_obj_get(ent, "expires_at_ms");
        sv = js_obj_get(ent, "state");
        if (!ev || ev->type != JS_INT || ev->i < 0) {
            js_free(v); snprintf(err, errcap, "REPLAY_STORE_ERROR:BAD_EXPIRY:frames"); return NULL;
        }
        if (!sv || sv->type != JS_STR || (strcmp(sv->s, "reserved") != 0 && strcmp(sv->s, "completed") != 0)) {
            js_free(v); snprintf(err, errcap, "REPLAY_STORE_ERROR:BAD_STATE:frames"); return NULL;
        }
    }
    for (i = 1; i < 3; i++) {
        const js_val *m = js_obj_get(v, REPLAY_NS[i]);
        if (!m || m->type != JS_OBJ) {
            js_free(v);
            snprintf(err, errcap, "REPLAY_STORE_ERROR:BAD_NAMESPACE:%s", REPLAY_NS[i]);
            return NULL;
        }
        for (j = 0; j < m->m; j++) {
            const js_val *ev = m->members[j].val;
            if (!m->members[j].key[0] || !ev || ev->type != JS_INT || ev->i < 0) {
                js_free(v);
                snprintf(err, errcap, "REPLAY_STORE_ERROR:BAD_EXPIRY:%s", REPLAY_NS[i]);
                return NULL;
            }
        }
    }
    return v;
}

static int write_store_locked(const char *path, const js_val *store, char *err, size_t errcap) {
    char pdir[1024], tmpp[1152];
    char *canon;
    size_t clen;
    static unsigned seq = 0;

    parent_dir_of(path, pdir, sizeof pdir);
    seq++;
#ifdef _WIN32
    if (snprintf(tmpp, sizeof tmpp, "%s.tmp.%lu.%u", path, (unsigned long)GetCurrentProcessId(), seq) >= (int)sizeof tmpp) {
        snprintf(err, errcap, "REPLAY_STORE_ERROR:TMP_PATH_TOO_LONG");
        return -1;
    }
    canon = js_canon_str(store);
    clen = strlen(canon);
    {
        HANDLE h = rs_CreateFile(tmpp, GENERIC_WRITE, 0, CREATE_NEW);
        DWORD written = 0;
        if (h == INVALID_HANDLE_VALUE) {
            free(canon);
            snprintf(err, errcap, "REPLAY_STORE_ERROR:WRITE_OPEN_FAILED:%lu", (unsigned long)GetLastError());
            return -1;
        }
        if (!WriteFile(h, canon, (DWORD)clen, &written, NULL) || written != (DWORD)clen) {
            DWORD e = GetLastError();
            CloseHandle(h);
            rs_DeleteFile(tmpp);
            free(canon);
            snprintf(err, errcap, "REPLAY_STORE_ERROR:WRITE_FAILED:%lu", (unsigned long)e);
            return -1;
        }
        free(canon);
        if (!FlushFileBuffers(h)) {
            DWORD e = GetLastError();
            CloseHandle(h);
            rs_DeleteFile(tmpp);
            snprintf(err, errcap, "REPLAY_STORE_ERROR:FSYNC_FAILED:%lu", (unsigned long)e);
            return -1;
        }
        CloseHandle(h);
        {
            DWORD attr = rs_GetFileAttributes(path);
            BOOL replaced;
            if (attr != INVALID_FILE_ATTRIBUTES) {
                replaced = rs_ReplaceFile(path, tmpp);
            } else {
                replaced = rs_MoveFileEx(tmpp, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
            }
            if (!replaced) {
                DWORD e = GetLastError();
                /* v0.3.6: ReplaceFile can fail after the old store is already gone (1176/1177). Never delete the
                 * temp file while it is the only copy; if the store is missing, put the temp file in its place. */
                if (rs_GetFileAttributes(path) == INVALID_FILE_ATTRIBUTES && rs_GetFileAttributes(tmpp) != INVALID_FILE_ATTRIBUTES) {
                    rs_MoveFileEx(tmpp, path, MOVEFILE_WRITE_THROUGH);
                } else if (rs_GetFileAttributes(path) != INVALID_FILE_ATTRIBUTES) {
                    rs_DeleteFile(tmpp);
                }
                snprintf(err, errcap, "REPLAY_STORE_ERROR:RENAME_FAILED:%lu", (unsigned long)e);
                return -1;
            }
        }
    }
    return 0;
#else
    {
        size_t off = 0;
        int fd, dfd;
        if (snprintf(tmpp, sizeof tmpp, "%s.tmp.%ld.%u", path, (long)getpid(), seq) >= (int)sizeof tmpp) {
            snprintf(err, errcap, "REPLAY_STORE_ERROR:TMP_PATH_TOO_LONG");
            return -1;
        }
        canon = js_canon_str(store);
        clen = strlen(canon);
        fd = open(tmpp, O_CREAT | O_EXCL | O_WRONLY, 0600);
        if (fd < 0) {
            free(canon);
            snprintf(err, errcap, "REPLAY_STORE_ERROR:WRITE_OPEN_FAILED:%s", strerror(errno));
            return -1;
        }
        while (off < clen) {
            ssize_t w = write(fd, canon + off, clen - off);
            if (w <= 0) {
                int e = errno;
                close(fd);
                unlink(tmpp);
                free(canon);
                snprintf(err, errcap, "REPLAY_STORE_ERROR:WRITE_FAILED:%s", strerror(e));
                return -1;
            }
            off += (size_t)w;
        }
        free(canon);
        if (fsync(fd) != 0) {
            int e = errno;
            close(fd);
            unlink(tmpp);
            snprintf(err, errcap, "REPLAY_STORE_ERROR:FSYNC_FAILED:%s", strerror(e));
            return -1;
        }
        if (close(fd) != 0) {
            int e = errno;
            unlink(tmpp);
            snprintf(err, errcap, "REPLAY_STORE_ERROR:CLOSE_FAILED:%s", strerror(e));
            return -1;
        }
        if (rename(tmpp, path) != 0) {
            int e = errno;
            unlink(tmpp);
            snprintf(err, errcap, "REPLAY_STORE_ERROR:RENAME_FAILED:%s", strerror(e));
            return -1;
        }
        dfd = open(pdir, O_RDONLY);
        if (dfd >= 0) {
            (void)fsync(dfd);
            close(dfd);
        }
    }
    return 0;
#endif
}

int replay_store_check_health(const char *path, char *err, size_t errcap) {
    char pdir[1024];
    struct stat st;
    lock_handle_t lh;
    js_val *v;
    int rc = 0;

    if (!path || !path[0]) {
        snprintf(err, errcap, "REPLAY_STORE_ERROR:MISSING_PATH");
        return -1;
    }
    lh = open_and_lock(path, err, errcap);
    if (lh == LOCK_INVALID) return -1;

    parent_dir_of(path, pdir, sizeof pdir);
#ifndef _WIN32
    if (access(pdir, W_OK) != 0) {
        snprintf(err, errcap, "REPLAY_STORE_ERROR:DIR_UNWRITABLE:%s", pdir);
        rc = -1;
        goto done;
    }
#endif
    v = read_store_locked(path, err, errcap);
    if (!v) { rc = -1; goto done; }

    if (stat(path, &st) != 0 && errno == ENOENT) {
        if (write_store_locked(path, v, err, errcap) != 0) rc = -1;
    }
#ifndef _WIN32
    else if (access(path, R_OK) != 0) {
        snprintf(err, errcap, "REPLAY_STORE_ERROR:FILE_UNREADABLE:%s", path);
        rc = -1;
    }
#endif
    js_free(v);
done:
    unlock_and_close(lh);
    return rc;
}

int replay_store_check_and_record(const char *path, const replay_entry *entries, size_t n_entries,
                                  int64_t now_ms, char *err, size_t errcap) {
    lock_handle_t lh;
    js_val *v = NULL, *clean = NULL;
    size_t i, j;
    int rc = 0;

    if (!path || !path[0]) {
        snprintf(err, errcap, "REPLAY_STORE_ERROR:MISSING_PATH");
        return -1;
    }
    lh = open_and_lock(path, err, errcap);
    if (lh == LOCK_INVALID) return -1;

    v = read_store_locked(path, err, errcap);
    if (!v) { rc = -1; goto done; }

    for (i = 0; i < n_entries; i++) {
        const js_val *ns_obj = js_obj_get(v, entries[i].ns);
        const js_val *existing;
        if (!ns_obj || ns_obj->type != JS_OBJ) {
            snprintf(err, errcap, "REPLAY_STORE_ERROR:INVALID_NS:%s", entries[i].ns);
            rc = -1;
            goto done;
        }
        for (j = 0; j < i; j++) {
            if (strcmp(entries[j].ns, entries[i].ns) == 0 &&
                strcmp(entries[j].key, entries[i].key) == 0) {
                snprintf(err, errcap, "%s", entries[i].replay_err);
                rc = 1;
                goto done;
            }
        }
        existing = js_obj_get(ns_obj, entries[i].key);
        if (strcmp(entries[i].ns, "frames") == 0) {
            if (existing && existing->type == JS_OBJ) {
                const js_val *ev = js_obj_get(existing, "expires_at_ms");
                if (ev && ev->type == JS_INT && ev->i >= now_ms) {
                    snprintf(err, errcap, "%s", entries[i].replay_err);
                    rc = 1;
                    goto done;
                }
            }
        } else {
            if (existing && existing->type == JS_INT && existing->i >= now_ms) {
                snprintf(err, errcap, "%s", entries[i].replay_err);
                rc = 1;
                goto done;
            }
        }
    }

    clean = make_empty_store();
    {
        const js_val *old_f = js_obj_get(v, "frames");
        js_val *new_f = (js_val *)js_obj_get(clean, "frames");
        for (j = 0; j < old_f->m; j++) {
            const js_val *ev = js_obj_get(old_f->members[j].val, "expires_at_ms");
            if (ev && ev->type == JS_INT && ev->i >= now_ms) {
                js_obj_set(new_f, old_f->members[j].key, js_clone(old_f->members[j].val));
            }
        }
    }
    for (i = 1; i < 3; i++) {
        const js_val *old_ns = js_obj_get(v, REPLAY_NS[i]);
        js_val *new_ns = (js_val *)js_obj_get(clean, REPLAY_NS[i]);
        for (j = 0; j < old_ns->m; j++) {
            if (old_ns->members[j].val->i >= now_ms) {
                js_obj_set(new_ns, old_ns->members[j].key, js_int(old_ns->members[j].val->i));
            }
        }
    }
    for (i = 0; i < n_entries; i++) {
        js_val *new_ns = (js_val *)js_obj_get(clean, entries[i].ns);
        if (strcmp(entries[i].ns, "frames") == 0) {
            js_val *ent = js_new(JS_OBJ);
            js_obj_set(ent, "expires_at_ms", js_int(entries[i].expires_at_ms));
            js_obj_set(ent, "state", js_cstr("reserved"));
            js_obj_set(new_ns, entries[i].key, ent);
        } else {
            js_obj_set(new_ns, entries[i].key, js_int(entries[i].expires_at_ms));
        }
    }

    if (write_store_locked(path, clean, err, errcap) != 0) rc = -1;

done:
    js_free(clean);
    js_free(v);
    unlock_and_close(lh);
    return rc;
}

int replay_store_mark_completed(const char *path, const char *frame_id, int64_t now_ms, char *err, size_t errcap) {
    lock_handle_t lh;
    js_val *v = NULL;
    js_val *frames, *ent;
    int rc = 0;

    if (!path || !path[0] || !frame_id || !frame_id[0]) return 0;
    lh = open_and_lock(path, err, errcap);
    if (lh == LOCK_INVALID) return -1;

    v = read_store_locked(path, err, errcap);
    if (!v) { rc = -1; goto done; }

    frames = (js_val *)js_obj_get(v, "frames");
    ent = frames ? (js_val *)js_obj_get(frames, frame_id) : NULL;
    if (ent && ent->type == JS_OBJ) {
        (void)now_ms;
        js_obj_set(ent, "state", js_cstr("completed"));
        if (write_store_locked(path, v, err, errcap) != 0) rc = -1;
    }
done:
    js_free(v);
    unlock_and_close(lh);
    return rc;
}
