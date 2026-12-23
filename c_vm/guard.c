/* guard.c - CHROMA v0.3.8 EXEC guard: per-command flag table, path positionals, per-file content binding.
 * Twin of chroma_lang/guard.py; error codes are part of the parity contract. */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#endif
#include "guard.h"
#include "sha256.h"
#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include "chroma_win.h"
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#endif

#define BELIEF_MIN_F_BPS 9000L
#define BELIEF_MIN_C_BPS 8000L

int guard_bare_name(const char *s) {
    size_t i;
    if (!s || !((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= '0' && s[0] <= '9'))) return 0;
    for (i = 1; s[i]; i++) {
        char c = s[i];
        if (i >= 64 || !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-')) return 0;
    }
    return 1;
}

static int in_list(const char *s, const char *const *list) {
    size_t i;
    for (i = 0; list[i]; i++) if (strcmp(s, list[i]) == 0) return 1;
    return 0;
}

int guard_is_delete(const char *cmd) { return strcmp(cmd, "rm") == 0; }

int guard_is_refused_destructive(const char *cmd) {
    static const char *const R[] = {
        "rmdir", "unlink", "del", "erase", "rd", "shred", "truncate", "srm", "rimraf", "deltree", "rmtree",
        "remove-item", "ri", "mkfs", "format", "mv", "move", "ren", "rename", "cp", "copy", "xcopy", "robocopy",
        "rsync", "dd", "tee", "install", "ln", "find", NULL };
    return in_list(cmd, R);
}

typedef struct {
    const char *name;
    const char *flags;      /* single-letter flags without value */
    const char *val_int;    /* letters taking a number */
    const char *val_list;   /* letters taking a field list */
    const char *val_delim;  /* letters taking one delimiter byte */
    int first_literal;      /* first positional is a literal (grep pattern) */
    int rest_literal;       /* positionals are literals by default */
} cmd_spec;

static const cmd_spec SPECS[] = {
    { "cat", "AbeEnstTv", "", "", "", 0, 0 },
    { "ls", "laAh1trSRdisFngo", "", "", "", 0, 0 },
    { "head", "qvz", "nc", "", "", 0, 0 },
    { "tail", "qvz", "nc", "", "", 0, 0 },
    { "wc", "lwcmL", "", "", "", 0, 0 },
    { "stat", "t", "", "", "", 0, 0 },
    { "grep", "invclLwxohHqsEFr", "mABC", "", "", 1, 0 },
    { "diff", "uqiwbBNs", "U", "", "", 0, 0 },
    { "cmp", "lsb", "", "", "", 0, 0 },
    { "cut", "s", "", "fcb", "d", 0, 0 },
    { "tr", "dsc", "", "", "", 0, 1 },
    { "md5sum", "btz", "", "", "", 0, 0 },
    { "sha256sum", "btz", "", "", "", 0, 0 },
    { "pwd", "LP", "", "", "", 0, 1 },
    { "uname", "asrmnopv", "", "", "", 0, 1 },
    { "id", "ugnGr", "", "", "", 0, 1 },
    { "whoami", "", "", "", "", 0, 1 },
    { "basename", "az", "", "", "", 0, 1 },
    { "dirname", "z", "", "", "", 0, 1 },
    { "realpath", "emqsz", "", "", "", 0, 0 },
    { "readlink", "femnqz", "", "", "", 0, 0 },
    { "test", "fderwxshLnz", "", "", "", 0, 0 },
    { "echo", "neE", "", "", "", 0, 1 },
    { "printf", "", "", "", "", 0, 1 },
    { "true", "", "", "", "", 0, 1 },
    { "false", "", "", "", "", 0, 1 },
    { "sleep", "", "", "", "", 0, 1 },
    { "verify", "", "", "", "", 0, 1 },
    { "verify_lnx", "", "", "", "", 0, 1 },
    { "verify_win", "", "", "", "", 0, 1 },
    { "read_doc", "", "", "", "", 0, 0 },
    { NULL, NULL, NULL, NULL, NULL, 0, 0 }
};

static const char *const TEST_WORDS[] = { "-eq", "-ne", "-lt", "-le", "-gt", "-ge", "-nt", "-ot", "-ef", NULL };

static int list_has(char *const *list, size_t n, const char *s, size_t len) {
    size_t i;
    for (i = 0; i < n; i++) if (strlen(list[i]) == len && memcmp(list[i], s, len) == 0) return 1;
    return 0;
}

static int value_ok(char kind, const char *v) {
    size_t i, n = strlen(v);
    if (kind == 'i') {
        if (n < 1 || n > 9) return 0;
        for (i = 0; i < n; i++) if (v[i] < '0' || v[i] > '9') return 0;
        return 1;
    }
    if (kind == 'l') {
        if (n < 1 || n > 64) return 0;
        for (i = 0; i < n; i++) if (!strchr("0123456789,-", v[i])) return 0;
        return 1;
    }
    return n == 1 && v[0] != '/';
}

int guard_classify(const char *cmd, const js_val *argv, const cmd_policy *cp,
                   guard_path *paths, size_t *n_paths, int *recursive,
                   const char **code, char *det, size_t detcap) {
    const cmd_spec *spec = NULL;
    size_t i, k, pos = 0;
    int ended = 0;
    int has_allowed = cp && cp->has_allowed_flags && !guard_is_delete(cmd); /* no policy can add -r / -f to rm */
    for (k = 0; SPECS[k].name; k++) if (strcmp(SPECS[k].name, cmd) == 0) { spec = &SPECS[k]; break; }
    *n_paths = 0;
    *recursive = 0;
#define DENY(t) do { *code = "ERR_EXEC_FLAG_DENIED"; snprintf(det, detcap, "flag '%.200s' not allowed for %.64s", (t), cmd); return -1; } while (0)
#define ADD_PATH(ix, pl) do { if (*n_paths >= GUARD_MAX_PATHS) { *code = "ERR_EXEC_FLAG_DENIED"; snprintf(det, detcap, "too many path args"); return -1; } \
        paths[*n_paths].idx = (int)(ix); paths[*n_paths].prefix = (pl); (*n_paths)++; } while (0)
    for (i = 1; i < argv->n; i++) {
        const char *tok = argv->items[i]->type == JS_STR ? argv->items[i]->s : "";
        if (!ended && strcmp(tok, "--") == 0) { ended = 1; continue; }
        if (!ended && tok[0] == '-' && tok[1]) {
            size_t j;
            if (!spec) {
                const char *eq = strchr(tok, '=');
                size_t nlen = eq ? (size_t)(eq - tok) : strlen(tok);
                if (tok[1] == '-') {
                    if (!has_allowed || !list_has(cp->allowed_flags, cp->n_allowed_flags, tok, nlen)) DENY(tok);
                    if (eq) ADD_PATH(i, nlen + 1);
                } else {
                    if (eq) DENY(tok);
                    for (j = 1; tok[j]; j++) {
                        char f[2];
                        if ((unsigned char)tok[j] >= 128) DENY(tok);
                        f[0] = '-'; f[1] = tok[j];
                        if (!has_allowed || !list_has(cp->allowed_flags, cp->n_allowed_flags, f, 2)) DENY(tok);
                    }
                }
                continue;
            }
            if (strcmp(cmd, "test") == 0 && in_list(tok, TEST_WORDS)) {
                if (has_allowed && !list_has(cp->allowed_flags, cp->n_allowed_flags, tok, strlen(tok))) DENY(tok);
                continue;
            }
            if (tok[1] == '-') DENY(tok);
            for (j = 1; tok[j]; j++) {
                char ch = tok[j], f[2];
                char kind = 0;
                f[0] = '-'; f[1] = ch;
                if (has_allowed && !list_has(cp->allowed_flags, cp->n_allowed_flags, f, 2)) DENY(tok);
                if (strchr(spec->val_int, ch)) kind = 'i';
                else if (strchr(spec->val_list, ch)) kind = 'l';
                else if (strchr(spec->val_delim, ch)) kind = 'd';
                if (kind) {
                    const char *val = tok + j + 1;
                    if (!*val) {
                        if (i + 1 >= argv->n) DENY(tok);
                        i++;
                        val = argv->items[i]->type == JS_STR ? argv->items[i]->s : "";
                    }
                    if (!value_ok(kind, val)) DENY(tok);
                    break;
                }
                if (!strchr(spec->flags, ch)) DENY(tok);
                if (ch == 'r' && strcmp(cmd, "grep") == 0) *recursive = 1;
            }
            continue;
        }
        {
            int is_path = 1;
            const char *declared = (cp && pos < cp->n_arg_kinds) ? cp->arg_kinds[pos] : NULL;
            if (guard_is_delete(cmd)) {
                is_path = 1;
            } else if (!spec) {
                is_path = !declared || strcmp(declared, "path") == 0;
            } else {
                int base_literal = (spec->first_literal && pos == 0) ? 1 : spec->rest_literal;
                is_path = !base_literal || (declared && strcmp(declared, "path") == 0); /* built-ins: policy only tightens */
            }
            if (is_path) ADD_PATH(i, 0);
            pos++;
        }
    }
    return 0;
#undef DENY
#undef ADD_PATH
}

int guard_needs_path(const char *cmd, int recursive, size_t n_paths) {
    return n_paths == 0 && (strcmp(cmd, "ls") == 0 || (strcmp(cmd, "grep") == 0 && recursive));
}

/* SHA-256 of a regular file, never following a final symlink and never blocking on a FIFO. 0 = ok. */
int guard_sha256_file(const char *path, char out[65]) {
    sha256_ctx h;
    uint8_t buf[65536], dg[SHA256_DIGEST_LEN];
#ifdef _WIN32
    HANDLE f;
    BY_HANDLE_FILE_INFORMATION info;
    wchar_t wpath[32768];
    DWORD got = 0;
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, wpath, 32768) <= 0) return -1;
    f = CreateFileW(wpath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (f == INVALID_HANDLE_VALUE) return -1;
    if (GetFileType(f) != FILE_TYPE_DISK || !GetFileInformationByHandle(f, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) {
        CloseHandle(f);
        return -1;
    }
    sha256_init(&h);
    for (;;) {
        if (!ReadFile(f, buf, (DWORD)sizeof buf, &got, NULL)) { CloseHandle(f); return -1; }
        if (got == 0) break;
        sha256_update(&h, buf, got);
    }
    CloseHandle(f);
#else
    struct stat st;
    int fd;
    ssize_t n;
    if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode)) return -1;
    fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return -1;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); return -1; }
    sha256_init(&h);
    for (;;) {
        n = read(fd, buf, sizeof buf);
        if (n < 0) { close(fd); return -1; }
        if (n == 0) break;
        sha256_update(&h, buf, (size_t)n);
    }
    close(fd);
#endif
    sha256_final(&h, dg);
    hex_encode(dg, SHA256_DIGEST_LEN, out);
    return 0;
}

static int path_exists_non_dir(const char *p) {
#ifdef _WIN32
    wchar_t wpath[32768];
    DWORD a;
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, p, -1, wpath, 32768) <= 0) return 1;
    a = GetFileAttributesW(wpath);
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
#else
    struct stat st;
    if (lstat(p, &st) != 0) return 0;
    if (stat(p, &st) != 0) return 1;
    return !S_ISDIR(st.st_mode);
#endif
}

const char *guard_check_targets(const js_val *token, const js_val *argv, const guard_path *paths, size_t n_paths, int must_bind) {
    const js_val *sch = js_obj_get(token, "schema");
    const js_val *targets = NULL;
    size_t t, k;
    if (sch && sch->type == JS_STR && strcmp(sch->s, "chroma-owner-approval/0.4") == 0) targets = js_obj_get(token, "targets");
    for (t = 0; targets && t < targets->n; t++) {
        int64_t idx = js_obj_get(targets->items[t], "arg_index")->i;
        for (k = 0; k < n_paths && paths[k].idx != idx; k++) {}
        if (k == n_paths) return "OWNER_APPROVAL_BAD_TARGETS";
    }
    for (k = 0; k < n_paths; k++) {
        const char *p = argv->items[paths[k].idx]->s + paths[k].prefix;
        int is_signed = 0;
        for (t = 0; targets && t < targets->n; t++)
            if (js_obj_get(targets->items[t], "arg_index")->i == paths[k].idx) is_signed = 1;
        if (is_signed) continue;
        if (must_bind == 2 || (must_bind == 1 && p[0] && strcmp(p, "-") != 0 && path_exists_non_dir(p)))
            return "OWNER_APPROVAL_CONTENT_BINDING_REQUIRED";
    }
    /* signed targets in argv order */
    for (k = 0; k < n_paths; k++) {
        const char *p = argv->items[paths[k].idx]->s + paths[k].prefix;
        for (t = 0; targets && t < targets->n; t++) {
            char got[65];
            if (js_obj_get(targets->items[t], "arg_index")->i != paths[k].idx) continue;
            if (guard_sha256_file(p, got) != 0) return "OWNER_APPROVAL_TARGET_UNREADABLE";
            if (strcmp(got, js_obj_get(targets->items[t], "sha256")->s) != 0) return "OWNER_APPROVAL_TARGET_CONTENT_MISMATCH";
        }
    }
    return NULL;
}

static int belief_num(const js_val *v, double *out) {
    char *end = NULL;
    if (!v) return 0;
    if (v->type == JS_INT) { *out = (double)v->i; return 1; }
    if (v->type == JS_NUM_RAW && v->s && v->s[0]) {
        *out = strtod(v->s, &end);
        return end && *end == '\0' && isfinite(*out);
    }
    return 0;
}

int guard_belief_is_true(const js_val *b) {
    long f = -1, c = -1;
    if (!b) return 0;
    if (b->type == JS_STR) {
        static const char T[] = "true", U[] = "TRUE";
        size_t i;
        if (b->slen != 4) return 0;
        for (i = 0; i < 4; i++) if (b->s[i] != T[i] && b->s[i] != U[i]) return 0;
        return 1;
    }
    if (b->type == JS_ARR && b->n == 2) {
        double ff = 0, cc = 0;
        if (!belief_num(b->items[0], &ff) || !belief_num(b->items[1], &cc)) return 0;
        if (!(ff >= 0.0 && ff <= 1.0 && cc >= 0.0 && cc <= 1.0)) return 0;
        f = lrint(ff * 10000.0);
        c = lrint(cc * 10000.0);
        if (c > 9999) c = 9999;
    } else if (b->type == JS_OBJ) {
        const js_val *jf = js_obj_get(b, "f_bps"), *jc = js_obj_get(b, "c_bps");
        if (!jf || !jc || jf->type != JS_INT || jc->type != JS_INT) return 0;
        if (jf->i < 0 || jf->i > 10000 || jc->i < 0 || jc->i > 9999) return 0;
        f = (long)jf->i;
        c = (long)jc->i;
    }
    return f >= BELIEF_MIN_F_BPS && c >= BELIEF_MIN_C_BPS;
}
