/* chrm.c — .chrm decoder, static verifier and EXEC template guards (twin of isa.py) */
#include "chrm.h"
#include "guard.h"
#include "sha256.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include "uni_norm.h"

uint16_t rd_u16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
int16_t rd_i16(const uint8_t *p) { return (int16_t)rd_u16(p); }
static uint32_t rd_u32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

#ifdef _WIN32
#include <windows.h>
/* Paths are UTF-8. fopen uses the ANSI code page, so file I/O goes through the wide APIs. */
static wchar_t *chrm_path_wide(const char *path) {
    int n;
    wchar_t *w;
    if (!path) return NULL;
    n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, NULL, 0);
    if (n <= 0) return NULL;
    w = (wchar_t *)malloc((size_t)n * sizeof(wchar_t));
    if (!w) return NULL;
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, w, n) <= 0) {
        free(w);
        return NULL;
    }
    return w;
}
#endif

uint8_t *read_file(const char *path, size_t *len) {
#ifdef _WIN32
    wchar_t *w = chrm_path_wide(path);
    HANDLE h;
    LARGE_INTEGER sz;
    uint8_t *buf;
    DWORD got = 0;
    if (!w) return NULL;
    h = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    free(w);
    if (h == INVALID_HANDLE_VALUE) return NULL;
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 0 || sz.QuadPart > 64 * 1024 * 1024) {
        CloseHandle(h);
        return NULL;
    }
    buf = (uint8_t *)malloc((size_t)sz.QuadPart + 1);
    if (!buf) { CloseHandle(h); return NULL; }
    if (sz.QuadPart > 0 && (!ReadFile(h, buf, (DWORD)sz.QuadPart, &got, NULL) || got != (DWORD)sz.QuadPart)) {
        free(buf);
        CloseHandle(h);
        return NULL;
    }
    CloseHandle(h);
    buf[sz.QuadPart] = 0;
    *len = (size_t)sz.QuadPart;
    return buf;
#else
    FILE *f = fopen(path, "rb");
    uint8_t *buf;
    long sz;
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    sz = ftell(f);
    if (sz < 0) { fclose(f); return NULL; }
    rewind(f);
    buf = (uint8_t *)malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return NULL; }
    if (sz > 0 && fread(buf, 1, (size_t)sz, f) != (size_t)sz) { free(buf); fclose(f); return NULL; }
    fclose(f);
    buf[sz] = 0;
    *len = (size_t)sz;
    return buf;
#endif
}

int write_file(const char *path, const void *data, size_t len) {
#ifdef _WIN32
    wchar_t *w = chrm_path_wide(path);
    HANDLE h;
    DWORD wrote = 0;
    if (!w) return -1;
    h = CreateFileW(w, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    free(w);
    if (h == INVALID_HANDLE_VALUE) return -1;
    if (len && (!WriteFile(h, data, (DWORD)len, &wrote, NULL) || wrote != (DWORD)len)) {
        CloseHandle(h);
        return -1;
    }
    if (!FlushFileBuffers(h)) { CloseHandle(h); return -1; }
    return CloseHandle(h) ? 0 : -1;
#else
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    if (len && fwrite(data, 1, len, f) != len) { fclose(f); return -1; }
    return fclose(f) == 0 ? 0 : -1;
#endif
}

static char *dupn(const uint8_t *p, size_t n) {
    char *s = (char *)malloc(n + 1);
    if (!s) { fprintf(stderr, "oom\n"); exit(2); }
    memcpy(s, p, n);
    s[n] = 0;
    return s;
}

int utf8_valid(const uint8_t *s, size_t n) { /* memoria F04: also used for JSON text files */
    size_t i = 0;
    while (i < n) {
        uint8_t c = s[i];
        size_t need, k;
        uint32_t cp;
        if (c < 0x80) { i++; continue; }
        else if ((c & 0xE0) == 0xC0) { need = 1; cp = c & 0x1F; if (cp < 2) return 0; }
        else if ((c & 0xF0) == 0xE0) { need = 2; cp = c & 0x0F; }
        else if ((c & 0xF8) == 0xF0) { need = 3; cp = c & 0x07; }
        else return 0;
        if (i + need >= n) return 0;
        for (k = 1; k <= need; k++) {
            if ((s[i + k] & 0xC0) != 0x80) return 0;
            cp = (cp << 6) | (s[i + k] & 0x3F);
        }
        if ((need == 2 && cp < 0x800) || (need == 3 && cp < 0x10000)) return 0;
        if (cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) return 0;
        i += need + 1;
    }
    return 1;
}

#define FAIL(msg) do { snprintf(err, errcap, "%s", msg); chrm_free(m); return NULL; } while (0)

chrm_module *chrm_decode(const uint8_t *raw, size_t len, char *err, size_t errcap) {
    chrm_module *m = (chrm_module *)calloc(1, sizeof *m);
    size_t pos, k;
    uint16_t c_cnt, cap_cnt, code_len;
    uint32_t pid_len;
    if (!m) { if (errcap) snprintf(err, errcap, "CHRM_OUT_OF_MEMORY"); return NULL; } /* memoria F02 */
    if (errcap) err[0] = 0;
    if (len < 16) FAIL("CHRM_TRUNCATED_HEADER");
    if (memcmp(raw, "CHRM", 4) != 0) FAIL("CHRM_BAD_MAGIC");
    if (raw[4] != 1) FAIL("CHRM_UNSUPPORTED_VERSION");
    m->raw = (uint8_t *)malloc(len);
    if (!m->raw) FAIL("CHRM_OUT_OF_MEMORY"); /* memoria F02 */
    memcpy(m->raw, raw, len);
    m->raw_len = len;
    sha256_hex(raw, len, m->sha256);
    m->flags = raw[5];
    c_cnt = rd_u16(raw + 6);
    cap_cnt = rd_u16(raw + 8);
    code_len = rd_u16(raw + 10);
    pid_len = rd_u32(raw + 12);
    pos = 16;
    if (pid_len > len - pos) FAIL("CHRM_TRUNCATED_PROGRAM_ID");
    if (!utf8_valid(raw + pos, pid_len)) FAIL("CHRM_PROGRAM_ID_NOT_UTF8");
    m->program_id = dupn(raw + pos, pid_len);
    pos += pid_len;

    m->consts = (chrm_const *)calloc(c_cnt ? c_cnt : 1, sizeof *m->consts);
    if (!m->consts) FAIL("CHRM_OUT_OF_MEMORY"); /* memoria F02 */
    for (k = 0; k < c_cnt; k++) {
        int kind;
        uint32_t blen;
        const uint8_t *chunk;
        if (len - pos < 5) FAIL("CHRM_TRUNCATED_CONST_HDR");
        kind = raw[pos];
        blen = rd_u32(raw + pos + 1);
        pos += 5;
        if (blen > len - pos) FAIL("CHRM_TRUNCATED_CONST_BODY");
        chunk = raw + pos;
        pos += blen;
        m->consts[k].kind = kind;
        m->n_consts++; /* count before validation so chrm_free() releases partial entries on FAIL */
        if (kind == CONST_UTF8_STR) {
            if (!utf8_valid(chunk, blen)) FAIL("CHRM_CONST_NOT_UTF8");
            m->consts[k].str = dupn(chunk, blen);
            m->consts[k].slen = blen;
        } else if (kind == CONST_INT64) {
            uint64_t u = 0;
            int j;
            /* C99-RT-1: validate length BEFORE reading chunk[0..7] */
            if (blen != 8) FAIL("CHRM_BAD_INT64_LEN");
            for (j = 7; j >= 0; j--) u = (u << 8) | chunk[j];
            m->consts[k].i = (int64_t)u;
        } else if (kind == CONST_EXEC_CMD_JSON) {
            char jerr[128];
            if (!utf8_valid(chunk, blen)) FAIL("CHRM_CONST_NOT_UTF8"); /* Python json.loads(bytes) decodes UTF-8 strictly */
            m->consts[k].json = js_parse_embedded((const char *)chunk, blen, jerr, sizeof jerr); /* memoria F15 */
            if (!m->consts[k].json) FAIL("CHRM_BAD_EXEC_JSON");
        /* Python json.loads accepts any JSON; non-array templates are rejected by the static verifier
         * (validate_exec_template -> EXEC_EMPTY_ARGV), so keep them but never index them as arrays. */
        } else {
            FAIL("CHRM_BAD_CONST_KIND");
        }
    }

    m->caps = (js_val **)calloc(cap_cnt ? cap_cnt : 1, sizeof *m->caps);
    if (!m->caps) FAIL("CHRM_OUT_OF_MEMORY"); /* memoria F02 */
    for (k = 0; k < cap_cnt; k++) {
        uint32_t jlen;
        char jerr[128];
        if (len - pos < 4) FAIL("CHRM_TRUNCATED_CAP_HDR");
        jlen = rd_u32(raw + pos);
        pos += 4;
        if (jlen > len - pos) FAIL("CHRM_TRUNCATED_CAP_BODY");
        m->n_caps++; /* count before validation so chrm_free() releases partial entries on FAIL */
        if (!utf8_valid(raw + pos, jlen)) FAIL("CHRM_CAP_NOT_UTF8");
        m->caps[k] = js_parse_embedded((const char *)(raw + pos), jlen, jerr, sizeof jerr); /* memoria F15 */
        if (!m->caps[k]) FAIL("CHRM_BAD_CAP_JSON");
        /* C99-RT-4: every cap_pool entry must be a JSON object */
        if (m->caps[k]->type != JS_OBJ) FAIL("CHRM_CAP_NOT_OBJECT");
        pos += jlen;
    }
    if (pos + code_len != len) FAIL("CHRM_CODE_LEN_MISMATCH");
    m->code = m->raw + pos;
    m->code_len = code_len;
    return m;
}

void chrm_free(chrm_module *m) {
    size_t i;
    if (!m) return;
    free(m->raw);
    free(m->program_id);
    for (i = 0; i < m->n_consts; i++) { free(m->consts[i].str); js_free(m->consts[i].json); }
    free(m->consts);
    for (i = 0; i < m->n_caps; i++) js_free(m->caps[i]);
    free(m->caps);
    free(m);
}

int opcode_known(int op) {
    return (op >= 0x00 && op <= 0x13) || op == 0xFF;
}

const char *opcode_name(int op) {
    static const char *names[] = {"NOP", "PUSH_DATA", "PUSH_TRUTH", "PUSH_NARS", "LOAD", "STORE", "LOAD_CAP",
        "ENDORSE", "NARS_TO_GATE", "GATE_NOT", "GATE_AND", "GATE_OR", "BRANCH3", "JMP", "EXEC", "REMEMBER",
        "HOP", "ESCALATE_S5", "RESTART_5ESS", "QUERY_BELIEF"};
    if (op >= 0 && op <= 0x13) return names[op];
    if (op == 0xFF) return "HALT";
    return "UNKNOWN";
}

size_t opcode_len(int op) {
    switch (op) {
    case OP_NOP: case OP_GATE_NOT: case OP_GATE_AND: case OP_GATE_OR: case OP_HALT: return 1;
    case OP_PUSH_TRUTH: case OP_LOAD: case OP_STORE: case OP_RESTART_5ESS: return 2;
    case OP_PUSH_DATA: case OP_HOP: case OP_ESCALATE_S5: case OP_QUERY_BELIEF: case OP_ENDORSE:
    case OP_LOAD_CAP: case OP_JMP: return 3;
    case OP_EXEC: return 4;
    case OP_PUSH_NARS: case OP_REMEMBER: return 5;
    case OP_NARS_TO_GATE: case OP_BRANCH3: return 7;
    default: return 0;
    }
}

static const char *SHELLS[] = {"sh", "bash", "zsh", "dash", "ash", "ksh", "csh", "tcsh", "fish", "cmd", "command",
    "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32", "regsvr32", "eval", "exec", "busybox", "env", "xargs", "nohup", "sudo", "su", "doas", "chroot", "nice", "timeout", "stdbuf", "expect", "setsid", "script", "watch", "flock", "parallel", "ssh", "awk", "gawk", "mawk", "nawk", NULL};

int is_forbidden_shell(const char *norm) {
    int i;
    for (i = 0; SHELLS[i]; i++) if (strcmp(SHELLS[i], norm) == 0) return 1;
    return 0;
}

/* Twin of isa.normalize_ntfs_exe_name (v0.2): NFKC + strip Cf, drive-letter strip BEFORE ADS ':' split,
 * ADS split, rstrip('. '), lower, chained extension strip (loop). */
int normalize_ntfs_exe_name(const char *raw, char *out, size_t outcap) {
    size_t nlen = 0, n, st = 0, en, i, blen;
    char *b0 = uni_strip_cf_nfkc(raw, strlen(raw), &nlen);
    char *b;
    const char *base, *colon, *slash;
    static const char *exts[] = {".exe", ".cmd", ".bat", ".com", ".ps1", ".vbs", ".js", ".mjs", ".cjs", NULL};
    /* Python str.strip() removes Unicode whitespace */
    {
        size_t p = 0;
        while (p < nlen) { size_t q = p; if (!uni_is_space(u8_next((const uint8_t *)b0, nlen, &q))) break; p = q; }
        st = p;
        en = nlen;
        /* trim trailing whitespace: walk code points */
        p = st;
        {
            size_t last_non = st;
            while (p < nlen) { size_t q = p; uint32_t cp = u8_next((const uint8_t *)b0, nlen, &q); if (!uni_is_space(cp)) last_non = q; p = q; }
            en = last_non;
        }
    }
    n = en - st;
    b = (char *)malloc(n + 1);
    if (!b) { free(b0); fprintf(stderr, "oom\n"); exit(2); } /* memoria F11: callers ignore -1 */
    for (i = 0; i < n; i++) b[i] = b0[st + i] == '\\' ? '/' : b0[st + i];
    b[n] = 0;
    free(b0);
    /* Fix #2: strip Windows drive prefix (C:cmd.exe) BEFORE ADS ':' split */
    {
        char *d = b;
        while (strlen(d) >= 2 && isalpha((unsigned char)d[0]) && d[1] == ':') {
            d += 2;
            while (*d && isspace((unsigned char)*d)) d++;
        }
        slash = strrchr(d, '/');
        base = slash ? slash + 1 : d;
    }
    colon = strchr(base, ':');
    blen = colon ? (size_t)(colon - base) : strlen(base);
    while (blen > 0 && (base[blen - 1] == '.' || base[blen - 1] == ' ')) blen--;
    if (blen + 1 > outcap) { free(b); out[0] = 0; return -1; } /* memoria F11: a truncated name compares equal to other names */
    for (i = 0; i < blen; i++) {
        unsigned char ch = (unsigned char)base[i];
        out[i] = (char)((ch >= 'A' && ch <= 'Z') ? ch + 32 : ch);
    }
    out[blen] = 0;
    free(b);
    for (;;) {
        int changed = 0;
        for (i = 0; exts[i]; i++) {
            size_t el = strlen(exts[i]), ol = strlen(out);
            if (ol >= el && strcmp(out + ol - el, exts[i]) == 0) {
                ol -= el;
                while (ol > 0 && (out[ol - 1] == '.' || out[ol - 1] == ' ')) ol--;
                out[ol] = 0;
                changed = 1;
                break;
            }
        }
        if (!changed) break;
    }
    return 0;
}

/* Fix #3: versioned interpreters -> family. Regex: ^(python|py|node|nodejs|deno|bun|perl|ruby|php|lua)(?:[0-9]+(?:\.[0-9]+)*)?$ */
static const char *interp_family(const char *exe, char *buf, size_t cap) {
    static const char *F[] = {"python", "nodejs", "node", "py", "deno", "bun", "perl", "ruby", "php", "lua", NULL};
    int i;
    for (i = 0; F[i]; i++) {
        size_t fl = strlen(F[i]);
        const char *p;
        if (strncmp(exe, F[i], fl) != 0) continue;
        p = exe + fl;
        if (*p) {
            /* [0-9]+ (\.[0-9]+)* : must start with digit; dots only between digit runs */
            int prev_digit = 0;
            if (!isdigit((unsigned char)*p)) continue;
            for (; *p; p++) {
                if (isdigit((unsigned char)*p)) { prev_digit = 1; continue; }
                if (*p == '.' && prev_digit && isdigit((unsigned char)p[1])) { prev_digit = 0; continue; }
                break;
            }
            if (*p) continue;
        }
        snprintf(buf, cap, "%s", strcmp(F[i], "nodejs") == 0 ? "node" : F[i]);
        return buf;
    }
    return exe;
}

static int in_list(const char *tok, const char *const *lst) {
    int i;
    for (i = 0; lst[i]; i++) if (strcmp(tok, lst[i]) == 0) return 1;
    return 0;
}

static int inline_flag_bad(const char *fam, const char *tok) {
    static const char *py_l[] = {"-c", "--command", NULL}, *pyonly_l[] = {"-c", NULL};
    static const char *node_l[] = {"-e", "--eval", "-p", "--print", NULL};
    static const char *deno_l[] = {"eval", NULL};
    static const char *perl_l[] = {"-e", "-E", NULL}, *ruby_l[] = {"-e", NULL};
    static const char *php_l[] = {"-r", "-B", "-R", "-F", "-E", NULL}, *lua_l[] = {"-e", NULL};
    const char *const *lng = NULL;
    const char *letters = NULL;
    if (strcmp(fam, "python") == 0) { lng = py_l; letters = "c"; }
    else if (strcmp(fam, "py") == 0) { lng = pyonly_l; letters = "c"; }
    else if (strcmp(fam, "node") == 0) { lng = node_l; letters = "ep"; }
    else if (strcmp(fam, "bun") == 0) { lng = node_l; letters = "ep"; }
    else if (strcmp(fam, "deno") == 0) { lng = deno_l; }
    else if (strcmp(fam, "perl") == 0) { lng = perl_l; letters = "eE"; }
    else if (strcmp(fam, "ruby") == 0) { lng = ruby_l; letters = "e"; }
    else if (strcmp(fam, "php") == 0) { lng = php_l; letters = "rBRFE"; }
    else if (strcmp(fam, "lua") == 0) { lng = lua_l; letters = "e"; }
    if (lng) {
        if (in_list(tok, lng)) return 1;
        if (tok[0] == '-' && tok[1] == '-') {
            const char *eq = strchr(tok, '=');
            if (eq && (size_t)(eq - tok) < 64) {
                char head[64];
                size_t hl = (size_t)(eq - tok);
                memcpy(head, tok, hl);
                head[hl] = 0;
                if (in_list(head, lng)) return 1;
            }
        }
    }
    if (letters && tok[0] == '-' && !(tok[1] == '-') && strlen(tok) >= 2) {
        const char *p;
        for (p = tok + 1; *p; p++) if (strchr(letters, *p)) return 1;
    }
    return 0;
}

static int has_meta(const char *s, size_t slen) {
    const char *metas = "|&;$()<>\n\r";
    size_t i;
    for (i = 0; i < slen; i++) {
        if (s[i] == '\x60') return 1;
        if (s[i] == '\0') return 1;
        if (strchr(metas, s[i]) && s[i] != '\0') return 1;
    }
    return 0;
}

const char *validate_exec_template(const js_val *argv, char *buf, size_t bufcap) {
    size_t i;
    char exe[512], fam[64];
    const char *family;
    int saw_end = 0;
    if (!argv || argv->type != JS_ARR || argv->n == 0) { snprintf(buf, bufcap, "EXEC_EMPTY_ARGV"); return buf; }
    for (i = 0; i < argv->n; i++) {
        const js_val *t = argv->items[i];
        if (t->type != JS_STR || t->slen == 0) { snprintf(buf, bufcap, "EXEC_NON_STRING_TOKEN"); return buf; }
    }
    /* memoria F10: argv[0] is compared as a C string from here on; anything after a NUL would escape those checks */
    if (strlen(argv->items[0]->s) != argv->items[0]->slen) { snprintf(buf, bufcap, "CONTROL_CHAR_FORBIDDEN:CONTROL_CC_CHAR:U+0000"); return buf; }
    if (normalize_ntfs_exe_name(argv->items[0]->s, exe, sizeof exe) != 0) { snprintf(buf, bufcap, "EXEC_ARGV0_TOO_LONG"); return buf; } /* memoria F11 */
    if (is_forbidden_shell(exe)) { snprintf(buf, bufcap, "SHELL_WRAPPER_FORBIDDEN:%s", argv->items[0]->s); return buf; }
    family = interp_family(exe, fam, sizeof fam);
    for (i = 1; i < argv->n; i++) {
        const js_val *t = argv->items[i];
        const char *tok = t->s;
        char cmsg[64];
        int c = uni_forbidden_controls(tok, t->slen, cmsg, sizeof cmsg);
        if (c) { snprintf(buf, bufcap, "CONTROL_CHAR_FORBIDDEN:%s", cmsg); return buf; }
        if (has_meta(tok, t->slen)) { snprintf(buf, bufcap, "SHELL_META_FORBIDDEN:%s", tok); return buf; }
        if (strcmp(tok, "--") == 0) { saw_end = 1; continue; }
        if (strcmp(exe, "find") == 0 &&
            (strcmp(tok, "-exec") == 0 || strcmp(tok, "-execdir") == 0 ||
             strcmp(tok, "-ok") == 0 || strcmp(tok, "-okdir") == 0)) {
            snprintf(buf, bufcap, "FIND_EXEC_FORBIDDEN:%s", tok);
            return buf;
        }
        if (!saw_end && inline_flag_bad(family, tok)) {
            snprintf(buf, bufcap, "INTERPRETER_INLINE_EVAL_FORBIDDEN:%s %s", exe, tok);
            return buf;
        }
    }
    /* v0.3.8 (RT-01): argv[0] is a bare command name; checked last so older codes keep their precedence. */
    if (!guard_bare_name(argv->items[0]->s)) { snprintf(buf, bufcap, "EXEC_ARGV0_NOT_BARE_NAME"); return buf; }
    return NULL;
}
