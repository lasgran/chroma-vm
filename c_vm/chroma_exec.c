#define _GNU_SOURCE
/* chroma_exec.c — CHROMA v0.2 interpreter loop, state hash, freeze frames, run/thaw (hardened) */
#include "uni_norm.h"
#include "chroma_rt.h"
#include "sha256.h"
#include "ppmc.h"
#include "replay_store.h"
#include "owner_ed25519.h"
#include "policy.h"
#include "guard.h"
#include <ctype.h>
#include <limits.h>
#include <math.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#ifdef _WIN32
#include "chroma_win.h"
#else
#include <unistd.h>
#endif
#include <string.h>

/* Python str(payload) with explicit length (keeps embedded NUL bytes) */
static char *payload_bytes(const cval *v, size_t *len) {
    if (strcmp(v->kind, "str") == 0) {
        char *d = (char *)malloc(v->slen + 1);
        if (!d) { fprintf(stderr, "oom\n"); exit(2); }
        memcpy(d, v->str ? v->str : "", v->slen);
        d[v->slen] = 0;
        *len = v->slen;
        return d;
    }
    {
        char *d = cval_payload_str(v);
        *len = strlen(d);
        return d;
    }
}

static void *xm(void *p) { if (!p) { fprintf(stderr, "oom\n"); exit(2); } return p; }
static char *xstrdup(const char *s) { char *d = (char *)xm(malloc(strlen(s) + 1)); strcpy(d, s); return d; }

/* ------------------------------------------------------------ state */
#define NREGS 32 /* C99-RT-2: ISA has r0..r31 */
/* memoria F06: BOIL counts instructions, not bytes; without this cap EXEC multiplies its own output */
#define MAX_EXEC_RESULT ((size_t)1 << 20)
typedef struct {
    cval **st;
    size_t sp, scap;
    cval *regs[NREGS];
} state_t;

static void push(state_t *s, cval *v) {
    if (s->sp == s->scap) {
        s->scap = s->scap ? s->scap * 2 : 16;
        s->st = (cval **)xm(realloc(s->st, s->scap * sizeof *s->st));
    }
    s->st[s->sp++] = v;
}
static cval *pop(state_t *s) { return s->st[--s->sp]; }

static void state_free(state_t *s) {
    size_t i;
    for (i = 0; i < s->sp; i++) cval_free(s->st[i]);
    free(s->st);
    for (i = 0; i < NREGS; i++) cval_free(s->regs[i]);
}

static void compute_state_sha256(const chrm_module *m, int64_t pc, const state_t *s, int64_t boil, char out[65]) {
    js_val *snap = js_new(JS_OBJ), *stk = js_new(JS_ARR), *rg = js_new(JS_OBJ);
    size_t i;
    char *canon, key[8];
    js_obj_set(snap, "program_id", js_cstr(m->program_id));
    js_obj_set(snap, "bytecode_sha256", js_cstr(m->sha256));
    js_obj_set(snap, "pc", js_int(pc));
    js_obj_set(snap, "boil_remaining", js_int(boil));
    for (i = 0; i < s->sp; i++) js_arr_push(stk, cval_to_wire(s->st[i]));
    js_obj_set(snap, "stack", stk);
    for (i = 0; i < NREGS; i++) {
        if (s->regs[i]) {
            snprintf(key, sizeof key, "%lu", (unsigned long)i);
            js_obj_set(rg, key, cval_to_wire(s->regs[i]));
        }
    }
    js_obj_set(snap, "regs", rg);
    canon = js_canon_str(snap);
    sha256_hex(canon, strlen(canon), out);
    free(canon);
    js_free(snap);
}

/* ------------------------------------------------------------ ENDORSE evaluators */
typedef struct { int ok; long bpb_milli; char msg[128]; } endorse_res;

static const char *P[] = {"AKIA", "ASIA", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "AIza", "sk-",
                          "xoxb-", "xoxp-", "xoxa-", "-----BEGIN", NULL};

static int secret_prefix(const char *s, size_t slen, char *which, size_t cap) {
    int i;
    for (i = 0; P[i]; i++) if (memmem(s, slen, P[i], strlen(P[i]))) { snprintf(which, cap, "%s", P[i]); return 1; }
    return 0;
}

/* v0.2 default oracle: twin of ppmc_oracle.ppmc_windowed_endorse_evaluator.
 * Rejects Cf, all Cc incl. C1 U+0080..U+009F (except \t \n \r), secret prefixes (raw or NFKC),
 * then score = max(windowed Shannon 48/16, windowed PPM-C order-3 48/16 incl. global). */
static double shannon_bpb(const uint8_t *s, size_t n) {
    uint32_t counts[256];
    int order[256], nord = 0, k;
    size_t i;
    double ent = 0.0;
    if (n == 0) return 0.0;
    memset(counts, 0, sizeof counts);
    for (i = 0; i < n; i++) {
        if (counts[s[i]] == 0) order[nord++] = s[i];
        counts[s[i]]++;
    }
    for (k = 0; k < nord; k++) {
        double p = (double)counts[order[k]] / (double)n;
        ent -= p * log2(p);
    }
    return ent;
}

static double shannon_max_window(const uint8_t *raw, size_t n, size_t window, size_t step) {
    double best, g;
    size_t pos = 0;
    if (n == 0) return 0.0;
    g = shannon_bpb(raw, n);
    if (n <= window) return g;
    best = g;
    while (pos < n) {
        size_t end = pos + window < n ? pos + window : n;
        size_t start = end == n ? (end > window ? end - window : 0) : pos;
        double v = shannon_bpb(raw + start, end - start);
        if (v > best) best = v;
        if (end == n) break;
        pos += step > 1 ? step : 1;
    }
    return best;
}

static int secret_prefix_nfkc(const char *s, size_t slen, char *which, size_t cap) {
    size_t nl = 0, i;
    char *norm;
    if (secret_prefix(s, slen, which, cap)) return 1;
    norm = uni_nfkc(s, slen, &nl);
    for (i = 0; P[i]; i++) {
        if (memmem(norm, nl, P[i], strlen(P[i]))) { snprintf(which, cap, "%s", P[i]); free(norm); return 1; }
    }
    free(norm);
    return 0;
}

static void endorse_v02(const char *s, size_t slen, long max_bpb, endorse_res *r) {
    char pre[32], cmsg[64];
    ppmc_model *m;
    double sh, pw, score;
    int c = uni_forbidden_controls(s, slen, cmsg, sizeof cmsg);
    if (c == 1) { r->ok = 0; r->bpb_milli = 9999; snprintf(r->msg, sizeof r->msg, "INVISIBLE_CF_CHAR"); return; }
    if (c == 2) { r->ok = 0; r->bpb_milli = 9999; snprintf(r->msg, sizeof r->msg, "%s", cmsg); return; }
    if (secret_prefix_nfkc(s, slen, pre, sizeof pre)) { r->ok = 0; r->bpb_milli = 9999; snprintf(r->msg, sizeof r->msg, "SECRET_PREFIX:%s", pre); return; }
    if (slen == 0) { r->ok = 1; r->bpb_milli = 0; snprintf(r->msg, sizeof r->msg, "PASS"); return; }
    sh = shannon_max_window((const uint8_t *)s, slen, 48, 16);
    m = ppmc_default_model();
    if (!m) { fprintf(stderr, "oom\n"); exit(2); } /* memoria F18: never score with a missing model */
    pw = ppmc_max_window_bpb(m, (const uint8_t *)s, slen, 48, 16);
    ppmc_free(m);
    score = sh > pw ? sh : pw;
    r->bpb_milli = py_round_to_long(score * 1000.0);
    if (r->bpb_milli > max_bpb) {
        r->ok = 0;
        snprintf(r->msg, sizeof r->msg, "WINDOW_BPB_EXCEEDS_MAX:%ld>%ld", r->bpb_milli, max_bpb);
        return;
    }
    r->ok = 1;
    snprintf(r->msg, sizeof r->msg, "PASS");
}

/* ------------------------------------------------------------ helpers */

/* Python str(const_pool[i][1]): str -> itself, int -> decimal, exec JSON list -> repr([...]) */
static void py_repr_str(sbuf *b, const char *s, size_t n) {
    size_t i;
    int has_sq = 0, has_dq = 0;
    char q;
    for (i = 0; i < n; i++) { if (s[i] == '\'') has_sq = 1; if (s[i] == '"') has_dq = 1; }
    q = (has_sq && !has_dq) ? '"' : '\'';
    sbuf_putc(b, q);
    for (i = 0; i < n; i++) {
        unsigned char ch = (unsigned char)s[i];
        if (ch == '\\') sbuf_puts(b, "\\\\");
        else if (ch == (unsigned char)q) { sbuf_putc(b, '\\'); sbuf_putc(b, (char)ch); }
        else if (ch == '\n') sbuf_puts(b, "\\n");
        else if (ch == '\r') sbuf_puts(b, "\\r");
        else if (ch == '\t') sbuf_puts(b, "\\t");
        else sbuf_putc(b, (char)ch);
    }
    sbuf_putc(b, q);
}

static char *const_py_str(const chrm_const *k) {
    char t[32];
    if (k->kind == CONST_UTF8_STR) {
        char *d = (char *)xm(malloc(k->slen + 1));
        memcpy(d, k->str, k->slen + 1);
        return d;
    }
    if (k->kind == CONST_INT64) { snprintf(t, sizeof t, "%lld", (long long)k->i); return xstrdup(t); }
    if (k->json && k->json->type == JS_ARR) {
        sbuf b;
        size_t i;
        char *r;
        sbuf_init(&b);
        sbuf_putc(&b, '[');
        for (i = 0; i < k->json->n; i++) {
            const js_val *e = k->json->items[i];
            if (i) sbuf_puts(&b, ", ");
            if (e->type == JS_STR) py_repr_str(&b, e->s, e->slen);
            else { char *c = js_canon_str(e); sbuf_puts(&b, c); free(c); }
        }
        sbuf_putc(&b, ']');
        r = xstrdup(b.data ? b.data : "[]");
        sbuf_free(&b);
        return r;
    }
    if (k->json) return js_canon_str(k->json);
    return xstrdup("None");
}


static const char *cap_node(const js_val *cap) {
    const js_val *n = js_obj_get(cap, "node");
    return (n && n->type == JS_STR) ? n->s : NULL;
}

static const char *js_str_or(const js_val *v, const char *d) { return (v && v->type == JS_STR) ? v->s : d; }

static int rand_hex(char *out, size_t nbytes) {
    uint8_t b[32];
    if (nbytes > sizeof b) nbytes = sizeof b;
#ifdef _WIN32
    if (chroma_win_random(b, nbytes) != 0) return -1;
#else
    {
        FILE *f = fopen("/dev/urandom", "rb");
        size_t got;
        if (!f) return -1;
        got = fread(b, 1, nbytes, f);
        fclose(f);
        if (got != nbytes) return -1;
    }
#endif
    hex_encode(b, nbytes, out);
    return 0;
}

static int parse_belief_double(const js_val *v, double *out) {
    char *end = NULL;
    double d;
    if (!v) return 0;
    if (v->type == JS_INT) { *out = (double)v->i; return 1; }
    if (v->type == JS_NUM_RAW && v->s && v->s[0]) {
        d = strtod(v->s, &end);
        if (end && *end == '\0' && isfinite(d)) { *out = d; return 1; }
    }
    return 0;
}

static js_val *make_frame(vm_t *vm, const chrm_module *m, const char *target, int64_t pc, int64_t boil,
                          int64_t hop_count, const state_t *s, const char *trace_hash, int64_t now, const char *reason,
                          const js_val *actions, char *err_out, size_t err_cap) {
    js_val *f, *stk, *rg, *sig;
    char fid[64], rh[24], sig_hex[129], *b64, *content;
    const char *kid = ""; /* memoria F14: full key id, points into the node key */
    size_t i;
    char key[8];
    if (rand_hex(rh, 5) != 0) {
        snprintf(err_out, err_cap, "ERR_CSPRNG_FAILED");
        return NULL;
    }
    f = js_new(JS_OBJ); stk = js_new(JS_ARR); rg = js_new(JS_OBJ); sig = js_new(JS_OBJ);
    snprintf(fid, sizeof fid, "chrm-%lld-%s", (long long)now, rh);
    b64 = b64_encode(m->raw, m->raw_len);
    js_obj_set(f, "frame_id", js_cstr(fid));
    js_obj_set(f, "schema", js_cstr("chroma-freeze-frame/0.3"));
    js_obj_set(f, "program_id", js_cstr(m->program_id));
    js_obj_set(f, "bytecode_sha256", js_cstr(m->sha256));
    js_obj_set(f, "bytecode_b64", js_cstr(b64));
    js_obj_set(f, "source_node", js_cstr(vm->node_id));
    js_obj_set(f, "target_node", js_cstr(target));
    js_obj_set(f, "pc", js_int(pc));
    js_obj_set(f, "boil_remaining", js_int(boil));
    js_obj_set(f, "hop_count", js_int(hop_count));
    for (i = 0; i < s->sp; i++) js_arr_push(stk, cval_to_wire(s->st[i]));
    js_obj_set(f, "stack", stk);
    for (i = 0; i < NREGS; i++) {
        if (s->regs[i]) { snprintf(key, sizeof key, "%lu", (unsigned long)i); js_obj_set(rg, key, cval_to_wire(s->regs[i])); }
    }
    js_obj_set(f, "regs", rg);
    js_obj_set(f, "trace_sha256", js_cstr(trace_hash));
    js_obj_set(f, "timestamp_ms", js_int(now));
    js_obj_set(f, "reason", js_cstr(reason));
    if (actions && actions->m > 0) js_obj_set(f, "actions", js_clone(actions)); /* v0.3.8 */
    content = frame_content_sha256(f);
    js_obj_set(f, "content_sha256", js_cstr(content));
    if (!keyring_sign_frame_ed25519(vm->kr, vm->nk, vm->node_id, content, &kid, sig_hex)) {
        /* memoria: an active key whose Ed25519 signing failed (e.g. OpenSSL allocation failure) is not a missing key */
        if (vm->nk && vm->node_id && strcmp(vm->nk->node_id, vm->node_id) == 0 && !(vm->kr && keyring_local_node_revoked(vm->kr, vm->nk, vm->node_id)))
            snprintf(err_out, err_cap, "ED25519_SIGN_FAILED:%s", vm->node_id);
        else
            snprintf(err_out, err_cap, "NO_ACTIVE_KEY_FOR_NODE:%s", vm->node_id);
        free(b64); free(content);
        js_free(sig); js_free(f);
        return NULL;
    }
    js_obj_set(sig, "alg", js_cstr("ed25519"));
    js_obj_set(sig, "node_id", js_cstr(vm->node_id));
    js_obj_set(sig, "key_id", js_cstr(kid));
    js_obj_set(sig, "sig", js_cstr(sig_hex));
    js_obj_set(f, "node_sig", sig);
    free(b64); free(content);
    return f;
}

/* ------------------------------------------------------------ exec loop */
typedef struct {
    vm_t *vm;
    const chrm_module *m;
    int64_t pc, steps, boil, hop_count, now;
    char trace[65];
    state_t s;
    const uint8_t *valid;
    const char *active_frame_id;
    const char *active_content_sha256;
    int is_hopped;
    int program_trusted;
    int from_legacy_hmac;
    js_val *actions; /* v0.3.8: cmd -> count, carried across HOP */
    vm_result *r;
} ctx;

static void finish(ctx *c, const char *status) {
    vm_result *r = c->r;
    snprintf(r->status, sizeof r->status, "%s", status);
    r->pc = c->pc;
    r->steps = c->steps;
    r->boil_remaining = c->boil;
    compute_state_sha256(c->m, c->pc, &c->s, c->boil, r->state_sha256);
}

static void trap(ctx *c, const char *code, const char *detail) {
    finish(c, "TRAPPED");
    snprintf(c->r->error_code, sizeof c->r->error_code, "%s", code);
    snprintf(c->r->error_detail, sizeof c->r->error_detail, "%s", detail);
}

#define NEED(n_) (c->pc + (int64_t)(n_) <= (int64_t)c->m->code_len)
#define TRAP_RET(code_, det_) do { trap(c, code_, det_); return; } while (0)

static void halt_like(ctx *c) {
    finish(c, "HALTED");
    if (c->s.sp) c->r->ret = cval_clone(c->s.st[c->s.sp - 1]);
}

static int truth_of(const cval *v) { return (int)v->i; }

static int fs_is_win_abs(const char *p) {
    if (!p) return 0;
    return isalpha((unsigned char)p[0]) && p[1] == ':' && (p[2] == '/' || p[2] == '\\');
}

static int fs_is_posix_abs(const char *p) {
    if (!p) return 0;
    return p[0] == '/' && p[1] != '/';
}

static int fs_root_is_absolute(const char *root) {
    return fs_is_posix_abs(root) || fs_is_win_abs(root);
}

static int fs_join(const char *root, const char *rel, char *out, size_t cap) {
    size_t rl = strlen(root);
    size_t rell = strlen(rel);
    size_t i;
    while (rl > 1 && (root[rl - 1] == '/' || root[rl - 1] == '\\')) rl--;
    if (rl == 1 && root[0] == '/') rl = 0; /* root "/" */
    if (rl + 1 + rell + 1 > cap) return 0;
    memcpy(out, root, rl);
    if (rl >= 2 && isalpha((unsigned char)out[0]) && out[1] == ':') {
        out[0] = (char)toupper((unsigned char)out[0]);
    }
    out[rl] = '/';
    memcpy(out + rl + 1, rel, rell + 1);
    for (i = 0; out[i]; i++) if (out[i] == '\\') out[i] = '/';
    return 1;
}

static int fs_is_syntactic_path(const char *v) {
    size_t n;
    if (!v || !v[0]) return 0;
    n = strlen(v);
    if ((n >= 2 && v[0] == '/' && v[1] == '/') ||
        (n >= 2 && v[0] == '\\' && v[1] == '\\') ||
        v[0] == '\\' || v[0] == '~' || v[0] == '/') return 1;
    if (strcmp(v, ".") == 0 || strcmp(v, "..") == 0) return 1;
    if (n >= 2 && isalpha((unsigned char)v[0]) && v[1] == ':') return 1;
    return strchr(v, '/') != NULL || strchr(v, '\\') != NULL;
}

static int fs_exists_under_abs_roots(const char *v, const js_val *cap_fs) {
    size_t q;
    struct stat lst;
    if (!v || !v[0] || !cap_fs || cap_fs->type != JS_ARR) return 0;
    for (q = 0; q < cap_fs->n; q++) {
        const js_val *rv = cap_fs->items[q];
        char cand[PATH_MAX * 2];
        if (rv->type != JS_STR || !rv->s[0]) continue;
#ifdef _WIN32
        if (!fs_is_posix_abs(rv->s) && !fs_is_win_abs(rv->s)) continue;
#else
        if (!fs_is_posix_abs(rv->s)) continue;
#endif
        if (fs_join(rv->s, v, cand, sizeof cand) && lstat(cand, &lst) == 0) return 1;
    }
    return 0;
}

#ifndef _WIN32
static int fs_resolve_windows_lexical(const char *cand, char *out, size_t cap, const char **why) {
    char segs[256][512];
    size_t nsegs = 0, i = 2, n = strlen(cand), k;
    char drive;
    size_t pos = 0;
    if (!fs_is_win_abs(cand)) { *why = "not_win_abs"; return 0; }
    drive = (char)toupper((unsigned char)cand[0]);
    while (i < n) {
        size_t start, slen;
        while (i < n && (cand[i] == '/' || cand[i] == '\\')) i++;
        if (i >= n) break;
        start = i;
        while (i < n && cand[i] != '/' && cand[i] != '\\') i++;
        slen = i - start;
        if (slen == 0 || (slen == 1 && cand[start] == '.')) continue;
        if (slen == 2 && cand[start] == '.' && cand[start + 1] == '.') {
            if (nsegs == 0) { *why = "win_root_escape"; return 0; }
            nsegs--;
        } else {
            if (nsegs >= 256 || slen >= sizeof segs[0]) { *why = "too_deep"; return 0; }
            memcpy(segs[nsegs], cand + start, slen);
            segs[nsegs][slen] = 0;
            nsegs++;
        }
    }
    if (cap < 4) { *why = "long"; return 0; }
    out[pos++] = drive; out[pos++] = ':'; out[pos++] = '/'; out[pos] = 0;
    for (k = 0; k < nsegs; k++) {
        size_t sl = strlen(segs[k]);
        if (pos + (k > 0 ? 1 : 0) + sl + 1 > cap) { *why = "long"; return 0; }
        if (k > 0) out[pos++] = '/';
        memcpy(out + pos, segs[k], sl);
        pos += sl;
        out[pos] = 0;
    }
    return 1;
}
#endif

/* Left-to-right POSIX component resolver (mirror of Python _fs_resolve_posix_canonical). Never consults cwd. */
static int fs_resolve_posix_canonical(const char *cand, char *out, size_t cap, const char **why) {
    char pending[512][512];
    size_t head = 0, tail = 0;
    char cur[PATH_MAX * 2];
    int nonexistent = 0, saw_symlink = 0, hops = 0;
    size_t clen = strlen(cand), i = 0;
    int wants_dir;
    if (!fs_is_posix_abs(cand)) { *why = "not_posix_abs"; return 0; }
    wants_dir = (clen > 1 && cand[clen - 1] == '/') ||
                (clen >= 2 && cand[clen - 2] == '/' && cand[clen - 1] == '.');
    while (i < clen) {
        size_t start, slen;
        while (i < clen && cand[i] == '/') i++;
        if (i >= clen) break;
        start = i;
        while (i < clen && cand[i] != '/') i++;
        slen = i - start;
        if (tail >= 512 || slen >= sizeof pending[0]) { *why = "too_deep"; return 0; }
        memcpy(pending[tail], cand + start, slen);
        pending[tail][slen] = 0;
        tail++;
    }
    strcpy(cur, "/");
    while (head < tail) {
        char comp[512];
        char nxt[PATH_MAX * 2];
        struct stat st;
        strcpy(comp, pending[head++]);
        if (comp[0] == 0 || strcmp(comp, ".") == 0) continue;
        if (strcmp(comp, "..") == 0) {
            if (nonexistent) { *why = "dotdot_after_nonexistent"; return 0; }
            if (strcmp(cur, "/") != 0) {
                char *sl = strrchr(cur, '/');
                if (sl && sl != cur) *sl = 0;
                else strcpy(cur, "/");
            }
            continue;
        }
        {
            size_t cl = strlen(cur), ml = strlen(comp);
            if (cl == 1 && cur[0] == '/') {
                if (1 + ml + 1 > sizeof nxt) { *why = "long"; return 0; }
                nxt[0] = '/';
                memcpy(nxt + 1, comp, ml + 1);
            } else {
                if (cl + 1 + ml + 1 > sizeof nxt) { *why = "long"; return 0; }
                memcpy(nxt, cur, cl);
                nxt[cl] = '/';
                memcpy(nxt + cl + 1, comp, ml + 1);
            }
        }
        if (nonexistent) {
            strcpy(cur, nxt);
            continue;
        }
        if (lstat(nxt, &st) != 0) {
            if (errno == ENOENT) {
                nonexistent = 1;
                strcpy(cur, nxt);
                continue;
            }
            if (errno == ENOTDIR) { *why = "enotdir"; return 0; }
            *why = "lstat";
            return 0;
        }
        if (S_ISLNK(st.st_mode)) {
            char tbuf[PATH_MAX * 2];
            ssize_t rl;
            char tsegs[256][512];
            size_t nt = 0, ti = 0, rem, k;
            hops++;
            if (hops > 40) { *why = "eloop"; return 0; }
            saw_symlink = 1;
            rl = readlink(nxt, tbuf, sizeof tbuf - 1);
            if (rl < 0) { *why = "readlink"; return 0; }
            tbuf[rl] = 0;
#ifdef _WIN32
            /* Junction and symlink targets arrive as drive paths. Keep a POSIX walk on the current drive. */
            if (isalpha((unsigned char)tbuf[0]) && tbuf[1] == ':' && (tbuf[2] == '/' || tbuf[2] == '\\')) {
                char drive = (char)toupper((unsigned char)tbuf[0]);
                char mapped[PATH_MAX * 2];
                size_t ti2;
                for (ti2 = 0; tbuf[ti2]; ti2++) if (tbuf[ti2] == '\\') tbuf[ti2] = '/';
                if (drive != chroma_win_current_drive()) { *why = "readlink"; return 0; }
                if (snprintf(mapped, sizeof mapped, "%s", tbuf + 2) >= (int)sizeof mapped) { *why = "long"; return 0; }
                if (mapped[0] != '/') { *why = "readlink"; return 0; }
                strcpy(tbuf, mapped);
                rl = (ssize_t)strlen(tbuf);
            }
#endif
            while (ti < (size_t)rl) {
                size_t st0, sl0;
                while (ti < (size_t)rl && tbuf[ti] == '/') ti++;
                if (ti >= (size_t)rl) break;
                st0 = ti;
                while (ti < (size_t)rl && tbuf[ti] != '/') ti++;
                sl0 = ti - st0;
                if (nt >= 256 || sl0 >= sizeof tsegs[0]) { *why = "too_deep"; return 0; }
                memcpy(tsegs[nt], tbuf + st0, sl0);
                tsegs[nt][sl0] = 0;
                nt++;
            }
            if (tbuf[0] == '/') strcpy(cur, "/");
            rem = tail - head;
            if (nt + rem > 512) { *why = "too_deep"; return 0; }
            /* shift remaining pending elements to index nt */
            if (rem > 0) {
                memmove(&pending[nt], &pending[head], rem * sizeof pending[0]);
            }
            for (k = 0; k < nt; k++) strcpy(pending[k], tsegs[k]);
            head = 0;
            tail = nt + rem;
        } else {
            strcpy(cur, nxt);
        }
    }
    if (saw_symlink && nonexistent) { *why = "dangling"; return 0; }
    if (wants_dir) {
        struct stat stf;
        if (nonexistent) { *why = "trailing_dir_nonexistent"; return 0; }
        if (lstat(cur, &stf) != 0 || !S_ISDIR(stf.st_mode)) { *why = "trailing_dir_nondir"; return 0; }
    }
    if (strlen(cur) + 1 > cap) { *why = "long"; return 0; }
    strcpy(out, cur);
    return 1;
}

static int fs_check_scope_allowed(const char *norm_arg, const js_val *cap_fs, const node_policy *pol) {
    js_val *tmp_arr = js_new(JS_ARR);
    node_policy tmp_pol;
    size_t z;
    int ok_cap, ok_loc;
    js_arr_push(tmp_arr, js_cstr(norm_arg));
    memset(&tmp_pol, 0, sizeof tmp_pol);
    tmp_pol.fs_scopes = (char **)xm(calloc(cap_fs->n ? cap_fs->n : 1, sizeof(char *)));
    for (z = 0; z < cap_fs->n; z++) {
        if (cap_fs->items[z]->type == JS_STR && cap_fs->items[z]->s[0]) {
            tmp_pol.fs_scopes[tmp_pol.n_fs_scopes++] = cap_fs->items[z]->s;
        }
    }
    ok_cap = policy_fs_scope_allowed(tmp_arr, &tmp_pol);
    free(tmp_pol.fs_scopes);
    ok_loc = policy_fs_scope_allowed(tmp_arr, pol); /* v0.3.8: empty list denies */
    if (!pol) ok_loc = 0;
    js_free(tmp_arr);
    return ok_cap && ok_loc;
}

/* Returns: 1 = ok (if *have_out == 1, out holds canonical path; if 0, not a path), 0 = violation (err filled) */
static int fs_check_value(const char *v, const js_val *cap_fs, const node_policy *pol,
                          int allow_rel_unusable, char *out, size_t out_cap, int *have_out,
                          char *err, size_t err_cap) {
    size_t vl, q, n_roots = 0, n_abs_roots = 0;
    int cap_fs_is_arr = cap_fs && cap_fs->type == JS_ARR;
    int has_win_scope = 0, rel_roots_unusable = 0;
    int is_unc, is_leading_bs, is_tilde, has_drive, is_drive_abs, is_drive_rel, is_posix_abs;
    int syntactic, exists_in_scope;
    char resolved_set[16][PATH_MAX * 2];
    size_t n_resolved = 0;

    *have_out = 0;
    if (!v || !v[0]) return 1;
    vl = strlen(v);

    if (cap_fs_is_arr) {
        for (q = 0; q < cap_fs->n; q++) {
            const js_val *rv = cap_fs->items[q];
            if (rv->type == JS_STR && rv->s[0]) {
                n_roots++;
                if (fs_root_is_absolute(rv->s)) n_abs_roots++;
                if (fs_is_win_abs(rv->s)) has_win_scope = 1;
            }
        }
    }
    rel_roots_unusable = (n_roots > 0 && n_abs_roots == 0);

    /* 1. Ambiguous leading/trailing space or tab around path/existing name */
    if (v[0] == ' ' || v[0] == '\t' || v[vl - 1] == ' ' || v[vl - 1] == '\t') {
        size_t s0 = 0, e0 = vl;
        char vt[PATH_MAX * 2];
        char vt_nd[PATH_MAX * 2];
        size_t tl, ndl;
        while (s0 < e0 && (v[s0] == ' ' || v[s0] == '\t')) s0++;
        while (e0 > s0 && (v[e0 - 1] == ' ' || v[e0 - 1] == '\t')) e0--;
        tl = e0 - s0;
        if (tl == 0) return 1;
        if (tl >= sizeof vt) { snprintf(err, err_cap, "path arg '%s' outside fs_scope", v); return 0; }
        memcpy(vt, v + s0, tl); vt[tl] = 0;
        {
            const char *noat = vt;
            size_t nal;
            while (*noat == '@') noat++;
            nal = strlen(noat);
            ndl = nal;
            while (ndl > 0 && noat[ndl - 1] == '.') ndl--;
            memcpy(vt_nd, noat, ndl); vt_nd[ndl] = 0;
            if (fs_is_syntactic_path(vt) || fs_exists_under_abs_roots(vt, cap_fs) ||
                (nal > 0 && noat != vt && (fs_is_syntactic_path(noat) || fs_exists_under_abs_roots(noat, cap_fs))) ||
                (ndl > 0 && (fs_is_syntactic_path(vt_nd) || fs_exists_under_abs_roots(vt_nd, cap_fs)))) {
                snprintf(err, err_cap, "ambiguous path arg '%s' with leading/trailing whitespace", v);
                return 0;
            }
        }
        return 1;
    }

    if (v[0] == '@') {
        const char *noat = v;
        size_t s0 = 0, e0, tl, ndl;
        char vt[PATH_MAX * 2], vt_nd[PATH_MAX * 2];
        while (*noat == '@') noat++;
        e0 = strlen(noat);
        while (s0 < e0 && (noat[s0] == ' ' || noat[s0] == '\t')) s0++;
        while (e0 > s0 && (noat[e0 - 1] == ' ' || noat[e0 - 1] == '\t')) e0--;
        tl = e0 - s0;
        if (tl > 0) {
            if (tl >= sizeof vt) { snprintf(err, err_cap, "response-file path arg '%s' forbidden", v); return 0; }
            memcpy(vt, noat + s0, tl); vt[tl] = 0;
            ndl = tl;
            while (ndl > 0 && vt[ndl - 1] == '.') ndl--;
            memcpy(vt_nd, vt, ndl); vt_nd[ndl] = 0;
            if (fs_is_syntactic_path(vt) || fs_exists_under_abs_roots(vt, cap_fs) ||
                (ndl > 0 && (fs_is_syntactic_path(vt_nd) || fs_exists_under_abs_roots(vt_nd, cap_fs)))) {
                snprintf(err, err_cap, "response-file path arg '%s' forbidden", v);
                return 0;
            }
        }
    }

    /* Trailing dot on an existing bare name */
    if (v[vl - 1] == '.' && strcmp(v, ".") != 0 && strcmp(v, "..") != 0 && !fs_is_syntactic_path(v)) {
        size_t ndl = vl;
        char v_nd[PATH_MAX * 2];
        while (ndl > 0 && v[ndl - 1] == '.') ndl--;
        if (ndl > 0 && ndl < sizeof v_nd) {
            memcpy(v_nd, v, ndl); v_nd[ndl] = 0;
            if (fs_exists_under_abs_roots(v_nd, cap_fs)) {
                snprintf(err, err_cap, "ambiguous path arg '%s' with trailing dot", v);
                return 0;
            }
        }
    }

    is_unc = (vl >= 2 && ((v[0] == '/' && v[1] == '/') || (v[0] == '\\' && v[1] == '\\')));
    is_leading_bs = (v[0] == '\\' && !is_unc);
    is_tilde = (v[0] == '~');
    has_drive = (vl >= 2 && isalpha((unsigned char)v[0]) && v[1] == ':');
    is_drive_abs = has_drive && (vl >= 3 && (v[2] == '/' || v[2] == '\\'));
    is_drive_rel = has_drive && !is_drive_abs;
    is_posix_abs = fs_is_posix_abs(v);
    syntactic = fs_is_syntactic_path(v);
    exists_in_scope = syntactic ? 0 : fs_exists_under_abs_roots(v, cap_fs);

    if (!syntactic && !exists_in_scope) {
        if (allow_rel_unusable && rel_roots_unusable) {
            snprintf(err, err_cap, "path arg '%s' outside fs_scope", v);
            return 0;
        }
        return 1;
    }

    if (is_unc || is_leading_bs || is_tilde || is_drive_rel) {
        snprintf(err, err_cap, "path arg '%s' outside fs_scope", v);
        return 0;
    }
    if (strchr(v, '\\') != NULL && !has_win_scope) {
        snprintf(err, err_cap, "backslash path arg '%s' without Windows fs_scope", v);
        return 0;
    }
    if (!cap_fs_is_arr || n_roots == 0) {
        snprintf(err, err_cap, "path arg '%s' with empty fs_scope", v);
        return 0;
    }
    if (!is_posix_abs && !is_drive_abs && n_abs_roots == 0) {
        snprintf(err, err_cap, "path arg '%s' outside fs_scope", v);
        return 0;
    }

    {
        size_t ncand = (is_posix_abs || is_drive_abs) ? 1 : cap_fs->n;
        for (q = 0; q < ncand; q++) {
            char cand[PATH_MAX * 2];
            char resolved[PATH_MAX * 2];
            int is_w = 0;
            const char *why = "";
            if (is_posix_abs || is_drive_abs) {
                if (vl >= sizeof cand) { snprintf(err, err_cap, "path arg '%s' outside fs_scope", v); return 0; }
                strcpy(cand, v);
                is_w = is_drive_abs;
            } else {
                const js_val *rv = cap_fs->items[q];
                if (rv->type != JS_STR || !rv->s[0] || !fs_root_is_absolute(rv->s)) continue;
                is_w = fs_is_win_abs(rv->s);
                if (!fs_join(rv->s, v, cand, sizeof cand)) {
                    snprintf(err, err_cap, "path arg '%s' outside fs_scope", v);
                    return 0;
                }
            }
            if (!syntactic) {
                struct stat lst;
#ifndef _WIN32
                if (is_w) continue;
#endif
                if (lstat(cand, &lst) != 0) continue;
            }
#ifdef _WIN32
            if (chroma_win_path_hazard(cand) || chroma_win_path_hazard(v)) {
                snprintf(err, err_cap, "path arg '%s' outside fs_scope", v);
                return 0;
            }
#endif
            if (is_w) {
#ifdef _WIN32
                {
                    char ident[PATH_MAX * 2];
                    if (chroma_win_identity(cand, ident, sizeof ident) != 0) {
                        snprintf(err, err_cap, "path arg '%s' outside fs_scope", v);
                        return 0;
                    }
                    if (strlen(ident) + 1 > sizeof resolved) {
                        snprintf(err, err_cap, "path arg '%s' outside fs_scope", v);
                        return 0;
                    }
                    strcpy(resolved, ident);
                }
#else
                if (!fs_resolve_windows_lexical(cand, resolved, sizeof resolved, &why)) {
                    snprintf(err, err_cap, "path arg '%s' outside fs_scope", v);
                    return 0;
                }
#endif
            } else {
                if (!fs_resolve_posix_canonical(cand, resolved, sizeof resolved, &why)) {
                    if (strcmp(why, "dangling") == 0)
                        snprintf(err, err_cap, "dangling symlink arg '%s' outside fs_scope", v);
                    else
                        snprintf(err, err_cap, "path arg '%s' outside fs_scope", v);
                    return 0;
                }
            }
            if (!fs_check_scope_allowed(resolved, cap_fs, pol)) {
                snprintf(err, err_cap, "path arg '%s' outside fs_scope", v);
                return 0;
            }
#ifdef _WIN32
            {
                size_t zi;
                int inside = 0;
                for (zi = 0; zi < cap_fs->n; zi++) {
                    const js_val *rv = cap_fs->items[zi];
                    int hit;
                    if (rv->type != JS_STR || !rv->s[0]) continue;
                    hit = chroma_win_path_inside(resolved, rv->s);
                    if (hit < 0) {
                        snprintf(err, err_cap, "path arg '%s' outside fs_scope", v);
                        return 0;
                    }
                    if (hit > 0) { inside = 1; break; }
                }
                if (!inside) {
                    snprintf(err, err_cap, "path arg '%s' outside fs_scope", v);
                    return 0;
                }
                if (pol) {
                    inside = 0;
                    for (zi = 0; zi < pol->n_fs_scopes; zi++) {
                        int hit = chroma_win_path_inside(resolved, pol->fs_scopes[zi]);
                        if (hit < 0) {
                            snprintf(err, err_cap, "path arg '%s' outside fs_scope", v);
                            return 0;
                        }
                        if (hit > 0) { inside = 1; break; }
                    }
                    if (!inside) {
                        snprintf(err, err_cap, "path arg '%s' outside fs_scope", v);
                        return 0;
                    }
                }
            }
#endif
            if (n_resolved < 16) strcpy(resolved_set[n_resolved++], resolved);
        }
    }

    if (n_resolved == 0) {
        snprintf(err, err_cap, "path arg '%s' outside fs_scope", v);
        return 0;
    }
    for (q = 1; q < n_resolved; q++) {
        if (strcmp(resolved_set[q], resolved_set[0]) != 0) {
            snprintf(err, err_cap, "path arg '%s' resolves differently under multiple fs_scope roots", v);
            return 0;
        }
    }
    if (strlen(resolved_set[0]) + 1 > out_cap) {
        snprintf(err, err_cap, "path arg '%s' outside fs_scope", v);
        return 0;
    }
    strcpy(out, resolved_set[0]);
    *have_out = 1;
    return 1;
}

/* v0.3.8 (RT-02): a path positional is always anchored in fs_scope, existing or not; never left to cwd. */
static int fs_force_into_scope(const char *v, const js_val *cap_fs, const node_policy *pol, int dash_is_stdin,
                               char *out, size_t out_cap, char *err, size_t err_cap) {
    size_t vl = strlen(v), q, ncand, n = 0;
    int is_abs, have_root = 0;
    char first[PATH_MAX * 2];
    if (vl == 0 || (strcmp(v, "-") == 0 && dash_is_stdin)) {
        snprintf(out, out_cap, "%s", v);
        return 1;
    }
    if (v[0] == ' ' || v[0] == '\t' || v[vl - 1] == ' ' || v[vl - 1] == '\t') {
        snprintf(err, err_cap, "ambiguous path arg '%s' with leading/trailing whitespace", v);
        return 0;
    }
    if (cap_fs && cap_fs->type == JS_ARR)
        for (q = 0; q < cap_fs->n; q++)
            if (cap_fs->items[q]->type == JS_STR && cap_fs->items[q]->s[0] && fs_root_is_absolute(cap_fs->items[q]->s)) have_root = 1;
    if (!have_root) {
        snprintf(err, err_cap, "path arg '%s' has no absolute fs_scope root", v);
        return 0;
    }
    is_abs = fs_root_is_absolute(v);
    ncand = is_abs ? 1 : cap_fs->n;
    for (q = 0; q < ncand; q++) {
        char cand[PATH_MAX * 2], canon[PATH_MAX * 2];
        int have = 0;
        if (is_abs) {
            if (vl >= sizeof cand) { snprintf(err, err_cap, "path arg '%s' outside fs_scope", v); return 0; }
            strcpy(cand, v);
        } else {
            const js_val *rv = cap_fs->items[q];
            if (rv->type != JS_STR || !rv->s[0] || !fs_root_is_absolute(rv->s)) continue;
            if (!fs_join(rv->s, v, cand, sizeof cand)) { snprintf(err, err_cap, "path arg '%s' outside fs_scope", v); return 0; }
        }
        if (!fs_check_value(cand, cap_fs, pol, 0, canon, sizeof canon, &have, err, err_cap)) return 0;
        if (!have) { snprintf(err, err_cap, "path arg '%s' outside fs_scope", v); return 0; }
        if (n == 0) strcpy(first, canon);
        else if (strcmp(first, canon) != 0) {
            snprintf(err, err_cap, "path arg '%s' resolves differently under multiple fs_scope roots", v);
            return 0;
        }
        n++;
    }
    if (n == 0 || strlen(first) + 1 > out_cap) { snprintf(err, err_cap, "path arg '%s' outside fs_scope", v); return 0; }
    strcpy(out, first);
    return 1;
}

static int json_truthy(const js_val *v) {
    if (!v) return 0;
    switch (v->type) {
    case JS_NULL: return 0;
    case JS_BOOL: return v->b;
    case JS_INT: return v->i != 0;
    case JS_STR: return v->slen > 0;
    case JS_ARR: return v->n > 0;
    case JS_OBJ: return v->m > 0;
    default: return 1;
    }
}

/* Unified v0.3.3 EXEC token path check (for both template constants and dynamic args). */
static int fs_check_and_rewrite_token(const char *sval, const js_val *cap_fs, const node_policy *pol,
                                      char *out, size_t out_cap, int *rewritten,
                                      char *err, size_t err_cap) {
    size_t sl;
    const char *eq;
    *rewritten = 0;
    if (!sval || !sval[0]) return 1;
    sl = strlen(sval);

    /* Opaque '-', '--', or single-char short option '-f' (documented limit) */
    if (strcmp(sval, "-") == 0 || strcmp(sval, "--") == 0 ||
        (sl == 2 && sval[0] == '-' && isalnum((unsigned char)sval[1]))) {
        return 1;
    }

    /* 1. Response-file prefix '@<val>' */
    if (sval[0] == '@' && sl > 1) {
        const char *val = sval; while (*val == '@') val++;
        size_t s0 = 0, e0 = strlen(val), tl, ndl;
        char vt[PATH_MAX * 2], vt_nd[PATH_MAX * 2];
        while (s0 < e0 && (val[s0] == ' ' || val[s0] == '\t')) s0++;
        while (e0 > s0 && (val[e0 - 1] == ' ' || val[e0 - 1] == '\t')) e0--;
        tl = e0 - s0;
        if (tl >= sizeof vt) { snprintf(err, err_cap, "response-file path arg '%s' forbidden", sval); return 0; }
        memcpy(vt, val + s0, tl); vt[tl] = 0;
        ndl = tl;
        while (ndl > 0 && vt[ndl - 1] == '.') ndl--;
        memcpy(vt_nd, vt, ndl); vt_nd[ndl] = 0;
        if (fs_is_syntactic_path(val) || fs_is_syntactic_path(vt) ||
            fs_exists_under_abs_roots(val, cap_fs) ||
            (tl > 0 && fs_exists_under_abs_roots(vt, cap_fs)) ||
            (ndl > 0 && fs_exists_under_abs_roots(vt_nd, cap_fs))) {
            snprintf(err, err_cap, "response-file path arg '%s' forbidden", sval);
            return 0;
        }
        return 1;
    }

    /* 2. Option with '=': '--opt=<val>' or '-o=<val>' */
    if (sval[0] == '-' && (eq = strchr(sval, '=')) != NULL) {
        size_t plen = (size_t)(eq - sval + 1);
        const char *val = eq + 1;
        char canon[PATH_MAX * 2];
        int have = 0;
        if (!val[0]) return 1;
        if (!fs_check_value(val, cap_fs, pol, 0, canon, sizeof canon, &have, err, err_cap)) return 0;
        if (have) {
            if (plen + strlen(canon) + 1 > out_cap) {
                snprintf(err, err_cap, "path arg '%s' outside fs_scope", sval);
                return 0;
            }
            memcpy(out, sval, plen);
            strcpy(out + plen, canon);
            *rewritten = 1;
        }
        return 1;
    }

    /* 3. Short option with attached value: '-o<val>' (len >= 3, not '--', no '=') */
    if (sval[0] == '-' && !(sl >= 2 && sval[1] == '-') && sl >= 3) {
        const char *val = sval + 2;
        size_t s0 = 0, e0 = strlen(val), tl, ndl;
        char vt[PATH_MAX * 2], vt_nd[PATH_MAX * 2];
        while (s0 < e0 && (val[s0] == ' ' || val[s0] == '\t')) s0++;
        while (e0 > s0 && (val[e0 - 1] == ' ' || val[e0 - 1] == '\t')) e0--;
        tl = e0 - s0;
        if (tl >= sizeof vt) { snprintf(err, err_cap, "path arg '%s' outside fs_scope", sval); return 0; }
        memcpy(vt, val + s0, tl); vt[tl] = 0;
        if (val[0] == '@' || vt[0] == '@' || fs_is_syntactic_path(val) || fs_is_syntactic_path(vt)) {
            char canon[PATH_MAX * 2];
            int have = 0;
            if (!fs_check_value(val, cap_fs, pol, 0, canon, sizeof canon, &have, err, err_cap)) return 0;
            if (have) {
                if (2 + strlen(canon) + 1 > out_cap) {
                    snprintf(err, err_cap, "path arg '%s' outside fs_scope", sval);
                    return 0;
                }
                out[0] = sval[0]; out[1] = sval[1];
                strcpy(out + 2, canon);
                *rewritten = 1;
            }
            return 1;
        }
        ndl = tl;
        while (ndl > 0 && vt[ndl - 1] == '.') ndl--;
        memcpy(vt_nd, vt, ndl); vt_nd[ndl] = 0;
        if (fs_exists_under_abs_roots(val, cap_fs) ||
            (tl > 0 && fs_exists_under_abs_roots(vt, cap_fs)) ||
            (ndl > 0 && fs_exists_under_abs_roots(vt_nd, cap_fs))) {
            snprintf(err, err_cap, "ambiguous short-option path arg '%s'", sval);
            return 0;
        }
        return 1;
    }

    /* 4. Bare / long-flag / path token */
    return fs_check_value(sval, cap_fs, pol, 1, out, out_cap, rewritten, err, err_cap);
}

static void exec_loop(ctx *c);


static void exec_loop(ctx *c) {
    const chrm_module *m = c->m;
    const uint8_t *code = m->code;
    int64_t n = (int64_t)m->code_len;
    state_t *s = &c->s;
    while (c->pc < n) {
        int64_t op_pc;
        int op;
        char det[400];
        if (c->pc < 0 || !c->valid[(size_t)c->pc]) {
            snprintf(det, sizeof det, "pc=%lld is not an instruction boundary", (long long)c->pc);
            TRAP_RET("ERR_UNALIGNED_PC", det);
        }
        if (c->boil <= 0) TRAP_RET("ERR_BOIL_EXHAUSTED", "BOIL step fuel depleted (anti-infinite-loop guard)");
        c->boil -= 1;
        c->steps += 1;
        op_pc = c->pc;
        op = code[c->pc];
        c->pc += 1;
        if (!opcode_known(op)) {
            snprintf(det, sizeof det, "UNKNOWN_OPCODE:0x%02x", op);
            c->r->raised = 1;
            snprintf(c->r->raised_msg, sizeof c->r->raised_msg, "ValueError: %d is not a valid Opcode", op);
            TRAP_RET("ERR_UNKNOWN_OPCODE", det);
        }
        {
            sbuf tb;
            sbuf_init(&tb);
            sbuf_puts(&tb, c->trace);
            sbuf_putc(&tb, '|');
            sbuf_puts(&tb, c->vm->node_id);
            sbuf_putc(&tb, '|');
            snprintf(det, sizeof det, "%lld", (long long)op_pc);
            sbuf_puts(&tb, det);
            sbuf_putc(&tb, '|');
            sbuf_puts(&tb, opcode_name(op));
            sha256_hex(tb.data, tb.len, c->trace);
            sbuf_free(&tb);
        }
        switch (op) {
        case OP_NOP:
            break;
        case OP_PUSH_DATA: {
            uint16_t idx;
            const chrm_const *k;
            cval *v;
            if (!NEED(2)) TRAP_RET("ERR_TRUNCATED_OPERAND", "PUSH_DATA");
            idx = rd_u16(code + c->pc);
            c->pc += 2;
            if (idx >= m->n_consts) TRAP_RET("ERR_CONST_OOB", "PUSH_DATA");
            k = &m->consts[idx];
            {
                const char *cprov = (!c->is_hopped || c->program_trusted) ? "const_data" : "remote";
                if (k->kind == CONST_UTF8_STR) {
                    v = cval_new(COL_DATA, "str");
                    v->str = (char *)xm(malloc(k->slen + 1));
                    memcpy(v->str, k->str, k->slen + 1);
                    v->slen = k->slen;
                    snprintf(v->provenance, sizeof v->provenance, "%s", cprov);
                } else if (k->kind == CONST_INT64) {
                    v = cval_new(COL_DATA, "int");
                    v->i = k->i;
                    snprintf(v->provenance, sizeof v->provenance, "%s", cprov);
                } else {
                    snprintf(det, sizeof det, "PUSH_DATA on non-data const kind %d", k->kind);
                    TRAP_RET("ERR_COLOR_VIOLATION", det);
                }
            }

            push(s, v);
            break;
        }
        case OP_PUSH_TRUTH: {
            int tv;
            cval *v;
            if (!NEED(1)) TRAP_RET("ERR_TRUNCATED_OPERAND", "PUSH_TRUTH");
            tv = code[c->pc++];
            if (tv > 2) TRAP_RET("ERR_BAD_TRUTH3", "PUSH_TRUTH");
            v = cval_new(COL_GATE, "truth3");
            v->i = tv;
            push(s, v);
            break;
        }
        case OP_PUSH_NARS: {
            uint16_t f, cc;
            cval *v;
            if (!NEED(4)) TRAP_RET("ERR_TRUNCATED_OPERAND", "PUSH_NARS");
            f = rd_u16(code + c->pc);
            cc = rd_u16(code + c->pc + 2);
            c->pc += 4;
            if (f > 10000 || cc > 9999) {
                snprintf(det, sizeof det, "f_bps=%u, c_bps=%u", f, cc);
                TRAP_RET("ERR_INVALID_NARS", det);
            }
            v = cval_new(COL_GATE, "nars");
            v->f_bps = f;
            v->c_bps = cc;
            push(s, v);
            break;
        }
        case OP_LOAD: {
            int rr;
            if (!NEED(1)) TRAP_RET("ERR_TRUNCATED_OPERAND", "LOAD");
            rr = code[c->pc++];
            if (!s->regs[rr]) { snprintf(det, sizeof det, "register r%d not initialized", rr); TRAP_RET("ERR_UNINIT_REG", det); }
            push(s, cval_clone(s->regs[rr]));
            break;
        }
        case OP_STORE: {
            int rr;
            if (!NEED(1)) TRAP_RET("ERR_TRUNCATED_OPERAND", "STORE");
            rr = code[c->pc++];
            if (!s->sp) TRAP_RET("ERR_STACK_UNDERFLOW", "STORE");
            cval_free(s->regs[rr]);
            s->regs[rr] = pop(s);
            break;
        }
        case OP_LOAD_CAP: {
            uint16_t idx;
            cval *v;
            if (!NEED(2)) TRAP_RET("ERR_TRUNCATED_OPERAND", "LOAD_CAP");
            idx = rd_u16(code + c->pc);
            c->pc += 2;
            if (idx >= m->n_caps) TRAP_RET("ERR_CAP_OOB", "LOAD_CAP");
            v = cval_new(COL_CAP, "cap");
            v->obj = js_clone(m->caps[idx]);
            push(s, v);
            break;
        }
        case OP_ENDORSE: {
            uint16_t maxb;
            cval *top, *v;
            char *ps;
            endorse_res er;
            if (!NEED(2)) TRAP_RET("ERR_TRUNCATED_OPERAND", "ENDORSE");
            maxb = rd_u16(code + c->pc);
            c->pc += 2;
            if (!s->sp) TRAP_RET("ERR_STACK_UNDERFLOW", "ENDORSE");
            top = pop(s);
            if (top->color != COL_DATA) {
                snprintf(det, sizeof det, "ENDORSE requires #DATA, got color %d", top->color);
                cval_free(top);
                TRAP_RET("ERR_COLOR_VIOLATION", det);
            }
            size_t psl;
            ps = payload_bytes(top, &psl);
            (void)psl;
            endorse_v02(ps, psl, maxb, &er);
            if (!er.ok) {
                snprintf(det, sizeof det, "%s (bpb_milli=%ld, max=%u)", er.msg, er.bpb_milli, maxb);
                free(ps);
                cval_free(top);
                TRAP_RET("ERR_ENDORSE_DENIED", det);
            }
            /* v0.3.1: Ed25519-authenticated endorsement receipt bound to (node, key, program, payload, bpb, max) */
            {
                char *rc = keyring_sign_endorse_ed25519(c->vm->kr, c->vm->nk, c->vm->node_id, m->program_id, ps, psl, er.bpb_milli, (long)maxb);
                if (!rc) {
                    free(ps); cval_free(top);
                    c->r->raised = 1;
                    if (c->vm->nk && c->vm->node_id && strcmp(c->vm->nk->node_id, c->vm->node_id) == 0 && !(c->vm->kr && keyring_local_node_revoked(c->vm->kr, c->vm->nk, c->vm->node_id)))
                        snprintf(c->r->raised_msg, sizeof c->r->raised_msg, "ED25519_SIGN_FAILED:%s", c->vm->node_id);
                    else
                        snprintf(c->r->raised_msg, sizeof c->r->raised_msg, "NO_ACTIVE_KEY_FOR_NODE:%s", c->vm->node_id);
                    snprintf(c->r->status, sizeof c->r->status, "ERROR");
                    return;
                }
                v = top;
                free(v->receipt);
                v->receipt = rc;
            }
            free(ps);
            v->endorsed = 1;
            if (!v->provenance[0]) snprintf(v->provenance, sizeof v->provenance, "untrusted");
            push(s, v);
            break;
        }
        case OP_QUERY_BELIEF: {
            uint16_t idx;
            const char *atom;
            char *atom_alloc = NULL;
            const js_val *b;
            cval *v;
            if (!NEED(2)) TRAP_RET("ERR_TRUNCATED_OPERAND", "QUERY_BELIEF");
            idx = rd_u16(code + c->pc);
            c->pc += 2;
            if (idx >= m->n_consts) TRAP_RET("ERR_CONST_OOB", "QUERY_BELIEF");
            atom = const_py_str(&m->consts[idx]); atom_alloc = (char *)atom;
            b = atom ? js_obj_get(c->vm->beliefs, atom) : NULL;
            v = cval_new(COL_GATE, "truth3");
            v->i = TV_UNDEFINED;
            if (b) {
                if (b->type == JS_STR) {
                    char up[16];
                    size_t q;
                    snprintf(up, sizeof up, "%s", b->s);
                    for (q = 0; up[q]; q++) if (up[q] >= 'a' && up[q] <= 'z') up[q] = (char)(up[q] - 32);
                    if (strcmp(up, "TRUE") == 0) v->i = TV_TRUE;
                    else if (strcmp(up, "FALSE") == 0) v->i = TV_FALSE;
                } else if (b->type == JS_ARR && b->n == 2) {
                    double f = 0.0, cc = 0.0;
                    long fb, cb;
                    if (!parse_belief_double(b->items[0], &f) || !parse_belief_double(b->items[1], &cc) ||
                        !isfinite(f) || !isfinite(cc) || f < 0.0 || f > 1.0 || cc < 0.0 || cc > 1.0) {
                        cval_free(v); free(atom_alloc);
                        TRAP_RET("ERR_INVALID_NARS", "QUERY_BELIEF NARS out of range");
                    }
                    fb = py_round_to_long(f * 10000.0);
                    cb = py_round_to_long(cc * 10000.0);
                    snprintf(v->kind, sizeof v->kind, "nars");
                    v->f_bps = fb;
                    v->c_bps = cb < 9999 ? cb : 9999;
                } else if (b->type == JS_OBJ && js_obj_get(b, "f_bps") && js_obj_get(b, "c_bps")) {
                    const js_val *jf = js_obj_get(b, "f_bps");
                    const js_val *jc = js_obj_get(b, "c_bps");
                    if (!jf || jf->type != JS_INT || !jc || jc->type != JS_INT ||
                        jf->i < 0 || jf->i > 10000 || jc->i < 0 || jc->i > 9999) {
                        cval_free(v); free(atom_alloc);
                        TRAP_RET("ERR_INVALID_NARS", "QUERY_BELIEF invalid f_bps/c_bps");
                    }
                    snprintf(v->kind, sizeof v->kind, "nars");
                    v->f_bps = jf->i;
                    v->c_bps = jc->i;
                }
            }
            free(atom_alloc);
            push(s, v);
            break;
        }
        case OP_NARS_TO_GATE: {
            uint16_t ft, ff, cm;
            cval *top;
            if (!NEED(6)) TRAP_RET("ERR_TRUNCATED_OPERAND", "NARS_TO_GATE");
            ft = rd_u16(code + c->pc);
            ff = rd_u16(code + c->pc + 2);
            cm = rd_u16(code + c->pc + 4);
            c->pc += 6;
            if (!s->sp) TRAP_RET("ERR_STACK_UNDERFLOW", "NARS_TO_GATE");
            top = pop(s);
            if (top->color != COL_GATE) {
                snprintf(det, sizeof det, "NARS_TO_GATE requires ?GATE, got color %d", top->color);
                cval_free(top);
                TRAP_RET("ERR_COLOR_VIOLATION", det);
            }
            if (strcmp(top->kind, "truth3") == 0) { push(s, top); break; }
            if (strcmp(top->kind, "nars") == 0) {
                cval *v = cval_new(COL_GATE, "truth3");
                int64_t f = top->f_bps, cc = top->c_bps;
                if (!(f >= 0 && f <= 10000 && cc >= 0 && cc <= 9999)) { cval_free(top); cval_free(v); TRAP_RET("ERR_INVALID_NARS", "NARS_TO_GATE"); }
                if (cc < cm) v->i = TV_UNDEFINED;
                else if (f >= ft) v->i = TV_TRUE;
                else if (f <= ff) v->i = TV_FALSE;
                else v->i = TV_UNDEFINED;
                cval_free(top);
                push(s, v);
                break;
            }
            snprintf(det, sizeof det, "%s", top->kind);
            cval_free(top);
            TRAP_RET("ERR_BAD_GATE_KIND", det);
        }
        case OP_GATE_NOT: {
            cval *a;
            if (!s->sp) TRAP_RET("ERR_STACK_UNDERFLOW", "GATE_NOT");
            a = pop(s);
            if (a->color != COL_GATE || strcmp(a->kind, "truth3") != 0) { cval_free(a); TRAP_RET("ERR_COLOR_VIOLATION", "GATE_NOT requires ?GATE(truth3)"); }
            if (a->i == TV_TRUE) a->i = TV_FALSE;
            else if (a->i == TV_FALSE) a->i = TV_TRUE;
            push(s, a);
            break;
        }
        case OP_GATE_AND:
        case OP_GATE_OR: {
            cval *bv, *av;
            int a, b, res;
            if (s->sp < 2) TRAP_RET("ERR_STACK_UNDERFLOW", opcode_name(op));
            bv = pop(s);
            av = pop(s);
            if (av->color != COL_GATE || bv->color != COL_GATE || strcmp(av->kind, "truth3") != 0 || strcmp(bv->kind, "truth3") != 0) {
                cval_free(av); cval_free(bv);
                snprintf(det, sizeof det, "%s requires two ?GATE(truth3)", opcode_name(op));
                TRAP_RET("ERR_COLOR_VIOLATION", det);
            }
            a = truth_of(av);
            b = truth_of(bv);
            if (op == OP_GATE_AND) {
                if (a == TV_FALSE || b == TV_FALSE) res = TV_FALSE;
                else if (a == TV_TRUE && b == TV_TRUE) res = TV_TRUE;
                else res = TV_UNDEFINED;
            } else {
                if (a == TV_TRUE || b == TV_TRUE) res = TV_TRUE;
                else if (a == TV_FALSE && b == TV_FALSE) res = TV_FALSE;
                else res = TV_UNDEFINED;
            }
            cval_free(bv);
            av->i = res;
            push(s, av);
            break;
        }
        case OP_BRANCH3: {
            int ot, of, ou;
            cval *cond;
            if (!NEED(6)) TRAP_RET("ERR_TRUNCATED_OPERAND", "BRANCH3");
            ot = rd_i16(code + c->pc);
            of = rd_i16(code + c->pc + 2);
            ou = rd_i16(code + c->pc + 4);
            c->pc += 6;
            if (!s->sp) TRAP_RET("ERR_STACK_UNDERFLOW", "BRANCH3");
            cond = pop(s);
            if (cond->color != COL_GATE || strcmp(cond->kind, "truth3") != 0) { cval_free(cond); TRAP_RET("ERR_COLOR_VIOLATION", "BRANCH3 requires ?GATE(truth3)"); }
            if (cond->i == TV_TRUE) c->pc += ot;
            else if (cond->i == TV_FALSE) c->pc += of;
            else c->pc += ou;
            cval_free(cond);
            break;
        }
        case OP_JMP: {
            int off;
            if (!NEED(2)) TRAP_RET("ERR_TRUNCATED_OPERAND", "JMP");
            off = rd_i16(code + c->pc);
            c->pc += 2;
            c->pc += off;
            break;
        }
        case OP_EXEC: {
            uint16_t cidx;
            int argc, j;
            cval **args, *capv;
            const js_val *cap, *tpl, *allow;
            char buf[256], norm[512], an[512];
            const char *terr, *cn;
            int saw_end = 0, allowed = 0;
            sbuf out;
            js_val *concrete;
            if (!NEED(3)) TRAP_RET("ERR_TRUNCATED_OPERAND", "EXEC");
            cidx = rd_u16(code + c->pc);
            argc = code[c->pc + 2];
            c->pc += 3;
            if (s->sp < (size_t)argc + 1) TRAP_RET("ERR_STACK_UNDERFLOW", "EXEC");
            args = (cval **)xm(calloc((size_t)argc + 1, sizeof *args));
            for (j = argc - 1; j >= 0; j--) args[j] = pop(s);
            capv = pop(s);
            if (capv->color != COL_CAP || strcmp(capv->kind, "cap") != 0 || !capv->obj) { for (j = 0; j < argc; j++) cval_free(args[j]); free(args); cval_free(capv); TRAP_RET("ERR_COLOR_VIOLATION", "EXEC requires @CAP handle"); }
            cap = capv->obj;
            cn = cap_node(cap);
            if (!(cn && (strcmp(cn, "*") == 0 || strcmp(cn, c->vm->node_id) == 0))) {
                snprintf(det, sizeof det, "@cap for %s, running on %s", cn ? cn : "None", c->vm->node_id);
                for (j = 0; j < argc; j++) cval_free(args[j]);
                free(args); cval_free(capv);
                TRAP_RET("ERR_CAP_NODE_MISMATCH", det);
            }
            if (cidx >= m->n_consts || m->consts[cidx].kind != CONST_EXEC_CMD_JSON) {
                for (j = 0; j < argc; j++) cval_free(args[j]);
                free(args); cval_free(capv);
                TRAP_RET("ERR_EXEC_BAD_CMD_CONST", "EXEC");
            }
            tpl = m->consts[cidx].json;
            terr = validate_exec_template(tpl, buf, sizeof buf);
            if (terr) {
                for (j = 0; j < argc; j++) cval_free(args[j]);
                free(args); cval_free(capv);
                TRAP_RET("ERR_EXEC_TEMPLATE", terr);
            }
            if (normalize_ntfs_exe_name(tpl->items[0]->s, norm, sizeof norm) != 0) { /* memoria F11 */
                for (j = 0; j < argc; j++) cval_free(args[j]);
                free(args); cval_free(capv);
                TRAP_RET("ERR_EXEC_ARGV0_TOO_LONG", "EXEC argv[0] too long");
            }
            allow = js_obj_get(cap, "cmd_allowlist");
            if (allow && allow->type == JS_ARR) {
                size_t q;
                for (q = 0; q < allow->n; q++) {
                    if (allow->items[q]->type != JS_STR) continue;
                    if (normalize_ntfs_exe_name(allow->items[q]->s, an, sizeof an) != 0) continue; /* memoria F11 */
                    if (strcmp(an, norm) == 0) allowed = 1;
                }
            }
            if (!allowed) {
                snprintf(det, sizeof det, "'%s' not in @%s", tpl->items[0]->s, js_str_or(js_obj_get(cap, "name"), "None"));
                for (j = 0; j < argc; j++) cval_free(args[j]);
                free(args); cval_free(capv);
                TRAP_RET("ERR_CAP_ALLOWLIST", det);
            }
            if (c->from_legacy_hmac) {
                snprintf(det, sizeof det, "frame authenticated via legacy HMAC cannot reach EXEC on %.64s", c->vm->node_id);
                for (j = 0; j < argc; j++) cval_free(args[j]);
                free(args); cval_free(capv);
                TRAP_RET("ERR_LEGACY_HMAC_NO_EXEC_TRUST", det);
            }
            /* Fix #2: destination local policy (deny by default; origin @cap can only narrow) */
            const cmd_policy *cpol = policy_find_cmd(c->vm->policy, norm);
            if (!cpol) {
                snprintf(det, sizeof det, "command '%.128s' not allowed by local policy on %.64s", norm, c->vm->node_id);
                for (j = 0; j < argc; j++) cval_free(args[j]);
                free(args); cval_free(capv);
                TRAP_RET("ERR_LOCAL_POLICY_DENIED", det);
            }
            if (policy_is_launcher_cmd(norm) && !cpol->allow_command_launcher) {
                snprintf(det, sizeof det, "launcher command '%.128s' requires allow_command_launcher=true on %.64s", norm, c->vm->node_id);
                for (j = 0; j < argc; j++) cval_free(args[j]);
                free(args); cval_free(capv);
                TRAP_RET("ERR_LOCAL_POLICY_DENIED", det);
            }
            if (guard_is_refused_destructive(norm)) {
                snprintf(det, sizeof det, "'%.128s' destroys files and cannot be signed per file", norm);
                for (j = 0; j < argc; j++) cval_free(args[j]);
                free(args); cval_free(capv);
                TRAP_RET("ERR_EXEC_DELETE_UNSUPPORTED", det);
            }
            if (guard_is_delete(norm) && !cpol->has_require) {
                snprintf(det, sizeof det, "'%.128s' needs a 'require' rule in the local policy", norm);
                for (j = 0; j < argc; j++) cval_free(args[j]);
                free(args); cval_free(capv);
                TRAP_RET("ERR_LOCAL_POLICY_DENIED", det);
            }
            if ((c->vm->policy && c->vm->policy->n_fs_scopes > 0) || json_truthy(js_obj_get(cap, "fs_scope"))) {
                if (!policy_fs_scope_allowed(js_obj_get(cap, "fs_scope"), c->vm->policy)) {
                    snprintf(det, sizeof det, "fs_scope exceeds local policy on %s", c->vm->node_id);
                    for (j = 0; j < argc; j++) cval_free(args[j]);
                    free(args); cval_free(capv);
                    TRAP_RET("ERR_LOCAL_POLICY_DENIED", det);
                }
            }
            for (j = 1; j < (int)tpl->n; j++) if (tpl->items[j]->type == JS_STR && strcmp(tpl->items[j]->s, "--") == 0) saw_end = 1;
            concrete = js_new(JS_ARR);
            if (tpl->n > 0) js_arr_push(concrete, js_clone(tpl->items[0]));
            /* v0.3.3 (F1): template constants in tpl[1..] go through the exact same fs_scope
             * classification and canonical rewriting as dynamic arguments. */
            {
                const js_val *cap_fs = js_obj_get(cap, "fs_scope");
                for (j = 1; j < (int)tpl->n; j++) {
                    char tok_out[PATH_MAX * 2];
                    int tok_rew = 0;
                    if (tpl->items[j]->type == JS_STR) {
                        if (!fs_check_and_rewrite_token(tpl->items[j]->s, cap_fs, c->vm->policy,
                                                        tok_out, sizeof tok_out, &tok_rew, det, sizeof det)) {
                            int qk;
                            js_free(concrete);
                            for (qk = 0; qk < argc; qk++) cval_free(args[qk]);
                            free(args); cval_free(capv);
                            TRAP_RET("ERR_FS_SCOPE_VIOLATION", det);
                        }
                        js_arr_push(concrete, tok_rew ? js_cstr(tok_out) : js_clone(tpl->items[j]));
                    } else {
                        js_arr_push(concrete, js_clone(tpl->items[j]));
                    }
                }
            }
            for (j = 0; j < argc; j++) {
                cval *a = args[j];
                char *sv;
                if (a->color != COL_DATA || !a->endorsed) {
                    snprintf(det, sizeof det, "unendorsed arg %d", j);
                    js_free(concrete);
                    for (j = 0; j < argc; j++) cval_free(args[j]); /* memoria F09: free every popped arg */
                    free(args); cval_free(capv);
                    TRAP_RET("ERR_UNENDORSED_DATA_IN_EXEC", det);
                }
                size_t svl;
                sv = payload_bytes(a, &svl);
                {
                    char cmsg[64];
                    int win;
                    const char *lp = sv;
                    size_t lq = 0;
                    int bad = 0;
                    const char *code_s = NULL;
                    /* Fix #4: control chars & SHELL_METACHARS in concrete args, '/flag' on Windows nodes */
                    if (uni_forbidden_controls(sv, svl, cmsg, sizeof cmsg)) {
                        bad = 1; code_s = "ERR_ARG_CONTROL_CHAR_FORBIDDEN";
                        snprintf(det, sizeof det, "%s", cmsg);
                    }
                    if (!bad) {
                        size_t z;
                        for (z = 0; z < svl; z++) {
                            if (strchr("|&;$<>\n\r", sv[z]) && sv[z] != '\0') { bad = 1; break; }
                            if (sv[z] == '\x60' || sv[z] == '\0') { bad = 1; break; }
                        }
                        if (bad) {
                            code_s = "ERR_ARG_SHELL_META_FORBIDDEN";
                            snprintf(det, sizeof det, "arg '%s' contains shell metacharacter", sv);
                        }
                    }
                    while (!bad && lq < svl) {
                        size_t nq = lq;
                        if (!uni_is_space(u8_next((const uint8_t *)sv, svl, &nq))) break;
                        lq = nq;
                    }
                    lp = sv + lq;
                    if (!bad && !saw_end && lq < svl && *lp == '-') {
                        bad = 1; code_s = "ERR_PROMOTED_DATA_FLAG_INJECTION";
                        snprintf(det, sizeof det, "arg '%s' starts with '-' without '--'", sv);
                    }
#ifdef _WIN32
                    win = 1; /* v0.3.8 (RT-04): platform only, no machine names */
#else
                    win = 0;
#endif
                    if (!bad && !saw_end && win && lq < svl && *lp == '/') {
                        bad = 1; code_s = "ERR_PROMOTED_DATA_FLAG_INJECTION";
                        snprintf(det, sizeof det, "Windows arg '%s' starts with '/' without '--'", sv);
                    }
                    if (bad) {
                        free(sv);
                        js_free(concrete);
                        for (j = 0; j < argc; j++) cval_free(args[j]); /* memoria F09 */
                        free(args); cval_free(capv);
                        TRAP_RET(code_s, det);
                    }
                    {
                        char fs_checked[PATH_MAX * 2];
                        int fs_have_checked = 0;
                        const js_val *cap_fs = js_obj_get(cap, "fs_scope");
                        if (!fs_check_and_rewrite_token(sv, cap_fs, c->vm->policy,
                                                        fs_checked, sizeof fs_checked, &fs_have_checked,
                                                        det, sizeof det)) {
                            free(sv); js_free(concrete);
                            for (j = 0; j < argc; j++) cval_free(args[j]); /* memoria F09 */
                            free(args); cval_free(capv);
                            TRAP_RET("ERR_FS_SCOPE_VIOLATION", det);
                        }
                        js_arr_push(concrete, fs_have_checked ? js_cstr(fs_checked) : js_str(sv, svl));
                    }
                }
                free(sv);

            }
            /* v0.3.8 (RT-02/RT-10): flag table, then every path positional is resolved inside fs_scope */
            guard_path gp[GUARD_MAX_PATHS];
            size_t ngp = 0;
            {
                int recursive = 0, dash_is_stdin, qk;
                const char *gcode = NULL;
                const js_val *cap_fs = js_obj_get(cap, "fs_scope");
                const char *bad_code = NULL;
                if (guard_classify(norm, concrete, cpol, gp, &ngp, &recursive, &gcode, det, sizeof det) != 0) {
                    bad_code = gcode;
                } else if (guard_needs_path(norm, recursive, ngp)) {
                    bad_code = "ERR_EXEC_PATH_REQUIRED";
                    snprintf(det, sizeof det, "%.64s needs an explicit path inside fs_scope", norm);
                }
                dash_is_stdin = !(guard_is_delete(norm) || strcmp(norm, "ls") == 0);
                for (qk = 0; !bad_code && qk < (int)ngp; qk++) {
                    js_val *item = concrete->items[gp[qk].idx];
                    const char *full = item->s;
                    char forced[PATH_MAX * 2];
                    size_t plen = gp[qk].prefix;
                    if (!fs_force_into_scope(full + plen, cap_fs, c->vm->policy, dash_is_stdin, forced, sizeof forced, det, sizeof det)) {
                        bad_code = "ERR_FS_SCOPE_VIOLATION";
                    } else if (strcmp(full + plen, forced) != 0) {
                        sbuf nb;
                        sbuf_init(&nb);
                        sbuf_append(&nb, full, plen);
                        sbuf_puts(&nb, forced);
                        concrete->items[gp[qk].idx] = js_str(nb.data ? nb.data : "", nb.len);
                        js_free(item);
                        sbuf_free(&nb);
                    }
                }
                if (!bad_code && guard_is_delete(norm) && ngp != 1) {
                    bad_code = "ERR_EXEC_DELETE_ONE_FILE";
                    snprintf(det, sizeof det, "%.64s takes exactly one file per EXEC", norm);
                }
                if (bad_code) {
                    js_free(concrete);
                    for (j = 0; j < argc; j++) cval_free(args[j]);
                    free(args); cval_free(capv);
                    TRAP_RET(bad_code, det);
                }
            }
            /* Fix #4: CaMeL-style provenance + per-argument typed validators or explicit Ed25519 owner approval */
            js_val *pending_targets = NULL;
            {
                const char *pcode = NULL;
                char pdet[360];
                int max_args = policy_cmd_max_args(cpol);
                pdet[0] = 0;
                if (argc > max_args) {
                    pcode = "ERR_EXEC_POLICY_ARGC";
                    snprintf(pdet, sizeof pdet, "argc=%d exceeds max_args=%d for %.128s", argc, max_args, norm);
                } else {
                    for (j = 0; j < argc; j++) {
                        size_t alen;
                        char *av = payload_bytes(args[j], &alen);
                        const char *prov = args[j]->provenance[0] ? args[j]->provenance : "untrusted";
                        if (!policy_prov_allowed(cpol, (size_t)j, prov)) {
                            pcode = "ERR_EXEC_PROVENANCE_DENIED";
                            snprintf(pdet, sizeof pdet, "arg[%d] provenance '%.32s' not allowed for %.128s", j, prov, norm);
                            free(av);
                            break;
                        }
                        if ((size_t)j >= cpol->n_validators) {
                            pcode = "ERR_EXEC_ARG_POLICY_DENIED";
                            snprintf(pdet, sizeof pdet, "arg[%d] (prov=%.32s) has no declared validator for %.128s", j, prov, norm);
                            free(av);
                            break;
                        } else {
                            char vreason[128];
                            if (!validate_typed_arg(cpol->arg_validators[j], av, alen, vreason, sizeof vreason)) {
                                pcode = "ERR_EXEC_ARG_POLICY_DENIED";
                                snprintf(pdet, sizeof pdet, "arg[%d] (prov=%s) failed validator %s: %s", j, prov, cpol->arg_validators[j], vreason);
                                free(av);
                                break;
                            }
                        }
                        free(av);
                    }
                }
                /* v0.3.8: permission is decided by the destination policy, not by the program. */
                int read_only = !policy_is_launcher_cmd(norm);
                int mandatory = !read_only || cpol->require_owner_approval || cpol->require_content_binding;
                int must_bind = guard_is_delete(norm) ? 2 : ((!read_only || cpol->require_content_binding) ? 1 : 0);
                js_val *bound = NULL;
                {
                    size_t bi;
                    const char *perm_code = NULL;
                    int64_t limit = guard_is_delete(norm) ? 1 : -1, used = 0;
                    const js_val *lv = (c->vm->policy && c->vm->policy->max_actions) ? js_obj_get(c->vm->policy->max_actions, norm) : NULL;
                    const js_val *uv = js_obj_get(c->actions, norm);
                    for (bi = 0; bi < cpol->n_require_beliefs; bi++) {
                        if (!guard_belief_is_true(c->vm->beliefs ? js_obj_get(c->vm->beliefs, cpol->require_beliefs[bi]) : NULL)) {
                            perm_code = "ERR_EXEC_PERMISSION";
                            snprintf(det, sizeof det, "required belief '%.100s' is not TRUE for %.64s", cpol->require_beliefs[bi], norm);
                            break;
                        }
                    }
                    if (lv) limit = lv->i;
                    if (uv) used = uv->i;
                    if (!perm_code && limit >= 0 && used >= limit) {
                        perm_code = "ERR_EXEC_ACTION_LIMIT";
                        snprintf(det, sizeof det, "%.64s already used %lld of %lld allowed actions", norm, (long long)limit, (long long)limit);
                    }
                    if (perm_code) {
                        js_free(concrete);
                        for (j = 0; j < argc; j++) cval_free(args[j]);
                        free(args); cval_free(capv);
                        TRAP_RET(perm_code, det);
                    }
                }
                if (pcode || mandatory) {
                    int approved = 0;
                    char last_app[160];
                    snprintf(last_app, sizeof last_app, "NO_OWNER_EXEC_APPROVAL");
                    if (cpol->allow_owner_approval && c->vm->exec_approvals && c->vm->exec_approvals->type == JS_ARR) {
                        size_t ti;
                        for (ti = 0; ti < c->vm->exec_approvals->n; ti++) {
                            char ast[96], anonce[160], rerr[256];
                            int64_t aexp = 0;
                             const char *exp_fid = c->active_frame_id ? c->active_frame_id : ""; /* v0.3.8 (RT-06) */
                             const char *exp_csha = c->active_content_sha256 ? c->active_content_sha256 : "";
                            if (!verify_owner_approval_json(
                                    c->vm->exec_approvals->items[ti], c->vm->kr, "exec_approval",
                                    m->program_id, m->sha256, c->vm->node_id, norm, concrete,
                                    c->now, c->vm->max_frame_future_ms, exp_fid, exp_csha,
                                    ast, sizeof ast, anonce, sizeof anonce, &aexp)) {
                                snprintf(last_app, sizeof last_app, "%s", ast);
                                continue;
                            }
                            {
                                const char *terr = guard_check_targets(c->vm->exec_approvals->items[ti], concrete, gp, ngp, must_bind);
                                if (terr) {
                                    snprintf(last_app, sizeof last_app, "%s", terr);
                                    continue;
                                }
                            }
                            {
                                replay_entry re;
                                int rrc;
                                re.ns = "exec_nonces";
                                re.key = anonce;
                                re.expires_at_ms = (aexp > c->now ? aexp : c->now) + 60000;
                                re.replay_err = "EXEC_APPROVAL_NONCE_REPLAYED";
                                rrc = replay_store_check_and_record(c->vm->replay_store_path, &re, 1, c->now, rerr, sizeof rerr);
                                if (rrc == 0) {
                                    const js_val *asch = js_obj_get(c->vm->exec_approvals->items[ti], "schema");
                                    approved = 1;
                                    if (strcmp(asch->s, "chroma-owner-approval/0.4") == 0)
                                        bound = js_clone(js_obj_get(c->vm->exec_approvals->items[ti], "targets"));
                                    break;
                                }
                                if (rrc < 0) {
                                    js_free(concrete);
                                    for (j = 0; j < argc; j++) cval_free(args[j]);
                                    free(args); cval_free(capv);
                                    c->r->raised = 1;
                                    snprintf(c->r->raised_msg, sizeof c->r->raised_msg, "%s", rerr);
                                    snprintf(c->r->status, sizeof c->r->status, "ERROR");
                                    return;
                                }
                                snprintf(last_app, sizeof last_app, "%.150s", rerr);
                            }
                        }
                    }
                    if (!approved) {
                        if (!pcode) {
                            pcode = "ERR_EXEC_PERMISSION";
                            snprintf(pdet, sizeof pdet, "owner signature required for %.128s", norm);
                        }
                        snprintf(det, sizeof det, "%.300s; owner_approval=%.80s", pdet, last_app);
                        js_free(concrete);
                        for (j = 0; j < argc; j++) cval_free(args[j]);
                        free(args); cval_free(capv);
                        TRAP_RET(pcode, det);
                    }
                }
                {
                    const js_val *uv = js_obj_get(c->actions, norm);
                    js_obj_set(c->actions, norm, js_int((uv ? uv->i : 0) + 1));
                }
                pending_targets = bound;
            }
            /* default exec handler: log + "ok:{node}:{argv[0]}({','.join(argv[1:])})" */
            {
                js_val *rec = js_new(JS_OBJ);
                js_obj_set(rec, "node", js_cstr(c->vm->node_id));
                js_obj_set(rec, "cap", js_clone(js_obj_get(cap, "name")));
                js_obj_set(rec, "argv", js_clone(concrete));
                if (pending_targets) js_obj_set(rec, "approved_targets", pending_targets);
                js_arr_push(c->vm->exec_log, rec);
            }
            sbuf_init(&out);
            sbuf_puts(&out, "ok:");
            sbuf_puts(&out, c->vm->node_id);
            sbuf_putc(&out, ':');
            sbuf_puts(&out, concrete->items[0]->s);
            sbuf_putc(&out, '(');
            for (j = 1; j < (int)concrete->n; j++) {
                char *t;
                if (j > 1) sbuf_putc(&out, ',');
                if (concrete->items[j]->type == JS_STR) sbuf_append(&out, concrete->items[j]->s, concrete->items[j]->slen);
                else { t = js_canon_str(concrete->items[j]); sbuf_puts(&out, t); free(t); }
            }
            sbuf_putc(&out, ')');
            /* v0.3.3 memoria F06: BOIL counts instructions, not bytes; cap the EXEC result at 1 MiB */
            if (out.len > MAX_EXEC_RESULT) {
                sbuf_free(&out);
                js_free(concrete);
                for (j = 0; j < argc; j++) cval_free(args[j]);
                free(args);
                cval_free(capv);
                TRAP_RET("ERR_EXEC_RESULT_TOO_LARGE", "EXEC");
            }
            {
                cval *v = cval_new(COL_DATA, "str");
                v->str = xstrdup(out.data ? out.data : "");
                v->slen = out.len;
                snprintf(v->provenance, sizeof v->provenance, "exec_output");
                push(s, v);
            }
            sbuf_free(&out);
            js_free(concrete);
            for (j = 0; j < argc; j++) cval_free(args[j]);
            free(args);
            cval_free(capv);
            break;
        }
        case OP_REMEMBER: {
            uint16_t idx, wpos;
            cval *val;
            char *sv;
            js_val *rec;
            if (!NEED(4)) TRAP_RET("ERR_TRUNCATED_OPERAND", "REMEMBER");
            idx = rd_u16(code + c->pc);
            wpos = rd_u16(code + c->pc + 2);
            c->pc += 4;
            if (!s->sp) TRAP_RET("ERR_STACK_UNDERFLOW", "REMEMBER");
            val = pop(s);
            if (val->color != COL_DATA) { cval_free(val); TRAP_RET("ERR_COLOR_VIOLATION", "REMEMBER requires #DATA"); }
            if (c->vm->policy && !c->vm->policy->allow_remember) { cval_free(val); TRAP_RET("ERR_LOCAL_POLICY_DENIED", "REMEMBER disabled by local policy"); }
            /* Fix #5c: unendorsed #DATA must pass the oracle before being remembered */
            if (!val->endorsed) {
                size_t pl;
                char *pv = payload_bytes(val, &pl);
                endorse_res er;
                endorse_v02(pv, pl, 6500, &er);
                free(pv);
                if (!er.ok) {
                    snprintf(det, sizeof det, "unendorsed REMEMBER blocked: %s (bpb=%ld)", er.msg, er.bpb_milli);
                    cval_free(val);
                    TRAP_RET("ERR_REMEMBER_DENIED", det);
                }
            }
            if (idx >= m->n_consts) { cval_free(val); TRAP_RET("ERR_CONST_OOB", "REMEMBER"); }
            sv = cval_payload_str(val);
            rec = js_new(JS_OBJ);
            js_obj_set(rec, "node", js_cstr(c->vm->node_id));
            { char *iid = const_py_str(&m->consts[idx]); js_obj_set(rec, "item_id", js_cstr(iid)); free(iid); }
            js_obj_set(rec, "summary", js_cstr(sv));
            {
                js_val *w = js_new(JS_NUM_RAW);
                char t[32];
                snprintf(t, sizeof t, "%u.%03u", wpos / 1000, wpos % 1000);
                /* Python float repr: 3.0 stays "3.0"; trim trailing zeros except one */
                {
                    size_t L = strlen(t);
                    while (L > 3 && t[L - 1] == '0' && t[L - 2] != '.') t[--L] = 0;
                }
                w->s = xstrdup(t);
                js_obj_set(rec, "w_pos", w);
            }
            js_arr_push(c->vm->memory_log, rec);
            free(sv);
            cval_free(val);
            {
                cval *v = cval_new(COL_GATE, "truth3");
                v->i = TV_TRUE;
                push(s, v);
            }
            break;
        }
        case OP_HOP: {
            uint16_t tidx;
            cval *capv;
            const char *target, *cn;
            char *target_alloc = NULL;
            char reason[256];
            if (!NEED(2)) TRAP_RET("ERR_TRUNCATED_OPERAND", "HOP");
            tidx = rd_u16(code + c->pc);
            c->pc += 2;
            if (!s->sp) TRAP_RET("ERR_STACK_UNDERFLOW", "HOP");
            capv = pop(s);
            if (capv->color != COL_CAP) { cval_free(capv); TRAP_RET("ERR_COLOR_VIOLATION", "HOP requires @CAP handle"); }
            if (tidx >= m->n_consts) { cval_free(capv); TRAP_RET("ERR_CONST_OOB", "HOP"); }
            target = target_alloc = const_py_str(&m->consts[tidx]);
            cn = capv->obj ? cap_node(capv->obj) : NULL;
            if (!(cn && (strcmp(cn, "*") == 0 || strcmp(cn, target) == 0))) {
                snprintf(det, sizeof det, "HOP target @%s incompatible with @cap node %s", target, cn ? cn : "None");
                cval_free(capv);
                free(target_alloc);
                TRAP_RET("ERR_HOP_CAP_MISMATCH", det);
            }
            cval_free(capv);
            if (!policy_hop_allowed(c->vm->policy, target)) {
                snprintf(det, sizeof det, "HOP target '%s' not allowed by local policy on %s", target, c->vm->node_id);
                free(target_alloc);
                TRAP_RET("ERR_LOCAL_POLICY_DENIED", det);
            }
            snprintf(reason, sizeof reason, "HOP:%s->%s", c->vm->node_id, target);
            {
                char ferr[256];
                js_val *fr = make_frame(c->vm, m, target, c->pc, c->boil, c->hop_count, s, c->trace, c->now, reason, c->actions, ferr, sizeof ferr);
                free(target_alloc);
                if (!fr) {
                    c->r->raised = 1;
                    snprintf(c->r->raised_msg, sizeof c->r->raised_msg, "%s", ferr);
                    snprintf(c->r->status, sizeof c->r->status, "ERROR");
                    c->r->frame = NULL;
                    return;
                }
                finish(c, "HOP_OUT");
                c->r->frame = fr;
                return;
            }
        }
        case OP_ESCALATE_S5: {
            uint16_t ridx;
            const char *reason;
            char *reason_alloc = NULL;
            char rs[300];
            if (!NEED(2)) TRAP_RET("ERR_TRUNCATED_OPERAND", "ESCALATE_S5");
            ridx = rd_u16(code + c->pc);
            c->pc += 2;
            if (ridx >= m->n_consts) TRAP_RET("ERR_CONST_OOB", "ESCALATE_S5");
            reason = reason_alloc = const_py_str(&m->consts[ridx]);
            snprintf(rs, sizeof rs, "S5:%s", reason);
            {
                char ferr[256];
                js_val *fr = make_frame(c->vm, m, c->vm->node_id, c->pc, c->boil, c->hop_count, s, c->trace, c->now, rs, c->actions, ferr, sizeof ferr);
                if (!fr) {
                    free(reason_alloc);
                    c->r->raised = 1;
                    snprintf(c->r->raised_msg, sizeof c->r->raised_msg, "%s", ferr);
                    snprintf(c->r->status, sizeof c->r->status, "ERROR");
                    c->r->frame = NULL;
                    return;
                }
                finish(c, "S5_ESCALATED");
                snprintf(c->r->s5_reason, sizeof c->r->s5_reason, "%s", reason);
                c->r->frame = fr;
                free(reason_alloc);
                return;
            }
        }
        case OP_RESTART_5ESS: {
            int ph;
            if (!NEED(1)) TRAP_RET("ERR_TRUNCATED_OPERAND", "RESTART_5ESS");
            ph = code[c->pc++];
            finish(c, "RESTART_5ESS");
            c->r->restart_phase = ph;
            return;
        }
        case OP_HALT:
            halt_like(c);
            return;
        default:
            break;
        }
    }
    halt_like(c);
    
}

/* ------------------------------------------------------------ run / thaw */
static void result_init(vm_result *r) { memset(r, 0, sizeof *r); }

void vm_result_free(vm_result *r) {
    cval_free(r->ret);
    js_free(r->frame);
    r->ret = NULL;
    r->frame = NULL;
}

static void raised(vm_result *r, const char *msg) {
    r->raised = 1;
    snprintf(r->raised_msg, sizeof r->raised_msg, "%s", msg);
    snprintf(r->status, sizeof r->status, "ERROR");
}

static int static_check(const chrm_module *m, char *detail, size_t cap) {
    char **errs = NULL;
    int n = chrm_verify_static(m, &errs), i;
    detail[0] = 0;
    for (i = 0; i < n; i++) {
        if (i) strncat(detail, "; ", cap - strlen(detail) - 1);
        strncat(detail, errs[i], cap - strlen(detail) - 1);
        free(errs[i]);
    }
    free(errs);
    return n;
}

/* Fix #6b: effective BOIL = max(0, min(base, min(cap.boil_steps))) */
static int64_t effective_boil(const vm_t *vm, const chrm_module *m, int have_boil, int64_t requested) {
    int64_t base = have_boil ? requested : vm->default_boil;
    if (vm->policy && vm->policy->has_max_boil && vm->policy->max_boil_steps < base)
        base = vm->policy->max_boil_steps;
    size_t i;
    int have = 0;
    int64_t mn = 0;
    for (i = 0; i < m->n_caps; i++) {
        const js_val *b = m->caps[i]->type == JS_OBJ ? js_obj_get(m->caps[i], "boil_steps") : NULL;
        if (b && b->type == JS_INT) {
            if (!have || b->i < mn) mn = b->i;
            have = 1;
        }
    }
    if (have && mn < base) base = mn;
    return base < 0 ? 0 : base;
}

void vm_run(vm_t *vm, const uint8_t *raw, size_t len, int have_boil, int64_t boil_steps, int64_t now_ms, vm_result *out) {
    char err[256], detail[512];
    chrm_module *m;
    ctx c;
    uint8_t *valid, *hop, *s5;
    result_init(out);
    m = chrm_decode(raw, len, err, sizeof err);
    if (!m) { raised(out, err); return; }
    if (static_check(m, detail, sizeof detail)) {
        snprintf(out->status, sizeof out->status, "TRAPPED");
        snprintf(out->error_code, sizeof out->error_code, "STATIC_VERIFY_FAILED");
        snprintf(out->error_detail, sizeof out->error_detail, "%s", detail);
        chrm_free(m);
        return;
    }
    chrm_boundaries(m, &valid, &hop, &s5);
    memset(&c, 0, sizeof c);
    c.vm = vm; c.m = m; c.r = out;
    c.is_hopped = 0;
    c.program_trusted = 1;
    c.from_legacy_hmac = 0;
    c.valid = valid;
    c.boil = effective_boil(vm, m, have_boil, boil_steps);
    c.now = now_ms;
    strcpy(c.trace, m->sha256);
    c.actions = js_new(JS_OBJ);
    exec_loop(&c);
    js_free(c.actions);
    state_free(&c.s);
    chrm_free(m);
    free(valid); free(hop); free(s5);
}

/* C99-RT-2: register key must be exactly "0".."31" (canonical ASCII decimal) */
static int parse_reg_key(const char *k, long *idx) {
    size_t n = strlen(k), i;
    long v = 0;
    if (n == 0 || n > 2) return 0;
    for (i = 0; i < n; i++) if (k[i] < '0' || k[i] > '9') return 0;
    if (n > 1 && k[0] == '0') return 0;
    for (i = 0; i < n; i++) v = v * 10 + (k[i] - '0');
    if (v < 0 || v >= NREGS) return 0;
    *idx = v;
    return 1;
}

static int valid_frame_id(const js_val *v) {
    size_t i;
    if (!v || v->type != JS_STR || v->slen < 1 || v->slen > 128) return 0;
    if (strlen(v->s) != v->slen) return 0; /* rejects embedded NUL (F10) */
    for (i = 0; i < v->slen; i++) {
        unsigned char c = (unsigned char)v->s[i];
        if (c < 0x21 || c > 0x7e) return 0;
    }
    return 1;
}

static int valid_b64_strict(const js_val *v) {
    size_t i;
    if (!v || v->type != JS_STR || v->slen == 0 || (v->slen % 4) != 0) return 0;
    for (i = 0; i < v->slen; i++) {
        unsigned char c = (unsigned char)v->s[i];
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=') continue;
        return 0; /* rejects whitespace/newlines/junk (F7) */
    }
    return 1;
}

static long parse_rcpt_max_bpb(const char *rcpt) {
    /* format: v2:node:kid:bpb:max:hmac */
    const char *p = rcpt;
    int colons = 0;
    for (; *p; p++) {
        if (*p == ':') {
            colons++;
            if (colons == 4) {
                long v = strtol(p + 1, NULL, 10);
                return (v > 0 && v < 6500) ? v : 6500;
            }
        }
    }
    return 6500;
}

void vm_thaw(vm_t *vm, const js_val *frame, const js_val *s5_token, int64_t now_ms, vm_result *out) {
    char err[256], detail[512], st[96], msg[480], s5_nonce[160], rerr[256];
    const js_val *fidv, *schv, *pidv, *bshav, *bb64v, *srcv, *tgtv, *trv, *rsv, *csv, *nsigv;
    const js_val *pcv, *blv, *hopv, *tsv, *stk, *rg;
    const char *fid, *reason, *schema;
    char *computed;
    uint8_t *bc = NULL;
    size_t bclen = 0;
    char bcsha[65];
    chrm_module *m;
    ctx c;
    size_t i;
    int64_t fts, fpc, fboil, fhop, eff, s5_exp = 0;
    uint8_t *valid = NULL, *hop = NULL, *s5 = NULL;
    int is_v03, is_v02, is_v01, have_s5 = 0, used_legacy_hmac = 0, prog_trusted = 0;

    result_init(out);

    /* Fix #1: fail-closed replay store health check BEFORE accepting any frame */
    if (replay_store_check_health(vm->replay_store_path, rerr, sizeof rerr) != 0) {
        raised(out, rerr);
        return;
    }

    if (!frame || frame->type != JS_OBJ) { raised(out, "FRAME_NOT_OBJECT"); return; }

    /* F7/F9: strict JSON types for all frame header fields */
    fidv = js_obj_get(frame, "frame_id");
    schv = js_obj_get(frame, "schema");
    pidv = js_obj_get(frame, "program_id");
    bshav = js_obj_get(frame, "bytecode_sha256");
    bb64v = js_obj_get(frame, "bytecode_b64");
    srcv = js_obj_get(frame, "source_node");
    tgtv = js_obj_get(frame, "target_node");
    trv = js_obj_get(frame, "trace_sha256");
    rsv = js_obj_get(frame, "reason");
    csv = js_obj_get(frame, "content_sha256");
    nsigv = js_obj_get(frame, "node_sig");
    pcv = js_obj_get(frame, "pc");
    blv = js_obj_get(frame, "boil_remaining");
    hopv = js_obj_get(frame, "hop_count");
    tsv = js_obj_get(frame, "timestamp_ms");
    stk = js_obj_get(frame, "stack");
    rg = js_obj_get(frame, "regs");

    if (!fidv || fidv->type != JS_STR || !schv || schv->type != JS_STR ||
        !pidv || pidv->type != JS_STR || !bshav || bshav->type != JS_STR ||
        !bb64v || bb64v->type != JS_STR || !srcv || srcv->type != JS_STR ||
        !tgtv || tgtv->type != JS_STR || !trv || trv->type != JS_STR) {
        raised(out, "FRAME_BAD_FIELD_TYPE"); return;
    }
    if (!pcv || pcv->type != JS_INT || !blv || blv->type != JS_INT ||
        !hopv || hopv->type != JS_INT || !tsv || tsv->type != JS_INT) {
        raised(out, "FRAME_BAD_FIELD_TYPE"); return;
    }
    if (!stk || stk->type != JS_ARR || !rg || rg->type != JS_OBJ) {
        raised(out, "FRAME_BAD_STACK_OR_REGS"); return;
    }
    if ((rsv && rsv->type != JS_STR) || (csv && csv->type != JS_STR) || (nsigv && nsigv->type != JS_OBJ)) {
        raised(out, "FRAME_BAD_META_TYPE"); return;
    }
    {
        const js_val *av = js_obj_get(frame, "actions"); /* v0.3.8 */
        if (av) {
            size_t q;
            int bad = av->type != JS_OBJ || av->m == 0;
            for (q = 0; !bad && q < av->m; q++) {
                const js_val *n = av->members[q].val;
                if (!guard_bare_name(av->members[q].key) || n->type != JS_INT || n->i < 1 || n->i > 1000000) bad = 1;
            }
            if (bad) { raised(out, "FRAME_BAD_ACTIONS"); return; }
        }
    }

    schema = schv->s;
    is_v03 = strcmp(schema, "chroma-freeze-frame/0.3") == 0;
    is_v02 = strcmp(schema, "chroma-freeze-frame/0.2") == 0;
    is_v01 = strcmp(schema, "chroma-freeze-frame/0.1") == 0;
    if (!is_v03 && !(is_v02 && vm->allow_legacy_v02) && !(is_v01 && vm->allow_legacy_v01)) {
        snprintf(msg, sizeof msg, "UNSUPPORTED_FRAME_SCHEMA:%s", schema);
        raised(out, msg); return;
    }

    /* F10: strict frame_id (no NUL/control) & hop_count range [0, 1024] */
    if (!valid_frame_id(fidv)) { raised(out, "FRAME_BAD_FRAME_ID"); return; }
    fid = fidv->s;
    fhop = hopv->i;
    if (fhop < 0 || fhop > 1024) {
        snprintf(msg, sizeof msg, "FRAME_BAD_HOP_COUNT:%lld", (long long)fhop);
        raised(out, msg); return;
    }

    if (strcmp(tgtv->s, vm->node_id) != 0) {
        snprintf(msg, sizeof msg, "WRONG_TARGET_NODE: expected %s, got %s", vm->node_id, tgtv->s);
        raised(out, msg); return;
    }

    /* F3: overflow-safe timestamp checks */
    fts = tsv->i;
    if (fts < 0) { raised(out, "FRAME_INVALID_TIMESTAMP"); return; }
    if (fts > now_ms && (uint64_t)fts - (uint64_t)now_ms > (uint64_t)vm->max_frame_future_ms) {
        raised(out, "FRAME_FUTURE_TIMESTAMP"); return;
    }
    if (now_ms > fts && (uint64_t)now_ms - (uint64_t)fts > (uint64_t)vm->max_frame_age_ms) {
        raised(out, "FRAME_EXPIRED"); return;
    }

    computed = frame_content_sha256(frame);
    if (!csv || !ct_str_equal(computed, csv->s)) {
        free(computed); raised(out, "FRAME_CONTENT_SHA256_MISMATCH"); return;
    }
    if (!keyring_verify_ex(vm->kr, srcv->s, computed, nsigv, vm->allow_legacy_hmac, &used_legacy_hmac, st, sizeof st)) {
        free(computed);
        snprintf(msg, sizeof msg, "FRAME_SIG_INVALID:%s", st);
        raised(out, msg); return;
    }
    free(computed);

    /* v0.3.3: a node whose own local key is revoked must refuse incoming frames BEFORE any EXEC. */
    if (keyring_local_node_revoked(vm->kr, vm->nk, vm->node_id)) {
        snprintf(msg, sizeof msg, "LOCAL_NODE_KEY_REVOKED:%s", vm->node_id);
        raised(out, msg); return;
    }

    reason = rsv ? rsv->s : "";
    s5_nonce[0] = 0;
    if (strncmp(reason, "S5:", 3) == 0) {
        js_val *empty_argv;
        if (!s5_token) { raised(out, "S5_UNLOCK_TOKEN_REQUIRED"); return; }
        empty_argv = js_new(JS_ARR);
        if (!verify_owner_approval_json(
                s5_token, vm->kr, "s5_unlock",
                pidv->s, bshav->s, vm->node_id, reason, empty_argv,
                now_ms, vm->max_frame_future_ms, fid, csv->s,
                msg, sizeof msg, s5_nonce, sizeof s5_nonce, &s5_exp)) {
            js_free(empty_argv);
            raised(out, msg); return;
        }
        js_free(empty_argv);
        have_s5 = 1;
    }

    /* F7: strict base64 (no whitespace/newlines) */
    if (!valid_b64_strict(bb64v) || b64_decode(bb64v->s, &bc, &bclen) != 0) {
        raised(out, "FRAME_BAD_BYTECODE_B64"); return;
    }
    sha256_hex(bc, bclen, bcsha);
    if (strcmp(bcsha, bshav->s) != 0) { free(bc); raised(out, "FRAME_BYTECODE_SHA256_MISMATCH"); return; }
    m = chrm_decode(bc, bclen, err, sizeof err);
    free(bc);
    if (!m) { raised(out, err); return; }
    if (strcmp(m->program_id, pidv->s) != 0) { chrm_free(m); raised(out, "FRAME_PROGRAM_ID_MISMATCH"); return; }
    if (static_check(m, detail, sizeof detail)) {
        snprintf(msg, sizeof msg, "STATIC_VERIFY_FAILED:%.450s", detail);
        chrm_free(m); raised(out, msg); return;
    }
    chrm_boundaries(m, &valid, &hop, &s5);

    fpc = pcv->i;
    {
        int is_s5 = strncmp(reason, "S5:", 3) == 0;
        const uint8_t *allowed = is_s5 ? s5 : hop;
        int okpc = fpc >= 0 && (uint64_t)fpc <= (uint64_t)m->code_len && valid[fpc] && allowed[fpc];
        if (!okpc) {
            snprintf(msg, sizeof msg, "FRAME_INVALID_RESUME_PC:%lld", (long long)fpc);
            free(valid); free(hop); free(s5); chrm_free(m); raised(out, msg); return;
        }
    }

    eff = effective_boil(vm, m, 0, 0);
    fboil = blv->i;
    if (fboil < 0 || fboil > eff) {
        snprintf(msg, sizeof msg, "FRAME_BOIL_EXCEEDS_BUDGET: %lld not in [0, %lld]", (long long)fboil, (long long)eff);
        free(valid); free(hop); free(s5); chrm_free(m); raised(out, msg); return;
    }

    memset(&c, 0, sizeof c);
    c.vm = vm; c.m = m; c.r = out;
    c.valid = valid;
    c.active_frame_id = fid;
    c.active_content_sha256 = csv->s;

    for (i = 0; i < stk->n; i++) {
        cval *v = cval_from_wire_ex(stk->items[i], is_v03, err, sizeof err);
        if (!v) { state_free(&c.s); goto fail_decode; }
        push(&c.s, v);
    }
    for (i = 0; i < rg->m; i++) {
        long idx;
        cval *v;
        if (!parse_reg_key(rg->members[i].key, &idx)) {
            const char *kk = rg->members[i].key;
            size_t kl = strlen(kk), z;
            int digits = kl > 0 && !(kl > 1 && kk[0] == '0');
            for (z = 0; z < kl; z++) if (kk[z] < '0' || kk[z] > '9') digits = 0;
            if (digits) snprintf(err, sizeof err, "FRAME_REG_OOB:%s", kk);
            else snprintf(err, sizeof err, "FRAME_BAD_REG_KEY:'%s'", kk);
            state_free(&c.s); goto fail_decode;
        }
        v = cval_from_wire_ex(rg->members[i].val, is_v03, err, sizeof err);
        if (!v) { state_free(&c.s); goto fail_decode; }
        cval_free(c.s.regs[idx]);
        c.s.regs[idx] = v;
    }

    /* Validate every restored value: no !EXEC, @CAP in cap_pool, F4 HMAC v2 receipt + F1 destination hygiene re-check */
    {
        size_t k;
        for (k = 0; k < c.s.sp + NREGS; k++) {
            cval *v = k < c.s.sp ? c.s.st[k] : c.s.regs[k - c.s.sp];
            if (!v) continue;
            if (v->color == COL_EXEC) {
                state_free(&c.s); strcpy(err, "FRAME_EXEC_VALUE_IN_STATE"); goto fail_decode;
            }
            if (v->color == COL_CAP) {
                char *a = v->obj && v->obj->type == JS_OBJ ? js_canon_str(v->obj) : NULL;
                int found = 0;
                size_t q;
                if (a) {
                    for (q = 0; q < m->n_caps; q++) {
                        char *b = js_canon_str(m->caps[q]);
                        if (strcmp(a, b) == 0) found = 1;
                        free(b);
                        if (found) break;
                    }
                }
                free(a);
                if (!found) { state_free(&c.s); strcpy(err, "FRAME_FORGED_CAP_NOT_IN_CAP_POOL"); goto fail_decode; }
            }
            if (v->color == COL_DATA && v->endorsed) {
                size_t pl;
                char *pv = payload_bytes(v, &pl);
                int ok = keyring_verify_endorse_ex(vm->kr, v->receipt, m->program_id, pv, pl, vm->allow_legacy_hmac, st, sizeof st);
                if (!ok) {
                    free(pv);
                    snprintf(err, sizeof err, "FRAME_INVALID_ENDORSE_RECEIPT:%s", st);
                    state_free(&c.s); goto fail_decode;
                }
                /* F1: destination independently re-verifies hygiene oracle (capped at 6500 bpb) */
                {
                    endorse_res er;
                    long maxb = parse_rcpt_max_bpb(v->receipt);
                    endorse_v02(pv, pl, maxb, &er);
                    free(pv);
                    if (!er.ok) {
                        snprintf(err, sizeof err, "FRAME_INVALID_ENDORSE_RECEIPT:DEST_HYGIENE_REJECTED:%s", er.msg);
                        state_free(&c.s); goto fail_decode;
                    }
                }
            }
        }
    }

    /* v0.3.1: destination assigns trust itself — reassign arriving DATA provenance */
    {
        char prog_hash_entry[72];
        snprintf(prog_hash_entry, sizeof prog_hash_entry, "sha256:%s", bcsha);
        prog_trusted = (!used_legacy_hmac) && (policy_program_trusted(vm->policy, prog_hash_entry) || have_s5);
    }
    {
        size_t k;
        for (k = 0; k < c.s.sp + NREGS; k++) {
            cval *v = k < c.s.sp ? c.s.st[k] : c.s.regs[k - c.s.sp];
            if (!v || v->color != COL_DATA) continue;
            if (strcmp(v->provenance, "untrusted") == 0 || strcmp(v->provenance, "exec_output") == 0) continue;
            if (used_legacy_hmac) {
                snprintf(v->provenance, sizeof v->provenance, "untrusted");
            } else if (prog_trusted && strcmp(v->provenance, "const_data") == 0) {
                snprintf(v->provenance, sizeof v->provenance, "const_data");
            } else {
                snprintf(v->provenance, sizeof v->provenance, "remote");
            }
        }
    }
    c.is_hopped = 1;
    c.program_trusted = prog_trusted;
    c.from_legacy_hmac = used_legacy_hmac;

    /* Fix #1 + F2 + F8: atomic durable check-and-insert (state="reserved") BEFORE executing */
    {
        replay_entry ents[2];
        size_t n_ents = 1;
        char frep[200];
        int64_t fexp = (fts > now_ms ? fts : now_ms) + vm->max_frame_age_ms + vm->max_frame_future_ms;
        int rrc;
        snprintf(frep, sizeof frep, "FRAME_REPLAY_DETECTED:%s", fid);
        ents[0].ns = "frames";
        ents[0].key = fid;
        ents[0].expires_at_ms = fexp;
        ents[0].replay_err = frep;
        if (have_s5) {
            ents[1].ns = "s5_nonces";
            ents[1].key = s5_nonce;
            ents[1].expires_at_ms = (s5_exp > now_ms ? s5_exp : now_ms) + 60000;
            ents[1].replay_err = "S5_NONCE_REPLAYED_OR_MISSING";
            n_ents = 2;
        }
        rrc = replay_store_check_and_record(vm->replay_store_path, ents, n_ents, now_ms, rerr, sizeof rerr);
        if (rrc != 0) {
            snprintf(err, sizeof err, "%s", rerr);
            state_free(&c.s); goto fail_decode;
        }
    }

#ifdef CHROMA_TEST_HOOKS
    /* Test binary only: pause so a kill can land while the frame is reserved. */
    {
        const char *pause_ms = getenv("CHROMA_TEST_RESERVE_PAUSE_MS");
        if (pause_ms && pause_ms[0]) {
            int ms = atoi(pause_ms);
            if (ms > 0) {
#ifdef _WIN32
                Sleep((DWORD)ms);
#else
                usleep((useconds_t)ms * 1000);
#endif
            }
        }
    }
#endif

    c.pc = fpc;
    c.boil = fboil;
    c.hop_count = fhop + 1;
    snprintf(c.trace, sizeof c.trace, "%s", trv->s);
    c.now = now_ms;
    c.actions = js_obj_get(frame, "actions") ? js_clone(js_obj_get(frame, "actions")) : js_new(JS_OBJ);
    exec_loop(&c);
    js_free(c.actions);

    /* F8: atomically mark frame completed after execution */
    if (!out->raised) {
        if (replay_store_mark_completed(vm->replay_store_path, fid, now_ms, rerr, sizeof rerr) != 0) {
            raised(out, rerr);
        }
    }

    state_free(&c.s);
    chrm_free(m);
    free(valid); free(hop); free(s5);
    return;
fail_decode:
    chrm_free(m);
    free(valid); free(hop); free(s5);
    raised(out, err);
}

js_val *vm_result_to_json(const vm_t *vm, const vm_result *r) {
    js_val *o = js_new(JS_OBJ);
    js_obj_set(o, "status", js_cstr(r->status));
    js_obj_set(o, "node_id", js_cstr(vm->node_id));
    js_obj_set(o, "pc", js_int(r->pc));
    js_obj_set(o, "steps_executed", js_int(r->steps));
    js_obj_set(o, "boil_remaining", js_int(r->boil_remaining));
    js_obj_set(o, "state_sha256", js_cstr(r->state_sha256));
    js_obj_set(o, "return_value", r->ret ? cval_to_wire(r->ret) : js_new(JS_NULL));
    js_obj_set(o, "error_code", js_cstr(r->error_code));
    js_obj_set(o, "error_detail", js_cstr(r->error_detail));
    js_obj_set(o, "s5_reason", js_cstr(r->s5_reason));
    js_obj_set(o, "restart_phase", js_int(r->restart_phase));
    js_obj_set(o, "raised", js_bool(r->raised));
    js_obj_set(o, "raised_msg", js_cstr(r->raised_msg));
    js_obj_set(o, "exec_log", js_clone(vm->exec_log));
    js_obj_set(o, "memory_log", js_clone(vm->memory_log));
    if (r->frame) js_obj_set(o, "freeze_frame", js_clone(r->frame));
    return o;
}
