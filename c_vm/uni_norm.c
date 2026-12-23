/* uni_norm.c - UTF-8 decode/encode, Cf/Cc checks, NFKC normalization (tables from unicodedata 15.1) */
#include "uni_norm.h"
#include "uni_tables.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void *xm(void *p) { if (!p) { fprintf(stderr, "oom\n"); exit(2); } return p; }

uint32_t u8_next(const uint8_t *s, size_t n, size_t *i) {
    uint8_t c = s[*i];
    uint32_t cp;
    size_t need, k;
    if (c < 0x80) { (*i)++; return c; }
    if ((c & 0xE0) == 0xC0) { need = 1; cp = c & 0x1F; }
    else if ((c & 0xF0) == 0xE0) { need = 2; cp = c & 0x0F; }
    else if ((c & 0xF8) == 0xF0) { need = 3; cp = c & 0x07; }
    else { (*i)++; return c; }
    if (*i + need >= n) { (*i)++; return c; }
    for (k = 1; k <= need; k++) cp = (cp << 6) | (s[*i + k] & 0x3F);
    *i += need + 1;
    return cp;
}

int u8_encode(uint32_t cp, char *out) {
    if (cp < 0x80) { out[0] = (char)cp; return 1; }
    if (cp < 0x800) { out[0] = (char)(0xC0 | (cp >> 6)); out[1] = (char)(0x80 | (cp & 0x3F)); return 2; }
    if (cp < 0x10000) {
        out[0] = (char)(0xE0 | (cp >> 12)); out[1] = (char)(0x80 | ((cp >> 6) & 0x3F)); out[2] = (char)(0x80 | (cp & 0x3F));
        return 3;
    }
    out[0] = (char)(0xF0 | (cp >> 18)); out[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
    out[2] = (char)(0x80 | ((cp >> 6) & 0x3F)); out[3] = (char)(0x80 | (cp & 0x3F));
    return 4;
}

static const uint32_t CF[][2] = {
    {0xAD,0xAD},{0x600,0x605},{0x61C,0x61C},{0x6DD,0x6DD},{0x70F,0x70F},{0x890,0x891},{0x8E2,0x8E2},{0x180E,0x180E},
    {0x200B,0x200F},{0x202A,0x202E},{0x2060,0x2064},{0x2066,0x206F},{0xFEFF,0xFEFF},{0xFFF9,0xFFFB},{0x110BD,0x110BD},
    {0x110CD,0x110CD},{0x13430,0x1343F},{0x1BCA0,0x1BCA3},{0x1D173,0x1D17A},{0xE0001,0xE0001},{0xE0020,0xE007F}};

int uni_is_cf(uint32_t cp) {
    size_t i;
    for (i = 0; i < sizeof CF / sizeof CF[0]; i++) if (cp >= CF[i][0] && cp <= CF[i][1]) return 1;
    return 0;
}

int uni_is_cc(uint32_t cp) { return cp < 0x20 || (cp >= 0x7F && cp <= 0x9F); }

int uni_is_space(uint32_t cp) {
    if (cp == 0x20 || (cp >= 0x09 && cp <= 0x0D) || (cp >= 0x1C && cp <= 0x1F)) return 1;
    return cp == 0x85 || cp == 0xA0 || cp == 0x1680 || (cp >= 0x2000 && cp <= 0x200A) || cp == 0x2028 ||
           cp == 0x2029 || cp == 0x202F || cp == 0x205F || cp == 0x3000;
}

int uni_forbidden_controls(const char *s, size_t n, char *msg, size_t cap) {
    size_t i = 0;
    while (i < n) {
        uint32_t cp = u8_next((const uint8_t *)s, n, &i);
        if (uni_is_cf(cp)) { if (msg) snprintf(msg, cap, "INVISIBLE_CF_CHAR:U+%04X", cp); return 1; }
        if (uni_is_cc(cp) && cp != '\t' && cp != '\n' && cp != '\r') {
            if (msg) snprintf(msg, cap, "CONTROL_CC_CHAR:U+%04X", cp);
            return 2;
        }
    }
    return 0;
}

int uni_has_cf(const char *s, size_t n) {
    size_t i = 0;
    while (i < n) if (uni_is_cf(u8_next((const uint8_t *)s, n, &i))) return 1;
    return 0;
}

/* ------------------------------------------------------------ NFKC */
#define SBASE 0xAC00u
#define LBASE 0x1100u
#define VBASE 0x1161u
#define TBASE 0x11A7u
#define LCOUNT 19u
#define VCOUNT 21u
#define TCOUNT 28u
#define NCOUNT (VCOUNT * TCOUNT)
#define SCOUNT (LCOUNT * NCOUNT)

typedef struct { uint32_t *v; size_t n, cap; } cps;
static void cps_push(cps *c, uint32_t x) {
    if (c->n == c->cap) { c->cap = c->cap ? c->cap * 2 : 32; c->v = (uint32_t *)xm(realloc(c->v, c->cap * sizeof *c->v)); }
    c->v[c->n++] = x;
}

static const uni_decomp_t *find_decomp(uint32_t cp) {
    size_t lo = 0, hi = sizeof UNI_DECOMP / sizeof UNI_DECOMP[0];
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        if (UNI_DECOMP[mid].cp < cp) lo = mid + 1;
        else if (UNI_DECOMP[mid].cp > cp) hi = mid;
        else return &UNI_DECOMP[mid];
    }
    return NULL;
}

static int ccc_of(uint32_t cp) {
    size_t lo = 0, hi = sizeof UNI_CCC / sizeof UNI_CCC[0];
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        if (UNI_CCC[mid].cp < cp) lo = mid + 1;
        else if (UNI_CCC[mid].cp > cp) hi = mid;
        else return UNI_CCC[mid].ccc;
    }
    return 0;
}

static void decompose(uint32_t cp, cps *out) {
    const uni_decomp_t *d;
    if (cp >= SBASE && cp < SBASE + SCOUNT) {
        uint32_t si = cp - SBASE, t = si % TCOUNT;
        decompose(LBASE + si / NCOUNT, out);
        decompose(VBASE + (si % NCOUNT) / TCOUNT, out);
        if (t) decompose(TBASE + t, out);
        return;
    }
    d = find_decomp(cp);
    if (!d) { cps_push(out, cp); return; }
    {
        uint32_t k;
        for (k = 0; k < d->len; k++) decompose(UNI_DECOMP_POOL[d->off + k], out);
    }
}

static uint32_t compose_pair(uint32_t a, uint32_t b) {
    size_t lo, hi;
    if (a >= LBASE && a < LBASE + LCOUNT && b >= VBASE && b < VBASE + VCOUNT)
        return SBASE + ((a - LBASE) * VCOUNT + (b - VBASE)) * TCOUNT;
    if (a >= SBASE && a < SBASE + SCOUNT && (a - SBASE) % TCOUNT == 0 && b > TBASE && b < TBASE + TCOUNT)
        return a + (b - TBASE);
    lo = 0; hi = sizeof UNI_COMP / sizeof UNI_COMP[0];
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        uint32_t ca = UNI_COMP[mid][0], cb = UNI_COMP[mid][1];
        if (ca < a || (ca == a && cb < b)) lo = mid + 1;
        else if (ca > a || (ca == a && cb > b)) hi = mid;
        else return UNI_COMP[mid][2];
    }
    return 0;
}

static char *cps_to_utf8(const cps *c, size_t *outlen) {
    char *s = (char *)xm(malloc(c->n * 4 + 1));
    size_t i, len = 0;
    for (i = 0; i < c->n; i++) len += (size_t)u8_encode(c->v[i], s + len);
    s[len] = 0;
    if (outlen) *outlen = len;
    return s;
}

/* memoria F07: stable counting sort of one run of combining marks (all ccc != 0). Insertion sort is quadratic
 * in the run length, and the run length is chosen by whoever wrote the module. */
static void sort_marks(uint32_t *v, size_t n) {
    size_t start[257] = {0}, k;
    uint32_t *tmp;
    if (n < 2) return;
    tmp = (uint32_t *)xm(malloc(n * sizeof *tmp));
    for (k = 0; k < n; k++) start[ccc_of(v[k]) + 1]++;
    for (k = 1; k < 257; k++) start[k] += start[k - 1];
    for (k = 0; k < n; k++) tmp[start[ccc_of(v[k])]++] = v[k];
    memcpy(v, tmp, n * sizeof *v);
    free(tmp);
}

char *uni_nfkc(const char *s, size_t n, size_t *outlen) {
    cps d = {NULL, 0, 0}, o = {NULL, 0, 0};
    size_t i = 0, k;
    char *res;
    while (i < n) decompose(u8_next((const uint8_t *)s, n, &i), &d);
    /* canonical ordering: stable sort by CCC within runs of non-starters (memoria F07) */
    for (k = 0; k < d.n;) {
        size_t j = k;
        while (j < d.n && ccc_of(d.v[j]) != 0) j++;
        sort_marks(d.v + k, j - k);
        k = j + 1;
    }
    /* canonical composition */
    {
        long starter = -1;
        int last_ccc = -1;
        for (k = 0; k < d.n; k++) {
            uint32_t ch = d.v[k];
            int cc = ccc_of(ch);
            if (starter >= 0 && (last_ccc < cc || last_ccc == -1)) {
                uint32_t comp = compose_pair(o.v[starter], ch);
                if (comp) { o.v[starter] = comp; continue; }
            }
            if (cc == 0) { starter = (long)o.n; last_ccc = -1; }
            else last_ccc = cc;
            cps_push(&o, ch);
        }
    }
    res = cps_to_utf8(&o, outlen);
    free(d.v); free(o.v);
    return res;
}

char *uni_strip_cf_nfkc(const char *s, size_t n, size_t *outlen) {
    char *tmp = (char *)xm(malloc(n + 1)), *r;
    size_t i = 0, len = 0;
    while (i < n) {
        size_t st = i;
        uint32_t cp = u8_next((const uint8_t *)s, n, &i);
        if (uni_is_cf(cp)) continue;
        memcpy(tmp + len, s + st, i - st);
        len += i - st;
    }
    r = uni_nfkc(tmp, len, outlen);
    free(tmp);
    return r;
}
