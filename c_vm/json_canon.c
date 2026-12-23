/* json_canon.c — JSON DOM, parser, canonical serializer, base64 (pure C99) */
#include "json_canon.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* memoria F03: callers build signed content with these helpers and do not check for failure, so running
 * out of memory must stop the process: a dropped append would otherwise be signed or logged as if complete. */
static void oom(void) { fprintf(stderr, "out of memory\n"); exit(2); }

/* ------------------------------------------------------------ sbuf */
void sbuf_init(sbuf *b) { b->data = NULL; b->len = 0; b->cap = 0; }
void sbuf_free(sbuf *b) { free(b->data); sbuf_init(b); }

int sbuf_append(sbuf *b, const void *p, size_t n) {
    if (b->len + n + 1 > b->cap) {
        size_t nc = b->cap ? b->cap * 2 : 128;
        char *nd;
        while (nc < b->len + n + 1) nc *= 2;
        nd = (char *)realloc(b->data, nc);
        if (!nd) oom(); /* memoria F03 */
        b->data = nd;
        b->cap = nc;
    }
    if (n) memcpy(b->data + b->len, p, n);
    b->len += n;
    b->data[b->len] = '\0';
    return 0;
}
int sbuf_puts(sbuf *b, const char *s) { return sbuf_append(b, s, strlen(s)); }
int sbuf_putc(sbuf *b, char c) { return sbuf_append(b, &c, 1); }

/* ------------------------------------------------------------ DOM */
static void *xcalloc(size_t n, size_t sz) {
    void *p = calloc(n ? n : 1, sz);
    if (!p) { fprintf(stderr, "out of memory\n"); exit(2); }
    return p;
}

js_val *js_new(js_type t) {
    js_val *v = (js_val *)xcalloc(1, sizeof *v);
    v->type = t;
    return v;
}
js_val *js_str(const char *s, size_t len) {
    js_val *v = js_new(JS_STR);
    v->s = (char *)xcalloc(len + 1, 1);
    if (len) memcpy(v->s, s, len);
    v->slen = len;
    return v;
}
js_val *js_cstr(const char *s) { return js_str(s, strlen(s)); }
js_val *js_int(int64_t x) { js_val *v = js_new(JS_INT); v->i = x; return v; }
js_val *js_bool(int b) { js_val *v = js_new(JS_BOOL); v->b = b ? 1 : 0; return v; }

void js_free(js_val *v) {
    size_t i;
    if (!v) return;
    free(v->s);
    for (i = 0; i < v->n; i++) js_free(v->items[i]);
    free(v->items);
    for (i = 0; i < v->m; i++) { free(v->members[i].key); js_free(v->members[i].val); }
    free(v->members);
    free(v);
}

/* memoria F08: takes ownership of key and v; does not look for an existing key. */
static void append_member(js_val *obj, char *key, js_val *v) {
    js_member *nm = (js_member *)realloc(obj->members, (obj->m + 1) * sizeof *nm);
    if (!nm) oom();
    obj->members = nm;
    nm[obj->m].key = key;
    nm[obj->m].val = v;
    obj->m++;
}

typedef struct { const char *key; size_t at; } key_ref;
static int key_ref_cmp(const void *a, const void *b) {
    const key_ref *x = (const key_ref *)a, *y = (const key_ref *)b;
    int c = strcmp(x->key, y->key);
    return c ? c : (x->at > y->at) - (x->at < y->at);
}

/* Same result as calling js_obj_set for each member (first position, last value) without its quadratic scan. */
static void merge_duplicate_keys(js_val *o) {
    key_ref *r;
    size_t i, j, out = 0;
    if (o->m < 2) return;
    r = (key_ref *)xcalloc(o->m, sizeof *r);
    for (i = 0; i < o->m; i++) { r[i].key = o->members[i].key; r[i].at = i; }
    qsort(r, o->m, sizeof *r, key_ref_cmp);
    for (i = 0; i < o->m; i = j) {
        size_t first_at = r[i].at, last_at = r[i].at;
        for (j = i + 1; j < o->m && strcmp(r[j].key, o->members[first_at].key) == 0; j++)
            if (r[j].at > last_at) last_at = r[j].at;
        if (j - i > 1) {
            js_member *first = &o->members[first_at];
            if (last_at != first_at) {
                js_free(first->val);
                first->val = o->members[last_at].val;
                o->members[last_at].val = NULL;
            }
            for (size_t q = i; q < j; q++) {
                if (r[q].at != first_at) {
                    js_free(o->members[r[q].at].val);
                    free(o->members[r[q].at].key);
                    o->members[r[q].at].key = NULL;
                    o->members[r[q].at].val = NULL;
                }
            }
        }
    }
    for (i = 0; i < o->m; i++) if (o->members[i].key) o->members[out++] = o->members[i];
    o->m = out;
    free(r);
}

js_val *js_clone(const js_val *v) {
    js_val *c;
    size_t i;
    if (!v) return NULL;
    switch (v->type) {
    case JS_STR: return js_str(v->s, v->slen);
    case JS_INT: return js_int(v->i);
    case JS_BOOL: return js_bool(v->b);
    case JS_NUM_RAW: c = js_new(JS_NUM_RAW); c->s = (char *)xcalloc(strlen(v->s) + 1, 1); strcpy(c->s, v->s); return c;
    case JS_ARR:
        c = js_new(JS_ARR);
        for (i = 0; i < v->n; i++) js_arr_push(c, js_clone(v->items[i]));
        return c;
    case JS_OBJ:
        c = js_new(JS_OBJ);
        for (i = 0; i < v->m; i++) { /* memoria F08: keys are already unique */
            char *key = (char *)xcalloc(strlen(v->members[i].key) + 1, 1);
            strcpy(key, v->members[i].key);
            append_member(c, key, js_clone(v->members[i].val));
        }
        return c;
    default: return js_new(JS_NULL);
    }
}

int js_arr_push(js_val *arr, js_val *v) {
    js_val **ni = (js_val **)realloc(arr->items, (arr->n + 1) * sizeof *ni);
    if (!ni) oom(); /* memoria F03 */
    arr->items = ni;
    arr->items[arr->n++] = v;
    return 0;
}

int js_obj_set(js_val *obj, const char *key, js_val *v) {
    size_t i;
    for (i = 0; i < obj->m; i++) {
        if (strcmp(obj->members[i].key, key) == 0) {
            js_free(obj->members[i].val);
            obj->members[i].val = v;
            return 0;
        }
    }
    {
        js_member *nm = (js_member *)realloc(obj->members, (obj->m + 1) * sizeof *nm);
        if (!nm) oom(); /* memoria F03 */
        obj->members = nm;
        obj->members[obj->m].key = (char *)xcalloc(strlen(key) + 1, 1);
        strcpy(obj->members[obj->m].key, key);
        obj->members[obj->m].val = v;
        obj->m++;
    }
    return 0;
}

const js_val *js_obj_get(const js_val *obj, const char *key) {
    size_t i;
    if (!obj || obj->type != JS_OBJ) return NULL;
    for (i = 0; i < obj->m; i++)
        if (strcmp(obj->members[i].key, key) == 0) return obj->members[i].val;
    return NULL;
}

/* ------------------------------------------------------------ parser */
typedef struct { const char *p; size_t n; size_t i; int depth; int max_level; char *err; size_t errcap; } parser;
#define FRAME_LEVELS 3 /* memoria F15 */

static void perr(parser *ps, const char *msg) {
    if (ps->err && ps->errcap && !ps->err[0]) snprintf(ps->err, ps->errcap, "%s at byte %lu", msg, (unsigned long)ps->i);
}

static void skip_ws(parser *ps) {
    while (ps->i < ps->n) {
        char c = ps->p[ps->i];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') ps->i++;
        else break;
    }
}

static int utf8_put(sbuf *b, uint32_t cp) {
    char t[4];
    if (cp < 0x80) { t[0] = (char)cp; return sbuf_append(b, t, 1); }
    if (cp < 0x800) {
        t[0] = (char)(0xC0 | (cp >> 6)); t[1] = (char)(0x80 | (cp & 0x3F));
        return sbuf_append(b, t, 2);
    }
    if (cp < 0x10000) {
        t[0] = (char)(0xE0 | (cp >> 12)); t[1] = (char)(0x80 | ((cp >> 6) & 0x3F)); t[2] = (char)(0x80 | (cp & 0x3F));
        return sbuf_append(b, t, 3);
    }
    t[0] = (char)(0xF0 | (cp >> 18)); t[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
    t[2] = (char)(0x80 | ((cp >> 6) & 0x3F)); t[3] = (char)(0x80 | (cp & 0x3F));
    return sbuf_append(b, t, 4);
}

static int hex4(parser *ps, uint32_t *out) {
    uint32_t v = 0;
    int k;
    if (ps->i + 4 > ps->n) return -1;
    for (k = 0; k < 4; k++) {
        char c = ps->p[ps->i++];
        v <<= 4;
        if (c >= '0' && c <= '9') v |= (uint32_t)(c - '0');
        else if (c >= 'a' && c <= 'f') v |= (uint32_t)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') v |= (uint32_t)(c - 'A' + 10);
        else return -1;
    }
    *out = v;
    return 0;
}

static js_val *parse_value(parser *ps);

static js_val *parse_string(parser *ps) {
    sbuf b;
    js_val *v;
    sbuf_init(&b);
    ps->i++; /* '"' */
    while (ps->i < ps->n) {
        unsigned char c = (unsigned char)ps->p[ps->i++];
        if (c == '"') {
            v = js_str(b.data ? b.data : "", b.len);
            sbuf_free(&b);
            return v;
        }
        if (c < 0x20) { perr(ps, "control char in string"); sbuf_free(&b); return NULL; }
        if (c != '\\') { sbuf_putc(&b, (char)c); continue; }
        if (ps->i >= ps->n) break;
        c = (unsigned char)ps->p[ps->i++];
        switch (c) {
        case '"': sbuf_putc(&b, '"'); break;
        case '\\': sbuf_putc(&b, '\\'); break;
        case '/': sbuf_putc(&b, '/'); break;
        case 'b': sbuf_putc(&b, '\b'); break;
        case 'f': sbuf_putc(&b, '\f'); break;
        case 'n': sbuf_putc(&b, '\n'); break;
        case 'r': sbuf_putc(&b, '\r'); break;
        case 't': sbuf_putc(&b, '\t'); break;
        case 'u': {
            uint32_t cp;
            if (hex4(ps, &cp) != 0) { perr(ps, "bad \\u escape"); sbuf_free(&b); return NULL; }
            if (cp >= 0xD800 && cp <= 0xDBFF && ps->i + 6 <= ps->n && ps->p[ps->i] == '\\' && ps->p[ps->i + 1] == 'u') {
                size_t save = ps->i;
                uint32_t lo;
                ps->i += 2;
                if (hex4(ps, &lo) == 0 && lo >= 0xDC00 && lo <= 0xDFFF)
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                else
                    ps->i = save;
            }
            /* lone surrogates: encode as WTF-8 (3 bytes), matching Python surrogatepass roundtrip only if re-escaped;
               Python emits lone surrogates as raw, which cannot be UTF-8; we keep the 3-byte form. */
            utf8_put(&b, cp);
            break;
        }
        default: perr(ps, "bad escape"); sbuf_free(&b); return NULL;
        }
    }
    perr(ps, "unterminated string");
    sbuf_free(&b);
    return NULL;
}

static js_val *parse_number(parser *ps) {
    size_t start = ps->i;
    int is_float = 0, neg = 0;
    if (ps->p[ps->i] == '-') { neg = 1; ps->i++; }
    if (ps->i >= ps->n || ps->p[ps->i] < '0' || ps->p[ps->i] > '9') { perr(ps, "bad number"); return NULL; }
    if (ps->p[ps->i] == '0') ps->i++;
    else while (ps->i < ps->n && ps->p[ps->i] >= '0' && ps->p[ps->i] <= '9') ps->i++;
    if (ps->i < ps->n && ps->p[ps->i] == '.') {
        is_float = 1; ps->i++;
        if (ps->i >= ps->n || ps->p[ps->i] < '0' || ps->p[ps->i] > '9') { perr(ps, "bad fraction"); return NULL; }
        while (ps->i < ps->n && ps->p[ps->i] >= '0' && ps->p[ps->i] <= '9') ps->i++;
    }
    if (ps->i < ps->n && (ps->p[ps->i] == 'e' || ps->p[ps->i] == 'E')) {
        is_float = 1; ps->i++;
        if (ps->i < ps->n && (ps->p[ps->i] == '+' || ps->p[ps->i] == '-')) ps->i++;
        if (ps->i >= ps->n || ps->p[ps->i] < '0' || ps->p[ps->i] > '9') { perr(ps, "bad exponent"); return NULL; }
        while (ps->i < ps->n && ps->p[ps->i] >= '0' && ps->p[ps->i] <= '9') ps->i++;
    }
    {
        size_t len = ps->i - start;
        char *lit = (char *)xcalloc(len + 1, 1);
        js_val *v;
        memcpy(lit, ps->p + start, len);
        if (!is_float) {
            /* Exact signed 64-bit range [-9223372036854775808, 9223372036854775807] without double rounding (2a) */
            const char *p = lit + (neg ? 1 : 0);
            uint64_t acc = 0;
            uint64_t limit = neg ? ((uint64_t)INT64_MAX + 1ULL) : (uint64_t)INT64_MAX;
            int ovf = 0;
            for (; *p; p++) {
                uint64_t d = (uint64_t)(*p - '0');
                if (acc > (limit - d) / 10ULL) { ovf = 1; break; }
                acc = acc * 10ULL + d;
            }
            if (!ovf) {
                int64_t val = neg ? (acc == ((uint64_t)INT64_MAX + 1ULL) ? INT64_MIN : -(int64_t)acc) : (int64_t)acc;
                v = js_int(val);
                free(lit);
                return v;
            }
        }
        v = js_new(JS_NUM_RAW);
        v->s = lit;
        return v;
    }
}

static int match_lit(parser *ps, const char *lit) {
    size_t l = strlen(lit);
    if (ps->i + l <= ps->n && memcmp(ps->p + ps->i, lit, l) == 0) { ps->i += l; return 1; }
    return 0;
}

static js_val *parse_value(parser *ps) {
    js_val *v;
    char c;
    skip_ws(ps);
    if (ps->i >= ps->n) { perr(ps, "unexpected end"); return NULL; }
    c = ps->p[ps->i];
    /* v0.3.4 J-01: the limit counts container levels only (SPEC 9.8). A scalar inside the deepest
     * allowed container adds no level, so it must not be rejected. Container nesting stays bounded:
     * a container is only entered when depth <= 200, so depth never exceeds 201. */
    if ((c == '[' || c == '{') && ps->depth >= ps->max_level) { perr(ps, "nesting too deep"); return NULL; }
    if (c == '"') return parse_string(ps);
    if (c == '-' || (c >= '0' && c <= '9')) return parse_number(ps);
    if (match_lit(ps, "true")) return js_bool(1);
    if (match_lit(ps, "false")) return js_bool(0);
    if (match_lit(ps, "null")) return js_new(JS_NULL);
    if (c == '[') {
        ps->i++; ps->depth++;
        v = js_new(JS_ARR);
        skip_ws(ps);
        if (ps->i < ps->n && ps->p[ps->i] == ']') { ps->i++; ps->depth--; return v; }
        for (;;) {
            js_val *e = parse_value(ps);
            if (!e) { js_free(v); return NULL; }
            js_arr_push(v, e);
            skip_ws(ps);
            if (ps->i < ps->n && ps->p[ps->i] == ',') { ps->i++; continue; }
            if (ps->i < ps->n && ps->p[ps->i] == ']') { ps->i++; ps->depth--; return v; }
            perr(ps, "expected , or ]"); js_free(v); return NULL;
        }
    }
    if (c == '{') {
        ps->i++; ps->depth++;
        v = js_new(JS_OBJ);
        skip_ws(ps);
        if (ps->i < ps->n && ps->p[ps->i] == '}') { ps->i++; ps->depth--; return v; }
        for (;;) {
            js_val *k, *e;
            skip_ws(ps);
            if (ps->i >= ps->n || ps->p[ps->i] != '"') { perr(ps, "expected key"); js_free(v); return NULL; }
            k = parse_string(ps);
            if (!k) { js_free(v); return NULL; }
            /* memoria F10: keys are stored as C strings: "node<NUL>x" would otherwise replace "node" */
            if (strlen(k->s) != k->slen) { perr(ps, "NUL in object key"); js_free(k); js_free(v); return NULL; }
            skip_ws(ps);
            if (ps->i >= ps->n || ps->p[ps->i] != ':') { perr(ps, "expected :"); js_free(k); js_free(v); return NULL; }
            ps->i++;
            e = parse_value(ps);
            if (!e) { js_free(k); js_free(v); return NULL; }
            append_member(v, k->s, e); /* memoria F08 */
            k->s = NULL;
            js_free(k);
            skip_ws(ps);
            if (ps->i < ps->n && ps->p[ps->i] == ',') { ps->i++; continue; }
            if (ps->i < ps->n && ps->p[ps->i] == '}') { ps->i++; ps->depth--; merge_duplicate_keys(v); return v; }
            perr(ps, "expected , or }"); js_free(v); return NULL;
        }
    }
    perr(ps, "unexpected char");
    return NULL;
}

/* v0.3.5: max_level = highest container level accepted (root container is level 1). A container entered
 * at ps->depth becomes level ps->depth + 1, so it is refused when ps->depth >= max_level. */
static js_val *parse_from(const char *text, size_t len, char *err, size_t errcap, int depth, int max_level) {
    parser ps;
    js_val *v;
    ps.max_level = max_level;
    ps.p = text; ps.n = len; ps.i = 0; ps.depth = depth; ps.err = err; ps.errcap = errcap;
    if (err && errcap) err[0] = '\0';
    v = parse_value(&ps);
    if (!v) return NULL;
    skip_ws(&ps);
    if (ps.i != ps.n) { perr(&ps, "trailing data"); js_free(v); return NULL; }
    return v;
}

/* v0.3.5: every JSON document read by the VM has at most 200 container levels (SPEC 9.8). Before, the
 * check depth > 200 let a 201st top-level container in. */
js_val *js_parse(const char *text, size_t len, char *err, size_t errcap) { return parse_from(text, len, err, errcap, 0, 200); }
/* memoria F15: JSON embedded in a module (EXEC template, cap_pool entry). A freeze frame wraps it in 3 more
 * container levels (frame object -> stack array / regs object -> value object), so leave room for them. */
js_val *js_parse_embedded(const char *text, size_t len, char *err, size_t errcap) {
    return parse_from(text, len, err, errcap, FRAME_LEVELS, 201); /* unchanged: embedded 198 accepted, 199 refused */
}

/* ------------------------------------------------------------ canonical */
int js_escape_str(const char *s, size_t len, sbuf *out) {
    size_t i;
    static const char hx[] = "0123456789abcdef";
    sbuf_putc(out, '"');
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
        case '"': sbuf_puts(out, "\\\""); break;
        case '\\': sbuf_puts(out, "\\\\"); break;
        case '\b': sbuf_puts(out, "\\b"); break;
        case '\f': sbuf_puts(out, "\\f"); break;
        case '\n': sbuf_puts(out, "\\n"); break;
        case '\r': sbuf_puts(out, "\\r"); break;
        case '\t': sbuf_puts(out, "\\t"); break;
        default:
            if (c < 0x20) {
                char t[6] = {'\\', 'u', '0', '0', hx[c >> 4], hx[c & 15]};
                sbuf_append(out, t, 6);
            } else {
                sbuf_putc(out, (char)c);
            }
        }
    }
    return sbuf_putc(out, '"');
}

static int member_cmp(const void *a, const void *b) {
    const js_member *x = (const js_member *)a, *y = (const js_member *)b;
    /* Python sorts str by code point; UTF-8 byte order == code point order */
    return strcmp(x->key, y->key);
}

int js_canon(const js_val *v, sbuf *out) {
    size_t i;
    char t[32];
    if (!v) return sbuf_puts(out, "null");
    switch (v->type) {
    case JS_NULL: return sbuf_puts(out, "null");
    case JS_BOOL: return sbuf_puts(out, v->b ? "true" : "false");
    case JS_INT: snprintf(t, sizeof t, "%lld", (long long)v->i); return sbuf_puts(out, t);
    case JS_NUM_RAW: return sbuf_puts(out, v->s);
    case JS_STR: return js_escape_str(v->s, v->slen, out);
    case JS_ARR:
        sbuf_putc(out, '[');
        for (i = 0; i < v->n; i++) {
            if (i) sbuf_putc(out, ',');
            js_canon(v->items[i], out);
        }
        return sbuf_putc(out, ']');
    case JS_OBJ: {
        js_member *tmp = NULL;
        sbuf_putc(out, '{');
        if (v->m) {
            tmp = (js_member *)xcalloc(v->m, sizeof *tmp);
            memcpy(tmp, v->members, v->m * sizeof *tmp);
            qsort(tmp, v->m, sizeof *tmp, member_cmp);
        }
        for (i = 0; i < v->m; i++) {
            if (i) sbuf_putc(out, ',');
            js_escape_str(tmp[i].key, strlen(tmp[i].key), out);
            sbuf_putc(out, ':');
            js_canon(tmp[i].val, out);
        }
        free(tmp);
        return sbuf_putc(out, '}');
    }
    }
    return -1;
}

char *js_canon_str(const js_val *v) {
    sbuf b;
    sbuf_init(&b);
    js_canon(v, &b);
    if (!b.data) { b.data = (char *)xcalloc(1, 1); }
    return b.data;
}

/* ------------------------------------------------------------ base64 */
static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

char *b64_encode(const uint8_t *in, size_t len) {
    size_t olen = 4 * ((len + 2) / 3), i, o = 0;
    char *out = (char *)xcalloc(olen + 1, 1);
    for (i = 0; i < len; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16;
        size_t rem = len - i;
        if (rem > 1) v |= (uint32_t)in[i + 1] << 8;
        if (rem > 2) v |= in[i + 2];
        out[o++] = B64[(v >> 18) & 63];
        out[o++] = B64[(v >> 12) & 63];
        out[o++] = rem > 1 ? B64[(v >> 6) & 63] : '=';
        out[o++] = rem > 2 ? B64[v & 63] : '=';
    }
    out[o] = '\0';
    return out;
}

static int b64val(char c) {
    const char *p = strchr(B64, c);
    if (!c || !p) return -1;
    return (int)(p - B64);
}

int b64_decode(const char *in, uint8_t **out, size_t *out_len) {
    size_t n = strlen(in), i, o = 0, pad = 0;
    uint8_t *buf;
    if (n % 4 != 0) return -1;
    buf = (uint8_t *)xcalloc(n / 4 * 3 + 3, 1);
    for (i = 0; i < n; i += 4) {
        int a = b64val(in[i]), b = b64val(in[i + 1]), c, d;
        uint32_t v;
        if (a < 0 || b < 0) { free(buf); return -1; }
        c = in[i + 2] == '=' ? -2 : b64val(in[i + 2]);
        d = in[i + 3] == '=' ? -2 : b64val(in[i + 3]);
        if (c == -1 || d == -1 || (c == -2 && d != -2) || ((c == -2 || d == -2) && i + 4 != n)) { free(buf); return -1; }
        v = ((uint32_t)a << 18) | ((uint32_t)b << 12) | ((uint32_t)(c < 0 ? 0 : c) << 6) | (uint32_t)(d < 0 ? 0 : d);
        buf[o++] = (uint8_t)(v >> 16);
        if (c != -2) buf[o++] = (uint8_t)(v >> 8);
        if (d != -2) buf[o++] = (uint8_t)v;
        pad = (c == -2) + (d == -2);
    }
    (void)pad;
    *out = buf;
    *out_len = o;
    return 0;
}
