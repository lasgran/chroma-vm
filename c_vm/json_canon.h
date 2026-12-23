/* json_canon.h — minimal JSON DOM + canonical serializer identical to
 * Python json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False) */
#ifndef CHROMA_JSON_CANON_H
#define CHROMA_JSON_CANON_H

#include <stddef.h>
#include <stdint.h>

typedef enum { JS_NULL, JS_BOOL, JS_INT, JS_NUM_RAW, JS_STR, JS_ARR, JS_OBJ } js_type;

typedef struct js_val js_val;

typedef struct {
    char *key;
    js_val *val;
} js_member;

struct js_val {
    js_type type;
    int b;            /* JS_BOOL */
    int64_t i;        /* JS_INT */
    char *s;          /* JS_STR (decoded UTF-8) or JS_NUM_RAW (literal text) */
    size_t slen;      /* byte length of s for JS_STR */
    js_val **items;   /* JS_ARR */
    size_t n;
    js_member *members; /* JS_OBJ */
    size_t m;
};

/* growable byte buffer */
typedef struct {
    char *data;
    size_t len;
    size_t cap;
} sbuf;

void sbuf_init(sbuf *b);
void sbuf_free(sbuf *b);
int sbuf_append(sbuf *b, const void *p, size_t n);
int sbuf_puts(sbuf *b, const char *s);
int sbuf_putc(sbuf *b, char c);

js_val *js_new(js_type t);
js_val *js_str(const char *s, size_t len);
js_val *js_cstr(const char *s);
js_val *js_int(int64_t v);
js_val *js_bool(int v);
void js_free(js_val *v);
js_val *js_clone(const js_val *v);

int js_arr_push(js_val *arr, js_val *v);
/* replaces existing key if present */
int js_obj_set(js_val *obj, const char *key, js_val *v);
const js_val *js_obj_get(const js_val *obj, const char *key);

/* Parse full document (UTF-8). Returns NULL on error; err gets a short message. */
js_val *js_parse(const char *text, size_t len, char *err, size_t errcap);
js_val *js_parse_embedded(const char *text, size_t len, char *err, size_t errcap); /* memoria F15 */

/* Canonical serialization appended to out. Returns 0 on success. */
int js_canon(const js_val *v, sbuf *out);
/* Canonical serialization as NUL-terminated malloc'd string (caller frees). */
char *js_canon_str(const js_val *v);

/* Append Python-compatible JSON string literal (with quotes). */
int js_escape_str(const char *s, size_t len, sbuf *out);

/* base64 */
char *b64_encode(const uint8_t *in, size_t len);
/* strict-ish decode like base64.b64decode (ignores non-alphabet? no: rejects invalid). Returns malloc'd bytes. */
int b64_decode(const char *in, uint8_t **out, size_t *out_len);

#endif
