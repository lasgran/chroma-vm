#define _POSIX_C_SOURCE 200809L
/* chroma_rt.c — runtime values (wire dicts), HMAC keyring, freeze-frame content hash */
#include "chroma_rt.h"
#include "owner_ed25519.h"
#include "sha256.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include "chroma_win.h"
#else
#include <strings.h>
#endif
#include <time.h>

static void *xm(void *p) { if (!p) { fprintf(stderr, "oom\n"); exit(2); } return p; }

static char *xstrdup(const char *s) { char *d = (char *)xm(malloc(strlen(s) + 1)); strcpy(d, s); return d; }

int64_t now_ms_real(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

cval *cval_new(int color, const char *kind) {
    cval *v = (cval *)xm(calloc(1, sizeof *v));
    v->color = color;
    snprintf(v->kind, sizeof v->kind, "%s", kind);
    v->receipt = xstrdup("");
    return v;
}

cval *cval_clone(const cval *v) {
    cval *c = cval_new(v->color, v->kind);
    if (v->str) { c->str = (char *)xm(malloc(v->slen + 1)); memcpy(c->str, v->str, v->slen); c->str[v->slen] = 0; c->slen = v->slen; }
    c->i = v->i;
    c->f_bps = v->f_bps;
    c->c_bps = v->c_bps;
    c->obj = js_clone(v->obj);
    c->endorsed = v->endorsed;
    free(c->receipt);
    c->receipt = xstrdup(v->receipt);
    snprintf(c->provenance, sizeof c->provenance, "%s", v->provenance);
    return c;
}

void cval_free(cval *v) {
    if (!v) return;
    free(v->str);
    js_free(v->obj);
    free(v->receipt);
    free(v);
}

js_val *cval_to_wire(const cval *v) {
    js_val *d = js_new(JS_OBJ);
    js_val *p;
    js_obj_set(d, "color", js_int(v->color));
    js_obj_set(d, "kind", js_cstr(v->kind));
    if (strcmp(v->kind, "str") == 0) p = js_str(v->str ? v->str : "", v->slen);
    else if (strcmp(v->kind, "int") == 0 || strcmp(v->kind, "truth3") == 0) p = js_int(v->i);
    else if (strcmp(v->kind, "nars") == 0) {
        p = js_new(JS_OBJ);
        js_obj_set(p, "f_bps", js_int(v->f_bps));
        js_obj_set(p, "c_bps", js_int(v->c_bps));
    } else if (v->obj) p = js_clone(v->obj);
    else p = js_new(JS_NULL);
    js_obj_set(d, "payload", p);
    js_obj_set(d, "endorsed", js_bool(v->endorsed));
    js_obj_set(d, "receipt_sha256", js_cstr(v->receipt));
    js_obj_set(d, "provenance", js_cstr(v->provenance));
    return d;
}

/* Strict exact signed 64-bit integer check (fixes 2a, F7, F9) */
static int64_t js_to_int_strict(const js_val *v, int *ok) {
    if (!v || v->type != JS_INT) { *ok = 0; return 0; }
    *ok = 1;
    return v->i;
}

static int valid_data_provenance(const char *p) {
    return strcmp(p, "const_data") == 0 || strcmp(p, "remote") == 0 ||
           strcmp(p, "exec_output") == 0 || strcmp(p, "untrusted") == 0;
}

cval *cval_from_wire_ex(const js_val *d, int require_provenance, char *err, size_t errcap) {
    const js_val *kc, *kk, *kp, *ke, *kr, *kprov;
    cval *v;
    int ok, ok2;
    int64_t color64;
    int color;
    if (!d || d->type != JS_OBJ) { snprintf(err, errcap, "VALUE_NOT_OBJECT"); return NULL; }
    kc = js_obj_get(d, "color"); kk = js_obj_get(d, "kind"); kp = js_obj_get(d, "payload");
    ke = js_obj_get(d, "endorsed"); kr = js_obj_get(d, "receipt_sha256"); kprov = js_obj_get(d, "provenance");
    if (!kc || !kk || !kp) { snprintf(err, errcap, "VALUE_MISSING_FIELD"); return NULL; }
    color64 = js_to_int_strict(kc, &ok);
    if (!ok || color64 < 0 || color64 > 3 || kk->type != JS_STR) { snprintf(err, errcap, "VALUE_BAD_COLOR_OR_KIND"); return NULL; }
    /* memoria F17: kind is stored in char kind[16]; a longer kind was silently truncated */
    if (kk->slen >= 16) { snprintf(err, errcap, "VALUE_BAD_COLOR_OR_KIND"); return NULL; }
    color = (int)color64;
    v = cval_new(color, kk->s);
    if (strcmp(kk->s, "truth3") == 0) {
        int64_t t = js_to_int_strict(kp, &ok);
        if (!ok || t < 0 || t > 2) { snprintf(err, errcap, "BAD_TRUTH3"); cval_free(v); return NULL; }
        v->i = t;
    } else if (strcmp(kk->s, "nars") == 0) {
        const js_val *f = (kp->type == JS_OBJ) ? js_obj_get(kp, "f_bps") : NULL;
        const js_val *c = (kp->type == JS_OBJ) ? js_obj_get(kp, "c_bps") : NULL;
        if (!f || !c) { snprintf(err, errcap, "BAD_NARS"); cval_free(v); return NULL; }
        v->f_bps = js_to_int_strict(f, &ok);
        v->c_bps = js_to_int_strict(c, &ok2);
        if (!ok || !ok2 || !(v->f_bps >= 0 && v->f_bps <= 10000 && v->c_bps >= 0 && v->c_bps <= 9999)) {
            snprintf(err, errcap, "NARS_BPS_OUT_OF_RANGE"); cval_free(v); return NULL;
        }
    } else if (strcmp(kk->s, "int") == 0) {
        v->i = js_to_int_strict(kp, &ok);
        if (!ok) { snprintf(err, errcap, "BAD_INT64_PAYLOAD"); cval_free(v); return NULL; }
    } else if (strcmp(kk->s, "str") == 0) {
        if (kp->type != JS_STR) { snprintf(err, errcap, "STR_PAYLOAD_NOT_STR"); cval_free(v); return NULL; }
        v->str = (char *)xm(malloc(kp->slen + 1));
        memcpy(v->str, kp->s, kp->slen);
        v->str[kp->slen] = 0;
        v->slen = kp->slen;
    } else if (strcmp(kk->s, "cap") == 0) {
        if (kp->type != JS_OBJ) { snprintf(err, errcap, "CAP_PAYLOAD_NOT_OBJECT"); cval_free(v); return NULL; }
        v->obj = js_clone(kp);
    } else {
        v->obj = js_clone(kp);
    }
    if (ke) {
        if (ke->type != JS_BOOL) { snprintf(err, errcap, "VALUE_BAD_ENDORSED_TYPE"); cval_free(v); return NULL; }
        v->endorsed = ke->b;
    }
    if (kr) {
        if (kr->type != JS_STR) { snprintf(err, errcap, "VALUE_BAD_RECEIPT_TYPE"); cval_free(v); return NULL; }
        free(v->receipt);
        v->receipt = xstrdup(kr->s);
    }
    if (color == COL_DATA) {
        if (!kprov || kprov->type == JS_NULL) {
            if (require_provenance) { snprintf(err, errcap, "FRAME_MISSING_PROVENANCE"); cval_free(v); return NULL; }
            snprintf(v->provenance, sizeof v->provenance, "untrusted");
        } else {
            if (kprov->type != JS_STR || !valid_data_provenance(kprov->s)) {
                snprintf(err, errcap, "FRAME_INVALID_PROVENANCE"); cval_free(v); return NULL;
            }
            snprintf(v->provenance, sizeof v->provenance, "%s", kprov->s);
        }
    } else {
        if (kprov && kprov->type != JS_NULL && !(kprov->type == JS_STR && kprov->slen == 0)) {
            snprintf(err, errcap, "FRAME_INVALID_PROVENANCE"); cval_free(v); return NULL;
        }
        v->provenance[0] = 0;
    }
    return v;
}

cval *cval_from_wire(const js_val *d, char *err, size_t errcap) {
    return cval_from_wire_ex(d, 0, err, errcap);
}

char *cval_payload_str(const cval *v) {
    char t[64];
    if (strcmp(v->kind, "str") == 0) {
        /* embedded NUL would truncate; keep bytes anyway via length not needed for receipts in tests */
        return xstrdup(v->str ? v->str : "");
    }
    if (strcmp(v->kind, "int") == 0) { snprintf(t, sizeof t, "%lld", (long long)v->i); return xstrdup(t); }
    if (strcmp(v->kind, "truth3") == 0) { snprintf(t, sizeof t, "%lld", (long long)v->i); return xstrdup(t); }
    if (strcmp(v->kind, "nars") == 0) {
        /* Python str(dict) uses repr; not used by ENDORSE on nars in practice */
        js_val *p = js_new(JS_OBJ);
        char *s;
        js_obj_set(p, "f_bps", js_int(v->f_bps));
        js_obj_set(p, "c_bps", js_int(v->c_bps));
        s = js_canon_str(p);
        js_free(p);
        return s;
    }
    if (v->obj) return js_canon_str(v->obj);
    return xstrdup("None");
}

/* ------------------------------------------------------------ keyring */
struct keyring {
    js_val *keys;     /* legacy HMAC node -> {kid: hex} (opt-in only) */
    js_val *node_pks; /* v0.3.1: Ed25519 node -> {kid: 64-hex pub} */
    js_val *revoked;  /* array of "node:kid" or NULL */
    js_val *owner_pks;/* kid -> 64-hex Ed25519 public key */
};

/* v0.3.6: keyring root and field types (SPEC-CHROMA-v0.3.6), same checks and codes as Python. */
static int pk_fromhex_len_is_32(const js_val *v) {
    size_t i, n = 0;
    if (v->slen != strlen(v->s)) return 0; /* embedded NUL: Python sees it and fails */
    for (i = 0; i < v->slen; i++) {
        char ch = v->s[i];
        if (ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '\v' || ch == '\f') continue;
        if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F'))) return 0;
        n++;
    }
    return n == 64;
}

/* returns 0 ok, 1 BAD_FIELD_TYPE, 2 bad public key (subj/kid filled) */
static int keyring_check_node_maps(const js_val *maps, int legacy, const char **subj, const char **kid) {
    size_t ni, ki;
    if (!maps || maps->type != JS_OBJ) return 1;
    for (ni = 0; ni < maps->m; ni++) {
        const js_val *km = maps->members[ni].val;
        if (!km || km->type != JS_OBJ) return 1;
        if (legacy) continue;
        for (ki = 0; ki < km->m; ki++) {
            const js_val *h = km->members[ki].val;
            if (!h || h->type != JS_STR) return 1;
            if (!pk_fromhex_len_is_32(h)) { *subj = maps->members[ni].key; *kid = km->members[ki].key; return 2; }
        }
    }
    return 0;
}

static int keyring_check_types(const js_val *root, char *err, size_t errcap) {
    static const char *const fields[3] = {"node_public_keys", "keys", "owner_public_keys"};
    int structured = js_obj_get(root, "node_public_keys") || js_obj_get(root, "keys") ||
                     js_obj_get(root, "owner_public_keys") || js_obj_get(root, "revoked");
    const char *subj = "", *kid = "";
    int rc, t;
    if (!structured) {
        rc = keyring_check_node_maps(root, 1, &subj, &kid);
        if (rc) { snprintf(err, errcap, "KEYRING_LOAD_ERROR:BAD_FIELD_TYPE"); return -1; }
        return 0;
    }
    for (t = 0; t < 3; t++) {
        const js_val *f = js_obj_get(root, fields[t]);
        if (!f) continue;
        if (t < 2) {
            rc = keyring_check_node_maps(f, t == 1, &subj, &kid);
        } else {
            size_t ki;
            rc = 0;
            if (f->type != JS_OBJ) rc = 1;
            for (ki = 0; !rc && ki < f->m; ki++) {
                const js_val *h = f->members[ki].val;
                if (!h || h->type != JS_STR) rc = 1;
                else if (!pk_fromhex_len_is_32(h)) { subj = "owner"; kid = f->members[ki].key; rc = 2; }
            }
        }
        if (rc == 1) { snprintf(err, errcap, "KEYRING_LOAD_ERROR:BAD_FIELD_TYPE"); return -1; }
        if (rc == 2) { snprintf(err, errcap, "KEYRING_LOAD_ERROR:BAD_PUBLIC_KEY_HEX:%s:%s", subj, kid); return -1; }
    }
    return 0;
}

/* v0.3.7: decode a public key hex string the way Python bytes.fromhex does (ASCII whitespace ignored). */
static int pk_hex_to_32(const js_val *v, uint8_t out[32]) {
    size_t i, n = 0;
    int hi = -1;
    if (!v || v->type != JS_STR || v->slen != strlen(v->s)) return 0;
    for (i = 0; i < v->slen; i++) {
        char ch = v->s[i];
        int dg;
        if (ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '\v' || ch == '\f') continue;
        if (ch >= '0' && ch <= '9') dg = ch - '0';
        else if (ch >= 'a' && ch <= 'f') dg = ch - 'a' + 10;
        else if (ch >= 'A' && ch <= 'F') dg = ch - 'A' + 10;
        else return 0;
        if (hi < 0) { hi = dg; continue; }
        if (n >= 32) return 0;
        out[n++] = (uint8_t)((hi << 4) | dg);
        hi = -1;
    }
    return hi < 0 && n == 32;
}

keyring *keyring_load(const char *path, char *err, size_t errcap) {
    size_t len;
    uint8_t *raw = read_file(path, &len);
    js_val *root;
    keyring *k;
    if (!raw) { snprintf(err, errcap, "KEYRING_OPEN_FAILED:%s", path); return NULL; }
    root = utf8_valid(raw, len) ? js_parse((const char *)raw, len, err, errcap) : NULL; /* memoria F04 */
    free(raw);
    if (!root || root->type != JS_OBJ) { snprintf(err, errcap, "KEYRING_BAD_JSON"); js_free(root); return NULL; }
    if (keyring_check_types(root, err, errcap) != 0) { js_free(root); return NULL; }
    k = (keyring *)xm(calloc(1, sizeof *k));
    if (js_obj_get(root, "node_public_keys") || js_obj_get(root, "keys") || js_obj_get(root, "owner_public_keys") || js_obj_get(root, "revoked")) {
        if (js_obj_get(root, "keys")) k->keys = js_clone(js_obj_get(root, "keys"));
        if (js_obj_get(root, "node_public_keys")) k->node_pks = js_clone(js_obj_get(root, "node_public_keys"));
        if (js_obj_get(root, "revoked")) k->revoked = js_clone(js_obj_get(root, "revoked"));
        if (js_obj_get(root, "owner_public_keys")) k->owner_pks = js_clone(js_obj_get(root, "owner_public_keys"));
        js_free(root);
        /* v0.3.2: revoked must be an array of exactly "<subject>:<key_id>"; malformed -> hard load error */
        if (k->revoked) {
            size_t ri;
            int bad = 0;
            if (k->revoked->type != JS_ARR) bad = 4;
            for (ri = 0; !bad && ri < k->revoked->n; ri++) {
                const js_val *e = k->revoked->items[ri];
                const char *colon;
                size_t ci;
                if (e->type != JS_STR || e->slen != strlen(e->s)) { bad = 1; break; }
                colon = strchr(e->s, ':');
                if (!colon || colon == e->s || !colon[1] || strchr(colon + 1, ':')) { bad = 1; break; }
                /* v0.3.3 (F9/F10): printable non-whitespace ASCII (0x21..0x7E) only; rejects NUL, controls, whitespace, non-ASCII */
                for (ci = 0; ci < e->slen; ci++) {
                    unsigned char ch = (unsigned char)e->s[ci];
                    if (ch < 0x21 || ch > 0x7E) { bad = 1; break; }
                }
            }
            /* subject that differs only by ASCII case from a known node (or owner/owner-s5) is a typo -> error */
            for (ri = 0; !bad && ri < k->revoked->n; ri++) {
                const char *e = k->revoked->items[ri]->s;
                const char *colon = strchr(e, ':');
                size_t sl = (size_t)(colon - e);
                char subj[256];
                int exact = 0, ci_match = 0, t;
                const js_val *maps[2];
                if (sl >= sizeof subj) continue;
                memcpy(subj, e, sl); subj[sl] = 0;
                if (strcmp(subj, "owner") == 0 || strcmp(subj, "owner-s5") == 0) continue;
                if (strcasecmp(subj, "owner") == 0 || strcasecmp(subj, "owner-s5") == 0) { bad = 2; break; }
                maps[0] = k->node_pks; maps[1] = k->keys;
                for (t = 0; t < 2; t++) {
                    size_t mi;
                    if (!maps[t] || maps[t]->type != JS_OBJ) continue;
                    for (mi = 0; mi < maps[t]->m; mi++) {
                        if (strcmp(maps[t]->members[mi].key, subj) == 0) exact = 1;
                        else if (strcasecmp(maps[t]->members[mi].key, subj) == 0) ci_match = 1;
                    }
                }
                if (!exact && ci_match) { bad = 2; break; }
            }
            /* key_id that differs only by ASCII case from a known key of that subject is a typo -> error */
            for (ri = 0; !bad && ri < k->revoked->n; ri++) {
                const char *e = k->revoked->items[ri]->s;
                const char *colon = strchr(e, ':');
                const char *kid = colon + 1;
                size_t sl = (size_t)(colon - e);
                char subj[256];
                int exact = 0, ci_match = 0, t;
                const js_val *maps[3];
                if (sl >= sizeof subj) continue;
                memcpy(subj, e, sl); subj[sl] = 0;
                maps[0] = maps[1] = maps[2] = NULL;
                if (strcmp(subj, "owner") == 0 || strcmp(subj, "owner-s5") == 0) {
                    maps[0] = k->owner_pks;
                } else {
                    maps[1] = k->node_pks; maps[2] = k->keys;
                }
                for (t = 0; t < 3; t++) {
                    const js_val *km;
                    size_t mi;
                    if (!maps[t] || maps[t]->type != JS_OBJ) continue;
                    if (t == 0) km = maps[t];
                    else {
                        km = NULL;
                        for (mi = 0; mi < maps[t]->m; mi++) {
                            if (strcmp(maps[t]->members[mi].key, subj) == 0) { km = maps[t]->members[mi].val; break; }
                        }
                    }
                    if (!km || km->type != JS_OBJ) continue;
                    for (mi = 0; mi < km->m; mi++) {
                        if (strcmp(km->members[mi].key, kid) == 0) exact = 1;
                        else if (strcasecmp(km->members[mi].key, kid) == 0) ci_match = 1;
                    }
                }
                if (!exact && ci_match) { bad = 3; break; }
            }
            if (bad) {
                keyring_free(k);
                snprintf(err, errcap, bad == 4 ? "KEYRING_LOAD_ERROR:BAD_REVOKED_LIST" :
                                      bad == 3 ? "KEYRING_LOAD_ERROR:REVOCATION_KEY_ID_CASE_MISMATCH" :
                                      bad == 2 ? "KEYRING_LOAD_ERROR:REVOCATION_SUBJECT_CASE_MISMATCH" : "KEYRING_LOAD_ERROR:BAD_REVOCATION_ENTRY");
                return NULL;
            }
        }
        /* v0.3.3 memoria F01 (parity with Python): every legacy HMAC secret in "keys" must be a non-empty
         * strict hex string of even length with at most 512 hex chars (<= 256 bytes). Otherwise hard load error. */
        if (k->keys && k->keys->type == JS_OBJ) {
            size_t ni, ki, ci;
            for (ni = 0; ni < k->keys->m; ni++) {
                const js_val *km = k->keys->members[ni].val;
                if (!km || km->type != JS_OBJ) continue;
                for (ki = 0; ki < km->m; ki++) {
                    const js_val *hv = km->members[ki].val;
                    int badhex = 0;
                    if (!hv || hv->type != JS_STR || hv->slen == 0 || hv->slen % 2 != 0 || hv->slen > 512) badhex = 1;
                    for (ci = 0; !badhex && ci < hv->slen; ci++) {
                        char ch = hv->s[ci];
                        if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F'))) badhex = 1;
                    }
                    if (badhex) {
                        snprintf(err, errcap, "KEYRING_LOAD_ERROR:BAD_LEGACY_KEY_HEX:%s:%s", k->keys->members[ni].key, km->members[ki].key);
                        keyring_free(k);
                        return NULL;
                    }
                }
            }
        }
    } else {
        k->keys = root;
    }
    if (k->keys == root) {
        /* v0.3.6: legacy flat form gets the same legacy secret check as "keys" */
        size_t ni, ki, ci;
        for (ni = 0; ni < k->keys->m; ni++) {
            const js_val *km = k->keys->members[ni].val;
            if (!km || km->type != JS_OBJ) continue;
            for (ki = 0; ki < km->m; ki++) {
                const js_val *hv = km->members[ki].val;
                int badhex = 0;
                if (!hv || hv->type != JS_STR || hv->slen == 0 || hv->slen % 2 != 0 || hv->slen > 512) badhex = 1;
                for (ci = 0; !badhex && ci < hv->slen; ci++) {
                    char ch = hv->s[ci];
                    if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F'))) badhex = 1;
                }
                if (badhex) {
                    snprintf(err, errcap, "KEYRING_LOAD_ERROR:BAD_LEGACY_KEY_HEX:%s:%s", k->keys->members[ni].key, km->members[ki].key);
                    keyring_free(k);
                    return NULL;
                }
            }
        }
    }
    /* v0.3.7: weak Ed25519 public keys are refused at load, last in the keyring checks (after types, public key
     * hex, revocation and legacy secrets), every node and owner key, used, unused or revoked alike.
     * Same order and code as Python: node_public_keys (nodes, then kids, JSON order), then owner keys. */
    {
        size_t ni, ki, t;
        for (t = 0; t < 2; t++) {
            const js_val *m = t == 0 ? k->node_pks : k->owner_pks;
            if (!m || m->type != JS_OBJ) continue;
            if (t == 0) {
                for (ni = 0; ni < m->m; ni++) {
                    const js_val *km = m->members[ni].val;
                    if (!km || km->type != JS_OBJ) continue;
                    for (ki = 0; ki < km->m; ki++) {
                        uint8_t raw[32];
                        if (pk_hex_to_32(km->members[ki].val, raw) && ed25519_public_key_is_weak(raw)) {
                            snprintf(err, errcap, "KEYRING_LOAD_ERROR:WEAK_PUBLIC_KEY:%s:%s", m->members[ni].key, km->members[ki].key);
                            keyring_free(k);
                            return NULL;
                        }
                    }
                }
            } else {
                for (ki = 0; ki < m->m; ki++) {
                    uint8_t raw[32];
                    if (pk_hex_to_32(m->members[ki].val, raw) && ed25519_public_key_is_weak(raw)) {
                        snprintf(err, errcap, "KEYRING_LOAD_ERROR:WEAK_PUBLIC_KEY:owner:%s", m->members[ki].key);
                        keyring_free(k);
                        return NULL;
                    }
                }
            }
        }
    }
    /* v0.3.8 (RT-07): a public key is exactly 64 hex characters, no whitespace (after the weak-key check). */
    {
        size_t ni, ki, c, t;
        for (t = 0; t < 2; t++) {
            const js_val *m = t == 0 ? k->node_pks : k->owner_pks;
            if (!m || m->type != JS_OBJ) continue;
            for (ni = 0; ni < m->m; ni++) {
                const js_val *km = t == 0 ? m->members[ni].val : m;
                if (!km || km->type != JS_OBJ) continue;
                for (ki = 0; ki < km->m; ki++) {
                    const js_val *h = km->members[ki].val;
                    int bad = !h || h->type != JS_STR || h->slen != 64;
                    for (c = 0; !bad && c < 64; c++) if (!h->s[c] || !strchr("0123456789abcdefABCDEF", h->s[c])) bad = 1;
                    if (bad) {
                        snprintf(err, errcap, "KEYRING_LOAD_ERROR:BAD_PUBLIC_KEY:%s:%s", t == 0 ? m->members[ni].key : "owner", km->members[ki].key);
                        keyring_free(k);
                        return NULL;
                    }
                }
                if (t == 1) break;
            }
        }
    }
    return k;
}

void keyring_free(keyring *k) {
    if (!k) return;
    js_free(k->keys);
    js_free(k->node_pks);
    js_free(k->revoked);
    js_free(k->owner_pks);
    free(k);
}

node_key *node_key_load(const char *path, const char *expected_node_id, char *err, size_t errcap) {
    size_t len, outlen = 0;
    uint8_t *raw = read_file(path, &len);
    js_val *root;
    const js_val *nid, *kid, *phex;
    node_key *nk;
    if (!raw) { snprintf(err, errcap, "NODE_KEY_OPEN_FAILED:%s", path); return NULL; }
    root = utf8_valid(raw, len) ? js_parse((const char *)raw, len, err, errcap) : NULL; /* memoria F04 */
    free(raw);
    if (!root || root->type != JS_OBJ) { snprintf(err, errcap, "NODE_KEY_BAD_JSON"); js_free(root); return NULL; }
    nid = js_obj_get(root, "node_id");
    kid = js_obj_get(root, "key_id");
    phex = js_obj_get(root, "private_hex");
    if (!nid || nid->type != JS_STR || !nid->s[0] || !kid || kid->type != JS_STR || !kid->s[0] ||
        !phex || phex->type != JS_STR || phex->slen != 64) {
        snprintf(err, errcap, "NODE_KEY_INVALID_FIELDS");
        js_free(root);
        return NULL;
    }
    if (expected_node_id && strcmp(nid->s, expected_node_id) != 0) {
        snprintf(err, errcap, "NODE_KEY_NODE_MISMATCH:%s!=%s", nid->s, expected_node_id);
        js_free(root);
        return NULL;
    }
    nk = (node_key *)xm(calloc(1, sizeof *nk));
    if (hex_decode(phex->s, nk->priv, 32, &outlen) != 0 || outlen != 32) {
        free(nk);
        js_free(root);
        snprintf(err, errcap, "NODE_KEY_BAD_HEX");
        return NULL;
    }
    nk->node_id = xstrdup(nid->s);
    nk->key_id = xstrdup(kid->s);
    js_free(root);
    return nk;
}

void node_key_free(node_key *nk) {
    if (!nk) return;
    memset(nk->priv, 0, sizeof nk->priv);
    free(nk->node_id);
    free(nk->key_id);
    free(nk);
}

static int is_revoked(const keyring *k, const char *node, const char *kid);

int keyring_is_owner_revoked(const keyring *k, const char *kid) {
    if (!k || !kid) return 0;
    return is_revoked(k, "owner", kid) || is_revoked(k, "owner-s5", kid);
}

int keyring_get_owner_pubkey(const keyring *k, const char *kid, uint8_t out32[32]) {
    const js_val *pk;
    size_t outlen = 0;
    if (!k || !k->owner_pks || k->owner_pks->type != JS_OBJ || !kid) return 0;
    pk = js_obj_get(k->owner_pks, kid);
    if (!pk || pk->type != JS_STR || pk->slen != 64) return 0;
    if (hex_decode(pk->s, out32, 32, &outlen) != 0 || outlen != 32) return 0;
    return 1;
}

static int is_revoked(const keyring *k, const char *node, const char *kid) {
    /* v0.3.3 memoria F05: compare without the 256-byte buffer, which truncated long "node:kid" names
     * and let a revoked long node name through. Same comparison as Python's f"{node}:{kid}" in set. */
    size_t i, nl = strlen(node);
    if (!k->revoked || k->revoked->type != JS_ARR) return 0;
    for (i = 0; i < k->revoked->n; i++) {
        const js_val *r = k->revoked->items[i]; /* "node:kid" */
        if (r->type == JS_STR && strncmp(r->s, node, nl) == 0 && r->s[nl] == ':' && strcmp(r->s + nl + 1, kid) == 0) return 1;
    }
    return 0;
}

int keyring_local_node_revoked(const keyring *k, const node_key *nk, const char *node_id) {
    const js_val *nmap;
    size_t i;
    if (!k || !node_id) return 0;
    if (nk && nk->key_id) {
        return is_revoked(k, node_id, nk->key_id);
    }
    nmap = (k->node_pks && k->node_pks->type == JS_OBJ) ? js_obj_get(k->node_pks, node_id) : NULL;
    if (nmap && nmap->type == JS_OBJ && nmap->m > 0) {
        for (i = 0; i < nmap->m; i++) {
            if (!is_revoked(k, node_id, nmap->members[i].key)) return 0;
        }
        return 1;
    }
    nmap = (k->keys && k->keys->type == JS_OBJ) ? js_obj_get(k->keys, node_id) : NULL;
    if (nmap && nmap->type == JS_OBJ && nmap->m > 0) {
        for (i = 0; i < nmap->m; i++) {
            if (!is_revoked(k, node_id, nmap->members[i].key)) return 0;
        }
        return 1;
    }
    return 0;
}

/* v0.3.3 memoria F01: returns 0, or -1 when the key is empty or not valid hex (odd length, non-hex
 * characters, or more than 256 decoded bytes). Such a key must never sign or verify anything: before,
 * the failed decode left klen == 0 and the value was signed/verified with the EMPTY HMAC key. */
static int sign_hex(const char *keyhex, const char *node, const char *kid, const char *content, char out[65]) {
    uint8_t key[256];
    size_t klen = 0;
    sbuf msg;
    if (hex_decode(keyhex, key, sizeof key, &klen) != 0 || klen == 0) return -1;
    sbuf_init(&msg);
    sbuf_puts(&msg, "chroma-v0.1|");
    sbuf_puts(&msg, node);
    sbuf_putc(&msg, '|');
    sbuf_puts(&msg, kid);
    sbuf_putc(&msg, '|');
    sbuf_puts(&msg, content);
    hmac_sha256_hex(key, klen, msg.data, msg.len, out);
    sbuf_free(&msg);
    return 0;
}

char *keyring_sign(const keyring *k, const char *node_id, const char *content_sha256, char *kid_out, size_t kid_cap) {
    const js_val *nk = js_obj_get(k->keys, node_id);
    size_t i;
    if (!nk || nk->type != JS_OBJ) return NULL;
    for (i = 0; i < nk->m; i++) {
        const char *kid = nk->members[i].key;
        if (!is_revoked(k, node_id, kid) && nk->members[i].val->type == JS_STR) {
            char sig[65];
            if (sign_hex(nk->members[i].val->s, node_id, kid, content_sha256, sig) != 0) continue;
            snprintf(kid_out, kid_cap, "%s", kid);
            return xstrdup(sig);
        }
    }
    return NULL;
}

int keyring_verify(const keyring *k, const char *node_id, const char *content_sha256, const js_val *sig_obj,
                   char *status, size_t cap) {
    const js_val *alg, *nid, *kidv, *sig, *nk, *secret;
    const char *kid;
    char expect[65];
    if (!sig_obj || sig_obj->type != JS_OBJ) { snprintf(status, cap, "MISSING_SIG"); return 0; }
    alg = js_obj_get(sig_obj, "alg");
    nid = js_obj_get(sig_obj, "node_id");
    if (!alg || alg->type != JS_STR || strcmp(alg->s, "hmac-sha256") != 0 || !nid || nid->type != JS_STR || strcmp(nid->s, node_id) != 0) {
        snprintf(status, cap, "SIG_NODE_OR_ALG_MISMATCH");
        return 0;
    }
    kidv = js_obj_get(sig_obj, "key_id");
    kid = (kidv && kidv->type == JS_STR) ? kidv->s : "";
    if (is_revoked(k, node_id, kid)) { snprintf(status, cap, "KEY_REVOKED"); return 0; }
    nk = js_obj_get(k->keys, node_id);
    secret = nk ? js_obj_get(nk, kid) : NULL;
    if (!secret || secret->type != JS_STR) { snprintf(status, cap, "UNKNOWN_KEY_ID"); return 0; }
    if (sign_hex(secret->s, node_id, kid, content_sha256, expect) != 0) { snprintf(status, cap, "BAD_KEY_HEX"); return 0; }
    sig = js_obj_get(sig_obj, "sig");
    if (!ct_str_equal(expect, (sig && sig->type == JS_STR) ? sig->s : "")) { snprintf(status, cap, "BAD_SIGNATURE"); return 0; }
    snprintf(status, cap, "OK");
    return 1;
}

char *frame_content_sha256(const js_val *frame) {
    static const char *fields[] = {"frame_id", "schema", "program_id", "bytecode_sha256", "bytecode_b64", "source_node",
        "target_node", "pc", "boil_remaining", "hop_count", "stack", "regs", "trace_sha256", "timestamp_ms", "reason",
        "actions", NULL};
    js_val *body = js_new(JS_OBJ);
    char *canon, *hex = (char *)xm(malloc(65));
    int i;
    for (i = 0; fields[i]; i++) {
        const js_val *v = js_obj_get(frame, fields[i]);
        if (v) js_obj_set(body, fields[i], js_clone(v));
        else if (strcmp(fields[i], "reason") == 0) js_obj_set(body, "reason", js_cstr(""));
    }
    canon = js_canon_str(body);
    sha256_hex(canon, strlen(canon), hex);
    free(canon);
    js_free(body);
    return hex;
}

/* ------------------------------------------------------------ v0.2 endorse receipts */
static int endorse_mac(const char *keyhex, const char *node, const char *kid, const char *program_id,
                        const char *payload, size_t plen, const char *bpb_s, const char *max_s, char out[65]) {
    uint8_t key[256];
    size_t klen = 0;
    char psha[65];
    sbuf msg;
    if (hex_decode(keyhex, key, sizeof key, &klen) != 0 || klen == 0) return -1; /* memoria F01 */
    sha256_hex(payload, plen, psha);
    sbuf_init(&msg);
    sbuf_puts(&msg, "chroma-endorse-v0.2|");
    sbuf_puts(&msg, node); sbuf_putc(&msg, '|');
    sbuf_puts(&msg, kid); sbuf_putc(&msg, '|');
    sbuf_puts(&msg, program_id); sbuf_putc(&msg, '|');
    sbuf_puts(&msg, psha); sbuf_putc(&msg, '|');
    sbuf_puts(&msg, bpb_s); sbuf_putc(&msg, '|');
    sbuf_puts(&msg, max_s);
    hmac_sha256_hex(key, klen, msg.data, msg.len, out);
    sbuf_free(&msg);
    return 0;
}

char *keyring_sign_endorse(const keyring *k, const char *node_id, const char *program_id, const char *payload, size_t plen,
                           long bpb_milli, long max_bpb_milli) {
    const js_val *nk = js_obj_get(k->keys, node_id);
    size_t i;
    if (!nk || nk->type != JS_OBJ) return NULL;
    for (i = 0; i < nk->m; i++) {
        const char *kid = nk->members[i].key;
        if (!is_revoked(k, node_id, kid) && nk->members[i].val->type == JS_STR) {
            char b[32], mx[32], mac[65];
            sbuf r;
            char *res;
            snprintf(b, sizeof b, "%ld", bpb_milli);
            snprintf(mx, sizeof mx, "%ld", max_bpb_milli);
            if (endorse_mac(nk->members[i].val->s, node_id, kid, program_id, payload, plen, b, mx, mac) != 0) continue;
            sbuf_init(&r);
            sbuf_puts(&r, "v2:"); sbuf_puts(&r, node_id); sbuf_putc(&r, ':');
            sbuf_puts(&r, kid); sbuf_putc(&r, ':');
            sbuf_puts(&r, b); sbuf_putc(&r, ':');
            sbuf_puts(&r, mx); sbuf_putc(&r, ':');
            sbuf_puts(&r, mac);
            res = xstrdup(r.data);
            sbuf_free(&r);
            return res;
        }
    }
    return NULL;
}

/* v0.3.8 (RT-08c): canonical unsigned decimal only, ^(0|[1-9][0-9]{0,14})$, same as Python. */
static int py_int_parse(const char *s, long long *out) {
    size_t i, n = strlen(s);
    long long v = 0;
    if (n < 1 || n > 15 || (n > 1 && s[0] == '0')) return 0;
    for (i = 0; i < n; i++) {
        if (s[i] < '0' || s[i] > '9') return 0;
        v = v * 10 + (s[i] - '0');
    }
    *out = v;
    return 1;
}

int keyring_verify_endorse(const keyring *k, const char *receipt, const char *program_id, const char *payload, size_t plen,
                          char *status, size_t cap) {
    char *dup, *parts[8];
    int np = 0;
    char *p;
    long long bpb, mx;
    const char *node, *kid, *sig;
    const js_val *nk, *secret;
    char expect[65];
    if (!receipt || strncmp(receipt, "v2:", 3) != 0) { snprintf(status, cap, "ENDORSE_RECEIPT_NOT_V2_HMAC"); return 0; }
    dup = xstrdup(receipt);
    parts[np++] = dup;
    for (p = dup; *p; p++) {
        if (*p == ':') {
            *p = 0;
            if (np < 8) parts[np++] = p + 1;
            else np++;
        }
    }
    if (np != 6) { free(dup); snprintf(status, cap, "ENDORSE_RECEIPT_MALFORMED"); return 0; }
    node = parts[1]; kid = parts[2]; sig = parts[5];
    if (!py_int_parse(parts[3], &bpb) || !py_int_parse(parts[4], &mx)) {
        free(dup); snprintf(status, cap, "ENDORSE_RECEIPT_BAD_BPB"); return 0;
    }
    if (bpb < 0 || mx <= 0 || bpb > mx) { free(dup); snprintf(status, cap, "ENDORSE_RECEIPT_BPB_OUT_OF_BOUNDS"); return 0; }
    if (is_revoked(k, node, kid)) { free(dup); snprintf(status, cap, "ENDORSE_KEY_REVOKED"); return 0; }
    nk = k->keys ? js_obj_get(k->keys, node) : NULL;
    secret = (nk && nk->type == JS_OBJ) ? js_obj_get(nk, kid) : NULL;
    if (!secret || secret->type != JS_STR) { free(dup); snprintf(status, cap, "ENDORSE_UNKNOWN_KEY"); return 0; }
    if (endorse_mac(secret->s, node, kid, program_id, payload, plen, parts[3], parts[4], expect) != 0) {
        free(dup); snprintf(status, cap, "ENDORSE_BAD_KEY_HEX"); return 0;
    }
    if (!ct_str_equal(expect, sig)) { free(dup); snprintf(status, cap, "ENDORSE_BAD_HMAC"); return 0; }
    free(dup);
    snprintf(status, cap, "OK");
    return 1;
}

static int keyring_get_node_pubkey(const keyring *k, const char *node_id, const char *kid, uint8_t out32[32]) {
    const js_val *nmap, *pk;
    size_t outlen = 0;
    if (!k || !k->node_pks || k->node_pks->type != JS_OBJ || !node_id || !kid) return 0;
    nmap = js_obj_get(k->node_pks, node_id);
    if (!nmap || nmap->type != JS_OBJ) return 0;
    pk = js_obj_get(nmap, kid);
    if (!pk || pk->type != JS_STR || pk->slen != 64) return 0;
    if (hex_decode(pk->s, out32, 32, &outlen) != 0 || outlen != 32) return 0;
    return 1;
}

int keyring_sign_frame_ed25519(const keyring *k, const node_key *nk, const char *node_id,
                               const char *content_sha256, const char **kid_out, char sig_out[129]) {
    sbuf msg;
    uint8_t sig_raw[64];
    int ok;
    if (!nk || !node_id || strcmp(nk->node_id, node_id) != 0) return 0;
    if (k && is_revoked(k, node_id, nk->key_id)) return 0;
    sbuf_init(&msg);
    sbuf_puts(&msg, "chroma-frame-v0.3.1|");
    sbuf_puts(&msg, node_id); sbuf_putc(&msg, '|');
    sbuf_puts(&msg, nk->key_id); sbuf_putc(&msg, '|');
    sbuf_puts(&msg, content_sha256);
    ok = ed25519_sign_raw(nk->priv, (const uint8_t *)msg.data, msg.len, sig_raw);
    sbuf_free(&msg);
    if (!ok) return 0;
    hex_encode(sig_raw, 64, sig_out);
    /* v0.3.3 memoria F14: hand back the full key id (a pointer into nk); copying into a 64-byte
     * buffer truncated key ids longer than 63 characters and the emitted frame could not be thawed. */
    *kid_out = nk->key_id;
    return 1;
}

int keyring_verify_ex(const keyring *k, const char *node_id, const char *content_sha256,
                      const js_val *sig_obj, int allow_legacy_hmac, int *used_legacy_out,
                      char *status, size_t cap) {
    const js_val *alg, *nid, *kidv, *sig;
    const char *kid;
    if (used_legacy_out) *used_legacy_out = 0;
    if (!sig_obj || sig_obj->type != JS_OBJ) { snprintf(status, cap, "MISSING_SIG"); return 0; }
    alg = js_obj_get(sig_obj, "alg");
    nid = js_obj_get(sig_obj, "node_id");
    if (!alg || alg->type != JS_STR || !nid || nid->type != JS_STR || strcmp(nid->s, node_id) != 0) {
        snprintf(status, cap, "SIG_NODE_OR_ALG_MISMATCH");
        return 0;
    }
    kidv = js_obj_get(sig_obj, "key_id");
    kid = (kidv && kidv->type == JS_STR) ? kidv->s : "";
    if (is_revoked(k, node_id, kid)) { snprintf(status, cap, "KEY_REVOKED"); return 0; }
    sig = js_obj_get(sig_obj, "sig");

    if (strcmp(alg->s, "ed25519") == 0) {
        uint8_t pub[32], sig_raw[64];
        size_t slen = 0;
        sbuf msg;
        int ok;
        if (!keyring_get_node_pubkey(k, node_id, kid, pub)) { snprintf(status, cap, "UNKNOWN_KEY_ID"); return 0; }
        if (!sig || sig->type != JS_STR || sig->slen != 128 || hex_decode(sig->s, sig_raw, 64, &slen) != 0 || slen != 64) {
            snprintf(status, cap, "BAD_SIGNATURE");
            return 0;
        }
        sbuf_init(&msg);
        sbuf_puts(&msg, "chroma-frame-v0.3.1|");
        sbuf_puts(&msg, node_id); sbuf_putc(&msg, '|');
        sbuf_puts(&msg, kid); sbuf_putc(&msg, '|');
        sbuf_puts(&msg, content_sha256);
        ok = ed25519_verify_raw(pub, (const uint8_t *)msg.data, msg.len, sig_raw);
        sbuf_free(&msg);
        if (!ok) { snprintf(status, cap, "BAD_SIGNATURE"); return 0; }
        snprintf(status, cap, "OK");
        return 1;
    }
    if (strcmp(alg->s, "hmac-sha256") == 0) {
        if (!allow_legacy_hmac) { snprintf(status, cap, "LEGACY_HMAC_FORBIDDEN"); return 0; }
        if (!k->keys) { snprintf(status, cap, "UNKNOWN_KEY_ID"); return 0; }
        if (keyring_verify(k, node_id, content_sha256, sig_obj, status, cap)) {
            if (used_legacy_out) *used_legacy_out = 1;
            return 1;
        }
        return 0;
    }
    snprintf(status, cap, "SIG_NODE_OR_ALG_MISMATCH");
    return 0;
}

char *keyring_sign_endorse_ed25519(const keyring *k, const node_key *nk, const char *node_id,
                                   const char *program_id, const char *payload, size_t plen,
                                   long bpb_milli, long max_bpb_milli) {
    char b[32], mx[32], psha[65], sig_hex[129];
    uint8_t sig_raw[64];
    sbuf msg, r;
    int ok;
    char *res;
    if (!nk || !node_id || strcmp(nk->node_id, node_id) != 0) return NULL;
    if (k && is_revoked(k, node_id, nk->key_id)) return NULL;
    snprintf(b, sizeof b, "%ld", bpb_milli);
    snprintf(mx, sizeof mx, "%ld", max_bpb_milli);
    sha256_hex(payload, plen, psha);
    sbuf_init(&msg);
    sbuf_puts(&msg, "chroma-endorse-v0.3.1|");
    sbuf_puts(&msg, node_id); sbuf_putc(&msg, '|');
    sbuf_puts(&msg, nk->key_id); sbuf_putc(&msg, '|');
    sbuf_puts(&msg, program_id); sbuf_putc(&msg, '|');
    sbuf_puts(&msg, psha); sbuf_putc(&msg, '|');
    sbuf_puts(&msg, b); sbuf_putc(&msg, '|');
    sbuf_puts(&msg, mx);
    ok = ed25519_sign_raw(nk->priv, (const uint8_t *)msg.data, msg.len, sig_raw);
    sbuf_free(&msg);
    if (!ok) return NULL;
    hex_encode(sig_raw, 64, sig_hex);
    sbuf_init(&r);
    sbuf_puts(&r, "v3:"); sbuf_puts(&r, node_id); sbuf_putc(&r, ':');
    sbuf_puts(&r, nk->key_id); sbuf_putc(&r, ':');
    sbuf_puts(&r, b); sbuf_putc(&r, ':');
    sbuf_puts(&r, mx); sbuf_putc(&r, ':');
    sbuf_puts(&r, sig_hex);
    res = xstrdup(r.data);
    sbuf_free(&r);
    return res;
}

int keyring_verify_endorse_ex(const keyring *k, const char *receipt, const char *program_id,
                              const char *payload, size_t plen, int allow_legacy_hmac,
                              char *status, size_t cap) {
    char *dup, *parts[8], *p;
    int np = 0, is_v3, is_v2;
    long long bpb, mx;
    const char *node, *kid, *sig;
    if (!receipt) { snprintf(status, cap, "ENDORSE_RECEIPT_NOT_V3_ED25519"); return 0; }
    (void)allow_legacy_hmac;
    is_v3 = (strncmp(receipt, "v3:", 3) == 0);
    is_v2 = (strncmp(receipt, "v2:", 3) == 0);
    (void)is_v2;
    /* v0.3.3 (N5): v2 HMAC endorse receipts are ALWAYS refused (even with allow_legacy_hmac), parity with Python. */
    if (!is_v3) { snprintf(status, cap, "ENDORSE_RECEIPT_NOT_V3_ED25519"); return 0; }

    dup = xstrdup(receipt);
    parts[np++] = dup;
    for (p = dup; *p; p++) {
        if (*p == ':') {
            *p = 0;
            if (np < 8) parts[np++] = p + 1;
            else np++;
        }
    }
    if (np != 6) { free(dup); snprintf(status, cap, "ENDORSE_RECEIPT_MALFORMED"); return 0; }
    node = parts[1]; kid = parts[2]; sig = parts[5];
    if (!py_int_parse(parts[3], &bpb) || !py_int_parse(parts[4], &mx)) {
        free(dup); snprintf(status, cap, "ENDORSE_RECEIPT_BAD_BPB"); return 0;
    }
    if (bpb < 0 || mx <= 0 || bpb > mx) { free(dup); snprintf(status, cap, "ENDORSE_RECEIPT_BPB_OUT_OF_BOUNDS"); return 0; }
    if (is_revoked(k, node, kid)) { free(dup); snprintf(status, cap, "ENDORSE_KEY_REVOKED"); return 0; }
    {
        uint8_t pub[32], sig_raw[64];
        size_t slen = 0;
        char psha[65];
        sbuf msg;
        int ok;
        if (!keyring_get_node_pubkey(k, node, kid, pub)) { free(dup); snprintf(status, cap, "ENDORSE_UNKNOWN_KEY"); return 0; }
        if (strlen(sig) != 128 || hex_decode(sig, sig_raw, 64, &slen) != 0 || slen != 64) {
            free(dup); snprintf(status, cap, "ENDORSE_BAD_SIG"); return 0;
        }
        sha256_hex(payload, plen, psha);
        sbuf_init(&msg);
        sbuf_puts(&msg, "chroma-endorse-v0.3.1|");
        sbuf_puts(&msg, node); sbuf_putc(&msg, '|');
        sbuf_puts(&msg, kid); sbuf_putc(&msg, '|');
        sbuf_puts(&msg, program_id); sbuf_putc(&msg, '|');
        sbuf_puts(&msg, psha); sbuf_putc(&msg, '|');
        sbuf_puts(&msg, parts[3]); sbuf_putc(&msg, '|');
        sbuf_puts(&msg, parts[4]);
        ok = ed25519_verify_raw(pub, (const uint8_t *)msg.data, msg.len, sig_raw);
        sbuf_free(&msg);
        if (!ok) { free(dup); snprintf(status, cap, "ENDORSE_BAD_SIG"); return 0; }
    }
    free(dup);
    snprintf(status, cap, "OK");
    return 1;
}
