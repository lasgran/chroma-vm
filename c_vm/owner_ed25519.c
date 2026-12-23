/* owner_ed25519.c — CHROMA v0.3 asymmetric Ed25519 owner approval verification (OpenSSL EVP) */
#include "owner_ed25519.h"
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define OWNER_SCHEMA "chroma-owner-approval/0.3"
#define OWNER_SCHEMA_V4 "chroma-owner-approval/0.4"
#define OWNER_DOMAIN_V4 "chroma-owner-approval-v0.4|"
#define OWNER_DOMAIN "chroma-owner-approval-v0.3|"

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int hex_to_bytes_exact(const char *hex, uint8_t *out, size_t expected_bytes) {
    size_t i;
    if (!hex || strlen(hex) != expected_bytes * 2) return 0;
    for (i = 0; i < expected_bytes; i++) {
        int hi = hex_val(hex[2 * i]);
        int lo = hex_val(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return 0;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 1;
}

/* v0.3.7: weak Ed25519 public keys (SPEC-CHROMA-v0.3.7). Weak = the low 255 bits y are >= p = 2^255-19
 * (non-canonical encoding), or y is the y of one of the 8 small-order points, either sign bit.
 * Small-order y values (little-endian), derived with curve arithmetic; see RELATORIO-v0.3.7.md. */
static const uint8_t SMALL_ORDER_Y[5][32] = {
    {0},                                                                                   /* y = 0, order 4 */
    {1},                                                                                   /* y = 1, identity */
    {0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
     0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f}, /* y = p-1, order 2 */
    {0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0,
     0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05}, /* order 8, y = 05fc536d...95e826 */
    {0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
     0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a}  /* order 8, y = 7a03ac92...6a17c7 */
};

int ed25519_public_key_is_weak(const uint8_t pub[32]) {
    uint8_t y[32];
    int i, ge_p = 1;
    memcpy(y, pub, 32);
    y[31] &= 0x7f;
    /* y >= p: p = ed ff .. ff 7f (little-endian) */
    if (y[31] != 0x7f) ge_p = 0;
    for (i = 1; ge_p && i < 31; i++) if (y[i] != 0xff) ge_p = 0;
    if (ge_p && y[0] >= 0xed) return 1;
    for (i = 0; i < 5; i++) if (memcmp(y, SMALL_ORDER_Y[i], 32) == 0) return 1;
    return 0;
}

int ed25519_verify_raw(const uint8_t pub[32], const uint8_t *msg, size_t mlen, const uint8_t sig[64]) {
    EVP_PKEY *pkey;
    if (ed25519_public_key_is_weak(pub)) return 0; /* v0.3.7 defence in depth */
    pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, pub, 32);
    EVP_MD_CTX *ctx;
    int ok = 0;
    if (!pkey) return 0;
    ctx = EVP_MD_CTX_new();
    if (ctx) {
        if (EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, pkey) == 1 &&
            EVP_DigestVerify(ctx, sig, 64, msg, mlen) == 1) {
            ok = 1;
        }
        EVP_MD_CTX_free(ctx);
    }
    EVP_PKEY_free(pkey);
    return ok;
}

int ed25519_sign_raw(const uint8_t priv[32], const uint8_t *msg, size_t mlen, uint8_t sig_out[64]) {
    EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, priv, 32);
    EVP_MD_CTX *ctx;
    size_t slen = 64;
    int ok = 0;
    if (!pkey) return 0;
    ctx = EVP_MD_CTX_new();
    if (ctx) {
        if (EVP_DigestSignInit(ctx, NULL, NULL, NULL, pkey) == 1 &&
            EVP_DigestSign(ctx, sig_out, &slen, msg, mlen) == 1 && slen == 64) {
            ok = 1;
        }
        EVP_MD_CTX_free(ctx);
    }
    EVP_PKEY_free(pkey);
    return ok;
}

int ed25519_selftest(void) {
    /* RFC 8032 Section 7.1 official test vectors (Tests 1, 2, 3) */
    static const struct {
        const char *priv_hex;
        const char *pub_hex;
        const char *msg_hex;
        size_t mlen;
        const char *sig_hex;
    } vecs[3] = {
        {
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "", 0,
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        },
        {
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72", 1,
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        },
        {
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82", 2,
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
            "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
        }
    };
    int i;
    for (i = 0; i < 3; i++) {
        uint8_t priv[32], pub[32], msg[4], sig[64], got_sig[64], bad_sig[64];
        if (!hex_to_bytes_exact(vecs[i].priv_hex, priv, 32)) return 1;
        if (!hex_to_bytes_exact(vecs[i].pub_hex, pub, 32)) return 1;
        if (vecs[i].mlen > 0 && !hex_to_bytes_exact(vecs[i].msg_hex, msg, vecs[i].mlen)) return 1;
        if (!hex_to_bytes_exact(vecs[i].sig_hex, sig, 64)) return 1;
        if (!ed25519_sign_raw(priv, msg, vecs[i].mlen, got_sig)) return 4;
        if (memcmp(got_sig, sig, 64) != 0) return 5;
        if (!ed25519_verify_raw(pub, msg, vecs[i].mlen, sig)) return 2;
        memcpy(bad_sig, sig, 64);
        bad_sig[0] ^= 0x01;
        if (ed25519_verify_raw(pub, msg, vecs[i].mlen, bad_sig)) return 3;
    }
    return 0;
}

static int argv_equal(const js_val *a, const js_val *b) {
    size_t i;
    if (!a || !b || a->type != JS_ARR || b->type != JS_ARR) return 0;
    if (a->n != b->n) return 0;
    for (i = 0; i < a->n; i++) {
        if (a->items[i]->type != JS_STR || b->items[i]->type != JS_STR) return 0;
        if (a->items[i]->slen != b->items[i]->slen) return 0;
        if (memcmp(a->items[i]->s, b->items[i]->s, a->items[i]->slen) != 0) return 0;
    }
    return 1;
}

static int targets_ok(const js_val *t, size_t argc) {
    size_t i, j, k;
    if (!t || t->type != JS_ARR || t->n == 0) return 0;
    for (i = 0; i < t->n; i++) {
        const js_val *e = t->items[i], *ix, *h;
        if (e->type != JS_OBJ || e->m != 2) return 0;
        ix = js_obj_get(e, "arg_index");
        h = js_obj_get(e, "sha256");
        if (!ix || !h || ix->type != JS_INT || ix->i < 1 || (uint64_t)ix->i >= argc) return 0;
        if (h->type != JS_STR || h->slen != 64) return 0;
        for (k = 0; k < 64; k++) if (!((h->s[k] >= '0' && h->s[k] <= '9') || (h->s[k] >= 'a' && h->s[k] <= 'f'))) return 0;
        for (j = 0; j < i; j++) if (js_obj_get(t->items[j], "arg_index")->i == ix->i) return 0;
    }
    return 1;
}

int verify_owner_approval_json(
    const js_val *token,
    const keyring *kr,
    const char *expected_kind,
    const char *expected_program_id,
    const char *expected_bytecode_sha256,
    const char *expected_target_node,
    const char *expected_action,
    const js_val *expected_argv,
    int64_t now_ms,
    int64_t max_future_ms,
    const char *expected_frame_id,
    const char *expected_content_sha256,
    char *status, size_t status_cap,
    char *nonce_out, size_t nonce_cap,
    int64_t *expires_out) {
    static const char *fields[] = {
        "schema", "kind", "frame_id", "content_sha256", "program_id", "bytecode_sha256",
        "target_node", "action", "argv", "nonce", "issued_at_ms", "expires_at_ms", "key_id", "alg", NULL
    };
    const js_val *sch, *alg, *kind, *nonce, *issued, *expires, *pid, *bsha, *tnode, *act, *argv, *fid, *csha, *kid, *sig;
    uint8_t pub[32], sig_raw[64];
    js_val *body;
    char *canon;
    sbuf msg;
    int i, ok, v4;

    if (!token || token->type != JS_OBJ) {
        snprintf(status, status_cap, "OWNER_APPROVAL_NOT_OBJECT");
        return 0;
    }
    for (i = 0; fields[i]; i++) {
        if (!js_obj_get(token, fields[i])) {
            snprintf(status, status_cap, "OWNER_APPROVAL_MISSING_FIELD:%s", fields[i]);
            return 0;
        }
    }
    sig = js_obj_get(token, "sig");
    if (!sig) { snprintf(status, status_cap, "OWNER_APPROVAL_MISSING_FIELD:sig"); return 0; }

    sch = js_obj_get(token, "schema");
    /* v0.3.8: 0.4 (content-bound) is accepted for exec approvals only. */
    v4 = sch->type == JS_STR && strcmp(sch->s, OWNER_SCHEMA_V4) == 0 && strcmp(expected_kind, "exec_approval") == 0;
    if (sch->type != JS_STR || (strcmp(sch->s, OWNER_SCHEMA) != 0 && !v4)) {
        snprintf(status, status_cap, "OWNER_APPROVAL_BAD_SCHEMA"); return 0;
    }
    if (v4 && !js_obj_get(token, "targets")) {
        snprintf(status, status_cap, "OWNER_APPROVAL_MISSING_FIELD:targets"); return 0;
    }
    alg = js_obj_get(token, "alg");
    if (alg->type != JS_STR || strcmp(alg->s, "ed25519") != 0) {
        snprintf(status, status_cap, "OWNER_ALG_MUST_BE_ED25519"); return 0;
    }
    kind = js_obj_get(token, "kind");
    if (kind->type != JS_STR || strcmp(kind->s, expected_kind) != 0) {
        snprintf(status, status_cap, "OWNER_APPROVAL_KIND_MISMATCH"); return 0;
    }
    nonce = js_obj_get(token, "nonce");
    if (nonce->type != JS_STR || nonce->slen < 1 || nonce->slen > 128) {
        snprintf(status, status_cap, "OWNER_APPROVAL_BAD_NONCE"); return 0;
    }
    issued = js_obj_get(token, "issued_at_ms");
    expires = js_obj_get(token, "expires_at_ms");
    if (issued->type != JS_INT || expires->type != JS_INT || issued->i < 0 || expires->i < issued->i) {
        snprintf(status, status_cap, "OWNER_APPROVAL_BAD_TIMESTAMPS"); return 0;
    }
    if (now_ms > expires->i) {
        snprintf(status, status_cap, "OWNER_APPROVAL_EXPIRED"); return 0;
    }
    if (issued->i > now_ms && (uint64_t)issued->i - (uint64_t)now_ms > (uint64_t)max_future_ms) {
        snprintf(status, status_cap, "OWNER_APPROVAL_FUTURE"); return 0;
    }

    pid = js_obj_get(token, "program_id");
    if (pid->type != JS_STR || strcmp(pid->s, expected_program_id) != 0) {
        snprintf(status, status_cap, "OWNER_APPROVAL_PROGRAM_MISMATCH"); return 0;
    }
    bsha = js_obj_get(token, "bytecode_sha256");
    if (bsha->type != JS_STR || strcmp(bsha->s, expected_bytecode_sha256) != 0) {
        snprintf(status, status_cap, "OWNER_APPROVAL_BYTECODE_MISMATCH"); return 0;
    }
    tnode = js_obj_get(token, "target_node");
    if (tnode->type != JS_STR || strcmp(tnode->s, expected_target_node) != 0) {
        snprintf(status, status_cap, "OWNER_APPROVAL_TARGET_MISMATCH"); return 0;
    }
    act = js_obj_get(token, "action");
    if (act->type != JS_STR || strcmp(act->s, expected_action) != 0) {
        snprintf(status, status_cap, "OWNER_APPROVAL_ACTION_MISMATCH"); return 0;
    }
    argv = js_obj_get(token, "argv");
    if (!argv_equal(argv, expected_argv)) {
        snprintf(status, status_cap, "OWNER_APPROVAL_ARGV_MISMATCH"); return 0;
    }
    if (v4 && !targets_ok(js_obj_get(token, "targets"), expected_argv->n)) {
        snprintf(status, status_cap, "OWNER_APPROVAL_BAD_TARGETS"); return 0;
    }
    fid = js_obj_get(token, "frame_id");
    if (expected_frame_id && (fid->type != JS_STR || strcmp(fid->s, expected_frame_id) != 0)) {
        snprintf(status, status_cap, "OWNER_APPROVAL_FRAME_MISMATCH"); return 0;
    }
    csha = js_obj_get(token, "content_sha256");
    if (expected_content_sha256 && (csha->type != JS_STR || strcmp(csha->s, expected_content_sha256) != 0)) {
        snprintf(status, status_cap, "OWNER_APPROVAL_CONTENT_MISMATCH"); return 0;
    }

    kid = js_obj_get(token, "key_id");
    if (kid->type != JS_STR || !kid->s[0]) {
        snprintf(status, status_cap, "OWNER_APPROVAL_UNKNOWN_KEY"); return 0;
    }
    if (keyring_is_owner_revoked(kr, kid->s)) {
        snprintf(status, status_cap, "OWNER_KEY_REVOKED"); return 0;
    }
    if (!keyring_get_owner_pubkey(kr, kid->s, pub)) {
        snprintf(status, status_cap, "OWNER_APPROVAL_UNKNOWN_KEY"); return 0;
    }
    if (sig->type != JS_STR || !hex_to_bytes_exact(sig->s, sig_raw, 64)) {
        snprintf(status, status_cap, "OWNER_APPROVAL_BAD_SIG"); return 0;
    }

    body = js_new(JS_OBJ);
    for (i = 0; fields[i]; i++) {
        js_obj_set(body, fields[i], js_clone(js_obj_get(token, fields[i])));
    }
    if (v4) js_obj_set(body, "targets", js_clone(js_obj_get(token, "targets")));
    canon = js_canon_str(body);
    js_free(body);

    sbuf_init(&msg);
    sbuf_puts(&msg, v4 ? OWNER_DOMAIN_V4 : OWNER_DOMAIN);
    sbuf_puts(&msg, canon);
    free(canon);

    ok = ed25519_verify_raw(pub, (const uint8_t *)msg.data, msg.len, sig_raw);
    sbuf_free(&msg);
    if (!ok) {
        snprintf(status, status_cap, "OWNER_APPROVAL_BAD_SIG");
        return 0;
    }
    snprintf(status, status_cap, "OK");
    if (nonce_out && nonce_cap > 0) snprintf(nonce_out, nonce_cap, "%s", nonce->s);
    if (expires_out) *expires_out = expires->i;
    return 1;
}
