/* chroma_rt.h — runtime values, keyring, freeze frames, VM config/result (CHROMA v0.3 C99 twin) */
#ifndef CHROMA_RT_H
#define CHROMA_RT_H

#include <stdint.h>
#include "chrm.h"
#include "policy.h"

typedef struct {
    int color;
    char kind[16];
    char *str;       /* kind str */
    size_t slen;
    int64_t i;       /* kind int / truth3 */
    int64_t f_bps, c_bps; /* kind nars */
    js_val *obj;     /* kind cap (or generic payload) */
    int endorsed;
    char *receipt;
    char provenance[24]; /* v0.3: "const_data" | "exec_output" | "untrusted" | "" */
} cval;

cval *cval_new(int color, const char *kind);
cval *cval_clone(const cval *v);
void cval_free(cval *v);
js_val *cval_to_wire(const cval *v);
/* returns NULL on error (message in err); strict JSON types (F7/F9/2a) */
cval *cval_from_wire_ex(const js_val *d, int require_provenance, char *err, size_t errcap);
cval *cval_from_wire(const js_val *d, char *err, size_t errcap);
/* Python str(payload) */
char *cval_payload_str(const cval *v);

/* ---- keyring ---- */
typedef struct keyring keyring;
keyring *keyring_load(const char *path, char *err, size_t errcap);
void keyring_free(keyring *k);
/* returns malloc'd sig hex or NULL */
char *keyring_sign(const keyring *k, const char *node_id, const char *content_sha256, char *kid_out, size_t kid_cap);
/* endorse hygiene receipts: "v2:<node>:<kid>:<bpb>:<max>:<hmac>" */
char *keyring_sign_endorse(const keyring *k, const char *node_id, const char *program_id, const char *payload, size_t plen,
                           long bpb_milli, long max_bpb_milli);
/* returns 1 if ok; status gets Python-identical reason */
int keyring_verify_endorse(const keyring *k, const char *receipt, const char *program_id, const char *payload, size_t plen,
                          char *status, size_t cap);
int keyring_verify(const keyring *k, const char *node_id, const char *content_sha256, const js_val *sig_obj,
                   char *status, size_t status_cap);
/* v0.3: Ed25519 owner public keys only (never private keys) */
int keyring_get_owner_pubkey(const keyring *k, const char *kid, uint8_t out32[32]);
int keyring_is_owner_revoked(const keyring *k, const char *kid);

/* v0.3.1: Per-node Ed25519 private key (outside shared keyring) & Ed25519 frame/endorse signing */
typedef struct {
    char *node_id;
    char *key_id;
    uint8_t priv[32];
} node_key;

node_key *node_key_load(const char *path, const char *expected_node_id, char *err, size_t errcap);
void node_key_free(node_key *nk);
int keyring_local_node_revoked(const keyring *k, const node_key *nk, const char *node_id);
int keyring_sign_frame_ed25519(const keyring *k, const node_key *nk, const char *node_id,
                               const char *content_sha256, const char **kid_out, char sig_out[129]); /* *kid_out points into nk */
int keyring_verify_ex(const keyring *k, const char *node_id, const char *content_sha256,
                      const js_val *sig_obj, int allow_legacy_hmac, int *used_legacy_out,
                      char *status, size_t cap);
char *keyring_sign_endorse_ed25519(const keyring *k, const node_key *nk, const char *node_id,
                                   const char *program_id, const char *payload, size_t plen,
                                   long bpb_milli, long max_bpb_milli);
int keyring_verify_endorse_ex(const keyring *k, const char *receipt, const char *program_id,
                              const char *payload, size_t plen, int allow_legacy_hmac,
                              char *status, size_t cap);

/* ---- freeze frame (kept as JSON object; canonical hashing over body) ---- */
char *frame_content_sha256(const js_val *frame); /* malloc'd hex */

/* ---- VM ---- */
typedef enum { ORACLE_DEFAULT = 0, ORACLE_PPMC = 1 } oracle_kind;

typedef struct {
    const char *node_id;
    keyring *kr;
    node_key *nk;
    int allow_legacy_hmac;
    int64_t default_boil;
    js_val *beliefs;     /* object or NULL */
    oracle_kind oracle;
    int hardened;
    int allow_legacy_v02;/* opt-in accept chroma-freeze-frame/0.2 */
    int allow_legacy_v01;/* opt-in accept chroma-freeze-frame/0.1 (still requires HMAC v2 receipt, F4) */
    const char *replay_store_path; /* v0.3: durable atomic replay store, ON BY DEFAULT */
    node_policy *policy; /* v0.3: destination local policy, DENY BY DEFAULT */
    js_val *exec_approvals; /* v0.3: JS_ARR of Ed25519 owner exec_approval tokens (or NULL) */
    int64_t max_frame_future_ms;
    int64_t max_frame_age_ms;
    js_val *exec_log;    /* arrays filled during run */
    js_val *memory_log;
} vm_t;

typedef struct {
    char status[24];
    int64_t pc;
    int64_t steps;
    int64_t boil_remaining;
    cval *ret;
    js_val *frame;       /* freeze frame dict or NULL */
    char error_code[64];
    char error_detail[512];
    char s5_reason[256];
    int restart_phase;
    char state_sha256[65];
    int raised;          /* Python would raise (decode error / ChromaRuntimeError) */
    char raised_msg[512];
} vm_result;

void vm_result_free(vm_result *r);
void vm_run(vm_t *vm, const uint8_t *raw, size_t len, int have_boil, int64_t boil_steps, int64_t now_ms, vm_result *out);
void vm_thaw(vm_t *vm, const js_val *frame, const js_val *s5_token, int64_t now_ms, vm_result *out);
js_val *vm_result_to_json(const vm_t *vm, const vm_result *r);

int64_t now_ms_real(void);

#endif
