/* owner_ed25519.h — CHROMA v0.3 asymmetric Ed25519 owner approval verification (OpenSSL EVP) */
#ifndef CHROMA_OWNER_ED25519_H
#define CHROMA_OWNER_ED25519_H

#include <stddef.h>
#include <stdint.h>
#include "chroma_rt.h"

/* Verify raw 64-byte Ed25519 signature using OpenSSL EVP (RFC 8032). Returns 1 if valid, 0 otherwise. */
int ed25519_verify_raw(const uint8_t pub[32], const uint8_t *msg, size_t mlen, const uint8_t sig[64]);
/* v0.3.7: 1 if the public key encoding is non-canonical (y >= p) or y belongs to a small-order point. */
int ed25519_public_key_is_weak(const uint8_t pub[32]);
int ed25519_sign_raw(const uint8_t priv[32], const uint8_t *msg, size_t mlen, uint8_t sig_out[64]);

/* RFC 8032 Section 7.1 official test vectors (Tests 1, 2, 3 + negative). Returns 0 on OK, non-zero on failure. */
int ed25519_selftest(void);

/* Verify a chroma-owner-approval/0.3 Ed25519 token against keyring owner_public_keys.
 * Returns 1 if valid, 0 otherwise (status populated). */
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
    int64_t *expires_out);

#endif
