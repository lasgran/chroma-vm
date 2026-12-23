/* sha256.h — SHA-256 + HMAC-SHA256 + hex, pure C99 (CHROMA v0.1 C99 twin VM) */
#ifndef CHROMA_SHA256_H
#define CHROMA_SHA256_H

#include <stddef.h>
#include <stdint.h>

#define SHA256_DIGEST_LEN 32
#define SHA256_HEX_LEN 64

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t buf[64];
    size_t buflen;
} sha256_ctx;

void sha256_init(sha256_ctx *c);
void sha256_update(sha256_ctx *c, const void *data, size_t len);
void sha256_final(sha256_ctx *c, uint8_t out[SHA256_DIGEST_LEN]);
void sha256(const void *data, size_t len, uint8_t out[SHA256_DIGEST_LEN]);

void hmac_sha256(const uint8_t *key, size_t keylen, const void *msg, size_t msglen,
                 uint8_t out[SHA256_DIGEST_LEN]);

/* writes 2*len chars + NUL */
void hex_encode(const uint8_t *in, size_t len, char *out);
/* returns 0 on success, -1 on bad hex / odd length */
int hex_decode(const char *hex, uint8_t *out, size_t out_cap, size_t *out_len);

void sha256_hex(const void *data, size_t len, char out[SHA256_HEX_LEN + 1]);
void hmac_sha256_hex(const uint8_t *key, size_t keylen, const void *msg, size_t msglen,
                     char out[SHA256_HEX_LEN + 1]);

/* constant-time comparison of two NUL-terminated strings */
int ct_str_equal(const char *a, const char *b);

/* returns 0 if all known-answer tests pass */
int sha256_selftest(void);

#endif
