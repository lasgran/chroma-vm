/* uni_norm.h - UTF-8 helpers, Unicode category checks and NFKC (twin of Python unicodedata 15.1) */
#ifndef UNI_NORM_H
#define UNI_NORM_H
#include <stddef.h>
#include <stdint.h>

uint32_t u8_next(const uint8_t *s, size_t n, size_t *i);
int u8_encode(uint32_t cp, char *out); /* returns bytes written */
int uni_is_cf(uint32_t cp);
int uni_is_cc(uint32_t cp);
int uni_is_space(uint32_t cp); /* Python str.isspace */

/* category scan: returns 1 and fills msg if Cf or Cc (except \t \n \r) present */
int uni_forbidden_controls(const char *s, size_t n, char *msg, size_t cap);
int uni_has_cf(const char *s, size_t n);

/* NFKC normalize UTF-8 string; returns malloc'd NUL-terminated string and length */
char *uni_nfkc(const char *s, size_t n, size_t *outlen);
/* strip Cf chars then NFKC, like isa.strip_invisible_and_nfkc (Cf removed BEFORE NFKC) */
char *uni_strip_cf_nfkc(const char *s, size_t n, size_t *outlen);
#endif
