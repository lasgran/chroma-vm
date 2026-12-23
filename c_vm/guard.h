/* guard.h - CHROMA v0.3.8 EXEC guard (twin of chroma_lang/guard.py) */
#ifndef CHROMA_GUARD_H
#define CHROMA_GUARD_H

#include <stddef.h>
#include "json_canon.h"
#include "policy.h"

#define GUARD_MAX_PATHS 256

typedef struct {
    int idx;          /* index into the concrete argv */
    size_t prefix;    /* bytes of "--opt=" before the path */
} guard_path;

int guard_bare_name(const char *s);
int guard_is_delete(const char *cmd);
int guard_is_refused_destructive(const char *cmd);
/* 0 = ok, -1 = denied (code/det filled) */
int guard_classify(const char *cmd, const js_val *argv, const cmd_policy *cp,
                   guard_path *paths, size_t *n_paths, int *recursive,
                   const char **code, char *det, size_t detcap);
int guard_needs_path(const char *cmd, int recursive, size_t n_paths);
/* must_bind: 2 = delete, 1 = existing files, 0 = only what is signed. NULL when ok. */
const char *guard_check_targets(const js_val *token, const js_val *argv, const guard_path *paths, size_t n_paths, int must_bind);
int guard_sha256_file(const char *path, char out[65]);
int guard_belief_is_true(const js_val *b);

#endif
