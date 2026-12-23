/* policy.h — CHROMA v0.3 local destination capability policy & CaMeL typed validators */
#ifndef CHROMA_POLICY_H
#define CHROMA_POLICY_H

#include <stddef.h>
#include <stdint.h>
#include "json_canon.h"

typedef struct {
    char *name;
    char **arg_validators;
    size_t n_validators;
    char ***arg_provenances;
    size_t *n_arg_provs;
    size_t n_prov_slots;
    int has_max_args;
    int max_args;
    int allow_owner_approval;
    int allow_command_launcher;
    /* v0.3.8 */
    int has_require;
    int require_owner_approval;
    char **require_beliefs;
    size_t n_require_beliefs;
    int require_content_binding;
    int has_allowed_flags;
    char **allowed_flags;
    size_t n_allowed_flags;
    char **arg_kinds;
    size_t n_arg_kinds;
} cmd_policy;

typedef struct {
    char *node_id;
    cmd_policy *cmds;
    size_t n_cmds;
    int has_max_boil;
    int64_t max_boil_steps;
    char **fs_scopes;
    size_t n_fs_scopes;
    char **hop_targets;
    size_t n_hop_targets;
    int allow_remember;
    char **trusted_program_ids;
    size_t n_trusted_program_ids;
    js_val *max_actions; /* v0.3.8: object cmd -> int, or NULL */
} node_policy;

node_policy *policy_deny_all(const char *node_id);
node_policy *policy_load(const char *path, const char *expected_node_id, char *err, size_t errcap);
void policy_free(node_policy *p);

const cmd_policy *policy_find_cmd(const node_policy *p, const char *cmd_norm);
int policy_cmd_max_args(const cmd_policy *cp);
int policy_fs_scope_allowed(const js_val *cap_fs_arr, const node_policy *p);
int policy_hop_allowed(const node_policy *p, const char *target_node);
int policy_is_launcher_cmd(const char *cmd_norm);
int policy_prov_allowed(const cmd_policy *cp, size_t arg_idx, const char *prov);
int policy_program_trusted(const node_policy *p, const char *program_id);

/* Deterministic typed argument validator (identical to Python policy.validate_typed_arg).
 * Returns 1 if valid, 0 if rejected (reason populated). */
int validate_typed_arg(const char *vname, const char *val, size_t vlen, char *reason, size_t cap);

#endif
