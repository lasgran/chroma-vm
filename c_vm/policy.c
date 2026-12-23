/* policy.c — CHROMA v0.3 local destination capability policy & CaMeL typed validators */
#include "policy.h"
#include "guard.h"
#include "chrm.h"
#ifdef _WIN32
#include "chroma_win.h"
#endif
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define POLICY_SCHEMA "chroma-node-policy/0.3"

static int is_trusted_program_hash_entry(const char *x);
static char *p_strdup(const char *s) {
    size_t n = strlen(s);
    char *r = (char *)malloc(n + 1);
    if (!r) { fprintf(stderr, "out of memory\n"); exit(2); } /* memoria: fail closed like F03 */
    memcpy(r, s, n + 1);
    return r;
}

static int is_ascii_ident_char(unsigned char c) {
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
           c == '.' || c == '_' || c == ':' || c == '-';
}

static int is_ascii_simple_ident(const char *s, size_t n) {
    size_t i;
    if (n == 0 || n > 64) return 0;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              c == '.' || c == '_' || c == '-')) return 0;
        if (i + 1 < n && s[i] == '.' && s[i + 1] == '.') return 0;
    }
    return 1;
}

static int has_dotdot(const char *s, size_t n) {
    size_t i;
    for (i = 0; i + 1 < n; i++) {
        if (s[i] == '.' && s[i + 1] == '.') return 1;
    }
    return 0;
}

static int is_hex_ch(unsigned char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

int validate_typed_arg(const char *vname, const char *val, size_t vlen, char *reason, size_t cap) {
    size_t i;
    if (!vname || !vname[0]) { snprintf(reason, cap, "MISSING_VALIDATOR"); return 0; }
    if (!val) { snprintf(reason, cap, "NON_STRING_ARG"); return 0; }

    if (strcmp(vname, "owner_only") == 0) {
        snprintf(reason, cap, "VALIDATOR_OWNER_ONLY");
        return 0;
    }
    if (strcmp(vname, "identifier") == 0 || strcmp(vname, "sync_token") == 0) {
        const char *up = (vname[0] == 'i') ? "IDENTIFIER" : "SYNC_TOKEN";
        if (vlen < 1 || vlen > 64) { snprintf(reason, cap, "VALIDATOR_%s_LEN", up); return 0; }
        if (has_dotdot(val, vlen)) { snprintf(reason, cap, "VALIDATOR_%s_DOTDOT", up); return 0; }
        for (i = 0; i < vlen; i++) {
            if (!is_ascii_ident_char((unsigned char)val[i])) {
                snprintf(reason, cap, "VALIDATOR_%s_CHAR", up);
                return 0;
            }
        }
        snprintf(reason, cap, "OK");
        return 1;
    }
    if (strcmp(vname, "exec_result_chain") == 0) {
        const char *lp, *colon;
        size_t head_len, node_len, cmd_len, inner_len;
        const char *inner;
        if (vlen < 6 || vlen > 256 || strncmp(val, "ok:", 3) != 0 || val[vlen - 1] != ')') {
            snprintf(reason, cap, "VALIDATOR_EXEC_RESULT_CHAIN_FORMAT");
            return 0;
        }
        if (has_dotdot(val, vlen)) {
            snprintf(reason, cap, "VALIDATOR_EXEC_RESULT_CHAIN_DOTDOT");
            return 0;
        }
        lp = (const char *)memchr(val, '(', vlen);
        if (!lp || lp <= val + 3) {
            snprintf(reason, cap, "VALIDATOR_EXEC_RESULT_CHAIN_FORMAT");
            return 0;
        }
        head_len = (size_t)(lp - (val + 3));
        colon = (const char *)memchr(val + 3, ':', head_len);
        if (!colon || colon == val + 3 || colon >= lp - 1) {
            snprintf(reason, cap, "VALIDATOR_EXEC_RESULT_CHAIN_HEAD");
            return 0;
        }
        node_len = (size_t)(colon - (val + 3));
        cmd_len = (size_t)(lp - (colon + 1));
        if (!is_ascii_simple_ident(val + 3, node_len) || !is_ascii_simple_ident(colon + 1, cmd_len)) {
            snprintf(reason, cap, "VALIDATOR_EXEC_RESULT_CHAIN_IDENT");
            return 0;
        }
        inner = lp + 1;
        inner_len = (size_t)((val + vlen - 1) - inner);
        for (i = 0; i < inner_len; i++) {
            unsigned char c = (unsigned char)inner[i];
            if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                  c == '.' || c == '_' || c == ':' || c == ',' || c == '-')) {
                snprintf(reason, cap, "VALIDATOR_EXEC_RESULT_CHAIN_INNER_CHAR");
                return 0;
            }
        }
        snprintf(reason, cap, "OK");
        return 1;
    }
    if (strcmp(vname, "uint") == 0) {
        if (vlen < 1 || vlen > 19) { snprintf(reason, cap, "VALIDATOR_UINT_LEN"); return 0; }
        if (vlen == 1 && val[0] == '0') { snprintf(reason, cap, "OK"); return 1; }
        if (val[0] < '1' || val[0] > '9') { snprintf(reason, cap, "VALIDATOR_UINT_FORMAT"); return 0; }
        for (i = 0; i < vlen; i++) {
            if (val[i] < '0' || val[i] > '9') { snprintf(reason, cap, "VALIDATOR_UINT_FORMAT"); return 0; }
        }
        snprintf(reason, cap, "OK");
        return 1;
    }
    if (strcmp(vname, "hex") == 0) {
        if (vlen < 1 || vlen > 128) { snprintf(reason, cap, "VALIDATOR_HEX_LEN"); return 0; }
        for (i = 0; i < vlen; i++) {
            if (!is_hex_ch((unsigned char)val[i])) { snprintf(reason, cap, "VALIDATOR_HEX_CHAR"); return 0; }
        }
        snprintf(reason, cap, "OK");
        return 1;
    }
    if (strcmp(vname, "safe_relpath") == 0) {
        size_t seg_start = 0;
        if (vlen < 1 || vlen > 128) { snprintf(reason, cap, "VALIDATOR_SAFE_RELPATH_LEN"); return 0; }
        if (val[0] == '/' || memchr(val, '\\', vlen) || memchr(val, ':', vlen)) {
            snprintf(reason, cap, "VALIDATOR_SAFE_RELPATH_PREFIX");
            return 0;
        }
        for (i = 0; i <= vlen; i++) {
            if (i == vlen || val[i] == '/') {
                size_t slen = i - seg_start;
                size_t k;
                if (slen == 0 || (slen == 1 && val[seg_start] == '.') ||
                    (slen == 2 && val[seg_start] == '.' && val[seg_start + 1] == '.')) {
                    snprintf(reason, cap, "VALIDATOR_SAFE_RELPATH_SEG");
                    return 0;
                }
                for (k = seg_start; k < i; k++) {
                    unsigned char c = (unsigned char)val[k];
                    if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                          c == '.' || c == '_' || c == '-')) {
                        snprintf(reason, cap, "VALIDATOR_SAFE_RELPATH_CHAR");
                        return 0;
                    }
                }
                seg_start = i + 1;
            }
        }
        snprintf(reason, cap, "OK");
        return 1;
    }
    if (strcmp(vname, "ipv4") == 0) {
        int octets = 0;
        size_t start = 0;
        for (i = 0; i <= vlen; i++) {
            if (i == vlen || val[i] == '.') {
                size_t olen = i - start;
                int v = 0;
                size_t k;
                octets++;
                if (olen < 1 || olen > 3) { snprintf(reason, cap, "VALIDATOR_IPV4_OCTET"); return 0; }
                if (olen > 1 && val[start] == '0') { snprintf(reason, cap, "VALIDATOR_IPV4_LEADING_ZERO"); return 0; }
                for (k = start; k < i; k++) {
                    if (val[k] < '0' || val[k] > '9') { snprintf(reason, cap, "VALIDATOR_IPV4_CHAR"); return 0; }
                    v = v * 10 + (val[k] - '0');
                }
                if (v > 255) { snprintf(reason, cap, "VALIDATOR_IPV4_RANGE"); return 0; }
                start = i + 1;
            }
        }
        if (octets != 4) { snprintf(reason, cap, "VALIDATOR_IPV4_FORMAT"); return 0; }
        snprintf(reason, cap, "OK");
        return 1;
    }
    if (strcmp(vname, "uuid") == 0) {
        if (vlen != 36) { snprintf(reason, cap, "VALIDATOR_UUID_LEN"); return 0; }
        for (i = 0; i < 36; i++) {
            if (i == 8 || i == 13 || i == 18 || i == 23) {
                if (val[i] != '-') { snprintf(reason, cap, "VALIDATOR_UUID_DASH"); return 0; }
            } else if (!is_hex_ch((unsigned char)val[i])) {
                snprintf(reason, cap, "VALIDATOR_UUID_HEX");
                return 0;
            }
        }
        snprintf(reason, cap, "OK");
        return 1;
    }
    if (strncmp(vname, "enum:", 5) == 0) {
        const char *p = vname + 5;
        int any = 0;
        while (*p) {
            const char *bar = strchr(p, '|');
            size_t olen = bar ? (size_t)(bar - p) : strlen(p);
            if (olen > 0) {
                any = 1;
                if (olen == vlen && memcmp(p, val, vlen) == 0) {
                    snprintf(reason, cap, "OK");
                    return 1;
                }
            }
            if (!bar) break;
            p = bar + 1;
        }
        snprintf(reason, cap, "%s", any ? "VALIDATOR_ENUM_MISMATCH" : "VALIDATOR_ENUM_EMPTY");
        return 0;
    }
    snprintf(reason, cap, "UNKNOWN_VALIDATOR:%s", vname);
    return 0;
}

static int key_in(const char *key, const char *const *list) {
    size_t i;
    for (i = 0; list[i]; i++) if (strcmp(key, list[i]) == 0) return 1;
    return 0;
}

/* v0.3.8: unknown keys are refused; the new security keys exist only under schema 0.3.8. Returns the first bad key. */
static const char *unknown_key(const js_val *obj, const char *const *base, const char *const *extra) {
    size_t i;
    for (i = 0; i < obj->m; i++) {
        const char *k = obj->members[i].key;
        if (!key_in(k, base) && !(extra && key_in(k, extra))) return k;
    }
    return NULL;
}

/* array of non-empty strings -> list; 0 ok */
static int str_list(const js_val *a, char ***out, size_t *n) {
    size_t i;
    if (!a || a->type != JS_ARR) return -1;
    for (i = 0; i < a->n; i++) if (a->items[i]->type != JS_STR || !a->items[i]->s[0] || strlen(a->items[i]->s) != a->items[i]->slen) return -1;
    if (a->n == 0) return 0;
    *out = (char **)calloc(a->n, sizeof(char *));
    if (!*out) { fprintf(stderr, "out of memory\n"); exit(2); }
    for (i = 0; i < a->n; i++) (*out)[i] = p_strdup(a->items[i]->s);
    *n = a->n;
    return 0;
}

static void free_list(char **l, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) free(l[i]);
    free(l);
}

node_policy *policy_deny_all(const char *node_id) {
    node_policy *p = (node_policy *)calloc(1, sizeof *p);
    if (!p) { fprintf(stderr, "out of memory\n"); exit(2); }
    p->node_id = p_strdup(node_id ? node_id : "");
    p->allow_remember = 1;
    return p;
}

void policy_free(node_policy *p) {
    size_t i, j;
    if (!p) return;
    free(p->node_id);
    for (i = 0; i < p->n_cmds; i++) {
        free(p->cmds[i].name);
        for (j = 0; j < p->cmds[i].n_validators; j++) free(p->cmds[i].arg_validators[j]);
        free(p->cmds[i].arg_validators);
        for (j = 0; j < p->cmds[i].n_prov_slots; j++) {
            size_t q;
            for (q = 0; q < p->cmds[i].n_arg_provs[j]; q++) free(p->cmds[i].arg_provenances[j][q]);
            free(p->cmds[i].arg_provenances[j]);
        }
        free(p->cmds[i].arg_provenances);
        free(p->cmds[i].n_arg_provs);
        free_list(p->cmds[i].require_beliefs, p->cmds[i].n_require_beliefs);
        free_list(p->cmds[i].allowed_flags, p->cmds[i].n_allowed_flags);
        free_list(p->cmds[i].arg_kinds, p->cmds[i].n_arg_kinds);
    }
    js_free(p->max_actions);
    free(p->cmds);
    for (i = 0; i < p->n_fs_scopes; i++) free(p->fs_scopes[i]);
    free(p->fs_scopes);
    for (i = 0; i < p->n_hop_targets; i++) free(p->hop_targets[i]);
    free(p->hop_targets);
    for (i = 0; i < p->n_trusted_program_ids; i++) free(p->trusted_program_ids[i]);
    free(p->trusted_program_ids);
    free(p);
}

node_policy *policy_load(const char *path, const char *expected_node_id, char *err, size_t errcap) {
    size_t len = 0, i, j;
    uint8_t *raw;
    js_val *v;
    const js_val *sch, *nid, *defv, *cmds, *mb, *fss, *hops, *arem;
    char jerr[128];
    node_policy *p = NULL;
    int is_038;
    static const char *const TOP[] = { "schema", "node_id", "default", "allowed_commands", "max_boil_steps",
        "allowed_fs_scopes", "allowed_hop_targets", "allow_remember", "trusted_program_ids", NULL };
    static const char *const TOP38[] = { "max_actions", NULL };
    static const char *const CMD[] = { "arg_validators", "arg_provenances", "max_args", "allow_owner_approval",
        "allow_command_launcher", NULL };
    static const char *const CMD38[] = { "require", "require_content_binding", "allowed_flags", "arg_kinds", NULL };

    raw = read_file(path, &len);
    if (!raw) { snprintf(err, errcap, "POLICY_LOAD_ERROR:READ_FAILED:%s", path); return NULL; }
    v = utf8_valid(raw, len) ? js_parse((const char *)raw, len, jerr, sizeof jerr) : NULL; /* memoria F04 */
    free(raw);
    if (!v || v->type != JS_OBJ) {
        js_free(v);
        snprintf(err, errcap, "POLICY_LOAD_ERROR:BAD_JSON");
        return NULL;
    }
    sch = js_obj_get(v, "schema");
    if (!sch || sch->type != JS_STR || (
            strcmp(sch->s, POLICY_SCHEMA) != 0 &&
            strcmp(sch->s, "chroma-node-policy/0.3.1") != 0 &&
            strcmp(sch->s, "chroma-node-policy/0.3.2") != 0 &&
            strcmp(sch->s, "chroma-node-policy/0.3.3") != 0 &&
            strcmp(sch->s, "chroma-node-policy/0.3.8") != 0)) {
        js_free(v); snprintf(err, errcap, "POLICY_LOAD_ERROR:BAD_SCHEMA"); return NULL;
    }
    is_038 = strcmp(sch->s, "chroma-node-policy/0.3.8") == 0;
    {
        const char *bad = unknown_key(v, TOP, is_038 ? TOP38 : NULL);
        if (bad) {
            snprintf(err, errcap, "POLICY_LOAD_ERROR:UNKNOWN_KEY:%s", bad);
            js_free(v);
            return NULL;
        }
    }
    nid = js_obj_get(v, "node_id");
    if (!nid || nid->type != JS_STR || !nid->s[0]) {
        js_free(v); snprintf(err, errcap, "POLICY_LOAD_ERROR:MISSING_NODE_ID"); return NULL;
    }
    if (expected_node_id && strcmp(nid->s, "*") != 0 && strcmp(nid->s, expected_node_id) != 0) {
        js_free(v); snprintf(err, errcap, "POLICY_LOAD_ERROR:NODE_MISMATCH"); return NULL;
    }
    defv = js_obj_get(v, "default");
    if (defv && (defv->type != JS_STR || strcmp(defv->s, "deny") != 0)) {
        js_free(v); snprintf(err, errcap, "POLICY_LOAD_ERROR:DEFAULT_MUST_BE_DENY"); return NULL;
    }

    p = policy_deny_all(nid->s);
    cmds = js_obj_get(v, "allowed_commands");
    if (cmds) {
        if (cmds->type != JS_OBJ) {
            policy_free(p); js_free(v); snprintf(err, errcap, "POLICY_LOAD_ERROR:BAD_ALLOWED_COMMANDS"); return NULL;
        }
        if (cmds->m > 0) {
            p->cmds = (cmd_policy *)calloc(cmds->m, sizeof *p->cmds);
            if (!p->cmds) { fprintf(stderr, "out of memory\n"); exit(2); }
            p->n_cmds = cmds->m;
            for (i = 0; i < cmds->m; i++) {
                const js_val *cs = cmds->members[i].val;
                const js_val *vals, *ma, *aoa;
                char *cname;
                size_t k;
                if (!cmds->members[i].key[0] || !cs || cs->type != JS_OBJ) {
                    policy_free(p); js_free(v); snprintf(err, errcap, "POLICY_LOAD_ERROR:BAD_COMMAND_SPEC"); return NULL;
                }
                cname = p_strdup(cmds->members[i].key);
                for (k = 0; cname[k]; k++) cname[k] = (char)tolower((unsigned char)cname[k]);
                /* v0.3.2: names differing only by case are duplicates -> hard load error (parity with Python) */
                {
                    size_t prev;
                    for (prev = 0; prev < i; prev++) {
                        if (p->cmds[prev].name && strcmp(p->cmds[prev].name, cname) == 0) {
                            free(cname);
                            policy_free(p); js_free(v); snprintf(err, errcap, "POLICY_LOAD_ERROR:DUPLICATE_COMMAND"); return NULL;
                        }
                    }
                }
                p->cmds[i].name = cname;
                p->cmds[i].allow_owner_approval = 1;
                {
                    const char *bad = unknown_key(cs, CMD, is_038 ? CMD38 : NULL);
                    if (bad) {
                        snprintf(err, errcap, "POLICY_LOAD_ERROR:UNKNOWN_KEY:%s", bad);
                        policy_free(p); js_free(v); return NULL;
                    }
                }
                vals = js_obj_get(cs, "arg_validators");
                if (vals) {
                    if (vals->type != JS_ARR) {
                        policy_free(p); js_free(v); snprintf(err, errcap, "POLICY_LOAD_ERROR:BAD_ARG_VALIDATORS"); return NULL;
                    }
                    if (vals->n > 0) {
                        p->cmds[i].arg_validators = (char **)calloc(vals->n, sizeof(char *));
                        if (!p->cmds[i].arg_validators) { fprintf(stderr, "out of memory\n"); exit(2); }
                        p->cmds[i].n_validators = vals->n;
                        for (j = 0; j < vals->n; j++) {
                            if (vals->items[j]->type != JS_STR || !vals->items[j]->s[0]) {
                                policy_free(p); js_free(v); snprintf(err, errcap, "POLICY_LOAD_ERROR:BAD_ARG_VALIDATORS"); return NULL;
                            }
                            p->cmds[i].arg_validators[j] = p_strdup(vals->items[j]->s);
                        }
                    }
                }
                ma = js_obj_get(cs, "max_args");
                if (ma && ma->type != JS_NULL) {
                    if (ma->type != JS_INT || ma->i < 0) {
                        policy_free(p); js_free(v); snprintf(err, errcap, "POLICY_LOAD_ERROR:BAD_MAX_ARGS"); return NULL;
                    }
                    p->cmds[i].has_max_args = 1;
                    p->cmds[i].max_args = (int)ma->i;
                }
                aoa = js_obj_get(cs, "allow_owner_approval");
                if (aoa) {
                    if (aoa->type != JS_BOOL) {
                        policy_free(p); js_free(v); snprintf(err, errcap, "POLICY_LOAD_ERROR:BAD_ALLOW_OWNER_APPROVAL"); return NULL;
                    }
                    p->cmds[i].allow_owner_approval = aoa->b;
                }
                {
                    const js_val *acl = js_obj_get(cs, "allow_command_launcher");
                    if (acl) {
                        if (acl->type != JS_BOOL) {
                            policy_free(p); js_free(v); snprintf(err, errcap, "POLICY_LOAD_ERROR:BAD_ALLOW_COMMAND_LAUNCHER"); return NULL;
                        }
                        p->cmds[i].allow_command_launcher = acl->b;
                    }
                }
                {
                    const js_val *provs = js_obj_get(cs, "arg_provenances");
                    if (provs) {
                        if (provs->type != JS_ARR) {
                            policy_free(p); js_free(v); snprintf(err, errcap, "POLICY_LOAD_ERROR:BAD_ARG_PROVENANCES"); return NULL;
                        }
                        if (provs->n > 0) {
                            p->cmds[i].arg_provenances = (char ***)calloc(provs->n, sizeof(char **));
                            p->cmds[i].n_arg_provs = (size_t *)calloc(provs->n, sizeof(size_t));
                            if (!p->cmds[i].arg_provenances || !p->cmds[i].n_arg_provs) { fprintf(stderr, "out of memory\n"); exit(2); }
                            p->cmds[i].n_prov_slots = provs->n;
                            for (j = 0; j < provs->n; j++) {
                                const js_val *slot = provs->items[j];
                                size_t q;
                                if (!slot || slot->type != JS_ARR || slot->n == 0) {
                                    policy_free(p); js_free(v); snprintf(err, errcap, "POLICY_LOAD_ERROR:BAD_ARG_PROVENANCES"); return NULL;
                                }
                                p->cmds[i].arg_provenances[j] = (char **)calloc(slot->n, sizeof(char *));
                                if (!p->cmds[i].arg_provenances[j]) { fprintf(stderr, "out of memory\n"); exit(2); }
                                p->cmds[i].n_arg_provs[j] = slot->n;
                                for (q = 0; q < slot->n; q++) {
                                    const js_val *pv = slot->items[q];
                                    if (!pv || pv->type != JS_STR ||
                                        !(strcmp(pv->s, "const_data") == 0 || strcmp(pv->s, "remote") == 0 ||
                                          strcmp(pv->s, "exec_output") == 0 || strcmp(pv->s, "untrusted") == 0)) {
                                        policy_free(p); js_free(v); snprintf(err, errcap, "POLICY_LOAD_ERROR:BAD_ARG_PROVENANCES"); return NULL;
                                    }
                                    p->cmds[i].arg_provenances[j][q] = p_strdup(pv->s);
                                }
                            }
                        }
                    }
                }
                {
                    const js_val *req = js_obj_get(cs, "require");
                    const js_val *rcb = js_obj_get(cs, "require_content_binding");
                    const js_val *af = js_obj_get(cs, "allowed_flags");
                    const js_val *ak = js_obj_get(cs, "arg_kinds");
                    const char *what = NULL;
                    size_t q;
                    if (req) {
                        static const char *const REQ[] = { "owner_approval", "beliefs", NULL };
                        const js_val *oa = req->type == JS_OBJ ? js_obj_get(req, "owner_approval") : NULL;
                        const js_val *bl = req->type == JS_OBJ ? js_obj_get(req, "beliefs") : NULL;
                        p->cmds[i].has_require = 1;
                        if (req->type != JS_OBJ || unknown_key(req, REQ, NULL) || (oa && oa->type != JS_BOOL) ||
                            (bl && str_list(bl, &p->cmds[i].require_beliefs, &p->cmds[i].n_require_beliefs) != 0) ||
                            (oa && !oa->b && policy_is_launcher_cmd(cname)))
                            what = "BAD_REQUIRE";
                        else if (oa) p->cmds[i].require_owner_approval = oa->b;
                    }
                    if (!what && rcb) {
                        if (rcb->type != JS_BOOL || (guard_is_delete(cname) && !rcb->b)) what = "BAD_REQUIRE_CONTENT_BINDING";
                        else p->cmds[i].require_content_binding = rcb->b;
                    }
                    if (!what && af) {
                        p->cmds[i].has_allowed_flags = 1;
                        if (str_list(af, &p->cmds[i].allowed_flags, &p->cmds[i].n_allowed_flags) != 0) what = "BAD_ALLOWED_FLAGS";
                        for (q = 0; !what && q < p->cmds[i].n_allowed_flags; q++)
                            if (p->cmds[i].allowed_flags[q][0] != '-' || !p->cmds[i].allowed_flags[q][1]) what = "BAD_ALLOWED_FLAGS";
                    }
                    if (!what && ak) {
                        if (str_list(ak, &p->cmds[i].arg_kinds, &p->cmds[i].n_arg_kinds) != 0) what = "BAD_ARG_KINDS";
                        for (q = 0; !what && q < p->cmds[i].n_arg_kinds; q++)
                            if (strcmp(p->cmds[i].arg_kinds[q], "path") != 0 && strcmp(p->cmds[i].arg_kinds[q], "literal") != 0) what = "BAD_ARG_KINDS";
                    }
                    if (what) {
                        snprintf(err, errcap, "POLICY_LOAD_ERROR:%s:%s", what, cmds->members[i].key);
                        policy_free(p); js_free(v); return NULL;
                    }
                }
            }
        }
    }

    mb = js_obj_get(v, "max_boil_steps");
    if (mb && mb->type != JS_NULL) {
        if (mb->type != JS_INT || mb->i < 1 || mb->i > 1000000) {
            policy_free(p); js_free(v); snprintf(err, errcap, "POLICY_LOAD_ERROR:BAD_MAX_BOIL_STEPS"); return NULL;
        }
        p->has_max_boil = 1;
        p->max_boil_steps = mb->i;
    }

    fss = js_obj_get(v, "allowed_fs_scopes");
    if (fss) {
        if (fss->type != JS_ARR) {
            policy_free(p); js_free(v); snprintf(err, errcap, "POLICY_LOAD_ERROR:BAD_FS_SCOPES"); return NULL;
        }
        if (fss->n > 0) {
            p->fs_scopes = (char **)calloc(fss->n, sizeof(char *));
            if (!p->fs_scopes) { fprintf(stderr, "out of memory\n"); exit(2); }
            p->n_fs_scopes = fss->n;
            for (i = 0; i < fss->n; i++) {
                if (fss->items[i]->type != JS_STR || !fss->items[i]->s[0]) {
                    policy_free(p); js_free(v); snprintf(err, errcap, "POLICY_LOAD_ERROR:BAD_FS_SCOPES"); return NULL;
                }
                p->fs_scopes[i] = p_strdup(fss->items[i]->s);
            }
        }
    }

    hops = js_obj_get(v, "allowed_hop_targets");
    if (hops) {
        if (hops->type != JS_ARR) {
            policy_free(p); js_free(v); snprintf(err, errcap, "POLICY_LOAD_ERROR:BAD_HOP_TARGETS"); return NULL;
        }
        if (hops->n > 0) {
            p->hop_targets = (char **)calloc(hops->n, sizeof(char *));
            if (!p->hop_targets) { fprintf(stderr, "out of memory\n"); exit(2); }
            p->n_hop_targets = hops->n;
            for (i = 0; i < hops->n; i++) {
                if (hops->items[i]->type != JS_STR || !hops->items[i]->s[0]) {
                    policy_free(p); js_free(v); snprintf(err, errcap, "POLICY_LOAD_ERROR:BAD_HOP_TARGETS"); return NULL;
                }
                p->hop_targets[i] = p_strdup(hops->items[i]->s);
            }
        }
    }

    arem = js_obj_get(v, "allow_remember");
    if (arem) {
        if (arem->type != JS_BOOL) {
            policy_free(p); js_free(v); snprintf(err, errcap, "POLICY_LOAD_ERROR:BAD_ALLOW_REMEMBER"); return NULL;
        }
        p->allow_remember = arem->b;
    }
    {
        const js_val *tp = js_obj_get(v, "trusted_program_ids");
        if (tp) {
            if (tp->type != JS_ARR) {
                policy_free(p); js_free(v); snprintf(err, errcap, "POLICY_LOAD_ERROR:BAD_TRUSTED_PROGRAM_IDS"); return NULL;
            }
            if (tp->n > 0) {
                p->trusted_program_ids = (char **)calloc(tp->n, sizeof(char *));
                if (!p->trusted_program_ids) { fprintf(stderr, "out of memory\n"); exit(2); }
                p->n_trusted_program_ids = tp->n;
                for (i = 0; i < tp->n; i++) {
                    if (tp->items[i]->type != JS_STR || !tp->items[i]->s[0]) {
                        policy_free(p); js_free(v); snprintf(err, errcap, "POLICY_LOAD_ERROR:BAD_TRUSTED_PROGRAM_IDS"); return NULL;
                    }
                    if (!is_trusted_program_hash_entry(tp->items[i]->s)) {
                        policy_free(p); js_free(v); snprintf(err, errcap, "POLICY_LOAD_ERROR:TRUSTED_PROGRAM_ID_NOT_SHA256"); return NULL;
                    }
                    p->trusted_program_ids[i] = p_strdup(tp->items[i]->s);
                }
            }
        }
    }
    {
        const js_val *ma38 = js_obj_get(v, "max_actions");
        if (ma38) {
            int bad = ma38->type != JS_OBJ;
            for (i = 0; !bad && i < ma38->m; i++) {
                const js_val *n = ma38->members[i].val;
                if (!guard_bare_name(ma38->members[i].key) || n->type != JS_INT || n->i < 0 || n->i > 1000000) bad = 1;
            }
            if (bad) {
                policy_free(p); js_free(v); snprintf(err, errcap, "POLICY_LOAD_ERROR:BAD_MAX_ACTIONS"); return NULL;
            }
            p->max_actions = js_clone(ma38);
        }
    }

    js_free(v);
    return p;
}

const cmd_policy *policy_find_cmd(const node_policy *p, const char *cmd_norm) {
    size_t i;
    if (!p || !cmd_norm) return NULL;
    for (i = 0; i < p->n_cmds; i++) {
        if (strcmp(p->cmds[i].name, cmd_norm) == 0) return &p->cmds[i];
    }
    return NULL;
}

int policy_cmd_max_args(const cmd_policy *cp) {
    if (!cp) return 0;
    return cp->has_max_args ? cp->max_args : (int)cp->n_validators;
}

static void norm_fs_path(const char *src, char *out, size_t cap) {
    size_t i = 0, o = 0;
    while (src[i] == ' ' || src[i] == '\t') i++;
    for (; src[i] && o + 1 < cap; i++) {
        out[o++] = (src[i] == '\\') ? '/' : src[i];
    }
    while (o > 0 && (out[o - 1] == ' ' || out[o - 1] == '\t')) o--;
    if (o >= 2 && isalpha((unsigned char)out[0]) && out[1] == ':') {
        out[0] = (char)toupper((unsigned char)out[0]);
    }
    while (o > 1 && out[o - 1] == '/') {
        if (o == 3 && isalpha((unsigned char)out[0]) && out[1] == ':') break;
        o--;
    }
    out[o] = 0;
}

int policy_fs_scope_allowed(const js_val *cap_fs_arr, const node_policy *p) {
    size_t i, j;
    if (!p || p->n_fs_scopes == 0) return 0; /* v0.3.8 (RT-03): an empty list allows nothing */
    if (!cap_fs_arr || cap_fs_arr->type != JS_ARR || cap_fs_arr->n == 0) return 0;
    for (i = 0; i < cap_fs_arr->n; i++) {
        char ns[4096];
        int matched = 0;
        if (cap_fs_arr->items[i]->type != JS_STR || !cap_fs_arr->items[i]->s[0]) return 0;
        norm_fs_path(cap_fs_arr->items[i]->s, ns, sizeof ns);
        if (strstr(ns, "/..") || strncmp(ns, "..", 2) == 0) return 0;
        for (j = 0; j < p->n_fs_scopes; j++) {
            char ps[4096];
#ifndef _WIN32
            size_t plen;
#endif
            norm_fs_path(p->fs_scopes[j], ps, sizeof ps);
#ifndef _WIN32
            plen = strlen(ps);
#endif
#ifdef _WIN32
            {
                int hit = chroma_win_path_inside(ns, ps);
                if (hit < 0) return 0;
                if (hit > 0) {
                    matched = 1;
                    break;
                }
            }
#else
            if (strcmp(ns, ps) == 0 ||
                (strcmp(ps, "/") == 0 && ns[0] == '/') ||
                (plen == 3 && isalpha((unsigned char)ps[0]) && ps[1] == ':' && ps[2] == '/' && strncmp(ns, ps, 3) == 0) ||
                (strncmp(ns, ps, plen) == 0 && ns[plen] == '/')) {
                matched = 1;
                break;
            }
#endif
        }
        if (!matched) return 0;
    }
    return 1;
}

int policy_hop_allowed(const node_policy *p, const char *target_node) {
    size_t i;
    if (!p || p->n_hop_targets == 0) return 0; /* v0.3.8 (RT-03) */
    for (i = 0; i < p->n_hop_targets; i++) {
        if (strcmp(p->hop_targets[i], target_node) == 0) return 1;
    }
    return 0;
}

static int is_trusted_program_hash_entry(const char *x) {
    size_t k;
    if (!x || strlen(x) != 71 || strncmp(x, "sha256:", 7) != 0) return 0;
    for (k = 7; k < 71; k++) {
        if (!((x[k] >= '0' && x[k] <= '9') || (x[k] >= 'a' && x[k] <= 'f'))) return 0;
    }
    return 1;
}

/* v0.3.2 sound rule: launcher-capable unless normalized name is in the explicit non-launcher list. */
int policy_is_launcher_cmd(const char *cmd_norm) {
    /* v0.3.3 audit (F8): removed sort, uniq, robocopy, date (exec/write/clock-set). */
    static const char *NON_LAUNCHERS[] = {
        "verify", "verify_lnx", "verify_win", "echo", "read_doc",
        "true", "false", "cat", "ls", "head", "tail", "wc", "stat", "grep", "diff", "cmp",
        "cut", "tr", "md5sum", "sha256sum", "pwd", "uname", "id",
        "whoami", "basename", "dirname", "realpath", "readlink", "test", "printf", "sleep", NULL
    };
    int i;
    char low[256];
    size_t n;
    if (!cmd_norm) return 1;
    n = strlen(cmd_norm);
    if (n >= sizeof low) return 1;
    for (n = 0; cmd_norm[n]; n++) low[n] = (char)tolower((unsigned char)cmd_norm[n]);
    low[n] = 0;
    for (i = 0; NON_LAUNCHERS[i]; i++) {
        if (strcmp(NON_LAUNCHERS[i], low) == 0) return 0;
    }
    return 1;
}

int policy_prov_allowed(const cmd_policy *cp, size_t arg_idx, const char *prov) {
    size_t i;
    if (!prov) return 0;
    if (!cp || arg_idx >= cp->n_prov_slots) {
        return strcmp(prov, "const_data") == 0;
    }
    for (i = 0; i < cp->n_arg_provs[arg_idx]; i++) {
        if (strcmp(cp->arg_provenances[arg_idx][i], prov) == 0) return 1;
    }
    return 0;
}

int policy_program_trusted(const node_policy *p, const char *program_id) {
    size_t i;
    if (!p || !program_id) return 0;
    for (i = 0; i < p->n_trusted_program_ids; i++) {
        if (strcmp(p->trusted_program_ids[i], program_id) == 0) return 1;
    }
    return 0;
}
