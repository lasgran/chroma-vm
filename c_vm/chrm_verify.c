/* chrm_verify.c — static bytecode verifier + instruction-boundary analysis (twin of isa.verify_module_static
 * and isa.analyze_code_boundaries, CHROMA v0.2: closes #1 unaligned jumps, #6 strict cap / cap boil) */
#include "chrm.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void *xm(void *p) { if (!p) { fprintf(stderr, "oom\n"); exit(2); } return p; } /* memoria F02 */

typedef struct { char **v; size_t n; } errlist;
typedef struct { size_t src; int k; long tgt; } jt;
typedef struct { jt *v; size_t n; } jtlist;
static void jt_add(jtlist *l, size_t src, int k, long tgt) {
    l->v = (jt *)xm(realloc(l->v, (l->n + 1) * sizeof *l->v));
    l->v[l->n].src = src; l->v[l->n].k = k; l->v[l->n].tgt = tgt;
    l->n++;
}

static void adderr(errlist *l, const char *msg) {
    l->v = (char **)xm(realloc(l->v, (l->n + 1) * sizeof *l->v));
    l->v[l->n] = (char *)xm(malloc(strlen(msg) + 1));
    strcpy(l->v[l->n], msg);
    l->n++;
}

int chrm_verify_static(const chrm_module *m, char ***errs) {
    errlist l = {NULL, 0};
    char msg[1024];
    size_t i, pc = 0, n = m->code_len;
    const uint8_t *code = m->code;
    uint8_t *valid = (uint8_t *)xm(calloc(n + 2, 1));
    jtlist jumps = {NULL, 0};

    /* Fix #6a: ALWAYS require at least one @cap regardless of the flags byte */
    if (m->n_caps == 0)
        adderr(&l, "MISSING_CAP_BLOCK: CHROMA v0.2 requires at least one @cap declaration (flags=0 bypass disabled)");

    for (i = 0; i < m->n_caps; i++) {
        const js_val *bv = js_obj_get(m->caps[i], "boil_steps");
        int okb = bv && bv->type == JS_INT && bv->i >= 1 && bv->i <= 1000000;
        if (!okb) {
            char *cs = bv ? js_canon_str(bv) : NULL;
            if (!bv) snprintf(msg, sizeof msg, "CAP[%lu]:INVALID_BOIL_STEPS:None", (unsigned long)i);
            else if (bv->type == JS_STR) {
                /* Python repr of str uses quotes; good enough for diagnostics */
                snprintf(msg, sizeof msg, "CAP[%lu]:INVALID_BOIL_STEPS:'%s'", (unsigned long)i, bv->s);
            } else snprintf(msg, sizeof msg, "CAP[%lu]:INVALID_BOIL_STEPS:%s", (unsigned long)i, cs);
            free(cs);
            adderr(&l, msg);
        }
    }

    for (i = 0; i < m->n_caps; i++) {
        const js_val *al = js_obj_get(m->caps[i], "cmd_allowlist");
        size_t j;
        if (al && al->type == JS_ARR) {
            for (j = 0; j < al->n; j++) {
                char norm[512];
                const js_val *c = al->items[j];
                char *cs = js_canon_str(c);
                const char *txt = c->type == JS_STR ? c->s : cs;
                if (normalize_ntfs_exe_name(txt, norm, sizeof norm) != 0) { /* memoria F11 */
                    snprintf(msg, sizeof msg, "CAP[%lu]:ALLOWLIST_NAME_TOO_LONG", (unsigned long)i);
                    adderr(&l, msg);
                }
                if (is_forbidden_shell(norm)) {
                    const js_val *nm = js_obj_get(m->caps[i], "name");
                    snprintf(msg, sizeof msg, "SHELL_WRAPPER_FORBIDDEN: @cap '%s' allows '%s'",
                             nm && nm->type == JS_STR ? nm->s : "None", txt);
                    adderr(&l, msg);
                }
                free(cs);
            }
        }
    }

    for (i = 0; i < m->n_consts; i++) {
        if (m->consts[i].kind == CONST_EXEC_CMD_JSON) {
            char buf[256];
            if (validate_exec_template(m->consts[i].json, buf, sizeof buf)) {
                snprintf(msg, sizeof msg, "CONST[%lu]:%s", (unsigned long)i, buf);
                adderr(&l, msg);
            }
        }
    }

    while (pc < n) {
        int op = code[pc];
        valid[pc] = 1;
        if (!opcode_known(op)) {
            snprintf(msg, sizeof msg, "PC=%lu:UNKNOWN_OPCODE:0x%02x", (unsigned long)pc, op);
            adderr(&l, msg);
            break;
        }
        pc += 1;
        switch (op) {
        case OP_NOP: case OP_GATE_NOT: case OP_GATE_AND: case OP_GATE_OR: case OP_HALT:
            break;
        case OP_PUSH_DATA: case OP_HOP: case OP_ESCALATE_S5: case OP_QUERY_BELIEF: {
            uint16_t idx;
            size_t op_pc = pc - 1;
            if (pc + 2 > n) { snprintf(msg, sizeof msg, "PC=%lu:TRUNCATED_%s", (unsigned long)op_pc, opcode_name(op)); adderr(&l, msg); goto done; }
            idx = rd_u16(code + pc);
            pc += 2;
            if (idx >= m->n_consts) { snprintf(msg, sizeof msg, "PC=%lu:CONST_OOB:%u", (unsigned long)op_pc, idx); adderr(&l, msg); }
            if (op == OP_HOP && pc == n) { snprintf(msg, sizeof msg, "PC=%lu:HOP_AT_END_OF_CODE", (unsigned long)op_pc); adderr(&l, msg); }
            if (op == OP_ESCALATE_S5 && pc == n) { snprintf(msg, sizeof msg, "PC=%lu:ESCALATE_S5_AT_END_OF_CODE", (unsigned long)op_pc); adderr(&l, msg); }
            break;
        }
        case OP_ENDORSE:
            if (pc + 2 > n) { snprintf(msg, sizeof msg, "PC=%lu:TRUNCATED_ENDORSE", (unsigned long)(pc - 1)); adderr(&l, msg); goto done; }
            pc += 2;
            break;
        case OP_LOAD_CAP: {
            uint16_t idx;
            if (pc + 2 > n) { snprintf(msg, sizeof msg, "PC=%lu:TRUNCATED_LOAD_CAP", (unsigned long)(pc - 1)); adderr(&l, msg); goto done; }
            idx = rd_u16(code + pc);
            pc += 2;
            if (idx >= m->n_caps) { snprintf(msg, sizeof msg, "PC=%lu:CAP_OOB:%u", (unsigned long)(pc - 3), idx); adderr(&l, msg); }
            break;
        }
        case OP_PUSH_TRUTH: case OP_LOAD: case OP_STORE: case OP_RESTART_5ESS: {
            int arg;
            if (pc + 1 > n) { snprintf(msg, sizeof msg, "PC=%lu:TRUNCATED_%s", (unsigned long)(pc - 1), opcode_name(op)); adderr(&l, msg); goto done; }
            arg = code[pc];
            pc += 1;
            if (op == OP_PUSH_TRUTH && arg > 2) { snprintf(msg, sizeof msg, "PC=%lu:BAD_TRUTH3:%d", (unsigned long)(pc - 2), arg); adderr(&l, msg); }
            if ((op == OP_LOAD || op == OP_STORE) && arg >= 32) { snprintf(msg, sizeof msg, "PC=%lu:REG_OOB:%d", (unsigned long)(pc - 2), arg); adderr(&l, msg); }
            if (op == OP_RESTART_5ESS && (arg < 1 || arg > 3)) { snprintf(msg, sizeof msg, "PC=%lu:BAD_5ESS_PHASE:%d", (unsigned long)(pc - 2), arg); adderr(&l, msg); }
            break;
        }
        case OP_PUSH_NARS: {
            uint16_t f, c;
            if (pc + 4 > n) { snprintf(msg, sizeof msg, "PC=%lu:TRUNCATED_PUSH_NARS", (unsigned long)(pc - 1)); adderr(&l, msg); goto done; }
            f = rd_u16(code + pc); c = rd_u16(code + pc + 2);
            pc += 4;
            if (f > 10000 || c > 9999) { snprintf(msg, sizeof msg, "PC=%lu:BAD_NARS_BPS:(%u,%u)", (unsigned long)(pc - 5), f, c); adderr(&l, msg); }
            break;
        }
        case OP_NARS_TO_GATE:
            if (pc + 6 > n) { snprintf(msg, sizeof msg, "PC=%lu:TRUNCATED_NARS_TO_GATE", (unsigned long)(pc - 1)); adderr(&l, msg); goto done; }
            pc += 6;
            break;
        case OP_BRANCH3: {
            int k;
            if (pc + 6 > n) { snprintf(msg, sizeof msg, "PC=%lu:TRUNCATED_BRANCH3", (unsigned long)(pc - 1)); adderr(&l, msg); goto done; }
            pc += 6;
            for (k = 0; k < 3; k++) {
                int off = rd_i16(code + pc - 6 + 2 * k);
                long tgt = (long)pc + off;
                jt_add(&jumps, pc - 7, k, tgt);
            }
            break;
        }
        case OP_JMP: {
            int off;
            long tgt;
            if (pc + 2 > n) { snprintf(msg, sizeof msg, "PC=%lu:TRUNCATED_JMP", (unsigned long)(pc - 1)); adderr(&l, msg); goto done; }
            off = rd_i16(code + pc);
            pc += 2;
            tgt = (long)pc + off;
            jt_add(&jumps, pc - 3, 3, tgt);
            break;
        }
        case OP_EXEC: {
            uint16_t idx;
            if (pc + 3 > n) { snprintf(msg, sizeof msg, "PC=%lu:TRUNCATED_EXEC", (unsigned long)(pc - 1)); adderr(&l, msg); goto done; }
            idx = rd_u16(code + pc);
            pc += 3;
            if (idx >= m->n_consts || m->consts[idx].kind != CONST_EXEC_CMD_JSON) {
                snprintf(msg, sizeof msg, "PC=%lu:EXEC_BAD_CMD_CONST:%u", (unsigned long)(pc - 4), idx);
                adderr(&l, msg);
            }
            break;
        }
        case OP_REMEMBER: {
            uint16_t idx;
            if (pc + 4 > n) { snprintf(msg, sizeof msg, "PC=%lu:TRUNCATED_REMEMBER", (unsigned long)(pc - 1)); adderr(&l, msg); goto done; }
            idx = rd_u16(code + pc);
            pc += 4;
            if (idx >= m->n_consts) { snprintf(msg, sizeof msg, "PC=%lu:REMEMBER_CONST_OOB:%u", (unsigned long)(pc - 5), idx); adderr(&l, msg); }
            break;
        }
        default:
            break;
        }
    }
done:
    /* Fix #1: every JMP/BRANCH3 target must be in valid_pcs | {code_len} (Python reports these after the sweep) */
    for (i = 0; i < jumps.n; i++) {
        long tgt = jumps.v[i].tgt;
        const char *kind = jumps.v[i].k == 3 ? "JMP" : NULL;
        char kb[16];
        if (kind) snprintf(kb, sizeof kb, "JMP"); else snprintf(kb, sizeof kb, "BRANCH3_%c", "TFU"[jumps.v[i].k]);
        if (!(tgt >= 0 && tgt <= (long)n)) {
            snprintf(msg, sizeof msg, "PC=%lu:%s_OOB:%ld", (unsigned long)jumps.v[i].src, kb, tgt);
            adderr(&l, msg);
        } else if (!((size_t)tgt == n || valid[tgt])) {
            snprintf(msg, sizeof msg, "PC=%lu:%s_UNALIGNED_TARGET:%ld", (unsigned long)jumps.v[i].src, kb, tgt);
            adderr(&l, msg);
        }
    }
    free(jumps.v);
    free(valid);
    *errs = l.v;
    return (int)l.n;
}

/* analyze_code_boundaries: fills valid[0..n], hop[0..n], s5[0..n] (1 = member). Caller frees.
 * hop/s5 resume = next pc right after a complete HOP / ESCALATE_S5 instruction. */
int chrm_boundaries(const chrm_module *m, uint8_t **valid, uint8_t **hop, uint8_t **s5) {
    size_t n = m->code_len, pc = 0;
    const uint8_t *code = m->code;
    uint8_t *v = (uint8_t *)calloc(n + 2, 1), *h = (uint8_t *)calloc(n + 2, 1), *q = (uint8_t *)calloc(n + 2, 1);
    if (!v || !h || !q) { fprintf(stderr, "oom\n"); exit(2); }
    while (pc < n) {
        int op = code[pc];
        size_t len;
        v[pc] = 1;
        if (!opcode_known(op)) break;
        len = opcode_len(op);
        if (pc + len > n) break; /* truncated */
        pc += len;
        if (op == OP_HOP) h[pc] = 1;
        else if (op == OP_ESCALATE_S5) q[pc] = 1;
    }
    *valid = v; *hop = h; *s5 = q;
    return 0;
}
