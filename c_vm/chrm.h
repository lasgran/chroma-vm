/* chrm.h — .chrm loader, module model, static verifier, security guards (twin of chroma_lang/isa.py) */
#ifndef CHROMA_CHRM_H
#define CHROMA_CHRM_H

#include <stddef.h>
#include <stdint.h>
#include "json_canon.h"

#define FLAG_STRICT_CAP 0x01
#define FLAG_REQUIRE_ENDORSE_BPB 0x02
#define CONST_UTF8_STR 1
#define CONST_INT64 2
#define CONST_EXEC_CMD_JSON 3

enum { COL_DATA = 0, COL_CAP = 1, COL_GATE = 2, COL_EXEC = 3 };
enum { TV_FALSE = 0, TV_TRUE = 1, TV_UNDEFINED = 2 };

enum {
    OP_NOP = 0x00, OP_PUSH_DATA = 0x01, OP_PUSH_TRUTH = 0x02, OP_PUSH_NARS = 0x03, OP_LOAD = 0x04,
    OP_STORE = 0x05, OP_LOAD_CAP = 0x06, OP_ENDORSE = 0x07, OP_NARS_TO_GATE = 0x08, OP_GATE_NOT = 0x09,
    OP_GATE_AND = 0x0A, OP_GATE_OR = 0x0B, OP_BRANCH3 = 0x0C, OP_JMP = 0x0D, OP_EXEC = 0x0E,
    OP_REMEMBER = 0x0F, OP_HOP = 0x10, OP_ESCALATE_S5 = 0x11, OP_RESTART_5ESS = 0x12, OP_QUERY_BELIEF = 0x13,
    OP_HALT = 0xFF
};

typedef struct {
    int kind;
    char *str;      /* UTF8_STR */
    size_t slen;
    int64_t i;      /* INT64 */
    js_val *json;   /* EXEC_CMD_JSON (array) */
} chrm_const;

typedef struct {
    uint8_t *raw;          /* original file bytes (module identity) */
    size_t raw_len;
    char sha256[65];       /* SHA256(raw) */
    char *program_id;
    int flags;
    chrm_const *consts;
    size_t n_consts;
    js_val **caps;         /* parsed cap JSON objects */
    size_t n_caps;
    const uint8_t *code;
    size_t code_len;
} chrm_module;

/* returns NULL on decode error, message in err */
chrm_module *chrm_decode(const uint8_t *raw, size_t len, char *err, size_t errcap);
void chrm_free(chrm_module *m);

/* static verifier; appends errors to errs (array of strings). returns number of errors */
int chrm_verify_static(const chrm_module *m, char ***errs);
int chrm_boundaries(const chrm_module *m, uint8_t **valid, uint8_t **hop, uint8_t **s5);

/* guards */
int normalize_ntfs_exe_name(const char *raw, char *out, size_t outcap); /* ASCII-only twin; see notes */
const char *validate_exec_template(const js_val *argv, char *buf, size_t bufcap); /* NULL if ok */
int is_forbidden_shell(const char *norm);

int opcode_known(int op);
const char *opcode_name(int op);
size_t opcode_len(int op); /* total instruction length incl opcode; 0 if unknown */

uint16_t rd_u16(const uint8_t *p);
int16_t rd_i16(const uint8_t *p);

int utf8_valid(const uint8_t *s, size_t n); /* memoria F04 */
uint8_t *read_file(const char *path, size_t *len);
int write_file(const char *path, const void *data, size_t len);

#endif
