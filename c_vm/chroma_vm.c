/* chroma_vm.c — CLI for the CHROMA v0.3.3 C99 twin VM
 *   chroma_vm selftest
 *   chroma_vm run  --node N --in prog.chrm --keyring kr.json [--policy p.json] [--exec-approval a.json]
 *                  [--boil N] [--beliefs b.json] [--now-ms T] [--oracle default|ppmc]
 *                  [--frame-out f.json] [--out r.json] [--seen s.json]
 *   chroma_vm thaw --node N --frame f.json --keyring kr.json [--policy p.json] [--s5-token t.json]
 *                  [--exec-approval a.json] [--seen s.json] [--allow-legacy-v02] [--allow-legacy-v01]
 */
#include "chroma_rt.h"
#include "owner_ed25519.h"
#include "policy.h"
#include "ppmc.h"
#include "replay_store.h"
#include "sha256.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *opt(int argc, char **argv, const char *name) {
    int i;
    for (i = 2; i < argc - 1; i++) if (strcmp(argv[i], name) == 0) return argv[i + 1];
    return NULL;
}
static int flag(int argc, char **argv, const char *name) {
    int i;
    for (i = 2; i < argc; i++) if (strcmp(argv[i], name) == 0) return 1;
    return 0;
}

static js_val *load_json(const char *path, int required, int *failed_out) {
    size_t len;
    uint8_t *raw = read_file(path, &len);
    js_val *v;
    char err[128];
    if (!raw) {
        if (required) { fprintf(stderr, "cannot read %s\n", path); *failed_out = 1; }
        return NULL;
    }
    /* memoria F04: JSON text must be UTF-8 (Python reads these files with encoding='utf-8') */
    if (!utf8_valid(raw, len)) { free(raw); fprintf(stderr, "bad json %s: not UTF-8\n", path); *failed_out = 1; return NULL; }
    v = js_parse((const char *)raw, len, err, sizeof err);
    free(raw);
    if (!v) { fprintf(stderr, "bad json %s: %s\n", path, err); *failed_out = 1; return NULL; }
    return v;
}

static void usage(void) {
    fprintf(stderr, "usage: chroma_vm selftest | run ... | thaw ...\n");
    exit(2);
}

#ifdef _WIN32
#include <windows.h>
#include <shellapi.h>
#pragma comment(lib, "shell32.lib") /* CommandLineToArgvW */
/* v0.3.6: the CRT argv is in the ANSI code page; rebuild it from the UTF-16 command line so non-ASCII
 * paths reach the VM as UTF-8, the same text Python receives. */
static int win_utf8_argv(int *argc, char ***argv) {
    int n = 0, i;
    LPWSTR *w = CommandLineToArgvW(GetCommandLineW(), &n);
    char **out;
    if (!w || n <= 0) return -1;
    out = (char **)calloc((size_t)n + 1, sizeof(char *));
    if (!out) { LocalFree(w); return -1; }
    for (i = 0; i < n; i++) {
        int len = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, w[i], -1, NULL, 0, NULL, NULL);
        if (len <= 0) { LocalFree(w); return -1; }
        out[i] = (char *)malloc((size_t)len);
        if (!out[i] || WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, w[i], -1, out[i], len, NULL, NULL) <= 0) {
            LocalFree(w);
            return -1;
        }
    }
    LocalFree(w);
    *argc = n;
    *argv = out;
    return 0;
}
#endif

int main(int argc, char **argv) {
#ifdef _WIN32
    /* No ANSI argv fallback: a conversion failure is unresolvable. */
    if (win_utf8_argv(&argc, &argv) != 0) {
        fprintf(stderr, "cannot read command line\n");
        return 2;
    }
#endif
    vm_t vm;
    vm_result res;
    const char *node, *krp, *nkp, *nows, *orc, *beliefs, *boil, *seenp, *polp, *outp, *frameout;
    char *default_seen = NULL;
    js_val *rj = NULL, *fr = NULL, *tok = NULL;
    char *rs = NULL;
    uint8_t *raw_in = NULL;
    int rc = 0, i, has_res = 0, load_failed = 0;

    if (argc < 2) usage();
    if (strcmp(argv[1], "selftest") == 0) {
        int bad = sha256_selftest();
        int ed_bad = ed25519_selftest();
        ppmc_model *m = ppmc_default_model();
        printf("sha256_hmac_selftest=%s\n", bad ? "FAIL" : "OK");
        printf("ed25519_rfc8032_selftest=%s\n", ed_bad ? "FAIL" : "OK");
        printf("ppmc_default_model=%s\n", m ? "OK" : "FAIL");
        ppmc_free(m);
        return bad || ed_bad || !m ? 1 : 0;
    }
    if (strcmp(argv[1], "run") != 0 && strcmp(argv[1], "thaw") != 0) usage();

    memset(&vm, 0, sizeof vm);
    memset(&res, 0, sizeof res);
    node = opt(argc, argv, "--node");
    krp = opt(argc, argv, "--keyring");
    nkp = opt(argc, argv, "--node-key");
    nows = opt(argc, argv, "--now-ms");
    orc = opt(argc, argv, "--oracle");
    beliefs = opt(argc, argv, "--beliefs");
    boil = opt(argc, argv, "--boil");
    seenp = opt(argc, argv, "--seen");
    polp = opt(argc, argv, "--policy");
    outp = opt(argc, argv, "--out");
    frameout = opt(argc, argv, "--frame-out");
    if (!node || !krp) usage();
    vm.node_id = node;
    {
        char err[256];
        vm.kr = keyring_load(krp, err, sizeof err);
        if (!vm.kr) { fprintf(stderr, "%s\n", err); rc = 2; goto cleanup; }
        if (nkp) {
            vm.nk = node_key_load(nkp, node, err, sizeof err);
            if (!vm.nk) { fprintf(stderr, "%s\n", err); rc = 2; goto cleanup; }
        }
        if (polp) {
            vm.policy = policy_load(polp, node, err, sizeof err);
            if (!vm.policy) { fprintf(stderr, "%s\n", err); rc = 2; goto cleanup; }
        } else {
            vm.policy = policy_deny_all(node);
        }
        if (seenp) {
            vm.replay_store_path = seenp;
        } else {
            default_seen = replay_default_path(node, err, sizeof err);
            if (!default_seen) {
                fprintf(stderr, "%s\n", err);
                rc = 2;
                goto cleanup;
            }
            vm.replay_store_path = default_seen;
        }
    }
    /* Multiple --exec-approval files allowed */
    vm.exec_approvals = js_new(JS_ARR);
    for (i = 2; i < argc - 1; i++) {
        if (strcmp(argv[i], "--exec-approval") == 0) {
            js_val *ap = load_json(argv[i + 1], 1, &load_failed);
            if (load_failed || !ap) { js_free(ap); rc = 2; goto cleanup; }
            /* v0.3.6: one approval object, or an array of approval objects; anything else is refused before running */
            if (ap->type == JS_ARR) {
                size_t k;
                for (k = 0; k < ap->n; k++) {
                    if (!ap->items[k] || ap->items[k]->type != JS_OBJ) {
                        fprintf(stderr, "bad json %s: EXEC_APPROVAL_NOT_OBJECT\n", argv[i + 1]);
                        js_free(ap); rc = 2; goto cleanup;
                    }
                }
                for (k = 0; k < ap->n; k++) js_arr_push(vm.exec_approvals, js_clone(ap->items[k]));
                js_free(ap);
            } else if (ap->type == JS_OBJ) {
                js_arr_push(vm.exec_approvals, ap);
            } else {
                fprintf(stderr, "bad json %s: EXEC_APPROVAL_NOT_OBJECT\n", argv[i + 1]);
                js_free(ap); rc = 2; goto cleanup;
            }
        }
    }
    vm.default_boil = boil ? atoll(boil) : 512;
    vm.hardened = 1;
    if (beliefs) {
        vm.beliefs = load_json(beliefs, 1, &load_failed);
        if (load_failed) { rc = 2; goto cleanup; }
        if (vm.beliefs && vm.beliefs->type != JS_OBJ) { /* v0.3.6 */
            fprintf(stderr, "bad json %s: BELIEFS_NOT_OBJECT\n", beliefs);
            rc = 2; goto cleanup;
        }
    }
    vm.oracle = (orc && strcmp(orc, "ppmc") == 0) ? ORACLE_PPMC : ORACLE_DEFAULT;
    vm.allow_legacy_v02 = flag(argc, argv, "--allow-legacy-v02");
    vm.allow_legacy_v01 = flag(argc, argv, "--allow-legacy-v01");
    vm.allow_legacy_hmac = flag(argc, argv, "--allow-legacy-hmac");
    vm.max_frame_future_ms = 300000;
    vm.max_frame_age_ms = 7LL * 86400 * 1000;
    vm.exec_log = js_new(JS_ARR);
    vm.memory_log = js_new(JS_ARR);

    if (strcmp(argv[1], "run") == 0) {
        const char *inp = opt(argc, argv, "--in");
        size_t len;
        if (!inp) { rc = 2; fprintf(stderr, "usage: chroma_vm run --in <file> ...\n"); goto cleanup; }
        raw_in = read_file(inp, &len);
        if (!raw_in) { fprintf(stderr, "cannot read %s\n", inp); rc = 2; goto cleanup; }
        vm_run(&vm, raw_in, len, boil != NULL, vm.default_boil, nows ? atoll(nows) : now_ms_real(), &res);
        has_res = 1;
    } else {
        const char *fp = opt(argc, argv, "--frame");
        const char *tp = opt(argc, argv, "--s5-token");
        if (!fp) { rc = 2; fprintf(stderr, "usage: chroma_vm thaw --frame <file> ...\n"); goto cleanup; }
        fr = load_json(fp, 1, &load_failed);
        if (load_failed) { rc = 2; goto cleanup; }
        if (tp) {
            tok = load_json(tp, 1, &load_failed);
            if (load_failed) { rc = 2; goto cleanup; }
        }
        vm_thaw(&vm, fr, tok, nows ? atoll(nows) : now_ms_real(), &res);
        has_res = 1;
    }

    if (frameout && res.frame) {
        char *fs = js_canon_str(res.frame);
        if (write_file(frameout, fs, strlen(fs)) != 0) { fprintf(stderr, "cannot write %s\n", frameout); rc = 2; }
        free(fs);
    }
    rj = vm_result_to_json(&vm, &res);
    rs = js_canon_str(rj);
    if (outp) {
        if (write_file(outp, rs, strlen(rs)) != 0) rc = 2;
    } else {
        printf("%s\n", rs);
    }
    if (res.raised) rc = 3;

cleanup:
    free(raw_in);
    js_free(fr);
    js_free(tok);
    free(rs);
    js_free(rj);
    if (has_res) vm_result_free(&res);
    js_free(vm.exec_log);
    js_free(vm.memory_log);
    js_free(vm.exec_approvals);
    js_free(vm.beliefs);
    policy_free(vm.policy);
    node_key_free(vm.nk);
    keyring_free(vm.kr);
    free(default_seen);
    return rc;
}
