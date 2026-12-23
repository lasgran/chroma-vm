/* ppmc.c — deterministic PPM-C escape-method-C model, pure C99 */
#include "ppmc.h"
#include "../ppmc_corpus.h"
#include <stdio.h>
#include <limits.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>

#define MAX_ORDER 6

typedef struct ctx_entry {
    uint8_t ctx[MAX_ORDER];
    uint8_t klen;
    uint8_t used;
    uint32_t sym[256];
    uint32_t total;
    uint32_t unique;
} ctx_entry;

struct ppmc_model {
    int order;
    ctx_entry *tab;
    size_t cap; /* power of two */
    size_t count;
};

static uint32_t ctx_hash(const uint8_t *c, size_t k) {
    uint32_t h = 2166136261u ^ (uint32_t)k;
    size_t i;
    for (i = 0; i < k; i++) { h ^= c[i]; h *= 16777619u; }
    return h;
}

ppmc_model *ppmc_new(int order) {
    ppmc_model *m;
    if (order < 1 || order > MAX_ORDER) return NULL;
    m = (ppmc_model *)calloc(1, sizeof *m);
    if (!m) return NULL;
    m->order = order;
    m->cap = 1024;
    m->tab = (ctx_entry *)calloc(m->cap, sizeof *m->tab);
    if (!m->tab) { free(m); return NULL; }
    return m;
}

void ppmc_free(ppmc_model *m) {
    if (!m) return;
    free(m->tab);
    free(m);
}

static ctx_entry *lookup(const ppmc_model *m, const uint8_t *c, size_t k, int create) {
    size_t mask = m->cap - 1;
    size_t i = ctx_hash(c, k) & mask;
    for (;;) {
        ctx_entry *e = &m->tab[i];
        if (!e->used) {
            if (!create) return NULL;
            e->used = 1;
            e->klen = (uint8_t)k;
            if (k) memcpy(e->ctx, c, k);
            return e;
        }
        if (e->klen == k && (k == 0 || memcmp(e->ctx, c, k) == 0)) return e;
        i = (i + 1) & mask;
    }
}

static void grow(ppmc_model *m) {
    size_t oldcap = m->cap, i;
    ctx_entry *old = m->tab;
    m->cap *= 2;
    m->tab = (ctx_entry *)calloc(m->cap, sizeof *m->tab);
    if (!m->tab) { fprintf(stderr, "ppmc: oom\n"); exit(2); }
    for (i = 0; i < oldcap; i++) {
        if (old[i].used) {
            ctx_entry *e = lookup(m, old[i].ctx, old[i].klen, 1);
            uint8_t kl = e->klen;
            *e = old[i];
            e->klen = kl;
        }
    }
    free(old);
}



void ppmc_train(ppmc_model *m, const uint8_t *data, size_t n) {
    size_t i;
    int order = m->order;
    for (i = 0; i < n; i++) {
        uint8_t b = data[i];
        size_t max_k = (i >= (size_t)order) ? (size_t)order : i;
        size_t k;
        for (k = 0; k <= max_k; k++) {
            ctx_entry *e;
            if ((m->count + 1) * 10 > m->cap * 7) grow(m);
            e = lookup(m, data + i - k, k, 1);
            if (e->total == 0 && e->unique == 0) m->count++;
            if (e->sym[b] == 0) e->unique++;
            e->sym[b] += 1;
            e->total += 1;
        }
    }
}

double ppmc_bits_per_byte(const ppmc_model *m, const uint8_t *data, size_t n) {
    double total_bits = 0.0;
    size_t i;
    int order = m->order;
    if (n == 0) return 0.0;
    for (i = 0; i < n; i++) {
        uint8_t b = data[i];
        double prob = 1.0;
        int found = 0;
        int max_k = (i >= (size_t)order) ? order : (int)i;
        int k;
        for (k = max_k; k >= 0; k--) {
            const ctx_entry *e = lookup(m, data + i - (size_t)k, (size_t)k, 0);
            uint32_t tot, unique, c, denom;
            if (!e || e->total == 0) continue;
            tot = e->total;
            unique = e->unique;
            denom = tot + unique;
            c = e->sym[b];
            if (c > 0) {
                prob *= (double)c / (double)denom;
                found = 1;
                break;
            }
            prob *= (double)unique / (double)denom;
        }
        if (!found) prob *= 1.0 / 256.0;
        total_bits += -log2(prob > 1e-12 ? prob : 1e-12);
    }
    return total_bits / (double)n;
}

double ppmc_global_bpb(const ppmc_model *m, const uint8_t *data, size_t n) {
    return ppmc_bits_per_byte(m, data, n);
}

double ppmc_max_window_bpb(const ppmc_model *m, const uint8_t *data, size_t n, size_t window, size_t step) {
    double best, g;
    size_t pos = 0;
    if (n == 0) return 0.0;
    g = ppmc_bits_per_byte(m, data, n);
    if (n <= window) return g;
    best = g; /* v0.2 Python twin: best starts at global bpb (v0.1 C started at -1.0) */
    if (step == 0) step = 1;
    while (pos < n) {
        size_t end = pos + window < n ? pos + window : n;
        size_t start = (end == n) ? (end > window ? end - window : 0) : pos;
        double bpb = ppmc_bits_per_byte(m, data + start, end - start);
        if (bpb > best) best = bpb;
        if (end == n) break;
        pos += step;
    }
    return best;
}

ppmc_model *ppmc_default_model(void) {
    ppmc_model *m = ppmc_new(3);
    if (m) ppmc_train(m, PPMC_CORPUS_DATA, PPMC_CORPUS_LEN);
    return m;
}

long py_round_to_long(double x) {
    double f, diff;
    long fi;
    if (!isfinite(x)) return 0;
    if (x >= (double)(LONG_MAX - 1024)) return LONG_MAX;
    if (x <= (double)(LONG_MIN + 1024)) return LONG_MIN;
    f = floor(x);
    diff = x - f;
    fi = (long)f;
    if (diff > 0.5) return fi + 1;
    if (diff < 0.5) return fi;
    return (fi % 2 == 0) ? fi : fi + 1;
}
