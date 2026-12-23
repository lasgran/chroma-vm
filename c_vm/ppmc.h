/* ppmc.h — SurpriseOracle PPM-C (order 3) twin of night-lab/surprise_oracle.py PPMCModel */
#ifndef CHROMA_PPMC_H
#define CHROMA_PPMC_H

#include <stddef.h>
#include <stdint.h>

typedef struct ppmc_model ppmc_model;

ppmc_model *ppmc_new(int order);
void ppmc_free(ppmc_model *m);
void ppmc_train(ppmc_model *m, const uint8_t *data, size_t n);

/* identical to PPMCModel.bits_per_byte */
double ppmc_bits_per_byte(const ppmc_model *m, const uint8_t *data, size_t n);

/* identical to PPMCModel.windowed_surprise(...)["max_window_bpb"] but UNROUNDED
 * (Python rounds to 4 decimals for display; we keep full precision and round to milli later) */
double ppmc_max_window_bpb(const ppmc_model *m, const uint8_t *data, size_t n, size_t window, size_t step);
double ppmc_global_bpb(const ppmc_model *m, const uint8_t *data, size_t n);

/* trained on ../ppmc_corpus.h (== DEFAULT_CORPUS_TEXT) */
ppmc_model *ppmc_default_model(void);

/* Python round(x) semantics: round-half-to-even */
long py_round_to_long(double x);

#endif
