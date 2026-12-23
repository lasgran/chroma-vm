/* replay_store.h — CHROMA v0.3 durable, atomic, concurrency-safe replay store (POSIX + Windows) */
#ifndef CHROMA_REPLAY_STORE_H
#define CHROMA_REPLAY_STORE_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    const char *ns;         /* "frames" | "s5_nonces" | "exec_nonces" */
    const char *key;
    int64_t expires_at_ms;
    const char *replay_err; /* exact error message if replayed */
} replay_entry;

/* Returns malloc'd default path ($CHROMA_REPLAY_STORE or $HOME/.chroma/replay-<node>.json), or NULL on error. */
char *replay_default_path(const char *node_id, char *err, size_t errcap);

/* Fail-closed health check (lockable, valid schema, writable; initializes empty store if file absent in valid dir). */
int replay_store_check_health(const char *path, char *err, size_t errcap);

/* Atomically check for replay, prune expired entries (< now_ms), and persist all entries.
 * Frames are inserted in state="reserved" (F8).
 * Returns: 0 = OK, 1 = replay detected (err set to entry->replay_err), -1 = store error. */
int replay_store_check_and_record(const char *path, const replay_entry *entries, size_t n_entries,
                                  int64_t now_ms, char *err, size_t errcap);

/* Atomically transition a reserved frame entry to state="completed" (F8). Returns 0 on OK, -1 on error. */
int replay_store_mark_completed(const char *path, const char *frame_id, int64_t now_ms, char *err, size_t errcap);

#endif
