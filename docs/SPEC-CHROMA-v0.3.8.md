# SPEC-CHROMA-v0.3.6 — Unified Path Rule, Template Constants, Non-Launcher Audit & Parity

Extends `SPEC-CHROMA-v0.3.2.md`. Every guarantee from v0.3 / v0.3.1 / v0.3.2 remains in force unless superseded below.

## 1. Policy Schema Versions (F11)

- Both Python (`chroma_lang/policy.py`) and C99 (`c_vm/policy.c`) accept the exact same set of local policy schemas:
  - `chroma-node-policy/0.3`
  - `chroma-node-policy/0.3.1`
  - `chroma-node-policy/0.3.2`
  - `chroma-node-policy/0.3.3` (default emitted by `NodePolicy.to_dict()`)
- Any other schema string is a hard load error (`POLICY_LOAD_ERROR:BAD_SCHEMA`).

## 2. EXEC Template Constants Checked Identically to Dynamic Args (F1)

- In `OP_EXEC`, `cmd_tpl[0]` is the command name (checked against `@cap.cmd_allowlist`, local `allowed_commands`, and the non-launcher rule).
- Every constant token `cmd_tpl[1:]` MUST pass through the exact same `fs_scope` path classification, validation, and canonical rewriting rule (Section 3) as dynamic arguments.
- Ordinary words and flags (e.g. `--` , `-`, `-n`, `status`, `--json`) are not paths under Section 3 and pass unchanged.
- Path constants (e.g. `../outside/secret`, `f`, `/etc/hostname`, `--file=../x`, `@f`, `ok`) are trapped with `ERR_FS_SCOPE_VIOLATION` if outside scope or ambiguous, or rewritten in `concrete` to their canonical absolute path if inside scope.
- Owner `exec_approval` tokens bind the **final rewritten `argv`** (`concrete`), covering both rewritten template constants and rewritten dynamic arguments.

## 3. Unified `fs_scope` Path Rule — Zero `cwd` Dependence (F2 / F3 / F6)

Implemented identically in Python (`chroma_lang/vm.py`) and C99 (`c_vm/chroma_exec.c`). Neither VM ever consults the process `cwd`. When a token is ambiguous, the VM refuses it (`ERR_FS_SCOPE_VIOLATION`).

### 3.1 Scope Roots
- An absolute POSIX root starts with `/` and NOT `//`.
- An absolute Windows drive root matches `^[A-Za-z]:[/\\]`.
- Drive letters are normalized to uppercase (`c:/...` -> `C:/...`) in both `_norm_fs_path` and canonical output.
- A non-empty `fs_scope` with no absolute roots is unusable and fails closed.

### 3.2 Token Decomposition (for every token in `cmd_tpl[1:]` and dynamic `args`)
1. **Opaque short options and separators** (`-`, `--`, or single-character `-X` where `X` is ASCII alphanumeric, e.g. `-f`, `-n`): NOT treated as paths; passed unchanged.
   - **Documented limit:** an opaque short option such as `-f` cannot be distinguished from a flag without per-command option tables. If a command takes `-f <file>`, `<file>` is a separate argv token and IS checked by this rule.
2. **Response-file prefix `@<val>`** (one or more leading `@`s, e.g. `@f`, `@@f`, `@../outside/secret`, `@ok`): if `<val>` (or its whitespace/trailing-dot-trimmed form) is a syntactic path or exists (`lstat`) under any absolute scope root, **REFUSE** (`ERR_FS_SCOPE_VIOLATION`). Non-path tokens like `@username` pass unchanged.
3. **Option with `=`** (`--opt=<val>` or `-o=<val>`): split at the first `=` and apply Section 3.3 to `<val>`. Non-paths (e.g. `--format=json`) pass unchanged; valid in-scope paths are rewritten to `prefix + canonical(val)` (e.g. `--file=/scope/ok`); outside/ambiguous paths (including `--file=@f`, `--file= f`, `--file=ok/`, `--file=C:foo`) are **REFUSED**.
4. **Short option with attached value** (`-o<val>`, length >= 3, not `--`, no `=`):
   - If `<val>` starts with `@` or is a syntactic path (e.g. `-o../x`, `-o/etc/passwd`, `-o./ok`, `-o~/x`, `-o@f`), apply Section 3.3 to `<val>` (refuse if outside/ambiguous; rewrite to `-o` + `canonical(val)` if cleanly inside scope).
   - If `<val>` (or its whitespace/trailing-dot-trimmed form) exists (`lstat`) under any absolute scope root (e.g. `-of`), **REFUSE** as ambiguous.
   - Otherwise (e.g. `-la`, `-n10`), pass unchanged.
5. **All other tokens**: apply Section 3.3 directly.

### 3.3 Path Value Classification & Canonical Resolution
1. **Ambiguous leading/trailing whitespace or trailing dot**:
   - If `v` starts or ends with space (`' '`) or tab (`'\t'`) and `v.strip(" \t")` (with or without leading `@` or trailing `.`) is a syntactic path or exists under an absolute scope root -> **REFUSE**. (Benign non-paths like `" hello "` pass unchanged.)
   - If `v` ends with `.` (and `v` is not `.` or `..` and not a syntactic path) and `v.rstrip(".")` exists under an absolute scope root (e.g. `ok.` on NTFS) -> **REFUSE**.
   - If `v` starts with `@` and the remainder is a syntactic path or exists under an absolute scope root -> **REFUSE**.
2. **Syntactic path detection**: `v` is a syntactic path iff it starts with `//`, `\\\\`, `\\`, `~`, or `/`; equals `.` or `..`; starts with a Windows drive `[A-Za-z]:`; or contains `/` or `\\`.
3. **Always-refused ambiguous forms**:
   - UNC paths (`//...` or `\\\\...`) -> **REFUSE**.
   - Leading backslash (`\\...`) -> **REFUSE**.
   - Tilde paths (`~`, `~/x`, `~user/...`) -> **REFUSE**.
   - Drive-relative Windows paths (`C:foo`, `C:`) -> **REFUSE**.
   - Backslash in `v` when `@cap.fs_scope` has NO absolute Windows drive root -> **REFUSE**.
   - Path token with empty `@cap.fs_scope` -> **REFUSE**.
4. **Canonical resolution (identical in Python and C99)**:
   - **Windows drive paths** (absolute `C:/...` / `C:\\...` or relative joined with a Windows scope root): normalize `\\` -> `/`, uppercase drive letter, resolve `.` and `..` lexically, refuse `..` above drive root (`C:/..`), verify against `@cap.fs_scope` and `local_policy.allowed_fs_scopes`. A trailing `/` or `/.` is removed even when the target is a file or does not exist.
   - **POSIX paths** (absolute single-`/` or relative joined with a POSIX scope root): left-to-right component-by-component resolver using `lstat` and `readlink` (max 40 symlink hops):
     - Resolves symlinks on existing prefixes exactly as the OS kernel does.
     - Refuses symlink loops (> 40 hops) and dangling symlinks (a symlink whose resolution ends in a nonexistent component).
     - Allows clean nonexistent tails inside scope (e.g. `dir/f` -> `/scope/dir/f`) identically in both VMs, but **REFUSES** `..` after any nonexistent component (e.g. `dir/../ok`).
     - Tracks `wants_dir = cand.endswith("/") or cand.endswith("/.")`: **REFUSES** trailing `/` or `/.` on any non-directory (e.g. `ok/`, `ok/.`) or nonexistent path (e.g. `dir/f/`); normalizes trailing `/` / `/.` on existing directories (e.g. `/scope/` -> `/scope`, `sub/.` -> `/scope/sub`).
     - Verifies the canonical path against `@cap.fs_scope` and `local_policy.allowed_fs_scopes`.
   - **Multiple roots**: if a relative path resolves to more than one distinct canonical path across multiple roots in `@cap.fs_scope`, **REFUSE** as ambiguous.

## 4. Non-Launcher Command Allowlist Audit (F8)

Every entry in the v0.3.2 non-launcher list was audited for options or modes that execute another program, write/delete files, or mutate system state:
- **Removed:**
  - `sort` — `--compress-program=PROG` executes external programs; `-o FILE` writes/overwrites files.
  - `uniq` — 2nd positional argument `OUTPUT` writes/overwrites files.
  - `robocopy` — copies, overwrites, and deletes files (`/MIR`, `/LOG:file`, `/MOVE`).
  - `date` — `-s` / `--set` mutates the system clock.
- **Retained (31 strictly read-only / stdout-only commands):**
  `verify, verify_lnx, verify_win, echo, read_doc, true, false, cat, ls, head, tail, wc, stat, grep, diff, cmp, cut, tr, md5sum, sha256sum, pwd, uname, id, whoami, basename, dirname, realpath, readlink, test, printf, sleep`.
- Any command not in this list requires `allow_command_launcher: true` in its local `CommandPolicy`.

## 5. Revocation Loading Parity (F9 / F10)

- If the `revoked` key is absent from the keyring JSON, it defaults to `[]`.
- If the `revoked` key IS present, it MUST be a JSON array (`revoked: null` is **REFUSED** with `KEYRING_LOAD_ERROR:BAD_REVOKED_LIST` in both Python and C99).
- Every entry MUST be a string `<subject>:<key_id>` containing exactly one `:`, non-empty parts, and ONLY printable non-whitespace ASCII bytes (`0x21..0x7E`) — rejecting NUL (`\u0000`), all control characters (`0x00..0x1F`, `0x7F`), whitespace, and non-ASCII characters (including fullwidth colon `\uff1a`) with `KEYRING_LOAD_ERROR:BAD_REVOCATION_ENTRY`.
- ASCII case-mismatch typo checks against known subjects and key_ids remain in force.

## 6. Endorse Hygiene Receipts — No v2 HMAC Downgrade (N5)

- `v2:` HMAC endorse receipts are **ALWAYS REFUSED** with `ENDORSE_RECEIPT_NOT_V3_ED25519` in BOTH Python and C99, even when `allow_legacy_hmac` / `--allow-legacy-hmac` is enabled. Only `v3:` Ed25519 receipts are accepted.

## 7. Revoked Local Node Key Refuses Incoming Frames Before Any EXEC

- On `resume_frame` / `vm_thaw`, immediately after frame signature verification and **before** replay-store commit or any bytecode execution / `OP_EXEC`:
  - If the receiving node's configured `node_identity` / `--node-key` is revoked in the keyring, OR (when no private key is configured) all registered keys for `node_id` in `node_public_keys` / `keys` are revoked, the VM refuses the frame with `LOCAL_NODE_KEY_REVOKED:<node_id>` and `exec_log=[]`.

## 8. Known Limits (Not Claimed Fixed in v0.3.3)

- **F4 (hardlinks):** A hardlink inside `fs_scope` pointing to the same inode as a file outside `fs_scope` cannot be detected by path canonicalization alone (requires filesystem-wide inode/mount isolation or capability-based sandboxing outside the VM).
- **F5 (TOCTOU symlink swap after check):** Swapping a checked path for a symlink between the VM's `OP_EXEC` check and the external handler's `open()` cannot be prevented by passing string paths over `argv`; it requires `openat2(RESOLVE_BENEATH)` / fd-passing inside the execution sandbox/handler.
- **Opaque short options (`-f`):** Single-letter flags without attached values cannot be classified as paths without per-command option grammars.

## 9. C Memory-Safety Port — Acceptance Changes (F01–F18 from the C99 memory review)

Unless stated otherwise, Python (`chroma_lang/`, `c_vm/py_node.py`) and C99 (`c_vm/`) MUST reach the same decision. Diagnostic text may differ where noted; the shared case file `tests/v033_shared_cases.json` key `memory_acceptance_cases` records the expected decision of each VM.

### 9.1 Legacy HMAC key hex (F01)
- Every legacy HMAC secret in keyring `"keys"` MUST be a JSON string of non-empty, even-length hexadecimal (`[0-9a-fA-F]`), at most 512 hex characters (256 bytes). ASCII whitespace is NOT ignored.
- Otherwise the keyring is a hard load error in BOTH VMs: `KEYRING_LOAD_ERROR:BAD_LEGACY_KEY_HEX:<node>:<kid>`, printed on stderr, exit code 2.
- If such a secret is ever used for verification, it never verifies (`BAD_KEY_HEX`). An empty HMAC key never authenticates a frame.

### 9.2 Allocation failure (F02, F03, F18)
- A failed allocation in the C module decoder is reported as `CHRM_OUT_OF_MEMORY` (raised, exit 3), never a crash.
- A failed allocation in C JSON buffers, verifier tables, the PPMC model, or local policy loading (`policy.c`) ends the process with `out of memory` / `oom` on stderr and exit code 2. It never aborts with a signal, dereferences NULL, or returns a partially built result.
- Known limit: allocation failure inside OpenSSL (first-use initialization, Ed25519 signing) is outside CHROMA code; see Section 9.10.

### 9.3 Ed25519 signing failure (C)
- When the C VM cannot produce an Ed25519 signature (frame or endorse receipt) although the local node key is present, belongs to this node and is not revoked, it raises `ED25519_SIGN_FAILED:<node_id>` (status ERROR, exit 3, nothing signed or emitted).
- `NO_ACTIVE_KEY_FOR_NODE:<node_id>` is kept for a missing, mismatched or revoked local node key.

### 9.4 Non-UTF-8 JSON (F04)
- Every JSON file read by the VM (frame, S5 token, beliefs, approvals, keyring, node key, policy, replay store) MUST be valid UTF-8. Otherwise it is rejected before parsing: exit code 2, message `bad json <path>: ...` on stderr.

### 9.5 EXEC result size (F06)
- The default EXEC result is limited to 1 MiB (1,048,576 UTF-8 bytes). A larger result traps with `ERR_EXEC_RESULT_TOO_LARGE` (detail `EXEC` in C) and is not returned. The command itself has run, so `exec_log` records it. Python and C agree.

### 9.6 NUL (F10)
- `argv[0]` of an EXEC template containing U+0000 is rejected by static verification: `CONST[i]:CONTROL_CHAR_FORBIDDEN:CONTROL_CC_CHAR:U+0000`.
- An object key containing U+0000 is rejected in every JSON input. In a module, C reports `CHRM_BAD_CAP_JSON` / `CHRM_BAD_EXEC_JSON` and Python `CHRM_JSON_NUL_IN_KEY` (exit 3). In a frame or other JSON file, both report `bad json <path>: NUL in object key` and exit 2.

### 9.7 Executable name length (F11)
- The normalized executable basename (after NFKC and invisible-character stripping, drive and path removal, ADS split, trailing dot/space removal, before chained-extension stripping) MUST fit in 511 UTF-8 bytes.
- Longer names are rejected by static verification: `CONST[i]:EXEC_ARGV0_TOO_LONG` for the template and `CAP[i]:ALLOWLIST_NAME_TOO_LONG` for a capability allowlist entry. Names of exactly 511 bytes are not rejected by this rule.

### 9.8 Embedded JSON depth (F15)
- The JSON parser accepts at most 200 container levels. JSON embedded in a module (capability or EXEC template) is wrapped by 3 more container levels inside a freeze frame.
- An embedded JSON value with 198 or fewer container levels is accepted; 199 or more is rejected at module load (C: `CHRM_BAD_CAP_JSON` / `CHRM_BAD_EXEC_JSON`; Python: `CHRM_JSON_TOO_DEEP`; exit 3). A capability object counts as one level, so a capability whose extra field holds 197 nested arrays (198 levels) is accepted and its emitted frame can be thawed; 198 nested arrays (199 levels) is rejected.

### 9.8.1 JSON document depth, one rule (v0.3.5, replaces the v0.3.4 frame rule)
- Every JSON document read by either VM (freeze frame, S5 token, exec approval, keyring, node key, policy, beliefs, replay store, DTN envelope) MUST have at most 200 container levels. The root container is level 1; only arrays and objects count, and a scalar adds nothing. A document with 201 or more container levels is refused.
- The refusal keeps the fail-closed form of the file type, with the same exit code on both VMs: frame, S5 token, exec approval, beliefs and (Python) keyring/node key files: `bad json <path>: ...`, exit 2 (C keyring `KEYRING_BAD_JSON`, C node key `NODE_KEY_BAD_JSON`, exit 2); policy `POLICY_LOAD_ERROR:BAD_JSON`, exit 2; replay store `REPLAY_STORE_ERROR:CORRUPT_JSON`, exit 3, and the store is left unchanged, never treated as empty or overwritten.
- JSON text so deep that the parser itself runs out of recursion is refused the same way.
- Python library calls apply the same rule to objects passed directly: `thaw_and_resume` refuses a too-deep frame (`FRAME_BAD_JSON:nesting too deep`), S5 token (`S5_TOKEN_BAD_JSON:nesting too deep`) or exec approval (`EXEC_APPROVAL_BAD_JSON:nesting too deep`) with `ChromaRuntimeError` before any replay-store write or EXEC; `run` refuses a too-deep exec approval the same way; `ChromaKeyring.from_hex_json_dict` (`KEYRING_BAD_JSON:nesting too deep`), `NodePolicy.from_dict` / `NodePolicy.load` (`POLICY_LOAD_ERROR:BAD_JSON:nesting too deep`) and `NodeIdentity.from_dict` / `from_json_file` (`NODE_KEY_BAD_JSON:nesting too deep`) refuse too-deep objects.
- A DTN envelope that is too deep is skipped by `recv_and_resume_hops_from_dtn` and never resumed.
- The embedded limit is unchanged: JSON embedded in a module (capability or EXEC template) with 198 or fewer container levels is accepted, 199 or more is refused at module load.
- Objects handed straight to the Python library (added after review of v0.3.5):
  - A `ChromaFreezeFrame` object passed to `thaw_and_resume` is checked as its JSON document form (`to_dict`): the root object is level 1, `stack`, `regs` and `node_sig` are level 2, and so on. More than 200 container levels is refused with `ChromaRuntimeError` `FRAME_BAD_JSON:nesting too deep`, after the replay-store health check and before content hashing, signature verification, any replay-store record or EXEC. The check builds a shallow dict of the document fields and walks it iteratively (no `dataclasses.asdict`, no recursion). `ChromaFreezeFrame.compute_content_sha256` applies the same check and raises the same error, because canonical JSON encoding is recursive.
  - A `ChromaModule` object passed to `run`, and `encode_module` / `ChromaModule.to_bytes`, apply the embedded limit to EXEC consts and caps: 198 or fewer container levels accepted, 199 or more refused with `ValueError` `CHRM_JSON_TOO_DEEP` (the same error `decode_module` raises for bytes), before static verification or EXEC.
  - A refused frame records 0 frames in the replay store; the store file may be created empty by the health check. A valid resume records 1 frame.
  - Other already-built objects cannot carry nested JSON: a `ChromaKeyring` instance holds only bytes keys, revocation ids and owner/node public keys (bytes); a `NodeIdentity` instance holds `node_id`, `key_id` and a private key; a `NodePolicy` instance holds strings, ints, booleans, tuples of strings and `CommandPolicy` entries whose fields are strings, ints, booleans and tuples of strings (fixed shape, at most 3 container levels). `ChromaFreezeFrame.to_dict` / `body_dict` only build shallow dicts and do not encode.
  - DTN: the channel reader (`night_agy_channel.read_records`) treats a line whose JSON is too deep for `json.loads` (RecursionError) as an invalid record (`JSON_TOO_DEEP`) instead of raising, so a too-deep envelope is skipped and later valid envelopes in the same file are still resumed.

### 9.9 Wire kind length (F17)
- A wire value `kind` MUST be shorter than 16 UTF-8 bytes (C stores it in `char kind[16]`). A longer kind is rejected with `VALUE_BAD_COLOR_OR_KIND`. `color` stays restricted to integers 0..3.

### 9.10 Known limits added by the memory port
- Under injected allocation failure, OpenSSL may abort (`crypto/threads_pthread.c` assertion during first-use initialization) or hang (inside `pthread_once` of OpenSSL initialization). These are outside CHROMA code. When OpenSSL signing fails without aborting, CHROMA refuses with `ED25519_SIGN_FAILED` (fail closed).

## Adapter Migration Checklist (v0.3.2 -> v0.3.3)

1. Policies may use `"schema": "chroma-node-policy/0.3.3"` (both VMs accept `0.3`, `0.3.1`, `0.3.2`, `0.3.3`).
2. Policies allowing `sort`, `uniq`, `robocopy`, or `date` must set `"allow_command_launcher": true`.
3. Keyrings must not set `"revoked": null` (omit the key or pass `[]`) and revocation entries must be printable ASCII `0x21..0x7E`.
4. `v2:` HMAC endorse receipts are no longer accepted under `allow_legacy_hmac`; use `v3:` Ed25519 receipts.
5. EXEC template constants (`cmd_tpl[1:]`) that are paths are now checked and rewritten to canonical absolute paths; owner `exec_approval` tokens must bind the final rewritten `argv`.
6. Receiving nodes whose own local key is revoked now fail immediately at thaw with `LOCAL_NODE_KEY_REVOKED:<node_id>` before any `EXEC`.
7. Legacy HMAC keyring secrets must be strict non-empty even-length hex, at most 512 hex chars (Section 9.1).
8. EXEC results above 1 MiB trap with `ERR_EXEC_RESULT_TOO_LARGE`; executable names above 511 bytes, NUL in argv[0] or in object keys, kinds of 16+ bytes and embedded JSON deeper than 198 levels are rejected (Section 9).


## v0.3.6 — Input File Type Rule (beliefs, exec approval, keyring, and the other JSON input files)

Python (`c_vm/py_node.py`, `chroma_lang/`) and C99 (`c_vm/`) MUST apply the same rule. Every refusal below happens while loading, before any bytecode runs, before any replay-store write and before any EXEC.

### Roots
- `--beliefs`: the root MUST be a JSON object. Any other root (null, integer, float, string, array, true, false) is refused: exit 2, stderr `bad json <path>: BELIEFS_NOT_OBJECT`.
- `--exec-approval`: the file is either one approval object, or a JSON array whose every element is an approval object (the array form is what the C VM already accepted and what existing tests write). Any other root, and an array containing a non-object element, is refused: exit 2, stderr `bad json <path>: EXEC_APPROVAL_NOT_OBJECT`. An empty array is an array of approval objects and means "no approvals".
- `--keyring`: the root MUST be a JSON object. Any other root is refused: exit 2, stderr `KEYRING_BAD_JSON`.
- `--policy`: a non-object root is refused: exit 2, `POLICY_LOAD_ERROR:BAD_JSON` (Python CLI used to print `POLICY_LOAD_ERROR:NOT_OBJECT`).
- `--node-key`: a non-object root is refused: exit 2, `NODE_KEY_BAD_JSON` (Python CLI used to print `NODE_KEY_NOT_OBJECT`).
- `--frame`: a non-object root is refused: exit 3, `FRAME_NOT_OBJECT` (unchanged).
- `--s5-token`: a token file whose content is not an object, including `null`, is refused: exit 3, `OWNER_APPROVAL_NOT_OBJECT`. Python used to treat a file containing `null` as a missing token (`S5_UNLOCK_TOKEN_REQUIRED`).
- `--seen` replay store: a non-object root is refused: exit 3, `REPLAY_STORE_ERROR:CORRUPT_JSON`, store left unchanged (Python used to print `REPLAY_STORE_ERROR:CORRUPT_NOT_OBJECT`).

### Keyring fields
A keyring object is in the structured form if it has any of `node_public_keys`, `keys`, `owner_public_keys`, `revoked`; otherwise it is the legacy flat form `{"node": {"kid": "hex"}}`.
- Structured form: if present, `node_public_keys`, `owner_public_keys` and `keys` MUST be JSON objects. `null`, `false`, `0`, `[]` and `""` are NOT treated as absent any more. Refusal: exit 2, `KEYRING_LOAD_ERROR:BAD_FIELD_TYPE`.
- Every value of `node_public_keys` and of `keys`, and every value of a legacy flat root, MUST be a JSON object (node -> key map). Otherwise exit 2, `KEYRING_LOAD_ERROR:BAD_FIELD_TYPE`.
- Every value inside a `node_public_keys` node map and inside `owner_public_keys` MUST be a string. Otherwise exit 2, `KEYRING_LOAD_ERROR:BAD_FIELD_TYPE`. A string that `bytes.fromhex` cannot decode to exactly 32 bytes is refused: exit 2, `KEYRING_LOAD_ERROR:BAD_PUBLIC_KEY_HEX:<node>:<kid>` (owner keys: `<node>` is `owner`). ASCII whitespace between byte pairs stays allowed, as `bytes.fromhex` allows it.
- Legacy secrets in `keys` and in the legacy flat form keep the v0.3.3 rule: exit 2, `KEYRING_LOAD_ERROR:BAD_LEGACY_KEY_HEX:<node>:<kid>`. The flat form is now checked too.
- `revoked` keeps Section 5: absent means `[]`; present and not an array, including `null`, is `KEYRING_LOAD_ERROR:BAD_REVOKED_LIST`; a non-conforming entry is `KEYRING_LOAD_ERROR:BAD_REVOCATION_ENTRY`.

### Shared cases
`tests/v036_filetype_cases.json` lists every case (file, position, value, expected accept/refuse and stable code). `tests/test_chroma_v036_file_types.py` runs the same table against the Python CLI and the C CLI.

## v0.3.6 — Windows port fixes (untested on Windows)
- Replay store paths, lock files, temp files and environment values use the wide-character Windows APIs and UTF-8, like Python.
- If `ReplaceFile` fails and the store file is missing while the temp file still exists, the temp file is moved into place instead of deleted (Python and C).
- Path conversion failures (too long, invalid UTF-8) are unresolvable, not "missing". `readlink` never returns a truncated target. Drive-relative `C:foo` and `C:` are refused as path hazards. No ANSI code-page fallback when decoding paths.
- The C VM and the ASan launcher read arguments from the UTF-16 command line. The launcher quotes arguments with the CommandLineToArgvW rules and fails if the command line does not fit.

## v0.3.7 — Weak Ed25519 Public Key Rule

Python (chroma_lang/) and C99 (c_vm/) MUST apply the same rule. Policy schema strings, frame, approval, receipt and keyring formats are unchanged.

### Definition
An Ed25519 public key is a 32-byte encoding. Let y be its low 255 bits, read little-endian (the sign bit, bit 255, is ignored). The key is **weak** if either:
- y >= p, where p = 2^255 - 19 (non-canonical encoding; the 19 values p .. p+18 fit in 255 bits), or
- y is the y coordinate of a point of small order (order dividing 8), for either sign bit.

The small-order y values, derived with curve arithmetic (8 torsion points, 5 distinct y), as encodings little-endian:
- 0000...0000 (y = 0, order 4)
- 0100...0000 (y = 1, identity)
- 26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05 (order 8)
- c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a (order 8)
- ecff...ff7f (y = p - 1, order 2)

Each with sign bit 0 or 1: 10 small-order encodings, plus 38 non-canonical encodings.

### Keyring load
- Every Ed25519 public key in node_public_keys and owner_public_keys is checked, including keys of nodes that are not used and keys listed in revoked.
- A weak key refuses the keyring: exit 2, stderr KEYRING_LOAD_ERROR:WEAK_PUBLIC_KEY:<node>:<kid>; for owner keys <node> is owner.
- The hex string is decoded as bytes.fromhex does (ASCII whitespace ignored), as for the v0.3.6 hex check.
- Precedence: the weak-key check is the last keyring check. Type errors, BAD_PUBLIC_KEY_HEX, revocation list errors and BAD_LEGACY_KEY_HEX keep their v0.3.6 behaviour and win over it. When several keys are weak, the reported one is the first in node_public_keys (nodes, then key ids, JSON order), then owner_public_keys. Duplicate JSON keys keep the last value, as before, and only that value is checked.
- Legacy HMAC secrets (keys and the legacy flat form) are not Ed25519 keys and are not affected.

### Defence in depth (Python library)
- ChromaKeyring(...) refuses weak owner or node public keys with ValueError("KEYRING_LOAD_ERROR:WEAK_PUBLIC_KEY:<node or owner>:<kid>").
- verify_node_ed25519_sig(pub, ...) returns False for a weak raw public key.
- verify_owner_approval(..., owner_public_keys=...) returns (False, "OWNER_APPROVAL_BAD_SIG", "", 0) for a weak raw owner key.
- In C, ed25519_verify_raw returns 0 for a weak public key, which covers frame signatures, endorse receipts and owner approvals.

### 32 bytes that are not a curve point
A canonical encoding (y < p) whose y is not a small-order y but for which no curve point exists keeps the v0.3.6 behaviour: it is accepted at keyring load. Signatures under such a key are verified by the crypto library as before. Refusing them would need a square test in both VMs and is not required to close the forgery found.

### Shared cases
tests/v037_weak_key_cases.json (444 cases, generated by tests/gen_v037_weak_key_cases.py) is run by tests/test_chroma_v037_weak_keys.py against the Python CLI and the C CLI.

## v0.3.8 — Destination-Enforced Permission, Per-File Signed Deletion, Strict Schema

Python (`chroma_lang/`) and C99 (`c_vm/`, new twin files `chroma_lang/guard.py` and `c_vm/guard.c`) MUST apply the same rules with the same error codes. Base: v0.3.7; every v0.3.7 guarantee stays in force unless superseded below. Source of the list: `chroma-v038-verificacao/RELATORIO-VERIFICACAO.md`, section 5 (items 1–11; item 12 = RT-08a/RT-09 left for Windows).

### Schema `chroma-node-policy/0.3.8` and unknown keys
- Accepted policy schemas: `chroma-node-policy/0.3`, `/0.3.1`, `/0.3.2`, `/0.3.3`, `/0.3.8`. `NodePolicy.to_dict()` now emits `/0.3.8`.
- Every schema now refuses unknown keys: a top-level key outside `schema node_id default allowed_commands max_boil_steps allowed_fs_scopes allowed_hop_targets allow_remember trusted_program_ids`, or a command key outside `arg_validators arg_provenances max_args allow_owner_approval allow_command_launcher`, is `POLICY_LOAD_ERROR:UNKNOWN_KEY:<key>` (exit 2). (v0.3.7 ignored unknown keys silently.)
- New keys exist only under schema `/0.3.8`; under older schemas they are unknown keys:
  - top level: `max_actions` — object command -> integer 0..1000000, command name `^[a-z0-9][a-z0-9_-]{0,63}$`; otherwise `POLICY_LOAD_ERROR:BAD_MAX_ACTIONS`.
  - per command: `require` (`{"owner_approval": bool, "beliefs": [non-empty strings]}`; unknown sub-key or bad type -> `POLICY_LOAD_ERROR:BAD_REQUIRE:<cmd>`; for a command that is not read-only, `owner_approval: false` -> `BAD_REQUIRE`), `require_content_binding` (bool; `false` for `rm` -> `POLICY_LOAD_ERROR:BAD_REQUIRE_CONTENT_BINDING:rm`), `allowed_flags` (list of strings starting with `-`), `arg_kinds` (list of `"path"`/`"literal"`).

### Item 1 — RT-03: empty or omitted lists deny
- `allowed_hop_targets` empty or omitted: every `HOP` is `ERR_LOCAL_POLICY_DENIED`.
- `allowed_fs_scopes` empty or omitted: an `EXEC` whose capability names an `fs_scope` is `ERR_LOCAL_POLICY_DENIED`. A policy that wants to allow hops or scopes must list them.

### Item 2 — RT-05: strict beliefs
- `QUERY_BELIEF` accepts only the strings `TRUE`/`FALSE`/`UNDEFINED` (ASCII, case-insensitive), NARS `[f, c]` and `{f_bps, c_bps}`. JSON `true`/`false`, integers and any other value give `UNDEFINED` in both VMs (C99 no longer maps bool/int 0..2 to truth values).

### Item 3 — Permission decided by the destination, with proof (and the owner's deletion rule)
- Read-only = command in `NON_LAUNCHER_COMMANDS`. Any other command (launcher, interpreter, writer) always needs a valid Ed25519 owner `exec_approval`, even when the argument validators pass; without it: `ERR_EXEC_PERMISSION`.
- Per-command `require.owner_approval: true` makes the owner signature mandatory for that command; `require.beliefs` lists atoms that must be exactly TRUE (string `TRUE`, or NARS with f >= 0.90 and c >= 0.80) at the moment of the `EXEC`, whether or not the program ran `QUERY_BELIEF`. Missing, `UNDEFINED`, boolean, numeric or any other value counts as no: `ERR_EXEC_PERMISSION`.
- (**Owner's rule (22/12/2026): every file deletion requires the owner's signature per file, bound to the SHA-256 of the content.** In v0.3.8:
  - the only deletion command is `rm`, one file per `EXEC` (otherwise `ERR_EXEC_DELETE_ONE_FILE`);
  - `rm` needs a `require` rule in the local policy (otherwise `ERR_LOCAL_POLICY_DENIED`), always needs the owner signature, and the signature must be a token `chroma-owner-approval/0.4` that signs the SHA-256 of that file (see item 5). No policy can switch this off;
  - other destructive commands (`rmdir unlink del erase rd shred truncate srm rimraf deltree rmtree remove-item ri mkfs format mv move ren rename cp copy xcopy robocopy rsync dd tee install ln find`) are always refused: `ERR_EXEC_DELETE_UNSUPPORTED`.
  - Consequence: no routine deletes a file on its own without a per-file approval.

### Item 4 — RT-01: argv[0] is a bare name
- `argv[0]` must match `^[a-z0-9][a-z0-9_-]{0,63}$`, checked in the compiler and in the static verifier of both VMs (`STATIC_VERIFY_FAILED` / `CONST[n]:EXEC_ARGV0_NOT_BARE_NAME`), after the older checks so their codes keep precedence. Uppercase names such as `CAT.EXE` are now refused.

### Item 5 — Content-bound approval
- New token schema `chroma-owner-approval/0.4` = 0.3 plus signed `targets`: non-empty list of `{"arg_index": i, "sha256": 64 lowercase hex}`, `1 <= i < argc`, no repeated index; bad `targets` -> `OWNER_APPROVAL_BAD_TARGETS`, missing -> `OWNER_APPROVAL_MISSING_FIELD:targets`. 0.4 is accepted only for `exec_approval`. It is signed under a new domain `chroma-owner-approval-v0.4|`.
- For `rm`, every path argument must be a regular file and must be signed (`OWNER_APPROVAL_CONTENT_BINDING_REQUIRED`). For other commands that are not read-only, or with `require_content_binding: true`, every path argument that exists and is not a directory must be signed.
- At check time the VM hashes the file (regular file only, no final symlink, no blocking on FIFO): not readable -> `OWNER_APPROVAL_TARGET_UNREADABLE`; different hash -> `OWNER_APPROVAL_TARGET_CONTENT_MISMATCH`. A token that signs an index that is not a path argument -> `OWNER_APPROVAL_BAD_TARGETS`.
- The signed targets are written to the `exec_log` entry (`approved_targets`) and passed to the exec handler, so a future executor can re-check them when it acts. The expected hash comes from the token, never from a host callback.

### Item 6 — Action limit
- Per program execution, across `HOP`: `rm` is limited to 1 unless the receiving node's local `max_actions.rm` says otherwise; other commands are limited only if local `max_actions` lists them. Over the limit: `ERR_EXEC_ACTION_LIMIT`.
- Only the accumulated counter `actions` lives in the signed frame body (written only when non-empty; keys bare names, values 1..1000000, otherwise `FRAME_BAD_ACTIONS`) and is restored on `thaw`. The limit `max_actions` is **local policy only** and does not travel inside the frame, so a sender cannot raise or override the destination's cap.

### State hash projection (`state_sha256`)
- `state_sha256` is the SHA-256 of canonical JSON over the 6-field execution projection: `program_id`, `bytecode_sha256`, `pc`, `boil_remaining`, `stack`, and `regs`.
- It intentionally excludes frame/host metadata (`actions`, `hop_count`, `source_node`, `target_node`, `frame_id`, timestamps, signatures, and local policy). Those fields are covered by the frame's `content_sha256` + Ed25519 `node_sig` and checked separately at `thaw` and `EXEC`.

### Items 7 and 8 — RT-02 / RT-10: flag table and path positionals inside the scope
- Built-in read-only commands have a fixed table of allowed short flags and value-taking flags (`guard.py`/`guard.c`). A flag not in the table, any long `--flag`, or a bad value is `ERR_EXEC_FLAG_DENIED`. `grep -R`, `ls -L`, `sha256sum -c` are refused this way. `rm` accepts no flags at all (no policy can add `-r`/`-f`).
- Commands outside the table accept only flags listed in `allowed_flags`.
- Short flags (`-x`, including combined short flags on custom commands) are strictly ASCII (`< 0x80`). Any short flag containing a non-ASCII character or byte is refused with `ERR_EXEC_FLAG_DENIED` in both Python and C99 (long `--...` flags are matched as full UTF-8 strings against `allowed_flags`).
- Every positional declared as a path (by position, `arg_kinds`; built-ins only tighten) is always resolved against the capability's absolute `fs_scope` root, existing or not, and rewritten to its canonical absolute path; outside or ambiguous -> `ERR_FS_SCOPE_VIOLATION`. `--opt=value` values of allowed flags are handled the same way. `-` means stdin except for `rm` and `ls`.
- Path argument count is capped at `GUARD_MAX_PATHS = 256` per `EXEC` in both Python and C99; passing 257 or more path arguments is refused with `ERR_EXEC_FLAG_DENIED` (`too many path args`).
- `ls` with no path, and `grep -r` with no path, are `ERR_EXEC_PATH_REQUIRED` (they would read the working directory).

### Item 9 — RT-06: frame-bound approval in a local run
- A local `run()` has no frame, so it only accepts tokens with `frame_id == ""` and `content_sha256 == ""`. A token bound to a frame gives `OWNER_APPROVAL_FRAME_MISMATCH` / `OWNER_APPROVAL_CONTENT_MISMATCH` (shown inside the detail of the refusal).

### Item 10 — RT-04: platform, not machine name
- Windows path handling is chosen only by the platform (`os.name == "nt"` in Python, `#ifdef _WIN32` in C). The node name `agy-junon` no longer changes path rules.

### Item 11 — RT-07, RT-08b, RT-08c
- RT-07: Python now refuses public keys that are not exactly 64 hex characters (spaces included): `KEYRING_LOAD_ERROR:BAD_PUBLIC_KEY:<node|owner>:<kid>`, after the weak-key check. (The weak-key check of v0.3.7 still decodes hex as `bytes.fromhex`.)
- RT-08b: owner approval with `issued_at_ms < 0` -> `OWNER_APPROVAL_BAD_TIMESTAMPS` in both VMs.
- RT-08c: the two integers of a v3 endorse receipt must match `^(0|[1-9][0-9]{0,14})$` in both VMs; `+1000`, ` 1000`, `01000` -> `ENDORSE_RECEIPT_BAD_BPB`.

### Compatibility changes
- Old policies without `allowed_hop_targets`/`allowed_fs_scopes` now deny hops/scopes; policies with unknown keys are refused. Test fixtures and differential harnesses of older versions were given explicit hop/scope lists or had expected results updated (listed in `RELATORIO-v0.3.8.md`).

### Known limits (v0.3.8)
- `EXEC` is still simulated by default: the VM writes `exec_log`; whatever acts on it (host) must re-check `approved_targets` and stay inside the scope. No real executor from the Antigravity code (E1–E16 of the verification report) was adopted.
- The VM checks the content hash at check time only. A change between the check and the host action (TOCTOU), hardlinks (RT-10/F4, declared limit), symlinks inside an intermediate directory, and races are the executor's job.
- The action counter is per execution and carried in the signed frame; it is not stored in the ReplayStore, so separate runs of the same program each start at zero, and parallel processes are not limited together.
- An old VM that ignores the `actions` frame field would not see the counter (bytecode carries no version mark).
- RT-08a (mixed slashes) and RT-09 (junction / `C:/`) are Windows-only and were not reproduced; they wait for a run on the Windows test host. Mac and Windows were not tested.
- Beliefs required by the policy are only as trustworthy as whoever writes the beliefs file; the proof is the owner signature.
