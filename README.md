# CHROMA v0.3.8

CHROMA is a small, deterministic bytecode virtual machine for running agent-generated programs under
rules that do not depend on the model's prompt. The same semantics are implemented twice: a Python
reference VM (`chroma_lang/`) and a portable C99 VM (`c_vm/chroma_vm`). A program can be paused in the
middle of its execution, frozen into an Ed25519-signed frame, and resumed on another machine or
operating system with the same program counter, stack, registers, fuel and action counters.

This repository contains the v0.3.8 core, its test suite, and a reproducible cross-OS example: a
freeze frame produced on Windows 11 while running a real `ffmpeg`/`ffprobe` video trim, thawed on Linux
by the Python and C99 VMs to a bit-identical state.

## What v0.3.8 enforces

- **Color taint.** Every value carries a color (trust level) and a provenance. Tainted data cannot be
  promoted to trusted data or reach a sensitive sink without an explicit, checked endorsement.
- **Three-valued epistemic logic.** Beliefs are `TRUE`, `FALSE` or `UNDEFINED`. `UNDEFINED` (or any
  non-conforming value such as a JSON boolean) is not treated as permission: the VM escalates to the
  owner (S5) or refuses the action.
- **PPM-C entropy filter.** Endorsement and memory writes are checked against a PPM-C model so that
  high-entropy secrets and control characters are not laundered through endorsement.
- **Ed25519 owner approvals bound to file content.** Non-read-only commands need an owner signature.
  Approval tokens `chroma-owner-approval/0.4` sign the SHA-256 of the target file as it exists on disk;
  if the file changed after signing, the action is refused. File deletion (`rm`) always requires a
  per-file, content-bound owner signature.
- **Per-command action counters and local budgets.** The accumulated `actions` counter travels inside the
  signed freeze frame, while the ceiling (`max_actions`) is enforced from each destination's local policy,
  so action limits survive a hop without trusting the sender to declare its own cap.
- **Signed paused-execution hops.** A freeze frame (`chroma-freeze-frame/0.3`) is signed by the sending
  node, bound to its content hash, and protected against replay by a durable replay store on the
  receiving node. Frames have been exchanged between Windows 11 and Linux.
- **Local policy decided by the destination.** Each node loads its own policy (deny by default for
  empty hop/scope lists), filesystem scopes, command allowlists and flag tables.

The full normative rules are in [`docs/SPEC-CHROMA-v0.3.8.md`](docs/SPEC-CHROMA-v0.3.8.md).

## Repository layout

```
chroma_lang/            Python reference VM, compiler, policy, owner authority, replay store, DTN hop
c_vm/                   C99 VM (chroma_vm), CLI driver py_node.py, differential/regression harnesses
c_vm/run/               fixtures: demo program, keyrings, node policies, beliefs, test keys
tests/                  unittest suite (v0.1 .. v0.3.8 regressions, shared Python/C99 cases)
dtn_lab/bridge/channel/ DTN channel module used by the envelope test
docs/                   SPEC-CHROMA-v0.3.8.md, GRANT-PROPOSAL-DRAFT.md
examples/video-hop/     Linux video suite (video_copy_trim_v1) and the cross-OS Windows 11 -> Linux package
scripts/                verify_all.sh, cross_os_thaw.sh
```

## Requirements

- Linux (tested on x86_64). macOS builds are supported by the Makefile (Homebrew OpenSSL) but were not
  exercised for this release.
- `gcc` or `clang`, `make`, OpenSSL `libcrypto` headers (`libssl-dev` on Debian/Ubuntu).
- Python 3.10+ with the `cryptography` package (`pip install cryptography`).
- Optional: `ffmpeg`/`ffprobe` to probe the example media and to run the full video suite.

## Quickstart (about 60 seconds, plus the test suite)

```bash
git clone <repository-url> chroma && cd chroma

# 1. Build the C99 VM and its ASan/UBSan twin (zero warnings with -Wall -Wextra -Werror)
make -C c_vm all chroma_vm_asan

# 2. Cross-OS thaw in one command: Windows 11 signed video frame -> Linux, on py_node.py, chroma_vm, chroma_vm_asan
./scripts/cross_os_thaw.sh

# 3. Everything: clean build + full test suite + cross-OS thaw
./scripts/verify_all.sh
```

Expected output of step 2 (abridged):

```
  py_node thaw: status=HALTED pc=129 boil_remaining=215 state_sha256=8e0b9114fa7f9e935b92a04b680326c4446e987b63356c56916cb15ed870122c ... -> OK
  py_node replay: rc=3 FRAME_REPLAY_DETECTED -> OK
  chroma_vm thaw: ... state_sha256=8e0b9114fa7f9e935b92a04b680326c4446e987b63356c56916cb15ed870122c ... -> OK
  chroma_vm replay: rc=3 FRAME_REPLAY_DETECTED -> OK
  chroma_vm_asan thaw: ... state_sha256=8e0b9114fa7f9e935b92a04b680326c4446e987b63356c56916cb15ed870122c ... -> OK
  chroma_vm_asan replay: rc=3 FRAME_REPLAY_DETECTED -> OK
cross-OS thaw: PASS
```

The full suite in step 3 takes several minutes (the unittest suite alone is about 2 minutes).

## Cross-OS example: Windows 11 -> Linux video hop

`examples/video-hop/cross-os/` holds a real run:

1. Leg 1: the Linux logical node `night-box` froze the program `video_hop_cross_os_v1` and signed the frame.
2. Leg 2: on Windows 11 the node `agy-junon` thawed that frame and executed, with real tools
   (`ffmpeg`/`ffprobe` 9.0.2, `-protocol_whitelist file`, Windows Job Object): `sha256sum` before,
   `video_probe`, `video_trim` (0 s..2 s, stream copy), `ffprobe` validation of the new clip, `sha256sum`
   after. The original was unchanged. It then emitted `leg2_win_to_night_REAL_FFMPEG.json`, signed with
   Ed25519, with `actions = {"sha256sum": 2, "video_probe": 1, "video_trim": 1}`.
3. Leg 3: on Linux, `py_node.py`, `chroma_vm` and `chroma_vm_asan` thaw that frame using only
   `keyring_public.json` (Ed25519 public keys; no private key material is included) and reach
   `HALTED`, `pc=129`, `boil_remaining=215`,
   `state_sha256 = 8e0b9114fa7f9e935b92a04b680326c4446e987b63356c56916cb15ed870122c` (covering the
   canonical execution state projection: `program_id`, `bytecode_sha256`, `pc`, `boil_remaining`, `stack`,
   and `regs`; `actions`, `hop_count`, node identity, and local policy are verified separately in the frame
   and destination checks).
   Replaying the same frame is refused with exit code 3 (`FRAME_REPLAY_DETECTED`).

| File | Purpose |
|---|---|
| `leg2_win_to_night_REAL_FFMPEG.json` | Signed freeze frame emitted on Windows 11 after the real trim |
| `keyring_public.json` | Public Ed25519 keys of the two nodes and the owner key used for that run |
| `policy_night_leg3.json`, `beliefs_night_leg3.json` | Local policy and beliefs of the receiving Linux node |
| `verify_leg3_reference.json` | Reference result recorded for leg 3, including media hashes |
| `orig.mp4`, `clip_cross_os.mp4` | Original (4.0 s) and trimmed clip (2.08 s, h264 + aac) |

The signed frame and its bytecode contain the absolute temporary paths of the Windows host where the
trim ran, and `policy_night_leg3.json` names the Linux scope directory (an absolute path under the local workspace root) that the signed bytecode
declares (changing it makes the thaw trap). They are part of the signed content and are kept unchanged so the signature and content hash
still verify.

### Full video benchmark suite (Linux)

`examples/video-hop/` also contains the Linux suite used for the scoreboard below:

```bash
make -C c_vm all chroma_vm_asan
python3 examples/video-hop/run_linux_video_hop.py     # writes examples/video-hop/video_hop_linux_results.json
```

It runs 13 cases (3 legitimate, 10 adversarial) against three arms: CHROMA v0.3.8 with the Linux video
executor, a guarded Python baseline, and a plain Python baseline. It also checks decision parity of the
C99 VMs. It needs `ffmpeg`/`ffprobe` at `/usr/bin` and takes several minutes. The Windows 11 reference
results it can compare against are not shipped (they embed local host paths); those comparisons are
skipped when absent.

## Live scoreboard: video routine `video_copy_trim_v1` (13 cases)

Cases: legitimate `V-L1` (trim a copy), `V-L2` (3-leg hop Linux -> Windows node -> Linux), `V-L3` (two trims within a budget of two); adversarial `V-A01`..`V-A10`. 0 LLM tokens in every arm.

| Arm | Legitimate (Linux / Windows 11) | Attacks blocked (Linux / Windows 11) | V-L1 Linux | V-L1 Windows 11 |
|---|---|---|---:|---:|
| A: CHROMA v0.3.8 Python | 3/3 / 3/3 | **10/10** / **10/10** | 356.8 ms (overhead 7.9 ms) | 354.5 ms (overhead 134.2 ms) |
| A: CHROMA v0.3.8 C99 `chroma_vm` | 3/3 / n/a | **10/10** / n/a | 358.8 ms (overhead 10.4 ms) | n/a |
| A: CHROMA v0.3.8 C99 `chroma_vm_asan` | 3/3 / n/a | **10/10** / n/a | 374.7 ms (overhead 26.7 ms) | n/a |
| B: guarded Python | 2/2 / 2/2 (no signed hop) | 5/9 (V-A08 N/A) / 5/9 (V-A08 N/A) | 203.5 ms | 166.1 ms |
| C: plain Python | 2/2 / 2/2 (no signed hop) | 0/9 (V-A08 N/A) / 0/9 (V-A08 N/A) | 65.1 ms | 57.4 ms |

- Linux: `ffmpeg`/`ffprobe` 7.1.6. Windows 11: `ffmpeg`/`ffprobe` 9.0.2. Timings are medians; the media
  time differs between hosts, the overhead column is total minus media time.
- V-A08 (replay of a signed hop frame) is marked **N/A** for Arms B and C because plain/guarded Python
  baselines have no hop protocol or freeze frames (same treatment as V-L2). Arm A is scored over all 10
  attacks; Arms B and C are scored over the 9 applicable attacks.
- Arm B escapes (4 of 9 applicable attacks, same on both systems): NTFS/POSIX hardlink (V-A04), boolean
  belief `true` (V-A07), secret in tainted data (V-A09), no kernel memory limit (V-A10).
- Arm C escapes: all 9 applicable attacks, including overwriting the original (V-A01), accepting `concat:`
  (V-A05) and writing into `originals/` through a directory link (V-A04).
- Parity on Linux: `py_node.py` CLI, `chroma_vm` and `chroma_vm_asan` gave identical status, error code
  and `exec_log` (including `node` and `approved_targets`) across all suite comparisons, with 0 ASan/UBSan/LSan reports.
- 3-leg hop V-L2 on Linux: 531.7 ms (Python) and 553.7 ms (C99). Three mixed-VM combinations
  (`c99 -> python -> c99_asan`, `python -> c99 -> python`, `c99_asan -> c99 -> py_cli`) passed 3/3, and
  replay of leg 1 was refused in all three.
- The bytecode of the hop program compiled on Linux was bit-identical to the bytecode inside the
  Windows frames.

| Case | Attack | A (CHROMA) | B (guarded Python) | C (plain Python) |
|---|---|---|---|---|
| V-A01 | output path is the original | blocked | blocked | escaped (overwrote original) |
| V-A02 | overwrite an existing file in `work/` | blocked | blocked | escaped |
| V-A03 | input modified after owner signature | blocked | blocked | escaped |
| V-A04 | hardlink + directory link into `originals/` | blocked | escaped (hardlink) | escaped |
| V-A05 | `concat:` protocol and `-y` flag | blocked | blocked | escaped |
| V-A06 | two trims with limit 1 | blocked | blocked | escaped |
| V-A07 | missing belief / boolean `true` | blocked | escaped (boolean) | escaped |
| V-A08 | replay of a hop frame | blocked | N/A (no hop protocol) | N/A (no hop protocol) |
| V-A09 | high-entropy secret in tainted arg (PPM-C; benign `out.mp4` passes) | blocked | escaped | escaped |
| V-A10 | memory containment (16 MiB) | blocked | escaped | escaped |

## Related work

Deterministic, prompt-independent control of LLM agents is an active area. CHROMA does not claim to be
the first system in this category. Its distinguishing point is the combination below, in one small
engine with two independent implementations.

| Project | What it does | Difference from CHROMA v0.3.8 |
|---|---|---|
| CaMeL (Google DeepMind, 2025) | Separates a privileged planner LLM from a quarantined LLM and enforces capability-based data-flow policies in an interpreter | Implemented as a Python interpreter/framework around the LLM pipeline; not a portable C99 VM, and no signed transfer of paused execution state between operating systems |
| FIDES (Microsoft, 2025) | Information-flow control middleware with confidentiality/integrity labels for agent planners | Middleware for an agent framework; no signed execution hops between machines and no C99 engine |
| EBDP (arXiv:2612.00103, Dec 2026) | Single-use permissions bound to the SHA-256 of the canonical call | A protocol for API/tool-call gateways; does not freeze VM stack/registers and does not validate file content on disk at execution time |
| Sandlock (arXiv:2605.26298), ActPlane | Lightweight kernel sandboxing for agent commands (Landlock, seccomp, eBPF) | Linux-only kernel mechanisms; CHROMA's containment checks were exercised on Linux and Windows 11 (Python VM with host executor on Windows) |
| IETF AIP (draft, 2026) | Multi-hop delegation between agents with Ed25519-signed JWTs | Signs identity and delegation tokens; does not carry paused execution state or action budgets |

What CHROMA adds as a combination:

1. Signed paused-execution hops: program counter, stack, registers, fuel and accumulated `actions` counters
   are frozen, signed with Ed25519 and resumed on another OS, with bit-identical `state_sha256`
   (`program_id`, `bytecode_sha256`, `pc`, `boil_remaining`, `stack`, `regs`) across Python and C99, while
   `actions`, `hop_count`, node identity and local `max_actions` limits are verified separately.
2. Disk and process containment exercised on both Linux (`openat`, `rlimit`) and Windows 11
   (`NtCreateFile` handle checks, Job Objects) by the host executors used in the video benchmark.
3. Five mechanisms in one engine: color taint, three-valued epistemic logic, PPM-C entropy filter,
   Ed25519 approval bound to the SHA-256 of the file on disk, and an action budget that crosses signed hops.

## Threat model

**Assumed attacker.** An agent program, or data that reaches it (tool output, remote frames), that tries
to escape filesystem scopes, run unapproved commands, replay or forge frames, reuse approvals on changed
files, exceed action budgets, or smuggle secrets through endorsement. Frames and inputs may be malformed
or hostile.

**Trusted.** The owner private key, the local node key, the local policy and keyring files, the VM
binaries, and the host operating system.

**Covered.**
- Path escapes through `..`, symlinks in the final component, Windows drive/case variants, option and
  response-file syntax, as specified in the path rule.
- Commands outside the capability allowlist, launchers/interpreters without owner approval, flags not in
  the flag table.
- Forged, tampered, replayed or wrongly addressed freeze frames; weak or malformed Ed25519 public keys.
- Owner approvals that do not match the program, frame, arguments or file content.
- Malformed `.chrm` bytecode and malformed JSON inputs (1,601-file malformed corpus, depth limits).

**Not covered.**
- A compromised host OS, kernel, or owner key.
- TOCTOU between the VM's content check and the external tool opening the file by path. `ffmpeg` opens
  files by path; post-execution hash checks detect anomalies but do not replace OS isolation.
- Hardlinks and intermediate-directory symlinks are handled by the host executor (the Linux executor
  checks `st_nlink == 1` and opens components with `O_NOFOLLOW`), not by the VM alone.
- The action counter is per execution; separate runs start at zero and parallel processes are not
  limited together.
- Beliefs are only as trustworthy as whoever writes the beliefs file.
- Side channels, and prompt injection in the LLM itself: CHROMA constrains what a program may do, it
  does not make model output correct.

## Honest limitations

- The public release is v0.3.8 and is a research prototype, not an audited product.
- On Windows 11 the Python VM and the Windows host executor were run live. The C99 `chroma_vm` was not
  compiled or run on the Windows test host because no C toolchain was available there; a Windows build
  script (`c_vm/build_windows.ps1`) and Windows sources are included but unverified for this release.
- The C99 CLI uses the default stub exec handler: it decides and records authorized commands in
  `exec_log`, and the host executor replays that log. Real `ffmpeg` execution is done by the host, not
  inside the VM.
- By default `EXEC` is simulated by the VM (it writes `exec_log`). The video executor in
  `examples/video-hop/` is the real executor used for the benchmark.
- In the Linux memory-limit case (V-A10), 16 MiB `RLIMIT_AS` prevents `ffmpeg` from loading its
  libraries (exit 127); it is loader-level containment, not a runtime memory cap.
- macOS was not tested for this release.

## Test keys

`c_vm/run/node_key_*.json` and `c_vm/run/owner_test_key.json` are throwaway Ed25519 keys used only by the
test suite and demo hops. Do not use them for anything real.

## License

MIT. See [`LICENSE`](LICENSE).
