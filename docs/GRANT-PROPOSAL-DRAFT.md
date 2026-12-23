# CHROMA: grant proposal draft (NLnet / Manifund)

Status: draft for adaptation. Adjust length, budget and format to the target call.

## Summary

CHROMA is a small deterministic bytecode VM, implemented independently in Python and portable C99, that
runs agent-generated programs under rules enforced outside the model's prompt. It combines color taint,
three-valued epistemic checks, a PPM-C entropy filter, Ed25519 owner approvals bound to the SHA-256 of
the file on disk, destination-enforced per-command action limits (`max_actions`) checked against signed
accumulated `actions` counters, and Ed25519-signed transfer of paused execution between machines and
operating systems.

## Problem

LLM agents increasingly run tools that touch files and processes. Prompt-level defenses fail when the
model is manipulated by untrusted content. Runtime defenses exist (capability interpreters,
information-flow middleware, kernel sandboxes, signed delegation tokens), but they are usually tied to
one framework or one operating system, and they do not carry the paused state of a running program
across machines with a verifiable, replay-protected handoff.

## Approach and architecture

- **Two implementations, one specification.** `chroma_lang/` (Python reference) and `c_vm/` (C99),
  checked against each other with shared case files, differential random programs and parity vectors.
- **Bytecode with static verification.** Programs are compiled to `.chrm` modules and verified before
  execution.
- **Policy at the destination.** Each node enforces its own local policy: command allowlists, flag
  tables, filesystem scopes, required owner approvals and beliefs, and action limits.
- **Signed freeze frames.** A paused VM state (program counter, stack, registers, fuel, and accumulated
  `actions` counter) is serialized, hashed and signed by the sending node. The receiver verifies the
  signature against its keyring, checks freshness, refuses replays through a durable replay store, and
  enforces its own local `max_actions` ceilings.
- **Host executors.** The VM decides and records authorized commands; a host executor performs real
  actions and re-checks scopes, links and content hashes. A real video executor (`ffmpeg`/`ffprobe`)
  was used for the benchmark.

## Milestones already demonstrated (v0.3.8)

All numbers below come from live runs on 2026-12-22.

- **Cross-OS signed hop with a real video task.** A freeze frame produced on Windows 11 after a real
  `ffmpeg`/`ffprobe` 9.0.2 trim was thawed on Linux by `py_node.py`, `chroma_vm` and `chroma_vm_asan`.
  All three reached `HALTED`, `pc=129`, `boil_remaining=215` and the same
  `state_sha256 = 8e0b9114fa7f9e935b92a04b680326c4446e987b63356c56916cb15ed870122c`. Replaying the frame
  was refused (exit code 3, `FRAME_REPLAY_DETECTED`). Reproducible with `./scripts/cross_os_thaw.sh`.
- **Video benchmark, 13 cases (3 legitimate, 10 adversarial).**

  | Arm | Legitimate | Attacks blocked |
  |---|---|---|
  | CHROMA v0.3.8 (Python on Windows 11 and Linux; C99 and C99 ASan on Linux) | 3/3 | 10/10 |
  | Guarded Python baseline | 2/2 (no signed hop) | 5/9 (V-A08 N/A) |
  | Plain Python baseline | 2/2 (no signed hop) | 0/9 (V-A08 N/A) |

  0 LLM tokens. V-A08 (signed hop frame replay) is marked N/A for baselines that have no hop protocol.
  V-L1 overhead on Linux: 7.9 ms (Python), 10.4 ms (C99). Python/C99/ASan decision parity matched across
  all suite comparisons, with 0 sanitizer reports.
- **Core test suite.** Python unittest suite, C99 regressions, a 1,601-file malformed bytecode corpus,
  proof-of-concept findings, PPM-C oracle parity and differential random programs, all run by
  `./scripts/verify_all.sh`.

## Related work

| Project | Focus | Gap CHROMA addresses |
|---|---|---|
| CaMeL (Google DeepMind, 2025) | Capability-based control/data-flow separation for agents | Python framework around the LLM pipeline; no portable C99 VM, no signed paused-state hops across OSes |
| FIDES (Microsoft, 2025) | Information-flow control labels for agent planners | Framework middleware; no signed hops, no C99 engine |
| EBDP (arXiv:2612.00103, Dec 2026) | Single-use permissions bound to the SHA-256 of a canonical call | Gateway protocol; no VM state freezing, no on-disk content check |
| Sandlock (arXiv:2605.26298), ActPlane | Kernel sandboxing (Landlock, seccomp, eBPF) | Linux only |
| IETF AIP (draft, 2026) | Multi-hop delegation with Ed25519 JWTs | Signs identity/delegation, not paused execution state or budgets |

CHROMA's contribution is the combination: signed paused-execution hops across Windows and Linux with
Python/C99 bit-identical state, containment exercised on both operating systems by host executors, and
the five enforcement mechanisms in one small engine.

## Proposed milestones (v0.4)

1. **Native C99 build on Windows.** Build and run `chroma_vm` natively on Windows 11 (MSVC or MinGW-w64
   with OpenSSL), then repeat the cross-OS hop with C99 on both ends and the Windows regression cases.
2. **Integration with a real video editor.** Drive a real editing workflow (timeline export / trim /
   concat through a video editor) through the CHROMA host executor, with content-bound approvals per
   output file, and publish the results.
3. **Close executor gaps.** Reduce the TOCTOU window for external tools where the platform allows it,
   and document the remaining limits.
4. **Packaging and documentation.** Release artifacts, English specification consolidation, reproducible
   benchmark scripts for third parties.

## Risks

- Research prototype: not independently audited.
- External tools open files by path, leaving a residual TOCTOU window.
- Windows C99 build depends on toolchain availability.

## Budget (to fill)

| Item | Effort | Cost |
|---|---|---|
| Native Windows C99 build and cross-OS C99 hops | | |
| Real video editor integration | | |
| Executor hardening and documentation | | |
| Total | | |
