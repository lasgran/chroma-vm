#!/usr/bin/env bash
# CHROMA v0.3.8 public verification:
#   (a) clean C99 build of chroma_vm and chroma_vm_asan with -std=c99 -Wall -Wextra -Werror
#   (b) full CHROMA test suite (Python VM + C99 + C99 ASan): unit tests, C99 regressions,
#       malformed corpus, PoCs, oracle parity, differential tests, Bi-OS hop, S5 unlock, DTN envelope
#   (c) one-command cross-OS thaw of the Windows 11 signed video frame on Linux
# Exit code 0 only if every stage passes.
set -u -o pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
fail=0

echo "######## (a) clean C99 build ########"
make -C c_vm clean >/dev/null
build_log="$(mktemp)"
make -C c_vm all chroma_vm_asan >"$build_log" 2>&1 || { cat "$build_log"; echo "BUILD FAILED"; exit 1; }
if grep -Eiq '(^|[^A-Za-z_-])(warning|error):' "$build_log"; then echo "compiler diagnostics:"; grep -Ei '(^|[^A-Za-z_-])(warning|error):' "$build_log"; fail=1; else echo "build OK, zero warnings"; fi
grep -E '^\S*(cc|gcc|clang)' "$build_log" | sed 's/^/  /'
rm -f "$build_log"
for b in chroma_vm chroma_vm_asan chroma_vm_hooks; do [ -x "c_vm/$b" ] || { echo "missing c_vm/$b"; fail=1; }; done

echo; echo "######## (b) CHROMA test suite ########"
if bash c_vm/run_all_tests.sh; then echo "test suite: PASS"; else echo "test suite: FAIL"; fail=1; fi

echo; echo "######## (c) cross-OS thaw (Windows 11 -> Linux) ########"
if bash scripts/cross_os_thaw.sh; then :; else fail=1; fi

echo
if [ $fail -eq 0 ]; then echo "verify_all: PASS"; else echo "verify_all: FAIL"; fi
exit $fail
