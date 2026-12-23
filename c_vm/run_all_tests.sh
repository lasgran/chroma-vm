#!/usr/bin/env bash
# CHROMA v0.3 C99 twin VM: build (prod + ASan/UBSan + MinGW-w64), selftest (SHA-256/HMAC + Ed25519 RFC 8032 + PPM-C),
# Python & C99 security/parity/differential/PoC/Bi-OS hop/DTN suites.
set -u
set -o pipefail
cd "$(dirname "$0")"
SRC="sha256.c ppmc.c json_canon.c uni_norm.c chrm.c chrm_verify.c replay_store.c policy.c owner_ed25519.c chroma_rt.c chroma_exec.c chroma_vm.c chroma_win.c guard.c"
F="-std=c99 -Wall -Wextra -Werror"
LIBS="-lm -lcrypto"
fail=0
CC_EXTRA=""
LD_EXTRA=""
# Homebrew OpenSSL is keg-only on macOS. Linux keeps the previous gcc command line.
if [ "$(uname -s)" = Darwin ]; then
  OPENSSL_PREFIX="$(brew --prefix openssl@4 2>/dev/null || brew --prefix openssl@3 2>/dev/null || brew --prefix openssl 2>/dev/null || true)"
  if [ -n "$OPENSSL_PREFIX" ]; then
    CC_EXTRA="-I${OPENSSL_PREFIX}/include"
    LD_EXTRA="-L${OPENSSL_PREFIX}/lib"
  fi
fi

echo "== build production (gcc $F -O2 ... $LIBS) =="
gcc $F -O2 $CC_EXTRA -o chroma_vm $SRC $LIBS $LD_EXTRA 2>build_prod.log || { cat build_prod.log; exit 1; }
[ -s build_prod.log ] && { echo "warnings:"; cat build_prod.log; fail=1; } || echo "production build OK, zero warnings"

echo "== build sanitizer (gcc $F -O1 -g -fsanitize=address,undefined ... $LIBS) =="
gcc $F -O1 -g -fsanitize=address,undefined $CC_EXTRA -o chroma_vm_asan $SRC $LIBS $LD_EXTRA 2>build_asan.log || { cat build_asan.log; exit 1; }
[ -s build_asan.log ] && { echo "warnings:"; cat build_asan.log; fail=1; } || echo "sanitizer build OK, zero warnings"

if command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then
  echo "== Windows MinGW-w64 compile check (2b) =="
  mkdir -p /tmp/chroma_win_obj
  x86_64-w64-mingw32-gcc $F -O2 -c replay_store.c -o /tmp/chroma_win_obj/replay_store.o 2>build_win.log &&
  x86_64-w64-mingw32-gcc $F -O2 -c json_canon.c -o /tmp/chroma_win_obj/json_canon.o 2>>build_win.log &&
  x86_64-w64-mingw32-gcc $F -O2 -c policy.c -o /tmp/chroma_win_obj/policy.o 2>>build_win.log &&
  x86_64-w64-mingw32-gcc $F -O2 -c chrm.c -o /tmp/chroma_win_obj/chrm.o 2>>build_win.log || { cat build_win.log; fail=1; }
  [ -s build_win.log ] && { echo "win warnings:"; cat build_win.log; fail=1; } || echo "MinGW-w64 Windows compile check OK, zero warnings"
fi

# LeakSanitizer is not supported on Darwin; detect_leaks=1 aborts the ASan VM.
if [ "$(uname -s)" = Darwin ]; then
  export ASAN_OPTIONS=detect_leaks=0:halt_on_error=1
else
  export ASAN_OPTIONS=detect_leaks=1:halt_on_error=1
fi
export UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1
./chroma_vm selftest || fail=1
./chroma_vm_asan selftest || fail=1

echo; echo "== Python v0.3 full unittest suite (v0.1 + v0.2 hardening + v0.3 security F1..F10, 2a..2c, D1) =="
(cd .. && python3 -m unittest discover -s tests) || fail=1

echo; echo "== C99-RT-1..4 regressions + 1,601 malformed corpus on chroma_vm_asan =="
python3 regress_c99_rt.py ./chroma_vm_asan | tee run/regress_c99_rt_output.txt | grep -E "FAIL|corpus|FAILS" || fail=1

echo; echo "== 9 findings as raw .chrm/frames on Python v0.3 vs C99 v0.3 (ASan) =="
if (cd .. && python3 poc_c99_v02.py c_vm/chroma_vm_asan > poc_c99_v02_output.txt 2>&1); then
  tail -2 ../poc_c99_v02_output.txt
else
  tail -20 ../poc_c99_v02_output.txt
  fail=1
fi

echo; echo "== ENDORSE oracle parity (PPM-C windowed) =="
python3 oracle_parity_v02.py ./chroma_vm_asan || fail=1

echo; echo "== differential random programs =="
python3 difftest.py 11 800 || fail=1
python3 difftest_v02.py 2026 800 ./chroma_vm_asan > run/difftest_v02_output.txt || fail=1
tail -4 run/difftest_v02_output.txt
for s in 1 7 42 99 1234; do
  python3 difftest_v02.py $s 800 ./chroma_vm_asan > run/difftest_v02_seed$s.txt || fail=1
  echo "seed $s: $(tail -1 run/difftest_v02_seed$s.txt)"
done
python3 hopdiff_v02.py 5 150 ./chroma_vm_asan > run/hopdiff_v02_output.txt || fail=1
tail -1 run/hopdiff_v02_output.txt
python3 difftest_v038.py 6000000 1000 "$PWD/chroma_vm_asan" > run/difftest_v038_output.txt || fail=1
tail -2 run/difftest_v038_output.txt

NOW=1797805000000
K=run/keyring.json
KN=run/node_key_night.json
KA=run/node_key_agy.json
PN=run/policy_night.json
PA=run/policy_agy.json
rm -f run/seen_v3_*.json
echo; echo "== Bi-OS hop v0.3: C99 night-box -> Python agy-junon -> C99 night-box =="
./chroma_vm run --node night-box --node-key $KN --in run/audit_sync_v01.chrm --keyring $K --policy $PN --seen run/seen_v3_c1.json --boil 128 --beliefs run/beliefs_night.json --now-ms $NOW --frame-out run/v3_leg1_c.json --out run/v3_leg1_c_res.json
python3 py_node.py thaw --node agy-junon --node-key $KA --keyring $K --policy $PA --seen run/seen_v3_py2.json --frame run/v3_leg1_c.json --beliefs run/beliefs_agy.json --boil 128 --now-ms $((NOW+40)) --frame-out run/v3_leg2_py.json --out run/v3_leg2_py_res.json >/dev/null
./chroma_vm thaw --node night-box --node-key $KN --frame run/v3_leg2_py.json --keyring $K --policy $PN --seen run/seen_v3_c3.json --beliefs run/beliefs_night.json --boil 128 --now-ms $((NOW+85)) --out run/v3_leg3_c_res.json

echo "== reverse: Python night-box -> C99 agy-junon -> Python night-box =="
python3 py_node.py run --node night-box --node-key $KN --in run/audit_sync_v01.chrm --keyring $K --policy $PN --seen run/seen_v3_py1.json --boil 128 --beliefs run/beliefs_night.json --now-ms $NOW --frame-out run/v3_leg1_py.json --out run/v3_leg1_py_res.json >/dev/null
./chroma_vm thaw --node agy-junon --node-key $KA --frame run/v3_leg1_py.json --keyring $K --policy $PA --seen run/seen_v3_c2.json --beliefs run/beliefs_agy.json --boil 128 --now-ms $((NOW+40)) --frame-out run/v3_leg2_c.json --out run/v3_leg2_c_res.json
python3 py_node.py thaw --node night-box --keyring $K --policy $PN --seen run/seen_v3_py3.json --frame run/v3_leg2_c.json --beliefs run/beliefs_night.json --boil 128 --now-ms $((NOW+85)) --out run/v3_leg3_py_res.json >/dev/null

python3 - <<'PY' || fail=1
import json
res = {}
for label, fs in (('C->Py->C', ['run/v3_leg1_c_res.json','run/v3_leg2_py_res.json','run/v3_leg3_c_res.json']),
                  ('Py->C->Py', ['run/v3_leg1_py_res.json','run/v3_leg2_c_res.json','run/v3_leg3_py_res.json'])):
    res[label] = []
    for leg, f in enumerate(fs, 1):
        r = json.load(open(f))
        res[label].append((r['status'], r['pc'], r['boil_remaining'], r['state_sha256'], r['return_value']))
        print(f"{label} leg{leg}: {r['status']} pc={r['pc']} boil={r['boil_remaining']} state_sha256={r['state_sha256']}" + (f" ret={r['return_value']['payload']}" if r['return_value'] else ''))
assert res['C->Py->C'] == res['Py->C->Py'], "Bi-OS hop diverged!"
print('both directions bit-identical: True')
for f in ('run/v3_leg1_c.json', 'run/v3_leg2_py.json'):
    fr = json.load(open(f))
    assert fr['schema'] == 'chroma-freeze-frame/0.3', f"unexpected schema {fr['schema']}"
    print(f, fr['schema'])
PY

echo; echo "== S5 unlock single-use (Ed25519 OwnerAuthority) =="
./chroma_vm run --node night-box --node-key $KN --in run/audit_sync_v01.chrm --keyring $K --policy $PN --seen run/seen_v3_s5_run.json --boil 128 --beliefs run/beliefs_uncertain.json --now-ms $((NOW+200)) --frame-out run/v3_s5_c.json --out run/v3_s5_c_res.json
python3 - <<'PY' || fail=1
import sys, json
sys.path.insert(0, '..')
from chroma_lang import OwnerAuthority, ChromaFreezeFrame
ot = json.load(open('run/owner_test_key.json'))
owner = OwnerAuthority.from_private_hex(ot['key_id'], ot['private_hex'])
fr = json.load(open('run/v3_s5_c.json'))
tok = owner.approve_s5_unlock(ChromaFreezeFrame.from_dict(fr), now_ms=1797805000210)
json.dump(tok, open('run/v3_s5_token.json', 'w'))
PY
rm -f run/seen_s5_v3.json run/seen_s5_v3_py.json
./chroma_vm thaw --node night-box --node-key $KN --frame run/v3_s5_c.json --keyring $K --policy $PN --seen run/seen_s5_v3.json --beliefs run/beliefs_uncertain.json --boil 128 --now-ms $((NOW+250)) --out run/v3_s5_notoken.json || true
./chroma_vm thaw --node night-box --node-key $KN --frame run/v3_s5_c.json --s5-token run/v3_s5_token.json --keyring $K --policy $PN --seen run/seen_s5_v3.json --beliefs run/beliefs_uncertain.json --boil 128 --now-ms $((NOW+250)) --out run/v3_s5_resume_c.json
./chroma_vm_asan thaw --node night-box --node-key $KN --frame run/v3_s5_c.json --s5-token run/v3_s5_token.json --keyring $K --policy $PN --seen run/seen_s5_v3.json --beliefs run/beliefs_uncertain.json --boil 128 --now-ms $((NOW+250)) --out run/v3_s5_replay.json || true
python3 py_node.py thaw --node night-box --node-key $KN --frame run/v3_s5_c.json --s5-token run/v3_s5_token.json --keyring $K --policy $PN --seen run/seen_s5_v3_py.json --beliefs run/beliefs_uncertain.json --boil 128 --now-ms $((NOW+250)) --out run/v3_s5_resume_py.json >/dev/null
python3 - <<'PY' || fail=1
import json
r_no = json.load(open('run/v3_s5_notoken.json'))
r_c = json.load(open('run/v3_s5_resume_c.json'))
r_py = json.load(open('run/v3_s5_resume_py.json'))
r_rep = json.load(open('run/v3_s5_replay.json'))
assert r_no['raised'] and 'S5_UNLOCK_TOKEN_REQUIRED' in r_no['raised_msg']
assert r_c['status'] == 'HOP_OUT' and r_py['status'] == 'HOP_OUT' and r_c['state_sha256'] == r_py['state_sha256']
assert r_rep['raised'] and 'FRAME_REPLAY_DETECTED' in r_rep['raised_msg']
print('S5 Ed25519 single-use + replay block OK, bit-identical state_sha256:', r_c['state_sha256'])
PY

echo; echo "== DTN envelope (dtn_hop.py) with C99-generated v0.3 frame =="
(cd .. && python3 dtn_envelope_test_v02.py | tee dtn_envelope_test_v03_output.txt) || fail=1

echo; echo "== Parity vectors v0.3 =="
(cd .. && python3 demo_bios_hop.py | tail -5) || fail=1

echo; echo "run_all_tests done (fail=$fail)"
exit $fail
