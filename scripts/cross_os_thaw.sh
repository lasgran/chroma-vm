#!/usr/bin/env bash
# One-command cross-OS thaw: a freeze frame produced and Ed25519-signed on Windows 11
# (real ffmpeg/ffprobe 9.0.2 video trim) is thawed on Linux by py_node.py, chroma_vm (C99)
# and chroma_vm_asan. Each engine must reproduce the reference state bit for bit, and a
# second thaw of the same frame against the same replay store must be refused (rc=3,
# FRAME_REPLAY_DETECTED).
set -u -o pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
D="$ROOT/examples/video-hop/cross-os"
EXPECT_STATE="8e0b9114fa7f9e935b92a04b680326c4446e987b63356c56916cb15ed870122c"
NOW_MS=1798060000090
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

if [ "$(uname -s)" = Darwin ]; then export ASAN_OPTIONS=detect_leaks=0:halt_on_error=1; else export ASAN_OPTIONS=detect_leaks=1:halt_on_error=1; fi
export UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1

for b in chroma_vm chroma_vm_asan; do
  [ -x "$ROOT/c_vm/$b" ] || { echo "missing $ROOT/c_vm/$b (run: make -C c_vm all chroma_vm_asan)"; exit 1; }
done

fail=0
check_out() { # $1 label, $2 output json
  python3 - "$1" "$2" "$EXPECT_STATE" <<'PY'
import json, sys
label, path, expect = sys.argv[1:4]
r = json.load(open(path))
ret = (r.get("return_value") or {}).get("payload")
ok = (r.get("status") == "HALTED" and r.get("pc") == 129 and r.get("boil_remaining") == 215
      and r.get("state_sha256") == expect and ret == "ok:night-box:verify_lnx(--,video-trim-job-ok)")
print(f"  {label}: status={r.get('status')} pc={r.get('pc')} boil_remaining={r.get('boil_remaining')} "
      f"state_sha256={r.get('state_sha256')} ret={ret} -> {'OK' if ok else 'MISMATCH'}")
sys.exit(0 if ok else 1)
PY
}

echo "== cross-OS thaw: Windows 11 signed frame -> Linux (py_node.py, chroma_vm, chroma_vm_asan) =="
for label in py_node chroma_vm chroma_vm_asan; do
  case $label in
    py_node) cmd=(python3 "$ROOT/c_vm/py_node.py") ;;
    *) cmd=("$ROOT/c_vm/$label") ;;
  esac
  seen="$WORK/seen_$label.json"; out="$WORK/out_$label.json"
  rm -f "$seen" "$seen.lock" "$out"
  "${cmd[@]}" thaw --node night-box \
    --frame "$D/leg2_win_to_night_REAL_FFMPEG.json" \
    --keyring "$D/keyring_public.json" \
    --policy "$D/policy_night_leg3.json" \
    --beliefs "$D/beliefs_night_leg3.json" \
    --now-ms "$NOW_MS" --seen "$seen" --out "$out" >"$WORK/$label.log" 2>&1
  rc=$?
  if [ $rc -ne 0 ] || [ ! -s "$out" ]; then echo "  $label: thaw failed rc=$rc"; cat "$WORK/$label.log"; fail=1; continue; fi
  check_out "$label thaw" "$out" || fail=1

  # replay: same frame, same replay store
  out2="$WORK/out_${label}_replay.json"; rm -f "$out2"
  "${cmd[@]}" thaw --node night-box \
    --frame "$D/leg2_win_to_night_REAL_FFMPEG.json" \
    --keyring "$D/keyring_public.json" \
    --policy "$D/policy_night_leg3.json" \
    --beliefs "$D/beliefs_night_leg3.json" \
    --now-ms "$NOW_MS" --seen "$seen" --out "$out2" >"$WORK/${label}_replay.log" 2>&1
  rc=$?
  if [ $rc -eq 3 ] && grep -q FRAME_REPLAY_DETECTED "$WORK/${label}_replay.log" "$out2" 2>/dev/null; then
    echo "  $label replay: rc=3 FRAME_REPLAY_DETECTED -> OK"
  else
    echo "  $label replay: expected rc=3 + FRAME_REPLAY_DETECTED, got rc=$rc"; cat "$WORK/${label}_replay.log"; fail=1
  fi
done

echo "== media files (SHA-256) =="
python3 - "$D" <<'PY' || fail=1
import hashlib, json, sys, pathlib
d = pathlib.Path(sys.argv[1])
ref = json.load(open(d / "verify_leg3_reference.json"))
ok = True
for name, key in (("orig.mp4", "win11_orig_sha256_after"), ("clip_cross_os.mp4", "win11_clip_sha256")):
    h = hashlib.sha256((d / name).read_bytes()).hexdigest()
    good = h == ref[key]
    ok &= good
    print(f"  {name}: {h} -> {'OK' if good else 'MISMATCH'}")
sys.exit(0 if ok else 1)
PY
if command -v ffprobe >/dev/null 2>&1; then
  probe="$(ffprobe -v error -protocol_whitelist file -show_entries stream=codec_name:format=duration -of csv=p=0 "$D/clip_cross_os.mp4" | tr '\n' ' ')"
  echo "  ffprobe clip_cross_os.mp4: $probe"
  case "$probe" in *h264*aac*|*aac*h264*) ;; *) echo "  ffprobe: unexpected streams"; fail=1 ;; esac
else
  echo "  ffprobe not installed: media probe skipped (SHA-256 check above still enforced)"
fi

[ $fail -eq 0 ] && echo "cross-OS thaw: PASS" || echo "cross-OS thaw: FAIL"
exit $fail
