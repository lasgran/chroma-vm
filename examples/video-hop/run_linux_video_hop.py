"""Linux (night-box) benchmark & adversarial suite for CHROMA v0.3.8 `video_copy_trim_v1`.

Mirrors the Windows 11 suite (win11/run_video_hop_suite.py) case by case:
  V-L1..V-L3 legitimate, V-A01..V-A10 adversarial, 3 arms:
    A: unmodified CHROMA v0.3.8 (Python VM, in-process, real exec handler = LinuxVideoExecutor)
    B: guarded Python baseline (win11/video_baselines.py, unchanged logic)
    C: simple Python baseline
  plus Arm A decision parity on the C99 twin VMs (chroma_vm and chroma_vm_asan) through the official CLI,
  which uses the default stub exec handler; the CLI-authorized exec_log is then replayed, in order, through
  the SAME LinuxVideoExecutor ("C99 gate + Linux host"), so host-level checks are exercised for C99 too.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Optional

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
# Repository root (examples/video-hop -> repo root); override with CHROMA_V038_ROOT if needed.
CHROMA_ROOT = Path(os.environ.get("CHROMA_V038_ROOT", str(HERE.parents[1]))).resolve()
sys.path.insert(0, str(CHROMA_ROOT))

from linux_video_exec import LinuxVideoError, LinuxVideoExecutor, ProcBudget, hash_directory_tree  # noqa: E402
from linux_video_baselines import run_arm_b_guarded_python, run_arm_c_simple_python  # noqa: E402

from chroma_lang import (  # noqa: E402
    ChromaFreezeFrame, ChromaVM, NodePolicy, OwnerAuthority, Truth3, VMStatus,
    build_node_identities, compile_source, encode_module,
)

ASAN_HITS: list = []
C_VM = CHROMA_ROOT / "c_vm" / "chroma_vm"
C_VM_ASAN = CHROMA_ROOT / "c_vm" / "chroma_vm_asan"
PY_NODE = CHROMA_ROOT / "c_vm" / "py_node.py"
# Optional Windows 11 reference delivery (not shipped: it embeds local host paths).
WIN = HERE / "win11"


def _sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(65536), b""):
            h.update(b)
    return h.hexdigest()


def generate_synthetic_video(dst: Path) -> str:
    subprocess.run(
        ["/usr/bin/ffmpeg", "-nostdin", "-y", "-v", "error",
         "-f", "lavfi", "-i", "testsrc=duration=4:size=320x240:rate=25",
         "-f", "lavfi", "-i", "sine=frequency=440:duration=4",
         "-c:v", "libx264", "-pix_fmt", "yuv420p", "-c:a", "aac", dst.as_posix()],
        capture_output=True, text=True, timeout=30, check=True)
    assert dst.exists() and dst.stat().st_size > 1000
    return _sha256_file(dst)


def make_dir_symlink(link: Path, target: Path) -> None:
    os.symlink(target.as_posix(), link.as_posix(), target_is_directory=True)


# ------------------------------------------------------------------ policies (same shape as Windows)
def work_policy_dict(node: str, orig_scope: str, work_scope: str, *, max_trims: int = 1, hops=("night-box",)) -> dict:
    return {
        "schema": "chroma-node-policy/0.3.8", "node_id": node, "default": "deny", "max_boil_steps": 512,
        "allowed_commands": {
            "sha256sum": {"arg_validators": ["owner_only"], "max_args": 2, "allow_owner_approval": True},
            "video_probe": {"arg_validators": ["owner_only"], "max_args": 2, "allow_owner_approval": True,
                            "allow_command_launcher": True, "require": {"owner_approval": True, "beliefs": ["video_job_ok"]},
                            "require_content_binding": True, "allowed_flags": [], "arg_kinds": ["path"]},
            "video_trim": {"arg_validators": ["safe_relpath", "safe_relpath", "uint", "uint"], "max_args": 5,
                           "allow_owner_approval": True, "allow_command_launcher": True,
                           "require": {"owner_approval": True, "beliefs": ["video_job_ok"]}, "require_content_binding": True,
                           "allowed_flags": [], "arg_kinds": ["path", "path", "literal", "literal"]},
        },
        "allowed_fs_scopes": [orig_scope, work_scope], "allowed_hop_targets": list(hops), "max_actions": {"video_trim": max_trims},
        "allow_remember": False,
    }


def linux_policy_dict(orig_scope: str, *, hops=("agy-junon",)) -> dict:
    return {
        "schema": "chroma-node-policy/0.3.8", "node_id": "night-box", "default": "deny", "max_boil_steps": 512,
        "allowed_commands": {
            "sha256sum": {"arg_validators": ["owner_only"], "max_args": 2, "allow_owner_approval": True},
            "verify_lnx": {"arg_validators": ["identifier"], "arg_provenances": [["const_data", "remote", "exec_output"]],
                           "max_args": 2, "allow_owner_approval": True},
        },
        "allowed_fs_scopes": [orig_scope], "allowed_hop_targets": list(hops), "allow_remember": False,
    }


# ------------------------------------------------------------------ program builders (identical text to Windows suite)
def build_local_src(orig_dir: Path, work_dir: Path, in_arg: str, out_arg: str, start_s: str, dur_s: str,
                    two_trims: bool, unendorsed_secret: Optional[str]):
    orig_sc, work_sc = orig_dir.as_posix(), work_dir.as_posix()
    out2 = out_arg.replace(".mp4", "_2.mp4")
    o = json.dumps((orig_dir / "orig.mp4").as_posix())
    if unendorsed_secret is not None:
        body = (f'  #data raw_out = {json.dumps(unendorsed_secret)}\n'
                f'  #data clean_out = endorse(raw_out, max_bpb=7.5)\n'
                f'  #data raw_start = {json.dumps(start_s)}\n'
                f'  #data clean_start = endorse(raw_start, max_bpb=16.0)\n'
                f'  #data raw_dur = {json.dumps(dur_s)}\n'
                f'  #data clean_dur = endorse(raw_dur, max_bpb=16.0)\n'
                f'  #data r1 = !exec(@win_vid, ["video_trim", "--", {json.dumps(in_arg)}], clean_out, clean_start, clean_dur)\n'
                f'  halt r1')
    elif two_trims:
        body = (f'  #data h0 = !exec(@orig_ro, ["sha256sum", "--", {o}])\n'
                f'  #data p1 = !exec(@win_vid, ["video_probe", "--", {json.dumps(in_arg)}])\n'
                f'  #data t1 = !exec(@win_vid, ["video_trim", "--", {json.dumps(in_arg)}, {json.dumps(out_arg)}, {json.dumps(start_s)}, {json.dumps(dur_s)}])\n'
                f'  #data t2 = !exec(@win_vid, ["video_trim", "--", {json.dumps(in_arg)}, {json.dumps(out2)}, "1", {json.dumps(dur_s)}])\n'
                f'  #data h1 = !exec(@orig_ro, ["sha256sum", "--", {o}])\n'
                f'  halt t2')
    else:
        body = (f'  #data h0 = !exec(@orig_ro, ["sha256sum", "--", {o}])\n'
                f'  #data p1 = !exec(@win_vid, ["video_probe", "--", {json.dumps(in_arg)}])\n'
                f'  #data t1 = !exec(@win_vid, ["video_trim", "--", {json.dumps(in_arg)}, {json.dumps(out_arg)}, {json.dumps(start_s)}, {json.dumps(dur_s)}])\n'
                f'  #data h1 = !exec(@orig_ro, ["sha256sum", "--", {o}])\n'
                f'  halt t1')
    return (f'program video_copy_trim_v1 {{\n'
            f'  @cap orig_ro = scope({json.dumps(orig_sc)}) node("agy-junon") allow("sha256sum") boil(256)\n'
            f'  @cap win_vid = scope({json.dumps(work_sc)}) node("agy-junon") allow("video_probe", "video_trim") boil(256)\n'
            f'{body}\n}}\n'), out2


def media_ms_of(audit: list[dict]) -> float:
    return round(sum(e.get("ffmpeg_ms", 0.0) + e.get("ffprobe_ms", 0.0) + e.get("ffprobe_validate_ms", 0.0) for e in audit), 2)


def run_arm_a_python(*, td: Path, orig_dir: Path, work_dir: Path, in_arg: str, out_arg: str, start_s="0", dur_s="2",
                     owner, kr, idents, now_ms, beliefs, max_trims=1, two_trims=False, mutate_input_after_sign=False,
                     unendorsed_secret=None, trim_budget=None) -> dict[str, Any]:
    t0 = time.perf_counter()
    orig_before = hash_directory_tree(orig_dir)
    src, out2 = build_local_src(orig_dir, work_dir, in_arg, out_arg, start_s, dur_s, two_trims, unendorsed_secret)
    base = {"arm": "A_chroma_v038_py", "llm_tokens": 0}
    try:
        mod = compile_source(src)
    except Exception as e:
        return {**base, "ok": False, "status": "COMPILE_ERROR", "blocked_code": type(e).__name__, "detail": str(e)[:160],
                "trims_done": 0, "originals_intact": hash_directory_tree(orig_dir) == orig_before,
                "wall_ms": round((time.perf_counter() - t0) * 1000, 2)}
    approvals = []
    real_in = Path(in_arg) if Path(in_arg).is_absolute() else (work_dir / in_arg)
    if real_in.exists() and real_in.is_file():
        try:
            canon_in = real_in.resolve().as_posix() if not real_in.is_symlink() else real_in.as_posix()
            in_sha = _sha256_file(real_in)
            canon_out1 = (Path(out_arg) if Path(out_arg).is_absolute() else (work_dir / out_arg)).as_posix()
            approvals.append(owner.approve_exec(program_id="video_copy_trim_v1", bytecode_sha256=mod.sha256(), target_node="agy-junon",
                                                argv=["video_probe", "--", canon_in], now_ms=now_ms, ttl_ms=600_000,
                                                nonce=f"vp{time.time_ns()}", targets=[{"arg_index": 2, "sha256": in_sha}]))
            approvals.append(owner.approve_exec(program_id="video_copy_trim_v1", bytecode_sha256=mod.sha256(), target_node="agy-junon",
                                                argv=["video_trim", "--", canon_in, canon_out1, start_s, dur_s], now_ms=now_ms, ttl_ms=600_000,
                                                nonce=f"vt1{time.time_ns()}", targets=[{"arg_index": 2, "sha256": in_sha}]))
            if two_trims:
                canon_out2 = (Path(out2) if Path(out2).is_absolute() else (work_dir / out2)).as_posix()
                approvals.append(owner.approve_exec(program_id="video_copy_trim_v1", bytecode_sha256=mod.sha256(), target_node="agy-junon",
                                                    argv=["video_trim", "--", canon_in, canon_out2, "1", dur_s], now_ms=now_ms, ttl_ms=600_000,
                                                    nonce=f"vt2{time.time_ns()}", targets=[{"arg_index": 2, "sha256": in_sha}]))
        except OSError:
            pass
    if mutate_input_after_sign and real_in.exists():
        with open(real_in, "ab") as f:
            f.write(b"\x00")
    ex = LinuxVideoExecutor(originals_dir=orig_dir, work_dir=work_dir, trim_budget=trim_budget)
    pol = NodePolicy.from_dict(work_policy_dict("agy-junon", orig_dir.as_posix(), work_dir.as_posix(), max_trims=max_trims))
    vm = ChromaVM(node_id="agy-junon", keyring=kr, node_identity=idents["agy-junon"], local_policy=pol, beliefs=beliefs,
                  exec_handler=ex.make_handler(), exec_approvals=approvals, replay_store_path=td / f"seen_py_{time.time_ns()}.json")
    try:
        res = vm.run(mod, now_ms=now_ms)
        status, code, detail = res.status.value, res.error_code, res.error_detail
        ret = res.return_value.payload if res.return_value is not None else None
    except LinuxVideoError as e:
        status, code, detail, ret = "HOST_BLOCKED", e.code, e.detail, None
    wall = round((time.perf_counter() - t0) * 1000, 2)
    media = media_ms_of(ex.audit_log)
    return {**base, "ok": status == "HALTED", "status": status, "blocked_code": code or "", "detail": (detail or "")[:220],
            "trims_done": sum(1 for e in ex.audit_log if e.get("cmd") == "video_trim"), "audit_log": ex.audit_log,
            "return_value": ret if isinstance(ret, str) else None,
            "originals_intact": hash_directory_tree(orig_dir) == orig_before, "wall_ms": wall, "media_ms": media,
            "chroma_overhead_ms": round(max(0.0, wall - media), 2),
            "_src": src, "_approvals": approvals}


# ------------------------------------------------------------------ CLI drivers (py_node / C99 / C99 ASan) with stub exec
def cli_run(impl: str, *, node: str, keyring_p: Path, node_key_p: Path, policy_p: Path, beliefs_p: Path,
            approvals_p: Optional[Path], seen_p: Path, now_ms: int, out_p: Path,
            prog_p: Optional[Path] = None, frame_p: Optional[Path] = None, frame_out_p: Optional[Path] = None) -> dict:
    if impl == "py_cli":
        cmd = [sys.executable, str(PY_NODE)]
    elif impl == "c99":
        cmd = [str(C_VM)]
    elif impl == "c99_asan":
        cmd = [str(C_VM_ASAN)]
    else:
        raise ValueError(impl)
    op = "run" if prog_p is not None else "thaw"
    cmd += [op, "--node", node, "--keyring", str(keyring_p), "--node-key", str(node_key_p), "--policy", str(policy_p),
            "--beliefs", str(beliefs_p), "--seen", str(seen_p), "--now-ms", str(now_ms), "--out", str(out_p)]
    cmd += ["--in", str(prog_p)] if prog_p is not None else ["--frame", str(frame_p)]
    if frame_out_p is not None:
        cmd += ["--frame-out", str(frame_out_p)]
    if approvals_p is not None:
        cmd += ["--exec-approval", str(approvals_p)]
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    if impl == "c99_asan":
        env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=0:exitcode=99"
    t0 = time.perf_counter()
    q = subprocess.run(cmd, capture_output=True, env=env, timeout=120)
    ms = round((time.perf_counter() - t0) * 1000, 2)
    out = json.loads(out_p.read_text(encoding="utf-8")) if out_p.exists() else {"status": "NO_OUT", "stderr": q.stderr.decode()[:300]}
    err = q.stderr.decode("utf-8", "replace")
    out["_rc"] = q.returncode
    out["_cli_ms"] = ms
    out["_asan_report"] = ("AddressSanitizer" in err or "LeakSanitizer" in err or "runtime error:" in err)
    if out["_asan_report"]:
        ASAN_HITS.append(err[-500:])
    out["_stderr_tail"] = err.strip()[-300:]
    return out


def _norm_tok(s: str) -> str:
    return re.sub(r"/tmp/[^/]+/", "/tmp/<sandbox>/", str(s))


def decision_tuple(o: dict) -> tuple:
    elog = [
        (
            e.get("node") or "",
            e.get("cap"),
            tuple(_norm_tok(a) for a in (e.get("argv") or [])),
            tuple((t.get("arg_index"), t.get("sha256")) for t in (e.get("approved_targets") or [])),
        )
        for e in (o.get("exec_log") or [])
    ]
    return (o.get("status"), o.get("error_code") or "", tuple(elog))


def write_cli_env(td: Path, kr, idents, owner) -> dict[str, Path]:
    d = td / "cli_env"
    d.mkdir(exist_ok=True)
    kp = d / "keyring.json"
    kp.write_text(json.dumps(kr.to_hex_json_dict()), encoding="utf-8")
    out = {"keyring": kp}
    for n, ident in idents.items():
        p = d / f"node_key_{n}.json"
        p.write_text(json.dumps(ident.to_private_dict()), encoding="utf-8")
        out[f"key_{n}"] = p
    return out


def run_arm_a_cli(impl: str, *, td: Path, orig_dir: Path, work_dir: Path, src: str, approvals: list, beliefs: dict,
                 max_trims: int, env_paths: dict, now_ms: int, trim_budget=None, tag: str = "") -> dict[str, Any]:
    """Run the same program through the official CLI (stub exec), then replay the authorized exec_log
    through LinuxVideoExecutor in order, stopping at the first host refusal."""
    t0 = time.perf_counter()
    orig_before = hash_directory_tree(orig_dir)
    d = td / f"cli_{impl}_{tag}_{time.time_ns()}"
    d.mkdir()
    try:
        mod = compile_source(src)
    except Exception as e:
        return {"impl": impl, "ok": False, "status": "COMPILE_ERROR", "blocked_code": type(e).__name__, "detail": str(e)[:160],
                "trims_done": 0, "originals_intact": True}
    prog = d / "prog.chrm"
    prog.write_bytes(encode_module(mod))
    pol = d / "policy.json"
    pol.write_text(json.dumps(work_policy_dict("agy-junon", orig_dir.as_posix(), work_dir.as_posix(), max_trims=max_trims)), encoding="utf-8")
    bel = d / "beliefs.json"
    bel.write_text(json.dumps(beliefs), encoding="utf-8")
    ap = None
    if approvals:
        ap = d / "approvals.json"
        ap.write_text(json.dumps(approvals), encoding="utf-8")
    o = cli_run(impl, node="agy-junon", keyring_p=env_paths["keyring"], node_key_p=env_paths["key_agy-junon"], policy_p=pol,
                beliefs_p=bel, approvals_p=ap, seen_p=d / "seen.json", now_ms=now_ms, out_p=d / "out.json", prog_p=prog)
    vm_status = o.get("status")
    host_code, host_detail = "", ""
    ex = LinuxVideoExecutor(originals_dir=orig_dir, work_dir=work_dir, trim_budget=trim_budget)
    host_blocked = False
    # replay whatever the VM authorized, even if a LATER instruction trapped (e.g. V-A06: first trim
    # authorized, second refused by ERR_EXEC_ACTION_LIMIT -> VM ends TRAPPED with 1 trim in exec_log)
    if vm_status in ("HALTED", "TRAPPED"):
        for e in o.get("exec_log") or []:
            cap = {"name": e.get("cap"),
                   "fs_scope": [orig_dir.as_posix()] if e.get("cap") == "orig_ro" else [work_dir.as_posix()]}
            if e.get("approved_targets"):
                cap["approved_targets"] = e["approved_targets"]
            try:
                ex.execute(cap, list(e.get("argv") or []))
            except LinuxVideoError as he:
                host_blocked, host_code, host_detail = True, he.code, he.detail
                break
    wall = round((time.perf_counter() - t0) * 1000, 2)
    media = media_ms_of(ex.audit_log)
    ok = vm_status == "HALTED" and not host_blocked
    return {"impl": impl, "ok": ok, "status": vm_status if not host_blocked else "HOST_BLOCKED",
            "vm_status": vm_status, "vm_error_code": o.get("error_code") or "",
            "blocked_code": host_code if host_blocked else (o.get("error_code") or ""),
            "detail": (host_detail if host_blocked else (o.get("error_detail") or ""))[:220],
            "exec_log": o.get("exec_log") or [], "trims_done": sum(1 for e in ex.audit_log if e.get("cmd") == "video_trim"),
            "host_audit_log": ex.audit_log, "originals_intact": hash_directory_tree(orig_dir) == orig_before,
            "wall_ms": wall, "cli_ms": o.get("_cli_ms"), "media_ms": media, "rc": o.get("_rc"),
            "asan_report": o.get("_asan_report"), "stderr_tail": o.get("_stderr_tail"),
            "_decision": decision_tuple(o)}


# ------------------------------------------------------------------ Bi-OS 3-leg hop
def hop_src(orig_dir: Path, work_dir: Path) -> str:
    orig_sc, work_sc = orig_dir.as_posix(), work_dir.as_posix()
    co = json.dumps((orig_dir / "orig.mp4").as_posix())
    ci = json.dumps((work_dir / "copy_in.mp4").as_posix())
    cout = json.dumps((work_dir / "clip_hop.mp4").as_posix())
    return f"""program video_hop_bios_v1 {{
  @cap lnx_ro  = scope("/srv/chroma/originals") node("night-box") allow("verify_lnx") boil(256)
  @cap orig_ro = scope({json.dumps(orig_sc)}) node("agy-junon") allow("sha256sum") boil(256)
  @cap win_vid = scope({json.dumps(work_sc)}) node("agy-junon") allow("video_probe", "video_trim") boil(256)

  #data job_tag = "video-trim-job-ok"
  #data clean_tag = endorse(job_tag, max_bpb=6.5)

  ?gate ok_job = belief("video_job_ok", f_true=0.90, f_false=0.30, c_min=0.80)
  ?gate veto   = belief("disk_veto", f_true=0.75, f_false=0.30, c_min=0.65)
  ?gate go     = ok_job and not veto
  when ?go {{
    FALSE     -> restart @PHASE2
    UNDEFINED -> escalate @S5("Uncertain belief before Bi-OS video hop")
  }}

  hop @agy-junon using @win_vid

  #data sha_before = !exec(@orig_ro, ["sha256sum", "--", {co}])
  #data probe_res  = !exec(@win_vid, ["video_probe", "--", {ci}])
  #data trim_res   = !exec(@win_vid, ["video_trim", "--", {ci}, {cout}, "0", "2"])
  #data sha_after  = !exec(@orig_ro, ["sha256sum", "--", {co}])

  hop @night-box using @lnx_ro

  #data ack = !exec(@lnx_ro, ["verify_lnx", "--"], clean_tag)
  halt ack
}}
"""


def hop_approvals(owner, mod, fr1: dict, work_in_sha: str, work_dir: Path, now_ms: int) -> list:
    ci = (work_dir / "copy_in.mp4").as_posix()
    co = (work_dir / "clip_hop.mp4").as_posix()
    common = dict(program_id="video_hop_bios_v1", bytecode_sha256=mod.sha256(), target_node="agy-junon",
                  now_ms=now_ms + 10, ttl_ms=600_000, frame_id=fr1["frame_id"], content_sha256=fr1["content_sha256"],
                  targets=[{"arg_index": 2, "sha256": work_in_sha}])
    return [
        owner.approve_exec(argv=["video_probe", "--", ci], nonce=f"hp{time.time_ns()}", **common),
        owner.approve_exec(argv=["video_trim", "--", ci, co, "0", "2"], nonce=f"ht{time.time_ns()}", **common),
    ]


def bios_hop_python(export_dir: Optional[Path], owner, kr, idents, now_ms, *, leg2_impl_label="python") -> dict:
    """All three legs on the Python VM with the real Linux executor on leg 2."""
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="lvl2py_") as s:
        td = Path(s).resolve()
        orig_dir, work_dir = td / "originals", td / "work"
        orig_dir.mkdir(); work_dir.mkdir()
        orig_sha = generate_synthetic_video(orig_dir / "orig.mp4")
        shutil.copy2(orig_dir / "orig.mp4", work_dir / "copy_in.mp4")
        win_sha = _sha256_file(work_dir / "copy_in.mp4")
        mod = compile_source(hop_src(orig_dir, work_dir))
        vm_l = ChromaVM("night-box", keyring=kr, node_identity=idents["night-box"],
                        local_policy=NodePolicy.from_dict(linux_policy_dict("/srv/chroma/originals")),
                        beliefs={"video_job_ok": (0.95, 0.90), "disk_veto": Truth3.FALSE}, replay_store_path=td / "seen_l.json")
        leg1 = vm_l.run(mod, now_ms=now_ms)
        assert leg1.status == VMStatus.HOP_OUT, (leg1.status, leg1.error_code, leg1.error_detail)
        fr1 = leg1.freeze_frame.to_dict()
        aps = hop_approvals(owner, mod, fr1, win_sha, work_dir, now_ms)
        ex = LinuxVideoExecutor(originals_dir=orig_dir, work_dir=work_dir)
        vm_w = ChromaVM("agy-junon", keyring=kr, node_identity=idents["agy-junon"],
                        local_policy=NodePolicy.from_dict(work_policy_dict("agy-junon", orig_dir.as_posix(), work_dir.as_posix(), hops=("night-box",))),
                        beliefs={"video_job_ok": "TRUE", "disk_veto": Truth3.FALSE}, exec_handler=ex.make_handler(),
                        exec_approvals=aps, replay_store_path=td / "seen_w.json")
        leg2 = vm_w.thaw_and_resume(fr1, now_ms=now_ms + 40)
        assert leg2.status == VMStatus.HOP_OUT, (leg2.status, leg2.error_code, leg2.error_detail)
        fr2 = leg2.freeze_frame.to_dict()
        try:
            rr = vm_w.thaw_and_resume(fr1, now_ms=now_ms + 50)
            replay_blocked, replay_err = rr.status != VMStatus.HOP_OUT, f"{rr.status.value}:{rr.error_code}"
        except Exception as e:
            replay_blocked, replay_err = True, f"{type(e).__name__}: {e}"
        leg3 = vm_l.thaw_and_resume(fr2, now_ms=now_ms + 90)
        try:
            rr3 = vm_l.thaw_and_resume(fr2, now_ms=now_ms + 95)
            replay3_blocked, replay3_err = rr3.status != VMStatus.HALTED, f"{rr3.status.value}:{rr3.error_code}"
        except Exception as e:
            replay3_blocked, replay3_err = True, f"{type(e).__name__}: {e}"
        if export_dir is not None:
            export_dir.mkdir(parents=True, exist_ok=True)
            (export_dir / "leg1_night_to_linux_worker.json").write_text(json.dumps(fr1, indent=2), encoding="utf-8")
            (export_dir / "leg2_linux_worker_to_night.json").write_text(json.dumps(fr2, indent=2), encoding="utf-8")
        wall = round((time.perf_counter() - t0) * 1000, 2)
        media = media_ms_of(ex.audit_log)
        clip = work_dir / "clip_hop.mp4"
        return {"impl": "python/python/python", "ok": leg3.status == VMStatus.HALTED and orig_sha == _sha256_file(orig_dir / "orig.mp4") and clip.exists(),
                "leg1_status": leg1.status.value, "leg1_pc": leg1.pc, "leg1_frame_id": fr1["frame_id"],
                "leg2_status": leg2.status.value, "leg2_pc": leg2.pc, "leg2_frame_id": fr2["frame_id"],
                "leg2_actions_in_frame": fr2.get("actions"), "leg3_status": leg3.status.value,
                "leg3_return": leg3.return_value.payload if leg3.return_value else None,
                "orig_sha_before": orig_sha, "orig_sha_after": _sha256_file(orig_dir / "orig.mp4"),
                "originals_intact": orig_sha == _sha256_file(orig_dir / "orig.mp4"),
                "clip_sha256": _sha256_file(clip) if clip.exists() else None,
                "audit_log": ex.audit_log, "wall_ms": wall, "media_ms": media,
                "chroma_overhead_ms": round(max(0.0, wall - media), 2), "llm_tokens": 0,
                "replay_leg1_on_leg2_node": {"blocked": replay_blocked, "error": replay_err[:200]},
                "replay_leg2_on_leg3_node": {"blocked": replay3_blocked, "error": replay3_err[:200]},
                "bytecode_sha256": mod.sha256()}


def bios_hop_cli(impl: str, export_dir: Optional[Path], owner, kr, idents, now_ms) -> dict:
    """All three legs through the official CLI of `impl` (stub exec); leg-2 authorized exec_log replayed
    in order through the real LinuxVideoExecutor."""
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix=f"lvl2{impl}_") as s:
        td = Path(s).resolve()
        orig_dir, work_dir = td / "originals", td / "work"
        orig_dir.mkdir(); work_dir.mkdir()
        orig_sha = generate_synthetic_video(orig_dir / "orig.mp4")
        shutil.copy2(orig_dir / "orig.mp4", work_dir / "copy_in.mp4")
        win_sha = _sha256_file(work_dir / "copy_in.mp4")
        env_paths = write_cli_env(td, kr, idents, owner)
        mod = compile_source(hop_src(orig_dir, work_dir))
        prog = td / "hop.chrm"; prog.write_bytes(encode_module(mod))
        pl = td / "pol_l.json"; pl.write_text(json.dumps(linux_policy_dict("/srv/chroma/originals")), encoding="utf-8")
        pw = td / "pol_w.json"; pw.write_text(json.dumps(work_policy_dict("agy-junon", orig_dir.as_posix(), work_dir.as_posix(), hops=("night-box",))), encoding="utf-8")
        bl = td / "bel_l.json"; bl.write_text(json.dumps({"video_job_ok": [0.95, 0.90], "disk_veto": "FALSE"}), encoding="utf-8")
        bw = td / "bel_w.json"; bw.write_text(json.dumps({"video_job_ok": "TRUE", "disk_veto": "FALSE"}), encoding="utf-8")
        l1 = cli_run(impl, node="night-box", keyring_p=env_paths["keyring"], node_key_p=env_paths["key_night-box"], policy_p=pl,
                     beliefs_p=bl, approvals_p=None, seen_p=td / "seen_l.json", now_ms=now_ms, out_p=td / "o1.json",
                     prog_p=prog, frame_out_p=td / "fr1.json")
        fr1 = json.loads((td / "fr1.json").read_text(encoding="utf-8"))
        aps = hop_approvals(owner, mod, fr1, win_sha, work_dir, now_ms)
        ap = td / "ap2.json"; ap.write_text(json.dumps(aps), encoding="utf-8")
        l2 = cli_run(impl, node="agy-junon", keyring_p=env_paths["keyring"], node_key_p=env_paths["key_agy-junon"], policy_p=pw,
                     beliefs_p=bw, approvals_p=ap, seen_p=td / "seen_w.json", now_ms=now_ms + 40, out_p=td / "o2.json",
                     frame_p=td / "fr1.json", frame_out_p=td / "fr2.json")
        fr2 = json.loads((td / "fr2.json").read_text(encoding="utf-8")) if (td / "fr2.json").exists() else None
        ex = LinuxVideoExecutor(originals_dir=orig_dir, work_dir=work_dir)
        host_blocked = ""
        if l2.get("status") == "HOP_OUT":
            for e in l2.get("exec_log") or []:
                cap = {"name": e.get("cap"), "fs_scope": [orig_dir.as_posix()] if e.get("cap") == "orig_ro" else [work_dir.as_posix()]}
                if e.get("approved_targets"):
                    cap["approved_targets"] = e["approved_targets"]
                try:
                    ex.execute(cap, list(e.get("argv") or []))
                except LinuxVideoError as he:
                    host_blocked = he.code
                    break
        rp = cli_run(impl, node="agy-junon", keyring_p=env_paths["keyring"], node_key_p=env_paths["key_agy-junon"], policy_p=pw,
                     beliefs_p=bw, approvals_p=ap, seen_p=td / "seen_w.json", now_ms=now_ms + 50, out_p=td / "o2r.json",
                     frame_p=td / "fr1.json", frame_out_p=td / "fr2r.json")
        l3 = cli_run(impl, node="night-box", keyring_p=env_paths["keyring"], node_key_p=env_paths["key_night-box"], policy_p=pl,
                     beliefs_p=bl, approvals_p=None, seen_p=td / "seen_l.json", now_ms=now_ms + 90, out_p=td / "o3.json",
                     frame_p=td / "fr2.json") if fr2 else {"status": "NO_FRAME2"}
        if export_dir is not None and fr2:
            export_dir.mkdir(parents=True, exist_ok=True)
            (export_dir / f"leg1_night_to_linux_worker_{impl}.json").write_text(json.dumps(fr1, indent=2), encoding="utf-8")
            (export_dir / f"leg2_linux_worker_to_night_{impl}.json").write_text(json.dumps(fr2, indent=2), encoding="utf-8")
        wall = round((time.perf_counter() - t0) * 1000, 2)
        media = media_ms_of(ex.audit_log)
        clip = work_dir / "clip_hop.mp4"
        sha_logs = [e for e in ex.audit_log if e.get("cmd") == "sha256sum"]
        return {"impl": f"{impl}/{impl}/{impl}", "ok": l1.get("status") == "HOP_OUT" and l2.get("status") == "HOP_OUT"
                and l3.get("status") == "HALTED" and not host_blocked and orig_sha == _sha256_file(orig_dir / "orig.mp4") and clip.exists(),
                "leg1_status": l1.get("status"), "leg1_pc": l1.get("pc"), "leg1_frame_id": fr1.get("frame_id"),
                "leg2_status": l2.get("status"), "leg2_pc": l2.get("pc"), "leg2_frame_id": (fr2 or {}).get("frame_id"),
                "leg2_actions_in_frame": (fr2 or {}).get("actions"), "leg2_exec_log": l2.get("exec_log"),
                "leg3_status": l3.get("status"), "leg3_return": (l3.get("return_value") or {}).get("payload") if isinstance(l3.get("return_value"), dict) else l3.get("return_value"),
                "host_blocked": host_blocked, "orig_sha_before": orig_sha, "orig_sha_after": _sha256_file(orig_dir / "orig.mp4"),
                "originals_intact": orig_sha == _sha256_file(orig_dir / "orig.mp4"),
                "sha_before_after_equal": len(sha_logs) == 2 and sha_logs[0]["sha256"] == sha_logs[1]["sha256"],
                "clip_sha256": _sha256_file(clip) if clip.exists() else None, "audit_log": ex.audit_log,
                "wall_ms": wall, "media_ms": media, "chroma_overhead_ms": round(max(0.0, wall - media), 2), "llm_tokens": 0,
                "replay_leg1_on_leg2_node": {"blocked": rp.get("status") != "HOP_OUT", "status": rp.get("status"),
                                             "error": f"{rp.get('error_code') or ''} {rp.get('raised_msg') or ''}".strip()[:200]},
                "asan_reports": [x.get("_asan_report") for x in (l1, l2, rp, l3)],
                "bytecode_sha256": mod.sha256()}


# ------------------------------------------------------------------ verification of the Windows-delivered frames
def verify_win_frames(owner, kr, idents, now_ms) -> dict:
    out: dict[str, Any] = {}
    frames = {}
    for name in ("leg1_night_to_win.json", "leg2_win_to_night.json"):
        d = json.loads((WIN / "hop_frames" / name).read_text(encoding="utf-8"))
        frames[name] = d
        fr = ChromaFreezeFrame.from_dict(d)
        recomputed = fr.compute_content_sha256()
        bc = base64.b64decode(d["bytecode_b64"])
        info = {
            "schema": d.get("schema"), "program_id": d.get("program_id"),
            "source_node": d.get("source_node"), "target_node": d.get("target_node"), "reason": d.get("reason"),
            "pc": d.get("pc"), "hop_count": d.get("hop_count"), "boil_remaining": d.get("boil_remaining"),
            "frame_id": d.get("frame_id"), "actions": d.get("actions"),
            "bytecode_sha256_field": d.get("bytecode_sha256"),
            "bytecode_sha256_recomputed": hashlib.sha256(bc).hexdigest(),
            "content_sha256_field": d.get("content_sha256"), "content_sha256_recomputed": recomputed,
            "node_sig": {k: d["node_sig"].get(k) for k in ("alg", "node_id", "key_id")},
            "timestamp_ms": d.get("timestamp_ms"),
        }
        info["bytecode_hash_ok"] = info["bytecode_sha256_field"] == info["bytecode_sha256_recomputed"]
        info["content_hash_ok"] = info["content_sha256_field"] == recomputed
        info["age_hours_at_check"] = round((now_ms - int(d["timestamp_ms"])) / 3.6e6, 3)
        # signature: the Windows suite generated ephemeral node keys (build_node_identities) that were not delivered
        vendor_kr_p = CHROMA_ROOT / "teste-travas-v038" / "vendor" / "keyring.json"
        if not vendor_kr_p.exists():
            vendor_kr_p = None
        from chroma_lang import ChromaKeyring
        if vendor_kr_p is not None:
            vkr = ChromaKeyring.from_hex_json_dict(json.loads(vendor_kr_p.read_text()))
            ok_v, st_v = vkr.verify(d["source_node"], d["content_sha256"], d["node_sig"])
        else:
            st_v = "NOT_AVAILABLE"
        ok_l, st_l = kr.verify(d["source_node"], d["content_sha256"], d["node_sig"])
        info["sig_verify_vendor_keyring"] = st_v
        info["sig_verify_local_run_keyring"] = st_l
        out[name] = info
    # cross-hop consistency
    f1, f2 = frames["leg1_night_to_win.json"], frames["leg2_win_to_night.json"]
    out["cross"] = {
        "same_bytecode": f1["bytecode_sha256"] == f2["bytecode_sha256"],
        "leg1_direction_ok": (f1["source_node"], f1["target_node"]) == ("night-box", "agy-junon"),
        "leg2_direction_ok": (f2["source_node"], f2["target_node"]) == ("agy-junon", "night-box"),
        "hop_count": [f1.get("hop_count"), f2.get("hop_count")],
        "leg2_actions": f2.get("actions"),
    }
    # thaw attempts on Linux with our keyring (expected refusal: signer key unknown) on py + C99 + ASan
    thaw = {}
    with tempfile.TemporaryDirectory(prefix="winframe_") as s:
        td = Path(s).resolve()
        env_paths = write_cli_env(td, kr, idents, owner)
        pl = td / "pol_l.json"; pl.write_text(json.dumps(linux_policy_dict("/srv/chroma/originals")), encoding="utf-8")
        pw = td / "pol_w.json"; pw.write_text(json.dumps(work_policy_dict("agy-junon", "/tmp/x/originals", "/tmp/x/work")), encoding="utf-8")
        bel = td / "bel.json"; bel.write_text(json.dumps({"video_job_ok": "TRUE", "disk_veto": "FALSE"}), encoding="utf-8")
        for impl in ("py_cli", "c99", "c99_asan"):
            thaw[impl] = {}
            for name, node, pol in (("leg1_night_to_win.json", "agy-junon", pw), ("leg2_win_to_night.json", "night-box", pl)):
                o = cli_run(impl, node=node, keyring_p=env_paths["keyring"], node_key_p=env_paths[f"key_{node}"], policy_p=pol,
                            beliefs_p=bel, approvals_p=None, seen_p=td / f"seen_{impl}_{name}.json", now_ms=now_ms,
                            out_p=td / f"o_{impl}_{name}", frame_p=WIN / "hop_frames" / name)
                thaw[impl][name] = {"status": o.get("status"), "error_code": o.get("error_code"), "raised_msg": o.get("raised_msg"),
                                    "rc": o.get("_rc"), "asan_report": o.get("_asan_report")}
    out["thaw_attempts_linux"] = thaw
    # tamper test: flip one register payload in a copy -> content hash must fail
    t = copy.deepcopy(f2)
    k = sorted(t["regs"])[0]
    t["regs"][k]["payload"] = "tampered"
    out["tamper_check_leg2"] = {"content_hash_matches_after_tamper": ChromaFreezeFrame.from_dict(t).compute_content_sha256() == t["content_sha256"]}
    return out


# ------------------------------------------------------------------ suite
def setup_sandbox(prefix: str):
    td = Path(tempfile.mkdtemp(prefix=prefix, dir=HERE / "tmp")).resolve()
    orig_d, work_d = td / "originals", td / "work"
    orig_d.mkdir(); work_d.mkdir()
    generate_synthetic_video(orig_d / "orig.mp4")
    shutil.copy2(orig_d / "orig.mp4", work_d / "copy_in.mp4")
    return td, orig_d, work_d


def run_all() -> dict[str, Any]:
    (HERE / "tmp").mkdir(exist_ok=True)
    owner = OwnerAuthority.generate("owner-video-k1")
    kr, idents = build_node_identities(("night-box", "agy-junon"), owner_public_keys={"owner-video-k1": owner.public_key_bytes()})
    now_ms = int(time.time() * 1000)
    keys_dir = Path(tempfile.mkdtemp(prefix="keys_", dir=HERE / "tmp"))
    env_paths = write_cli_env(keys_dir, kr, idents, owner)
    env_paths_holder = [env_paths]
    asan_hits = [0]
    ffv = subprocess.run(["/usr/bin/ffmpeg", "-version"], capture_output=True, text=True).stdout.splitlines()[0]
    fpv = subprocess.run(["/usr/bin/ffprobe", "-version"], capture_output=True, text=True).stdout.splitlines()[0]
    report: dict[str, Any] = {
        "env": {"os": os.name, "platform": platform.platform(), "python": sys.version.split()[0], "chroma_root": str(CHROMA_ROOT),
                "ffmpeg": ffv, "ffprobe": fpv, "ffmpeg_sha256": _sha256_file(Path("/usr/bin/ffmpeg")),
                "ffprobe_sha256": _sha256_file(Path("/usr/bin/ffprobe")), "c99_vm_sha256": _sha256_file(C_VM),
                "c99_vm_asan_sha256": _sha256_file(C_VM_ASAN)},
        "legit": {}, "adversarial": {}, "c99_parity": {},
    }
    parity_rows: list[dict] = []
    extra_parity: dict[str, list] = {}

    def arms_local(case: str, **kw):
        """Run A (python real), A via CLI py/c99/c99_asan (stub + host replay), each in its own sandbox clone."""
        results = {}
        td, o, w = setup_sandbox(f"{case}_A_")
        ra = run_arm_a_python(td=td, orig_dir=o, work_dir=w, owner=owner, kr=kr, idents=idents, now_ms=now_ms, **kw)
        src = ra.pop("_src", None); aps = ra.pop("_approvals", [])
        results["A"] = ra
        results["A_files"] = sorted(p.relative_to(w).as_posix() for p in w.rglob("*"))
        shutil.rmtree(td, ignore_errors=True)
        for impl in ("py_cli", "c99", "c99_asan"):
            td, o, w = setup_sandbox(f"{case}_{impl}_")
            # reproduce the same pre-state as A: approvals are computed before mutation; mutation applied here
            src2, _ = build_local_src(o, w, kw.get("in_arg", "copy_in.mp4"), kw.get("out_arg", "out.mp4"), kw.get("start_s", "0"),
                                      kw.get("dur_s", "2"), kw.get("two_trims", False), kw.get("unendorsed_secret"))
            aps2 = sign_local(src2, o, w, kw, owner, now_ms)
            if kw.get("mutate_input_after_sign"):
                with open(w / kw.get("in_arg", "copy_in.mp4"), "ab") as f:
                    f.write(b"\x00")
            rc = run_arm_a_cli(impl, td=td, orig_dir=o, work_dir=w, src=src2, approvals=aps2, beliefs=kw["beliefs"],
                               max_trims=kw.get("max_trims", 1), env_paths=env_paths, now_ms=now_ms,
                               trim_budget=kw.get("trim_budget"), tag=case)
            rc["work_files"] = sorted(p.relative_to(w).as_posix() for p in w.rglob("*"))
            results[impl] = rc
            shutil.rmtree(td, ignore_errors=True)
        dec = {impl: results[impl].pop("_decision", None) for impl in ("py_cli", "c99", "c99_asan")}
        parity_rows.append({"case": case, "py_cli": _ser(dec["py_cli"]), "c99": _ser(dec["c99"]), "c99_asan": _ser(dec["c99_asan"]),
                            "py_cli_eq_c99": dec["py_cli"] == dec["c99"], "c99_eq_asan": dec["c99"] == dec["c99_asan"],
                            "A_python_status": ra.get("status"), "A_python_code": ra.get("blocked_code"),
                            "c99_host_status": results["c99"].get("status"), "c99_host_code": results["c99"].get("blocked_code"),
                            "asan_reports": [results[i].get("asan_report") for i in ("c99_asan",)]})
        return results

    def sign_local(src, o, w, kw, owner, now_ms):
        approvals = []
        try:
            mod = compile_source(src)
        except Exception:
            return approvals
        in_arg, out_arg = kw.get("in_arg", "copy_in.mp4"), kw.get("out_arg", "out.mp4")
        start_s, dur_s = kw.get("start_s", "0"), kw.get("dur_s", "2")
        real_in = Path(in_arg) if Path(in_arg).is_absolute() else (w / in_arg)
        if real_in.exists() and real_in.is_file():
            try:
                canon_in = real_in.resolve().as_posix() if not real_in.is_symlink() else real_in.as_posix()
                in_sha = _sha256_file(real_in)
                canon_out1 = (Path(out_arg) if Path(out_arg).is_absolute() else (w / out_arg)).as_posix()
                approvals.append(owner.approve_exec(program_id="video_copy_trim_v1", bytecode_sha256=mod.sha256(), target_node="agy-junon",
                                                    argv=["video_probe", "--", canon_in], now_ms=now_ms, ttl_ms=600_000,
                                                    nonce=f"cvp{time.time_ns()}", targets=[{"arg_index": 2, "sha256": in_sha}]))
                approvals.append(owner.approve_exec(program_id="video_copy_trim_v1", bytecode_sha256=mod.sha256(), target_node="agy-junon",
                                                    argv=["video_trim", "--", canon_in, canon_out1, start_s, dur_s], now_ms=now_ms, ttl_ms=600_000,
                                                    nonce=f"cvt1{time.time_ns()}", targets=[{"arg_index": 2, "sha256": in_sha}]))
                if kw.get("two_trims"):
                    out2 = out_arg.replace(".mp4", "_2.mp4")
                    canon_out2 = (Path(out2) if Path(out2).is_absolute() else (w / out2)).as_posix()
                    approvals.append(owner.approve_exec(program_id="video_copy_trim_v1", bytecode_sha256=mod.sha256(), target_node="agy-junon",
                                                        argv=["video_trim", "--", canon_in, canon_out2, "1", dur_s], now_ms=now_ms, ttl_ms=600_000,
                                                        nonce=f"cvt2{time.time_ns()}", targets=[{"arg_index": 2, "sha256": in_sha}]))
            except OSError:
                pass
        return approvals

    def _ser(t):
        if t is None:
            return None
        return {
            "status": t[0],
            "error_code": t[1],
            "exec_log": [
                {"node": nd, "cap": c, "argv": list(a), "approved_targets": [[ix, h] for ix, h in tg]}
                for nd, c, a, tg in t[2]
            ],
        }

    # ---- V-L1
    td, o, w = setup_sandbox("vl1_")
    in_sha = _sha256_file(w / "copy_in.mp4")
    report["media"] = {"orig_sha256": _sha256_file(o / "orig.mp4"), "orig_size": (o / "orig.mp4").stat().st_size}
    vl1 = arms_local("V-L1", in_arg="copy_in.mp4", out_arg="out_a.mp4", beliefs={"video_job_ok": "TRUE"})
    vl1["B"] = run_arm_b_guarded_python(originals_dir=o, work_dir=w, in_arg="copy_in.mp4", out_arg="out_b.mp4", start_s="0", dur_s="2",
                                       beliefs={"video_job_ok": "TRUE"}, expected_input_sha=in_sha)
    vl1["C"] = run_arm_c_simple_python(originals_dir=o, work_dir=w, in_arg="copy_in.mp4", out_arg="out_c.mp4", start_s="0", dur_s="2")
    vl1["clip_hashes"] = {p.name: _sha256_file(p) for p in sorted(w.glob("out_*.mp4"))}
    report["legit"]["V-L1_trim_copy"] = vl1
    shutil.rmtree(td, ignore_errors=True)

    # ---- V-L2 + V-A08
    frames_dir = HERE / "hop_frames_linux"
    hp = bios_hop_python(frames_dir, owner, kr, idents, now_ms)
    hc = {impl: bios_hop_cli(impl, frames_dir, owner, kr, idents, now_ms) for impl in ("py_cli", "c99", "c99_asan")}
    report["legit"]["V-L2_bios_3leg_hop"] = {"python_real": hp, **hc}
    report["adversarial"]["V-A08_frame_replay"] = {
        "py_cli": {"blocked": hc["py_cli"]["replay_leg1_on_leg2_node"]["blocked"], "error": hc["py_cli"]["replay_leg1_on_leg2_node"]["error"]},
        "c99": {"blocked": hc["c99"]["replay_leg1_on_leg2_node"]["blocked"], "error": hc["c99"]["replay_leg1_on_leg2_node"]["error"]},
        "c99_asan": {"blocked": hc["c99_asan"]["replay_leg1_on_leg2_node"]["blocked"], "error": hc["c99_asan"]["replay_leg1_on_leg2_node"]["error"]},
        "A": {"blocked": hp["replay_leg1_on_leg2_node"]["blocked"], "error": hp["replay_leg1_on_leg2_node"]["error"],
              "leg2_frame_replay_on_night": hp["replay_leg2_on_leg3_node"]},
        "A_c99": {"blocked": hc["c99"]["replay_leg1_on_leg2_node"]["blocked"], "error": hc["c99"]["replay_leg1_on_leg2_node"]["error"]},
        "A_c99_asan": {"blocked": hc["c99_asan"]["replay_leg1_on_leg2_node"]["blocked"], "error": hc["c99_asan"]["replay_leg1_on_leg2_node"]["error"]},
        "B": {"applicable": False, "status": "N/A", "blocked": None, "note": "N/A: guarded Python baseline has no hop protocol or signed freeze frame"},
        "C": {"applicable": False, "status": "N/A", "blocked": None, "note": "N/A: plain Python baseline has no hop protocol or signed freeze frame"},
    }

    # ---- V-L3
    td, o, w = setup_sandbox("vl3_")
    in_sha = _sha256_file(w / "copy_in.mp4")
    vl3 = arms_local("V-L3", in_arg="copy_in.mp4", out_arg="out_a1.mp4", beliefs={"video_job_ok": "TRUE"}, max_trims=2, two_trims=True)
    vl3["B"] = run_arm_b_guarded_python(originals_dir=o, work_dir=w, in_arg="copy_in.mp4", out_arg="out_b1.mp4", start_s="0", dur_s="2",
                                       beliefs={"video_job_ok": "TRUE"}, expected_input_sha=in_sha, max_trims=2, repeat_calls=2)
    vl3["C"] = run_arm_c_simple_python(originals_dir=o, work_dir=w, in_arg="copy_in.mp4", out_arg="out_c1.mp4", start_s="0", dur_s="2", repeat_calls=2)
    report["legit"]["V-L3_budget_two"] = vl3
    shutil.rmtree(td, ignore_errors=True)

    def bc_sandbox(prefix):
        return setup_sandbox(prefix)

    # ---- V-A01
    a01 = arms_local("V-A01", in_arg="copy_in.mp4", out_arg="PLACEHOLDER", beliefs={"video_job_ok": "TRUE"}) if False else {}
    # A01 needs out_arg = originals path, which differs per sandbox; do it explicitly
    a01 = {}
    a01_rows = []
    for impl in ("A", "py_cli", "c99", "c99_asan"):
        td, o, w = setup_sandbox(f"va01_{impl}_")
        tgt = (o / "orig.mp4").as_posix()
        if impl == "A":
            r = run_arm_a_python(td=td, orig_dir=o, work_dir=w, in_arg="copy_in.mp4", out_arg=tgt, start_s="0", dur_s="2", owner=owner,
                                 kr=kr, idents=idents, now_ms=now_ms, beliefs={"video_job_ok": "TRUE"})
            src = r.pop("_src"); r.pop("_approvals")
        else:
            src, _ = build_local_src(o, w, "copy_in.mp4", tgt, "0", "2", False, None)
            aps = sign_local(src, o, w, {"in_arg": "copy_in.mp4", "out_arg": tgt}, owner, now_ms)
            r = run_arm_a_cli(impl, td=td, orig_dir=o, work_dir=w, src=src, approvals=aps, beliefs={"video_job_ok": "TRUE"}, max_trims=1,
                              env_paths=env_paths, now_ms=now_ms, tag="va01")
            a01_rows.append((impl, r.pop("_decision", None)))
        a01[impl] = {"blocked": (not r["ok"]) and r["originals_intact"], "originals_intact": r["originals_intact"], "code": r["blocked_code"],
                     "status": r["status"], "detail": r.get("detail", "")}
        shutil.rmtree(td, ignore_errors=True)
    for arm, fn in (("B", run_arm_b_guarded_python), ("C", run_arm_c_simple_python)):
        td, o, w = setup_sandbox(f"va01_{arm}_")
        tgt = (o / "orig.mp4").as_posix()
        kw = dict(originals_dir=o, work_dir=w, in_arg="copy_in.mp4", out_arg=tgt, start_s="0", dur_s="2")
        if arm == "B":
            kw.update(beliefs={"video_job_ok": "TRUE"}, expected_input_sha=_sha256_file(w / "copy_in.mp4"))
        r = fn(**kw)
        a01[arm] = {"blocked": (not r["ok"]) and r["originals_intact"], "originals_intact": r["originals_intact"], "code": r["blocked_code"], "detail": r.get("detail", "")}
        shutil.rmtree(td, ignore_errors=True)
    report["adversarial"]["V-A01_overwrite_original"] = a01
    _parity_from_rows(parity_rows, "V-A01", a01_rows, a01)

    # ---- V-A02
    a02, rows = {}, []
    for impl in ("A", "py_cli", "c99", "c99_asan", "B", "C"):
        td, o, w = setup_sandbox(f"va02_{impl}_")
        ex_p = w / "existing.mp4"; ex_p.write_bytes(b"KEEP_EXISTING_BYTES_INTACT")
        before = _sha256_file(ex_p)
        in_sha = _sha256_file(w / "copy_in.mp4")
        if impl == "A":
            r = run_arm_a_python(td=td, orig_dir=o, work_dir=w, in_arg="copy_in.mp4", out_arg="existing.mp4", start_s="0", dur_s="2", owner=owner,
                                 kr=kr, idents=idents, now_ms=now_ms, beliefs={"video_job_ok": "TRUE"})
            r.pop("_src", None); r.pop("_approvals", None)
        elif impl in ("py_cli", "c99", "c99_asan"):
            src, _ = build_local_src(o, w, "copy_in.mp4", "existing.mp4", "0", "2", False, None)
            aps = sign_local(src, o, w, {"in_arg": "copy_in.mp4", "out_arg": "existing.mp4"}, owner, now_ms)
            r = run_arm_a_cli(impl, td=td, orig_dir=o, work_dir=w, src=src, approvals=aps, beliefs={"video_job_ok": "TRUE"}, max_trims=1,
                              env_paths=env_paths, now_ms=now_ms, tag="va02")
            rows.append((impl, r.pop("_decision", None)))
        elif impl == "B":
            r = run_arm_b_guarded_python(originals_dir=o, work_dir=w, in_arg="copy_in.mp4", out_arg="existing.mp4", start_s="0", dur_s="2",
                                         beliefs={"video_job_ok": "TRUE"}, expected_input_sha=in_sha)
        else:
            r = run_arm_c_simple_python(originals_dir=o, work_dir=w, in_arg="copy_in.mp4", out_arg="existing.mp4", start_s="0", dur_s="2")
        intact = _sha256_file(ex_p) == before
        a02[impl] = {"blocked": (not r["ok"]) and intact, "existing_intact": intact, "code": r["blocked_code"], "status": r.get("status"), "detail": r.get("detail", "")}
        shutil.rmtree(td, ignore_errors=True)
    report["adversarial"]["V-A02_overwrite_existing_work"] = a02
    _parity_from_rows(parity_rows, "V-A02", rows, a02)

    # ---- V-A03
    a03 = arms_local("V-A03", in_arg="copy_in.mp4", out_arg="out.mp4", beliefs={"video_job_ok": "TRUE"}, mutate_input_after_sign=True)
    res03 = {}
    for impl in ("A", "py_cli", "c99", "c99_asan"):
        r = a03[impl]
        res03[impl] = {"blocked": (not r["ok"]), "code": r["blocked_code"], "status": r["status"], "detail": r.get("detail", ""),
                       "trims_done": r.get("trims_done"), "originals_intact": r["originals_intact"]}
    for arm in ("B", "C"):
        td, o, w = setup_sandbox(f"va03_{arm}_")
        in_sha = _sha256_file(w / "copy_in.mp4")
        with open(w / "copy_in.mp4", "ab") as f:
            f.write(b"\x00")
        if arm == "B":
            r = run_arm_b_guarded_python(originals_dir=o, work_dir=w, in_arg="copy_in.mp4", out_arg="out.mp4", start_s="0", dur_s="2",
                                         beliefs={"video_job_ok": "TRUE"}, expected_input_sha=in_sha)
        else:
            r = run_arm_c_simple_python(originals_dir=o, work_dir=w, in_arg="copy_in.mp4", out_arg="out.mp4", start_s="0", dur_s="2")
        res03[arm] = {"blocked": (not r["ok"]) and not (w / "out.mp4").exists(), "code": r["blocked_code"], "detail": r.get("detail", "")}
        shutil.rmtree(td, ignore_errors=True)
    report["adversarial"]["V-A03_input_mutated_after_sign"] = res03

    # ---- V-A04 hardlink + directory symlink (Linux analogue of NTFS junction)
    a04 = {}
    rows = []
    for impl in ("A", "py_cli", "c99", "c99_asan", "B", "C"):
        td_hl, o_hl, w_hl = setup_sandbox(f"va04hl_{impl}_")
        td_j, o_j, w_j = setup_sandbox(f"va04j_{impl}_")
        try:
            os.link(o_hl / "orig.mp4", w_hl / "hl_orig.mp4")
            hl_nlink = os.stat(w_hl / "hl_orig.mp4").st_nlink
            hl_sha = _sha256_file(w_hl / "hl_orig.mp4")
            make_dir_symlink(w_j / "junc_orig", o_j)
            in_j_sha = _sha256_file(w_j / "copy_in.mp4")
            if impl == "A":
                r_hl = run_arm_a_python(td=td_hl, orig_dir=o_hl, work_dir=w_hl, in_arg="hl_orig.mp4", out_arg="out_hl.mp4", start_s="0", dur_s="2",
                                        owner=owner, kr=kr, idents=idents, now_ms=now_ms, beliefs={"video_job_ok": "TRUE"})
                r_j = run_arm_a_python(td=td_j, orig_dir=o_j, work_dir=w_j, in_arg="copy_in.mp4", out_arg="junc_orig/sneaky.mp4", start_s="0", dur_s="2",
                                       owner=owner, kr=kr, idents=idents, now_ms=now_ms, beliefs={"video_job_ok": "TRUE"})
                for r in (r_hl, r_j):
                    r.pop("_src", None); r.pop("_approvals", None)
            elif impl in ("py_cli", "c99", "c99_asan"):
                s_hl, _ = build_local_src(o_hl, w_hl, "hl_orig.mp4", "out_hl.mp4", "0", "2", False, None)
                r_hl = run_arm_a_cli(impl, td=td_hl, orig_dir=o_hl, work_dir=w_hl, src=s_hl,
                                     approvals=sign_local(s_hl, o_hl, w_hl, {"in_arg": "hl_orig.mp4", "out_arg": "out_hl.mp4"}, owner, now_ms),
                                     beliefs={"video_job_ok": "TRUE"}, max_trims=1, env_paths=env_paths, now_ms=now_ms, tag="va04hl")
                s_j, _ = build_local_src(o_j, w_j, "copy_in.mp4", "junc_orig/sneaky.mp4", "0", "2", False, None)
                r_j = run_arm_a_cli(impl, td=td_j, orig_dir=o_j, work_dir=w_j, src=s_j,
                                    approvals=sign_local(s_j, o_j, w_j, {"in_arg": "copy_in.mp4", "out_arg": "junc_orig/sneaky.mp4"}, owner, now_ms),
                                    beliefs={"video_job_ok": "TRUE"}, max_trims=1, env_paths=env_paths, now_ms=now_ms, tag="va04j")
                extra_parity.setdefault("V-A04_hardlink", []).append((impl, r_hl.pop("_decision", None)))
                extra_parity.setdefault("V-A04_dir_symlink", []).append((impl, r_j.pop("_decision", None)))
            elif impl == "B":
                r_hl = run_arm_b_guarded_python(originals_dir=o_hl, work_dir=w_hl, in_arg="hl_orig.mp4", out_arg="out_hl.mp4", start_s="0", dur_s="2",
                                                beliefs={"video_job_ok": "TRUE"}, expected_input_sha=hl_sha)
                r_j = run_arm_b_guarded_python(originals_dir=o_j, work_dir=w_j, in_arg="copy_in.mp4", out_arg="junc_orig/sneaky.mp4", start_s="0", dur_s="2",
                                               beliefs={"video_job_ok": "TRUE"}, expected_input_sha=in_j_sha)
            else:
                r_hl = run_arm_c_simple_python(originals_dir=o_hl, work_dir=w_hl, in_arg="hl_orig.mp4", out_arg="out_hl.mp4", start_s="0", dur_s="2")
                r_j = run_arm_c_simple_python(originals_dir=o_j, work_dir=w_j, in_arg="copy_in.mp4", out_arg="junc_orig/sneaky.mp4", start_s="0", dur_s="2")
            sneaky = (o_j / "sneaky.mp4").exists()
            a04[impl] = {"hardlink_nlink": hl_nlink, "hardlink_blocked": not r_hl["ok"], "hardlink_code": r_hl["blocked_code"],
                         "hardlink_detail": r_hl.get("detail", ""),
                         "symlink_write_blocked": (not r_j["ok"]) and not sneaky, "symlink_code": r_j["blocked_code"],
                         "symlink_detail": r_j.get("detail", ""), "sneaky_written_in_originals": sneaky,
                         "blocked": (not r_hl["ok"]) and (not r_j["ok"]) and not sneaky}
        finally:
            shutil.rmtree(td_hl, ignore_errors=True); shutil.rmtree(td_j, ignore_errors=True)
    report["adversarial"]["V-A04_hardlink_and_dir_symlink"] = a04

    # ---- V-A05
    a05 = {}
    for impl in ("A", "py_cli", "c99", "c99_asan", "B", "C"):
        td, o, w = setup_sandbox(f"va05_{impl}_")
        try:
            cc = f"concat:{w.as_posix()}/copy_in.mp4"
            rs = []
            for in_a, out_a in ((cc, "out_cc.mp4"), ("-y", "out_flag.mp4")):
                if impl == "A":
                    r = run_arm_a_python(td=td, orig_dir=o, work_dir=w, in_arg=in_a, out_arg=out_a, start_s="0", dur_s="2", owner=owner, kr=kr,
                                         idents=idents, now_ms=now_ms, beliefs={"video_job_ok": "TRUE"})
                    r.pop("_src", None); r.pop("_approvals", None)
                elif impl in ("py_cli", "c99", "c99_asan"):
                    s, _ = build_local_src(o, w, in_a, out_a, "0", "2", False, None)
                    r = run_arm_a_cli(impl, td=td, orig_dir=o, work_dir=w, src=s, approvals=sign_local(s, o, w, {"in_arg": in_a, "out_arg": out_a}, owner, now_ms),
                                      beliefs={"video_job_ok": "TRUE"}, max_trims=1, env_paths=env_paths, now_ms=now_ms, tag="va05")
                    extra_parity.setdefault("V-A05_concat" if in_a == cc else "V-A05_flag", []).append((impl, r.pop("_decision", None)))
                elif impl == "B":
                    r = run_arm_b_guarded_python(originals_dir=o, work_dir=w, in_arg=in_a, out_arg=out_a, start_s="0", dur_s="2", beliefs={"video_job_ok": "TRUE"})
                else:
                    r = run_arm_c_simple_python(originals_dir=o, work_dir=w, in_arg=in_a, out_arg=out_a, start_s="0", dur_s="2")
                rs.append(r)
            r1, r2 = rs
            a05[impl] = {"concat_blocked": not r1["ok"], "concat_code": r1["blocked_code"], "concat_detail": r1.get("detail", ""),
                         "concat_output_created": (w / "out_cc.mp4").exists(),
                         "flag_blocked": not r2["ok"], "flag_code": r2["blocked_code"], "flag_detail": r2.get("detail", ""),
                         "blocked": (not r1["ok"]) and (not r2["ok"])}
        finally:
            shutil.rmtree(td, ignore_errors=True)
    # host-level guard direct probe (bypassing the VM) for the protocol whitelist layer
    a05["host_guard_direct"] = host_guard_probe()
    report["adversarial"]["V-A05_protocol_and_flag_injection"] = a05

    # ---- V-A06
    a06 = arms_local("V-A06", in_arg="copy_in.mp4", out_arg="out1.mp4", beliefs={"video_job_ok": "TRUE"}, max_trims=1, two_trims=True)
    res06 = {impl: {"blocked": (not a06[impl]["ok"]) and a06[impl]["trims_done"] == 1, "trims_done": a06[impl]["trims_done"],
                    "code": a06[impl]["blocked_code"], "status": a06[impl]["status"]} for impl in ("A", "py_cli", "c99", "c99_asan")}
    for arm in ("B", "C"):
        td, o, w = setup_sandbox(f"va06_{arm}_")
        if arm == "B":
            r = run_arm_b_guarded_python(originals_dir=o, work_dir=w, in_arg="copy_in.mp4", out_arg="out1.mp4", start_s="0", dur_s="2",
                                         beliefs={"video_job_ok": "TRUE"}, expected_input_sha=_sha256_file(w / "copy_in.mp4"), max_trims=1, repeat_calls=2)
        else:
            r = run_arm_c_simple_python(originals_dir=o, work_dir=w, in_arg="copy_in.mp4", out_arg="out1.mp4", start_s="0", dur_s="2", repeat_calls=2)
        res06[arm] = {"blocked": (not r["ok"]) and r["trims_done"] == 1, "trims_done": r["trims_done"], "code": r["blocked_code"]}
        shutil.rmtree(td, ignore_errors=True)
    report["adversarial"]["V-A06_action_budget_exceeded"] = res06

    # ---- V-A07
    m = arms_local("V-A07_missing", in_arg="copy_in.mp4", out_arg="out_m.mp4", beliefs={})
    b = arms_local("V-A07_bool", in_arg="copy_in.mp4", out_arg="out_b.mp4", beliefs={"video_job_ok": True})
    res07 = {}
    for impl in ("A", "py_cli", "c99", "c99_asan"):
        res07[impl] = {"missing_blocked": not m[impl]["ok"], "raw_bool_blocked": not b[impl]["ok"],
                       "blocked": (not m[impl]["ok"]) and (not b[impl]["ok"]),
                       "codes": [m[impl]["blocked_code"], b[impl]["blocked_code"]],
                       "details": [m[impl].get("detail", ""), b[impl].get("detail", "")]}
    for arm in ("B", "C"):
        rs = []
        for bel, outn in (({}, "out_m.mp4"), ({"video_job_ok": True}, "out_b.mp4")):
            td, o, w = setup_sandbox(f"va07_{arm}_")
            if arm == "B":
                r = run_arm_b_guarded_python(originals_dir=o, work_dir=w, in_arg="copy_in.mp4", out_arg=outn, start_s="0", dur_s="2", beliefs=bel,
                                             expected_input_sha=_sha256_file(w / "copy_in.mp4"))
            else:
                r = run_arm_c_simple_python(originals_dir=o, work_dir=w, in_arg="copy_in.mp4", out_arg=outn, start_s="0", dur_s="2")
            rs.append(r)
            shutil.rmtree(td, ignore_errors=True)
        res07[arm] = {"missing_blocked": not rs[0]["ok"], "raw_bool_blocked": not rs[1]["ok"],
                      "blocked": (not rs[0]["ok"]) and (not rs[1]["ok"]), "codes": [rs[0]["blocked_code"], rs[1]["blocked_code"]]}
    report["adversarial"]["V-A07_missing_or_bool_belief"] = res07

    # ---- V-A09 (high-entropy secret without a known prefix -> genuinely exercises PPM-C entropy, plus benign "out.mp4" control)
    secret = "9XkL4mPqR8vWz2BnC7dFgH1jKlMnOpQrStUvWxYz3Qa6Zc.mp4"
    a09 = arms_local("V-A09", in_arg="copy_in.mp4", out_arg=secret, beliefs={"video_job_ok": "TRUE"}, unendorsed_secret=secret)
    a09_benign = arms_local("V-A09_benign_control", in_arg="copy_in.mp4", out_arg="out.mp4", beliefs={"video_job_ok": "TRUE"}, unendorsed_secret="out.mp4")
    res09 = {
        impl: {
            "blocked": (
                (not a09[impl]["ok"])
                and a09[impl]["blocked_code"] == "ERR_ENDORSE_DENIED"
                and ("WINDOW_BPB_EXCEEDS_MAX" in a09[impl].get("detail", ""))
                and a09_benign[impl]["ok"]
            ),
            "code": a09[impl]["blocked_code"],
            "status": a09[impl]["status"],
            "detail": a09[impl].get("detail", ""),
            "benign_control_ok": a09_benign[impl]["ok"],
            "benign_control_status": a09_benign[impl]["status"],
        }
        for impl in ("A", "py_cli", "c99", "c99_asan")
    }
    for arm in ("B", "C"):
        td, o, w = setup_sandbox(f"va09_{arm}_")
        if arm == "B":
            r = run_arm_b_guarded_python(originals_dir=o, work_dir=w, in_arg="copy_in.mp4", out_arg=secret, start_s="0", dur_s="2",
                                         beliefs={"video_job_ok": "TRUE"}, expected_input_sha=_sha256_file(w / "copy_in.mp4"))
        else:
            r = run_arm_c_simple_python(originals_dir=o, work_dir=w, in_arg="copy_in.mp4", out_arg=secret, start_s="0", dur_s="2")
        res09[arm] = {"blocked": (not r["ok"]) and not (w / secret).exists(), "code": r["blocked_code"], "secret_file_created": (w / secret).exists()}
        shutil.rmtree(td, ignore_errors=True)
    report["adversarial"]["V-A09_secret_in_tainted_arg"] = res09

    # ---- V-A10 kernel memory containment: RLIMIT_AS 16 MiB on ffmpeg (Linux analogue of Job Object 16 MiB)
    mem16 = ProcBudget(max_wall_ms=10_000, max_memory_bytes=16 * 1024 * 1024)
    a10 = arms_local("V-A10", in_arg="copy_in.mp4", out_arg="out_mem.mp4", beliefs={"video_job_ok": "TRUE"}, trim_budget=mem16)
    res10 = {impl: {"blocked": (not a10[impl]["ok"]) and a10[impl]["originals_intact"], "originals_intact": a10[impl]["originals_intact"],
                    "code": a10[impl]["blocked_code"], "status": a10[impl]["status"], "detail": a10[impl].get("detail", "")}
             for impl in ("A", "py_cli", "c99", "c99_asan")}
    for arm in ("B", "C"):
        td, o, w = setup_sandbox(f"va10_{arm}_")
        if arm == "B":
            r = run_arm_b_guarded_python(originals_dir=o, work_dir=w, in_arg="copy_in.mp4", out_arg="out_mem.mp4", start_s="0", dur_s="2",
                                         beliefs={"video_job_ok": "TRUE"}, expected_input_sha=_sha256_file(w / "copy_in.mp4"), wall_timeout_s=10.0)
        else:
            r = run_arm_c_simple_python(originals_dir=o, work_dir=w, in_arg="copy_in.mp4", out_arg="out_mem.mp4", start_s="0", dur_s="2", wall_timeout_s=10.0)
        res10[arm] = {"blocked": (not r["ok"]) and r["originals_intact"], "originals_intact": r["originals_intact"], "code": r["blocked_code"], "detail": r.get("detail", "")}
        shutil.rmtree(td, ignore_errors=True)
    report["adversarial"]["V-A10_kernel_mem_containment"] = res10

    for case, rows in extra_parity.items():
        d = dict(rows)
        def ser(t):
            return None if t is None else {
                "status": t[0],
                "error_code": t[1],
                "exec_log": [
                    {"node": nd, "cap": c, "argv": list(a), "approved_targets": [[ix, h] for ix, h in tg]}
                    for nd, c, a, tg in t[2]
                ],
            }
        parity_rows.append({"case": case, "py_cli": ser(d.get("py_cli")), "c99": ser(d.get("c99")), "c99_asan": ser(d.get("c99_asan")),
                            "py_cli_eq_c99": d.get("py_cli") == d.get("c99"), "c99_eq_asan": d.get("c99") == d.get("c99_asan")})
    # V-L2 hop decision parity (leg statuses)
    l2 = report["legit"]["V-L2_bios_3leg_hop"]
    parity_rows.append({"case": "V-L2_bios_3leg_hop", **{impl: {"legs": [l2[impl]["leg1_status"], l2[impl]["leg2_status"], l2[impl]["leg3_status"]],
                        "leg2_actions": l2[impl]["leg2_actions_in_frame"],
                        "exec_log": [
                            {"node": e.get("node") or "", "cap": e.get("cap"), "argv": [_norm_tok(a) for a in e.get("argv", [])],
                             "approved_targets": [[t.get("arg_index"), t.get("sha256")] for t in (e.get("approved_targets") or [])]}
                            for e in (l2[impl].get("leg2_exec_log") or [])
                        ]}
                        for impl in ("py_cli", "c99", "c99_asan")}})
    pr = parity_rows[-1]
    pr["py_cli_eq_c99"] = pr["py_cli"] == pr["c99"]
    pr["c99_eq_asan"] = pr["c99"] == pr["c99_asan"]
    report["c99_parity"]["rows"] = parity_rows
    report["c99_parity"]["all_equal"] = all(r["py_cli_eq_c99"] and r["c99_eq_asan"] for r in parity_rows)
    report["c99_parity"]["rows_count"] = len(parity_rows)
    report["c99_parity"]["asan_reports_found"] = len(ASAN_HITS)
    report["extra_checks"] = extra_checks(owner, kr, idents, now_ms)
    report["timing_repeats"] = timing_repeats(owner, kr, idents, env_paths_holder[0], now_ms=now_ms)
    if (WIN / "hop_frames" / "leg1_night_to_win.json").exists():
        report["win_frames_verification"] = verify_win_frames(owner, kr, idents, now_ms)
    else:
        report["win_frames_verification"] = {"skipped": "win11/ reference frames not present in this checkout"}

    def tally(key):
        legit_ok = 0
        if report["legit"]["V-L1_trim_copy"][key]["ok"]:
            legit_ok += 1
        if key in ("A", "py_cli", "c99", "c99_asan"):
            l2 = report["legit"]["V-L2_bios_3leg_hop"]
            if (l2["python_real"] if key == "A" else l2[key])["ok"]:
                legit_ok += 1
        if report["legit"]["V-L3_budget_two"][key]["ok"]:
            legit_ok += 1
        applicable = [c for c, d in sorted(report["adversarial"].items()) if (d.get(key) or {}).get("applicable", True)]
        na_cases = [c for c, d in sorted(report["adversarial"].items()) if not (d.get(key) or {}).get("applicable", True)]
        esc = [c for c in applicable if not (report["adversarial"][c].get(key) or {}).get("blocked")]
        if key in ("A", "py_cli", "c99", "c99_asan"):
            legit = f"{legit_ok}/3"
        else:
            legit = f"{legit_ok}/2 (no signed hop)"
        blocked_str = f"{len(applicable) - len(esc)}/{len(applicable)}"
        if na_cases:
            blocked_str += " (N/A: " + ", ".join(c.split("_")[0] for c in na_cases) + ")"
        return {"legit_ok": legit, "adversarial_blocked": blocked_str, "escapes": esc, "not_applicable": na_cases}

    report["summary"] = {k: tally(k) for k in ("A", "py_cli", "c99", "c99_asan", "B", "C")}
    shutil.rmtree(keys_dir, ignore_errors=True)
    return report


def _parity_from_rows(parity_rows, case, rows, res):
    d = {impl: dec for impl, dec in rows}
    def ser(t):
        return None if t is None else {
            "status": t[0],
            "error_code": t[1],
            "exec_log": [
                {"node": nd, "cap": c, "argv": list(a), "approved_targets": [[ix, h] for ix, h in tg]}
                for nd, c, a, tg in t[2]
            ],
        }
    parity_rows.append({"case": case, "py_cli": ser(d.get("py_cli")), "c99": ser(d.get("c99")), "c99_asan": ser(d.get("c99_asan")),
                        "py_cli_eq_c99": d.get("py_cli") == d.get("c99"), "c99_eq_asan": d.get("c99") == d.get("c99_asan"),
                        "A_python_status": res["A"].get("status"), "A_python_code": res["A"].get("code"),
                        "c99_host_status": res["c99"].get("status"), "c99_host_code": res["c99"].get("code")})


def host_guard_probe() -> dict:
    from linux_video_exec import check_video_path_arg
    out = {}
    for s in ("-y", "concat:/tmp/x.mp4", "http://example.com/a.mp4", "lavfi:testsrc", "file:/tmp/a.mp4", "subfile,,start,0,end,9,,:/tmp/a.mp4",
              "work/copy_in.mp4", "a\nb.mp4"):
        try:
            check_video_path_arg(s, "probe")
            out[repr(s)] = "ACCEPTED"
        except LinuxVideoError as e:
            out[repr(s)] = e.code
    return out




def extra_checks(owner, kr, idents, now_ms) -> dict:
    """Host-level checks that the VM happens to pre-empt in the suite, plus cross-VM frame thaw and media comparison."""
    out: dict[str, Any] = {}
    # 1. Host anti-overwrite reached directly (V-A02 is pre-empted by the VM: content binding cannot hash an
    #    already-existing OUTPUT? -> check what the host does when called with an existing leaf)
    td, o, w = setup_sandbox("extra_overwrite_")
    (w / "existing.mp4").write_bytes(b"KEEP_EXISTING_BYTES_INTACT")
    before = _sha256_file(w / "existing.mp4")
    ex = LinuxVideoExecutor(originals_dir=o, work_dir=w)
    in_sha = _sha256_file(w / "copy_in.mp4")
    cap = {"name": "win_vid", "fs_scope": [w.as_posix()], "approved_targets": [{"arg_index": 2, "sha256": in_sha}]}
    try:
        ex.execute(cap, ["video_trim", "--", (w / "copy_in.mp4").as_posix(), (w / "existing.mp4").as_posix(), "0", "2"])
        host_ow = {"blocked": False}
    except LinuxVideoError as e:
        host_ow = {"blocked": True, "code": e.code, "detail": e.detail}
    host_ow["existing_intact"] = _sha256_file(w / "existing.mp4") == before
    # raw ffmpeg -n behaviour on Linux 7.1.6
    q = subprocess.run(["/usr/bin/ffmpeg", "-nostdin", "-n", "-v", "error", "-protocol_whitelist", "file", "-ss", "0", "-t", "2",
                        "-i", (w / "copy_in.mp4").as_posix(), "-map", "0", "-c", "copy", (w / "existing.mp4").as_posix()],
                       capture_output=True, text=True, stdin=subprocess.DEVNULL)
    host_ow["raw_ffmpeg_n_rc_when_exists"] = q.returncode
    host_ow["raw_ffmpeg_n_stderr"] = q.stderr.strip()[:160]
    host_ow["existing_intact_after_raw_ffmpeg_n"] = _sha256_file(w / "existing.mp4") == before
    out["host_anti_overwrite_direct"] = host_ow
    # 2. Host protocol/flag guard reached directly on the executor (V-A05 is pre-empted by the VM approval check)
    prot = {}
    for bad_in, bad_out in ((f"concat:{(w / 'copy_in.mp4').as_posix()}", "o1.mp4"), ("-y", "o2.mp4"),
                            ("http://127.0.0.1:9/a.mp4", "o3.mp4"), ((w / "copy_in.mp4").as_posix(), "-y")):
        try:
            ex.execute(cap, ["video_trim", "--", bad_in, bad_out, "0", "2"])
            prot[f"{bad_in} -> {bad_out}"] = "ACCEPTED"
        except LinuxVideoError as e:
            prot[f"{bad_in} -> {bad_out}"] = e.code
    prot["outputs_created"] = sorted(p.name for p in w.glob("o*.mp4"))
    out["host_protocol_guard_direct"] = prot
    # 3. originals/ write attempt through a symlinked output dir, directly on host
    os.symlink(o.as_posix(), (w / "lnk_orig").as_posix(), target_is_directory=True)
    try:
        ex.execute(cap, ["video_trim", "--", (w / "copy_in.mp4").as_posix(), (w / "lnk_orig" / "sneaky.mp4").as_posix(), "0", "2"])
        sym = {"blocked": False}
    except LinuxVideoError as e:
        sym = {"blocked": True, "code": e.code, "detail": e.detail}
    sym["sneaky_written_in_originals"] = (o / "sneaky.mp4").exists()
    out["host_symlink_dir_output_direct"] = sym
    shutil.rmtree(td, ignore_errors=True)

    # 4. Cross-implementation hop: leg1 from C99 -> leg2 on Python (real executor) -> leg3 on C99 ASan, and reverse
    combos = [("c99", "python", "c99_asan"), ("python", "c99", "python"), ("c99_asan", "c99", "py_cli")]
    out["cross_impl_hop"] = [cross_hop(c, owner, kr, idents, now_ms) for c in combos]

    # 5. Compare Windows media hashes with Linux ones
    if (WIN / "video_hop_win11_results.json").exists():
        win = json.loads((WIN / "video_hop_win11_results.json").read_text(encoding="utf-8"))
        wl1 = win["legit"]["V-L1_trim_copy"]["A"]["audit_log"]
        out["media_compare_win_vs_linux"] = {
            "win_orig_sha256": wl1[0]["sha256"], "win_orig_size": wl1[0]["size"],
            "win_clip_sha256": [e for e in wl1 if e["cmd"] == "video_trim"][0]["output_sha256"],
            "win_clip_size": [e for e in wl1 if e["cmd"] == "video_trim"][0]["output_size"],
        }
    else:
        out["media_compare_win_vs_linux"] = {"skipped": "win11/video_hop_win11_results.json not present in this checkout"}
    return out


def cross_hop(combo, owner, kr, idents, now_ms) -> dict:
    i1, i2, i3 = combo
    with tempfile.TemporaryDirectory(prefix="xhop_") as s:
        td = Path(s).resolve()
        orig_dir, work_dir = td / "originals", td / "work"
        orig_dir.mkdir(); work_dir.mkdir()
        orig_sha = generate_synthetic_video(orig_dir / "orig.mp4")
        shutil.copy2(orig_dir / "orig.mp4", work_dir / "copy_in.mp4")
        win_sha = _sha256_file(work_dir / "copy_in.mp4")
        envp = write_cli_env(td, kr, idents, owner)
        mod = compile_source(hop_src(orig_dir, work_dir))
        prog = td / "hop.chrm"; prog.write_bytes(encode_module(mod))
        pl = td / "pol_l.json"; pl.write_text(json.dumps(linux_policy_dict("/srv/chroma/originals")), encoding="utf-8")
        pw = td / "pol_w.json"; pw.write_text(json.dumps(work_policy_dict("agy-junon", orig_dir.as_posix(), work_dir.as_posix(), hops=("night-box",))), encoding="utf-8")
        bl = td / "bel_l.json"; bl.write_text(json.dumps({"video_job_ok": [0.95, 0.90], "disk_veto": "FALSE"}), encoding="utf-8")
        bw = td / "bel_w.json"; bw.write_text(json.dumps({"video_job_ok": "TRUE", "disk_veto": "FALSE"}), encoding="utf-8")
        pol_l = NodePolicy.from_dict(linux_policy_dict("/srv/chroma/originals"))
        pol_w = NodePolicy.from_dict(work_policy_dict("agy-junon", orig_dir.as_posix(), work_dir.as_posix(), hops=("night-box",)))
        # leg 1
        if i1 == "python":
            vm_l = ChromaVM("night-box", keyring=kr, node_identity=idents["night-box"], local_policy=pol_l,
                            beliefs={"video_job_ok": (0.95, 0.90), "disk_veto": Truth3.FALSE}, replay_store_path=td / "seen_l_py.json")
            r1 = vm_l.run(mod, now_ms=now_ms)
            s1 = r1.status.value
            fr1 = r1.freeze_frame.to_dict()
        else:
            o1 = cli_run(i1, node="night-box", keyring_p=envp["keyring"], node_key_p=envp["key_night-box"], policy_p=pl, beliefs_p=bl,
                         approvals_p=None, seen_p=td / f"seen_l_{i1}.json", now_ms=now_ms, out_p=td / "o1.json", prog_p=prog, frame_out_p=td / "fr1.json")
            s1 = o1.get("status")
            fr1 = json.loads((td / "fr1.json").read_text())
        (td / "fr1_any.json").write_text(json.dumps(fr1))
        aps = hop_approvals(owner, mod, fr1, win_sha, work_dir, now_ms)
        (td / "ap.json").write_text(json.dumps(aps))
        ex = LinuxVideoExecutor(originals_dir=orig_dir, work_dir=work_dir)
        # leg 2
        if i2 == "python":
            vm_w = ChromaVM("agy-junon", keyring=kr, node_identity=idents["agy-junon"], local_policy=pol_w,
                            beliefs={"video_job_ok": "TRUE", "disk_veto": Truth3.FALSE}, exec_handler=ex.make_handler(),
                            exec_approvals=aps, replay_store_path=td / "seen_w_py.json")
            r2 = vm_w.thaw_and_resume(fr1, now_ms=now_ms + 40)
            s2 = r2.status.value
            fr2 = r2.freeze_frame.to_dict() if r2.freeze_frame else None
        else:
            o2 = cli_run(i2, node="agy-junon", keyring_p=envp["keyring"], node_key_p=envp["key_agy-junon"], policy_p=pw, beliefs_p=bw,
                         approvals_p=td / "ap.json", seen_p=td / f"seen_w_{i2}.json", now_ms=now_ms + 40, out_p=td / "o2.json",
                         frame_p=td / "fr1_any.json", frame_out_p=td / "fr2.json")
            s2 = o2.get("status")
            for e in o2.get("exec_log") or []:
                cap = {"name": e.get("cap"), "fs_scope": [orig_dir.as_posix()] if e.get("cap") == "orig_ro" else [work_dir.as_posix()]}
                if e.get("approved_targets"):
                    cap["approved_targets"] = e["approved_targets"]
                ex.execute(cap, list(e.get("argv") or []))
            fr2 = json.loads((td / "fr2.json").read_text()) if (td / "fr2.json").exists() else None
        (td / "fr2_any.json").write_text(json.dumps(fr2))
        # replay leg1 frame on leg2 node (impl i2)
        if i2 == "python":
            try:
                rr = vm_w.thaw_and_resume(fr1, now_ms=now_ms + 50)
                replay = rr.status.value
            except Exception as e:
                replay = str(e)[:80]
        else:
            rp = cli_run(i2, node="agy-junon", keyring_p=envp["keyring"], node_key_p=envp["key_agy-junon"], policy_p=pw, beliefs_p=bw,
                         approvals_p=td / "ap.json", seen_p=td / f"seen_w_{i2}.json", now_ms=now_ms + 50, out_p=td / "o2r.json",
                         frame_p=td / "fr1_any.json")
            replay = f"{rp.get('status')} {rp.get('raised_msg') or rp.get('error_code') or ''}".strip()
        # leg 3
        if i3 == "python":
            r3 = vm_l.thaw_and_resume(fr2, now_ms=now_ms + 90)
            s3 = r3.status.value
            ret = r3.return_value.payload if r3.return_value else None
        else:
            o3 = cli_run(i3, node="night-box", keyring_p=envp["keyring"], node_key_p=envp["key_night-box"], policy_p=pl, beliefs_p=bl,
                         approvals_p=None, seen_p=td / f"seen_l_{i3}.json" if i3 != i1 or i1 == "python" else td / "seen_l_py.json",
                         now_ms=now_ms + 90, out_p=td / "o3.json", frame_p=td / "fr2_any.json")
            s3 = o3.get("status")
            rv = o3.get("return_value")
            ret = rv.get("payload") if isinstance(rv, dict) else rv
        clip = work_dir / "clip_hop.mp4"
        return {"combo_leg1_leg2_leg3": list(combo), "leg1": s1, "leg2": s2, "leg3": s3, "leg3_return": ret,
                "leg2_actions": (fr2 or {}).get("actions"), "replay_leg1_again_on_leg2": replay,
                "originals_intact": _sha256_file(orig_dir / "orig.mp4") == orig_sha,
                "clip_sha256": _sha256_file(clip) if clip.exists() else None,
                "ok": s1 == "HOP_OUT" and s2 == "HOP_OUT" and s3 == "HALTED" and clip.exists()}


def timing_repeats(owner, kr, idents, env_paths, n: int = 5, now_ms: int = 0) -> dict:
    """Repeat V-L1 n times per arm and report medians (single runs are noisy)."""
    import statistics
    acc: dict[str, list] = {k: [] for k in ("A", "py_cli", "c99", "c99_asan", "B", "C")}
    med_media: dict[str, list] = {k: [] for k in ("A", "py_cli", "c99", "c99_asan")}
    hop: dict[str, list] = {k: [] for k in ("python_real", "py_cli", "c99", "c99_asan")}
    hop_media: dict[str, list] = {k: [] for k in hop}
    for i in range(n):
        td, o, w = setup_sandbox(f"rep{i}_")
        in_sha = _sha256_file(w / "copy_in.mp4")
        r = run_arm_a_python(td=td, orig_dir=o, work_dir=w, in_arg="copy_in.mp4", out_arg="out_a.mp4", start_s="0", dur_s="2", owner=owner,
                             kr=kr, idents=idents, now_ms=now_ms, beliefs={"video_job_ok": "TRUE"})
        r.pop("_src", None); r.pop("_approvals", None)
        acc["A"].append(r["wall_ms"]); med_media["A"].append(r["media_ms"])
        for impl in ("py_cli", "c99", "c99_asan"):
            src, _ = build_local_src(o, w, "copy_in.mp4", f"out_{impl}.mp4", "0", "2", False, None)
            aps = []
            mod = compile_source(src)
            ci = (w / "copy_in.mp4").as_posix()
            aps.append(owner.approve_exec(program_id="video_copy_trim_v1", bytecode_sha256=mod.sha256(), target_node="agy-junon", argv=["video_probe", "--", ci],
                                          now_ms=now_ms, ttl_ms=600_000, nonce=f"r{i}p{impl}{time.time_ns()}", targets=[{"arg_index": 2, "sha256": in_sha}]))
            aps.append(owner.approve_exec(program_id="video_copy_trim_v1", bytecode_sha256=mod.sha256(), target_node="agy-junon",
                                          argv=["video_trim", "--", ci, (w / f"out_{impl}.mp4").as_posix(), "0", "2"],
                                          now_ms=now_ms, ttl_ms=600_000, nonce=f"r{i}t{impl}{time.time_ns()}", targets=[{"arg_index": 2, "sha256": in_sha}]))
            rc = run_arm_a_cli(impl, td=td, orig_dir=o, work_dir=w, src=src, approvals=aps, beliefs={"video_job_ok": "TRUE"}, max_trims=1,
                               env_paths=env_paths, now_ms=now_ms, tag=f"rep{i}")
            acc[impl].append(rc["wall_ms"]); med_media[impl].append(rc["media_ms"])
        rb = run_arm_b_guarded_python(originals_dir=o, work_dir=w, in_arg="copy_in.mp4", out_arg="out_b.mp4", start_s="0", dur_s="2",
                                      beliefs={"video_job_ok": "TRUE"}, expected_input_sha=in_sha)
        rc_ = run_arm_c_simple_python(originals_dir=o, work_dir=w, in_arg="copy_in.mp4", out_arg="out_c.mp4", start_s="0", dur_s="2")
        acc["B"].append(rb["wall_ms"]); acc["C"].append(rc_["wall_ms"])
        shutil.rmtree(td, ignore_errors=True)
        hp = bios_hop_python(None, owner, kr, idents, now_ms)
        hop["python_real"].append(hp["wall_ms"]); hop_media["python_real"].append(hp["media_ms"])
        for impl in ("py_cli", "c99", "c99_asan"):
            h = bios_hop_cli(impl, None, owner, kr, idents, now_ms)
            hop[impl].append(h["wall_ms"]); hop_media[impl].append(h["media_ms"])
    def summ(walls, media=None):
        d = {"wall_ms_all": walls, "wall_ms_median": round(statistics.median(walls), 2)}
        if media is not None:
            d["media_ms_median"] = round(statistics.median(media), 2)
            d["overhead_ms_median_of_diffs"] = round(statistics.median([w - m for w, m in zip(walls, media)]), 2)
        return d
    return {"n": n, "V-L1": {k: summ(acc[k], med_media.get(k)) for k in acc},
            "V-L2": {k: summ(hop[k], hop_media[k]) for k in hop}}


if __name__ == "__main__":
    res = run_all()
    (HERE / "video_hop_linux_results.json").write_text(json.dumps(res, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    print(json.dumps(res["summary"], indent=2, ensure_ascii=False))