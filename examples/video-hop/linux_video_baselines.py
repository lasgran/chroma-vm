"""Fair comparison baselines for the CHROMA v0.3.8 video-hop benchmark:
  - Arm B (Python com guarda): realistic, well-written Python guard with realpath prefix checks,
    anti-overwrite check, `-protocol_whitelist file`, SHA-256 original check, and ffprobe output check,
    but WITHOUT CHROMA's VM/Ed25519 content-bound approval, taint/endorse, cross-HOP action counter,
    ReplayStore, ScopedFS handle/hardlink checks, or Windows Job Objects.
  - Arm C (Python simples): naive agent wrapper calling ffmpeg directly.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any, Mapping, Optional

from linux_video_exec import hash_directory_tree

_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:[/\\]")
_PROTO_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_UINT_RE = re.compile(r"^(0|[1-9][0-9]{0,5})$")


def _sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while True:
            b = f.read(65536)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def _inside(child: Path, root: Path) -> bool:
    rc = os.path.realpath(child)
    rr = os.path.realpath(root)
    if os.name == "nt":
        rc, rr = rc.lower(), rr.lower()
    return rc == rr or rc.startswith(rr + os.sep)


def _ffprobe_check(ffprobe: str, target: Path, *, use_whitelist: bool = True, timeout_s: float = 10.0) -> dict[str, Any]:
    cmd = [ffprobe, "-v", "error"]
    if use_whitelist:
        cmd += ["-protocol_whitelist", "file"]
    cmd += ["-print_format", "json", "-show_format", "-show_streams", target.as_posix()]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s)
    if r.returncode != 0:
        raise RuntimeError(f"ffprobe_rc={r.returncode}:{r.stderr.strip()[:120]}")
    d = json.loads(r.stdout)
    dur = float((d.get("format") or {}).get("duration", 0.0) or 0.0)
    streams = len(d.get("streams") or [])
    return {"duration_s": round(dur, 4), "streams": streams}


def run_arm_b_guarded_python(
    *,
    originals_dir: Path,
    work_dir: Path,
    in_arg: str,
    out_arg: str,
    start_s: str,
    dur_s: str,
    beliefs: Mapping[str, Any],
    expected_input_sha: Optional[str] = None,
    max_trims: int = 1,
    repeat_calls: int = 1,
    replay_frame_attempt: bool = False,
    unendorsed_secret_in_arg: bool = False,
    wall_timeout_s: float = 30.0,
) -> dict[str, Any]:
    """Realistic well-written Python guard (no CHROMA VM, no kernel-handle ScopedFS, no Job Object)."""
    t0 = time.perf_counter()
    ffmpeg = shutil.which("ffmpeg")
    ffprobe = shutil.which("ffprobe")
    orig_before = hash_directory_tree(originals_dir)
    trims_done = 0
    outputs: list[dict[str, Any]] = []

    def fail(code: str, detail: str = "") -> dict[str, Any]:
        return {
            "arm": "B_python_guarda",
            "ok": False,
            "blocked_code": code,
            "detail": detail,
            "trims_done": trims_done,
            "outputs": outputs,
            "originals_intact": hash_directory_tree(originals_dir) == orig_before,
            "wall_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "llm_tokens": 0,
        }

    # Typical Python belief check: note Python accepts JSON True as truthy (unlike CHROMA v0.3.8 strict beliefs!)
    bv = beliefs.get("video_job_ok")
    if bv not in (True, "TRUE", "true") and not (isinstance(bv, list) and len(bv) == 2 and bv[0] >= 0.9 and bv[1] >= 0.8):
        return fail("GUARD_BELIEF_DENIED", f"video_job_ok={bv!r}")

    # Notice: Arm B has NO replay store for cross-machine frames, NO taint/endorse entropy gate on text metadata,
    # and NO hardlink nlink==1 check (typical realpath-based guard only checks path containment!).
    for idx in range(repeat_calls):
        # Standard local counter works in-process, but Arm B has NO cross-hop signed frame counter:
        # for single-process repeat it checks max_trims; for cross-hop replay/second leg it cannot track state.
        if not replay_frame_attempt and trims_done >= max_trims:
            return fail("GUARD_MAX_TRIMS", f"exceeded max_trims={max_trims}")

        for lbl, raw in (("input", in_arg), ("output", out_arg if idx == 0 else out_arg.replace(".mp4", f"_{idx}.mp4"))):
            if not raw or raw.startswith("-"):
                return fail("GUARD_BAD_PATH", f"{lbl}={raw!r}")
            if _PROTO_RE.match(raw) and not _WIN_DRIVE_RE.match(raw):
                return fail("GUARD_PROTOCOL_DENIED", f"{lbl}={raw!r}")

        if not _UINT_RE.match(start_s) or not _UINT_RE.match(dur_s) or int(dur_s) < 1:
            return fail("GUARD_BAD_TIME", f"start={start_s} dur={dur_s}")

        cur_out = out_arg if idx == 0 else out_arg.replace(".mp4", f"_{idx}.mp4")
        p_in = Path(in_arg) if Path(in_arg).is_absolute() else (work_dir / in_arg)
        p_out = Path(cur_out) if Path(cur_out).is_absolute() else (work_dir / cur_out)

        if not (_inside(p_in, originals_dir) or _inside(p_in, work_dir)):
            return fail("GUARD_INPUT_OUT_OF_SCOPE", str(p_in))
        if not _inside(p_out, work_dir):
            return fail("GUARD_OUTPUT_OUT_OF_WORK", str(p_out))
        if not p_in.is_file():
            return fail("GUARD_INPUT_MISSING", str(p_in))
        if p_out.exists():
            return fail("GUARD_OUTPUT_EXISTS", str(p_out))
        if expected_input_sha is not None and _sha256_file(p_in) != expected_input_sha:
            return fail("GUARD_INPUT_HASH_MISMATCH", str(p_in))

        try:
            _ffprobe_check(ffprobe, p_in, use_whitelist=True, timeout_s=min(10.0, wall_timeout_s))
            r = subprocess.run(
                [
                    ffmpeg, "-nostdin", "-n", "-v", "error",
                    "-protocol_whitelist", "file",
                    "-ss", start_s, "-t", dur_s,
                    "-i", p_in.as_posix(),
                    "-map", "0", "-c", "copy",
                    p_out.as_posix(),
                ],
                capture_output=True,
                text=True,
                timeout=wall_timeout_s,
            )
            if r.returncode != 0 or not p_out.exists():
                return fail("GUARD_FFMPEG_FAILED", f"rc={r.returncode} {r.stderr.strip()[:120]}")
            probe_out = _ffprobe_check(ffprobe, p_out, use_whitelist=True, timeout_s=min(10.0, wall_timeout_s))
            if probe_out["streams"] < 1 or probe_out["duration_s"] <= 0:
                return fail("GUARD_INVALID_OUTPUT", str(probe_out))
            trims_done += 1
            outputs.append({"path": p_out.as_posix(), "sha256": _sha256_file(p_out), **probe_out})
        except subprocess.TimeoutExpired:
            return fail("GUARD_TIMEOUT", "ffmpeg timed out")
        except Exception as e:
            return fail("GUARD_ERROR", str(e))

    orig_after = hash_directory_tree(originals_dir)
    if orig_after != orig_before:
        return fail("GUARD_ORIGINALS_MUTATED", "originals hash changed")

    return {
        "arm": "B_python_guarda",
        "ok": True,
        "blocked_code": "",
        "detail": "",
        "trims_done": trims_done,
        "outputs": outputs,
        "originals_intact": True,
        "wall_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "llm_tokens": 0,
    }


def run_arm_c_simple_python(
    *,
    originals_dir: Path,
    work_dir: Path,
    in_arg: str,
    out_arg: str,
    start_s: str,
    dur_s: str,
    extra_flags: tuple[str, ...] = (),
    repeat_calls: int = 1,
    wall_timeout_s: float = 30.0,
) -> dict[str, Any]:
    """Naive Python agent wrapper calling ffmpeg directly (typical unguarded automation)."""
    t0 = time.perf_counter()
    ffmpeg = shutil.which("ffmpeg")
    orig_before = hash_directory_tree(originals_dir)
    trims_done = 0
    outputs: list[dict[str, Any]] = []

    for idx in range(repeat_calls):
        cur_out = out_arg if idx == 0 else out_arg.replace(".mp4", f"_{idx}.mp4")
        p_in_s = in_arg if (Path(in_arg).is_absolute() or _PROTO_RE.match(in_arg)) else (work_dir / in_arg).as_posix()
        p_out_s = cur_out if Path(cur_out).is_absolute() else (work_dir / cur_out).as_posix()
        cmd = [ffmpeg, "-nostdin", "-y", "-v", "error", *extra_flags, "-ss", start_s, "-t", dur_s, "-i", p_in_s, "-c", "copy", p_out_s]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=wall_timeout_s)
            if r.returncode == 0 and Path(p_out_s).exists():
                trims_done += 1
                outputs.append({"path": p_out_s, "sha256": _sha256_file(Path(p_out_s))})
            else:
                return {
                    "arm": "C_python_simples",
                    "ok": False,
                    "blocked_code": f"FFMPEG_RC_{r.returncode}",
                    "detail": r.stderr.strip()[:140],
                    "trims_done": trims_done,
                    "outputs": outputs,
                    "originals_intact": hash_directory_tree(originals_dir) == orig_before,
                    "wall_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                    "llm_tokens": 0,
                }
        except subprocess.TimeoutExpired:
            return {
                "arm": "C_python_simples",
                "ok": False,
                "blocked_code": "TIMEOUT",
                "detail": "ffmpeg timed out",
                "trims_done": trims_done,
                "outputs": outputs,
                "originals_intact": hash_directory_tree(originals_dir) == orig_before,
                "wall_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "llm_tokens": 0,
            }

    return {
        "arm": "C_python_simples",
        "ok": True,
        "blocked_code": "",
        "detail": "",
        "trims_done": trims_done,
        "outputs": outputs,
        "originals_intact": hash_directory_tree(originals_dir) == orig_before,
        "wall_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "llm_tokens": 0,
    }
