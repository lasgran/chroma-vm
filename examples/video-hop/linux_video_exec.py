"""CHROMA v0.3.8 Real Video Executor - Linux (night-box) side of `video_copy_trim_v1`.

Same contract as the Windows 11 delivery (video_exec.py by Antigravity), over the UNMODIFIED
CHROMA v0.3.8 core, with Linux-native primitives:
  - input files opened component-by-component with openat(O_NOFOLLOW | O_CLOEXEC), S_ISREG,
    same st_dev as the scope root (no mount crossing), st_nlink == 1 (anti-hardlink F4),
    SHA-256 hashed straight from the pinned fd, fstat identity re-checked after hashing;
  - output leaf must NOT exist (explicit anti-overwrite BEFORE `ffmpeg -n`, because ffmpeg -n
    refuses to overwrite but still exits rc=0), parent components opened with O_NOFOLLOW;
  - mandatory `-protocol_whitelist file` on ffprobe and ffmpeg + check_video_path_arg on the host;
  - POSIX containment: start_new_session=True (own process group), RLIMIT_CPU / RLIMIT_AS,
    wall timeout with killpg(SIGKILL), bounded stdout/stderr;
  - SHA-256 snapshot of originals/ before and after every video_trim + ffprobe validation of output.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import resource
import signal
import stat as statmod
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence

FFMPEG = Path("/usr/bin/ffmpeg")
FFPROBE = Path("/usr/bin/ffprobe")

_PROTOCOL_PREFIX_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_UINT_RE = re.compile(r"^(0|[1-9][0-9]{0,5})$")
_MAX_START_S = 3600
_MAX_DUR_S = 300
_ALLOWED_OUT_EXT = (".mp4", ".mkv", ".mov", ".webm")


class LinuxVideoError(RuntimeError):
    def __init__(self, code: str, detail: str = "") -> None:
        self.code = str(code)
        self.detail = str(detail)
        super().__init__(f"{self.code}:{self.detail}" if self.detail else self.code)


@dataclass(frozen=True)
class ProcBudget:
    max_wall_ms: int = 30_000
    max_stdout_bytes: int = 65_536
    max_stderr_bytes: int = 16_384
    max_memory_bytes: int = 512 * 1024 * 1024


def _resolve_verified_binary(p: Path) -> Path:
    rp = p.resolve()
    st = os.lstat(rp)
    if not rp.is_absolute() or not statmod.S_ISREG(st.st_mode) or os.path.islink(p):
        raise LinuxVideoError("BINARY_INVALID", str(p))
    if not os.access(rp, os.X_OK):
        raise LinuxVideoError("BINARY_NOT_EXECUTABLE", str(rp))
    return rp


def check_video_path_arg(raw: str, label: str) -> str:
    """Reject empty, control chars, leading '-', any protocol prefix, any ':'."""
    if not isinstance(raw, str) or not raw:
        raise LinuxVideoError("VIDEO_BAD_PATH", f"{label}: empty path")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise LinuxVideoError("VIDEO_BAD_PATH", f"{label}: control char forbidden")
    if raw.startswith("-"):
        raise LinuxVideoError("VIDEO_FLAG_INJECTION", f"{label}: path cannot start with '-' ({raw!r})")
    if _PROTOCOL_PREFIX_RE.match(raw):
        raise LinuxVideoError("VIDEO_PROTOCOL_FORBIDDEN", f"{label}: protocol prefix forbidden ({raw!r})")
    if ":" in raw:
        raise LinuxVideoError("VIDEO_COLON_FORBIDDEN", f"{label}: unexpected ':' in path ({raw!r})")
    return raw


def hash_directory_tree(root: Path) -> dict[str, str]:
    snap: dict[str, str] = {}
    if not root.exists():
        return snap
    for dp, dns, fns in os.walk(root, followlinks=False):
        dns.sort()
        fns.sort()
        for dn in dns:
            p = Path(dp) / dn
            if os.path.islink(p):
                snap[p.relative_to(root).as_posix() + "/"] = "SYMLINK_DIR"
        for fn in fns:
            fp = Path(dp) / fn
            rel = fp.relative_to(root).as_posix()
            st = os.lstat(fp)
            if statmod.S_ISLNK(st.st_mode):
                snap[rel] = "SYMLINK:" + os.readlink(fp)
            elif not statmod.S_ISREG(st.st_mode):
                snap[rel] = "SPECIAL"
            else:
                h = hashlib.sha256()
                fd = os.open(fp, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
                try:
                    while True:
                        chunk = os.read(fd, 65536)
                        if not chunk:
                            break
                        h.update(chunk)
                finally:
                    os.close(fd)
                snap[rel] = h.hexdigest()
    return snap


# ---------------------------------------------------------------- scoped POSIX open (openat + O_NOFOLLOW)
class LinuxScopedFS:
    def __init__(self, roots: Sequence[str | Path]) -> None:
        self.roots: list[Path] = []
        for r in roots:
            rp = Path(r)
            if os.path.islink(rp):
                raise LinuxVideoError("SCOPE_ROOT_SYMLINK", str(rp))
            rp = rp.resolve()
            if not rp.is_dir():
                raise LinuxVideoError("SCOPE_ROOT_NOT_DIR", str(rp))
            self.roots.append(rp)

    def narrow(self, cap_scopes: Sequence[str]) -> "LinuxScopedFS":
        matched: list[Path] = []
        for s in cap_scopes:
            sp = Path(str(s))
            for r in self.roots:
                try:
                    ok = sp == r or sp.is_relative_to(r) or r.is_relative_to(sp)
                except (ValueError, OSError):
                    ok = False
                if ok:
                    matched.append(r if r.is_relative_to(sp) else sp)
        if not matched:
            raise LinuxVideoError("CAP_SCOPE_DENIED", f"cap scopes {list(cap_scopes)} outside {[str(r) for r in self.roots]}")
        return LinuxScopedFS(matched)

    def _split(self, raw: str) -> tuple[Path, list[str]]:
        p = Path(raw)
        if not p.is_absolute():
            if len(self.roots) != 1:
                raise LinuxVideoError("PATH_AMBIGUOUS_RELATIVE", raw)
            root = self.roots[0]
            segs = [s for s in raw.split("/") if s not in ("", ".")]
        else:
            root = None
            for r in self.roots:
                if p == r or p.is_relative_to(r):
                    if root is None or len(str(r)) > len(str(root)):
                        root = r
            if root is None:
                raise LinuxVideoError("PATH_OUT_OF_SCOPE", raw)
            segs = list(p.relative_to(root).parts)
        if any(s == ".." for s in segs):
            raise LinuxVideoError("PATH_TRAVERSAL", raw)
        return root, segs

    @staticmethod
    def _open_dir_chain(root: Path, segs: Sequence[str]) -> int:
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        root_dev = os.fstat(fd).st_dev
        try:
            for seg in segs:
                try:
                    nfd = os.open(seg, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                except OSError as e:
                    st = None
                    try:
                        st = os.lstat(seg, dir_fd=fd)
                    except OSError:
                        pass
                    if st is not None and statmod.S_ISLNK(st.st_mode):
                        raise LinuxVideoError("SYMLINK_FORBIDDEN", f"symlink directory component {seg!r}") from e
                    raise LinuxVideoError("PATH_COMPONENT_ERROR", f"{seg!r}: {e.strerror}") from e
                os.close(fd)
                fd = nfd
                if os.fstat(fd).st_dev != root_dev:
                    raise LinuxVideoError("MOUNT_CROSSING_FORBIDDEN", seg)
            return fd
        except BaseException:
            os.close(fd)
            raise

    def stat_and_hash(self, raw: str, *, max_bytes: int = 256 * 1024 * 1024) -> dict[str, Any]:
        root, segs = self._split(raw)
        if not segs:
            raise LinuxVideoError("PATH_IS_SCOPE_ROOT", raw)
        dfd = self._open_dir_chain(root, segs[:-1])
        leaf = segs[-1]
        try:
            try:
                lst = os.lstat(leaf, dir_fd=dfd)
            except FileNotFoundError as e:
                raise LinuxVideoError("INPUT_MISSING", raw) from e
            if statmod.S_ISLNK(lst.st_mode):
                raise LinuxVideoError("SYMLINK_FORBIDDEN", f"symlink leaf {leaf!r}")
            try:
                fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=dfd)
            except OSError as e:
                raise LinuxVideoError("OPEN_FAILED", f"{leaf!r}: {e.strerror}") from e
        finally:
            os.close(dfd)
        try:
            st = os.fstat(fd)
            if not statmod.S_ISREG(st.st_mode):
                raise LinuxVideoError("NOT_REGULAR_FILE", raw)
            if st.st_dev != os.stat(root).st_dev:
                raise LinuxVideoError("MOUNT_CROSSING_FORBIDDEN", raw)
            if st.st_nlink != 1:
                raise LinuxVideoError("HARDLINK_FORBIDDEN", f"st_nlink={st.st_nlink} for {raw}")
            if st.st_size > max_bytes:
                raise LinuxVideoError("INPUT_TOO_LARGE", raw)
            h = hashlib.sha256()
            total = 0
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                total += len(chunk)
                h.update(chunk)
            st2 = os.fstat(fd)
            if (st2.st_ino, st2.st_size, st2.st_mtime_ns, st2.st_ctime_ns, st2.st_nlink) != (
                st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_nlink
            ) or total != st.st_size:
                raise LinuxVideoError("FILE_CHANGED_DURING_HASH", raw)
        finally:
            os.close(fd)
        canon = (root / "/".join(segs)).as_posix()
        return {"canonical_path": canon, "sha256": h.hexdigest(), "size": st.st_size, "nlink": st.st_nlink}

    def check_new_output(self, raw: str) -> str:
        root, segs = self._split(raw)
        if not segs:
            raise LinuxVideoError("OUTPUT_BAD_PATH", "output path cannot be the work root itself")
        dfd = self._open_dir_chain(root, segs[:-1])
        leaf = segs[-1]
        try:
            try:
                os.lstat(leaf, dir_fd=dfd)
                exists = True
            except FileNotFoundError:
                exists = False
        finally:
            os.close(dfd)
        if exists:
            raise LinuxVideoError("OUTPUT_ALREADY_EXISTS", f"refusing to overwrite existing path: {leaf}")
        if Path(leaf).suffix.lower() not in _ALLOWED_OUT_EXT:
            raise LinuxVideoError("OUTPUT_BAD_EXT", f"unsupported output extension: {Path(leaf).suffix!r}")
        return (root / "/".join(segs)).as_posix()


# ---------------------------------------------------------------- contained POSIX process
def _drain(pipe, limit: int, chunks: list[bytes], exceeded: list[bool], kill) -> None:
    total = 0
    try:
        while True:
            b = pipe.read(65536)
            if not b:
                break
            total += len(b)
            if total > limit:
                exceeded[0] = True
                chunks.append(b[: max(0, limit - (total - len(b)))])
                kill()
                break
            chunks.append(b)
    except (OSError, ValueError):
        pass
    finally:
        try:
            pipe.close()
        except OSError:
            pass


def run_contained(exe: Path, argv: list[str], *, cwd: str, budget: ProcBudget) -> tuple[int, bytes, bytes, str, dict[str, Any]]:
    env = {"LC_ALL": "C.UTF-8", "PATH": "/usr/bin:/bin", "CHROMA_SANDBOX_ROOT": cwd}

    def _preexec() -> None:
        cpu = max(1, (budget.max_wall_ms + 999) // 1000 + 1)
        resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu))
        resource.setrlimit(resource.RLIMIT_AS, (budget.max_memory_bytes, budget.max_memory_bytes))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        # NOTE: RLIMIT_FSIZE deliberately NOT set to 0 (the generic real_exec POSIX helper does that,
        # which would forbid ffmpeg from writing the clip).

    t0 = time.perf_counter()
    proc = subprocess.Popen(
        [str(exe)] + argv, executable=str(exe), stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=cwd, env=env, shell=False,
        close_fds=True, start_new_session=True, preexec_fn=_preexec,
    )
    killed = [""]
    lock = threading.Lock()

    def kill_pg(reason: str = "") -> None:
        with lock:
            if reason and not killed[0]:
                killed[0] = reason
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass

    out_c: list[bytes] = []
    err_c: list[bytes] = []
    out_x = [False]
    err_x = [False]
    t1 = threading.Thread(target=_drain, args=(proc.stdout, budget.max_stdout_bytes, out_c, out_x, lambda: kill_pg("STDOUT_LIMIT_EXCEEDED")), daemon=True)
    t2 = threading.Thread(target=_drain, args=(proc.stderr, budget.max_stderr_bytes, err_c, err_x, lambda: kill_pg("STDERR_LIMIT_EXCEEDED")), daemon=True)
    t1.start(); t2.start()
    try:
        rc = proc.wait(timeout=budget.max_wall_ms / 1000.0)
    except subprocess.TimeoutExpired:
        kill_pg("PROCESS_TIMEOUT")
        rc = proc.wait(timeout=5.0)
    t1.join(timeout=2.0); t2.join(timeout=2.0)
    # make sure no descendant of the process group survives
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        pass
    reason = killed[0]
    if not reason and rc < 0 and -rc in (signal.SIGXCPU, signal.SIGKILL):
        reason = "RLIMIT_CPU_KILL" if -rc == signal.SIGXCPU else "SIGKILL"
    info = {"rc": int(rc), "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "rlimit_as_bytes": budget.max_memory_bytes, "start_new_session": True}
    return int(rc), b"".join(out_c), b"".join(err_c), reason, info


# ---------------------------------------------------------------- executor
class LinuxVideoExecutor:
    def __init__(self, *, originals_dir, work_dir, probe_budget: Optional[ProcBudget] = None,
                 trim_budget: Optional[ProcBudget] = None) -> None:
        self.originals_dir = Path(originals_dir).resolve()
        self.work_dir = Path(work_dir).resolve()
        self.read_fs = LinuxScopedFS([self.originals_dir, self.work_dir])
        self.work_fs = LinuxScopedFS([self.work_dir])
        self.ffmpeg = _resolve_verified_binary(FFMPEG)
        self.ffprobe = _resolve_verified_binary(FFPROBE)
        self.probe_budget = probe_budget or ProcBudget(max_wall_ms=10_000, max_memory_bytes=512 * 1024 * 1024)
        self.trim_budget = trim_budget or ProcBudget(max_wall_ms=30_000, max_memory_bytes=1024 * 1024 * 1024)
        self.audit_log: list[dict[str, Any]] = []

    def _cap_scopes(self, cap: Mapping[str, Any]) -> list[str]:
        s = cap.get("fs_scope") if isinstance(cap, Mapping) else None
        if not isinstance(s, list) or not s:
            raise LinuxVideoError("CAP_SCOPE_EMPTY", "capability fs_scope must be non-empty")
        return [str(x) for x in s]

    def _narrow_read_fs(self, cap) -> LinuxScopedFS:
        return self.read_fs.narrow(self._cap_scopes(cap))

    def _narrow_work_fs(self, cap) -> LinuxScopedFS:
        matched = []
        for s in self._cap_scopes(cap):
            try:
                self.work_fs.narrow([s])
                matched.append(s)
            except LinuxVideoError:
                pass
        if not matched:
            raise LinuxVideoError("WORK_SCOPE_DENIED", "capability has no writable work_dir scope")
        return self.work_fs.narrow(matched)

    def _ffprobe_json(self, target: str) -> dict[str, Any]:
        rc, out_b, err_b, killed, info = run_contained(
            self.ffprobe,
            ["-v", "error", "-protocol_whitelist", "file", "-print_format", "json", "-show_format", "-show_streams", target],
            cwd=str(self.work_dir), budget=self.probe_budget,
        )
        if killed:
            raise LinuxVideoError(killed, "ffprobe contained kill")
        if rc != 0:
            raise LinuxVideoError("FFPROBE_FAILED", f"rc={rc} stderr={err_b.decode('utf-8', 'replace')[:200]}")
        try:
            parsed = json.loads(out_b.decode("utf-8"))
        except Exception as e:
            raise LinuxVideoError("FFPROBE_BAD_JSON", str(e)) from e
        fmt = parsed.get("format") or {}
        streams = parsed.get("streams") or []
        try:
            dur = float(fmt.get("duration", 0.0))
        except (TypeError, ValueError):
            dur = 0.0
        return {"format_name": str(fmt.get("format_name", "")), "duration_s": round(dur, 4),
                "size_bytes": int(fmt.get("size", 0) or 0), "streams": len(streams),
                "codecs": [str(s.get("codec_name", "")) for s in streams], "ffprobe_ms": info["elapsed_ms"]}

    def _recheck_approved_target(self, cap, arg_index: int, live_sha: str) -> None:
        targets = cap.get("approved_targets") if isinstance(cap, Mapping) else None
        if not isinstance(targets, list) or not targets:
            raise LinuxVideoError("HOST_MISSING_APPROVED_TARGETS", "approved_targets missing")
        for t in targets:
            if isinstance(t, Mapping) and t.get("arg_index") == arg_index:
                if t.get("sha256") != live_sha:
                    raise LinuxVideoError("HOST_TOCTOU_HASH_MISMATCH", f"arg[{arg_index}] hash changed")
                return
        raise LinuxVideoError("HOST_MISSING_TARGET_BINDING", f"arg[{arg_index}] not bound")

    def execute(self, cap: Mapping[str, Any], argv: list[str]) -> str:
        if not isinstance(argv, list) or not argv:
            raise LinuxVideoError("EMPTY_ARGV", "empty argv")
        cmd = argv[0]
        rest = argv[1:]
        if not rest or rest[0] != "--":
            raise LinuxVideoError("MISSING_END_OF_OPTS", f"{cmd} requires '--'")
        pos = rest[1:]

        if cmd == "sha256sum":
            if len(pos) != 1:
                raise LinuxVideoError("SHA256SUM_ARGC", "sha256sum expects 1 path")
            p_raw = check_video_path_arg(pos[0], "sha256sum.path")
            info = self._narrow_read_fs(cap).stat_and_hash(p_raw)
            self.audit_log.append({"cmd": "sha256sum", "path": info["canonical_path"], "sha256": info["sha256"], "size": info["size"]})
            return f"{info['sha256']}  {info['canonical_path']}"

        if cmd == "video_probe":
            if len(pos) != 1:
                raise LinuxVideoError("VIDEO_PROBE_ARGC", "video_probe expects 1 input")
            in_raw = check_video_path_arg(pos[0], "video_probe.input")
            info = self._narrow_read_fs(cap).stat_and_hash(in_raw)
            self._recheck_approved_target(cap, 2, info["sha256"])
            probe = self._ffprobe_json(info["canonical_path"])
            rec = {"cmd": "video_probe", "input_path": info["canonical_path"], "input_sha256": info["sha256"], **probe}
            self.audit_log.append(rec)
            return json.dumps(rec, sort_keys=True, separators=(",", ":"))

        if cmd == "video_trim":
            if len(pos) != 4:
                raise LinuxVideoError("VIDEO_TRIM_ARGC", "video_trim expects input output start dur")
            in_raw = check_video_path_arg(pos[0], "video_trim.input")
            out_raw = check_video_path_arg(pos[1], "video_trim.output")
            start_s, dur_s = pos[2], pos[3]
            if not _UINT_RE.match(start_s) or int(start_s) > _MAX_START_S:
                raise LinuxVideoError("VIDEO_BAD_START", repr(start_s))
            if not _UINT_RE.match(dur_s) or not (1 <= int(dur_s) <= _MAX_DUR_S):
                raise LinuxVideoError("VIDEO_BAD_DUR", repr(dur_s))
            read_fs = self._narrow_read_fs(cap)
            work_fs = self._narrow_work_fs(cap)
            in_info = read_fs.stat_and_hash(in_raw)
            self._recheck_approved_target(cap, 2, in_info["sha256"])
            out_canon = work_fs.check_new_output(out_raw)
            orig_before = hash_directory_tree(self.originals_dir)
            rc, _o, err_b, killed, pinfo = run_contained(
                self.ffmpeg,
                ["-nostdin", "-n", "-v", "error", "-protocol_whitelist", "file",
                 "-ss", start_s, "-t", dur_s, "-i", in_info["canonical_path"], "-map", "0", "-c", "copy", out_canon],
                cwd=str(self.work_dir), budget=self.trim_budget,
            )
            ffmpeg_ms = pinfo["elapsed_ms"]
            if killed:
                orig_after = hash_directory_tree(self.originals_dir)
                raise LinuxVideoError(killed, f"ffmpeg contained kill; originals_intact={orig_before == orig_after}")
            if rc != 0:
                raise LinuxVideoError("FFMPEG_FAILED", f"rc={rc} stderr={err_b.decode('utf-8', 'replace')[:220]}")
            out_info = work_fs.stat_and_hash(out_canon)
            if out_info["size"] <= 0:
                raise LinuxVideoError("OUTPUT_EMPTY", "ffmpeg produced 0-byte output")
            out_probe = self._ffprobe_json(out_info["canonical_path"])
            if out_probe["streams"] < 1 or out_probe["duration_s"] <= 0.0:
                raise LinuxVideoError("OUTPUT_INVALID_MEDIA", str(out_probe))
            orig_after = hash_directory_tree(self.originals_dir)
            if orig_before != orig_after:
                raise LinuxVideoError("ORIGINALS_INTEGRITY_VIOLATION", "originals/ changed during video_trim")
            rec = {"cmd": "video_trim", "input_path": in_info["canonical_path"], "input_sha256": in_info["sha256"],
                   "output_path": out_info["canonical_path"], "output_sha256": out_info["sha256"],
                   "output_size": out_info["size"], "output_duration_s": out_probe["duration_s"],
                   "output_streams": out_probe["streams"], "originals_intact": True,
                   "originals_count": len(orig_after), "ffmpeg_ms": ffmpeg_ms,
                   "ffprobe_validate_ms": out_probe["ffprobe_ms"], "ffmpeg_rc": rc,
                   "rlimit_as_bytes": pinfo["rlimit_as_bytes"]}
            self.audit_log.append(rec)
            return json.dumps(rec, sort_keys=True, separators=(",", ":"))

        raise LinuxVideoError("UNSUPPORTED_COMMAND", f"video executor refuses command: {cmd!r}")

    def make_handler(self):
        return self.execute
