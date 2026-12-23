"""CHROMA v0.3 Durable, Atomic, Concurrency-Safe Replay Store (POSIX + Windows, shared with C99 VM).

Format (chroma-replay-store/0.3):
  {
    "schema": "chroma-replay-store/0.3",
    "frames": {
      "<frame_id>": {"expires_at_ms": <int>, "state": "reserved" | "completed"}
    },
    "s5_nonces": {"<nonce>": <expires_at_ms>, ...},
    "exec_nonces": {"<nonce>": <expires_at_ms>, ...}
  }

Crash safety (F8):
  - Frames are atomically inserted as {"state": "reserved"} BEFORE execution begins.
  - After execution finishes, the entry is atomically transitioned to {"state": "completed"}.
  - If the process crashes mid-EXEC, the frame remains "reserved" on disk and any retry is
    rejected as replay (never silently re-executed; half-done external effects require
    idempotent handlers or operator inspection).
"""

from __future__ import annotations

import errno
import json
import os
import secrets
import time
from pathlib import Path
from typing import Any, Mapping

from .isa import json_loads_checked

if os.name == "nt":
    import msvcrt
else:
    import fcntl

REPLAY_STORE_SCHEMA = "chroma-replay-store/0.3"
REPLAY_NAMESPACES = ("frames", "s5_nonces", "exec_nonces")
VALID_FRAME_STATES = frozenset({"reserved", "completed"})


class ReplayStoreError(RuntimeError):
    """Fail-closed replay store error (missing parent, unwritable, or corrupt)."""


def _sanitize_node_id(node_id: str) -> str:
    out = []
    for ch in node_id:
        if ch.isascii() and (ch.isalnum() or ch in "._-"):
            out.append(ch)
        else:
            out.append("_")
    return "".join(out) or "node"


def default_replay_store_path(node_id: str) -> Path:
    """Resolve the default durable replay store path (identical to C99 VM on POSIX & Windows)."""
    safe = _sanitize_node_id(node_id)
    env = os.environ.get("CHROMA_REPLAY_STORE", "").strip()
    if env:
        p = Path(env)
        if env.endswith("/") or env.endswith("\\") or (p.exists() and p.is_dir()):
            return p / f"replay-{safe}.json"
        return p
    home = os.environ.get("HOME", "").strip() or os.environ.get("USERPROFILE", "").strip()
    if not home:
        raise ReplayStoreError("REPLAY_STORE_ERROR:HOME_UNSET")
    state_dir = Path(home) / ".chroma"
    try:
        state_dir.mkdir(mode=0o700, parents=False, exist_ok=True)
    except OSError as e:
        raise ReplayStoreError(f"REPLAY_STORE_ERROR:CANNOT_CREATE_DEFAULT_DIR:{e}") from e
    return state_dir / f"replay-{safe}.json"


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _empty_store() -> dict[str, Any]:
    return {
        "schema": REPLAY_STORE_SCHEMA,
        "frames": {},
        "s5_nonces": {},
        "exec_nonces": {},
    }


def _validate_store_obj(obj: Any) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise ReplayStoreError("REPLAY_STORE_ERROR:CORRUPT_JSON")  # v0.3.6: same stable code as C
    if obj.get("schema") != REPLAY_STORE_SCHEMA:
        raise ReplayStoreError(f"REPLAY_STORE_ERROR:BAD_SCHEMA:{obj.get('schema')!r}")
    out: dict[str, Any] = {"schema": REPLAY_STORE_SCHEMA}

    frames = obj.get("frames")
    if not isinstance(frames, dict):
        raise ReplayStoreError("REPLAY_STORE_ERROR:BAD_NAMESPACE:frames")
    clean_frames: dict[str, dict[str, Any]] = {}
    for k, v in frames.items():
        if not isinstance(k, str) or not k:
            raise ReplayStoreError("REPLAY_STORE_ERROR:BAD_KEY:frames")
        if isinstance(v, dict):
            exp = v.get("expires_at_ms")
            st = v.get("state")
            if isinstance(exp, bool) or not isinstance(exp, int) or exp < 0:
                raise ReplayStoreError(f"REPLAY_STORE_ERROR:BAD_EXPIRY:frames:{k}")
            if not isinstance(st, str) or st not in VALID_FRAME_STATES:
                raise ReplayStoreError(f"REPLAY_STORE_ERROR:BAD_STATE:frames:{k}")
            clean_frames[k] = {"expires_at_ms": exp, "state": st}
        else:
            raise ReplayStoreError(f"REPLAY_STORE_ERROR:BAD_ENTRY:frames:{k}")
    out["frames"] = clean_frames

    for ns in ("s5_nonces", "exec_nonces"):
        m = obj.get(ns)
        if not isinstance(m, dict):
            raise ReplayStoreError(f"REPLAY_STORE_ERROR:BAD_NAMESPACE:{ns}")
        clean: dict[str, int] = {}
        for k, v in m.items():
            if not isinstance(k, str) or not k:
                raise ReplayStoreError(f"REPLAY_STORE_ERROR:BAD_KEY:{ns}")
            if isinstance(v, bool) or not isinstance(v, int) or v < 0:
                raise ReplayStoreError(f"REPLAY_STORE_ERROR:BAD_EXPIRY:{ns}:{k}")
            clean[k] = v
        out[ns] = clean
    return out


def _win_replace_file(src: Path, dst: Path) -> None:
    """Replace dst with src even if another process has dst open with share-delete."""
    import ctypes
    if not ctypes.windll.kernel32.ReplaceFileW(str(dst), str(src), None, 0, None, None):
        raise OSError(ctypes.GetLastError(), f"cannot replace {dst}")


def _read_store_bytes(path: Path) -> bytes:
    """Read the store while allowing another process to replace it (Windows share-delete)."""
    if os.name != "nt":
        return path.read_bytes()
    import ctypes
    from ctypes import wintypes

    GENERIC_READ = 0x80000000
    share = 0x00000001 | 0x00000002 | 0x00000004  # READ | WRITE | DELETE
    OPEN_EXISTING = 3
    INVALID = ctypes.c_void_p(-1).value
    CreateFileW = ctypes.windll.kernel32.CreateFileW
    CreateFileW.restype = wintypes.HANDLE
    handle = CreateFileW(str(path), GENERIC_READ, share, None, OPEN_EXISTING, 0x00000080, None)
    if handle == INVALID or handle is None:
        raise OSError(ctypes.GetLastError(), f"cannot open replay store {path}")
    try:
        chunks = []
        buf = ctypes.create_string_buffer(65536)
        read = wintypes.DWORD()
        while True:
            ok = ctypes.windll.kernel32.ReadFile(handle, buf, len(buf), ctypes.byref(read), None)
            if not ok:
                raise OSError(ctypes.GetLastError(), f"cannot read replay store {path}")
            if read.value == 0:
                break
            chunks.append(buf.raw[: read.value])
        return b"".join(chunks)
    finally:
        ctypes.windll.kernel32.CloseHandle(handle)


def _lock_fd(fd: int) -> None:
    if os.name == "nt":
        # Ensure lock file has at least 1 byte for byte-range locking
        os.lseek(fd, 0, os.SEEK_SET)
        if os.fstat(fd).st_size == 0:
            os.write(fd, b"0")
            os.lseek(fd, 0, os.SEEK_SET)
        deadline = time.monotonic() + 30.0
        while True:
            try:
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                return
            except OSError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.005)
    else:
        fcntl.flock(fd, fcntl.LOCK_EX)


def _unlock_fd(fd: int) -> None:
    if os.name == "nt":
        try:
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        except OSError:
            pass
    else:
        fcntl.flock(fd, fcntl.LOCK_UN)


class ReplayStore:
    """Crash-safe, multi-process durable replay store shared between Python and C99 VMs."""

    def __init__(self, path: str | Path, *, require_existing: bool = False) -> None:
        self.path = Path(path)
        self.lock_path = Path(f"{self.path}.lock")
        self.require_existing = bool(require_existing)

    def _open_lock(self) -> int:
        parent = self.path.parent
        if not parent.exists() or not parent.is_dir():
            raise ReplayStoreError(f"REPLAY_STORE_ERROR:PARENT_MISSING:{parent}")
        if self.path.exists() and self.path.is_dir():
            raise ReplayStoreError(f"REPLAY_STORE_ERROR:PATH_IS_DIR:{self.path}")
        try:
            fd = os.open(str(self.lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        except OSError as e:
            raise ReplayStoreError(f"REPLAY_STORE_ERROR:LOCK_OPEN_FAILED:{e}") from e
        try:
            _lock_fd(fd)
        except OSError as e:
            os.close(fd)
            raise ReplayStoreError(f"REPLAY_STORE_ERROR:LOCK_FAILED:{e}") from e
        return fd

    def _read_locked(self) -> dict[str, Any]:
        if not self.path.exists():
            if self.require_existing:
                raise ReplayStoreError(f"REPLAY_STORE_ERROR:MISSING:{self.path}")
            return _empty_store()
        try:
            raw = _read_store_bytes(self.path)
        except OSError as e:
            raise ReplayStoreError(f"REPLAY_STORE_ERROR:READ_FAILED:{e}") from e
        if len(raw) == 0:
            raise ReplayStoreError("REPLAY_STORE_ERROR:CORRUPT_EMPTY_FILE")
        try:
            obj = json_loads_checked(raw.decode("utf-8"))  # v0.3.5: too deep is corrupt, never empty
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as e:
            raise ReplayStoreError(f"REPLAY_STORE_ERROR:CORRUPT_JSON:{e}") from e
        return _validate_store_obj(obj)

    def _write_locked(self, data: Mapping[str, Any]) -> None:
        parent = self.path.parent
        tmp_name = f"{self.path.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
        tmp_path = parent / tmp_name
        payload = _canonical_json(data).encode("utf-8")
        fd = -1
        try:
            fd = os.open(str(tmp_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            view = memoryview(payload)
            written = 0
            while written < len(payload):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError(errno.EIO, "short write")
                written += n
            os.fsync(fd)
            os.close(fd)
            fd = -1
            if os.name == "nt" and self.path.exists():
                _win_replace_file(tmp_path, self.path)
            else:
                os.replace(str(tmp_path), str(self.path))
        except OSError as e:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
            try:
                # v0.3.6: ReplaceFile can fail after the old store is already gone. If the store is missing and
                # the temp file is the only copy, restore it instead of deleting it.
                if os.name == "nt" and not self.path.exists() and tmp_path.exists():
                    os.replace(str(tmp_path), str(self.path))
                elif tmp_path.exists():
                    tmp_path.unlink()
            except OSError:
                pass
            raise ReplayStoreError(f"REPLAY_STORE_ERROR:WRITE_FAILED:{e}") from e
        if os.name != "nt":
            dir_fd = -1
            try:
                dir_fd = os.open(str(parent), os.O_RDONLY)
                os.fsync(dir_fd)
            except OSError:
                pass
            finally:
                if dir_fd >= 0:
                    os.close(dir_fd)

    def check_health(self) -> None:
        """Fail-closed check that the store is lockable, readable, valid, and writable."""
        lfd = self._open_lock()
        try:
            data = self._read_locked()
            if not os.access(str(self.path.parent), os.W_OK):
                raise ReplayStoreError(f"REPLAY_STORE_ERROR:DIR_UNWRITABLE:{self.path.parent}")
            if self.path.exists() and not os.access(str(self.path), os.R_OK):
                raise ReplayStoreError(f"REPLAY_STORE_ERROR:FILE_UNREADABLE:{self.path}")
            if not self.path.exists():
                self._write_locked(data)
        finally:
            _unlock_fd(lfd)
            os.close(lfd)

    def check_and_record(
        self,
        entries: list[tuple[str, str, int, str]],
        now_ms: int,
    ) -> None:
        """Atomically verify none of entries are replayed, prune expired, and persist.

        Frames are inserted in state="reserved" (F8) before execution.
        """
        lfd = self._open_lock()
        try:
            data = self._read_locked()
            seen_batch: set[tuple[str, str]] = set()
            for ns, key, _exp, err_msg in entries:
                if ns not in REPLAY_NAMESPACES:
                    raise ReplayStoreError(f"REPLAY_STORE_ERROR:INVALID_NS:{ns}")
                if (ns, key) in seen_batch:
                    raise KeyError(err_msg)
                seen_batch.add((ns, key))
                if ns == "frames":
                    existing = data["frames"].get(key)
                    if existing is not None and existing["expires_at_ms"] >= now_ms:
                        raise KeyError(err_msg)
                else:
                    existing_exp = data[ns].get(key)
                    if existing_exp is not None and existing_exp >= now_ms:
                        raise KeyError(err_msg)
            # Prune expired entries
            data["frames"] = {k: v for k, v in data["frames"].items() if v["expires_at_ms"] >= now_ms}
            for ns in ("s5_nonces", "exec_nonces"):
                data[ns] = {k: v for k, v in data[ns].items() if v >= now_ms}
            # Insert new entries (frames start in "reserved" state)
            for ns, key, exp_ms, _err in entries:
                if ns == "frames":
                    data["frames"][key] = {"expires_at_ms": int(exp_ms), "state": "reserved"}
                else:
                    data[ns][key] = int(exp_ms)
            self._write_locked(data)
        finally:
            _unlock_fd(lfd)
            os.close(lfd)

    def mark_frame_completed(self, frame_id: str, now_ms: int) -> None:
        """Atomically transition a reserved frame entry to state="completed" (F8)."""
        lfd = self._open_lock()
        try:
            data = self._read_locked()
            entry = data["frames"].get(frame_id)
            if entry is not None:
                entry["state"] = "completed"
                data["frames"] = {k: v for k, v in data["frames"].items() if v["expires_at_ms"] >= now_ms}
                self._write_locked(data)
        finally:
            _unlock_fd(lfd)
            os.close(lfd)
