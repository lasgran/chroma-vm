"""CHROMA v0.3.8 EXEC guard: per-command flag table, path positionals, per-file content binding.

Twin of c_vm/guard.c. Any change here must be made there (error codes are part of the parity contract).
"""

from __future__ import annotations

import hashlib
import os
import re
import stat as statmod
from typing import Any, Optional

BARE_NAME_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")

# The only command allowed to delete: one file per EXEC, owner signature bound to its SHA-256.
DELETE_COMMANDS = frozenset({"rm"})
# Commands whose ordinary use destroys or overwrites files and cannot be bound file by file: always refused.
REFUSED_DESTRUCTIVE = frozenset(
    "rmdir unlink del erase rd shred truncate srm rimraf deltree rmtree remove-item ri mkfs format "
    "mv move ren rename cp copy xcopy robocopy rsync dd tee install ln find".split()
)

BELIEF_MIN_F_BPS = 9000
BELIEF_MIN_C_BPS = 8000
GUARD_MAX_PATHS = 256


def _spec(flags: str = "", values: Optional[dict] = None, words: str = "", kinds: tuple = (), rest: str = "path") -> dict:
    return {"flags": flags, "values": values or {}, "words": frozenset(words.split()), "kinds": kinds, "rest": rest}


# Read-only commands. A flag that is not listed is refused; long (--x) flags are never accepted here.
# values: letter -> "int" | "list" | "delim" (non-path values only). kinds/rest: default positional kinds.
BUILTIN = {
    "cat": _spec("AbeEnstTv"),
    "ls": _spec("laAh1trSRdisFngo"),
    "head": _spec("qvz", {"n": "int", "c": "int"}),
    "tail": _spec("qvz", {"n": "int", "c": "int"}),
    "wc": _spec("lwcmL"),
    "stat": _spec("t"),
    "grep": _spec("invclLwxohHqsEFr", {"m": "int", "A": "int", "B": "int", "C": "int"}, kinds=("literal",)),
    "diff": _spec("uqiwbBNs", {"U": "int"}),
    "cmp": _spec("lsb"),
    "cut": _spec("s", {"d": "delim", "f": "list", "c": "list", "b": "list"}),
    "tr": _spec("dsc", rest="literal"),
    "md5sum": _spec("btz"),
    "sha256sum": _spec("btz"),
    "pwd": _spec("LP", rest="literal"),
    "uname": _spec("asrmnopv", rest="literal"),
    "id": _spec("ugnGr", rest="literal"),
    "whoami": _spec("", rest="literal"),
    "basename": _spec("az", rest="literal"),
    "dirname": _spec("z", rest="literal"),
    "realpath": _spec("emqsz"),
    "readlink": _spec("femnqz"),
    "test": _spec("fderwxshLnz", words="-eq -ne -lt -le -gt -ge -nt -ot -ef"),
    "echo": _spec("neE", rest="literal"),
    "printf": _spec("", rest="literal"),
    "true": _spec("", rest="literal"),
    "false": _spec("", rest="literal"),
    "sleep": _spec("", rest="literal"),
    "verify": _spec("", rest="literal"),
    "verify_lnx": _spec("", rest="literal"),
    "verify_win": _spec("", rest="literal"),
    "read_doc": _spec(""),
}


def _value_ok(kind: str, v: str) -> bool:
    if kind == "int":
        return 1 <= len(v) <= 9 and all("0" <= c <= "9" for c in v)
    if kind == "list":
        return 1 <= len(v) <= 64 and all(c in "0123456789,-" for c in v)
    return len(v.encode("utf-8", "surrogatepass")) == 1 and v != "/"


def classify_argv(cmd: str, argv: list, allowed_flags: Optional[tuple], arg_kinds: tuple):
    """Returns (error_code, detail, path_tokens, has_recursive).

    path_tokens: list of (argv_index, prefix) where argv[i][len(prefix):] is a path that must stay in fs_scope.
    """
    spec = BUILTIN.get(cmd)
    if cmd in DELETE_COMMANDS:
        allowed_flags = None  # no policy can add -r / -f to the delete command
    paths: list = []
    recursive = False
    pos = 0
    ended = False
    i = 1
    n = len(argv)

    def denied(tok: str):
        return "ERR_EXEC_FLAG_DENIED", f"flag {tok!r} not allowed for {cmd}", [], False

    while i < n:
        tok = argv[i]
        if not ended and tok == "--":
            ended = True
            i += 1
            continue
        if not ended and len(tok) > 1 and tok.startswith("-"):
            if spec is None:
                # Not a built-in command: only flags the destination policy lists.
                name, eq, _val = tok.partition("=")
                if name.startswith("--"):
                    if allowed_flags is None or name not in allowed_flags:
                        return denied(tok)
                    if eq:
                        if len(paths) >= GUARD_MAX_PATHS:
                            return "ERR_EXEC_FLAG_DENIED", "too many path args", [], False
                        paths.append((i, name + "="))
                else:
                    if eq:
                        return denied(tok)
                    for ch in tok[1:]:
                        if ord(ch) >= 128 or allowed_flags is None or "-" + ch not in allowed_flags:
                            return denied(tok)
                i += 1
                continue
            if tok in spec["words"]:
                if allowed_flags is not None and tok not in allowed_flags:
                    return denied(tok)
                i += 1
                continue
            if tok.startswith("--"):
                return denied(tok)
            j = 1
            while j < len(tok):
                ch = tok[j]
                if allowed_flags is not None and "-" + ch not in allowed_flags:
                    return denied(tok)
                if ch in spec["values"]:
                    val = tok[j + 1 :]
                    if not val:
                        i += 1
                        if i >= n:
                            return denied(tok)
                        val = argv[i]
                    if not _value_ok(spec["values"][ch], val):
                        return denied(tok)
                    break
                if ch not in spec["flags"]:
                    return denied(tok)
                if ch == "r" and cmd == "grep":
                    recursive = True
                j += 1
            i += 1
            continue
        # positional
        if cmd in DELETE_COMMANDS:
            kind = "path"
        else:
            if spec is None:
                kind = arg_kinds[pos] if pos < len(arg_kinds) else "path"
            else:
                base = spec["kinds"][pos] if pos < len(spec["kinds"]) else spec["rest"]
                declared = arg_kinds[pos] if pos < len(arg_kinds) else base
                kind = "path" if "path" in (base, declared) else "literal"  # built-ins: policy only tightens
        if kind == "path":
            if len(paths) >= GUARD_MAX_PATHS:
                return "ERR_EXEC_FLAG_DENIED", "too many path args", [], False
            paths.append((i, ""))
        pos += 1
        i += 1
    return "", "", paths, recursive


def needs_path(cmd: str, recursive: bool, n_paths: int) -> bool:
    """Commands that would otherwise read the working directory."""
    return n_paths == 0 and (cmd == "ls" or (cmd == "grep" and recursive))


def sha256_regular_file(path: str) -> Optional[str]:
    """SHA-256 of a regular file, never following a final symlink and never blocking on a FIFO."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        st = os.lstat(path)
        if not statmod.S_ISREG(st.st_mode) or (os.name == "nt" and bool(getattr(st, "st_reparse_tag", 0))):
            return None
        fd = os.open(path, flags)
    except (OSError, ValueError):
        return None
    try:
        if not statmod.S_ISREG(os.fstat(fd).st_mode):
            return None
        h = hashlib.sha256()
        while True:
            chunk = os.read(fd, 1 << 16)
            if not chunk:
                return h.hexdigest()
            h.update(chunk)
    except OSError:
        return None
    finally:
        os.close(fd)


def check_targets(token: Any, paths: dict, must_bind: str) -> str:
    """Compare the signed targets of an (already signature-verified) token with the files on disk.

    must_bind: "delete" (every path must be a regular file and signed), "files" (every path that is an existing
    non-directory must be signed) or "" (only check what the token signs). Returns "" when OK.
    """
    v4 = token.get("schema") == "chroma-owner-approval/0.4"
    targets = token.get("targets") if v4 else []
    signed = {t["arg_index"]: t["sha256"] for t in targets}
    for idx in signed:
        if idx not in paths:
            return "OWNER_APPROVAL_BAD_TARGETS"
    for idx, path in paths.items():
        if idx in signed:
            continue
        if must_bind == "delete" or (
            must_bind == "files" and path not in ("", "-") and os.path.lexists(path) and not os.path.isdir(path)
        ):
            return "OWNER_APPROVAL_CONTENT_BINDING_REQUIRED"
    for idx in sorted(signed):
        got = sha256_regular_file(paths[idx])
        if got is None:
            return "OWNER_APPROVAL_TARGET_UNREADABLE"
        if got != signed[idx]:
            return "OWNER_APPROVAL_TARGET_CONTENT_MISMATCH"
    return ""


def belief_is_true(raw: Any) -> bool:
    """Destination-required belief: exactly TRUE (or NARS with f >= 0.90 and c >= 0.80). Anything else is no."""
    from .isa import Truth3

    if isinstance(raw, Truth3):
        return raw == Truth3.TRUE
    if isinstance(raw, str):
        return raw.upper() == "TRUE" and raw.isascii()
    f = c = None
    if isinstance(raw, (list, tuple)) and len(raw) == 2:
        rf, rc = raw
        if all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in (rf, rc)):
            if 0.0 <= float(rf) <= 1.0 and 0.0 <= float(rc) <= 1.0:
                f, c = int(round(float(rf) * 10000.0)), min(9999, int(round(float(rc) * 10000.0)))
    elif isinstance(raw, dict) and type(raw.get("f_bps")) is int and type(raw.get("c_bps")) is int:
        if 0 <= raw["f_bps"] <= 10000 and 0 <= raw["c_bps"] <= 9999:
            f, c = raw["f_bps"], raw["c_bps"]
    return f is not None and f >= BELIEF_MIN_F_BPS and c >= BELIEF_MIN_C_BPS
