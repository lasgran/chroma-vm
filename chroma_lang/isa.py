"""CHROMA v0.2 Binary ISA, Fixed-Point Epistemic Primitives, Hardened Security Guards & Disassembler."""

from __future__ import annotations

import hashlib
import json
import re
import struct
import unicodedata
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Optional

CHRM_MAGIC = b"CHRM"
CHRM_VERSION = 1  # Wire-compatible with CHRM v0x01; v0.2 hardens verifier, compiler, receipts & thaw

FLAG_STRICT_CAP = 0x01
FLAG_REQUIRE_ENDORSE_BPB = 0x02

CONST_UTF8_STR = 1
CONST_INT64 = 2
CONST_EXEC_CMD_JSON = 3

MAX_REGS = 32
MAX_BOIL_STEPS = 1_000_000
VALID_DATA_PROVENANCES = frozenset({"const_data", "remote", "exec_output", "untrusted"})


class Color(IntEnum):
    DATA = 0
    CAP = 1
    GATE = 2
    EXEC = 3


class Truth3(IntEnum):
    FALSE = 0
    TRUE = 1
    UNDEFINED = 2


class Opcode(IntEnum):
    NOP = 0x00
    PUSH_DATA = 0x01
    PUSH_TRUTH = 0x02
    PUSH_NARS = 0x03
    LOAD = 0x04
    STORE = 0x05
    LOAD_CAP = 0x06
    ENDORSE = 0x07
    NARS_TO_GATE = 0x08
    GATE_NOT = 0x09
    GATE_AND = 0x0A
    GATE_OR = 0x0B
    BRANCH3 = 0x0C
    JMP = 0x0D
    EXEC = 0x0E
    REMEMBER = 0x0F
    HOP = 0x10
    ESCALATE_S5 = 0x11
    RESTART_5ESS = 0x12
    QUERY_BELIEF = 0x13
    HALT = 0xFF


# Security guards baked directly into ISA verification (closing AGY-RT, BD-RT, CN2-RT & CHROMA-v0.1 #1..#9)
FORBIDDEN_SHELL_EXES = frozenset(
    {
        "sh",
        "bash",
        "zsh",
        "dash",
        "ash",
        "ksh",
        "csh",
        "tcsh",
        "fish",
        "cmd",
        "command",
        "powershell",
        "pwsh",
        "wscript",
        "cscript",
        "mshta",
        "rundll32",
        "regsvr32",
        "eval",
        "exec",
        "busybox",
        "env",
        "xargs",
        "nohup",
        "sudo",
        "su",
        "doas",
        "chroot",
        "nice",
        "timeout",
        "stdbuf",
        "expect",
        "setsid",
        "script",
        "watch",
        "flock",
        "parallel",
        "ssh",
        "awk",
        "gawk",
        "mawk",
        "nawk",
    }
)

# Exact long/word flags AND single-letter short flags (catches bundled flags like `-uc`, `-Bc`, `-pe`)
INLINE_EVAL_LONG_FLAGS: dict[str, frozenset[str]] = {
    "python": frozenset({"-c", "--command"}),
    "py": frozenset({"-c"}),
    "node": frozenset({"-e", "--eval", "-p", "--print"}),
    "deno": frozenset({"eval"}),
    "bun": frozenset({"-e", "--eval", "-p", "--print"}),
    "perl": frozenset({"-e", "-E"}),
    "ruby": frozenset({"-e"}),
    "php": frozenset({"-r", "-B", "-R", "-F", "-E"}),
    "lua": frozenset({"-e"}),
}

INLINE_EVAL_SHORT_LETTERS: dict[str, frozenset[str]] = {
    "python": frozenset({"c"}),
    "py": frozenset({"c"}),
    "node": frozenset({"e", "p"}),
    "bun": frozenset({"e", "p"}),
    "perl": frozenset({"e", "E"}),
    "ruby": frozenset({"e"}),
    "php": frozenset({"r", "B", "R", "F", "E"}),
    "lua": frozenset({"e"}),
}

SHELL_METACHARS = frozenset({"|", "&", ";", "`", "$", "(", ")", "<", ">", "\n", "\r", "\x00"})
# Concrete promoted argv values block command chaining, pipes, redirection, substitution & control chars
# while allowing benign parentheses like "ok:agy-junon:verify_win(...)" or "report (v2)" (since '$' and '`' are blocked).
ARG_SHELL_METACHARS = frozenset({"|", "&", ";", "`", "$", "<", ">", "\n", "\r", "\x00"})

_VERSIONED_INTERPRETER_RE = re.compile(
    r"^(python|py|node|nodejs|deno|bun|perl|ruby|php|lua)(?:[0-9]+(?:\.[0-9]+)*)?$"
)


def strip_invisible_and_nfkc(text: str) -> str:
    norm = unicodedata.normalize("NFKC", text)
    return "".join(ch for ch in norm if unicodedata.category(ch) != "Cf")


def has_forbidden_control_chars(text: str) -> Optional[str]:
    for ch in text:
        cat = unicodedata.category(ch)
        if cat == "Cf":
            return f"INVISIBLE_CF_CHAR:U+{ord(ch):04X}"
        if cat == "Cc" and ch not in ("\t", "\n", "\r"):
            return f"CONTROL_CC_CHAR:U+{ord(ch):04X}"
    return None


def _exe_name_too_long(raw_exe: str) -> bool:
    """v0.3.3 memoria F11: twin of the C99 check. The C normalizer writes the basename (after NFKC/Cf strip,
    drive strip, ADS split and trailing dot/space strip, BEFORE chained extension strip) into a 512-byte
    buffer and now rejects names that do not fit instead of truncating them."""
    s = strip_invisible_and_nfkc(raw_exe).replace("\\", "/").strip()
    while len(s) >= 2 and s[0].isalpha() and s[1] == ":":
        s = s[2:].lstrip()
    base = s.rsplit("/", 1)[-1]
    if ":" in base:
        base = base.split(":", 1)[0]
    base = base.rstrip(". ")
    return len(base.encode("utf-8")) + 1 > 512


def normalize_ntfs_exe_name(raw_exe: str) -> str:
    """Normalize Windows drive-relative paths (`C:cmd.exe`), NTFS trailing dots/spaces/ADS & POSIX paths."""
    s = strip_invisible_and_nfkc(raw_exe).replace("\\", "/").strip()
    # Fix #2: strip Windows drive prefix (`C:cmd.exe` or `C:/Windows/cmd.exe`) BEFORE ADS ':' split!
    while len(s) >= 2 and s[0].isalpha() and s[1] == ":":
        s = s[2:].lstrip()
    base = s.rsplit("/", 1)[-1]
    # Strip NTFS Alternate Data Stream (:stream)
    if ":" in base:
        base = base.split(":", 1)[0]
    base = base.rstrip(". ").lower()
    # Strip chained extensions (e.g. cmd.exe. or foo.bat)
    changed = True
    while changed:
        changed = False
        for ext in (".exe", ".cmd", ".bat", ".com", ".ps1", ".vbs", ".js", ".mjs", ".cjs"):
            if base.endswith(ext):
                base = base[: -len(ext)].rstrip(". ")
                changed = True
                break
    return base


def normalize_interpreter_family(exe_norm: str) -> str:
    """Fix #3: map versioned interpreters (`python3.13`, `python313`, `perl5.38`, `node20`) to canonical family."""
    m = _VERSIONED_INTERPRETER_RE.match(exe_norm)
    if not m:
        return exe_norm
    fam = m.group(1)
    if fam == "nodejs":
        return "node"
    return fam


def _is_inline_eval_flag(exe_family: str, tok: str) -> bool:
    head = tok.split("=", 1)[0] if tok.startswith("--") and "=" in tok else tok
    if head in INLINE_EVAL_LONG_FLAGS.get(exe_family, frozenset()):
        return True
    short_letters = INLINE_EVAL_SHORT_LETTERS.get(exe_family, frozenset())
    if short_letters and tok.startswith("-") and not tok.startswith("--") and len(tok) >= 2:
        # Bundled short flags (`-uc`, `-Bc`, `-pe`, `-cprint(1)`): check if any letter triggers eval!
        for ch in tok[1:]:
            if ch in short_letters:
                return True
    return False


def validate_exec_template(argv_prefix: list[str]) -> Optional[str]:
    """Validate an immutable EXEC command template at compile time and bytecode verify time."""
    if not argv_prefix or not isinstance(argv_prefix, list):
        return "EXEC_EMPTY_ARGV"
    if not all(isinstance(tok, str) and tok != "" for tok in argv_prefix):
        return "EXEC_NON_STRING_TOKEN"
    # v0.3.3 memoria F10: an embedded NUL in argv[0] is a control character (parity with C99, which compares
    # argv[0] as a C string and would otherwise ignore everything after the NUL).
    if "\x00" in argv_prefix[0]:
        return "CONTROL_CHAR_FORBIDDEN:CONTROL_CC_CHAR:U+0000"
    # v0.3.3 memoria F11
    if _exe_name_too_long(argv_prefix[0]):
        return "EXEC_ARGV0_TOO_LONG"
    exe_norm = normalize_ntfs_exe_name(argv_prefix[0])
    if exe_norm in FORBIDDEN_SHELL_EXES:
        return f"SHELL_WRAPPER_FORBIDDEN:{argv_prefix[0]}"
    exe_family = normalize_interpreter_family(exe_norm)
    saw_end_opts = False
    for tok in argv_prefix[1:]:
        ctrl = has_forbidden_control_chars(tok)
        if ctrl:
            return f"CONTROL_CHAR_FORBIDDEN:{ctrl}"
        if any(ch in SHELL_METACHARS for ch in tok):
            return f"SHELL_META_FORBIDDEN:{tok!r}"
        if tok == "--":
            saw_end_opts = True
            continue
        if exe_norm == "find" and tok in ("-exec", "-execdir", "-ok", "-okdir"):
            return f"FIND_EXEC_FORBIDDEN:{tok}"
        if not saw_end_opts and _is_inline_eval_flag(exe_family, tok):
            return f"INTERPRETER_INLINE_EVAL_FORBIDDEN:{exe_norm} {tok}"
    # v0.3.8 (RT-01): argv[0] is a bare command name; checked last so older codes keep their precedence.
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", argv_prefix[0]):
        return "EXEC_ARGV0_NOT_BARE_NAME"
    return None


def kleene_not(a: Truth3) -> Truth3:
    if a == Truth3.TRUE:
        return Truth3.FALSE
    if a == Truth3.FALSE:
        return Truth3.TRUE
    return Truth3.UNDEFINED


def kleene_and(a: Truth3, b: Truth3) -> Truth3:
    if a == Truth3.FALSE or b == Truth3.FALSE:
        return Truth3.FALSE
    if a == Truth3.TRUE and b == Truth3.TRUE:
        return Truth3.TRUE
    return Truth3.UNDEFINED


def kleene_or(a: Truth3, b: Truth3) -> Truth3:
    if a == Truth3.TRUE or b == Truth3.TRUE:
        return Truth3.TRUE
    if a == Truth3.FALSE and b == Truth3.FALSE:
        return Truth3.FALSE
    return Truth3.UNDEFINED


def nars_bps_to_truth3(f_bps: int, c_bps: int, f_true_bps: int, f_false_bps: int, c_min_bps: int) -> Truth3:
    if not (0 <= f_bps <= 10000 and 0 <= c_bps <= 9999):
        raise ValueError(f"INVALID_NARS_BPS: f={f_bps}, c={c_bps}")
    if c_bps < c_min_bps:
        return Truth3.UNDEFINED
    if f_bps >= f_true_bps:
        return Truth3.TRUE
    if f_bps <= f_false_bps:
        return Truth3.FALSE
    return Truth3.UNDEFINED


@dataclass(frozen=True)
class ChromaValue:
    """A color-tagged runtime value in the CHROMA VM."""

    color: Color
    kind: str  # "str" | "int" | "truth3" | "nars" | "cap" | "exec"
    payload: Any
    endorsed: bool = False
    receipt_sha256: str = ""
    provenance: str = ""

    def to_wire_dict(self) -> dict[str, Any]:
        return {
            "color": int(self.color),
            "kind": self.kind,
            "payload": self.payload,
            "endorsed": bool(self.endorsed),
            "receipt_sha256": self.receipt_sha256,
            "provenance": self.provenance,
        }

    @classmethod
    def from_wire_dict(cls, d: dict[str, Any], *, require_provenance: bool = False) -> "ChromaValue":
        if not isinstance(d, dict):
            raise ValueError("VALUE_NOT_OBJECT")
        raw_color = d.get("color")
        raw_kind = d.get("kind")
        if type(raw_color) is not int or raw_color not in (0, 1, 2, 3):
            raise ValueError("VALUE_BAD_COLOR_OR_KIND")
        if type(raw_kind) is not str:
            raise ValueError("VALUE_BAD_COLOR_OR_KIND")
        # v0.3.3 memoria F17: the C99 twin stores kind in char kind[16]; reject kinds of 16+ UTF-8 bytes
        # instead of letting C truncate them (parity).
        if len(raw_kind.encode("utf-8", "surrogatepass")) >= 16:
            raise ValueError("VALUE_BAD_COLOR_OR_KIND")
        color = Color(raw_color)
        kind = raw_kind
        if "payload" not in d:
            raise ValueError("VALUE_MISSING_PAYLOAD")
        payload = d["payload"]
        if kind == "truth3":
            if type(payload) is not int or payload not in (0, 1, 2):
                raise ValueError("BAD_TRUTH3")
            payload = int(Truth3(payload))
        elif kind == "nars":
            if not isinstance(payload, dict):
                raise ValueError("BAD_NARS")
            f_bps = payload.get("f_bps")
            c_bps = payload.get("c_bps")
            if type(f_bps) is not int or type(c_bps) is not int:
                raise ValueError("BAD_NARS")
            if not (0 <= f_bps <= 10000 and 0 <= c_bps <= 9999):
                raise ValueError("NARS_BPS_OUT_OF_RANGE")
            payload = {"f_bps": f_bps, "c_bps": c_bps}
        elif kind == "int":
            if type(payload) is not int or payload < -(1 << 63) or payload > (1 << 63) - 1:
                raise ValueError("BAD_INT64_PAYLOAD")
        elif kind == "str":
            if type(payload) is not str:
                raise ValueError("STR_PAYLOAD_NOT_STR")
        elif kind == "cap":
            if not isinstance(payload, dict):
                raise ValueError("CAP_PAYLOAD_NOT_OBJECT")
        raw_end = d.get("endorsed", False)
        if type(raw_end) is not bool:
            raise ValueError("VALUE_BAD_ENDORSED_TYPE")
        raw_rcpt = d.get("receipt_sha256", "")
        if type(raw_rcpt) is not str:
            raise ValueError("VALUE_BAD_RECEIPT_TYPE")
        raw_prov = d.get("provenance", None)
        if color == Color.DATA:
            if raw_prov is None:
                if require_provenance:
                    raise ValueError("FRAME_MISSING_PROVENANCE")
                prov = "untrusted"
            else:
                if type(raw_prov) is not str or raw_prov not in VALID_DATA_PROVENANCES:
                    raise ValueError(f"FRAME_INVALID_PROVENANCE:{raw_prov!r}")
                prov = raw_prov
        else:
            if raw_prov not in (None, ""):
                raise ValueError(f"FRAME_INVALID_PROVENANCE:{raw_prov!r}")
            prov = ""
        return cls(
            color=color,
            kind=kind,
            payload=payload,
            endorsed=raw_end,
            receipt_sha256=raw_rcpt,
            provenance=prov,
        )

    def pretty(self) -> str:
        c = self.color.name
        if self.kind == "truth3":
            return f"?{Truth3(int(self.payload)).name}"
        if self.kind == "nars":
            return f"?NARS<{self.payload['f_bps']/10000:.4f},{self.payload['c_bps']/10000:.4f}>"
        if self.kind == "cap":
            return f"@{self.payload.get('name', 'cap')}({self.payload.get('node', '*')})"
        if self.kind == "str":
            tag = "#DATA*" if self.endorsed else "#DATA"
            return f"{tag}({self.payload!r})"
        if self.kind == "int":
            tag = "#DATA*" if self.endorsed else "#DATA"
            return f"{tag}({self.payload})"
        return f"{c}({self.payload!r})"


@dataclass
class ChromaModule:
    """Compiled binary CHROMA program module."""

    program_id: str
    flags: int = FLAG_STRICT_CAP | FLAG_REQUIRE_ENDORSE_BPB
    const_pool: list[tuple[int, Any]] = field(default_factory=list)
    cap_pool: list[dict[str, Any]] = field(default_factory=list)
    code: bytes = b""

    def to_bytes(self) -> bytes:
        return encode_module(self)

    def sha256(self) -> str:
        return hashlib.sha256(self.to_bytes()).hexdigest()


def encode_module(mod: ChromaModule) -> bytes:
    if module_embedded_depth_exceeds(mod):  # v0.3.5 (after review): refuse instead of RecursionError in json.dumps
        raise ValueError("CHRM_JSON_TOO_DEEP")
    pid_bytes = mod.program_id.encode("utf-8")
    out = bytearray()
    out += struct.pack(
        "<4sBBHHHI",
        CHRM_MAGIC,
        CHRM_VERSION,
        mod.flags & 0xFF,
        len(mod.const_pool),
        len(mod.cap_pool),
        len(mod.code),
        len(pid_bytes),
    )
    out += pid_bytes

    for kind, val in mod.const_pool:
        if kind == CONST_UTF8_STR:
            raw = str(val).encode("utf-8")
        elif kind == CONST_INT64:
            raw = struct.pack("<q", int(val))
        elif kind == CONST_EXEC_CMD_JSON:
            raw = json.dumps(val, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        else:
            raise ValueError(f"Unknown const kind: {kind}")
        out += struct.pack("<BI", kind, len(raw))
        out += raw

    for cap in mod.cap_pool:
        raw = json.dumps(cap, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        out += struct.pack("<I", len(raw))
        out += raw

    out += mod.code
    return bytes(out)


def json_container_depth(v: Any) -> int:
    """Number of nested containers on the deepest path (a scalar has depth 0, [] has depth 1)."""
    if isinstance(v, dict):
        return 1 + max((json_container_depth(x) for x in v.values()), default=0)
    if isinstance(v, list):
        return 1 + max((json_container_depth(x) for x in v), default=0)
    return 0


# v0.3.5: one rule for every JSON document either VM reads: at most 200 container levels, the root
# container being level 1, scalars adding nothing; 201 or more is refused (SPEC-CHROMA-v0.3.5.md 9.8).
JSON_DOC_MAX_DEPTH = 200


def json_depth_exceeds(v: Any, limit: int = JSON_DOC_MAX_DEPTH) -> bool:
    """True if v has more than `limit` container levels. Iterative: safe for objects of any depth,
    including deeper than the Python recursion limit. Only dict/list (and tuples) are containers."""
    stack = [(v, 1 if isinstance(v, (dict, list, tuple)) else 0)]
    while stack:
        x, d = stack.pop()
        if d > limit:
            return True
        if isinstance(x, dict):
            for y in x.values():
                if isinstance(y, (dict, list, tuple)):
                    stack.append((y, d + 1))
        elif isinstance(x, (list, tuple)):
            for y in x:
                if isinstance(y, (dict, list, tuple)):
                    stack.append((y, d + 1))
    return False


_FRAME_DOC_FIELDS = (
    "frame_id", "schema", "program_id", "bytecode_sha256", "bytecode_b64", "source_node", "target_node",
    "pc", "boil_remaining", "hop_count", "stack", "regs", "trace_sha256", "timestamp_ms", "reason",
    "content_sha256", "node_sig",
)


def frame_object_depth_exceeds(frame: Any, limit: int = JSON_DOC_MAX_DEPTH) -> bool:
    """v0.3.5 (after review): depth of a ChromaFreezeFrame object counted as its JSON document form
    (to_dict: root object = level 1, stack/regs/node_sig = level 2, ...). Builds only a shallow dict of the
    document fields and walks it iteratively, so it is safe at any depth and never uses asdict."""
    doc = {k: getattr(frame, k, None) for k in _FRAME_DOC_FIELDS}
    return json_depth_exceeds(doc, limit)


def module_embedded_depth_exceeds(mod: Any) -> bool:
    """v0.3.5 (after review): embedded limit for a ChromaModule object: EXEC consts and caps, 198 accepted,
    199 refused (same limit decode_module applies to bytes). Iterative."""
    lim = JSON_MAX_DEPTH - FRAME_LEVELS + 1
    for item in list(getattr(mod, "const_pool", None) or []):
        try:
            kind, val = item
        except (TypeError, ValueError):
            continue
        if kind == CONST_EXEC_CMD_JSON and json_depth_exceeds(val, lim):
            return True
    for cap in list(getattr(mod, "cap_pool", None) or []):
        if json_depth_exceeds(cap, lim):
            return True
    return False


def json_loads_checked(text: Any, limit: int = JSON_DOC_MAX_DEPTH, **kw: Any) -> Any:
    """json.loads plus the document depth rule. Raises ValueError("nesting too deep") when the document has
    more than `limit` container levels, including when json.loads itself hits RecursionError on very deep text."""
    try:
        v = json.loads(text, **kw)
    except RecursionError as e:
        raise ValueError("nesting too deep") from e
    if json_depth_exceeds(v, limit):
        raise ValueError("nesting too deep")
    return v


def _reject_nul_keys(v: Any) -> None:
    """v0.3.3 memoria F10: object keys containing NUL are rejected (the C99 twin stores keys as C strings,
    where "node\\u0000x" would otherwise alias "node")."""
    stack = [v]
    while stack:
        x = stack.pop()
        if isinstance(x, dict):
            for k, y in x.items():
                if "\x00" in k:
                    raise ValueError("CHRM_JSON_NUL_IN_KEY")
                stack.append(y)
        elif isinstance(x, list):
            stack.extend(x)


# v0.3.3 memoria F15: the C99 parser rejects nesting deeper than 200 container levels; JSON embedded in a
# module is wrapped by 3 more levels inside a freeze frame, so it may use at most 197.
JSON_MAX_DEPTH = 200
FRAME_LEVELS = 3


def _check_embedded_json(v: Any) -> None:
    _reject_nul_keys(v)
    if json_depth_exceeds(v, JSON_MAX_DEPTH - FRAME_LEVELS + 1):  # C checks depth > 200 before entering a container, so 198 levels fit
        raise ValueError("CHRM_JSON_TOO_DEEP")


def decode_module(raw: bytes) -> ChromaModule:
    if len(raw) < 16:
        raise ValueError("CHRM_TRUNCATED_HEADER")
    magic, ver, flags, c_cnt, cap_cnt, code_len, pid_len = struct.unpack_from("<4sBBHHHI", raw, 0)
    if magic != CHRM_MAGIC:
        raise ValueError(f"CHRM_BAD_MAGIC:{magic!r}")
    if ver != CHRM_VERSION:
        raise ValueError(f"CHRM_UNSUPPORTED_VERSION:{ver}")
    pos = 16
    if pos + pid_len > len(raw):
        raise ValueError("CHRM_TRUNCATED_PROGRAM_ID")
    try:
        program_id = raw[pos : pos + pid_len].decode("utf-8")
    except UnicodeDecodeError as e:  # v0.3.6: stable code, same as the C99 twin
        raise ValueError("CHRM_PROGRAM_ID_NOT_UTF8") from e
    pos += pid_len

    const_pool: list[tuple[int, Any]] = []
    for _ in range(c_cnt):
        if pos + 5 > len(raw):
            raise ValueError("CHRM_TRUNCATED_CONST_HDR")
        kind, blen = struct.unpack_from("<BI", raw, pos)
        pos += 5
        if pos + blen > len(raw):
            raise ValueError("CHRM_TRUNCATED_CONST_BODY")
        chunk = raw[pos : pos + blen]
        pos += blen
        if kind == CONST_UTF8_STR:
            try:
                const_pool.append((kind, chunk.decode("utf-8")))
            except UnicodeDecodeError as e:  # v0.3.6
                raise ValueError("CHRM_CONST_NOT_UTF8") from e
        elif kind == CONST_INT64:
            if blen != 8:
                raise ValueError("CHRM_BAD_INT64_LEN")
            const_pool.append((kind, struct.unpack("<q", chunk)[0]))
        elif kind == CONST_EXEC_CMD_JSON:
            try:
                cj = json.loads(chunk.decode("utf-8"))
            except RecursionError as e:  # v0.3.5: very deep text is refused like any too-deep JSON
                raise ValueError("CHRM_JSON_TOO_DEEP") from e
            except UnicodeDecodeError as e:  # v0.3.6: C checks UTF-8 before parsing
                raise ValueError("CHRM_CONST_NOT_UTF8") from e
            except json.JSONDecodeError as e:  # v0.3.6: stable code, same as the C99 twin
                raise ValueError("CHRM_BAD_EXEC_JSON") from e
            _check_embedded_json(cj)  # v0.3.3 memoria F10/F15
            const_pool.append((kind, cj))
        else:
            raise ValueError(f"CHRM_BAD_CONST_KIND:{kind}")

    cap_pool: list[dict[str, Any]] = []
    for _ in range(cap_cnt):
        if pos + 4 > len(raw):
            raise ValueError("CHRM_TRUNCATED_CAP_HDR")
        (jlen,) = struct.unpack_from("<I", raw, pos)
        pos += 4
        if pos + jlen > len(raw):
            raise ValueError("CHRM_TRUNCATED_CAP_BODY")
        try:
            cap_obj = json.loads(raw[pos : pos + jlen].decode("utf-8"))
        except RecursionError as e:  # v0.3.5
            raise ValueError("CHRM_JSON_TOO_DEEP") from e
        except UnicodeDecodeError as e:  # v0.3.6: C checks UTF-8 before parsing
            raise ValueError("CHRM_CAP_NOT_UTF8") from e
        except json.JSONDecodeError as e:  # v0.3.6: stable code, same as the C99 twin
            raise ValueError("CHRM_BAD_CAP_JSON") from e
        if not isinstance(cap_obj, dict):
            raise ValueError("CHRM_CAP_NOT_OBJECT")
        _check_embedded_json(cap_obj)  # v0.3.3 memoria F10/F15
        cap_pool.append(cap_obj)
        pos += jlen

    if pos + code_len != len(raw):
        raise ValueError(f"CHRM_CODE_LEN_MISMATCH: expected {pos + code_len}, got {len(raw)}")
    code = raw[pos : pos + code_len]
    return ChromaModule(
        program_id=program_id,
        flags=flags,
        const_pool=const_pool,
        cap_pool=cap_pool,
        code=code,
    )


def analyze_code_boundaries(mod: ChromaModule) -> tuple[set[int], set[int], set[int], list[str]]:
    """Decode instruction boundaries + HOP/S5 resume PCs + verify every jump lands on an exact instruction start.

    Closes Night findings #1 (unaligned JMP/BRANCH3 overlapping-instruction gadget) and #9 (unaligned thaw PC).
    """
    errs: list[str] = []
    valid_pcs: set[int] = set()
    hop_resume_pcs: set[int] = set()
    s5_resume_pcs: set[int] = set()
    jump_targets: list[tuple[int, str, int]] = []

    code = mod.code
    pc = 0
    n = len(code)
    while pc < n:
        op_pc = pc
        valid_pcs.add(op_pc)
        op_byte = code[pc]
        try:
            op = Opcode(op_byte)
        except ValueError:
            errs.append(f"PC={op_pc}:UNKNOWN_OPCODE:0x{op_byte:02x}")
            break
        pc += 1
        if op in (Opcode.NOP, Opcode.GATE_NOT, Opcode.GATE_AND, Opcode.GATE_OR, Opcode.HALT):
            continue
        elif op in (Opcode.PUSH_DATA, Opcode.HOP, Opcode.ESCALATE_S5, Opcode.QUERY_BELIEF):
            if pc + 2 > n:
                errs.append(f"PC={op_pc}:TRUNCATED_{op.name}")
                break
            (idx,) = struct.unpack_from("<H", code, pc)
            pc += 2
            if idx >= len(mod.const_pool):
                errs.append(f"PC={op_pc}:CONST_OOB:{idx}")
            if op == Opcode.HOP:
                if pc == n:
                    errs.append(f"PC={op_pc}:HOP_AT_END_OF_CODE")
                else:
                    hop_resume_pcs.add(pc)
            elif op == Opcode.ESCALATE_S5:
                if pc == n:
                    errs.append(f"PC={op_pc}:ESCALATE_S5_AT_END_OF_CODE")
                else:
                    s5_resume_pcs.add(pc)
        elif op == Opcode.ENDORSE:
            if pc + 2 > n:
                errs.append(f"PC={op_pc}:TRUNCATED_ENDORSE")
                break
            pc += 2
        elif op == Opcode.LOAD_CAP:
            if pc + 2 > n:
                errs.append(f"PC={op_pc}:TRUNCATED_LOAD_CAP")
                break
            (idx,) = struct.unpack_from("<H", code, pc)
            pc += 2
            if idx >= len(mod.cap_pool):
                errs.append(f"PC={op_pc}:CAP_OOB:{idx}")
        elif op in (Opcode.PUSH_TRUTH, Opcode.LOAD, Opcode.STORE, Opcode.RESTART_5ESS):
            if pc + 1 > n:
                errs.append(f"PC={op_pc}:TRUNCATED_{op.name}")
                break
            arg = code[pc]
            pc += 1
            if op == Opcode.PUSH_TRUTH and arg not in (0, 1, 2):
                errs.append(f"PC={op_pc}:BAD_TRUTH3:{arg}")
            if op in (Opcode.LOAD, Opcode.STORE) and arg >= MAX_REGS:
                errs.append(f"PC={op_pc}:REG_OOB:{arg}")
            if op == Opcode.RESTART_5ESS and arg not in (1, 2, 3):
                errs.append(f"PC={op_pc}:BAD_5ESS_PHASE:{arg}")
        elif op == Opcode.PUSH_NARS:
            if pc + 4 > n:
                errs.append(f"PC={op_pc}:TRUNCATED_PUSH_NARS")
                break
            f_bps, c_bps = struct.unpack_from("<HH", code, pc)
            pc += 4
            if f_bps > 10000 or c_bps > 9999:
                errs.append(f"PC={op_pc}:BAD_NARS_BPS:({f_bps},{c_bps})")
        elif op == Opcode.NARS_TO_GATE:
            if pc + 6 > n:
                errs.append(f"PC={op_pc}:TRUNCATED_NARS_TO_GATE")
                break
            pc += 6
        elif op == Opcode.BRANCH3:
            if pc + 6 > n:
                errs.append(f"PC={op_pc}:TRUNCATED_BRANCH3")
                break
            ot, of, ou = struct.unpack_from("<hhh", code, pc)
            pc += 6
            for label, off in (("T", ot), ("F", of), ("U", ou)):
                jump_targets.append((op_pc, f"BRANCH3_{label}", pc + off))
        elif op == Opcode.JMP:
            if pc + 2 > n:
                errs.append(f"PC={op_pc}:TRUNCATED_JMP")
                break
            (off,) = struct.unpack_from("<h", code, pc)
            pc += 2
            jump_targets.append((op_pc, "JMP", pc + off))
        elif op == Opcode.EXEC:
            if pc + 3 > n:
                errs.append(f"PC={op_pc}:TRUNCATED_EXEC")
                break
            cidx, _argc = struct.unpack_from("<HB", code, pc)
            pc += 3
            if cidx >= len(mod.const_pool) or mod.const_pool[cidx][0] != CONST_EXEC_CMD_JSON:
                errs.append(f"PC={op_pc}:EXEC_BAD_CMD_CONST:{cidx}")
        elif op == Opcode.REMEMBER:
            if pc + 4 > n:
                errs.append(f"PC={op_pc}:TRUNCATED_REMEMBER")
                break
            cidx, _wpos = struct.unpack_from("<HH", code, pc)
            pc += 4
            if cidx >= len(mod.const_pool):
                errs.append(f"PC={op_pc}:REMEMBER_CONST_OOB:{cidx}")

    valid_targets = valid_pcs | {n}
    for src_pc, kind, tgt in jump_targets:
        if not (0 <= tgt <= n):
            errs.append(f"PC={src_pc}:{kind}_OOB:{tgt}")
        elif tgt not in valid_targets:
            errs.append(f"PC={src_pc}:{kind}_UNALIGNED_TARGET:{tgt}")

    return valid_pcs, hop_resume_pcs, s5_resume_pcs, errs


def verify_module_static(mod: ChromaModule) -> list[str]:
    """Hardened v0.2 static verifier: always-on strict CAP, CAP boil bounds, shell/eval checks & aligned jumps."""
    errs: list[str] = []

    # Fix #6a: ALWAYS require at least one @cap regardless of untrusted flags byte!
    if not mod.cap_pool:
        errs.append("MISSING_CAP_BLOCK: CHROMA v0.2 requires at least one @cap declaration (flags=0 bypass disabled)")

    for i, cap in enumerate(mod.cap_pool):
        if not isinstance(cap, dict):
            errs.append(f"CAP[{i}]:NOT_OBJECT")
            continue
        boil_val = cap.get("boil_steps")
        if not isinstance(boil_val, int) or isinstance(boil_val, bool) or not (1 <= boil_val <= MAX_BOIL_STEPS):
            errs.append(f"CAP[{i}]:INVALID_BOIL_STEPS:{boil_val!r}")
        for cmd in cap.get("cmd_allowlist", []):
            if _exe_name_too_long(str(cmd)):  # v0.3.3 memoria F11
                errs.append(f"CAP[{i}]:ALLOWLIST_NAME_TOO_LONG")
            if normalize_ntfs_exe_name(str(cmd)) in FORBIDDEN_SHELL_EXES:
                errs.append(f"SHELL_WRAPPER_FORBIDDEN: @cap '{cap.get('name')}' allows {cmd!r}")

    for idx, (kind, val) in enumerate(mod.const_pool):
        if kind == CONST_EXEC_CMD_JSON:
            err = validate_exec_template(val)
            if err:
                errs.append(f"CONST[{idx}]:{err}")

    _valid_pcs, _hop_pcs, _s5_pcs, code_errs = analyze_code_boundaries(mod)
    errs.extend(code_errs)
    return errs


def disassemble_module(mod: ChromaModule) -> str:
    """Human-readable transparent disassembly (always inspectable by the owner (S5))."""
    lines = [
        f"; CHROMA v0.2 Module '{mod.program_id}' | sha256={mod.sha256()[:16]}... | bytes={len(mod.to_bytes())}",
        f"; CAPs ({len(mod.cap_pool)}):",
    ]
    for i, cap in enumerate(mod.cap_pool):
        lines.append(
            f";   @cap[{i}] {cap.get('name')} node={cap.get('node')} allow={cap.get('cmd_allowlist')} boil={cap.get('boil_steps')}"
        )
    lines.append(f"; CODE ({len(mod.code)} bytes):")
    code = mod.code
    pc = 0
    n = len(code)
    while pc < n:
        start = pc
        op = Opcode(code[pc])
        pc += 1
        if op in (Opcode.NOP, Opcode.GATE_NOT, Opcode.GATE_AND, Opcode.GATE_OR, Opcode.HALT):
            lines.append(f"  {start:04d}: {op.name}")
        elif op in (Opcode.PUSH_DATA, Opcode.HOP, Opcode.ESCALATE_S5, Opcode.QUERY_BELIEF):
            (idx,) = struct.unpack_from("<H", code, pc)
            pc += 2
            lines.append(f"  {start:04d}: {op.name:<14s} const[{idx}] ; {mod.const_pool[idx][1]!r}")
        elif op == Opcode.ENDORSE:
            (mb,) = struct.unpack_from("<H", code, pc)
            pc += 2
            lines.append(f"  {start:04d}: ENDORSE        max_bpb={mb/1000:.3f}")
        elif op == Opcode.LOAD_CAP:
            (idx,) = struct.unpack_from("<H", code, pc)
            pc += 2
            lines.append(f"  {start:04d}: LOAD_CAP       cap[{idx}] ; @{mod.cap_pool[idx].get('name')}")
        elif op == Opcode.PUSH_TRUTH:
            tv = Truth3(code[pc])
            pc += 1
            lines.append(f"  {start:04d}: PUSH_TRUTH     {tv.name}")
        elif op in (Opcode.LOAD, Opcode.STORE):
            reg = code[pc]
            pc += 1
            lines.append(f"  {start:04d}: {op.name:<14s} r{reg}")
        elif op == Opcode.RESTART_5ESS:
            ph = code[pc]
            pc += 1
            lines.append(f"  {start:04d}: RESTART_5ESS   PHASE-{ph}")
        elif op == Opcode.PUSH_NARS:
            f_bps, c_bps = struct.unpack_from("<HH", code, pc)
            pc += 4
            lines.append(f"  {start:04d}: PUSH_NARS      <{f_bps/10000:.4f}, {c_bps/10000:.4f}>")
        elif op == Opcode.NARS_TO_GATE:
            ft, ff, cm = struct.unpack_from("<HHH", code, pc)
            pc += 6
            lines.append(f"  {start:04d}: NARS_TO_GATE   T>={ft/10000:.2f} F<={ff/10000:.2f} c>={cm/10000:.2f}")
        elif op == Opcode.BRANCH3:
            ot, of, ou = struct.unpack_from("<hhh", code, pc)
            pc += 6
            lines.append(f"  {start:04d}: BRANCH3        T->{pc+ot:04d} F->{pc+of:04d} U->{pc+ou:04d}")
        elif op == Opcode.JMP:
            (off,) = struct.unpack_from("<h", code, pc)
            pc += 2
            lines.append(f"  {start:04d}: JMP            ->{pc+off:04d}")
        elif op == Opcode.EXEC:
            cidx, argc = struct.unpack_from("<HB", code, pc)
            pc += 3
            lines.append(f"  {start:04d}: EXEC           {mod.const_pool[cidx][1]!r} argc={argc}")
        elif op == Opcode.REMEMBER:
            cidx, wpos = struct.unpack_from("<HH", code, pc)
            pc += 4
            lines.append(f"  {start:04d}: REMEMBER       {mod.const_pool[cidx][1]!r} w_pos={wpos/1000:.2f}")
    return "\n".join(lines)
