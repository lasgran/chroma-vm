"""CHROMA v0.3 Destination Local Capability Policy & CaMeL-style Typed Argument Validators.

Key invariant:
  - Destination enforces its own local policy, DENY BY DEFAULT.
  - Capabilities declared by the origin (@cap) can ONLY NARROW, NEVER WIDEN.
  - An entropy filter (OP_ENDORSE) is hygiene/DLP only, NEVER semantic approval for OP_EXEC.
  - Untrusted DATA reaching OP_EXEC must pass a declared typed validator OR carry an
    explicit Ed25519 owner approval token bound to the exact invocation.
"""

from __future__ import annotations

import json
import os
import re
import stat as statmod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Optional

from .guard import DELETE_COMMANDS
from .isa import FORBIDDEN_SHELL_EXES, VALID_DATA_PROVENANCES, json_depth_exceeds, json_loads_checked

NODE_POLICY_SCHEMA = "chroma-node-policy/0.3.8"
VALID_POLICY_SCHEMAS = frozenset({"chroma-node-policy/0.3", "chroma-node-policy/0.3.1", "chroma-node-policy/0.3.2", "chroma-node-policy/0.3.3", "chroma-node-policy/0.3.8"})
# v0.3.8: unknown keys are refused; the new security keys exist only under schema 0.3.8.
_TOP_KEYS = frozenset(
    "schema node_id default allowed_commands max_boil_steps allowed_fs_scopes allowed_hop_targets "
    "allow_remember trusted_program_ids".split()
)
_TOP_KEYS_038 = frozenset({"max_actions"})
_CMD_KEYS = frozenset("arg_validators arg_provenances max_args allow_owner_approval allow_command_launcher".split())
_CMD_KEYS_038 = frozenset("require require_content_binding allowed_flags arg_kinds".split())

# Commands able to launch other commands/interpreters require explicit allow_command_launcher=true in local policy.
LAUNCHER_COMMANDS = FORBIDDEN_SHELL_EXES | frozenset(
    {
        "find",
        "git",
        "tar",
        "zip",
        "unzip",
        "rsync",
        "make",
        "cmake",
        "docker",
        "kubectl",
        "python",
        "python3",
        "py",
        "perl",
        "node",
        "deno",
        "bun",
        "ruby",
        "php",
        "lua",
        "strace",
        "ltrace",
        "gdb",
        "taskset",
        "ionice",
        "unshare",
        "nsenter",
    }
)


# v0.3.2 sound rule: a command is treated as launcher-capable (needs allow_command_launcher=true)
# UNLESS its normalized name is in this explicit list of commands that neither run other programs,
# nor open network connections, nor act as interpreters/editors/pagers. Unknown == launcher (fail closed).
# v0.3.3 audit (F8): removed sort (--compress-program exec / -o write), uniq (2nd arg file write),
# robocopy (file copy/overwrite/delete), and date (-s/--set clock). Every remaining entry is
# strictly read-only / stdout-only with no mode that executes another program or writes files.
NON_LAUNCHER_COMMANDS = frozenset(
    {
        "verify",
        "verify_lnx",
        "verify_win",
        "echo",
        "read_doc",
        "true",
        "false",
        "cat",
        "ls",
        "head",
        "tail",
        "wc",
        "stat",
        "grep",
        "diff",
        "cmp",
        "cut",
        "tr",
        "md5sum",
        "sha256sum",
        "pwd",
        "uname",
        "id",
        "whoami",
        "basename",
        "dirname",
        "realpath",
        "readlink",
        "test",
        "printf",
        "sleep",
    }
)


def is_launcher_command(cmd_norm: str) -> bool:
    return cmd_norm.lower() not in NON_LAUNCHER_COMMANDS


def is_trusted_program_hash_entry(x: Any) -> bool:
    if not isinstance(x, str) or len(x) != 7 + 64 or not x.startswith("sha256:"):
        return False
    return all(ch in "0123456789abcdef" for ch in x[7:])


class PolicyError(RuntimeError):
    """Fail-closed policy loading or schema error."""


def _is_ascii_ident_char(ch: str) -> bool:
    o = ord(ch)
    return (
        (0x30 <= o <= 0x39)
        or (0x41 <= o <= 0x5A)
        or (0x61 <= o <= 0x7A)
        or ch in "._:-"
    )


def _is_ascii_simple_ident(s: str) -> bool:
    if not s or len(s) > 64:
        return False
    for ch in s:
        o = ord(ch)
        if not ((0x30 <= o <= 0x39) or (0x41 <= o <= 0x5A) or (0x61 <= o <= 0x7A) or ch in "._-"):
            return False
    return ".." not in s


def validate_typed_arg(validator_name: str, value: str) -> tuple[bool, str]:
    """Deterministic typed argument validator (bit-identical to C99 implementation)."""
    if not isinstance(validator_name, str) or not validator_name:
        return False, "MISSING_VALIDATOR"
    if not isinstance(value, str):
        return False, "NON_STRING_ARG"

    if validator_name == "owner_only":
        return False, "VALIDATOR_OWNER_ONLY"

    if validator_name in ("identifier", "sync_token"):
        if not (1 <= len(value) <= 64):
            return False, f"VALIDATOR_{validator_name.upper()}_LEN"
        if ".." in value:
            return False, f"VALIDATOR_{validator_name.upper()}_DOTDOT"
        for ch in value:
            if not _is_ascii_ident_char(ch):
                return False, f"VALIDATOR_{validator_name.upper()}_CHAR"
        return True, "OK"

    if validator_name == "exec_result_chain":
        # Exact format: ok:<node>:<cmd>(<inner>)
        if not (1 <= len(value) <= 256) or not value.startswith("ok:") or not value.endswith(")"):
            return False, "VALIDATOR_EXEC_RESULT_CHAIN_FORMAT"
        if ".." in value:
            return False, "VALIDATOR_EXEC_RESULT_CHAIN_DOTDOT"
        lp = value.find("(")
        if lp < 0:
            return False, "VALIDATOR_EXEC_RESULT_CHAIN_FORMAT"
        head = value[3:lp]
        inner = value[lp + 1 : -1]
        colon = head.find(":")
        if colon <= 0 or colon >= len(head) - 1:
            return False, "VALIDATOR_EXEC_RESULT_CHAIN_HEAD"
        node_part = head[:colon]
        cmd_part = head[colon + 1 :]
        if not _is_ascii_simple_ident(node_part) or not _is_ascii_simple_ident(cmd_part):
            return False, "VALIDATOR_EXEC_RESULT_CHAIN_IDENT"
        for ch in inner:
            o = ord(ch)
            if not (
                (0x30 <= o <= 0x39)
                or (0x41 <= o <= 0x5A)
                or (0x61 <= o <= 0x7A)
                or ch in "._:,-"
            ):
                return False, "VALIDATOR_EXEC_RESULT_CHAIN_INNER_CHAR"
        return True, "OK"

    if validator_name == "uint":
        if not (1 <= len(value) <= 19):
            return False, "VALIDATOR_UINT_LEN"
        if value == "0":
            return True, "OK"
        if value[0] < "1" or value[0] > "9":
            return False, "VALIDATOR_UINT_FORMAT"
        for ch in value:
            if ch < "0" or ch > "9":
                return False, "VALIDATOR_UINT_FORMAT"
        return True, "OK"

    if validator_name == "hex":
        if not (1 <= len(value) <= 128):
            return False, "VALIDATOR_HEX_LEN"
        for ch in value:
            if ch not in "0123456789abcdefABCDEF":
                return False, "VALIDATOR_HEX_CHAR"
        return True, "OK"

    if validator_name == "safe_relpath":
        if not (1 <= len(value) <= 128):
            return False, "VALIDATOR_SAFE_RELPATH_LEN"
        if value.startswith("/") or "\\" in value or ":" in value:
            return False, "VALIDATOR_SAFE_RELPATH_PREFIX"
        segs = value.split("/")
        for seg in segs:
            if not seg or seg in (".", ".."):
                return False, "VALIDATOR_SAFE_RELPATH_SEG"
            for ch in seg:
                o = ord(ch)
                if not ((0x30 <= o <= 0x39) or (0x41 <= o <= 0x5A) or (0x61 <= o <= 0x7A) or ch in "._-"):
                    return False, "VALIDATOR_SAFE_RELPATH_CHAR"
        return True, "OK"

    if validator_name == "ipv4":
        parts = value.split(".")
        if len(parts) != 4:
            return False, "VALIDATOR_IPV4_FORMAT"
        for p in parts:
            if not (1 <= len(p) <= 3):
                return False, "VALIDATOR_IPV4_OCTET"
            if len(p) > 1 and p[0] == "0":
                return False, "VALIDATOR_IPV4_LEADING_ZERO"
            if not all("0" <= ch <= "9" for ch in p):
                return False, "VALIDATOR_IPV4_CHAR"
            if int(p) > 255:
                return False, "VALIDATOR_IPV4_RANGE"
        return True, "OK"

    if validator_name == "uuid":
        if len(value) != 36:
            return False, "VALIDATOR_UUID_LEN"
        for i, ch in enumerate(value):
            if i in (8, 13, 18, 23):
                if ch != "-":
                    return False, "VALIDATOR_UUID_DASH"
            elif ch not in "0123456789abcdefABCDEF":
                return False, "VALIDATOR_UUID_HEX"
        return True, "OK"

    if validator_name.startswith("enum:"):
        opts = [o for o in validator_name[5:].split("|") if o]
        if not opts:
            return False, "VALIDATOR_ENUM_EMPTY"
        if value in opts:
            return True, "OK"
        return False, "VALIDATOR_ENUM_MISMATCH"

    return False, f"UNKNOWN_VALIDATOR:{validator_name}"


def _norm_fs_path(p: str) -> str:
    s = p.replace("\\", "/").strip()
    if len(s) >= 2 and s[0].isascii() and s[0].isalpha() and s[1] == ":":
        s = s[0].upper() + s[1:]
    while len(s) > 1 and s.endswith("/"):
        if len(s) == 3 and s[0].isascii() and s[0].isalpha() and s[1] == ":":
            break
        s = s[:-1]
    return s


_WIN_DEVICES = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)


def win_path_hazard(path: str) -> bool:
    """True if a Windows path form cannot be resolved safely and must be refused."""
    if not path:
        return False
    if path.startswith("\\\\") or path.startswith("//"):
        return True
    # v0.3.6: drive-relative "C:foo" / "C:" depends on a per-drive cwd (SPEC refuses it).
    if len(path) >= 2 and path[0].isascii() and path[0].isalpha() and path[1] == ":" and (len(path) == 2 or path[2] not in ("/", "\\")):
        return True
    lowered = path.replace("/", "\\")
    if "\\\\?\\" in lowered or "\\\\.\\" in lowered:
        return True
    body = path
    if len(body) >= 2 and body[0].isascii() and body[0].isalpha() and body[1] == ":":
        body = body[2:]
    for raw in body.replace("\\", "/").split("/"):
        if not raw or raw in (".", ".."):
            continue
        if raw[-1] in (" ", "."):
            return True
        if ":" in raw:
            return True
        stem = raw.split(".", 1)[0].upper()
        if stem in _WIN_DEVICES:
            return True
    return False


def _win_current_drive() -> str:
    drive = os.path.splitdrive(os.getcwd())[0]
    if len(drive) >= 2 and drive[1] == ":":
        return drive[0].upper()
    return "C"


def _win_readlink(path: str) -> str:
    target = os.readlink(path)
    if target.startswith("\\\\?\\UNC\\") or target.startswith("\\??\\UNC\\"):
        raise OSError("unresolvable reparse target")
    if target.startswith("\\\\?\\"):
        target = target[4:]
    elif target.startswith("\\??\\"):
        target = target[4:]
    if target.startswith("UNC\\"):
        raise OSError("unresolvable reparse target")
    return target.replace("\\", "/")


def win_identity(path: str) -> str:
    """Drive-absolute identity with long names and reparse points followed. Raises OSError if unresolved."""
    if win_path_hazard(path):
        raise OSError("unresolvable Windows path")
    host = path.replace("\\", "/")
    if host.startswith("/") and not host.startswith("//"):
        host = _win_current_drive() + ":" + host
    if not (len(host) >= 3 and host[0].isascii() and host[0].isalpha() and host[1] == ":" and host[2] == "/"):
        raise OSError("unresolvable Windows path")
    drive = host[0].upper()
    pending = [seg for seg in host[2:].split("/") if seg]
    cur = drive + ":/"
    nonexistent = False
    saw_reparse = False
    hops = 0
    idx = 0
    while idx < len(pending):
        comp = pending[idx]
        idx += 1
        if not comp or comp == ".":
            continue
        if comp == "..":
            if nonexistent:
                raise OSError("unresolvable Windows path")
            if cur == drive + ":/":
                raise OSError("traversal above Windows drive root")
            cur = cur.rsplit("/", 1)[0]
            if cur.endswith(":"):
                cur += "/"
            continue
        nxt = cur + comp if cur.endswith("/") else cur + "/" + comp
        if nonexistent:
            cur = nxt
            continue
        try:
            st = os.lstat(nxt)
        except FileNotFoundError:
            nonexistent = True
            cur = nxt
            continue
        except OSError as exc:
            raise OSError("unresolvable Windows path") from exc
        reparse = bool(getattr(st, "st_reparse_tag", 0)) or statmod.S_ISLNK(st.st_mode)
        if reparse:
            hops += 1
            if hops > 40:
                raise OSError("unresolvable Windows path")
            saw_reparse = True
            target = _win_readlink(nxt)
            if win_path_hazard(target):
                raise OSError("unresolvable Windows path")
            if target.startswith("/") and not target.startswith("//"):
                target = drive + ":" + target
            if len(target) >= 2 and target[0].isascii() and target[0].isalpha() and target[1] == ":":
                drive = target[0].upper()
                cur = drive + ":/"
                t_segs = [s for s in target[2:].split("/") if s]
            else:
                t_segs = [s for s in target.split("/") if s]
            pending = t_segs + pending[idx:]
            idx = 0
            continue
        try:
            longp = os.path.realpath(nxt) if os.path.exists(nxt) else nxt
        except OSError:
            longp = nxt
        cur = longp.replace("\\", "/")
        if len(cur) >= 2 and cur[1] == ":":
            cur = cur[0].upper() + cur[1:]
    if saw_reparse and nonexistent:
        raise OSError("dangling Windows reparse point")
    return cur.rstrip("/") if len(cur) > 3 else cur


_WIN_COMPARE = None


def _win_ordinal_equal_ignore_case(left: str, right: str) -> bool:
    """Compare two Windows paths with CompareStringOrdinal ignore-case. Raise if the comparison fails."""
    global _WIN_COMPARE
    if os.name != "nt":
        raise OSError("Windows path comparison is only available on Windows")
    if _WIN_COMPARE is None:
        import ctypes
        from ctypes import wintypes

        fn = ctypes.WinDLL("kernel32", use_last_error=True).CompareStringOrdinal
        fn.argtypes = [wintypes.LPCWSTR, ctypes.c_int, wintypes.LPCWSTR, ctypes.c_int, wintypes.BOOL]
        fn.restype = ctypes.c_int
        _WIN_COMPARE = fn
    rc = _WIN_COMPARE(left, -1, right, -1, True)
    if rc == 0:
        raise OSError("Windows path comparison failed")
    return rc == 2  # CSTR_EQUAL


def win_path_inside(path: str, root: str) -> bool:
    child = win_identity(path)
    parent = win_identity(root)
    if len(parent) > 3:
        parent = parent.rstrip("/")
    if _win_ordinal_equal_ignore_case(child, parent):
        return True
    if len(parent) == 3 and parent[0].isascii() and parent[0].isalpha() and parent[1:] == ":/":
        return len(child) >= 3 and _win_ordinal_equal_ignore_case(child[:3], parent)
    if len(child) > len(parent) and child[len(parent)] == "/":
        return _win_ordinal_equal_ignore_case(child[: len(parent)], parent)
    return False


def fs_scope_allowed(cap_scopes: list[str], policy_scopes: list[str]) -> bool:
    """Every scope in cap_scopes must be equal to or a child of at least one policy_scope."""
    if not policy_scopes:  # v0.3.8 (RT-03): an empty list allows nothing
        return False
    if not cap_scopes:
        return False
    norm_pol = [_norm_fs_path(s) for s in policy_scopes]
    for cs in cap_scopes:
        if not isinstance(cs, str) or not cs:
            return False
        ns = _norm_fs_path(cs)
        if "/.." in ns or ns.startswith("..") or ns.endswith("/.."):
            return False
        matched = False
        for ps in norm_pol:
            if os.name == "nt":
                try:
                    if win_path_inside(ns, ps):
                        matched = True
                        break
                except OSError:
                    return False
            elif (
                ns == ps
                or (ps == "/" and ns.startswith("/"))
                or (len(ps) == 3 and ps[0].isascii() and ps[0].isalpha() and ps[1:] == ":/" and ns.startswith(ps))
                or ns.startswith(ps + "/")
            ):
                matched = True
                break
        if not matched:
            return False
    return True


@dataclass(frozen=True)
class CommandPolicy:
    arg_validators: tuple[str, ...] = ()
    arg_provenances: tuple[tuple[str, ...], ...] = ()
    max_args: Optional[int] = None
    allow_owner_approval: bool = True
    allow_command_launcher: bool = False
    # v0.3.8
    has_require: bool = False
    require_owner_approval: bool = False
    require_beliefs: tuple[str, ...] = ()
    require_content_binding: bool = False
    allowed_flags: Optional[tuple[str, ...]] = None
    arg_kinds: tuple[str, ...] = ()

    def effective_max_args(self) -> int:
        if self.max_args is not None:
            return self.max_args
        return len(self.arg_validators)

    def allowed_provenances_for(self, arg_idx: int) -> tuple[str, ...]:
        if 0 <= arg_idx < len(self.arg_provenances):
            return self.arg_provenances[arg_idx]
        return ("const_data",)


@dataclass(frozen=True)
class NodePolicy:
    node_id: str
    allowed_commands: dict[str, CommandPolicy] = field(default_factory=dict)
    max_boil_steps: Optional[int] = None
    allowed_fs_scopes: tuple[str, ...] = ()
    allowed_hop_targets: tuple[str, ...] = ()
    allow_remember: bool = True
    trusted_program_ids: tuple[str, ...] = ()
    max_actions: dict[str, int] = field(default_factory=dict)  # v0.3.8: per program execution, across HOP

    @classmethod
    def deny_all(cls, node_id: str) -> "NodePolicy":
        return cls(node_id=node_id, allowed_commands={})

    @classmethod
    def from_dict(cls, d: Mapping[str, Any], *, expected_node_id: Optional[str] = None) -> "NodePolicy":
        if not isinstance(d, Mapping):
            raise PolicyError("POLICY_LOAD_ERROR:NOT_OBJECT")
        if json_depth_exceeds(d):  # v0.3.5: same rule for a policy passed directly as an object
            raise PolicyError("POLICY_LOAD_ERROR:BAD_JSON:nesting too deep")
        if d.get("schema") not in VALID_POLICY_SCHEMAS:
            raise PolicyError(f"POLICY_LOAD_ERROR:BAD_SCHEMA:{d.get('schema')!r}")
        is_038 = d.get("schema") == NODE_POLICY_SCHEMA
        for key in d:
            if key not in _TOP_KEYS and not (is_038 and key in _TOP_KEYS_038):
                raise PolicyError(f"POLICY_LOAD_ERROR:UNKNOWN_KEY:{key}")
        nid = str(d.get("node_id", ""))
        if not nid:
            raise PolicyError("POLICY_LOAD_ERROR:MISSING_NODE_ID")
        if expected_node_id is not None and nid not in ("*", expected_node_id):
            raise PolicyError(f"POLICY_LOAD_ERROR:NODE_MISMATCH:{nid}!={expected_node_id}")
        if d.get("default", "deny") != "deny":
            raise PolicyError("POLICY_LOAD_ERROR:DEFAULT_MUST_BE_DENY")

        cmds_raw = d.get("allowed_commands", {})
        if not isinstance(cmds_raw, Mapping):
            raise PolicyError("POLICY_LOAD_ERROR:BAD_ALLOWED_COMMANDS")
        cmds: dict[str, CommandPolicy] = {}
        seen_cmd_names: set[str] = set()
        for cname, cspec in cmds_raw.items():
            if isinstance(cname, str) and cname.lower() in seen_cmd_names:
                raise PolicyError(f"POLICY_LOAD_ERROR:DUPLICATE_COMMAND:{cname}")
            if isinstance(cname, str):
                seen_cmd_names.add(cname.lower())
            if not isinstance(cname, str) or not cname or not isinstance(cspec, Mapping):
                raise PolicyError(f"POLICY_LOAD_ERROR:BAD_COMMAND_SPEC:{cname!r}")
            for key in cspec:
                if key not in _CMD_KEYS and not (is_038 and key in _CMD_KEYS_038):
                    raise PolicyError(f"POLICY_LOAD_ERROR:UNKNOWN_KEY:{key}")
            vals = cspec.get("arg_validators", [])
            if not isinstance(vals, list) or not all(isinstance(x, str) and x for x in vals):
                raise PolicyError(f"POLICY_LOAD_ERROR:BAD_ARG_VALIDATORS:{cname}")
            margs = cspec.get("max_args", None)
            if margs is not None and (isinstance(margs, bool) or not isinstance(margs, int) or margs < 0):
                raise PolicyError(f"POLICY_LOAD_ERROR:BAD_MAX_ARGS:{cname}")
            aoa = cspec.get("allow_owner_approval", True)
            if not isinstance(aoa, bool):
                raise PolicyError(f"POLICY_LOAD_ERROR:BAD_ALLOW_OWNER_APPROVAL:{cname}")
            acl = cspec.get("allow_command_launcher", False)
            if not isinstance(acl, bool):
                raise PolicyError(f"POLICY_LOAD_ERROR:BAD_ALLOW_COMMAND_LAUNCHER:{cname}")
            provs_raw = cspec.get("arg_provenances", [])
            if not isinstance(provs_raw, list):
                raise PolicyError(f"POLICY_LOAD_ERROR:BAD_ARG_PROVENANCES:{cname}")
            provs_list: list[tuple[str, ...]] = []
            for slot in provs_raw:
                if not isinstance(slot, list) or not slot or not all(isinstance(p, str) and p in VALID_DATA_PROVENANCES for p in slot):
                    raise PolicyError(f"POLICY_LOAD_ERROR:BAD_ARG_PROVENANCES:{cname}")
                provs_list.append(tuple(slot))
            low = cname.lower()
            destructive_capable = low not in NON_LAUNCHER_COMMANDS
            has_req = "require" in cspec
            req_oa = False
            req_beliefs: list = []
            if has_req:
                req = cspec["require"]
                if not isinstance(req, Mapping) or any(k not in ("owner_approval", "beliefs") for k in req):
                    raise PolicyError(f"POLICY_LOAD_ERROR:BAD_REQUIRE:{cname}")
                req_oa = req.get("owner_approval", False)
                req_beliefs = req.get("beliefs", [])
                if not isinstance(req_oa, bool) or not isinstance(req_beliefs, list) or not all(
                    isinstance(x, str) and x for x in req_beliefs
                ):
                    raise PolicyError(f"POLICY_LOAD_ERROR:BAD_REQUIRE:{cname}")
                if destructive_capable and "owner_approval" in req and not req_oa:
                    raise PolicyError(f"POLICY_LOAD_ERROR:BAD_REQUIRE:{cname}")  # cannot be switched off
            rcb = cspec.get("require_content_binding", False)
            if not isinstance(rcb, bool) or (low in DELETE_COMMANDS and "require_content_binding" in cspec and not rcb):
                raise PolicyError(f"POLICY_LOAD_ERROR:BAD_REQUIRE_CONTENT_BINDING:{cname}")
            aflags = cspec.get("allowed_flags", None)
            if "allowed_flags" in cspec and (
                not isinstance(aflags, list) or not all(isinstance(x, str) and len(x) > 1 and x[0] == "-" for x in aflags)
            ):
                raise PolicyError(f"POLICY_LOAD_ERROR:BAD_ALLOWED_FLAGS:{cname}")
            akinds = cspec.get("arg_kinds", [])
            if not isinstance(akinds, list) or not all(x in ("path", "literal") for x in akinds):
                raise PolicyError(f"POLICY_LOAD_ERROR:BAD_ARG_KINDS:{cname}")

            cmds[cname.lower()] = CommandPolicy(
                has_require=has_req,
                require_owner_approval=req_oa,
                require_beliefs=tuple(req_beliefs),
                require_content_binding=rcb,
                allowed_flags=None if aflags is None else tuple(aflags),
                arg_kinds=tuple(akinds),
                arg_validators=tuple(vals),
                arg_provenances=tuple(provs_list),
                max_args=margs,
                allow_owner_approval=aoa,
                allow_command_launcher=acl,
            )

        max_boil = d.get("max_boil_steps", None)
        if max_boil is not None:
            if isinstance(max_boil, bool) or not isinstance(max_boil, int) or max_boil < 1 or max_boil > 1_000_000:
                raise PolicyError("POLICY_LOAD_ERROR:BAD_MAX_BOIL_STEPS")

        fs_raw = d.get("allowed_fs_scopes", [])
        if not isinstance(fs_raw, list) or not all(isinstance(x, str) and x for x in fs_raw):
            raise PolicyError("POLICY_LOAD_ERROR:BAD_FS_SCOPES")

        hops_raw = d.get("allowed_hop_targets", [])
        if not isinstance(hops_raw, list) or not all(isinstance(x, str) and x for x in hops_raw):
            raise PolicyError("POLICY_LOAD_ERROR:BAD_HOP_TARGETS")

        allow_rem = d.get("allow_remember", True)
        if not isinstance(allow_rem, bool):
            raise PolicyError("POLICY_LOAD_ERROR:BAD_ALLOW_REMEMBER")

        tprogs_raw = d.get("trusted_program_ids", [])
        if not isinstance(tprogs_raw, list) or not all(isinstance(x, str) and x for x in tprogs_raw):
            raise PolicyError("POLICY_LOAD_ERROR:BAD_TRUSTED_PROGRAM_IDS")
        # v0.3.2: trust is bound to the program bytes. Each entry must be "sha256:<64 lowercase hex>".
        # The old label-only form (a bare program_id) is refused at load, never silently trusted.
        for x in tprogs_raw:
            if not is_trusted_program_hash_entry(x):
                raise PolicyError(f"POLICY_LOAD_ERROR:TRUSTED_PROGRAM_ID_NOT_SHA256:{x}")

        max_actions = d.get("max_actions", {})
        if not isinstance(max_actions, Mapping) or not all(
            re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", k) and type(v) is int and 0 <= v <= 1000000
            for k, v in max_actions.items()
        ):
            raise PolicyError("POLICY_LOAD_ERROR:BAD_MAX_ACTIONS")
        return cls(
            node_id=nid,
            allowed_commands=cmds,
            max_boil_steps=max_boil,
            allowed_fs_scopes=tuple(fs_raw),
            allowed_hop_targets=tuple(hops_raw),
            max_actions=dict(max_actions),
            allow_remember=allow_rem,
            trusted_program_ids=tuple(tprogs_raw),
        )

    @classmethod
    def load(cls, path: str | Path, *, expected_node_id: Optional[str] = None) -> "NodePolicy":
        p = Path(path)
        try:
            raw = p.read_bytes()
        except OSError as e:
            raise PolicyError(f"POLICY_LOAD_ERROR:READ_FAILED:{e}") from e
        try:
            d = json_loads_checked(raw.decode("utf-8"))  # v0.3.5: at most 200 container levels
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as e:
            raise PolicyError(f"POLICY_LOAD_ERROR:BAD_JSON:{e}") from e
        return cls.from_dict(d, expected_node_id=expected_node_id)

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "schema": NODE_POLICY_SCHEMA,
            "node_id": self.node_id,
            "default": "deny",
            "allowed_commands": {
                k: {
                    "arg_validators": list(v.arg_validators),
                    **({"arg_provenances": [list(p) for p in v.arg_provenances]} if v.arg_provenances else {}),
                    **({"max_args": v.max_args} if v.max_args is not None else {}),
                    "allow_owner_approval": v.allow_owner_approval,
                    **({"allow_command_launcher": True} if v.allow_command_launcher else {}),
                    **({"require": {**({"owner_approval": True} if v.require_owner_approval else {}),
                                    "beliefs": list(v.require_beliefs)}} if v.has_require else {}),
                    **({"require_content_binding": True} if v.require_content_binding else {}),
                    **({"allowed_flags": list(v.allowed_flags)} if v.allowed_flags is not None else {}),
                    **({"arg_kinds": list(v.arg_kinds)} if v.arg_kinds else {}),
                }
                for k, v in sorted(self.allowed_commands.items())
            },
            "allowed_fs_scopes": list(self.allowed_fs_scopes),
            "allowed_hop_targets": list(self.allowed_hop_targets),
            "allow_remember": self.allow_remember,
        }
        if self.max_boil_steps is not None:
            d["max_boil_steps"] = self.max_boil_steps
        if self.max_actions:
            d["max_actions"] = dict(self.max_actions)
        if self.trusted_program_ids:
            d["trusted_program_ids"] = list(self.trusted_program_ids)
        return d
