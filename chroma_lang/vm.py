"""CHROMA v0.3 Hardened Reference VM — Durable Replay, Local Policy, Ed25519 Owner Authority & CaMeL Provenance."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import re
import os
import secrets
import struct
import time
import uuid
from dataclasses import dataclass, field, replace as dc_replace
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Mapping, Optional

from .guard import (
    DELETE_COMMANDS,
    REFUSED_DESTRUCTIVE,
    belief_is_true,
    check_targets,
    classify_argv,
    needs_path,
)
from .isa import (
    ARG_SHELL_METACHARS,
    CONST_INT64,
    CONST_UTF8_STR,
    MAX_REGS,
    ChromaModule,
    ChromaValue,
    Color,
    Opcode,
    Truth3,
    analyze_code_boundaries,
    decode_module,
    json_depth_exceeds,
    frame_object_depth_exceeds,
    module_embedded_depth_exceeds,
    has_forbidden_control_chars,
    kleene_and,
    kleene_not,
    kleene_or,
    nars_bps_to_truth3,
    normalize_ntfs_exe_name,
    validate_exec_template,
    verify_module_static,
)
from .owner import (
    NODE_ENDORSE_DOMAIN,
    NODE_FRAME_DOMAIN,
    NodeIdentity,
    ed25519_public_key_is_weak,
    verify_node_ed25519_sig,
    verify_owner_approval,
)
from .policy import (
    NodePolicy,
    fs_scope_allowed,
    is_launcher_command,
    validate_typed_arg,
    win_path_hazard,
    win_identity,
    _win_readlink,
    _win_current_drive,
)
from .ppmc_oracle import ppmc_windowed_endorse_evaluator
from .replay_store import ReplayStore, ReplayStoreError, default_replay_store_path


class ChromaRuntimeError(RuntimeError):
    """Fail-closed runtime security or resource violation in CHROMA VM."""


class VMStatus(str, Enum):
    HALTED = "HALTED"
    HOP_OUT = "HOP_OUT"
    S5_ESCALATED = "S5_ESCALATED"
    RESTART_5ESS = "RESTART_5ESS"
    TRAPPED = "TRAPPED"


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _py_fromhex_len(h: str) -> int:
    """Decoded length the way bytes.fromhex sees it (ASCII whitespace between byte pairs allowed); -1 if invalid."""
    t = "".join(ch for ch in h if ch not in " \t\n\r\x0b\x0c")
    if len(t) % 2 or any(c not in "0123456789abcdefABCDEF" for c in t):
        return -1
    return len(t) // 2


def _keyring_check_types(d: Any) -> None:
    """v0.3.6: refuse a keyring whose root or key fields have the wrong JSON type (before anything runs)."""
    if not isinstance(d, dict):
        raise ChromaRuntimeError("KEYRING_BAD_JSON")
    structured = any(f in d for f in ("node_public_keys", "keys", "owner_public_keys", "revoked"))

    def check_node_maps(maps: Any, legacy: bool) -> None:
        if not isinstance(maps, dict):
            raise ChromaRuntimeError("KEYRING_LOAD_ERROR:BAD_FIELD_TYPE")
        for node, kmap in maps.items():
            if not isinstance(kmap, dict):
                raise ChromaRuntimeError("KEYRING_LOAD_ERROR:BAD_FIELD_TYPE")
            if legacy:
                for kid, h in kmap.items():
                    hs = str(h)
                    if not hs or len(hs) % 2 or len(hs) > 512 or any(c not in "0123456789abcdefABCDEF" for c in hs):
                        raise ChromaRuntimeError(f"KEYRING_LOAD_ERROR:BAD_LEGACY_KEY_HEX:{node}:{kid}")
                continue
            for kid, h in kmap.items():
                if not isinstance(h, str):
                    raise ChromaRuntimeError("KEYRING_LOAD_ERROR:BAD_FIELD_TYPE")
                if _py_fromhex_len(h) != 32:
                    raise ChromaRuntimeError(f"KEYRING_LOAD_ERROR:BAD_PUBLIC_KEY_HEX:{node}:{kid}")

    if structured:
        for f in ("node_public_keys", "keys"):
            if f in d:
                check_node_maps(d[f], legacy=(f == "keys"))
        if "owner_public_keys" in d:
            opk = d["owner_public_keys"]
            if not isinstance(opk, dict):
                raise ChromaRuntimeError("KEYRING_LOAD_ERROR:BAD_FIELD_TYPE")
            for kid, h in opk.items():
                if not isinstance(h, str):
                    raise ChromaRuntimeError("KEYRING_LOAD_ERROR:BAD_FIELD_TYPE")
                if _py_fromhex_len(h) != 32:
                    raise ChromaRuntimeError(f"KEYRING_LOAD_ERROR:BAD_PUBLIC_KEY_HEX:owner:{kid}")
    else:
        # legacy flat form: the root itself maps node -> {kid: hex secret}
        check_node_maps(d, legacy=True)


class ChromaKeyring:
    """Public-key-only shared keyring (Ed25519 node public keys + Ed25519 owner public keys).

    Private node keys live ONLY in NodeIdentity outside the shared keyring.
    Optional legacy HMAC 'keys' are NEVER accepted unless allow_legacy_hmac=True (and never trusted for EXEC).
    """

    def __init__(
        self,
        keys: Optional[dict[str, dict[str, bytes]]] = None,
        revoked: Optional[set[str]] = None,
        owner_public_keys: Optional[dict[str, bytes]] = None,
        node_public_keys: Optional[dict[str, dict[str, bytes]]] = None,
    ) -> None:
        self._keys: dict[str, dict[str, bytes]] = dict(keys or {})
        self._revoked: set[str] = set(revoked or set())
        self._owner_public_keys: dict[str, bytes] = {}
        for kid, raw in (owner_public_keys or {}).items():
            if len(raw) != 32:
                raise ValueError(f"Ed25519 owner public key {kid!r} must be 32 bytes")
            if ed25519_public_key_is_weak(bytes(raw)):  # v0.3.7
                raise ValueError(f"KEYRING_LOAD_ERROR:WEAK_PUBLIC_KEY:owner:{kid}")
            self._owner_public_keys[str(kid)] = bytes(raw)
        self._node_public_keys: dict[str, dict[str, bytes]] = {}
        for node, kmap in (node_public_keys or {}).items():
            nmap: dict[str, bytes] = {}
            for kid, raw in kmap.items():
                if len(raw) != 32:
                    raise ValueError(f"Ed25519 node public key {node}:{kid!r} must be 32 bytes")
                if ed25519_public_key_is_weak(bytes(raw)):  # v0.3.7
                    raise ValueError(f"KEYRING_LOAD_ERROR:WEAK_PUBLIC_KEY:{node}:{kid}")
                nmap[str(kid)] = bytes(raw)
            self._node_public_keys[str(node)] = nmap

    @property
    def owner_public_keys(self) -> dict[str, bytes]:
        return dict(self._owner_public_keys)

    @property
    def node_public_keys(self) -> dict[str, dict[str, bytes]]:
        return {n: dict(km) for n, km in self._node_public_keys.items()}

    @classmethod
    def from_hex_json_dict(cls, d: Mapping[str, Any]) -> "ChromaKeyring":
        if json_depth_exceeds(d):  # v0.3.5: at most 200 container levels, also for a keyring passed as an object
            raise ChromaRuntimeError("KEYRING_BAD_JSON:nesting too deep")
        # v0.3.6: root and field types (SPEC-CHROMA-v0.3.6). Same checks and codes as C keyring_load.
        _keyring_check_types(d)
        keys: dict[str, dict[str, bytes]] = {}
        for node, kmap in (d.get("keys") or {}).items():
            # v0.3.3 memoria F01: legacy HMAC secrets must be non-empty strict hex (the C99 hex_decode rejects
            # odd length, non-hex characters including whitespace, and more than 256 decoded bytes; before,
            # such a key silently became the EMPTY HMAC key in C).
            km = {}
            for kid, h in kmap.items():
                hs = str(h)
                if not hs or len(hs) % 2 or len(hs) > 512 or any(c not in "0123456789abcdefABCDEF" for c in hs):
                    raise ChromaRuntimeError(f"KEYRING_LOAD_ERROR:BAD_LEGACY_KEY_HEX:{node}:{kid}")
                km[str(kid)] = bytes.fromhex(hs)
            keys[str(node)] = km
        if "revoked" not in d:
            revoked_raw = []
        else:
            revoked_raw = d["revoked"]
            if not isinstance(revoked_raw, list):
                raise ChromaRuntimeError("KEYRING_LOAD_ERROR:BAD_REVOKED_LIST")
        revoked = set()
        for entry in revoked_raw:
            # v0.3.3 (F9/F10): every revocation entry must be exactly "<subject>:<key_id>" with
            # printable non-whitespace ASCII (0x21..0x7E) in both parts (rejects NUL, control chars,
            # whitespace, and non-ASCII). Anything else is a hard load error.
            if not isinstance(entry, str) or entry.count(":") != 1:
                raise ChromaRuntimeError(f"KEYRING_LOAD_ERROR:BAD_REVOCATION_ENTRY:{entry!r}")
            subj, kid = entry.split(":", 1)
            if (
                not subj
                or not kid
                or any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in entry)
            ):
                raise ChromaRuntimeError(f"KEYRING_LOAD_ERROR:BAD_REVOCATION_ENTRY:{entry!r}")
            revoked.add(entry)
        known_subjects = {str(n) for n in (d.get("node_public_keys") or {})} | {str(n) for n in (d.get("keys") or {})}
        known_subjects |= {"owner", "owner-s5"}
        for entry in sorted(revoked):
            subj = entry.split(":", 1)[0]
            if subj not in known_subjects and any(subj.lower() == k.lower() for k in known_subjects):
                raise ChromaRuntimeError(f"KEYRING_LOAD_ERROR:REVOCATION_SUBJECT_CASE_MISMATCH:{entry!r}")
            kid = entry.split(":", 1)[1]
            known_kids: set[str] = set()
            if subj in ("owner", "owner-s5"):
                known_kids = {str(k) for k in (d.get("owner_public_keys") or {})}
            else:
                for m in (d.get("node_public_keys") or {}, d.get("keys") or {}):
                    known_kids |= {str(k) for k in (m.get(subj) or {})}
            if kid not in known_kids and any(kid.lower() == k.lower() for k in known_kids):
                raise ChromaRuntimeError(f"KEYRING_LOAD_ERROR:REVOCATION_KEY_ID_CASE_MISMATCH:{entry!r}")
        owner_pks: dict[str, bytes] = {}
        for kid, h in (d.get("owner_public_keys") or {}).items():
            owner_pks[str(kid)] = bytes.fromhex(str(h))
        node_pks: dict[str, dict[str, bytes]] = {}
        for node, kmap in (d.get("node_public_keys") or {}).items():
            node_pks[str(node)] = {str(kid): bytes.fromhex(str(h)) for kid, h in kmap.items()}
        # v0.3.7: weak Ed25519 public keys are refused at load, last in the keyring checks (after types, public key
        # hex, legacy secrets and revocation), every node and owner key, used, unused or revoked alike.
        # Same order and code as C keyring_load: node_public_keys (nodes, then kids, JSON order), then owner keys.
        for node, kmap in node_pks.items():
            for kid, raw in kmap.items():
                if ed25519_public_key_is_weak(raw):
                    raise ChromaRuntimeError(f"KEYRING_LOAD_ERROR:WEAK_PUBLIC_KEY:{node}:{kid}")
        for kid, raw in owner_pks.items():
            if ed25519_public_key_is_weak(raw):
                raise ChromaRuntimeError(f"KEYRING_LOAD_ERROR:WEAK_PUBLIC_KEY:owner:{kid}")
        # v0.3.8 (RT-07): a public key is exactly 64 hex characters, no whitespace (after the weak-key check).
        for node, kmap in (d.get("node_public_keys") or {}).items():
            for kid, h in kmap.items():
                if not re.fullmatch(r"[0-9a-fA-F]{64}", str(h)):
                    raise ChromaRuntimeError(f"KEYRING_LOAD_ERROR:BAD_PUBLIC_KEY:{node}:{kid}")
        for kid, h in (d.get("owner_public_keys") or {}).items():
            if not re.fullmatch(r"[0-9a-fA-F]{64}", str(h)):
                raise ChromaRuntimeError(f"KEYRING_LOAD_ERROR:BAD_PUBLIC_KEY:owner:{kid}")
        return cls(keys, revoked=revoked, owner_public_keys=owner_pks, node_public_keys=node_pks)

    def to_hex_json_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "node_public_keys": {
                n: {kid: raw.hex() for kid, raw in km.items()} for n, km in self._node_public_keys.items()
            },
            "owner_public_keys": {kid: raw.hex() for kid, raw in self._owner_public_keys.items()},
            "revoked": sorted(self._revoked),
        }
        if self._keys:
            out["keys"] = {n: {kid: raw.hex() for kid, raw in km.items()} for n, km in self._keys.items()}
        return out

    def is_key_revoked(self, node_id: str, key_id: str) -> bool:
        return f"{node_id}:{key_id}" in self._revoked

    def is_local_node_revoked(self, node_id: str, node_identity: Optional[NodeIdentity] = None) -> bool:
        """True if the node's own configured key is revoked, or all registered keys for node_id are revoked."""
        if node_identity is not None:
            return self.is_key_revoked(node_id, node_identity.key_id)
        pks = self._node_public_keys.get(node_id) or {}
        if pks:
            return all(self.is_key_revoked(node_id, kid) for kid in pks)
        lks = self._keys.get(node_id) or {}
        if lks:
            return all(self.is_key_revoked(node_id, kid) for kid in lks)
        return False

    def active_key(self, node_id: str) -> tuple[str, bytes]:
        node_keys = self._keys.get(node_id, {})
        for kid, raw in node_keys.items():
            if f"{node_id}:{kid}" not in self._revoked:
                return kid, raw
        raise ChromaRuntimeError(f"NO_ACTIVE_KEY_FOR_NODE:{node_id}")

    def revoke_key(self, node_id: str, key_id: str) -> None:
        self._revoked.add(f"{node_id}:{key_id}")

    def revoke_owner_key(self, key_id: str) -> None:
        self._revoked.add(f"owner:{key_id}")

    def sign(self, node_id: str, content_sha256: str) -> dict[str, str]:
        """Legacy HMAC signing (opt-in legacy tests only; not used by default in v0.3.1)."""
        kid, secret = self.active_key(node_id)
        mac = hmac.new(
            secret, f"chroma-v0.1|{node_id}|{kid}|{content_sha256}".encode("utf-8"), hashlib.sha256
        ).hexdigest()
        return {"alg": "hmac-sha256", "node_id": node_id, "key_id": kid, "sig": mac}

    def verify_with_mode(
        self,
        node_id: str,
        content_sha256: str,
        sig_obj: Mapping[str, Any],
        *,
        allow_legacy_hmac: bool = False,
    ) -> tuple[bool, str, bool]:
        """Verify frame signature. Returns (ok, status, used_legacy_hmac)."""
        if not isinstance(sig_obj, Mapping):
            return False, "MISSING_SIG", False
        alg = sig_obj.get("alg")
        if sig_obj.get("node_id") != node_id:
            return False, "SIG_NODE_OR_ALG_MISMATCH", False
        kid = str(sig_obj.get("key_id", ""))
        if f"{node_id}:{kid}" in self._revoked:
            return False, "KEY_REVOKED", False

        if alg == "ed25519":
            pub = self._node_public_keys.get(node_id, {}).get(kid)
            if pub is None:
                return False, "UNKNOWN_KEY_ID", False
            msg = f"{NODE_FRAME_DOMAIN}|{node_id}|{kid}|{content_sha256}".encode("utf-8")
            if not verify_node_ed25519_sig(pub, msg, sig_obj.get("sig")):
                return False, "BAD_SIGNATURE", False
            return True, "OK", False

        if alg == "hmac-sha256":
            if not allow_legacy_hmac:
                return False, "LEGACY_HMAC_FORBIDDEN", False
            secret = self._keys.get(node_id, {}).get(kid)
            if secret is None:
                return False, "UNKNOWN_KEY_ID", False
            if not secret:  # v0.3.3 memoria F01: an empty legacy HMAC key never verifies
                return False, "BAD_KEY_HEX", False
            expected = hmac.new(
                secret, f"chroma-v0.1|{node_id}|{kid}|{content_sha256}".encode("utf-8"), hashlib.sha256
            ).hexdigest()
            if not hmac.compare_digest(expected, str(sig_obj.get("sig", ""))):
                return False, "BAD_SIGNATURE", False
            return True, "OK", True

        return False, "SIG_NODE_OR_ALG_MISMATCH", False

    def verify(
        self,
        node_id: str,
        content_sha256: str,
        sig_obj: Mapping[str, Any],
        *,
        allow_legacy_hmac: bool = False,
    ) -> tuple[bool, str]:
        ok, st, _ = self.verify_with_mode(node_id, content_sha256, sig_obj, allow_legacy_hmac=allow_legacy_hmac)
        return ok, st

    def sign_endorse_receipt(
        self,
        node_id: str,
        program_id: str,
        payload_text: str,
        bpb_milli: int,
        max_bpb_milli: int,
    ) -> str:
        """Legacy HMAC endorse receipt (opt-in legacy tests only; not used by default in v0.3.1)."""
        kid, secret = self.active_key(node_id)
        p_sha = hashlib.sha256(payload_text.encode("utf-8")).hexdigest()
        msg = f"chroma-endorse-v0.2|{node_id}|{kid}|{program_id}|{p_sha}|{bpb_milli}|{max_bpb_milli}"
        mac = hmac.new(secret, msg.encode("utf-8"), hashlib.sha256).hexdigest()
        return f"v2:{node_id}:{kid}:{bpb_milli}:{max_bpb_milli}:{mac}"

    def verify_endorse_receipt(
        self,
        receipt: str,
        program_id: str,
        payload_text: str,
        *,
        allow_legacy_hmac: bool = False,
    ) -> tuple[bool, str]:
        """Verify an Ed25519 (v3:) hygiene endorsement receipt (or legacy v2: HMAC if explicitly opted in)."""
        if not isinstance(receipt, str):
            return False, "ENDORSE_RECEIPT_NOT_V3_ED25519"
        # v0.3.3 (N5): v2 HMAC endorse receipts are ALWAYS refused (even with allow_legacy_hmac), parity with C99.
        is_v3 = receipt.startswith("v3:")
        if not is_v3:
            return False, "ENDORSE_RECEIPT_NOT_V3_ED25519"
        parts = receipt.split(":")
        if len(parts) != 6:
            return False, "ENDORSE_RECEIPT_MALFORMED"
        _, node_id, kid, bpb_s, max_s, sig_hex = parts
        # v0.3.8 (RT-08c): canonical unsigned decimals only, same as C99
        if not all(re.fullmatch(r"0|[1-9][0-9]{0,14}", x) for x in (bpb_s, max_s)):
            return False, "ENDORSE_RECEIPT_BAD_BPB"
        bpb_milli = int(bpb_s)
        max_bpb_milli = int(max_s)
        if bpb_milli < 0 or max_bpb_milli <= 0 or bpb_milli > max_bpb_milli:
            return False, "ENDORSE_RECEIPT_BPB_OUT_OF_BOUNDS"
        if f"{node_id}:{kid}" in self._revoked:
            return False, "ENDORSE_KEY_REVOKED"
        p_sha = hashlib.sha256(payload_text.encode("utf-8")).hexdigest()
        if is_v3:
            pub = self._node_public_keys.get(node_id, {}).get(kid)
            if pub is None:
                return False, "ENDORSE_UNKNOWN_KEY"
            msg = f"{NODE_ENDORSE_DOMAIN}|{node_id}|{kid}|{program_id}|{p_sha}|{bpb_milli}|{max_bpb_milli}".encode("utf-8")
            if not verify_node_ed25519_sig(pub, msg, sig_hex):
                return False, "ENDORSE_BAD_SIG"
            return True, "OK"
        secret = self._keys.get(node_id, {}).get(kid)
        if secret is None:
            return False, "ENDORSE_UNKNOWN_KEY"
        msg = f"chroma-endorse-v0.2|{node_id}|{kid}|{program_id}|{p_sha}|{bpb_milli}|{max_bpb_milli}"
        expected = hmac.new(secret, msg.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, sig_hex):
            return False, "ENDORSE_BAD_HMAC"
        return True, "OK"

    def verify_owner_approval(
        self,
        token: Any,
        *,
        expected_kind: str,
        expected_program_id: str,
        expected_bytecode_sha256: str,
        expected_target_node: str,
        expected_action: str,
        expected_argv: list[str],
        now_ms: int,
        max_future_ms: int,
        expected_frame_id: Optional[str] = None,
        expected_content_sha256: Optional[str] = None,
    ) -> tuple[bool, str, str, int]:
        return verify_owner_approval(
            token,
            owner_public_keys=self._owner_public_keys,
            revoked=self._revoked,
            expected_kind=expected_kind,
            expected_program_id=expected_program_id,
            expected_bytecode_sha256=expected_bytecode_sha256,
            expected_target_node=expected_target_node,
            expected_action=expected_action,
            expected_argv=expected_argv,
            now_ms=now_ms,
            max_future_ms=max_future_ms,
            expected_frame_id=expected_frame_id,
            expected_content_sha256=expected_content_sha256,
        )


def build_node_identities(
    nodes: tuple[str, ...] = ("night-box", "agy-junon"),
    owner_public_keys: Optional[dict[str, bytes]] = None,
    key_id: str = "k1",
) -> tuple[ChromaKeyring, dict[str, NodeIdentity]]:
    """Build a public-key-only shared keyring + per-node Ed25519 private identities (kept outside keyring)."""
    identities: dict[str, NodeIdentity] = {}
    node_pks: dict[str, dict[str, bytes]] = {}
    for n in nodes:
        if n == "owner-s5":
            continue
        ident = NodeIdentity.generate(n, key_id=key_id)
        identities[n] = ident
        node_pks[n] = {key_id: ident.public_key_bytes()}
    kr = ChromaKeyring(node_public_keys=node_pks, owner_public_keys=owner_public_keys)
    return kr, identities


def build_hmac_keyring(
    nodes: tuple[str, ...] = ("night-box", "agy-junon"),
    owner_public_keys: Optional[dict[str, bytes]] = None,
) -> ChromaKeyring:
    """Legacy HMAC keyring builder (only for explicit allow_legacy_hmac=True tests)."""
    keys: dict[str, dict[str, bytes]] = {}
    for n in nodes:
        if n == "owner-s5":
            continue
        keys[n] = {"k1": secrets.token_bytes(32)}
    return ChromaKeyring(keys, owner_public_keys=owner_public_keys)


@dataclass
class ChromaFreezeFrame:
    """Signed portable VM snapshot emitted by HOP (or ESCALATE_S5) for cross-OS resume."""

    frame_id: str
    schema: str
    program_id: str
    bytecode_sha256: str
    bytecode_b64: str
    source_node: str
    target_node: str
    pc: int
    boil_remaining: int
    hop_count: int
    stack: list[dict[str, Any]]
    regs: dict[str, dict[str, Any]]
    trace_sha256: str
    timestamp_ms: int
    reason: str = ""
    content_sha256: str = ""
    node_sig: dict[str, str] = field(default_factory=dict)
    # v0.3.8: actions already performed per command (signed with the body only when non-empty).
    actions: dict[str, int] = field(default_factory=dict)

    def body_dict(self) -> dict[str, Any]:
        body = {
            "frame_id": self.frame_id,
            "schema": self.schema,
            "program_id": self.program_id,
            "bytecode_sha256": self.bytecode_sha256,
            "bytecode_b64": self.bytecode_b64,
            "source_node": self.source_node,
            "target_node": self.target_node,
            "pc": self.pc,
            "boil_remaining": self.boil_remaining,
            "hop_count": self.hop_count,
            "stack": self.stack,
            "regs": self.regs,
            "trace_sha256": self.trace_sha256,
            "timestamp_ms": self.timestamp_ms,
            "reason": self.reason,
        }
        if self.actions:
            body["actions"] = dict(self.actions)
        return body

    def compute_content_sha256(self) -> str:
        if frame_object_depth_exceeds(self):  # v0.3.5 (after review): canonical JSON encoding is recursive
            raise ChromaRuntimeError("FRAME_BAD_JSON:nesting too deep")
        return hashlib.sha256(_canonical_json(self.body_dict()).encode("utf-8")).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        d = self.body_dict()
        d["content_sha256"] = self.content_sha256
        d["node_sig"] = dict(self.node_sig)
        return d

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "ChromaFreezeFrame":
        if not isinstance(d, Mapping):
            raise ChromaRuntimeError("FRAME_NOT_OBJECT")
        str_fields = (
            "frame_id", "schema", "program_id", "bytecode_sha256", "bytecode_b64",
            "source_node", "target_node", "trace_sha256",
        )
        for sf in str_fields:
            if sf not in d or type(d[sf]) is not str:
                raise ChromaRuntimeError(f"FRAME_BAD_FIELD_TYPE:{sf}")
        int_fields = ("pc", "boil_remaining", "hop_count", "timestamp_ms")
        for inf in int_fields:
            if inf not in d or type(d[inf]) is not int:
                raise ChromaRuntimeError(f"FRAME_BAD_FIELD_TYPE:{inf}")
            v = d[inf]
            if v < -(1 << 63) or v > (1 << 63) - 1:
                raise ChromaRuntimeError(f"FRAME_INT64_OOB:{inf}")
        if not isinstance(d.get("stack"), list) or not isinstance(d.get("regs"), dict):
            raise ChromaRuntimeError("FRAME_BAD_STACK_OR_REGS")
        reason = d.get("reason", "")
        content_sha = d.get("content_sha256", "")
        nsig = d.get("node_sig", {})
        if type(reason) is not str or type(content_sha) is not str or not isinstance(nsig, Mapping):
            raise ChromaRuntimeError("FRAME_BAD_META_TYPE")
        actions: dict = {}
        if "actions" in d:  # v0.3.8
            actions = d["actions"]
            if not isinstance(actions, dict) or not actions or not all(
                isinstance(k, str) and re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", k) and type(v) is int and 1 <= v <= 1000000
                for k, v in actions.items()
            ):
                raise ChromaRuntimeError("FRAME_BAD_ACTIONS")
        return cls(
            actions=dict(actions),
            frame_id=d["frame_id"],
            schema=d["schema"],
            program_id=d["program_id"],
            bytecode_sha256=d["bytecode_sha256"],
            bytecode_b64=d["bytecode_b64"],
            source_node=d["source_node"],
            target_node=d["target_node"],
            pc=d["pc"],
            boil_remaining=d["boil_remaining"],
            hop_count=d["hop_count"],
            stack=list(d["stack"]),
            regs=dict(d["regs"]),
            trace_sha256=d["trace_sha256"],
            timestamp_ms=d["timestamp_ms"],
            reason=reason,
            content_sha256=content_sha,
            node_sig=dict(nsig),
        )


@dataclass
class VMResult:
    status: VMStatus
    node_id: str
    pc: int
    steps_executed: int
    boil_remaining: int
    return_value: Optional[ChromaValue] = None
    freeze_frame: Optional[ChromaFreezeFrame] = None
    error_code: str = ""
    error_detail: str = ""
    s5_reason: str = ""
    restart_phase: int = 0
    state_sha256: str = ""
    trace: list[str] = field(default_factory=list)


def legacy_v01_endorse_evaluator(
    program_id: str,
    val: ChromaValue,
    max_bpb_milli: int,
) -> tuple[bool, int, str]:
    """Legacy v0.1 Shannon evaluator (only kept for explicit v0.1 parity verification)."""
    del program_id
    import math
    import unicodedata
    from collections import Counter

    s = str(val.payload)
    if any(unicodedata.category(ch) == "Cf" for ch in s):
        return False, 9999, "INVISIBLE_CF_CHAR"
    for prefix in ("AKIA", "ghp_", "AIza", "sk-", "xoxb-"):
        if prefix in s:
            return False, 9999, f"SECRET_PREFIX:{prefix}"
    raw = s.encode("utf-8")
    if not raw:
        return True, 0, "PASS"
    counts = Counter(raw)
    n = len(raw)
    ent = -sum((c / n) * math.log2(c / n) for c in counts.values())
    bpb_milli = int(round(ent * 1000))
    if bpb_milli > max_bpb_milli:
        return False, bpb_milli, f"BPB_EXCEEDS_MAX:{bpb_milli}>{max_bpb_milli}"
    return True, bpb_milli, "PASS"


def _fs_is_win_abs(p: str) -> bool:
    return len(p) >= 3 and p[0].isascii() and p[0].isalpha() and p[1] == ":" and p[2] in "/\\"


def _fs_is_posix_abs(p: str) -> bool:
    return p.startswith("/") and not p.startswith("//")


def _fs_root_is_absolute(root: str) -> bool:
    """True if a scope root is absolute (POSIX single-'/' or Windows 'C:/' / 'C:\\'), never UNC or cwd-relative."""
    return _fs_is_posix_abs(root) or _fs_is_win_abs(root)


def _fs_join(root: str, rel: str) -> str:
    r = root.replace("\\", "/")
    if len(r) >= 2 and r[0].isascii() and r[0].isalpha() and r[1] == ":":
        r = r[0].upper() + r[1:]
    r = r.rstrip("/")
    return (r if r else "") + "/" + rel.replace("\\", "/")


def _fs_is_syntactic_path(v: str) -> bool:
    if not v:
        return False
    if v.startswith("//") or v.startswith("\\\\") or v.startswith("\\") or v.startswith("~"):
        return True
    if v in (".", ".."):
        return True
    if v.startswith("/"):
        return True
    if len(v) >= 2 and v[0].isascii() and v[0].isalpha() and v[1] == ":":
        return True
    return ("/" in v) or ("\\" in v)


def _fs_exists_under_abs_roots(v: str, cap_fs_list: list[str]) -> bool:
    if not v:
        return False
    for root in cap_fs_list:
        if _fs_is_posix_abs(root) or (os.name == "nt" and _fs_is_win_abs(root)):
            cand = _fs_join(root, v)
            try:
                os.lstat(cand)
                return True
            except OSError:
                pass
    return False


def _fs_resolve_windows_lexical(cand: str) -> tuple[bool, str, str]:
    """Canonicalize an absolute Windows drive path ('C:/...' or 'C:\\...') without consulting cwd."""
    if not _fs_is_win_abs(cand):
        return False, "", "not an absolute Windows path"
    drive = cand[0].upper()
    rest = cand[2:].replace("\\", "/")
    parts: list[str] = []
    for seg in rest.split("/"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            if not parts:
                return False, "", "traversal above Windows drive root"
            parts.pop()
        else:
            parts.append(seg)
    canon = f"{drive}:/" + "/".join(parts)
    return True, canon, ""


def _fs_resolve_posix_canonical(cand: str) -> tuple[bool, str, str]:
    """Left-to-right POSIX component resolver (identical to C99). Never consults cwd.
    Resolves symlinks on existing prefix (max 40 hops), rejects dangling symlinks,
    rejects '..' after a nonexistent component, and rejects trailing '/' or '/.' on
    non-directories or nonexistent paths.
    """
    if not _fs_is_posix_abs(cand):
        return False, "", "not an absolute POSIX path"
    wants_dir = (len(cand) > 1 and cand.endswith("/")) or cand.endswith("/.")
    pending = [seg for seg in cand.split("/") if seg]
    cur = "/"
    nonexistent = False
    saw_symlink = False
    hops = 0
    idx = 0
    while idx < len(pending):
        comp = pending[idx]
        idx += 1
        if not comp or comp == ".":
            continue
        if comp == "..":
            if nonexistent:
                return False, "", "traversal '..' after nonexistent component"
            if cur != "/":
                slash = cur.rfind("/")
                cur = cur[:slash] if slash > 0 else "/"
            continue
        nxt = ("/" + comp) if cur == "/" else (cur + "/" + comp)
        if nonexistent:
            cur = nxt
            continue
        try:
            st = os.lstat(nxt)
        except FileNotFoundError:
            nonexistent = True
            cur = nxt
            continue
        except NotADirectoryError:
            return False, "", "non-directory component in path"
        except OSError:
            return False, "", "unresolvable path component"
        import stat as _stat
        is_link = _stat.S_ISLNK(st.st_mode) or (
            os.name == "nt" and bool(getattr(st, "st_reparse_tag", 0))
        )
        if is_link:
            hops += 1
            if hops > 40:
                return False, "", "too many symlink levels"
            saw_symlink = True
            try:
                target = _win_readlink(nxt) if os.name == "nt" else os.readlink(nxt)
            except OSError:
                return False, "", "unreadable symlink"
            if os.name == "nt":
                if win_path_hazard(target):
                    return False, "", "unresolvable path component"
                if len(target) >= 3 and target[0].isascii() and target[0].isalpha() and target[1] == ":" and target[2] == "/":
                    if target[0].upper() != _win_current_drive():
                        return False, "", "unresolvable path component"
                    target = target[2:]
            t_segs = [s for s in target.split("/") if s]
            if target.startswith("/"):
                cur = "/"
            pending = t_segs + pending[idx:]
            idx = 0
        else:
            cur = nxt
    if saw_symlink and nonexistent:
        return False, "", "dangling"
    if wants_dir:
        if nonexistent:
            return False, "", "trailing slash or '/.' on nonexistent path"
        try:
            st_final = os.lstat(cur)
        except OSError:
            return False, "", "unresolvable path"
        import stat as _stat
        if not _stat.S_ISDIR(st_final.st_mode):
            return False, "", "trailing slash or '/.' on non-directory"
    return True, cur, ""


def _fs_check_value(
    v: str,
    cap_fs: Any,
    policy_fs: tuple[str, ...],
    *,
    allow_rel_unusable: bool = True,
) -> tuple[bool, Optional[str], str]:
    """Check one path value against @cap.fs_scope and local policy.
    Returns (ok, canonical_or_None_if_not_path, error_detail).
    """
    if not v:
        return True, None, ""
    cap_fs_list = [x for x in cap_fs if isinstance(x, str) and x] if isinstance(cap_fs, list) else []
    has_win_scope = any(_fs_is_win_abs(r) for r in cap_fs_list)
    abs_roots = [r for r in cap_fs_list if _fs_root_is_absolute(r)]
    rel_roots_unusable = bool(cap_fs_list) and not abs_roots

    # 1. Ambiguous leading/trailing whitespace or trailing dot around a path/existing name
    has_edge_ws = (v[0] in " \t") or (v[-1] in " \t")
    if has_edge_ws:
        vt = v.strip(" \t")
        if not vt:
            return True, None, ""
        vt_noat = vt.lstrip("@")
        vt_nd = vt_noat.rstrip(".")
        if (
            _fs_is_syntactic_path(vt)
            or _fs_exists_under_abs_roots(vt, cap_fs_list)
            or (vt_noat and vt_noat != vt and (_fs_is_syntactic_path(vt_noat) or _fs_exists_under_abs_roots(vt_noat, cap_fs_list)))
            or (vt_nd and (_fs_is_syntactic_path(vt_nd) or _fs_exists_under_abs_roots(vt_nd, cap_fs_list)))
        ):
            return False, None, f"ambiguous path arg {v!r} with leading/trailing whitespace"
        return True, None, ""

    if v.startswith("@"):
        v_noat = v.lstrip("@").strip(" \t")
        v_noat_nd = v_noat.rstrip(".")
        if (
            v_noat
            and (
                _fs_is_syntactic_path(v_noat)
                or _fs_exists_under_abs_roots(v_noat, cap_fs_list)
                or (v_noat_nd and (_fs_is_syntactic_path(v_noat_nd) or _fs_exists_under_abs_roots(v_noat_nd, cap_fs_list)))
            )
        ):
            return False, None, f"response-file path arg {v!r} forbidden"

    if v.endswith(".") and v not in (".", "..") and not _fs_is_syntactic_path(v):
        v_nd = v.rstrip(".")
        if v_nd and _fs_exists_under_abs_roots(v_nd, cap_fs_list):
            return False, None, f"ambiguous path arg {v!r} with trailing dot"

    is_unc = v.startswith("//") or v.startswith("\\\\")
    is_leading_bs = v.startswith("\\") and not is_unc
    is_tilde = v.startswith("~")
    has_drive = len(v) >= 2 and v[0].isascii() and v[0].isalpha() and v[1] == ":"
    is_drive_abs = has_drive and len(v) >= 3 and v[2] in "/\\"
    is_drive_rel = has_drive and not is_drive_abs
    is_posix_abs = _fs_is_posix_abs(v)
    syntactic = _fs_is_syntactic_path(v)
    exists_in_scope = False if syntactic else _fs_exists_under_abs_roots(v, cap_fs_list)

    if not syntactic and not exists_in_scope:
        if allow_rel_unusable and rel_roots_unusable and bool(v.strip()):
            return False, None, f"path arg {v!r}: no absolute fs_scope root to resolve against"
        return True, None, ""

    if os.name == "nt" and win_path_hazard(v):
        return False, None, f"path arg {v!r} outside fs_scope"

    # Always-refused ambiguous forms
    if is_unc:
        return False, None, f"UNC path arg {v!r} forbidden"
    if is_leading_bs:
        return False, None, f"leading backslash path arg {v!r} forbidden"
    if is_tilde:
        return False, None, f"tilde path arg {v!r} forbidden"
    if is_drive_rel:
        return False, None, f"drive-relative path arg {v!r} depends on a per-drive cwd"
    if ("\\" in v) and not has_win_scope:
        return False, None, f"backslash path arg {v!r} without Windows fs_scope"
    if not isinstance(cap_fs, list) or not cap_fs_list:
        return False, None, f"path arg {v!r} with empty fs_scope"

    candidates: list[tuple[str, bool]] = []
    if is_posix_abs:
        candidates = [(v, False)]
    elif is_drive_abs:
        candidates = [(v, True)]
    else:
        if not abs_roots:
            return False, None, f"path arg {v!r}: no absolute fs_scope root to resolve against"
        for root in abs_roots:
            is_w = _fs_is_win_abs(root)
            candidates.append((_fs_join(root, v), is_w))

    resolved_ok: list[str] = []
    for cand, is_w in candidates:
        if not syntactic:
            if is_w and os.name != "nt":
                continue
            try:
                os.lstat(cand)
            except OSError:
                continue
        if is_w:
            if os.name == "nt":
                try:
                    norm_arg = win_identity(cand)
                    ok, why = True, ""
                except OSError as exc:
                    ok = False
                    norm_arg = ""
                    why = "dangling" if "dangling" in str(exc) else "unresolvable"
            else:
                ok, norm_arg, why = _fs_resolve_windows_lexical(cand)
        else:
            ok, norm_arg, why = _fs_resolve_posix_canonical(cand)
        if not ok:
            if why == "dangling":
                return False, None, f"dangling symlink arg {v!r} outside fs_scope"
            return False, None, f"path arg {v!r} rejected: {why}"
        if os.name == "nt" and win_path_hazard(cand):
            return False, None, f"path arg {v!r} outside fs_scope"
        if not fs_scope_allowed([norm_arg], cap_fs_list):
            return False, None, f"path arg {v!r} outside @cap fs_scope {cap_fs!r}"
        if not fs_scope_allowed([norm_arg], list(policy_fs)):
            return False, None, f"path arg {v!r} outside local fs_scope"
        resolved_ok.append(norm_arg)

    if not resolved_ok:
        return False, None, f"path arg {v!r} outside @cap fs_scope {cap_fs!r}"
    if len(set(resolved_ok)) > 1:
        return False, None, f"path arg {v!r} resolves differently under multiple fs_scope roots"
    return True, resolved_ok[0], ""


def _fs_force_into_scope(v: str, cap_fs: Any, policy_fs: tuple[str, ...], dash_is_stdin: bool) -> tuple[bool, str, str]:
    """v0.3.8 (RT-02): a path positional is always anchored in fs_scope, existing or not; never left to cwd."""
    if v == "" or (v == "-" and dash_is_stdin):
        return True, v, ""
    if v[0] in " \t" or v[-1] in " \t":
        return False, v, f"ambiguous path arg {v!r} with leading/trailing whitespace"
    roots = [x for x in cap_fs if isinstance(x, str) and x and _fs_root_is_absolute(x)] if isinstance(cap_fs, list) else []
    if not roots:
        return False, v, f"path arg {v!r} has no absolute fs_scope root"
    cands = [v] if _fs_root_is_absolute(v) else [_fs_join(r, v) for r in roots]
    out = set()
    for cand in cands:
        ok, canon, err = _fs_check_value(cand, cap_fs, policy_fs, allow_rel_unusable=False)
        if not ok:
            return False, v, err
        if canon is None:
            return False, v, f"path arg {v!r} outside @cap fs_scope {cap_fs!r}"
        out.add(canon)
    if len(out) != 1:
        return False, v, f"path arg {v!r} resolves differently under multiple fs_scope roots"
    return True, out.pop(), ""


def _fs_check_and_rewrite_token(
    sval: str,
    cap_fs: Any,
    policy_fs: tuple[str, ...],
) -> tuple[bool, str, str]:
    """Unified v0.3.3 EXEC token path check (for both template constants and dynamic args).
    Covers response-file '@<path>', '--opt=<path>', '-X<path>', opaque '-X', and bare/path tokens.
    """
    if not sval:
        return True, sval, ""

    # Opaque '-', '--', or single-char short option '-f' (cannot be known to be a path; documented limit)
    if sval in ("-", "--") or (len(sval) == 2 and sval[0] == "-" and sval[1].isascii() and sval[1].isalnum()):
        return True, sval, ""

    cap_fs_list = [x for x in cap_fs if isinstance(x, str) and x] if isinstance(cap_fs, list) else []

    # 1. Response-file prefix '@<val>' -> refuse whenever <val> is a path or ambiguous
    if sval.startswith("@") and len(sval) > 1:
        val = sval.lstrip("@")
        vt = val.strip(" \t")
        vt_nd = vt.rstrip(".")
        if (
            _fs_is_syntactic_path(val)
            or _fs_is_syntactic_path(vt)
            or _fs_exists_under_abs_roots(val, cap_fs_list)
            or (vt and _fs_exists_under_abs_roots(vt, cap_fs_list))
            or (vt_nd and _fs_exists_under_abs_roots(vt_nd, cap_fs_list))
        ):
            return False, sval, f"response-file path arg {sval!r} forbidden"
        return True, sval, ""

    # 2. Option with '=': '--opt=<val>' or '-o=<val>'
    if sval.startswith("-") and "=" in sval:
        eq = sval.index("=")
        prefix = sval[: eq + 1]
        val = sval[eq + 1 :]
        if not val:
            return True, sval, ""
        ok, canon, err = _fs_check_value(val, cap_fs, policy_fs, allow_rel_unusable=False)
        if not ok:
            return False, sval, err
        return True, (prefix + canon) if canon is not None else sval, ""

    # 3. Short option with attached value: '-o<val>' (len >= 3, not '--', no '=')
    if sval.startswith("-") and not sval.startswith("--") and len(sval) >= 3:
        prefix = sval[:2]
        val = sval[2:]
        vt = val.strip(" \t")
        if val.startswith("@") or vt.startswith("@") or _fs_is_syntactic_path(val) or _fs_is_syntactic_path(vt):
            ok, canon, err = _fs_check_value(val, cap_fs, policy_fs, allow_rel_unusable=False)
            if not ok:
                return False, sval, err
            return True, (prefix + canon) if canon is not None else sval, ""
        vt_nd = vt.rstrip(".")
        if _fs_exists_under_abs_roots(val, cap_fs_list) or (vt and _fs_exists_under_abs_roots(vt, cap_fs_list)) or (vt_nd and _fs_exists_under_abs_roots(vt_nd, cap_fs_list)):
            return False, sval, f"ambiguous short-option path arg {sval!r}"
        return True, sval, ""

    # 4. Bare / long-flag-without-'=' / path token
    ok, canon, err = _fs_check_value(sval, cap_fs, policy_fs, allow_rel_unusable=True)
    if not ok:
        return False, sval, err
    return True, canon if canon is not None else sval, ""


class ChromaVM:
    """Hardened CHROMA v0.3 Virtual Machine.

    v0.3 security guarantees:
      1. Durable, atomic, concurrency-safe replay store ON BY DEFAULT (fail-closed).
      2. Local destination capability policy DENY BY DEFAULT (origin @cap can only narrow).
      3. Asymmetric Ed25519 owner approval (nodes hold public keys only; cannot mint approvals).
      4. Provenance tracking + per-argument typed validators / explicit owner approval at EXEC sink.
    """

    def __init__(
        self,
        node_id: str,
        *,
        keyring: Optional[ChromaKeyring] = None,
        node_identity: Optional[NodeIdentity] = None,
        allow_legacy_hmac: bool = False,
        boil_budget_steps: int = 512,
        beliefs: Optional[Mapping[str, Any]] = None,
        exec_handler: Optional[Callable[[dict[str, Any], list[str]], str]] = None,
        remember_handler: Optional[Callable[[str, str, float], None]] = None,
        endorse_evaluator: Optional[Callable[[str, ChromaValue, int], tuple[bool, int, str]]] = None,
        replay_store: Optional[ReplayStore] = None,
        replay_store_path: Optional[str | Path] = None,
        local_policy: Optional[NodePolicy] = None,
        exec_approvals: Optional[list[Mapping[str, Any]]] = None,
        max_frame_future_ms: int = 300_000,
        max_frame_age_ms: int = 7 * 86_400 * 1000,
        hmac_endorse_receipts: bool = True,
    ) -> None:
        self.node_id = node_id
        self.keyring = keyring if keyring is not None else ChromaKeyring()
        self.node_identity: Optional[NodeIdentity] = node_identity
        self.allow_legacy_hmac: bool = bool(allow_legacy_hmac)
        self.default_boil = int(boil_budget_steps)
        self.beliefs: dict[str, Any] = dict(beliefs or {})
        self.exec_handler = exec_handler or self._default_exec_handler
        self.remember_handler = remember_handler or self._default_remember_handler
        self.endorse_evaluator = endorse_evaluator or ppmc_windowed_endorse_evaluator
        if replay_store is not None:
            self.replay_store = replay_store
        else:
            try:
                p = Path(replay_store_path) if replay_store_path is not None else default_replay_store_path(node_id)
            except ReplayStoreError as e:
                raise ChromaRuntimeError(str(e)) from e
            self.replay_store = ReplayStore(p)
        self.local_policy: NodePolicy = local_policy if local_policy is not None else NodePolicy.deny_all(node_id)
        self.exec_approvals: list[dict[str, Any]] = [dict(t) for t in (exec_approvals or [])]
        self.max_frame_future_ms = int(max_frame_future_ms)
        self.max_frame_age_ms = int(max_frame_age_ms)
        self.hmac_endorse_receipts = bool(hmac_endorse_receipts)
        self.memory_log: list[dict[str, Any]] = []
        self.exec_log: list[dict[str, Any]] = []

    def _default_exec_handler(self, cap: dict[str, Any], argv: list[str]) -> str:
        rec = {"node": self.node_id, "cap": cap.get("name"), "argv": list(argv)}
        if cap.get("approved_targets"):
            rec["approved_targets"] = [dict(t) for t in cap["approved_targets"]]
        self.exec_log.append(rec)
        return f"ok:{self.node_id}:{argv[0]}({','.join(argv[1:])})"

    def _default_remember_handler(self, item_id: str, summary: str, w_pos: float) -> None:
        self.memory_log.append({"node": self.node_id, "item_id": item_id, "summary": summary, "w_pos": w_pos})

    def _effective_boil_limit(self, mod: ChromaModule, requested_boil: Optional[int]) -> int:
        """Effective BOIL = min(vm/requested boil, local_policy.max_boil_steps, min(@cap.boil_steps))."""
        base = self.default_boil if requested_boil is None else int(requested_boil)
        if self.local_policy.max_boil_steps is not None:
            base = min(base, int(self.local_policy.max_boil_steps))
        cap_boils = [int(c["boil_steps"]) for c in mod.cap_pool if isinstance(c.get("boil_steps"), int)]
        if cap_boils:
            return max(0, min(base, min(cap_boils)))
        return max(0, base)

    def _consume_exec_approval(
        self,
        *,
        mod: ChromaModule,
        cmd_norm: str,
        concrete_argv: list[str],
        now_ms: int,
        active_frame_id: str,
        active_content_sha256: str,
        approvals: list[dict[str, Any]],
        paths: dict,
        must_bind: str,
        bound: list,
    ) -> tuple[bool, str]:
        """Try to match & atomically consume a valid Ed25519 owner EXEC approval token."""
        last_err = "NO_OWNER_EXEC_APPROVAL"
        exp_fid = active_frame_id  # v0.3.8 (RT-06): "" for a local run(), never "any frame"
        exp_csha = active_content_sha256
        for tok in approvals:
            ok, msg, nonce, exp_ms = self.keyring.verify_owner_approval(
                tok,
                expected_kind="exec_approval",
                expected_program_id=mod.program_id,
                expected_bytecode_sha256=mod.sha256(),
                expected_target_node=self.node_id,
                expected_action=cmd_norm,
                expected_argv=concrete_argv,
                now_ms=now_ms,
                max_future_ms=self.max_frame_future_ms,
                expected_frame_id=exp_fid,
                expected_content_sha256=exp_csha,
            )
            if not ok:
                last_err = msg
                continue
            terr = check_targets(tok, paths, must_bind)
            if terr:
                last_err = terr
                continue
            try:
                self.replay_store.check_and_record(
                    [("exec_nonces", nonce, max(exp_ms, now_ms) + 60_000, "EXEC_APPROVAL_NONCE_REPLAYED")],
                    now_ms,
                )
            except KeyError as e:
                last_err = str(e.args[0])
                continue
            except ReplayStoreError as e:
                raise ChromaRuntimeError(str(e)) from e
            bound.extend(tok.get("targets") or [] if tok.get("schema") == "chroma-owner-approval/0.4" else [])
            return True, "OK"
        return False, last_err

    def run(
        self,
        mod: ChromaModule | bytes,
        *,
        boil_steps: Optional[int] = None,
        now_ms: Optional[int] = None,
        exec_approvals: Optional[list[Mapping[str, Any]]] = None,
    ) -> VMResult:
        if isinstance(mod, (bytes, bytearray)):
            mod = decode_module(bytes(mod))
        elif module_embedded_depth_exceeds(mod):  # v0.3.5 (after review): module object, embedded limit
            raise ValueError("CHRM_JSON_TOO_DEEP")
        errs = verify_module_static(mod)
        if errs:
            return VMResult(
                status=VMStatus.TRAPPED,
                node_id=self.node_id,
                pc=0,
                steps_executed=0,
                boil_remaining=0,
                error_code="STATIC_VERIFY_FAILED",
                error_detail="; ".join(errs),
            )
        valid_pcs, _, _, _ = analyze_code_boundaries(mod)
        now = int(time.time() * 1000) if now_ms is None else int(now_ms)
        eff_boil = self._effective_boil_limit(mod, boil_steps)
        for _ap in list(self.exec_approvals) + list(exec_approvals or []):  # v0.3.5
            if json_depth_exceeds(_ap):
                raise ChromaRuntimeError("EXEC_APPROVAL_BAD_JSON:nesting too deep")
        merged_approvals = list(self.exec_approvals) + [dict(t) for t in (exec_approvals or [])]
        return self._exec_loop(
            mod=mod,
            valid_pcs=valid_pcs,
            pc=0,
            stack=[],
            regs={},
            boil_remaining=eff_boil,
            hop_count=0,
            trace_hash=hashlib.sha256(mod.to_bytes()).hexdigest(),
            now_ms=now,
            active_frame_id="",
            active_content_sha256="",
            exec_approvals=merged_approvals,
            is_hopped=False,
            program_trusted=True,
            from_legacy_hmac=False,
        )

    def thaw_and_resume(
        self,
        frame: ChromaFreezeFrame | Mapping[str, Any],
        *,
        s5_unlock_token: Optional[Mapping[str, Any]] = None,
        exec_approvals: Optional[list[Mapping[str, Any]]] = None,
        now_ms: Optional[int] = None,
        allow_legacy_v02_frame: bool = False,
        allow_legacy_v01_frame: bool = False,
    ) -> VMResult:
        # Fail-closed replay store health check BEFORE accepting any frame
        try:
            self.replay_store.check_health()
        except ReplayStoreError as e:
            raise ChromaRuntimeError(str(e)) from e

        # v0.3.5: a frame, S5 token or exec approval deeper than 200 container levels is refused before any
        # replay-store write or EXEC, also when passed directly as an object (SPEC 9.8).
        if isinstance(frame, ChromaFreezeFrame) and frame_object_depth_exceeds(frame):  # v0.3.5 (after review)
            raise ChromaRuntimeError("FRAME_BAD_JSON:nesting too deep")
        if not isinstance(frame, ChromaFreezeFrame) and json_depth_exceeds(frame):
            raise ChromaRuntimeError("FRAME_BAD_JSON:nesting too deep")
        if s5_unlock_token is not None and json_depth_exceeds(s5_unlock_token):
            raise ChromaRuntimeError("S5_TOKEN_BAD_JSON:nesting too deep")
        for _ap in list(self.exec_approvals) + list(exec_approvals or []):
            if json_depth_exceeds(_ap):
                raise ChromaRuntimeError("EXEC_APPROVAL_BAD_JSON:nesting too deep")

        if not isinstance(frame, ChromaFreezeFrame):
            # v0.3.3 memoria F10: object keys containing NUL are rejected by the C99 JSON parser
            _st = [frame]
            while _st:
                _x = _st.pop()
                if isinstance(_x, Mapping):
                    for _k, _y in _x.items():
                        if isinstance(_k, str) and "\x00" in _k:
                            raise ChromaRuntimeError("FRAME_BAD_JSON:NUL in object key")
                        _st.append(_y)
                elif isinstance(_x, (list, tuple)):
                    _st.extend(_x)
            frame = ChromaFreezeFrame.from_dict(frame)

        now = int(time.time() * 1000) if now_ms is None else int(now_ms)
        valid_schemas = {"chroma-freeze-frame/0.3"}
        if allow_legacy_v02_frame:
            valid_schemas.add("chroma-freeze-frame/0.2")
        if allow_legacy_v01_frame:
            valid_schemas.add("chroma-freeze-frame/0.1")
        if frame.schema not in valid_schemas:
            raise ChromaRuntimeError(f"UNSUPPORTED_FRAME_SCHEMA:{frame.schema}")

        # F10: frame_id must be printable ASCII without NUL or control chars; hop_count in [0, 1024]
        if not (1 <= len(frame.frame_id) <= 128) or any(ord(c) < 0x21 or ord(c) > 0x7E for c in frame.frame_id):
            raise ChromaRuntimeError("FRAME_BAD_FRAME_ID")
        if frame.hop_count < 0 or frame.hop_count > 1024:
            raise ChromaRuntimeError(f"FRAME_BAD_HOP_COUNT:{frame.hop_count}")
        if frame.target_node != self.node_id:
            raise ChromaRuntimeError(f"WRONG_TARGET_NODE: expected {self.node_id}, got {frame.target_node}")
        # F3: reject negative timestamps and compare safely
        if frame.timestamp_ms < 0:
            raise ChromaRuntimeError("FRAME_INVALID_TIMESTAMP")
        if frame.timestamp_ms > now and (frame.timestamp_ms - now) > self.max_frame_future_ms:
            raise ChromaRuntimeError("FRAME_FUTURE_TIMESTAMP")
        if now > frame.timestamp_ms and (now - frame.timestamp_ms) > self.max_frame_age_ms:
            raise ChromaRuntimeError("FRAME_EXPIRED")

        computed = frame.compute_content_sha256()
        if not hmac.compare_digest(computed, frame.content_sha256):
            raise ChromaRuntimeError("FRAME_CONTENT_SHA256_MISMATCH")
        ok, sig_status, used_legacy_hmac = self.keyring.verify_with_mode(
            frame.source_node, computed, frame.node_sig, allow_legacy_hmac=self.allow_legacy_hmac
        )
        if not ok:
            raise ChromaRuntimeError(f"FRAME_SIG_INVALID:{sig_status}")

        # v0.3.3: a node whose own local key is revoked must refuse incoming frames BEFORE any EXEC.
        if self.keyring.is_local_node_revoked(self.node_id, self.node_identity):
            raise ChromaRuntimeError(f"LOCAL_NODE_KEY_REVOKED:{self.node_id}")

        s5_nonce: Optional[str] = None
        s5_expires: int = 0
        if frame.reason.startswith("S5:"):
            if s5_unlock_token is None:
                raise ChromaRuntimeError("S5_UNLOCK_TOKEN_REQUIRED")
            tok_ok, tok_msg, s5_nonce, s5_expires = self.keyring.verify_owner_approval(
                s5_unlock_token,
                expected_kind="s5_unlock",
                expected_program_id=frame.program_id,
                expected_bytecode_sha256=frame.bytecode_sha256,
                expected_target_node=self.node_id,
                expected_action=frame.reason,
                expected_argv=[],
                now_ms=now,
                max_future_ms=self.max_frame_future_ms,
                expected_frame_id=frame.frame_id,
                expected_content_sha256=frame.content_sha256,
            )
            if not tok_ok:
                raise ChromaRuntimeError(tok_msg)

        if not frame.bytecode_b64 or any(c in " \t\r\n" for c in frame.bytecode_b64):
            raise ChromaRuntimeError("FRAME_BAD_BYTECODE_B64")
        try:
            raw_bc = base64.b64decode(frame.bytecode_b64.encode("ascii"), validate=True)
        except Exception as e:
            raise ChromaRuntimeError("FRAME_BAD_BYTECODE_B64") from e
        if hashlib.sha256(raw_bc).hexdigest() != frame.bytecode_sha256:
            raise ChromaRuntimeError("FRAME_BYTECODE_SHA256_MISMATCH")
        mod = decode_module(raw_bc)
        if mod.program_id != frame.program_id:
            raise ChromaRuntimeError("FRAME_PROGRAM_ID_MISMATCH")
        errs = verify_module_static(mod)
        if errs:
            raise ChromaRuntimeError("STATIC_VERIFY_FAILED:" + "; ".join(errs))

        valid_pcs, hop_pcs, s5_pcs, _ = analyze_code_boundaries(mod)
        allowed_resume = s5_pcs if frame.reason.startswith("S5:") else hop_pcs
        if frame.pc not in valid_pcs or frame.pc not in allowed_resume:
            raise ChromaRuntimeError(f"FRAME_INVALID_RESUME_PC:{frame.pc}")

        eff_boil = self._effective_boil_limit(mod, self.default_boil)
        if frame.boil_remaining < 0 or frame.boil_remaining > eff_boil:
            raise ChromaRuntimeError(
                f"FRAME_BOIL_EXCEEDS_BUDGET: {frame.boil_remaining} not in [0, {eff_boil}]"
            )

        req_prov = frame.schema == "chroma-freeze-frame/0.3"
        try:
            stack = [ChromaValue.from_wire_dict(x, require_provenance=req_prov) for x in frame.stack]
        except (ValueError, KeyError, TypeError) as e:
            raise ChromaRuntimeError(str(e)) from e

        regs: dict[int, ChromaValue] = {}
        for rk, rv in frame.regs.items():
            # Fix PY-V02-1: strictly ASCII canonical decimal 0..31 (rejects Unicode digits like U+0663, U+FF10, U+00B2)
            if not isinstance(rk, str) or not rk.isascii() or not rk.isdigit() or (len(rk) > 1 and rk.startswith("0")):
                raise ChromaRuntimeError(f"FRAME_BAD_REG_KEY:{rk!r}")
            ridx = int(rk)
            if not (0 <= ridx < MAX_REGS):
                raise ChromaRuntimeError(f"FRAME_REG_OOB:{ridx}")
            try:
                regs[ridx] = ChromaValue.from_wire_dict(rv, require_provenance=req_prov)
            except (ValueError, KeyError, TypeError) as e:
                raise ChromaRuntimeError(str(e)) from e

        allowed_caps = {_canonical_json(c) for c in mod.cap_pool}
        for val in [*stack, *regs.values()]:
            if val.color == Color.EXEC:
                raise ChromaRuntimeError("FRAME_EXEC_VALUE_IN_STATE")
            if val.color == Color.CAP:
                if not isinstance(val.payload, dict) or _canonical_json(val.payload) not in allowed_caps:
                    raise ChromaRuntimeError("FRAME_FORGED_CAP_NOT_IN_CAP_POOL")
            if val.color == Color.DATA and val.endorsed:
                # F4: Ed25519 v3 receipt required by default; v2 HMAC only with explicit allow_legacy_hmac
                rec_ok, rec_msg = self.keyring.verify_endorse_receipt(
                    val.receipt_sha256, mod.program_id, str(val.payload), allow_legacy_hmac=self.allow_legacy_hmac
                )
                if not rec_ok:
                    raise ChromaRuntimeError(f"FRAME_INVALID_ENDORSE_RECEIPT:{rec_msg}")
                # F1: destination independently re-verifies hygiene oracle (capped at 6500 bpb)
                rcpt_parts = val.receipt_sha256.split(":")
                rcpt_max = min(int(rcpt_parts[4]), 6500)
                hyg_ok, _hyg_bpb, hyg_msg = self.endorse_evaluator(mod.program_id, val, rcpt_max)
                if not hyg_ok:
                    raise ChromaRuntimeError(f"FRAME_INVALID_ENDORSE_RECEIPT:DEST_HYGIENE_REJECTED:{hyg_msg}")

        # v0.3.1: destination assigns trust itself — never trust sender's const_data claim on untrusted hopped programs.
        # untrusted and exec_output are NEVER upgraded by a hop.
        # v0.3.2: trust is bound to the exact program bytes (sha256 of the decoded bytecode), not the label.
        prog_hash_entry = "sha256:" + hashlib.sha256(raw_bc).hexdigest()
        program_trusted = (not used_legacy_hmac) and (
            (prog_hash_entry in self.local_policy.trusted_program_ids) or (s5_nonce is not None)
        )
        def _reassign_prov(v: ChromaValue) -> ChromaValue:
            if v.color != Color.DATA:
                return v
            if v.provenance in ("untrusted", "exec_output"):
                return v
            if used_legacy_hmac:
                return dc_replace(v, provenance="untrusted")
            if program_trusted and v.provenance == "const_data":
                return v
            return dc_replace(v, provenance="remote")

        stack = [_reassign_prov(v) for v in stack]
        regs = {rk: _reassign_prov(rv) for rk, rv in regs.items()}

        # Atomic, durable, concurrency-safe replay check & commit (frame_id + S5 nonce together)
        frame_exp = max(frame.timestamp_ms, now) + self.max_frame_age_ms + self.max_frame_future_ms
        replay_entries: list[tuple[str, str, int, str]] = [
            ("frames", frame.frame_id, frame_exp, f"FRAME_REPLAY_DETECTED:{frame.frame_id}")
        ]
        if s5_nonce is not None:
            replay_entries.append(
                ("s5_nonces", s5_nonce, max(s5_expires, now) + 60_000, "S5_NONCE_REPLAYED_OR_MISSING")
            )
        try:
            self.replay_store.check_and_record(replay_entries, now)
        except KeyError as e:
            raise ChromaRuntimeError(str(e.args[0])) from e
        except ReplayStoreError as e:
            raise ChromaRuntimeError(str(e)) from e

        merged_approvals = list(self.exec_approvals) + [dict(t) for t in (exec_approvals or [])]
        res = self._exec_loop(
            actions=frame.actions,
            mod=mod,
            valid_pcs=valid_pcs,
            pc=frame.pc,
            stack=stack,
            regs=regs,
            boil_remaining=frame.boil_remaining,
            hop_count=frame.hop_count + 1,
            trace_hash=frame.trace_sha256,
            now_ms=now,
            active_frame_id=frame.frame_id,
            active_content_sha256=frame.content_sha256,
            exec_approvals=merged_approvals,
            is_hopped=True,
            program_trusted=program_trusted,
            from_legacy_hmac=used_legacy_hmac,
        )
        # F8: atomically transition frame state from "reserved" -> "completed"
        try:
            self.replay_store.mark_frame_completed(frame.frame_id, now)
        except ReplayStoreError as e:
            raise ChromaRuntimeError(str(e)) from e
        return res

    def _compute_state_sha256(
        self,
        mod: ChromaModule,
        pc: int,
        stack: list[ChromaValue],
        regs: dict[int, ChromaValue],
        boil_remaining: int,
    ) -> str:
        snap = {
            "program_id": mod.program_id,
            "bytecode_sha256": mod.sha256(),
            "pc": pc,
            "boil_remaining": boil_remaining,
            "stack": [v.to_wire_dict() for v in stack],
            "regs": {str(k): v.to_wire_dict() for k, v in sorted(regs.items())},
        }
        return hashlib.sha256(_canonical_json(snap).encode("utf-8")).hexdigest()

    def _make_freeze_frame(
        self,
        *,
        mod: ChromaModule,
        target_node: str,
        pc: int,
        boil_remaining: int,
        hop_count: int,
        stack: list[ChromaValue],
        regs: dict[int, ChromaValue],
        trace_hash: str,
        now_ms: int,
        reason: str = "",
        actions: Optional[dict] = None,
    ) -> ChromaFreezeFrame:
        raw_bc = mod.to_bytes()
        schema = "chroma-freeze-frame/0.3" if self.hmac_endorse_receipts else "chroma-freeze-frame/0.1"
        frame = ChromaFreezeFrame(
            actions=dict(actions or {}),
            frame_id=f"chrm-{now_ms}-{uuid.uuid4().hex[:10]}",
            schema=schema,
            program_id=mod.program_id,
            bytecode_sha256=hashlib.sha256(raw_bc).hexdigest(),
            bytecode_b64=base64.b64encode(raw_bc).decode("ascii"),
            source_node=self.node_id,
            target_node=target_node,
            pc=pc,
            boil_remaining=boil_remaining,
            hop_count=hop_count,
            stack=[v.to_wire_dict() for v in stack],
            regs={str(k): v.to_wire_dict() for k, v in sorted(regs.items())},
            trace_sha256=trace_hash,
            timestamp_ms=now_ms,
            reason=reason,
        )
        frame.content_sha256 = frame.compute_content_sha256()
        ident = self._require_active_identity()
        frame.node_sig = ident.sign_frame(frame.content_sha256)
        return frame

    def _require_active_identity(self) -> NodeIdentity:
        ident = self.node_identity
        if ident is None or ident.node_id != self.node_id or self.keyring.is_key_revoked(self.node_id, ident.key_id):
            raise ChromaRuntimeError(f"NO_ACTIVE_KEY_FOR_NODE:{self.node_id}")
        return ident

    def _exec_loop(
        self,
        *,
        mod: ChromaModule,
        valid_pcs: set[int],
        pc: int,
        stack: list[ChromaValue],
        regs: dict[int, ChromaValue],
        boil_remaining: int,
        hop_count: int,
        trace_hash: str,
        now_ms: int,
        active_frame_id: str,
        active_content_sha256: str,
        exec_approvals: list[dict[str, Any]],
        is_hopped: bool = False,
        program_trusted: bool = True,
        from_legacy_hmac: bool = False,
        actions: Optional[dict] = None,
    ) -> VMResult:
        actions = dict(actions or {})  # v0.3.8: action budget, carried across HOP in the frame
        code = mod.code
        n = len(code)
        steps = 0
        trace: list[str] = []

        def trap(code_str: str, detail: str) -> VMResult:
            return VMResult(
                status=VMStatus.TRAPPED,
                node_id=self.node_id,
                pc=pc,
                steps_executed=steps,
                boil_remaining=boil_remaining,
                error_code=code_str,
                error_detail=detail,
                state_sha256=self._compute_state_sha256(mod, pc, stack, regs, boil_remaining),
                trace=trace,
            )

        while pc < n:
            if pc not in valid_pcs:
                return trap("ERR_UNALIGNED_PC", f"pc={pc} is not an instruction boundary")
            if boil_remaining <= 0:
                return trap("ERR_BOIL_EXHAUSTED", "BOIL step fuel depleted (anti-infinite-loop guard)")
            boil_remaining -= 1
            steps += 1
            op_pc = pc
            op = Opcode(code[pc])
            pc += 1
            trace_hash = hashlib.sha256(f"{trace_hash}|{self.node_id}|{op_pc}|{op.name}".encode("utf-8")).hexdigest()
            trace.append(f"[{self.node_id} pc={op_pc:03d}] {op.name}")

            if op == Opcode.NOP:
                continue

            elif op == Opcode.PUSH_DATA:
                (cidx,) = struct.unpack_from("<H", code, pc)
                pc += 2
                kind, val = mod.const_pool[cidx]
                const_prov = "const_data" if (not is_hopped or program_trusted) else "remote"
                if kind == CONST_UTF8_STR:
                    stack.append(ChromaValue(Color.DATA, "str", val, endorsed=False, provenance=const_prov))
                elif kind == CONST_INT64:
                    stack.append(ChromaValue(Color.DATA, "int", int(val), endorsed=False, provenance=const_prov))
                else:
                    return trap("ERR_COLOR_VIOLATION", f"PUSH_DATA on non-data const kind {kind}")

            elif op == Opcode.PUSH_TRUTH:
                tv = Truth3(code[pc])
                pc += 1
                stack.append(ChromaValue(Color.GATE, "truth3", int(tv)))

            elif op == Opcode.PUSH_NARS:
                f_bps, c_bps = struct.unpack_from("<HH", code, pc)
                pc += 4
                if f_bps > 10000 or c_bps > 9999:
                    return trap("ERR_INVALID_NARS", f"f_bps={f_bps}, c_bps={c_bps}")
                stack.append(ChromaValue(Color.GATE, "nars", {"f_bps": f_bps, "c_bps": c_bps}))

            elif op == Opcode.LOAD:
                r = code[pc]
                pc += 1
                if r not in regs:
                    return trap("ERR_UNINIT_REG", f"register r{r} not initialized")
                stack.append(regs[r])

            elif op == Opcode.STORE:
                r = code[pc]
                pc += 1
                if not stack:
                    return trap("ERR_STACK_UNDERFLOW", "STORE")
                regs[r] = stack.pop()

            elif op == Opcode.LOAD_CAP:
                (cidx,) = struct.unpack_from("<H", code, pc)
                pc += 2
                stack.append(ChromaValue(Color.CAP, "cap", dict(mod.cap_pool[cidx])))

            elif op == Opcode.ENDORSE:
                (max_bpb_milli,) = struct.unpack_from("<H", code, pc)
                pc += 2
                if not stack:
                    return trap("ERR_STACK_UNDERFLOW", "ENDORSE")
                top = stack.pop()
                if top.color != Color.DATA:
                    return trap("ERR_COLOR_VIOLATION", f"ENDORSE requires #DATA, got {top.color.name}")
                ok, bpb_milli, msg = self.endorse_evaluator(mod.program_id, top, max_bpb_milli)
                if not ok:
                    return trap("ERR_ENDORSE_DENIED", f"{msg} (bpb_milli={bpb_milli}, max={max_bpb_milli})")
                if self.hmac_endorse_receipts:
                    ident = self._require_active_identity()
                    rcpt = ident.sign_endorse_receipt(
                        mod.program_id, str(top.payload), bpb_milli, max_bpb_milli
                    )
                else:
                    rcpt = hashlib.sha256(
                        f"endorse|{mod.program_id}|{self.node_id}|{top.payload}|{bpb_milli}".encode("utf-8")
                    ).hexdigest()
                # v0.3: ENDORSE is hygiene/DLP only — preserves provenance, never grants semantic EXEC approval
                stack.append(
                    ChromaValue(
                        color=Color.DATA,
                        kind=top.kind,
                        payload=top.payload,
                        endorsed=True,
                        receipt_sha256=rcpt,
                        provenance=top.provenance or "untrusted",
                    )
                )

            elif op == Opcode.QUERY_BELIEF:
                (cidx,) = struct.unpack_from("<H", code, pc)
                pc += 2
                atom = str(mod.const_pool[cidx][1])
                raw_b = self.beliefs.get(atom)
                if raw_b is None:
                    stack.append(ChromaValue(Color.GATE, "truth3", int(Truth3.UNDEFINED)))
                elif isinstance(raw_b, Truth3):
                    stack.append(ChromaValue(Color.GATE, "truth3", int(raw_b)))
                elif isinstance(raw_b, str) and raw_b.upper() in ("TRUE", "FALSE", "UNDEFINED"):
                    stack.append(ChromaValue(Color.GATE, "truth3", int(Truth3[raw_b.upper()])))
                elif isinstance(raw_b, (tuple, list)) and len(raw_b) == 2:
                    rf, rc = raw_b[0], raw_b[1]
                    if (
                        isinstance(rf, bool)
                        or isinstance(rc, bool)
                        or not isinstance(rf, (int, float))
                        or not isinstance(rc, (int, float))
                    ):
                        return trap("ERR_INVALID_NARS", f"QUERY_BELIEF non-numeric NARS for {atom!r}")
                    ff, fc = float(rf), float(rc)
                    if not (math.isfinite(ff) and math.isfinite(fc) and 0.0 <= ff <= 1.0 and 0.0 <= fc <= 1.0):
                        return trap("ERR_INVALID_NARS", f"QUERY_BELIEF NARS out of range for {atom!r}")
                    f_bps = int(round(ff * 10000.0))
                    c_bps = min(9999, int(round(fc * 10000.0)))
                    stack.append(ChromaValue(Color.GATE, "nars", {"f_bps": f_bps, "c_bps": c_bps}))
                elif isinstance(raw_b, dict) and "f_bps" in raw_b and "c_bps" in raw_b:
                    fb, cb = raw_b["f_bps"], raw_b["c_bps"]
                    if (
                        type(fb) is not int
                        or type(cb) is not int
                        or not (0 <= fb <= 10000 and 0 <= cb <= 9999)
                    ):
                        return trap("ERR_INVALID_NARS", f"QUERY_BELIEF invalid f_bps/c_bps for {atom!r}")
                    stack.append(ChromaValue(Color.GATE, "nars", {"f_bps": fb, "c_bps": cb}))
                else:
                    stack.append(ChromaValue(Color.GATE, "truth3", int(Truth3.UNDEFINED)))

            elif op == Opcode.NARS_TO_GATE:
                f_t, f_f, c_m = struct.unpack_from("<HHH", code, pc)
                pc += 6
                if not stack:
                    return trap("ERR_STACK_UNDERFLOW", "NARS_TO_GATE")
                val = stack.pop()
                if val.color != Color.GATE:
                    return trap("ERR_COLOR_VIOLATION", "NARS_TO_GATE requires ?GATE")
                if val.kind == "truth3":
                    stack.append(val)
                elif val.kind == "nars":
                    fb, cb = val.payload["f_bps"], val.payload["c_bps"]
                    if not (0 <= fb <= 10000 and 0 <= cb <= 9999):
                        return trap("ERR_INVALID_NARS", "NARS_TO_GATE")
                    tv = nars_bps_to_truth3(fb, cb, f_t, f_f, c_m)
                    stack.append(ChromaValue(Color.GATE, "truth3", int(tv)))
                else:
                    return trap("ERR_COLOR_VIOLATION", f"Unexpected GATE kind {val.kind}")

            elif op == Opcode.GATE_NOT:
                if not stack:
                    return trap("ERR_STACK_UNDERFLOW", "GATE_NOT")
                v = stack.pop()
                if v.color != Color.GATE or v.kind != "truth3":
                    return trap("ERR_COLOR_VIOLATION", "GATE_NOT requires ?GATE(truth3)")
                stack.append(ChromaValue(Color.GATE, "truth3", int(kleene_not(Truth3(v.payload)))))

            elif op == Opcode.GATE_AND:
                if len(stack) < 2:
                    return trap("ERR_STACK_UNDERFLOW", "GATE_AND")
                b, a = stack.pop(), stack.pop()
                if a.color != Color.GATE or b.color != Color.GATE or a.kind != "truth3" or b.kind != "truth3":
                    return trap("ERR_COLOR_VIOLATION", "GATE_AND requires two ?GATE(truth3)")
                stack.append(ChromaValue(Color.GATE, "truth3", int(kleene_and(Truth3(a.payload), Truth3(b.payload)))))

            elif op == Opcode.GATE_OR:
                if len(stack) < 2:
                    return trap("ERR_STACK_UNDERFLOW", "GATE_OR")
                b, a = stack.pop(), stack.pop()
                if a.color != Color.GATE or b.color != Color.GATE or a.kind != "truth3" or b.kind != "truth3":
                    return trap("ERR_COLOR_VIOLATION", "GATE_OR requires two ?GATE(truth3)")
                stack.append(ChromaValue(Color.GATE, "truth3", int(kleene_or(Truth3(a.payload), Truth3(b.payload)))))

            elif op == Opcode.BRANCH3:
                ot, of, ou = struct.unpack_from("<hhh", code, pc)
                pc += 6
                if not stack:
                    return trap("ERR_STACK_UNDERFLOW", "BRANCH3")
                cond = stack.pop()
                if cond.color != Color.GATE or cond.kind != "truth3":
                    return trap("ERR_COLOR_VIOLATION", "BRANCH3 requires ?GATE(truth3)")
                tv = Truth3(cond.payload)
                if tv == Truth3.TRUE:
                    pc += ot
                elif tv == Truth3.FALSE:
                    pc += of
                else:
                    pc += ou

            elif op == Opcode.JMP:
                (off,) = struct.unpack_from("<h", code, pc)
                pc += 2
                pc += off

            elif op == Opcode.EXEC:
                cidx, argc = struct.unpack_from("<HB", code, pc)
                pc += 3
                if len(stack) < argc + 1:
                    return trap("ERR_STACK_UNDERFLOW", "EXEC")
                args = [stack.pop() for _ in range(argc)]
                args.reverse()
                cap_val = stack.pop()
                if cap_val.color != Color.CAP or cap_val.kind != "cap":
                    return trap("ERR_COLOR_VIOLATION", "EXEC requires @CAP handle")
                cap = cap_val.payload
                if cap.get("node") not in ("*", self.node_id):
                    return trap("ERR_CAP_NODE_MISMATCH", f"@cap for {cap.get('node')}, running on {self.node_id}")
                cmd_tpl = mod.const_pool[cidx][1]
                tpl_err = validate_exec_template(cmd_tpl)
                if tpl_err:
                    return trap("ERR_EXEC_TEMPLATE", tpl_err)
                cmd_norm = normalize_ntfs_exe_name(cmd_tpl[0])
                allow = {normalize_ntfs_exe_name(c) for c in cap.get("cmd_allowlist", [])}
                if cmd_norm not in allow:
                    return trap("ERR_CAP_ALLOWLIST", f"{cmd_tpl[0]!r} not in @{cap.get('name')}")

                if from_legacy_hmac:
                    return trap(
                        "ERR_LEGACY_HMAC_NO_EXEC_TRUST",
                        f"frame authenticated via legacy HMAC cannot reach EXEC on {self.node_id}",
                    )
                # Fix #2: Destination local policy (deny by default; origin @cap can only narrow)
                cpol = self.local_policy.allowed_commands.get(cmd_norm)
                if cpol is None:
                    return trap(
                        "ERR_LOCAL_POLICY_DENIED",
                        f"command {cmd_norm!r} not allowed by local policy on {self.node_id}",
                    )
                if is_launcher_command(cmd_norm) and not cpol.allow_command_launcher:
                    return trap(
                        "ERR_LOCAL_POLICY_DENIED",
                        f"launcher command {cmd_norm!r} requires allow_command_launcher=true on {self.node_id}",
                    )
                if cmd_norm in REFUSED_DESTRUCTIVE:
                    return trap("ERR_EXEC_DELETE_UNSUPPORTED", f"{cmd_norm!r} destroys files and cannot be signed per file")
                is_delete = cmd_norm in DELETE_COMMANDS
                if is_delete and not cpol.has_require:
                    return trap("ERR_LOCAL_POLICY_DENIED", f"{cmd_norm!r} needs a 'require' rule in the local policy")
                # v0.3.8 (RT-03): a cap that names a scope needs a policy that allows it
                if self.local_policy.allowed_fs_scopes or cap.get("fs_scope"):
                    cap_fs = cap.get("fs_scope", [])
                    if not isinstance(cap_fs, list) or not fs_scope_allowed(cap_fs, list(self.local_policy.allowed_fs_scopes)):
                        return trap(
                            "ERR_LOCAL_POLICY_DENIED",
                            f"fs_scope {cap_fs!r} exceeds local policy on {self.node_id}",
                        )

                saw_end_opts = "--" in cmd_tpl[1:]
                is_win_target = os.name == "nt"  # v0.3.8 (RT-04): platform only, no machine names
                cap_fs = cap.get("fs_scope", [])
                concrete = [cmd_tpl[0]]
                # v0.3.3 (F1): template constants in cmd_tpl[1:] go through the exact same
                # fs_scope classification and canonical rewriting as dynamic arguments.
                for tpl_tok in cmd_tpl[1:]:
                    tok_ok, tok_rewritten, tok_err = _fs_check_and_rewrite_token(
                        tpl_tok, cap_fs, self.local_policy.allowed_fs_scopes
                    )
                    if not tok_ok:
                        return trap("ERR_FS_SCOPE_VIOLATION", tok_err)
                    concrete.append(tok_rewritten)
                for a in args:
                    if a.color != Color.DATA or not a.endorsed:
                        return trap("ERR_UNENDORSED_DATA_IN_EXEC", f"got {a.pretty()}")
                    sval = str(a.payload)
                    ctrl_err = has_forbidden_control_chars(sval)
                    if ctrl_err:
                        return trap("ERR_ARG_CONTROL_CHAR_FORBIDDEN", ctrl_err)
                    if any(ch in ARG_SHELL_METACHARS for ch in sval):
                        return trap("ERR_ARG_SHELL_META_FORBIDDEN", f"arg {sval!r} contains shell metacharacter")
                    stripped = sval.lstrip()
                    if not saw_end_opts and stripped.startswith("-"):
                        return trap("ERR_PROMOTED_DATA_FLAG_INJECTION", f"arg {sval!r} starts with '-' without '--'")
                    if not saw_end_opts and is_win_target and stripped.startswith("/"):
                        return trap(
                            "ERR_PROMOTED_DATA_FLAG_INJECTION",
                            f"Windows arg {sval!r} starts with '/' without '--'",
                        )
                    fs_ok, fs_rewritten, fs_err = _fs_check_and_rewrite_token(
                        sval, cap_fs, self.local_policy.allowed_fs_scopes
                    )
                    if not fs_ok:
                        return trap("ERR_FS_SCOPE_VIOLATION", fs_err)
                    concrete.append(fs_rewritten)

                # v0.3.8 (RT-02/RT-10): flag table, then every path positional is resolved inside fs_scope
                code_e, det_e, path_toks, recursive = classify_argv(cmd_norm, concrete, cpol.allowed_flags, cpol.arg_kinds)
                if code_e:
                    return trap(code_e, det_e)
                if needs_path(cmd_norm, recursive, len(path_toks)):
                    return trap("ERR_EXEC_PATH_REQUIRED", f"{cmd_norm} needs an explicit path inside fs_scope")
                # "-" means stdin, except for rm and ls, where it names a file that would live in cwd
                dash_is_stdin = not (is_delete or cmd_norm == "ls")
                paths: dict = {}
                for idx, prefix in path_toks:
                    ok_p, val_p, err_p = _fs_force_into_scope(
                        concrete[idx][len(prefix):], cap_fs, self.local_policy.allowed_fs_scopes, dash_is_stdin
                    )
                    if not ok_p:
                        return trap("ERR_FS_SCOPE_VIOLATION", err_p)
                    concrete[idx] = prefix + val_p
                    paths[idx] = val_p
                if is_delete and len(paths) != 1:
                    return trap("ERR_EXEC_DELETE_ONE_FILE", f"{cmd_norm} takes exactly one file per EXEC")

                # Fix #4: CaMeL-style provenance + per-argument typed validator or explicit Ed25519 owner approval
                policy_fail_code = ""
                policy_fail_detail = ""
                if argc > cpol.effective_max_args():
                    policy_fail_code = "ERR_EXEC_POLICY_ARGC"
                    policy_fail_detail = f"argc={argc} exceeds max_args={cpol.effective_max_args()} for {cmd_norm}"
                else:
                    for idx, a in enumerate(args):
                        sval = str(a.payload)
                        prov = a.provenance or "untrusted"
                        allowed_provs = cpol.allowed_provenances_for(idx)
                        if prov not in allowed_provs:
                            policy_fail_code = "ERR_EXEC_PROVENANCE_DENIED"
                            policy_fail_detail = (
                                f"arg[{idx}] provenance {prov!r} not in allowed {list(allowed_provs)} for {cmd_norm}"
                            )
                            break
                        if idx >= len(cpol.arg_validators):
                            policy_fail_code = "ERR_EXEC_ARG_POLICY_DENIED"
                            policy_fail_detail = f"arg[{idx}] (prov={prov}) has no declared validator for {cmd_norm}"
                            break
                        vname = cpol.arg_validators[idx]
                        vok, vreason = validate_typed_arg(vname, sval)
                        if not vok:
                            policy_fail_code = "ERR_EXEC_ARG_POLICY_DENIED"
                            policy_fail_detail = f"arg[{idx}] (prov={prov}) failed validator {vname}: {vreason}"
                            break

                # v0.3.8: permission is decided by the destination policy, not by the program.
                read_only = not is_launcher_command(cmd_norm)
                for atom in cpol.require_beliefs:
                    if not belief_is_true(self.beliefs.get(atom)):
                        return trap("ERR_EXEC_PERMISSION", f"required belief {atom!r} is not TRUE for {cmd_norm}")
                limit = self.local_policy.max_actions.get(cmd_norm, 1 if is_delete else None)
                if limit is not None and actions.get(cmd_norm, 0) >= limit:
                    return trap("ERR_EXEC_ACTION_LIMIT", f"{cmd_norm} already used {limit} of {limit} allowed actions")
                mandatory = (not read_only) or cpol.require_owner_approval or cpol.require_content_binding
                must_bind = "delete" if is_delete else ("files" if (not read_only) or cpol.require_content_binding else "")
                bound: list = []
                if policy_fail_code or mandatory:
                    fail_code = policy_fail_code or "ERR_EXEC_PERMISSION"
                    fail_detail = policy_fail_detail or f"owner signature required for {cmd_norm}"
                    if cpol.allow_owner_approval and exec_approvals:
                        app_ok, app_msg = self._consume_exec_approval(
                            mod=mod,
                            cmd_norm=cmd_norm,
                            concrete_argv=concrete,
                            now_ms=now_ms,
                            active_frame_id=active_frame_id,
                            active_content_sha256=active_content_sha256,
                            approvals=exec_approvals,
                            paths=paths,
                            must_bind=must_bind,
                            bound=bound,
                        )
                        if not app_ok:
                            return trap(fail_code, f"{fail_detail}; owner_approval={app_msg}")
                    else:
                        return trap(fail_code, fail_detail)
                actions[cmd_norm] = actions.get(cmd_norm, 0) + 1

                out_str = self.exec_handler(dict(cap, approved_targets=bound) if bound else cap, concrete)
                # v0.3.3 memoria F06: EXEC result capped at 1 MiB (parity with C99 ERR_EXEC_RESULT_TOO_LARGE)
                if isinstance(out_str, str) and len(out_str.encode("utf-8", "surrogatepass")) > (1 << 20):
                    return trap("ERR_EXEC_RESULT_TOO_LARGE", "EXEC")
                stack.append(ChromaValue(Color.DATA, "str", out_str, endorsed=False, provenance="exec_output"))

            elif op == Opcode.REMEMBER:
                cidx, w_pos_milli = struct.unpack_from("<HH", code, pc)
                pc += 4
                if not stack:
                    return trap("ERR_STACK_UNDERFLOW", "REMEMBER")
                val = stack.pop()
                if val.color != Color.DATA:
                    return trap("ERR_COLOR_VIOLATION", "REMEMBER requires #DATA")
                if not self.local_policy.allow_remember:
                    return trap("ERR_LOCAL_POLICY_DENIED", f"REMEMBER disabled by local policy on {self.node_id}")
                if not val.endorsed:
                    ok_rem, bpb_milli, msg_rem = self.endorse_evaluator(mod.program_id, val, 6500)
                    if not ok_rem:
                        return trap("ERR_REMEMBER_DENIED", f"unendorsed REMEMBER blocked: {msg_rem} (bpb={bpb_milli})")
                item_id = str(mod.const_pool[cidx][1])
                self.remember_handler(item_id, str(val.payload), w_pos_milli / 1000.0)
                stack.append(ChromaValue(Color.GATE, "truth3", int(Truth3.TRUE)))

            elif op == Opcode.HOP:
                (tidx,) = struct.unpack_from("<H", code, pc)
                pc += 2
                if not stack:
                    return trap("ERR_STACK_UNDERFLOW", "HOP")
                cap_val = stack.pop()
                if cap_val.color != Color.CAP:
                    return trap("ERR_COLOR_VIOLATION", "HOP requires @CAP handle")
                target_node = str(mod.const_pool[tidx][1])
                if cap_val.payload.get("node") not in ("*", target_node):
                    return trap(
                        "ERR_HOP_CAP_MISMATCH",
                        f"HOP target @{target_node} incompatible with @cap node {cap_val.payload.get('node')}",
                    )
                if target_node not in self.local_policy.allowed_hop_targets:
                    return trap(
                        "ERR_LOCAL_POLICY_DENIED",
                        f"HOP target {target_node!r} not allowed by local policy on {self.node_id}",
                    )
                frame = self._make_freeze_frame(
                    actions=actions,
                    mod=mod,
                    target_node=target_node,
                    pc=pc,
                    boil_remaining=boil_remaining,
                    hop_count=hop_count,
                    stack=stack,
                    regs=regs,
                    trace_hash=trace_hash,
                    now_ms=now_ms,
                    reason=f"HOP:{self.node_id}->{target_node}",
                )
                return VMResult(
                    status=VMStatus.HOP_OUT,
                    node_id=self.node_id,
                    pc=pc,
                    steps_executed=steps,
                    boil_remaining=boil_remaining,
                    freeze_frame=frame,
                    state_sha256=self._compute_state_sha256(mod, pc, stack, regs, boil_remaining),
                    trace=trace,
                )

            elif op == Opcode.ESCALATE_S5:
                (ridx,) = struct.unpack_from("<H", code, pc)
                pc += 2
                reason = str(mod.const_pool[ridx][1])
                frame = self._make_freeze_frame(
                    actions=actions,
                    mod=mod,
                    target_node=self.node_id,
                    pc=pc,
                    boil_remaining=boil_remaining,
                    hop_count=hop_count,
                    stack=stack,
                    regs=regs,
                    trace_hash=trace_hash,
                    now_ms=now_ms,
                    reason=f"S5:{reason}",
                )
                return VMResult(
                    status=VMStatus.S5_ESCALATED,
                    node_id=self.node_id,
                    pc=pc,
                    steps_executed=steps,
                    boil_remaining=boil_remaining,
                    freeze_frame=frame,
                    s5_reason=reason,
                    state_sha256=self._compute_state_sha256(mod, pc, stack, regs, boil_remaining),
                    trace=trace,
                )

            elif op == Opcode.RESTART_5ESS:
                phase = code[pc]
                pc += 1
                if phase not in (1, 2, 3):
                    return trap("ERR_BAD_5ESS_PHASE", f"phase={phase}")
                return VMResult(
                    status=VMStatus.RESTART_5ESS,
                    node_id=self.node_id,
                    pc=pc,
                    steps_executed=steps,
                    boil_remaining=boil_remaining,
                    restart_phase=phase,
                    state_sha256=self._compute_state_sha256(mod, pc, stack, regs, boil_remaining),
                    trace=trace,
                )

            elif op == Opcode.HALT:
                ret = stack[-1] if stack else None
                return VMResult(
                    status=VMStatus.HALTED,
                    node_id=self.node_id,
                    pc=pc,
                    steps_executed=steps,
                    boil_remaining=boil_remaining,
                    return_value=ret,
                    state_sha256=self._compute_state_sha256(mod, pc, stack, regs, boil_remaining),
                    trace=trace,
                )

        ret = stack[-1] if stack else None
        return VMResult(
            status=VMStatus.HALTED,
            node_id=self.node_id,
            pc=pc,
            steps_executed=steps,
            boil_remaining=boil_remaining,
            return_value=ret,
            state_sha256=self._compute_state_sha256(mod, pc, stack, regs, boil_remaining),
            trace=trace,
        )
