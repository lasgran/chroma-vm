"""CHROMA v0.3 Asymmetric Owner Authority (Ed25519 / RFC 8032).

Security invariant:
  - The owner's Ed25519 private key lives ONLY in OwnerAuthority (outside node keyrings).
  - Nodes hold ONLY owner_public_keys in their keyring and can NEVER mint owner approvals.
  - Every approval token is cryptographically bound to:
      (schema, kind, frame_id, content_sha256, program_id, bytecode_sha256,
       target_node, action, argv, nonce, issued_at_ms, expires_at_ms, key_id, alg).
  - Single-use nonces are durably consumed in ReplayStore (s5_nonces / exec_nonces).
"""

from __future__ import annotations

import json
import secrets
from typing import Any, Mapping, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

from .isa import json_depth_exceeds, json_loads_checked, normalize_ntfs_exe_name

OWNER_APPROVAL_SCHEMA = "chroma-owner-approval/0.3"
OWNER_APPROVAL_DOMAIN = b"chroma-owner-approval-v0.3|"
# v0.3.8: token 0.4 = 0.3 plus signed "targets" [{arg_index, sha256}] (content binding).
OWNER_APPROVAL_SCHEMA_V4 = "chroma-owner-approval/0.4"
OWNER_APPROVAL_DOMAIN_V4 = b"chroma-owner-approval-v0.4|"

_APPROVAL_BODY_FIELDS = (
    "schema",
    "kind",
    "frame_id",
    "content_sha256",
    "program_id",
    "bytecode_sha256",
    "target_node",
    "action",
    "argv",
    "nonce",
    "issued_at_ms",
    "expires_at_ms",
    "key_id",
    "alg",
)


# v0.3.7: weak Ed25519 public keys (SPEC-CHROMA-v0.3.7). A key is weak if the low 255 bits y are >= p = 2^255-19
# (non-canonical encoding) or y is the y coordinate of one of the 8 small-order points, for either sign bit.
# The 5 y values below were derived with curve arithmetic (see RELATORIO-v0.3.7.md) and are stored little-endian.
_ED25519_P = (1 << 255) - 19
_SMALL_ORDER_Y = frozenset({
    0,
    1,
    _ED25519_P - 1,
    0x05fc536d880238b13933c6d305acdfd5f098eff289f4c345b027b2c28f95e826,  # order 8; encoding 26e8958f...53fc05
    0x7a03ac9277fdc74ec6cc392cfa53202a0f67100d760b3cba4fd84d3d706a17c7,  # order 8; encoding c7176a70...ac037a
})


def ed25519_public_key_is_weak(raw: bytes) -> bool:
    """True if the 32-byte Ed25519 public key encoding is non-canonical or has small-order y."""
    if len(raw) != 32:
        return False
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    return y >= _ED25519_P or y in _SMALL_ORDER_Y


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _approval_signing_bytes(token: Mapping[str, Any]) -> bytes:
    body = {k: token[k] for k in _APPROVAL_BODY_FIELDS}
    if token.get("schema") == OWNER_APPROVAL_SCHEMA_V4:
        body["targets"] = token["targets"]
        return OWNER_APPROVAL_DOMAIN_V4 + _canonical_json(body).encode("utf-8")
    return OWNER_APPROVAL_DOMAIN + _canonical_json(body).encode("utf-8")


def _targets_ok(targets: Any, argc: int) -> bool:
    if not isinstance(targets, list) or not targets:
        return False
    seen = set()
    for t in targets:
        if not isinstance(t, dict) or set(t) != {"arg_index", "sha256"}:
            return False
        i, h = t["arg_index"], t["sha256"]
        if type(i) is not int or not (1 <= i < argc) or i in seen:
            return False
        if not isinstance(h, str) or len(h) != 64 or any(c not in "0123456789abcdef" for c in h):
            return False
        seen.add(i)
    return True


class OwnerAuthority:
    """Offline / owner-side Ed25519 signer. Never placed inside a node's ChromaKeyring."""

    def __init__(self, key_id: str, private_key: Ed25519PrivateKey) -> None:
        self.key_id = str(key_id)
        self._priv = private_key
        self._pub = private_key.public_key()

    @classmethod
    def generate(cls, key_id: str = "owner-k1") -> "OwnerAuthority":
        return cls(key_id, Ed25519PrivateKey.generate())

    @classmethod
    def from_private_hex(cls, key_id: str, priv_hex: str) -> "OwnerAuthority":
        raw = bytes.fromhex(priv_hex)
        if len(raw) != 32:
            raise ValueError("Ed25519 private key must be 32 bytes")
        return cls(key_id, Ed25519PrivateKey.from_private_bytes(raw))

    def public_key_bytes(self) -> bytes:
        return self._pub.public_bytes(Encoding.Raw, PublicFormat.Raw)

    def public_key_hex(self) -> str:
        return self.public_key_bytes().hex()

    def _private_key_bytes_for_file(self) -> bytes:
        return self._priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())

    def _sign_body(self, body: dict[str, Any]) -> dict[str, Any]:
        msg = _approval_signing_bytes(body)
        sig = self._priv.sign(msg).hex()
        out = dict(body)
        out["sig"] = sig
        return out

    def approve_s5_unlock(
        self,
        frame: Any,
        *,
        now_ms: int,
        ttl_ms: int = 300_000,
        nonce: Optional[str] = None,
    ) -> dict[str, Any]:
        """Sign an S5 unlock token bound to the exact frame, destination, reason, nonce & expiry."""
        if hasattr(frame, "to_dict"):
            fd = frame.to_dict()
        elif isinstance(frame, Mapping):
            fd = dict(frame)
        else:
            raise TypeError("frame must be ChromaFreezeFrame or Mapping")
        tok_nonce = nonce if nonce is not None else secrets.token_hex(12)
        body = {
            "schema": OWNER_APPROVAL_SCHEMA,
            "kind": "s5_unlock",
            "frame_id": str(fd["frame_id"]),
            "content_sha256": str(fd["content_sha256"]),
            "program_id": str(fd["program_id"]),
            "bytecode_sha256": str(fd["bytecode_sha256"]),
            "target_node": str(fd["target_node"]),
            "action": str(fd.get("reason", "")),
            "argv": [],
            "nonce": str(tok_nonce),
            "issued_at_ms": int(now_ms),
            "expires_at_ms": int(now_ms) + int(ttl_ms),
            "key_id": self.key_id,
            "alg": "ed25519",
        }
        return self._sign_body(body)

    def approve_exec(
        self,
        *,
        program_id: str,
        bytecode_sha256: str,
        target_node: str,
        argv: list[str],
        now_ms: int,
        ttl_ms: int = 300_000,
        frame_id: str = "",
        content_sha256: str = "",
        nonce: Optional[str] = None,
        targets: Optional[list] = None,
    ) -> dict[str, Any]:
        """Sign an explicit owner EXEC approval bound to exact program, frame, node, action & argv."""
        if not argv:
            raise ValueError("argv must be non-empty")
        tok_nonce = nonce if nonce is not None else secrets.token_hex(12)
        body = {
            "schema": OWNER_APPROVAL_SCHEMA,
            "kind": "exec_approval",
            "frame_id": str(frame_id),
            "content_sha256": str(content_sha256),
            "program_id": str(program_id),
            "bytecode_sha256": str(bytecode_sha256),
            "target_node": str(target_node),
            "action": normalize_ntfs_exe_name(argv[0]),
            "argv": [str(a) for a in argv],
            "nonce": str(tok_nonce),
            "issued_at_ms": int(now_ms),
            "expires_at_ms": int(now_ms) + int(ttl_ms),
            "key_id": self.key_id,
            "alg": "ed25519",
        }
        if targets is not None:
            body["schema"] = OWNER_APPROVAL_SCHEMA_V4
            body["targets"] = [dict(t) for t in targets]
        return self._sign_body(body)


def verify_owner_approval(
    token: Any,
    *,
    owner_public_keys: Mapping[str, bytes],
    revoked: set[str],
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
    """Verify an Ed25519 owner approval token (returns ok, reason, nonce, expires_at_ms)."""
    if not isinstance(token, Mapping):
        return False, "OWNER_APPROVAL_NOT_OBJECT", "", 0
    for f in (*_APPROVAL_BODY_FIELDS, "sig"):
        if f not in token:
            return False, f"OWNER_APPROVAL_MISSING_FIELD:{f}", "", 0
    # v0.3.8: 0.4 (content-bound) is accepted for exec approvals only.
    v4 = token.get("schema") == OWNER_APPROVAL_SCHEMA_V4 and expected_kind == "exec_approval"
    if token.get("schema") != OWNER_APPROVAL_SCHEMA and not v4:
        return False, "OWNER_APPROVAL_BAD_SCHEMA", "", 0
    if v4 and "targets" not in token:
        return False, "OWNER_APPROVAL_MISSING_FIELD:targets", "", 0
    if token.get("alg") != "ed25519":
        return False, "OWNER_ALG_MUST_BE_ED25519", "", 0
    if token.get("kind") != expected_kind:
        return False, "OWNER_APPROVAL_KIND_MISMATCH", "", 0

    nonce = token.get("nonce")
    if not isinstance(nonce, str) or not (1 <= len(nonce) <= 128):
        return False, "OWNER_APPROVAL_BAD_NONCE", "", 0

    issued = token.get("issued_at_ms")
    expires = token.get("expires_at_ms")
    if (
        isinstance(issued, bool)
        or not isinstance(issued, int)
        or isinstance(expires, bool)
        or not isinstance(expires, int)
    ):
        return False, "OWNER_APPROVAL_BAD_TIMESTAMPS", "", 0
    if issued < 0 or expires < issued:  # v0.3.8 (RT-08b)
        return False, "OWNER_APPROVAL_BAD_TIMESTAMPS", "", 0
    if now_ms > expires:
        return False, "OWNER_APPROVAL_EXPIRED", "", 0
    if issued - now_ms > max_future_ms:
        return False, "OWNER_APPROVAL_FUTURE", "", 0

    if token.get("program_id") != expected_program_id:
        return False, "OWNER_APPROVAL_PROGRAM_MISMATCH", "", 0
    if token.get("bytecode_sha256") != expected_bytecode_sha256:
        return False, "OWNER_APPROVAL_BYTECODE_MISMATCH", "", 0
    if token.get("target_node") != expected_target_node:
        return False, "OWNER_APPROVAL_TARGET_MISMATCH", "", 0
    if token.get("action") != expected_action:
        return False, "OWNER_APPROVAL_ACTION_MISMATCH", "", 0
    if not isinstance(token.get("argv"), list) or list(token["argv"]) != expected_argv:
        return False, "OWNER_APPROVAL_ARGV_MISMATCH", "", 0
    if v4 and not _targets_ok(token["targets"], len(expected_argv)):
        return False, "OWNER_APPROVAL_BAD_TARGETS", "", 0

    if expected_frame_id is not None and token.get("frame_id") != expected_frame_id:
        return False, "OWNER_APPROVAL_FRAME_MISMATCH", "", 0
    if expected_content_sha256 is not None and token.get("content_sha256") != expected_content_sha256:
        return False, "OWNER_APPROVAL_CONTENT_MISMATCH", "", 0

    kid = token.get("key_id")
    if not isinstance(kid, str) or not kid:
        return False, "OWNER_APPROVAL_UNKNOWN_KEY", "", 0
    if f"owner:{kid}" in revoked or f"owner-s5:{kid}" in revoked:
        return False, "OWNER_KEY_REVOKED", "", 0
    pub_raw = owner_public_keys.get(kid)
    if pub_raw is None or len(pub_raw) != 32:
        return False, "OWNER_APPROVAL_UNKNOWN_KEY", "", 0
    if ed25519_public_key_is_weak(bytes(pub_raw)):  # v0.3.7 defence in depth: raw keys passed by the caller
        return False, "OWNER_APPROVAL_BAD_SIG", "", 0

    sig_hex = token.get("sig")
    if not isinstance(sig_hex, str) or len(sig_hex) != 128:
        return False, "OWNER_APPROVAL_BAD_SIG", "", 0
    try:
        sig_bytes = bytes.fromhex(sig_hex)
    except ValueError:
        return False, "OWNER_APPROVAL_BAD_SIG", "", 0

    msg = _approval_signing_bytes(token)
    try:
        Ed25519PublicKey.from_public_bytes(pub_raw).verify(sig_bytes, msg)
    except InvalidSignature:
        return False, "OWNER_APPROVAL_BAD_SIG", "", 0
    return True, "OK", nonce, expires


def ed25519_rfc8032_selftest() -> bool:
    """Verify Ed25519 implementation against RFC 8032 Section 7.1 official test vectors (1, 2, 3)."""
    vectors = [
        # Test 1 (empty message)
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        # Test 2 (1-byte message 0x72)
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        # Test 3 (2-byte message 0xaf82)
        (
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
            "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
    ]
    for priv_h, pub_h, msg_h, sig_h in vectors:
        auth = OwnerAuthority.from_private_hex("vec", priv_h)
        if auth.public_key_hex() != pub_h:
            return False
        msg = bytes.fromhex(msg_h)
        sig = auth._priv.sign(msg).hex()
        if sig != sig_h:
            return False
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_h)).verify(bytes.fromhex(sig_h), msg)
    return True


import hashlib
from pathlib import Path

NODE_FRAME_DOMAIN = "chroma-frame-v0.3.1"
NODE_ENDORSE_DOMAIN = "chroma-endorse-v0.3.1"


class NodeIdentity:
    """Per-node Ed25519 private signing key (held ONLY by the node, never in the shared keyring)."""

    def __init__(self, node_id: str, key_id: str, private_key: Ed25519PrivateKey) -> None:
        if not node_id or not key_id:
            raise ValueError("node_id and key_id must be non-empty")
        self.node_id = str(node_id)
        self.key_id = str(key_id)
        self._priv = private_key
        self._pub = private_key.public_key()

    @classmethod
    def generate(cls, node_id: str, key_id: str = "k1") -> "NodeIdentity":
        return cls(node_id, key_id, Ed25519PrivateKey.generate())

    @classmethod
    def from_private_hex(cls, node_id: str, key_id: str, priv_hex: str) -> "NodeIdentity":
        raw = bytes.fromhex(priv_hex)
        if len(raw) != 32:
            raise ValueError("Ed25519 private key must be 32 bytes")
        return cls(node_id, key_id, Ed25519PrivateKey.from_private_bytes(raw))

    @classmethod
    def from_dict(cls, d: Mapping[str, Any], *, expected_node_id: Optional[str] = None) -> "NodeIdentity":
        if not isinstance(d, Mapping):
            raise ValueError("NODE_KEY_NOT_OBJECT")
        if json_depth_exceeds(d):  # v0.3.5
            raise ValueError("NODE_KEY_BAD_JSON:nesting too deep")
        nid = str(d.get("node_id", ""))
        kid = str(d.get("key_id", ""))
        phex = str(d.get("private_hex", ""))
        if not nid or not kid or len(phex) != 64:
            raise ValueError("NODE_KEY_INVALID_FIELDS")
        if expected_node_id is not None and nid != expected_node_id:
            raise ValueError(f"NODE_KEY_NODE_MISMATCH:{nid}!={expected_node_id}")
        return cls.from_private_hex(nid, kid, phex)

    @classmethod
    def from_json_file(cls, path: str | Path, *, expected_node_id: Optional[str] = None) -> "NodeIdentity":
        try:
            d = json_loads_checked(Path(path).read_text(encoding="utf-8"))  # v0.3.5: at most 200 container levels
        except ValueError as e:
            if str(e) == "nesting too deep":
                raise ValueError("NODE_KEY_BAD_JSON:nesting too deep") from e
            raise
        return cls.from_dict(d, expected_node_id=expected_node_id)

    def public_key_bytes(self) -> bytes:
        return self._pub.public_bytes(Encoding.Raw, PublicFormat.Raw)

    def public_key_hex(self) -> str:
        return self.public_key_bytes().hex()

    def to_private_dict(self) -> dict[str, str]:
        priv_hex = self._priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex()
        return {
            "node_id": self.node_id,
            "key_id": self.key_id,
            "private_hex": priv_hex,
            "public_hex": self.public_key_hex(),
        }

    def sign_frame(self, content_sha256: str) -> dict[str, str]:
        msg = f"{NODE_FRAME_DOMAIN}|{self.node_id}|{self.key_id}|{content_sha256}".encode("utf-8")
        sig_hex = self._priv.sign(msg).hex()
        return {
            "alg": "ed25519",
            "node_id": self.node_id,
            "key_id": self.key_id,
            "sig": sig_hex,
        }

    def sign_endorse_receipt(
        self,
        program_id: str,
        payload_text: str,
        bpb_milli: int,
        max_bpb_milli: int,
    ) -> str:
        p_sha = hashlib.sha256(payload_text.encode("utf-8")).hexdigest()
        msg = (
            f"{NODE_ENDORSE_DOMAIN}|{self.node_id}|{self.key_id}|"
            f"{program_id}|{p_sha}|{bpb_milli}|{max_bpb_milli}"
        ).encode("utf-8")
        sig_hex = self._priv.sign(msg).hex()
        return f"v3:{self.node_id}:{self.key_id}:{bpb_milli}:{max_bpb_milli}:{sig_hex}"


def verify_node_ed25519_sig(pub_raw: bytes, msg: bytes, sig_hex: Any) -> bool:
    if len(pub_raw) != 32 or not isinstance(sig_hex, str) or len(sig_hex) != 128:
        return False
    if ed25519_public_key_is_weak(bytes(pub_raw)):  # v0.3.7 defence in depth
        return False
    try:
        sig_bytes = bytes.fromhex(sig_hex)
    except ValueError:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(pub_raw).verify(sig_bytes, msg)
        return True
    except InvalidSignature:
        return False
