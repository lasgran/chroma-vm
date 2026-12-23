#!/usr/bin/env python3
"""night_agy_channel.py - canal bidirecional Night <-> Antigravity (night-outbox.jsonl <-> agy-outbox.jsonl).

Versao 1.2.0:
  * Assinatura criptografica por no (NodeKeyring + HMAC-SHA256 com key_id e rotacao).
  * Modo fail-closed (require_signature=True) e modo retrocompativel (v1.0/v1.1 sem assinatura).
  * Guard recursivo anti-NaN/Inf (em numeros, strings e parser JSON).
  * Anti-segredo endurecido com normalizacao Unicode NFKC + remocao de caracteres invisiveis (Cf/Cc)
    e matching case-insensitive.

Cada linha do JSONL e um DTN Bridge Bundle no MESMO schema do agy-evolution v1.3.0
("agy-dtn-bridge-bundle/1.0", ver clock_guard.DTNBridgeBundle):
  schema, bundle_id, sender, recipient, route, hlc{pt_ms, logical, node_id},
  ttl_seconds, trust_label, content_sha256, hazards_defanged, payload
mais metadados do canal no topo (ignorados pelo from_dict do Antigravity):
  channel_version, simhash64, thread_id, turn_seq, kind, in_reply_to,
  envelope_sha256, sig_alg, key_id, node_sig

Python 3.13 stdlib apenas. 100% cross-platform (Linux + Windows).
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import sys
import time
import unicodedata
import uuid
from collections import Counter
from pathlib import Path
from typing import Any, Iterable, Optional

CHANNEL_VERSION = "night-agy-channel/1.4.0"
SEEN_PEER_MAX = 5000
OWNER_KEY_ENV = "NIGHT_AGY_OWNER_KEY_FILE"
NODE_KEYRING_ENV = "NIGHT_AGY_KEYRING_FILE"
SIG_ALG = "hmac-sha256"
NODE_SIG_DOMAIN = "night-agy-channel/node-sig/v1"
ENVELOPE_HASH_EXCLUDE = (
    "payload",
    "envelope_sha256",
    "envelope_hmac",
    "sig_alg",
    "key_id",
    "node_sig",
    "_channel_result",
)
SCHEMA = "agy-dtn-bridge-bundle/1.0"
DEFAULT_REQUIRE_SIGNATURE_SINCE = "1.2"


def _parse_channel_version(cv: Any) -> Optional[tuple[int, ...]]:
    """Extrai tupla numerica de 'night-agy-channel/1.2.3' ou '1.2'."""
    if not isinstance(cv, str) or not cv.strip():
        return None
    s = cv.strip()
    if "/" in s:
        s = s.rsplit("/", 1)[-1]
    m = re.match(r"^(\d+(?:\.\d+)*)", s)
    if not m:
        return None
    return tuple(int(part) for part in m.group(1).split("."))


def _version_gte(ver: tuple[int, ...], min_ver: tuple[int, ...]) -> bool:
    n = max(len(ver), len(min_ver))
    a = ver + (0,) * (n - len(ver))
    b = min_ver + (0,) * (n - len(min_ver))
    return a >= b


def _envelope_requires_signature(obj: dict[str, Any], require_signature_since: Optional[str]) -> bool:
    """Retorna True se o envelope exige node_sig sob o corte require_signature_since (ex: '1.2').
    Linhas historicas v1.0/v1.1/v1.1.1 ficam 100% retrocompativeis; v1.2+ exige assinatura."""
    if not require_signature_since:
        return True
    min_ver = _parse_channel_version(require_signature_since)
    if min_ver is None:
        return True
    cv = obj.get("channel_version")
    parsed = _parse_channel_version(cv)
    if parsed is not None:
        return _version_gte(parsed, min_ver)
    if "envelope_sha256" not in obj:
        return False
    return _version_gte((1, 1), min_ver)
NODE_ID = "night-box"
PEER_ID = "agy-junon"
DEFAULT_TTL = 14 * 86400
DEFAULT_MAX_FUTURE_MS = 300_000
MAX_HLC_LOGICAL = 1_000_000
BREAKER_N = 4
SIMHASH_MAX_HAMMING = 6
SIMHASH_WINDOW = 16
SIMHASH_MIN_TOKENS = 3

HERE = Path(__file__).resolve().parent
# Instalado em <bridge>/channel/ -> bridge = pai; senao a propria pasta.
BRIDGE_DIR = HERE.parent if HERE.name == "channel" else HERE

# EICAR montado em partes para este fonte nunca disparar antivirus.
_EICAR_A = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
_EICAR_COMPACT_A = "X5O!P%@AP[4PZX54(P^)7CC)7}$"
_EICAR_B = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
_EICAR_DEFANGED_B = "EICAR-[DEFANGED-BY-NIGHT-CHANNEL]-ANTIVIRUS-TEST-FILE!$H+H*"

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

_NON_FINITE_STRINGS = frozenset({
    "nan", "+nan", "-nan",
    "inf", "+inf", "-inf",
    "infinity", "+infinity", "-infinity",
})

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS_ACCESS_KEY", re.compile(r"(?i)(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])")),
    ("GITHUB_TOKEN", re.compile(
        r"(?i)(?<![A-Za-z0-9])(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}(?![A-Za-z0-9])"
        r"|(?<![A-Za-z0-9])github_pat_[A-Za-z0-9_]{20,}(?![A-Za-z0-9_])"
    )),
    ("SK_KEY", re.compile(r"(?i)(?<![A-Za-z0-9])sk-(?:proj-|live-|test-|ant-|or-)?[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])")),
    ("GOOGLE_API_KEY", re.compile(r"(?i)(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9])")),  # v1.2.2 V12-AUD-1: _/- final viram fronteira
    ("SLACK_TOKEN", re.compile(r"(?i)(?<![A-Za-z0-9])xox[abprs]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9-])")),
    ("PRIVATE_KEY_BLOCK", re.compile(r"(?i)-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")),
    ("BEARER_TOKEN", re.compile(r"(?i)(?<![A-Za-z0-9])Bearer\s+[A-Za-z0-9\-._~+/]{16,}={0,2}")),
    ("CREDENTIAL_ASSIGN", re.compile(
        r"(?i)(?<![A-Za-z0-9])(?:password|passwd|pwd|senha|api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token)"
        r"(?![A-Za-z0-9])\s*[:=]\s*['\"]?[^\s'\"]{6,}")),
    ("URL_WITH_CREDENTIALS", re.compile(r"(?i)(?<![A-Za-z0-9])[a-z][a-z0-9+.-]*://[^\s/:@]+:[^\s/@]{3,}@")),
)


class ChannelError(Exception):
    pass


# ---------------------------------------------------------------- finite / normalization
def normalize_for_security_scan(text: str) -> str:
    """Normaliza Unicode (NFKC) e remove caracteres invisiveis (Cf/Cc exceto whitespace basico)
    para bloquear evasao com ZWSP (\\u200b), soft-hyphen (\\u00ad), fullwidth, bidi, etc."""
    norm = unicodedata.normalize("NFKC", text)
    out_chars: list[str] = []
    for ch in norm:
        cat = unicodedata.category(ch)
        if cat == "Cf":
            continue
        if cat == "Cc" and ch not in ("\n", "\r", "\t"):
            continue
        out_chars.append(ch)
    return "".join(out_chars)


def _reject_json_constant(val: str) -> Any:
    raise ValueError(f"NON_FINITE_JSON_CONSTANT: {val}")


def loads_strict_json(raw: str) -> Any:
    """Carrega JSON rejeitando constantes nao-finitas (NaN, Infinity, -Infinity)."""
    return json.loads(raw, parse_constant=_reject_json_constant)


def find_non_finite(obj: Any, path: str = "$") -> list[str]:
    """Busca recursivamente qualquer float NaN/Inf ou string literal NaN/Inf/-Inf."""
    hits: list[str] = []
    if isinstance(obj, bool) or obj is None:
        return hits
    if isinstance(obj, float):
        if not math.isfinite(obj):
            hits.append(f"{path}:float({obj!r})")
    elif isinstance(obj, str):
        cleaned = normalize_for_security_scan(obj).strip().lower()
        if cleaned in _NON_FINITE_STRINGS:
            hits.append(f"{path}:str({obj!r})")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            hits.extend(find_non_finite(k, f"{path}.<key:{k!r}>"))
            hits.extend(find_non_finite(v, f"{path}.{k}"))
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            hits.extend(find_non_finite(v, f"{path}[{i}]"))
    return hits


def has_non_finite(obj: Any) -> bool:
    return bool(find_non_finite(obj))


def assert_json_finite(obj: Any, where: str = "payload") -> None:
    hits = find_non_finite(obj, where)
    if hits:
        raise ChannelError(f"NON_FINITE_VALUE (fail-closed): {', '.join(hits[:5])}")


# ---------------------------------------------------------------- canonical / hash
def canonical_payload_hash(payload: Any) -> str:
    assert_json_finite(payload, "payload")
    encoded = json.dumps(
        payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _dump_line(obj: dict[str, Any]) -> str:
    assert_json_finite(obj, "envelope")
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def envelope_sha256(obj: dict[str, Any]) -> str:
    """CH-3: hash do cabecalho inteiro (tudo menos payload e campos de assinatura) + content_sha256.
    Exclui os proprios campos de integridade/assinatura e o resultado interno do CLI."""
    header = {k: v for k, v in obj.items() if k not in ENVELOPE_HASH_EXCLUDE}
    header["content_sha256"] = obj.get("content_sha256")
    return canonical_payload_hash(header)


# ---------------------------------------------------------------- NodeKeyring (v1.2.0)
def _coerce_key_bytes(secret: bytes | str) -> bytes:
    if isinstance(secret, bytes):
        raw = secret
    elif isinstance(secret, str):
        raw = secret.encode("utf-8")
    else:
        raise ChannelError("INVALID_KEY_TYPE")
    if len(raw) < 16:
        raise ChannelError("KEY_TOO_SHORT (minimo 16 bytes)")
    return raw


def compute_node_sig(
    key_bytes: bytes,
    sender: str,
    envelope_hash: str,
    content_hash: str,
    key_id: str,
    domain: str = NODE_SIG_DOMAIN,
) -> str:
    """HMAC-SHA256 sobre dominio separado + sender + envelope_sha256 + content_sha256 + key_id."""
    msg = f"{domain}\x00{sender}\x00{envelope_hash}\x00{content_hash}\x00{key_id}".encode("utf-8")
    return hmac.new(key_bytes, msg, hashlib.sha256).hexdigest()


class NodeKeyring:
    """Chaveiro por no (ex.: night-box, agy-junon) com suporte a key_id e rotacao.
    Nunca grava chaves no JSONL — vive em memoria ou arquivo JSON local fora do canal."""

    def __init__(self) -> None:
        self._keys: dict[str, dict[str, bytes]] = {}
        self._active: dict[str, str] = {}
        self._revoked: dict[str, set[str]] = {}

    def add_key(self, node_id: str, key_id: str, secret: bytes | str, active: bool = True) -> None:
        if not node_id or not isinstance(node_id, str):
            raise ChannelError("INVALID_NODE_ID")
        if not key_id or not isinstance(key_id, str):
            raise ChannelError("INVALID_KEY_ID")
        key_bytes = _coerce_key_bytes(secret)
        node_keys = self._keys.setdefault(node_id, {})
        node_keys[key_id] = key_bytes
        if active or node_id not in self._active:
            self._active[node_id] = key_id

    def rotate_key(self, node_id: str, new_key_id: str, new_secret: bytes | str) -> None:
        """Adiciona uma nova chave como ativa mantendo as anteriores para verificacao historica."""
        self.add_key(node_id, new_key_id, new_secret, active=True)

    def revoke_key(self, node_id: str, key_id: str) -> bool:
        """Revoga uma chave de forma fail-closed (remove da verificacao e desativa se ativa)."""
        if not node_id or not key_id:
            return False
        rev = self._revoked.setdefault(node_id, set())
        existed = key_id in self._keys.get(node_id, {}) or key_id in rev
        rev.add(key_id)
        if node_id in self._keys:
            self._keys[node_id].pop(key_id, None)
        if self._active.get(node_id) == key_id:
            self._active.pop(node_id, None)
        return existed

    def is_revoked(self, node_id: str, key_id: str) -> bool:
        return key_id in self._revoked.get(node_id, set())

    def has_signing_key(self, node_id: str) -> bool:
        return node_id in self._active and self._active[node_id] in self._keys.get(node_id, {})

    def active_key_id(self, node_id: str) -> Optional[str]:
        return self._active.get(node_id)

    def get_signing_key(self, node_id: str, key_id: Optional[str] = None) -> tuple[str, bytes]:
        node_keys = self._keys.get(node_id)
        if not node_keys:
            raise ChannelError(f"SIGNING_KEY_NOT_FOUND node={node_id}")
        kid = key_id or self._active.get(node_id)
        if not kid or kid not in node_keys:
            raise ChannelError(f"SIGNING_KEY_ID_NOT_FOUND node={node_id} key_id={kid!r}")
        return kid, node_keys[kid]

    def get_verify_key(self, node_id: str, key_id: str) -> Optional[bytes]:
        """Retorna a chave APENAS se key_id pertencer exatamente a node_id."""
        node_keys = self._keys.get(node_id)
        if not node_keys:
            return None
        return node_keys.get(key_id)

    def sign_digest(
        self,
        node_id: str,
        envelope_hash: str,
        content_hash: str,
        key_id: Optional[str] = None,
        domain: str = NODE_SIG_DOMAIN,
    ) -> tuple[str, str]:
        kid, key_bytes = self.get_signing_key(node_id, key_id)
        sig = compute_node_sig(key_bytes, node_id, envelope_hash, content_hash, kid, domain=domain)
        return kid, sig

    def verify_digest(
        self,
        node_id: str,
        key_id: str,
        sig_hex: str,
        envelope_hash: str,
        content_hash: str,
        domain: str = NODE_SIG_DOMAIN,
    ) -> tuple[bool, str]:
        if not isinstance(node_id, str) or not node_id:
            return False, "INVALID_SENDER"
        if not isinstance(key_id, str) or not key_id:
            return False, "MISSING_KEY_ID"
        if not isinstance(sig_hex, str) or not _HEX64_RE.match(sig_hex.lower()):
            return False, "MALFORMED_NODE_SIG"
        if self.is_revoked(node_id, key_id):
            return False, f"KEY_REVOKED (sender={node_id!r}, key_id={key_id!r})"
        key_bytes = self.get_verify_key(node_id, key_id)
        if key_bytes is None:
            return False, f"UNKNOWN_KEY_OR_SENDER_MISMATCH (sender={node_id!r}, key_id={key_id!r})"
        expected = compute_node_sig(key_bytes, node_id, envelope_hash, content_hash, key_id, domain=domain)
        if not hmac.compare_digest(expected, sig_hex.lower()):
            return False, "BAD_NODE_SIG"
        return True, "VERIFIED"

    def to_dict(self) -> dict[str, Any]:
        nodes: dict[str, Any] = {}
        all_nodes = sorted(set(self._keys.keys()) | set(self._revoked.keys()))
        for node_id in all_nodes:
            kmap = self._keys.get(node_id, {})
            entry: dict[str, Any] = {
                "active_key_id": self._active.get(node_id),
                "keys": {kid: kb.hex() for kid, kb in sorted(kmap.items())},
            }
            rev = sorted(self._revoked.get(node_id, set()))
            if rev:
                entry["revoked"] = rev
            nodes[node_id] = entry
        return {"schema": "night-agy-keyring/v1", "nodes": nodes}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "NodeKeyring":
        if not isinstance(data, dict) or data.get("schema") != "night-agy-keyring/v1":
            raise ChannelError("INVALID_KEYRING_SCHEMA")
        kr = cls()
        nodes = data.get("nodes")
        if not isinstance(nodes, dict):
            raise ChannelError("INVALID_KEYRING_NODES")
        for node_id, entry in nodes.items():
            if not isinstance(entry, dict) or not isinstance(entry.get("keys"), dict):
                raise ChannelError(f"INVALID_KEYRING_ENTRY node={node_id}")
            active_id = entry.get("active_key_id")
            for kid, hex_val in entry["keys"].items():
                try:
                    raw = bytes.fromhex(str(hex_val))
                except ValueError as e:
                    raise ChannelError(f"INVALID_KEY_HEX node={node_id} key_id={kid}") from e
                kr.add_key(node_id, kid, raw, active=(kid == active_id))
            if active_id and active_id in kr._keys.get(node_id, {}):
                kr._active[node_id] = active_id
            for rkid in entry.get("revoked") or []:
                if isinstance(rkid, str) and rkid:
                    kr.revoke_key(node_id, rkid)
        return kr

    def save_json(self, path: Path | str) -> Path:
        p = Path(path)
        if p.suffix.lower() == ".jsonl":
            raise ChannelError("KEYRING_MUST_NOT_BE_JSONL: .node-keyring.json deve ficar fora do canal JSONL")
        p.parent.mkdir(parents=True, exist_ok=True)
        write_json_atomic(p, self.to_dict())
        try:
            os.chmod(p, 0o600)
        except OSError:
            pass
        return p

    @classmethod
    def load_json(cls, path: Path | str) -> "NodeKeyring":
        p = Path(path)
        if not p.exists():
            raise ChannelError(f"KEYRING_FILE_NOT_FOUND {p}")
        data = loads_strict_json(p.read_text(encoding="utf-8-sig"))
        return cls.from_dict(data)

    @classmethod
    def generate_ephemeral(cls, nodes: Iterable[str] = (NODE_ID, PEER_ID)) -> "NodeKeyring":
        kr = cls()
        for n in nodes:
            kid = f"{n}-k1-{secrets.token_hex(4)}"
            kr.add_key(n, kid, secrets.token_bytes(32), active=True)
        return kr


def _owner_key_path(bridge: Path) -> Path:
    env = os.environ.get(OWNER_KEY_ENV)
    if env:
        return Path(env)
    base = bridge / "channel" if (bridge / "channel").exists() or bridge.name != "channel" else bridge
    return base / ".owner-reset.key"


def load_owner_key(bridge: Path) -> Optional[bytes]:
    """Chave HMAC do dono, fora do canal (arquivo local ou caminho em NIGHT_AGY_OWNER_KEY_FILE). Nunca vai pro JSONL."""
    kp = _owner_key_path(bridge)
    if not kp.exists():
        return None
    data = kp.read_bytes().strip()
    return data or None


def owner_reset_mac(key: bytes, thread_id: str, nonce: str, pt_ms: int) -> str:
    msg = json.dumps({"kind": "owner_reset", "thread_id": thread_id, "nonce": nonce, "pt_ms": int(pt_ms)},
                     sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


# ---------------------------------------------------------------- hazards
def _strings(obj: Any) -> list[str]:
    """Todas as strings decodificadas (chaves e valores). Escanear o JSON serializado perderia
    assinaturas com barra invertida, porque json.dumps escapa a barra invertida."""
    out: list[str] = []
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            out.append(str(k))
            out.extend(_strings(v))
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            out.extend(_strings(v))
    return out


def scan_secrets(text: str) -> list[str]:
    """Escaneia texto bruto e normalizado (NFKC sem caracteres invisiveis Cf/Cc), case-insensitive."""
    norm = normalize_for_security_scan(text)
    found: list[str] = []
    seen: set[str] = set()
    for label, pat in _SECRET_PATTERNS:
        if pat.search(text) or (norm != text and pat.search(norm)):
            if label not in seen:
                seen.add(label)
                found.append(label)
    return found


def has_live_eicar(text: str) -> bool:
    norm = normalize_for_security_scan(text)
    for candidate in (text, norm):
        if (_EICAR_A + _EICAR_B) in candidate or (_EICAR_COMPACT_A + _EICAR_B) in candidate:
            return True
    return False


def defang_eicar(text: str) -> str:
    # O chamador ja confirmou EICAR vivo nas strings decodificadas; aqui troca a parte B
    # mesmo quando a parte A aparece com barra invertida escapada pelo json.dumps.
    return text.replace(_EICAR_B, _EICAR_DEFANGED_B)


# ---------------------------------------------------------------- simhash
_TOKEN_RE = re.compile(r"[^\W_]+", re.UNICODE)


def simhash_tokens(text: str) -> list[str]:
    words = _TOKEN_RE.findall(text.lower())
    if len(words) < 2:
        return words
    # unigramas + bigramas: pega ordem, nao so vocabulario
    return words + [words[i] + "_" + words[i + 1] for i in range(len(words) - 1)]


def simhash64(tokens: Iterable[str]) -> int:
    weights = Counter(tokens)
    if not weights:
        return 0
    acc = [0] * 64
    for tok, w in weights.items():
        h = int.from_bytes(hashlib.blake2b(tok.encode("utf-8"), digest_size=8).digest(), "big")
        for bit in range(64):
            acc[bit] += w if (h >> bit) & 1 else -w
    fp = 0
    for bit in range(64):
        if acc[bit] > 0:
            fp |= 1 << bit
    return fp


def payload_text(payload: Any) -> str:
    if isinstance(payload, dict):
        parts = []
        for k in sorted(payload):
            v = payload[k]
            parts.append(v if isinstance(v, str) else json.dumps(v, sort_keys=True, ensure_ascii=False, allow_nan=False))
        return "\n".join(parts)
    return payload if isinstance(payload, str) else json.dumps(payload, sort_keys=True, ensure_ascii=False, allow_nan=False)


def payload_simhash(payload: Any) -> tuple[int, int]:
    toks = simhash_tokens(payload_text(payload))
    return simhash64(toks), len(toks)


def hamming64(a: int, b: int) -> int:
    return (a ^ b).bit_count()


def simhash_hex(fp: int) -> str:
    return f"{fp:016x}"


# ---------------------------------------------------------------- HLC
class HLC:
    def __init__(self, node_id: str, pt_ms: int = 0, logical: int = 0) -> None:
        if isinstance(pt_ms, bool) or isinstance(logical, bool):
            raise ChannelError("HLC_INVALID_BOOL")
        if isinstance(pt_ms, float) and not math.isfinite(pt_ms):
            raise ChannelError("HLC_NON_FINITE_PT")
        if isinstance(logical, float) and not math.isfinite(logical):
            raise ChannelError("HLC_NON_FINITE_LOGICAL")
        pt_i = int(pt_ms)
        log_i = int(logical)
        if pt_i < 0:
            raise ChannelError(f"HLC_NEGATIVE_PT_MS ({pt_i})")
        if not (0 <= log_i <= MAX_HLC_LOGICAL):
            raise ChannelError(f"HLC_LOGICAL_OUT_OF_RANGE ({log_i})")
        self.node_id = node_id
        self.pt_ms = pt_i
        self.logical = log_i

    def to_dict(self) -> dict[str, Any]:
        return {"pt_ms": self.pt_ms, "logical": self.logical, "node_id": self.node_id}

    def tick(self, now_ms: Optional[int] = None) -> dict[str, Any]:
        now = int(time.time() * 1000) if now_ms is None else int(now_ms)
        if now <= 0:
            raise ChannelError(f"HLC_NON_POSITIVE_NOW_MS ({now})")
        if now > self.pt_ms:
            self.pt_ms, self.logical = now, 0
        else:
            if self.logical >= MAX_HLC_LOGICAL:
                raise ChannelError(f"HLC_LOGICAL_OVERFLOW ({self.logical})")
            self.logical += 1
        return self.to_dict()

    def observe(self, remote: dict[str, Any], now_ms: Optional[int] = None,
                max_future_ms: int = DEFAULT_MAX_FUTURE_MS) -> tuple[bool, str, int]:
        """Recebe carimbo remoto. Rejeita futuro absurdo, pt_ms<=0 e logical fora de [0, MAX_HLC_LOGICAL]."""
        now = int(time.time() * 1000) if now_ms is None else int(now_ms)
        if not isinstance(remote, dict):
            return False, "HLC_MALFORMED", 0
        raw_pt = remote.get("pt_ms")
        raw_log = remote.get("logical")
        if isinstance(raw_pt, bool) or isinstance(raw_log, bool):
            return False, "HLC_MALFORMED", 0
        if (isinstance(raw_pt, float) and not math.isfinite(raw_pt)) or (
            isinstance(raw_log, float) and not math.isfinite(raw_log)
        ):
            return False, "HLC_NON_FINITE", 0
        try:
            r_pt, r_log = int(raw_pt), int(raw_log)
        except (KeyError, TypeError, ValueError):
            return False, "HLC_MALFORMED", 0
        if r_pt <= 0:
            return False, f"REJECTED_NON_POSITIVE_PT_MS (pt_ms={r_pt})", r_pt - now
        if r_log < 0 or r_log > MAX_HLC_LOGICAL:
            return False, f"REJECTED_LOGICAL_OUT_OF_RANGE (logical={r_log}, max={MAX_HLC_LOGICAL})", r_pt - now
        drift = r_pt - now
        if drift > max_future_ms:
            return False, f"REJECTED_FUTURE_JUMP (drift={drift}ms > max={max_future_ms}ms)", drift
        old_pt, old_log = self.pt_ms, self.logical
        new_pt = max(old_pt, r_pt, now)
        if new_pt == old_pt == r_pt:
            new_log = max(old_log, r_log) + 1
        elif new_pt == old_pt:
            new_log = old_log + 1
        elif new_pt == r_pt:
            new_log = r_log + 1
        else:
            new_log = 0
        if new_log > MAX_HLC_LOGICAL:
            return False, f"REJECTED_LOGICAL_OVERFLOW (next_logical={new_log} > max={MAX_HLC_LOGICAL})", drift
        self.pt_ms = new_pt
        self.logical = new_log
        return True, "ACCEPTED", drift


# ---------------------------------------------------------------- locking / IO
class FileLock:
    """Lock exclusivo cross-platform sobre um arquivo sentinela."""

    def __init__(self, path: Path, timeout_s: float = 15.0) -> None:
        self.path = path
        self.timeout_s = timeout_s
        self.fh = None

    def __enter__(self) -> "FileLock":
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.fh = open(self.path, "a+b")
        deadline = time.time() + self.timeout_s
        while True:
            try:
                if os.name == "nt":
                    import msvcrt
                    self.fh.seek(0)
                    msvcrt.locking(self.fh.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(self.fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                return self
            except OSError:
                if time.time() > deadline:
                    self.fh.close()
                    raise ChannelError(f"LOCK_TIMEOUT {self.path}")
                time.sleep(0.05)

    def __exit__(self, *exc: Any) -> None:
        try:
            if os.name == "nt":
                import msvcrt
                self.fh.seek(0)
                msvcrt.locking(self.fh.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.fh.fileno(), fcntl.LOCK_UN)
        finally:
            self.fh.close()


def append_line_atomic(path: Path, line: str) -> None:
    data = (line + "\n").encode("utf-8")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
    try:
        view = memoryview(data)
        while view:
            n = os.write(fd, view)
            if n <= 0:
                raise ChannelError(f"SHORT_WRITE {path}")
            view = view[n:]
        os.fsync(fd)
    finally:
        os.close(fd)


def write_json_atomic(path: Path, obj: Any) -> None:
    assert_json_finite(obj, "json_write")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + f".{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
    text = json.dumps(obj, indent=2, ensure_ascii=False, sort_keys=True, allow_nan=False) + "\n"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    os.replace(tmp, path)


def read_records(path: Path) -> list[tuple[int, Optional[dict[str, Any]], Optional[str]]]:
    """Le JSONL (ou um bundle JSON unico pretty-printed). Rejeita constantes NaN/Infinity."""
    if not path.exists():
        return []
    raw = path.read_text(encoding="utf-8-sig")
    stripped = raw.strip()
    if not stripped:
        return []
    try:
        whole = loads_strict_json(stripped)
        if isinstance(whole, dict):
            return [(1, whole, None)]
    except (json.JSONDecodeError, ValueError, RecursionError):  # RecursionError: v0.3.5 too-deep JSON
        pass
    out = []
    for n, line in enumerate(raw.splitlines(), 1):
        if not line.strip():
            continue
        try:
            obj = loads_strict_json(line)
            out.append((n, obj if isinstance(obj, dict) else None, None if isinstance(obj, dict) else "NOT_AN_OBJECT"))
        except json.JSONDecodeError as e:
            out.append((n, None, f"JSON_PARSE_ERROR ({e.msg})"))
        except ValueError as e:
            out.append((n, None, f"NON_FINITE_JSON ({e})"))
        except RecursionError:  # v0.3.5: a line nested too deep is an invalid record, not a crash
            out.append((n, None, "JSON_TOO_DEEP"))
    return out


# ---------------------------------------------------------------- channel
class Channel:
    def __init__(
        self,
        bridge_dir: Path | str = BRIDGE_DIR,
        node_id: str = NODE_ID,
        max_future_ms: int = DEFAULT_MAX_FUTURE_MS,
        keyring: Optional[NodeKeyring] = None,
        require_signature: bool = False,
        require_signature_since: Optional[str] = DEFAULT_REQUIRE_SIGNATURE_SINCE,
    ) -> None:
        self.bridge = Path(bridge_dir)
        self.node_id = node_id
        self.max_future_ms = max_future_ms
        self.keyring = keyring
        self.require_signature = bool(require_signature)
        self.require_signature_since = require_signature_since
        self.night_out = self.bridge / "night-outbox.jsonl"
        self.agy_out = self.bridge / "agy-outbox.jsonl"
        self.state_path = self.bridge / "channel" / f"{node_id}-channel-state.json"
        if not (self.bridge / "channel").exists() and HERE == self.bridge:
            self.state_path = self.bridge / f"{node_id}-channel-state.json"
        self.lock_path = self.state_path.with_suffix(".lock")

    # ---- state
    def _load_state(self) -> dict[str, Any]:
        if self.state_path.exists():
            st = loads_strict_json(self.state_path.read_text(encoding="utf-8"))
        else:
            st = {}
        st.setdefault("hlc", {"pt_ms": 0, "logical": 0})
        st.setdefault("threads", {})
        st.setdefault("seen_peer_ids", [])
        st.setdefault("turn_seq", {})
        st.setdefault("owner_reset_nonces_used", [])
        return st

    def _save_state(self, st: dict[str, Any]) -> None:
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        write_json_atomic(self.state_path, st)

    def _hlc(self, st: dict[str, Any]) -> HLC:
        return HLC(self.node_id, st["hlc"]["pt_ms"], st["hlc"]["logical"])

    def _store_hlc(self, st: dict[str, Any], h: HLC) -> None:
        st["hlc"] = {"pt_ms": h.pt_ms, "logical": h.logical}

    @staticmethod
    def _thread(st: dict[str, Any], thread_id: str) -> dict[str, Any]:
        th = st["threads"].setdefault(thread_id, {"history": [], "open": False, "tripped": False,
                                                  "trip_reason": None, "resets": []})
        return th

    # ---- progress / breaker
    @staticmethod
    def _classify(history: list[dict[str, Any]], sender: str, fp: int, ntok: int, kind: str) -> str:
        """Retorna PROGRESS ou NO_PROGRESS comparando com a janela recente do thread."""
        if kind in ("owner_reset", "handshake_ack") and not history:
            return "PROGRESS"
        if ntok < SIMHASH_MIN_TOKENS or not history:
            # conteudo curto demais para SimHash confiavel: so igualdade exata conta como eco
            if any(h["simhash"] == simhash_hex(fp) and ntok < SIMHASH_MIN_TOKENS for h in history[-SIMHASH_WINDOW:]):
                return "NO_PROGRESS"
            return "PROGRESS"
        window = history[-SIMHASH_WINDOW:]
        for h in window:
            if h["ntok"] >= SIMHASH_MIN_TOKENS and hamming64(fp, int(h["simhash"], 16)) <= SIMHASH_MAX_HAMMING:
                return "NO_PROGRESS"
        return "PROGRESS"

    def _apply_turn(self, th: dict[str, Any], rec: dict[str, Any], direction: str) -> dict[str, Any]:
        fp = int(rec["simhash64"], 16)
        verdict = self._classify(th["history"], rec["sender"], fp, rec.get("simhash_tokens", 99), rec.get("kind", "msg"))
        if verdict == "PROGRESS":
            th["open"] = True
        elif th["open"]:
            th["open"] = False  # streak comeca: o turno anterior era o ultimo com progresso
        streak = 0
        for h in reversed(th["history"]):
            if h["verdict"] == "NO_PROGRESS":
                streak += 1
            else:
                break
        if verdict == "NO_PROGRESS":
            streak += 1
        entry = {"bundle_id": rec["bundle_id"], "sender": rec["sender"], "simhash": rec["simhash64"],
                 "ntok": rec.get("simhash_tokens", 99), "verdict": verdict, "direction": direction}
        th["history"].append(entry)
        th["history"] = th["history"][-200:]
        if streak >= BREAKER_N and not th["tripped"]:
            th["tripped"] = True
            th["trip_reason"] = f"BREAKER_TRIPPED N={BREAKER_N} (streak={streak}, last={rec['bundle_id']})"
        return {"verdict": verdict, "streak": streak, "tripped": th["tripped"]}

    # ---- signing helper
    def _attach_node_signature(
        self,
        env: dict[str, Any],
        keyring: Optional[NodeKeyring],
        key_id: Optional[str] = None,
    ) -> None:
        kr = keyring if keyring is not None else self.keyring
        if kr is not None and kr.has_signing_key(self.node_id):
            kid, sig = kr.sign_digest(
                self.node_id,
                env["envelope_sha256"],
                env["content_sha256"],
                key_id=key_id,
                domain=NODE_SIG_DOMAIN,
            )
            env["sig_alg"] = SIG_ALG
            env["key_id"] = kid
            env["node_sig"] = sig
        elif self.require_signature:
            raise ChannelError(f"NODE_SIGNING_KEY_MISSING node={self.node_id} (require_signature=True)")

    # ---- envelope
    def _build(
        self,
        st: dict[str, Any],
        payload: dict[str, Any],
        thread_id: str,
        kind: str,
        recipient: str,
        in_reply_to: Optional[str],
        now_ms: Optional[int],
        seq: Optional[int] = None,
        keyring: Optional[NodeKeyring] = None,
        key_id: Optional[str] = None,
    ) -> dict[str, Any]:
        assert_json_finite(payload, "payload")
        raw = json.dumps(payload, sort_keys=True, ensure_ascii=False, allow_nan=False)
        secrets_found = scan_secrets(raw + "\n" + "\n".join(_strings(payload)))
        if secrets_found:
            raise ChannelError("SECRET_BLOCKED (fail-closed): " + ", ".join(secrets_found))
        defanged: list[str] = []
        if has_live_eicar("\n".join(_strings(payload))):
            payload = loads_strict_json(defang_eicar(raw))
            defanged.append("EICAR_DEFANGED")
        h = self._hlc(st)
        stamp = h.tick(now_ms)
        self._store_hlc(st, h)
        digest = canonical_payload_hash(payload)
        fp, ntok = payload_simhash(payload)
        if seq is None:
            seq = int(st["turn_seq"].get(thread_id, 0)) + 1
        env = {
            "schema": SCHEMA,
            "bundle_id": f"dtn-{stamp['pt_ms']}-{digest[:12]}-{uuid.uuid4().hex[:6]}",
            "sender": self.node_id,
            "recipient": recipient,
            "route": [self.node_id, "night-agy-bridge", recipient],
            "hlc": stamp,
            "ttl_seconds": DEFAULT_TTL,
            "trust_label": "LOCAL_VERIFIED",
            "content_sha256": digest,
            "hazards_defanged": defanged,
            "payload": payload,
            "channel_version": CHANNEL_VERSION,
            "simhash64": simhash_hex(fp),
            "simhash_tokens": ntok,
            "thread_id": thread_id,
            "turn_seq": seq,
            "kind": kind,
        }
        if in_reply_to:
            env["in_reply_to"] = in_reply_to
        env["envelope_sha256"] = envelope_sha256(env)
        self._attach_node_signature(env, keyring=keyring, key_id=key_id)
        return env

    def emit(
        self,
        payload: dict[str, Any],
        thread_id: str = "main",
        kind: str = "msg",
        recipient: str = PEER_ID,
        in_reply_to: Optional[str] = None,
        out_path: Optional[Path] = None,
        now_ms: Optional[int] = None,
        keyring: Optional[NodeKeyring] = None,
        key_id: Optional[str] = None,
    ) -> dict[str, Any]:
        out = Path(out_path) if out_path else self.night_out
        with FileLock(self.lock_path):
            st = self._load_state()
            th = self._thread(st, thread_id)
            if th["tripped"]:
                raise ChannelError(f"BREAKER_OPEN thread={thread_id}: {th['trip_reason']} (precisa owner-reset)")
            seq = int(st["turn_seq"].get(thread_id, 0)) + 1  # CH-4c: so e gravado se o envelope for aceito
            env = self._build(
                st, payload, thread_id, kind, recipient, in_reply_to, now_ms,
                seq=seq, keyring=keyring, key_id=key_id,
            )
            # simula o turno antes de gravar: se ele derruba o breaker, nao grava
            probe = loads_strict_json(json.dumps(th, allow_nan=False))
            res = self._apply_turn(probe, env, "out")
            if res["tripped"]:
                th["tripped"] = True
                th["trip_reason"] = probe["trip_reason"]
                th["history"] = probe["history"]
                self._save_state(st)
                raise ChannelError(f"BREAKER_TRIPPED thread={thread_id} no turno sem progresso #{res['streak']}: emissao bloqueada")
            if res["verdict"] == "NO_PROGRESS" and kind not in ("owner_reset",):
                # eco: recusa gravar, mas conta o turno para o disjuntor
                th["history"] = probe["history"]
                th["open"] = probe["open"]
                self._save_state(st)
                raise ChannelError(f"ECHO_BLOCKED thread={thread_id} (SimHash Hamming<={SIMHASH_MAX_HAMMING} ou repeticao; streak={res['streak']})")
            th.update(probe)
            st["turn_seq"][thread_id] = seq
            append_line_atomic(out, _dump_line(env))
            self._save_state(st)
            env["_channel_result"] = res
            return env

    # ---- validation of a single record
    def validate_record(
        self,
        obj: dict[str, Any],
        now_ms: Optional[int] = None,
        expect_sender: Optional[str] = None,
        keyring: Optional[NodeKeyring] = None,
        require_signature: Optional[bool] = None,
        require_signature_since: Optional[str] = ...,  # type: ignore[assignment]
    ) -> dict[str, Any]:
        errors: list[str] = []
        warnings: list[str] = []
        if obj.get("schema") == "night-agy-keyring/v1":
            return {"valid": False, "errors": ["KEYRING_LEAKED_INTO_JSONL"], "warnings": [], "bundle_id": None}
        now = int(time.time() * 1000) if now_ms is None else int(now_ms)
        required = ["schema", "bundle_id", "sender", "recipient", "route", "hlc", "ttl_seconds",
                    "content_sha256", "payload"]
        missing = [k for k in required if k not in obj]
        if missing:
            return {"valid": False, "errors": [f"MISSING_FIELDS {missing}"], "warnings": [], "bundle_id": obj.get("bundle_id")}
        nf = find_non_finite(obj, "record")
        if nf:
            errors.append("NON_FINITE_VALUE (fail-closed): " + ", ".join(nf[:5]))
        if obj["schema"] != SCHEMA:
            errors.append(f"SCHEMA_MISMATCH {obj['schema']!r}")
        if not isinstance(obj["payload"], dict):
            errors.append("PAYLOAD_NOT_OBJECT")
            computed = None
        elif not nf:
            computed = canonical_payload_hash(obj["payload"])
            if computed != obj["content_sha256"]:
                errors.append(f"SHA256_MISMATCH (expected={str(obj['content_sha256'])[:12]} got={computed[:12]})")
        else:
            computed = None
        env_hash_status = "ABSENT_V1_0"
        if "envelope_sha256" in obj:
            if not nf and str(obj["envelope_sha256"]).lower() == envelope_sha256(obj):
                env_hash_status = "OK"
            else:
                errors.append("ENVELOPE_SHA256_MISMATCH (cabecalho adulterado)")
                env_hash_status = "MISMATCH"
        else:
            warnings.append("ENVELOPE_SHA256_ABSENT (envelope v1.0, aceito por retrocompatibilidade)")
        if expect_sender and obj["sender"] != expect_sender:
            warnings.append(f"SENDER_UNEXPECTED {obj['sender']!r}")

        # v1.2.0: verificacao de assinatura por no (NodeKeyring / HMAC-SHA256)
        kr = keyring if keyring is not None else self.keyring
        req_sig_flag = self.require_signature if require_signature is None else bool(require_signature)
        req_since = self.require_signature_since if require_signature_since is ... else require_signature_since
        req_sig = bool(req_sig_flag and _envelope_requires_signature(obj, req_since))
        has_sig_fields = any(k in obj for k in ("node_sig", "sig_alg", "key_id"))
        node_sig_status = "ABSENT_LEGACY"
        if req_sig or has_sig_fields:
            sig_alg = obj.get("sig_alg")
            kid = obj.get("key_id")
            sig_hex = obj.get("node_sig")
            if not has_sig_fields:
                errors.append("NODE_SIG_MISSING (require_signature=True)")
                node_sig_status = "MISSING"
            elif sig_alg != SIG_ALG:
                errors.append(f"NODE_SIG_ALG_UNSUPPORTED {sig_alg!r}")
                node_sig_status = "INVALID"
            elif "envelope_sha256" not in obj or env_hash_status != "OK":
                errors.append("NODE_SIG_REQUIRES_VALID_ENVELOPE_SHA256")
                node_sig_status = "INVALID"
            elif not isinstance(kid, str) or not kid or not isinstance(sig_hex, str) or not _HEX64_RE.match(sig_hex.lower()):
                errors.append("NODE_SIG_MALFORMED")
                node_sig_status = "INVALID"
            elif kr is None:
                if req_sig:
                    errors.append("NODE_SIG_NO_KEYRING (fail-closed)")
                    node_sig_status = "NO_KEYRING"
                else:
                    warnings.append("NODE_SIG_UNVERIFIED_NO_KEYRING")
                    node_sig_status = "UNVERIFIED_NO_KEYRING"
            else:
                ok_sig, why_sig = kr.verify_digest(
                    str(obj.get("sender", "")),
                    kid,
                    sig_hex,
                    str(obj.get("envelope_sha256", "")),
                    str(obj.get("content_sha256", "")),
                    domain=NODE_SIG_DOMAIN,
                )
                if ok_sig:
                    node_sig_status = "VERIFIED"
                else:
                    errors.append(f"NODE_SIG_INVALID ({why_sig})")
                    node_sig_status = "INVALID"

        whole = "\n".join(_strings(obj))
        if has_live_eicar(whole):
            errors.append("EICAR_LIVE_SIGNATURE")
        sec = scan_secrets(whole)
        if sec:
            errors.append("SECRET_DETECTED (fail-closed): " + ", ".join(sec))
        hlc = obj.get("hlc") or {}
        try:
            drift = int(hlc["pt_ms"]) - now
            int(hlc["logical"])
            if drift > self.max_future_ms:
                errors.append(f"REJECTED_FUTURE_JUMP (drift={drift}ms > max={self.max_future_ms}ms)")
            age_s = -drift / 1000.0
            if age_s > int(obj["ttl_seconds"]):
                errors.append(f"TTL_EXPIRED (age={age_s:.1f}s > ttl={obj['ttl_seconds']}s)")
        except (KeyError, TypeError, ValueError):
            drift = None
            errors.append("HLC_MALFORMED")
        fp_hex = None
        ntok = 0
        if isinstance(obj.get("payload"), dict) and not nf:
            fp, ntok = payload_simhash(obj["payload"])
            fp_hex = simhash_hex(fp)
            if "simhash64" in obj and str(obj["simhash64"]).lower() != fp_hex:
                errors.append(f"SIMHASH_MISMATCH (declared={obj['simhash64']} computed={fp_hex})")
        return {"valid": not errors, "bundle_id": obj.get("bundle_id"), "sender": obj.get("sender"),
                "content_sha256": computed, "simhash64": fp_hex, "simhash_tokens": ntok,
                "hlc": hlc, "drift_ms": drift, "thread_id": obj.get("thread_id", "main"),
                "envelope_sha256_status": env_hash_status,
                "node_sig_status": node_sig_status,
                "errors": errors, "warnings": warnings}

    def verify_file(
        self,
        path: Path,
        now_ms: Optional[int] = None,
        keyring: Optional[NodeKeyring] = None,
        require_signature: Optional[bool] = None,
        require_signature_since: Optional[str] = ...,  # type: ignore[assignment]
    ) -> dict[str, Any]:
        """Valida cada registro (SHA-256, assinatura, HLC, TTL, SimHash declarado, segredos) + eco/disjuntor por thread."""
        results = []
        threads: dict[str, dict[str, Any]] = {}
        prev_key: dict[str, tuple[int, int]] = {}
        seen_ids: set[str] = set()
        used_nonces: dict[str, str] = {}  # nonce -> bundle_id que o consumiu (replay = outro bundle)
        owner_key = load_owner_key(self.bridge)
        all_ok = True
        recs = read_records(Path(path))
        for n, obj, perr in recs:
            if perr or obj is None:
                results.append({"line": n, "valid": False, "errors": [perr or "EMPTY"]})
                all_ok = False
                continue
            r = self.validate_record(obj, now_ms, keyring=keyring, require_signature=require_signature, require_signature_since=require_signature_since)
            r["line"] = n
            bid = obj.get("bundle_id")
            if bid is not None:
                if bid in seen_ids:
                    r["errors"].append(f"DUPLICATE_BUNDLE_ID {bid}")
                    r["valid"] = False
                seen_ids.add(bid)
            if r["valid"]:
                tid = r["thread_id"]
                th = threads.setdefault(tid, {"history": [], "open": False, "tripped": False, "trip_reason": None})
                rec = {"bundle_id": obj["bundle_id"], "sender": obj["sender"], "simhash64": r["simhash64"],
                       "simhash_tokens": r["simhash_tokens"], "kind": obj.get("kind", "msg")}
                if obj.get("kind") == "owner_reset":
                    ok, why = self._check_owner_reset(obj, tid, owner_key, used_nonces, str(bid))
                    r["owner_reset"] = why
                    if ok:
                        used_nonces[str(obj.get("owner_reset_nonce"))] = str(bid)
                        th.update({"history": [], "open": False, "tripped": False, "trip_reason": None})
                    else:
                        r["errors"].append(f"OWNER_RESET_REJECTED ({why})")
                        r["valid"] = False
                        rec["kind"] = "msg"
                res = self._apply_turn(th, rec, "verify")
                r["progress"] = res
                if res["verdict"] == "NO_PROGRESS":
                    r["warnings"].append(f"ECHO_OR_NO_PROGRESS streak={res['streak']}")
                if th["tripped"]:
                    r["errors"].append(th["trip_reason"])
                    r["valid"] = False
                key = (int(obj["hlc"]["pt_ms"]), int(obj["hlc"]["logical"]))
                if obj["sender"] in prev_key and key < prev_key[obj["sender"]]:
                    r["warnings"].append("HLC_NOT_MONOTONIC_FOR_SENDER")
                prev_key[obj["sender"]] = key
            if not r["valid"]:
                all_ok = False
            results.append(r)
        return {"file": str(path), "records": len(recs), "valid": all_ok and len(recs) > 0, "results": results}

    def read_peer(
        self,
        path: Optional[Path] = None,
        now_ms: Optional[int] = None,
        keyring: Optional[NodeKeyring] = None,
        require_signature: Optional[bool] = None,
    ) -> dict[str, Any]:
        """Le e valida o outbox do par; registra turnos novos no estado (HLC, SimHash, disjuntor)."""
        p = Path(path) if path else self.agy_out
        if not p.exists():
            return {"file": str(p), "exists": False, "records": 0, "results": []}
        out = []
        with FileLock(self.lock_path):
            st = self._load_state()
            seen_order: list[str] = list(st["seen_peer_ids"])  # CH-1: ordem de chegada (FIFO)
            seen = set(seen_order)
            for n, obj, perr in read_records(p):
                if perr or obj is None:
                    out.append({"line": n, "valid": False, "errors": [perr or "EMPTY"]})
                    continue
                r = self.validate_record(obj, now_ms, keyring=keyring, require_signature=require_signature)
                r["line"] = n
                bid = obj.get("bundle_id")
                r["already_seen"] = bid in seen
                if r["valid"] and bid not in seen:
                    h = self._hlc(st)
                    ok, status, drift = h.observe(obj["hlc"], now_ms, self.max_future_ms)
                    r["hlc_observe"] = status
                    if ok:
                        self._store_hlc(st, h)
                    tid = r["thread_id"]
                    th = self._thread(st, tid)
                    if obj.get("kind") == "owner_reset":
                        r["warnings"].append("PEER_OWNER_RESET_IGNORED (reset so pelo humano via owner-reset)")
                    rec = {"bundle_id": bid, "sender": obj["sender"], "simhash64": r["simhash64"],
                           "simhash_tokens": r["simhash_tokens"], "kind": obj.get("kind", "msg")}
                    res = self._apply_turn(th, rec, "in")
                    r["progress"] = res
                    if res["verdict"] == "NO_PROGRESS":
                        r["warnings"].append(f"ECHO_OR_NO_PROGRESS streak={res['streak']}")
                    if th["tripped"]:
                        r["warnings"].append(th["trip_reason"])
                    r["thread_tripped"] = bool(th["tripped"])
                    seen.add(bid)
                    seen_order.append(bid)
                else:
                    th_prev = st["threads"].get(r.get("thread_id", "main"))
                    r["thread_tripped"] = bool(th_prev and th_prev.get("tripped"))
                # CH-1.1b: thread com disjuntor aberto nunca e aceito silenciosamente (ate owner-reset humano)
                r["accepted"] = bool(r["valid"]) and not r.get("thread_tripped", False)
                if r.get("thread_tripped"):
                    r["blocked_by_breaker"] = True
                    if not any(str(w).startswith("BREAKER") for w in r["warnings"]):
                        r["warnings"].append("BREAKER_OPEN thread bloqueado ate owner-reset humano")
                r["payload"] = obj.get("payload")
                out.append(r)
            st["seen_peer_ids"] = seen_order[-SEEN_PEER_MAX:]
            self._save_state(st)
        return {"file": str(p), "exists": True, "records": len(out),
                "valid": all(x.get("valid") for x in out) if out else True,
                "all_accepted": all(x.get("accepted") for x in out) if out else True,
                "blocked_threads": sorted({x.get("thread_id") for x in out if x.get("blocked_by_breaker")}),
                "results": out}

    @staticmethod
    def _check_owner_reset(obj: dict[str, Any], thread_id: str, key: Optional[bytes],
                           used: dict[str, str], bundle_id: str = "") -> tuple[bool, str]:
        """CH-2: owner_reset no JSONL so vale com HMAC do dono, single-use (nonce) e cabecalho integro."""
        if key is None:
            return False, "NO_OWNER_KEY (chave do dono ausente; reset nao aplicado)"
        nonce = obj.get("owner_reset_nonce")
        mac = obj.get("owner_reset_hmac")
        if not nonce or not mac:
            return False, "MISSING_PROOF"
        if "envelope_sha256" not in obj:
            return False, "MISSING_ENVELOPE_SHA256"
        if str(nonce) in used and used[str(nonce)] != bundle_id:
            return False, "NONCE_REPLAY"
        try:
            pt = int(obj["hlc"]["pt_ms"])
        except (KeyError, TypeError, ValueError):
            return False, "HLC_MALFORMED"
        expect = owner_reset_mac(key, thread_id, str(nonce), pt)
        if not hmac.compare_digest(expect, str(mac)):
            return False, "BAD_HMAC"
        return True, "OWNER_RESET_VERIFIED"

    def owner_key_init(self) -> dict[str, Any]:
        kp = _owner_key_path(self.bridge)
        if kp.exists():
            return {"key_file": str(kp), "created": False}
        kp.parent.mkdir(parents=True, exist_ok=True)
        kp.write_bytes(secrets.token_hex(32).encode("ascii"))
        try:
            os.chmod(kp, 0o600)
        except OSError:
            pass
        return {"key_file": str(kp), "created": True}

    def emit_owner_reset(self, thread_id: str, owner_confirm: bool, out_path: Optional[Path] = None) -> dict[str, Any]:
        """Grava um owner_reset assinado no proprio outbox (para o verify e o par verem o reset com prova)."""
        if not owner_confirm:
            raise ChannelError("OWNER_RESET_REQUIRES_CONFIRM (somente com OK explicito do dono)")
        key = load_owner_key(self.bridge)
        if key is None:
            raise ChannelError("NO_OWNER_KEY (rode owner-key-init primeiro)")
        out = Path(out_path) if out_path else self.night_out
        with FileLock(self.lock_path):
            st = self._load_state()
            nonce = secrets.token_hex(8)
            seq = int(st["turn_seq"].get(thread_id, 0)) + 1
            env = self._build(st, {"text": f"owner_reset thread {thread_id}"}, thread_id, "owner_reset",
                              PEER_ID, None, None, seq=seq)
            env["owner_reset_nonce"] = nonce
            env["owner_reset_hmac"] = owner_reset_mac(key, thread_id, nonce, env["hlc"]["pt_ms"])
            env["envelope_sha256"] = envelope_sha256(env)
            self._attach_node_signature(env, keyring=self.keyring)
            st["turn_seq"][thread_id] = seq
            th = self._thread(st, thread_id)
            th["resets"].append({"at_ms": int(time.time() * 1000), "was_tripped": th["tripped"], "note": "signed"})
            th.update({"history": [], "open": False, "tripped": False, "trip_reason": None})
            # CH-1.1a: FIFO por chegada, janela limitada (sem crescimento infinito)
            used_list = st["owner_reset_nonces_used"]
            used_list.append(nonce)
            st["owner_reset_nonces_used"] = used_list[-SEEN_PEER_MAX:]
            append_line_atomic(out, _dump_line(env))
            self._save_state(st)
        return env

    def owner_reset(self, thread_id: str, owner_confirm: bool, note: str = "") -> dict[str, Any]:
        if not owner_confirm:
            raise ChannelError("OWNER_RESET_REQUIRES_CONFIRM (use --owner-confirm somente com OK explicito do dono)")
        with FileLock(self.lock_path):
            st = self._load_state()
            th = self._thread(st, thread_id)
            th["resets"].append({"at_ms": int(time.time() * 1000), "was_tripped": th["tripped"], "note": note})
            th.update({"history": [], "open": False, "tripped": False, "trip_reason": None})
            self._save_state(st)
        return {"thread_id": thread_id, "reset": True}

    def status(self) -> dict[str, Any]:
        st = self._load_state()
        return {"node_id": self.node_id, "bridge": str(self.bridge), "hlc": st["hlc"],
                "seen_peer_ids": len(st["seen_peer_ids"]),
                "channel_version": CHANNEL_VERSION,
                "require_signature": self.require_signature,
                "has_signing_key": bool(self.keyring and self.keyring.has_signing_key(self.node_id)),
                "threads": {k: {"turns": len(v["history"]), "tripped": v["tripped"],
                                "trip_reason": v["trip_reason"], "resets": len(v["resets"])}
                            for k, v in st["threads"].items()}}


def audit_spool_5ess(
    path: Path | str,
    *,
    dry_run: bool = True,
    max_corruption_ratio: float = 0.25,
) -> dict[str, Any]:
    """Audita um spool/outbox JSONL do canal DTN via 5ESS AUD (restarts_5ess)."""
    for cand in (
        HERE.parent / "night-upgrades-v1",
        HERE.parent / "beyond-diamond-v13" / "night-upgrades-v1",
    ):
        if cand.is_dir() and str(cand) not in sys.path:
            sys.path.insert(0, str(cand))
    from restarts_5ess import audit_jsonl_file
    rep = audit_jsonl_file(
        path,
        schema="dtn_channel",
        dry_run=dry_run,
        max_corruption_ratio=max_corruption_ratio,
    )
    return rep.to_dict()


# ---------------------------------------------------------------- CLI
def _print(obj: Any) -> None:
    print(json.dumps(obj, indent=2, ensure_ascii=False))


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Canal DTN Night <-> Antigravity (JSONL)")
    ap.add_argument("--bridge-dir", default=str(BRIDGE_DIR))
    ap.add_argument("--node-id", default=NODE_ID)
    ap.add_argument("--max-future-ms", type=int, default=DEFAULT_MAX_FUTURE_MS)
    ap.add_argument("--keyring", help="caminho para arquivo JSON do NodeKeyring (fora do JSONL)")
    ap.add_argument("--require-signature", action="store_true", help="modo fail-closed exigindo node_sig valida")
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("emit", help="grava envelope no night-outbox.jsonl")
    e.add_argument("--payload-file", help="JSON com o payload (objeto)")
    e.add_argument("--text", help="texto vira payload {'text': ...}")
    e.add_argument("--thread", default="main")
    e.add_argument("--kind", default="msg")
    e.add_argument("--recipient", default=PEER_ID)
    e.add_argument("--in-reply-to")
    e.add_argument("--out")
    ap.add_argument("--require-signature-since", default=DEFAULT_REQUIRE_SIGNATURE_SINCE, help="versao minima que exige node_sig sob --require-signature (padrao: 1.2)")
    v = sub.add_parser("verify", help="valida arquivo JSONL/bundle")
    v.add_argument("path")
    v.add_argument("--keyring", dest="sub_keyring", help="caminho para arquivo JSON do NodeKeyring (fora do JSONL)")
    v.add_argument("--require-signature", dest="sub_require_signature", action="store_true", help="exige node_sig valida para envelopes v1.2+ (retrocompativel com v1.0/v1.1.1)")
    v.add_argument("--require-signature-since", dest="sub_require_signature_since", default=None, help="versao minima (padrao: 1.2; vazio = todas)")
    rp = sub.add_parser("read-peer", help="le e valida agy-outbox.jsonl")
    rp.add_argument("path", nargs="?")
    rp.add_argument("--keyring", dest="sub_keyring", help="caminho para arquivo JSON do NodeKeyring (fora do JSONL)")
    rp.add_argument("--require-signature", dest="sub_require_signature", action="store_true", help="exige node_sig valida para envelopes v1.2+")
    rp.add_argument("--require-signature-since", dest="sub_require_signature_since", default=None)
    rs = sub.add_parser("owner-reset", help="reset humano do disjuntor")
    rs.add_argument("--thread", default="main")
    rs.add_argument("--owner-confirm", action="store_true")
    rs.add_argument("--note", default="")
    rs.add_argument("--emit-signed", action="store_true", help="tambem grava owner_reset assinado no outbox")
    sub.add_parser("owner-key-init", help="cria a chave local do dono (fora do JSONL)")
    ki = sub.add_parser("keyring-init", help="gera um arquivo NodeKeyring local para night-box e agy-junon")
    ki.add_argument("--out", required=True, help="caminho de destino do keyring JSON (fora do JSONL)")
    sub.add_parser("status")
    a5 = sub.add_parser("audit-5ess", help="auditoria 5ESS em 3 fases de um spool/outbox JSONL (--dry-run padrao)")
    a5.add_argument("path", help="caminho do arquivo JSONL")
    a5.add_argument("--apply", action="store_true", help="aplica reparos com escrita atomica + .bak")
    a5.add_argument("--max-corruption-ratio", type=float, default=0.25)
    fq = sub.add_parser("fq-codel-sim", help="simula escalonamento RFC 8290 FQ-CoDel com rajada DATA + controle CAP/GATE")
    fq.add_argument("--elephant-count", type=int, default=200)
    fq.add_argument("--sparse-count", type=int, default=5)
    fq.add_argument("--target-ms", type=float, default=50.0)
    fq.add_argument("--interval-ms", type=float, default=100.0)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "keyring-init":
            kr = NodeKeyring.generate_ephemeral((NODE_ID, PEER_ID))
            out_p = kr.save_json(Path(a.out))
            _print({"ok": True, "keyring_file": str(out_p), "nodes": [NODE_ID, PEER_ID]})
            return 0
        kr_path = getattr(a, "sub_keyring", None) or a.keyring or os.environ.get(NODE_KEYRING_ENV)
        kr = NodeKeyring.load_json(kr_path) if kr_path else None
        req_sig = bool(a.require_signature or getattr(a, "sub_require_signature", False))
        sub_since = getattr(a, "sub_require_signature_since", None)
        req_since = a.require_signature_since if sub_since is None else (sub_since or None)
        ch = Channel(
            a.bridge_dir, a.node_id, a.max_future_ms,
            keyring=kr, require_signature=req_sig, require_signature_since=req_since,
        )
        if a.cmd == "emit":
            if a.payload_file:
                payload = loads_strict_json(Path(a.payload_file).read_text(encoding="utf-8-sig"))
            elif a.text is not None:
                payload = {"text": a.text}
            else:
                raise ChannelError("informe --payload-file ou --text")
            if not isinstance(payload, dict):
                raise ChannelError("payload precisa ser objeto JSON")
            env = ch.emit(payload, a.thread, a.kind, a.recipient, a.in_reply_to, Path(a.out) if a.out else None)
            _print(env)
            return 0
        if a.cmd == "verify":
            res = ch.verify_file(Path(a.path))
            _print(res)
            return 0 if res["valid"] else 2
        if a.cmd == "read-peer":
            res = ch.read_peer(Path(a.path) if a.path else None)
            _print(res)
            return 0 if res.get("exists") and res.get("valid") else 2
        if a.cmd == "owner-reset":
            if a.emit_signed:
                _print(ch.emit_owner_reset(a.thread, a.owner_confirm))
            else:
                _print(ch.owner_reset(a.thread, a.owner_confirm, a.note))
            return 0
        if a.cmd == "owner-key-init":
            _print(ch.owner_key_init())
            return 0
        if a.cmd == "status":
            _print(ch.status())
            return 0
        if a.cmd == "audit-5ess":
            res = audit_spool_5ess(Path(a.path), dry_run=not bool(a.apply), max_corruption_ratio=a.max_corruption_ratio)
            _print(res)
            return 2 if res.get("critical_alert") else 0
        if a.cmd == "fq-codel-sim":
            from fq_codel import FQCoDelScheduler
            now = [0.0]
            sched = FQCoDelScheduler(
                target_ms=a.target_ms,
                interval_ms=a.interval_ms,
                max_queue_packets=max(256, a.elephant_count + a.sparse_count + 16),
                clock_fn=lambda: now[0],
            )
            for i in range(a.elephant_count):
                sched.enqueue(envelope_id=f"data-{i}", lane="bridge", color="DATA", flow_key="elephant", size_bytes=1200)
            now[0] = 5.0
            for j in range(a.sparse_count):
                sched.enqueue(envelope_id=f"cap-{j}", lane="bridge", color="CAP", flow_key=f"ctrl-{j}", size_bytes=180)
            sparse_latencies = []
            order = []
            while True:
                now[0] += 2.0
                r = sched.dequeue()
                if r is None:
                    break
                order.append(r.envelope.color)
                if r.envelope.color == "CAP":
                    sparse_latencies.append(round(r.sojourn_ms, 3))
            _print({
                "ok": True,
                "channel_version": CHANNEL_VERSION,
                "sparse_latencies_ms": sparse_latencies,
                "first_10_colors": order[:10],
                "metrics": sched.metrics(),
            })
            return 0
    except ChannelError as ex:
        _print({"ok": False, "error": str(ex)})
        return 3
    return 1


if __name__ == "__main__":
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8")
        except Exception:
            pass
    sys.exit(main())
