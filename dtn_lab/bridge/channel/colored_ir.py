#!/usr/bin/env python3
"""colored_ir.py - Colored-IR v2 + EndorseReceipt (colorForth-inspired structural taint separation).

Etapa 2 do Colored Nomad v2.0 (Night <-> Antigravity):
- Cores estruturais na raiz: CAP, GATE, EXEC, DATA.
- Separa controle de dado por construcao: nenhum bloco DATA vira argumento em GATE ou EXEC
  sem um EndorseReceipt assinado criptograficamente via NodeKeyring.
- EXEC exige argv: list[str | data_ref] — rejeita strings soltas, shell wrappers
  (sh -c, bash -c, cmd /c, powershell -Command/-EncodedCommand, etc.), pipes,
  redirecionamentos, interpolacao de shell, caracteres Unicode Cf/bidi e NaN/Inf.

100% Python 3.13 stdlib, 0 dependencias externas, 0 tokens de LLM, fail-closed, Bi-OS.
"""
from __future__ import annotations

import copy
import hashlib
import json
import math
import re
import time
import unicodedata
from typing import Any, Optional

from night_agy_channel import (
    ChannelError,
    NodeKeyring,
    SIG_ALG,
    assert_json_finite,
    has_non_finite,
)

COLORED_IR_SCHEMA = "colored-ir/2.0"
COLORED_IR_SIG_DOMAIN = "night-agy-channel/colored-ir/v2"
ENDORSE_RECEIPT_SIG_DOMAIN = "night-agy-channel/endorse-receipt/v2"

VALID_COLORS = frozenset({"CAP", "GATE", "EXEC", "DATA"})
VALID_TRUTH_VALUES = frozenset({"TRUE", "FALSE", "UNDEFINED"})

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

_BIDI_CHARS = frozenset({
    "\u061c", "\u200e", "\u200f",
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069",
})

# Executaveis de shell proibidos estruturalmente em EXEC.argv[0]
_FORBIDDEN_SHELL_EXECUTABLES = frozenset({
    "sh", "bash", "zsh", "dash", "ash", "ksh", "csh", "tcsh", "fish",
    "cmd", "command", "powershell", "pwsh", "wscript", "cscript", "mshta",
    "eval", "exec",
})

# Flags tipicas de shell wrapper caso algum wrapper indireto tente embutir comando
_SHELL_WRAPPER_FLAG_RE = re.compile(
    r"(?:^|\s)(?:sh|bash|zsh|dash|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh(?:\.exe)?)\s+(?:-c|/c|-command|-encodedcommand|-enc)\b",
    re.I,
)

# Metacaracteres / operadores de shell e interpolacao proibidos em EXEC
# (\x24 = '$', \x60 = backtick)
_SHELL_META_RE = re.compile(
    r"(?:\x24\(|\x60|\|\||&&|\||;|>>|<<|>|<|\x24\{[^}]*\}|%[A-Za-z_][A-Za-z0-9_]*%|\r|\n|\x00)"
)


class ColoredIRError(ValueError):
    """Erro fail-closed do Colored-IR v2 com codigo deterministico."""

    def __init__(self, code: str, message: str = ""):
        self.code = code
        self.message = message or code
        super().__init__(f"{code}: {self.message}" if message else code)


def _is_strict_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _is_finite_number(v: Any) -> bool:
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return False
    return math.isfinite(float(v))


def canonical_json_bytes(obj: Any) -> bytes:
    """Serializacao JSON canonica, deterministica e livre de NaN/Inf."""
    assert_json_finite(obj, where="colored_ir")
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def compute_data_sha256(content: Any) -> str:
    """SHA-256 canonico sobre o conteudo de um bloco DATA."""
    assert_json_finite(content, where="DATA.content")
    if isinstance(content, str):
        raw = content.encode("utf-8")
    else:
        raw = canonical_json_bytes(content)
    return hashlib.sha256(raw).hexdigest()


def _has_forbidden_unicode(text: str) -> Optional[str]:
    """Detecta caracteres Unicode Cf (invisiveis), bidi, tag chars (E0000-E007F) ou controle C0/C1."""
    for idx, ch in enumerate(text):
        cp = ord(ch)
        if ch in _BIDI_CHARS:
            return f"bidi U+{cp:04X} at {idx}"
        if 0xE0000 <= cp <= 0xE007F:
            return f"tag_char U+{cp:04X} at {idx}"
        if unicodedata.category(ch) == "Cf":
            return f"cf_char U+{cp:04X} at {idx}"
        if (cp < 32 and ch not in "\t\n\r") or (0x7F <= cp <= 0x9F):
            return f"ctrl_char U+{cp:04X} at {idx}"
    return None


def _scan_no_cf_recursive(obj: Any, path: str = "root") -> Optional[str]:
    """Varre recursivamente chaves e strings de blocos de controle (CAP/GATE/EXEC) contra Cf/bidi/ctrl."""
    if isinstance(obj, str):
        hit = _has_forbidden_unicode(obj)
        if hit:
            return f"{path}: {hit}"
        return None
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str):
                hit = _has_forbidden_unicode(k)
                if hit:
                    return f"{path}.key({k!r}): {hit}"
            sub = _scan_no_cf_recursive(v, f"{path}.{k}")
            if sub:
                return sub
    elif isinstance(obj, (list, tuple)):
        for i, item in enumerate(obj):
            sub = _scan_no_cf_recursive(item, f"{path}[{i}]")
            if sub:
                return sub
    return None


def _normalize_exe_name(arg0: str) -> str:
    """Extrai basename normalizado (Linux '/' e Windows '\\', sem .exe/.cmd/.bat)."""
    base = arg0.replace("\\", "/").rsplit("/", 1)[-1].strip().lower()
    for ext in (".exe", ".cmd", ".bat", ".com", ".ps1"):
        if base.endswith(ext):
            base = base[: -len(ext)]
            break
    return base


def _receipt_envelope_sha256(receipt: dict[str, Any]) -> str:
    body = {
        "data_id": receipt["data_id"],
        "data_sha256": receipt["data_sha256"],
        "endorsed_by": receipt["endorsed_by"],
        "scanner_verdict": receipt["scanner_verdict"],
        "oracle_bpb": round(float(receipt["oracle_bpb"]), 6),
        "timestamp_ms": int(receipt["timestamp_ms"]),
    }
    return hashlib.sha256(canonical_json_bytes(body)).hexdigest()


def _program_envelope_sha256(program: dict[str, Any]) -> str:
    body = {
        "schema": program["schema"],
        "program_id": program["program_id"],
        "author_node": program["author_node"],
        "blocks": program["blocks"],
    }
    return hashlib.sha256(canonical_json_bytes(body)).hexdigest()


# ---------------------------------------------------------------- Constructors
def make_data_block(data_id: str, content: Any) -> dict[str, Any]:
    """Cria um bloco DATA com data_sha256 obrigatorio."""
    if not isinstance(data_id, str) or not data_id.strip():
        raise ColoredIRError("INVALID_DATA_ID", "data_id deve ser string nao vazia")
    assert_json_finite(content, where="DATA.content")
    return {
        "color": "DATA",
        "data_id": data_id,
        "content": copy.deepcopy(content),
        "data_sha256": compute_data_sha256(content),
    }


def make_cap_block(
    cap_id: str,
    *,
    fs_scope: list[str],
    cmd_allowlist: list[str],
    boil_budget: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Cria um bloco CAP (capability)."""
    if not isinstance(cap_id, str) or not cap_id.strip():
        raise ColoredIRError("INVALID_CAP_ID", "cap_id deve ser string nao vazia")
    blk: dict[str, Any] = {
        "color": "CAP",
        "cap_id": cap_id,
        "fs_scope": list(fs_scope),
        "cmd_allowlist": list(cmd_allowlist),
    }
    if boil_budget is not None:
        blk["boil_budget"] = copy.deepcopy(boil_budget)
    return blk


def make_gate_block(
    gate_id: str,
    *,
    invariant: str,
    args: Optional[dict[str, Any]] = None,
    expected_truth: str = "TRUE",
) -> dict[str, Any]:
    """Cria um bloco GATE (pre-condicao / invariante declarativa 3-valores)."""
    if not isinstance(gate_id, str) or not gate_id.strip():
        raise ColoredIRError("INVALID_GATE_ID", "gate_id deve ser string nao vazia")
    if expected_truth not in VALID_TRUTH_VALUES:
        raise ColoredIRError("INVALID_GATE_TRUTH", f"expected_truth invalido: {expected_truth!r}")
    return {
        "color": "GATE",
        "gate_id": gate_id,
        "invariant": invariant,
        "args": copy.deepcopy(args or {}),
        "expected_truth": expected_truth,
    }


def make_exec_block(
    exec_id: str,
    *,
    argv: list[Any],
    cap_id: Optional[str] = None,
) -> dict[str, Any]:
    """Cria um bloco EXEC com argv estritamente tipado."""
    if not isinstance(exec_id, str) or not exec_id.strip():
        raise ColoredIRError("INVALID_EXEC_ID", "exec_id deve ser string nao vazia")
    blk: dict[str, Any] = {
        "color": "EXEC",
        "exec_id": exec_id,
        "argv": copy.deepcopy(argv),
    }
    if cap_id is not None:
        blk["cap_id"] = cap_id
    return blk


def endorse_data(
    data_block: dict[str, Any],
    *,
    endorsed_by: str,
    keyring: NodeKeyring,
    scanner_verdict: str = "PASS",
    oracle_bpb: float = 4.2,
    timestamp_ms: Optional[int] = None,
    key_id: Optional[str] = None,
) -> dict[str, Any]:
    """Emite um EndorseReceipt assinado via NodeKeyring para promover um bloco DATA."""
    if not isinstance(data_block, dict) or data_block.get("color") != "DATA":
        raise ColoredIRError("INVALID_DATA_BLOCK", "endorse_data requer bloco color='DATA'")
    data_id = data_block.get("data_id")
    if not isinstance(data_id, str) or not data_id.strip():
        raise ColoredIRError("INVALID_DATA_ID", "data_id ausente")
    if not _is_finite_number(oracle_bpb) or float(oracle_bpb) < 0.0:
        raise ColoredIRError("NON_FINITE_ORACLE_BPB", f"oracle_bpb invalido: {oracle_bpb!r}")
    ts = int(time.time() * 1000) if timestamp_ms is None else timestamp_ms
    if not _is_strict_int(ts) or ts <= 0:
        raise ColoredIRError("INVALID_TIMESTAMP_MS", f"timestamp_ms deve ser int > 0, recebido {ts!r}")

    data_sha256 = compute_data_sha256(data_block.get("content"))
    receipt: dict[str, Any] = {
        "data_id": data_id,
        "data_sha256": data_sha256,
        "endorsed_by": endorsed_by,
        "scanner_verdict": scanner_verdict,
        "oracle_bpb": round(float(oracle_bpb), 6),
        "timestamp_ms": ts,
    }
    env_hash = _receipt_envelope_sha256(receipt)
    try:
        kid, sig = keyring.sign_digest(
            endorsed_by,
            env_hash,
            data_sha256,
            key_id=key_id,
            domain=ENDORSE_RECEIPT_SIG_DOMAIN,
        )
    except ChannelError as e:
        raise ColoredIRError("RECEIPT_SIGN_FAILED", str(e)) from e

    receipt["key_id"] = kid
    receipt["receipt_sig"] = sig
    return receipt


def make_data_ref(data_id: str, receipt: dict[str, Any]) -> dict[str, Any]:
    """Cria uma referencia tipada { '$data_ref': data_id, 'receipt': EndorseReceipt }."""
    return {
        "$data_ref": data_id,
        "receipt": copy.deepcopy(receipt),
    }


def build_colored_program(
    *,
    program_id: str,
    author_node: str,
    blocks: list[dict[str, Any]],
    keyring: NodeKeyring,
    key_id: Optional[str] = None,
    strict_cap_allowlist: bool = True,
) -> dict[str, Any]:
    """Monta, valida (fail-closed) e assina um programa Colored-IR v2."""
    if not isinstance(program_id, str) or not program_id.strip():
        raise ColoredIRError("INVALID_PROGRAM_ID", "program_id deve ser string nao vazia")
    if not isinstance(author_node, str) or not author_node.strip():
        raise ColoredIRError("INVALID_AUTHOR_NODE", "author_node deve ser string nao vazia")
    if not isinstance(blocks, list) or not blocks:
        raise ColoredIRError("EMPTY_BLOCKS", "programa deve conter ao menos um bloco")

    prog: dict[str, Any] = {
        "schema": COLORED_IR_SCHEMA,
        "program_id": program_id,
        "author_node": author_node,
        "blocks": copy.deepcopy(blocks),
    }
    if has_non_finite(prog):
        raise ColoredIRError("NON_FINITE_VALUE", "programa contem NaN/Inf")

    env_hash = _program_envelope_sha256(prog)
    try:
        kid, sig = keyring.sign_digest(
            author_node,
            env_hash,
            env_hash,
            key_id=key_id,
            domain=COLORED_IR_SIG_DOMAIN,
        )
    except ChannelError as e:
        raise ColoredIRError("PROGRAM_SIGN_FAILED", str(e)) from e

    prog["program_sha256"] = env_hash
    prog["sig_alg"] = SIG_ALG
    prog["key_id"] = kid
    prog["program_sig"] = sig

    res = verify_colored_program(prog, keyring, strict_cap_allowlist=strict_cap_allowlist)
    if not res["valid"]:
        raise ColoredIRError(res["error_code"] or "PROGRAM_INVALID", "; ".join(res["errors"]))
    return prog


# ---------------------------------------------------------------- Verification (fail-closed)
_RECEIPT_REQUIRED = (
    "data_id",
    "data_sha256",
    "endorsed_by",
    "scanner_verdict",
    "oracle_bpb",
    "timestamp_ms",
    "key_id",
    "receipt_sig",
)


def verify_endorse_receipt(
    receipt: Any,
    data_block: dict[str, Any],
    keyring: NodeKeyring,
) -> tuple[bool, Optional[str], str]:
    """Valida um EndorseReceipt contra um bloco DATA real e o NodeKeyring (fail-closed)."""
    if not isinstance(receipt, dict):
        return False, "RECEIPT_MISSING_OR_INVALID", "receipt deve ser dict"
    if has_non_finite(receipt):
        return False, "NON_FINITE_ORACLE_BPB", "receipt contem NaN/Inf"

    missing = [k for k in _RECEIPT_REQUIRED if k not in receipt]
    if missing:
        return False, "RECEIPT_MISSING_FIELDS", f"campos faltando no receipt: {missing}"

    if receipt["data_id"] != data_block.get("data_id"):
        return False, "RECEIPT_DATA_ID_MISMATCH", (
            f"receipt.data_id={receipt['data_id']!r} != DATA.data_id={data_block.get('data_id')!r}"
        )

    bpb = receipt["oracle_bpb"]
    if not _is_finite_number(bpb) or float(bpb) < 0.0:
        return False, "NON_FINITE_ORACLE_BPB", f"oracle_bpb invalido: {bpb!r}"

    ts = receipt["timestamp_ms"]
    if not _is_strict_int(ts) or ts <= 0:
        return False, "INVALID_RECEIPT_TIMESTAMP", f"timestamp_ms deve ser int > 0, recebido {ts!r}"

    if receipt["scanner_verdict"] != "PASS":
        return False, "RECEIPT_VERDICT_NOT_PASS", (
            f"scanner_verdict deve ser 'PASS', recebido {receipt['scanner_verdict']!r}"
        )

    expected_sha = compute_data_sha256(data_block.get("content"))
    declared_data_sha = str(data_block.get("data_sha256", "")).lower()
    receipt_sha = str(receipt.get("data_sha256", "")).lower()
    if not _HEX64_RE.match(receipt_sha) or receipt_sha != expected_sha or declared_data_sha != expected_sha:
        return False, "RECEIPT_HASH_MISMATCH", (
            f"hash DATA nao bate com EndorseReceipt (expected={expected_sha[:12]}..)"
        )

    endorsed_by = str(receipt["endorsed_by"])
    key_id = str(receipt["key_id"])
    if hasattr(keyring, "is_revoked") and keyring.is_revoked(endorsed_by, key_id):
        return False, "RECEIPT_KEY_REVOKED", f"chave revogada: {endorsed_by}/{key_id}"

    env_hash = _receipt_envelope_sha256(receipt)
    ok_sig, why_sig = keyring.verify_digest(
        endorsed_by,
        key_id,
        str(receipt["receipt_sig"]),
        env_hash,
        expected_sha,
        domain=ENDORSE_RECEIPT_SIG_DOMAIN,
    )
    if not ok_sig:
        code = "RECEIPT_KEY_REVOKED" if "REVOKED" in why_sig else "RECEIPT_SIG_INVALID"
        return False, code, f"assinatura do receipt invalida: {why_sig}"

    return True, None, "OK"


def _validate_data_ref_obj(
    obj: dict[str, Any],
    data_index: dict[str, dict[str, Any]],
    keyring: NodeKeyring,
    where: str,
) -> tuple[bool, Optional[str], str, Optional[dict[str, Any]]]:
    data_id = obj.get("$data_ref")
    if not isinstance(data_id, str) or not data_id.strip():
        return False, "INVALID_DATA_REF", f"{where}: $data_ref invalido", None
    if "receipt" not in obj or not isinstance(obj["receipt"], dict):
        return False, "UNENDORSED_DATA_PROMOTION", f"{where}: $data_ref '{data_id}' sem EndorseReceipt", None
    if data_id not in data_index:
        return False, "UNKNOWN_DATA_REF", f"{where}: $data_ref '{data_id}' nao aponta para bloco DATA real", None
    dblk = data_index[data_id]
    ok, code, msg = verify_endorse_receipt(obj["receipt"], dblk, keyring)
    if not ok:
        return False, code, f"{where}: {msg}", None
    return True, None, "OK", dblk


def _scan_gate_args(
    val: Any,
    data_index: dict[str, dict[str, Any]],
    keyring: NodeKeyring,
    where: str,
    errors: list[tuple[str, str]],
) -> int:
    """Valida recursivamente argumentos de GATE, exigindo EndorseReceipt em qualquer $data_ref ou bloco DATA."""
    refs_ok = 0
    if isinstance(val, dict):
        if val.get("color") == "DATA":
            errors.append(("UNENDORSED_DATA_PROMOTION", f"{where}: bloco DATA bruto injetado diretamente em GATE"))
            return refs_ok
        if "$data_ref" in val:
            ok, code, msg, _ = _validate_data_ref_obj(val, data_index, keyring, where)
            if not ok:
                errors.append((code or "INVALID_DATA_REF", msg))
            else:
                refs_ok += 1
            return refs_ok
        for k, v in val.items():
            refs_ok += _scan_gate_args(v, data_index, keyring, f"{where}.{k}", errors)
    elif isinstance(val, list):
        for i, item in enumerate(val):
            refs_ok += _scan_gate_args(item, data_index, keyring, f"{where}[{i}]", errors)
    return refs_ok


def verify_colored_program(
    program: Any,
    keyring: NodeKeyring,
    *,
    strict_cap_allowlist: bool = True,
) -> dict[str, Any]:
    """Valida um programa Colored-IR v2 completo (assinatura, cores, EXEC, EndorseReceipts, Cf, NaN/Inf).

    Retorna dict deterministico:
      { "valid": bool, "error_code": str | None, "errors": list[str], "stats": {...} }
    """
    errors: list[tuple[str, str]] = []

    def _fail(code: str, msg: str) -> dict[str, Any]:
        return {
            "valid": False,
            "error_code": code,
            "errors": [f"{code}: {msg}"],
            "stats": {"blocks": 0, "caps": 0, "gates": 0, "execs": 0, "data": 0, "endorsed_refs": 0},
        }

    if not isinstance(program, dict):
        return _fail("PROGRAM_NOT_DICT", "programa deve ser dict")
    if has_non_finite(program):
        return _fail("NON_FINITE_VALUE", "programa contem NaN/Inf")

    req = ("schema", "program_id", "author_node", "blocks", "program_sha256", "sig_alg", "key_id", "program_sig")
    missing = [k for k in req if k not in program]
    if missing:
        return _fail("PROGRAM_MISSING_FIELDS", f"campos faltando: {missing}")

    if program.get("schema") != COLORED_IR_SCHEMA:
        return _fail("SCHEMA_MISMATCH", f"schema esperado {COLORED_IR_SCHEMA!r}, recebido {program.get('schema')!r}")
    if program.get("sig_alg") != SIG_ALG:
        return _fail("UNSUPPORTED_SIG_ALG", f"sig_alg invalido: {program.get('sig_alg')!r}")

    blocks = program.get("blocks")
    if not isinstance(blocks, list) or not blocks:
        return _fail("EMPTY_BLOCKS", "blocks deve ser lista nao vazia")

    # 1) Integridade e assinatura do programa via NodeKeyring
    author_node = str(program.get("author_node", ""))
    key_id = str(program.get("key_id", ""))
    computed_sha = _program_envelope_sha256(program)
    if str(program.get("program_sha256", "")).lower() != computed_sha:
        return _fail("PROGRAM_SHA256_MISMATCH", "program_sha256 nao confere com conteudo")

    if hasattr(keyring, "is_revoked") and keyring.is_revoked(author_node, key_id):
        return _fail("PROGRAM_KEY_REVOKED", f"chave do programa revogada: {author_node}/{key_id}")

    ok_sig, why_sig = keyring.verify_digest(
        author_node,
        key_id,
        str(program.get("program_sig", "")),
        computed_sha,
        computed_sha,
        domain=COLORED_IR_SIG_DOMAIN,
    )
    if not ok_sig:
        code = "PROGRAM_KEY_REVOKED" if "REVOKED" in why_sig else "PROGRAM_SIG_INVALID"
        return _fail(code, f"assinatura do programa invalida: {why_sig}")

    # 2) Primeira passada: indexar blocos DATA e CAP, checar cores e integridade DATA
    data_index: dict[str, dict[str, Any]] = {}
    cap_index: dict[str, dict[str, Any]] = {}
    counts = {"CAP": 0, "GATE": 0, "EXEC": 0, "DATA": 0}

    for idx, blk in enumerate(blocks):
        if not isinstance(blk, dict):
            errors.append(("INVALID_BLOCK", f"blocks[{idx}] nao e dict"))
            continue
        color = blk.get("color")
        if color not in VALID_COLORS:
            errors.append(("UNKNOWN_COLOR", f"blocks[{idx}] color invalida: {color!r}"))
            continue
        counts[color] += 1

        if color in ("CAP", "GATE", "EXEC"):
            cf_hit = _scan_no_cf_recursive(blk, f"blocks[{idx}]({color})")
            if cf_hit:
                errors.append(("FORBIDDEN_UNICODE_IN_CONTROL", cf_hit))

        if color == "DATA":
            did = blk.get("data_id")
            if not isinstance(did, str) or not did.strip():
                errors.append(("INVALID_DATA_ID", f"blocks[{idx}] DATA sem data_id"))
                continue
            if did in data_index:
                errors.append(("DUPLICATE_DATA_ID", f"data_id duplicado: {did!r}"))
                continue
            dsha = str(blk.get("data_sha256", "")).lower()
            real_sha = compute_data_sha256(blk.get("content"))
            if not _HEX64_RE.match(dsha) or dsha != real_sha:
                errors.append(("DATA_SHA256_MISMATCH", f"DATA '{did}' com data_sha256 inconsistente"))
                continue
            data_index[did] = blk

        elif color == "CAP":
            cid = blk.get("cap_id")
            if not isinstance(cid, str) or not cid.strip():
                errors.append(("INVALID_CAP_ID", f"blocks[{idx}] CAP sem cap_id"))
                continue
            fs_scope = blk.get("fs_scope")
            allow = blk.get("cmd_allowlist")
            if not isinstance(fs_scope, list) or not all(isinstance(x, str) for x in fs_scope):
                errors.append(("INVALID_CAP_FS_SCOPE", f"CAP '{cid}' fs_scope deve ser list[str]"))
            if not isinstance(allow, list) or not all(isinstance(x, str) for x in allow):
                errors.append(("INVALID_CAP_ALLOWLIST", f"CAP '{cid}' cmd_allowlist deve ser list[str]"))
            else:
                for cmd_name in allow:
                    if _normalize_exe_name(cmd_name) in _FORBIDDEN_SHELL_EXECUTABLES:
                        errors.append(("SHELL_WRAPPER_FORBIDDEN", f"CAP '{cid}' tenta liberar shell {cmd_name!r}"))
            bb = blk.get("boil_budget")
            if bb is not None:
                if not isinstance(bb, dict):
                    errors.append(("INVALID_CAP_BUDGET", f"CAP '{cid}' boil_budget deve ser dict"))
                else:
                    for bk, bv in bb.items():
                        if not _is_finite_number(bv) or float(bv) <= 0:
                            errors.append(("INVALID_CAP_BUDGET", f"CAP '{cid}' boil_budget.{bk} deve ser finito > 0"))
            cap_index[cid] = blk

    # 3) Segunda passada: validar GATE e EXEC (EndorseReceipts + anti-shell + allowlist)
    endorsed_refs = 0
    all_cap_allowlist: Optional[set[str]] = None
    if cap_index:
        all_cap_allowlist = set()
        for cblk in cap_index.values():
            for c in cblk.get("cmd_allowlist") or []:
                if isinstance(c, str):
                    all_cap_allowlist.add(_normalize_exe_name(c))

    for idx, blk in enumerate(blocks):
        if not isinstance(blk, dict):
            continue
        color = blk.get("color")

        if color == "GATE":
            gid = blk.get("gate_id")
            if not isinstance(gid, str) or not gid.strip():
                errors.append(("INVALID_GATE_ID", f"blocks[{idx}] GATE sem gate_id"))
            inv = blk.get("invariant")
            if not isinstance(inv, str) or not inv.strip():
                errors.append(("INVALID_GATE_INVARIANT", f"blocks[{idx}] GATE sem invariant"))
            et = blk.get("expected_truth", "TRUE")
            if et not in VALID_TRUTH_VALUES:
                errors.append(("INVALID_GATE_TRUTH", f"GATE '{gid}' expected_truth invalido: {et!r}"))
            if "evaluated_truth" in blk and blk["evaluated_truth"] not in VALID_TRUTH_VALUES:
                errors.append(("INVALID_GATE_TRUTH", f"GATE '{gid}' evaluated_truth invalido"))
            endorsed_refs += _scan_gate_args(blk.get("args", {}), data_index, keyring, f"GATE[{gid}].args", errors)

        elif color == "EXEC":
            eid = blk.get("exec_id")
            if not isinstance(eid, str) or not eid.strip():
                errors.append(("INVALID_EXEC_ID", f"blocks[{idx}] EXEC sem exec_id"))
            argv = blk.get("argv")
            if not isinstance(argv, list) or len(argv) == 0:
                errors.append(("EXEC_ARGV_NOT_LIST", f"EXEC '{eid}' exige argv: list nao vazia (strings soltas proibidas)"))
                continue

            # argv[0] deve ser string literal (nunca vindo de DATA)
            arg0 = argv[0]
            if not isinstance(arg0, str) or not arg0.strip():
                errors.append(("EXEC_INVALID_EXECUTABLE", f"EXEC '{eid}' argv[0] deve ser string literal nao vazia"))
                continue

            if _SHELL_META_RE.search(arg0) or " " in arg0.strip():
                errors.append(("SHELL_WRAPPER_FORBIDDEN", f"EXEC '{eid}' argv[0] contem espaco ou metacaracter de shell: {arg0!r}"))
            exe_norm = _normalize_exe_name(arg0)
            if exe_norm in _FORBIDDEN_SHELL_EXECUTABLES:
                errors.append(("SHELL_WRAPPER_FORBIDDEN", f"EXEC '{eid}' tenta invocar shell proibido: {arg0!r}"))

            # Checa CAP allowlist se existir
            cap_id = blk.get("cap_id")
            if cap_id is not None:
                if cap_id not in cap_index:
                    errors.append(("UNKNOWN_CAP_REF", f"EXEC '{eid}' referencia cap_id inexistente: {cap_id!r}"))
                elif strict_cap_allowlist:
                    allowed = {_normalize_exe_name(c) for c in cap_index[cap_id].get("cmd_allowlist", []) if isinstance(c, str)}
                    if exe_norm not in allowed:
                        errors.append(("CAP_CMD_NOT_ALLOWED", f"EXEC '{eid}' comando {exe_norm!r} fora da allowlist de CAP '{cap_id}'"))
            elif strict_cap_allowlist and all_cap_allowlist is not None:
                if exe_norm not in all_cap_allowlist:
                    errors.append(("CAP_CMD_NOT_ALLOWED", f"EXEC '{eid}' comando {exe_norm!r} fora da allowlist CAP do programa"))

            # Validar cada argumento de argv[1:]
            for a_idx, arg in enumerate(argv[1:], start=1):
                if isinstance(arg, str):
                    if _SHELL_META_RE.search(arg) or _SHELL_WRAPPER_FLAG_RE.search(arg):
                        errors.append(("SHELL_META_FORBIDDEN", f"EXEC '{eid}' argv[{a_idx}] contem metacaracter/wrapper de shell"))
                elif isinstance(arg, dict):
                    if arg.get("color") == "DATA":
                        errors.append(("UNENDORSED_DATA_PROMOTION", f"EXEC '{eid}' argv[{a_idx}] recebeu bloco DATA bruto sem EndorseReceipt"))
                        continue
                    if "$data_ref" not in arg:
                        errors.append(("INVALID_EXEC_ARG_TYPE", f"EXEC '{eid}' argv[{a_idx}] dict sem $data_ref"))
                        continue
                    ok, code, msg, dblk = _validate_data_ref_obj(arg, data_index, keyring, f"EXEC[{eid}].argv[{a_idx}]")
                    if not ok:
                        errors.append((code or "INVALID_DATA_REF", msg))
                    else:
                        endorsed_refs += 1
                        # Mesmo apos EndorseReceipt, o valor promovido para EXEC nao pode carregar shell meta ou Cf
                        assert dblk is not None
                        content_str = dblk["content"] if isinstance(dblk["content"], str) else json.dumps(dblk["content"], ensure_ascii=False)
                        cf_hit = _has_forbidden_unicode(content_str)
                        if cf_hit:
                            errors.append(("FORBIDDEN_UNICODE_IN_PROMOTED_DATA", f"EXEC '{eid}' argv[{a_idx}] DATA promovido contem {cf_hit}"))
                        elif _SHELL_META_RE.search(content_str) or _SHELL_WRAPPER_FLAG_RE.search(content_str):
                            errors.append(("SHELL_META_FORBIDDEN", f"EXEC '{eid}' argv[{a_idx}] DATA promovido contem metacaracter/wrapper de shell"))
                else:
                    errors.append(("INVALID_EXEC_ARG_TYPE", f"EXEC '{eid}' argv[{a_idx}] tipo invalido: {type(arg).__name__}"))

    if errors:
        return {
            "valid": False,
            "error_code": errors[0][0],
            "errors": [f"{c}: {m}" for c, m in errors],
            "stats": {
                "blocks": len(blocks),
                "caps": counts["CAP"],
                "gates": counts["GATE"],
                "execs": counts["EXEC"],
                "data": counts["DATA"],
                "endorsed_refs": endorsed_refs,
            },
        }

    return {
        "valid": True,
        "error_code": None,
        "errors": [],
        "stats": {
            "blocks": len(blocks),
            "caps": counts["CAP"],
            "gates": counts["GATE"],
            "execs": counts["EXEC"],
            "data": counts["DATA"],
            "endorsed_refs": endorsed_refs,
        },
    }


def assert_valid_colored_program(
    program: Any,
    keyring: NodeKeyring,
    *,
    strict_cap_allowlist: bool = True,
) -> dict[str, Any]:
    """Wrapper fail-closed que levanta ColoredIRError se o programa for invalido."""
    res = verify_colored_program(program, keyring, strict_cap_allowlist=strict_cap_allowlist)
    if not res["valid"]:
        raise ColoredIRError(res["error_code"] or "PROGRAM_INVALID", "; ".join(res["errors"]))
    return res
