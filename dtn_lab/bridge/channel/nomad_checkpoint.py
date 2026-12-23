#!/usr/bin/env python3
"""nomad_checkpoint.py - Checkpoint Portavel estilo GOMscript (v1).

Inspirado nos "agentes nomades" do GOMscript (1998, IBM): um trabalho comeca em um no
(ex.: night-box no Linux), congela plano + cursor + estado vivo + hashes de evidencias
num pacote assinado com HMAC-SHA256 por no, viaja pelo canal DTN ou arquivo .nomad.json,
descongela no outro no (ex.: agy-junon no Windows) com verificacao fail-closed e anti-replay
persistente em disco, avanca o passo e volta para o no de origem.

Python 3.13 stdlib apenas. 100% cross-platform (Linux + Windows).
"""
from __future__ import annotations

import copy
import json
import math
import secrets
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from night_agy_channel import (
    Channel,
    ChannelError,
    DEFAULT_MAX_FUTURE_MS,
    FileLock,
    MAX_HLC_LOGICAL,
    NodeKeyring,
    SIG_ALG,
    _strings,
    assert_json_finite,
    canonical_payload_hash,
    find_non_finite,
    has_live_eicar,
    loads_strict_json,
    scan_secrets,
    write_json_atomic,
)

NOMAD_SCHEMA = "nomad-checkpoint/v1"
NOMAD_SIG_DOMAIN = "nomad-checkpoint/node-sig/v1"
DEFAULT_CHECKPOINT_TTL_MS = 24 * 60 * 60 * 1000
SEEN_STORE_MAX = 50_000
_VALID_STEP_STATUSES = frozenset({"pending", "in_progress", "done", "failed"})
_ENVELOPE_EXCLUDE = frozenset({"envelope_sha256", "sig_alg", "key_id", "node_sig"})
_REQUIRED_FIELDS = (
    "schema",
    "checkpoint_id",
    "source_node",
    "target_node",
    "task_goal",
    "plan_steps",
    "cursor_step",
    "state_kv",
    "evidence_hashes",
    "pending_invariants",
    "created_at_hlc",
    "ttl_ms",
    "nonce",
    "envelope_sha256",
    "sig_alg",
    "key_id",
    "node_sig",
)


class NomadError(Exception):
    pass


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _validate_plan_steps(plan_steps: Any) -> list[dict[str, Any]]:
    if not isinstance(plan_steps, list) or not plan_steps:
        raise NomadError("INVALID_PLAN_STEPS (precisa ser lista nao vazia)")
    out: list[dict[str, Any]] = []
    seen_step_ids: set[str] = set()
    for i, step in enumerate(plan_steps):
        if not isinstance(step, dict):
            raise NomadError(f"INVALID_PLAN_STEP index={i}")
        sid = step.get("step_id")
        name = step.get("name")
        status = step.get("status", "pending")
        if not isinstance(sid, str) or not sid.strip():
            raise NomadError(f"INVALID_STEP_ID index={i}")
        if sid in seen_step_ids:
            raise NomadError(f"DUPLICATE_STEP_ID {sid!r}")
        seen_step_ids.add(sid)
        if not isinstance(name, str) or not name.strip():
            raise NomadError(f"INVALID_STEP_NAME index={i}")
        if status not in _VALID_STEP_STATUSES:
            raise NomadError(f"INVALID_STEP_STATUS {status!r}")
        out.append(copy.deepcopy(step))
    return out


def _validate_hlc(hlc: Any) -> dict[str, Any]:
    if not isinstance(hlc, dict):
        raise NomadError("HLC_MALFORMED")
    pt_ms = hlc.get("pt_ms")
    logical = hlc.get("logical")
    node_id = hlc.get("node_id")
    # v1.2.2 V12-AUD-2: mesmos limites do HLC.observe() da v1.2.1 (pt_ms > 0 e 0 <= logical <= MAX_HLC_LOGICAL)
    if not _is_strict_int(pt_ms) or pt_ms <= 0:
        raise NomadError(f"HLC_MALFORMED (pt_ms={pt_ms!r}; precisa ser int > 0)")
    if not _is_strict_int(logical) or logical < 0 or logical > MAX_HLC_LOGICAL:
        raise NomadError(
            f"HLC_MALFORMED (logical={logical!r}; precisa ser int em [0, {MAX_HLC_LOGICAL}])"
        )
    if not isinstance(node_id, str) or not node_id.strip():
        raise NomadError("HLC_MALFORMED (node_id)")
    return {"pt_ms": pt_ms, "logical": logical, "node_id": node_id}


def _scan_checkpoint_hazards(obj: Any) -> None:
    nf = find_non_finite(obj, "checkpoint")
    if nf:
        raise NomadError("NON_FINITE_VALUE (fail-closed): " + ", ".join(nf[:5]))
    raw = json.dumps(obj, sort_keys=True, ensure_ascii=False, allow_nan=False)
    combined = raw + "\n" + "\n".join(_strings(obj))
    if has_live_eicar(combined):
        raise NomadError("EICAR_LIVE_SIGNATURE (fail-closed)")
    sec = scan_secrets(combined)
    if sec:
        raise NomadError("SECRET_BLOCKED (fail-closed): " + ", ".join(sec))


def checkpoint_content_hash(cp_dict: dict[str, Any]) -> str:
    core = {
        "task_goal": cp_dict.get("task_goal"),
        "plan_steps": cp_dict.get("plan_steps"),
        "cursor_step": cp_dict.get("cursor_step"),
        "state_kv": cp_dict.get("state_kv"),
        "evidence_hashes": cp_dict.get("evidence_hashes"),
        "pending_invariants": cp_dict.get("pending_invariants"),
    }
    return canonical_payload_hash(core)


def checkpoint_envelope_sha256(cp_dict: dict[str, Any]) -> str:
    header = {k: v for k, v in cp_dict.items() if k not in _ENVELOPE_EXCLUDE}
    return canonical_payload_hash(header)


class SeenCheckpointStore:
    """Anti-replay persistente em disco (sobrevive a restart do processo).
    Registra checkpoint_id e nonce usados com lock exclusivo cross-platform."""

    def __init__(self, path: Path | str, max_entries: int = SEEN_STORE_MAX) -> None:
        self.path = Path(path)
        self.lock_path = self.path.with_suffix(self.path.suffix + ".lock")
        self.max_entries = int(max_entries)

    def _load(self) -> dict[str, Any]:
        if not self.path.exists():
            return {"schema": "nomad-seen-store/v1", "checkpoint_ids": [], "nonces": []}
        data = loads_strict_json(self.path.read_text(encoding="utf-8-sig"))
        if not isinstance(data, dict):
            raise NomadError("CORRUPT_SEEN_STORE")
        data.setdefault("schema", "nomad-seen-store/v1")
        data.setdefault("checkpoint_ids", [])
        data.setdefault("nonces", [])
        return data

    def has_seen(self, checkpoint_id: str, nonce: str) -> bool:
        with FileLock(self.lock_path):
            st = self._load()
            return checkpoint_id in set(st["checkpoint_ids"]) or nonce in set(st["nonces"])

    def check_and_mark(self, checkpoint_id: str, nonce: str, now_ms: Optional[int] = None) -> bool:
        """Retorna True e persiste em disco se nunca visto; False se replay (id ou nonce ja usado)."""
        if not isinstance(checkpoint_id, str) or not checkpoint_id or not isinstance(nonce, str) or not nonce:
            raise NomadError("INVALID_REPLAY_KEYS")
        with FileLock(self.lock_path):
            st = self._load()
            cids: list[str] = list(st["checkpoint_ids"])
            nonces: list[str] = list(st["nonces"])
            if checkpoint_id in set(cids) or nonce in set(nonces):
                return False
            cids.append(checkpoint_id)
            nonces.append(nonce)
            st["checkpoint_ids"] = cids[-self.max_entries:]
            st["nonces"] = nonces[-self.max_entries:]
            st["updated_at_ms"] = int(time.time() * 1000) if now_ms is None else int(now_ms)
            write_json_atomic(self.path, st)
            return True


@dataclass
class NomadCheckpoint:
    schema: str
    checkpoint_id: str
    source_node: str
    target_node: str
    task_goal: str
    plan_steps: list[dict[str, Any]]
    cursor_step: int
    state_kv: dict[str, Any]
    evidence_hashes: dict[str, str] = field(default_factory=dict)
    pending_invariants: list[str] = field(default_factory=list)
    created_at_hlc: dict[str, Any] = field(default_factory=dict)
    ttl_ms: int = DEFAULT_CHECKPOINT_TTL_MS
    nonce: str = ""
    envelope_sha256: str = ""
    sig_alg: str = SIG_ALG
    key_id: str = ""
    node_sig: str = ""
    colored_ir: Optional[dict[str, Any]] = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "schema": self.schema,
            "checkpoint_id": self.checkpoint_id,
            "source_node": self.source_node,
            "target_node": self.target_node,
            "task_goal": self.task_goal,
            "plan_steps": copy.deepcopy(self.plan_steps),
            "cursor_step": self.cursor_step,
            "state_kv": copy.deepcopy(self.state_kv),
            "evidence_hashes": copy.deepcopy(self.evidence_hashes),
            "pending_invariants": list(self.pending_invariants),
            "created_at_hlc": copy.deepcopy(self.created_at_hlc),
            "ttl_ms": self.ttl_ms,
            "nonce": self.nonce,
            "envelope_sha256": self.envelope_sha256,
            "sig_alg": self.sig_alg,
            "key_id": self.key_id,
            "node_sig": self.node_sig,
        }
        if self.colored_ir is not None:
            out["colored_ir"] = copy.deepcopy(self.colored_ir)
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "NomadCheckpoint":
        return cls(
            schema=data["schema"],
            checkpoint_id=data["checkpoint_id"],
            source_node=data["source_node"],
            target_node=data["target_node"],
            task_goal=data["task_goal"],
            plan_steps=copy.deepcopy(data["plan_steps"]),
            cursor_step=data["cursor_step"],
            state_kv=copy.deepcopy(data["state_kv"]),
            evidence_hashes=copy.deepcopy(data["evidence_hashes"]),
            pending_invariants=list(data["pending_invariants"]),
            created_at_hlc=copy.deepcopy(data["created_at_hlc"]),
            ttl_ms=data["ttl_ms"],
            nonce=data["nonce"],
            envelope_sha256=data["envelope_sha256"],
            sig_alg=data["sig_alg"],
            key_id=data["key_id"],
            node_sig=data["node_sig"],
            colored_ir=copy.deepcopy(data["colored_ir"]) if data.get("colored_ir") is not None else None,
        )


def freeze(
    *,
    source_node: str,
    target_node: str,
    task_goal: str,
    plan_steps: list[dict[str, Any]],
    cursor_step: int,
    state_kv: dict[str, Any],
    keyring: NodeKeyring,
    evidence_hashes: Optional[dict[str, str]] = None,
    pending_invariants: Optional[list[str]] = None,
    created_at_hlc: Optional[dict[str, Any]] = None,
    ttl_ms: int = DEFAULT_CHECKPOINT_TTL_MS,
    checkpoint_id: Optional[str] = None,
    nonce: Optional[str] = None,
    key_id: Optional[str] = None,
    now_ms: Optional[int] = None,
    out_path: Optional[Path | str] = None,
    colored_ir: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Congela estado vivo + plano em um NomadCheckpoint assinado (fail-closed)."""
    if not isinstance(source_node, str) or not source_node.strip():
        raise NomadError("INVALID_SOURCE_NODE")
    if not isinstance(target_node, str) or not target_node.strip():
        raise NomadError("INVALID_TARGET_NODE")
    if not isinstance(task_goal, str) or not task_goal.strip():
        raise NomadError("INVALID_TASK_GOAL")
    if not isinstance(state_kv, dict):
        raise NomadError("STATE_KV_MUST_BE_DICT")
    if not _is_strict_int(ttl_ms) or ttl_ms <= 0:
        raise NomadError("INVALID_TTL_MS (precisa ser int finito > 0)")
    steps = _validate_plan_steps(plan_steps)
    if not _is_strict_int(cursor_step) or cursor_step < 0 or cursor_step > len(steps):
        raise NomadError(f"INVALID_CURSOR_STEP {cursor_step!r} (0..{len(steps)})")

    ev_hashes = copy.deepcopy(evidence_hashes) if evidence_hashes is not None else {}
    if not isinstance(ev_hashes, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in ev_hashes.items()):
        raise NomadError("INVALID_EVIDENCE_HASHES")

    invariants = list(pending_invariants) if pending_invariants is not None else []
    if not all(isinstance(x, str) for x in invariants):
        raise NomadError("INVALID_PENDING_INVARIANTS")

    now = int(time.time() * 1000) if now_ms is None else int(now_ms)
    if created_at_hlc is None:
        hlc = _validate_hlc({"pt_ms": now, "logical": 0, "node_id": source_node})
    else:
        hlc = _validate_hlc(created_at_hlc)

    cp_id = checkpoint_id or f"nomad-{now}-{uuid.uuid4().hex[:10]}"
    cp_nonce = nonce or secrets.token_hex(16)

    cp: dict[str, Any] = {
        "schema": NOMAD_SCHEMA,
        "checkpoint_id": cp_id,
        "source_node": source_node,
        "target_node": target_node,
        "task_goal": task_goal,
        "plan_steps": steps,
        "cursor_step": cursor_step,
        "state_kv": copy.deepcopy(state_kv),
        "evidence_hashes": ev_hashes,
        "pending_invariants": invariants,
        "created_at_hlc": hlc,
        "ttl_ms": ttl_ms,
        "nonce": cp_nonce,
    }

    if colored_ir is not None:
        from colored_ir import verify_colored_program
        ir_res = verify_colored_program(colored_ir, keyring)
        if not ir_res["valid"]:
            raise NomadError(f"COLORED_IR_INVALID: {ir_res['error_code']}: " + "; ".join(ir_res["errors"]))
        cp["colored_ir"] = copy.deepcopy(colored_ir)

    # Fail-closed: zero NaN/Inf + zero segredos/EICAR em qualquer nivel
    _scan_checkpoint_hazards(cp)

    env_hash = checkpoint_envelope_sha256(cp)
    content_hash = checkpoint_content_hash(cp)
    try:
        kid, sig = keyring.sign_digest(
            source_node,
            env_hash,
            content_hash,
            key_id=key_id,
            domain=NOMAD_SIG_DOMAIN,
        )
    except ChannelError as e:
        raise NomadError(f"SIGNING_FAILED: {e}") from e

    cp["envelope_sha256"] = env_hash
    cp["sig_alg"] = SIG_ALG
    cp["key_id"] = kid
    cp["node_sig"] = sig

    if out_path is not None:
        write_json_atomic(Path(out_path), cp)

    return cp


def freeze_to_channel(
    channel: Channel,
    *,
    target_node: str,
    task_goal: str,
    plan_steps: list[dict[str, Any]],
    cursor_step: int,
    state_kv: dict[str, Any],
    keyring: NodeKeyring,
    thread_id: str = "nomad",
    evidence_hashes: Optional[dict[str, str]] = None,
    pending_invariants: Optional[list[str]] = None,
    ttl_ms: int = DEFAULT_CHECKPOINT_TTL_MS,
    key_id: Optional[str] = None,
    now_ms: Optional[int] = None,
    out_path: Optional[Path] = None,
    colored_ir: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Congela um NomadCheckpoint e o emite dentro de um envelope DTN assinado kind='nomad_checkpoint'."""
    cp = freeze(
        source_node=channel.node_id,
        target_node=target_node,
        task_goal=task_goal,
        plan_steps=plan_steps,
        cursor_step=cursor_step,
        state_kv=state_kv,
        keyring=keyring,
        evidence_hashes=evidence_hashes,
        pending_invariants=pending_invariants,
        ttl_ms=ttl_ms,
        key_id=key_id,
        now_ms=now_ms,
        colored_ir=colored_ir,
    )
    payload = {
        "text": f"nomad_checkpoint {cp['checkpoint_id']} step={cursor_step} goal={task_goal}",
        "nomad_checkpoint": cp,
    }
    return channel.emit(
        payload,
        thread_id=thread_id,
        kind="nomad_checkpoint",
        recipient=target_node,
        out_path=out_path,
        now_ms=now_ms,
        keyring=keyring,
        key_id=key_id,
    )


def thaw(
    bundle: dict[str, Any] | Path | str,
    keyring: NodeKeyring,
    target_node: str,
    seen_store: SeenCheckpointStore,
    now_ms: Optional[int] = None,
    max_future_ms: int = DEFAULT_MAX_FUTURE_MS,
) -> NomadCheckpoint:
    """Descongela e valida um NomadCheckpoint (arquivo .nomad.json, dict ou envelope DTN) em modo fail-closed."""
    if isinstance(bundle, (Path, str)):
        p = Path(bundle)
        if not p.exists():
            raise NomadError(f"CHECKPOINT_FILE_NOT_FOUND {p}")
        try:
            raw_obj = loads_strict_json(p.read_text(encoding="utf-8-sig"))
        except (json.JSONDecodeError, ValueError) as e:
            raise NomadError(f"CHECKPOINT_PARSE_ERROR: {e}") from e
    elif isinstance(bundle, dict):
        raw_obj = bundle
    else:
        raise NomadError("INVALID_BUNDLE_TYPE")

    if not isinstance(raw_obj, dict):
        raise NomadError("CHECKPOINT_NOT_AN_OBJECT")

    # Se veio embrulhado em envelope DTN kind="nomad_checkpoint", valida o envelope externo tambem
    if raw_obj.get("schema") == "agy-dtn-bridge-bundle/1.0" and raw_obj.get("kind") == "nomad_checkpoint":
        tmp_ch = Channel(node_id=target_node, keyring=keyring, require_signature=True, max_future_ms=max_future_ms)
        vres = tmp_ch.validate_record(raw_obj, now_ms=now_ms, keyring=keyring, require_signature=True)
        if not vres["valid"]:
            raise NomadError("OUTER_DTN_INVALID: " + "; ".join(vres["errors"]))
        inner = (raw_obj.get("payload") or {}).get("nomad_checkpoint")
        if not isinstance(inner, dict):
            raise NomadError("MISSING_INNER_NOMAD_CHECKPOINT")
        if inner.get("source_node") != raw_obj.get("sender"):
            raise NomadError("OUTER_SENDER_MISMATCH")
        cp_obj = inner
    else:
        cp_obj = raw_obj

    missing = [k for k in _REQUIRED_FIELDS if k not in cp_obj]
    if missing:
        raise NomadError(f"MISSING_FIELDS {missing}")
    if cp_obj.get("schema") != NOMAD_SCHEMA:
        raise NomadError(f"SCHEMA_MISMATCH {cp_obj.get('schema')!r}")

    # Fail-closed: NaN/Inf + segredos/EICAR
    _scan_checkpoint_hazards(cp_obj)

    if cp_obj.get("sig_alg") != SIG_ALG:
        raise NomadError(f"UNSUPPORTED_SIG_ALG {cp_obj.get('sig_alg')!r}")

    if not isinstance(cp_obj.get("state_kv"), dict):
        raise NomadError("STATE_KV_MUST_BE_DICT")
    steps = _validate_plan_steps(cp_obj.get("plan_steps"))
    cursor = cp_obj.get("cursor_step")
    if not _is_strict_int(cursor) or cursor < 0 or cursor > len(steps):
        raise NomadError(f"INVALID_CURSOR_STEP {cursor!r}")
    ttl_ms = cp_obj.get("ttl_ms")
    if not _is_strict_int(ttl_ms) or ttl_ms <= 0:
        raise NomadError(f"INVALID_TTL_MS {ttl_ms!r}")
    hlc = _validate_hlc(cp_obj.get("created_at_hlc"))

    # Integridade do envelope
    computed_env_hash = checkpoint_envelope_sha256(cp_obj)
    if str(cp_obj.get("envelope_sha256", "")).lower() != computed_env_hash:
        raise NomadError("ENVELOPE_SHA256_MISMATCH")

    # Assinatura criptografica do source_node (fail-closed)
    content_hash = checkpoint_content_hash(cp_obj)
    ok_sig, why_sig = keyring.verify_digest(
        str(cp_obj.get("source_node", "")),
        str(cp_obj.get("key_id", "")),
        str(cp_obj.get("node_sig", "")),
        computed_env_hash,
        content_hash,
        domain=NOMAD_SIG_DOMAIN,
    )
    if not ok_sig:
        raise NomadError(f"NODE_SIG_INVALID ({why_sig})")

    # Destinatario correto
    if cp_obj.get("target_node") != target_node:
        raise NomadError(f"TARGET_NODE_MISMATCH (expected={target_node!r} got={cp_obj.get('target_node')!r})")

    # Relogio / TTL
    now = int(time.time() * 1000) if now_ms is None else int(now_ms)
    drift = hlc["pt_ms"] - now
    if drift > max_future_ms:
        raise NomadError(f"REJECTED_FUTURE_JUMP (drift={drift}ms > max={max_future_ms}ms)")
    age_ms = now - hlc["pt_ms"]
    if age_ms > ttl_ms:
        raise NomadError(f"TTL_EXPIRED (age_ms={age_ms} > ttl_ms={ttl_ms})")

    # Colored-IR v2 opcional: se presente, valida fail-closed antes de marcar replay
    if cp_obj.get("colored_ir") is not None:
        from colored_ir import verify_colored_program
        ir_res = verify_colored_program(cp_obj["colored_ir"], keyring)
        if not ir_res["valid"]:
            raise NomadError(f"COLORED_IR_INVALID: {ir_res['error_code']}: " + "; ".join(ir_res["errors"]))

    # Anti-replay persistente em disco (somente apos todas as validacoes passarem)
    cp_id = str(cp_obj["checkpoint_id"])
    cp_nonce = str(cp_obj["nonce"])
    if not seen_store.check_and_mark(cp_id, cp_nonce, now_ms=now):
        raise NomadError(f"REPLAY_DETECTED (checkpoint_id={cp_id!r}, nonce={cp_nonce[:12]}...)")

    return NomadCheckpoint.from_dict(cp_obj)


def advance_step(
    checkpoint: NomadCheckpoint | dict[str, Any],
    step_result: Any,
    evidence_hash: Optional[str] = None,
    *,
    evidence_key: Optional[str] = None,
    next_target_node: Optional[str] = None,
    state_updates: Optional[dict[str, Any]] = None,
) -> NomadCheckpoint:
    """Avanca o cursor de forma deterministica e prepara o checkpoint para o proximo freeze de volta."""
    cp = NomadCheckpoint.from_dict(checkpoint) if isinstance(checkpoint, dict) else copy.deepcopy(checkpoint)
    _scan_checkpoint_hazards({"step_result": step_result, "state_updates": state_updates or {}})

    if cp.cursor_step >= len(cp.plan_steps):
        raise NomadError(f"NO_REMAINING_STEPS (cursor={cp.cursor_step}, total={len(cp.plan_steps)})")

    step = cp.plan_steps[cp.cursor_step]
    step["status"] = "done"
    step["result"] = copy.deepcopy(step_result)
    step["completed_by"] = cp.target_node

    if evidence_hash is not None:
        if not isinstance(evidence_hash, str) or not evidence_hash.strip():
            raise NomadError("INVALID_EVIDENCE_HASH")
        ev_key = evidence_key or str(step["step_id"])
        cp.evidence_hashes[ev_key] = evidence_hash

    if state_updates:
        if not isinstance(state_updates, dict):
            raise NomadError("STATE_UPDATES_MUST_BE_DICT")
        cp.state_kv.update(copy.deepcopy(state_updates))

    cp.cursor_step += 1
    if cp.cursor_step < len(cp.plan_steps) and cp.plan_steps[cp.cursor_step].get("status") == "pending":
        cp.plan_steps[cp.cursor_step]["status"] = "in_progress"

    # Prepara ping-pong: o no atual (target_node) vira o novo source_node
    old_source = cp.source_node
    cp.source_node = cp.target_node
    cp.target_node = next_target_node or old_source
    # Limpa campos criptograficos antigos para forcar novo freeze/assinatura
    cp.checkpoint_id = ""
    cp.nonce = ""
    cp.envelope_sha256 = ""
    cp.key_id = ""
    cp.node_sig = ""
    return cp


def freeze_from_checkpoint(
    checkpoint: NomadCheckpoint,
    keyring: NodeKeyring,
    *,
    ttl_ms: Optional[int] = None,
    key_id: Optional[str] = None,
    now_ms: Optional[int] = None,
    out_path: Optional[Path | str] = None,
) -> dict[str, Any]:
    """Helper ergonomico para recongelar um NomadCheckpoint retornado por advance_step."""
    return freeze(
        source_node=checkpoint.source_node,
        target_node=checkpoint.target_node,
        task_goal=checkpoint.task_goal,
        plan_steps=checkpoint.plan_steps,
        cursor_step=checkpoint.cursor_step,
        state_kv=checkpoint.state_kv,
        keyring=keyring,
        evidence_hashes=checkpoint.evidence_hashes,
        pending_invariants=checkpoint.pending_invariants,
        ttl_ms=ttl_ms if ttl_ms is not None else checkpoint.ttl_ms,
        key_id=key_id,
        now_ms=now_ms,
        out_path=out_path,
        colored_ir=checkpoint.colored_ir,
    )
