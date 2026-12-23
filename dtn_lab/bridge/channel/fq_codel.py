#!/usr/bin/env python3
"""fq_codel.py - Implementacao RFC 8290 (FQ-CoDel) com semantica Colored-IR para a ponte night-agy-channel.

Etapa 3 do Colored Nomad v2.0 (Night <-> Antigravity):
- Flow Queuing (DRR - Deficit Round Robin) com filas new_flows e old_flows e quantum configuravel:
  fluxos esparsos (envelopes de controle CAP/GATE ou mensagens curtas) passam com latencia minima
  mesmo sob rajada pesada ("elephant flow") de centenas de envelopes DATA.
- Classificacao deterministica por fluxo (lane, color, flow_key) via SHA-256 truncado (NUNCA hash()
  do Python que depende de PYTHONHASHSEED) -> bit-a-bit identico entre Linux e Windows.
- CoDel AQM (Controlled Delay, RFC 8290): rastreia sojourn_time com clock_fn injetavel, target_ms,
  interval_ms, first_above_time, estado dropping, count e lei inversa da raiz quadrada:
  drop_next = t + interval_ms / sqrt(count).
- Semantica de seguranca Colored-IR:
  * CAP e GATE sao drop-protected: NUNCA descartados silenciosamente pelo AQM. Se a fila atingir
    limite fisico com 100% de itens protegidos, retorna recibo explicito BACKPRESSURE_PROTECTED (DEFER).
  * DATA (e EXEC nao-protegido) sofrem AQM controlado gerando recibo estruturado AQMReceipt
    (DROPPED_AQM / DEFERRED com sojourn_ms e motivo) - zero perda silenciosa.

100% Python 3.13 stdlib, 0 dependencias externas, 0 tokens de LLM, Bi-OS (Linux + Windows).
"""
from __future__ import annotations

import hashlib
import json
import math
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Optional

VERSION = "1.4.0"

PROTECTED_COLORS = frozenset({"CAP", "GATE"})
VALID_COLORS = frozenset({"CAP", "GATE", "EXEC", "DATA", "DATA_RE_DUMP"})


def _default_clock_ms() -> float:
    return time.monotonic() * 1000.0


def _assert_finite_nonneg(val: float, name: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"{name} must be a finite number")
    fv = float(val)
    if not math.isfinite(fv) or fv < 0.0:
        raise ValueError(f"{name} must be finite and >= 0 (got {val!r})")
    return fv


def flow_bucket(lane: str, color: str, flow_key: str, num_flows: int) -> int:
    """Hash deterministico SHA-256 truncado (independe de PYTHONHASHSEED e OS)."""
    if num_flows <= 0:
        raise ValueError("num_flows must be > 0")
    raw = f"{lane}|{color.upper()}|{flow_key}".encode("utf-8")
    digest = hashlib.sha256(raw).digest()
    return int.from_bytes(digest[:8], "big") % num_flows


@dataclass(frozen=True)
class QueuedEnvelope:
    envelope_id: str
    lane: str
    color: str
    flow_key: str
    size_bytes: int
    enqueued_at_ms: float
    flow_id: int
    payload_sha256: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class AQMReceipt:
    status: str  # "DROPPED_AQM" | "BACKPRESSURE_PROTECTED" | "DEFERRED"
    action: str  # "DROP" | "DEFER"
    reason: str
    envelope_id: str
    color: str
    lane: str
    flow_id: int
    sojourn_ms: float
    at_ms: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "action": self.action,
            "reason": self.reason,
            "envelope_id": self.envelope_id,
            "color": self.color,
            "lane": self.lane,
            "flow_id": self.flow_id,
            "sojourn_ms": round(self.sojourn_ms, 4),
            "at_ms": round(self.at_ms, 4),
        }


@dataclass(frozen=True)
class EnqueueReceipt:
    accepted: bool
    status: str  # "ENQUEUED" | "BACKPRESSURE_PROTECTED" | "DROPPED_AQM"
    action: str  # "ALLOW" | "DEFER" | "DROP"
    envelope_id: str
    color: str
    flow_id: int
    queue_depth: int
    reason: str = ""
    evicted_receipt: Optional[AQMReceipt] = None

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "accepted": self.accepted,
            "status": self.status,
            "action": self.action,
            "envelope_id": self.envelope_id,
            "color": self.color,
            "flow_id": self.flow_id,
            "queue_depth": self.queue_depth,
            "reason": self.reason,
        }
        if self.evicted_receipt is not None:
            d["evicted_receipt"] = self.evicted_receipt.to_dict()
        return d


@dataclass(frozen=True)
class DequeueResult:
    envelope: QueuedEnvelope
    sojourn_ms: float
    dequeued_at_ms: float
    from_new_flow: bool
    protected_bypass: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "envelope_id": self.envelope.envelope_id,
            "lane": self.envelope.lane,
            "color": self.envelope.color,
            "flow_key": self.envelope.flow_key,
            "flow_id": self.envelope.flow_id,
            "size_bytes": self.envelope.size_bytes,
            "sojourn_ms": round(self.sojourn_ms, 4),
            "dequeued_at_ms": round(self.dequeued_at_ms, 4),
            "from_new_flow": self.from_new_flow,
            "protected_bypass": self.protected_bypass,
        }


@dataclass
class _FlowQueue:
    flow_id: int
    packets: deque[QueuedEnvelope] = field(default_factory=deque)
    bytes_in_queue: int = 0
    deficit: int = 0
    in_list: str = "none"  # "none" | "new" | "old"
    # Estado CoDel RFC 8290
    first_above_time_ms: Optional[float] = None
    drop_next_ms: float = 0.0
    count: int = 0
    last_count: int = 0
    dropping: bool = False


class FQCoDelScheduler:
    """Escalonador RFC 8290 FQ-CoDel com protecao Colored-IR (CAP/GATE) e clock injetavel."""

    def __init__(
        self,
        *,
        num_flows: int = 64,
        quantum: int = 1500,
        target_ms: float = 50.0,
        interval_ms: float = 100.0,
        max_queue_packets: int = 256,
        clock_fn: Optional[Callable[[], float]] = None,
    ) -> None:
        if num_flows <= 0:
            raise ValueError("num_flows must be > 0")
        if quantum <= 0:
            raise ValueError("quantum must be > 0")
        if max_queue_packets <= 0:
            raise ValueError("max_queue_packets must be > 0")
        self.num_flows = int(num_flows)
        self.quantum = int(quantum)
        self.target_ms = _assert_finite_nonneg(target_ms, "target_ms")
        self.interval_ms = _assert_finite_nonneg(interval_ms, "interval_ms")
        if self.interval_ms <= 0.0:
            raise ValueError("interval_ms must be > 0")
        self.max_queue_packets = int(max_queue_packets)
        self.clock_fn: Callable[[], float] = clock_fn or _default_clock_ms

        self._flows: list[_FlowQueue] = [_FlowQueue(flow_id=i) for i in range(self.num_flows)]
        self._new_flows: deque[int] = deque()
        self._old_flows: deque[int] = deque()

        self.total_packets: int = 0
        self.total_bytes: int = 0
        self.enqueued_count: int = 0
        self.dequeued_count: int = 0
        self.dropped_aqm_count: int = 0
        self.backpressure_protected_count: int = 0
        self.protected_bypass_count: int = 0
        self._receipts: list[AQMReceipt] = []

    def _now_ms(self, override_ms: Optional[float] = None) -> float:
        raw = self.clock_fn() if override_ms is None else override_ms
        return _assert_finite_nonneg(raw, "now_ms")

    def _control_law(self, t_ms: float, count: int) -> float:
        c = max(1, int(count))
        return t_ms + self.interval_ms / math.sqrt(float(c))

    def _find_fattest_unprotected_flow(self) -> Optional[_FlowQueue]:
        best: Optional[_FlowQueue] = None
        best_bytes = -1
        for q in self._flows:
            if not q.packets:
                continue
            # Verifica se existe algum item nao-protegido nesta fila
            if any(p.color not in PROTECTED_COLORS for p in q.packets):
                if q.bytes_in_queue > best_bytes:
                    best_bytes = q.bytes_in_queue
                    best = q
        return best

    def _evict_one_unprotected(self, q: _FlowQueue, now_ms: float, reason: str) -> Optional[AQMReceipt]:
        for idx, pkt in enumerate(q.packets):
            if pkt.color not in PROTECTED_COLORS:
                del q.packets[idx]
                q.bytes_in_queue -= pkt.size_bytes
                self.total_packets -= 1
                self.total_bytes -= pkt.size_bytes
                self.dropped_aqm_count += 1
                sojourn = max(0.0, now_ms - pkt.enqueued_at_ms)
                rec = AQMReceipt(
                    status="DROPPED_AQM",
                    action="DROP",
                    reason=reason,
                    envelope_id=pkt.envelope_id,
                    color=pkt.color,
                    lane=pkt.lane,
                    flow_id=q.flow_id,
                    sojourn_ms=sojourn,
                    at_ms=now_ms,
                )
                self._receipts.append(rec)
                return rec
        return None

    def enqueue(
        self,
        *,
        envelope_id: str,
        lane: str = "bridge",
        color: str = "DATA",
        flow_key: str = "default",
        size_bytes: int = 256,
        payload_sha256: str = "",
        metadata: Optional[Mapping[str, Any]] = None,
        now_ms: Optional[float] = None,
    ) -> EnqueueReceipt:
        norm_color = str(color).upper()
        if norm_color not in VALID_COLORS:
            raise ValueError(f"Invalid Colored-IR color: {color!r}")
        if isinstance(size_bytes, bool) or not isinstance(size_bytes, int) or size_bytes <= 0:
            raise ValueError(f"size_bytes must be a positive int (got {size_bytes!r})")

        ts = self._now_ms(now_ms)
        fid = flow_bucket(lane, norm_color, flow_key, self.num_flows)
        q = self._flows[fid]
        evicted: Optional[AQMReceipt] = None

        if self.total_packets >= self.max_queue_packets:
            fat = self._find_fattest_unprotected_flow()
            if norm_color in PROTECTED_COLORS:
                if fat is not None:
                    evicted = self._evict_one_unprotected(fat, ts, "OVERFLOW_EVICTED_FOR_PROTECTED")
                else:
                    self.backpressure_protected_count += 1
                    rec = AQMReceipt(
                        status="BACKPRESSURE_PROTECTED",
                        action="DEFER",
                        reason="PROTECTED_QUEUE_FULL_EXPLICIT_BACKPRESSURE",
                        envelope_id=envelope_id,
                        color=norm_color,
                        lane=lane,
                        flow_id=fid,
                        sojourn_ms=0.0,
                        at_ms=ts,
                    )
                    self._receipts.append(rec)
                    return EnqueueReceipt(
                        accepted=False,
                        status="BACKPRESSURE_PROTECTED",
                        action="DEFER",
                        envelope_id=envelope_id,
                        color=norm_color,
                        flow_id=fid,
                        queue_depth=self.total_packets,
                        reason=rec.reason,
                    )
            else:
                if fat is not None:
                    evicted = self._evict_one_unprotected(fat, ts, "QUEUE_LIMIT_FAT_FLOW")
                else:
                    # Todos os pacotes na fila sao protegidos: rejeita o DATA entrante com recibo estruturado
                    self.dropped_aqm_count += 1
                    rec = AQMReceipt(
                        status="DROPPED_AQM",
                        action="DROP",
                        reason="QUEUE_FULL_PROTECTED_ONLY",
                        envelope_id=envelope_id,
                        color=norm_color,
                        lane=lane,
                        flow_id=fid,
                        sojourn_ms=0.0,
                        at_ms=ts,
                    )
                    self._receipts.append(rec)
                    return EnqueueReceipt(
                        accepted=False,
                        status="DROPPED_AQM",
                        action="DROP",
                        envelope_id=envelope_id,
                        color=norm_color,
                        flow_id=fid,
                        queue_depth=self.total_packets,
                        reason=rec.reason,
                    )

        env = QueuedEnvelope(
            envelope_id=str(envelope_id),
            lane=str(lane),
            color=norm_color,
            flow_key=str(flow_key),
            size_bytes=size_bytes,
            enqueued_at_ms=ts,
            flow_id=fid,
            payload_sha256=str(payload_sha256),
            metadata=dict(metadata) if metadata else {},
        )
        q.packets.append(env)
        q.bytes_in_queue += size_bytes
        self.total_packets += 1
        self.total_bytes += size_bytes
        self.enqueued_count += 1

        if q.in_list == "none":
            q.deficit = self.quantum
            q.in_list = "new"
            self._new_flows.append(fid)

        return EnqueueReceipt(
            accepted=True,
            status="ENQUEUED",
            action="ALLOW",
            envelope_id=env.envelope_id,
            color=norm_color,
            flow_id=fid,
            queue_depth=self.total_packets,
            evicted_receipt=evicted,
        )

    def _pop_raw(self, q: _FlowQueue) -> Optional[QueuedEnvelope]:
        if not q.packets:
            return None
        pkt = q.packets.popleft()
        q.bytes_in_queue -= pkt.size_bytes
        self.total_packets -= 1
        self.total_bytes -= pkt.size_bytes
        return pkt

    def _record_codel_drop(self, q: _FlowQueue, pkt: QueuedEnvelope, sojourn_ms: float, now_ms: float) -> None:
        self.dropped_aqm_count += 1
        self._receipts.append(
            AQMReceipt(
                status="DROPPED_AQM",
                action="DROP",
                reason="CODEL_SOJOURN_EXCEEDED",
                envelope_id=pkt.envelope_id,
                color=pkt.color,
                lane=pkt.lane,
                flow_id=q.flow_id,
                sojourn_ms=sojourn_ms,
                at_ms=now_ms,
            )
        )

    def _should_drop(self, q: _FlowQueue, sojourn_ms: float, now_ms: float) -> bool:
        if sojourn_ms < self.target_ms:
            q.first_above_time_ms = None
            return False
        if q.first_above_time_ms is None:
            q.first_above_time_ms = now_ms + self.interval_ms
            return False
        return now_ms >= q.first_above_time_ms

    def _codel_dequeue(self, q: _FlowQueue, now_ms: float) -> Optional[tuple[QueuedEnvelope, float, bool]]:
        pkt = self._pop_raw(q)
        if pkt is None:
            q.first_above_time_ms = None
            q.dropping = False
            return None

        sojourn_ms = max(0.0, now_ms - pkt.enqueued_at_ms)

        # Semantica Colored-IR: CAP e GATE sao drop-protected (nunca dropados pelo AQM)
        if pkt.color in PROTECTED_COLORS:
            self.protected_bypass_count += 1
            return (pkt, sojourn_ms, True)

        ok_to_drop = self._should_drop(q, sojourn_ms, now_ms)

        if q.dropping:
            if not ok_to_drop:
                q.dropping = False
                return (pkt, sojourn_ms, False)
            while now_ms >= q.drop_next_ms and q.dropping:
                self._record_codel_drop(q, pkt, sojourn_ms, now_ms)
                q.count += 1
                q.drop_next_ms = self._control_law(q.drop_next_ms, q.count)
                pkt = self._pop_raw(q)
                if pkt is None:
                    q.dropping = False
                    return None
                sojourn_ms = max(0.0, now_ms - pkt.enqueued_at_ms)
                if pkt.color in PROTECTED_COLORS:
                    self.protected_bypass_count += 1
                    return (pkt, sojourn_ms, True)
                ok_to_drop = self._should_drop(q, sojourn_ms, now_ms)
                if not ok_to_drop:
                    q.dropping = False
                    return (pkt, sojourn_ms, False)
            return (pkt, sojourn_ms, False)

        if ok_to_drop:
            self._record_codel_drop(q, pkt, sojourn_ms, now_ms)
            q.dropping = True
            delta = q.count - q.last_count
            if delta > 1 and (now_ms - q.drop_next_ms) < 16.0 * self.interval_ms:
                q.count = delta
            else:
                q.count = 1
            q.last_count = q.count
            q.drop_next_ms = self._control_law(now_ms, q.count)

            pkt = self._pop_raw(q)
            if pkt is None:
                return None
            sojourn_ms = max(0.0, now_ms - pkt.enqueued_at_ms)
            if pkt.color in PROTECTED_COLORS:
                self.protected_bypass_count += 1
                return (pkt, sojourn_ms, True)
            return (pkt, sojourn_ms, False)

        return (pkt, sojourn_ms, False)

    def dequeue(self, *, now_ms: Optional[float] = None) -> Optional[DequeueResult]:
        ts = self._now_ms(now_ms)
        while self._new_flows or self._old_flows:
            if self._new_flows:
                from_new = True
                fid = self._new_flows[0]
            else:
                from_new = False
                fid = self._old_flows[0]

            q = self._flows[fid]
            if q.deficit <= 0:
                if from_new:
                    self._new_flows.popleft()
                else:
                    self._old_flows.popleft()
                q.deficit += self.quantum
                q.in_list = "old"
                self._old_flows.append(fid)
                continue

            res = self._codel_dequeue(q, ts)
            if res is None:
                # Fila ficou vazia
                if from_new:
                    self._new_flows.popleft()
                    # RFC 8290 §4.1: new_flow que esvazia vai para old_flows para evitar starvation
                    q.in_list = "old"
                    self._old_flows.append(fid)
                else:
                    self._old_flows.popleft()
                    q.in_list = "none"
                continue

            pkt, sojourn_ms, protected_bypass = res
            q.deficit -= pkt.size_bytes
            self.dequeued_count += 1
            return DequeueResult(
                envelope=pkt,
                sojourn_ms=sojourn_ms,
                dequeued_at_ms=ts,
                from_new_flow=from_new,
                protected_bypass=protected_bypass,
            )

        return None

    def drain_receipts(self) -> list[AQMReceipt]:
        out = list(self._receipts)
        self._receipts.clear()
        return out

    @property
    def receipts(self) -> tuple[AQMReceipt, ...]:
        return tuple(self._receipts)

    def flow_state(self, lane: str, color: str, flow_key: str) -> dict[str, Any]:
        fid = flow_bucket(lane, color, flow_key, self.num_flows)
        q = self._flows[fid]
        return {
            "flow_id": fid,
            "packets": len(q.packets),
            "bytes": q.bytes_in_queue,
            "in_list": q.in_list,
            "dropping": q.dropping,
            "count": q.count,
            "first_above_time_ms": q.first_above_time_ms,
        }

    def metrics(self) -> dict[str, Any]:
        total_out = self.dequeued_count + self.dropped_aqm_count
        drop_rate = (self.dropped_aqm_count / total_out) if total_out > 0 else 0.0
        return {
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "enqueued_count": self.enqueued_count,
            "dequeued_count": self.dequeued_count,
            "dropped_aqm_count": self.dropped_aqm_count,
            "backpressure_protected_count": self.backpressure_protected_count,
            "protected_bypass_count": self.protected_bypass_count,
            "drop_rate": round(drop_rate, 6),
            "active_new_flows": len(self._new_flows),
            "active_old_flows": len(self._old_flows),
            "pending_receipts": len(self._receipts),
        }


class BridgeScheduler:
    """Adaptador FQ-CoDel para envelopes DTN da ponte night-agy-channel."""

    def __init__(self, scheduler: Optional[FQCoDelScheduler] = None, **kwargs: Any) -> None:
        self.scheduler = scheduler or FQCoDelScheduler(**kwargs)

    def submit_envelope(
        self,
        envelope: Mapping[str, Any],
        *,
        color: Optional[str] = None,
        lane: str = "dtn-bridge",
        now_ms: Optional[float] = None,
    ) -> EnqueueReceipt:
        env_id = str(envelope.get("bundle_id") or envelope.get("envelope_id") or "env-unknown")
        norm_color = str(color or envelope.get("color") or "DATA").upper()
        flow_key = str(envelope.get("thread_id") or envelope.get("sender") or "main")
        raw_bytes = json.dumps(envelope, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        sha = hashlib.sha256(raw_bytes).hexdigest()
        return self.scheduler.enqueue(
            envelope_id=env_id,
            lane=lane,
            color=norm_color,
            flow_key=flow_key,
            size_bytes=max(1, len(raw_bytes)),
            payload_sha256=sha,
            now_ms=now_ms,
        )

    def next_envelope(self, *, now_ms: Optional[float] = None) -> Optional[DequeueResult]:
        return self.scheduler.dequeue(now_ms=now_ms)

    def drain_receipts(self) -> list[AQMReceipt]:
        return self.scheduler.drain_receipts()

    def metrics(self) -> dict[str, Any]:
        return self.scheduler.metrics()
