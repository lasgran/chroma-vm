"""CHROMA v0.2 — Pure-Python Windowed PPM-C Order-3 Oracle (Twin of Night's c_vm/ppmc.c)."""

from __future__ import annotations

import math
import unicodedata
from collections import Counter
from typing import Optional

from .isa import ChromaValue

# Clean default corpus matching normal bilingual telemetry/logs/code (zero external files needed)
DEFAULT_PPMC_CORPUS = (
    b"colored-nomad-etapa2-sync-ok verify_win verify_lnx night-box agy-junon "
    b"audit log report status ok pass channel healthy checkpoint state_sha256 "
    b"ok:agy-junon:verify_win(--,colored-nomad-etapa2-sync-ok) "
    b"ok:night-box:verify_lnx(--,ok:agy-junon:verify_win(--,colored-nomad-etapa2-sync-ok)) "
    b"Sistema operacional Bi-OS Linux Windows ponte DTN sincronizacao concluida com sucesso. "
    b"Nenhum segredo detectado no payload de auditoria. Todas as verificacoes passaram. "
    b"program audit_sync_v02 cap scope allow boil data endorse gate belief hop halt remember "
    b"2026-12-21T00:38:15Z INFO worker completed step 1 of 3 without errors duration_ms=42 "
    b"2026-12-21T00:39:01Z INFO diff_fuzzer parity check identical=true divergence_count=0 "
    b"hello world safe payload benign message test summary result count total items "
)

SECRET_PREFIXES = (
    "AKIA",
    "ASIA",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "AIza",
    "sk-",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "-----BEGIN",
)


class PPMCModel:
    """Deterministic Order-3 PPM-C (escape method C) model matching Night's c_vm/ppmc.c."""

    def __init__(self, order: int = 3) -> None:
        self.order = order
        self._tab: dict[bytes, dict[int, int]] = {}
        self._totals: dict[bytes, int] = {}

    def train(self, data: bytes) -> None:
        n = len(data)
        order = self.order
        for i in range(n):
            b = data[i]
            max_k = order if i >= order else i
            for k in range(max_k + 1):
                ctx = data[i - k : i]
                row = self._tab.get(ctx)
                if row is None:
                    row = {}
                    self._tab[ctx] = row
                    self._totals[ctx] = 0
                row[b] = row.get(b, 0) + 1
                self._totals[ctx] += 1

    def bits_per_byte(self, data: bytes) -> float:
        n = len(data)
        if n == 0:
            return 0.0
        total_bits = 0.0
        order = self.order
        tab = self._tab
        totals = self._totals
        for i in range(n):
            b = data[i]
            prob = 1.0
            found = False
            max_k = order if i >= order else i
            for k in range(max_k, -1, -1):
                ctx = data[i - k : i]
                row = tab.get(ctx)
                if not row:
                    continue
                tot = totals[ctx]
                unique = len(row)
                denom = tot + unique
                c = row.get(b, 0)
                if c > 0:
                    prob *= c / denom
                    found = True
                    break
                prob *= unique / denom
            if not found:
                prob *= 1.0 / 256.0
            total_bits += -math.log2(prob if prob > 1e-12 else 1e-12)
        return total_bits / n

    def max_window_bpb(self, data: bytes, window: int = 48, step: int = 16) -> float:
        n = len(data)
        if n == 0:
            return 0.0
        g = self.bits_per_byte(data)
        if n <= window:
            return g
        best = g
        pos = 0
        step = max(1, step)
        while pos < n:
            end = min(pos + window, n)
            start = max(0, end - window) if end == n else pos
            bpb = self.bits_per_byte(data[start:end])
            if bpb > best:
                best = bpb
            if end == n:
                break
            pos += step
        return best


_DEFAULT_MODEL: Optional[PPMCModel] = None


def get_default_ppmc_model() -> PPMCModel:
    global _DEFAULT_MODEL
    if _DEFAULT_MODEL is None:
        m = PPMCModel(order=3)
        m.train(DEFAULT_PPMC_CORPUS)
        _DEFAULT_MODEL = m
    return _DEFAULT_MODEL


def _max_window_shannon_bpb(raw: bytes, window: int = 48, step: int = 16) -> float:
    n = len(raw)
    if n == 0:
        return 0.0

    def shannon(chunk: bytes) -> float:
        cn = len(chunk)
        counts = Counter(chunk)
        return -sum((c / cn) * math.log2(c / cn) for c in counts.values())

    best = shannon(raw)
    if n <= window:
        return best
    pos = 0
    while pos < n:
        end = min(pos + window, n)
        start = max(0, end - window) if end == n else pos
        val = shannon(raw[start:end])
        if val > best:
            best = val
        if end == n:
            break
        pos += step
    return best


def ppmc_windowed_endorse_evaluator(
    program_id: str,
    val: ChromaValue,
    max_bpb_milli: int,
) -> tuple[bool, int, str]:
    """Dilution-resistant v0.2 oracle: rejects Cf, ALL Cc (incl. C1/ESC/NUL), secrets & windowed high entropy."""
    del program_id
    s = str(val.payload)

    for ch in s:
        cat = unicodedata.category(ch)
        if cat == "Cf":
            return False, 9999, "INVISIBLE_CF_CHAR"
        if cat == "Cc" and ch not in ("\t", "\n", "\r"):
            return False, 9999, f"CONTROL_CC_CHAR:U+{ord(ch):04X}"

    norm = unicodedata.normalize("NFKC", s)
    for pre in SECRET_PREFIXES:
        if pre in s or pre in norm:
            return False, 9999, f"SECRET_PREFIX:{pre}"

    raw = s.encode("utf-8")
    if not raw:
        return True, 0, "PASS"

    # Combine windowed Shannon (catches uniform random high-entropy secrets diluted in 'A'*400!)
    # AND windowed PPM-C order-3 (catches unexpected random tokens against natural language/log corpus).
    sh_win = _max_window_shannon_bpb(raw, window=48, step=16)
    ppmc_win = get_default_ppmc_model().max_window_bpb(raw, window=48, step=16)
    # Note: for high-entropy random 48-byte tokens, sh_win >= 4.7+ AND ppmc_win >= 7.5+!
    # Clean benign text has sh_win ~ 3.5..4.5 and ppmc_win ~ 2.5..5.8.
    score_bpb = max(sh_win, ppmc_win)
    bpb_milli = int(round(score_bpb * 1000.0))
    if bpb_milli > max_bpb_milli:
        return False, bpb_milli, f"WINDOW_BPB_EXCEEDS_MAX:{bpb_milli}>{max_bpb_milli}"
    return True, bpb_milli, "PASS"
