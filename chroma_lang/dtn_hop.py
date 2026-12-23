"""CHROMA v0.2 Real DTN Channel Transport & Live agy-cortex Bridge."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Callable, Optional

from .isa import json_loads_checked
from .vm import ChromaFreezeFrame, ChromaVM, VMResult, VMStatus


def _outbox_for_node(bridge_dir: Path, node_id: str) -> Path:
    return bridge_dir / ("night-outbox.jsonl" if node_id == "night-box" else "agy-outbox.jsonl")


def _peer_outbox_for_node(bridge_dir: Path, node_id: str) -> Path:
    return bridge_dir / ("agy-outbox.jsonl" if node_id == "night-box" else "night-outbox.jsonl")


def _ensure_channel_import(bridge_dir: Path) -> Any:
    ch_dir = bridge_dir / "channel"
    if not ch_dir.is_dir():
        ch_dir = bridge_dir / "colored-nomad-v2" / "night-agy-channel"
    if str(ch_dir) not in sys.path:
        sys.path.insert(0, str(ch_dir))
    import night_agy_channel as ch  # type: ignore

    return ch


def send_hop_over_dtn(
    *,
    bridge_dir: Path,
    source_node: str,
    thread_id: str,
    frame: ChromaFreezeFrame,
    channel_keyring: Any,
    in_reply_to: Optional[str] = None,
    now_ms: Optional[int] = None,
) -> dict[str, Any]:
    """Emit a signed CHROMA FreezeFrame inside a signed DTN v1.3.0 channel envelope."""
    ch = _ensure_channel_import(bridge_dir)
    chan = ch.Channel(
        bridge_dir=bridge_dir,
        node_id=source_node,
        keyring=channel_keyring,
        require_signature=True,
    )
    return chan.emit(
        payload={
            "summary": f"CHROMA HOP {frame.program_id} pc={frame.pc} {frame.source_node}->{frame.target_node}",
            "chroma_frame": frame.to_dict(),
        },
        thread_id=thread_id,
        kind="chroma_hop_v02",
        recipient=frame.target_node,
        in_reply_to=in_reply_to,
        out_path=_outbox_for_node(bridge_dir, source_node),
        now_ms=now_ms,
        keyring=channel_keyring,
    )


def recv_and_resume_hops_from_dtn(
    *,
    bridge_dir: Path,
    vm: ChromaVM,
    channel_keyring: Any,
    now_ms: Optional[int] = None,
    allow_legacy_v01_frame: bool = False,
) -> list[tuple[str, VMResult]]:
    """Read verified peer envelopes from the DTN channel and thaw/resume every CHROMA HOP targeted at `vm`."""
    ch = _ensure_channel_import(bridge_dir)
    peer_path = _peer_outbox_for_node(bridge_dir, vm.node_id)
    if not peer_path.exists():
        return []
    chan = ch.Channel(
        bridge_dir=bridge_dir,
        node_id=vm.node_id,
        keyring=channel_keyring,
        require_signature=True,
    )
    peer_out = chan.read_peer(path=peer_path, now_ms=now_ms, keyring=channel_keyring, require_signature=True)
    accepted_ids = {
        str(r["bundle_id"])
        for r in peer_out.get("results", [])
        if r.get("valid") and r.get("accepted", True) and not r.get("blocked_by_breaker")
    }
    results: list[tuple[str, VMResult]] = []
    for raw_line in peer_path.read_text(encoding="utf-8").splitlines():
        if not raw_line.strip():
            continue
        try:
            env = json_loads_checked(raw_line)  # v0.3.5: too-deep envelope is refused (skipped), never resumed
        except (ValueError, RecursionError):
            continue
        if not isinstance(env, dict):
            continue
        bid = str(env.get("bundle_id", ""))
        if bid not in accepted_ids:
            continue
        if env.get("kind") != "chroma_hop_v02":
            continue
        frame_dict = (env.get("payload") or {}).get("chroma_frame")
        if not isinstance(frame_dict, dict):
            continue
        if frame_dict.get("target_node") != vm.node_id:
            continue
        res = vm.thaw_and_resume(
            frame_dict,
            now_ms=now_ms,
            allow_legacy_v01_frame=allow_legacy_v01_frame,
        )
        results.append((bid, res))
    return results


def make_live_cortex_remember_handler(
    cortex_db_path: Path,
    agy_repo_dir: Path = Path(r"C:\Users\example\.gemini\antigravity\scratch\agy-evolution-v1"),
) -> Callable[[str, str, float], None]:
    """Bind CHROMA's REMEMBER opcode directly to a real agy-cortex SQLite WAL CortexStore."""
    if str(agy_repo_dir) not in sys.path:
        sys.path.insert(0, str(agy_repo_dir))
    from agy_evolution import CortexStore  # type: ignore

    def _handler(item_id: str, summary: str, w_pos: float) -> None:
        with CortexStore(cortex_db_path) as store:
            store.remember(
                item_id=item_id,
                topic="chroma_hop",
                summary=summary,
                w_pos=float(w_pos),
                source="chroma_vm_v02",
            )

    return _handler
