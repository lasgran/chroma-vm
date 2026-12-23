"""Live Bi-OS Demo for CHROMA v0.1 — Single Program Teleporting night-box -> agy-junon -> night-box."""

from __future__ import annotations

import json
import tempfile
import sys
from pathlib import Path

from chroma_lang import (
    ChromaVM,
    CommandPolicy,
    NodePolicy,
    OwnerAuthority,
    Truth3,
    VMStatus,
    build_node_identities,
    compile_source,
    decode_module,
    disassemble_module,
)

AUDIT_SYNC_CHROMA = """
program audit_sync_v01 {
  // Capacidades declaradas na raiz (impossivel forjar via #data)
  @cap linux_ro   = scope("/srv/chroma") node("night-box") allow("python3", "verify_lnx") boil(128)
  @cap win_bridge = scope("C:/Users/example/Desktop/night-agy-bridge") node("agy-junon") allow("python3", "verify_win") boil(128)

  // Dado externo nasce contaminado (#data) e precisa de ~endorse antes de tocar em !exec
  #data raw_log   = "colored-nomad-etapa2-sync-ok"
  #data clean_log = endorse(raw_log, max_bpb=6.5)

  // Portao epistemico de 3 valores (NARS + Kleene fail-closed)
  ?gate healthy   = belief("channel_healthy", f_true=0.75, f_false=0.30, c_min=0.65)
  ?gate veto      = belief("security_veto", f_true=0.75, f_false=0.30, c_min=0.65)
  ?gate ok_jump   = healthy and not veto

  when ?ok_jump {
    FALSE     -> restart @PHASE2
    UNDEFINED -> escalate @S5("Estado epistemico incerto antes do salto Bi-OS")
  }

  // Teletransporte 1: congela pilha + registradores + BOIL no Linux e acorda no Windows!
  hop @agy-junon using @win_bridge

  #data win_out = !exec(@win_bridge, ["verify_win", "--"], clean_log)
  remember("chroma-v01-win-hop", win_out, w_pos=3.0)
  #data win_ok  = endorse(win_out, max_bpb=6.5)

  // Teletransporte 2: volta pro Linux na linha seguinte com o resultado do Windows vivo na pilha/registrador!
  hop @night-box using @linux_ro

  #data final_ack = !exec(@linux_ro, ["verify_lnx", "--"], win_ok)
  halt final_ack
}
"""


def run_demo(export_vectors_path: Path | None = None) -> dict:
    mod = compile_source(AUDIT_SYNC_CHROMA)
    raw = mod.to_bytes()
    assert decode_module(raw).sha256() == mod.sha256()

    print("=== [1] CHROMA v0.1 BYTECODE & DISASSEMBLY (TRANSPARENTE PRO S5) ===")
    print(f"program_id={mod.program_id} | total_bytes={len(raw)} | code_bytes={len(mod.code)} | sha256={mod.sha256()[:16]}...")
    print(disassemble_module(mod))

    owner = OwnerAuthority.generate("owner-demo-k1")
    kr, idents = build_node_identities(("night-box", "agy-junon"), owner_public_keys={"owner-demo-k1": owner.public_key_bytes()})
    now_ms = 1_797_805_000_000

    td = tempfile.TemporaryDirectory()
    pol_night = NodePolicy(
        "night-box",
        allowed_commands={"verify_lnx": CommandPolicy(arg_validators=("exec_result_chain",), arg_provenances=(("exec_output",),))},
        allowed_fs_scopes=("/srv/chroma",),
        allowed_hop_targets=("agy-junon", "night-box"),
    )
    pol_agy = NodePolicy(
        "agy-junon",
        allowed_commands={"verify_win": CommandPolicy(arg_validators=("sync_token",), arg_provenances=(("const_data", "remote"),))},
        allowed_fs_scopes=("C:/Users/example/Desktop/night-agy-bridge",),
        allowed_hop_targets=("night-box", "agy-junon"),
    )
    vm_night = ChromaVM(
        "night-box",
        keyring=kr,
        node_identity=idents["night-box"],
        boil_budget_steps=128,
        beliefs={"channel_healthy": (0.92, 0.85), "security_veto": Truth3.FALSE},
        local_policy=pol_night,
        replay_store_path=Path(td.name) / "night_seen.json",
    )
    vm_agy = ChromaVM(
        "agy-junon",
        keyring=kr,
        node_identity=idents["agy-junon"],
        boil_budget_steps=128,
        beliefs={"channel_healthy": (0.95, 0.88), "security_veto": Truth3.FALSE},
        local_policy=pol_agy,
        replay_store_path=Path(td.name) / "agy_seen.json",
    )

    print("\n=== [2] EXECUCAO NOMADE BI-OS (night-box -> agy-junon -> night-box) ===")
    leg1 = vm_night.run(raw, boil_steps=128, now_ms=now_ms)
    assert leg1.status == VMStatus.HOP_OUT and leg1.freeze_frame is not None
    print(f"Leg 1 [night-box]: {leg1.status.value} pc={leg1.pc} steps={leg1.steps_executed} boil_left={leg1.boil_remaining}")
    print(f"  -> FreezeFrame {leg1.freeze_frame.frame_id} signed={leg1.freeze_frame.node_sig['sig'][:16]}...")

    leg2 = vm_agy.thaw_and_resume(leg1.freeze_frame.to_dict(), now_ms=now_ms + 40)
    assert leg2.status == VMStatus.HOP_OUT and leg2.freeze_frame is not None
    print(f"Leg 2 [agy-junon]: {leg2.status.value} pc={leg2.pc} steps={leg2.steps_executed} boil_left={leg2.boil_remaining}")
    print(f"  -> Windows exec_log={vm_agy.exec_log}")
    print(f"  -> Windows cortex memory_log={vm_agy.memory_log}")

    leg3 = vm_night.thaw_and_resume(leg2.freeze_frame.to_dict(), now_ms=now_ms + 85)
    assert leg3.status == VMStatus.HALTED and leg3.return_value is not None
    print(f"Leg 3 [night-box]: {leg3.status.value} pc={leg3.pc} steps={leg3.steps_executed} boil_left={leg3.boil_remaining}")
    print(f"  -> Return value: {leg3.return_value.pretty()}")
    print(f"  -> Final state_sha256: {leg3.state_sha256}")

    print("\n=== [3] TESTE S5: INCERTEZA EPISTEMICA (security_veto = UNDEFINED) -> UNLOCK SINGLE-USE ===")
    vm_uncertain = ChromaVM(
        "night-box",
        keyring=kr,
        node_identity=idents["night-box"],
        boil_budget_steps=128,
        beliefs={"channel_healthy": (0.92, 0.85)},  # security_veto AUSENTE => UNDEFINED!
        local_policy=pol_night,  # v0.3.8: HOP is deny-by-default
    )
    esc = vm_uncertain.run(raw, boil_steps=128, now_ms=now_ms + 200)
    assert esc.status == VMStatus.S5_ESCALATED and esc.freeze_frame is not None
    print(f"  -> Escalado pro Dono S5: status={esc.status.value} reason={esc.s5_reason!r} pc={esc.pc}")
    unlock = owner.approve_s5_unlock(esc.freeze_frame, now_ms=now_ms + 210)
    resumed = vm_uncertain.thaw_and_resume(esc.freeze_frame, s5_unlock_token=unlock, now_ms=now_ms + 250)
    assert resumed.status == VMStatus.HOP_OUT
    print(f"  -> Retomado apos OwnerUnlockToken single-use: {resumed.status.value} pc={resumed.pc}")

    vectors = {
        "schema": "chroma-parity-vectors/0.3",
        "vectors": [
            {
                "name": "audit_sync_v01_full_bios_hop",
                "program_id": mod.program_id,
                "bytecode_hex": raw.hex(),
                "bytecode_sha256": mod.sha256(),
                "total_bytes": len(raw),
                "code_bytes": len(mod.code),
                "leg1_pc": leg1.pc,
                "leg1_boil_remaining": leg1.boil_remaining,
                "leg1_state_sha256": leg1.state_sha256,
                "leg2_pc": leg2.pc,
                "leg2_boil_remaining": leg2.boil_remaining,
                "leg2_state_sha256": leg2.state_sha256,
                "leg3_pc": leg3.pc,
                "leg3_boil_remaining": leg3.boil_remaining,
                "leg3_return": leg3.return_value.to_wire_dict(),
                "leg3_state_sha256": leg3.state_sha256,
            }
        ],
    }
    if export_vectors_path is not None:
        export_vectors_path.write_text(json.dumps(vectors, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"\nExported Bi-OS parity vectors -> {export_vectors_path}")
    return vectors


if __name__ == "__main__":
    write_vectors = "--write-vectors" in sys.argv[1:]
    ref_p = Path(__file__).resolve().parent / "parity_vectors_v03.json"
    vectors = run_demo(export_vectors_path=ref_p if write_vectors else None)
    if not write_vectors and ref_p.exists():
        ref = json.loads(ref_p.read_text(encoding="utf-8"))
        inv = (
            "name", "program_id", "bytecode_hex", "bytecode_sha256", "total_bytes", "code_bytes",
            "leg1_pc", "leg1_boil_remaining", "leg2_pc", "leg2_boil_remaining",
            "leg3_pc", "leg3_boil_remaining", "leg3_return",
        )
        assert ref.get("schema") == vectors["schema"], f"schema mismatch in {ref_p}"
        r0, v0 = ref["vectors"][0], vectors["vectors"][0]
        mism = [k for k in inv if r0.get(k) != v0.get(k)]
        assert not mism, f"Bi-OS parity vector invariants diverged from {ref_p}: {mism}"
        print(f"\nVerified Bi-OS parity invariants (read-only; pass --write-vectors to update) == {ref_p}")
