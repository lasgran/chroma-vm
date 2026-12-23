"""Comprehensive Test Suite for CHROMA v0.1 (Compiler, Binary ISA, Security Guards, HOP & S5)."""

from __future__ import annotations

import struct
import unittest

import tempfile
from pathlib import Path
from chroma_lang import (
    CommandPolicy,
    NodePolicy,
    OwnerAuthority,
    ChromaCompileError,
    ChromaModule,
    ChromaRuntimeError,
    ChromaVM,
    Color,
    Opcode,
    Truth3,
    VMStatus,
    build_node_identities,
    compile_source,
    decode_module,
    disassemble_module,
)
from chroma_lang.isa import CONST_EXEC_CMD_JSON, CONST_UTF8_STR, FLAG_REQUIRE_ENDORSE_BPB, FLAG_STRICT_CAP
from demo_bios_hop import AUDIT_SYNC_CHROMA

# v0.3.8 fixture: hops are deny-by-default now (RT-03), so VMs without an explicit policy get deny-all + the two hop targets.
_ChromaVM038 = ChromaVM


def ChromaVM(node_id, *a, **k):  # noqa: F811
    if k.get("local_policy") is None:
        k["local_policy"] = NodePolicy(node_id, allowed_hop_targets=("night-box", "agy-junon"))
    return _ChromaVM038(node_id, *a, **k)




class TestChromaV01(unittest.TestCase):
    def test_compile_encode_decode_disassemble_roundtrip(self) -> None:
        mod = compile_source(AUDIT_SYNC_CHROMA)
        raw = mod.to_bytes()
        mod2 = decode_module(raw)
        self.assertEqual(mod.sha256(), mod2.sha256())
        self.assertEqual(mod.code, mod2.code)
        dis = disassemble_module(mod2)
        self.assertIn("HOP", dis)
        self.assertIn("BRANCH3", dis)
        self.assertIn("ENDORSE", dis)

    def test_full_bios_hop_roundtrip_and_anti_replay(self) -> None:
        mod = compile_source(AUDIT_SYNC_CHROMA)
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        kr, idents = build_node_identities()
        now_ms = 1_797_805_000_000
        pol_n = NodePolicy("night-box", allowed_commands={"verify_lnx": CommandPolicy(arg_validators=("exec_result_chain",), arg_provenances=(("exec_output",),))},
                           allowed_hop_targets=("agy-junon",), allowed_fs_scopes=("/srv/chroma", "/tmp", "C:/Users/example/Desktop/night-agy-bridge"))
        pol_a = NodePolicy("agy-junon", allowed_commands={"verify_win": CommandPolicy(arg_validators=("sync_token",), arg_provenances=(("const_data", "remote"),))},
                           allowed_hop_targets=("night-box",), allowed_fs_scopes=("/srv/chroma", "/tmp", "C:/Users/example/Desktop/night-agy-bridge"))
        vm_lnx = ChromaVM(
            "night-box",
            keyring=kr,
            node_identity=idents["night-box"],
            beliefs={"channel_healthy": (0.90, 0.85), "security_veto": Truth3.FALSE},
            replay_store_path=Path(td.name) / "n.json",
            local_policy=pol_n,
        )
        vm_win = ChromaVM(
            "agy-junon",
            keyring=kr,
            node_identity=idents["agy-junon"],
            beliefs={"channel_healthy": (0.90, 0.85), "security_veto": Truth3.FALSE},
            replay_store_path=Path(td.name) / "a.json",
            local_policy=pol_a,
        )
        r1 = vm_lnx.run(mod, boil_steps=128, now_ms=now_ms)
        self.assertEqual(r1.status, VMStatus.HOP_OUT)
        assert r1.freeze_frame is not None

        r2 = vm_win.thaw_and_resume(r1.freeze_frame, now_ms=now_ms + 25)
        self.assertEqual(r2.status, VMStatus.HOP_OUT)
        assert r2.freeze_frame is not None
        self.assertEqual(len(vm_win.memory_log), 1)
        self.assertEqual(vm_win.memory_log[0]["item_id"], "chroma-v01-win-hop")

        # Anti-replay: re-feeding leg1 frame to Windows VM must fail closed!
        with self.assertRaises(ChromaRuntimeError) as ctx:
            vm_win.thaw_and_resume(r1.freeze_frame, now_ms=now_ms + 30)
        self.assertIn("FRAME_REPLAY_DETECTED", str(ctx.exception))

        r3 = vm_lnx.thaw_and_resume(r2.freeze_frame, now_ms=now_ms + 60)
        self.assertEqual(r3.status, VMStatus.HALTED)
        assert r3.return_value is not None
        self.assertEqual(r3.return_value.color, Color.DATA)
        self.assertIn("verify_lnx", r3.return_value.payload)
        self.assertIn("verify_win", r3.return_value.payload)

    def test_compile_blocks_unendorsed_data_in_exec(self) -> None:
        src = """
        program bad_inject {
          @cap c1 = scope("/tmp") node("agy-junon") allow("python3") boil(64)
          #data untrusted = "user_input"
          #data out = !exec(@c1, ["python3", "tool.py", "--"], untrusted)
          halt out
        }
        """
        with self.assertRaises(ChromaCompileError) as ctx:
            compile_source(src)
        self.assertIn("UNENDORSED_DATA_IN_EXEC", str(ctx.exception))

    def test_compile_blocks_missing_cap_ntfs_shell_and_inline_eval(self) -> None:
        no_cap = """
        program nocap {
          #data x = "hi"
          halt x
        }
        """
        with self.assertRaises(ChromaCompileError) as c0:
            compile_source(no_cap)
        self.assertIn("MISSING_CAP_BLOCK", str(c0.exception))

        ntfs_dot = r"""
        program ntfs_bypass {
          @cap c1 = scope("/tmp") node("agy-junon") allow("cmd.exe.") boil(64)
          #data a = "x"
          #data b = endorse(a, max_bpb=6.5)
          #data out = !exec(@c1, ["C:\\Windows\\System32\\cmd.exe.", "/k"], b)
          halt out
        }
        """
        with self.assertRaises(ChromaCompileError) as c1:
            compile_source(ntfs_dot)
        self.assertIn("SHELL_WRAPPER_FORBIDDEN", str(c1.exception))

        py_eval = """
        program inline_eval {
          @cap c1 = scope("/tmp") node("agy-junon") allow("python3") boil(64)
          #data a = "print(1)"
          #data b = endorse(a, max_bpb=6.5)
          #data out = !exec(@c1, ["python3", "-c"], b)
          halt out
        }
        """
        with self.assertRaises(ChromaCompileError) as c2:
            compile_source(py_eval)
        self.assertIn("INTERPRETER_INLINE_EVAL_FORBIDDEN", str(c2.exception))

    def test_vm_blocks_raw_bytecode_unendorsed_and_flag_injection(self) -> None:
        # Hand-craft raw bytecode bypassing compiler to prove VM enforces color & flag rules too!
        mod = ChromaModule(
            program_id="raw_attack",
            flags=FLAG_STRICT_CAP | FLAG_REQUIRE_ENDORSE_BPB,
            const_pool=[
                (CONST_UTF8_STR, "--upload-pack=/tmp/evil"),
                (CONST_EXEC_CMD_JSON, ["git", "fetch"]),  # note: no "--"!
            ],
            cap_pool=[
                {"name": "c1", "node": "agy-junon", "fs_scope": ["/tmp"], "cmd_allowlist": ["git"], "boil_steps": 64}
            ],
            code=bytes([int(Opcode.LOAD_CAP)])
            + struct.pack("<H", 0)
            + bytes([int(Opcode.PUSH_DATA)])
            + struct.pack("<H", 0)
            + bytes([int(Opcode.EXEC)])
            + struct.pack("<HB", 1, 1)
            + bytes([int(Opcode.HALT)]),
        )
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        kr_g, idents_g = build_node_identities(("agy-junon",))
        pol_git = NodePolicy("agy-junon", allowed_commands={"git": CommandPolicy(arg_validators=("identifier",), allow_command_launcher=True)}, allowed_fs_scopes=("/tmp",))
        vm = ChromaVM("agy-junon", keyring=kr_g, node_identity=idents_g["agy-junon"], replay_store_path=Path(td.name) / "g.json", local_policy=pol_git)
        r_un = vm.run(mod)
        self.assertEqual(r_un.status, VMStatus.TRAPPED)
        self.assertEqual(r_un.error_code, "ERR_UNENDORSED_DATA_IN_EXEC")

        # Now insert ENDORSE before EXEC: VM MUST STILL trap promoted flag injection (CN2-RT-1c)!
        mod_flag = ChromaModule(
            program_id="raw_flag_attack",
            flags=FLAG_STRICT_CAP | FLAG_REQUIRE_ENDORSE_BPB,
            const_pool=mod.const_pool,
            cap_pool=mod.cap_pool,
            code=bytes([int(Opcode.LOAD_CAP)])
            + struct.pack("<H", 0)
            + bytes([int(Opcode.PUSH_DATA)])
            + struct.pack("<H", 0)
            + bytes([int(Opcode.ENDORSE)])
            + struct.pack("<H", 6500)
            + bytes([int(Opcode.EXEC)])
            + struct.pack("<HB", 1, 1)
            + bytes([int(Opcode.HALT)]),
        )
        r_fl = vm.run(mod_flag)
        self.assertEqual(r_fl.status, VMStatus.TRAPPED)
        self.assertEqual(r_fl.error_code, "ERR_PROMOTED_DATA_FLAG_INJECTION")

    def test_endorse_blocks_secrets_and_invisible_cf(self) -> None:
        src_secret = """
        program leak {
          @cap c1 = scope("/tmp") node("night-box") allow("verify") boil(64)
          #data s = "token ghp_1234567890abcdefghij12345678"
          #data ok = endorse(s, max_bpb=6.5)
          halt ok
        }
        """
        r = ChromaVM("night-box").run(compile_source(src_secret))
        self.assertEqual(r.status, VMStatus.TRAPPED)
        self.assertEqual(r.error_code, "ERR_ENDORSE_DENIED")

        src_cf = """
        program zwsp {
          @cap c1 = scope("/tmp") node("night-box") allow("verify") boil(64)
          #data s = "safe\\u200bpayload"
          #data ok = endorse(s, max_bpb=6.5)
          halt ok
        }
        """
        r2 = ChromaVM("night-box").run(compile_source(src_cf))
        self.assertEqual(r2.status, VMStatus.TRAPPED)
        self.assertEqual(r2.error_code, "ERR_ENDORSE_DENIED")

    def test_three_valued_veto_fail_closed_and_s5_single_use_unlock(self) -> None:
        mod = compile_source(AUDIT_SYNC_CHROMA)
        kr, idents = build_node_identities()
        now_ms = 1_797_805_000_000

        # Active veto = TRUE -> ok_jump = FALSE -> RESTART_5ESS PHASE-2 (never UNDEFINED, never TRUE!)
        vm_veto = ChromaVM(
            "night-box",
            keyring=kr,
            node_identity=idents["night-box"],
            beliefs={"channel_healthy": (0.95, 0.90), "security_veto": Truth3.TRUE},
        )
        rv = vm_veto.run(mod, now_ms=now_ms)
        self.assertEqual(rv.status, VMStatus.RESTART_5ESS)
        self.assertEqual(rv.restart_phase, 2)

        # Unknown veto (missing => UNDEFINED) -> ESCALATE_S5!
        td_s5 = tempfile.TemporaryDirectory()
        self.addCleanup(td_s5.cleanup)
        owner_s5 = OwnerAuthority.generate("owner-k1")
        kr_s5, idents_s5 = build_node_identities(("night-box", "agy-junon"), owner_public_keys={"owner-k1": owner_s5.public_key_bytes()})
        vm_unk = ChromaVM(
            "night-box",
            keyring=kr_s5,
            node_identity=idents_s5["night-box"],
            beliefs={"channel_healthy": (0.95, 0.90)},
            replay_store_path=Path(td_s5.name) / "s5.json",
        )
        ru = vm_unk.run(mod, now_ms=now_ms)
        self.assertEqual(ru.status, VMStatus.S5_ESCALATED)
        assert ru.freeze_frame is not None

        # Resuming without S5 token MUST fail closed
        with self.assertRaises(ChromaRuntimeError) as ctx:
            vm_unk.thaw_and_resume(ru.freeze_frame, now_ms=now_ms + 10)
        self.assertIn("S5_UNLOCK_TOKEN_REQUIRED", str(ctx.exception))

        # Single-use Ed25519 owner unlock succeeds once, then fails closed on replay!
        tok = owner_s5.approve_s5_unlock(ru.freeze_frame, now_ms=now_ms + 15)
        resumed = vm_unk.thaw_and_resume(ru.freeze_frame, s5_unlock_token=tok, now_ms=now_ms + 20)
        self.assertEqual(resumed.status, VMStatus.HOP_OUT)

        with self.assertRaises(ChromaRuntimeError):
            vm_unk.thaw_and_resume(ru.freeze_frame, s5_unlock_token=tok, now_ms=now_ms + 25)

    def test_boil_traps_infinite_loop_deterministically(self) -> None:
        src = """
        program loop_trap {
          @cap c1 = scope("/tmp") node("night-box") allow("verify") boil(16)
          label spin:
          nop
          goto spin
        }
        """
        r = ChromaVM("night-box").run(compile_source(src), boil_steps=20)
        self.assertEqual(r.status, VMStatus.TRAPPED)
        self.assertEqual(r.error_code, "ERR_BOIL_EXHAUSTED")
        # v0.2 enforces min(boil_steps=20, @cap boil(16)) == 16
        self.assertEqual(r.steps_executed, 16)

    def test_tampered_frame_and_revoked_key_rejected(self) -> None:
        mod = compile_source(AUDIT_SYNC_CHROMA)
        kr, idents = build_node_identities()
        now_ms = 1_797_805_000_000
        vm_lnx = ChromaVM(
            "night-box",
            keyring=kr,
            node_identity=idents["night-box"],
            beliefs={"channel_healthy": (0.95, 0.90), "security_veto": Truth3.FALSE},
        )
        vm_win = ChromaVM("agy-junon", keyring=kr, node_identity=idents["agy-junon"])
        r1 = vm_lnx.run(mod, now_ms=now_ms)
        assert r1.freeze_frame is not None

        # Tamper pc in serialized freeze frame
        tampered = r1.freeze_frame.to_dict()
        tampered["pc"] = 0
        with self.assertRaises(ChromaRuntimeError) as c1:
            vm_win.thaw_and_resume(tampered, now_ms=now_ms + 10)
        self.assertIn("FRAME_CONTENT_SHA256_MISMATCH", str(c1.exception))

        # Revoke night-box key -> must fail closed!
        kr.revoke_key("night-box", "k1")
        with self.assertRaises(ChromaRuntimeError) as c2:
            vm_win.thaw_and_resume(r1.freeze_frame, now_ms=now_ms + 10)
        self.assertIn("KEY_REVOKED", str(c2.exception))


if __name__ == "__main__":
    unittest.main()
