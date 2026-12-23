"""CHROMA v0.2 Hardening Regression Suite — Proves 0/9 Night Bypasses + Live C99 Thaw + Real DTN/Cortex HOP."""

from __future__ import annotations

import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

import tempfile
from pathlib import Path
from chroma_lang import (
    CommandPolicy,
    NodePolicy,
    ChromaCompileError,
    ChromaKeyring,
    ChromaModule,
    ChromaRuntimeError,
    ChromaVM,
    Color,
    Opcode,
    Truth3,
    VMStatus,
    __version__,
    build_node_identities,
    compile_source,
    verify_module_static,
)
from chroma_lang.dtn_hop import (
    make_live_cortex_remember_handler,
    recv_and_resume_hops_from_dtn,
    send_hop_over_dtn,
)
from chroma_lang.isa import FLAG_REQUIRE_ENDORSE_BPB, FLAG_STRICT_CAP, normalize_ntfs_exe_name
from chroma_lang.vm import legacy_v01_endorse_evaluator
from demo_bios_hop import AUDIT_SYNC_CHROMA

# v0.3.8 fixture: hops are deny-by-default now (RT-03), so VMs without an explicit policy get deny-all + the two hop targets.
_ChromaVM038 = ChromaVM


def ChromaVM(node_id, *a, **k):  # noqa: F811
    if k.get("local_policy") is None:
        k["local_policy"] = NodePolicy(node_id, allowed_hop_targets=("night-box", "agy-junon"))
    return _ChromaVM038(node_id, *a, **k)




class TestChromaV02Hardening(unittest.TestCase):
    def test_version_is_0_2_0(self) -> None:
        self.assertEqual(__version__, "0.3.8")

    def test_fix_1_unaligned_jmp_and_branch3_blocked(self) -> None:
        # Night PoC-1: JMP +2 lands inside PUSH_NARS operand bytes (hidden RESTART_5ESS phase 99)
        code = bytes([
            int(Opcode.JMP), 0x02, 0x00,
            int(Opcode.PUSH_NARS), 0x00, 0x12, 0x63, 0x00,
            int(Opcode.HALT),
        ])
        mod = ChromaModule(
            program_id="poc1_hidden_op",
            flags=FLAG_STRICT_CAP | FLAG_REQUIRE_ENDORSE_BPB,
            const_pool=[],
            cap_pool=[{"name": "c", "node": "night-box", "fs_scope": ["/tmp"], "cmd_allowlist": ["echo"], "boil_steps": 64}],
            code=code,
        )
        errs = verify_module_static(mod)
        self.assertTrue(any("JMP_UNALIGNED_TARGET:5" in e for e in errs), errs)
        r = ChromaVM("night-box").run(mod)
        self.assertEqual(r.status, VMStatus.TRAPPED)
        self.assertEqual(r.error_code, "STATIC_VERIFY_FAILED")

    def test_fix_2_ntfs_drive_relative_cmd_blocked(self) -> None:
        self.assertEqual(normalize_ntfs_exe_name("C:cmd.exe"), "cmd")
        self.assertEqual(normalize_ntfs_exe_name(r"C:cmd.exe.:stream"), "cmd")
        src = """
        program poc2 {
          @cap c1 = scope("C:/tmp") node("agy-junon") allow("C:cmd.exe") boil(64)
          #data a = "whoami"
          #data b = endorse(a, max_bpb=6.5)
          #data out = !exec(@c1, ["C:cmd.exe", "/c"], b)
          halt out
        }
        """
        with self.assertRaises(ChromaCompileError) as ctx:
            compile_source(src)
        self.assertIn("SHELL_WRAPPER_FORBIDDEN", str(ctx.exception))

    def test_fix_3_versioned_interpreter_and_bundled_short_flags_blocked(self) -> None:
        for tpl in ('["python3.13", "-c"]', '["python3", "-uc"]', '["perl5.38", "-Me"]'):
            src = f"""
            program poc3 {{
              @cap c1 = scope("/tmp") node("night-box") allow("python3.13", "python3", "perl5.38") boil(64)
              #data p = "id"
              #data ok = endorse(p, max_bpb=6.5)
              #data out = !exec(@c1, {tpl}, ok)
              halt out
            }}
            """
            with self.assertRaises(ChromaCompileError) as ctx:
                compile_source(src)
            self.assertIn("INTERPRETER_INLINE_EVAL_FORBIDDEN", str(ctx.exception), tpl)

    def test_fix_4_windows_slash_flag_and_shell_metachars_in_args_blocked(self) -> None:
        src_slash = """
        program poc4a {
          @cap c1 = scope("C:/tmp") node("agy-junon") allow("git") boil(64)
          #data a1 = "/MIR"
          #data e1 = endorse(a1, max_bpb=6.5)
          #data out = !exec(@c1, ["git", "status"], e1)
          halt out
        }
        """
        # Use legacy Shannon evaluator so ENDORSE passes and proves EXEC itself traps /MIR and metachars!
        pol_rc = NodePolicy("agy-junon", allowed_commands={"git": CommandPolicy(arg_validators=("identifier",), allow_command_launcher=True)}, allowed_fs_scopes=("C:/tmp",))
        kr_rc, id_rc = build_node_identities(("agy-junon",))
        r1 = ChromaVM("agy-junon", keyring=kr_rc, node_identity=id_rc["agy-junon"], endorse_evaluator=legacy_v01_endorse_evaluator, local_policy=pol_rc).run(compile_source(src_slash))
        self.assertEqual(r1.status, VMStatus.TRAPPED)
        import os as _os
        self.assertEqual(r1.error_code, "ERR_PROMOTED_DATA_FLAG_INJECTION" if _os.name == "nt" else "ERR_FS_SCOPE_VIOLATION")

        src_meta = """
        program poc4b {
          @cap c1 = scope("C:/tmp") node("agy-junon") allow("git") boil(64)
          #data a2 = "foo; whoami | calc"
          #data e2 = endorse(a2, max_bpb=6.5)
          #data out = !exec(@c1, ["git", "--"], e2)
          halt out
        }
        """
        r2 = ChromaVM("agy-junon", keyring=kr_rc, node_identity=id_rc["agy-junon"], endorse_evaluator=legacy_v01_endorse_evaluator, local_policy=pol_rc).run(compile_source(src_meta))
        self.assertEqual(r2.status, VMStatus.TRAPPED)
        self.assertEqual(r2.error_code, "ERR_ARG_SHELL_META_FORBIDDEN")

    def test_fix_5_entropy_dilution_cc_and_unendorsed_remember_blocked(self) -> None:
        # 5a. Entropy dilution
        diluted = ("A" * 400) + "Zx9qW4vB7nM2kL8pR5tY1uJ6hG3fD0sA9cE4wQ2xV8bN5mK7"
        src_dil = f"""
        program poc5a {{
          @cap c1 = scope("/tmp") node("night-box") allow("verify_lnx") boil(64)
          #data d = "{diluted}"
          #data ok = endorse(d, max_bpb=6.5)
          halt ok
        }}
        """
        r_dil = ChromaVM("night-box").run(compile_source(src_dil))
        self.assertEqual(r_dil.status, VMStatus.TRAPPED)
        self.assertEqual(r_dil.error_code, "ERR_ENDORSE_DENIED")

        # 5b. Cc control chars (ANSI ESC + NUL + C1 0x9B)
        for bad_lit in (r"benign\u001b[31mFAKE", r"benign\u0000nul", r"benign\u009bCSI"):
            src_cc = f"""
            program poc5b {{
              @cap c1 = scope("/tmp") node("night-box") allow("verify_lnx") boil(64)
              #data d = "{bad_lit}"
              #data ok = endorse(d, max_bpb=6.5)
              halt ok
            }}
            """
            r_cc = ChromaVM("night-box").run(compile_source(src_cc))
            self.assertEqual(r_cc.status, VMStatus.TRAPPED)
            self.assertEqual(r_cc.error_code, "ERR_ENDORSE_DENIED")

        # 5c. Unendorsed AKIA into REMEMBER blocked!
        src_rem = """
        program poc5c {
          @cap c1 = scope("/tmp") node("night-box") allow("verify_lnx") boil(64)
          #data raw_secret = "AKIAIOSFODNN7EXAMPLE"
          remember("poisoned-memory", raw_secret, w_pos=9.0)
          halt "nope"
        }
        """
        vm = ChromaVM("night-box")
        r_rem = vm.run(compile_source(src_rem))
        self.assertEqual(r_rem.status, VMStatus.TRAPPED)
        self.assertEqual(r_rem.error_code, "ERR_REMEMBER_DENIED")
        self.assertEqual(len(vm.memory_log), 0)

    def test_fix_6_flags_zero_nocap_and_cap_boil_enforced(self) -> None:
        mod_nocap = ChromaModule(
            program_id="poc6_nocap",
            flags=0,
            const_pool=[],
            cap_pool=[],
            code=bytes([int(Opcode.PUSH_TRUTH), int(Truth3.TRUE), int(Opcode.HALT)]),
        )
        r0 = ChromaVM("night-box").run(mod_nocap)
        self.assertEqual(r0.status, VMStatus.TRAPPED)
        self.assertEqual(r0.error_code, "STATIC_VERIFY_FAILED")

        src_boil = """
        program poc6_boil {
          @cap tiny = scope("/tmp") node("night-box") allow("verify_lnx") boil(2)
          nop
          nop
          nop
          nop
          halt "never"
        }
        """
        rb = ChromaVM("night-box", boil_budget_steps=512).run(compile_source(src_boil))
        self.assertEqual(rb.status, VMStatus.TRAPPED)
        self.assertEqual(rb.error_code, "ERR_BOIL_EXHAUSTED")
        self.assertEqual(rb.steps_executed, 2)

    def test_fix_7_and_9_forged_peer_frame_boil_cap_receipt_and_unaligned_pc_rejected(self) -> None:
        src = """
        program poc7_peer {
          @cap safe_win = scope("C:/safe") node("agy-junon") allow("verify_win") boil(32)
          #data d = "hello safe payload"
          #data e = endorse(d, max_bpb=6.5)
          hop @agy-junon using @safe_win
          #data out = !exec(@safe_win, ["verify_win", "--"], e)
          halt out
        }
        """
        mod = compile_source(src)
        kr, idents = build_node_identities()
        now_ms = 1_797_810_000_000
        vm_lnx = ChromaVM("night-box", keyring=kr, node_identity=idents["night-box"], boil_budget_steps=32)
        td7 = tempfile.TemporaryDirectory()
        self.addCleanup(td7.cleanup)
        pol_win7 = NodePolicy("agy-junon", allowed_commands={"verify_win": CommandPolicy(arg_validators=("enum:hello safe payload",), arg_provenances=(("const_data", "remote"),))}, allowed_hop_targets=("night-box",), allowed_fs_scopes=("C:/safe",))
        vm_win = ChromaVM("agy-junon", keyring=kr, node_identity=idents["agy-junon"], boil_budget_steps=32, replay_store_path=Path(td7.name) / "w7.json", local_policy=pol_win7)
        r1 = vm_lnx.run(mod, now_ms=now_ms)
        self.assertEqual(r1.status, VMStatus.HOP_OUT)
        assert r1.freeze_frame is not None

        def resign(frame_dict: dict) -> dict:
            from chroma_lang import ChromaFreezeFrame

            ff = ChromaFreezeFrame.from_dict(frame_dict)
            ff.content_sha256 = ff.compute_content_sha256()
            ff.node_sig = idents["night-box"].sign_frame(ff.content_sha256)
            return ff.to_dict()

        # 7a. Inflated BOIL
        f_boil = resign({**r1.freeze_frame.to_dict(), "frame_id": "f-boil", "boil_remaining": 999_999})
        with self.assertRaises(ChromaRuntimeError) as c1:
            vm_win.thaw_and_resume(f_boil, now_ms=now_ms + 5)
        self.assertIn("FRAME_BOIL_EXCEEDS_BUDGET", str(c1.exception))

        # 7b. Forged endorsed #DATA with arbitrary 64-hex (not valid v2 HMAC!)
        bad_regs = dict(r1.freeze_frame.regs)
        bad_regs["1"] = {
            "color": int(Color.DATA),
            "kind": "str",
            "payload": "forged_without_hmac",
            "endorsed": True,
            "receipt_sha256": "a" * 64,
            "provenance": "const_data",
        }
        f_rec = resign({**r1.freeze_frame.to_dict(), "frame_id": "f-rec", "regs": bad_regs})
        with self.assertRaises(ChromaRuntimeError) as c2:
            vm_win.thaw_and_resume(f_rec, now_ms=now_ms + 5)
        self.assertIn("FRAME_INVALID_ENDORSE_RECEIPT", str(c2.exception))

        # 7c. Forged @CAP not in mod.cap_pool
        bad_caps = dict(r1.freeze_frame.regs)
        bad_caps["9"] = {
            "color": int(Color.CAP),
            "kind": "cap",
            "payload": {"name": "evil", "node": "agy-junon", "fs_scope": ["C:/"], "cmd_allowlist": ["calc"], "boil_steps": 32},
            "endorsed": False,
            "receipt_sha256": "",
        }
        f_cap = resign({**r1.freeze_frame.to_dict(), "frame_id": "f-cap", "regs": bad_caps})
        with self.assertRaises(ChromaRuntimeError) as c3:
            vm_win.thaw_and_resume(f_cap, now_ms=now_ms + 5)
        self.assertIn("FRAME_FORGED_CAP_NOT_IN_CAP_POOL", str(c3.exception))

        # 9. Unaligned / non-HOP resume PC (pc=2 inside PUSH_DATA operand!)
        f_pc = resign({**r1.freeze_frame.to_dict(), "frame_id": "f-pc", "pc": 2})
        with self.assertRaises(ChromaRuntimeError) as c4:
            vm_win.thaw_and_resume(f_pc, now_ms=now_ms + 5)
        self.assertIn("FRAME_INVALID_RESUME_PC", str(c4.exception))

        # Legitimate unmodified v0.2 frame MUST succeed!
        r_ok = vm_win.thaw_and_resume(r1.freeze_frame, now_ms=now_ms + 10)
        self.assertEqual(r_ok.status, VMStatus.HALTED)

    def test_fix_8_compiler_parentheses_and_precedence(self) -> None:
        src = """
        program poc8_parens {
          @cap c1 = scope("/tmp") node("night-box") allow("verify_lnx") boil(64)
          ?gate a = TRUE
          ?gate b = FALSE
          ?gate c = FALSE
          ?gate g1 = (a or b) and c
          ?gate g2 = (a or b) and not (c or FALSE)
          halt g2
        }
        """
        kr9, id9 = build_node_identities(("night-box",))
        r = ChromaVM("night-box", keyring=kr9, node_identity=id9["night-box"]).run(compile_source(src))
        self.assertEqual(r.status, VMStatus.HALTED)
        assert r.return_value is not None
        self.assertEqual(r.return_value.payload, int(Truth3.TRUE))

    def test_live_c99_linux_frame_thaw_parity_on_windows_11(self) -> None:
        """Thaw Night's REAL C99-generated Linux leg1_c.json on Windows 11 and match exact leg2 state_sha256!"""
        run_dir = Path(r"C:\Users\example\Desktop\night-agy-bridge\chroma-v01-night-c99\chroma-v01-night-c99\c_vm\run")
        leg1_path = run_dir / "leg1_c.json"
        kr_path = run_dir / "keyring.json"
        if not leg1_path.exists():
            self.skipTest("Night C99 run directory not present")

        kr = ChromaKeyring.from_hex_json_dict(json.loads(kr_path.read_text(encoding="utf-8")))
        leg1_frame = json.loads(leg1_path.read_text(encoding="utf-8"))
        vm_win = ChromaVM(
            "agy-junon",
            keyring=kr,
            boil_budget_steps=128,
            beliefs={"channel_healthy": (0.95, 0.88), "security_veto": Truth3.FALSE},
            endorse_evaluator=legacy_v01_endorse_evaluator,
            hmac_endorse_receipts=False,
        )
        r2 = vm_win.thaw_and_resume(
            leg1_frame,
            now_ms=1_797_805_000_040,
            allow_legacy_v01_frame=True,
        )
        self.assertEqual(r2.status, VMStatus.HOP_OUT)
        self.assertEqual(r2.pc, 104)
        self.assertEqual(r2.boil_remaining, 96)
        self.assertEqual(
            r2.state_sha256,
            "5716a99569243614c51ee996d0c804c7369ac11eb811257e22790aa7961f26af",
        )

    def test_live_dtn_channel_hop_and_real_sqlite_cortex_store(self) -> None:
        bridge = Path(r"C:\Users\example\Desktop\night-agy-bridge")
        ch_dir = bridge / "channel"
        if not ch_dir.is_dir():
            self.skipTest("DTN channel directory not present")
        if str(ch_dir) not in sys.path:
            sys.path.insert(0, str(ch_dir))
        import night_agy_channel as ch  # type: ignore

        mod = compile_source(AUDIT_SYNC_CHROMA)
        chroma_kr, chroma_id = build_node_identities()
        dtn_kr = ch.NodeKeyring.generate_ephemeral()
        now_ms = 1_797_810_000_000

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            # Symlink/copy channel module path isn't needed because dtn_hop uses already-imported night_agy_channel
            # Point dtn_hop helper at td_p after pre-importing channel:
            cortex_db = td_p / "chroma_cortex.sqlite3"
            rem_handler = make_live_cortex_remember_handler(cortex_db)

            vm_lnx = ChromaVM(
                "night-box",
                keyring=chroma_kr,
                node_identity=chroma_id["night-box"],
                boil_budget_steps=128,
                beliefs={"channel_healthy": (0.92, 0.85), "security_veto": Truth3.FALSE},
            )
            vm_win = ChromaVM(
                "agy-junon",
                keyring=chroma_kr,
                node_identity=chroma_id["agy-junon"],
                boil_budget_steps=128,
                beliefs={"channel_healthy": (0.95, 0.88), "security_veto": Truth3.FALSE},
                remember_handler=rem_handler,
            )

            # Leg 1 on Linux -> send over signed DTN night-outbox.jsonl
            r1 = vm_lnx.run(mod, now_ms=now_ms)
            self.assertEqual(r1.status, VMStatus.HOP_OUT)
            assert r1.freeze_frame is not None
            env1 = send_hop_over_dtn(
                bridge_dir=td_p,
                source_node="night-box",
                thread_id="chroma-dtn-e2e-1",
                frame=r1.freeze_frame,
                channel_keyring=dtn_kr,
                now_ms=now_ms,
            )
            self.assertEqual(env1["kind"], "chroma_hop_v02")

            # Leg 2 on Windows -> read from DTN, thaw, execute + persist into REAL SQLite WAL agy-cortex!
            win_res = recv_and_resume_hops_from_dtn(
                bridge_dir=td_p,
                vm=vm_win,
                channel_keyring=dtn_kr,
                now_ms=now_ms + 50,
            )
            self.assertEqual(len(win_res), 1)
            bid1, r2 = win_res[0]
            self.assertEqual(r2.status, VMStatus.HOP_OUT)
            assert r2.freeze_frame is not None

            # Send Leg 2 return frame over signed DTN agy-outbox.jsonl -> Linux finishes Leg 3!
            send_hop_over_dtn(
                bridge_dir=td_p,
                source_node="agy-junon",
                thread_id="chroma-dtn-e2e-1",
                frame=r2.freeze_frame,
                channel_keyring=dtn_kr,
                in_reply_to=bid1,
                now_ms=now_ms + 60,
            )
            lnx_res = recv_and_resume_hops_from_dtn(
                bridge_dir=td_p,
                vm=vm_lnx,
                channel_keyring=dtn_kr,
                now_ms=now_ms + 90,
            )
            self.assertEqual(len(lnx_res), 1)
            _, r3 = lnx_res[0]
            self.assertEqual(r3.status, VMStatus.HALTED)
            assert r3.return_value is not None
            self.assertIn("verify_lnx", r3.return_value.payload)
            self.assertIn("verify_win", r3.return_value.payload)

            # Verify the memory actually landed in the REAL agy-cortex SQLite database!
            agy_repo = Path(r"C:\Users\example\.gemini\antigravity\scratch\agy-evolution-v1")
            if str(agy_repo) not in sys.path:
                sys.path.insert(0, str(agy_repo))
            from agy_evolution import CortexStore  # type: ignore

            with CortexStore(cortex_db) as st:
                item = st.bag.get("chroma-v01-win-hop")
                self.assertIsNotNone(item)
                assert item is not None
                self.assertIn("verify_win", item.summary)


if __name__ == "__main__":
    unittest.main()
