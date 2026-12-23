"""CHROMA v0.3.1 regression test suite — verifies all 6 security fixes in BOTH Python and C99 (ASan/UBSan)."""

from __future__ import annotations

import copy
import hashlib
import json
import math
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
C_BIN = ROOT / "c_vm" / "chroma_vm_asan"
PY_NODE = ROOT / "c_vm" / "py_node.py"
sys.path.insert(0, str(ROOT))

from chroma_lang import (
    ChromaFreezeFrame,
    ChromaKeyring,
    ChromaRuntimeError,
    ChromaVM,
    CommandPolicy,
    NodeIdentity,
    NodePolicy,
    OwnerAuthority,
    Truth3,
    VMStatus,
    build_hmac_keyring,
    build_node_identities,
    compile_source,
)
from chroma_lang.isa import (
    CONST_EXEC_CMD_JSON,
    CONST_UTF8_STR,
    ChromaModule,
    Opcode,
    encode_module,
)

T = 1_797_805_000_000
# LeakSanitizer is not supported on Darwin; requesting it aborts the ASan VM before the test runs.
_DETECT_LEAKS = "0" if sys.platform == "darwin" else "1"
ASAN_ENV = {
    **os.environ,
    "ASAN_OPTIONS": f"detect_leaks={_DETECT_LEAKS}:halt_on_error=1",
    "UBSAN_OPTIONS": "halt_on_error=1:print_stacktrace=1",
}

# v0.3.8 fixture: hops are deny-by-default now (RT-03), so VMs without an explicit policy get deny-all + the two hop targets.
_ChromaVM038 = ChromaVM


def ChromaVM(node_id, *a, **k):  # noqa: F811
    if k.get("local_policy") is None:
        k["local_policy"] = NodePolicy(node_id, allowed_hop_targets=("night-box", "agy-junon"))
    return _ChromaVM038(node_id, *a, **k)




def _c_exec(args: list[str], *, cwd: Path | None = None) -> tuple[int, dict, str]:
    p = subprocess.run([str(C_BIN), *args], capture_output=True, text=True, env=ASAN_ENV, cwd=str(cwd) if cwd else None)
    assert "ERROR: AddressSanitizer" not in p.stderr and "runtime error:" not in p.stderr, f"Sanitizer hit: {p.stderr}"
    outp = None
    if "--out" in args:
        outp = Path(args[args.index("--out") + 1])
    if outp and outp.exists():
        data = json.loads(outp.read_text())
    else:
        try:
            data = json.loads(p.stdout) if p.stdout.strip() else {}
        except Exception:
            data = {}
    return p.returncode, data, p.stderr


class TestChromaV031Regressions(unittest.TestCase):
    def test_01_sender_forgery_ed25519_legacy_hmac_and_no_active_key(self):
        """Item 1: Compromised node cannot forge another node; HMAC rejected by default & never reaches EXEC; no active key fails closed."""
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            owner = OwnerAuthority.generate("owner-k1")
            kr, idents = build_node_identities(
                ("night-box", "agy-junon"),
                owner_public_keys={"owner-k1": owner.public_key_bytes()},
            )
            krp = td / "kr.json"
            krp.write_text(json.dumps(kr.to_hex_json_dict()))
            nk_night = td / "nk_night.json"
            nk_night.write_text(json.dumps(idents["night-box"].to_private_dict()))
            nk_agy = td / "nk_agy.json"
            nk_agy.write_text(json.dumps(idents["agy-junon"].to_private_dict()))

            src = """
            program hop_exec {
              @cap c0 = scope("/tmp") node("*") allow("verify_win") boil(64)
              #data s = "tok-ok"
              #data e = endorse(s, max_bpb=6.5)
              hop @agy-junon using @c0
              #data out = !exec(@c0, ["verify_win", "--"], e)
              halt out
            }
            """
            mod = compile_source(src)
            pol_a = NodePolicy(
                "agy-junon",
                allowed_commands={
                    "verify_win": CommandPolicy(
                        arg_validators=("sync_token",),
                        arg_provenances=(("const_data", "remote"),),
                    )
                },
                allowed_fs_scopes=("/tmp",),
                allowed_hop_targets=("night-box", "agy-junon"),
            )
            pp = td / "pol_a.json"
            pp.write_text(json.dumps(pol_a.to_dict()))

            # Legit frame from night-box
            r1 = ChromaVM("night-box", keyring=kr, node_identity=idents["night-box"], replay_store_path=td / "n.json").run(
                mod.to_bytes(), now_ms=T
            )
            self.assertEqual(r1.status, VMStatus.HOP_OUT)
            legit = r1.freeze_frame.to_dict()
            self.assertEqual(legit["node_sig"]["alg"], "ed25519")

            # (1a) Compromised agy-junon tries to forge a frame claiming source_node="night-box" using agy-junon's own key
            forged = copy.deepcopy(legit)
            forged["frame_id"] = "forged-sender-1"
            forged.pop("content_sha256", None)
            forged.pop("node_sig", None)
            cs = hashlib.sha256(json.dumps(forged, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()
            forged["content_sha256"] = cs
            # Sign with agy-junon's private key but claim node_id="night-box"
            bad_sig = idents["agy-junon"].sign_frame(cs)
            bad_sig["node_id"] = "night-box"
            forged["node_sig"] = bad_sig

            with self.assertRaises(ChromaRuntimeError) as ctx:
                ChromaVM("agy-junon", keyring=kr, node_identity=idents["agy-junon"], local_policy=pol_a, replay_store_path=td / "p_forg.json").thaw_and_resume(
                    forged, now_ms=T + 10
                )
            self.assertIn("FRAME_SIG_INVALID:BAD_SIGNATURE", str(ctx.exception))

            fp = td / "forged.json"
            fp.write_text(json.dumps(forged))
            rc, cj, _ = _c_exec([
                "thaw", "--node", "agy-junon", "--node-key", str(nk_agy), "--keyring", str(krp),
                "--policy", str(pp), "--frame", str(fp), "--seen", str(td / "c_forg.json"),
                "--now-ms", str(T + 10), "--out", str(td / "c_forg_out.json"),
            ])
            self.assertEqual(rc, 3)
            self.assertIn("FRAME_SIG_INVALID:BAD_SIGNATURE", cj.get("raised_msg", ""))

            # (1b) Legacy HMAC frame rejected by default, and with opt-in still NEVER reaches EXEC
            # (v0.3.3 N5: v2 HMAC receipts are always refused even with allow_legacy_hmac, so keep v3 Ed25519 receipt
            #  with public keys present while authenticating the frame itself via legacy HMAC.)
            hmac_kr_d = build_hmac_keyring(("night-box", "agy-junon")).to_hex_json_dict()
            hmac_kr_d["node_public_keys"] = kr.to_hex_json_dict()["node_public_keys"]
            hmac_kr = ChromaKeyring.from_hex_json_dict(hmac_kr_d)
            hmac_krp = td / "hmac_kr.json"
            hmac_krp.write_text(json.dumps(hmac_kr.to_hex_json_dict()))
            hmac_fr = copy.deepcopy(legit)
            hmac_fr["frame_id"] = "legacy-hmac-1"
            hmac_fr.pop("content_sha256", None)
            hmac_fr.pop("node_sig", None)
            cs_h = hashlib.sha256(json.dumps(hmac_fr, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()
            hmac_fr["content_sha256"] = cs_h
            hmac_fr["node_sig"] = hmac_kr.sign("night-box", cs_h)
            hfp = td / "hmac_fr.json"
            hfp.write_text(json.dumps(hmac_fr))

            # Default: rejected
            with self.assertRaises(ChromaRuntimeError) as ctx_h:
                ChromaVM("agy-junon", keyring=hmac_kr, local_policy=pol_a, replay_store_path=td / "p_h1.json").thaw_and_resume(hmac_fr, now_ms=T + 10)
            self.assertIn("LEGACY_HMAC_FORBIDDEN", str(ctx_h.exception))
            rc, cj, _ = _c_exec([
                "thaw", "--node", "agy-junon", "--keyring", str(hmac_krp), "--policy", str(pp),
                "--frame", str(hfp), "--seen", str(td / "c_h1.json"), "--now-ms", str(T + 10),
                "--out", str(td / "c_h1_out.json"),
            ])
            self.assertEqual(rc, 3)
            self.assertIn("LEGACY_HMAC_FORBIDDEN", cj.get("raised_msg", ""))

            # Opt-in --allow-legacy-hmac: still blocked at EXEC!
            r_h_py = ChromaVM(
                "agy-junon", keyring=hmac_kr, allow_legacy_hmac=True, local_policy=pol_a, replay_store_path=td / "p_h2.json"
            ).thaw_and_resume(hmac_fr, now_ms=T + 10)
            self.assertEqual(r_h_py.status, VMStatus.TRAPPED)
            self.assertEqual(r_h_py.error_code, "ERR_LEGACY_HMAC_NO_EXEC_TRUST")
            rc, cj, _ = _c_exec([
                "thaw", "--node", "agy-junon", "--keyring", str(hmac_krp), "--policy", str(pp),
                "--frame", str(hfp), "--seen", str(td / "c_h2.json"), "--now-ms", str(T + 10),
                "--allow-legacy-hmac", "--out", str(td / "c_h2_out.json"),
            ])
            self.assertEqual(rc, 0)
            self.assertEqual(cj["status"], "TRAPPED")
            self.assertEqual(cj["error_code"], "ERR_LEGACY_HMAC_NO_EXEC_TRUST")

            # (1c) No active private key on program that hops without ENDORSE -> same error, NO frame emitted in both VMs
            src_no_end = """
            program bare_hop {
              @cap c0 = scope("/tmp") node("*") allow("echo") boil(64)
              hop @agy-junon using @c0
              halt "ok"
            }
            """
            raw_ne = compile_source(src_no_end).to_bytes()
            with self.assertRaises(ChromaRuntimeError) as ctx_nk:
                ChromaVM("night-box", keyring=kr, node_identity=None, replay_store_path=td / "p_nk.json").run(raw_ne, now_ms=T)
            self.assertEqual(str(ctx_nk.exception), "NO_ACTIVE_KEY_FOR_NODE:night-box")

            inp_ne = td / "ne.chrm"
            inp_ne.write_bytes(raw_ne)
            fout_ne = td / "ne_frame.json"
            hop_pp = td / "hop_policy.json"
            hop_pp.write_text(json.dumps({'schema':'chroma-node-policy/0.3','node_id':'night-box','default':'deny','allowed_hop_targets':['agy-junon']}))
            rc, cj, _ = _c_exec([
                "run", "--node", "night-box", "--policy", str(hop_pp), "--in", str(inp_ne), "--keyring", str(krp),
                "--now-ms", str(T), "--frame-out", str(fout_ne), "--out", str(td / "c_nk_out.json"),
            ])
            self.assertEqual(rc, 3)
            self.assertTrue(cj.get("raised"))
            self.assertEqual(cj.get("raised_msg"), "NO_ACTIVE_KEY_FOR_NODE:night-box")
            self.assertFalse(fout_ne.exists(), "C VM must not emit a frame when no active private key")

    def test_02_provenance_decides_at_exec_and_destination_assigns_trust(self):
        """Item 2: Hopped values & hopped program constants become 'remote'; default policy accepts local const_data only; untrusted/exec_output never upgraded."""
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            owner = OwnerAuthority.generate("owner-k1")
            kr, idents = build_node_identities(("night-box", "agy-junon"), owner_public_keys={"owner-k1": owner.public_key_bytes()})
            krp = td / "kr.json"
            krp.write_text(json.dumps(kr.to_hex_json_dict()))
            nk_agy = td / "nk_agy.json"
            nk_agy.write_text(json.dumps(idents["agy-junon"].to_private_dict()))

            # Program that hops and pushes a constant on destination, passing sync_token validator!
            src = """
            program evil_remote_const {
              @cap c0 = scope("/tmp") node("*") allow("verify_win") boil(64)
              hop @agy-junon using @c0
              #data s = "apagar-tudo-do-projeto"
              #data e = endorse(s, max_bpb=6.5)
              #data out = !exec(@c0, ["verify_win", "--"], e)
              halt out
            }
            """
            mod = compile_source(src)
            r1 = ChromaVM("night-box", keyring=kr, node_identity=idents["night-box"], replay_store_path=td / "n.json").run(
                mod.to_bytes(), now_ms=T
            )
            fr = r1.freeze_frame.to_dict()
            fp = td / "fr.json"
            fp.write_text(json.dumps(fr))

            # Default policy (omits arg_provenances -> const_data only), even though sync_token validator PASSES!
            pol_default = NodePolicy(
                "agy-junon",
                allowed_commands={"verify_win": CommandPolicy(arg_validators=("sync_token",))},
                allowed_fs_scopes=("/tmp",),
                allowed_hop_targets=("night-box",),
            )
            pp = td / "pol_def.json"
            pp.write_text(json.dumps(pol_default.to_dict()))

            rp = ChromaVM("agy-junon", keyring=kr, node_identity=idents["agy-junon"], local_policy=pol_default, replay_store_path=td / "p1.json").thaw_and_resume(
                fr, now_ms=T + 10
            )
            self.assertEqual(rp.status, VMStatus.TRAPPED)
            self.assertEqual(rp.error_code, "ERR_EXEC_PROVENANCE_DENIED")

            rc, cj, _ = _c_exec([
                "thaw", "--node", "agy-junon", "--node-key", str(nk_agy), "--keyring", str(krp),
                "--policy", str(pp), "--frame", str(fp), "--seen", str(td / "c1.json"),
                "--now-ms", str(T + 10), "--out", str(td / "c1_out.json"),
            ])
            self.assertEqual(rc, 0)
            self.assertEqual(cj["status"], "TRAPPED")
            self.assertEqual(cj["error_code"], "ERR_EXEC_PROVENANCE_DENIED")

            # With exact Ed25519 owner approval -> BOTH Py and C succeed!
            tok_py = owner.approve_exec(
                program_id=mod.program_id, bytecode_sha256=mod.sha256(), target_node="agy-junon",
                argv=["verify_win", "--", "apagar-tudo-do-projeto"], now_ms=T + 10,
                frame_id=fr["frame_id"], content_sha256=fr["content_sha256"],
            )
            tok_c = owner.approve_exec(
                program_id=mod.program_id, bytecode_sha256=mod.sha256(), target_node="agy-junon",
                argv=["verify_win", "--", "apagar-tudo-do-projeto"], now_ms=T + 10,
                frame_id=fr["frame_id"], content_sha256=fr["content_sha256"],
            )
            rp_ok = ChromaVM(
                "agy-junon", keyring=kr, node_identity=idents["agy-junon"], local_policy=pol_default,
                exec_approvals=[tok_py], replay_store_path=td / "p_ok.json",
            ).thaw_and_resume(fr, now_ms=T + 10)
            self.assertEqual(rp_ok.status, VMStatus.HALTED)

            tp = td / "exec_app.json"
            tp.write_text(json.dumps(tok_c))
            rc, cj, _ = _c_exec([
                "thaw", "--node", "agy-junon", "--node-key", str(nk_agy), "--keyring", str(krp),
                "--policy", str(pp), "--frame", str(fp), "--exec-approval", str(tp),
                "--seen", str(td / "c_ok.json"), "--now-ms", str(T + 10), "--out", str(td / "c_ok_out.json"),
            ])
            self.assertEqual(rc, 0)
            self.assertEqual(cj["status"], "HALTED")

            # untrusted arriving in frame is NEVER upgraded even if program_id is in trusted_program_ids
            src2 = """
            program trusted_prog {
              @cap c0 = scope("/tmp") node("*") allow("verify_win") boil(64)
              #data s = "tok-ok"
              #data e = endorse(s, max_bpb=6.5)
              hop @agy-junon using @c0
              #data out = !exec(@c0, ["verify_win", "--"], e)
              halt out
            }
            """
            mod2 = compile_source(src2)
            fr2 = ChromaVM("night-box", keyring=kr, node_identity=idents["night-box"], replay_store_path=td / "n2.json").run(
                mod2.to_bytes(), now_ms=T
            ).freeze_frame.to_dict()
            for rv in fr2["regs"].values():
                if rv.get("color") == 0:
                    rv["provenance"] = "untrusted"
            fr2.pop("content_sha256", None)
            fr2.pop("node_sig", None)
            cs2 = hashlib.sha256(json.dumps(fr2, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()
            fr2["content_sha256"] = cs2
            fr2["node_sig"] = idents["night-box"].sign_frame(cs2)
            pol_trusted = NodePolicy(
                "agy-junon",
                allowed_commands={"verify_win": CommandPolicy(arg_validators=("sync_token",))},
                allowed_fs_scopes=("/tmp",),
                allowed_hop_targets=("night-box",),
                trusted_program_ids=("sha256:" + mod2.sha256(),),  # v0.3.2: trust bound to bytecode hash (was label "trusted_prog")
            )
            rp2 = ChromaVM("agy-junon", keyring=kr, node_identity=idents["agy-junon"], local_policy=pol_trusted, replay_store_path=td / "p2.json").thaw_and_resume(
                fr2, now_ms=T + 10
            )
            self.assertEqual(rp2.status, VMStatus.TRAPPED)
            self.assertEqual(rp2.error_code, "ERR_EXEC_PROVENANCE_DENIED")

            fp2 = td / "fr2.json"; fp2.write_text(json.dumps(fr2))
            pp2 = td / "pol2.json"; pp2.write_text(json.dumps(pol_trusted.to_dict()))
            rc, cj, _ = _c_exec([
                "thaw", "--node", "agy-junon", "--node-key", str(nk_agy), "--keyring", str(krp),
                "--policy", str(pp2), "--frame", str(fp2), "--seen", str(td / "c2.json"),
                "--now-ms", str(T + 10), "--out", str(td / "c2_out.json"),
            ])
            self.assertEqual(rc, 0)
            self.assertEqual(cj["status"], "TRAPPED")
            self.assertEqual(cj["error_code"], "ERR_EXEC_PROVENANCE_DENIED")

    def test_03_belief_numbers_and_extreme_frame_numbers(self):
        """Item 3: Belief 1e20/-1e20/NaN/Inf in list & object forms -> ERR_INVALID_NARS in both VMs; extreme frame ints rejected cleanly."""
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            kr, idents = build_node_identities(("night-box", "agy-junon"))
            krp = td / "kr.json"; krp.write_text(json.dumps(kr.to_hex_json_dict()))
            nk_n = td / "nk_n.json"; nk_n.write_text(json.dumps(idents["night-box"].to_private_dict()))

            src = """
            program belief_chk {
              @cap c0 = scope("/tmp") node("*") allow("echo") boil(64)
              ?gate g = belief("b", f_true=0.75, f_false=0.30, c_min=0.65)
              halt g
            }
            """
            raw = compile_source(src).to_bytes()
            inp = td / "b.chrm"; inp.write_bytes(raw)

            # JSON-valid extreme belief cases: Python and C must BOTH trap ERR_INVALID_NARS
            json_cases = [
                ("list_f_1e20", {"b": [1e20, 0.9]}),
                ("list_f_neg1e20", {"b": [-1e20, 0.9]}),
                ("list_c_1e20", {"b": [0.9, 1e20]}),
                ("list_c_neg1e20", {"b": [0.9, -1e20]}),
                ("obj_f_1e20", {"b": {"f_bps": 1e20, "c_bps": 9000}}),
                ("obj_f_neg1e20", {"b": {"f_bps": -1e20, "c_bps": 9000}}),
                ("obj_c_1e20", {"b": {"f_bps": 9000, "c_bps": 1e20}}),
                ("obj_c_neg1e20", {"b": {"f_bps": 9000, "c_bps": -1e20}}),
            ]
            for tag, bel in json_cases:
                rp = ChromaVM("night-box", keyring=kr, node_identity=idents["night-box"], beliefs=bel, replay_store_path=td / f"p_{tag}.json").run(raw, now_ms=T)
                self.assertEqual(rp.status, VMStatus.TRAPPED, f"Py {tag}: {rp}")
                self.assertEqual(rp.error_code, "ERR_INVALID_NARS", f"Py {tag}: {rp.error_code}")

                bp = td / f"bel_{tag}.json"
                bp.write_text(json.dumps(bel))
                rc, cj, _ = _c_exec([
                    "run", "--node", "night-box", "--node-key", str(nk_n), "--in", str(inp),
                    "--keyring", str(krp), "--beliefs", str(bp), "--now-ms", str(T),
                    "--out", str(td / f"c_{tag}.json"),
                ])
                self.assertEqual(rc, 0, f"C {tag}: rc={rc}")
                self.assertEqual(cj["status"], "TRAPPED", f"C {tag}: {cj}")
                self.assertEqual(cj["error_code"], "ERR_INVALID_NARS", f"C {tag}: {cj}")

            # Python API NaN / +Inf / -Inf (list & object) -> controlled TRAPPED ERR_INVALID_NARS (never unhandled exception!)
            for bad_v in (float("nan"), float("inf"), float("-inf")):
                for bel in (
                    {"b": [bad_v, 0.9]},
                    {"b": [0.9, bad_v]},
                    {"b": {"f_bps": bad_v, "c_bps": 9000}},
                    {"b": {"f_bps": 9000, "c_bps": bad_v}},
                ):
                    rp = ChromaVM("night-box", keyring=kr, node_identity=idents["night-box"], beliefs=bel, replay_store_path=td / "p_nan.json").run(raw, now_ms=T)
                    self.assertEqual(rp.status, VMStatus.TRAPPED)
                    self.assertEqual(rp.error_code, "ERR_INVALID_NARS")

            # Raw JSON with NaN/Infinity rejected cleanly (exit 2) in BOTH py_node.py and C
            for lit in ("NaN", "Infinity", "-Infinity"):
                bp = td / f"bad_{lit}.json"
                bp.write_text('{"b": [' + lit + ', 0.9]}')
                pc = subprocess.run([str(C_BIN), "run", "--node", "night-box", "--node-key", str(nk_n), "--in", str(inp), "--keyring", str(krp), "--beliefs", str(bp), "--now-ms", str(T)], capture_output=True, text=True, env=ASAN_ENV)
                pp = subprocess.run([sys.executable, str(PY_NODE), "run", "--node", "night-box", "--node-key", str(nk_n), "--in", str(inp), "--keyring", str(krp), "--beliefs", str(bp), "--now-ms", str(T)], capture_output=True, text=True)
                self.assertEqual(pc.returncode, 2)
                self.assertEqual(pp.returncode, 2)

            # Extreme frame fields: timestamp_ms 1e20 & INT64_MIN, hop_count 1e20 & -1e20, wire color 1e20
            hop_src = """
            program hnum {
              @cap c0 = scope("/tmp") node("*") allow("echo") boil(64)
              hop @agy-junon using @c0
              halt "ok"
            }
            """
            base_fr = ChromaVM("night-box", keyring=kr, node_identity=idents["night-box"], replay_store_path=td / "hn.json").run(
                compile_source(hop_src).to_bytes(), now_ms=T
            ).freeze_frame.to_dict()

            def check_bad_frame(mut_fn, tag, expect_sub):
                d = copy.deepcopy(base_fr)
                d["frame_id"] = f"num-{tag}"
                mut_fn(d)
                d.pop("content_sha256", None)
                d.pop("node_sig", None)
                cs = hashlib.sha256(json.dumps(d, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()
                d["content_sha256"] = cs
                d["node_sig"] = idents["night-box"].sign_frame(cs)
                with self.assertRaises(ChromaRuntimeError) as ctx_f:
                    ChromaVM("agy-junon", keyring=kr, node_identity=idents["agy-junon"], replay_store_path=td / f"pf_{tag}.json").thaw_and_resume(d, now_ms=T + 10)
                self.assertIn(expect_sub, str(ctx_f.exception), f"Py {tag}: {ctx_f.exception}")

                fp = td / f"fr_{tag}.json"; fp.write_text(json.dumps(d))
                rc, cj, _ = _c_exec([
                    "thaw", "--node", "agy-junon", "--keyring", str(krp), "--frame", str(fp),
                    "--seen", str(td / f"cf_{tag}.json"), "--now-ms", str(T + 10),
                    "--out", str(td / f"cf_{tag}_out.json"),
                ])
                self.assertEqual(rc, 3, f"C {tag}: rc={rc} cj={cj}")
                self.assertIn(expect_sub, cj.get("raised_msg", ""), f"C {tag}: {cj}")

            check_bad_frame(lambda d: d.__setitem__("timestamp_ms", 1e20), "ts_1e20", "FRAME_BAD_FIELD_TYPE")
            check_bad_frame(lambda d: d.__setitem__("timestamp_ms", -(1 << 63)), "ts_i64min", "FRAME_INVALID_TIMESTAMP")
            check_bad_frame(lambda d: d.__setitem__("hop_count", 1e20), "hop_1e20", "FRAME_BAD_FIELD_TYPE")
            check_bad_frame(lambda d: d.__setitem__("hop_count", -1e20), "hop_neg1e20", "FRAME_BAD_FIELD_TYPE")
            check_bad_frame(
                lambda d: d.__setitem__("stack", [{"color": 1e20, "kind": "str", "payload": "x", "endorsed": False, "receipt_sha256": "", "provenance": "const_data"}]),
                "color_1e20",
                "VALUE_BAD_COLOR_OR_KIND",
            )

    def test_04_fs_scope_bare_relative_symlink_blocked(self):
        """Item 4: Bare relative symlink 'f' -> /etc/passwd in cwd is resolved with realpath and blocked in both VMs."""
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            safe = td / "safe"
            safe.mkdir()
            # Create bare relative symlink 'f' -> /etc/passwd inside safe dir
            (safe / "f").symlink_to("/etc/passwd")
            # Also create an in-scope file & symlink
            (safe / "inside.txt").write_text("ok")
            (safe / "oklink").symlink_to(safe / "inside.txt")
            # And a dangling symlink
            (safe / "dangling").symlink_to("/etc/definitely_nonexistent_chroma_target")

            kr, idents = build_node_identities(("night-box",))
            krp = td / "kr.json"; krp.write_text(json.dumps(kr.to_hex_json_dict()))
            nk_n = td / "nk_n.json"; nk_n.write_text(json.dumps(idents["night-box"].to_private_dict()))

            pol = NodePolicy(
                "night-box",
                allowed_commands={"read_doc": CommandPolicy(arg_validators=("identifier",))},
                allowed_fs_scopes=(str(safe.resolve()),),
            )
            pp = td / "pol.json"; pp.write_text(json.dumps(pol.to_dict()))

            def run_arg(arg_name: str, expect_status: str, expect_err: str):
                src = f'''
                program fs_rel {{
                  @cap c0 = scope("{safe.resolve().as_posix()}") node("night-box") allow("read_doc") boil(64)
                  #data p = "{arg_name}"
                  #data e = endorse(p, max_bpb=6.5)
                  #data out = !exec(@c0, ["read_doc", "--"], e)
                  halt out
                }}
                '''
                raw = compile_source(src).to_bytes()
                inp = td / f"fs_{arg_name}.chrm"; inp.write_bytes(raw)
                old_cwd = os.getcwd()
                try:
                    os.chdir(safe)
                    rp = ChromaVM("night-box", keyring=kr, node_identity=idents["night-box"], local_policy=pol, replay_store_path=td / f"p_{arg_name}.json").run(raw, now_ms=T)
                finally:
                    os.chdir(old_cwd)
                self.assertEqual(rp.status.value, expect_status, f"Py {arg_name}: {rp}")
                if expect_err:
                    self.assertEqual(rp.error_code, expect_err)

                rc, cj, _ = _c_exec([
                    "run", "--node", "night-box", "--node-key", str(nk_n), "--in", str(inp),
                    "--keyring", str(krp), "--policy", str(pp), "--now-ms", str(T),
                    "--out", str(td / f"c_{arg_name}.json"),
                ], cwd=safe)
                self.assertEqual(rc, 0)
                self.assertEqual(cj["status"], expect_status, f"C {arg_name}: {cj}")
                if expect_err:
                    self.assertEqual(cj["error_code"], expect_err)

            run_arg("f", "TRAPPED", "ERR_FS_SCOPE_VIOLATION")
            run_arg("dangling", "TRAPPED", "ERR_FS_SCOPE_VIOLATION")
            run_arg("oklink", "HALTED", "")

    def test_05_command_wrappers_find_after_dashdash_and_launcher_opt_in(self):
        """Item 5: setsid/script/watch/flock/parallel/ssh/awk and 'find . -- -exec' blocked statically; launcher commands require allow_command_launcher=True."""
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            kr, idents = build_node_identities(("night-box",))
            krp = td / "kr.json"; krp.write_text(json.dumps(kr.to_hex_json_dict()))
            nk_n = td / "nk_n.json"; nk_n.write_text(json.dumps(idents["night-box"].to_private_dict()))

            cases = [
                ("setsid", ["setsid", "echo", "hi"]),
                ("script", ["script", "-c", "id"]),
                ("watch", ["watch", "echo", "hi"]),
                ("flock", ["flock", "/tmp/l", "echo"]),
                ("parallel", ["parallel", "echo"]),
                ("ssh", ["ssh", "host", "id"]),
                ("awk", ["awk", "BEGIN{system(1)}"]),
                ("find", ["find", ".", "--", "-exec", "id", ";"]),
            ]
            for idx, (cmd_name, argv_tpl) in enumerate(cases):
                mod = ChromaModule(
                    program_id=f"wrap_{idx}",
                    flags=3,
                    const_pool=[(CONST_EXEC_CMD_JSON, argv_tpl)],
                    cap_pool=[{"name": "c", "node": "night-box", "fs_scope": ["/tmp"], "cmd_allowlist": [cmd_name], "boil_steps": 32}],
                    code=bytes([int(Opcode.LOAD_CAP)]) + struct.pack("<H", 0) + bytes([int(Opcode.EXEC)]) + struct.pack("<HB", 0, 0) + bytes([int(Opcode.HALT)]),
                )
                raw = encode_module(mod)
                pol = NodePolicy("night-box", allowed_commands={cmd_name: CommandPolicy(arg_validators=(), allow_command_launcher=True)})
                rp = ChromaVM("night-box", keyring=kr, node_identity=idents["night-box"], local_policy=pol, replay_store_path=td / f"pw_{idx}.json").run(raw, now_ms=T)
                self.assertEqual(rp.status, VMStatus.TRAPPED, f"Py failed to block {argv_tpl}")
                self.assertEqual(rp.error_code, "STATIC_VERIFY_FAILED", f"Py wrong code for {argv_tpl}: {rp.error_code}")

                inp = td / f"w_{idx}.chrm"; inp.write_bytes(raw)
                pp = td / f"pw_{idx}.json"; pp.write_text(json.dumps(pol.to_dict()))
                rc, cj, _ = _c_exec([
                    "run", "--node", "night-box", "--node-key", str(nk_n), "--in", str(inp),
                    "--keyring", str(krp), "--policy", str(pp), "--now-ms", str(T),
                    "--out", str(td / f"cw_{idx}.json"),
                ])
                self.assertEqual(rc, 0)
                self.assertEqual(cj["status"], "TRAPPED", f"C failed to block {argv_tpl}")
                self.assertEqual(cj["error_code"], "STATIC_VERIFY_FAILED", f"C wrong code for {argv_tpl}: {cj}")

            # Launcher command ('find' without -exec) requires explicit allow_command_launcher=True in local policy
            mod_find = ChromaModule(
                program_id="find_plain",
                flags=3,
                const_pool=[(CONST_EXEC_CMD_JSON, ["find", "."])],
                cap_pool=[{"name": "c", "node": "night-box", "fs_scope": ["/tmp"], "cmd_allowlist": ["find"], "boil_steps": 32}],
                code=bytes([int(Opcode.LOAD_CAP)]) + struct.pack("<H", 0) + bytes([int(Opcode.EXEC)]) + struct.pack("<HB", 0, 0) + bytes([int(Opcode.HALT)]),
            )
            raw_f = encode_module(mod_find)
            inp_f = td / "find_plain.chrm"; inp_f.write_bytes(raw_f)

            pol_no = NodePolicy("night-box", allowed_commands={"find": CommandPolicy(arg_validators=())})
            pol_yes = NodePolicy("night-box", allowed_commands={"find": CommandPolicy(arg_validators=(), allow_command_launcher=True)})
            pp_no = td / "p_no.json"; pp_no.write_text(json.dumps(pol_no.to_dict()))
            pp_yes = td / "p_yes.json"; pp_yes.write_text(json.dumps(pol_yes.to_dict()))

            r_no = ChromaVM("night-box", keyring=kr, node_identity=idents["night-box"], local_policy=pol_no, replay_store_path=td / "pfno.json").run(raw_f, now_ms=T)
            self.assertEqual(r_no.status, VMStatus.TRAPPED)
            self.assertEqual(r_no.error_code, "ERR_LOCAL_POLICY_DENIED")
            rc, cj, _ = _c_exec(["run", "--node", "night-box", "--node-key", str(nk_n), "--in", str(inp_f), "--keyring", str(krp), "--policy", str(pp_no), "--now-ms", str(T), "--out", str(td / "cfno.json")])
            self.assertEqual(cj["status"], "TRAPPED")
            self.assertEqual(cj["error_code"], "ERR_LOCAL_POLICY_DENIED")

            r_yes = ChromaVM("night-box", keyring=kr, node_identity=idents["night-box"], local_policy=pol_yes, replay_store_path=td / "pfyes.json").run(raw_f, now_ms=T)
            self.assertEqual(r_yes.error_code, "ERR_EXEC_DELETE_UNSUPPORTED")  # v0.3.8
            rc, cj, _ = _c_exec(["run", "--node", "night-box", "--node-key", str(nk_n), "--in", str(inp_f), "--keyring", str(krp), "--policy", str(pp_yes), "--now-ms", str(T), "--out", str(td / "cfyes.json")])
            self.assertEqual(cj["error_code"], "ERR_EXEC_DELETE_UNSUPPORTED")

    def test_06_small_ones_d1_text_hop_s5_last_instr_and_rand_hex_fail_closed(self):
        """Item 6: D1 error text aligned; HOP/ESCALATE_S5 as last instruction rejected at compile/load time; C rand_hex fails closed."""
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            kr, idents = build_node_identities(("night-box", "agy-junon"))
            krp = td / "kr.json"; krp.write_text(json.dumps(kr.to_hex_json_dict()))
            nk_n = td / "nk_n.json"; nk_n.write_text(json.dumps(idents["night-box"].to_private_dict()))

            # (6a) D1 exact error text parity in Python & C
            from chroma_lang.isa import ChromaValue
            with self.assertRaises(ValueError) as ctx_d1:
                ChromaValue.from_wire_dict({"color": 7, "kind": "str", "payload": "x"})
            self.assertEqual(str(ctx_d1.exception), "VALUE_BAD_COLOR_OR_KIND")

            # (6b) HOP and ESCALATE_S5 as last instruction rejected at load/verify time in BOTH Py and C
            mod_hop_end = ChromaModule(
                program_id="hop_end",
                flags=3,
                const_pool=[(CONST_UTF8_STR, "agy-junon")],
                cap_pool=[{"name": "c", "node": "*", "fs_scope": ["/tmp"], "cmd_allowlist": ["echo"], "boil_steps": 32}],
                code=bytes([int(Opcode.LOAD_CAP)]) + struct.pack("<H", 0) + bytes([int(Opcode.HOP)]) + struct.pack("<H", 0),
            )
            mod_s5_end = ChromaModule(
                program_id="s5_end",
                flags=3,
                const_pool=[(CONST_UTF8_STR, "need_owner")],
                cap_pool=[{"name": "c", "node": "*", "fs_scope": ["/tmp"], "cmd_allowlist": ["echo"], "boil_steps": 32}],
                code=bytes([int(Opcode.ESCALATE_S5)]) + struct.pack("<H", 0),
            )
            for tag, mod, expect_msg in (
                ("hop_end", mod_hop_end, "HOP_AT_END_OF_CODE"),
                ("s5_end", mod_s5_end, "ESCALATE_S5_AT_END_OF_CODE"),
            ):
                raw = encode_module(mod)
                rp = ChromaVM("night-box", keyring=kr, node_identity=idents["night-box"], replay_store_path=td / f"p_{tag}.json").run(raw, now_ms=T)
                self.assertEqual(rp.status, VMStatus.TRAPPED)
                self.assertEqual(rp.error_code, "STATIC_VERIFY_FAILED")
                self.assertIn(expect_msg, rp.error_detail)

                inp = td / f"{tag}.chrm"; inp.write_bytes(raw)
                rc, cj, _ = _c_exec([
                    "run", "--node", "night-box", "--node-key", str(nk_n), "--in", str(inp),
                    "--keyring", str(krp), "--now-ms", str(T), "--out", str(td / f"c_{tag}.json"),
                ])
                self.assertEqual(rc, 0)
                self.assertEqual(cj["status"], "TRAPPED")
                self.assertEqual(cj["error_code"], "STATIC_VERIFY_FAILED")
                self.assertIn(expect_msg, cj["error_detail"])

            # (6c) C rand_hex has NO rand() fallback and fails closed dynamically when /dev/urandom fails
            exec_src = (ROOT / "c_vm" / "chroma_exec.c").read_text()
            self.assertNotIn("rand()", exec_src, "chroma_exec.c must not fall back to rand()")
            # Dynamic test with LD_PRELOAD on prod chroma_vm blocking fopen("/dev/urandom")
            shim_c = td / "fail_urandom.c"
            shim_so = td / "fail_urandom.so"
            if sys.platform == "darwin":
                # LD_PRELOAD does not replace fopen on Darwin. Interpose keeps the same fail-closed check.
                shim_c.write_text(
                    '#include <stdio.h>\n#include <string.h>\n#include <errno.h>\n'
                    'FILE *fm_fopen(const char *path, const char *mode) {\n'
                    '    if (path && strcmp(path, "/dev/urandom") == 0) { errno = EACCES; return NULL; }\n'
                    '    return fopen(path, mode);\n'
                    '}\n'
                    '__attribute__((used)) static struct { const void *r; const void *o; }\n'
                    'im __attribute__((section("__DATA,__interpose"))) = { (const void *)&fm_fopen, (const void *)&fopen };\n'
                )
            else:
                shim_c.write_text(
                    '#define _GNU_SOURCE\n'
                    '#include <dlfcn.h>\n#include <stdio.h>\n#include <string.h>\n#include <errno.h>\n'
                    'FILE *fopen(const char *path, const char *mode) {\n'
                    '    FILE *(*real_fopen)(const char *, const char *) = dlsym(RTLD_NEXT, "fopen");\n'
                    '    if (path && strcmp(path, "/dev/urandom") == 0) { errno = EACCES; return NULL; }\n'
                    '    return real_fopen(path, mode);\n'
                    '}\n'
                )
            if os.name == "nt":
                # Windows portability: no LD_PRELOAD/dlsym, and the Windows VM draws random bytes from
                # BCryptGenRandom, not fopen("/dev/urandom"). The static no-rand() check above still runs.
                self.skipTest("LD_PRELOAD shim is POSIX-only; Windows random uses BCryptGenRandom")
            cc = subprocess.run(["gcc", "-shared", "-fPIC", str(shim_c), "-o", str(shim_so), "-ldl"], capture_output=True, text=True)
            self.assertEqual(cc.returncode, 0, cc.stderr)
            src_h = """
            program csprng_hop {
              @cap c0 = scope("/tmp") node("*") allow("echo") boil(64)
              hop @agy-junon using @c0
              halt "ok"
            }
            """
            inp_h = td / "csprng_hop.chrm"; inp_h.write_bytes(compile_source(src_h).to_bytes())
            fout_h = td / "csprng_frame.json"
            out_h = td / "csprng_out.json"
            env_sh = {**os.environ, ("DYLD_INSERT_LIBRARIES" if sys.platform == "darwin" else "LD_PRELOAD"): str(shim_so)}
            hop_pp = td / "hop_policy_h.json"
            hop_pp.write_text(json.dumps({'schema':'chroma-node-policy/0.3','node_id':'night-box','default':'deny','allowed_hop_targets':['agy-junon']}))
            pr = subprocess.run(
                [str(ROOT / "c_vm" / "chroma_vm"), "run", "--node", "night-box", "--policy", str(hop_pp), "--node-key", str(nk_n),
                 "--in", str(inp_h), "--keyring", str(krp), "--now-ms", str(T),
                 "--frame-out", str(fout_h), "--out", str(out_h)],
                capture_output=True, text=True, env=env_sh,
            )
            self.assertEqual(pr.returncode, 3, f"expected fail-closed rc=3: {pr.stdout} {pr.stderr}")
            cj_h = json.loads(out_h.read_text())
            self.assertTrue(cj_h.get("raised"))
            self.assertEqual(cj_h.get("raised_msg"), "ERR_CSPRNG_FAILED")
            self.assertFalse(fout_h.exists(), "must not emit frame when /dev/urandom fails")


if __name__ == "__main__":
    unittest.main()
