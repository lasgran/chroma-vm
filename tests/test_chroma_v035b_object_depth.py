"""CHROMA v0.3.5 (added after review): JSON depth rule for objects handed straight to the Python library.

- ChromaFreezeFrame object passed to thaw_and_resume: counted as its JSON document (root object = level 1,
  so stack/regs/node_sig containers are level 2, a stack/regs entry is level 3). Frames with stack/regs
  changes are re-signed (content_sha256 + Ed25519 node_sig) so only the depth rule can refuse them.
- ChromaModule object passed to run: EXEC consts and caps use the embedded limit (198 accepted, 199 refused).
- Replay store records 0 frames after each refusal, 1 after the valid resume.
- DTN: a too-deep envelope is skipped and a valid envelope after it in the same file is still resumed.
Default Python recursion limit throughout. Run on another tree: CHROMA_ROOT=/path python3 -m unittest tests/test_chroma_v035b_object_depth.py -v
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import shutil
import struct
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
ROOT = Path(os.environ.get("CHROMA_ROOT", str(TESTS_DIR.parent))).resolve()
sys.path.insert(0, str(ROOT))

from chroma_lang import ChromaVM, ChromaKeyring, NodeIdentity, NodePolicy, ChromaFreezeFrame  # noqa: E402
from chroma_lang.isa import ChromaModule, decode_module, CONST_EXEC_CMD_JSON  # noqa: E402

RUN = ROOT / "c_vm/run"
NOW = 1797805000000
CAP = '{"boil_steps":1000000,"cmd_allowlist":["verify_lnx"],"name":"c","node":"*"}'


def module_bytes(consts, caps, code, pid=b"t"):
    out = struct.pack("<4sBBHHHI", b"CHRM", 1, 3, len(consts), len(caps), len(code), len(pid)) + pid
    for kind, c in consts:
        b = c.encode("utf-8")
        out += struct.pack("<BI", kind, len(b)) + b
    for c in caps:
        out += struct.pack("<I", len(c.encode("utf-8"))) + c.encode("utf-8")
    return out + code


def deep(levels: int):
    """A chain of `levels` nested arrays ending in a scalar."""
    v = 1
    for _ in range(levels):
        v = [v]
    return v


def store_frames(seen: Path):
    if not seen.exists():
        return 0
    return len(json.loads(seen.read_text(encoding="utf-8")).get("frames", {}))


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="chroma_objdepth035_"))
        cls.kr = ChromaKeyring.from_hex_json_dict(json.loads((RUN / "keyring.json").read_text()))
        cls.nk = NodeIdentity.from_json_file(RUN / "node_key_night.json", expected_node_id="night-box")
        cls.pol = NodePolicy.load(RUN / "policy_night.json", expected_node_id="night-box")
        cls.nka = NodeIdentity.from_json_file(RUN / "node_key_agy.json", expected_node_id="agy-junon")
        cls.pola = NodePolicy.load(RUN / "policy_agy.json", expected_node_id="agy-junon")
        hop = RUN / "audit_sync_v01.chrm"  # HOPs night-box -> agy-junon
        cls.prog = module_bytes([(1, "night-box")], [CAP], bytes([0x06, 0, 0, 0xFF]))
        vm = ChromaVM("night-box", keyring=cls.kr, node_identity=cls.nk, boil_budget_steps=128,
                     beliefs={"channel_healthy": (0.95, 0.88), "security_veto": "FALSE"},
                     local_policy=cls.pol, replay_store_path=cls.tmp / "mk_seen.json")
        res = vm.run(hop.read_bytes(), now_ms=NOW)
        assert res.freeze_frame is not None, res
        cls.base = res.freeze_frame.to_dict()
        cls.hop_frame = res.freeze_frame

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    @classmethod
    def vm(cls, seen):
        # the base frame targets agy-junon
        return ChromaVM("agy-junon", keyring=cls.kr, node_identity=cls.nka, local_policy=cls.pola, replay_store_path=seen,
                        beliefs={"channel_healthy": (0.95, 0.88), "security_veto": "FALSE"})

    def fresh(self):
        return Path(tempfile.mkdtemp(dir=self.tmp)) / "seen.json"

    def resign(self, f: ChromaFreezeFrame) -> ChromaFreezeFrame:
        # same bytes as compute_content_sha256 (canonical JSON of body_dict), computed here so a deep frame can
        # still be signed correctly; the library method itself refuses too-deep frames.
        f.content_sha256 = hashlib.sha256(
            json.dumps(f.body_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ).hexdigest()
        f.node_sig = self.nk.sign_frame(f.content_sha256)
        return f


class TestFrameObjectDepth(Base):
    def outcome(self, frame):
        seen = self.fresh()
        vm = self.vm(seen)
        try:
            r = vm.thaw_and_resume(frame, now_ms=NOW + 10)
            out = "RESULT " + str(getattr(r.status, "value", r.status))
        except RecursionError as e:
            out = "RecursionError " + str(e)
        except Exception as e:
            out = f"{type(e).__name__} {e}"
        return out, store_frames(seen)

    def build(self, where, total):
        f = ChromaFreezeFrame.from_dict(copy.deepcopy(self.base))
        if where == "stack":
            # root 1, stack 2, entry 3, payload starts at 4
            f.stack = [{"color": 0, "kind": "str", "payload": "x", "provenance": "const_data", "zz": deep(total - 3)}]
            if total < 5000:
                self.resign(f)
        elif where == "regs":
            # keep the frame's own registers (resume uses them) and add the nested value as an extra key of reg "0"
            f.regs = copy.deepcopy(f.regs)
            f.regs["0"] = dict(f.regs["0"], zz=deep(total - 3))
            if total < 5000:
                self.resign(f)
        else:
            # root 1, node_sig 2, extra value starts at 3; node_sig is not covered by content_sha256
            f.node_sig = dict(f.node_sig, zz=deep(total - 2))
        return f

    def test_resigned_baseline_is_accepted(self):
        f = ChromaFreezeFrame.from_dict(copy.deepcopy(self.base))
        f.stack = [{"color": 0, "kind": "str", "payload": "x", "provenance": "const_data", "zz": [1]}]
        self.resign(f)
        out, n = self.outcome(f)
        self.assertEqual(out, "RESULT HOP_OUT")
        self.assertEqual(n, 1)

    def test_frame_objects(self):
        for where in ("stack", "regs", "node_sig"):
            for total in (200, 201, 900, 20000):
                with self.subTest(where=where, levels=total):
                    out, n = self.outcome(self.build(where, total))
                    if total == 200:
                        self.assertNotIn("nesting too deep", out)
                        self.assertNotIn("RecursionError", out)
                        self.assertEqual((out, n), ("RESULT HOP_OUT", 1))
                    else:
                        self.assertEqual(out, "ChromaRuntimeError FRAME_BAD_JSON:nesting too deep")
                        self.assertEqual(n, 0)

    def test_dict_refusal_records_nothing(self):
        d = copy.deepcopy(self.base)
        d["zz"] = deep(201)
        out, n = self.outcome(d)
        self.assertEqual(out, "ChromaRuntimeError FRAME_BAD_JSON:nesting too deep")
        self.assertEqual(n, 0)
        out, n = self.outcome(copy.deepcopy(self.base))
        self.assertEqual((out, n), ("RESULT HOP_OUT", 1))


class TestModuleObjectDepth(Base):
    def run_mod(self, mod):
        vm = self.vm(self.fresh())
        try:
            r = vm.run(mod, now_ms=NOW)
            return "RESULT " + str(getattr(r.status, "value", r.status))
        except RecursionError as e:
            return "RecursionError " + str(e)
        except Exception as e:
            return f"{type(e).__name__} {e}"

    def test_module_objects(self):
        for where in ("cap", "exec"):
            for levels in (198, 199, 20000):
                with self.subTest(where=where, levels=levels):
                    mod = decode_module(self.prog)
                    if where == "cap":
                        # cap object is level 1 of the embedded JSON; extra field starts at 2
                        mod.cap_pool[0] = dict(mod.cap_pool[0], zz=deep(levels - 1))
                    else:
                        idx = next(i for i, (k, _) in enumerate(mod.const_pool) if k == CONST_EXEC_CMD_JSON) if any(
                            k == CONST_EXEC_CMD_JSON for k, _ in mod.const_pool) else None
                        tpl = ["verify_lnx", deep(levels - 1)]
                        if idx is None:
                            mod.const_pool.append((CONST_EXEC_CMD_JSON, tpl))
                        else:
                            mod.const_pool[idx] = (CONST_EXEC_CMD_JSON, tpl)
                    out = self.run_mod(mod)
                    if levels == 198:
                        self.assertNotIn("CHRM_JSON_TOO_DEEP", out)
                        self.assertNotIn("RecursionError", out)
                    else:
                        self.assertEqual(out, "ValueError CHRM_JSON_TOO_DEEP")


class TestDtnDeepEnvelope(unittest.TestCase):
    def test_deep_envelope_skipped_valid_after_resumed(self):
        from chroma_lang import dtn_hop
        tmp = Path(tempfile.mkdtemp(prefix="chroma_dtn035_"))
        try:
            bridge = tmp / "bridge"
            shutil.copytree(ROOT / "dtn_lab/bridge", bridge, ignore=shutil.ignore_patterns("*.jsonl", "*-channel-state.json"))
            sys.path.insert(0, str(bridge / "channel"))
            import night_agy_channel as ch
            kr = ChromaKeyring.from_hex_json_dict(json.loads((RUN / "keyring.json").read_text()))
            dkr = ch.NodeKeyring.generate_ephemeral(("night-box", "agy-junon"))
            nk = NodeIdentity.from_json_file(RUN / "node_key_night.json", expected_node_id="night-box")
            src = ChromaVM("night-box", keyring=kr, node_identity=nk, boil_budget_steps=128,
                           beliefs={"channel_healthy": (0.95, 0.88), "security_veto": "FALSE"}, local_policy=NodePolicy.load(RUN / "policy_night.json", expected_node_id="night-box"),
                           replay_store_path=tmp / "src_seen.json")
            frame = src.run((RUN / "audit_sync_v01.chrm").read_bytes(), now_ms=NOW).freeze_frame
            self.assertIsNotNone(frame)
            env = dtn_hop.send_hop_over_dtn(bridge_dir=bridge, source_node="night-box", thread_id="chroma-v035-dtn",
                                           frame=frame, channel_keyring=dkr, now_ms=NOW + 5)
            peer = bridge / "night-outbox.jsonl"  # written by night-box, read by agy-junon
            valid_line = [l for l in peer.read_text(encoding="utf-8").splitlines() if env.get("bundle_id", "?") in l]
            self.assertTrue(valid_line, peer.read_text()[:300])
            deep_line = '{"bundle_id":"deep","zz":' + "[" * 20000 + "1" + "]" * 20000 + "}"
            peer.write_text(deep_line + "\n" + valid_line[0] + "\n", encoding="utf-8")
            nka = NodeIdentity.from_json_file(RUN / "node_key_agy.json", expected_node_id="agy-junon")
            vm = ChromaVM("agy-junon", keyring=kr, node_identity=nka, boil_budget_steps=128,
                          beliefs={"channel_healthy": (0.95, 0.88), "security_veto": "FALSE"}, local_policy=NodePolicy.load(RUN / "policy_agy.json", expected_node_id="agy-junon"),
                          replay_store_path=tmp / "agy_seen.json")
            res = dtn_hop.recv_and_resume_hops_from_dtn(bridge_dir=bridge, vm=vm, channel_keyring=dkr, now_ms=NOW + 40)
            self.assertEqual(len(res), 1, res)
            self.assertIn(str(getattr(res[0][1].status, "value", res[0][1].status)), ("HALTED", "HOP_OUT"))
            print("DTN resumed:", res[0][0], res[0][1].status)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
