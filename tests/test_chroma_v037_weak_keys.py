"""CHROMA v0.3.7: weak Ed25519 public keys (non-canonical y >= p, or y of a small-order point, either sign bit)
are refused at keyring load in Python and C with the same code and exit 2 (SPEC-CHROMA-v0.3.7).
Cases: tests/v037_weak_key_cases.json (shared). Also: Python constructor, raw-key verify functions,
and the end-to-end reproduction (owner S5 approval, node frame, endorse receipt) with a weak key registered.

Run on another tree: CHROMA_ROOT=/path python3 -m unittest tests/test_chroma_v037_weak_keys.py -v
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
ROOT = Path(os.environ.get("CHROMA_ROOT", str(TESTS_DIR.parent))).resolve()
RUN = ROOT / "c_vm/run"
PY_NODE = ROOT / "c_vm/py_node.py"
DOC = json.loads((TESTS_DIR / "v037_weak_key_cases.json").read_text(encoding="utf-8"))
CASES = DOC["cases"]
NOW = "1797900000000"
sys.path.insert(0, str(ROOT))

IDENT = "01" + "00" * 31
FORGE = IDENT + "00" * 32


def c_binary() -> Path:
    for name in ("chroma_vm_asan", "chroma_vm"):
        p = ROOT / "c_vm" / name
        if p.exists():
            return p
    raise unittest.SkipTest("C VM binary not built")


def stable(stderr: str) -> str:
    lines = [ln for ln in stderr.strip().splitlines() if ln.strip()]
    return lines[-1] if lines else ""


class WeakKeyCases(unittest.TestCase):
    def setUp(self):
        self.td = Path(tempfile.mkdtemp(prefix="v037wk_"))
        self.seq = 0

    def tearDown(self):
        shutil.rmtree(self.td, ignore_errors=True)

    def run_cli(self, vm: str, kr: Path, extra=()):
        self.seq += 1
        seen = self.td / f"seen_{self.seq}.json"
        out = self.td / f"out_{self.seq}.json"
        args = ["run", "--node", "night-box", "--in", str(RUN / "regress/rt1_ok.chrm"), "--keyring", str(kr),
                "--seen", str(seen), "--now-ms", NOW, "--out", str(out), *extra]
        cmd = ([sys.executable, str(PY_NODE)] if vm == "py" else [str(c_binary())]) + args
        env = dict(os.environ, ASAN_OPTIONS="detect_leaks=0:halt_on_error=1")
        q = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT, timeout=60, env=env)
        status = ""
        if out.exists():
            try:
                status = json.loads(out.read_text(encoding="utf-8")).get("status", "")
            except Exception:
                status = ""
        return q.returncode, status, stable(q.stderr)

    def test_shared_weak_key_cases_both_vms(self):
        bad = []
        stats = {"py": 0, "c": 0}
        for i, case in enumerate(CASES):
            f = self.td / f"kr_{i}.json"
            f.write_text(case["raw"] if "raw" in case else json.dumps(case["doc"]), encoding="utf-8")
            res = {vm: self.run_cli(vm, f) for vm in ("py", "c")}
            for vm, (rc, status, err) in res.items():
                if case["expect"] == "accept":
                    ok = rc == 0 and status == "HALTED"
                else:
                    ok = rc == 2 and (case.get("code") is None or err == case["code"])
                    if case.get("code") is None:
                        ok = ok and err.startswith("KEYRING_LOAD_ERROR:") and "WEAK_PUBLIC_KEY" not in err
                if ok:
                    stats[vm] += 1
                else:
                    bad.append(f"{case['id']} [{vm}] expect {case['expect']} {case.get('code')} got rc={rc} status={status} stderr={err[:120]}")
            # Python and C must agree on exit code and refusal; the stderr text must match except for a
            # pre-existing v0.3.6 wording difference (Python appends the entry to BAD_REVOCATION_ENTRY, C does not).
            same_text = res["py"][2] == res["c"][2] or (
                res["py"][2].startswith("KEYRING_LOAD_ERROR:BAD_REVOCATION_ENTRY:") and res["c"][2] == "KEYRING_LOAD_ERROR:BAD_REVOCATION_ENTRY")
            if res["py"][0] != res["c"][0] or not same_text:
                bad.append(f"{case['id']} Python/C differ: py={res['py']} c={res['c']}")
        print(f"\nweak key shared cases: {len(CASES)}; passed py={stats['py']} c={stats['c']}")
        self.assertEqual(bad, [], "\n" + "\n".join(bad[:60]) + f"\n({len(bad)} problems)")

    def test_python_constructor_refuses_weak_keys(self):
        from chroma_lang import ChromaKeyring
        weak = [bytes.fromhex(h) for h in DOC["small_order_y_little_endian"]]
        weak += [w[:31] + bytes([w[31] | 0x80]) for w in list(weak)]
        P = (1 << 255) - 19
        weak += [(P + k).to_bytes(32, "little") for k in range(19)]
        n = 0
        for w in weak:
            with self.assertRaises(ValueError, msg=w.hex()):
                ChromaKeyring(owner_public_keys={"o1": w})
            with self.assertRaises(ValueError, msg=w.hex()):
                ChromaKeyring(node_public_keys={"n1": {"k1": w}})
            n += 2
        good = bytes.fromhex("87d4d0250a776200b521f44277e20f98187f85ec1bcf5309a312a29414ae0832")
        ChromaKeyring(owner_public_keys={"o1": good}, node_public_keys={"n1": {"k1": good}})
        # legacy HMAC secrets are not Ed25519 keys: not affected
        ChromaKeyring(keys={"n1": {"h1": bytes.fromhex(IDENT)}})
        print(f"constructor refusals checked: {n}")

    def test_raw_key_verify_functions_refuse_weak_keys(self):
        from chroma_lang.owner import verify_node_ed25519_sig, verify_owner_approval, ed25519_public_key_is_weak
        weak = []
        for h in DOC["small_order_y_little_endian"]:
            b = bytes.fromhex(h)
            weak += [b, b[:31] + bytes([b[31] | 0x80])]
        P = (1 << 255) - 19
        for k in range(19):
            b = (P + k).to_bytes(32, "little")
            weak += [b, b[:31] + bytes([b[31] | 0x80])]
        for w in weak:
            self.assertTrue(ed25519_public_key_is_weak(w), w.hex())
            # any signature, including the identity forgery, must be refused for a weak raw key
            self.assertFalse(verify_node_ed25519_sig(w, b"m", FORGE))
            self.assertFalse(verify_node_ed25519_sig(w, b"m", "00" * 64))
        # identity key: the forgery that v0.3.6 accepted through the library
        self.assertFalse(verify_node_ed25519_sig(bytes.fromhex(IDENT), b"m", FORGE))
        # owner approval with a raw owner key map passed by the caller
        tok = json.loads((RUN / "v3_s5_token.json").read_text())
        fr = json.loads((RUN / "v3_s5_c.json").read_text())
        owner_hex = json.loads((RUN / "keyring.json").read_text())["owner_public_keys"]["owner-k1"]
        ft = dict(tok); ft["sig"] = FORGE
        kw = dict(expected_kind="s5_unlock", expected_program_id=fr["program_id"], expected_bytecode_sha256=fr["bytecode_sha256"],
                  expected_target_node=fr["target_node"], expected_action=tok["action"], expected_argv=[], now_ms=1797805000250,
                  max_future_ms=300000)
        n_owner = 0
        for w in weak:
            ok, reason, _, _ = verify_owner_approval(ft, owner_public_keys={"owner-k1": w}, revoked=set(), **kw)
            self.assertFalse(ok, w.hex())
            n_owner += 1
        legit = verify_owner_approval(tok, owner_public_keys={"owner-k1": bytes.fromhex(owner_hex)}, revoked=set(), **kw)
        self.assertTrue(legit[0], legit)
        print(f"raw weak encodings checked in verify_node_ed25519_sig: {len(weak)}; in verify_owner_approval: {n_owner}; legit owner token still accepted")

    def test_reproduction_end_to_end_both_vms(self):
        """Weak key registered: forged S5 owner approval, forged node frame and forged endorse receipt."""
        base = RUN
        results = {}
        for vm in ("c", "py"):
            kr = json.loads((base / "keyring.json").read_text())
            kow = json.loads(json.dumps(kr)); kow["owner_public_keys"]["owner-k1"] = IDENT
            fr = json.loads((base / "v3_leg1_c.json").read_text())
            src, kid = fr["node_sig"]["node_id"], fr["node_sig"]["key_id"]
            knw = json.loads(json.dumps(kr)); knw["node_public_keys"][src][kid] = IDENT
            (self.td / "kow.json").write_text(json.dumps(kow)); (self.td / "knw.json").write_text(json.dumps(knw))
            tok = json.loads((base / "v3_s5_token.json").read_text()); tok["sig"] = FORGE
            (self.td / "tok_forged.json").write_text(json.dumps(tok))
            ff = json.loads(json.dumps(fr)); ff["node_sig"]["sig"] = FORGE
            (self.td / "frame_forged.json").write_text(json.dumps(ff))
            from chroma_lang.vm import ChromaFreezeFrame
            fr2 = json.loads(json.dumps(fr))
            parts = fr2["regs"]["1"]["receipt_sha256"].split(":"); parts[-1] = FORGE
            fr2["regs"]["1"]["receipt_sha256"] = ":".join(parts)
            fr2["content_sha256"] = ChromaFreezeFrame.from_dict(fr2).compute_content_sha256()
            fr2["node_sig"]["sig"] = FORGE
            (self.td / "frame_receipt_forged.json").write_text(json.dumps(fr2))

            def thaw(args, tag):
                self.seq += 1
                out = self.td / f"e2e_{self.seq}.json"
                seen = self.td / f"e2e_seen_{self.seq}.json"
                cmd = ([str(c_binary())] if vm == "c" else [sys.executable, str(PY_NODE)]) + args + ["--seen", str(seen), "--out", str(out)]
                q = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT, timeout=60,
                                   env=dict(os.environ, ASAN_OPTIONS="detect_leaks=0:halt_on_error=1"))
                res = json.loads(out.read_text()) if out.exists() else {}
                return q.returncode, res.get("status"), (res.get("raised_msg") or stable(q.stderr))

            s5 = ["thaw", "--node", "night-box", "--frame", str(base / "v3_s5_c.json"), "--policy", str(base / "policy_night.json"),
                  "--beliefs", str(base / "beliefs_uncertain.json"), "--boil", "128", "--now-ms", "1797805000250",
                  "--node-key", str(base / "node_key_night.json"), "--s5-token", str(self.td / "tok_forged.json")]
            hop = ["thaw", "--node", fr["target_node"], "--policy", str(base / "policy_agy.json"), "--beliefs", str(base / "beliefs_agy.json"),
                   "--boil", "128", "--now-ms", str(fr["timestamp_ms"] + 40), "--node-key", str(base / "node_key_agy.json")]
            legit_s5 = list(s5); legit_s5[legit_s5.index("--s5-token") + 1] = str(base / "v3_s5_token.json")
            results[(vm, "legit_s5")] = thaw(legit_s5 + ["--keyring", str(base / "keyring.json")], "")
            results[(vm, "weak_owner_forged_s5")] = thaw(s5 + ["--keyring", str(self.td / "kow.json")], "")
            results[(vm, "legit_frame")] = thaw(hop + ["--frame", str(base / "v3_leg1_c.json"), "--keyring", str(base / "keyring.json")], "")
            results[(vm, "weak_node_forged_frame_receipt")] = thaw(hop + ["--frame", str(self.td / "frame_receipt_forged.json"), "--keyring", str(self.td / "knw.json")], "")
        for k, v in sorted(results.items()):
            print(k, v)
        for vm in ("c", "py"):
            self.assertEqual(results[(vm, "legit_s5")][:2], (0, "HOP_OUT"))
            self.assertEqual(results[(vm, "legit_frame")][:2], (0, "HOP_OUT"))
            for tag in ("weak_owner_forged_s5", "weak_node_forged_frame_receipt"):
                rc, status, msg = results[(vm, tag)]
                self.assertEqual(rc, 2, (vm, tag, results[(vm, tag)]))
                self.assertTrue(msg.startswith("KEYRING_LOAD_ERROR:WEAK_PUBLIC_KEY:"), (vm, tag, msg))


if __name__ == "__main__":
    unittest.main()
