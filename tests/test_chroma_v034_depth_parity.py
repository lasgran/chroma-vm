"""CHROMA v0.3.4 J-01: JSON depth parity with scalar leaves (SPEC-CHROMA-v0.3.3.md section 9.8).

Expected decisions come from tests/v033_shared_cases.json key "v034_depth_cases", written from the SPEC.
Each case runs on the Python CLI (c_vm/py_node.py, full result via --out) and on the C99 VM.
Run on another tree: CHROMA_ROOT=/path/to/tree python3 -m unittest tests/test_chroma_v034_depth_parity.py -v
"""
from __future__ import annotations

import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
ROOT = Path(os.environ.get("CHROMA_ROOT", str(TESTS_DIR.parent))).resolve()
CASES = json.loads((TESTS_DIR / "v033_shared_cases.json").read_text(encoding="utf-8"))["v034_depth_cases"]
NOW = 1797805000000
CAP = '{"boil_steps":1000000,"cmd_allowlist":["verify_lnx"],"name":"c","node":"*"}'
LEAF = {"num": "1", "str": '"s"', "true": "true", "null": "null", "[]": "[]", "{}": "{}"}


def container_depth(v) -> int:
    if isinstance(v, dict):
        return 1 + max((container_depth(x) for x in v.values()), default=0)
    if isinstance(v, list):
        return 1 + max((container_depth(x) for x in v), default=0)
    return 0


def nest(shape: str, containers: int, leaf: str) -> str:
    """`containers` nested containers (arrays, objects or alternating), innermost holding `leaf`."""
    opens, closes = [], []
    for i in range(containers):
        kind = shape if shape != "mixed" else ("arr" if i % 2 == 0 else "obj")
        opens.append("[" if kind == "arr" else '{"a":')
        closes.append("]" if kind == "arr" else "}")
    return "".join(opens) + LEAF[leaf] + "".join(reversed(closes))


def module(consts, caps, code, pid=b"t"):
    out = struct.pack("<4sBBHHHI", b"CHRM", 1, 3, len(consts), len(caps), len(code), len(pid)) + pid
    for kind, c in consts:
        b = c.encode("utf-8")
        out += struct.pack("<BI", kind, len(b)) + b
    for c in caps:
        out += struct.pack("<I", len(c.encode("utf-8"))) + c.encode("utf-8")
    return out + code


class TestDepthParity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="chroma_depth_"))
        cls.seq = 0
        cls.cbin = ROOT / "c_vm" / "chroma_vm_asan"
        if not cls.cbin.exists():
            cls.cbin = ROOT / "c_vm" / "chroma_vm"
        cls.base_frame = None

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def ctx(self):
        return ["--node-key", str(ROOT / "c_vm/run/node_key_night.json"), "--policy", str(ROOT / "c_vm/run/policy_night.json")]

    def run_vm(self, vm, args):
        TestDepthParity.seq += 1
        n = self.seq
        outp = self.tmp / f"out_{n}.json"
        B = ["python3", str(ROOT / "c_vm/py_node.py")] if vm == "py" else [str(self.cbin)]
        # LeakSanitizer is not supported on Darwin; requesting it aborts the ASan VM before the test runs.
        env = dict(os.environ, ASAN_OPTIONS="detect_leaks=%s:halt_on_error=1" % ("0" if sys.platform == "darwin" else "1"), UBSAN_OPTIONS="halt_on_error=1")
        q = subprocess.run([*B, *map(str, args), "--seen", str(self.tmp / f"seen_{n}.json"), "--out", str(outp)],
                           capture_output=True, env=env, timeout=60)
        out = None
        if outp.exists():
            try:
                out = json.loads(outp.read_text(encoding="utf-8"))
            except Exception:
                out = None
        return q.returncode, out, q.stderr.decode("utf-8", "replace")

    def check(self, case, vm, rc, out, err):
        exp = case[vm]
        text = err + " " + json.dumps(out or {})
        label = f"{case['id']} ({vm}) rc={rc} out={json.dumps(out)[:200] if out else None} err={err[-160:]!r}"
        self.assertNotIn("Sanitizer", err, label)
        self.assertNotIn("runtime error", err, label)
        self.assertEqual(rc, exp["rc"], label)
        if exp["decision"] == "accept":
            self.assertIsNotNone(out, label)
            self.assertEqual(out.get("status"), exp["status"], label)
            if exp.get("code"):
                self.assertIn(exp["code"], text, label)
        elif exp.get("code"):
            self.assertIn(exp["code"], text, label)

    def frame_base(self):
        if TestDepthParity.base_frame is None:
            p = self.tmp / "base.chrm"
            p.write_bytes(module([(1, "night-box")], [CAP], bytes([0x06, 0, 0, 0x10, 0, 0, 0xFF])))
            fo = self.tmp / "base_frame.json"
            rc, out, err = self.run_vm("py", ["run", "--node", "night-box", *self.ctx(), "--in", str(p),
                                             "--keyring", str(ROOT / "c_vm/run/keyring.json"), "--now-ms", NOW, "--frame-out", str(fo)])
            assert rc == 0 and fo.exists(), (rc, out, err)
            TestDepthParity.base_frame = fo.read_text(encoding="utf-8")
        return TestDepthParity.base_frame

    def build(self, case):
        """Return (path, container depth actually built)."""
        leaf, shape, levels = case["leaf"], case["shape"], case["levels"]
        leaf_levels = 1 if leaf in ("[]", "{}") else 0
        if case["where"] == "cap":
            body = nest(shape, levels - 1 - leaf_levels, leaf)
            cap = '{"boil_steps":1000000,"cmd_allowlist":["verify_lnx"],"name":"c","node":"*","x":' + body + "}"
            built = container_depth(json.loads(cap))
            p = self.tmp / f"{case['id']}.chrm"
            p.write_bytes(module([(1, "night-box")], [cap], bytes([0x06, 0, 0, 0x10, 0, 0, 0xFF])))
            return p, built
        if case["where"] == "exec":
            body = nest(shape, levels - leaf_levels, leaf)
            built = container_depth(json.loads(body))
            p = self.tmp / f"{case['id']}.chrm"
            p.write_bytes(module([(3, body)], [CAP], bytes([0x06, 0, 0, 0x0E, 0, 0, 0, 0xFF])))
            return p, built
        base = self.frame_base()
        base_depth = container_depth(json.loads(base))
        body = nest(shape, levels - base_depth + 1 - leaf_levels, leaf)
        text = base.rstrip()[:-1] + ',"zz":' + body + "}"
        built = container_depth(json.loads(text))
        p = self.tmp / f"{case['id']}.json"
        p.write_text(text, encoding="utf-8")
        return p, built

    def test_depth_cases(self):
        kr = str(ROOT / "c_vm/run/keyring.json")
        for case in CASES:
            with self.subTest(case=case["id"], part="build"):
                p, built = self.build(case)
                self.assertEqual(built, case["levels"], f"{case['id']} built depth {built}")
                for vm in ("py", "c"):
                  with self.subTest(case=case["id"], vm=vm):
                      if case["where"] == "frame":
                          rc, out, err = self.run_vm(vm, ["thaw", "--node", "night-box", *self.ctx(), "--frame", str(p),
                                                         "--keyring", kr, "--now-ms", NOW + 10])
                          self.check(case, vm, rc, out, err)
                          continue
                      fo = self.tmp / f"{case['id']}_{vm}.frame"
                      if fo.exists():
                          fo.unlink()
                      rc, out, err = self.run_vm(vm, ["run", "--node", "night-box", *self.ctx(), "--in", str(p), "--keyring", kr,
                                                     "--now-ms", NOW, "--frame-out", str(fo)])
                      self.check(case, vm, rc, out, err)
                      if case.get("thaw_ok"):
                          self.assertTrue(fo.exists(), f"{case['id']} ({vm}) emitted no frame")
                          trc, tout, terr = self.run_vm(vm, ["thaw", "--node", "night-box", *self.ctx(), "--frame", str(fo),
                                                            "--keyring", kr, "--now-ms", NOW + 10])
                          self.assertEqual(trc, 0, f"{case['id']} ({vm}) thaw rc={trc} {terr[-160:]!r}")
                          self.assertEqual((tout or {}).get("status"), "HALTED", f"{case['id']} ({vm}) thaw {tout}")


if __name__ == "__main__":
    unittest.main()
