"""CHROMA v0.3.5: one JSON depth rule for every document either VM reads (SPEC-CHROMA-v0.3.5.md section 9.8).

At most 200 container levels, root container = level 1, scalars add nothing; 201 or more is refused.
Expected decisions come from tests/v033_shared_cases.json key "v035_depth_cases".
CLI cases run c_vm/py_node.py and the C99 VM. Library cases call the Python API directly in a subprocess.
Run on another tree: CHROMA_ROOT=/path python3 -m unittest tests/test_chroma_v035_json_depth.py -v
"""
from __future__ import annotations

import hashlib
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
CASES = json.loads((TESTS_DIR / "v033_shared_cases.json").read_text(encoding="utf-8"))["v035_depth_cases"]
NOW = 1797805000000
# v0.3.8: these cases carry their depth in an extra "zz" policy key. Depth <= 200 still parses, but the unknown key is
# now refused; depth 201 keeps failing first with the nesting error.
for _c in CASES:
    if _c.get("file") == "policy" or _c.get("kind") in ("policy_obj", "policy_load"):
        for _vm in ("py", "c"):
            if _vm in _c and _c[_vm]["decision"] == "accept":
                _c[_vm] = {"decision": "refuse", "rc": 2, "code": "POLICY_LOAD_ERROR:UNKNOWN_KEY:zz"}
CAP = '{"boil_steps":1000000,"cmd_allowlist":["verify_lnx"],"name":"c","node":"*"}'
RUN = ROOT / "c_vm/run"
STORE = '{"schema":"chroma-replay-store/0.3","frames":{},"s5_nonces":{},"exec_nonces":{},"zz":'


def nest(levels: int, leaf: str, shape: str = "arr") -> str:
    extra = 1 if leaf in ("[]", "{}") else 0
    opens, closes = [], []
    for i in range(levels - extra):
        kind = shape if shape != "mixed" else ("arr" if i % 2 == 0 else "obj")
        opens.append("[" if kind == "arr" else '{"a":')
        closes.append("]" if kind == "arr" else "}")
    inner = {"num": "1", "str": '"s"', "true": "true", "null": "null", "[]": "[]", "{}": "{}"}[leaf]
    return "".join(opens) + inner + "".join(reversed(closes))


def module(consts, caps, code, pid=b"t"):
    out = struct.pack("<4sBBHHHI", b"CHRM", 1, 3, len(consts), len(caps), len(code), len(pid)) + pid
    for kind, c in consts:
        b = c.encode("utf-8")
        out += struct.pack("<BI", kind, len(b)) + b
    for c in caps:
        out += struct.pack("<I", len(c.encode("utf-8"))) + c.encode("utf-8")
    return out + code


def with_deep(base_text: str, levels: int, leaf: str, shape: str = "arr") -> str:
    return base_text.rstrip()[:-1] + ',"zz":' + nest(levels - 1, leaf, shape) + "}"


LIB = r'''
import json, sys, tempfile
from pathlib import Path
ROOT = Path(sys.argv[1]); sys.path.insert(0, str(ROOT))
RUN = ROOT / "c_vm/run"
kind, target, n, leaf, as_object, base = sys.argv[2], Path(sys.argv[3]), int(sys.argv[4]), sys.argv[5], sys.argv[6] == "1", Path(sys.argv[7])
sys.setrecursionlimit(200000)
from chroma_lang import ChromaVM, ChromaKeyring, NodeIdentity, NodePolicy
from chroma_lang.replay_store import ReplayStore

def deep(levels):
    extra = 1 if leaf in ("[]", "{}") else 0
    v = [] if leaf == "[]" else ({} if leaf == "{}" else 1)
    for _ in range(levels - extra):
        v = [v]
    return v

try:
    if kind == "replay_read":
        before = target.read_bytes()
        try:
            ReplayStore(target).check_health(); print("ACCEPT")
        except Exception as e:
            print("REFUSE", type(e).__name__, str(e)[:160])
        print("UNCHANGED" if target.read_bytes() == before else "CHANGED")
        sys.exit(0)
    if as_object:
        src = {"thaw_frame": base, "policy_obj": RUN / "policy_night.json", "node_key_obj": RUN / "node_key_night.json",
               "keyring_obj": RUN / "keyring.json"}.get(kind)
        obj = json.loads(src.read_text()) if src else {}
        obj["zz"] = deep(n - 1)
    else:
        obj = None
    if kind == "keyring_obj":
        ChromaKeyring.from_hex_json_dict(obj); print("ACCEPT")
    elif kind == "policy_obj":
        NodePolicy.from_dict(obj, expected_node_id="night-box"); print("ACCEPT")
    elif kind == "node_key_obj":
        NodeIdentity.from_dict(obj, expected_node_id="night-box"); print("ACCEPT")
    elif kind == "policy_load":
        NodePolicy.load(target, expected_node_id="night-box"); print("ACCEPT")
    elif kind == "node_key_file":
        NodeIdentity.from_json_file(target, expected_node_id="night-box"); print("ACCEPT")
    else:
        kr = ChromaKeyring.from_hex_json_dict(json.loads((RUN / "keyring.json").read_text()))
        nk = NodeIdentity.from_json_file(RUN / "node_key_night.json", expected_node_id="night-box")
        pol = NodePolicy.load(RUN / "policy_night.json", expected_node_id="night-box")
        seen = Path(tempfile.mkdtemp()) / "seen.json"
        vm = ChromaVM("night-box", keyring=kr, node_identity=nk, local_policy=pol, replay_store_path=seen)
        if kind == "run_approval":
            res = vm.run(base.read_bytes(), now_ms=1797805000000, exec_approvals=[obj])
        else:
            frame = obj if kind == "thaw_frame" else json.loads(base.read_text())
            tok = obj if kind == "thaw_token" else None
            ap = [obj] if kind == "thaw_approval" else None
            res = vm.thaw_and_resume(frame, s5_unlock_token=tok, exec_approvals=ap, now_ms=1797805000010)
        print("RESULT", res.status.value if hasattr(res.status, "value") else res.status, "seen_written" if seen.exists() else "seen_absent")
except RecursionError:
    print("RECURSION_ERROR")
except Exception as e:
    print("REFUSE", type(e).__name__, str(e)[:160])
'''


class TestJsonDepth035(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="chroma_depth035_"))
        cls.seq = 0
        cls.cbin = ROOT / "c_vm" / "chroma_vm_asan"
        if not cls.cbin.exists():
            cls.cbin = ROOT / "c_vm" / "chroma_vm"
        cls.lib = cls.tmp / "lib_case.py"
        cls.lib.write_text(LIB, encoding="utf-8")
        cls.prog = cls.tmp / "p.chrm"
        cls.prog.write_bytes(module([(1, "night-box")], [CAP], bytes([0x06, 0, 0, 0xFF])))
        hop = cls.tmp / "h.chrm"
        hop.write_bytes(module([(1, "night-box")], [CAP], bytes([0x06, 0, 0, 0x10, 0, 0, 0xFF])))
        cls.frames = {}
        for vm in ("py", "c"):
            fo = cls.tmp / f"base_{vm}.json"
            rc, out, err = cls.cli(cls, vm, ["run", "--node", "night-box", "--node-key", RUN / "node_key_night.json", "--policy", RUN / "policy_night.json",
                                            "--in", hop, "--keyring", RUN / "keyring.json", "--now-ms", NOW, "--frame-out", fo], cls.tmp / f"bs_{vm}.json")
            assert fo.exists(), (vm, rc, err)
            cls.frames[vm] = fo.read_text(encoding="utf-8")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def cli(self, vm, args, seen):
        TestJsonDepth035.seq += 1
        outp = self.tmp / f"out_{self.seq}.json"
        if outp.exists():
            outp.unlink()
        B = ["python3", str(ROOT / "c_vm/py_node.py")] if vm == "py" else [str(self.cbin)]
        # LeakSanitizer is not supported on Darwin; requesting it aborts the ASan VM before the test runs.
        env = dict(os.environ, ASAN_OPTIONS="detect_leaks=%s:halt_on_error=1" % ("0" if sys.platform == "darwin" else "1"), UBSAN_OPTIONS="halt_on_error=1")
        try:
            q = subprocess.run([*B, *map(str, args), "--seen", str(seen), "--out", str(outp)], capture_output=True, env=env, timeout=60)
        except subprocess.TimeoutExpired:
            return "timeout", None, ""
        out = None
        if outp.exists():
            try:
                out = json.loads(outp.read_text(encoding="utf-8"))
            except Exception:
                out = None
        return q.returncode, out, q.stderr.decode("utf-8", "replace")

    def fresh_seen(self):
        TestJsonDepth035.seq += 1
        return self.tmp / f"seen_{self.seq}.json"

    def check_cli(self, case, vm, rc, out, err):
        exp = case[vm]
        text = err + " " + json.dumps(out or {})
        label = f"{case['id']} ({vm}) rc={rc} out={json.dumps(out)[:160] if out else None} err={err[-160:]!r}"
        self.assertIsInstance(rc, int, label)
        self.assertGreaterEqual(rc, 0, label + " signal")
        self.assertNotIn("Sanitizer", err, label)
        self.assertNotIn("runtime error", err, label)
        self.assertNotIn("Traceback", err, label)
        self.assertEqual(rc, exp["rc"], label)
        if exp["decision"] == "accept":
            self.assertEqual((out or {}).get("status"), exp["status"], label)
        else:
            self.assertIn(exp["code"], text, label)

    def test_cli_cases(self):
        for case in CASES:
            if case["via"] != "cli":
                continue
            ft, leaf, shape, n = case["file"], case["leaf"], case["shape"], case["levels"]
            for vm in ("py", "c"):
                with self.subTest(case=case["id"], vm=vm):
                    a = ["--node", "night-box", "--node-key", RUN / "node_key_night.json", "--policy", RUN / "policy_night.json", "--keyring", RUN / "keyring.json"]
                    seen = self.fresh_seen()
                    if ft == "frame":
                        f = self.tmp / f"{case['id']}.json"
                        f.write_text(with_deep(self.frames[vm], n, leaf, shape), encoding="utf-8")
                        rc, out, err = self.cli(vm, ["thaw", *a, "--frame", f, "--now-ms", NOW + 10], seen)
                    elif ft == "seen":
                        seen.write_text(STORE + nest(n - 1, leaf, shape) + "}", encoding="utf-8")
                        before = hashlib.sha256(seen.read_bytes()).hexdigest()
                        rc, out, err = self.cli(vm, ["thaw", *a, "--frame", self.tmp / f"base_{vm}.json", "--now-ms", NOW + 10], seen)
                        if case[vm]["decision"] == "refuse":
                            self.assertEqual(hashlib.sha256(seen.read_bytes()).hexdigest(), before, f"{case['id']} ({vm}) replay store changed")
                    else:
                        src = {"keyring": "keyring.json", "node_key": "node_key_night.json", "policy": "policy_night.json", "beliefs": "beliefs_night.json"}.get(ft)
                        f = self.tmp / f"{case['id']}.json"
                        if src:
                            f.write_text(with_deep((RUN / src).read_text(encoding="utf-8"), n, leaf, shape), encoding="utf-8")
                        else:
                            f.write_text('{"zz":' + nest(n - 1, leaf, shape) + "}", encoding="utf-8")
                        flag = {"keyring": "--keyring", "node_key": "--node-key", "policy": "--policy", "beliefs": "--beliefs",
                                "approval": "--exec-approval", "s5": "--s5-token"}[ft]
                        if flag in a:
                            a[a.index(flag) + 1] = f
                        else:
                            a += [flag, f]
                        if ft == "s5":
                            rc, out, err = self.cli(vm, ["thaw", *a, "--frame", self.tmp / f"base_{vm}.json", "--now-ms", NOW + 10], seen)
                        else:
                            rc, out, err = self.cli(vm, ["run", *a, "--in", self.prog, "--now-ms", NOW], seen)
                    self.check_cli(case, vm, rc, out, err)

    def test_library_cases(self):
        for case in CASES:
            if case["via"] != "lib":
                continue
            with self.subTest(case=case["id"]):
                kind, leaf, n = case["kind"], case["leaf"], case["levels"]
                as_object = bool(case.get("object"))
                t = self.tmp / f"{case['id']}.json"
                if kind == "replay_read":
                    t.write_text(STORE + nest(n - 1, leaf) + "}", encoding="utf-8")
                elif not as_object:
                    src = RUN / ("policy_night.json" if kind == "policy_load" else "node_key_night.json")
                    t.write_text(with_deep(src.read_text(encoding="utf-8"), n, leaf), encoding="utf-8")
                base = self.prog if kind == "run_approval" else self.tmp / "base_py.json"
                q = subprocess.run(["python3", str(self.lib), str(ROOT), kind, str(t), str(n), leaf, "1" if as_object else "0", str(base)],
                                   capture_output=True, timeout=120)
                so, se = q.stdout.decode(), q.stderr.decode()
                label = f"{case['id']} rc={q.returncode} out={so.strip()!r} err={se[-200:]!r}"
                self.assertEqual(q.returncode, 0, label)
                self.assertNotIn("RECURSION_ERROR", so, label)
                self.assertNotIn("Traceback", se, label)
                exp = case["py"]
                if exp["decision"] == "accept":
                    if exp.get("status"):
                        self.assertIn("RESULT", so, label)
                        self.assertIn(exp["status"], so, label)
                    else:
                        self.assertTrue(so.startswith("ACCEPT"), label)
                else:
                    self.assertTrue(so.startswith("REFUSE"), label)
                    self.assertIn(exp["code"], so, label)
                    if kind.startswith("thaw"):
                        self.assertNotIn("RESULT", so, label)
                if kind == "replay_read":
                    self.assertIn("UNCHANGED", so, label)
                if kind.startswith("thaw") and exp["decision"] == "refuse":
                    pass


if __name__ == "__main__":
    unittest.main()
