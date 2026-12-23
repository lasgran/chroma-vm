"""CHROMA v0.3.3 memory-port acceptance parity (SPEC-CHROMA-v0.3.3.md section 9).

Expected decisions come from tests/v033_shared_cases.json key "memory_acceptance_cases", written from the SPEC.
Each case runs on the Python CLI (c_vm/py_node.py, full result via --out) and on the C99 VM.
Run on another tree: CHROMA_ROOT=/tmp/copy python3 -m unittest tests/test_chroma_v033_memory_acceptance.py -v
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
IN = TESTS_DIR / "memory_inputs"
CASES = json.loads((TESTS_DIR / "v033_shared_cases.json").read_text(encoding="utf-8"))["memory_acceptance_cases"]
NOW = 1797805000000
LEGACY = ["--allow-legacy-v02", "--allow-legacy-v01", "--allow-legacy-hmac"]
CAP = '{"boil_steps":1000000,"cmd_allowlist":["verify_lnx"],"name":"c","node":"*"}'


def module(consts, caps, code, pid=b"t"):
    out = struct.pack("<4sBBHHHI", b"CHRM", 1, 3, len(consts), len(caps), len(code), len(pid)) + pid
    for kind, c in consts:
        b = c.encode("utf-8")
        out += struct.pack("<BI", kind, len(b)) + b
    for c in caps:
        out += struct.pack("<I", len(c.encode("utf-8"))) + c.encode("utf-8")
    return out + code


class Obs:
    def __init__(self, rc, out, err):
        self.rc, self.out, self.err = rc, out, err

    @property
    def text(self):
        parts = [self.err or ""]
        if self.out:
            parts += [str(self.out.get("raised_msg", "")), str(self.out.get("error_code", "")), str(self.out.get("error_detail", ""))]
        return " ".join(parts)

    def __repr__(self):
        return f"rc={self.rc} out={json.dumps(self.out)[:300] if self.out else None} err={(self.err or '')[-200:]!r}"


class TestMemoryAcceptance(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="chroma_mem_"))
        cls.seq = 0
        cls.cbin = ROOT / "c_vm" / "chroma_vm_asan"
        if not cls.cbin.exists():
            cls.cbin = ROOT / "c_vm" / "chroma_vm"
        cls.shim = None
        # Linux loads failmalloc.so with LD_PRELOAD. Darwin ignores LD_PRELOAD for malloc, so the
        # same allocation cases load an interposed dylib. Expected indices and codes are unchanged.
        cls.shim_env = "DYLD_INSERT_LIBRARIES" if sys.platform == "darwin" else "LD_PRELOAD"
        if shutil.which("gcc"):
            if sys.platform == "darwin":
                so = cls.tmp / "failmalloc.dylib"
                cmd = ["gcc", "-shared", "-fPIC", "-O1", str(IN / "failmalloc_darwin.c"), "-o", str(so)]
            else:
                so = cls.tmp / "failmalloc.so"
                cmd = ["gcc", "-shared", "-fPIC", "-O1", str(IN / "failmalloc.c"), "-o", str(so), "-ldl"]
            b = subprocess.run(cmd, capture_output=True, timeout=120)
            if b.returncode == 0:
                cls.shim = so

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def ctx(self):
        return ["--node-key", str(ROOT / "c_vm/run/node_key_night.json"), "--policy", str(ROOT / "c_vm/run/policy_night.json")]

    def run_vm(self, vm, args, env=None, timeout=60, pre=()):
        TestMemoryAcceptance.seq += 1
        n = TestMemoryAcceptance.seq
        outp = self.tmp / f"out_{n}.json"
        B = ["python3", str(ROOT / "c_vm/py_node.py")] if vm == "py" else [str(self.cbin)]
        # LeakSanitizer is not supported on Darwin; requesting it aborts the ASan VM before the test runs.
        e = dict(os.environ, ASAN_OPTIONS="detect_leaks=%s" % ("0" if sys.platform == "darwin" else "1"))
        e.update(env or {})
        try:
            q = subprocess.run([*pre, *B, *map(str, args), "--seen", str(self.tmp / f"seen_{n}.json"), "--out", str(outp)],
                               capture_output=True, env=e, timeout=timeout)
        except subprocess.TimeoutExpired:
            return Obs("timeout", None, "")
        out = None
        if outp.exists():
            try:
                out = json.loads(outp.read_text(encoding="utf-8"))
            except Exception:
                out = None
        if out is None and q.stdout.strip():
            try:
                out = json.loads(q.stdout.decode("utf-8", "surrogateescape"))
            except Exception:
                out = None
        return Obs(q.returncode, out, q.stderr.decode("utf-8", "replace"))

    def check(self, case, vm, obs, frame_out=None):
        exp = case[vm]
        if exp is None:
            return
        label = f"{case['id']} ({vm}) {obs!r}"
        self.assertNotIn("Sanitizer", obs.err, label)
        self.assertNotIn("runtime error", obs.err, label)
        if exp["decision"] == "accept":
            self.assertEqual(obs.rc, 0, label)
            self.assertIsNotNone(obs.out, label)
            self.assertEqual(obs.out.get("status"), exp["status"], label)
            self.assertFalse(obs.out.get("raised"), label)
        else:
            if "rc" in exp:
                self.assertEqual(obs.rc, exp["rc"], label)
            else:
                self.assertIsNotNone(obs.out, label)
                self.assertNotEqual(obs.out.get("status"), "HALTED", label)
                self.assertNotEqual(obs.out.get("status"), "HOP_OUT", label)
            if exp.get("code"):
                self.assertIn(exp["code"], obs.text, label)
            if obs.out:
                self.assertEqual(obs.out.get("exec_log", []) if case["kind"] != "exec_result_large" else [], [], label)

    def module_path(self, case_id, raw):
        p = self.tmp / f"{case_id}.chrm"
        p.write_bytes(raw)
        return p

    def test_memory_acceptance_cases(self):
        for case in CASES:
            with self.subTest(case=case["id"]):
                self.dispatch(case)

    def dispatch(self, case):
        k = case["kind"]
        kr = str(ROOT / "c_vm/run/keyring.json")
        if k == "legacy_keyring":
            n = case["key_hex"]
            for vm in ("py", "c"):
                obs = self.run_vm(vm, ["thaw", "--node", "night-box", *self.ctx(), "--frame", str(IN / f"f01-{n}.json"),
                                       "--keyring", str(IN / f"f01-{n}-keyring.json"), "--now-ms", NOW + 100, *LEGACY])
                self.check(case, vm, obs)
            return
        if k in ("frame_not_utf8", "frame_kind16"):
            f = IN / ("f04-hidden-esc.json" if k == "frame_not_utf8" else "f17-kind.json")
            for vm in ("py", "c"):
                obs = self.run_vm(vm, ["thaw", "--node", "night-box", *self.ctx(), "--frame", str(f),
                                       "--keyring", str(IN / "keyring.json"), "--now-ms", NOW + 100, *LEGACY])
                self.check(case, vm, obs)
            return
        if k == "frame_nul_key":
            raw = (IN / "f17-kind.json").read_text(encoding="utf-8")
            p = self.tmp / "nulkey_frame.json"
            p.write_text(raw[:-1] + ',"zz\\u0000q":1}', encoding="utf-8")
            for vm in ("py", "c"):
                obs = self.run_vm(vm, ["thaw", "--node", "night-box", *self.ctx(), "--frame", str(p),
                                       "--keyring", str(IN / "keyring.json"), "--now-ms", NOW + 100, *LEGACY])
                self.check(case, vm, obs)
            return
        if k == "module_cap_nul_key":
            raw = module([(1, "night-box")], ['{"boil_steps":1000000,"cmd_allowlist":["verify_lnx"],"name":"c","node":"*","node\\u0000x":1}'],
                         bytes([0x06, 0, 0, 0x10, 0, 0, 0xFF]))
        elif k == "module_argv0_nul":
            raw = module([(3, '["verify_lnx\\u0000zz"]')], [CAP], bytes([0x06, 0, 0, 0x0E, 0, 0, 0, 0xFF]))
        elif k == "module_allowlist_len":
            cap = '{"boil_steps":1000000,"cmd_allowlist":["verify_lnx","' + "w" * case["n"] + '"],"name":"c","node":"*"}'
            raw = module([(1, "x")], [cap], bytes([0x06, 0, 0, 0xFF]))
        elif k == "module_argv0_len":
            name = "v" * case["n"]
            cap = '{"boil_steps":1000000,"cmd_allowlist":["' + name + '"],"name":"c","node":"*"}'
            raw = module([(3, json.dumps([name]))], [cap], bytes([0x06, 0, 0, 0x0E, 0, 0, 0, 0xFF]))
        elif k == "module_cap_depth":
            d = case["arrays"]
            deep = '{"boil_steps":1000000,"cmd_allowlist":["verify_lnx"],"name":"c","node":"*","x":' + "[" * d + "]" * d + "}"
            raw = module([(1, "night-box")], [deep], bytes([0x06, 0, 0, 0x10, 0, 0, 0xFF]))
        else:
            raw = None
        if raw is not None:
            p = self.module_path(case["id"], raw)
            for vm in ("py", "c"):
                fo = self.tmp / f"{case['id']}_{vm}.frame"
                if fo.exists():
                    fo.unlink()
                obs = self.run_vm(vm, ["run", "--node", "night-box", *self.ctx(), "--in", str(p), "--keyring", kr,
                                       "--now-ms", NOW, "--frame-out", str(fo)])
                self.check(case, vm, obs)
                if case.get("thaw_ok"):
                    self.assertTrue(fo.exists(), f"{case['id']} ({vm}) emitted no frame")
                    t = self.run_vm(vm, ["thaw", "--node", "night-box", *self.ctx(), "--frame", str(fo), "--keyring", kr, "--now-ms", NOW + 10])
                    self.assertEqual(t.rc, 0, f"{case['id']} ({vm}) thaw {t!r}")
                    self.assertEqual((t.out or {}).get("status"), "HALTED", f"{case['id']} ({vm}) thaw {t!r}")
            return
        if k == "exec_result_large":
            for vm in ("py", "c"):
                obs = self.run_vm(vm, ["run", "--node", "night-box", "--node-key", str(ROOT / "c_vm/run/node_key_night.json"),
                                       "--policy", str(IN / "policy_night_exec.json"), "--in", str(IN / "f06.chrm"),
                                       "--keyring", str(IN / "kr_owner.json"), "--now-ms", NOW, "--exec-approval", str(IN / "appr_f06.json")])
                self.check(case, vm, obs)
                self.assertIsNone((obs.out or {}).get("return_value"), f"{case['id']} ({vm}) returned a result")
            return
        if k in ("module_oom", "policy_oom", "sign_oom"):
            self.allocation_case(case)
            return
        self.fail(f"unknown kind {k}")

    def plain_c(self):
        b = ROOT / "c_vm" / "chroma_vm"
        return b if b.exists() else self.cbin

    def allocation_case(self, case):
        if self.shim is None:
            self.skipTest("gcc not available to build failmalloc shim")
        saved = self.cbin
        self.cbin = self.plain_c()
        try:
            k = case["kind"]
            if k == "module_oom":
                env = {self.shim_env: str(self.shim), "FAILMALLOC_AT": "1"}
                # fail the first allocation made by the decoder path: scan early indices for the decoder OOM
                found = []
                for i in range(1, 260):
                    env["FAILMALLOC_AT"] = str(i)
                    obs = self.run_vm("c", ["run", "--node", "night-box", *self.ctx(), "--in", str(IN / "f03.chrm"),
                                            "--keyring", str(IN / "keyring.json"), "--now-ms", NOW], env=env)
                    self.assertNotIsInstance(obs.rc, str, f"hang at {i}")
                    self.assertGreaterEqual(obs.rc if isinstance(obs.rc, int) else -99, 0, f"signal at allocation {i}: {obs!r}")
                    if "CHRM_OUT_OF_MEMORY" in obs.text:
                        found.append(i)
                self.assertTrue(found, "no allocation failure produced CHRM_OUT_OF_MEMORY")
                return
            if k == "policy_oom":
                for i in case["indices"]:
                    obs = self.run_vm("c", ["run", "--node", "night-box", *self.ctx(), "--in", str(IN / "f03.chrm"),
                                            "--keyring", str(IN / "keyring.json"), "--now-ms", NOW],
                                      env={self.shim_env: str(self.shim), "FAILMALLOC_AT": str(i)})
                    self.check(case, "c", obs)
                return
            if k == "sign_oom":
                obs = self.run_vm("c", ["run", "--node", "night-box", *self.ctx(), "--in", str(IN / "f03.chrm"),
                                        "--keyring", str(IN / "keyring.json"), "--now-ms", NOW],
                                  env={self.shim_env: str(self.shim), "FAILMALLOC_AT": str(case["index"])})
                self.check(case, "c", obs)
                self.assertNotIn("NO_ACTIVE_KEY_FOR_NODE", obs.text, repr(obs))
        finally:
            self.cbin = saved


if __name__ == "__main__":
    unittest.main()
