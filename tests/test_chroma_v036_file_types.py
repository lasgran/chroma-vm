"""CHROMA v0.3.6: JSON input files with the wrong root or field type are refused before anything runs,
with the same exit code and stable code in Python and C (SPEC-CHROMA-v0.3.6). Cases: tests/v036_filetype_cases.json.

Run on another tree: CHROMA_ROOT=/path python3 -m unittest tests/test_chroma_v036_file_types.py -v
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
CASES = json.loads((TESTS_DIR / "v036_filetype_cases.json").read_text(encoding="utf-8"))["cases"]
NOW = "1797900000000"


def c_binary() -> Path:
    for name in ("chroma_vm_asan", "chroma_vm"):
        p = ROOT / "c_vm" / name
        if p.exists():
            return p
    raise unittest.SkipTest("C VM binary not built")


def stable(stderr: str) -> str:
    lines = [ln for ln in stderr.strip().splitlines() if ln.strip()]
    return lines[-1] if lines else ""


class FileTypeCases(unittest.TestCase):
    def setUp(self):
        self.td = Path(tempfile.mkdtemp(prefix="v036ft_"))
        self.seq = 0

    def tearDown(self):
        shutil.rmtree(self.td, ignore_errors=True)

    def run_case(self, vm: str, case: dict) -> tuple[int, str, str]:
        self.seq += 1
        td = self.td
        ft = case["file"]
        f = td / f"{case['id']}.json"
        doc = case["doc"] if "doc" in case else case.get("value")
        f.write_text(json.dumps(doc), encoding="utf-8")
        seen = td / f"seen_{self.seq}.json"
        out = td / f"out_{self.seq}.json"
        kr = str(RUN / "keyring.json")
        if ft in ("frame", "s5", "seen"):
            args = ["thaw", "--node", "night-box", "--frame", str(RUN / "v3_s5_c.json"), "--keyring", kr]
            if ft == "frame":
                args[args.index("--frame") + 1] = str(f)
            if ft == "s5":
                args += ["--s5-token", str(f)]
            else:
                args += ["--s5-token", str(RUN / "v3_s5_token.json")]
        else:
            args = ["run", "--node", "night-box", "--in", str(RUN / "regress/rt1_ok.chrm"), "--keyring", kr]
        if ft == "keyring":
            args[args.index("--keyring") + 1] = str(f)
        if ft == "seen":
            f.replace(seen)
        args += ["--seen", str(seen), "--now-ms", NOW, "--out", str(out)]
        flag = {"beliefs": "--beliefs", "approval": "--exec-approval", "policy": "--policy", "node_key": "--node-key"}.get(ft)
        if flag:
            args += [flag, str(f)]
        cmd = ([sys.executable, str(PY_NODE)] if vm == "py" else [str(c_binary())]) + args
        env = dict(os.environ, ASAN_OPTIONS="detect_leaks=0:halt_on_error=1")
        q = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT, timeout=60, env=env)
        status = ""
        if out.exists():
            try:
                status = json.loads(out.read_text(encoding="utf-8")).get("status", "")
            except Exception:
                status = ""
        raised = ""
        if out.exists():
            try:
                raised = json.loads(out.read_text(encoding="utf-8")).get("raised_msg") or ""
            except Exception:
                raised = ""
        return q.returncode, status, (stable(q.stderr) + " " + raised).strip()

    def test_shared_file_type_cases_both_vms(self):
        bad = []
        for case in CASES:
            res = {vm: self.run_case(vm, case) for vm in ("py", "c")}
            for vm, (rc, status, err) in res.items():
                if case["expect"] == "accept":
                    ok = rc in (0, 3) and status not in ("", None) and "Traceback" not in err
                    if rc == 2:
                        ok = False
                else:
                    want_rc = 3 if case["file"] in ("seen", "frame", "s5") else 2
                    ok = rc == want_rc
                    if "code" in case:
                        ok = ok and case["code"] in err
                    if "code_prefix" in case:
                        ok = ok and case["code_prefix"] in err
                if not ok:
                    bad.append(f"{case['id']} [{vm}] expect {case['expect']} got rc={rc} status={status} stderr={err[:100]}")
            if (res["py"][0] in (1,)) or (res["c"][0] in (1,)):
                bad.append(f"{case['id']} crashed rc=1: py={res['py']} c={res['c']}")
        self.assertEqual(bad, [], "\n" + "\n".join(bad[:60]) + f"\n({len(bad)} problems)")


if __name__ == "__main__":
    unittest.main()
