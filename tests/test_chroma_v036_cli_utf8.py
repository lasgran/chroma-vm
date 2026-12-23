"""Python CLI and C VM agree when PYTHONUTF8=0 and paths contain accented and Japanese text."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
ROOT = Path(os.environ.get("CHROMA_ROOT", str(TESTS_DIR.parent))).resolve()
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from chroma_lang.compiler import compile_source
from chroma_lang.isa import encode_module
from chroma_lang.vm import build_node_identities

T_NOW = 1798000000000
MARK = "café-日本語"


def _c_bin() -> Path:
    names = ("chroma_vm.exe", "chroma_vm") if os.name == "nt" else ("chroma_vm",)
    for name in names:
        path = ROOT / "c_vm" / name
        if path.exists():
            return path
    raise unittest.SkipTest("C VM binary is missing")


def _child_env() -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONUTF8"] = "0"
    env.pop("PYTHONIOENCODING", None)
    env["ASAN_OPTIONS"] = "detect_leaks=0:halt_on_error=1"
    asan_dll = (
        r"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools"
        r"\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64"
    )
    if Path(asan_dll).is_dir():
        env["PATH"] = asan_dll + os.pathsep + env.get("PATH", "")
    return env


class TestCliUtf8Ansi(unittest.TestCase):
    def test_python_cli_matches_c_with_pythonutf8_0(self):
        with tempfile.TemporaryDirectory() as raw:
            td = Path(raw) / MARK
            td.mkdir()
            scope = td / "scope"
            scope.mkdir()
            target = scope / MARK
            target.write_text("ok", encoding="utf-8")
            scope_s = scope.as_posix()
            arg = target.as_posix()
            src = f'''
            program cli_utf8 {{
              @cap c0 = scope("{scope_s}") node("night-box") allow("verify_lnx") boil(64)
              #data note = "{MARK}"
              #data x = "{arg}"
              #data e = endorse(x, max_bpb=16.0)
              #data ran = !exec(@c0, ["verify_lnx", "--"], e)
              halt note
            }}
            '''
            raw_mod = encode_module(compile_source(src))
            kr, idents = build_node_identities(("night-box",))
            pol = {
                "schema": "chroma-node-policy/0.3.3",
                "node_id": "night-box",
                "default": "deny",
                "allowed_commands": {
                    "verify_lnx": {
                        "arg_validators": [f"enum:{arg}"],
                        "arg_provenances": [["const_data"]],
                        "max_args": 1,
                        "allow_owner_approval": True,
                        "allow_command_launcher": False,
                    }
                },
                "allowed_fs_scopes": [scope_s],
                "allowed_hop_targets": [],
                "allow_remember": True,
                "trusted_program_ids": [],
            }
            krp = td / f"kr-{MARK}.json"
            polp = td / f"pol-{MARK}.json"
            nkp = td / f"nk-{MARK}.json"
            inp = td / f"prog-{MARK}.chrm"
            krp.write_text(json.dumps(kr.to_hex_json_dict()), encoding="utf-8")
            polp.write_text(json.dumps(pol), encoding="utf-8")
            nkp.write_text(json.dumps(idents["night-box"].to_private_dict()), encoding="utf-8")
            inp.write_bytes(raw_mod)

            env = _child_env()
            py_out = td / f"py-out-{MARK}.json"
            c_out = td / f"c-out-{MARK}.json"
            common = [
                "run", "--node", "night-box", "--in", str(inp), "--keyring", str(krp),
                "--node-key", str(nkp), "--policy", str(polp), "--now-ms", str(T_NOW),
            ]
            py = subprocess.run(
                [sys.executable, str(ROOT / "c_vm" / "py_node.py"), *common,
                 "--seen", str(td / f"py-seen-{MARK}.json"), "--out", str(py_out)],
                capture_output=True, env=env,
            )
            c = subprocess.run(
                [str(_c_bin()), *common,
                 "--seen", str(td / f"c-seen-{MARK}.json"), "--out", str(c_out)],
                capture_output=True, env=env,
            )
            self.assertEqual(py.returncode, 0, py.stderr.decode("utf-8", "replace"))
            self.assertEqual(c.returncode, 0, c.stderr.decode("utf-8", "replace"))
            py_stdout = py.stdout.decode("utf-8")
            self.assertIn(MARK, py_stdout)
            py_res = json.loads(py_out.read_text(encoding="utf-8"))
            c_res = json.loads(c_out.read_text(encoding="utf-8"))
            self.assertEqual(py_res["status"], "HALTED", py_res)
            self.assertEqual(c_res["status"], py_res["status"], c_res)
            self.assertEqual(c_res.get("error_code") or "", py_res.get("error_code") or "")
            self.assertEqual(py_res.get("return_value"), c_res.get("return_value"))
            py_exec = py_res.get("exec_log") or []
            c_exec = c_res.get("exec_log") or []
            self.assertEqual(len(py_exec), 1, py_res)
            self.assertEqual(len(c_exec), 1, c_res)
            py_argv = py_exec[0]["argv"] if isinstance(py_exec[0], dict) else py_exec[0]
            c_argv = c_exec[0]["argv"] if isinstance(c_exec[0], dict) else c_exec[0]
            self.assertEqual(py_argv, c_argv)
            self.assertIn(MARK, py_argv[-1])


if __name__ == "__main__":
    unittest.main()
