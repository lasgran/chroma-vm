"""Windows path comparison uses CompareStringOrdinal ignore-case in both VMs.

É and é must be decided the same way. A failed comparison must refuse.
"""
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

from chroma_lang.isa import CONST_EXEC_CMD_JSON, CONST_UTF8_STR, ChromaModule, Opcode, encode_module
from chroma_lang.policy import NodePolicy, win_path_inside
from chroma_lang.vm import ChromaVM, build_node_identities

C_BIN_ASAN = ROOT / "c_vm" / "chroma_vm_asan"
C_BIN_PROD = ROOT / "c_vm" / "chroma_vm"
C_BIN = C_BIN_ASAN if C_BIN_ASAN.exists() else C_BIN_PROD
T_NOW = 1798000000000


def _module(scope: str, arg: str) -> bytes:
    mod = ChromaModule(
        program_id="prog_win_case",
        const_pool=[
            (CONST_EXEC_CMD_JSON, ["verify_lnx", "--"]),
            (CONST_UTF8_STR, arg),
        ],
        cap_pool=[{
            "name": "c0",
            "node": "night-box",
            "fs_scope": [scope],
            "cmd_allowlist": ["verify_lnx"],
            "boil_steps": 64,
        }],
        code=bytes([
            Opcode.LOAD_CAP, 0, 0,
            Opcode.PUSH_DATA, 1, 0,
            Opcode.ENDORSE, 0x60, 0xEA,
            Opcode.EXEC, 0, 0, 1,
            Opcode.HALT,
        ]),
    )
    return encode_module(mod)


@unittest.skipUnless(os.name == "nt", "Windows path comparison")
class TestWindowsOrdinalPathCase(unittest.TestCase):
    def test_accented_case_matches_in_both_vms(self):
        with tempfile.TemporaryDirectory() as raw:
            td = Path(raw)
            scope = td / "scopeÉ"
            scope.mkdir()
            (scope / "ok").write_text("ok", encoding="utf-8")
            scope_s = scope.as_posix()
            # Same directory, other case of É. Windows ordinal ignore-case treats them as equal.
            arg = (td / "scopeé" / "ok").as_posix()
            self.assertTrue(win_path_inside(arg, scope_s))
            self.assertFalse(win_path_inside((td / "outside" / "ok").as_posix(), scope_s))

            raw_mod = _module(scope_s, arg)
            kr, idents = build_node_identities(("night-box",))
            pol_dict = {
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
            pol = NodePolicy.from_dict(pol_dict, expected_node_id="night-box")
            py_execs: list[list[str]] = []
            vm = ChromaVM(
                "night-box",
                keyring=kr,
                node_identity=idents["night-box"],
                local_policy=pol,
                exec_handler=lambda cap, argv: (py_execs.append(list(argv)), "ok")[1],
                replay_store_path=td / "py_seen.json",
            )
            py = vm.run(raw_mod, now_ms=T_NOW)
            self.assertEqual(py.status.value, "HALTED", py)
            self.assertEqual(len(py_execs), 1, py_execs)
            self.assertTrue(win_path_inside(py_execs[0][-1], scope_s), py_execs)

            krp = td / "kr.json"
            polp = td / "pol.json"
            nkp = td / "nk.json"
            inp = td / "in.chrm"
            seen = td / "c_seen.json"
            outp = td / "c_out.json"
            krp.write_text(json.dumps(kr.to_hex_json_dict()), encoding="utf-8")
            polp.write_text(json.dumps(pol_dict), encoding="utf-8")
            nkp.write_text(json.dumps(idents["night-box"].to_private_dict()), encoding="utf-8")
            inp.write_bytes(raw_mod)
            env = dict(os.environ)
            env["ASAN_OPTIONS"] = "detect_leaks=0:halt_on_error=1"
            asan_dll = (
                r"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools"
                r"\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64"
            )
            if Path(asan_dll).is_dir():
                env["PATH"] = asan_dll + os.pathsep + env.get("PATH", "")
            proc = subprocess.run(
                [
                    str(C_BIN), "run", "--node", "night-box", "--in", str(inp),
                    "--keyring", str(krp), "--node-key", str(nkp), "--policy", str(polp),
                    "--seen", str(seen), "--now-ms", str(T_NOW), "--out", str(outp),
                ],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertNotIn("AddressSanitizer", proc.stderr)
            result = json.loads(outp.read_text(encoding="utf-8"))
            self.assertEqual(result["status"], "HALTED", result)
            exec_log = result.get("exec_log") or []
            self.assertEqual(len(exec_log), 1, result)
            argv = exec_log[0]["argv"] if isinstance(exec_log[0], dict) else exec_log[0]
            self.assertTrue(win_path_inside(argv[-1], scope_s), argv)
            self.assertEqual(py.status.value, result["status"])

    def test_comparison_failure_refuses(self):
        from chroma_lang import policy as policy_mod

        def fail_compare(*_args):
            return 0

        previous = policy_mod._WIN_COMPARE
        policy_mod._WIN_COMPARE = fail_compare
        try:
            with self.assertRaises(OSError):
                policy_mod._win_ordinal_equal_ignore_case("C:/scope", "C:/scope")
            with self.assertRaises(OSError):
                win_path_inside("C:/scope/ok", "C:/scope")
            self.assertFalse(policy_mod.fs_scope_allowed(["C:/scope/ok"], ["C:/scope"]))
        finally:
            policy_mod._WIN_COMPARE = previous


if __name__ == "__main__":
    unittest.main()
