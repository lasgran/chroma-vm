"""CHROMA v0.3.6: malformed module bytes must raise the same stable code in Python as in C.

v0.3.5 Python decode_module let json.JSONDecodeError / UnicodeDecodeError escape with the CPython decoder
text (e.g. mutation seeds 5002124, 5002880, 5005148: Python 'Unterminated string ...', C CHRM_BAD_CAP_JSON).
Both VMs refuse (exit 3); only the raised code must now agree. EXEC stays simulated.
Run on another tree: CHROMA_ROOT=/path python3 -m unittest tests/test_chroma_v036_decode_codes.py -v
"""
from __future__ import annotations

import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
ROOT = Path(os.environ.get("CHROMA_ROOT", str(TESTS_DIR.parent))).resolve()
sys.path.insert(0, str(ROOT))
from chroma_lang.isa import decode_module  # noqa: E402

RUN = ROOT / "c_vm/run"
NOW = "1797805000000"


def layout(base: bytes):
    _, _, _, cc, capc, _, pid = struct.unpack_from("<4sBBHHHI", base, 0)
    pos = 16 + pid
    consts = []
    for _ in range(cc):
        k, bl = struct.unpack_from("<BI", base, pos)
        consts.append((k, pos, bl))
        pos += 5 + bl
    caps = []
    for _ in range(capc):
        (jl,) = struct.unpack_from("<I", base, pos)
        caps.append((pos, jl))
        pos += 4 + jl
    return consts, caps


def cases():
    out = {}
    base = (RUN / "audit_sync_v01.chrm").read_bytes()
    consts, caps = layout(base)
    strs = [c for c in consts if c[0] == 1 and c[2] > 0]
    execs = [c for c in consts if c[0] == 3 and c[2] > 0]
    k, p, bl = strs[0]
    b = bytearray(base); b[p + 5] = 0xFF; out["str_const_bad_utf8"] = (bytes(b), "CHRM_CONST_NOT_UTF8")
    k, p, bl = execs[0]
    b = bytearray(base); b[p + 5] = 0x22; out["exec_bad_json"] = (bytes(b), "CHRM_BAD_EXEC_JSON")
    b = bytearray(base); b[p + 5:p + 5 + bl] = b"\"" * bl; out["exec_unterminated"] = (bytes(b), "CHRM_BAD_EXEC_JSON")
    b = bytearray(base); b[p + 5:p + 5 + bl] = b"\xff" * bl; out["exec_bad_utf8"] = (bytes(b), "CHRM_CONST_NOT_UTF8")
    p, jl = caps[0]
    b = bytearray(base); b[p + 4] = 0x22; out["cap_bad_json"] = (bytes(b), "CHRM_BAD_CAP_JSON")
    b = bytearray(base); b[p + 4:p + 4 + jl] = b"x" * jl; out["cap_not_json"] = (bytes(b), "CHRM_BAD_CAP_JSON")
    b = bytearray(base); b[p + 4:p + 4 + jl] = b"\xff" * jl; out["cap_bad_utf8"] = (bytes(b), "CHRM_CAP_NOT_UTF8")
    b = bytearray(base); b[16] = 0xFF; out["program_id_bad_utf8"] = (bytes(b), "CHRM_PROGRAM_ID_NOT_UTF8")
    # generator decode_corrupt/const_kind with 0 consts overwrites the first cap length byte (seeds 5002124 etc.)
    cap = b'{"boil_steps":1000000,"cmd_allowlist":["verify_lnx"],"name":"c","node":"*"}'
    pid = b"t"
    raw = struct.pack("<4sBBHHHI", b"CHRM", 1, 3, 0, 1, 1, len(pid)) + pid
    raw += struct.pack("<I", len(cap)) + cap + bytes([0xFF])
    b = bytearray(raw); b[16 + len(pid)] = 9
    out["zero_const_cap_len_byte_9"] = (bytes(b), "CHRM_BAD_CAP_JSON")
    out["valid_module_control"] = (base, None)
    return out


class TestDecodeCodes(unittest.TestCase):
    def cli(self, vm, prog, tmp, tag):
        o = tmp / f"o_{tag}.json"
        o.unlink(missing_ok=True)
        B = ["python3", str(ROOT / "c_vm/py_node.py")] if vm == "py" else [str(ROOT / "c_vm/chroma_vm")]
        q = subprocess.run([*B, "run", "--node", "night-box", "--node-key", str(RUN / "node_key_night.json"),
                            "--policy", str(RUN / "policy_night.json"), "--keyring", str(RUN / "keyring.json"),
                            "--in", str(prog), "--seen", str(tmp / f"s_{tag}.json"), "--out", str(o), "--now-ms", NOW],
                           capture_output=True, timeout=60)
        d = json.loads(o.read_text()) if o.exists() else {}
        return q.returncode, d

    def test_decode_codes_match_c(self):
        tmp = Path(tempfile.mkdtemp(prefix="chroma_decode036_"))
        for name, (raw, code) in cases().items():
            prog = tmp / f"{name}.chrm"
            prog.write_bytes(raw)
            with self.subTest(case=name, vm="decode_module"):
                try:
                    decode_module(raw)
                    py_exc = None
                except Exception as e:
                    py_exc = (type(e).__name__, str(e))
                if code is None:
                    self.assertIsNone(py_exc)
                else:
                    self.assertEqual(py_exc, ("ValueError", code))
            res = {}
            for vm in ("py", "c"):
                res[vm] = self.cli(vm, prog, tmp, f"{name}_{vm}")
            for vm in ("py", "c"):
                rc, d = res[vm]
                with self.subTest(case=name, vm=vm):
                    if code is None:
                        self.assertEqual(rc, 0)
                    else:
                        self.assertEqual(rc, 3)
                        self.assertEqual(d.get("status"), "ERROR")
                        self.assertEqual(d.get("raised_msg"), code)
            with self.subTest(case=name, vm="py==c"):
                self.assertEqual(res["py"][0], res["c"][0])
                self.assertEqual(res["py"][1].get("raised_msg") or "", res["c"][1].get("raised_msg") or "")


if __name__ == "__main__":
    unittest.main()
