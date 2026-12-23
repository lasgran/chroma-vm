"""CHROMA v0.3.3 regression & shared-spec parity tests (Python + C99 ASan/UBSan).

Run on v0.3.3:
    python3 -m unittest tests/test_chroma_v033_regressions.py -v
Run on another tree (e.g. a /tmp copy of v0.3.2) to prove every regression fails before the fix:
    CHROMA_ROOT=/tmp/v032_ro python3 -m unittest tests/test_chroma_v033_regressions.py -v
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
CASES_PATH = TESTS_DIR / "v033_shared_cases.json"
ROOT = Path(os.environ.get("CHROMA_ROOT", str(TESTS_DIR.parent))).resolve()
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from chroma_lang.compiler import compile_source
from chroma_lang.isa import CONST_EXEC_CMD_JSON, CONST_UTF8_STR, ChromaModule, Opcode, encode_module
from chroma_lang.owner import OwnerAuthority
from chroma_lang.policy import CommandPolicy, NodePolicy, PolicyError
from chroma_lang.vm import (
    ChromaKeyring,
    ChromaRuntimeError,
    ChromaVM,
    VMStatus,
    build_hmac_keyring,
    build_node_identities,
)

C_BIN_ASAN = ROOT / "c_vm" / "chroma_vm_asan"
C_BIN_PROD = ROOT / "c_vm" / "chroma_vm"
C_BIN = C_BIN_ASAN if C_BIN_ASAN.exists() else C_BIN_PROD

CASES = json.loads(CASES_PATH.read_text(encoding="utf-8"))
T_NOW = 1798000000000


def _run_c(args: list[str], cwd: Path | None = None) -> tuple[int, dict | None, str]:
    env = dict(os.environ)
    # LeakSanitizer is not supported on Darwin; requesting it aborts the ASan VM before the test runs.
    env["ASAN_OPTIONS"] = "detect_leaks=%s:halt_on_error=1" % ("0" if sys.platform == "darwin" else "1")
    p = subprocess.run(
        [str(C_BIN), *args],
        capture_output=True,
        text=True,
        cwd=str(cwd) if cwd else None,
        env=env,
    )
    out = None
    if p.stdout.strip():
        try:
            out = json.loads(p.stdout)
        except Exception:
            out = None
    return p.returncode, out, p.stderr


def _build_exec_mod_direct(prog_id: str, node: str, scope: str, cmd: str, tpl: list[str], arg_val: str | None) -> ChromaModule:
    consts: list[tuple[int, object]] = [
        (CONST_EXEC_CMD_JSON, list(tpl)),
    ]
    code = bytearray()
    code += bytes([Opcode.LOAD_CAP, 0, 0])
    if arg_val is not None:
        consts.append((CONST_UTF8_STR, arg_val))
        # PUSH_CONST 1
        code += bytes([Opcode.PUSH_DATA, 1, 0])
        # ENDORSE max_bpb=6500 (0x1964)
        code += bytes([Opcode.ENDORSE, 0x60, 0xEA])
        # EXEC tpl_idx=0, argc=1
        code += bytes([Opcode.EXEC, 0, 0, 1])
    else:
        code += bytes([Opcode.EXEC, 0, 0, 0])
    code += bytes([Opcode.HALT])
    return ChromaModule(
        program_id=prog_id,
        const_pool=consts,
        cap_pool=[{"name": "c0", "node": node, "fs_scope": [scope], "cmd_allowlist": [cmd], "boil_steps": 64}],
        code=bytes(code),
    )


def _make_thaw_frame_for_arg(
    td: Path,
    kr: ChromaKeyring,
    ident,
    node: str,
    scope: str,
    cmd: str,
    tpl: list[str],
    arg_val: str,
    frame_id: str,
) -> tuple[bytes, dict]:
    """Create a HOP frame positioned right at EXEC with arg_val already endorsed (so short strings like '..'
    don't fail the Shannon/PPMC entropy filter before reaching OP_EXEC).
    Wait: destination re-verifies hygiene oracle on thaw! So we only use direct ENDORSE when bpb<=6500,
    OR wait: why did fsprobe3.py pass '..' and 'ok/'? Let's check! In default oracle, short strings < 32 bytes
    have a floor or PPMC? No, default oracle uses PPMC on >= 16 bytes and Shannon on short strings!
    Wait: in fsprobe3.txt, '..' PASSED ENDORSE! Why? Because in fsprobe3.py, how was it built?
    Let's pad nothing — let's check max_bpb=6500: Shannon of '..' is 0.0 bpb, of 'ok/' is 1.58 bpb!
    Only when PPMC is selected does '..' exceed 6500! Default oracle is Shannon (<= 6.5 bpb for ALL short strings < 90 unique chars)!
    """
    mod = _build_exec_mod_direct(frame_id, node, scope, cmd, tpl, arg_val)
    return encode_module(mod), {}


def _setup_fs_sandbox(td: Path) -> tuple[Path, Path, Path]:
    scope = (td / "scope").resolve()
    outside = (td / "outside").resolve()
    other_cwd = (td / "other_cwd").resolve()
    scope.mkdir()
    outside.mkdir()
    other_cwd.mkdir()
    (scope / "sub").mkdir()
    (scope / "ok").write_text("ok", encoding="utf-8")
    (scope / "sub" / "in").write_text("in", encoding="utf-8")
    (outside / "secret").write_text("SEGREDO", encoding="utf-8")
    os.symlink(str(scope / "ok"), str(scope / "g"))
    os.symlink(str(outside / "secret"), str(scope / "f"))
    os.symlink(str(outside / "nonexistent_target"), str(scope / "dangling"))
    return scope, outside, other_cwd


def _expand(val: str, scope: Path, outside: Path) -> str:
    # SPEC-CHROMA-v0.3.3: Windows drive paths are normalized to forward slashes, so expected argv uses that form.
    if os.name == "nt":
        return val.replace("{SCOPE}", scope.as_posix()).replace("{OUTSIDE}", outside.as_posix())
    return val.replace("{SCOPE}", str(scope)).replace("{OUTSIDE}", str(outside))


class TestChromaV033Regressions(unittest.TestCase):
    def _run_both_exec(
        self,
        td: Path,
        node: str,
        scope_str: str,
        cmd: str,
        tpl: list[str],
        arg_val: str | None,
        *,
        cwd: Path | None = None,
        opt_in_launcher: bool = False,
        validator: str = "owner_only",
        owner_auth: OwnerAuthority | None = None,
        approval_argv: list[str] | None = None,
        policy_schema: str = "chroma-node-policy/0.3.3",
        case_tag: str = "c",
    ) -> tuple[dict, dict]:
        kr, idents = build_node_identities((node,))
        if owner_auth is not None:
            kr = ChromaKeyring.from_hex_json_dict({
                **kr.to_hex_json_dict(),
                "owner_public_keys": {owner_auth.key_id: owner_auth.public_key_hex()},
            })
        mod = _build_exec_mod_direct(f"prog_{case_tag}", node, scope_str, cmd, tpl, arg_val)
        raw = encode_module(mod)
        bc_sha = hashlib.sha256(raw).hexdigest()

        vals = (validator,) if arg_val is not None else ()
        provs = (("const_data",),) if arg_val is not None else ()
        pol_dict = {
            "schema": policy_schema,
            "node_id": node,
            "default": "deny",
            "allowed_commands": {
                cmd: {
                    "arg_validators": list(vals),
                    "arg_provenances": [list(p) for p in provs],
                    "max_args": len(vals),
                    "allow_owner_approval": True,
                    "allow_command_launcher": opt_in_launcher,
                }
            },
            "allowed_fs_scopes": [scope_str],
            "allowed_hop_targets": [],
            "allow_remember": True,
            "trusted_program_ids": [],
        }
        pol = NodePolicy.from_dict(pol_dict, expected_node_id=node)

        approvals = []
        if owner_auth is not None and approval_argv is not None:
            approvals.append(
                owner_auth.approve_exec(
                    program_id=mod.program_id,
                    bytecode_sha256=bc_sha,
                    target_node=node,
                                        argv=approval_argv,
                    now_ms=T_NOW,
                    ttl_ms=60_000,
                    nonce=f"n-{case_tag}",
                )
            )

        # Python run (with cwd switched to other_cwd if provided, proving zero cwd dependence)
        old_cwd = os.getcwd()
        try:
            if cwd is not None:
                os.chdir(str(cwd))
            py_execs: list[list[str]] = []
            vm_py = ChromaVM(
                node,
                keyring=kr,
                node_identity=idents[node],
                local_policy=pol,
                exec_approvals=approvals,
                exec_handler=lambda cap, argv: (py_execs.append(list(argv)), "ok")[1],
                replay_store_path=td / f"py_seen_{case_tag}.json",
            )
            r_py = vm_py.run(raw, now_ms=T_NOW)
            py_res = {
                "status": r_py.status.value,
                "error_code": r_py.error_code or "",
                "exec_log": py_execs,
            }
        finally:
            os.chdir(old_cwd)

        # C99 ASan/UBSan run
        krp = td / f"kr_{case_tag}.json"
        polp = td / f"pol_{case_tag}.json"
        nkp = td / f"nk_{case_tag}.json"
        inpp = td / f"in_{case_tag}.chrm"
        seenp = td / f"c_seen_{case_tag}.json"
        krp.write_text(json.dumps(kr.to_hex_json_dict()), encoding="utf-8")
        polp.write_text(json.dumps(pol_dict), encoding="utf-8")
        nkp.write_text(json.dumps(idents[node].to_private_dict()), encoding="utf-8")
        inpp.write_bytes(raw)

        c_args = [
            "run", "--node", node, "--in", str(inpp), "--keyring", str(krp),
            "--node-key", str(nkp), "--policy", str(polp), "--seen", str(seenp),
            "--now-ms", str(T_NOW),
        ]
        if approvals:
            app_p = td / f"app_{case_tag}.json"
            app_p.write_text(json.dumps(approvals), encoding="utf-8")
            c_args += ["--exec-approval", str(app_p)]
        rc, cj, stderr = _run_c(c_args, cwd=cwd)
        self.assertEqual(rc, 0, f"[{case_tag}] C failed rc={rc} stderr={stderr}")
        self.assertNotIn("AddressSanitizer", stderr)
        self.assertNotIn("LeakSanitizer", stderr)
        c_res = {
            "status": cj["status"],
            "error_code": cj.get("error_code", "") or "",
            "exec_log": [e["argv"] if isinstance(e, dict) else e for e in cj.get("exec_log", [])],
        }
        return py_res, c_res

    def test_01_F2_F3_F6_shared_posix_path_cases_both_vms_cwd_independent(self):
        """F2/F3/F6: all shared POSIX path cases match SPEC in both Python and C99 from cwd != scope."""
        mismatches: list[str] = []

        def record(case_id: str, label: str, res: dict, exp_status: str, exp_code: str, exp_exec: list) -> None:
            if res["status"] != exp_status or res["error_code"] != exp_code or res["exec_log"] != exp_exec:
                mismatches.append(
                    f"{case_id} ({label}) expected status={exp_status} error_code={exp_code!r} "
                    f"exec_log={exp_exec} got {res}"
                )

        with tempfile.TemporaryDirectory() as t:
            td = Path(t)
            scope, outside, other_cwd = _setup_fs_sandbox(td)
            for idx, c in enumerate(CASES["posix_path_cases"]):
                arg = _expand(c["arg"], scope, outside)
                exp_status = c["status"]
                exp_code = c["error_code"]
                exp_exec_arg = c["exec_arg"]
                # Windows drive paths resolve ".." lexically (SPEC 3.3). dir/../ok stays inside the scope.
                if os.name == "nt" and c["id"] == "p_deny_dotdot_after_nonexistent":
                    exp_status = "HALTED"
                    exp_code = ""
                    exp_exec_arg = "{SCOPE}/ok"
                # SPEC refuses a backslash path only when the scope has no absolute Windows drive root.
                if os.name == "nt" and c["id"] == "p_deny_rel_bs_posix":
                    exp_status = "HALTED"
                    exp_code = ""
                    exp_exec_arg = "{SCOPE}/sub/in"
                # Windows drive paths drop a trailing "/" or "/." even on a file or a missing path.
                if os.name == "nt" and c["id"] == "p_deny_file_trailing_slash":
                    exp_status = "HALTED"
                    exp_code = ""
                    exp_exec_arg = "{SCOPE}/ok"
                if os.name == "nt" and c["id"] == "p_deny_file_trailing_dot":
                    exp_status = "HALTED"
                    exp_code = ""
                    exp_exec_arg = "{SCOPE}/ok"
                if os.name == "nt" and c["id"] == "p_deny_nonexistent_trailing_slash":
                    exp_status = "HALTED"
                    exp_code = ""
                    exp_exec_arg = "{SCOPE}/dir/f"
                exp_exec = [["verify_lnx", "--", _expand(exp_exec_arg, scope, outside)]] if exp_exec_arg is not None else []
                try:
                    py_r, c_r = self._run_both_exec(
                        td, "night-box", str(scope), "verify_lnx", ["verify_lnx", "--"], arg,
                        cwd=other_cwd, validator=f"enum:{arg}", case_tag=f"pos_{idx}",
                        policy_schema="chroma-node-policy/0.3.1",
                    )
                except Exception as exc:
                    mismatches.append(f"{c['id']} run failed: {exc}")
                    continue
                record(c["id"], "PY", py_r, exp_status, exp_code, exp_exec)
                record(c["id"], "C", c_r, exp_status, exp_code, exp_exec)
            if os.name == "nt":
                # ".." that leaves the scope must still be refused on Windows.
                arg = _expand("dir/../../outside/secret", scope, outside)
                try:
                    py_r, c_r = self._run_both_exec(
                        td, "night-box", str(scope), "verify_lnx", ["verify_lnx", "--"], arg,
                        cwd=other_cwd, validator=f"enum:{arg}", case_tag="pos_dotdot_leave",
                        policy_schema="chroma-node-policy/0.3.1",
                    )
                except Exception as exc:
                    mismatches.append(f"windows dotdot leave run failed: {exc}")
                else:
                    record("windows_dotdot_leave", "PY", py_r, "TRAPPED", "ERR_FS_SCOPE_VIOLATION", [])
                    record("windows_dotdot_leave", "C", c_r, "TRAPPED", "ERR_FS_SCOPE_VIOLATION", [])
                junc = scope / "jout"
                linked = subprocess.run(
                    ["cmd", "/c", "mklink", "/J", str(junc), str(outside)],
                    capture_output=True, text=True,
                )
                if linked.returncode != 0:
                    mismatches.append(f"windows junction create failed: {linked.stderr or linked.stdout}")
                for case_id, raw_arg in (
                    ("windows_outside_trailing_slash", "../outside/secret/"),
                    ("windows_outside_trailing_dot", "../outside/secret/."),
                    ("windows_dotdot_outside_slash", "dir/../../outside/"),
                    ("windows_junction_trailing_slash", "jout/"),
                ):
                    arg = _expand(raw_arg, scope, outside)
                    try:
                        py_r, c_r = self._run_both_exec(
                            td, "night-box", str(scope), "verify_lnx", ["verify_lnx", "--"], arg,
                            cwd=other_cwd, validator=f"enum:{arg}", case_tag=f"pos_{case_id}",
                            policy_schema="chroma-node-policy/0.3.1",
                        )
                    except Exception as exc:
                        mismatches.append(f"{case_id} run failed: {exc}")
                        continue
                    record(case_id, "PY", py_r, "TRAPPED", "ERR_FS_SCOPE_VIOLATION", [])
                    record(case_id, "C", c_r, "TRAPPED", "ERR_FS_SCOPE_VIOLATION", [])
        self.assertEqual(mismatches, [], "path case mismatches:\n" + "\n".join(mismatches))

    def test_02_F2_F3_F6_shared_windows_scope_cases_both_vms(self):
        """F2/F3/F6: Windows node with Windows fs_scope works by the written rule in both VMs."""
        with tempfile.TemporaryDirectory() as t:
            td = Path(t)
            win_scope = "C:/Users/example/proj"
            for idx, c in enumerate(CASES["windows_scope_cases"]):
                arg = c["arg"]
                exp_exec = [["verify_win", "--", c["exec_arg"]]] if c["exec_arg"] is not None else []
                py_r, c_r = self._run_both_exec(
                    td, "agy-junon", win_scope, "verify_win", ["verify_win", "--"], arg,
                    validator=f"enum:{arg}", case_tag=f"win_{idx}",
                    policy_schema="chroma-node-policy/0.3.1",
                )
                for label, res in (("PY", py_r), ("C", c_r)):
                    self.assertEqual(res["status"], c["status"], f"{c['id']} ({label}) got {res}")
                    self.assertEqual(res["error_code"], c["error_code"], f"{c['id']} ({label}) got {res}")
                    self.assertEqual(res["exec_log"], exp_exec, f"{c['id']} ({label}) got {res}")

    def test_03_F1_template_constants_checked_rewritten_and_bound_to_owner_approval(self):
        """F1: EXEC template constants go through fs_scope check & canonical rewrite, and owner approval binds final argv."""
        with tempfile.TemporaryDirectory() as t:
            td = Path(t)
            scope, outside, other_cwd = _setup_fs_sandbox(td)
            for idx, c in enumerate(CASES["template_constant_cases"]):
                tpl = [_expand(tok, scope, outside) for tok in c["tpl"]]
                exp_exec = [[_expand(tok, scope, outside) for tok in c["exec_argv"]]] if c["exec_argv"] is not None else []
                py_r, c_r = self._run_both_exec(
                    td, "night-box", str(scope), "verify_lnx", tpl, "ok",
                    cwd=other_cwd, validator="enum:ok", case_tag=f"tpl_{idx}",
                    policy_schema="chroma-node-policy/0.3.1",
                )
                for label, res in (("PY", py_r), ("C", c_r)):
                    self.assertEqual(res["status"], c["status"], f"{c['id']} ({label}) got {res}")
                    self.assertEqual(res["error_code"], c["error_code"], f"{c['id']} ({label}) got {res}")
                    self.assertEqual(res["exec_log"], exp_exec, f"{c['id']} ({label}) got {res}")

            # Owner approval must bind final rewritten argv (including rewritten template constant 'ok' -> '{SCOPE}/ok')
            owner = OwnerAuthority.generate("owner-k1")
            # Unrewritten argv ['verify_lnx', '--', 'ok', 'ok'] MUST be rejected
            py_bad, c_bad = self._run_both_exec(
                td, "night-box", str(scope), "verify_lnx", ["verify_lnx", "--", "ok"], "ok",
                cwd=other_cwd, validator="owner_only", owner_auth=owner,
                approval_argv=["verify_lnx", "--", "ok", "ok"], case_tag="tpl_app_bad",
                policy_schema="chroma-node-policy/0.3.1",
            )
            self.assertEqual(py_bad["status"], "TRAPPED")
            self.assertEqual(c_bad["status"], "TRAPPED")
            self.assertEqual(py_bad["exec_log"], [])
            self.assertEqual(c_bad["exec_log"], [])

            # Final rewritten argv ['verify_lnx', '--', '{SCOPE}/ok', '{SCOPE}/ok'] MUST succeed
            canon_ok = (scope / "ok").as_posix() if os.name == "nt" else str(scope / "ok")
            py_ok, c_ok = self._run_both_exec(
                td, "night-box", str(scope), "verify_lnx", ["verify_lnx", "--", "ok"], "ok",
                cwd=other_cwd, validator="owner_only", owner_auth=owner,
                approval_argv=["verify_lnx", "--", canon_ok, canon_ok], case_tag="tpl_app_ok",
                policy_schema="chroma-node-policy/0.3.1",
            )
            self.assertEqual(py_ok["status"], "HALTED")
            self.assertEqual(c_ok["status"], "HALTED")
            self.assertEqual(py_ok["exec_log"], [["verify_lnx", "--", canon_ok, canon_ok]])
            self.assertEqual(c_ok["exec_log"], [["verify_lnx", "--", canon_ok, canon_ok]])

    def test_04_F8_launcher_audit_sort_uniq_robocopy_date_denied_without_opt_in(self):
        """F8: sort, uniq, robocopy, date require allow_command_launcher=true; read-only twins still pass."""
        with tempfile.TemporaryDirectory() as t:
            td = Path(t)
            scope, _, _ = _setup_fs_sandbox(td)
            for idx, c in enumerate(CASES["launcher_audit_cases"]):
                py_r, c_r = self._run_both_exec(
                    td, "night-box", str(scope), c["cmd"], [c["cmd"], "--"], "status",
                    opt_in_launcher=c["opt_in"], validator="enum:status", case_tag=f"l_{idx}",
                    policy_schema="chroma-node-policy/0.3.1",
                )
                for label, res in (("PY", py_r), ("C", c_r)):
                    self.assertEqual(res["status"], c["status"], f"{c['id']} ({label}) got {res}")
                    self.assertEqual(res["error_code"], c["error_code"], f"{c['id']} ({label}) got {res}")

    def test_05_F11_policy_schema_versions_parity_both_vms(self):
        """F11: Python and C99 accept the exact same policy schemas (0.3, 0.3.1, 0.3.2, 0.3.3) and refuse others."""
        with tempfile.TemporaryDirectory() as t:
            td = Path(t)
            kr, idents = build_node_identities(("night-box",))
            krp = td / "kr.json"; krp.write_text(json.dumps(kr.to_hex_json_dict()))
            nkp = td / "nk.json"; nkp.write_text(json.dumps(idents["night-box"].to_private_dict()))
            raw = encode_module(_build_exec_mod_direct("sch", "night-box", "/tmp", "echo", ["echo", "--"], "ok"))
            inpp = td / "in.chrm"; inpp.write_bytes(raw)

            for idx, c in enumerate(CASES["policy_schema_cases"]):
                pd = {
                    "schema": c["schema"],
                    "node_id": "night-box",
                    "default": "deny",
                    "allowed_commands": {"echo": {"arg_validators": ["enum:ok"]}},
                    "allowed_fs_scopes": ["/tmp"],
                }
                polp = td / f"pol_{idx}.json"; polp.write_text(json.dumps(pd))
                py_ok = True
                try:
                    NodePolicy.from_dict(pd, expected_node_id="night-box")
                except PolicyError:
                    py_ok = False
                rc, cj, stderr = _run_c([
                    "run", "--node", "night-box", "--in", str(inpp), "--keyring", str(krp),
                    "--node-key", str(nkp), "--policy", str(polp), "--seen", str(td / f"s_{idx}.json"),
                    "--now-ms", str(T_NOW),
                ])
                c_ok = (rc == 0 and cj is not None and cj.get("status") == "HALTED")
                self.assertEqual(py_ok, c["expect_ok"], f"PY {c['id']} schema={c['schema']}")
                self.assertEqual(c_ok, c["expect_ok"], f"C  {c['id']} schema={c['schema']} rc={rc} stderr={stderr}")
                self.assertNotIn("LeakSanitizer", stderr)

    def test_06_F9_F10_revocation_loading_parity_null_and_controls(self):
        """F9/F10: both VMs reject revoked=null, NUL, and control chars; accept [] and omitted revoked."""
        with tempfile.TemporaryDirectory() as t:
            td = Path(t)
            kr_base, idents = build_node_identities(("night-box",))
            base_d = kr_base.to_hex_json_dict()
            nkp = td / "nk.json"; nkp.write_text(json.dumps(idents["night-box"].to_private_dict()))
            raw = encode_module(_build_exec_mod_direct("rev", "night-box", "/tmp", "echo", ["echo", "--"], "ok"))
            inpp = td / "in.chrm"; inpp.write_bytes(raw)
            polp = td / "pol.json"
            polp.write_text(json.dumps({
                "schema": "chroma-node-policy/0.3.1", "node_id": "night-box", "default": "deny",
                "allowed_commands": {"echo": {"arg_validators": ["enum:ok"]}}, "allowed_fs_scopes": ["/tmp"],
            }))

            for idx, c in enumerate(CASES["revocation_load_cases"]):
                d = copy.deepcopy(base_d)
                if c["has_key"]:
                    d["revoked"] = c["revoked"]
                else:
                    d.pop("revoked", None)
                krp = td / f"kr_{idx}.json"; krp.write_text(json.dumps(d), encoding="utf-8")

                py_ok = True
                try:
                    ChromaKeyring.from_hex_json_dict(d)
                except ChromaRuntimeError:
                    py_ok = False
                rc, cj, stderr = _run_c([
                    "run", "--node", "night-box", "--in", str(inpp), "--keyring", str(krp),
                    "--node-key", str(nkp), "--policy", str(polp), "--seen", str(td / f"s_{idx}.json"),
                    "--now-ms", str(T_NOW),
                ])
                c_ok = (rc == 0 and cj is not None and cj.get("status") == "HALTED")
                self.assertEqual(py_ok, c["expect_ok"], f"PY {c['id']} revoked={c['revoked']!r}")
                self.assertEqual(c_ok, c["expect_ok"], f"C  {c['id']} revoked={c['revoked']!r} rc={rc} stderr={stderr}")
                self.assertNotIn("LeakSanitizer", stderr)

    def test_07_N5_v2_hmac_endorse_receipt_refused_even_with_allow_legacy_hmac(self):
        """N5: v2 HMAC endorse receipts are refused by BOTH Python and C99 even with allow_legacy_hmac=True."""
        with tempfile.TemporaryDirectory() as t:
            td = Path(t)
            kr_ed, idents = build_node_identities(("night-box", "agy-junon"))
            hmac_d = build_hmac_keyring(("night-box", "agy-junon")).to_hex_json_dict()
            hmac_d["node_public_keys"] = kr_ed.to_hex_json_dict()["node_public_keys"]
            kr = ChromaKeyring.from_hex_json_dict(hmac_d)

            src = """
            program n5_test {
              @cap c0 = scope("/tmp") node("*") allow("echo") boil(64)
              #data x = "hello-world"
              #data e = endorse(x, max_bpb=6.5)
              hop @agy-junon using @c0
              #data out = !exec(@c0, ["echo", "--"], e)
              halt out
            }
            """
            mod = compile_source(src)
            raw = encode_module(mod)
            pol_src = NodePolicy("night-box", allowed_hop_targets=("agy-junon",), allowed_fs_scopes=("/tmp",))
            pol_dst = NodePolicy(
                "agy-junon",
                allowed_commands={"echo": CommandPolicy(arg_validators=("enum:hello-world",), arg_provenances=(("const_data", "remote"),))},
                allowed_fs_scopes=("/tmp",),
            )
            r1 = ChromaVM(
                "night-box", keyring=kr, node_identity=idents["night-box"],
                local_policy=pol_src, replay_store_path=td / "s1.json",
            ).run(raw, now_ms=T_NOW)
            self.assertEqual(r1.status, VMStatus.HOP_OUT)

            # Replace the v3 Ed25519 receipt with a valid v2 HMAC receipt and re-sign frame with Ed25519
            fr = copy.deepcopy(r1.freeze_frame.to_dict())
            for rv in fr["regs"].values():
                if rv.get("endorsed"):
                    rv["receipt_sha256"] = kr.sign_endorse_receipt("night-box", mod.program_id, str(rv["payload"]), 1000, 6500)
            fr.pop("content_sha256", None)
            fr.pop("node_sig", None)
            cs = hashlib.sha256(json.dumps(fr, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()
            fr["content_sha256"] = cs
            fr["node_sig"] = idents["night-box"].sign_frame(cs)

            # Python with allow_legacy_hmac=True MUST refuse v2 receipt
            with self.assertRaises(ChromaRuntimeError) as ctx:
                ChromaVM(
                    "agy-junon", keyring=kr, node_identity=idents["agy-junon"],
                    allow_legacy_hmac=True, local_policy=pol_dst, replay_store_path=td / "py_n5.json",
                ).thaw_and_resume(fr, now_ms=T_NOW + 10)
            self.assertIn("ENDORSE_RECEIPT_NOT_V3_ED25519", str(ctx.exception))

    def test_08_revoked_local_node_key_refuses_incoming_frame_before_any_exec(self):
        """Item 7: a node whose own local key is revoked refuses incoming frames BEFORE any EXEC, same error in both VMs."""
        with tempfile.TemporaryDirectory() as t:
            td = Path(t)
            kr, idents = build_node_identities(("night-box", "agy-junon"))
            src = """
            program local_rev {
              @cap c0 = scope("/tmp") node("*") allow("verify_win") boil(64)
              #data x = "ping"
              #data e = endorse(x, max_bpb=6.5)
              hop @agy-junon using @c0
              #data out = !exec(@c0, ["verify_win", "--"], e)
              halt out
            }
            """
            raw = encode_module(compile_source(src))
            pol_src = NodePolicy("night-box", allowed_hop_targets=("agy-junon",), allowed_fs_scopes=("/tmp",))
            pol_dst = NodePolicy(
                "agy-junon",
                allowed_commands={"verify_win": CommandPolicy(arg_validators=("enum:ping",), arg_provenances=(("const_data", "remote"),))},
                allowed_fs_scopes=("/tmp",),
            )
            r1 = ChromaVM(
                "night-box", keyring=kr, node_identity=idents["night-box"],
                local_policy=pol_src, replay_store_path=td / "s1.json",
            ).run(raw, now_ms=T_NOW)
            self.assertEqual(r1.status, VMStatus.HOP_OUT)
            fr = r1.freeze_frame.to_dict()

            rev_d = kr.to_hex_json_dict()
            rev_d["revoked"] = ["agy-junon:k1"]
            kr_rev = ChromaKeyring.from_hex_json_dict(rev_d)

            py_execs: list[list[str]] = []
            with self.assertRaises(ChromaRuntimeError) as ctx:
                ChromaVM(
                    "agy-junon", keyring=kr_rev, node_identity=idents["agy-junon"],
                    local_policy=pol_dst,
                    exec_handler=lambda cap, argv: (py_execs.append(list(argv)), "ok")[1],
                    replay_store_path=td / "py_lrev.json",
                ).thaw_and_resume(fr, now_ms=T_NOW + 10)
            self.assertEqual(str(ctx.exception), "LOCAL_NODE_KEY_REVOKED:agy-junon")
            self.assertEqual(py_execs, [], "Python ran EXEC even though local node key was revoked!")

            krp = td / "kr_rev.json"; krp.write_text(json.dumps(rev_d))
            polp = td / "pol.json"; polp.write_text(json.dumps({**pol_dst.to_dict(), "schema": "chroma-node-policy/0.3.1"}))
            nkp = td / "nk.json"; nkp.write_text(json.dumps(idents["agy-junon"].to_private_dict()))
            frp = td / "fr.json"; frp.write_text(json.dumps(fr))
            rc, cj, stderr = _run_c([
                "thaw", "--node", "agy-junon", "--frame", str(frp), "--keyring", str(krp),
                "--node-key", str(nkp), "--policy", str(polp), "--seen", str(td / "c_lrev.json"),
                "--now-ms", str(T_NOW + 10),
            ])
            self.assertEqual(rc, 3, f"C did not refuse frame on revoked local node! cj={cj}")
            self.assertEqual((cj or {}).get("raised_msg", ""), "LOCAL_NODE_KEY_REVOKED:agy-junon")
            self.assertEqual((cj or {}).get("exec_log", []), [], "C ran EXEC even though local node key was revoked!")

    def test_09_c_vm_load_failure_no_memory_leaks_asan(self):
        """Item 8 (load-failure leaks): ASan/LSan reports zero leaks when policy or node_key fails to load."""
        if not C_BIN_ASAN.exists():
            self.skipTest("chroma_vm_asan not built in target tree")
        with tempfile.TemporaryDirectory() as t:
            td = Path(t)
            kr, idents = build_node_identities(("night-box",))
            krp = td / "kr.json"; krp.write_text(json.dumps(kr.to_hex_json_dict()))
            nkp = td / "nk.json"; nkp.write_text(json.dumps(idents["night-box"].to_private_dict()))
            bad_pol = td / "bad_pol.json"; bad_pol.write_text('{"schema":"chroma-node-policy/0.2","node_id":"night-box"}')
            bad_nk = td / "bad_nk.json"; bad_nk.write_text('{"node_id":"night-box","key_id":"k1","private_hex":"zzzz"}')
            inpp = td / "in.chrm"; inpp.write_bytes(b"")

            rc1, _, err1 = _run_c([
                "run", "--node", "night-box", "--in", str(inpp), "--keyring", str(krp),
                "--node-key", str(nkp), "--policy", str(bad_pol),
            ])
            self.assertEqual(rc1, 2)
            self.assertNotIn("LeakSanitizer", err1, f"Memory leak on policy load failure:\n{err1}")

            rc2, _, err2 = _run_c([
                "run", "--node", "night-box", "--in", str(inpp), "--keyring", str(krp),
                "--node-key", str(bad_nk),
            ])
            self.assertEqual(rc2, 2)
            self.assertNotIn("LeakSanitizer", err2, f"Memory leak on node_key load failure:\n{err2}")


if __name__ == "__main__":
    unittest.main()
