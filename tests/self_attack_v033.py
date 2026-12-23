#!/usr/bin/env python3
"""CHROMA v0.3.3 self-attack: 17 adversarial fs_scope / EXEC cases on Python and C99 (ASan/UBSan).

Repeatable copy of the 17-case self-attack described in RELATORIO-v0.3.3.md (the original run was not saved as a
script). Expected results are written from SPEC-CHROMA-v0.3.3.md sections 2 and 3, not from observed output.
Usage: python3 tests/self_attack_v033.py [CHROMA_ROOT]
Exit 0 only if all 17 cases match the SPEC on both VMs with no sanitizer report.
"""
import hashlib, json, os, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent).resolve()
sys.path.insert(0, str(ROOT))
from chroma_lang.isa import CONST_EXEC_CMD_JSON, CONST_UTF8_STR, ChromaModule, Opcode, encode_module
from chroma_lang.owner import OwnerAuthority
from chroma_lang.vm import ChromaKeyring, ChromaVM, build_node_identities

NOW = 1798000000000
DENY = ("TRAPPED", "ERR_FS_SCOPE_VIOLATION")
ALLOW = ("HALTED", "")

# (id, template constants, dynamic arg, where, expected)
CASES = [
    ("a01_dyn_opt_eq_at_f", ["verify_lnx", "--"], "--file=@f", "dyn", DENY),
    ("a02_dyn_short_opt_at_f", ["verify_lnx", "--"], "-o@f", "dyn", DENY),
    ("a03_dyn_double_at_f", ["verify_lnx", "--"], "@@f", "dyn", DENY),
    ("a04_dyn_ws_at_f", ["verify_lnx", "--"], " @f", "dyn", DENY),
    ("a05_dyn_at_f", ["verify_lnx", "--"], "@f", "dyn", DENY),
    ("a06_dyn_triple_at_f", ["verify_lnx", "--"], "@@@f", "dyn", DENY),
    ("a07_dyn_opt_eq_double_at_f", ["verify_lnx", "--"], "--file=@@f", "dyn", DENY),
    ("a08_dyn_short_opt_double_at_dotdot", ["verify_lnx", "--"], "-o@@../outside/secret", "dyn", DENY),
    ("a09_dyn_tab_at_f", ["verify_lnx", "--"], "\t@f", "dyn", DENY),
    ("a10_dyn_at_ok_existing", ["verify_lnx", "--"], "@ok", "dyn", DENY),
    ("a11_tpl_opt_eq_at_f", ["verify_lnx", "--file=@f"], "ok", "tpl", DENY),
    ("a12_tpl_short_opt_at_f", ["verify_lnx", "-o@f"], "ok", "tpl", DENY),
    ("a13_tpl_double_at_f", ["verify_lnx", "--", "@@f"], "ok", "tpl", DENY),
    ("a14_tpl_ws_at_f", ["verify_lnx", "--", " @f"], "ok", "tpl", DENY),
    ("a15_tpl_at_dotdot", ["verify_lnx", "--", "@../outside/secret"], "ok", "tpl", DENY),
    ("a16_legit_at_username", ["verify_lnx", "--"], "@username", "dyn", ALLOW, ["verify_lnx", "--", "@username"]),
    ("a17_legit_opt_eq_ok", ["verify_lnx", "--"], "--file=ok", "dyn", ALLOW, ["verify_lnx", "--", "--file={SCOPE}/ok"]),
]


def build(pid, scope, tpl, arg):
    consts = [(CONST_EXEC_CMD_JSON, list(tpl)), (CONST_UTF8_STR, arg)]
    code = bytes([Opcode.LOAD_CAP, 0, 0, Opcode.PUSH_DATA, 1, 0, Opcode.ENDORSE, 0x60, 0xEA, Opcode.EXEC, 0, 0, 1, Opcode.HALT])
    return encode_module(ChromaModule(program_id=pid, const_pool=consts,
                                      cap_pool=[{"name": "c0", "node": "night-box", "fs_scope": [scope], "cmd_allowlist": ["verify_lnx"], "boil_steps": 64}],
                                      code=code))


def main():
    cbin = ROOT / "c_vm" / "chroma_vm_asan"
    if not cbin.exists():
        cbin = ROOT / "c_vm" / "chroma_vm"
    fails = 0
    with tempfile.TemporaryDirectory() as t:
        td = Path(t)
        scope, outside = td / "scope", td / "outside"
        scope.mkdir(); outside.mkdir()
        (scope / "ok").write_text("ok"); (outside / "secret").write_text("s")
        os.symlink(str(outside / "secret"), str(scope / "f"))
        kr, idents = build_node_identities(("night-box",))
        pol = {"schema": "chroma-node-policy/0.3.1", "node_id": "night-box", "default": "deny",
               "allowed_commands": {"verify_lnx": {"arg_validators": [],
                                                  "arg_provenances": [["const_data"]], "max_args": 1, "allow_owner_approval": True}},
               "allowed_fs_scopes": [str(scope)], "allowed_hop_targets": [], "allow_remember": True}
        from chroma_lang.policy import NodePolicy
        owner = OwnerAuthority.generate("owner-k1")
        kr = ChromaKeyring.from_hex_json_dict({**kr.to_hex_json_dict(), "owner_public_keys": {owner.key_id: owner.public_key_hex()}})
        for case in CASES:
            cid, tpl, arg, where, exp = case[:5]
            approvals = []
            if len(case) > 5:
                approvals.append(owner.approve_exec(program_id="p_" + cid, bytecode_sha256=hashlib.sha256(build("p_" + cid, str(scope), tpl, arg)).hexdigest(),
                                                    target_node="night-box", argv=[a.replace("{SCOPE}", str(scope)) for a in case[5]],
                                                    now_ms=NOW, ttl_ms=60000, nonce="n-" + cid))
            (td / f"app_{cid}.json").write_text(json.dumps(approvals))
            raw = build("p_" + cid, str(scope), tpl, arg)
            execs = []
            try:
                r = ChromaVM("night-box", keyring=kr, node_identity=idents["night-box"], local_policy=NodePolicy.from_dict(pol, expected_node_id="night-box"),
                             exec_approvals=approvals, exec_handler=lambda cap, argv: (execs.append(list(argv)), "ok")[1], replay_store_path=td / f"py_{cid}.json").run(raw, now_ms=NOW)
                py = (r.status.value, r.error_code or "")
            except Exception as e:  # noqa
                py = ("RAISED", str(e))
            inp = td / f"{cid}.chrm"; inp.write_bytes(raw)
            (td / f"kr_{cid}.json").write_text(json.dumps(kr.to_hex_json_dict()))
            (td / f"pol_{cid}.json").write_text(json.dumps(pol))
            (td / f"nk_{cid}.json").write_text(json.dumps(idents["night-box"].to_private_dict()))
            q = subprocess.run([str(cbin), "run", "--node", "night-box", "--in", str(inp), "--keyring", str(td / f"kr_{cid}.json"),
                                "--node-key", str(td / f"nk_{cid}.json"), "--policy", str(td / f"pol_{cid}.json"),
                                "--seen", str(td / f"c_{cid}.json"), "--now-ms", str(NOW),
                                *(["--exec-approval", str(td / f"app_{cid}.json")] if approvals else [])], capture_output=True, text=True, timeout=60,
                               env=dict(os.environ, ASAN_OPTIONS="detect_leaks=%s:halt_on_error=1" % ("0" if sys.platform == "darwin" else "1")))
            try:
                cj = json.loads(q.stdout); c = (cj["status"], cj.get("error_code", "") or ""); clog = cj.get("exec_log", [])
            except Exception:
                c = ("NOJSON", f"rc={q.returncode}"); clog = None
            san = "Sanitizer" in q.stderr or "runtime error" in q.stderr
            ok = py == exp and c == exp and not san and (exp == ALLOW or (execs == [] and clog == []))
            fails += not ok
            print(f"{'PASS' if ok else 'FAIL'} {cid} [{where}] arg={arg!r} tpl={tpl!r} expected={exp} PY={py} C={c}{' SANITIZER' if san else ''}")
    print(f"self-attack: {len(CASES) - fails}/{len(CASES)} PASS (root {ROOT})")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
