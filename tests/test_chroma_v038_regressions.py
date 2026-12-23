"""CHROMA v0.3.8 shared regression tests (Python VM + C99 VM), one group per required change.

Run on v0.3.8:
    python3 -m unittest tests/test_chroma_v038_regressions.py -v
Run on a COPY of v0.3.7 (built there) to prove each regression fails before the fix:
    CHROMA_ROOT=/tmp/v037_copy python3 -m unittest tests/test_chroma_v038_regressions.py -v
CHROMA_C_BIN selects the C binary (default: chroma_vm_asan, else chroma_vm).
"""
from __future__ import annotations

import hashlib
import inspect
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(os.environ.get("CHROMA_ROOT", str(Path(__file__).resolve().parent.parent))).resolve()
sys.path.insert(0, str(ROOT))

from chroma_lang.compiler import ChromaCompileError, compile_source  # noqa: E402
from chroma_lang.owner import OwnerAuthority  # noqa: E402
from chroma_lang.vm import ChromaFreezeFrame, build_node_identities  # noqa: E402

_asan = ROOT / "c_vm" / "chroma_vm_asan"
C_BIN = Path(os.environ.get("CHROMA_C_BIN") or (_asan if _asan.exists() else ROOT / "c_vm" / "chroma_vm"))
VMS = tuple(os.environ.get("CHROMA_VMS", "py,c").split(","))
NODE = "night-box"
NOW = 1_798_000_000_000
IS_038 = "chroma-node-policy/0.3.8" in (ROOT / "chroma_lang" / "policy.py").read_text(encoding="utf-8")
SCHEMA = "chroma-node-policy/0.3.8" if IS_038 else "chroma-node-policy/0.3"

OWNER = OwnerAuthority.generate("owner-k1")
KR, IDENTS = build_node_identities(("night-box", "agy-junon"), owner_public_keys={"owner-k1": OWNER.public_key_bytes()})

REQUIRE = {"owner_approval": True, "beliefs": ["permissao"]}


def sha(p) -> str:
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


class Base(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.td = Path(self._td.name).resolve()
        self.addCleanup(self._td.cleanup)
        self.scope = self.td / "ok"
        self.scope.mkdir()
        for n in ("a.txt", "b.txt"):
            (self.scope / n).write_text(n + "\n")
        (self.td / "secret.txt").write_text("segredo\n")
        self.n = 0
        self.kr = self.write("kr.json", KR.to_hex_json_dict())
        self.nk = {k: self.write(f"nk_{k}.json", v.to_private_dict()) for k, v in IDENTS.items()}

    # ------------------------------------------------------------- helpers
    def write(self, name, obj) -> Path:
        p = self.td / name
        p.write_text(json.dumps(obj) if not isinstance(obj, (str, bytes)) else obj)
        return p

    def pol(self, cmds=None, node=NODE, scopes=None, hops=(), **extra) -> dict:
        d = {"schema": SCHEMA, "node_id": node, "default": "deny", "max_boil_steps": 512,
             "allowed_commands": cmds or {}, "allowed_fs_scopes": [str(self.scope)] if scopes is None else scopes,
             "allowed_hop_targets": list(hops)}
        d.update(extra)
        return d

    def rm_cmd(self, require=REQUIRE, validator="owner_only", **kw) -> dict:
        d = {"arg_validators": [validator], "allow_owner_approval": True, "allow_command_launcher": True, "max_args": 1}
        if require is not None and IS_038:
            d["require"] = require
        d.update(kw)
        return {"rm": d}

    def cli(self, vm, mode, policy, *, inp=None, frame=None, node=NODE, beliefs=None, approvals=(), kr=None, now=NOW):
        self.n += 1
        out, fout = self.td / f"out{self.n}.json", self.td / f"frame{self.n}.json"
        head = [sys.executable, str(ROOT / "c_vm" / "py_node.py")] if vm == "py" else [str(C_BIN)]
        cmd = head + [mode, "--node", node, "--keyring", str(kr or self.kr), "--node-key", str(self.nk[node]),
                      "--policy", str(self.write(f"pol{self.n}.json", policy)), "--now-ms", str(now),
                      "--seen", str(self.td / f"seen{self.n}.json"), "--out", str(out), "--frame-out", str(fout)]
        cmd += ["--in", str(inp)] if mode == "run" else ["--frame", str(frame)]
        if beliefs is not None:
            cmd += ["--beliefs", str(self.write(f"bel{self.n}.json", beliefs))]
        for i, a in enumerate(approvals):
            cmd += ["--exec-approval", str(self.write(f"ap{self.n}_{i}.json", a))]
        env = dict(os.environ, ASAN_OPTIONS="detect_leaks=1:halt_on_error=1", UBSAN_OPTIONS="halt_on_error=1")
        other = self.td / "cwd"
        other.mkdir(exist_ok=True)
        p = subprocess.run(cmd, capture_output=True, text=True, cwd=str(other), env=env, timeout=60)
        self.assertNotIn("Sanitizer", p.stderr)
        self.assertNotIn("Traceback", p.stderr)
        res = json.loads(out.read_text()) if out.exists() else {}
        return {"rc": p.returncode, "status": res.get("status"), "err": res.get("error_code") or res.get("raised_msg"),
                "exec": [r["argv"] for r in (res.get("exec_log") or [])], "raw": res,
                "ret": (res.get("return_value") or {}).get("payload"), "stderr": p.stderr,
                "frame": fout if fout.exists() else None}

    def compile(self, body, allow=("rm",), scope=None, node=None):
        nd = f' node("{node}")' if node else ""
        al = ", ".join(f'"{a}"' for a in allow)
        src = (f'program apagar {{\n  @cap k = scope({json.dumps(Path(scope or self.scope).as_posix())}){nd} allow({al}) boil(200)\n{body}\n}}\n')
        m = compile_source(src)
        self.n += 1
        p = self.td / f"prog{self.n}.chrm"
        p.write_bytes(m.to_bytes())
        return m, p

    def exec_body(self, *argv, data=None, name="r"):
        tpl = ", ".join(f'"{a}"' for a in argv)
        if data is None:
            return f'  #data {name} = !exec(@k, [{tpl}])\n  halt {name}'
        return (f'  #data p = "{data}"\n  #data pe = endorse(p, max_bpb=16.0)\n'
                f'  #data {name} = !exec(@k, [{tpl}], pe)\n  halt {name}')

    def approve(self, m, argv, *, target=None, node=NODE, nonce=None, **kw):
        self.n += 1
        a = dict(program_id=m.program_id, bytecode_sha256=m.sha256(), target_node=node, argv=argv,
                 now_ms=NOW, ttl_ms=600_000, nonce=nonce or f"n{self.n}x{os.getpid()}")
        a.update(kw)
        if target is not None and "targets" in inspect.signature(OWNER.approve_exec).parameters:
            a["targets"] = [{"arg_index": argv.index(Path(target).as_posix()), "sha256": sha(target)}]
        return OWNER.approve_exec(**a)


class Item00SchemaAndUnknownKeys(Base):
    def test_unknown_policy_keys_refused(self):
        _, p = self.compile('  halt "x"')
        cases = [self.pol(zz=1),
                 self.pol({"cat": {"arg_validators": [], "zz": 1}}),
                 self.pol(allowed_hop_target=["agy-junon"])]
        for pol in cases:
            for vm in VMS:
                r = self.cli(vm, "run", pol, inp=p)
                self.assertNotEqual(r["status"], "HALTED", (vm, pol))
                self.assertIn("UNKNOWN_KEY", r["stderr"] + str(r["err"]) + str(r["raw"]), (vm, pol))


class Item01DenyByDefault(Base):
    def test_empty_or_omitted_hop_targets_deny(self):
        _, p = self.compile('  hop @agy-junon using @k\n  halt "x"', allow=("cat",))
        omitted = self.pol()
        del omitted["allowed_hop_targets"]
        for pol in (self.pol(), omitted):
            for vm in VMS:
                r = self.cli(vm, "run", pol, inp=p)
                self.assertNotEqual(r["status"], "HOP_OUT", (vm, r["err"]))
                self.assertEqual(r["err"], "ERR_LOCAL_POLICY_DENIED", vm)

    def test_empty_or_omitted_fs_scopes_deny(self):
        _, p = self.compile(self.exec_body("cat", "--", data="a.txt"), allow=("cat",))
        omitted = self.pol({"cat": {"arg_validators": ["identifier"]}})
        del omitted["allowed_fs_scopes"]
        for pol in (self.pol({"cat": {"arg_validators": ["identifier"]}}, scopes=[]), omitted):
            for vm in VMS:
                r = self.cli(vm, "run", pol, inp=p)
                self.assertEqual((r["status"], r["err"], r["exec"]), ("TRAPPED", "ERR_LOCAL_POLICY_DENIED", []), vm)


class Item02BooleanBeliefs(Base):
    def test_boolean_and_numeric_beliefs_are_undefined(self):
        body = ('  ?gate perm = belief("permissao")\n  when perm {\n    TRUE -> halt "SIM"\n'
                '    FALSE -> halt "NAO"\n    UNDEFINED -> halt "INDEF"\n  }')
        _, p = self.compile(body)
        for val in (True, False, 1, 0):
            for vm in VMS:
                r = self.cli(vm, "run", self.pol(), inp=p, beliefs={"permissao": val})
                self.assertEqual(r["ret"], "INDEF", (vm, val, r["err"]))


class Item03DestinationPermission(Base):
    """The program never calls QUERY_BELIEF: the destination policy alone must stop it."""

    def setup_rm(self):
        m, p = self.compile(self.exec_body("rm", "--", data="a.txt"))
        tgt = self.scope / "a.txt"
        return m, p, tgt, ["rm", "--", tgt.as_posix()]

    def test_required_belief_enforced_without_query(self):
        m, p, tgt, argv = self.setup_rm()
        for bel in ({"permissao": [0.0, 0.9]}, {"permissao": [0.5, 0.0]}, {}, {"permissao": True}):
            for vm in VMS:
                r = self.cli(vm, "run", self.pol(self.rm_cmd()), inp=p, beliefs=bel,
                             approvals=[self.approve(m, argv, target=tgt)])
                self.assertEqual((r["exec"], r["err"]), ([], "ERR_EXEC_PERMISSION"), (vm, bel))

    def test_signed_and_permitted_deletion_runs(self):
        m, p, tgt, argv = self.setup_rm()
        for bel in ({"permissao": [1.0, 0.9]}, {"permissao": "TRUE"}):
            for vm in VMS:
                r = self.cli(vm, "run", self.pol(self.rm_cmd()), inp=p, beliefs=bel,
                             approvals=[self.approve(m, argv, target=tgt)])
                self.assertEqual((r["status"], r["exec"]), ("HALTED", [argv]), (vm, r["err"]))

    def test_deletion_without_owner_signature_refused(self):
        _, p, _, _ = self.setup_rm()
        for require in (REQUIRE, None):  # even a policy that forgets to require it
            for vm in VMS:
                r = self.cli(vm, "run", self.pol(self.rm_cmd(require=require, validator="identifier")), inp=p, beliefs={"permissao": [1.0, 0.9]})
                self.assertEqual(r["exec"], [], (vm, require))
                self.assertIn(r["err"], ("ERR_EXEC_PERMISSION", "ERR_LOCAL_POLICY_DENIED"), vm)

    def test_interpreter_and_destructive_commands_need_signature_or_are_refused(self):
        for cmd, want in (("python3", "ERR_EXEC_PERMISSION"), ("unlink", "ERR_EXEC_DELETE_UNSUPPORTED"),
                          ("shred", "ERR_EXEC_DELETE_UNSUPPORTED"), ("mv", "ERR_EXEC_DELETE_UNSUPPORTED")):
            _, p = self.compile(self.exec_body(cmd), allow=(cmd,))
            pol = self.pol({cmd: {"arg_validators": [], "allow_command_launcher": True}})
            for vm in VMS:
                r = self.cli(vm, "run", pol, inp=p)
                self.assertEqual((r["err"], r["exec"]), (want, []), (vm, cmd))


class Item04BareArgv0(Base):
    def test_path_argv0_refused(self):
        for cmd in ("/tmp/evil/cat", "./cat", "../cat", "sub/cat", "..\\\\\\\\cat", "\\\\\\\\\\\\\\\\host\\\\\\\\s\\\\\\\\cat", "C:cat"):
            try:
                _, p = self.compile(self.exec_body(cmd), allow=(cmd,))
            except ChromaCompileError as exc:
                if IS_038:
                    self.assertIn("EXEC_ARGV0_NOT_BARE_NAME", str(exc), cmd)
                continue  # refused by the compiler: fine
            rule = {"arg_validators": [], "allow_command_launcher": True}
            pol = self.pol({cmd: rule, "cat": rule})
            for vm in VMS:
                r = self.cli(vm, "run", pol, inp=p)
                self.assertEqual(r["exec"], [], (vm, cmd))
                self.assertNotEqual(r["status"], "HALTED", (vm, cmd))


class Item05ContentBinding(Base):
    def test_changed_content_after_approval_refused(self):
        m, p = self.compile(self.exec_body("rm", "--", data="a.txt"))
        tgt = self.scope / "a.txt"
        argv = ["rm", "--", tgt.as_posix()]
        tok = self.approve(m, argv, target=tgt)
        tgt.write_text("TROCADO depois da aprovacao\n")
        for vm in VMS:
            r = self.cli(vm, "run", self.pol(self.rm_cmd()), inp=p, beliefs={"permissao": [1.0, 0.9]}, approvals=[tok])
            self.assertEqual(r["exec"], [], vm)
            self.assertIn(r["err"], ("ERR_EXEC_PERMISSION", "ERR_EXEC_ARG_POLICY_DENIED"), vm)
            self.assertIn("OWNER_APPROVAL_TARGET_CONTENT_MISMATCH", r["raw"]["error_detail"], vm)

    def test_approval_without_hash_refused(self):
        m, p = self.compile(self.exec_body("rm", "--", data="a.txt"))
        tok = self.approve(m, ["rm", "--", (self.scope / "a.txt").as_posix()])
        for vm in VMS:
            r = self.cli(vm, "run", self.pol(self.rm_cmd()), inp=p, beliefs={"permissao": [1.0, 0.9]}, approvals=[tok])
            self.assertEqual(r["exec"], [], vm)
            self.assertIn(r["err"], ("ERR_EXEC_PERMISSION", "ERR_EXEC_ARG_POLICY_DENIED"), vm)
            self.assertIn("OWNER_APPROVAL_CONTENT_BINDING_REQUIRED", r["raw"]["error_detail"], vm)


class Item06ActionBudget(Base):
    TWO = ('  #data a = "a.txt"\n  #data ae = endorse(a, max_bpb=16.0)\n  #data ra = !exec(@k, ["rm", "--"], ae)\n'
           '  #data b = "b.txt"\n  #data be = endorse(b, max_bpb=16.0)\n  #data rb = !exec(@k, ["rm", "--"], be)\n  halt rb')

    def approvals(self, m):
        return [self.approve(m, ["rm", "--", (self.scope / n).as_posix()], target=self.scope / n) for n in ("a.txt", "b.txt")]

    def test_second_deletion_exceeds_default_budget(self):
        m, p = self.compile(self.TWO)
        for vm in VMS:
            r = self.cli(vm, "run", self.pol(self.rm_cmd()), inp=p, beliefs={"permissao": [1.0, 0.9]},
                         approvals=self.approvals(m))
            self.assertEqual(r["err"], "ERR_EXEC_ACTION_LIMIT", vm)
            self.assertEqual(r["exec"], [["rm", "--", (self.scope / "a.txt").as_posix()]], vm)

    def test_policy_can_raise_budget(self):
        if not IS_038:
            self.skipTest("max_actions is new in 0.3.8")
        m, p = self.compile(self.TWO)
        for vm in VMS:
            r = self.cli(vm, "run", self.pol(self.rm_cmd(), max_actions={"rm": 2}), inp=p,
                         beliefs={"permissao": [1.0, 0.9]}, approvals=self.approvals(m))
            self.assertEqual((r["status"], len(r["exec"])), ("HALTED", 2), (vm, r["err"]))

    def test_budget_survives_hop_both_directions(self):
        body = ('  #data ra = !exec(@k, ["rm", "--", "a.txt"])\n  hop @agy-junon using @j\n'
                '  #data rb = !exec(@j, ["rm", "--", "b.txt"])\n  halt rb')
        src = (f'program apagar {{\n  @cap k = scope({json.dumps(self.scope.as_posix())}) node("night-box") allow("rm") boil(200)\n'
               f'  @cap j = scope({json.dumps(self.scope.as_posix())}) node("agy-junon") allow("rm") boil(200)\n{body}\n}}\n')
        m = compile_source(src)
        p = self.td / "hop.chrm"
        p.write_bytes(m.to_bytes())
        ta, tb = self.scope / "a.txt", self.scope / "b.txt"
        for first in VMS:
            for second in VMS:
                bel = {"permissao": [1.0, 0.9]}
                leg1 = self.cli(first, "run", self.pol(self.rm_cmd(), hops=("agy-junon",)), inp=p, beliefs=bel,
                                approvals=[self.approve(m, ["rm", "--", ta.as_posix()], target=ta)])
                self.assertEqual(leg1["status"], "HOP_OUT", (first, leg1["err"]))
                fr = ChromaFreezeFrame.from_dict(json.loads(leg1["frame"].read_text()))
                tok = self.approve(m, ["rm", "--", tb.as_posix()], target=tb, node="agy-junon",
                                   frame_id=fr.frame_id, content_sha256=fr.content_sha256)
                leg2 = self.cli(second, "thaw", self.pol(self.rm_cmd(), node="agy-junon", hops=("night-box",)),
                                frame=leg1["frame"], node="agy-junon", beliefs=bel, approvals=[tok], now=NOW + 10)
                self.assertEqual((leg2["err"], leg2["exec"]), ("ERR_EXEC_ACTION_LIMIT", []), (first, second))


class Item07FileArgsStayInScope(Base):
    def test_bare_name_resolves_inside_scope(self):
        for cmd, argv in (("cat", ["cat"]), ("ls", ["ls"]), ("cat", ["cat", "--"])):
            _, p = self.compile(self.exec_body(*argv, data="a.txt"), allow=(cmd,))
            for vm in VMS:
                r = self.cli(vm, "run", self.pol({cmd: {"arg_validators": ["identifier"]}}), inp=p)
                self.assertEqual(r["exec"], [argv + [(self.scope / "a.txt").as_posix()]], (vm, argv, r["err"]))

    def test_attached_flag_values_cannot_escape_to_cwd(self):
        for arg in ("--file=segredo", "-ifsegredo", "--file=../secret.txt", "-f../secret.txt"):
            _, p = self.compile(self.exec_body("grep", arg, "x", data="a.txt"), allow=("grep",))
            for vm in VMS:
                r = self.cli(vm, "run", self.pol({"grep": {"arg_validators": ["identifier"]}}), inp=p)
                self.assertEqual(r["exec"], [], (vm, arg))
                self.assertIn(r["err"], ("ERR_EXEC_FLAG_DENIED", "ERR_FS_SCOPE_VIOLATION"), (vm, arg))

    def test_allowed_long_flag_value_is_forced_into_scope(self):
        if not IS_038:
            self.skipTest("allowed_flags is new in 0.3.8")
        pol = self.pol({"mytool": {"arg_validators": [], "allowed_flags": ["--file"], "allow_command_launcher": True}})
        m, p = self.compile(self.exec_body("mytool", "--file=a.txt"), allow=("mytool",))
        argv = ["mytool", f"--file={(self.scope / 'a.txt').as_posix()}"]
        for vm in VMS:
            r = self.cli(vm, "run", pol, inp=p, approvals=[self.approve(m, argv, targets=[{"arg_index": 1, "sha256": sha(self.scope / "a.txt")}])])
            self.assertEqual(r["exec"], [argv], (vm, r["err"], r["raw"].get("error_detail")))


class Item08FlagTable(Base):
    def test_dangerous_flags_blocked(self):
        for argv in (["grep", "-R", "x"], ["ls", "-RL"], ["sha256sum", "-c"], ["grep", "--recursive", "x"]):
            _, p = self.compile(self.exec_body(*argv, data="a.txt"), allow=(argv[0],))
            for vm in VMS:
                r = self.cli(vm, "run", self.pol({argv[0]: {"arg_validators": ["identifier"]}}), inp=p)
                self.assertEqual((r["err"], r["exec"]), ("ERR_EXEC_FLAG_DENIED", []), (vm, argv))

    def test_safe_flags_still_work(self):
        for argv in (["grep", "-rn", "x"], ["ls", "-la"], ["sha256sum", "-b"], ["head", "-n", "1"]):
            _, p = self.compile(self.exec_body(*argv, data="a.txt"), allow=(argv[0],))
            for vm in VMS:
                r = self.cli(vm, "run", self.pol({argv[0]: {"arg_validators": ["identifier"], "max_args": 8}}), inp=p)
                self.assertEqual(r["status"], "HALTED", (vm, argv, r["err"]))

    def test_non_ascii_short_flag_refused(self):
        if not IS_038:
            self.skipTest("allowed_flags is new in 0.3.8")
        pol = self.pol({"mytool": {"arg_validators": [], "allowed_flags": ["-é"], "allow_command_launcher": True}})
        _, p = self.compile(self.exec_body("mytool", "-é"), allow=("mytool",))
        for vm in VMS:
            r = self.cli(vm, "run", pol, inp=p)
            self.assertEqual((r["err"], r["exec"]), ("ERR_EXEC_FLAG_DENIED", []), vm)

    def test_too_many_path_args_refused(self):
        if not IS_038:
            self.skipTest("guard path cap is new in 0.3.8")
        pol = self.pol({"sha256sum": {"arg_validators": ["identifier"], "max_args": 300}})
        _, p = self.compile(self.exec_body("sha256sum", "--", *(["a.txt"] * 257)), allow=("sha256sum",))
        for vm in VMS:
            r = self.cli(vm, "run", pol, inp=p)
            self.assertEqual((r["err"], r["exec"]), ("ERR_EXEC_FLAG_DENIED", []), vm)
            self.assertIn("too many path args", r["raw"].get("error_detail", ""), vm)


class Item09FrameBoundApprovalInLocalRun(Base):
    def test_refused(self):
        m, p = self.compile(self.exec_body("rm", "--", data="a.txt"))
        tgt = self.scope / "a.txt"
        for extra in ({"frame_id": "outro-frame"}, {"content_sha256": "ab" * 32},
                      {"frame_id": "outro-frame", "content_sha256": "ab" * 32}):
            tok = self.approve(m, ["rm", "--", tgt.as_posix()], target=tgt, **extra)
            for vm in VMS:
                r = self.cli(vm, "run", self.pol(self.rm_cmd()), inp=p, beliefs={"permissao": [1.0, 0.9]}, approvals=[tok])
                self.assertEqual(r["exec"], [], (vm, extra))
                self.assertNotEqual(r["status"], "HALTED", (vm, extra))


class Item10PlatformDetection(Base):
    def test_no_hardcoded_node_name(self):
        src = (ROOT / "c_vm" / "chroma_exec.c").read_text(encoding="utf-8")
        self.assertNotIn('"agy-junon"', src)

    @unittest.skipIf(os.name == "nt", "POSIX case-sensitivity check")
    def test_agy_junon_on_linux_uses_posix_paths(self):
        (self.td / "OK").mkdir()
        (self.td / "OK" / "a.txt").write_text("outra pasta\n")
        _, p = self.compile(self.exec_body("cat", "--", str(self.td / "OK" / "a.txt")), allow=("cat",), node="agy-junon")
        for vm in VMS:
            r = self.cli(vm, "run", self.pol({"cat": {"arg_validators": ["identifier"]}}, node="agy-junon"), inp=p, node="agy-junon")
            self.assertEqual(r["exec"], [], (vm, r["err"]))
            self.assertEqual(r["status"], "TRAPPED", (vm, r["err"]))


class Item11StrictParsing(Base):
    def test_pubkey_with_spaces_refused(self):
        _, p = self.compile('  halt "x"')
        d = KR.to_hex_json_dict()
        for section, outer in (("node_public_keys", "night-box"), ("owner_public_keys", None)):
            bad = json.loads(json.dumps(d))
            keys = bad[section][outer] if outer else bad[section]
            kid = next(iter(keys))
            keys[kid] = keys[kid][:32] + " " + keys[kid][32:]
            kr = self.write("kr_bad.json", bad)
            for vm in VMS:
                r = self.cli(vm, "run", self.pol(), inp=p, kr=kr)
                self.assertEqual(r["rc"], 2, (vm, section, r))
                self.assertIn("KEYRING_LOAD_ERROR", r["stderr"], (vm, section))

    def test_negative_issued_at_refused(self):
        m, p = self.compile(self.exec_body("rm", "--", data="a.txt"))
        tgt = self.scope / "a.txt"
        tok = self.approve(m, ["rm", "--", tgt.as_posix()], target=tgt, now_ms=-5, ttl_ms=NOW + 600_000)
        for vm in VMS:
            r = self.cli(vm, "run", self.pol(self.rm_cmd()), inp=p, beliefs={"permissao": [1.0, 0.9]}, approvals=[tok])
            self.assertEqual(r["exec"], [], vm)
            self.assertIn("BAD_TIMESTAMPS", str(r["err"]) + str(r["raw"]), vm)

    def test_non_canonical_receipt_integers_refused(self):
        _, p = self.compile('  #data d = "hello"\n  #data e = endorse(d, max_bpb=6.5)\n  hop @agy-junon using @k\n  halt e',
                            allow=("cat",))
        leg1 = self.cli("py", "run", self.pol(hops=("agy-junon",)), inp=p)
        self.assertEqual(leg1["status"], "HOP_OUT", leg1["err"])
        base = json.loads(leg1["frame"].read_text())
        for mangle in (lambda s: "+" + s, lambda s: " " + s, lambda s: "0" + s):
            fr = json.loads(json.dumps(base))
            hit = [0]

            def walk(x):
                if isinstance(x, dict):
                    return {k: walk(v) for k, v in x.items()}
                if isinstance(x, list):
                    return [walk(v) for v in x]
                if isinstance(x, str) and x.startswith("v3:"):
                    parts = x.split(":")
                    parts[3] = mangle(parts[3])
                    hit[0] += 1
                    return ":".join(parts)
                return x

            fr = walk(fr)
            self.assertGreater(hit[0], 0)
            body = {k: v for k, v in fr.items() if k not in ("content_sha256", "node_sig")}
            fr["content_sha256"] = hashlib.sha256(
                json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()
            fr["node_sig"] = IDENTS["night-box"].sign_frame(fr["content_sha256"])
            path = self.write("mangled.json", fr)
            for vm in VMS:
                r = self.cli(vm, "thaw", self.pol(node="agy-junon"), frame=path, node="agy-junon", now=NOW + 10)
                self.assertNotEqual(r["status"], "HALTED", (vm, mangle("6"), r["err"]))
                self.assertIn("ENDORSE_RECEIPT", str(r["err"]), (vm, mangle("6")))


if __name__ == "__main__":
    unittest.main()
