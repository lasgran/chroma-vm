"""CHROMA v0.3.2 regression tests — each test must FAIL on chroma-v031 and PASS on chroma-v032, in Python and C99 (ASan).

Run against another tree:  CHROMA_ROOT=/path/to/chroma-v031 python3 -m unittest tests.test_chroma_v032_regressions
(the test file may be copied anywhere; CHROMA_ROOT selects the implementation under test).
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

ROOT = Path(os.environ.get("CHROMA_ROOT", str(Path(__file__).resolve().parents[1]))).resolve()
C_BIN = ROOT / "c_vm" / "chroma_vm_asan"
if not C_BIN.exists():
    C_BIN = ROOT / "c_vm" / "chroma_vm"
sys.path.insert(0, str(ROOT))

from chroma_lang import (  # noqa: E402
    ChromaVM,
    CommandPolicy,
    NodePolicy,
    VMStatus,
    build_node_identities,
    compile_source,
)
from chroma_lang.policy import PolicyError  # noqa: E402

T = 1_797_805_000_000
# LeakSanitizer is not supported on Darwin; requesting it aborts the ASan VM before the test runs.
_DETECT_LEAKS = "0" if sys.platform == "darwin" else "1"
ASAN_ENV = {**os.environ, "ASAN_OPTIONS": f"detect_leaks={_DETECT_LEAKS}:halt_on_error=1", "UBSAN_OPTIONS": "halt_on_error=1:print_stacktrace=1"}

# v0.3.8 fixture: hops are deny-by-default now (RT-03), so VMs without an explicit policy get deny-all + the two hop targets.
_ChromaVM038 = ChromaVM


from chroma_lang.guard import REFUSED_DESTRUCTIVE

def ChromaVM(node_id, *a, **k):  # noqa: F811
    if k.get("local_policy") is None:
        k["local_policy"] = NodePolicy(node_id, allowed_hop_targets=("night-box", "agy-junon"))
    return _ChromaVM038(node_id, *a, **k)




def c_exec(args, cwd=None):
    p = subprocess.run([str(C_BIN), *map(str, args)], capture_output=True, text=True, env=ASAN_ENV, cwd=str(cwd) if cwd else None)
    assert "ERROR: AddressSanitizer" not in p.stderr and "runtime error:" not in p.stderr, p.stderr
    outp = Path(args[args.index("--out") + 1]) if "--out" in args else None
    data = json.loads(outp.read_text()) if outp and outp.exists() else {}
    return p.returncode, data, p.stderr


def py_status(r):
    return r.status.value, (r.error_code or "")


def c_status(rc, j, err):
    if not j:
        return "LOAD_ERROR", (err or "").strip()
    if j.get("raised"):
        return "RAISED", j.get("raised_msg") or ""
    return j.get("status"), (j.get("error_code") or "")


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.td = Path(self._tmp.name)
        self.kr, self.idents = build_node_identities(("night-box", "agy-junon"))
        self.krp = self.td / "kr.json"
        self.krp.write_text(json.dumps(self.kr.to_hex_json_dict()))
        self.nk = {}
        for n, i in self.idents.items():
            p = self.td / f"nk_{n}.json"
            p.write_text(json.dumps(i.to_private_dict()))
            self.nk[n] = p
        self.counter = 0

    def tearDown(self):
        self._tmp.cleanup()

    def fresh(self, tag):
        self.counter += 1
        return self.td / f"{tag}_{self.counter}.json"

    # ---- local run ----
    def py_run(self, raw, pol, node="night-box", cwd=None):
        old = os.getcwd()
        try:
            if cwd:
                os.chdir(cwd)
            vm = ChromaVM(node, keyring=self.kr, node_identity=self.idents[node], local_policy=pol, replay_store_path=self.fresh("pyst"))
            try:
                r = vm.run(raw, now_ms=T)
            except Exception as e:  # load errors
                return ("RAISED", str(e)), []
            return py_status(r), [e["argv"] for e in vm.exec_log]
        finally:
            os.chdir(old)

    def c_run(self, raw, pol_path, node="night-box", cwd=None):
        inp = self.fresh("prog").with_suffix(".chrm")
        inp.write_bytes(raw)
        rc, j, err = c_exec(["run", "--node", node, "--node-key", self.nk[node], "--in", inp, "--keyring", self.krp,
                             "--policy", pol_path, "--now-ms", T, "--out", self.fresh("cout")], cwd=cwd)
        return c_status(rc, j, err), [e.get("argv") for e in (j.get("exec_log") or [])]

    # ---- hop ----
    def hop(self, raw, src="night-box"):
        vm = ChromaVM(src, keyring=self.kr, node_identity=self.idents[src], replay_store_path=self.fresh("hopst"))
        r = vm.run(raw, now_ms=T)
        assert r.freeze_frame is not None, (r.status, r.error_code, r.error_detail)
        return r.freeze_frame.to_dict()

    def py_thaw(self, frame, pol, node="agy-junon", keyring=None):
        vm = ChromaVM(node, keyring=keyring or self.kr, node_identity=self.idents[node], local_policy=pol, replay_store_path=self.fresh("pyst"))
        try:
            r = vm.thaw_and_resume(copy.deepcopy(frame), now_ms=T + 10)
        except Exception as e:
            return ("RAISED", str(e)), []
        return py_status(r), [e["argv"] for e in vm.exec_log]

    def c_thaw(self, frame, pol_path, node="agy-junon", krp=None):
        fp = self.fresh("fr")
        fp.write_text(json.dumps(frame))
        rc, j, err = c_exec(["thaw", "--node", node, "--node-key", self.nk[node], "--keyring", krp or self.krp, "--policy", pol_path,
                             "--frame", fp, "--seen", self.fresh("seen"), "--now-ms", T + 10, "--out", self.fresh("cout")])
        return c_status(rc, j, err), [e.get("argv") for e in (j.get("exec_log") or [])]

    def write_policy(self, pol: NodePolicy) -> Path:
        p = self.fresh("pol")
        p.write_text(json.dumps(pol.to_dict()))
        return p


def local_prog(template, allow, arg, scope, pid="t"):
    src = (f'program {pid} {{\n  @cap c = scope({json.dumps(str(scope))}) node("*") allow({", ".join(json.dumps(a) for a in allow)}) boil(128)\n'
           f'  #data raw = {json.dumps(arg)}\n  #data clean = endorse(raw, max_bpb=6.5)\n'
           f'  #data out = !exec(@c, {json.dumps(template)}, clean)\n  halt out\n}}\n')
    return compile_source(src).to_bytes()


class TestV032(Base):
    # ------------------------------------------------------------------ 1
    def test_01_fs_scope_relative_symlink_independent_of_cwd(self):
        base = self.td / "fs"
        scope = base / "workspace"
        (scope / "sub").mkdir(parents=True)
        (base / "outside").mkdir()
        (base / "outside" / "shadow").write_text("secret")
        (scope / "inside").write_text("ok")
        (scope / "f").symlink_to(base / "outside" / "shadow")
        (scope / "dangling").symlink_to(base / "outside" / "nope")
        (scope / "oklink").symlink_to(scope / "inside")
        pol = NodePolicy("night-box", allowed_commands={"read_doc": CommandPolicy(arg_validators=("identifier",))},
                         allowed_fs_scopes=(str(scope),))
        pp = self.write_policy(pol)
        cwds = [base, scope / "sub", self.td]  # never rely on cwd == scope
        for arg in ("f", "dangling"):
            raw = local_prog(["read_doc", "--"], ["read_doc"], arg, scope)
            for cwd in cwds:
                (st, err), log = self.py_run(raw, pol, cwd=cwd)
                self.assertEqual((st, err), ("TRAPPED", "ERR_FS_SCOPE_VIOLATION"), f"Py arg={arg} cwd={cwd} log={log}")
                self.assertEqual(log, [])
                (st, err), log = self.c_run(raw, pp, cwd=cwd)
                self.assertEqual((st, err), ("TRAPPED", "ERR_FS_SCOPE_VIOLATION"), f"C arg={arg} cwd={cwd} log={log}")
                self.assertEqual(log, [])
        # legitimate twin: in-scope file and in-scope symlink still execute, from any cwd, and the handler
        # receives the canonical absolute path (not the relative name).
        for arg in ("oklink", "inside"):
            raw = local_prog(["read_doc", "--"], ["read_doc"], arg, scope)
            for cwd in cwds:
                (st, _), log = self.py_run(raw, pol, cwd=cwd)
                self.assertEqual(st, "HALTED", f"Py legit {arg} cwd={cwd}")
                self.assertEqual(log, [["read_doc", "--", ((scope / "inside").resolve().as_posix() if os.name == "nt" else str((scope / "inside").resolve()))]], f"Py argv {log}")
                (st, _), log = self.c_run(raw, pp, cwd=cwd)
                self.assertEqual(st, "HALTED", f"C legit {arg} cwd={cwd}")
                self.assertEqual(log, [["read_doc", "--", ((scope / "inside").resolve().as_posix() if os.name == "nt" else str((scope / "inside").resolve()))]], f"C argv {log}")

    # ------------------------------------------------------------------ 2
    def _hop_prog(self, pid, const):
        src = f'''program {pid} {{
          @cap c0 = scope("/tmp") node("*") allow("verify_win") boil(64)
          hop @agy-junon using @c0
          #data s = {json.dumps(const)}
          #data e = endorse(s, max_bpb=6.5)
          #data out = !exec(@c0, ["verify_win", "--"], e)
          halt out
        }}'''
        return compile_source(src).to_bytes()

    def test_02_trusted_program_ids_bound_to_code_hash(self):
        good = self._hop_prog("audit_sync_v01", "tok-ok")
        evil = self._hop_prog("audit_sync_v01", "constante-do-atacante")
        self.assertNotEqual(hashlib.sha256(good).hexdigest(), hashlib.sha256(evil).hexdigest())
        fr_good = self.hop(good)
        fr_evil = self.hop(evil)
        base_cmds = {"verify_win": CommandPolicy(arg_validators=("sync_token",))}  # default provenance: const_data only

        def load(entries):
            d = NodePolicy("agy-junon", allowed_commands=base_cmds, allowed_fs_scopes=("/tmp",)).to_dict()
            d["trusted_program_ids"] = entries
            p = self.fresh("polj")
            p.write_text(json.dumps(d))
            return p

        # (a) old label-only form is refused at load (Python object + CLI for both VMs)
        lp = load(["audit_sync_v01"])
        with self.assertRaises(PolicyError):
            NodePolicy.load(lp, expected_node_id="agy-junon")
        for frame in (fr_evil,):
            (st, msg), log = self.c_thaw(frame, lp)
            self.assertNotEqual(st, "HALTED", f"C accepted label-only trusted id: {msg}")
            self.assertEqual(log, [])
            fp = self.fresh("fr")
            fp.write_text(json.dumps(frame))
            p = subprocess.run([sys.executable, str(ROOT / "c_vm" / "py_node.py"), "thaw", "--node", "agy-junon", "--node-key", str(self.nk["agy-junon"]),
                                "--keyring", str(self.krp), "--policy", str(lp), "--frame", str(fp), "--seen", str(self.fresh("s")),
                                "--now-ms", str(T + 10), "--out", str(self.fresh("o"))], capture_output=True, text=True)
            self.assertNotEqual(p.returncode, 0, "py_node accepted label-only trusted id")

        # (b) hash form: the exact trusted code keeps const_data; different code with the same label does not.
        hp = load(["sha256:" + hashlib.sha256(good).hexdigest()])
        pol_hash = NodePolicy.load(hp, expected_node_id="agy-junon")
        (st, err), log = self.py_thaw(fr_good, pol_hash)
        self.assertEqual(st, "HALTED", f"Py legit trusted {err}")
        (st, err), log = self.c_thaw(fr_good, hp)
        self.assertEqual(st, "HALTED", f"C legit trusted {err}")
        (st, err), log = self.py_thaw(fr_evil, pol_hash)
        self.assertEqual((st, err), ("TRAPPED", "ERR_EXEC_PROVENANCE_DENIED"), f"Py evil inherited trust {log}")
        (st, err), log = self.c_thaw(fr_evil, hp)
        self.assertEqual((st, err), ("TRAPPED", "ERR_EXEC_PROVENANCE_DENIED"), f"C evil inherited trust {log}")

    # ------------------------------------------------------------------ 3
    def test_03_launcher_rule_unknown_commands_need_opt_in(self):
        launchers = ["curl", "wget", "scp", "socat", "nc", "ncat", "pkexec", "chrt", "runuser", "systemd-run", "vim", "less",
                     "tee", "sed", "dd", "openssl", "java", "perl", "tclsh", "cp"]
        for cmd in launchers:
            pol = NodePolicy("night-box", allowed_commands={cmd: CommandPolicy(arg_validators=())}, allowed_fs_scopes=("/tmp",))
            pp = self.write_policy(pol)
            raw = compile_source(f'program l {{\n  @cap c = scope("/tmp") node("*") allow("{cmd}") boil(64)\n  halt\n}}\n')
            try:
                raw = raw.to_bytes()
            except Exception:
                continue
            # program with no args: build manually via template exec is unnecessary; use exec with no dynamic args
            src = f'program l {{\n  @cap c = scope("/tmp") node("*") allow("{cmd}") boil(64)\n  #data out = !exec(@c, ["{cmd}"])\n  halt out\n}}\n'
            try:
                raw = compile_source(src).to_bytes()
            except Exception:
                continue  # statically forbidden wrapper: already blocked earlier
            (st, err), log = self.py_run(raw, pol)
            self.assertEqual((st, err), ("TRAPPED", "ERR_LOCAL_POLICY_DENIED"), f"Py {cmd} reached EXEC {log}")
            (st, err), log = self.c_run(raw, pp)
            self.assertEqual((st, err), ("TRAPPED", "ERR_LOCAL_POLICY_DENIED"), f"C {cmd} reached EXEC {log}")
            # explicit opt-in still works
            pol2 = NodePolicy("night-box", allowed_commands={cmd: CommandPolicy(arg_validators=(), allow_command_launcher=True)}, allowed_fs_scopes=("/tmp",))
            pp2 = self.write_policy(pol2)
            (st, err), log = self.py_run(raw, pol2)
            # v0.3.8: the opt-in is no longer enough, a launcher also needs the owner's signature;
            # destructive commands other than rm are refused outright.
            want = "ERR_EXEC_DELETE_UNSUPPORTED" if cmd in REFUSED_DESTRUCTIVE else "ERR_EXEC_PERMISSION"
            if cmd in REFUSED_DESTRUCTIVE:
                self.assertEqual(st, "TRAPPED")
            self.assertEqual(err, want, f"Py {cmd} opt-in {st}")
            (st, err), log = self.c_run(raw, pp2)
            self.assertEqual(err, want, f"C {cmd} opt-in {st}")
        # non-launcher from the explicit list still runs without opt-in
        pol = NodePolicy("night-box", allowed_commands={"echo": CommandPolicy(arg_validators=())}, allowed_fs_scopes=("/tmp",))
        raw = compile_source('program e {\n  @cap c = scope("/tmp") node("*") allow("echo") boil(64)\n  #data out = !exec(@c, ["echo"])\n  halt out\n}\n').to_bytes()
        self.assertEqual(self.py_run(raw, pol)[0][0], "HALTED")
        self.assertEqual(self.c_run(raw, self.write_policy(pol))[0][0], "HALTED")

    # ------------------------------------------------------------------ 4
    def test_04_malformed_revocation_is_hard_load_error(self):
        src = '''program hop_only {
          @cap c0 = scope("/tmp") node("*") allow("verify_win") boil(64)
          hop @agy-junon using @c0
          halt
        }'''
        raw = compile_source(src).to_bytes()
        pol = NodePolicy("night-box", allowed_commands={}, allowed_fs_scopes=("/tmp",), allowed_hop_targets=("agy-junon",))
        pp = self.write_policy(pol)
        inp = self.td / "h.chrm"
        inp.write_bytes(raw)
        bad_lists = [["night-box"], ["night-box:"], [":k1"], ["night-box:k1:x"], [5], "night-box:k1", [" night-box:k1"], ["NIGHT-BOX:k1"], ["night-box:K1"]]
        for bad in bad_lists:
            d = self.kr.to_hex_json_dict()
            d["revoked"] = bad
            kp = self.fresh("krbad")
            kp.write_text(json.dumps(d))
            from chroma_lang import ChromaKeyring
            with self.assertRaises(Exception, msg=f"Py loaded malformed revoked={bad!r}") as cm:
                ChromaKeyring.from_hex_json_dict(d)
            self.assertIn("KEYRING_LOAD_ERROR", str(cm.exception))
            rc, j, err = c_exec(["run", "--node", "night-box", "--node-key", self.nk["night-box"], "--in", inp, "--keyring", kp,
                                 "--policy", pp, "--now-ms", T, "--out", self.fresh("o"), "--frame-out", self.fresh("f")])
            self.assertNotEqual(rc, 0, f"C loaded malformed revoked={bad!r}: {j}")
            self.assertIn("KEYRING_LOAD_ERROR", err)
        # valid revocation still loads and still blocks
        d = self.kr.to_hex_json_dict()
        d["revoked"] = ["night-box:k1"]
        kp = self.fresh("krok")
        kp.write_text(json.dumps(d))
        from chroma_lang import ChromaKeyring
        kr_ok = ChromaKeyring.from_hex_json_dict(d)
        vm = ChromaVM("night-box", keyring=kr_ok, node_identity=self.idents["night-box"], local_policy=pol, replay_store_path=self.fresh("s"))
        try:
            r = vm.run(raw, now_ms=T)
            self.assertIsNone(r.freeze_frame)
        except Exception as e:
            self.assertIn("NO_ACTIVE_KEY_FOR_NODE", str(e))
        rc, j, err = c_exec(["run", "--node", "night-box", "--node-key", self.nk["night-box"], "--in", inp, "--keyring", kp,
                             "--policy", pp, "--now-ms", T, "--out", self.fresh("o")])
        self.assertTrue(j.get("raised") and "NO_ACTIVE_KEY_FOR_NODE" in j.get("raised_msg", ""), f"C revoked key not blocked: {j}")
        # valid unrelated / owner revocations load fine
        for ok in ([], ["owner:owner-k1"], ["owner-s5:owner-k1"], ["other-node:k9"]):
            d = self.kr.to_hex_json_dict()
            d["revoked"] = ok
            ChromaKeyring.from_hex_json_dict(d)
            kp2 = self.fresh("krok2")
            kp2.write_text(json.dumps(d))
            rc, j, err = c_exec(["run", "--node", "night-box", "--node-key", self.nk["night-box"], "--in", inp, "--keyring", kp2,
                                 "--policy", pp, "--now-ms", T, "--out", self.fresh("o")])
            self.assertEqual(rc, 0, f"C refused valid revoked={ok!r}: {err}")

    # ------------------------------------------------------------------ 5
    def test_05_duplicate_command_differing_only_by_case_refused(self):
        d = {
            "schema": "chroma-node-policy/0.3.1",
            "node_id": "night-box",
            "default": "deny",
            "allowed_commands": {
                "echo": {"arg_validators": []},
                "ECHO": {"arg_validators": [], "allow_command_launcher": True},
            },
            "allowed_fs_scopes": ["/tmp"],
            "allowed_hop_targets": [],
            "allow_remember": True,
        }
        pp = self.fresh("dup")
        pp.write_text(json.dumps(d))
        with self.assertRaises(PolicyError) as cm:
            NodePolicy.load(pp, expected_node_id="night-box")
        self.assertIn("DUPLICATE_COMMAND", str(cm.exception))
        raw = compile_source('program e {\n  @cap c = scope("/tmp") node("*") allow("echo") boil(64)\n  #data out = !exec(@c, ["echo"])\n  halt out\n}\n').to_bytes()
        inp = self.td / "e.chrm"
        inp.write_bytes(raw)
        rc, j, err = c_exec(["run", "--node", "night-box", "--node-key", self.nk["night-box"], "--in", inp, "--keyring", self.krp,
                             "--policy", pp, "--now-ms", T, "--out", self.fresh("o")])
        self.assertNotEqual(rc, 0, f"C accepted duplicate command policy: {j}")
        self.assertIn("DUPLICATE_COMMAND", err)
        fp = self.fresh("o2")
        p = subprocess.run([sys.executable, str(ROOT / "c_vm" / "py_node.py"), "run", "--node", "night-box", "--node-key", str(self.nk["night-box"]),
                            "--in", str(inp), "--keyring", str(self.krp), "--policy", str(pp), "--now-ms", str(T), "--out", str(fp)],
                           capture_output=True, text=True)
        self.assertNotEqual(p.returncode, 0, "py_node accepted duplicate command policy")
        # non-duplicate policy with upper-case key still loads and matches case-insensitively (same rule both VMs)
        d2 = copy.deepcopy(d)
        d2["allowed_commands"] = {"ECHO": {"arg_validators": []}}
        pp2 = self.fresh("single")
        pp2.write_text(json.dumps(d2))
        pol2 = NodePolicy.load(pp2, expected_node_id="night-box")
        self.assertEqual(self.py_run(raw, pol2)[0][0], "HALTED")
        self.assertEqual(self.c_run(raw, pp2)[0][0], "HALTED")


if __name__ == "__main__":
    unittest.main()
