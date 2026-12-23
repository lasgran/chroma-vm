#!/usr/bin/env python3
"""CHROMA v0.3.6 platform probe (Linux, macOS, Windows).

Checks, for the Python VM and the C VM:
  1. replay races: N processes thaw the same frame against one replay store (Python only, C only, mixed);
     exactly one process may win.
  2. kill during a write: a VM is killed while it records a frame; the store must stay valid JSON with the
     replay-store schema, and a later thaw must still see the frame as replayed if it was recorded.
  3. path rules: EXEC path arguments (symlinks, '..', devices/ADS/drive forms where the platform has them).
  4. /tmp resolution: where the default replay store and temp paths resolve.

Every result is appended to the JSON output as soon as it is known. Exit status is nonzero on any Python/C
disagreement, more than one winner, or a corrupted store.

usage: python3 tests/platform_probe.py [--root DIR] [--out results.json] [--rounds N] [--procs N]
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
T = 1_797_805_000_000


class Results:
    def __init__(self, out: Path):
        self.out = out
        self.rows: list[dict] = []
        self.failures: list[str] = []
        self.flush()

    def add(self, section: str, name: str, ok: bool, **data):
        row = {"section": section, "name": name, "ok": bool(ok), **data}
        self.rows.append(row)
        if not ok:
            self.failures.append(f"{section}/{name}")
        self.flush()
        print(f"[{'ok' if ok else 'FAIL'}] {section}/{name} {json.dumps(data, ensure_ascii=False)[:300]}", flush=True)

    def flush(self):
        tmp = self.out.with_suffix(self.out.suffix + ".tmp")
        tmp.write_text(json.dumps({"results": self.rows, "failures": self.failures}, indent=1, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, self.out)


def c_bin(root: Path) -> Path:
    names = ["chroma_vm_asan.exe", "chroma_vm.exe", "chroma_vm_asan", "chroma_vm"] if os.name == "nt" else ["chroma_vm_asan", "chroma_vm"]
    for n in names:
        p = root / "c_vm" / n
        if p.exists():
            return p
    raise SystemExit("C VM binary not found; build it first")


def c_hooks_bin(root: Path) -> Path:
    names = ["chroma_vm_hooks.exe", "chroma_vm_hooks"] if os.name == "nt" else ["chroma_vm_hooks"]
    for n in names:
        p = root / "c_vm" / n
        if p.exists():
            return p
    raise SystemExit("C VM test binary with CHROMA_TEST_HOOKS not found; build it first")


def env_for_c():
    return dict(os.environ, ASAN_OPTIONS="detect_leaks=0:halt_on_error=1", UBSAN_OPTIONS="halt_on_error=1")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=str(HERE.parent))
    ap.add_argument("--out", default=None)
    ap.add_argument("--rounds", type=int, default=5)
    ap.add_argument("--procs", type=int, default=6)
    a = ap.parse_args()
    root = Path(a.root).resolve()
    out = Path(a.out) if a.out else HERE / "platform_probe_results.json"
    sys.path.insert(0, str(root))
    from chroma_lang import ChromaVM, NodePolicy, CommandPolicy, build_node_identities, Truth3
    from chroma_lang.compiler import compile_source
    from chroma_lang.owner import OwnerAuthority
    from demo_bios_hop import AUDIT_SYNC_CHROMA as SRC
    from chroma_lang.replay_store import default_replay_store_path

    R = Results(out)
    py_node = root / "c_vm/py_node.py"
    py_pause = HERE / "reserve_pause_launch.py"
    cb = c_bin(root)
    cb_hooks = c_hooks_bin(root)
    td = Path(tempfile.mkdtemp(prefix="chroma_probe_"))
    owner = OwnerAuthority.generate("owner-k1")
    kr, idents = build_node_identities(("night-box", "agy-junon"), owner_public_keys={"owner-k1": owner.public_key_bytes()})
    pol_a = NodePolicy("agy-junon", allowed_commands={"verify_win": CommandPolicy(arg_validators=("sync_token",), arg_provenances=(("const_data", "remote"),))},
                       allowed_fs_scopes=("C:/Users/example/Desktop/night-agy-bridge",), allowed_hop_targets=("night-box", "agy-junon"))
    pol_n = NodePolicy("night-box", allowed_commands={}, allowed_fs_scopes=("/tmp",), allowed_hop_targets=("night-box", "agy-junon"))
    krp = td / "kr.json"; krp.write_text(json.dumps(kr.to_hex_json_dict()), encoding="utf-8")
    nka = td / "nk_agy.json"; nka.write_text(json.dumps(idents["agy-junon"].to_private_dict()), encoding="utf-8")
    pp = td / "pol.json"; pp.write_text(json.dumps(pol_a.to_dict()), encoding="utf-8")
    mod_bytes = compile_source(SRC).to_bytes()
    beliefs = {"channel_healthy": (0.92, 0.85), "security_veto": Truth3.FALSE}
    frame_seq = [0]

    def new_frame() -> Path:
        frame_seq[0] += 1
        v = ChromaVM("night-box", keyring=kr, node_identity=idents["night-box"], boil_budget_steps=128, beliefs=beliefs,
                     replay_store_path=td / f"src_{frame_seq[0]}.json", local_policy=pol_n)
        fr = v.run(mod_bytes, boil_steps=128, now_ms=T + frame_seq[0]).freeze_frame.to_dict()
        fp = td / f"frame_{frame_seq[0]}.json"; fp.write_text(json.dumps(fr), encoding="utf-8")
        return fp

    def thaw_cmd(vm: str, fp: Path, seen: Path, op: Path, now: int) -> list[str]:
        base = ["thaw", "--node", "agy-junon", "--node-key", str(nka), "--keyring", str(krp), "--policy", str(pp),
                "--frame", str(fp), "--seen", str(seen), "--now-ms", str(now), "--boil", "128", "--out", str(op)]
        return ([sys.executable, str(py_node)] if vm == "py" else [str(cb)]) + base

    def kill_thaw_cmd(vm: str, fp: Path, seen: Path, op: Path, now: int) -> list[str]:
        base = ["thaw", "--node", "agy-junon", "--node-key", str(nka), "--keyring", str(krp), "--policy", str(pp),
                "--frame", str(fp), "--seen", str(seen), "--now-ms", str(now), "--boil", "128", "--out", str(op)]
        if vm == "py":
            return [sys.executable, str(py_pause)] + base
        return [str(cb_hooks)] + base

    def status_of(op: Path) -> str:
        try:
            return json.loads(op.read_text(encoding="utf-8")).get("status", "NOSTATUS")
        except Exception:
            return "NOOUTPUT"

    def store_state(seen: Path) -> tuple[bool, str]:
        if not seen.exists():
            return True, "absent"
        try:
            d = json.loads(seen.read_text(encoding="utf-8"))
        except Exception as e:
            return False, f"invalid json: {e}"
        if not isinstance(d, dict) or d.get("schema") != "chroma-replay-store/0.3" or not isinstance(d.get("frames"), dict):
            return False, "bad schema"
        return True, f"frames={len(d['frames'])}"

    # 1. replay races
    for mode in ("py", "c", "mixed"):
        for rnd in range(a.rounds):
            fp = new_frame()
            seen = td / f"race_{mode}_{rnd}.json"
            procs = []
            for i in range(a.procs):
                vm = mode if mode != "mixed" else ("py" if i % 2 == 0 else "c")
                op = td / f"race_{mode}_{rnd}_{i}.json"
                procs.append((vm, op, subprocess.Popen(thaw_cmd(vm, fp, seen, op, T + 100), stdout=subprocess.PIPE,
                                                      stderr=subprocess.PIPE, env=env_for_c())))
            rows = []
            for vm, op, p in procs:
                p.communicate(timeout=120)
                rows.append({"vm": vm, "rc": p.returncode, "status": status_of(op)})
            winners = [r for r in rows if r["status"] == "HOP_OUT"]
            ok_store, why = store_state(seen)
            ok = len(winners) == 1 and ok_store and all(r["status"] in ("HOP_OUT", "ERROR") for r in rows)
            R.add("replay_race", f"{mode}_round{rnd}", ok, winners=len(winners), statuses=rows, store=why)

    # 2. kill during a write
    for vm in ("py", "c"):
        killed_mid = 0
        for rnd in range(a.rounds * 2):
            fp = new_frame()
            seen = td / f"kill_{vm}_{rnd}.json"
            op = td / f"kill_{vm}_{rnd}_out.json"
            env = env_for_c()
            if vm == "c":
                env["CHROMA_TEST_RESERVE_PAUSE_MS"] = "1500"
            p = subprocess.Popen(kill_thaw_cmd(vm, fp, seen, op, T + 100), stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
            # Wait until the frame is reserved on disk, then kill during that window.
            reserved = False
            t_end = time.time() + 4.0
            while p.poll() is None and time.time() < t_end:
                try:
                    body = json.loads(seen.read_text(encoding="utf-8"))
                    frames = body.get("frames") if isinstance(body, dict) else None
                    if isinstance(frames, dict) and any(isinstance(v, dict) and v.get("state") == "reserved" for v in frames.values()):
                        reserved = True
                        break
                except Exception:
                    pass
                time.sleep(0.01)
            killed = False
            if p.poll() is None and reserved:
                p.kill()
                killed = True
                killed_mid += 1
            p.communicate(timeout=60)
            ok_store, why = store_state(seen)
            leftovers = sorted(x.name for x in seen.parent.glob(seen.name + ".tmp.*"))
            reserved_after = False
            try:
                body = json.loads(seen.read_text(encoding="utf-8"))
                frames = body.get("frames") if isinstance(body, dict) else None
                reserved_after = isinstance(frames, dict) and any(isinstance(v, dict) and v.get("state") == "reserved" for v in frames.values())
            except Exception:
                reserved_after = False
            # replay the same frame afterwards: it must not run twice
            op2 = td / f"kill_{vm}_{rnd}_after.json"
            q = subprocess.run(thaw_cmd(vm, fp, seen, op2, T + 100), capture_output=True, env=env_for_c(), timeout=60)
            st_after = status_of(op2)
            first = status_of(op)
            double = first == "HOP_OUT" and st_after == "HOP_OUT"
            rerun = st_after == "HOP_OUT"
            R.add("kill_during_write", f"{vm}_{rnd}", ok_store and not double and reserved and killed and reserved_after and not rerun,
                  killed_while_running=killed, reserved_when_killed=reserved, reserved_after_kill=reserved_after,
                  first=first, after=st_after, store=why, temp_leftovers=leftovers)
        R.add("kill_during_write", f"{vm}_summary", killed_mid == a.rounds * 2, killed_while_running=killed_mid)

    # 3. path rules
    sys.path.insert(0, str(root))
    from chroma_lang.policy import win_path_hazard
    path_cases = ["C:foo", "C:", "C:/ok", "\\\\server\\share", "//server/share", "C:/a/NUL", "C:/a/file.txt:ads",
                  "C:/a/trailing.", "C:/a/trailing ", "\\\\\\\\?\\C:\\a", "/tmp/x", "../x"]
    for pc in path_cases:
        R.add("path_rules", f"hazard:{pc}", True, python_win_path_hazard=win_path_hazard(pc),
              note="hazard applies on Windows hosts only; recorded for comparison across platforms")
    scope = td / "scope"; outside = td / "outside"
    scope.mkdir(); outside.mkdir()
    (scope / "inside").write_text("ok")
    (outside / "secret").write_text("s")
    try:
        (scope / "esc").symlink_to(outside / "secret")
        (scope / "inlink").symlink_to(scope / "inside")
        links = True
    except (OSError, NotImplementedError):
        links = False
    from chroma_lang.isa import CONST_EXEC_CMD_JSON, CONST_UTF8_STR, ChromaModule, Opcode, encode_module
    kr2, id2 = build_node_identities(("night-box",))
    krp2 = td / "kr2.json"; krp2.write_text(json.dumps(kr2.to_hex_json_dict()), encoding="utf-8")
    nk2 = td / "nk2.json"; nk2.write_text(json.dumps(id2["night-box"].to_private_dict()), encoding="utf-8")
    pol2 = {"schema": "chroma-node-policy/0.3.3", "node_id": "night-box", "default": "deny",
            "allowed_commands": {"read_doc": {"arg_validators": ["identifier"], "max_args": 1}},
            "allowed_fs_scopes": [str(scope)], "allowed_hop_targets": [], "allow_remember": True, "trusted_program_ids": []}
    pp2 = td / "pol2.json"; pp2.write_text(json.dumps(pol2), encoding="utf-8")
    args = ["inside", "esc", "inlink", "../outside/secret", "/etc/passwd"] if links else ["inside", "../outside/secret", "/etc/passwd"]
    for k, arg in enumerate(args):
        consts = [(CONST_EXEC_CMD_JSON, ["read_doc", "--"]), (CONST_UTF8_STR, arg)]
        code = bytes([Opcode.LOAD_CAP, 0, 0, Opcode.PUSH_DATA, 1, 0, Opcode.ENDORSE, 0x60, 0xEA, Opcode.EXEC, 0, 0, 1, Opcode.HALT])
        mod = ChromaModule(program_id=f"probe_path_{k}", const_pool=consts,
                           cap_pool=[{"name": "c0", "node": "night-box", "fs_scope": [str(scope)], "cmd_allowlist": ["read_doc"], "boil_steps": 64}],
                           code=code)
        inp = td / f"path_{k}.chrm"; inp.write_bytes(encode_module(mod))
        res = {}
        for vm in ("py", "c"):
            op = td / f"path_{k}_{vm}.json"
            cmd = ([sys.executable, str(py_node)] if vm == "py" else [str(cb)]) + [
                "run", "--node", "night-box", "--in", str(inp), "--keyring", str(krp2), "--node-key", str(nk2),
                "--policy", str(pp2), "--seen", str(td / f"path_{k}_{vm}_seen.json"), "--now-ms", str(T), "--out", str(op)]
            q = subprocess.run(cmd, capture_output=True, text=True, env=env_for_c(), timeout=60)
            try:
                o = json.loads(op.read_text(encoding="utf-8"))
                res[vm] = {"rc": q.returncode, "status": o.get("status"), "error_code": o.get("error_code"),
                           "exec_argv": [e.get("argv") for e in o.get("exec_log") or []]}
            except Exception:
                res[vm] = {"rc": q.returncode, "status": "NOOUTPUT", "stderr": q.stderr[-200:]}
        agree = res["py"].get("status") == res["c"].get("status") and res["py"].get("error_code") == res["c"].get("error_code") \
            and res["py"].get("exec_argv") == res["c"].get("exec_argv")
        R.add("path_rules", f"exec_arg:{arg}", agree, py=res["py"], c=res["c"])

    # 4. /tmp and default replay path resolution
    py_default = str(default_replay_store_path("night-box"))
    info = {"platform": sys.platform, "tempdir": tempfile.gettempdir(), "python_default_replay_store": py_default}
    if os.name != "nt":
        info["tmp_realpath"] = os.path.realpath("/tmp")
        info["tmp_is_symlink"] = os.path.islink("/tmp")
    env = dict(os.environ)
    env.pop("CHROMA_REPLAY_STORE", None)
    R.add("tmp_resolution", "default_replay_store", True, **info)
    inp = root / "c_vm/run/regress/rt1_ok.chrm"
    res = {}
    for vm in ("py", "c"):
        home = td / f"home_{vm}"; home.mkdir()
        e = dict(env, HOME=str(home), USERPROFILE=str(home))
        cmd = ([sys.executable, str(py_node)] if vm == "py" else [str(cb)]) + [
            "run", "--node", "night-box", "--in", str(inp), "--keyring", str(root / "c_vm/run/keyring.json"), "--now-ms", str(T)]
        q = subprocess.run(cmd, capture_output=True, text=True, env=e, timeout=60)
        created = sorted(str(p.relative_to(home)) for p in home.rglob("*"))
        res[vm] = {"rc": q.returncode, "created": created}
    R.add("tmp_resolution", "default_store_location_both_vms", res["py"]["created"] == res["c"]["created"], py=res["py"], c=res["c"])

    shutil.rmtree(td, ignore_errors=True)
    print(json.dumps({"results": len(R.rows), "failures": R.failures, "out": str(out)}))
    return 1 if R.failures else 0


if __name__ == "__main__":
    sys.exit(main())
