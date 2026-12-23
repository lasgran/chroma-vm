#!/usr/bin/env python3
"""Direct checks of the v0.3.6 Windows fixes that had only been read on Linux.

EXEC stays simulated: every program uses the VM's built-in simulated handler.
"""
from __future__ import annotations

import ctypes
import json
import os
import subprocess
import sys
import tempfile
from ctypes import wintypes
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent  # moved into tests/ of the merged tree
sys.path.insert(0, str(ROOT))

from chroma_lang import ChromaVM, CommandPolicy, NodePolicy, Truth3
from chroma_lang.compiler import compile_source
from chroma_lang.isa import CONST_EXEC_CMD_JSON, CONST_UTF8_STR, ChromaModule, Opcode, encode_module
from chroma_lang.owner import OwnerAuthority
from chroma_lang.policy import win_identity, win_path_hazard
from chroma_lang.replay_store import ReplayStore
from chroma_lang.vm import build_node_identities
from demo_bios_hop import AUDIT_SYNC_CHROMA

PY_NODE = ROOT / "c_vm" / "py_node.py"
C_PROD = ROOT / "c_vm" / "chroma_vm.exe"
C_ASAN = ROOT / "c_vm" / "chroma_vm_asan.exe"
ASAN_DLL = Path(
    r"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools"
    r"\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64"
)
T_NOW = 1798000000000
ROWS: list[dict] = []


def record(name: str, ok: bool, **data) -> None:
    row = {"name": name, "ok": bool(ok), **data}
    ROWS.append(row)
    print(("OK  " if ok else "FAIL") + " " + name + " " + json.dumps(data, ensure_ascii=False)[:400], flush=True)


def c_env() -> dict:
    env = dict(os.environ)
    env["ASAN_OPTIONS"] = "detect_leaks=0:halt_on_error=1"
    if ASAN_DLL.is_dir():
        env["PATH"] = str(ASAN_DLL) + os.pathsep + env.get("PATH", "")
    return env


def run_vm(vm: str, args: list[str], env: dict | None = None, timeout: int = 60) -> subprocess.CompletedProcess:
    if vm == "py":
        cmd = [sys.executable, str(PY_NODE), *args]
    elif vm == "asan":
        cmd = [str(C_ASAN), *args]
    else:
        cmd = [str(C_PROD), *args]
    return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env or c_env(), timeout=timeout)


def read_json(path: Path) -> dict | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def exec_module(scope: str, arg: str, prog: str) -> bytes:
    mod = ChromaModule(
        program_id=prog,
        const_pool=[(CONST_EXEC_CMD_JSON, ["verify_lnx", "--"]), (CONST_UTF8_STR, arg)],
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


def run_exec(td: Path, tag: str, scope: str, arg: str) -> dict:
    kr, idents = build_node_identities(("night-box",))
    raw = exec_module(scope, arg, "prog_" + tag)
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
        "allowed_fs_scopes": [scope],
        "allowed_hop_targets": [],
        "allow_remember": True,
        "trusted_program_ids": [],
    }
    krp = td / f"{tag}_kr.json"
    polp = td / f"{tag}_pol.json"
    nkp = td / f"{tag}_nk.json"
    inp = td / f"{tag}.chrm"
    krp.write_text(json.dumps(kr.to_hex_json_dict()), encoding="utf-8")
    polp.write_text(json.dumps(pol), encoding="utf-8")
    nkp.write_text(json.dumps(idents["night-box"].to_private_dict()), encoding="utf-8")
    inp.write_bytes(raw)
    out = {}
    for vm in ("py", "c"):
        seen = td / f"{tag}_{vm}_seen.json"
        res = td / f"{tag}_{vm}_out.json"
        proc = run_vm(vm, [
            "run", "--node", "night-box", "--in", str(inp), "--keyring", str(krp),
            "--node-key", str(nkp), "--policy", str(polp), "--seen", str(seen),
            "--now-ms", str(T_NOW), "--out", str(res),
        ])
        body = read_json(res)
        out[vm] = {
            "rc": proc.returncode,
            "status": None if body is None else body.get("status"),
            "error_code": None if body is None else body.get("error_code"),
            "stderr": proc.stderr[-240:],
        }
    return out


def both_refuse(result: dict) -> bool:
    return all(result[vm]["status"] == "TRAPPED" for vm in ("py", "c"))


def both_halt(result: dict) -> bool:
    return all(result[vm]["status"] == "HALTED" for vm in ("py", "c"))


def hop_fixture(td: Path) -> dict:
    owner = OwnerAuthority.generate("owner-k1")
    kr, idents = build_node_identities(("night-box", "agy-junon"), owner_public_keys={"owner-k1": owner.public_key_bytes()})
    pol_a = NodePolicy(
        "agy-junon",
        allowed_commands={"verify_win": CommandPolicy(arg_validators=("sync_token",), arg_provenances=(("const_data", "remote"),))},
        allowed_fs_scopes=("C:/Users/example/Desktop/night-agy-bridge",),
        allowed_hop_targets=("night-box", "agy-junon"),
    )
    pol_n = NodePolicy("night-box", allowed_commands={}, allowed_fs_scopes=("/tmp",), allowed_hop_targets=("night-box", "agy-junon"))
    krp = td / "hop_kr.json"
    nka = td / "hop_nk.json"
    polp = td / "hop_pol.json"
    krp.write_text(json.dumps(kr.to_hex_json_dict()), encoding="utf-8")
    nka.write_text(json.dumps(idents["agy-junon"].to_private_dict()), encoding="utf-8")
    polp.write_text(json.dumps(pol_a.to_dict()), encoding="utf-8")
    mod = compile_source(AUDIT_SYNC_CHROMA).to_bytes()
    beliefs = {"channel_healthy": (0.92, 0.85), "security_veto": Truth3.FALSE}
    seq = [0]

    def new_frame() -> Path:
        seq[0] += 1
        vm = ChromaVM(
            "night-box",
            keyring=kr,
            node_identity=idents["night-box"],
            boil_budget_steps=128,
            beliefs=beliefs,
            replay_store_path=td / f"hop_src_{seq[0]}.json",
            local_policy=pol_n,
        )
        frame = vm.run(mod, boil_steps=128, now_ms=T_NOW + seq[0]).freeze_frame.to_dict()
        path = td / f"hop_frame_{seq[0]}.json"
        path.write_text(json.dumps(frame), encoding="utf-8")
        return path

    return {"kr": krp, "nk": nka, "pol": polp, "new_frame": new_frame}


def thaw_args(fix: dict, frame: Path, seen: Path | None, out: Path, now: int) -> list[str]:
    args = [
        "thaw", "--node", "agy-junon", "--node-key", str(fix["nk"]), "--keyring", str(fix["kr"]),
        "--policy", str(fix["pol"]), "--frame", str(frame), "--now-ms", str(now), "--boil", "128", "--out", str(out),
    ]
    if seen is not None:
        args += ["--seen", str(seen)]
    return args


def main() -> int:
    print("ACP", ctypes.windll.kernel32.GetACP(), flush=True)
    print("LongPathsEnabled check follows in rows", flush=True)
    td = Path(tempfile.mkdtemp(prefix="chroma_winfx_"))
    print("workdir", td, flush=True)

    # Path hazards: drive-relative, UNC, \\?\, ADS, devices, trailing dot/space.
    hazards = [
        "C:foo", "C:", "C:/ok",
        r"\\server\share", "//server/share",
        r"\\?\C:\a", "//?/C:/a",
        "C:/a/file.txt:ads", "C:/a/NUL", "C:/a/CON",
        "C:/a/trailing.", "C:/a/trailing ",
    ]
    for item in hazards:
        py_h = win_path_hazard(item)
        expect = item not in ("C:/ok",)
        record("hazard:" + item, py_h is expect, python=py_h, expect_hazard=expect)

    scope = td / "scope"
    scope.mkdir()
    (scope / "ok").write_text("ok", encoding="utf-8")
    scope_s = scope.as_posix()

    refuse_args = {
        "drive_relative": "C:foo",
        "drive_only": "C:",
        "unc": r"\\localhost\c$\Windows",
        "extended": "\\\\?\\" + str(scope / "ok"),
        "ads": str(scope / "ok") + ":stream",
        "device": str(scope / "NUL"),
        "trailing_dot": str(scope / "ok") + ".",
        "trailing_space": str(scope / "ok") + " ",
    }
    for tag, arg in refuse_args.items():
        result = run_exec(td, "refuse_" + tag, scope_s, arg)
        record("refuse:" + tag, both_refuse(result), arg=arg, result=result)

    # Accented and non-Latin user folder and store path.
    home = td / "home-é-日本語"
    home.mkdir()
    store_dir = home / "store-é-日本語"
    store_dir.mkdir()
    inp = ROOT / "c_vm" / "run" / "regress" / "rt1_ok.chrm"
    kr = ROOT / "c_vm" / "run" / "keyring.json"
    hop = hop_fixture(td)
    created = {}
    for vm in ("py", "c"):
        vm_home = home / vm
        vm_home.mkdir()
        env = c_env()
        env["HOME"] = str(vm_home)
        env["USERPROFILE"] = str(vm_home)
        env.pop("CHROMA_REPLAY_STORE", None)
        frame = hop["new_frame"]()
        thaw = run_vm(vm, thaw_args(hop, frame, None, vm_home / "thaw.json", T_NOW + 40), env=env)
        store = vm_home / ".chroma" / "replay-agy-junon.json"
        created[vm] = {"thaw_rc": thaw.returncode, "store": store.is_file(), "stderr": thaw.stderr[-240:]}
    record(
        "default_store_accented_home",
        created["py"]["store"] and created["c"]["store"] and created["py"]["thaw_rc"] == 0 and created["c"]["thaw_rc"] == 0,
        created=created,
    )

    seen = store_dir / "seen-é-日本語.json"
    outp = store_dir / "out.json"
    proc = run_vm("c", [
        "run", "--node", "night-box", "--in", str(inp), "--keyring", str(kr),
        "--seen", str(seen), "--now-ms", str(T_NOW), "--out", str(outp),
    ])
    record(
        "c_utf16_argv_and_wide_out",
        proc.returncode == 0 and outp.is_file(),
        rc=proc.returncode,
        out_exists=outp.is_file(),
        names=sorted(p.name for p in store_dir.iterdir()),
        stderr=proc.stderr[-240:],
    )
    thaw_c = run_vm("c", thaw_args(hop, hop["new_frame"](), seen, store_dir / "thaw_c.json", T_NOW + 50))
    record(
        "c_wide_store_accented_dir",
        thaw_c.returncode == 0 and seen.is_file(),
        rc=thaw_c.returncode,
        seen_exists=seen.is_file(),
        stderr=thaw_c.stderr[-240:],
    )
    py_seen = store_dir / "seen_py.json"
    proc_py = run_vm("py", thaw_args(hop, hop["new_frame"](), py_seen, store_dir / "out_py.json", T_NOW + 60))
    record("py_accented_store", proc_py.returncode == 0 and py_seen.is_file(), rc=proc_py.returncode, stderr=proc_py.stderr[-200:])

    # Accented EXEC path inside an accented scope.
    acc_scope = td / "scope-é-日本語"
    acc_scope.mkdir()
    (acc_scope / "ok").write_text("ok", encoding="utf-8")
    acc_result = run_exec(td, "accent_exec", acc_scope.as_posix(), (acc_scope / "ok").as_posix())
    record("exec_accented_path", both_halt(acc_result), result=acc_result)

    # Path longer than 260 characters.
    long_dir = td / "long"
    long_dir.mkdir()
    cursor = long_dir
    while len(str(cursor)) < 280:
        cursor = cursor / ("d" * 40)
        cursor.mkdir()
    (cursor / "ok").write_text("ok", encoding="utf-8")
    long_result = run_exec(td, "long_path", cursor.as_posix(), (cursor / "ok").as_posix())
    record("path_longer_than_260", len(str(cursor / "ok")) > 260 and both_halt(long_result), length=len(str(cursor / "ok")), result=long_result)

    too_long = "C:/" + ("a" * 5000)
    try:
        win_identity(too_long)
        py_long = "resolved"
    except OSError as exc:
        py_long = "unresolvable:" + str(exc)
    record("conversion_too_long_unresolvable", py_long.startswith("unresolvable"), python=py_long)

    # Junction, symlink, long readlink target.
    outside = td / "outside"
    outside.mkdir()
    (outside / "secret").write_text("secret", encoding="utf-8")
    junction = scope / "junction"
    mk = subprocess.run(["cmd", "/c", "mklink", "/J", str(junction), str(outside)], capture_output=True, text=True)
    if mk.returncode == 0:
        j_result = run_exec(td, "junction", scope_s, junction.as_posix() + "/secret")
        record("junction_escape_refused", both_refuse(j_result), result=j_result, mklink=mk.stdout.strip())
    else:
        record("junction_escape_refused", False, reason="mklink /J failed", stderr=mk.stderr)

    link = scope / "symlink_out"
    try:
        os.symlink(str(outside / "secret"), str(link))
        s_result = run_exec(td, "symlink", scope_s, link.as_posix())
        record("symlink_escape_refused", both_refuse(s_result), result=s_result)
    except OSError as exc:
        record("symlink_escape_refused", False, reason=str(exc))

    deep = scope / "deep"
    deep.mkdir()
    target = deep
    for i in range(8):
        target = target / ("seg" + str(i) + ("x" * 20))
        target.mkdir()
    (target / "leaf").write_text("leaf", encoding="utf-8")
    long_link = scope / "longlink"
    try:
        os.symlink(str(target / "leaf"), str(long_link))
        ident = win_identity(long_link.as_posix())
        l_result = run_exec(td, "longlink", scope_s, long_link.as_posix())
        record(
            "readlink_long_target_not_truncated",
            ident.endswith("/leaf") and both_halt(l_result),
            identity=ident,
            target_len=len(str(target / "leaf")),
            result=l_result,
        )
    except OSError as exc:
        record("readlink_long_target_not_truncated", False, reason=str(exc))

    # 8.3 short name, if the volume still generates one.
    short_buf = ctypes.create_unicode_buffer(512)
    n = ctypes.windll.kernel32.GetShortPathNameW(str(scope / "ok"), short_buf, 512)
    short = short_buf.value if n else ""
    if short and short.lower() != str(scope / "ok").lower():
        short_result = run_exec(td, "shortname", scope_s, Path(short).as_posix())
        record("short_8_3_name", both_halt(short_result) or both_refuse(short_result), short=short, result=short_result, note="both VMs must agree")
        agree = short_result["py"]["status"] == short_result["c"]["status"]
        record("short_8_3_vms_agree", agree, result=short_result)
    else:
        record("short_8_3_name", True, skipped=True, reason="no distinct 8.3 name", short=short)

    # ReplaceFile failure while the store stays in place: old store must remain valid.
    locked = td / "locked_store.json"
    store = ReplayStore(locked)
    store.check_health()
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    handle = kernel32.CreateFileW(str(locked), 0x80000000, 0x00000001, None, 3, 0x80, None)
    py_locked_ok = False
    py_locked_err = ""
    try:
        store.check_and_record([("frames", "frame-locked", T_NOW + 1000, "replay")], T_NOW)
        py_locked_ok = False
        py_locked_err = "write succeeded while the store was locked"
    except Exception as exc:
        py_locked_err = repr(exc)
        try:
            body = json.loads(locked.read_text(encoding="utf-8"))
            py_locked_ok = body.get("schema") == "chroma-replay-store/0.3"
        except Exception as read_exc:
            py_locked_err += " read " + repr(read_exc)
    finally:
        if handle and handle != wintypes.HANDLE(-1).value:
            kernel32.CloseHandle(handle)
    record("python_replace_fail_keeps_store", py_locked_ok, error=py_locked_err)

    # Python fallback: ReplaceFile fails after the store is already gone; temp must be moved into place.
    import chroma_lang.replay_store as rs

    gone = td / "gone_store.json"
    gone_store = ReplayStore(gone)
    gone_store.check_health()

    def fail_after_remove(src, dst):
        Path(dst).unlink()
        raise OSError(1177, "simulated ReplaceFile failure with the store gone")

    original = rs._win_replace_file
    rs._win_replace_file = fail_after_remove
    fallback_ok = False
    fallback_err = ""
    try:
        gone_store.check_and_record([("frames", "frame-gone", T_NOW + 1000, "replay")], T_NOW)
        fallback_err = "write reported success"
    except Exception as exc:
        fallback_err = repr(exc)
    finally:
        rs._win_replace_file = original
    if gone.is_file():
        try:
            body = json.loads(gone.read_text(encoding="utf-8"))
            fallback_ok = "frame-gone" in body.get("frames", {})
        except Exception as exc:
            fallback_err += " read " + repr(exc)
    record("python_replace_fallback_moves_temp", fallback_ok, error=fallback_err, store_exists=gone.is_file())

    # C store write on an accented path, and a locked store that must stay valid JSON.
    c_store = store_dir / "c-locked.json"
    proc = run_vm("c", thaw_args(hop, hop["new_frame"](), c_store, store_dir / "c-locked-out.json", T_NOW + 70))
    before = c_store.read_text(encoding="utf-8") if c_store.is_file() else ""
    handle = kernel32.CreateFileW(str(c_store), 0x80000000, 0x00000001, None, 3, 0x80, None)
    proc2 = run_vm("c", thaw_args(hop, hop["new_frame"](), c_store, store_dir / "c-locked-out2.json", T_NOW + 80))
    kernel32.CloseHandle(handle)
    after = None
    try:
        after = json.loads(c_store.read_text(encoding="utf-8"))
    except Exception:
        after = None
    record(
        "c_replace_fail_keeps_store",
        proc.returncode == 0 and isinstance(after, dict) and after.get("schema") == "chroma-replay-store/0.3",
        first_rc=proc.returncode,
        second_rc=proc2.returncode,
        second_stderr=proc2.stderr[-200:],
        before_len=len(before),
    )

    # ASan launcher quoting: spaces, embedded quote is illegal in a path, trailing backslash on a directory arg.
    quote_dir = td / "quote dir"
    quote_dir.mkdir()
    q_seen = quote_dir / "seen.json"
    q_out = quote_dir / "out.json"
    proc = run_vm("asan", [
        "run", "--node", "night-box", "--in", str(inp), "--keyring", str(kr),
        "--seen", str(q_seen), "--now-ms", str(T_NOW), "--out", str(q_out),
    ])
    record("asan_quote_path_with_spaces", proc.returncode == 0 and q_out.is_file(), rc=proc.returncode, out_exists=q_out.is_file(), stderr=proc.stderr[-240:])

    slash_seen = str(quote_dir) + "\\"
    proc = run_vm("asan", [
        "run", "--node", "night-box", "--in", str(inp), "--keyring", str(kr),
        "--seen", slash_seen, "--now-ms", str(T_NOW), "--out", str(quote_dir / "out_slash.json"),
    ])
    # A trailing backslash makes the argument end with a quote-sensitive backslash. The launcher must
    # still start the VM. The VM may refuse the directory form; the check is that the process starts
    # and does not lose the argument boundary.
    record(
        "asan_quote_trailing_backslash",
        proc.returncode in (0, 2, 3) and "cannot start" not in proc.stderr and "command line too long" not in proc.stderr,
        rc=proc.returncode,
        stderr=proc.stderr[-240:],
    )

    # Argument containing a double quote: the VM should see one argument, not a split command line.
    quote_out = td / "quote_node.json"
    proc = run_vm("asan", [
        "run", "--node", 'night-box"x', "--in", str(inp), "--keyring", str(kr),
        "--now-ms", str(T_NOW), "--out", str(quote_out),
    ])
    quote_body = read_json(quote_out)
    record(
        "asan_quote_embedded_quote",
        quote_body is not None and quote_body.get("node_id") == 'night-box"x',
        rc=proc.returncode,
        node_id=None if quote_body is None else quote_body.get("node_id"),
        stderr=proc.stderr[-240:],
    )

    failures = [row["name"] for row in ROWS if not row["ok"]]
    summary = {"results": len(ROWS), "failures": len(failures), "failed": failures, "workdir": str(td)}
    print(json.dumps(summary, ensure_ascii=False), flush=True)
    out = Path(__file__).resolve().parent / "windows_fix_probe_results.json"
    out.write_text(json.dumps({"rows": ROWS, "summary": summary}, indent=1, ensure_ascii=False), encoding="utf-8")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
