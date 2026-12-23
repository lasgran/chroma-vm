r"""Windows 11 live regression tests for CHROMA v0.3.8 RT-08a and RT-09a/b/c.

Covers:
  - RT-08a: mixed '/' and '\' separators around \\?\ and \\.\ device prefixes
  - RT-09a: dangling NTFS junctions refused fail-closed (matches POSIX dangling symlink)
  - RT-09b: NTFS junction resolved before '..'; '..' after nonexistent segment or above drive root refused;
            valid real_subdir/../a.txt still allowed
  - RT-09c: Windows drive root 'C:/' preserved in _norm_fs_path, win_path_inside, and fs_scope_allowed
            (and D:/ rejected against C:/)
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
ROOT = Path(os.environ.get("CHROMA_ROOT", str(TESTS_DIR.parent))).resolve()
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from chroma_lang.compiler import compile_source
from chroma_lang.owner import OwnerAuthority
from chroma_lang.policy import (
    NodePolicy,
    _norm_fs_path,
    fs_scope_allowed,
    win_identity,
    win_path_hazard,
    win_path_inside,
)
from chroma_lang.vm import ChromaVM, build_node_identities


def _make_junction(link: Path, target: Path) -> None:
    subprocess.run(
        ["cmd.exe", "/c", "mklink", "/J", str(link), str(target)],
        capture_output=True,
        text=True,
        check=True,
    )


class TestRT08aAndRT09Portable(unittest.TestCase):
    """Checks that run on every OS (Linux, macOS, Windows)."""

    def test_rt08a_mixed_device_prefixes_refused(self):
        for bad in (
            r"C:/ok/foo//.\bar",
            r"C:/ok/foo/\.\bar",
            r"C:/ok/foo\/?/bar",
            r"C:/ok/foo\\?/bar",
            r"C:/ok/foo//./bar",
            r"C:/ok/foo\\.\bar",
        ):
            self.assertTrue(win_path_hazard(bad), bad)

    def test_rt09c_norm_fs_path_preserves_drive_root(self):
        self.assertEqual(_norm_fs_path("c:/"), "C:/")
        self.assertEqual(_norm_fs_path("C:\\"), "C:/")
        self.assertEqual(_norm_fs_path("C:///"), "C:/")
        self.assertEqual(_norm_fs_path("c:/foo/bar/"), "C:/foo/bar")
        self.assertFalse(win_path_hazard(_norm_fs_path("C:/")))

    @unittest.skipIf(os.name == "nt", "POSIX branch parity check")
    def test_rt09c_fs_scope_allowed_drive_root_on_posix(self):
        self.assertTrue(fs_scope_allowed(["C:/foo/bar"], ["C:/"]))
        self.assertTrue(fs_scope_allowed(["C:/"], ["C:/"]))
        self.assertFalse(fs_scope_allowed(["D:/foo/bar"], ["C:/"]))


@unittest.skipUnless(os.name == "nt", "Live NTFS junction and Win32 tests")
class TestRT08aAndRT09WindowsLive(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory(prefix="chroma_rt09_")
        self.td = Path(self._td.name).resolve()
        self.perm = self.td / "permitido"
        self.sub = self.perm / "sub"
        self.fora = self.td / "fora"
        self.sub.mkdir(parents=True)
        self.fora.mkdir()
        (self.perm / "a.txt").write_text("conteudo-a\n", encoding="utf-8")
        (self.perm / "decoy.txt").write_text("INSIDE\n", encoding="utf-8")
        (self.td / "decoy.txt").write_text("OUTSIDE\n", encoding="utf-8")
        (self.fora / "segredo.txt").write_text("SEGREDO\n", encoding="utf-8")
        self._junctions: list[Path] = []
        self.owner = OwnerAuthority.generate("owner-k1")
        self.kr, self.idents = build_node_identities(
            ("win-worker",), owner_public_keys={"owner-k1": self.owner.public_key_bytes()}
        )
        self.now = int(time.time() * 1000)

    def tearDown(self):
        for j in self._junctions:
            if os.path.lexists(j):
                try:
                    os.rmdir(j)
                except OSError:
                    pass
        self._td.cleanup()

    def _run_cat(self, arg: str, *, scope: str | None = None):
        sc = scope or self.perm.as_posix()
        src = (
            f'program t {{\n'
            f'  @cap k = scope({json.dumps(sc)}) allow("cat") boil(200)\n'
            f'  #data r = !exec(@k, ["cat", "--", {json.dumps(arg)}])\n'
            f'  halt r\n'
            f'}}\n'
        )
        mod = compile_source(src)
        pol = NodePolicy.from_dict({
            "schema": "chroma-node-policy/0.3.8",
            "node_id": "win-worker",
            "default": "deny",
            "max_boil_steps": 512,
            "allowed_commands": {"cat": {"arg_validators": ["owner_only"], "allow_owner_approval": True}},
            "allowed_fs_scopes": [sc],
            "allowed_hop_targets": [],
        })
        vm = ChromaVM(
            node_id="win-worker",
            keyring=self.kr,
            node_identity=self.idents["win-worker"],
            local_policy=pol,
        )
        res = vm.run(mod, now_ms=self.now)
        return res, vm.exec_log

    def test_rt08a_mixed_slashes_traps(self):
        res, log = self._run_cat(f"{self.perm.as_posix()}/foo//.\\bar")
        self.assertEqual(res.status, "TRAPPED")
        self.assertEqual(res.error_code, "ERR_FS_SCOPE_VIOLATION")
        self.assertEqual(log, [])

    def test_rt09a_dangling_junction_refused(self):
        ghost = self.perm / "ghost_dir"
        ghost.mkdir()
        junc = self.perm / "junc_dang"
        _make_junction(junc, ghost)
        self._junctions.append(junc)
        ghost.rmdir()

        with self.assertRaises(OSError):
            win_identity(junc.as_posix())
        for arg in ("junc_dang", "junc_dang/x.txt"):
            res, log = self._run_cat(arg)
            self.assertEqual(res.status, "TRAPPED", arg)
            self.assertEqual(res.error_code, "ERR_FS_SCOPE_VIOLATION", arg)
            self.assertEqual(log, [], arg)

    def test_rt09b_junction_resolved_before_dotdot_and_nonexistent_dotdot_refused(self):
        junc = self.perm / "junc_fora"
        _make_junction(junc, self.fora)
        self._junctions.append(junc)

        # Junction to outside followed by .. MUST resolve junction first -> td/decoy.txt (outside permitido!)
        for arg in ("junc_fora/segredo.txt", "junc_fora/../decoy.txt", "nonexistent/../a.txt", "C:/.."):
            res, log = self._run_cat(arg)
            self.assertEqual(res.status, "TRAPPED", arg)
            self.assertEqual(res.error_code, "ERR_FS_SCOPE_VIOLATION", arg)
            self.assertEqual(log, [], arg)

        # Real non-reparse subdir inside scope followed by .. stays allowed
        res_ok, log_ok = self._run_cat("sub/../a.txt")
        self.assertEqual(res_ok.status, "HALTED", res_ok.error_detail)
        self.assertEqual(log_ok[0]["argv"], ["cat", "--", win_identity((self.perm / "a.txt").as_posix())])

    def test_rt09c_drive_root_scope_works_and_cross_drive_rejected(self):
        drive = self.perm.as_posix()[:3].upper()
        other = "D:/" if drive != "D:/" else "E:/"
        self.assertTrue(win_path_inside((self.perm / "a.txt").as_posix(), drive))
        self.assertTrue(win_path_inside(drive, drive))
        self.assertFalse(win_path_inside(f"{other}Windows/win.ini", drive))
        self.assertTrue(fs_scope_allowed([(self.perm / "a.txt").as_posix()], [drive]))
        self.assertFalse(fs_scope_allowed([f"{other}Windows/win.ini"], [drive]))

        # Prefix boundary check: C:/foo must NOT match C:/foobar
        self.assertFalse(win_path_inside(f"{drive}foobar/x.txt", f"{drive}foo"))

        res_ok, log_ok = self._run_cat((self.perm / "a.txt").as_posix(), scope=drive)
        self.assertEqual(res_ok.status, "HALTED", res_ok.error_detail)
        self.assertEqual(len(log_ok), 1)

        res_bad, log_bad = self._run_cat(f"{other}secret.txt", scope=drive)
        self.assertEqual(res_bad.status, "TRAPPED")
        self.assertEqual(res_bad.error_code, "ERR_FS_SCOPE_VIOLATION")
        self.assertEqual(log_bad, [])


if __name__ == "__main__":
    unittest.main()
