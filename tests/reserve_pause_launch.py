#!/usr/bin/env python3
"""Launch py_node.py and pause after a frame is reserved. Test-only; vm.py has no pause."""
from __future__ import annotations

import runpy
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from chroma_lang.vm import ChromaVM

PAUSE_S = 1.5
_orig_thaw = ChromaVM.thaw_and_resume


def _thaw_and_resume(self, *args, **kwargs):
    store = self.replay_store
    orig = store.check_and_record

    def check_and_record(entries, now_ms):
        orig(entries, now_ms)
        if any(entry[0] == "frames" for entry in entries):
            time.sleep(PAUSE_S)

    store.check_and_record = check_and_record
    try:
        return _orig_thaw(self, *args, **kwargs)
    finally:
        store.check_and_record = orig


ChromaVM.thaw_and_resume = _thaw_and_resume

py_node = ROOT / "c_vm" / "py_node.py"
sys.argv = [str(py_node), *sys.argv[1:]]
runpy.run_path(str(py_node), run_name="__main__")
