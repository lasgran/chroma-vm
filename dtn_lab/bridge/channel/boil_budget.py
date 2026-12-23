#!/usr/bin/env python3
"""boil_budget.py - Orcamento de Recursos estilo BOIL (v1).

Inspirado na contabilidade e sandbox nativa de recursos do BOIL (2002):
toda execucao de subprocesso, harness ou loop Python ja nasce com tetos duros de:
  * wall_time_ms (tempo real)
  * max_output_bytes (stdout + stderr combinados)
  * max_disk_delta_bytes (crescimento real de bytes no workdir)
  * max_steps (passos em loops/fuzzers)
  * max_mem_mb (opcional; RLIMIT_AS/RLIMIT_DATA somente em POSIX via guard de plataforma)

Python 3.13 stdlib apenas. 100% cross-platform (Linux + Windows).
"""
from __future__ import annotations

import math
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Optional, Sequence


class BudgetExceededError(Exception):
    def __init__(self, violated_limit: str, message: str = "", details: Optional[dict[str, Any]] = None) -> None:
        super().__init__(message or f"BUDGET_EXCEEDED: {violated_limit}")
        self.violated_limit = violated_limit
        self.details = details or {}


def _validate_positive_finite(name: str, value: Any, *, require_int: bool = False) -> float | int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"INVALID_BUDGET_FIELD {name}: expected numeric, got {type(value).__name__}")
    if require_int and not isinstance(value, int):
        raise ValueError(f"INVALID_BUDGET_FIELD {name}: expected int, got {type(value).__name__}")
    if not math.isfinite(float(value)) or value <= 0:
        raise ValueError(f"INVALID_BUDGET_FIELD {name}: must be finite > 0, got {value!r}")
    return value


@dataclass(frozen=True)
class ResourceBudget:
    wall_time_ms: int | float
    max_output_bytes: int
    max_disk_delta_bytes: int
    max_steps: int
    max_mem_mb: Optional[int | float] = None

    def __post_init__(self) -> None:
        _validate_positive_finite("wall_time_ms", self.wall_time_ms, require_int=False)
        _validate_positive_finite("max_output_bytes", self.max_output_bytes, require_int=True)
        _validate_positive_finite("max_disk_delta_bytes", self.max_disk_delta_bytes, require_int=True)
        _validate_positive_finite("max_steps", self.max_steps, require_int=True)
        if self.max_mem_mb is not None:
            _validate_positive_finite("max_mem_mb", self.max_mem_mb, require_int=False)


@dataclass
class BudgetReceipt:
    status: str  # "ok" | "budget_exceeded" | "error"
    violated_limit: Optional[str]
    elapsed_ms: int
    output_bytes: int
    disk_delta_bytes: int
    exit_code: Optional[int]
    stdout_excerpt: str
    stderr_excerpt: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _dir_size_bytes(root: Path) -> int:
    total = 0
    stack = [root]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_file(follow_symlinks=False):
                            total += entry.stat(follow_symlinks=False).st_size
                        elif entry.is_dir(follow_symlinks=False):
                            stack.append(Path(entry.path))
                    except OSError:
                        continue
        except OSError:
            continue
    return total


def _kill_process_tree(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    if sys.platform != "win32":
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass
    else:
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=3,
                check=False,
            )
        except Exception:
            pass
        try:
            proc.kill()
        except OSError:
            pass


def _make_posix_preexec(max_mem_mb: Optional[int | float]):
    if sys.platform == "win32":
        return None
    if max_mem_mb is None:
        return None
    limit_bytes = int(float(max_mem_mb) * 1024 * 1024)

    def _apply_limits() -> None:
        if sys.platform != "win32":
            import resource
            for res_name in ("RLIMIT_AS", "RLIMIT_DATA"):
                res_id = getattr(resource, res_name, None)
                if res_id is None:
                    continue
                try:
                    soft, hard = resource.getrlimit(res_id)
                    target = limit_bytes
                    if hard != resource.RLIM_INFINITY:
                        target = min(target, hard)
                    resource.setrlimit(res_id, (target, hard))
                except (ValueError, OSError):
                    continue

    return _apply_limits


_TMP_ENV_KEYS = ("TMP", "TEMP", "TMPDIR")
BOIL_TMP_DIRNAME = ".boil_tmp"


def _cleanup_boil_tmp(boil_tmp: Optional[Path]) -> None:
    """Remove <workdir>/.boil_tmp e seu conteudo (best-effort). Arquivos que o chamador quiser
    manter devem ser gravados fora dela (ex.: no proprio workdir ou num TMP fixado no env)."""
    if boil_tmp is None:
        return
    try:
        if boil_tmp.is_symlink():
            return
        shutil.rmtree(boil_tmp, ignore_errors=True)
    except OSError:
        pass


def _prepare_child_env(env: Optional[dict[str, str]], wd: Path) -> tuple[dict[str, str], Optional[Path]]:
    """v1.2.2 V12-AUD-3: aponta TMP/TEMP/TMPDIR para <workdir>/.boil_tmp quando o chamador nao
    fixou a variavel explicitamente no parametro env. Assim, arquivos temporarios criados
    pelo subprocesso (tempfile.gettempdir() / %TEMP%) caem dentro do workdir e entram no
    _dir_size_bytes(workdir) / disk_delta_bytes.

    Retorna (env_do_filho, pasta_tmp_criada_ou_None). A pasta e criada vazia ANTES do baseline
    de disco, entao nao conta no delta, mas tudo que o subprocesso gravar nela conta.
    No Windows os nomes de variavel de ambiente sao case-insensitive.
    """
    win = sys.platform == "win32"
    fixed: set[str] = set()
    if env is not None:
        fixed = {(str(k).upper() if win else str(k)) for k in env.keys()}
    missing = [k for k in _TMP_ENV_KEYS if k not in fixed]
    child_env: dict[str, str] = dict(os.environ) if env is None else dict(env)
    if not missing:
        return child_env, None
    boil_tmp = wd / BOIL_TMP_DIRNAME
    if boil_tmp.is_symlink():
        raise ValueError(f"BOIL_TMP_IS_SYMLINK {boil_tmp}")
    boil_tmp.mkdir(parents=True, exist_ok=True)
    for k in missing:
        if win:
            for existing in [e for e in child_env if e.upper() == k]:
                child_env.pop(existing, None)
        child_env[k] = str(boil_tmp)
    return child_env, boil_tmp


def run_command_budgeted(
    cmd: Sequence[str] | str,
    budget: ResourceBudget,
    workdir: Path | str,
    env: Optional[dict[str, str]] = None,
    *,
    excerpt_chars: int = 2048,
) -> BudgetReceipt:
    """Executa comando sob orcamento rigido de tempo, saida, disco e memoria (POSIX)."""
    if not isinstance(budget, ResourceBudget):
        raise ValueError("budget must be a ResourceBudget instance")
    wd = Path(workdir).resolve()
    if not wd.exists() or not wd.is_dir():
        raise ValueError(f"INVALID_WORKDIR {wd}")

    child_env, _boil_tmp = _prepare_child_env(env, wd)
    initial_disk = _dir_size_bytes(wd)  # depois de criar .boil_tmp (vazia): so as escritas do filho contam
    start_s = time.monotonic()
    deadline_s = start_s + (float(budget.wall_time_ms) / 1000.0)

    popen_kwargs: dict[str, Any] = {
        "cwd": str(wd),
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "env": child_env,
    }
    if sys.platform != "win32":
        popen_kwargs["start_new_session"] = True
        preexec = _make_posix_preexec(budget.max_mem_mb)
        if preexec is not None:
            popen_kwargs["preexec_fn"] = preexec
    else:
        popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)

    try:
        proc = subprocess.Popen(cmd, **popen_kwargs)
    except OSError as exc:
        _cleanup_boil_tmp(_boil_tmp)
        elapsed_ms = int((time.monotonic() - start_s) * 1000)
        return BudgetReceipt(
            status="error",
            violated_limit=None,
            elapsed_ms=elapsed_ms,
            output_bytes=0,
            disk_delta_bytes=0,
            exit_code=None,
            stdout_excerpt="",
            stderr_excerpt=str(exc)[:excerpt_chars],
        )

    lock = threading.Lock()
    state: dict[str, Any] = {
        "output_bytes": 0,
        "violated_limit": None,
        "stdout_buf": bytearray(),
        "stderr_buf": bytearray(),
    }
    max_buf_per_stream = min(max(budget.max_output_bytes, 4096), 65536)

    def _drain(stream: Any, buf_key: str) -> None:
        if stream is None:
            return
        try:
            while True:
                chunk = stream.read(4096)
                if not chunk:
                    break
                should_kill = False
                with lock:
                    state["output_bytes"] += len(chunk)
                    buf: bytearray = state[buf_key]
                    if len(buf) < max_buf_per_stream:
                        remaining = max_buf_per_stream - len(buf)
                        buf.extend(chunk[:remaining])
                    if state["output_bytes"] > budget.max_output_bytes and state["violated_limit"] is None:
                        state["violated_limit"] = "max_output_bytes"
                        should_kill = True
                if should_kill:
                    _kill_process_tree(proc)
                    break
        except Exception:
            pass
        finally:
            try:
                stream.close()
            except Exception:
                pass

    t_out = threading.Thread(target=_drain, args=(proc.stdout, "stdout_buf"), daemon=True)
    t_err = threading.Thread(target=_drain, args=(proc.stderr, "stderr_buf"), daemon=True)
    t_out.start()
    t_err.start()

    last_disk_check = start_s
    disk_delta = 0

    while proc.poll() is None:
        now_s = time.monotonic()
        with lock:
            already_violated = state["violated_limit"]
        if already_violated is not None:
            _kill_process_tree(proc)
            break
        if now_s > deadline_s:
            with lock:
                if state["violated_limit"] is None:
                    state["violated_limit"] = "wall_time_ms"
            _kill_process_tree(proc)
            break
        if now_s - last_disk_check >= 0.03:
            last_disk_check = now_s
            disk_delta = max(0, _dir_size_bytes(wd) - initial_disk)
            if disk_delta > budget.max_disk_delta_bytes:
                with lock:
                    if state["violated_limit"] is None:
                        state["violated_limit"] = "max_disk_delta_bytes"
                _kill_process_tree(proc)
                break
        time.sleep(0.01)

    try:
        proc.wait(timeout=2.0)
    except subprocess.TimeoutExpired:
        _kill_process_tree(proc)
        try:
            proc.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            pass

    t_out.join(timeout=1.0)
    t_err.join(timeout=1.0)

    elapsed_ms = int((time.monotonic() - start_s) * 1000)
    final_disk_delta = max(0, _dir_size_bytes(wd) - initial_disk)
    disk_delta = max(disk_delta, final_disk_delta)

    with lock:
        if state["violated_limit"] is None and disk_delta > budget.max_disk_delta_bytes:
            state["violated_limit"] = "max_disk_delta_bytes"
        violated = state["violated_limit"]
        out_bytes = int(state["output_bytes"])
        stdout_text = bytes(state["stdout_buf"]).decode("utf-8", errors="replace")[:excerpt_chars]
        stderr_text = bytes(state["stderr_buf"]).decode("utf-8", errors="replace")[:excerpt_chars]

    exit_code = proc.returncode
    # .boil_tmp so e removida DEPOIS da medicao final do disco (o delta ja foi contabilizado).
    _cleanup_boil_tmp(_boil_tmp)
    if violated is not None:
        status = "budget_exceeded"
    elif exit_code == 0:
        status = "ok"
    else:
        status = "error"

    return BudgetReceipt(
        status=status,
        violated_limit=violated,
        elapsed_ms=elapsed_ms,
        output_bytes=out_bytes,
        disk_delta_bytes=disk_delta,
        exit_code=exit_code,
        stdout_excerpt=stdout_text,
        stderr_excerpt=stderr_text,
    )


class StepBudgetGuard:
    """Context manager / guard para loops Python (fuzzers/harnesses) com teto de passos e tempo."""

    def __init__(self, budget: ResourceBudget) -> None:
        if not isinstance(budget, ResourceBudget):
            raise ValueError("budget must be a ResourceBudget instance")
        self.budget = budget
        self.steps_taken: int = 0
        self._start_s: Optional[float] = None
        self.violated_limit: Optional[str] = None

    @property
    def elapsed_ms(self) -> int:
        if self._start_s is None:
            return 0
        return int((time.monotonic() - self._start_s) * 1000)

    def __enter__(self) -> "StepBudgetGuard":
        self._start_s = time.monotonic()
        self.steps_taken = 0
        self.violated_limit = None
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        return False

    def check_time(self) -> None:
        if self._start_s is None:
            self._start_s = time.monotonic()
        elapsed = (time.monotonic() - self._start_s) * 1000.0
        if elapsed > float(self.budget.wall_time_ms):
            self.violated_limit = "wall_time_ms"
            raise BudgetExceededError(
                "wall_time_ms",
                f"wall_time_ms exceeded ({elapsed:.1f}ms > {self.budget.wall_time_ms}ms)",
                {"elapsed_ms": elapsed, "limit_ms": self.budget.wall_time_ms, "steps_taken": self.steps_taken},
            )

    def step(self, n: int = 1) -> int:
        if isinstance(n, bool) or not isinstance(n, int) or n < 1:
            raise ValueError("step increment must be int >= 1")
        self.check_time()
        self.steps_taken += n
        if self.steps_taken > self.budget.max_steps:
            self.violated_limit = "max_steps"
            raise BudgetExceededError(
                "max_steps",
                f"max_steps exceeded ({self.steps_taken} > {self.budget.max_steps})",
                {"steps_taken": self.steps_taken, "max_steps": self.budget.max_steps, "elapsed_ms": self.elapsed_ms},
            )
        return self.steps_taken

    def receipt(self) -> BudgetReceipt:
        status = "budget_exceeded" if self.violated_limit else "ok"
        return BudgetReceipt(
            status=status,
            violated_limit=self.violated_limit,
            elapsed_ms=self.elapsed_ms,
            output_bytes=0,
            disk_delta_bytes=0,
            exit_code=0 if status == "ok" else 1,
            stdout_excerpt="",
            stderr_excerpt="",
        )
