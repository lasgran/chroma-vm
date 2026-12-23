"""CHROMA v0.2 Source Language Parser (Full Precedence + Parentheses), Static Color Checker & Compiler."""

from __future__ import annotations

import json
import re
import struct
from dataclasses import dataclass
from typing import Any

from .isa import (
    CONST_EXEC_CMD_JSON,
    CONST_INT64,
    CONST_UTF8_STR,
    FLAG_REQUIRE_ENDORSE_BPB,
    FLAG_STRICT_CAP,
    FORBIDDEN_SHELL_EXES,
    MAX_REGS,
    ChromaModule,
    Color,
    Opcode,
    Truth3,
    normalize_ntfs_exe_name,
    validate_exec_template,
    verify_module_static,
)


class ChromaCompileError(ValueError):
    """Raised on syntax, color-type, capability, or security violations at compile time."""


@dataclass
class _VarInfo:
    reg: int
    color: Color
    endorsed: bool = False
    is_nars: bool = False


class _BytecodeBuilder:
    def __init__(self, program_id: str) -> None:
        self.program_id = program_id
        self.const_pool: list[tuple[int, Any]] = []
        self._const_index: dict[tuple[int, str], int] = {}
        self.cap_pool: list[dict[str, Any]] = []
        self._cap_index: dict[str, int] = {}
        self.code = bytearray()
        self.labels: dict[str, int] = {}
        self.fixups: list[tuple[int, int, str]] = []
        self._auto_label_seq = 0

    def new_label(self, prefix: str = "L") -> str:
        self._auto_label_seq += 1
        return f"__{prefix}_{self._auto_label_seq}"

    def mark_label(self, name: str) -> None:
        if name in self.labels:
            raise ChromaCompileError(f"DUPLICATE_LABEL:{name}")
        self.labels[name] = len(self.code)

    def add_const(self, kind: int, val: Any) -> int:
        key_val = (
            json.dumps(val, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            if kind == CONST_EXEC_CMD_JSON
            else str(val)
        )
        key = (kind, key_val)
        if key in self._const_index:
            return self._const_index[key]
        idx = len(self.const_pool)
        self.const_pool.append((kind, val))
        self._const_index[key] = idx
        return idx

    def add_cap(self, cap: dict[str, Any]) -> int:
        name = cap["name"]
        if name in self._cap_index:
            raise ChromaCompileError(f"DUPLICATE_CAP:{name}")
        idx = len(self.cap_pool)
        self.cap_pool.append(cap)
        self._cap_index[name] = idx
        return idx

    def get_cap_idx(self, name: str) -> int:
        if name not in self._cap_index:
            raise ChromaCompileError(f"UNKNOWN_CAP:@{name}")
        return self._cap_index[name]

    def emit(self, op: Opcode, fmt: str = "", *args: Any) -> None:
        self.code.append(int(op))
        if fmt:
            self.code += struct.pack("<" + fmt, *args)

    def emit_jmp(self, label: str) -> None:
        self.code.append(int(Opcode.JMP))
        patch_pos = len(self.code)
        self.code += struct.pack("<h", 0)
        base_pc = len(self.code)
        self.fixups.append((patch_pos, base_pc, label))

    def emit_branch3(self, lbl_t: str, lbl_f: str, lbl_u: str) -> None:
        self.code.append(int(Opcode.BRANCH3))
        p_t = len(self.code)
        self.code += struct.pack("<hhh", 0, 0, 0)
        base_pc = len(self.code)
        self.fixups.append((p_t, base_pc, lbl_t))
        self.fixups.append((p_t + 2, base_pc, lbl_f))
        self.fixups.append((p_t + 4, base_pc, lbl_u))

    def finalize(self) -> ChromaModule:
        for patch_pos, base_pc, lbl in self.fixups:
            if lbl not in self.labels:
                raise ChromaCompileError(f"UNDEFINED_LABEL:{lbl}")
            rel = self.labels[lbl] - base_pc
            if not (-32768 <= rel <= 32767):
                raise ChromaCompileError(f"JUMP_OFFSET_OVERFLOW:{lbl} ({rel})")
            struct.pack_into("<h", self.code, patch_pos, rel)
        mod = ChromaModule(
            program_id=self.program_id,
            flags=FLAG_STRICT_CAP | FLAG_REQUIRE_ENDORSE_BPB,
            const_pool=self.const_pool,
            cap_pool=self.cap_pool,
            code=bytes(self.code),
        )
        errs = verify_module_static(mod)
        if errs:
            raise ChromaCompileError("; ".join(errs))
        return mod


def _strip_comments(source: str) -> list[str]:
    out: list[str] = []
    for raw_line in source.splitlines():
        in_str = False
        esc = False
        buf: list[str] = []
        for idx, ch in enumerate(raw_line):
            if esc:
                buf.append(ch)
                esc = False
                continue
            if ch == "\\" and in_str:
                buf.append(ch)
                esc = True
                continue
            if ch == '"':
                in_str = not in_str
                buf.append(ch)
                continue
            if not in_str and ch == "/" and idx + 1 < len(raw_line) and raw_line[idx + 1] == "/":
                break
            if not in_str and ch == ";" and idx == 0:
                break
            buf.append(ch)
        s = "".join(buf).strip()
        if s:
            out.append(s)
    return out


def _parse_str_lit(tok: str) -> str:
    tok = tok.strip()
    if len(tok) >= 2 and tok[0] == '"' and tok[-1] == '"':
        return json.loads(tok)
    raise ChromaCompileError(f"EXPECTED_STRING_LITERAL:{tok!r}")


def _split_top_level(text: str, sep: str = ",") -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    in_str = False
    esc = False
    for ch in text:
        if esc:
            cur.append(ch)
            esc = False
            continue
        if ch == "\\" and in_str:
            cur.append(ch)
            esc = True
            continue
        if ch == '"':
            in_str = not in_str
            cur.append(ch)
            continue
        if not in_str:
            if ch in "([":
                depth += 1
            elif ch in ")]":
                depth -= 1
            elif ch == sep and depth == 0:
                p = "".join(cur).strip()
                if p:
                    parts.append(p)
                cur = []
                continue
        cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def _to_bps(val_str: str, *, allow_one: bool = True) -> int:
    f = float(val_str)
    bps = int(round(f * 10000))
    hi = 10000 if allow_one else 9999
    if not (0 <= bps <= hi):
        raise ChromaCompileError(f"BPS_OUT_OF_RANGE:{val_str} (must be in [0, {hi/10000}])")
    return bps


def _tokenize_gate_expr(expr: str) -> list[tuple[str, str]]:
    """Fix #8: proper lexer for 3-valued gate expressions with arbitrary nested parentheses & function calls."""
    tokens: list[tuple[str, str]] = []
    i = 0
    n = len(expr)
    while i < n:
        ch = expr[i]
        if ch.isspace():
            i += 1
            continue
        if ch == "(":
            tokens.append(("LPAREN", "("))
            i += 1
            continue
        if ch == ")":
            tokens.append(("RPAREN", ")"))
            i += 1
            continue
        # Match function call belief(...) or nars(...) atomically (with balanced parens & strings)
        m_call = re.match(r"(belief|nars)\(", expr[i:])
        if m_call:
            start = i
            i += len(m_call.group(0))
            depth = 1
            in_str = False
            esc = False
            while i < n and depth > 0:
                c = expr[i]
                if esc:
                    esc = False
                elif c == "\\" and in_str:
                    esc = True
                elif c == '"':
                    in_str = not in_str
                elif not in_str:
                    if c == "(":
                        depth += 1
                    elif c == ")":
                        depth -= 1
                i += 1
            if depth != 0:
                raise ChromaCompileError(f"UNCLOSED_CALL_IN_GATE_EXPR:{expr[start:]!r}")
            tokens.append(("CALL", expr[start:i]))
            continue
        m_id = re.match(r"\??[A-Za-z_][A-Za-z0-9_]*", expr[i:])
        if m_id:
            word = m_id.group(0)
            i += len(word)
            if word in ("and", "or", "not"):
                tokens.append((word.upper(), word))
            elif word in ("TRUE", "FALSE", "UNDEFINED"):
                tokens.append(("LIT", word))
            else:
                tokens.append(("VAR", word))
            continue
        raise ChromaCompileError(f"UNEXPECTED_TOKEN_IN_GATE_EXPR:{expr[i:]!r}")
    return tokens


def compile_source(source: str, *, strict_cap: bool = True) -> ChromaModule:
    """Compile human-readable CHROMA v0.2 source code into a verified binary ChromaModule."""
    del strict_cap  # v0.2 always enforces strict_cap (Fix #6a)
    lines = _strip_comments(source)
    if not lines:
        raise ChromaCompileError("EMPTY_SOURCE")

    m_hdr = re.match(r"^program\s+([A-Za-z_][A-Za-z0-9_\-]*)\s*\{$", lines[0])
    if not m_hdr:
        raise ChromaCompileError(f"EXPECTED_PROGRAM_HEADER: got {lines[0]!r}")
    if lines[-1] != "}":
        raise ChromaCompileError("MISSING_CLOSING_BRACE_FOR_PROGRAM")

    program_id = m_hdr.group(1)
    body = lines[1:-1]
    b = _BytecodeBuilder(program_id)
    sym: dict[str, _VarInfo] = {}
    next_reg = 0

    def alloc_var(name: str, color: Color, *, endorsed: bool = False, is_nars: bool = False) -> _VarInfo:
        nonlocal next_reg
        if name in sym:
            existing = sym[name]
            if existing.color != color:
                raise ChromaCompileError(
                    f"COLOR_REASSIGN_FORBIDDEN: '{name}' was {existing.color.name}, cannot assign {color.name}"
                )
            existing.endorsed = endorsed
            existing.is_nars = is_nars
            return existing
        if next_reg >= MAX_REGS:
            raise ChromaCompileError(f"REGISTER_LIMIT_EXCEEDED: max {MAX_REGS} registers in CHROMA")
        info = _VarInfo(reg=next_reg, color=color, endorsed=endorsed, is_nars=is_nars)
        next_reg += 1
        sym[name] = info
        return info

    def emit_gate_expr(expr: str) -> None:
        """Recursive-descent 3-valued gate expression compiler (Fix #8: proper `(...)`, `not`, `and`, `or`)."""
        tokens = _tokenize_gate_expr(expr)
        pos = 0

        def peek() -> tuple[str, str] | None:
            return tokens[pos] if pos < len(tokens) else None

        def consume(expected_kind: str | None = None) -> tuple[str, str]:
            nonlocal pos
            if pos >= len(tokens):
                raise ChromaCompileError(f"UNEXPECTED_EOF_IN_GATE_EXPR:{expr!r}")
            tok = tokens[pos]
            if expected_kind is not None and tok[0] != expected_kind:
                raise ChromaCompileError(f"EXPECTED_{expected_kind}_GOT_{tok[0]}:{tok[1]!r}")
            pos += 1
            return tok

        def parse_or() -> None:
            parse_and()
            while (t := peek()) is not None and t[0] == "OR":
                consume("OR")
                parse_and()
                b.emit(Opcode.GATE_OR)

        def parse_and() -> None:
            parse_not()
            while (t := peek()) is not None and t[0] == "AND":
                consume("AND")
                parse_not()
                b.emit(Opcode.GATE_AND)

        def parse_not() -> None:
            if (t := peek()) is not None and t[0] == "NOT":
                consume("NOT")
                parse_not()
                b.emit(Opcode.GATE_NOT)
                return
            parse_atom()

        def parse_atom() -> None:
            t = peek()
            if t is None:
                raise ChromaCompileError(f"EMPTY_GATE_ATOM:{expr!r}")
            kind, val = t
            if kind == "LPAREN":
                consume("LPAREN")
                parse_or()
                consume("RPAREN")
                return
            if kind == "LIT":
                consume("LIT")
                b.emit(Opcode.PUSH_TRUTH, "B", int(Truth3[val]))
                return
            if kind == "CALL":
                consume("CALL")
                m_bel = re.match(r"^belief\((.*)\)$", val)
                if m_bel:
                    args = _split_top_level(m_bel.group(1))
                    if not args:
                        raise ChromaCompileError(f"BELIEF_MISSING_ATOM:{val}")
                    atom = _parse_str_lit(args[0])
                    f_true, f_false, c_min = 7000, 3000, 6000
                    for kv in args[1:]:
                        k, v = [x.strip() for x in kv.split("=", 1)]
                        if k == "f_true":
                            f_true = _to_bps(v, allow_one=True)
                        elif k == "f_false":
                            f_false = _to_bps(v, allow_one=True)
                        elif k == "c_min":
                            c_min = _to_bps(v, allow_one=False)
                        else:
                            raise ChromaCompileError(f"BELIEF_UNKNOWN_ARG:{k}")
                    cidx = b.add_const(CONST_UTF8_STR, atom)
                    b.emit(Opcode.QUERY_BELIEF, "H", cidx)
                    b.emit(Opcode.NARS_TO_GATE, "HHH", f_true, f_false, c_min)
                    return
                m_nars = re.match(r"^nars\((.*)\)$", val)
                if m_nars:
                    args = _split_top_level(m_nars.group(1))
                    if len(args) != 2:
                        raise ChromaCompileError(f"NARS_NEEDS_2_ARGS:{val}")
                    f_bps = _to_bps(args[0], allow_one=True)
                    c_bps = _to_bps(args[1], allow_one=False)
                    b.emit(Opcode.PUSH_NARS, "HH", f_bps, c_bps)
                    b.emit(Opcode.NARS_TO_GATE, "HHH", 7000, 3000, 6000)
                    return
                raise ChromaCompileError(f"UNKNOWN_CALL:{val!r}")
            if kind == "VAR":
                consume("VAR")
                vname = val[1:] if val.startswith("?") else val
                if vname not in sym:
                    raise ChromaCompileError(f"UNKNOWN_GATE_VAR:{val!r}")
                vi = sym[vname]
                if vi.color != Color.GATE:
                    raise ChromaCompileError(
                        f"COLOR_VIOLATION: expected ?GATE in boolean expression, got {vi.color.name} '{vname}'"
                    )
                b.emit(Opcode.LOAD, "B", vi.reg)
                if vi.is_nars:
                    b.emit(Opcode.NARS_TO_GATE, "HHH", 7000, 3000, 6000)
                return
            raise ChromaCompileError(f"UNEXPECTED_GATE_ATOM:{t!r}")

        parse_or()
        if pos != len(tokens):
            raise ChromaCompileError(f"TRAILING_TOKENS_IN_GATE_EXPR:{tokens[pos:]!r}")

    def compile_single_action(stmt: str) -> None:
        stmt = stmt.strip()
        if stmt == "nop":
            b.emit(Opcode.NOP)
            return

        m_lbl = re.match(r"^label\s+([A-Za-z_][A-Za-z0-9_]*):$", stmt)
        if m_lbl:
            b.mark_label(m_lbl.group(1))
            return

        m_goto = re.match(r"^goto\s+([A-Za-z_][A-Za-z0-9_]*)$", stmt)
        if m_goto:
            b.emit_jmp(m_goto.group(1))
            return

        m_cap = re.match(r"^@cap\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$", stmt)
        if m_cap:
            cname, spec = m_cap.group(1), m_cap.group(2)
            scopes = re.findall(r"scope\(([^)]*)\)", spec)
            nodes = re.findall(r"node\(([^)]*)\)", spec)
            allows = re.findall(r"allow\(([^)]*)\)", spec)
            boils = re.findall(r"boil\((\d+)\)", spec)
            fs_scope = [_parse_str_lit(x) for s in scopes for x in _split_top_level(s)]
            cmd_allow = [_parse_str_lit(x) for a in allows for x in _split_top_level(a)]
            node_name = _parse_str_lit(nodes[0]) if nodes else "*"
            boil_steps = int(boils[0]) if boils else 256
            if not fs_scope:
                raise ChromaCompileError(f"CAP_EMPTY_FS_SCOPE:@{cname}")
            for cmd in cmd_allow:
                if normalize_ntfs_exe_name(cmd) in FORBIDDEN_SHELL_EXES:
                    raise ChromaCompileError(f"SHELL_WRAPPER_FORBIDDEN:@{cname} allow({cmd!r})")
            b.add_cap(
                {
                    "name": cname,
                    "node": node_name,
                    "fs_scope": fs_scope,
                    "cmd_allowlist": cmd_allow,
                    "boil_steps": boil_steps,
                }
            )
            return

        m_end = re.match(r"^#data\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*endorse\((.*)\)$", stmt)
        if m_end:
            dst, inner = m_end.group(1), m_end.group(2)
            parts = _split_top_level(inner)
            if not parts:
                raise ChromaCompileError(f"ENDORSE_MISSING_SOURCE:{stmt}")
            src_name = parts[0].lstrip("#")
            if src_name not in sym or sym[src_name].color != Color.DATA:
                raise ChromaCompileError(f"COLOR_VIOLATION: endorse() requires #DATA variable, got {parts[0]!r}")
            max_bpb_milli = 6500
            for kv in parts[1:]:
                k, v = [x.strip() for x in kv.split("=", 1)]
                if k == "max_bpb":
                    max_bpb_milli = int(round(float(v) * 1000))
                    if not (1 <= max_bpb_milli <= 65535):
                        raise ChromaCompileError(f"ENDORSE_BAD_MAX_BPB:{v}")
                else:
                    raise ChromaCompileError(f"ENDORSE_UNKNOWN_ARG:{k}")
            b.emit(Opcode.LOAD, "B", sym[src_name].reg)
            b.emit(Opcode.ENDORSE, "H", max_bpb_milli)
            vi = alloc_var(dst, Color.DATA, endorsed=True)
            b.emit(Opcode.STORE, "B", vi.reg)
            return

        m_exec_assign = re.match(r"^#data\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*!exec\((.*)\)$", stmt)
        if m_exec_assign:
            dst, inner = m_exec_assign.group(1), m_exec_assign.group(2)
            parts = _split_top_level(inner)
            if len(parts) < 2:
                raise ChromaCompileError(f"EXEC_NEEDS_CAP_AND_TEMPLATE:{stmt}")
            cap_tok = parts[0].strip()
            if not cap_tok.startswith("@"):
                raise ChromaCompileError(f"COLOR_VIOLATION: !exec first arg must be @cap, got {cap_tok!r}")
            cap_name = cap_tok[1:]
            cap_idx = b.get_cap_idx(cap_name)
            try:
                cmd_tpl = json.loads(parts[1])
            except json.JSONDecodeError as exc:
                raise ChromaCompileError(f"EXEC_BAD_CMD_TEMPLATE:{parts[1]!r} ({exc})") from exc
            except RecursionError as exc:  # v0.3.5: very deep literal, refused like any bad template
                raise ChromaCompileError(f"EXEC_BAD_CMD_TEMPLATE:{parts[1][:40]!r} (nesting too deep)") from exc
            err = validate_exec_template(cmd_tpl)
            if err:
                raise ChromaCompileError(f"EXEC_SECURITY_REJECTED:{err}")
            cap_allow = {normalize_ntfs_exe_name(c) for c in b.cap_pool[cap_idx].get("cmd_allowlist", [])}
            if normalize_ntfs_exe_name(cmd_tpl[0]) not in cap_allow:
                raise ChromaCompileError(
                    f"CAP_ALLOWLIST_VIOLATION: {cmd_tpl[0]!r} not allowed by @{cap_name}"
                )
            b.emit(Opcode.LOAD_CAP, "H", cap_idx)
            data_args = parts[2:]
            for dtok in data_args:
                dname = dtok.lstrip("#").strip()
                if dname not in sym:
                    raise ChromaCompileError(f"UNKNOWN_DATA_ARG_IN_EXEC:{dtok!r}")
                dvi = sym[dname]
                if dvi.color != Color.DATA:
                    raise ChromaCompileError(
                        f"COLOR_VIOLATION: !exec arg '{dname}' must be #DATA*, got {dvi.color.name}"
                    )
                if not dvi.endorsed:
                    raise ChromaCompileError(
                        f"UNENDORSED_DATA_IN_EXEC: '{dname}' must pass through endorse() before !exec"
                    )
                b.emit(Opcode.LOAD, "B", dvi.reg)
            cidx = b.add_const(CONST_EXEC_CMD_JSON, cmd_tpl)
            b.emit(Opcode.EXEC, "HB", cidx, len(data_args))
            vi = alloc_var(dst, Color.DATA, endorsed=False)
            b.emit(Opcode.STORE, "B", vi.reg)
            return

        m_data = re.match(r"^#data\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$", stmt)
        if m_data:
            vname, rhs = m_data.group(1), m_data.group(2).strip()
            if rhs.startswith('"'):
                cidx = b.add_const(CONST_UTF8_STR, _parse_str_lit(rhs))
            elif re.match(r"^-?\d+$", rhs):
                cidx = b.add_const(CONST_INT64, int(rhs))
            else:
                raise ChromaCompileError(f"INVALID_DATA_LITERAL:{rhs!r}")
            b.emit(Opcode.PUSH_DATA, "H", cidx)
            vi = alloc_var(vname, Color.DATA, endorsed=False)
            b.emit(Opcode.STORE, "B", vi.reg)
            return

        m_gate = re.match(r"^\?gate\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$", stmt)
        if m_gate:
            vname, rhs = m_gate.group(1), m_gate.group(2).strip()
            emit_gate_expr(rhs)
            vi = alloc_var(vname, Color.GATE, is_nars=False)
            b.emit(Opcode.STORE, "B", vi.reg)
            return

        m_hop = re.match(r"^hop\s+@([A-Za-z0-9_\-]+)\s+using\s+@([A-Za-z_][A-Za-z0-9_]*)$", stmt)
        if m_hop:
            target_node, cap_name = m_hop.group(1), m_hop.group(2)
            cap_idx = b.get_cap_idx(cap_name)
            b.emit(Opcode.LOAD_CAP, "H", cap_idx)
            tidx = b.add_const(CONST_UTF8_STR, target_node)
            b.emit(Opcode.HOP, "H", tidx)
            return

        m_esc = re.match(r"^escalate\s+@S5\((.*)\)$", stmt)
        if m_esc:
            reason = _parse_str_lit(m_esc.group(1))
            ridx = b.add_const(CONST_UTF8_STR, reason)
            b.emit(Opcode.ESCALATE_S5, "H", ridx)
            return

        m_rst = re.match(r"^restart\s+@PHASE([123])$", stmt)
        if m_rst:
            b.emit(Opcode.RESTART_5ESS, "B", int(m_rst.group(1)))
            return

        m_rem = re.match(r"^remember\((.*)\)$", stmt)
        if m_rem:
            parts = _split_top_level(m_rem.group(1))
            if len(parts) < 2:
                raise ChromaCompileError(f"REMEMBER_NEEDS_ID_AND_DATA:{stmt}")
            item_id = _parse_str_lit(parts[0])
            dname = parts[1].lstrip("#").strip()
            if dname not in sym or sym[dname].color != Color.DATA:
                raise ChromaCompileError(f"COLOR_VIOLATION: remember() needs #DATA var, got {parts[1]!r}")
            w_pos_milli = 2000
            for kv in parts[2:]:
                k, v = [x.strip() for x in kv.split("=", 1)]
                if k == "w_pos":
                    w_pos_milli = int(round(float(v) * 1000))
                else:
                    raise ChromaCompileError(f"REMEMBER_UNKNOWN_ARG:{k}")
            b.emit(Opcode.LOAD, "B", sym[dname].reg)
            iidx = b.add_const(CONST_UTF8_STR, item_id)
            b.emit(Opcode.REMEMBER, "HH", iidx, w_pos_milli)
            return

        m_halt = re.match(r"^halt(?:\s+(.+))?$", stmt)
        if m_halt:
            arg = m_halt.group(1)
            if arg:
                arg = arg.strip()
                if arg.startswith('"'):
                    b.emit(Opcode.PUSH_DATA, "H", b.add_const(CONST_UTF8_STR, _parse_str_lit(arg)))
                elif arg in ("TRUE", "FALSE", "UNDEFINED"):
                    b.emit(Opcode.PUSH_TRUTH, "B", int(Truth3[arg]))
                else:
                    vname = arg.lstrip("#?@")
                    if vname not in sym:
                        raise ChromaCompileError(f"UNKNOWN_HALT_VAR:{arg!r}")
                    b.emit(Opcode.LOAD, "B", sym[vname].reg)
            b.emit(Opcode.HALT)
            return

        raise ChromaCompileError(f"SYNTAX_ERROR:{stmt!r}")

    idx = 0
    while idx < len(body):
        line = body[idx]
        m_when = re.match(r"^when\s+(.+)\s*\{$", line)
        if m_when:
            cond_expr = m_when.group(1).strip()
            branches: dict[str, list[str]] = {"TRUE": [], "FALSE": [], "UNDEFINED": []}
            idx += 1
            while idx < len(body) and body[idx] != "}":
                bline = body[idx]
                m_arm = re.match(r"^(TRUE|FALSE|UNDEFINED)\s*->\s*(.+)$", bline)
                if not m_arm:
                    raise ChromaCompileError(f"EXPECTED_WHEN_ARM:{bline!r}")
                branches[m_arm.group(1)].append(m_arm.group(2).strip())
                idx += 1
            if idx >= len(body) or body[idx] != "}":
                raise ChromaCompileError("UNCLOSED_WHEN_BLOCK")
            idx += 1

            emit_gate_expr(cond_expr)
            lbl_t = b.new_label("WHEN_T")
            lbl_f = b.new_label("WHEN_F")
            lbl_u = b.new_label("WHEN_U")
            lbl_end = b.new_label("WHEN_END")
            b.emit_branch3(lbl_t, lbl_f, lbl_u)

            for key, lbl in (("TRUE", lbl_t), ("FALSE", lbl_f), ("UNDEFINED", lbl_u)):
                b.mark_label(lbl)
                for action in branches[key]:
                    compile_single_action(action)
                b.emit_jmp(lbl_end)
            b.mark_label(lbl_end)
            continue

        compile_single_action(line)
        idx += 1

    return b.finalize()
