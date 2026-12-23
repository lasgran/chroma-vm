#!/usr/bin/env python3
"""Python reference node driver (CHROMA v0.3): loads shared keyring, local policy, durable replay store.
usage: py_node.py run|thaw --node N --keyring kr.json [--policy p.json] [--in prog.chrm | --frame f.json]
       [--beliefs b.json] [--boil N] [--now-ms T] [--frame-out out.json] [--out res.json]
       [--seen seen.json] [--s5-token t.json] [--exec-approval a.json] [--oracle ppmc|default]
       [--allow-legacy-v02] [--allow-legacy-v01]"""
import json, sys
from pathlib import Path
# Windows stdout/stderr otherwise use the ANSI code page when PYTHONUTF8 is unset.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8")
    except Exception:
        pass
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from chroma_lang.isa import json_loads_checked
from chroma_lang import ChromaVM, ChromaKeyring, ChromaRuntimeError, NodeIdentity, NodePolicy, PolicyError

def _reject_const(c):
    raise ValueError(f"bad json constant: {c}")

def _check_nul_keys(v):
    # v0.3.3 memoria F10: the C99 JSON parser rejects object keys containing NUL ("NUL in object key").
    stack = [v]
    while stack:
        x = stack.pop()
        if isinstance(x, dict):
            for k, y in x.items():
                if '\x00' in k:
                    raise ValueError('NUL in object key')
                stack.append(y)
        elif isinstance(x, list):
            stack.extend(x)

def load_json_strict(path):
    try:
        # v0.3.5: every JSON document read by the CLI has at most 200 container levels (SPEC 9.8), like js_parse.
        v = json_loads_checked(Path(path).read_text(encoding='utf-8'), parse_constant=_reject_const)
        _check_nul_keys(v)
        return v
    except Exception as e:
        print(f"bad json {path}: {e}", file=sys.stderr)
        sys.exit(2)

def arg(name, default=None):
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else default

def multi_arg(name):
    out = []
    for i in range(2, len(sys.argv) - 1):
        if sys.argv[i] == name:
            out.append(sys.argv[i + 1])
    return out

mode = sys.argv[1]
node = arg('--node')
krd = load_json_strict(arg('--keyring'))
try:
    kr = ChromaKeyring.from_hex_json_dict(krd)
except ChromaRuntimeError as e:
    # v0.3.3 memoria F01: keyring load errors are reported like the C99 twin (stderr, exit 2), not a traceback.
    print(str(e), file=sys.stderr)
    sys.exit(2)
nkp = arg('--node-key')
try:
    node_ident = NodeIdentity.from_dict(load_json_strict(nkp), expected_node_id=node) if nkp else None
except ValueError as e:
    # v0.3.6: same stable code as C for a node key file whose root is not an object
    print('NODE_KEY_BAD_JSON' if str(e) == 'NODE_KEY_NOT_OBJECT' else str(e), file=sys.stderr)
    sys.exit(2)
beliefs = load_json_strict(arg('--beliefs')) if arg('--beliefs') else {}
if not isinstance(beliefs, dict):  # v0.3.6: beliefs file root must be an object
    print(f"bad json {arg('--beliefs')}: BELIEFS_NOT_OBJECT", file=sys.stderr)
    sys.exit(2)
beliefs = {k: (tuple(v) if isinstance(v, list) else v) for k, v in beliefs.items()}
seenp = arg('--seen')
polp = arg('--policy')
try:
    pol = NodePolicy.load(polp, expected_node_id=node) if polp else None
except PolicyError as e:
    # v0.3.6: same stable code as C for a policy file whose root is not an object
    print('POLICY_LOAD_ERROR:BAD_JSON' if str(e) == 'POLICY_LOAD_ERROR:NOT_OBJECT' else str(e), file=sys.stderr)
    sys.exit(2)
exec_approvals = []
for _p in multi_arg('--exec-approval'):
    # v0.3.6: an approval file is one approval object, or an array of approval objects (the form C already accepted).
    _doc = load_json_strict(_p)
    if isinstance(_doc, dict):
        exec_approvals.append(_doc)
    elif isinstance(_doc, list) and all(isinstance(_x, dict) for _x in _doc):
        exec_approvals.extend(_doc)
    else:
        print(f"bad json {_p}: EXEC_APPROVAL_NOT_OBJECT", file=sys.stderr)
        sys.exit(2)
try:
    vm = ChromaVM(
        node,
        keyring=kr,
        node_identity=node_ident,
        allow_legacy_hmac='--allow-legacy-hmac' in sys.argv,
        boil_budget_steps=int(arg('--boil', '512')),
        beliefs=beliefs,
        replay_store_path=seenp,
        local_policy=pol,
        exec_approvals=exec_approvals,
    )
except ChromaRuntimeError as e:
    if arg('--out'):
        Path(arg('--out')).write_text(json.dumps({'status': 'ERROR', 'raised_msg': str(e)}), encoding='utf-8', newline='\n')
    print('raised', e)
    sys.exit(3)

now = int(arg('--now-ms'))
try:
    if mode == 'run':
        res = vm.run(Path(arg('--in')).read_bytes(), boil_steps=int(arg('--boil')) if arg('--boil') else None, now_ms=now)
    else:
        tok = load_json_strict(arg('--s5-token')) if arg('--s5-token') else None
        if arg('--s5-token') and tok is None:  # v0.3.6: a token file containing null is a non-object token, not a missing one (as in C)
            tok = []
        _frame_doc = load_json_strict(arg('--frame'))
        res = vm.thaw_and_resume(
            _frame_doc,
            s5_unlock_token=tok,
            now_ms=now,
            allow_legacy_v02_frame='--allow-legacy-v02' in sys.argv,
            allow_legacy_v01_frame='--allow-legacy-v01' in sys.argv,
        )
except (ChromaRuntimeError, ValueError) as e:
    if arg('--out'):
        Path(arg('--out')).write_text(json.dumps({'status': 'ERROR', 'raised_msg': str(e)}), encoding='utf-8', newline='\n')
    print('raised', e)
    sys.exit(3)

if res.freeze_frame is not None and arg('--frame-out'):
    Path(arg('--frame-out')).write_text(json.dumps(res.freeze_frame.to_dict(), ensure_ascii=False), encoding='utf-8', newline='\n')
out = {
    'status': res.status.value,
    'pc': res.pc,
    'steps_executed': res.steps_executed,
    'boil_remaining': res.boil_remaining,
    'state_sha256': res.state_sha256,
    'return_value': res.return_value.to_wire_dict() if res.return_value else None,
    'error_code': res.error_code,
    'error_detail': res.error_detail,
    'exec_log': vm.exec_log,
    'memory_log': vm.memory_log,
    'restart_phase': res.restart_phase,
    's5_reason': res.s5_reason,
}
if arg('--out'):
    Path(arg('--out')).write_text(json.dumps(out, ensure_ascii=False), encoding='utf-8', newline='\n')
print(json.dumps({k: out[k] for k in ('status', 'pc', 'boil_remaining', 'state_sha256', 'return_value')}, ensure_ascii=False))
