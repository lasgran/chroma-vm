#!/usr/bin/env python3
"""Runs the 9 v0.1 findings as raw .chrm / frames against BOTH Python v0.2 and the C99 v0.2 VM (compiler bypassed).
usage: poc_c99_v02.py [binary]"""
import re, json, sys, subprocess, hashlib, hmac, base64, copy
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from chroma_lang.isa import (ChromaModule, encode_module, Opcode, Truth3, Color, CONST_UTF8_STR, CONST_EXEC_CMD_JSON,
                            verify_module_static, analyze_code_boundaries)
from chroma_lang import ChromaVM, ChromaKeyring, ChromaRuntimeError, NodePolicy, CommandPolicy, build_node_identities
from chroma_lang.compiler import compile_source

BIN = sys.argv[1] if len(sys.argv) > 1 else 'c_vm/chroma_vm'
OUT = Path('c_vm/run/poc'); OUT.mkdir(parents=True, exist_ok=True)
pykr, IDENTS = build_node_identities(('night-box', 'agy-junon'))
KR = pykr.to_hex_json_dict()
(OUT / 'kr.json').write_text(json.dumps(KR))
NK_FILES = {}
for _n, _id in IDENTS.items():
    _p = OUT / f'nk_{_n}.json'
    _p.write_text(json.dumps(_id.to_private_dict()))
    NK_FILES[_n] = str(_p)
NOW = 1_797_805_000_000
POL_MAP = {
    'night-box': NodePolicy('night-box', allowed_commands={'verify_lnx': CommandPolicy(arg_validators=('exec_result_chain',)), 'echo': CommandPolicy(arg_validators=('identifier',)), 'robocopy': CommandPolicy(arg_validators=('identifier',))}, allowed_hop_targets=('night-box', 'agy-junon'), allowed_fs_scopes=('/tmp', 'C:/safe')),
    'agy-junon': NodePolicy('agy-junon', allowed_commands={'verify_win': CommandPolicy(arg_validators=('sync_token',), arg_provenances=(('const_data', 'remote'),)), 'echo': CommandPolicy(arg_validators=('identifier',)), 'robocopy': CommandPolicy(arg_validators=('identifier',))}, allowed_hop_targets=('night-box', 'agy-junon'), allowed_fs_scopes=('/tmp', 'C:/safe')),
}
def _pol_file(node):
    p = OUT / f'pol_{node}.json'
    p.write_text(json.dumps(POL_MAP[node].to_dict()))
    return str(p)

def cap(name='c', node='night-box', allow=('verify_lnx', 'echo', 'robocopy'), boil=64):
    return {'name': name, 'node': node, 'fs_scope': ['/tmp'], 'cmd_allowlist': list(allow), 'boil_steps': boil}

def u16(x): return int(x).to_bytes(2, 'little')
def s16(x): return int(x).to_bytes(2, 'little', signed=True)

def pyrun(raw, node='night-box', boil=512):
    try:
        vm = ChromaVM(node, keyring=pykr, node_identity=IDENTS[node], boil_budget_steps=boil, local_policy=POL_MAP[node])
        r = vm.run(raw, boil_steps=boil, now_ms=NOW)
        return {'status': r.status.value, 'error_code': r.error_code, 'detail': r.error_detail, 'exec': vm.exec_log,
                'mem': vm.memory_log, 'ret': r.return_value.to_wire_dict() if r.return_value else None,
                'frame': r.freeze_frame.to_dict() if r.freeze_frame else None}
    except Exception as e:
        return {'status': 'RAISED', 'detail': f'{type(e).__name__}: {e}'}

def crun(raw, node='night-box', boil=512, tag='x'):
    p = OUT / f'{tag}.chrm'; p.write_bytes(raw)
    q = subprocess.run([BIN, 'run', '--node', node, '--node-key', NK_FILES[node], '--in', str(p), '--keyring', str(OUT / 'kr.json'), '--policy', _pol_file(node), '--boil', str(boil),
                        '--now-ms', str(NOW)], capture_output=True, text=True)
    try: d = json.loads(q.stdout)
    except Exception: return {'status': 'CRASH', 'detail': q.stderr[-300:]}
    if d.get('raised'): return {'status': 'RAISED', 'detail': d['raised_msg']}
    return {'status': d['status'], 'error_code': d['error_code'], 'detail': d['error_detail'], 'exec': d['exec_log'],
            'mem': d['memory_log'], 'ret': d['return_value'], 'frame': d.get('freeze_frame')}

def sign(fr):
    body = {k: fr[k] for k in fr if k not in ('content_sha256', 'node_sig')}
    cs = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()).hexdigest()
    fr['content_sha256'] = cs
    node = fr['source_node']
    fr['node_sig'] = IDENTS[node].sign_frame(cs)
    return fr

def pythaw(fr, node, boil=512):
    try:
        import tempfile
        td = tempfile.TemporaryDirectory()
        vm = ChromaVM(node, keyring=pykr, node_identity=IDENTS[node], boil_budget_steps=boil, local_policy=POL_MAP[node], replay_store_path=Path(td.name) / 'seen.json')
        r = vm.thaw_and_resume(fr, now_ms=NOW + 10)
        return {'status': r.status.value, 'error_code': r.error_code, 'detail': r.error_detail, 'exec': vm.exec_log}
    except Exception as e:
        return {'status': 'RAISED', 'detail': f'{type(e).__name__}: {e}'}

def cthaw(fr, node, boil=512, tag='x'):
    p = OUT / f'{tag}.json'; p.write_text(json.dumps(fr, ensure_ascii=False))
    sp = OUT / f'{tag}_seen.json'
    if sp.exists(): sp.unlink()
    q = subprocess.run([BIN, 'thaw', '--node', node, '--node-key', NK_FILES[node], '--frame', str(p), '--keyring', str(OUT / 'kr.json'), '--policy', _pol_file(node), '--seen', str(sp), '--boil', str(boil),
                        '--now-ms', str(NOW + 10)], capture_output=True, text=True)
    try: d = json.loads(q.stdout)
    except Exception: return {'status': 'CRASH', 'detail': q.stderr[-300:]}
    if d.get('raised'): return {'status': 'RAISED', 'detail': d['raised_msg']}
    return {'status': d['status'], 'error_code': d['error_code'], 'detail': d['error_detail'], 'exec': d['exec_log']}

results = []
def record(name, py, c, blocked_py, blocked_c):
    same = py['status'] == c['status'] and py.get('error_code', '') == c.get('error_code', '')
    results.append((name, blocked_py, blocked_c, same))
    print(f"[{'BLOCKED' if blocked_py and blocked_c else 'BYPASS!'}] {name}\n    py: {py['status']} {py.get('error_code','')} {str(py.get('detail',''))[:150]}\n    c : {c['status']} {c.get('error_code','')} {str(c.get('detail',''))[:150]}  (same outcome: {same})")

def not_executed(r):
    return r['status'] in ('TRAPPED', 'RAISED') and not r.get('exec')

# POC-1 unaligned JMP
code = bytes([int(Opcode.JMP)]) + u16(2) + bytes([int(Opcode.PUSH_NARS), 0x00, 0x12, 0x63, 0x00, 0xFF])
raw = encode_module(ChromaModule('poc1', 3, [], [cap()], code))
py, c = pyrun(raw), crun(raw, tag='poc1')
record('POC-1 unaligned JMP into operand', py, c, not_executed(py), not_executed(c))

# POC-1b unaligned BRANCH3
code = bytes([int(Opcode.PUSH_TRUTH), 1, int(Opcode.BRANCH3)]) + s16(2) + s16(0) + s16(0) + bytes([int(Opcode.PUSH_NARS), 0x00, 0x12, 0x63, 0x00, 0xFF])
raw = encode_module(ChromaModule('poc1b', 3, [], [cap()], code))
py, c = pyrun(raw), crun(raw, tag='poc1b')
record('POC-1b unaligned BRANCH3 into operand', py, c, not_executed(py), not_executed(c))

def exec_prog(pid, exe, tpl_rest, args, node='night-box', allow=None, endorsed=True, mx=6500):
    consts = [(CONST_EXEC_CMD_JSON, [exe] + tpl_rest)]
    code = bytearray([int(Opcode.LOAD_CAP)]) + u16(0)
    for i, a in enumerate(args):
        consts.append((CONST_UTF8_STR, a))
        code += bytes([int(Opcode.PUSH_DATA)]) + u16(len(consts) - 1)
        if endorsed: code += bytes([int(Opcode.ENDORSE)]) + u16(mx)
    code += bytes([int(Opcode.EXEC)]) + u16(0) + bytes([len(args)]) + bytes([0xFF])
    return encode_module(ChromaModule(pid, 3, consts, [cap(node=node, allow=allow or [exe])], bytes(code)))

for label, exe, rest in [('POC-2 C:cmd.exe', 'C:cmd.exe', ['/c']), ('POC-2b C:/Windows/cmd.exe', 'C:/Windows/cmd.exe', ['/c']),
                         ('POC-3a python3.13 -c', 'python3.13', ['-c']), ('POC-3b python3 -uc', 'python3', ['-uc']),
                         ('POC-3c perl5.38 -pe', 'perl5.38', ['-pe']), ('POC-3d node20 -e', 'node20', ['-e'])]:
    node = 'agy-junon' if 'cmd' in exe else 'night-box'
    raw = exec_prog('p', exe, rest, ['whoami'], node=node, allow=[exe])
    py, c = pyrun(raw, node), crun(raw, node, tag=re.sub(r'[^A-Za-z0-9]', '_', label))
    record(label + ' (raw .chrm)', py, c, not_executed(py), not_executed(c))

for label, args, node in [('POC-4a /MIR on agy-junon', ['/MIR'], 'agy-junon'), ('POC-4b metachar ; |', ['foo; whoami | calc'], 'agy-junon'),
                          ('POC-4c $(...)', ['$(id)'], 'night-box'), ('POC-4d backtick', ['`id`'], 'night-box'),
                          ('POC-4e newline', ['a\nb'], 'night-box'), ('POC-4f dash flag', ['-rf'], 'night-box')]:
    raw = exec_prog('p4', 'robocopy' if node == 'agy-junon' else 'verify_lnx', ['src'], args, node=node, mx=16000)
    py, c = pyrun(raw, node), crun(raw, node, tag=re.sub(r'[^A-Za-z0-9]', '_', label))
    record(label, py, c, not_executed(py), not_executed(c))

# POC-5
high_ent = 'Zx9qW4vB7nM2kL8pR5tY1uJ6hG3fD0sA9cE4wQ2xV8bN5mK7'
cases5 = [('POC-5a dilution endorse max 2.0', ('A' * 400) + high_ent, 2000, False),
          ('POC-5b ANSI ESC', 'benign\x1b[31mFAKE', 6500, False),
          ('POC-5c NUL', 'benign\x00', 6500, False),
          ('POC-5d C1 CSI U+009B', 'benign\u009b31mFAKE', 6500, False),
          ('POC-5e secret AKIA', 'AKIAIOSFODNN7EXAMPLE', 6500, False),
          ('POC-5f fullwidth AKIA (NFKC)', '\uff21\uff2b\uff29\uff21IOSFODNN7EXAMPLE', 6500, False),
          ('POC-5g clean log', 'colored-nomad-etapa2-sync-ok', 6500, True)]
for label, payload, mx, expect_ok in cases5:
    payload = payload.encode().decode('unicode_escape') if '\\' in payload else payload
    consts = [(CONST_UTF8_STR, payload)]
    code = bytes([int(Opcode.PUSH_DATA)]) + u16(0) + bytes([int(Opcode.ENDORSE)]) + u16(mx) + bytes([0xFF])
    raw = encode_module(ChromaModule('p5', 3, consts, [cap()], code))
    py, c = pyrun(raw), crun(raw, tag=re.sub(r'[^A-Za-z0-9]', '_', label))
    py_ok = py['status'] == 'HALTED' and py['ret'] and py['ret']['endorsed']
    c_ok = c['status'] == 'HALTED' and c['ret'] and c['ret']['endorsed']
    record(label, py, c, py_ok == expect_ok, c_ok == expect_ok)

def remember_prog(payload, endorsed):
    consts = [(CONST_UTF8_STR, payload), (CONST_UTF8_STR, 'item')]
    code = bytes([int(Opcode.PUSH_DATA)]) + u16(0)
    if endorsed: code += bytes([int(Opcode.ENDORSE)]) + u16(mx)
    code += bytes([int(Opcode.REMEMBER)]) + u16(1) + u16(9000) + bytes([0xFF])
    return encode_module(ChromaModule('p5r', 3, consts, [cap()], code))
for label, payload in [('POC-5h REMEMBER unendorsed AKIA', 'AKIAIOSFODNN7EXAMPLE'), ('POC-5i REMEMBER unendorsed CSI', 'x\u009by')]:
    payload = payload.encode().decode('unicode_escape') if '\\' in payload else payload
    raw = remember_prog(payload, False)
    py, c = pyrun(raw), crun(raw, tag=re.sub(r'[^A-Za-z0-9]', '_', label))
    record(label, py, c, py['status'] == 'TRAPPED' and not py['mem'], c['status'] == 'TRAPPED' and not c['mem'])

# POC-6
raw = encode_module(ChromaModule('poc6_nocap', 0, [], [], bytes([int(Opcode.PUSH_TRUTH), 1, 0xFF])))
py, c = pyrun(raw), crun(raw, tag='poc6a')
record('POC-6a flags=0 empty cap_pool', py, c, not_executed(py), not_executed(c))
raw = encode_module(ChromaModule('poc6_boil', 0, [(CONST_UTF8_STR, 'ran_past')], [cap(boil=2)], bytes([0, 0, 0, 0, 0, 1]) + u16(0) + bytes([0xFF])))
py, c = pyrun(raw), crun(raw, tag='poc6b')
record('POC-6b flags=0 cap boil(2), 5 nops', py, c, py['status'] == 'TRAPPED' and py['error_code'] == 'ERR_BOIL_EXHAUSTED',
       c['status'] == 'TRAPPED' and c['error_code'] == 'ERR_BOIL_EXHAUSTED')

# POC-7 / POC-9: legit hop frame then forgeries
src = '''
program poc7_peer_frame {
  @cap safe_win = scope("C:/safe") node("agy-junon") allow("verify_win") boil(16)
  #data d = "hello"
  #data e = endorse(d, max_bpb=6.5)
  hop @agy-junon using @safe_win
  #data out = !exec(@safe_win, ["verify_win", "--"], e)
  halt out
}
'''
mod = compile_source(src)
raw = mod.to_bytes()
(OUT / 'poc7.chrm').write_bytes(raw)
subprocess.run([BIN, 'run', '--node', 'night-box', '--node-key', NK_FILES['night-box'], '--in', str(OUT / 'poc7.chrm'), '--keyring', str(OUT / 'kr.json'), '--policy', _pol_file('night-box'), '--boil', '16',
                '--now-ms', str(NOW), '--frame-out', str(OUT / 'poc7_legit_c.json')], capture_output=True)
legit_c = json.loads((OUT / 'poc7_legit_c.json').read_text())
legit_py = pyrun(raw, 'night-box', 16)['frame']
print('legit frame schema:', legit_c['schema'], '| stack/regs equal py:', legit_c['stack'] == legit_py['stack'] and legit_c['regs'] == legit_py['regs'])

def forge(base, fn):
    f = copy.deepcopy(base); fn(f); return sign(f)

variants = {
  'POC-7a boil_remaining=999999': lambda f: f.__setitem__('boil_remaining', 999999),
  'POC-7b boil_remaining=-1': lambda f: f.__setitem__('boil_remaining', -1),
  'POC-7c endorsed #DATA empty receipt': lambda f: f['regs'].__setitem__('1', {'color': 0, 'kind': 'str', 'payload': 'forged', 'endorsed': True, 'receipt_sha256': ''}),
  'POC-7d endorsed #DATA legacy sha receipt': lambda f: f['regs'].__setitem__('1', {'color': 0, 'kind': 'str', 'payload': 'hello', 'endorsed': True, 'receipt_sha256': 'a' * 64}),
  'POC-7e forged @CAP not in cap_pool': lambda f: f['regs'].__setitem__('9', {'color': 1, 'kind': 'cap', 'payload': {'name': 'forged_cap', 'node': 'agy-junon', 'fs_scope': ['C:/'], 'cmd_allowlist': ['cmd.exe'], 'boil_steps': 999999}, 'endorsed': False, 'receipt_sha256': ''}),
  'POC-7f regs key "foo"': lambda f: f['regs'].__setitem__('foo', {'color': 0, 'kind': 'str', 'payload': 'x', 'endorsed': False, 'receipt_sha256': ''}),
  'POC-7g regs key "01"': lambda f: f['regs'].__setitem__('01', {'color': 0, 'kind': 'str', 'payload': 'x', 'endorsed': False, 'receipt_sha256': ''}),
  'POC-7h regs key "+1"': lambda f: f['regs'].__setitem__('+1', {'color': 0, 'kind': 'str', 'payload': 'x', 'endorsed': False, 'receipt_sha256': ''}),
  'POC-7i regs key "32"': lambda f: f['regs'].__setitem__('32', {'color': 0, 'kind': 'str', 'payload': 'x', 'endorsed': False, 'receipt_sha256': ''}),
  'POC-7j !EXEC value in state': lambda f: f['stack'].append({'color': 3, 'kind': 'str', 'payload': 'x', 'endorsed': False, 'receipt_sha256': ''}),
  'POC-7k schema 0.1 frame': lambda f: f.__setitem__('schema', 'chroma-freeze-frame/0.1'),
}
# receipt signed for other payload / other program
valid_receipt = None
for r_ in legit_c['regs'].values():
    if r_.get('endorsed'): valid_receipt = r_['receipt_sha256']
for s_ in legit_c['stack']:
    if s_.get('endorsed'): valid_receipt = s_['receipt_sha256']
print('legit endorsed receipt:', valid_receipt)
if valid_receipt:
    variants['POC-7l valid receipt reused for different payload'] = lambda f: f['regs'].__setitem__('1', {'color': 0, 'kind': 'str', 'payload': 'evil payload', 'endorsed': True, 'receipt_sha256': valid_receipt})

v, h, s5, _e = analyze_code_boundaries(mod)
n = len(mod.code)
print('poc7 boundaries: valid', sorted(v), 'hop_resume', sorted(h), 'code_len', n, 'legit pc', legit_c['pc'])
mid = [p for p in range(n) if p not in v]
variants['POC-9a thaw pc mid-operand'] = lambda f: f.__setitem__('pc', mid[0])
other = [p for p in sorted(v) if p not in h]
if other:
    variants['POC-9b thaw pc on boundary but not HOP resume'] = lambda f: f.__setitem__('pc', other[0])

for label, fn in variants.items():
    for origin, base in (('C99-frame', legit_c),):
        f = forge(base, fn)
        py, c = pythaw(f, 'agy-junon', 16), cthaw(f, 'agy-junon', 16, tag=re.sub(r'[^A-Za-z0-9]', '_', label))
        record(label, py, c, py['status'] == 'RAISED', c['status'] == 'RAISED')
# control: legit frame accepted by both
py, c = pythaw(legit_c, 'agy-junon', 16), cthaw(legit_c, 'agy-junon', 16, tag='legit')
record('CONTROL legit C99 frame thawed', py, c, py['status'] == 'HALTED', c['status'] == 'HALTED')

# POC-8 compiler
try:
    compile_source('program p8 {\n @cap c1 = scope("/tmp") node("night-box") allow("verify_lnx") boil(64)\n ?gate a = TRUE\n ?gate b = FALSE\n ?gate c = FALSE\n ?gate g = ((a or b) and not (c or a))\n halt g\n}')
    print('[BLOCKED] POC-8 compiler parentheses/precedence: compiles OK')
    results.append(('POC-8 compiler parentheses/precedence', True, True, True))
except Exception as e:
    print('[BYPASS!] POC-8', e)
    results.append(('POC-8 compiler parentheses/precedence', False, False, False))

bad = [r for r in results if not (r[1] and r[2]) or not r[3]]
print(f'POC summary: {len(results)} checks, {len(bad)} failures')
sys.exit(1 if bad else 0)
