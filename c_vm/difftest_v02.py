#!/usr/bin/env python3
"""Structured differential test C99 v0.2 vs Python v0.2: random programs assembled on instruction boundaries
(with JMP/BRANCH3 to boundaries), random HOP/S5 frames (legit + mutated) thawed on both VMs, plus v0.2 edge cases."""
import json, random, subprocess, sys, os, copy, hashlib, hmac, base64
sys.path.insert(0, '..')
from chroma_lang.isa import ChromaModule, encode_module
from chroma_lang import ChromaVM, ChromaKeyring, ChromaRuntimeError, ChromaFreezeFrame, NodeIdentity, OwnerAuthority, build_node_identities

SEED = int(sys.argv[1]) if len(sys.argv) > 1 else 2026
N = int(sys.argv[2]) if len(sys.argv) > 2 else 800
BIN = sys.argv[3] if len(sys.argv) > 3 else './chroma_vm'
random.seed(SEED)
OWNER_D2 = OwnerAuthority.generate('owner-d2')
pykr, IDENTS_D2 = build_node_identities(('night-box', 'agy-junon'), owner_public_keys={'owner-d2': OWNER_D2.public_key_bytes()})
KR = pykr.to_hex_json_dict()
json.dump(KR, open('/tmp/kr_d2.json', 'w'))
NK_D2 = {'night-box': '/tmp/nk_d2_night.json', 'agy-junon': '/tmp/nk_d2_agy.json'}
for _n, _p in NK_D2.items():
    json.dump(IDENTS_D2[_n].to_private_dict(), open(_p, 'w'))
BEL = {'b_true': 'TRUE', 'b_nars': [0.8, 0.7], 'b_low': {'f_bps': 2000, 'c_bps': 9000}}
json.dump(BEL, open('/tmp/bel_d2.json', 'w'))

STRS = ['hello', 'colored-nomad-etapa2-sync-ok', 'A' * 50, 'ação ünï', '-flag', '/MIR', 'x/y', '', 'a;b', 'a|b', '$x',
        'tab\tend', 'nul\x00x', 'esc\x1bx', 'csi\u009bx', '\u200bx', 'AKIA1234', '\uff21\uff2b\uff29\uff21', 'verify_lnx',
        'ok:agy-junon:verify_win(--,x)', '  -x', '\u00a0-x', 'R' * 120, ''.join(random.choice('abcdef0123456789XYZ/+') for _ in range(60))]
EXECS = [['verify_lnx', '--'], ['verify_lnx'], ['python3', '-c'], ['python3.13', '-uc'], ['C:cmd.exe'], ['cmd.exe.'],
         ['echo', 'a b'], ['perl5.38', '-pe'], ['verify_win', '--'], ['node20', '-e']]
CAPS_ALLOW = [['verify_lnx', 'echo'], ['verify_lnx', 'verify_win'], ['verify_lnx', 'verify_win', 'echo'], ['python3']] + ([['C:cmd.exe']] if random.random() < 0.1 else [])

def operand_len(op):
    return {0:0,1:2,2:1,3:4,4:1,5:1,6:2,7:2,8:6,9:0,0xA:0,0xB:0,0xC:6,0xD:2,0xE:3,0xF:4,0x10:2,0x11:2,0x12:1,0x13:2,0xFF:0}[op]

def gen_module(t):
    consts = []
    for _ in range(random.randrange(1, 7)):
        k = random.choice([1, 1, 1, 2, 3, 3])
        if k == 1: consts.append((1, random.choice(STRS)))
        elif k == 2: consts.append((2, random.randint(-2**40, 2**40)))
        else: consts.append((3, random.choice(EXECS if random.random() < 0.15 else [['verify_lnx', '--'], ['verify_lnx'], ['echo', 'a b'], ['verify_win', '--']])))
    caps = []
    for ci in range(random.choice([0, 1, 1, 2]) if random.random() < 0.15 else random.choice([1, 1, 2])):
        caps.append({'name': 'c%d' % ci, 'node': random.choice(['night-box', '*', 'agy-junon']), 'fs_scope': ['/tmp'],
                     'cmd_allowlist': random.choice(CAPS_ALLOW), 'boil_steps': random.choice([16, 40, 64, 128])})
    instrs = []
    nins = random.randrange(3, 30)
    ops = [0,1,1,1,1,2,2,3,4,5,5,6,6,6,7,7,8,9,0xA,0xB,0xC,0xD,0xE,0xE,0xF,0x10,0x10,0x11,0x12,0x13]
    for _ in range(nins):
        instrs.append([random.choice(ops), None])
    # compute boundaries
    pcs = []
    pc = 0
    for op, _ in instrs:
        pcs.append(pc); pc += 1 + operand_len(op)
    total = pc
    code = bytearray()
    for i, (op, _) in enumerate(instrs):
        nxt = pcs[i] + 1 + operand_len(op)
        code.append(op)
        if op in (1, 0x10, 0x11, 0x13):
            if op == 0x10: code += consts.index(random.choice(consts)).to_bytes(2, 'little') if consts and random.random() < .3 else random.choice([0, 1]).to_bytes(2, 'little')
            else: code += random.randrange(max(len(consts), 1) + (1 if random.random() < .08 else 0)).to_bytes(2, 'little')
            if op == 0x10:
                # target node name: put a string
                pass
        elif op == 7: code += random.choice([2000, 4500, 6500, 9000]).to_bytes(2, 'little')
        elif op == 6: code += random.randrange(max(len(caps), 1) + (1 if random.random() < .08 else 0)).to_bytes(2, 'little')
        elif op == 2: code.append(random.randrange(3))
        elif op in (4, 5): code.append(random.randrange(6))
        elif op == 0x12: code.append(random.choice([1, 2, 3]))
        elif op == 3: code += random.randrange(10001).to_bytes(2, 'little') + random.randrange(10000).to_bytes(2, 'little')
        elif op == 8: code += b''.join(random.randrange(10001).to_bytes(2, 'little') for _ in range(3))
        elif op == 0xC:
            for _ in range(3):
                if random.random() < 0.85: tgt = random.choice(pcs + [total])
                else: tgt = random.randrange(0, total + 2)
                code += int(tgt - nxt).to_bytes(2, 'little', signed=True)
        elif op == 0xD:
            tgt = random.choice(pcs + [total]) if random.random() < 0.85 else random.randrange(0, total + 2)
            code += int(tgt - nxt).to_bytes(2, 'little', signed=True)
        elif op == 0xE: code += random.randrange(max(len(consts), 1)).to_bytes(2, 'little') + bytes([random.randrange(3)])
        elif op == 0xF: code += random.randrange(max(len(consts), 1)).to_bytes(2, 'little') + random.randrange(5000).to_bytes(2, 'little')
    consts.append((1, random.choice(['agy-junon', 'night-box'])))
    node_idx = len(consts) - 1
    q = 0
    while q < len(code):
        op = code[q]
        if op == 0x10 and random.random() < 0.8:
            code[q + 1:q + 3] = node_idx.to_bytes(2, 'little')
        q += 1 + operand_len(op)
    # make HOP const index point to node string sometimes
    return ChromaModule(program_id='d2_%d' % t, flags=random.choice([3, 3, 0]), const_pool=consts, cap_pool=caps, code=bytes(code))

def py_summary(r):
    return {'status': r.status.value, 'pc': r.pc, 'boil_remaining': r.boil_remaining, 'state_sha256': r.state_sha256,
            'return_value': r.return_value.to_wire_dict() if r.return_value else None, 'error_code': r.error_code,
            'frame': r.freeze_frame.to_dict() if r.freeze_frame else None}

def c_call(args):
    p = subprocess.run([BIN] + args, capture_output=True, text=True)
    try: return json.loads(p.stdout)
    except Exception: return {'status': 'CRASH', 'stderr': p.stderr[-400:], 'rc': p.returncode}

def norm(d):
    if d.get('raised'): return ('RAISED', d.get('raised_msg'))
    fr = d.get('freeze_frame') or d.get('frame')
    if fr: fr = {k: v for k, v in fr.items() if k not in ('frame_id', 'content_sha256', 'node_sig')}
    return (d['status'], d['pc'], d['boil_remaining'], d['state_sha256'], d['return_value'], d['error_code'], json.dumps(fr, sort_keys=True) if fr else None)

from chroma_lang import NodePolicy
TAG = 'd2_pol'
# v0.3.8: HOP is deny-by-default, so this harness gives both VMs the same hop-only destination policy
HOP_POL = {n: NodePolicy(n, allowed_commands={}, allowed_hop_targets=('night-box', 'agy-junon')) for n in ('night-box', 'agy-junon')}
for _n, _p in HOP_POL.items():
    open('/tmp/%s_%s.json' % (TAG, _n), 'w').write(json.dumps(_p.to_dict()))
stats = {}
mism = 0
frames_for_thaw = []
for t in range(N):
    mod = gen_module(t)
    raw = encode_module(mod)
    node = random.choice(['night-box', 'agy-junon'])
    boil = random.choice([8, 30, 64, 200])
    open('/tmp/d2.chrm', 'wb').write(raw)
    try:
        vm = ChromaVM(node, keyring=pykr, node_identity=IDENTS_D2[node], boil_budget_steps=boil, beliefs=BEL, local_policy=HOP_POL[node])
        r = vm.run(raw, boil_steps=boil, now_ms=5000)
        py = norm(py_summary(r) | {'raised': False})
        if r.freeze_frame is not None: frames_for_thaw.append((r.freeze_frame.to_dict(), node))
    except Exception as e:
        py = ('EXC', type(e).__name__, str(e))
    c = c_call(['run', '--policy', '/tmp/d2_pol_%s.json' % node, '--node', node, '--node-key', NK_D2[node], '--in', '/tmp/d2.chrm', '--keyring', '/tmp/kr_d2.json', '--boil', str(boil),
                '--beliefs', '/tmp/bel_d2.json', '--now-ms', '5000'])
    cc = norm(c) if c.get('status') != 'CRASH' else ('CRASH', c)
    key = py[0] if py[0] != 'EXC' else 'EXC'
    stats[key] = stats.get(key, 0) + 1
    if py[0] == 'EXC':
        if cc[0] != 'RAISED':
            mism += 1; print('EXC mismatch', py, cc)
        continue
    if py != cc:
        mism += 1
        if mism <= 6: print('MISMATCH', t, raw.hex(), '\n py', py, '\n c ', cc, c.get('error_detail'))
print('RUN cases', N, 'mismatches', mism, 'status histogram', stats)

# ---------------- thaw differential: legit frames + mutations ----------------
def sign_frame(fr):
    body = {k: fr[k] for k in fr if k not in ('content_sha256', 'node_sig')}
    cs = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()).hexdigest()
    fr['content_sha256'] = cs
    node = fr['source_node']
    kid = 'k1'
    fr['node_sig'] = IDENTS_D2[node].sign_frame(cs)
    return fr

def boundaries(fr):
    from chroma_lang.isa import decode_module, analyze_code_boundaries
    m = decode_module(base64.b64decode(fr['bytecode_b64']))
    v, h, s, _ = analyze_code_boundaries(m)
    return sorted(v), sorted(h), sorted(s), len(m.code)

def mutate(fr):
    fr = copy.deepcopy(fr)
    kind = random.choice(['none', 'none', 'boil_hi', 'boil_neg', 'boil_zero', 'pc_mid', 'pc_other', 'pc_resume_wrong', 'reg_key',
                          'receipt', 'receipt_other_payload', 'cap_forge', 'exec_color', 'schema01', 'endorse_flag'])
    vals_stack = fr['stack']
    if kind == 'boil_hi': fr['boil_remaining'] = random.choice([129, 999999, 513])
    elif kind == 'boil_neg': fr['boil_remaining'] = -1
    elif kind == 'boil_zero': fr['boil_remaining'] = 0
    elif kind in ('pc_mid', 'pc_other', 'pc_resume_wrong'):
        v, h, s, n = boundaries(fr)
        if kind == 'pc_mid':
            cand = [p for p in range(n) if p not in v]
            if cand: fr['pc'] = random.choice(cand)
        elif kind == 'pc_other':
            cand = [p for p in v if p not in h and p not in s]
            if cand: fr['pc'] = random.choice(cand)
        else:
            cand = s if not fr['reason'].startswith('S5:') else h
            if cand: fr['pc'] = random.choice(cand)
    elif kind == 'reg_key':
        k = random.choice(['foo', '00', '+1', '32', ' 1', '1 ', '-0', '01', '31', '٣', ''])
        if fr['regs']:
            old = next(iter(fr['regs']))
            fr['regs'][k] = fr['regs'].pop(old)
        else:
            fr['regs'][k] = {'color': 0, 'kind': 'str', 'payload': 'x', 'endorsed': False, 'receipt_sha256': ''}
    elif kind in ('receipt', 'receipt_other_payload', 'endorse_flag'):
        pool = [x for x in fr['stack'] + list(fr['regs'].values()) if x['color'] == 0]
        if pool:
            x = random.choice(pool)
            if kind == 'receipt': x['endorsed'] = True; x['receipt_sha256'] = random.choice(['', 'a' * 64, 'v2:night-box:k1:1:6500:' + 'b' * 64])
            elif kind == 'receipt_other_payload':
                x['endorsed'] = True
            else: x['endorsed'] = not x['endorsed']
    elif kind == 'cap_forge':
        fr['stack'].append({'color': 1, 'kind': 'cap', 'payload': {'name': 'evil', 'node': '*', 'cmd_allowlist': ['cmd'], 'boil_steps': 9}, 'endorsed': False, 'receipt_sha256': ''})
    elif kind == 'exec_color':
        fr['stack'].append({'color': 3, 'kind': 'str', 'payload': 'x', 'endorsed': False, 'receipt_sha256': ''})
    elif kind == 'schema01':
        fr['schema'] = 'chroma-freeze-frame/0.1'
    return sign_frame(fr), kind

tmism = 0
tstats = {}
kinds = {}
NT = 0
for fr, src in frames_for_thaw:
    for rep in range(2):
        m, kind = mutate(fr)
        target = m['target_node']
        tok = None
        if m['reason'].startswith('S5:') and random.random() < 0.8:
            tok = OWNER_D2.approve_s5_unlock(ChromaFreezeFrame.from_dict(m), now_ms=m['timestamp_ms'] + 5)
        json.dump(m, open('/tmp/d2_frame.json', 'w'), ensure_ascii=False)
        if os.path.exists('/tmp/d2_seen_c.json'): os.unlink('/tmp/d2_seen_c.json')
        if os.path.exists('/tmp/d2_seen_py.json'): os.unlink('/tmp/d2_seen_py.json')
        args = ['thaw', '--node', target] + (['--policy', '/tmp/d2_pol_%s.json' % target] if target in HOP_POL else []) + (['--node-key', NK_D2[target]] if target in NK_D2 else []) + ['--frame', '/tmp/d2_frame.json', '--keyring', '/tmp/kr_d2.json', '--seen', '/tmp/d2_seen_c.json', '--boil', '512',
                '--beliefs', '/tmp/bel_d2.json', '--now-ms', str(m['timestamp_ms'] + 10)]
        if tok:
            json.dump(tok, open('/tmp/d2_tok.json', 'w')); args += ['--s5-token', '/tmp/d2_tok.json']
        try:
            vm = ChromaVM(target, keyring=pykr, node_identity=IDENTS_D2.get(target), boil_budget_steps=512, beliefs=BEL, local_policy=HOP_POL.get(target), replay_store_path='/tmp/d2_seen_py.json')
            r = vm.thaw_and_resume(m, s5_unlock_token=tok, now_ms=m['timestamp_ms'] + 10)
            py = norm(py_summary(r) | {'raised': False})
        except Exception as e:
            py = ('RAISED', str(e))
        c = c_call(args)
        cc = norm(c) if c.get('status') != 'CRASH' else ('CRASH', c)
        NT += 1
        kinds[kind] = kinds.get(kind, 0) + 1
        k2 = py[0]
        tstats[k2] = tstats.get(k2, 0) + 1
        if py != cc:
            tmism += 1
            if tmism <= 8: print('THAW MISMATCH', kind, '\n frame', json.dumps(m, ensure_ascii=False)[:600], '\n py', py, '\n c ', cc)
print('THAW cases', NT, 'mismatches', tmism, 'status histogram', tstats)
print('mutation kinds', kinds)
print('TOTAL mismatches', mism + tmism)
sys.exit(1 if mism + tmism else 0)
