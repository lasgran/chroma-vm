#!/usr/bin/env python3
"""Differential test: random valid-ish .chrm modules run on Python VM vs C99 VM (default oracle)."""
import json, random, subprocess, sys, tempfile, os
sys.path.insert(0, '..')
from chroma_lang.isa import ChromaModule, encode_module, CONST_UTF8_STR, CONST_INT64, CONST_EXEC_CMD_JSON
from chroma_lang import ChromaVM, ChromaKeyring, Truth3, build_node_identities

random.seed(int(sys.argv[1]) if len(sys.argv) > 1 else 7)
N = int(sys.argv[2]) if len(sys.argv) > 2 else 400
pykr, idents = build_node_identities(('night-box', 'agy-junon'))
json.dump(pykr.to_hex_json_dict(), open('/tmp/kr_diff.json', 'w'))
json.dump(idents['night-box'].to_private_dict(), open('/tmp/nk_diff_night.json', 'w'))
beliefs = {'b_true': 'TRUE', 'b_nars': [0.8, 0.7], 'b_low': {'f_bps': 2000, 'c_bps': 9000}}
json.dump(beliefs, open('/tmp/bel_diff.json', 'w'))
strs = ['hello', 'colored-nomad-etapa2-sync-ok', 'A' * 50, 'ação', '-flag', 'x/y', '', 'q"q\\z', 'tab\tend', 'ünï']

def gen_code(nc, ncap, length):
    code = bytearray()
    while len(code) < length:
        op = random.choice([0,1,1,2,3,4,5,5,6,7,8,9,0xA,0xB,0xC,0xE,0xF,0x12,0x13,0xFF,0xFF])
        code.append(op)
        if op in (1, 0x10, 0x11, 0x13): code += (random.randrange(max(nc,1) + (1 if random.random()<0.1 else 0))).to_bytes(2,'little')
        elif op == 7: code += random.choice([2000, 4500, 6500, 9000]).to_bytes(2,'little')
        elif op == 6: code += random.randrange(max(ncap,1)).to_bytes(2,'little')
        elif op in (2,): code.append(random.randrange(3))
        elif op in (4,5): code.append(random.randrange(6))
        elif op == 0x12: code.append(random.choice([1,2,3]))
        elif op == 3: code += random.randrange(10001).to_bytes(2,'little') + random.randrange(10000).to_bytes(2,'little')
        elif op == 8: code += random.randrange(10001).to_bytes(2,'little')*3
        elif op == 0xC:
            for _ in range(3): code += random.randint(0, 6).to_bytes(2,'little', signed=True)
        elif op == 0xD: code += random.randint(-8, 12).to_bytes(2,'little', signed=True)
        elif op == 0xE: code += random.randrange(max(nc,1)).to_bytes(2,'little') + bytes([random.randrange(3)])
        elif op == 0xF: code += random.randrange(max(nc,1)).to_bytes(2,'little') + random.randrange(5000).to_bytes(2,'little')
    return bytes(code)

mism = 0; stats = {}
for t in range(N):
    consts = []
    for _ in range(random.randrange(1, 6)):
        k = random.choice([1,1,2,3,3])
        if k == 1: consts.append((1, random.choice(strs)))
        elif k == 2: consts.append((2, random.randint(-2**40, 2**40)))
        else: consts.append((3, random.choice([['verify_lnx','--'], ['verify_lnx'], ['python3','-c'], ['echo','a b']])))
    caps = [{'name': 'c1', 'node': random.choice(['night-box','*','agy-junon']), 'fs_scope': ['/tmp'], 'cmd_allowlist': ['verify_lnx','echo'], 'boil_steps': 64}] if random.random() < 0.9 else []
    mod = ChromaModule(program_id='diff_%d' % t, flags=random.choice([3,3,0]), const_pool=consts, cap_pool=caps,
                       code=gen_code(len(consts), len(caps), random.randrange(4, 60)))
    raw = encode_module(mod)
    boil = random.choice([8, 30, 200])
    pyerr = None
    try:
        vm = ChromaVM('night-box', keyring=pykr, node_identity=idents['night-box'], boil_budget_steps=boil, beliefs=beliefs)
        r = vm.run(raw, boil_steps=boil, now_ms=1000)
        py = (r.status.value, r.pc, r.boil_remaining, r.state_sha256, r.return_value.to_wire_dict() if r.return_value else None, r.error_code)
    except Exception as e:
        py = ('EXC', type(e).__name__)
    open('/tmp/diff.chrm','wb').write(raw)
    p = subprocess.run(['./chroma_vm','run','--node','night-box','--in','/tmp/diff.chrm','--keyring','/tmp/kr_diff.json','--node-key','/tmp/nk_diff_night.json','--boil',str(boil),'--beliefs','/tmp/bel_diff.json','--now-ms','1000'], capture_output=True, text=True)
    c = json.loads(p.stdout)
    cc = (c['status'], c['pc'], c['boil_remaining'], c['state_sha256'], c['return_value'], c['error_code'])
    stats[py[0]] = stats.get(py[0], 0) + 1
    if py[0] == 'EXC':
        if not c['raised'] and c['status'] not in ('TRAPPED',):
            mism += 1; print('EXC mismatch', py, cc)
        continue
    if py != cc:
        # static verify failure returns empty state hash in python? compare loosely
        mism += 1
        if mism <= 5: print('MISMATCH', t, raw.hex(), '\n py', py, '\n c ', cc, c['error_detail'], c['raised_msg'])
print('cases', N, 'mismatches', mism, 'py status histogram', stats)
