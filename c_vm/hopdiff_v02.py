#!/usr/bin/env python3
"""Bi-OS hop differential: compiled programs with HOP / S5 run leg by leg, alternating C99 and Python nodes.
Each leg compares the C99 result with the Python result for the same input frame (status, pc, boil, state, frame body)."""
import json, sys, random, subprocess, copy
from pathlib import Path
sys.path.insert(0, '..')
from chroma_lang.compiler import compile_source
from chroma_lang.isa import encode_module
from chroma_lang import ChromaVM, ChromaKeyring, ChromaFreezeFrame, NodeIdentity, OwnerAuthority

BIN = sys.argv[3] if len(sys.argv) > 3 else './chroma_vm'
random.seed(int(sys.argv[1]) if len(sys.argv) > 1 else 5)
N = int(sys.argv[2]) if len(sys.argv) > 2 else 150
KR = json.load(open('run/keyring.json'))
OWNER_HD = OwnerAuthority.from_private_hex(json.load(open('run/owner_test_key.json'))['key_id'], json.load(open('run/owner_test_key.json'))['private_hex'])
pykr = ChromaKeyring.from_hex_json_dict(KR)
NK_PATHS = {'night-box': 'run/node_key_night.json', 'agy-junon': 'run/node_key_agy.json'}
IDENTS = {n: NodeIdentity.from_json_file(p, expected_node_id=n) for n, p in NK_PATHS.items()}
NOW = 1_797_805_000_000
from chroma_lang import NodePolicy
TAG = 'hd_pol'
# v0.3.8: HOP is deny-by-default, so this harness gives both VMs the same hop-only destination policy
HOP_POL = {n: NodePolicy(n, allowed_commands={}, allowed_hop_targets=('night-box', 'agy-junon')) for n in ('night-box', 'agy-junon')}
for _n, _p in HOP_POL.items():
    open('/tmp/%s_%s.json' % (TAG, _n), 'w').write(json.dumps(_p.to_dict()))
DATA = ['colored-nomad-etapa2-sync-ok', 'hello world', 'audit log status ok', 'checkpoint state_sha256 ok', 'relatório ok',
        'x', 'Ação concluída', 'verify done 2026-12-21', 'safe payload benign message']

def prog(i):
    d = random.choice(DATA)
    hops = random.choice([1, 2, 3])
    lines = ['program hd_%d {' % i,
             '  @cap l = scope("/srv/chroma") node("night-box") allow("python3", "verify_lnx") boil(%d)' % random.choice([64, 128, 512]),
             '  @cap w = scope("C:/b") node("agy-junon") allow("python3", "verify_win") boil(%d)' % random.choice([64, 128, 512]),
             '  #data raw = "%s"' % d,
             '  #data clean = endorse(raw, max_bpb=6.5)',
             '  ?gate h = belief("channel_healthy", f_true=0.75, f_false=0.30, c_min=0.65)',
             '  ?gate v = belief("security_veto", f_true=0.75, f_false=0.30, c_min=0.65)',
             '  ?gate ok = h and not v',
             '  when ?ok {', '    FALSE     -> restart @PHASE2', '    UNDEFINED -> escalate @S5("incerto")', '  }']
    node = 'night-box'
    for hpi in range(hops):
        if node == 'night-box':
            lines += ['  hop @agy-junon using @w', '  #data w%d = !exec(@w, ["verify_win", "--"], clean)' % hpi,
                      '  remember("m%d", w%d, w_pos=3.0)' % (hpi, hpi), '  #data clean = endorse(w%d, max_bpb=6.5)' % hpi]
            node = 'agy-junon'
        else:
            lines += ['  hop @night-box using @l', '  #data l%d = !exec(@l, ["verify_lnx", "--"], clean)' % hpi,
                      '  #data clean = endorse(l%d, max_bpb=6.5)' % hpi]
            node = 'night-box'
    lines += ['  halt clean', '}']
    return '\n'.join(lines)

def beliefs():
    veto = random.choice(['FALSE', 'FALSE', 'FALSE', None, 'TRUE'])
    b = {'channel_healthy': [random.choice([0.92, 0.5, 0.8]), random.choice([0.85, 0.3, 0.9])]}
    if veto: b['security_veto'] = veto
    return b

def py_leg(node, bel, frame=None, raw=None, tok=None, boil=512):
    sp = Path('/tmp/hd_seen_py.json')
    if sp.exists(): sp.unlink()
    vm = ChromaVM(node, keyring=pykr, node_identity=IDENTS[node], boil_budget_steps=boil, local_policy=HOP_POL[node], beliefs={k: (tuple(v) if isinstance(v, list) else v) for k, v in bel.items()}, replay_store_path=sp)
    try:
        r = vm.run(raw, boil_steps=boil, now_ms=NOW) if frame is None else vm.thaw_and_resume(frame, s5_unlock_token=tok, now_ms=NOW)
    except Exception as e:
        return {'status': 'RAISED', 'msg': str(e)}, None, vm
    return summ(r), r.freeze_frame.to_dict() if r.freeze_frame else None, vm

def summ(r):
    return {'status': r.status.value, 'pc': r.pc, 'boil': r.boil_remaining, 'state': r.state_sha256,
            'ret': r.return_value.to_wire_dict() if r.return_value else None, 'err': r.error_code}

def c_leg(node, bel, tag, frame=None, raw=None, tok=None, boil=512):
    Path('/tmp/hd_bel.json').write_text(json.dumps(bel))
    args = [BIN, '--node', node, '--policy', '/tmp/hd_pol_%s.json' % node, '--node-key', NK_PATHS[node], '--keyring', 'run/keyring.json', '--boil', str(boil), '--beliefs', '/tmp/hd_bel.json', '--now-ms', str(NOW),
            '--out', '/tmp/hd_out.json', '--frame-out', '/tmp/hd_frame.json']
    if Path('/tmp/hd_frame.json').exists(): Path('/tmp/hd_frame.json').unlink()
    if frame is None:
        Path('/tmp/hd.chrm').write_bytes(raw); args = [BIN, 'run', '--in', '/tmp/hd.chrm'] + args[1:]
    else:
        spc = Path('/tmp/hd_seen_c.json')
        if spc.exists(): spc.unlink()
        Path('/tmp/hd_in.json').write_text(json.dumps(frame, ensure_ascii=False)); args = [BIN, 'thaw', '--frame', '/tmp/hd_in.json', '--seen', str(spc)] + args[1:]
    if tok: Path('/tmp/hd_tok.json').write_text(json.dumps(tok)); args += ['--s5-token', '/tmp/hd_tok.json']
    q = subprocess.run(args, capture_output=True, text=True)
    d = json.loads(Path('/tmp/hd_out.json').read_text())
    if d.get('raised'): return {'status': 'RAISED', 'msg': d['raised_msg']}, None
    fr = json.loads(Path('/tmp/hd_frame.json').read_text()) if Path('/tmp/hd_frame.json').exists() else None
    return {'status': d['status'], 'pc': d['pc'], 'boil': d['boil_remaining'], 'state': d['state_sha256'], 'ret': d['return_value'], 'err': d['error_code']}, fr

def body(fr):
    if fr is None: return None
    return {k: v for k, v in fr.items() if k not in ('frame_id', 'content_sha256', 'node_sig')}

mm = 0; legs = 0; stats = {}; hops_done = 0
for i in range(N):
    try:
        mod = compile_source(prog(i))
    except Exception as e:
        print('compile fail', e); continue
    raw = encode_module(mod)
    bel_n, bel_a = beliefs(), beliefs()
    frame = None; node = 'night-box'; rawin = raw; tok = None
    for leg in range(6):
        bel = bel_n if node == 'night-box' else bel_a
        ps, pfr, pvm = py_leg(node, bel, frame, rawin, tok)
        cs, cfr = c_leg(node, bel, 'x', frame, rawin, tok)
        legs += 1
        stats[ps['status']] = stats.get(ps['status'], 0) + 1
        if ps != cs or body(pfr) != body(cfr):
            if mm < 1 and pfr and cfr: print({k: (pfr[k], cfr[k]) for k in pfr if pfr[k] != cfr.get(k)})
            mm += 1
            if mm <= 4: print('MISMATCH prog', i, 'leg', leg, '\n py', ps, '\n c ', cs, '\n frames eq', body(pfr) == body(cfr))
            break
        if ps['status'] == 'S5_ESCALATED' and tok is None and random.random() < 0.7:
            tok = OWNER_HD.approve_s5_unlock(ChromaFreezeFrame.from_dict(pfr), now_ms=NOW - 10)
            frame = pfr; rawin = None
            continue
        tok = None
        if ps['status'] != 'HOP_OUT':
            break
        hops_done += 1
        frame = cfr if leg % 2 == 0 else pfr   # alternate which implementation produced the frame
        node = frame['target_node']; rawin = None
print(f'programs {N}, legs compared {legs}, hop transitions {hops_done}, mismatches {mm}, status histogram {stats}')
sys.exit(1 if mm else 0)
