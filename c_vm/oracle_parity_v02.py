#!/usr/bin/env python3
"""ENDORSE oracle parity: Python ppmc_windowed_endorse_evaluator vs C99 v0.2 on curated + random strings."""
import json, sys, random, subprocess, struct
from pathlib import Path
sys.path.insert(0, '..')
from chroma_lang.isa import ChromaModule, encode_module
from chroma_lang.ppmc_oracle import ppmc_windowed_endorse_evaluator
from chroma_lang.isa import ChromaValue, Color
BIN = sys.argv[1] if len(sys.argv) > 1 else './chroma_vm'
random.seed(7)
cases = ['', 'colored-nomad-etapa2-sync-ok', 'ok:agy-junon:verify_win(--,colored-nomad-etapa2-sync-ok)',
         'Sistema operacional Bi-OS Linux Windows ponte DTN sincronizacao concluida com sucesso.',
         'A' * 400 + 'Zx9qW4vB7nM2kL8pR5tY1uJ6hG3fD0sA9cE4wQ2xV8bN5mK7', 'benign\x1b[31m', 'nul\x00', 'csi\u009b31m',
         'c1\u0080', 'c1\u009f', 'del\x7f', 'zw\u200bb', 'AKIA123', 'ASIA123', 'ghp_abc', '-----BEGIN KEY', 'xoxp-1',
         '\uff21\uff2b\uff29\uff21xx', 'ｓｋ－abc', 'tab\tok', '\u00a0nbsp', 'emoji 😀😀', '\ufb01le', 'hello world safe payload']
cases = [c.encode().decode('unicode_escape') if '\\' in c else c for c in cases]
alph = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 .,:-_/çãé😀\u200b\u009b\x00\x1b\t\n'
for _ in range(400):
    cases.append(''.join(random.choice(alph) for _ in range(random.randrange(0, 300))))
for _ in range(100):
    cases.append(''.join(random.choice('abcdef0123456789ABCDEF+/') for _ in range(random.randrange(20, 200))) )
cap = {'name': 'c', 'node': '*', 'cmd_allowlist': ['verify_lnx'], 'boil_steps': 64}
bad = 0
for i, s in enumerate(cases):
    for mx in (6500, 2000, 9000):
        ok, bpb, msg = ppmc_windowed_endorse_evaluator('op', ChromaValue(Color.DATA, 'str', s), mx)
        mod = ChromaModule('op', 3, [(1, s)], [cap], bytes([1, 0, 0, 7]) + struct.pack('<H', mx) + b'\xff')
        Path('/tmp/orc.chrm').write_bytes(encode_module(mod))
        q = subprocess.run([BIN, 'run', '--node', 'night-box', '--in', '/tmp/orc.chrm', '--keyring', 'run/keyring.json', '--node-key', 'run/node_key_night.json'], capture_output=True, text=True)
        d = json.loads(q.stdout)
        c_ok = d['status'] == 'HALTED'
        if c_ok != ok:
            bad += 1
            if bad <= 5: print('MISMATCH', repr(s[:60]), mx, (ok, bpb, msg), d['status'], d['error_detail'])
        elif not ok and d['error_detail'] != f'{msg} (bpb_milli={bpb}, max={mx})':
            bad += 1
            if bad <= 5: print('DETAIL MISMATCH', repr(s[:60]), mx, (ok, bpb, msg), d['error_detail'])
        elif ok and (not d['return_value']['receipt_sha256'].startswith('v3:night-box:k1:%d:%d:' % (bpb, mx))):
            bad += 1
            if bad <= 5: print('RECEIPT BPB MISMATCH', repr(s[:60]), mx, bpb, d['return_value']['receipt_sha256'])
print(f'oracle cases {len(cases)} x 3 thresholds = {len(cases)*3}, mismatches {bad}')
sys.exit(1 if bad else 0)
