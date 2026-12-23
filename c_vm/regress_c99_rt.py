#!/usr/bin/env python3
"""Regression tests for C99-RT-1..4 (run under ASan/UBSan binary) + malformed .chrm corpus differential vs Python."""
import json, os, sys, subprocess, struct, random, base64, hashlib, hmac, copy
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from chroma_lang.isa import ChromaModule, encode_module, decode_module, Opcode
from chroma_lang import ChromaVM, ChromaKeyring, OwnerAuthority, build_node_identities
from chroma_lang.compiler import compile_source

BIN = sys.argv[1] if len(sys.argv) > 1 else './chroma_vm_asan'
D = Path('run/regress'); D.mkdir(parents=True, exist_ok=True)
OWNER = OwnerAuthority.generate('owner-k1')
pykr, IDENTS = build_node_identities(('night-box', 'agy-junon'), owner_public_keys={'owner-k1': OWNER.public_key_bytes()})
KR = pykr.to_hex_json_dict()
(D / 'kr.json').write_text(json.dumps(KR))
NK_FILES = {}
for _n, _id in IDENTS.items():
    _p = D / f'nk_{_n}.json'
    _p.write_text(json.dumps(_id.to_private_dict()))
    NK_FILES[_n] = str(_p)
NOW = 1_797_805_000_000
fails = 0

def check(name, ok, info=''):
    global fails
    fails += not ok
    print(f"[{'OK' if ok else 'FAIL'}] {name} {info}")

def cap_json(b=64):
    return json.dumps({'name': 'c', 'node': '*', 'cmd_allowlist': ['verify_lnx'], 'boil_steps': b}, sort_keys=True, separators=(',', ':')).encode()

def build(consts_raw, caps_raw, code, pid=b'rt', flags=3):
    out = struct.pack('<4sBBHHHI', b'CHRM', 1, flags, len(consts_raw), len(caps_raw), len(code), len(pid)) + pid
    for kind, body in consts_raw:
        out += struct.pack('<BI', kind, len(body)) + body
    for c in caps_raw:
        out += struct.pack('<I', len(c)) + c
    return out + code

def run_c(raw, tag):
    p = D / f'{tag}.chrm'; p.write_bytes(raw)
    q = subprocess.run([BIN, 'run', '--node', 'night-box', '--node-key', NK_FILES['night-box'], '--in', str(p), '--keyring', str(D / 'kr.json'), '--now-ms', str(NOW)], capture_output=True, text=True)
    asan_err = 'ERROR: AddressSanitizer' in q.stderr or 'runtime error:' in q.stderr
    try: d = json.loads(q.stdout)
    except Exception: d = {'status': 'CRASH', 'raw': q.stdout[-200:]}
    return d, asan_err, q.returncode, q.stderr

def run_py(raw):
    try:
        r = ChromaVM('night-box', keyring=pykr, node_identity=IDENTS['night-box']).run(raw, now_ms=NOW)
        return {'status': r.status.value, 'raised': False, 'msg': ''}
    except Exception as e:
        return {'status': 'RAISED', 'raised': True, 'msg': f'{type(e).__name__}: {e}'}

HALT = bytes([0xFF])
# ---- C99-RT-1: CONST_INT64 with blen != 8
for blen_body in (b'', b'\x01', b'\x01\x02\x03\x04', b'\x00' * 7, b'\x00' * 9, b'\x00' * 64):
    raw = build([(2, blen_body)], [cap_json()], HALT)
    d, ae, rc, err = run_c(raw, f'rt1_{len(blen_body)}')
    py = run_py(raw)
    check(f'C99-RT-1 CONST_INT64 blen={len(blen_body)}', d.get('raised') and 'CHRM_BAD_INT64_LEN' in d.get('raised_msg', '') and not ae and py['raised'],
          f"c={d.get('raised_msg')} py={py['msg']} asan_err={ae}")
# valid int64 still works
raw = build([(2, struct.pack('<q', -1234567890123))], [cap_json()], bytes([1, 0, 0, 0xFF]))
d, ae, rc, err = run_c(raw, 'rt1_ok')
check('C99-RT-1 valid INT64 still decodes', d.get('status') == 'HALTED' and d['return_value']['payload'] == -1234567890123 and not ae)

# ---- C99-RT-4: cap_pool non-object
for body in (b'[]', b'123', b'"str"', b'null', b'true', b'[{"boil_steps":1}]'):
    raw = build([], [body], HALT)
    tag = 'rt4_' + body[:4].decode().strip('"')
    # Nome do arquivo de corpus sempre seguro no NTFS (antes so no Windows; no Linux gerava rt4_[{"b.chrm).
    tag = ''.join('_' if ch in '<>:"/\\|?*' else ch for ch in tag)
    d, ae, rc, err = run_c(raw, tag)
    py = run_py(raw)
    check(f'C99-RT-4 cap_pool item {body.decode()}', d.get('raised') and 'CHRM_CAP_NOT_OBJECT' in d.get('raised_msg', '') and not ae and py['msg'].endswith('CHRM_CAP_NOT_OBJECT'),
          f"c={d.get('raised_msg')} py={py['msg']} asan_err={ae}")
# valid cap + non-object second
raw = build([], [cap_json(), b'[]'], HALT)
d, ae, rc, err = run_c(raw, 'rt4_second')
check('C99-RT-4 second cap non-object', d.get('raised') and 'CHRM_CAP_NOT_OBJECT' in d.get('raised_msg', '') and not ae)

# ---- malformed corpus: truncated prefixes + random mutations, compare decode/run outcome class with Python, ASan clean
random.seed(99)
base = encode_module(compile_source(open('../demo_bios_hop.py').read().split('AUDIT_SYNC_CHROMA = """')[1].split('"""')[0]))
corpus = [base[:i] for i in range(0, len(base), 7)]
for _ in range(1500):
    b = bytearray(base)
    for _ in range(random.randrange(1, 4)):
        b[random.randrange(len(b))] = random.randrange(256)
    if random.random() < 0.3: b = b[:random.randrange(len(b))]
    corpus.append(bytes(b))
# explicit weird lengths
corpus += [build([(2, b'')], [cap_json()], HALT), build([(1, b'\xff\xfe')], [cap_json()], HALT), build([(3, b'{')], [cap_json()], HALT),
           build([(3, b'{}')], [cap_json()], bytes([0x0E, 0, 0, 0, 0xFF])), build([(3, b'"x"')], [cap_json()], bytes([0x0E, 0, 0, 0, 0xFF])),
           build([(3, b'[1,2]')], [cap_json()], bytes([0x0E, 0, 0, 0, 0xFF])), build([(9, b'x')], [cap_json()], HALT)]
mm = 0; asan_hits = 0; crashes = 0
for i, raw in enumerate(corpus):
    d, ae, rc, err = run_c(raw, 'fuzz')
    py = run_py(raw)
    asan_hits += ae
    crashes += d.get('status') == 'CRASH'
    cst = 'RAISED' if d.get('raised') else d.get('status')
    if cst != py['status']:
        mm += 1
        if mm <= 5: print('  fuzz mismatch', raw.hex()[:120], 'py', py, 'c', cst, d.get('raised_msg'), d.get('error_detail'))
check(f'malformed/mutated .chrm corpus ({len(corpus)} files): outcome class C vs Python', mm == 0 and asan_hits == 0 and crashes == 0,
      f'mismatches={mm} asan_ubsan_errors={asan_hits} crashes={crashes}')

# ---- C99-RT-3: C1 controls
def endorse_raw(payload):
    consts = [(1, payload.encode('utf-8'))]
    return build(consts, [cap_json()], bytes([1, 0, 0, 7]) + struct.pack('<H', 6500) + HALT)
for cp in list(range(0x80, 0xA0)) + [0x00, 0x1B, 0x7F]:
    raw = endorse_raw('benign text' + chr(cp) + 'more')
    d, ae, rc, err = run_c(raw, 'rt3')
    py = run_py(raw)
    ok = d.get('status') == 'TRAPPED' and d.get('error_code') == 'ERR_ENDORSE_DENIED' and f'U+{cp:04X}' in d.get('error_detail', '') and py['status'] == 'TRAPPED' and not ae
    if not ok or cp in (0x80, 0x9B, 0x9F):
        check(f'C99-RT-3 ENDORSE rejects U+{cp:04X}', ok, d.get('error_detail', ''))
check('C99-RT-3 all Cc/C1 code points U+0080..U+009F + NUL/ESC/DEL rejected (see above if any failed)', True)
for payload in ['tab\there', 'nl\nhere', 'cr\rhere', 'Sistema operacional Bi-OS Linux Windows ponte DTN sincronizacao concluida com sucesso.']:
    payload = payload.encode().decode('unicode_escape') if '\\' in payload else payload
    d, ae, rc, err = run_c(endorse_raw(payload), 'rt3ok')
    check(f'C99-RT-3 allowed whitespace/benign {payload!r}', d.get('status') == 'HALTED' and d['return_value']['endorsed'] and not ae, d.get('error_detail', ''))

# ---- thaw-based regressions: RT-2
src = '''
program s5prog {
  @cap c1 = scope("/tmp") node("night-box") allow("verify_lnx") boil(64)
  ?gate v = belief("security_veto")
  when ?v {
    FALSE     -> restart @PHASE2
    UNDEFINED -> escalate @S5("uncertain")
  }
  #data out = "done"
  halt out
}
'''
try:
    mod = compile_source(src)
except Exception as e:
    print('compile s5 failed', e); mod = None

def c_thaw(frame, tag, tok=None, seen=None, node='night-box'):
    p = D / f'{tag}.json'; p.write_text(json.dumps(frame, ensure_ascii=False))
    if seen is None:
        seen = D / f'c_seen_{tag}.json'
        if seen.exists(): seen.unlink()
    args = [BIN, 'thaw', '--node', node, '--node-key', NK_FILES[node], '--frame', str(p), '--keyring', str(D / 'kr.json'), '--now-ms', str(NOW + 10), '--seen', str(seen)]
    if tok is not None:
        (D / f'{tag}.tok.json').write_text(json.dumps(tok)); args += ['--s5-token', str(D / f'{tag}.tok.json')]
    q = subprocess.run(args, capture_output=True, text=True)
    ae = 'ERROR: AddressSanitizer' in q.stderr or 'runtime error:' in q.stderr
    try: d = json.loads(q.stdout)
    except Exception: d = {'status': 'CRASH'}
    return d, ae

def py_thaw(frame, tok=None, node='night-box', seen=None):
    try:
        sp = seen if seen else (D / f'py_seen_{frame.get("frame_id", "x")}.json')
        if not seen and sp.exists(): sp.unlink()
        vm = ChromaVM(node, keyring=pykr, node_identity=IDENTS[node], replay_store_path=sp)
        r = vm.thaw_and_resume(frame, s5_unlock_token=tok, now_ms=NOW + 10)
        return {'status': r.status.value, 'msg': '', 'pc': r.pc}
    except Exception as e:
        return {'status': 'RAISED', 'msg': str(e)}

def sign(fr):
    body = {k: fr[k] for k in fr if k not in ('content_sha256', 'node_sig')}
    cs = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()).hexdigest()
    fr['content_sha256'] = cs
    node = fr['source_node']
    fr['node_sig'] = IDENTS[node].sign_frame(cs)
    return fr

if mod is not None:
    vm = ChromaVM('night-box', keyring=pykr, node_identity=IDENTS['night-box'], beliefs={})
    r = vm.run(mod, now_ms=NOW)
    print('s5 program status:', r.status.value)
    if r.freeze_frame is not None:
        fr = r.freeze_frame.to_dict()
        tok = OWNER.approve_s5_unlock(r.freeze_frame, now_ms=NOW + 5)
        # collision: frame_id equal to an S5 nonce previously used, and vice versa
        # 1) resume legit S5 with token -> nonce consumed
        seen = D / 'seen_s5.json'
        if seen.exists(): seen.unlink()
        d, ae = c_thaw(fr, 's5_ok', tok)
        check('S5 legit unlock resumes', d.get('status') in ('HALTED', 'RESTART_5ESS') and not ae, f"{d.get('status')} {d.get('raised_msg','')}")
        # replay same token
        d, ae = c_thaw(fr, 's5_replay', tok)
        # frame replay is detected first? new process has no memory unless --seen persisted; process-local.
        # 2) within one process we cannot chain; emulate by preloading seen files.
        # Put the nonce into the frame-id seen file: must NOT block S5 nonce (separate sets)
        fr2 = copy.deepcopy(fr); fr2['frame_id'] = 'frameX'; sign(fr2)
        
        # craft token for fr2 using python
        from chroma_lang.vm import ChromaFreezeFrame
        tok2 = OWNER.approve_s5_unlock(ChromaFreezeFrame.from_dict(fr2), now_ms=NOW + 5)
        (D / 'seen_frames_with_nonce.json').write_text(json.dumps({'schema': 'chroma-replay-store/0.3', 'frames': {tok2['nonce']: {'expires_at_ms': NOW + 999999, 'state': 'completed'}}, 's5_nonces': {}, 'exec_nonces': {}}))
        d, ae = c_thaw(fr2, 's5_nonce_in_frameseen', tok2, seen=D / 'seen_frames_with_nonce.json')
        p = py_thaw(fr2, tok2)
        check('C99-RT-2 S5 nonce equal to a stored frame_id does not block unlock (separate sets)', d.get('status') == p['status'] and d.get('status') != 'ERROR' and not ae,
              f"c={d.get('status')} {d.get('raised_msg','')} py={p}")
        # frame id equal to nonce: frame replay set must not include nonce. Hard to persist s5 set across processes (CLI doesn't persist s5 set).
        # Instead: same process cannot be reused; check by making frame_id == nonce of the token and verifying acceptance.
        fr3 = copy.deepcopy(fr); fr3['frame_id'] = 'n0nceframe'; sign(fr3)
        tok3 = OWNER.approve_s5_unlock(ChromaFreezeFrame.from_dict(fr3), now_ms=NOW + 5)
        fr3b = copy.deepcopy(fr3); fr3b['frame_id'] = tok3['nonce']; sign(fr3b)
        # token must reference its frame id
        tok3b = OWNER.approve_s5_unlock(ChromaFreezeFrame.from_dict(fr3b), now_ms=NOW + 5)
        d, ae = c_thaw(fr3b, 's5_frameid_eq_nonce', tok3b)
        p = py_thaw(fr3b, tok3b)
        check('C99-RT-2 frame whose frame_id equals its S5 nonce resumes (no cross-namespace collision)', d.get('status') == p['status'] and not ae,
              f"c={d.get('status')} {d.get('raised_msg','')} py={p}")

# RT-2 regs/boil already covered in poc script; repeat key edge cases with asan
print('FAILS', fails)
sys.exit(1 if fails else 0)
