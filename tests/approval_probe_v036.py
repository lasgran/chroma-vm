#!/usr/bin/env python3
"""Does a malformed --exec-approval file or a wrong-typed keyring field ever make the C VM run an
EXEC that needs owner approval? Builds one program whose EXEC needs owner approval (validator owner_only,
allow_owner_approval true, program not trusted), runs it without approval, with a valid approval, and with
malformed approval files / wrong-typed keyring fields. usage: approval_probe.py <chroma-root> <label>"""
import copy, hashlib, json, subprocess, sys, tempfile
from pathlib import Path
R = Path(sys.argv[1]).resolve(); label = sys.argv[2]
sys.path.insert(0, str(R)); sys.path.insert(0, str(R / 'tests'))
from chroma_lang.isa import CONST_EXEC_CMD_JSON, CONST_UTF8_STR, ChromaModule, Opcode, encode_module
from chroma_lang.owner import OwnerAuthority
from chroma_lang.vm import build_node_identities
import chroma_lang
T_NOW = 1798000000000
node = 'night-box'
td = Path(tempfile.mkdtemp(prefix='appr_'))
scope = td / 'scope'; scope.mkdir(); (scope / 'ok').write_text('ok')
tpl = ['verify_lnx', '--', 'ok']; arg = 'ok'
consts = [(CONST_EXEC_CMD_JSON, tpl), (CONST_UTF8_STR, arg)]
code = bytes([Opcode.LOAD_CAP, 0, 0, Opcode.PUSH_DATA, 1, 0, Opcode.ENDORSE, 0x60, 0xEA, Opcode.EXEC, 0, 0, 1, Opcode.HALT])
mod = ChromaModule(program_id='prog_appr', const_pool=consts,
    cap_pool=[{'name': 'c0', 'node': node, 'fs_scope': [str(scope)], 'cmd_allowlist': ['verify_lnx'], 'boil_steps': 64}], code=code)
raw = encode_module(mod); bc = hashlib.sha256(raw).hexdigest()
kr, idents = build_node_identities((node,))
owner = OwnerAuthority.generate('owner-k1')
krd = {**kr.to_hex_json_dict(), 'owner_public_keys': {owner.key_id: owner.public_key_hex()}}
pol = {'schema': 'chroma-node-policy/0.3.3', 'node_id': node, 'default': 'deny',
       'allowed_commands': {'verify_lnx': {'arg_validators': ['owner_only'], 'arg_provenances': [['const_data']], 'max_args': 1,
                                           'allow_owner_approval': True, 'allow_command_launcher': False}},
       'allowed_fs_scopes': [str(scope)], 'allowed_hop_targets': [], 'allow_remember': True, 'trusted_program_ids': []}
argv_final = ['verify_lnx', '--', str(scope / 'ok'), str(scope / 'ok')]
tok = owner.approve_exec(program_id=mod.program_id, bytecode_sha256=bc, target_node=node, argv=argv_final, now_ms=T_NOW, ttl_ms=60000, nonce='n-appr')
(td / 'in.chrm').write_bytes(raw)
(td / 'pol.json').write_text(json.dumps(pol))
(td / 'nk.json').write_text(json.dumps(idents[node].to_private_dict()))
def w(name, obj):
    p = td / name; p.write_text(json.dumps(obj)); return str(p)
krp = w('kr.json', krd)
approvals = {
 'none': None,
 'valid_object': tok,
 'valid_list': [tok],
 'list_with_valid_and_int': [tok, 1],
 'empty_list': [],
 'list_int': [1],
 'list_str': ['x'],
 'null': None,
 'int': 5,
 'str': 'str',
 'true': True,
 'empty_str': '',
}
keyrings = {
 'ok': krd,
 'node_public_keys=int': {**krd, 'node_public_keys': 5},
 'owner_public_keys=str': {**krd, 'owner_public_keys': 'str'},
 'owner_public_keys entry int': {**krd, 'owner_public_keys': {owner.key_id: 5}},
 'keys=list': {**krd, 'keys': [1]},
}
rows = []
seq = [0]
def run(vm, appr_file, kr_file):
    seq[0] += 1
    out = td / f'o{seq[0]}.json'
    cmd = (['python3', str(R / 'c_vm/py_node.py')] if vm == 'py' else [str(R / 'c_vm/chroma_vm')]) + [
        'run', '--node', node, '--in', str(td / 'in.chrm'), '--keyring', kr_file, '--node-key', str(td / 'nk.json'),
        '--policy', str(td / 'pol.json'), '--seen', str(td / f'seen{seq[0]}.json'), '--now-ms', str(T_NOW), '--out', str(out)]
    if appr_file: cmd += ['--exec-approval', appr_file]
    q = subprocess.run(cmd, capture_output=True, text=True, cwd=R, timeout=60)
    try: o = json.loads(out.read_text())
    except Exception: o = {}
    err = (q.stderr.strip().splitlines() or [''])[-1][:70]
    return {'rc': q.returncode, 'status': o.get('status'), 'error_code': o.get('error_code') or '', 'raised_msg': (o.get('raised_msg') or '')[:60], 'exec_log': o.get('exec_log'), 'stderr': err}
print(f'== {label} version {chroma_lang.__version__} root {R}')
for krname, krd2 in keyrings.items():
    krf = w(f'kr_{abs(hash(krname))}.json', krd2)
    for an, av in approvals.items():
        if krname != 'ok' and an not in ('none', 'valid_object', 'valid_list'): continue
        if an == 'none': af = None
        else:
            af = td / f'a_{an}.json'
            # 'null' approval handled by name
            af.write_text('null' if an == 'null' else json.dumps(av)); af = str(af)
        res = {vm: run(vm, af, krf) for vm in ('py', 'c')}
        rows.append({'keyring': krname, 'approval': an, **res})
        def fmt(r): return f"rc={r['rc']} {r['status']} {r['error_code'] or r['raised_msg']} exec={r['exec_log']} {r['stderr'] if r['rc'] not in (0,) else ''}"
        print(f"kr={krname:26} appr={an:24} PY {fmt(res['py'])}\n{'':60} C  {fmt(res['c'])}")
json.dump(rows, open(f'/tmp/v036/appr/approval_{label}.json', 'w'), indent=1)
