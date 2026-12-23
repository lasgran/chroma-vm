#!/usr/bin/env python3
"""DTN envelope test: C99 v0.2 FreezeFrame -> dtn_hop.send_hop_over_dtn (signed channel envelope) ->
dtn_hop.recv_and_resume_hops_from_dtn on the Python peer VM -> reply frame back over DTN -> C99 resumes.
Runs in dtn_lab/bridge (copy of the channel module, identical SHA-256 to junon's channel/)."""
import json, sys, shutil, subprocess
from pathlib import Path
ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from chroma_lang import ChromaVM, ChromaKeyring, ChromaFreezeFrame, NodeIdentity, VMStatus, NodePolicy
from chroma_lang.compiler import compile_source
from chroma_lang import dtn_hop

BRIDGE = ROOT / 'dtn_lab' / 'bridge'
sys.path.insert(0, str(BRIDGE / 'channel'))
import night_agy_channel as ch
print('channel module:', ch.CHANNEL_VERSION)
for f in ('night-outbox.jsonl', 'agy-outbox.jsonl'):
    if (BRIDGE / f).exists(): (BRIDGE / f).unlink()
# reset per-node channel state (SimHash thread history) so the test is repeatable
for f in ('night-box-channel-state.json', 'agy-junon-channel-state.json'):
    if (BRIDGE / 'channel' / f).exists(): (BRIDGE / 'channel' / f).unlink()

krd = json.loads((ROOT / 'c_vm/run/keyring.json').read_text())
ckr = ChromaKeyring.from_hex_json_dict(krd)
pol_a = NodePolicy.load(ROOT / 'c_vm/run/policy_agy.json', expected_node_id='agy-junon')
pol_n = NodePolicy.load(ROOT / 'c_vm/run/policy_night.json', expected_node_id='night-box')
dkr = ch.NodeKeyring.generate_ephemeral(('night-box', 'agy-junon'))
NOW = 1_797_805_000_000
src = (ROOT / 'demo_bios_hop.py').read_text().split('AUDIT_SYNC_CHROMA = """')[1].split('"""')[0]
mod = compile_source(src)
CVM = str(ROOT / 'c_vm/chroma_vm')

# Leg 1: C99 night-box
subprocess.run([CVM, 'run', '--node', 'night-box', '--node-key', str(ROOT / 'c_vm/run/node_key_night.json'), '--in', str(ROOT / 'c_vm/run/audit_sync_v01.chrm'), '--keyring', str(ROOT / 'c_vm/run/keyring.json'), '--policy', str(ROOT / 'c_vm/run/policy_night.json'),
                '--boil', '128', '--beliefs', str(ROOT / 'c_vm/run/beliefs_night.json'), '--now-ms', str(NOW),
                '--frame-out', str(ROOT / 'c_vm/run/dtn_leg1_c.json')], check=True, capture_output=True)
leg1 = json.loads((ROOT / 'c_vm/run/dtn_leg1_c.json').read_text())
env1 = dtn_hop.send_hop_over_dtn(bridge_dir=BRIDGE, source_node='night-box', thread_id='chroma-v02-real-hop', frame=ChromaFreezeFrame.from_dict(leg1),
                                channel_keyring=dkr, now_ms=NOW + 5)
print('leg1 C99 frame', leg1['schema'], 'pc', leg1['pc'], '-> DTN envelope', env1.get('bundle_id'), 'kind', env1.get('kind'))

# Leg 2: Python agy-junon receives from DTN and resumes
mem = []
dtn_seen_a = ROOT / 'c_vm/run/dtn_seen_agy.json'
if dtn_seen_a.exists(): dtn_seen_a.unlink()
nk_agy = NodeIdentity.from_json_file(ROOT / 'c_vm/run/node_key_agy.json', expected_node_id='agy-junon')
vm_win = ChromaVM('agy-junon', keyring=ckr, node_identity=nk_agy, boil_budget_steps=128, beliefs={'channel_healthy': (0.95, 0.88), 'security_veto': 'FALSE'},
                  replay_store_path=dtn_seen_a, local_policy=pol_a,
                  remember_handler=lambda i, s, w: mem.append({'item_id': i, 'summary': s, 'w_pos': w}))
res2 = dtn_hop.recv_and_resume_hops_from_dtn(bridge_dir=BRIDGE, vm=vm_win, channel_keyring=dkr, now_ms=NOW + 40)
assert len(res2) == 1, res2
bid2, r2 = res2[0]
print('leg2 Python agy-junon via DTN:', r2.status.value, 'pc', r2.pc, 'boil', r2.boil_remaining, 'state', r2.state_sha256)
print('  exec_log', vm_win.exec_log, 'memory_log', mem)
assert r2.status == VMStatus.HOP_OUT and r2.freeze_frame is not None
env2 = dtn_hop.send_hop_over_dtn(bridge_dir=BRIDGE, source_node='agy-junon', thread_id='chroma-v02-real-hop', frame=r2.freeze_frame,
                                channel_keyring=dkr, in_reply_to=bid2, now_ms=NOW + 45)
print('leg2 reply -> DTN envelope', env2.get('bundle_id'), 'kind', env2.get('kind'))

# Leg 3: verify envelope on C side via Python channel reader, then C99 night-box thaws the extracted frame
chan = ch.Channel(bridge_dir=BRIDGE, node_id='night-box', keyring=dkr, require_signature=True)
peer = chan.read_peer(path=BRIDGE / 'agy-outbox.jsonl', now_ms=NOW + 85, keyring=dkr, require_signature=True)
ok_ids = {str(r['bundle_id']) for r in peer.get('results', []) if r.get('valid') and r.get('accepted', True)}
frames = []
for line in (BRIDGE / 'agy-outbox.jsonl').read_text().splitlines():
    e = json.loads(line)
    if str(e.get('bundle_id')) in ok_ids and e.get('kind') == 'chroma_hop_v02':
        frames.append(e['payload']['chroma_frame'])
assert len(frames) == 1
(ROOT / 'c_vm/run/dtn_leg2_from_envelope.json').write_text(json.dumps(frames[0], ensure_ascii=False))
dtn_seen_n = ROOT / 'c_vm/run/dtn_seen_night.json'
if dtn_seen_n.exists(): dtn_seen_n.unlink()
subprocess.run([CVM, 'thaw', '--node', 'night-box', '--node-key', str(ROOT / 'c_vm/run/node_key_night.json'), '--frame', str(ROOT / 'c_vm/run/dtn_leg2_from_envelope.json'), '--keyring', str(ROOT / 'c_vm/run/keyring.json'), '--policy', str(ROOT / 'c_vm/run/policy_night.json'), '--seen', str(dtn_seen_n),
                '--boil', '128', '--beliefs', str(ROOT / 'c_vm/run/beliefs_night.json'), '--now-ms', str(NOW + 85),
                '--out', str(ROOT / 'c_vm/run/dtn_leg3_c_res.json')], check=True, capture_output=True)
r3 = json.loads((ROOT / 'c_vm/run/dtn_leg3_c_res.json').read_text())
print('leg3 C99 night-box from DTN envelope:', r3['status'], 'pc', r3['pc'], 'boil', r3['boil_remaining'], 'state', r3['state_sha256'], 'ret', r3['return_value']['payload'])

# Tamper test: modify the frame inside the envelope -> channel signature must reject
lines = (BRIDGE / 'night-outbox.jsonl').read_text().splitlines()
e = json.loads(lines[0]); e['payload']['chroma_frame']['boil_remaining'] = 999999
tamper = BRIDGE / 'tampered-night-outbox.jsonl'; tamper.write_text(json.dumps(e) + '\n')
chan2 = ch.Channel(bridge_dir=BRIDGE, node_id='agy-junon', keyring=dkr, require_signature=True)
tp = chan2.read_peer(path=tamper, now_ms=NOW + 40, keyring=dkr, require_signature=True)
valid = [r for r in tp.get('results', []) if r.get('valid')]
print('tampered envelope accepted?', bool(valid), '| reasons:', [r.get('reason') or r.get('status') for r in tp.get('results', [])])

ok = (r2.pc, r2.boil_remaining) == (104, 96) and (r3['pc'], r3['boil_remaining']) == (118, 90) and r3['status'] == 'HALTED' and r3['return_value']['payload'] == 'ok:night-box:verify_lnx(--,ok:agy-junon:verify_win(--,colored-nomad-etapa2-sync-ok))' and leg1['schema'] == 'chroma-freeze-frame/0.3' and not valid
print('DTN ENVELOPE TEST', 'PASS' if ok else 'FAIL')
sys.exit(0 if ok else 1)
