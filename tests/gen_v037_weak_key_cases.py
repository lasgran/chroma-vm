#!/usr/bin/env python3
"""Gera tests/v037_weak_key_cases.json (casos compartilhados pelas VMs Python e C, v0.3.7).
Os valores de y de ordem pequena sao derivados aqui por aritmetica de curva, sem lista copiada."""
import json, random
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

P = 2**255 - 19
d = (-121665 * pow(121666, P - 2, P)) % P

def x2_of(y): return (y * y - 1) * pow(d * y * y + 1, P - 2, P) % P
def is_sq(a): return a == 0 or pow(a, (P - 1) // 2, P) == 1
def sqrt_mod(a):
    if a == 0: return 0
    x = pow(a, (P + 3) // 8, P)
    if (x * x - a) % P: x = x * pow(2, (P - 1) // 4, P) % P
    return x if (x * x - a) % P == 0 else None
def add(p, q):
    x1, y1 = p; x2, y2 = q
    t = d * x1 * x2 * y1 * y2 % P
    return ((x1 * y2 + y1 * x2) * pow(1 + t, P - 2, P) % P, (y1 * y2 + x1 * x2) * pow(1 - t, P - 2, P) % P)
def mul(k, p):
    r = (0, 1)
    while k:
        if k & 1: r = add(r, p)
        p = add(p, p); k >>= 1
    return r
def order_if_small(p):
    for o in (1, 2, 4, 8):
        if mul(o, p) == (0, 1): return o
    return None

# torcao: identidade e ordem 2 (x=0, y=+-1); ordem 4 (y=0, x^2=-1); ordem 8 ([2]P de ordem 4 => x^2=-y^2)
tors = [(0, 1), (0, P - 1)]
sx = sqrt_mod(P - 1); tors += [(sx, 0), (P - sx, 0)]
disc = sqrt_mod((1 + d) % P)
for sg in (1, -1):
    y2 = (-1 + sg * disc) * pow(d, P - 2, P) % P
    y = sqrt_mod(y2)
    if y is None: continue
    for yy in {y, P - y}:
        x = sqrt_mod(x2_of(yy))
        if x is None: continue
        tors += [(x, yy), (P - x, yy)]
tors = sorted(set(tors))
assert len(tors) == 8 and all(order_if_small(p) for p in tors), tors
small_y = sorted({y for _, y in tors})
assert len(small_y) == 5
orders = {y: sorted({order_if_small(p) for p in tors if p[1] == y}) for y in small_y}

def enc(y, sign): return (y | (sign << 255)).to_bytes(32, "little").hex()

BASE_NODE = "87d4d0250a776200b521f44277e20f98187f85ec1bcf5309a312a29414ae0832"
BASE_AGY = "198584e7dc65c467b5868ef2643e6748bca555ee305ec0c6e93e3b5054e97600"
BASE_OWNER = "e817206d5ee02b3269cec6a2638f0d997bf766c518e48bf0d2e9abe2cf96a15b"

def keyring(node=BASE_NODE, owner=BASE_OWNER, extra_nodes=None, revoked=None, legacy=None):
    kr = {"node_public_keys": {"night-box": {"k1": node}, "agy-junon": {"k1": BASE_AGY}},
          "owner_public_keys": {"owner-k1": owner}, "revoked": list(revoked or [])}
    if extra_nodes: kr["node_public_keys"].update(extra_nodes)
    if legacy: kr["keys"] = legacy
    return kr

cases = []
def add_case(cid, group, doc, expect, code=None, raw=None):
    c = {"id": cid, "group": group, "expect": expect}
    if raw is not None: c["raw"] = raw
    else: c["doc"] = doc
    if code: c["code"] = code
    cases.append(c)

# 1) todas as codificacoes de ordem pequena, dois bits de sinal, no e dono
for y in small_y:
    for s in (0, 1):
        h = enc(y, s)
        tag = f"y{small_y.index(y)}_s{s}"
        add_case(f"small_node_{tag}", "small_order", keyring(node=h), "refuse", "KEYRING_LOAD_ERROR:WEAK_PUBLIC_KEY:night-box:k1")
        add_case(f"small_owner_{tag}", "small_order", keyring(owner=h), "refuse", "KEYRING_LOAD_ERROR:WEAK_PUBLIC_KEY:owner:owner-k1")
# 1b) ordem pequena com maiusculas e com espacos (bytes.fromhex aceita espaco)
h = enc(1, 1)
add_case("small_node_upper_hex", "small_order", keyring(node=h.upper()), "refuse", "KEYRING_LOAD_ERROR:WEAK_PUBLIC_KEY:night-box:k1")
add_case("small_owner_spaced_hex", "small_order", keyring(owner=" ".join(h[i:i+2] for i in range(0, 64, 2))), "refuse", "KEYRING_LOAD_ERROR:WEAK_PUBLIC_KEY:owner:owner-k1")
# 1c) chave nao usada (outro no) e chave revogada
add_case("small_unused_node", "small_order_unused_revoked", keyring(extra_nodes={"spare-node": {"k9": enc(0, 0)}}), "refuse", "KEYRING_LOAD_ERROR:WEAK_PUBLIC_KEY:spare-node:k9")
add_case("small_unused_kid", "small_order_unused_revoked", keyring(extra_nodes={"night-box": {"k1": BASE_NODE, "old": enc(P - 1, 1)}}), "refuse", "KEYRING_LOAD_ERROR:WEAK_PUBLIC_KEY:night-box:old")
add_case("small_revoked_node", "small_order_unused_revoked", keyring(node=enc(small_y[2], 0), revoked=["night-box:k1"]), "refuse", "KEYRING_LOAD_ERROR:WEAK_PUBLIC_KEY:night-box:k1")
add_case("small_revoked_owner", "small_order_unused_revoked", keyring(owner=enc(1, 0), revoked=["owner:owner-k1"]), "refuse", "KEYRING_LOAD_ERROR:WEAK_PUBLIC_KEY:owner:owner-k1")
add_case("small_revoked_owner_s5", "small_order_unused_revoked", keyring(owner=enc(1, 0), revoked=["owner-s5:owner-k1"]), "refuse", "KEYRING_LOAD_ERROR:WEAK_PUBLIC_KEY:owner:owner-k1")
add_case("small_unused_owner_kid", "small_order_unused_revoked", {"node_public_keys": {"night-box": {"k1": BASE_NODE}}, "owner_public_keys": {"owner-k1": BASE_OWNER, "owner-old": enc(small_y[3], 1)}, "revoked": []}, "refuse", "KEYRING_LOAD_ERROR:WEAK_PUBLIC_KEY:owner:owner-old")

# 2) nao canonicas: y = p .. p+18, dois bits de sinal, no e dono
for k in range(19):
    for s in (0, 1):
        h = enc(P + k, s)
        add_case(f"noncanon_node_p{k}_s{s}", "noncanonical", keyring(node=h), "refuse", "KEYRING_LOAD_ERROR:WEAK_PUBLIC_KEY:night-box:k1")
        add_case(f"noncanon_owner_p{k}_s{s}", "noncanonical", keyring(owner=h), "refuse", "KEYRING_LOAD_ERROR:WEAK_PUBLIC_KEY:owner:owner-k1")
add_case("noncanon_unused_node", "noncanonical", keyring(extra_nodes={"spare-node": {"k9": enc(P + 5, 1)}}), "refuse", "KEYRING_LOAD_ERROR:WEAK_PUBLIC_KEY:spare-node:k9")

# 3) quase-iguais: vizinhos dos y de ordem pequena; p-2 (maior y canonico perto de p); chaves validas com bit de sinal 1
for y in small_y:
    for dz in (-1, 1):
        z = y + dz
        if z < 0 or z >= P or z in small_y: continue
        for s in (0, 1):
            add_case(f"near_node_y{small_y.index(y)}{'m' if dz < 0 else 'p'}1_s{s}", "near_miss", keyring(node=enc(z, s)), "accept")
add_case("near_node_p_minus_2_s0", "near_miss", keyring(node=enc(P - 2, 0)), "accept")
add_case("near_owner_p_minus_2_s1", "near_miss", keyring(owner=enc(P - 2, 1)), "accept")

# 4) 32 bytes que nao sao ponto da curva (y < p, x^2 nao quadrado): comportamento atual mantido = aceito no load
npnt = [y for y in range(0, 2000) if y not in small_y and not is_sq(x2_of(y))][:6]
for i, y in enumerate(npnt):
    for s in (0, 1):
        add_case(f"nonpoint_node_{i}_s{s}", "not_a_curve_point", keyring(node=enc(y, s)), "accept")
add_case("nonpoint_owner_0_s0", "not_a_curve_point", keyring(owner=enc(npnt[0], 0)), "accept")

# 5) muitas chaves normais geradas, devem ser aceitas
rng = random.Random(370037)
sign_bits = {0: 0, 1: 0}
for i in range(300):
    seed = rng.getrandbits(256).to_bytes(32, "big")
    pk = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    sign_bits[pk[31] >> 7] += 1
    if i % 2 == 0:
        add_case(f"normal_node_{i}", "normal", keyring(node=pk.hex()), "accept")
    else:
        add_case(f"normal_owner_{i}", "normal", keyring(owner=pk.hex()), "accept")
add_case("normal_base_keyring", "normal", keyring(), "accept")
add_case("normal_with_legacy_hmac", "normal", keyring(legacy={"night-box": {"h1": "00" * 32}}), "accept")
add_case("legacy_flat_not_affected", "normal", {"night-box": {"h1": "01" + "00" * 31}}, "accept")
add_case("legacy_hmac_value_equal_to_identity_encoding", "normal", keyring(legacy={"night-box": {"h1": "01" + "00" * 31}}), "accept")

# 6) precedencia: erro anterior vence a chave fraca; saida igual nas duas VMs
add_case("prec_bad_hex_before_weak", "precedence", {"node_public_keys": {"night-box": {"k1": enc(1, 0), "k2": "zz"}}, "owner_public_keys": {}, "revoked": []}, "refuse", "KEYRING_LOAD_ERROR:BAD_PUBLIC_KEY_HEX:night-box:k2")
add_case("prec_bad_type_before_weak", "precedence", {"node_public_keys": {"night-box": {"k1": enc(1, 0)}}, "owner_public_keys": [], "revoked": []}, "refuse", "KEYRING_LOAD_ERROR:BAD_FIELD_TYPE")
add_case("prec_bad_revoked_before_weak", "precedence", keyring(node=enc(1, 0), revoked=["bad"]), "refuse", None)
add_case("prec_legacy_bad_before_weak", "precedence", keyring(node=enc(1, 0), legacy={"night-box": {"h1": "xyz"}}), "refuse", "KEYRING_LOAD_ERROR:BAD_LEGACY_KEY_HEX:night-box:h1")
add_case("prec_node_before_owner", "precedence", keyring(node=enc(1, 0), owner=enc(0, 0)), "refuse", "KEYRING_LOAD_ERROR:WEAK_PUBLIC_KEY:night-box:k1")
add_case("prec_json_order_nodes", "precedence", {"node_public_keys": {"zz-node": {"k1": enc(0, 0)}, "aa-node": {"k1": enc(1, 0)}}, "owner_public_keys": {}, "revoked": []}, "refuse", "KEYRING_LOAD_ERROR:WEAK_PUBLIC_KEY:zz-node:k1")
add_case("prec_duplicate_key_last_wins_weak", "precedence", None, "refuse", "KEYRING_LOAD_ERROR:WEAK_PUBLIC_KEY:night-box:k1",
         raw='{"node_public_keys": {"night-box": {"k1": "%s", "k1": "%s"}}, "owner_public_keys": {}, "revoked": []}' % (BASE_NODE, enc(1, 0)))
add_case("prec_duplicate_key_last_wins_good", "precedence", None, "accept",
         raw='{"node_public_keys": {"night-box": {"k1": "%s", "k1": "%s"}}, "owner_public_keys": {}, "revoked": []}' % (enc(1, 0), BASE_NODE))

out = {
    "about": "CHROMA v0.3.7 weak Ed25519 public key cases, shared by the Python and C VMs. expect=refuse: keyring load fails, exit 2, stderr ends with code (when given). expect=accept: keyring loads (run proceeds).",
    "small_order_points": [{"x": f"{x:064x}", "y": f"{y:064x}", "order": order_if_small((x, y))} for x, y in tors],
    "small_order_y_little_endian": [y.to_bytes(32, "little").hex() for y in small_y],
    "small_order_y_orders": {y.to_bytes(32, "little").hex(): orders[y] for y in small_y},
    "normal_sign_bit_counts": sign_bits,
    "cases": cases,
}
Path(__file__).with_name("v037_weak_key_cases.json").write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
from collections import Counter
print(len(cases), Counter(c["group"] for c in cases), Counter(c["expect"] for c in cases), sign_bits)
print(out["small_order_y_little_endian"], out["small_order_y_orders"])
