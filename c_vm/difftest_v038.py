#!/usr/bin/env python3
"""CHROMA v0.3.8 differential: random EXEC programs + policies + beliefs + owner approvals on Python VM vs C99 VM.
usage: difftest_v038.py SEED N [c_binary]   (run from anywhere; exit 1 on any divergence)"""
import json, os, random, subprocess, sys, tempfile, hashlib, collections
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from chroma_lang.compiler import compile_source
from chroma_lang.owner import OwnerAuthority
from chroma_lang.vm import build_node_identities, ChromaFreezeFrame

SEED, N = int(sys.argv[1]), int(sys.argv[2])
CBIN = sys.argv[3] if len(sys.argv) > 3 else str(ROOT / "c_vm" / "chroma_vm_asan")
NOW = 1_798_000_000_000
OWNER = OwnerAuthority.generate("owner-k1")
KR, IDENTS = build_node_identities(("night-box", "agy-junon"), owner_public_keys={"owner-k1": OWNER.public_key_bytes()})
TOP = Path(tempfile.mkdtemp(prefix="d038_")).resolve()
(TOP / "ok" / "sub").mkdir(parents=True)
(TOP / "cwd").mkdir()
S = TOP / "ok"
for n in ("a.txt", "b.txt", "sub/d.txt", "x"):
    (S / n).write_text(n + "\n")
(TOP / "secret.txt").write_text("segredo\n")
os.symlink(TOP / "secret.txt", S / "link")
os.symlink(S / "a.txt", S / "inlink")
(TOP / "kr.json").write_text(json.dumps(KR.to_hex_json_dict()))
for k, v in IDENTS.items():
    (TOP / f"nk_{k}.json").write_text(json.dumps(v.to_private_dict()))

CMDS = ["cat", "ls", "grep", "head", "tail", "sha256sum", "md5sum", "wc", "cut", "diff", "cmp", "test", "echo", "stat",
        "tr", "du", "realpath", "readlink", "basename", "uname", "pwd", "true", "sleep", "rm", "rm", "rm", "rm", "rmdir",
        "unlink", "find", "mv", "cp", "dd", "python3", "git", "mytool", "/bin/cat", "./rm", "CAT", "rm.exe", "cat.exe"]
FLAGS = ["-l", "-a", "-R", "-r", "-n", "-c", "-f", "-L", "-e", "-i", "-q", "-z", "-h", "-laR", "-rn", "-n5", "-A", "-B2", "-m",
         "-d", "-d,", "-f1", "-U", "-U3", "--file=a.txt", "--file=../secret.txt", "-ifa.txt", "-fx", "--recursive",
         "--", "-", "--x", "--output=b.txt", "-o", "-9", "-"]
WORDS = ["a.txt", "b.txt", "x", "sub", "sub/d.txt", "nope", "link", "inlink", "../secret.txt", "/etc/passwd", ".", "..",
         "5", "0", "-1", "abc", "sub/../a.txt", "a.txt/", "//x", "@S@/a.txt", "@S@", "@S@/../secret.txt", "~", "*.txt", "é.txt"]

def esc(s):
    return json.dumps(s, ensure_ascii=False)

def gen(i):
    r = random.Random(SEED * 1_000_003 + i)
    d = TOP / f"c{i}"
    d.mkdir()
    ncalls = r.choice([1, 1, 1, 2])
    hop = r.random() < 0.12
    focus = r.random() < 0.5  # half the cases: well-formed destructive/file calls that reach signature, hash and budget checks
    if focus:
        hop = r.random() < 0.25
        ncalls = r.choice([1, 1, 2, 2])
    calls, lines = [], []
    cmd0 = r.choice(CMDS)
    for k in range(ncalls):
        cmd = cmd0 if r.random() < 0.8 else r.choice(CMDS)
        if focus:
            cmd = r.choice(["rm", "rm", "rm", "cat", "grep", "mytool", "git"])
        toks = [cmd]
        if cmd == "rm" and r.random() < 0.7:
            toks += ["--"] if r.random() < 0.8 else []
            toks += [r.choice(["a.txt", "b.txt", "sub/d.txt", "@S@/a.txt", "link", "inlink", "x", "nope", "sub"])]
            if r.random() < 0.08:
                toks += [r.choice(WORDS)]
        else:
            for _ in range(r.choice([0, 0, 1, 1, 2])):
                toks.append(r.choice(FLAGS))
            for _ in range(r.choice([0, 1, 1, 2])):
                toks.append(r.choice(WORDS))
        toks = [t.replace("@S@", str(S)) for t in toks]
        data = None
        if focus:
            f = r.choice(["a.txt", "b.txt", "sub/d.txt", "@S@/a.txt", "x", "inlink", "a.txt", "b.txt"]).replace("@S@", str(S))
            toks = [cmd] + (["--"] if r.random() < 0.6 else [])
            if cmd == "grep": toks += ["x"]
            if cmd == "mytool" and r.random() < 0.5: toks = [cmd, "--file=" + f]
            else: toks += [f]
        if not focus and r.random() < 0.3:
            data = r.choice(WORDS + ["a.txt", "-R", "--file=x", "b.txt"]).replace("@S@", str(S))
        calls.append((cmd, toks, data))
    cmds = sorted({c for c, _, _ in calls})
    allow = ", ".join(esc(c) for c in cmds)
    lines.append(f'  @cap k = scope("{S}") node("night-box") allow({allow}) boil(200)')
    if hop:
        lines.append(f'  @cap j = scope("{S}") node("agy-junon") allow({allow}) boil(200)')
    if r.random() < 0.2:
        lines.append('  ?gate perm = belief("permissao")\n  when perm {\n    TRUE -> goto go\n    FALSE -> halt "NO"\n'
                     '    UNDEFINED -> halt "UND"\n  }\n  label go:')
    cap = "k"
    for k, (cmd, toks, data) in enumerate(calls):
        if hop and k == len(calls) - 1:
            lines.append("  hop @agy-junon using @j")
            cap = "j"
        tpl = ", ".join(esc(t) for t in toks)
        if data is None:
            lines.append(f"  #data r{k} = !exec(@{cap}, [{tpl}])")
        else:
            lines.append(f"  #data p{k} = {esc(data)}\n  #data e{k} = endorse(p{k}, max_bpb=6.5)\n  #data r{k} = !exec(@{cap}, [{tpl}], e{k})")
    lines.append(f"  halt r{len(calls) - 1}")
    try:
        m = compile_source("program dp {\n" + "\n".join(lines) + "\n}\n")
        (d / "p.chrm").write_bytes(m.to_bytes())
    except Exception:
        return None
    # ---- policy
    node_pol = {}
    ac = {}
    for c in cmds:
        e = {"arg_validators": r.choice([[], ["identifier"], ["owner_only"], ["identifier", "identifier"], ["safe_relpath"]])}
        if r.random() < 0.6: e["allow_command_launcher"] = True
        if r.random() < 0.1: e["allow_owner_approval"] = False
        if r.random() < 0.3: e["max_args"] = r.choice([0, 1, 2, 8])
        if r.random() < (0.8 if c == "rm" else 0.2):
            req = {}
            if r.random() < 0.8: req["owner_approval"] = r.choice([True, True, True, False])
            if r.random() < 0.7: req["beliefs"] = r.choice([["permissao"], [], ["permissao", "outra"]])
            e["require"] = req
        if r.random() < 0.1: e["require_content_binding"] = r.choice([True, False])
        if r.random() < 0.15: e["allowed_flags"] = r.sample(["--file", "-o", "-R", "-r", "-n", "--output", "-f", "-l", "-i"], r.randint(0, 4))
        if r.random() < 0.1: e["arg_kinds"] = r.choice([["literal"], ["path"], ["literal", "path"], ["path", "path"]])
        if r.random() < 0.01: e["zz"] = 1
        if focus:
            e = {"arg_validators": r.choice([["identifier"], ["owner_only"]]), "allow_command_launcher": True}
            if c == "mytool": e["allowed_flags"] = ["--file"]
            if c == "rm" or r.random() < 0.3:
                e["require"] = {"owner_approval": True, "beliefs": r.choice([["permissao"], ["permissao"], []])}
        ac[c] = e
    for node in ("night-box", "agy-junon"):
        pol = {"schema": r.choice(["chroma-node-policy/0.3.8"] * 30 + ["chroma-node-policy/0.3"]), "node_id": node, "default": "deny",
               "max_boil_steps": 512, "allowed_commands": ac}
        x = 0.0 if focus and r.random() < 0.95 else r.random()
        if x < 0.85: pol["allowed_fs_scopes"] = [str(S)]
        elif x < 0.92: pol["allowed_fs_scopes"] = []
        elif x < 0.95: pol["allowed_fs_scopes"] = [str(TOP)]
        if r.random() < 0.85: pol["allowed_hop_targets"] = ["agy-junon", "night-box"]
        elif r.random() < 0.5: pol["allowed_hop_targets"] = []
        if r.random() < 0.15: pol["max_actions"] = {r.choice(cmds): r.choice([0, 1, 2, 5])}
        if r.random() < 0.01: pol["zz"] = 1
        (d / f"pol_{node}.json").write_text(json.dumps(pol))
    bel = r.choice([{"permissao": [1.0, 0.9], "outra": "TRUE"}] * 6 + [{"permissao": "TRUE"}] * 2 + [{}, {"permissao": True}, {"permissao": 1},
                    {"permissao": False}, {"permissao": 0}, {"permissao": [0.0, 0.9]}, {"permissao": [0.5, 0.0]}, {"permissao": "FALSE"},
                    {"permissao": "true"}, {"permissao": [0.9, 0.8]}, {"permissao": [0.8999, 0.9]}, {"permissao": None}, {"permissao": [True, True]}])
    (d / "bel.json").write_text(json.dumps(bel))
    return d, m, calls, hop, r

def tokens_for(d, m, r, node, argv_guess, fr=None):
    """Owner tokens for the argv the VM is expected to build (mutated at random)."""
    out = []
    for n, argv in enumerate(argv_guess):
        if r.random() < 0.2:
            continue
        targets = []
        for idx, a in enumerate(argv[1:], 1):
            v = a.split("=", 1)[1] if a.startswith("--") and "=" in a else a
            if v.startswith("/") and os.path.isfile(v) and not os.path.islink(v):
                targets.append({"arg_index": idx, "sha256": hashlib.sha256(Path(v).read_bytes()).hexdigest()})
        kw = dict(program_id=m.program_id, bytecode_sha256=m.sha256(), target_node=node, argv=argv, now_ms=NOW, ttl_ms=600_000,
                  nonce=f"n{d.name}{node[0]}{n}")
        if targets: kw["targets"] = targets
        if fr is not None:
            kw.update(frame_id=fr["frame_id"], content_sha256=fr["content_sha256"])
        x = r.random()
        if x < 0.04: kw["now_ms"] = -5; kw["ttl_ms"] = NOW + 600_000
        elif x < 0.08: kw["frame_id"] = "other"
        elif x < 0.14 and targets: kw["targets"] = [dict(targets[0], sha256="ab" * 32)]
        elif x < 0.18: kw.pop("targets", None)
        elif x < 0.20 and targets: kw["targets"] = [dict(targets[0], arg_index=targets[0]["arg_index"] + 1)]
        elif x < 0.22 and targets: kw["targets"] = targets + targets
        tok = OWNER.approve_exec(**kw)
        y = r.random()
        if y < 0.03 and "targets" in tok:
            tok["targets"] = r.choice([[], {}, "x", None, [1], [{"arg_index": "1", "sha256": "a" * 64}], [{"arg_index": True, "sha256": "a" * 64}]])
        elif y < 0.04: tok["sig"] = "00" * 64
        elif y < 0.05: tok["schema"] = "chroma-owner-approval/0.3"
        out.append(tok)
    return out

def guess_argv(calls):
    res = []
    for cmd, toks, data in calls:
        argv = list(toks) + ([data] if data is not None else [])
        out = [argv[0]]
        for a in argv[1:]:
            if a.startswith("--file="):
                v = a[7:]
                out.append("--file=" + (os.path.normpath(os.path.join(S, v))))
            elif a.startswith("-"):
                out.append(a)
            elif (S / a).exists() or a in ("nope",):
                out.append(os.path.normpath(os.path.join(S, a)))
            else:
                out.append(a)
        res.append(out)
    return res

def run(vm, d, node, mode, src, toks, seen):
    out, fout = d / f"o_{vm}_{node}.json", d / f"f_{vm}_{node}.json"
    head = [sys.executable, str(ROOT / "c_vm" / "py_node.py")] if vm == "py" else [CBIN]
    cmd = head + [mode, "--node", node, "--keyring", str(TOP / "kr.json"), "--node-key", str(TOP / f"nk_{node}.json"),
                  "--policy", str(d / f"pol_{node}.json"), "--beliefs", str(d / "bel.json"), "--now-ms", str(NOW + (10 if mode == "thaw" else 0)),
                  "--seen", str(seen), "--out", str(out), "--frame-out", str(fout), "--in" if mode == "run" else "--frame", str(src)]
    for i, t in enumerate(toks):
        p = d / f"t_{node}_{i}.json"
        p.write_text(json.dumps(t))
        cmd += ["--exec-approval", str(p)]
    env = dict(os.environ, ASAN_OPTIONS="detect_leaks=1:halt_on_error=1", UBSAN_OPTIONS="halt_on_error=1")
    p = subprocess.run(cmd, capture_output=True, text=True, cwd=str(TOP / "cwd"), env=env, timeout=120)
    if "Sanitizer" in p.stderr or "Traceback" in p.stderr:
        return ("CRASH", p.stderr[-1500:]), None
    if not out.exists():
        return ("LOAD", p.returncode, p.stderr.strip().split("\n")[0][:80]), None
    j = json.loads(out.read_text())
    fr = json.loads(fout.read_text()) if fout.exists() else None
    body = {k: v for k, v in fr.items() if k not in ("frame_id", "content_sha256", "node_sig")} if fr else None
    return (j.get("status"), (j.get("error_code") or j.get("raised_msg") or ""), j.get("state_sha256"),
            json.dumps(j.get("exec_log"), sort_keys=True), json.dumps(j.get("return_value"), sort_keys=True),
            json.dumps(body, sort_keys=True)), fr

def invariant(d, node, result, toks):
    """Independent check of the owner rule: every executed rm names one file inside the scope, carries an owner
    token signed for exactly that argv and that file's current SHA-256, and stays within the action budget."""
    if result[0] == "LOAD":
        return ""
    rms = [e["argv"] for e in json.loads(result[3]) or [] if e["argv"][0] == "rm"]
    limit = json.loads((d / f"pol_{node}.json").read_text()).get("max_actions", {}).get("rm", 1)
    if len(rms) > limit:
        return f"{len(rms)} rm over budget {limit}"
    for argv in rms:
        paths = [a for a in argv[1:] if a != "--"]
        if len(paths) != 1 or not paths[0].startswith(str(TOP) + os.sep):
            return f"bad rm argv {argv}"
        want = hashlib.sha256(Path(paths[0]).read_bytes()).hexdigest()
        if not any(t.get("argv") == argv and t.get("target_node") == node and t.get("issued_at_ms", -1) >= 0
                   and any(x.get("sha256") == want for x in (t.get("targets") or []) if isinstance(x, dict)) for t in toks):
            return f"rm without a matching owner token {argv}"
    return ""

def case(i):
    g = gen(i)
    if g is None:
        return ("compile_refused", None)
    d, m, calls, hop, r = g
    guess = guess_argv(calls)
    st = r.getstate()
    toks = tokens_for(d, m, r, "night-box", guess[:-1] if hop else guess)
    res = {vm: run(vm, d, "night-box", "run", d / "p.chrm", toks, d / f"seen_{vm}.json") for vm in ("py", "c")}
    a, b = res["py"][0], res["c"][0]
    if a != b:
        return ("MISMATCH", (i, calls, a, b))
    bad = invariant(d, "night-box", a, toks)
    if bad:
        return ("MISMATCH", (i, calls, "INVARIANT", bad))
    tag = [a[0] if a[0] in ("LOAD",) else f"{a[0]}:{a[1]}"]
    if a[0] == "HOP_OUT":
        fr = res["py"][1] if r.random() < 0.5 else res["c"][1]
        fp = d / "in_frame.json"
        fp.write_text(json.dumps(fr))
        t2 = tokens_for(d, m, r, "agy-junon", guess[-1:], fr)
        r2 = {vm: run(vm, d, "agy-junon", "thaw", fp, t2, d / f"seen2_{vm}.json") for vm in ("py", "c")}
        if r2["py"][0] != r2["c"][0]:
            return ("MISMATCH", (i, calls, "leg2", r2["py"][0], r2["c"][0]))
        x = r2["py"][0]
        bad = invariant(d, "agy-junon", x, t2)
        if bad:
            return ("MISMATCH", (i, calls, "INVARIANT leg2", bad))
        tag.append("leg2:" + (x[0] if x[0] == "LOAD" else f"{x[0]}:{x[1]}"))
    ex = a[3] if a[0] != "LOAD" else "[]"
    if '"rm"' in (ex or ""):
        tag.append("rm_executed")
    return ("ok", tag)

def main():
    hist, mism, done, comp = collections.Counter(), [], 0, 0
    with ThreadPoolExecutor(8) as pool:
        for kind, val in pool.map(case, range(N)):
            if kind == "MISMATCH": mism.append(val)
            elif kind == "compile_refused": comp += 1
            else:
                done += 1
                hist.update(val)
    for v in mism[:8]:
        print("MISMATCH", json.dumps(v, default=str)[:1500])
    print(f"seed {SEED}: cases {N}, compared {done + len(mism)}, compile_refused {comp}, DIVERGENCES {len(mism)} (includes owner-rule invariant violations)")
    print("outcomes", dict(hist.most_common(40)))
    sys.exit(1 if mism else 0)

main()
